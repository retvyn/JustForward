use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock, Weak};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::inspect::ProtocolInspection;
use crate::protocol::{format_blocked, GuardRuleSpec, GuardTrafficStat};
use crate::proxy_proto::{consume_proxy_protocol_from_stream, encode_proxy_protocol_stack, ProxyProtocolInfo};
use crate::ratelimit::{
    lock_unpoison, rate_burst, read_unpoison, write_unpoison, GuardRateHandle, RateDirection,
    RateLimiterRegistry, ShardedIpRateLimiter,
};
use crate::sys::{bind_tcp_dual_stack, bind_udp_dual_stack, copy_fastpath, set_tcp_keepalive, WakePipe};

const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const UDP_SWEEP_INTERVAL: Duration = Duration::from_secs(5);
const UDP_MAX_SESSIONS: usize = 4096;
const CONN_THREAD_STACK_SIZE: usize = 256 * 1024;
const WORKER_POOL_MAX_IDLE: usize = 32;
const WORKER_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(60);
const TCP_READ_POLL_SLICE: Duration = Duration::from_secs(5);
const DNS_CACHE_TTL: Duration = Duration::from_secs(30);
const DNS_NEGATIVE_TTL: Duration = Duration::from_secs(5);
const UDP_DNS_COLD_WAIT: Duration = Duration::from_millis(150);
const BLOCK_REPORT_COOLDOWN: Duration = Duration::from_secs(30);
const MIN_TCP_CONNS_CAP: usize = 16;
const MAX_TCP_CONNS_CAP: usize = 8192;
static EPOCH_SEQ: AtomicU64 = AtomicU64::new(1);

pub(crate) fn max_tcp_conns_for_mem_kib(mem_kib: u64) -> usize {
    if mem_kib < 786_432 {
        256
    } else if mem_kib < 2_097_152 {
        512
    } else if mem_kib < 4_194_304 {
        1024
    } else {
        2048
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_cgroup_mem_limit_kib(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("max") {
        return None;
    }
    let bytes = trimmed.parse::<u64>().ok()?;
    if bytes == 0 || bytes >= (1u64 << 50) {
        return None;
    }
    Some((bytes / 1024).max(1))
}

fn read_linux_mem_total_kib() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let meminfo = std::fs::read_to_string("/proc/meminfo").ok().and_then(|raw| {
            for line in raw.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:") {
                    return rest.split_whitespace().next()?.parse::<u64>().ok();
                }
            }
            None
        });
        let cgroup = std::fs::read_to_string("/sys/fs/cgroup/memory.max")
            .ok()
            .and_then(|s| parse_cgroup_mem_limit_kib(&s))
            .or_else(|| {
                std::fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes")
                    .ok()
                    .and_then(|s| parse_cgroup_mem_limit_kib(&s))
            });
        match (meminfo, cgroup) {
            (Some(m), Some(c)) => Some(m.min(c)),
            (Some(m), None) => Some(m),
            (None, Some(c)) => Some(c),
            (None, None) => None,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn default_max_tcp_conns() -> usize {
    if let Some(v) = std::env::var("JUSTFORWARD_DATAPLANE_MAX_TCP_CONNS")
        .ok()
        .and_then(|raw| raw.trim().parse::<usize>().ok())
    {
        return v.clamp(MIN_TCP_CONNS_CAP, MAX_TCP_CONNS_CAP);
    }
    read_linux_mem_total_kib().map_or(512, max_tcp_conns_for_mem_kib)
}

struct ConnLimiter {
    active: AtomicUsize,
    max: usize,
}

struct ConnPermit {
    limiter: Arc<ConnLimiter>,
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        self.limiter.active.fetch_sub(1, Ordering::AcqRel);
    }
}

impl ConnLimiter {
    fn new(max: usize) -> Arc<Self> {
        Arc::new(Self { active: AtomicUsize::new(0), max: max.max(1) })
    }

    fn try_acquire(self: &Arc<Self>) -> Option<ConnPermit> {
        let mut cur = self.active.load(Ordering::Acquire);
        while cur < self.max {
            match self.active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(ConnPermit { limiter: Arc::clone(self) }),
                Err(actual) => cur = actual,
            }
        }
        None
    }

    #[cfg(test)]
    fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }
}

type WorkerTask = Box<dyn FnOnce() + Send + 'static>;

struct WorkerPoolState {
    queue: VecDeque<WorkerTask>,
    waiting: usize,
    closed: bool,
}

struct WorkerPool {
    state: Mutex<WorkerPoolState>,
    cv: Condvar,
    max_idle: usize,
}

impl WorkerPool {
    fn new(max_idle: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(WorkerPoolState { queue: VecDeque::new(), waiting: 0, closed: false }),
            cv: Condvar::new(),
            max_idle,
        })
    }

    fn execute(self: &Arc<Self>, task: impl FnOnce() + Send + 'static) -> std::io::Result<()> {
        let boxed: WorkerTask = Box::new(task);
        {
            let mut st = lock_unpoison(&self.state);
            if st.closed {
                return Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "worker pool closed"));
            }
            if st.waiting > st.queue.len() {
                st.queue.push_back(boxed);
                self.cv.notify_one();
                return Ok(());
            }
        }
        let pool = self.clone();
        thread::Builder::new().stack_size(CONN_THREAD_STACK_SIZE).spawn(move || {
            boxed();
            let mut st = lock_unpoison(&pool.state);
            loop {
                if let Some(next) = st.queue.pop_front() {
                    drop(st);
                    next();
                    st = lock_unpoison(&pool.state);
                    continue;
                }
                if st.closed || st.waiting >= pool.max_idle {
                    break;
                }
                st.waiting += 1;
                let (next_st, timeout) = pool.cv.wait_timeout(st, WORKER_IDLE_TIMEOUT).unwrap_or_else(|e| e.into_inner());
                st = next_st;
                st.waiting -= 1;
                if let Some(next) = st.queue.pop_front() {
                    drop(st);
                    next();
                    st = lock_unpoison(&pool.state);
                    continue;
                }
                if timeout.timed_out() || st.closed {
                    break;
                }
            }
        })?;
        Ok(())
    }

    fn close(&self) {
        let mut st = lock_unpoison(&self.state);
        st.closed = true;
        self.cv.notify_all();
    }
}

struct DoneSignal {
    done: Mutex<bool>,
    cv: Condvar,
}

impl DoneSignal {
    fn new() -> Arc<Self> {
        Arc::new(Self { done: Mutex::new(false), cv: Condvar::new() })
    }
    fn finish(&self) {
        let mut g = lock_unpoison(&self.done);
        *g = true;
        self.cv.notify_all();
    }
    fn wait(&self) {
        let mut g = lock_unpoison(&self.done);
        while !*g {
            g = self.cv.wait(g).unwrap_or_else(|e| e.into_inner());
        }
    }
}

fn next_epoch() -> String {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    format!("rs-{:x}-{:x}", nanos, EPOCH_SEQ.fetch_add(1, Ordering::Relaxed))
}

pub type EventEmitter = Arc<dyn Fn(String) + Send + Sync>;

struct BlockCooldown { last: Mutex<HashMap<(i64, &'static str), Instant>> }

impl BlockCooldown {
    fn new() -> Self { Self { last: Mutex::new(HashMap::new()) } }
    fn should_emit(&self, rule_id: i64, proto: &'static str) -> bool {
        let now = Instant::now();
        let mut map = lock_unpoison(&self.last);
        if map.len() > 2048 { map.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(3600)); }
        if map.get(&(rule_id, proto)).is_some_and(|p| now.duration_since(*p) < BLOCK_REPORT_COOLDOWN) { return false; }
        map.insert((rule_id, proto), now);
        true
    }
}

struct ActiveTcpConnsState {
    closed: bool,
    next_id: u64,
    streams: HashMap<u64, Weak<TcpStream>>,
}

struct ActiveTcpConns {
    state: Mutex<ActiveTcpConnsState>,
}

struct ConnTrackGuard {
    active: Arc<ActiveTcpConns>,
    id: u64,
}

impl Drop for ConnTrackGuard {
    fn drop(&mut self) {
        let mut st = lock_unpoison(&self.active.state);
        st.streams.remove(&self.id);
    }
}

impl ActiveTcpConns {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ActiveTcpConnsState {
                closed: false,
                next_id: 1,
                streams: HashMap::new(),
            }),
        })
    }

    fn register(self: &Arc<Self>, stream: &Arc<TcpStream>) -> Option<ConnTrackGuard> {
        let mut st = lock_unpoison(&self.state);
        if st.closed {
            return None;
        }
        let id = st.next_id;
        st.next_id = st.next_id.wrapping_add(1);
        st.streams.insert(id, Arc::downgrade(stream));
        Some(ConnTrackGuard { active: Arc::clone(self), id })
    }

    fn shutdown_all(&self) {
        let streams: Vec<Weak<TcpStream>> = {
            let mut st = lock_unpoison(&self.state);
            st.closed = true;
            st.streams.drain().map(|(_, w)| w).collect()
        };
        for weak in streams {
            if let Some(stream) = weak.upgrade() {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
    }
}

struct DnsCacheState {
    addrs: Vec<SocketAddr>,
    updated_at: Option<Instant>,
    last_failed_at: Option<Instant>,
    resolving: bool,
}

struct CachedHostname {
    host: String,
    port: u16,
    state: Mutex<DnsCacheState>,
    cv: Condvar,
}

impl CachedHostname {
    fn new(host: String, port: u16) -> Arc<Self> {
        Arc::new(Self {
            host,
            port,
            state: Mutex::new(DnsCacheState {
                addrs: Vec::new(),
                updated_at: None,
                last_failed_at: None,
                resolving: false,
            }),
            cv: Condvar::new(),
        })
    }

    fn spawn_refresh(self: &Arc<Self>, workers: &Arc<WorkerPool>) -> bool {
        let entry = Arc::clone(self);
        workers.execute(move || {
            let resolved = format_host_port(&entry.host, entry.port)
                .to_socket_addrs()
                .map(|it| it.collect::<Vec<_>>())
                .unwrap_or_default();
            let now = Instant::now();
            let mut st = lock_unpoison(&entry.state);
            if !resolved.is_empty() {
                st.addrs = resolved;
                st.updated_at = Some(now);
                st.last_failed_at = None;
            } else {
                st.last_failed_at = Some(now);
            }
            st.resolving = false;
            entry.cv.notify_all();
        }).is_ok()
    }

    fn resolve(
        self: &Arc<Self>,
        workers: &Arc<WorkerPool>,
        stop: &AtomicBool,
        cold_wait: Duration,
        wait_if_in_flight: bool,
    ) -> Vec<SocketAddr> {
        let mut st = lock_unpoison(&self.state);
        if !st.addrs.is_empty() {
            let stale = st.updated_at.is_none_or(|t| t.elapsed() >= DNS_CACHE_TTL);
            let retry_ok = st.last_failed_at.is_none_or(|t| t.elapsed() >= DNS_NEGATIVE_TTL);
            if stale && retry_ok && !st.resolving {
                st.resolving = true;
                let cached = st.addrs.clone();
                drop(st);
                if !self.spawn_refresh(workers) {
                    let mut st = lock_unpoison(&self.state);
                    st.resolving = false;
                    st.last_failed_at = Some(Instant::now());
                    self.cv.notify_all();
                }
                return cached;
            }
            return st.addrs.clone();
        }
        if st.resolving {
            if !wait_if_in_flight || cold_wait.is_zero() {
                return Vec::new();
            }
            let deadline = Instant::now() + cold_wait;
            while st.resolving && !stop.load(Ordering::Acquire) {
                let Some(rem) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else { break; };
                let (next_st, _) = self.cv.wait_timeout(st, rem.min(Duration::from_millis(25))).unwrap_or_else(|e| e.into_inner());
                st = next_st;
            }
            return st.addrs.clone();
        }
        if st.last_failed_at.is_some_and(|t| t.elapsed() < DNS_NEGATIVE_TTL) {
            return Vec::new();
        }
        st.resolving = true;
        drop(st);
        if !self.spawn_refresh(workers) {
            let mut st = lock_unpoison(&self.state);
            st.resolving = false;
            st.last_failed_at = Some(Instant::now());
            self.cv.notify_all();
            return Vec::new();
        }
        if cold_wait.is_zero() {
            return Vec::new();
        }
        let deadline = Instant::now() + cold_wait;
        let mut st = lock_unpoison(&self.state);
        while st.resolving && !stop.load(Ordering::Acquire) {
            let Some(rem) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else { break; };
            let (next_st, _) = self.cv.wait_timeout(st, rem.min(Duration::from_millis(25))).unwrap_or_else(|e| e.into_inner());
            st = next_st;
        }
        st.addrs.clone()
    }
}

enum TargetEndpoint {
    Literal(SocketAddr),
    Hostname(Arc<CachedHostname>),
}

impl TargetEndpoint {
    fn new(host: &str, port: u16) -> Self {
        let clean = clean_host(host);
        if let Ok(ip) = clean.parse::<IpAddr>() {
            Self::Literal(SocketAddr::new(ip, port))
        } else {
            Self::Hostname(CachedHostname::new(clean.to_string(), port))
        }
    }

    fn dial_tcp(&self, timeout: Duration, workers: &Arc<WorkerPool>, stop: &AtomicBool) -> std::io::Result<TcpStream> {
        match self {
            Self::Literal(addr) => TcpStream::connect_timeout(addr, timeout),
            Self::Hostname(entry) => {
                let deadline = Instant::now() + timeout;
                let addrs = entry.resolve(workers, stop, timeout, true);
                let mut last = std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no resolved address");
                for addr in addrs {
                    if stop.load(Ordering::Acquire) {
                        return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "guard stopped"));
                    }
                    let Some(rem) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
                        return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "tcp dial timed out"));
                    };
                    match TcpStream::connect_timeout(&addr, rem) {
                        Ok(s) => return Ok(s),
                        Err(e) => last = e,
                    }
                }
                Err(last)
            }
        }
    }

    fn connect_udp(&self, workers: &Arc<WorkerPool>, stop: &AtomicBool) -> std::io::Result<UdpSocket> {
        match self {
            Self::Literal(addr) => connect_udp_addr(*addr),
            Self::Hostname(entry) => {
                let addrs = entry.resolve(workers, stop, UDP_DNS_COLD_WAIT, false);
                let mut last = std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no resolved address");
                for addr in addrs {
                    if stop.load(Ordering::Acquire) {
                        return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "guard stopped"));
                    }
                    match connect_udp_addr(addr) {
                        Ok(u) => return Ok(u),
                        Err(e) => last = e,
                    }
                }
                Err(last)
            }
        }
    }
}

pub struct FailoverTargets { targets: Vec<TargetEndpoint>, active: AtomicUsize }

impl FailoverTargets {
    pub fn from_rule(rule: &GuardRuleSpec) -> Self {
        let mut targets = Vec::with_capacity(1 + rule.backup_targets.len());
        targets.push(TargetEndpoint::new(&rule.target_ip, rule.target_port));
        for (h, p) in &rule.backup_targets {
            targets.push(TargetEndpoint::new(h, *p));
        }
        Self { targets, active: AtomicUsize::new(0) }
    }

    #[cfg(test)]
    pub fn active_index(&self) -> usize { self.active.load(Ordering::Acquire) }

    fn dial_each<T>(&self, stop: &AtomicBool, mut attempt: impl FnMut(&TargetEndpoint) -> std::io::Result<T>) -> std::io::Result<T> {
        let n = self.targets.len();
        let start = self.active.load(Ordering::Acquire) % n;
        let mut last = std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no target");
        for off in 0..n {
            if stop.load(Ordering::Acquire) {
                return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "guard stopped"));
            }
            let idx = (start + off) % n;
            match attempt(&self.targets[idx]) {
                Ok(v) => { if idx != start { self.active.store(idx, Ordering::Release); } return Ok(v); }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    fn dial_tcp(&self, timeout: Duration, workers: &Arc<WorkerPool>, stop: &AtomicBool) -> std::io::Result<TcpStream> {
        self.dial_each(stop, |ep| ep.dial_tcp(timeout, workers, stop))
    }

    fn connect_udp(&self, workers: &Arc<WorkerPool>, stop: &AtomicBool) -> std::io::Result<UdpSocket> {
        self.dial_each(stop, |ep| ep.connect_udp(workers, stop))
    }
}

#[derive(Clone)]
struct GuardRuntime {
    rule: Arc<GuardRuleSpec>,
    targets: Arc<FailoverTargets>,
    stop: Arc<AtomicBool>,
    rates: Arc<GuardRateHandle>,
    has_ip_limit: Arc<AtomicBool>,
    ip_limiter: Arc<RwLock<Option<Arc<ShardedIpRateLimiter>>>>,
    workers: Arc<WorkerPool>,
    conn_limiter: Arc<ConnLimiter>,
    active_conns: Arc<ActiveTcpConns>,
    half_close_timeout: Duration,
    traffic_in: Arc<AtomicU64>,
    traffic_out: Arc<AtomicU64>,
    traffic_conns: Arc<AtomicU64>,
    emitter: EventEmitter,
    cooldown: Arc<BlockCooldown>,
}

impl GuardRuntime {
    fn emit_blocked(&self, proto: &'static str) {
        if self.cooldown.should_emit(self.rule.rule_id, proto) {
            (self.emitter)(format_blocked(self.rule.rule_id, self.rule.tunnel_id, self.rule.listen_port, proto));
        }
    }

    #[inline]
    fn allow_ip(&self, ip: IpAddr, cost: u64) -> bool {
        if !self.has_ip_limit.load(Ordering::Acquire) {
            return true;
        }
        let ip_lim = read_unpoison(&self.ip_limiter).clone();
        match ip_lim {
            Some(ref lim) => lim.allow(ip, cost),
            None => true,
        }
    }
}

pub struct GuardServer {
    rt: GuardRuntime,
    signature: String,
    tcp_ready: bool,
    udp_ready: bool,
    tcp_wake: Option<Arc<WakePipe>>,
    udp_wake: Option<Arc<WakePipe>>,
    tcp_handle: Option<thread::JoinHandle<()>>,
    udp_handle: Option<thread::JoinHandle<()>>,
    epoch: String,
}

impl GuardServer {
    fn start(
        rule: GuardRuleSpec,
        registry: Arc<RateLimiterRegistry>,
        workers: Arc<WorkerPool>,
        conn_limiter: Arc<ConnLimiter>,
        half_close_timeout: Duration,
        emitter: EventEmitter,
        cooldown: Arc<BlockCooldown>,
    ) -> Result<Self, String> {
        if !rule.tcp_enabled() && !rule.udp_enabled() { return Err("no protocol enabled".to_string()); }
        let clean_bind = rule.clean_bind_address();
        let tcp_parts = if rule.tcp_enabled() {
            let ln = bind_tcp_listener(&clean_bind, rule.listen_port)?;
            ln.set_nonblocking(true).map_err(|e| format!("tcp nonblocking {}: {}", rule.listen_port, e))?;
            Some((ln, Arc::new(WakePipe::new().map_err(|e| e.to_string())?)))
        } else { None };
        let udp_parts = if rule.udp_enabled() {
            let sock = bind_udp_socket(&clean_bind, rule.listen_port)?;
            sock.set_nonblocking(true).map_err(|e| format!("udp nonblocking {}: {}", rule.listen_port, e))?;
            Some((sock, Arc::new(WakePipe::new().map_err(|e| e.to_string())?)))
        } else { None };

        let signature = rule.routing_signature();
        let targets = Arc::new(FailoverTargets::from_rule(&rule));
        let rates = Arc::new(GuardRateHandle::new(registry));
        let per_ip = rule.rate_limit_scope.trim().eq_ignore_ascii_case("per-ip");
        let rate_scope = if per_ip { format!("guard:{}:{}", rule.rule_id, rule.listen_port) } else { rule.normalized_rate_scope() };
        rates.update(rate_scope, rule.limit_in, rule.limit_out);
        let ip_limit_enabled = rule.limit_in > 0 && per_ip;
        let ip_limiter = Arc::new(RwLock::new(
            ip_limit_enabled
                .then(|| Arc::new(ShardedIpRateLimiter::new(rule.limit_in as u64, rate_burst(rule.limit_in) as u64))),
        ));
        let rt = GuardRuntime {
            rule: Arc::new(rule), targets, stop: Arc::new(AtomicBool::new(false)), rates,
            has_ip_limit: Arc::new(AtomicBool::new(ip_limit_enabled)), ip_limiter, workers, conn_limiter,
            active_conns: ActiveTcpConns::new(), half_close_timeout,
            traffic_in: Arc::new(AtomicU64::new(0)), traffic_out: Arc::new(AtomicU64::new(0)),
            traffic_conns: Arc::new(AtomicU64::new(0)), emitter, cooldown,
        };
        let (mut tcp_wake, mut udp_wake, mut tcp_handle, mut udp_handle) = (None, None, None, None);
        let (tcp_ready, udp_ready) = (tcp_parts.is_some(), udp_parts.is_some());

        if let Some((ln, wake)) = tcp_parts {
            tcp_wake = Some(wake.clone());
            let rt_c = rt.clone();
            tcp_handle = Some(thread::Builder::new().spawn(move || serve_tcp(ln, wake, rt_c)).map_err(|e| {
                rt.stop.store(true, Ordering::Release); rt.rates.close(); rt.active_conns.shutdown_all(); format!("spawn tcp: {}", e)
            })?);
        }
        if let Some((sock, wake)) = udp_parts {
            udp_wake = Some(wake.clone());
            let rt_c = rt.clone();
            udp_handle = Some(thread::Builder::new().spawn(move || serve_udp(sock, wake, rt_c)).map_err(|e| {
                rt.stop.store(true, Ordering::Release); rt.rates.close(); rt.active_conns.shutdown_all();
                if let Some(ref w) = tcp_wake { w.wake(); }
                if let Some(h) = tcp_handle.take() { let _ = h.join(); }
                format!("spawn udp: {}", e)
            })?);
        }
        Ok(Self { rt, signature, tcp_ready, udp_ready, tcp_wake, udp_wake, tcp_handle, udp_handle, epoch: next_epoch() })
    }

    fn update_rates(&mut self, rule: &GuardRuleSpec) {
        let per_ip = rule.rate_limit_scope.trim().eq_ignore_ascii_case("per-ip");
        let rate_scope = if per_ip { format!("guard:{}:{}", rule.rule_id, rule.listen_port) } else { rule.normalized_rate_scope() };
        self.rt.rates.update(rate_scope, rule.limit_in, rule.limit_out);
        let ip_limit_enabled = rule.limit_in > 0 && per_ip;
        let mut guard = write_unpoison(&self.rt.ip_limiter);
        if ip_limit_enabled {
            let target_rate = rule.limit_in as u64;
            let same = guard.as_ref().is_some_and(|lim| lim.rate() == target_rate);
            if !same {
                *guard = Some(Arc::new(ShardedIpRateLimiter::new(target_rate, rate_burst(rule.limit_in) as u64)));
            }
        } else {
            *guard = None;
        }
        drop(guard);
        self.rt.has_ip_limit.store(ip_limit_enabled, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn active_target_index(&self) -> usize { self.rt.targets.active_index() }

    fn stats(&self) -> GuardTrafficStat {
        let running = !self.rt.stop.load(Ordering::Acquire);
        GuardTrafficStat {
            rule_id: self.rt.rule.rule_id, listen_port: self.rt.rule.listen_port,
            protocol: self.rt.rule.normalized_protocol().to_string(),
            tcp_ready: self.tcp_ready && running, udp_ready: self.udp_ready && running,
            bytes_in: self.rt.traffic_in.load(Ordering::Relaxed), bytes_out: self.rt.traffic_out.load(Ordering::Relaxed),
            connections: self.rt.traffic_conns.load(Ordering::Relaxed), epoch: self.epoch.clone(),
        }
    }

    fn stop(&mut self) {
        self.rt.stop.store(true, Ordering::Release);
        for w in [&self.tcp_wake, &self.udp_wake].into_iter().flatten() { w.wake(); }
        self.rt.rates.close();
        self.rt.active_conns.shutdown_all();
        for h in [self.tcp_handle.take(), self.udp_handle.take()].into_iter().flatten() { let _ = h.join(); }
    }
}

impl Drop for GuardServer { fn drop(&mut self) { self.stop(); } }

pub struct GuardManager {
    registry: Arc<RateLimiterRegistry>,
    workers: Arc<WorkerPool>,
    conn_limiter: Arc<ConnLimiter>,
    half_close_timeout: Duration,
    emitter: EventEmitter,
    cooldown: Arc<BlockCooldown>,
    servers: HashMap<String, GuardServer>,
}

impl GuardManager {
    pub fn new(emitter: EventEmitter) -> Self {
        Self::with_limits_inner(emitter, default_max_tcp_conns(), HALF_CLOSE_DRAIN_TIMEOUT)
    }

    fn with_limits_inner(emitter: EventEmitter, max_tcp_conns: usize, half_close_timeout: Duration) -> Self {
        Self {
            registry: Arc::new(RateLimiterRegistry::new()),
            workers: WorkerPool::new(WORKER_POOL_MAX_IDLE),
            conn_limiter: ConnLimiter::new(max_tcp_conns),
            half_close_timeout,
            emitter,
            cooldown: Arc::new(BlockCooldown::new()),
            servers: HashMap::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_max_tcp_conns(emitter: EventEmitter, max_tcp_conns: usize) -> Self {
        Self::with_limits_inner(emitter, max_tcp_conns, HALF_CLOSE_DRAIN_TIMEOUT)
    }

    #[cfg(test)]
    pub(crate) fn with_half_close_timeout(emitter: EventEmitter, max_tcp_conns: usize, half_close_timeout: Duration) -> Self {
        Self::with_limits_inner(emitter, max_tcp_conns, half_close_timeout)
    }

    #[cfg(test)]
    pub(crate) fn active_tcp_conns(&self) -> usize {
        self.conn_limiter.active()
    }

    pub fn apply(&mut self, rules: Vec<GuardRuleSpec>) -> (Vec<String>, Option<String>) {
        let mut wanted = HashMap::with_capacity(rules.len());
        let mut first_err: Option<String> = None;
        for rule in rules {
            if rule.rule_id <= 0 || rule.listen_port == 0 || clean_host(&rule.target_ip).is_empty() || rule.target_port == 0 { continue; }
            wanted.insert(rule.guard_id(), (rule.routing_signature(), rule));
        }
        let stale: Vec<String> = self.servers.iter()
            .filter_map(|(id, srv)| match wanted.get(id) { Some((sig, _)) if &srv.signature == sig => None, _ => Some(id.clone()) })
            .collect();
        for id in stale { if let Some(mut srv) = self.servers.remove(&id) { srv.stop(); } }
        for (id, (_sig, rule)) in wanted {
            if let Some(existing) = self.servers.get_mut(&id) { existing.update_rates(&rule); continue; }
            match GuardServer::start(
                rule,
                self.registry.clone(),
                self.workers.clone(),
                self.conn_limiter.clone(),
                self.half_close_timeout,
                self.emitter.clone(),
                self.cooldown.clone(),
            ) {
                Ok(srv) => { self.servers.insert(id, srv); }
                Err(e) if first_err.is_none() => first_err = Some(e),
                Err(_) => {}
            }
        }
        let mut active: Vec<String> = self.servers.keys().cloned().collect();
        active.sort();
        (active, first_err)
    }

    pub fn snapshot(&self) -> Vec<GuardTrafficStat> { self.servers.values().map(GuardServer::stats).collect() }
    pub fn stop_all(&mut self) {
        for (_, mut srv) in self.servers.drain() { srv.stop(); }
        crate::sys::drain_splice_pipe_pool();
    }

    #[cfg(test)]
    pub(crate) fn active_target_index(&self, guard_id: &str) -> Option<usize> { self.servers.get(guard_id).map(GuardServer::active_target_index) }
}

impl Drop for GuardManager {
    fn drop(&mut self) {
        self.stop_all();
        self.workers.close();
        crate::sys::drain_splice_pipe_pool();
    }
}

fn should_fallback_ipv4(err: &std::io::Error) -> bool {
    !matches!(err.kind(), std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied)
}

fn bind_dual_or_addr<T>(proto: &str, bind: &str, port: u16, dual: fn(u16) -> std::io::Result<T>, single: fn(&str) -> std::io::Result<T>) -> Result<T, String> {
    if !bind.is_empty() {
        let addr = format_host_port(bind, port);
        return single(&addr).map_err(|e| format!("{} listen {} failed: {}", proto, addr, e));
    }
    match dual(port) {
        Ok(s) => Ok(s),
        Err(e) if should_fallback_ipv4(&e) => {
            let fb = format!("0.0.0.0:{}", port);
            single(&fb).map_err(|fe| format!("{} listen [::]:{} failed ({}); fallback {} failed: {}", proto, port, e, fb, fe))
        }
        Err(e) => Err(format!("{} listen [::]:{} failed: {}", proto, port, e)),
    }
}

fn bind_tcp_listener(bind: &str, port: u16) -> Result<TcpListener, String> { bind_dual_or_addr("tcp", bind, port, bind_tcp_dual_stack, |a| TcpListener::bind(a)) }
fn bind_udp_socket(bind: &str, port: u16) -> Result<UdpSocket, String> { bind_dual_or_addr("udp", bind, port, bind_udp_dual_stack, |a| UdpSocket::bind(a)) }

fn clean_host(host: &str) -> &str {
    host.trim().trim_start_matches('[').trim_end_matches(']')
}

pub(crate) fn format_host_port(host: &str, port: u16) -> String {
    let h = clean_host(host);
    if h.is_empty() { format!("[::]:{}", port) } else if h.contains(':') { format!("[{}]:{}", h, port) } else { format!("{}:{}", h, port) }
}

fn serve_tcp(listener: TcpListener, wake: Arc<WakePipe>, rt: GuardRuntime) {
    let fd = listener.as_raw_fd();
    while !rt.stop.load(Ordering::Acquire) {
        match wake.wait_readable(fd, -1) { Ok(true) => {}, Ok(false) => continue, Err(_) => break }
        loop {
            if rt.stop.load(Ordering::Acquire) { return; }
            match listener.accept() {
                Ok((stream, _)) => {
                    let Some(permit) = rt.conn_limiter.try_acquire() else {
                        drop(stream);
                        continue;
                    };
                    if stream.set_nonblocking(false).is_err() {
                        drop(stream);
                        continue;
                    }
                    let _ = stream.set_nodelay(true);
                    set_tcp_keepalive(&stream);
                    let rt_c = rt.clone();
                    if rt.workers.execute(move || handle_tcp_conn(stream, rt_c, permit)).is_err() {
                        if rt.stop.load(Ordering::Acquire) || wake.wait_timeout(25) { return; }
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if matches!(e.kind(), std::io::ErrorKind::Interrupted | std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::ConnectionReset) => {
                    if rt.stop.load(Ordering::Acquire) { return; }
                }
                Err(_) => { if rt.stop.load(Ordering::Acquire) || wake.wait_timeout(25) { return; } break; }
            }
        }
    }
}

#[inline(never)]
fn read_initial_proxy_bytes(mut client: &TcpStream, timeout: Duration, stop: &AtomicBool) -> Option<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let mut head = vec![0u8; 4096];
    loop {
        if stop.load(Ordering::Acquire) {
            let _ = client.set_read_timeout(None);
            return None;
        }
        let Some(rem) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
            let _ = client.set_read_timeout(None);
            return None;
        };
        let _ = client.set_read_timeout(Some(rem));
        match client.read(&mut head) {
            Ok(n) if n > 0 => {
                let _ = client.set_read_timeout(None);
                head.truncate(n);
                return Some(head);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            _ => {
                let _ = client.set_read_timeout(None);
                return None;
            }
        }
    }
}

fn handle_tcp_conn(client: TcpStream, rt: GuardRuntime, _permit: ConnPermit) {
    let client = Arc::new(client);
    let Some(_client_track) = rt.active_conns.register(&client) else { return; };
    if rt.stop.load(Ordering::Acquire) { return; }
    if rt.has_ip_limit.load(Ordering::Acquire) {
        if let Ok(peer) = client.peer_addr() {
            if !rt.allow_ip(peer.ip(), 1) { return; }
        }
    }
    rt.traffic_conns.fetch_add(1, Ordering::Relaxed);
    let mut proxy_info = ProxyProtocolInfo::from_stream(&client);
    let mut first = Vec::new();
    if rt.rule.proxy_protocol_receive {
        let Some(initial) = read_initial_proxy_bytes(&client, Duration::from_secs(5), &rt.stop) else { return; };
        match consume_proxy_protocol_from_stream(&client, &initial, Duration::from_secs(5)) {
            Ok((parsed, rem, consumed)) => { if consumed && parsed.source_ip.is_some() { proxy_info = parsed; } first = rem; }
            Err(_) => return,
        }
    }
    let inspection = Arc::new(ProtocolInspection::new(rt.rule.policy));
    if !first.is_empty() {
        if let Some(proto) = inspection.inspect_client(&first) { rt.emit_blocked(proto); return; }
    }
    if rt.stop.load(Ordering::Acquire) { return; }
    let Ok(target) = rt.targets.dial_tcp(Duration::from_secs(5), &rt.workers, &rt.stop) else { return; };
    let _ = target.set_nodelay(true);
    set_tcp_keepalive(&target);
    let target = Arc::new(target);
    let Some(_target_track) = rt.active_conns.register(&target) else { return; };
    if rt.stop.load(Ordering::Acquire) { return; }
    if rt.rule.proxy_protocol_send {
        let hdr = encode_proxy_protocol_stack(rt.rule.normalized_proxy_version(), &proxy_info, client.peer_addr().ok(), target.local_addr().ok(), target.peer_addr().ok());
        if !hdr.is_empty() && (&*target).write_all(hdr.as_slice()).is_err() { return; }
    }
    let conn_stop = Arc::new(AtomicBool::new(false));
    if !first.is_empty() {
        if rt.stop.load(Ordering::Acquire) || !rt.rates.wait(RateDirection::In, first.len(), &conn_stop) || (&*target).write_all(&first).is_err() { return; }
        rt.traffic_in.fetch_add(first.len() as u64, Ordering::Relaxed);
    }
    let rcv_slice = rt.half_close_timeout.min(TCP_READ_POLL_SLICE).max(Duration::from_millis(1));
    let _ = client.set_read_timeout(Some(rcv_slice));
    let _ = target.set_read_timeout(Some(rcv_slice));
    let workers = rt.workers.clone();
    let client_in = Arc::clone(&client);
    let target_in = Arc::clone(&target);
    let half_closed_at = Arc::new(OnceLock::new());
    let ctx_out = TcpCopyCtx { rt, inspection, conn_stop, half_closed_at };
    let ctx_in = ctx_out.clone();
    let done = DoneSignal::new();
    let done_c = done.clone();
    if workers.execute(move || {
        run_tcp_direction(&client_in, &target_in, RateDirection::In, &ctx_in);
        done_c.finish();
    }).is_err() {
        return;
    }
    run_tcp_direction(&target, &client, RateDirection::Out, &ctx_out);
    done.wait();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CopyExit { Eof, Abort }

#[derive(Clone)]
struct TcpCopyCtx {
    rt: GuardRuntime,
    inspection: Arc<ProtocolInspection>,
    conn_stop: Arc<AtomicBool>,
    half_closed_at: Arc<OnceLock<Instant>>,
}

pub(crate) fn idle_poll_slice_ms(half_close_timeout: Duration, half_closed_elapsed: Option<Duration>) -> Option<i32> {
    let max_slice_ms = half_close_timeout
        .min(TCP_READ_POLL_SLICE)
        .as_millis()
        .clamp(1, TCP_READ_POLL_SLICE.as_millis()) as i32;
    let Some(elapsed) = half_closed_elapsed else {
        return Some(max_slice_ms);
    };
    let rem = half_close_timeout.saturating_sub(elapsed);
    if rem.is_zero() {
        None
    } else {
        Some(rem.as_millis().clamp(1, max_slice_ms as u128) as i32)
    }
}

impl TcpCopyCtx {
    fn mark_half_closed(&self) {
        let _ = self.half_closed_at.set(Instant::now());
    }

    fn idle_poll_ms(&self) -> Option<i32> {
        idle_poll_slice_ms(self.rt.half_close_timeout, self.half_closed_at.get().map(Instant::elapsed))
    }
}

fn run_tcp_direction(src: &TcpStream, dst: &TcpStream, dir: RateDirection, ctx: &TcpCopyCtx) {
    let traffic = match dir { RateDirection::In => &ctx.rt.traffic_in, RateDirection::Out => &ctx.rt.traffic_out };
    match copy_tcp_direction(src, dst, dir, traffic, ctx) {
        CopyExit::Eof => {
            let _ = dst.shutdown(Shutdown::Write);
            // Bound how long the opposite direction can stay blocked waiting on a silent half-closed peer.
            ctx.mark_half_closed();
        }
        CopyExit::Abort => { ctx.conn_stop.store(true, Ordering::Release); let _ = src.shutdown(Shutdown::Both); let _ = dst.shutdown(Shutdown::Both); }
    }
}

fn copy_tcp_direction(mut src: &TcpStream, mut dst: &TcpStream, dir: RateDirection, traffic: &AtomicU64, ctx: &TcpCopyCtx) -> CopyExit {
    let mut buf: Option<Vec<u8>> = None;
    let stopped = || ctx.conn_stop.load(Ordering::Acquire) || ctx.rt.stop.load(Ordering::Acquire);
    let eof_or_abort = || if stopped() { CopyExit::Abort } else { CopyExit::Eof };
    loop {
        if stopped() { return CopyExit::Abort; }
        let fast = match dir { RateDirection::In => ctx.inspection.can_promote_client_fastpath(), RateDirection::Out => ctx.inspection.can_promote_server_fastpath() };
        if fast && !ctx.rt.rates.has_limit(dir) {
            buf = None;
            match copy_fastpath(
                src,
                dst,
                traffic,
                &ctx.conn_stop,
                || ctx.rt.stop.load(Ordering::Acquire) || ctx.rt.rates.has_limit(dir),
                || ctx.idle_poll_ms(),
            ) {
                Ok(true) => return eof_or_abort(),
                Ok(false) => continue,
                Err(_) => return CopyExit::Abort,
            }
        }
        let slice = buf.get_or_insert_with(|| vec![0u8; 32 * 1024]);
        let n = match src.read(slice) {
            Ok(0) => return eof_or_abort(),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                if stopped() || ctx.idle_poll_ms().is_none() { return CopyExit::Abort; }
                continue;
            }
            Err(_) => return CopyExit::Abort,
        };
        let blocked = match dir { RateDirection::In => ctx.inspection.inspect_client(&slice[..n]), RateDirection::Out => ctx.inspection.inspect_server(&slice[..n]) };
        if let Some(proto) = blocked { ctx.rt.emit_blocked(proto); return CopyExit::Abort; }
        if stopped() || !ctx.rt.rates.wait(dir, n, &ctx.conn_stop) || dst.write_all(&slice[..n]).is_err() { return CopyExit::Abort; }
        traffic.fetch_add(n as u64, Ordering::Relaxed);
    }
}

struct UdpSlot {
    client_addr: SocketAddr,
    upstream: UdpSocket,
    upstream_fd: RawFd,
    generation: u32,
    last_active: Instant,
    transient_errs: u8,
}

#[cfg(target_os = "linux")]
#[inline]
fn pack_udp_token(slot_idx: usize, generation: u32) -> u64 {
    ((generation as u64) << 32) | (slot_idx as u64 & 0xffff_ffff)
}

#[cfg(target_os = "linux")]
#[inline]
fn unpack_udp_token(token: u64) -> (usize, u32) {
    ((token & 0xffff_ffff) as usize, (token >> 32) as u32)
}

struct UdpSessionTable {
    slots: Vec<Option<UdpSlot>>,
    free_slots: Vec<usize>,
    by_client: HashMap<SocketAddr, usize>,
    active_count: usize,
    next_gen: u32,
}

impl UdpSessionTable {
    fn new() -> Self {
        Self {
            slots: Vec::new(),
            free_slots: Vec::new(),
            by_client: HashMap::new(),
            active_count: 0,
            next_gen: 1,
        }
    }

    fn alloc_gen(&mut self) -> u32 {
        let g = self.next_gen;
        // Keep generation in 1..u32::MAX so (gen as u64) << 32 | (idx as u64) never collides
        // with TOKEN_WAKE (u64::MAX) or TOKEN_LISTENER (u64::MAX - 1).
        self.next_gen = if g >= u32::MAX - 1 { 1 } else { g + 1 };
        g
    }

    fn evict(&mut self, slot_idx: usize, mut on_del: impl FnMut(RawFd)) -> bool {
        let Some(entry) = self.slots.get_mut(slot_idx).and_then(Option::take) else {
            return false;
        };
        self.by_client.remove(&entry.client_addr);
        self.free_slots.push(slot_idx);
        self.active_count = self.active_count.saturating_sub(1);
        on_del(entry.upstream_fd);
        drop(entry);
        true
    }

    fn oldest_slot(&self) -> Option<usize> {
        let mut oldest: Option<(usize, Instant)> = None;
        for (idx, slot) in self.slots.iter().enumerate() {
            if let Some(ref s) = slot {
                if oldest.is_none_or(|(_, ts)| s.last_active < ts) {
                    oldest = Some((idx, s.last_active));
                }
            }
        }
        oldest.map(|(idx, _)| idx)
    }

    fn insert(&mut self, client_addr: SocketAddr, upstream: UdpSocket, now: Instant) -> (usize, u32, RawFd) {
        let upstream_fd = upstream.as_raw_fd();
        let generation = self.alloc_gen();
        let entry = UdpSlot { client_addr, upstream, upstream_fd, generation, last_active: now, transient_errs: 0 };
        let slot_idx = if let Some(idx) = self.free_slots.pop() {
            self.slots[idx] = Some(entry);
            idx
        } else {
            let idx = self.slots.len();
            self.slots.push(Some(entry));
            idx
        };
        self.by_client.insert(client_addr, slot_idx);
        self.active_count += 1;
        (slot_idx, generation, upstream_fd)
    }
}

fn connect_udp_addr(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    UdpSocket::bind(if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" })
        .and_then(|u| u.connect(addr).map(|()| u))
}

enum UdpSend { Ok, Stopped, Failed }

struct UdpClientDrain {
    keep_going: bool,
    progressed: bool,
}

#[derive(Clone, Copy)]
struct UdpReplyEvent {
    slot_idx: usize,
    expected_gen: u32,
    had_err: bool,
    had_hup: bool,
}

fn send_udp_retry(send: impl Fn() -> std::io::Result<usize>, counter: &AtomicU64, stopped: impl Fn() -> bool) -> UdpSend {
    let mut wb_retries = 0u8;
    loop {
        match send() {
            Ok(w) => { counter.fetch_add(w as u64, Ordering::Relaxed); return UdpSend::Ok; }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => if stopped() { return UdpSend::Stopped; },
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if stopped() { return UdpSend::Stopped; }
                wb_retries += 1;
                if wb_retries > 4 { return UdpSend::Ok; }
                thread::yield_now();
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionRefused) => return UdpSend::Ok,
            Err(_) => return UdpSend::Failed,
        }
    }
}

fn drain_udp_client_packets(
    sock: &UdpSocket,
    rt: &GuardRuntime,
    wake: &WakePipe,
    table: &mut UdpSessionTable,
    buf: &mut [u8],
    mut on_add: impl FnMut(usize, u32, RawFd) -> bool,
    mut on_del: impl FnMut(RawFd),
) -> UdpClientDrain {
    let now = Instant::now();
    let mut progressed = false;
    for _ in 0..64 {
        if rt.stop.load(Ordering::Acquire) || wake.is_woken() {
            return UdpClientDrain { keep_going: false, progressed };
        }
        let (n, client_addr) = match sock.recv_from(buf) {
            Ok(v) if v.0 > 0 => { progressed = true; v }
            Ok(_) => { progressed = true; continue; }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                if rt.stop.load(Ordering::Acquire) || wake.wait_timeout(25) {
                    return UdpClientDrain { keep_going: false, progressed };
                }
                break;
            }
        };
        if !rt.allow_ip(client_addr.ip(), n as u64) { continue; }
        if !rt.rates.wait(RateDirection::In, n, &rt.stop) {
            return UdpClientDrain { keep_going: false, progressed };
        }
        let slot_idx = if let Some(&idx) = table.by_client.get(&client_addr) {
            if let Some(Some(slot)) = table.slots.get_mut(idx) {
                slot.last_active = now;
            }
            idx
        } else {
            if table.active_count >= UDP_MAX_SESSIONS {
                if let Some(oldest_idx) = table.oldest_slot() {
                    table.evict(oldest_idx, &mut on_del);
                }
            }
            let Ok(up) = rt.targets.connect_udp(&rt.workers, &rt.stop) else { continue; };
            if up.set_nonblocking(true).is_err() { continue; }
            let (idx, gen, up_fd) = table.insert(client_addr, up, now);
            if !on_add(idx, gen, up_fd) {
                table.evict(idx, |_| {});
                continue;
            }
            rt.traffic_conns.fetch_add(1, Ordering::Relaxed);
            idx
        };
        let send_res = if let Some(Some(slot)) = table.slots.get(slot_idx) {
            send_udp_retry(|| slot.upstream.send(&buf[..n]), &rt.traffic_in, || rt.stop.load(Ordering::Acquire))
        } else {
            UdpSend::Ok
        };
        match send_res {
            UdpSend::Ok => {}
            UdpSend::Stopped => return UdpClientDrain { keep_going: false, progressed },
            UdpSend::Failed => { table.evict(slot_idx, &mut on_del); }
        }
    }
    UdpClientDrain { keep_going: true, progressed }
}

fn drain_udp_upstream_replies(
    ev: UdpReplyEvent,
    sock: &UdpSocket,
    rt: &GuardRuntime,
    wake: &WakePipe,
    table: &mut UdpSessionTable,
    buf: &mut [u8],
    on_del: impl FnMut(RawFd),
) {
    let is_stopped = || rt.stop.load(Ordering::Acquire) || wake.is_woken();
    let now = Instant::now();
    let mut should_evict = false;
    let mut progressed = false;
    for _ in 0..64 {
        if is_stopped() { return; }
        let Some(Some(slot)) = table.slots.get_mut(ev.slot_idx) else { return; };
        if slot.generation != ev.expected_gen { return; }
        let client_addr = slot.client_addr;
        match slot.upstream.recv(buf) {
            Ok(n) if n > 0 => {
                progressed = true;
                slot.transient_errs = 0;
                slot.last_active = now;
                if !rt.rates.wait(RateDirection::Out, n, &rt.stop) { return; }
                if !matches!(send_udp_retry(|| sock.send_to(&buf[..n], client_addr), &rt.traffic_out, is_stopped), UdpSend::Ok) {
                    should_evict = true;
                    break;
                }
            }
            Ok(_) => { progressed = true; }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionRefused) => {
                progressed = true;
                slot.transient_errs = slot.transient_errs.saturating_add(1);
                if slot.transient_errs > 5 { should_evict = true; }
                break;
            }
            Err(_) => { should_evict = true; break; }
        }
    }
    let stale_err = ev.had_hup || (ev.had_err && !progressed);
    if (should_evict || stale_err)
        && table.slots.get(ev.slot_idx).and_then(Option::as_ref).is_some_and(|s| s.generation == ev.expected_gen)
    {
        table.evict(ev.slot_idx, on_del);
    }
}

fn sweep_idle_udp_sessions(table: &mut UdpSessionTable, mut on_del: impl FnMut(RawFd)) {
    let now = Instant::now();
    for idx in 0..table.slots.len() {
        let expired = table.slots[idx].as_ref().is_some_and(|s| now.duration_since(s.last_active) > UDP_IDLE_TIMEOUT);
        if expired {
            table.evict(idx, &mut on_del);
        }
    }
}

#[cfg(target_os = "linux")]
fn serve_udp(sock: UdpSocket, wake: Arc<WakePipe>, rt: GuardRuntime) {
    use crate::sys::platform::{Epoll, EpollEvent, EPOLLERR, EPOLLHUP, EPOLLIN};
    const TOKEN_WAKE: u64 = u64::MAX;
    const TOKEN_LISTENER: u64 = u64::MAX - 1;

    let Ok(epoll) = Epoll::new() else { return; };
    if epoll.add(wake.read_fd(), EPOLLIN | EPOLLERR | EPOLLHUP, TOKEN_WAKE).is_err() { return; }
    if epoll.add(sock.as_raw_fd(), EPOLLIN | EPOLLERR | EPOLLHUP, TOKEN_LISTENER).is_err() { return; }

    let mut table = UdpSessionTable::new();
    let mut buf = vec![0u8; 65535];
    let mut events = [EpollEvent { events: 0, data: 0 }; 128];
    let mut last_sweep = Instant::now();

    while !rt.stop.load(Ordering::Acquire) && !wake.is_woken() {
        let timeout_ms = if table.active_count == 0 { -1 } else { 1000 };
        let count = match epoll.wait(&mut events, timeout_ms) {
            Ok(n) => n,
            Err(_) => break,
        };
        for ev in &events[..count] {
            let token = ev.data;
            if token == TOKEN_WAKE {
                return;
            }
            if token == TOKEN_LISTENER {
                let drain = drain_udp_client_packets(
                    &sock, &rt, &wake, &mut table, &mut buf,
                    |idx, gen, fd| epoll.add(fd, EPOLLIN | EPOLLERR | EPOLLHUP, pack_udp_token(idx, gen)).is_ok(),
                    |fd| epoll.del(fd),
                );
                if !drain.keep_going { return; }
                if !drain.progressed && (ev.events & (EPOLLERR | EPOLLHUP)) != 0 && wake.wait_timeout(25) {
                    return;
                }
            } else {
                let (slot_idx, expected_gen) = unpack_udp_token(token);
                drain_udp_upstream_replies(
                    UdpReplyEvent {
                        slot_idx,
                        expected_gen,
                        had_err: (ev.events & EPOLLERR) != 0,
                        had_hup: (ev.events & EPOLLHUP) != 0,
                    },
                    &sock, &rt, &wake, &mut table, &mut buf,
                    |fd| epoll.del(fd),
                );
            }
        }
        if table.active_count > 0 && last_sweep.elapsed() >= UDP_SWEEP_INTERVAL {
            sweep_idle_udp_sessions(&mut table, |fd| epoll.del(fd));
            last_sweep = Instant::now();
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn serve_udp(sock: UdpSocket, wake: Arc<WakePipe>, rt: GuardRuntime) {
    use crate::sys::{poll_retry, PollFd, POLLERR, POLLHUP, POLLIN, POLLNVAL};

    let mut table = UdpSessionTable::new();
    let mut buf = vec![0u8; 65535];
    let mut poll_fds: Vec<PollFd> = Vec::with_capacity(64);
    let mut poll_slots: Vec<(usize, u32)> = Vec::with_capacity(64);
    let mut last_sweep = Instant::now();

    while !rt.stop.load(Ordering::Acquire) && !wake.is_woken() {
        poll_fds.clear();
        poll_slots.clear();
        poll_fds.push(PollFd { fd: wake.read_fd(), events: POLLIN, revents: 0 });
        poll_fds.push(PollFd { fd: sock.as_raw_fd(), events: POLLIN, revents: 0 });
        for (idx, slot) in table.slots.iter().enumerate() {
            if let Some(ref s) = slot {
                poll_fds.push(PollFd { fd: s.upstream_fd, events: POLLIN, revents: 0 });
                poll_slots.push((idx, s.generation));
            }
        }
        let timeout_ms = if table.active_count == 0 { -1 } else { 1000 };
        let rc = match poll_retry(&mut poll_fds, timeout_ms) {
            Ok(n) => n,
            Err(_) => break,
        };
        if rc > 0 {
            if (poll_fds[0].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0 {
                return;
            }
            let lrev = poll_fds[1].revents;
            if (lrev & POLLNVAL) != 0 {
                return;
            }
            if (lrev & (POLLIN | POLLERR | POLLHUP)) != 0 {
                let drain = drain_udp_client_packets(
                    &sock, &rt, &wake, &mut table, &mut buf,
                    |_, _, _| true,
                    |_| {},
                );
                if !drain.keep_going { return; }
                if !drain.progressed && (lrev & (POLLERR | POLLHUP)) != 0 && wake.wait_timeout(25) {
                    return;
                }
            }
            for (pos, &(slot_idx, expected_gen)) in poll_slots.iter().enumerate() {
                let rev = poll_fds[pos + 2].revents;
                if (rev & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0 {
                    drain_udp_upstream_replies(
                        UdpReplyEvent {
                            slot_idx,
                            expected_gen,
                            had_err: (rev & POLLERR) != 0,
                            had_hup: (rev & (POLLHUP | POLLNVAL)) != 0,
                        },
                        &sock, &rt, &wake, &mut table, &mut buf, |_| {},
                    );
                }
            }
        }
        if table.active_count > 0 && last_sweep.elapsed() >= UDP_SWEEP_INTERVAL {
            sweep_idle_udp_sessions(&mut table, |_| {});
            last_sweep = Instant::now();
        }
    }
}
