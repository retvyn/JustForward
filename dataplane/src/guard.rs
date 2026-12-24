use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock, Weak};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::inspect::ProtocolInspection;
use crate::protocol::{format_blocked, BalanceStrategy, GuardRuleSpec, GuardTrafficStat};
use crate::proxy_proto::{
    consume_proxy_protocol_from_stream_deadline, encode_proxy_protocol_stack, ProxyProtocolInfo,
};
use crate::ratelimit::{
    lock_unpoison, rate_burst, read_unpoison, write_unpoison, GuardRateHandle, RateDirection,
    RateLimiterRegistry, ShardedIpRateLimiter,
};
use crate::sys::{
    bind_tcp_dual_stack, bind_udp_dual_stack, connect_tcp_with_stop, copy_fastpath_paced,
    set_tcp_keepalive, set_udp_socket_buffers, write_all_counted_paced, PooledCopyBuf, WakePipe,
};
#[cfg(target_os = "linux")]
use crate::sys::{bind_tcp_reuseport_listeners, bind_udp_reuseport_sockets};

const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const UDP_SWEEP_INTERVAL: Duration = Duration::from_secs(5);
const UDP_MAX_SESSIONS: usize = 4096;
const CONN_THREAD_STACK_SIZE: usize = 256 * 1024;
const WORKER_POOL_MIN_IDLE: usize = 32;
const WORKER_POOL_MAX_IDLE: usize = 256;
const WORKER_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(60);
const TCP_READ_POLL_SLICE: Duration = Duration::from_secs(5);
const INITIAL_PROXY_RECEIVE_TIMEOUT: Duration = Duration::from_secs(5);
const INITIAL_BACKEND_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const INITIAL_IO_STOP_SLICE: Duration = Duration::from_millis(50);
const DNS_CACHE_TTL: Duration = Duration::from_secs(30);
const DNS_NEGATIVE_TTL: Duration = Duration::from_secs(5);
const DNS_MAX_RESOLVED_ADDRS: usize = 16;
const UDP_DNS_COLD_WAIT: Duration = Duration::from_millis(150);
const BLOCK_REPORT_COOLDOWN: Duration = Duration::from_secs(30);
pub(crate) const BLOCK_COOLDOWN_MAX_ENTRIES: usize = 2048;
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
    live_threads: usize,
    evict_gen: u64,
    draining_idle: usize,
    closed: bool,
}

pub(crate) struct WorkerPool {
    state: Mutex<WorkerPoolState>,
    cv: Condvar,
    exit_cv: Condvar,
    max_idle: usize,
    max_threads: usize,
    idle_timeout: Duration,
}

struct WorkerExitGuard {
    pool: Arc<WorkerPool>,
}

impl Drop for WorkerExitGuard {
    fn drop(&mut self) {
        let mut st = lock_unpoison(&self.pool.state);
        st.live_threads = st.live_threads.saturating_sub(1);
        let empty = st.live_threads == 0;
        drop(st);
        if empty {
            self.pool.exit_cv.notify_all();
        }
    }
}

impl WorkerPool {
    fn new(max_idle: usize, max_threads: usize) -> Arc<Self> {
        Self::with_idle_timeout(max_idle, max_threads, WORKER_IDLE_TIMEOUT)
    }

    pub(crate) fn with_idle_timeout(max_idle: usize, max_threads: usize, idle_timeout: Duration) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(WorkerPoolState {
                queue: VecDeque::new(),
                waiting: 0,
                live_threads: 0,
                evict_gen: 0,
                draining_idle: 0,
                closed: false,
            }),
            cv: Condvar::new(),
            exit_cv: Condvar::new(),
            max_idle,
            max_threads: max_threads.max(1),
            idle_timeout: idle_timeout.max(Duration::from_millis(1)),
        })
    }

    #[cfg(test)]
    pub(crate) fn live_threads(&self) -> usize {
        lock_unpoison(&self.state).live_threads
    }

    #[cfg(test)]
    pub(crate) fn waiting_threads(&self) -> usize {
        lock_unpoison(&self.state).waiting
    }

    pub(crate) fn execute(self: &Arc<Self>, task: impl FnOnce() + Send + 'static) -> std::io::Result<()> {
        let boxed: WorkerTask = Box::new(task);
        {
            let mut st = lock_unpoison(&self.state);
            if st.closed {
                return Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "worker pool closed"));
            }
            if st.waiting > st.queue.len() {
                st.queue.push_back(boxed);
                drop(st);
                self.cv.notify_one();
                return Ok(());
            }
            if st.live_threads >= self.max_threads {
                return Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "worker pool saturated"));
            }
            st.live_threads += 1;
        }
        let pool = self.clone();
        if let Err(e) = thread::Builder::new().stack_size(CONN_THREAD_STACK_SIZE).spawn(move || {
            let _exit = WorkerExitGuard { pool: Arc::clone(&pool) };
            boxed();
            let mut st = lock_unpoison(&pool.state);
            loop {
                if st.closed {
                    break;
                }
                if let Some(next) = st.queue.pop_front() {
                    if st.queue.is_empty() && st.queue.capacity() > pool.max_idle.saturating_mul(2).max(16) {
                        st.queue.shrink_to_fit();
                    }
                    drop(st);
                    next();
                    st = lock_unpoison(&pool.state);
                    continue;
                }
                if st.draining_idle > 0 || st.waiting >= pool.max_idle {
                    break;
                }
                let my_gen = st.evict_gen;
                st.waiting += 1;
                let (next_st, timeout) = pool.cv.wait_timeout(st, pool.idle_timeout).unwrap_or_else(|e| e.into_inner());
                st = next_st;
                st.waiting -= 1;
                if st.closed {
                    break;
                }
                if let Some(next) = st.queue.pop_front() {
                    if st.queue.is_empty() && st.queue.capacity() > pool.max_idle.saturating_mul(2).max(16) {
                        st.queue.shrink_to_fit();
                    }
                    drop(st);
                    next();
                    st = lock_unpoison(&pool.state);
                    continue;
                }
                if timeout.timed_out() || st.draining_idle > 0 || st.evict_gen != my_gen {
                    break;
                }
            }
        }) {
            let mut st = lock_unpoison(&self.state);
            st.live_threads = st.live_threads.saturating_sub(1);
            let empty = st.live_threads == 0;
            drop(st);
            if empty {
                self.exit_cv.notify_all();
            }
            return Err(e);
        }
        Ok(())
    }

    pub(crate) fn notify_evict_idle(&self) {
        let mut st = lock_unpoison(&self.state);
        st.evict_gen = st.evict_gen.wrapping_add(1);
        let has_waiting = st.waiting > 0;
        drop(st);
        if has_waiting {
            self.cv.notify_all();
        }
    }

    pub(crate) fn evict_idle_and_wait(&self, wait_budget: Duration) {
        {
            let mut st = lock_unpoison(&self.state);
            st.evict_gen = st.evict_gen.wrapping_add(1);
            st.draining_idle += 1;
        }
        self.cv.notify_all();
        let deadline = Instant::now() + wait_budget;
        let mut st = lock_unpoison(&self.state);
        while st.live_threads > 0 {
            let Some(rem) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
                break;
            };
            let (next_st, _) = self.exit_cv.wait_timeout(st, rem).unwrap_or_else(|e| e.into_inner());
            st = next_st;
        }
        st.draining_idle = st.draining_idle.saturating_sub(1);
    }

    pub(crate) fn close_and_wait(&self, wait_budget: Duration) {
        let dropped: VecDeque<WorkerTask> = {
            let mut st = lock_unpoison(&self.state);
            st.closed = true;
            st.evict_gen = st.evict_gen.wrapping_add(1);
            std::mem::take(&mut st.queue)
        };
        drop(dropped);
        self.cv.notify_all();
        let deadline = Instant::now() + wait_budget;
        let mut st = lock_unpoison(&self.state);
        while st.live_threads > 0 {
            let Some(rem) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
                break;
            };
            let (next_st, _) = self.exit_cv.wait_timeout(st, rem).unwrap_or_else(|e| e.into_inner());
            st = next_st;
        }
    }

    #[cfg(test)]
    pub(crate) fn queued_tasks(&self) -> usize {
        lock_unpoison(&self.state).queue.len()
    }

    #[cfg(test)]
    pub(crate) fn push_queued_for_test(&self, task: impl FnOnce() + Send + 'static) {
        lock_unpoison(&self.state).queue.push_back(Box::new(task));
    }
}

pub(crate) struct DoneSignal {
    done: Mutex<bool>,
    cv: Condvar,
}

impl DoneSignal {
    pub(crate) fn new_inline() -> Self {
        Self { done: Mutex::new(false), cv: Condvar::new() }
    }
    pub(crate) fn finish(&self) {
        {
            let mut g = lock_unpoison(&self.done);
            *g = true;
        }
        self.cv.notify_one();
    }
    pub(crate) fn wait(&self) {
        let mut g = lock_unpoison(&self.done);
        while !*g {
            g = self.cv.wait(g).unwrap_or_else(|e| e.into_inner());
        }
    }
}

struct DoneFinishGuard(Arc<TcpConnShared>);
impl Drop for DoneFinishGuard {
    fn drop(&mut self) {
        self.0.done.finish();
    }
}

fn next_epoch() -> String {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    format!("rs-{:x}-{:x}", nanos, EPOCH_SEQ.fetch_add(1, Ordering::Relaxed))
}

pub type EventEmitter = Arc<dyn Fn(String) + Send + Sync>;

struct BlockCooldownState {
    last: HashMap<(i64, &'static str), Instant>,
    order: VecDeque<(i64, &'static str)>,
    last_sweep: Option<Instant>,
}

pub(crate) struct BlockCooldown {
    state: Mutex<BlockCooldownState>,
}

impl BlockCooldown {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(BlockCooldownState {
                last: HashMap::new(),
                order: VecDeque::new(),
                last_sweep: None,
            }),
        }
    }

    pub(crate) fn should_emit(&self, rule_id: i64, proto: &'static str) -> bool {
        self.should_emit_at(rule_id, proto, Instant::now())
    }

    pub(crate) fn should_emit_at(&self, rule_id: i64, proto: &'static str, now: Instant) -> bool {
        let key = (rule_id, proto);
        let mut guard = lock_unpoison(&self.state);
        let st = &mut *guard;
        if let Some(&prev) = st.last.get(&key) {
            if now.saturating_duration_since(prev) < BLOCK_REPORT_COOLDOWN {
                return false;
            }
            st.last.insert(key, now);
            return true;
        }
        if st.last.len() >= BLOCK_COOLDOWN_MAX_ENTRIES {
            let should_sweep = st
                .last_sweep
                .is_none_or(|ts| now.saturating_duration_since(ts) >= BLOCK_REPORT_COOLDOWN);
            if should_sweep {
                st.last.retain(|_, ts| now.saturating_duration_since(*ts) < BLOCK_REPORT_COOLDOWN);
                let alive = &st.last;
                st.order.retain(|k| alive.contains_key(k));
                if (st.last.is_empty() && st.last.capacity() > 64)
                    || (st.last.capacity() > 256 && st.last.len().saturating_mul(4) < st.last.capacity())
                {
                    st.last.shrink_to_fit();
                }
                if (st.order.is_empty() && st.order.capacity() > 64)
                    || (st.order.capacity() > 256 && st.order.len().saturating_mul(4) < st.order.capacity())
                {
                    st.order.shrink_to_fit();
                }
                st.last_sweep = Some(now);
            }
            while st.last.len() >= BLOCK_COOLDOWN_MAX_ENTRIES {
                let Some(old_key) = st.order.pop_front() else {
                    st.last.clear();
                    break;
                };
                st.last.remove(&old_key);
            }
        }
        st.last.insert(key, now);
        st.order.push_back(key);
        true
    }

    pub(crate) fn clear(&self) {
        let mut st = lock_unpoison(&self.state);
        st.last.clear();
        st.order.clear();
        st.last_sweep = None;
        if st.last.capacity() > 64 {
            st.last.shrink_to_fit();
        }
        if st.order.capacity() > 64 {
            st.order.shrink_to_fit();
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        lock_unpoison(&self.state).last.len()
    }

    #[cfg(test)]
    pub(crate) fn order_len(&self) -> usize {
        lock_unpoison(&self.state).order.len()
    }

    #[cfg(test)]
    pub(crate) fn last_capacity(&self) -> usize {
        lock_unpoison(&self.state).last.capacity()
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
        if (st.streams.is_empty() && st.streams.capacity() > 64)
            || (st.streams.capacity() > 256 && st.streams.len().saturating_mul(4) < st.streams.capacity())
        {
            st.streams.shrink_to_fit();
        }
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

    #[cfg(test)]
    fn capacity(&self) -> usize {
        lock_unpoison(&self.state).streams.capacity()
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
            let drained = st.streams.drain().map(|(_, w)| w).collect();
            if st.streams.capacity() > 64 {
                st.streams.shrink_to_fit();
            }
            drained
        };
        for weak in streams {
            if let Some(stream) = weak.upgrade() {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
    }
}

struct DnsCacheState {
    addrs: Arc<[SocketAddr]>,
    updated_at: Option<Instant>,
    last_failed_at: Option<Instant>,
    resolving: bool,
}

pub(crate) struct CachedHostname {
    host_port: String,
    state: Mutex<DnsCacheState>,
    cv: Condvar,
}

struct DnsRefreshGuard {
    entry: Arc<CachedHostname>,
    finished: bool,
}

impl Drop for DnsRefreshGuard {
    fn drop(&mut self) {
        if !self.finished {
            let mut st = lock_unpoison(&self.entry.state);
            st.resolving = false;
            st.last_failed_at = Some(Instant::now());
            drop(st);
            self.entry.cv.notify_all();
        }
    }
}

pub(crate) fn dedup_cap_resolved_addrs(addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for raw in addrs {
        let norm = SocketAddr::new(normalize_target_ip(raw.ip()), raw.port());
        if !out.contains(&norm) {
            out.push(norm);
            if out.len() >= DNS_MAX_RESOLVED_ADDRS {
                break;
            }
        }
    }
    out
}

impl CachedHostname {
    pub(crate) fn new(host: String, port: u16) -> Arc<Self> {
        let host_port = format_host_port(&host, port);
        Arc::new(Self {
            host_port,
            state: Mutex::new(DnsCacheState {
                addrs: Arc::from([]),
                updated_at: None,
                last_failed_at: None,
                resolving: false,
            }),
            cv: Condvar::new(),
        })
    }

    fn spawn_refresh(self: &Arc<Self>, workers: &Arc<WorkerPool>) -> bool {
        let mut guard = DnsRefreshGuard { entry: Arc::clone(self), finished: false };
        workers.execute(move || {
            let resolved = guard
                .entry
                .host_port
                .to_socket_addrs()
                .map(dedup_cap_resolved_addrs)
                .unwrap_or_default();
            let now = Instant::now();
            {
                let mut st = lock_unpoison(&guard.entry.state);
                if !resolved.is_empty() {
                    st.addrs = Arc::from(resolved);
                    st.updated_at = Some(now);
                    st.last_failed_at = None;
                } else {
                    st.last_failed_at = Some(now);
                }
                st.resolving = false;
            }
            guard.finished = true;
            guard.entry.cv.notify_all();
        }).is_ok()
    }

    #[cfg(test)]
    pub(crate) fn enqueue_refresh_for_test(self: &Arc<Self>, workers: &Arc<WorkerPool>) {
        {
            let mut st = lock_unpoison(&self.state);
            st.resolving = true;
        }
        let mut guard = DnsRefreshGuard { entry: Arc::clone(self), finished: false };
        workers.push_queued_for_test(move || {
            let mut st = lock_unpoison(&guard.entry.state);
            st.resolving = false;
            guard.finished = true;
            guard.entry.cv.notify_all();
        });
    }

    #[cfg(test)]
    pub(crate) fn is_resolving(&self) -> bool {
        lock_unpoison(&self.state).resolving
    }

    pub(crate) fn resolve(
        self: &Arc<Self>,
        workers: &Arc<WorkerPool>,
        stop: &AtomicBool,
        cold_wait: Duration,
        wait_if_in_flight: bool,
    ) -> Arc<[SocketAddr]> {
        if stop.load(Ordering::Acquire) {
            return Arc::from([]);
        }
        let mut st = lock_unpoison(&self.state);
        if !st.addrs.is_empty() {
            let stale = st.updated_at.is_none_or(|t| t.elapsed() >= DNS_CACHE_TTL);
            let retry_ok = st.last_failed_at.is_none_or(|t| t.elapsed() >= DNS_NEGATIVE_TTL);
            if stale && retry_ok && !st.resolving && !stop.load(Ordering::Acquire) {
                st.resolving = true;
                let cached = Arc::clone(&st.addrs);
                drop(st);
                let _ = self.spawn_refresh(workers);
                return cached;
            }
            return Arc::clone(&st.addrs);
        }
        if st.resolving {
            if !wait_if_in_flight || cold_wait.is_zero() {
                return Arc::from([]);
            }
            let deadline = Instant::now() + cold_wait;
            while st.resolving && !stop.load(Ordering::Acquire) {
                let Some(rem) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else { break; };
                let (next_st, _) = self.cv.wait_timeout(st, rem.min(Duration::from_millis(25))).unwrap_or_else(|e| e.into_inner());
                st = next_st;
            }
            return Arc::clone(&st.addrs);
        }
        if st.last_failed_at.is_some_and(|t| t.elapsed() < DNS_NEGATIVE_TTL) {
            return Arc::from([]);
        }
        st.resolving = true;
        drop(st);
        if !self.spawn_refresh(workers) {
            return Arc::from([]);
        }
        if cold_wait.is_zero() {
            return Arc::from([]);
        }
        let deadline = Instant::now() + cold_wait;
        let mut st = lock_unpoison(&self.state);
        while st.resolving && !stop.load(Ordering::Acquire) {
            let Some(rem) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else { break; };
            let (next_st, _) = self.cv.wait_timeout(st, rem.min(Duration::from_millis(25))).unwrap_or_else(|e| e.into_inner());
            st = next_st;
        }
        Arc::clone(&st.addrs)
    }
}

pub(crate) enum TargetEndpoint {
    Literal(SocketAddr),
    Hostname(Arc<CachedHostname>),
}

const TARGET_FAIL_COOLDOWN_MS: u64 = 10_000;
const FAILOVER_PER_TARGET_DIAL_CAP: Duration = Duration::from_secs(2);

#[inline]
pub(crate) fn normalize_target_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

impl TargetEndpoint {
    fn new(host: &str, port: u16) -> Self {
        let clean = clean_host(host);
        if let Ok(ip) = clean.parse::<IpAddr>() {
            Self::Literal(SocketAddr::new(normalize_target_ip(ip), port))
        } else {
            Self::Hostname(CachedHostname::new(clean.to_string(), port))
        }
    }

    fn dial_tcp(&self, timeout: Duration, workers: &Arc<WorkerPool>, stop: &AtomicBool) -> std::io::Result<TcpStream> {
        match self {
            Self::Literal(addr) => connect_tcp_with_stop(*addr, timeout, stop),
            Self::Hostname(entry) => {
                let deadline = Instant::now() + timeout;
                let addrs = entry.resolve(workers, stop, timeout, true);
                if addrs.is_empty() && stop.load(Ordering::Acquire) {
                    return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "guard stopped"));
                }
                let mut last = std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no resolved address");
                let total = addrs.len();
                for (pos, &addr) in addrs.iter().enumerate() {
                    if stop.load(Ordering::Acquire) {
                        return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "guard stopped"));
                    }
                    let Some(rem) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
                        return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "tcp dial timed out"));
                    };
                    let slice = if total > 1 {
                        let left = (total - pos) as u32;
                        (rem / left).max(Duration::from_millis(250)).min(rem)
                    } else {
                        rem
                    };
                    match connect_tcp_with_stop(addr, slice, stop) {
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
                for &addr in addrs.iter() {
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

pub struct FailoverTargets {
    targets: Vec<TargetEndpoint>,
    strategy: BalanceStrategy,
    active: AtomicUsize,
    rr_cursor: AtomicUsize,
    rng_state: AtomicU64,
    failed_at_ms: Vec<AtomicU64>,
    epoch: Instant,
}

impl FailoverTargets {
    pub fn from_rule(rule: &GuardRuleSpec) -> Self {
        let mut targets = Vec::with_capacity(1 + rule.backup_targets.len());
        targets.push(TargetEndpoint::new(&rule.target_ip, rule.target_port));
        for (h, p) in &rule.backup_targets {
            targets.push(TargetEndpoint::new(h, *p));
        }
        let failed_at_ms = (0..targets.len()).map(|_| AtomicU64::new(0)).collect();
        let seed = (rule.rule_id as u64)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ (u64::from(rule.listen_port) << 17)
            ^ 0xA076_1D64_78BD_642F;
        Self {
            targets,
            strategy: rule.normalized_balance_strategy(),
            active: AtomicUsize::new(0),
            rr_cursor: AtomicUsize::new(0),
            rng_state: AtomicU64::new(seed.max(1)),
            failed_at_ms,
            epoch: Instant::now(),
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize { self.targets.len() }

    #[cfg(test)]
    pub fn active_index(&self) -> usize { self.active.load(Ordering::Acquire) }

    #[inline]
    fn hash_ip(ip: IpAddr) -> usize {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        match ip {
            IpAddr::V4(v4) => {
                for b in v4.octets() {
                    h ^= u64::from(b);
                    h = h.wrapping_mul(0x0000_0100_0000_01b3);
                }
            }
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    for b in v4.octets() {
                        h ^= u64::from(b);
                        h = h.wrapping_mul(0x0000_0100_0000_01b3);
                    }
                } else {
                    for b in v6.octets() {
                        h ^= u64::from(b);
                        h = h.wrapping_mul(0x0000_0100_0000_01b3);
                    }
                }
            }
        }
        h as usize
    }

    #[inline]
    fn next_rand(&self) -> usize {
        let mut x = self.rng_state.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
        x ^= x >> 30;
        x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x ^= x >> 27;
        x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
        x ^= x >> 31;
        x as usize
    }

    #[inline]
    fn select_start_index(&self, client_ip: Option<IpAddr>) -> usize {
        let n = self.targets.len();
        if n <= 1 {
            return 0;
        }
        match self.strategy {
            BalanceStrategy::Fallback => self.active.load(Ordering::Acquire) % n,
            BalanceStrategy::RoundRobin => self.rr_cursor.fetch_add(1, Ordering::Relaxed) % n,
            BalanceStrategy::Random => self.next_rand() % n,
            BalanceStrategy::IpHash => {
                client_ip.map(Self::hash_ip).unwrap_or_else(|| self.rr_cursor.fetch_add(1, Ordering::Relaxed)) % n
            }
        }
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        (self.epoch.elapsed().as_millis() as u64).max(1)
    }

    #[inline]
    fn is_in_cooldown(&self, idx: usize, now_ms: u64) -> bool {
        let ts = self.failed_at_ms[idx].load(Ordering::Acquire);
        ts != 0 && now_ms.saturating_sub(ts) < TARGET_FAIL_COOLDOWN_MS
    }

    #[inline]
    pub(crate) fn mark_failed(&self, idx: usize) {
        if let Some(slot) = self.failed_at_ms.get(idx) {
            slot.store(self.now_ms(), Ordering::Release);
        }
    }

    #[inline]
    pub(crate) fn mark_healthy(&self, idx: usize) {
        if let Some(slot) = self.failed_at_ms.get(idx) {
            if slot.load(Ordering::Acquire) != 0 {
                slot.store(0, Ordering::Release);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn is_target_cooled(&self, idx: usize) -> bool {
        self.is_in_cooldown(idx, self.now_ms())
    }

    fn dial_each_indexed<T>(
        &self,
        stop: &AtomicBool,
        deadline: Option<Instant>,
        clear_cooldown_on_pass2_ok: bool,
        client_ip: Option<IpAddr>,
        mut attempt: impl FnMut(&TargetEndpoint, Option<Duration>) -> std::io::Result<T>,
    ) -> std::io::Result<(T, usize)> {
        let n = self.targets.len();
        let start = self.select_start_index(client_ip);
        let now_ms = self.now_ms();
        let mut last = std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no target");
        let mut skipped: Vec<(usize, u64, usize)> = Vec::new();
        // Pass 1: try targets not currently in failure cooldown.
        for off in 0..n {
            if stop.load(Ordering::Acquire) {
                return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "guard stopped"));
            }
            let idx = (start + off) % n;
            if n > 1 && self.is_in_cooldown(idx, now_ms) {
                let ts = self.failed_at_ms[idx].load(Ordering::Acquire);
                skipped.push((idx, ts, off));
                continue;
            }
            let rem = if let Some(dl) = deadline {
                let Some(r) = dl.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
                    return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "tcp dial budget exhausted"));
                };
                Some(r)
            } else {
                None
            };
            match attempt(&self.targets[idx], rem) {
                Ok(v) => {
                    self.failed_at_ms[idx].store(0, Ordering::Release);
                    if self.strategy == BalanceStrategy::Fallback && idx != start {
                        self.active.store(idx, Ordering::Release);
                    }
                    return Ok((v, idx));
                }
                Err(e) => {
                    if !stop.load(Ordering::Acquire) {
                        self.failed_at_ms[idx].store(self.now_ms(), Ordering::Release);
                    }
                    last = e;
                }
            }
        }
        // Pass 2: all non-cooled targets failed or all were cooled; probe oldest-failed cooled targets first
        // (preferring non-start targets on ties so connectionless UDP does not stay pinned to a just-failed target).
        if skipped.len() > 1 {
            skipped.sort_by_key(|&(idx, ts, off)| (ts, idx == start, off));
        }
        for (idx, _, _) in skipped {
            if stop.load(Ordering::Acquire) {
                return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "guard stopped"));
            }
            let rem = if let Some(dl) = deadline {
                let Some(r) = dl.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
                    return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "tcp dial budget exhausted"));
                };
                Some(r)
            } else {
                None
            };
            match attempt(&self.targets[idx], rem) {
                Ok(v) => {
                    if clear_cooldown_on_pass2_ok {
                        self.failed_at_ms[idx].store(0, Ordering::Release);
                    }
                    if self.strategy == BalanceStrategy::Fallback && idx != start {
                        self.active.store(idx, Ordering::Release);
                    }
                    return Ok((v, idx));
                }
                Err(e) => {
                    if !stop.load(Ordering::Acquire) {
                        self.failed_at_ms[idx].store(self.now_ms(), Ordering::Release);
                    }
                    last = e;
                }
            }
        }
        Err(last)
    }

    #[cfg(test)]
    pub(crate) fn dial_each<T>(&self, stop: &AtomicBool, mut attempt: impl FnMut(&TargetEndpoint) -> std::io::Result<T>) -> std::io::Result<T> {
        self.dial_each_indexed(stop, None, true, None, |ep, _| attempt(ep)).map(|(v, _)| v)
    }

    #[cfg(test)]
    pub(crate) fn dial_each_udp_probe<T>(
        &self,
        stop: &AtomicBool,
        mut attempt: impl FnMut(&TargetEndpoint) -> std::io::Result<T>,
    ) -> std::io::Result<(T, usize)> {
        self.dial_each_indexed(stop, None, false, None, |ep, _| attempt(ep))
    }

    fn dial_tcp(&self, timeout: Duration, client_ip: Option<IpAddr>, workers: &Arc<WorkerPool>, stop: &AtomicBool) -> std::io::Result<TcpStream> {
        let deadline = Instant::now() + timeout;
        let per_attempt_cap = if self.targets.len() > 1 {
            (timeout / (self.targets.len() as u32))
                .max(Duration::from_millis(50))
                .min(FAILOVER_PER_TARGET_DIAL_CAP)
                .min(timeout)
        } else {
            timeout
        };
        self.dial_each_indexed(stop, Some(deadline), true, client_ip, |ep, rem| {
            let budget = rem.unwrap_or(timeout).min(per_attempt_cap);
            ep.dial_tcp(budget, workers, stop)
        })
        .map(|(s, _)| s)
    }

    fn connect_udp(&self, client_ip: Option<IpAddr>, workers: &Arc<WorkerPool>, stop: &AtomicBool) -> std::io::Result<(UdpSocket, usize)> {
        self.dial_each_indexed(stop, None, false, client_ip, |ep, _| ep.connect_udp(workers, stop))
    }

    pub(crate) fn resolve_next_addr(
        &self,
        client_ip: Option<IpAddr>,
        tried_mask: u64,
        workers: &Arc<WorkerPool>,
        stop: &AtomicBool,
        cold_wait: Duration,
    ) -> Option<(SocketAddr, usize)> {
        let n = self.targets.len();
        if n == 0 {
            return None;
        }
        let start = self.select_start_index(client_ip);
        let now_ms = self.now_ms();
        for pass in 0..2 {
            for off in 0..n {
                let idx = (start + off) % n;
                if idx < 64 && (tried_mask & (1u64 << idx)) != 0 {
                    continue;
                }
                if pass == 0 && n > 1 && self.is_in_cooldown(idx, now_ms) {
                    continue;
                }
                match &self.targets[idx] {
                    TargetEndpoint::Literal(addr) => return Some((*addr, idx)),
                    TargetEndpoint::Hostname(entry) => {
                        let addrs = entry.resolve(workers, stop, cold_wait, !cold_wait.is_zero());
                        if let Some(&addr) = addrs.first() {
                            return Some((addr, idx));
                        }
                    }
                }
            }
        }
        None
    }
}

#[repr(align(64))]
pub(crate) struct AlignedCounter(pub(crate) AtomicU64);

impl AlignedCounter {
    fn new() -> Self { Self(AtomicU64::new(0)) }
}

pub(crate) struct GuardRuntimeInner {
    pub(crate) rule: GuardRuleSpec,
    pub(crate) targets: FailoverTargets,
    pub(crate) stop: AtomicBool,
    rates: GuardRateHandle,
    has_ip_limit: AtomicBool,
    ip_limiter: RwLock<Option<Arc<ShardedIpRateLimiter>>>,
    pub(crate) workers: Arc<WorkerPool>,
    conn_limiter: Arc<ConnLimiter>,
    active_conns: Arc<ActiveTcpConns>,
    pub(crate) half_close_timeout: Duration,
    initial_write_timeout: Duration,
    pub(crate) traffic_in: AlignedCounter,
    pub(crate) traffic_out: AlignedCounter,
    pub(crate) traffic_conns: AlignedCounter,
    emitter: EventEmitter,
    cooldown: Arc<BlockCooldown>,
}

pub(crate) type GuardRuntime = Arc<GuardRuntimeInner>;

#[cfg(test)]
pub(crate) fn test_guard_runtime(rule: GuardRuleSpec) -> GuardRuntime {
    let targets = FailoverTargets::from_rule(&rule);
    let registry = Arc::new(RateLimiterRegistry::new());
    let rates = GuardRateHandle::new(registry);
    Arc::new(GuardRuntimeInner {
        rule,
        targets,
        stop: AtomicBool::new(false),
        rates,
        has_ip_limit: AtomicBool::new(false),
        ip_limiter: RwLock::new(None),
        workers: WorkerPool::new(2, 8),
        conn_limiter: ConnLimiter::new(16),
        active_conns: ActiveTcpConns::new(),
        half_close_timeout: HALF_CLOSE_DRAIN_TIMEOUT,
        initial_write_timeout: INITIAL_BACKEND_WRITE_TIMEOUT,
        traffic_in: AlignedCounter::new(),
        traffic_out: AlignedCounter::new(),
        traffic_conns: AlignedCounter::new(),
        emitter: Arc::new(|_| {}),
        cooldown: Arc::new(BlockCooldown::new()),
    })
}

impl GuardRuntimeInner {
    pub(crate) fn emit_blocked(&self, proto: &'static str) {
        if self.cooldown.should_emit(self.rule.rule_id, proto) {
            (self.emitter)(format_blocked(self.rule.rule_id, self.rule.tunnel_id, self.rule.listen_port, proto));
        }
    }

    #[inline]
    pub(crate) fn max_tcp_conns(&self) -> usize {
        self.conn_limiter.max
    }

    #[inline]
    pub(crate) fn allow_ip(&self, ip: IpAddr, cost: u64) -> bool {
        if !self.has_ip_limit.load(Ordering::Acquire) {
            return true;
        }
        let guard = read_unpoison(&self.ip_limiter);
        match guard.as_deref() {
            Some(lim) => lim.allow(ip, cost),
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
    tcp_handles: Vec<thread::JoinHandle<()>>,
    udp_handles: Vec<thread::JoinHandle<()>>,
    epoch: String,
}

impl GuardServer {
    #[allow(clippy::too_many_arguments)]
    fn start(
        rule: GuardRuleSpec,
        registry: Arc<RateLimiterRegistry>,
        workers: Arc<WorkerPool>,
        conn_limiter: Arc<ConnLimiter>,
        half_close_timeout: Duration,
        initial_write_timeout: Duration,
        emitter: EventEmitter,
        cooldown: Arc<BlockCooldown>,
    ) -> Result<Self, String> {
        if !rule.tcp_enabled() && !rule.udp_enabled() { return Err("no protocol enabled".to_string()); }
        let clean_bind = rule.clean_bind_address();
        #[cfg(target_os = "linux")]
        let reuseport_workers = thread::available_parallelism()
            .map_or(1, |n| n.get())
            .clamp(1, 4);

        let tcp_parts = if rule.tcp_enabled() {
            let listeners = {
                #[cfg(target_os = "linux")]
                {
                    if rule.is_justforward_sockmap() && rule.listen_port > 0 && reuseport_workers > 1 {
                        match bind_tcp_reuseport_listeners(&clean_bind, rule.listen_port, reuseport_workers) {
                            Ok(lns) => lns,
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                                ) =>
                            {
                                return Err(format!("tcp listen {}: {}", rule.listen_port, e));
                            }
                            Err(_) => {
                                let ln = bind_tcp_listener(&clean_bind, rule.listen_port)?;
                                ln.set_nonblocking(true)
                                    .map_err(|e| format!("tcp nonblocking {}: {}", rule.listen_port, e))?;
                                vec![ln]
                            }
                        }
                    } else {
                        let ln = bind_tcp_listener(&clean_bind, rule.listen_port)?;
                        ln.set_nonblocking(true)
                            .map_err(|e| format!("tcp nonblocking {}: {}", rule.listen_port, e))?;
                        vec![ln]
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let ln = bind_tcp_listener(&clean_bind, rule.listen_port)?;
                    ln.set_nonblocking(true)
                        .map_err(|e| format!("tcp nonblocking {}: {}", rule.listen_port, e))?;
                    vec![ln]
                }
            };
            Some((listeners, Arc::new(WakePipe::new().map_err(|e| e.to_string())?)))
        } else { None };

        let udp_parts = if rule.udp_enabled() {
            let socks = {
                #[cfg(target_os = "linux")]
                {
                    if rule.listen_port > 0 && reuseport_workers > 1 {
                        match bind_udp_reuseport_sockets(&clean_bind, rule.listen_port, reuseport_workers) {
                            Ok(s) => s,
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                                ) =>
                            {
                                return Err(format!("udp listen {}: {}", rule.listen_port, e));
                            }
                            Err(_) => {
                                let sock = bind_udp_socket(&clean_bind, rule.listen_port)?;
                                set_udp_socket_buffers(sock.as_raw_fd());
                                sock.set_nonblocking(true)
                                    .map_err(|e| format!("udp nonblocking {}: {}", rule.listen_port, e))?;
                                vec![sock]
                            }
                        }
                    } else {
                        let sock = bind_udp_socket(&clean_bind, rule.listen_port)?;
                        set_udp_socket_buffers(sock.as_raw_fd());
                        sock.set_nonblocking(true)
                            .map_err(|e| format!("udp nonblocking {}: {}", rule.listen_port, e))?;
                        vec![sock]
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let sock = bind_udp_socket(&clean_bind, rule.listen_port)?;
                    set_udp_socket_buffers(sock.as_raw_fd());
                    sock.set_nonblocking(true)
                        .map_err(|e| format!("udp nonblocking {}: {}", rule.listen_port, e))?;
                    vec![sock]
                }
            };
            Some((socks, Arc::new(WakePipe::new().map_err(|e| e.to_string())?)))
        } else { None };

        let signature = rule.routing_signature();
        let targets = FailoverTargets::from_rule(&rule);
        let rates = GuardRateHandle::new(registry);
        let per_ip = rule.rate_limit_scope.trim().eq_ignore_ascii_case("per-ip");
        let rate_scope = if per_ip { format!("guard:{}:{}", rule.rule_id, rule.listen_port) } else { rule.normalized_rate_scope() };
        rates.update(rate_scope, rule.limit_in, rule.limit_out);
        let ip_limit_enabled = rule.limit_in > 0 && per_ip;
        let ip_limiter = RwLock::new(
            ip_limit_enabled
                .then(|| Arc::new(ShardedIpRateLimiter::new(rule.limit_in as u64, rate_burst(rule.limit_in) as u64))),
        );
        let rt: GuardRuntime = Arc::new(GuardRuntimeInner {
            rule,
            targets,
            stop: AtomicBool::new(false),
            rates,
            has_ip_limit: AtomicBool::new(ip_limit_enabled),
            ip_limiter,
            workers,
            conn_limiter,
            active_conns: ActiveTcpConns::new(),
            half_close_timeout,
            initial_write_timeout,
            traffic_in: AlignedCounter::new(),
            traffic_out: AlignedCounter::new(),
            traffic_conns: AlignedCounter::new(),
            emitter,
            cooldown,
        });
        let (mut tcp_wake, mut udp_wake) = (None, None);
        let (mut tcp_handles, mut udp_handles) = (Vec::new(), Vec::new());
        let (tcp_ready, udp_ready) = (tcp_parts.is_some(), udp_parts.is_some());

        if let Some((listeners, wake)) = tcp_parts {
            tcp_wake = Some(wake.clone());
            let worker_n = listeners.len().max(1);
            let total_epoll_cap = crate::epoll_proxy::epoll_max_conns_for_tcp_limit(rt.max_tcp_conns());
            for (idx, ln) in listeners.into_iter().enumerate() {
                let rt_c = rt.clone();
                let wake_c = wake.clone();
                let worker_cap = (total_epoll_cap / worker_n) + usize::from(idx < (total_epoll_cap % worker_n));
                match thread::Builder::new().spawn(move || {
                    if rt_c.rule.is_justforward_sockmap() {
                        crate::epoll_proxy::serve_tcp_epoll_sockmap(ln, wake_c, rt_c, worker_cap);
                    } else {
                        serve_tcp(ln, wake_c, rt_c);
                    }
                }) {
                    Ok(h) => tcp_handles.push(h),
                    Err(e) => {
                        rt.stop.store(true, Ordering::Release);
                        wake.wake();
                        rt.rates.close();
                        rt.active_conns.shutdown_all();
                        for h in tcp_handles.drain(..) { let _ = h.join(); }
                        return Err(format!("spawn tcp: {}", e));
                    }
                }
            }
        }
        if let Some((socks, wake)) = udp_parts {
            udp_wake = Some(wake.clone());
            let worker_n = socks.len().max(1);
            let worker_max_sessions = (UDP_MAX_SESSIONS / worker_n).max(256);
            for sock in socks {
                let rt_c = rt.clone();
                let wake_c = wake.clone();
                match thread::Builder::new().spawn(move || serve_udp(sock, wake_c, rt_c, worker_max_sessions)) {
                    Ok(h) => udp_handles.push(h),
                    Err(e) => {
                        rt.stop.store(true, Ordering::Release);
                        if let Some(ref w) = tcp_wake { w.wake(); }
                        wake.wake();
                        rt.rates.close();
                        rt.active_conns.shutdown_all();
                        for h in tcp_handles.drain(..).chain(udp_handles.drain(..)) {
                            let _ = h.join();
                        }
                        return Err(format!("spawn udp: {}", e));
                    }
                }
            }
        }
        Ok(Self { rt, signature, tcp_ready, udp_ready, tcp_wake, udp_wake, tcp_handles, udp_handles, epoch: next_epoch() })
    }

    fn update_rates(&mut self, rule: &GuardRuleSpec) {
        let per_ip = rule.rate_limit_scope.trim().eq_ignore_ascii_case("per-ip");
        let rate_scope = if per_ip { format!("guard:{}:{}", rule.rule_id, rule.listen_port) } else { rule.normalized_rate_scope() };
        self.rt.rates.update(rate_scope, rule.limit_in, rule.limit_out);
        let ip_limit_enabled = rule.limit_in > 0 && per_ip;
        if !ip_limit_enabled {
            if !self.rt.has_ip_limit.load(Ordering::Acquire) {
                return;
            }
            let mut guard = write_unpoison(&self.rt.ip_limiter);
            *guard = None;
            drop(guard);
            self.rt.has_ip_limit.store(false, Ordering::Release);
            return;
        }
        let target_rate = rule.limit_in as u64;
        if self.rt.has_ip_limit.load(Ordering::Acquire)
            && read_unpoison(&self.rt.ip_limiter)
                .as_ref()
                .is_some_and(|lim| lim.rate() == target_rate)
        {
            return;
        }
        let mut guard = write_unpoison(&self.rt.ip_limiter);
        let same = guard.as_ref().is_some_and(|lim| lim.rate() == target_rate);
        if !same {
            *guard = Some(Arc::new(ShardedIpRateLimiter::new(target_rate, rate_burst(rule.limit_in) as u64)));
        }
        drop(guard);
        self.rt.has_ip_limit.store(true, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn active_conns_capacity(&self) -> usize {
        self.rt.active_conns.capacity()
    }

    #[cfg(test)]
    pub(crate) fn active_target_index(&self) -> usize { self.rt.targets.active_index() }

    fn stats(&self) -> GuardTrafficStat {
        let running = !self.rt.stop.load(Ordering::Acquire);
        GuardTrafficStat {
            rule_id: self.rt.rule.rule_id, listen_port: self.rt.rule.listen_port,
            protocol: self.rt.rule.normalized_protocol().to_string(),
            tcp_ready: self.tcp_ready && running, udp_ready: self.udp_ready && running,
            bytes_in: self.rt.traffic_in.0.load(Ordering::Relaxed), bytes_out: self.rt.traffic_out.0.load(Ordering::Relaxed),
            connections: self.rt.traffic_conns.0.load(Ordering::Relaxed), epoch: self.epoch.clone(),
        }
    }

    fn stop(&mut self) {
        self.rt.stop.store(true, Ordering::Release);
        for w in [&self.tcp_wake, &self.udp_wake].into_iter().flatten() { w.wake(); }
        self.rt.rates.close();
        self.rt.active_conns.shutdown_all();
        for h in self.tcp_handles.drain(..).chain(self.udp_handles.drain(..)) {
            let _ = h.join();
        }
    }
}

impl Drop for GuardServer { fn drop(&mut self) { self.stop(); } }

pub struct GuardManager {
    registry: Arc<RateLimiterRegistry>,
    workers: Arc<WorkerPool>,
    conn_limiter: Arc<ConnLimiter>,
    half_close_timeout: Duration,
    initial_write_timeout: Duration,
    emitter: EventEmitter,
    cooldown: Arc<BlockCooldown>,
    servers: HashMap<String, GuardServer>,
}

impl GuardManager {
    pub fn new(emitter: EventEmitter) -> Self {
        Self::with_limits_inner(
            emitter,
            default_max_tcp_conns(),
            HALF_CLOSE_DRAIN_TIMEOUT,
            INITIAL_BACKEND_WRITE_TIMEOUT,
        )
    }

    fn with_limits_inner(
        emitter: EventEmitter,
        max_tcp_conns: usize,
        half_close_timeout: Duration,
        initial_write_timeout: Duration,
    ) -> Self {
        let worker_idle = (max_tcp_conns / 4).clamp(WORKER_POOL_MIN_IDLE, WORKER_POOL_MAX_IDLE);
        let worker_max_threads = max_tcp_conns.saturating_mul(2).saturating_add(64);
        Self {
            registry: Arc::new(RateLimiterRegistry::new()),
            workers: WorkerPool::new(worker_idle, worker_max_threads),
            conn_limiter: ConnLimiter::new(max_tcp_conns),
            half_close_timeout,
            initial_write_timeout,
            emitter,
            cooldown: Arc::new(BlockCooldown::new()),
            servers: HashMap::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_max_tcp_conns(emitter: EventEmitter, max_tcp_conns: usize) -> Self {
        Self::with_limits_inner(
            emitter,
            max_tcp_conns,
            HALF_CLOSE_DRAIN_TIMEOUT,
            INITIAL_BACKEND_WRITE_TIMEOUT,
        )
    }

    #[cfg(test)]
    pub(crate) fn with_half_close_timeout(emitter: EventEmitter, max_tcp_conns: usize, half_close_timeout: Duration) -> Self {
        Self::with_limits_inner(
            emitter,
            max_tcp_conns,
            half_close_timeout,
            INITIAL_BACKEND_WRITE_TIMEOUT,
        )
    }

    #[cfg(test)]
    pub(crate) fn with_initial_write_timeout(
        emitter: EventEmitter,
        max_tcp_conns: usize,
        initial_write_timeout: Duration,
    ) -> Self {
        Self::with_limits_inner(
            emitter,
            max_tcp_conns,
            HALF_CLOSE_DRAIN_TIMEOUT,
            initial_write_timeout,
        )
    }

    #[cfg(test)]
    pub(crate) fn active_tcp_conns(&self) -> usize {
        self.conn_limiter.active()
    }

    #[cfg(test)]
    pub(crate) fn live_worker_threads(&self) -> usize {
        self.workers.live_threads()
    }

    pub fn apply(&mut self, rules: Vec<GuardRuleSpec>) -> (Vec<String>, Option<String>) {
        let had_servers = !self.servers.is_empty();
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
        let mut wanted_ids: Vec<String> = wanted.keys().cloned().collect();
        wanted_ids.sort();
        for id in wanted_ids {
            let Some((_sig, rule)) = wanted.remove(&id) else { continue; };
            if let Some(existing) = self.servers.get_mut(&id) { existing.update_rates(&rule); continue; }
            match GuardServer::start(
                rule,
                self.registry.clone(),
                self.workers.clone(),
                self.conn_limiter.clone(),
                self.half_close_timeout,
                self.initial_write_timeout,
                self.emitter.clone(),
                self.cooldown.clone(),
            ) {
                Ok(srv) => { self.servers.insert(id, srv); }
                Err(e) if first_err.is_none() => first_err = Some(e),
                Err(_) => {}
            }
        }
        if (self.servers.is_empty() && self.servers.capacity() > 64)
            || (self.servers.capacity() > 256 && self.servers.len().saturating_mul(4) < self.servers.capacity())
        {
            self.servers.shrink_to_fit();
        }
        if had_servers && self.servers.is_empty() {
            self.cooldown.clear();
            self.workers.notify_evict_idle();
            crate::sys::drain_splice_pipe_pool();
        }
        let mut active: Vec<String> = self.servers.keys().cloned().collect();
        active.sort();
        (active, first_err)
    }

    pub fn snapshot(&self) -> Vec<GuardTrafficStat> {
        let mut stats: Vec<GuardTrafficStat> = self.servers.values().map(GuardServer::stats).collect();
        stats.sort_by_key(|s| (s.rule_id, s.listen_port));
        stats
    }
    pub fn stop_all(&mut self) {
        for (_, mut srv) in self.servers.drain() { srv.stop(); }
        if self.servers.capacity() > 64 {
            self.servers.shrink_to_fit();
        }
        self.cooldown.clear();
        self.workers.evict_idle_and_wait(Duration::from_millis(250));
        crate::sys::drain_splice_pipe_pool();
    }

    #[cfg(test)]
    pub(crate) fn active_target_index(&self, guard_id: &str) -> Option<usize> { self.servers.get(guard_id).map(GuardServer::active_target_index) }

    #[cfg(test)]
    pub(crate) fn active_conns_capacity(&self, guard_id: &str) -> Option<usize> {
        self.servers.get(guard_id).map(GuardServer::active_conns_capacity)
    }

    #[cfg(test)]
    pub(crate) fn servers_capacity(&self) -> usize {
        self.servers.capacity()
    }
}

impl Drop for GuardManager {
    fn drop(&mut self) {
        if !self.servers.is_empty() {
            for (_, mut srv) in self.servers.drain() { srv.stop(); }
            if self.servers.capacity() > 64 {
                self.servers.shrink_to_fit();
            }
        }
        self.cooldown.clear();
        self.workers.close_and_wait(Duration::from_millis(500));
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

const ACCEPT_BACKOFF_MIN_MS: i32 = 5;
const ACCEPT_BACKOFF_MAX_MS: i32 = 1000;

#[inline]
pub(crate) fn next_accept_backoff_ms(cur_ms: i32) -> i32 {
    if cur_ms < ACCEPT_BACKOFF_MIN_MS {
        ACCEPT_BACKOFF_MIN_MS
    } else {
        cur_ms.saturating_mul(2).min(ACCEPT_BACKOFF_MAX_MS)
    }
}

fn serve_tcp(listener: TcpListener, wake: Arc<WakePipe>, rt: GuardRuntime) {
    let fd = listener.as_raw_fd();
    let mut backoff_ms: i32 = 0;
    while !rt.stop.load(Ordering::Acquire) {
        match wake.wait_readable(fd, -1) { Ok(true) => {}, Ok(false) => continue, Err(_) => break }
        loop {
            if rt.stop.load(Ordering::Acquire) { return; }
            match listener.accept() {
                Ok((stream, _)) => {
                    backoff_ms = 0;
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
                        backoff_ms = next_accept_backoff_ms(backoff_ms);
                        if rt.stop.load(Ordering::Acquire) || wake.wait_timeout(backoff_ms) { return; }
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    backoff_ms = 0;
                    break;
                }
                Err(e) if matches!(e.kind(), std::io::ErrorKind::Interrupted | std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::ConnectionReset) => {
                    if rt.stop.load(Ordering::Acquire) { return; }
                }
                Err(_) => {
                    backoff_ms = next_accept_backoff_ms(backoff_ms);
                    if rt.stop.load(Ordering::Acquire) || wake.wait_timeout(backoff_ms) { return; }
                    break;
                }
            }
        }
    }
}

struct ClearReadTimeout<'a>(&'a TcpStream);
impl Drop for ClearReadTimeout<'_> {
    fn drop(&mut self) {
        let _ = self.0.set_read_timeout(None);
    }
}

struct ClearWriteTimeout<'a>(&'a TcpStream);
impl Drop for ClearWriteTimeout<'_> {
    fn drop(&mut self) {
        let _ = self.0.set_write_timeout(None);
    }
}

pub(crate) fn write_initial_bounded(
    mut dst: &TcpStream,
    mut data: &[u8],
    timeout: Duration,
    stop: &AtomicBool,
    counter: Option<&AtomicU64>,
) -> std::io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let _clear = ClearWriteTimeout(dst);
    let deadline = Instant::now() + timeout;
    while !data.is_empty() {
        if stop.load(Ordering::Acquire) {
            return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "guard stopped"));
        }
        let Some(rem) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "initial backend write timed out"));
        };
        let _ = dst.set_write_timeout(Some(rem.min(INITIAL_IO_STOP_SLICE)));
        match dst.write(data) {
            Ok(0) => return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "write zero")),
            Ok(w) => {
                if let Some(c) = counter {
                    c.fetch_add(w as u64, Ordering::Relaxed);
                }
                data = &data[w..];
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                if stop.load(Ordering::Acquire) {
                    return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "guard stopped"));
                }
                if deadline.checked_duration_since(Instant::now()).is_none_or(|d| d.is_zero()) {
                    return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "initial backend write timed out"));
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn read_initial_proxy_bytes(mut client: &TcpStream, head: &mut [u8], deadline: Instant, stop: &AtomicBool) -> Option<usize> {
    let _clear = ClearReadTimeout(client);
    loop {
        if stop.load(Ordering::Acquire) {
            return None;
        }
        let rem = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())?;
        let _ = client.set_read_timeout(Some(rem.min(INITIAL_IO_STOP_SLICE)));
        match client.read(head) {
            Ok(n) if n > 0 => return Some(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                if stop.load(Ordering::Acquire)
                    || deadline.checked_duration_since(Instant::now()).is_none_or(|d| d.is_zero())
                {
                    return None;
                }
            }
            _ => return None,
        }
    }
}

#[inline(never)]
pub(crate) fn receive_proxy_protocol(
    client: &TcpStream,
    timeout: Duration,
    stop: &AtomicBool,
) -> Option<(ProxyProtocolInfo, Vec<u8>, bool)> {
    // Share a single deadline across initial read + PROXY framing parse (1:1 parity with Go proxyDeadline)
    // and keep the 4 KiB read buffer on this non-inlined stack frame (0 heap allocs on complete headers).
    let deadline = Instant::now() + timeout;
    let mut head = [0u8; 4096];
    let n = read_initial_proxy_bytes(client, &mut head, deadline, stop)?;
    consume_proxy_protocol_from_stream_deadline(client, &head[..n], deadline, stop).ok()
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
    rt.traffic_conns.0.fetch_add(1, Ordering::Relaxed);
    let mut proxy_info = ProxyProtocolInfo::from_stream(&client);
    let mut first = Vec::new();
    if rt.rule.proxy_protocol_receive {
        let Some((parsed, rem, consumed)) =
            receive_proxy_protocol(&client, INITIAL_PROXY_RECEIVE_TIMEOUT, &rt.stop)
        else {
            return;
        };
        if consumed && parsed.source_ip.is_some() {
            proxy_info = parsed;
        }
        first = rem;
    }
    let inspection = rt.rule.policy.enabled().then(|| ProtocolInspection::new(rt.rule.policy));
    if !first.is_empty() {
        if let Some(proto) = inspection.as_ref().and_then(|insp| insp.inspect_client(&first)) {
            rt.emit_blocked(proto);
            return;
        }
    }
    if rt.stop.load(Ordering::Acquire) { return; }
    let dial_client_ip = proxy_info.source_ip.or_else(|| client.peer_addr().ok().map(|a| a.ip()));
    let Ok(target) = rt.targets.dial_tcp(Duration::from_secs(5), dial_client_ip, &rt.workers, &rt.stop) else { return; };
    let _ = target.set_nodelay(true);
    set_tcp_keepalive(&target);
    let target = Arc::new(target);
    let Some(_target_track) = rt.active_conns.register(&target) else { return; };
    if rt.stop.load(Ordering::Acquire) { return; }
    if rt.rule.proxy_protocol_send {
        let hdr = encode_proxy_protocol_stack(rt.rule.normalized_proxy_version(), &proxy_info, client.peer_addr().ok(), target.local_addr().ok(), target.peer_addr().ok());
        if !hdr.is_empty() && write_initial_bounded(&target, hdr.as_slice(), rt.initial_write_timeout, &rt.stop, None).is_err() {
            return;
        }
    }
    let shared = Arc::new(TcpConnShared {
        rt,
        inspection,
        conn_stop: AtomicBool::new(false),
        half_closed_at: OnceLock::new(),
        done: DoneSignal::new_inline(),
    });
    if !first.is_empty()
        && (shared.rt.stop.load(Ordering::Acquire)
            || !shared.rt.rates.wait(RateDirection::In, first.len(), &shared.conn_stop)
            || write_initial_bounded(
                &target,
                &first,
                shared.rt.initial_write_timeout,
                &shared.rt.stop,
                Some(&shared.rt.traffic_in.0),
            )
            .is_err())
    {
        return;
    }
    let rcv_slice = shared.rt.half_close_timeout.min(TCP_READ_POLL_SLICE).max(Duration::from_millis(1));
    let _ = client.set_read_timeout(Some(rcv_slice));
    let _ = target.set_read_timeout(Some(rcv_slice));
    let _ = client.set_write_timeout(Some(rcv_slice));
    let _ = target.set_write_timeout(Some(rcv_slice));
    let client_in = Arc::clone(&client);
    let target_in = Arc::clone(&target);
    let finish_guard = DoneFinishGuard(Arc::clone(&shared));
    if shared.rt.workers.execute(move || {
        let finish_guard = finish_guard;
        run_tcp_direction(&client_in, &target_in, RateDirection::In, &finish_guard.0);
    }).is_err() {
        return;
    }
    run_tcp_direction(&target, &client, RateDirection::Out, &shared);
    shared.done.wait();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CopyExit { Eof, Abort }

struct TcpConnShared {
    rt: GuardRuntime,
    inspection: Option<ProtocolInspection>,
    conn_stop: AtomicBool,
    half_closed_at: OnceLock<Instant>,
    done: DoneSignal,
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

impl TcpConnShared {
    fn mark_half_closed(&self) {
        let _ = self.half_closed_at.set(Instant::now());
    }

    fn idle_poll_ms(&self) -> Option<i32> {
        idle_poll_slice_ms(self.rt.half_close_timeout, self.half_closed_at.get().map(Instant::elapsed))
    }
}

fn run_tcp_direction(src: &TcpStream, dst: &TcpStream, dir: RateDirection, ctx: &TcpConnShared) {
    let traffic = match dir { RateDirection::In => &ctx.rt.traffic_in.0, RateDirection::Out => &ctx.rt.traffic_out.0 };
    match copy_tcp_direction(src, dst, dir, traffic, ctx) {
        CopyExit::Eof => {
            if dir == RateDirection::In {
                if let Some(insp) = ctx.inspection.as_ref() {
                    insp.on_client_eof();
                }
            }
            let _ = dst.shutdown(Shutdown::Write);
            // Bound how long the opposite direction can stay blocked waiting on a silent half-closed peer.
            ctx.mark_half_closed();
        }
        CopyExit::Abort => { ctx.conn_stop.store(true, Ordering::Release); let _ = src.shutdown(Shutdown::Both); let _ = dst.shutdown(Shutdown::Both); }
    }
}

fn copy_tcp_direction(mut src: &TcpStream, dst: &TcpStream, dir: RateDirection, traffic: &AtomicU64, ctx: &TcpConnShared) -> CopyExit {
    let mut buf: Option<PooledCopyBuf> = None;
    let stopped = || ctx.conn_stop.load(Ordering::Acquire) || ctx.rt.stop.load(Ordering::Acquire);
    let eof_or_abort = || if stopped() { CopyExit::Abort } else { CopyExit::Eof };
    loop {
        if stopped() { return CopyExit::Abort; }
        let fast = match ctx.inspection.as_ref() {
            None => true,
            Some(insp) => match dir {
                RateDirection::In => insp.can_promote_client_fastpath(),
                RateDirection::Out => insp.can_promote_server_fastpath(),
            },
        };
        if fast {
            buf = None;
            match copy_fastpath_paced(
                src,
                dst,
                traffic,
                &ctx.conn_stop,
                || ctx.rt.stop.load(Ordering::Acquire),
                || ctx.idle_poll_ms(),
                || ctx.rt.rates.has_limit(dir),
                |n| ctx.rt.rates.wait(dir, n, &ctx.conn_stop),
            ) {
                Ok(true) => return eof_or_abort(),
                Ok(false) => continue,
                Err(_) => return CopyExit::Abort,
            }
        }
        let slice = buf.get_or_insert_with(PooledCopyBuf::acquire).as_mut_slice();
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
        let blocked = ctx.inspection.as_ref().and_then(|insp| match dir {
            RateDirection::In => insp.inspect_client(&slice[..n]),
            RateDirection::Out => insp.inspect_server(&slice[..n]),
        });
        if let Some(proto) = blocked { ctx.rt.emit_blocked(proto); return CopyExit::Abort; }
        if stopped()
            || !ctx.rt.rates.wait(dir, n, &ctx.conn_stop)
            || write_all_counted_paced(dst, &slice[..n], traffic, stopped, || ctx.idle_poll_ms()).is_err()
        {
            return CopyExit::Abort;
        }
    }
}

const UDP_LRU_NONE: u32 = u32::MAX;

struct UdpSlot<S = UdpSocket> {
    client_addr: SocketAddr,
    upstream: S,
    upstream_fd: RawFd,
    target_idx: usize,
    generation: u32,
    last_active: Instant,
    transient_errs: u8,
    lru_prev: u32,
    lru_next: u32,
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

pub(crate) struct UdpSessionTable<S = UdpSocket> {
    slots: Vec<Option<UdpSlot<S>>>,
    free_slots: Vec<usize>,
    by_client: HashMap<SocketAddr, usize>,
    active_count: usize,
    next_gen: u32,
    lru_head: u32,
    lru_tail: u32,
}

impl<S> UdpSessionTable<S> {
    pub(crate) fn new() -> Self {
        Self {
            slots: Vec::new(),
            free_slots: Vec::new(),
            by_client: HashMap::new(),
            active_count: 0,
            next_gen: 1,
            lru_head: UDP_LRU_NONE,
            lru_tail: UDP_LRU_NONE,
        }
    }

    #[cfg(test)]
    pub(crate) fn active_count(&self) -> usize {
        self.active_count
    }

    #[cfg(test)]
    pub(crate) fn slots_len(&self) -> usize {
        self.slots.len()
    }

    #[cfg(test)]
    pub(crate) fn by_client_capacity(&self) -> usize {
        self.by_client.capacity()
    }

    #[cfg(test)]
    pub(crate) fn lookup(&self, client_addr: &SocketAddr) -> Option<usize> {
        self.by_client.get(client_addr).copied()
    }

    #[cfg(test)]
    pub(crate) fn slot_client_addr(&self, slot_idx: usize) -> Option<SocketAddr> {
        self.slots.get(slot_idx).and_then(Option::as_ref).map(|s| s.client_addr)
    }

    fn alloc_gen(&mut self) -> u32 {
        let g = self.next_gen;
        // Keep generation in 1..u32::MAX so (gen as u64) << 32 | (idx as u64) never collides
        // with TOKEN_WAKE (u64::MAX) or TOKEN_LISTENER (u64::MAX - 1).
        self.next_gen = if g >= u32::MAX - 1 { 1 } else { g + 1 };
        g
    }

    fn lru_push_tail(&mut self, idx: usize) {
        let idx_u32 = idx as u32;
        let old_tail = self.lru_tail;
        if let Some(slot) = self.slots.get_mut(idx).and_then(Option::as_mut) {
            slot.lru_prev = old_tail;
            slot.lru_next = UDP_LRU_NONE;
        }
        if old_tail != UDP_LRU_NONE {
            if let Some(tail_slot) = self.slots.get_mut(old_tail as usize).and_then(Option::as_mut) {
                tail_slot.lru_next = idx_u32;
            }
        } else {
            self.lru_head = idx_u32;
        }
        self.lru_tail = idx_u32;
    }

    fn lru_unlink(&mut self, prev: u32, next: u32) {
        if prev != UDP_LRU_NONE {
            if let Some(p) = self.slots.get_mut(prev as usize).and_then(Option::as_mut) {
                p.lru_next = next;
            }
        } else {
            self.lru_head = next;
        }
        if next != UDP_LRU_NONE {
            if let Some(n) = self.slots.get_mut(next as usize).and_then(Option::as_mut) {
                n.lru_prev = prev;
            }
        } else {
            self.lru_tail = prev;
        }
    }

    pub(crate) fn touch(&mut self, slot_idx: usize, now: Instant) {
        let idx_u32 = slot_idx as u32;
        let (prev, next) = {
            let Some(slot) = self.slots.get_mut(slot_idx).and_then(Option::as_mut) else {
                return;
            };
            slot.last_active = now;
            if self.lru_tail == idx_u32 {
                return;
            }
            (slot.lru_prev, slot.lru_next)
        };
        self.lru_unlink(prev, next);
        self.lru_push_tail(slot_idx);
    }

    pub(crate) fn evict(&mut self, slot_idx: usize, mut on_del: impl FnMut(RawFd)) -> bool {
        let Some(entry) = self.slots.get_mut(slot_idx).and_then(Option::take) else {
            return false;
        };
        self.lru_unlink(entry.lru_prev, entry.lru_next);
        if self.by_client.get(&entry.client_addr).copied() == Some(slot_idx) {
            self.by_client.remove(&entry.client_addr);
        }
        self.free_slots.push(slot_idx);
        self.active_count = self.active_count.saturating_sub(1);
        on_del(entry.upstream_fd);
        drop(entry);
        self.compact_if_needed();
        true
    }

    #[inline]
    pub(crate) fn oldest_slot(&self) -> Option<usize> {
        (self.lru_head != UDP_LRU_NONE).then_some(self.lru_head as usize)
    }

    pub(crate) fn compact_if_needed(&mut self) {
        if self.active_count == 0 {
            self.slots.clear();
            self.free_slots.clear();
            self.lru_head = UDP_LRU_NONE;
            self.lru_tail = UDP_LRU_NONE;
            if self.slots.capacity() > 64 {
                self.slots.shrink_to_fit();
            }
            if self.free_slots.capacity() > 64 {
                self.free_slots.shrink_to_fit();
            }
            if self.by_client.capacity() > 64 {
                self.by_client.shrink_to_fit();
            }
            return;
        }
        if self.by_client.capacity() > 256 && self.by_client.len().saturating_mul(4) < self.by_client.capacity() {
            self.by_client.shrink_to_fit();
        }
        if self.slots.len() > 64
            && matches!(self.slots.last(), Some(None))
            && self.active_count.saturating_mul(4) < self.slots.len()
        {
            while matches!(self.slots.last(), Some(None)) {
                self.slots.pop();
            }
            let new_len = self.slots.len();
            self.free_slots.retain(|&idx| idx < new_len);
            if self.slots.capacity() > 256 && self.slots.len().saturating_mul(4) < self.slots.capacity() {
                self.slots.shrink_to_fit();
            }
            if self.free_slots.capacity() > 256 && self.free_slots.len().saturating_mul(4) < self.free_slots.capacity() {
                self.free_slots.shrink_to_fit();
            }
        }
    }

    pub(crate) fn insert_with_fd_and_target(
        &mut self,
        client_addr: SocketAddr,
        upstream: S,
        upstream_fd: RawFd,
        target_idx: usize,
        now: Instant,
        on_del: impl FnMut(RawFd),
    ) -> (usize, u32, RawFd) {
        if let Some(&existing_idx) = self.by_client.get(&client_addr) {
            self.evict(existing_idx, on_del);
        }
        let generation = self.alloc_gen();
        let entry = UdpSlot {
            client_addr,
            upstream,
            upstream_fd,
            target_idx,
            generation,
            last_active: now,
            transient_errs: 0,
            lru_prev: UDP_LRU_NONE,
            lru_next: UDP_LRU_NONE,
        };
        let slot_idx = if let Some(idx) = self.free_slots.pop() {
            self.slots[idx] = Some(entry);
            idx
        } else {
            let idx = self.slots.len();
            self.slots.push(Some(entry));
            idx
        };
        self.lru_push_tail(slot_idx);
        self.by_client.insert(client_addr, slot_idx);
        self.active_count += 1;
        (slot_idx, generation, upstream_fd)
    }

    #[cfg(test)]
    pub(crate) fn insert_with_fd(
        &mut self,
        client_addr: SocketAddr,
        upstream: S,
        upstream_fd: RawFd,
        now: Instant,
    ) -> (usize, u32, RawFd) {
        self.insert_with_fd_and_target(client_addr, upstream, upstream_fd, 0, now, |_| {})
    }
}

impl UdpSessionTable<UdpSocket> {
    pub(crate) fn insert_for_target(
        &mut self,
        client_addr: SocketAddr,
        upstream: UdpSocket,
        target_idx: usize,
        now: Instant,
        on_del: impl FnMut(RawFd),
    ) -> (usize, u32, RawFd) {
        let upstream_fd = upstream.as_raw_fd();
        self.insert_with_fd_and_target(client_addr, upstream, upstream_fd, target_idx, now, on_del)
    }

    #[cfg(test)]
    pub(crate) fn insert(&mut self, client_addr: SocketAddr, upstream: UdpSocket, now: Instant) -> (usize, u32, RawFd) {
        self.insert_for_target(client_addr, upstream, 0, now, |_| {})
    }
}

fn connect_udp_addr(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let norm = SocketAddr::new(normalize_target_ip(addr.ip()), addr.port());
    UdpSocket::bind(if norm.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }).and_then(|u| {
        set_udp_socket_buffers(u.as_raw_fd());
        u.connect(norm).map(|()| u)
    })
}

enum UdpSend { Ok, ConnRefused, Stopped, Failed }

struct UdpClientDrain {
    keep_going: bool,
    progressed: bool,
    fd_exhausted: bool,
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
            Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionRefused) => return UdpSend::ConnRefused,
            Err(_) => return UdpSend::Failed,
        }
    }
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
fn drain_udp_client_packets(
    sock: &UdpSocket,
    rt: &GuardRuntime,
    wake: &WakePipe,
    table: &mut UdpSessionTable,
    buf: &mut [u8],
    max_sessions: usize,
    mut on_add: impl FnMut(usize, u32, RawFd) -> bool,
    mut on_del: impl FnMut(RawFd),
) -> UdpClientDrain {
    let mut now = Instant::now();
    let mut progressed = false;
    let mut fd_exhausted = false;
    for _ in 0..64 {
        if rt.stop.load(Ordering::Acquire) || wake.is_woken() {
            return UdpClientDrain { keep_going: false, progressed, fd_exhausted };
        }
        let (n, client_addr) = match sock.recv_from(buf) {
            Ok(v) if v.0 > 0 => { progressed = true; v }
            Ok(_) => { progressed = true; continue; }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                if rt.stop.load(Ordering::Acquire) || wake.wait_timeout(25) {
                    return UdpClientDrain { keep_going: false, progressed, fd_exhausted };
                }
                break;
            }
        };
        if !rt.allow_ip(client_addr.ip(), n as u64) { continue; }
        let limited = rt.rates.has_limit(RateDirection::In);
        if !rt.rates.wait(RateDirection::In, n, &rt.stop) {
            return UdpClientDrain { keep_going: false, progressed, fd_exhausted };
        }
        if limited {
            now = Instant::now();
        }
        let slot_idx = if let Some(&idx) = table.by_client.get(&client_addr) {
            table.touch(idx, now);
            idx
        } else {
            let (up, target_idx) = match rt.targets.connect_udp(Some(client_addr.ip()), &rt.workers, &rt.stop) {
                Ok(v) => v,
                Err(e) if matches!(e.raw_os_error(), Some(23 | 24)) => {
                    if let Some(oldest_idx) = table.oldest_slot() {
                        table.evict(oldest_idx, &mut on_del);
                    }
                    match rt.targets.connect_udp(Some(client_addr.ip()), &rt.workers, &rt.stop) {
                        Ok(v) => v,
                        Err(e2) if matches!(e2.raw_os_error(), Some(23 | 24)) => {
                            fd_exhausted = true;
                            break;
                        }
                        Err(_) => continue,
                    }
                }
                Err(_) => continue,
            };
            if up.set_nonblocking(true).is_err() { continue; }
            if table.active_count >= max_sessions {
                if let Some(oldest_idx) = table.oldest_slot() {
                    table.evict(oldest_idx, &mut on_del);
                }
            }
            let (idx, gen, up_fd) = table.insert_for_target(client_addr, up, target_idx, now, &mut on_del);
            if !on_add(idx, gen, up_fd) {
                table.evict(idx, |_| {});
                continue;
            }
            rt.traffic_conns.0.fetch_add(1, Ordering::Relaxed);
            idx
        };
        let (send_res, target_idx) = if let Some(Some(slot)) = table.slots.get(slot_idx) {
            (
                send_udp_retry(|| slot.upstream.send(&buf[..n]), &rt.traffic_in.0, || rt.stop.load(Ordering::Acquire)),
                Some(slot.target_idx),
            )
        } else {
            (UdpSend::Ok, None)
        };
        match send_res {
            UdpSend::Ok => {}
            UdpSend::ConnRefused => {
                let should_evict = if let Some(Some(slot)) = table.slots.get_mut(slot_idx) {
                    slot.transient_errs = slot.transient_errs.saturating_add(1);
                    slot.transient_errs > 5
                } else {
                    false
                };
                if should_evict {
                    if let Some(tidx) = target_idx {
                        rt.targets.mark_failed(tidx);
                    }
                    table.evict(slot_idx, &mut on_del);
                }
            }
            UdpSend::Stopped => return UdpClientDrain { keep_going: false, progressed, fd_exhausted },
            UdpSend::Failed => {
                if let Some(tidx) = target_idx {
                    rt.targets.mark_failed(tidx);
                }
                table.evict(slot_idx, &mut on_del);
            }
        }
    }
    UdpClientDrain { keep_going: true, progressed, fd_exhausted }
}

#[cfg(not(target_os = "linux"))]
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
    let mut should_evict = false;
    let mut upstream_failed_target: Option<usize> = None;
    let mut progressed = false;
    let mut got_reply = false;
    for _ in 0..64 {
        if is_stopped() { return; }
        let Some(Some(slot)) = table.slots.get_mut(ev.slot_idx) else { return; };
        if slot.generation != ev.expected_gen { return; }
        let client_addr = slot.client_addr;
        let target_idx = slot.target_idx;
        match slot.upstream.recv(buf) {
            Ok(n) if n > 0 => {
                progressed = true;
                got_reply = true;
                slot.transient_errs = 0;
                rt.targets.mark_healthy(target_idx);
                if !rt.rates.wait(RateDirection::Out, n, &rt.stop) { return; }
                if !matches!(
                    send_udp_retry(|| sock.send_to(&buf[..n], client_addr), &rt.traffic_out.0, is_stopped),
                    UdpSend::Ok | UdpSend::ConnRefused
                ) {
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
                if slot.transient_errs > 5 {
                    should_evict = true;
                    upstream_failed_target = Some(target_idx);
                }
                break;
            }
            Err(_) => {
                should_evict = true;
                upstream_failed_target = Some(target_idx);
                break;
            }
        }
    }
    let stale_err = ev.had_hup || (ev.had_err && !progressed);
    if (should_evict || stale_err)
        && table.slots.get(ev.slot_idx).and_then(Option::as_ref).is_some_and(|s| s.generation == ev.expected_gen)
    {
        if let Some(tidx) = upstream_failed_target {
            rt.targets.mark_failed(tidx);
        }
        table.evict(ev.slot_idx, on_del);
    } else if got_reply
        && table.slots.get(ev.slot_idx).and_then(Option::as_ref).is_some_and(|s| s.generation == ev.expected_gen)
    {
        table.touch(ev.slot_idx, Instant::now());
    }
}

#[cfg(target_os = "linux")]
fn send_udp_batch_retry(
    payloads: &[&[u8]],
    mut send_batch: impl FnMut(&[&[u8]]) -> std::io::Result<(usize, usize)>,
    counter: &AtomicU64,
    stopped: impl Fn() -> bool,
) -> UdpSend {
    let mut sent = 0usize;
    let mut wb_retries = 0u8;
    while sent < payloads.len() {
        match send_batch(&payloads[sent..]) {
            Ok((n, bytes)) => {
                if bytes > 0 {
                    counter.fetch_add(bytes as u64, Ordering::Relaxed);
                }
                if n == 0 {
                    break;
                }
                sent += n;
                wb_retries = 0;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                if stopped() {
                    return UdpSend::Stopped;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if stopped() {
                    return UdpSend::Stopped;
                }
                wb_retries += 1;
                if wb_retries > 4 {
                    return UdpSend::Ok;
                }
                thread::yield_now();
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionRefused) => {
                return UdpSend::ConnRefused;
            }
            Err(_) => return UdpSend::Failed,
        }
    }
    UdpSend::Ok
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn drain_udp_client_packets_linux(
    sock: &UdpSocket,
    rt: &GuardRuntime,
    wake: &WakePipe,
    table: &mut UdpSessionTable,
    rx_batch: &mut crate::sys::platform::UdpRecvBatch,
    tx_batch: &mut crate::sys::platform::UdpSendBatch,
    max_sessions: usize,
    mut on_add: impl FnMut(usize, u32, RawFd) -> bool,
    mut on_del: impl FnMut(RawFd),
) -> UdpClientDrain {
    use crate::sys::platform::UDP_MMSG_BATCH;
    let sock_fd = sock.as_raw_fd();
    let mut now = Instant::now();
    let mut progressed = false;
    let mut fd_exhausted = false;

    for _ in 0..4 {
        if rt.stop.load(Ordering::Acquire) || wake.is_woken() {
            return UdpClientDrain { keep_going: false, progressed, fd_exhausted };
        }
        let count = match rx_batch.recv_from_batch(sock_fd) {
            Ok(0) => break,
            Ok(n) => {
                progressed = true;
                n
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                if rt.stop.load(Ordering::Acquire) || wake.wait_timeout(25) {
                    return UdpClientDrain { keep_going: false, progressed, fd_exhausted };
                }
                break;
            }
        };

        let mut routed = [(0usize, 0u32, 0usize); UDP_MMSG_BATCH];
        let mut routed_len = 0usize;

        for pkt_idx in 0..count {
            if rt.stop.load(Ordering::Acquire) || wake.is_woken() {
                return UdpClientDrain { keep_going: false, progressed, fd_exhausted };
            }
            let data = rx_batch.packet_data(pkt_idx);
            if data.is_empty() {
                continue;
            }
            let Some(client_addr) = rx_batch.packet_addr(pkt_idx) else {
                continue;
            };
            if !rt.allow_ip(client_addr.ip(), data.len() as u64) {
                continue;
            }
            let limited = rt.rates.has_limit(RateDirection::In);
            if !rt.rates.wait(RateDirection::In, data.len(), &rt.stop) {
                return UdpClientDrain { keep_going: false, progressed, fd_exhausted };
            }
            if limited {
                now = Instant::now();
            }
            let (slot_idx, slot_gen) = if let Some(&idx) = table.by_client.get(&client_addr) {
                table.touch(idx, now);
                let Some(gen) = table.slots.get(idx).and_then(Option::as_ref).map(|s| s.generation) else {
                    continue;
                };
                (idx, gen)
            } else {
                let (up, target_idx) = match rt.targets.connect_udp(Some(client_addr.ip()), &rt.workers, &rt.stop) {
                    Ok(v) => v,
                    Err(e) if matches!(e.raw_os_error(), Some(23 | 24)) => {
                        if let Some(oldest_idx) = table.oldest_slot() {
                            table.evict(oldest_idx, &mut on_del);
                        }
                        match rt.targets.connect_udp(Some(client_addr.ip()), &rt.workers, &rt.stop) {
                            Ok(v) => v,
                            Err(e2) if matches!(e2.raw_os_error(), Some(23 | 24)) => {
                                fd_exhausted = true;
                                break;
                            }
                            Err(_) => continue,
                        }
                    }
                    Err(_) => continue,
                };
                if up.set_nonblocking(true).is_err() {
                    continue;
                }
                if table.active_count >= max_sessions {
                    if let Some(oldest_idx) = table.oldest_slot() {
                        table.evict(oldest_idx, &mut on_del);
                    }
                }
                let (idx, gen, up_fd) = table.insert_for_target(client_addr, up, target_idx, now, &mut on_del);
                if !on_add(idx, gen, up_fd) {
                    table.evict(idx, |_| {});
                    continue;
                }
                rt.traffic_conns.0.fetch_add(1, Ordering::Relaxed);
                (idx, gen)
            };
            routed[routed_len] = (slot_idx, slot_gen, pkt_idx);
            routed_len += 1;
        }

        let mut done = [false; UDP_MMSG_BATCH];
        for r_i in 0..routed_len {
            if done[r_i] {
                continue;
            }
            let (slot_idx, slot_gen, first_pkt) = routed[r_i];
            done[r_i] = true;
            let (send_res, target_idx) = if let Some(Some(slot)) = table.slots.get(slot_idx) {
                if slot.generation != slot_gen {
                    continue;
                }
                let mut pkt_slices: [&[u8]; UDP_MMSG_BATCH] = [&[]; UDP_MMSG_BATCH];
                pkt_slices[0] = rx_batch.packet_data(first_pkt);
                let mut m = 1usize;
                for r_j in (r_i + 1)..routed_len {
                    if !done[r_j] && routed[r_j].0 == slot_idx && routed[r_j].1 == slot_gen {
                        done[r_j] = true;
                        pkt_slices[m] = rx_batch.packet_data(routed[r_j].2);
                        m += 1;
                    }
                }
                let up_fd = slot.upstream_fd;
                let tidx = slot.target_idx;
                let res = if m == 1 {
                    send_udp_retry(
                        || slot.upstream.send(pkt_slices[0]),
                        &rt.traffic_in.0,
                        || rt.stop.load(Ordering::Acquire),
                    )
                } else {
                    send_udp_batch_retry(
                        &pkt_slices[..m],
                        |batch| tx_batch.send_connected_batch(up_fd, batch),
                        &rt.traffic_in.0,
                        || rt.stop.load(Ordering::Acquire),
                    )
                };
                (res, Some(tidx))
            } else {
                (UdpSend::Ok, None)
            };

            match send_res {
                UdpSend::Ok => {}
                UdpSend::ConnRefused => {
                    let should_evict = if let Some(Some(slot)) = table.slots.get_mut(slot_idx) {
                        if slot.generation == slot_gen {
                            slot.transient_errs = slot.transient_errs.saturating_add(1);
                            slot.transient_errs > 5
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if should_evict {
                        if let Some(tidx) = target_idx {
                            rt.targets.mark_failed(tidx);
                        }
                        table.evict(slot_idx, &mut on_del);
                    }
                }
                UdpSend::Stopped => return UdpClientDrain { keep_going: false, progressed, fd_exhausted },
                UdpSend::Failed => {
                    if let Some(tidx) = target_idx {
                        rt.targets.mark_failed(tidx);
                    }
                    if table
                        .slots
                        .get(slot_idx)
                        .and_then(Option::as_ref)
                        .is_some_and(|s| s.generation == slot_gen)
                    {
                        table.evict(slot_idx, &mut on_del);
                    }
                }
            }
        }

        if fd_exhausted || count < UDP_MMSG_BATCH {
            break;
        }
    }
    UdpClientDrain { keep_going: true, progressed, fd_exhausted }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn drain_udp_upstream_replies_linux(
    ev: UdpReplyEvent,
    sock: &UdpSocket,
    rt: &GuardRuntime,
    wake: &WakePipe,
    table: &mut UdpSessionTable,
    rx_batch: &mut crate::sys::platform::UdpRecvBatch,
    tx_batch: &mut crate::sys::platform::UdpSendBatch,
    on_del: impl FnMut(RawFd),
) {
    use crate::sys::platform::UDP_MMSG_BATCH;
    let is_stopped = || rt.stop.load(Ordering::Acquire) || wake.is_woken();
    let sock_fd = sock.as_raw_fd();
    let mut should_evict = false;
    let mut upstream_failed_target: Option<usize> = None;
    let mut progressed = false;
    let mut got_reply = false;

    for _ in 0..4 {
        if is_stopped() {
            return;
        }
        let (up_fd, client_addr, target_idx) = match table.slots.get(ev.slot_idx).and_then(Option::as_ref) {
            Some(slot) if slot.generation == ev.expected_gen => {
                (slot.upstream_fd, slot.client_addr, slot.target_idx)
            }
            _ => return,
        };
        let count = match rx_batch.recv_connected_batch(up_fd) {
            Ok(0) => break,
            Ok(n) => {
                progressed = true;
                n
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionRefused) => {
                progressed = true;
                if let Some(Some(slot)) = table.slots.get_mut(ev.slot_idx) {
                    if slot.generation == ev.expected_gen {
                        slot.transient_errs = slot.transient_errs.saturating_add(1);
                        if slot.transient_errs > 5 {
                            should_evict = true;
                            upstream_failed_target = Some(target_idx);
                        }
                    }
                }
                break;
            }
            Err(_) => {
                should_evict = true;
                upstream_failed_target = Some(target_idx);
                break;
            }
        };

        let mut pkt_slices: [&[u8]; UDP_MMSG_BATCH] = [&[]; UDP_MMSG_BATCH];
        let mut m = 0usize;
        for i in 0..count {
            let data = rx_batch.packet_data(i);
            if data.is_empty() {
                continue;
            }
            got_reply = true;
            if !rt.rates.wait(RateDirection::Out, data.len(), &rt.stop) {
                return;
            }
            pkt_slices[m] = data;
            m += 1;
        }
        if m > 0 {
            if let Some(Some(slot)) = table.slots.get_mut(ev.slot_idx) {
                if slot.generation == ev.expected_gen {
                    slot.transient_errs = 0;
                }
            }
            rt.targets.mark_healthy(target_idx);
            let res = if m == 1 {
                send_udp_retry(
                    || sock.send_to(pkt_slices[0], client_addr),
                    &rt.traffic_out.0,
                    is_stopped,
                )
            } else {
                send_udp_batch_retry(
                    &pkt_slices[..m],
                    |batch| tx_batch.send_to_batch(sock_fd, client_addr, batch),
                    &rt.traffic_out.0,
                    is_stopped,
                )
            };
            if !matches!(res, UdpSend::Ok | UdpSend::ConnRefused) {
                should_evict = true;
                break;
            }
        }
        if count < UDP_MMSG_BATCH {
            break;
        }
    }

    let stale_err = ev.had_hup || (ev.had_err && !progressed);
    if (should_evict || stale_err)
        && table
            .slots
            .get(ev.slot_idx)
            .and_then(Option::as_ref)
            .is_some_and(|s| s.generation == ev.expected_gen)
    {
        if let Some(tidx) = upstream_failed_target {
            rt.targets.mark_failed(tidx);
        }
        table.evict(ev.slot_idx, on_del);
    } else if got_reply
        && table
            .slots
            .get(ev.slot_idx)
            .and_then(Option::as_ref)
            .is_some_and(|s| s.generation == ev.expected_gen)
    {
        table.touch(ev.slot_idx, Instant::now());
    }
}

pub(crate) fn sweep_idle_udp_sessions_at<S>(
    table: &mut UdpSessionTable<S>,
    now: Instant,
    idle_timeout: Duration,
    mut on_del: impl FnMut(RawFd),
) -> usize {
    let mut evicted = 0usize;
    while let Some(head_idx) = table.oldest_slot() {
        let expired = table.slots[head_idx]
            .as_ref()
            .is_some_and(|s| now.saturating_duration_since(s.last_active) > idle_timeout);
        if !expired {
            break;
        }
        if !table.evict(head_idx, &mut on_del) {
            break;
        }
        evicted += 1;
    }
    table.compact_if_needed();
    evicted
}

#[inline]
fn udp_poll_timeout_ms(active_count: usize, last_sweep: Instant) -> i32 {
    if active_count == 0 {
        -1
    } else {
        UDP_SWEEP_INTERVAL
            .saturating_sub(last_sweep.elapsed())
            .as_millis()
            .clamp(1, UDP_SWEEP_INTERVAL.as_millis()) as i32
    }
}

fn sweep_idle_udp_sessions(table: &mut UdpSessionTable, on_del: impl FnMut(RawFd)) {
    let _ = sweep_idle_udp_sessions_at(table, Instant::now(), UDP_IDLE_TIMEOUT, on_del);
}

#[cfg(target_os = "linux")]
fn serve_udp(sock: UdpSocket, wake: Arc<WakePipe>, rt: GuardRuntime, max_sessions: usize) {
    use crate::sys::platform::{
        Epoll, EpollEvent, UdpRecvBatch, UdpSendBatch, EPOLLERR, EPOLLHUP, EPOLLIN, UDP_MMSG_BATCH,
    };
    const TOKEN_WAKE: u64 = u64::MAX;
    const TOKEN_LISTENER: u64 = u64::MAX - 1;

    let Ok(epoll) = Epoll::new() else { return; };
    if epoll.add(wake.read_fd(), EPOLLIN | EPOLLERR | EPOLLHUP, TOKEN_WAKE).is_err() { return; }
    if epoll.add(sock.as_raw_fd(), EPOLLIN | EPOLLERR | EPOLLHUP, TOKEN_LISTENER).is_err() { return; }

    let mut table = UdpSessionTable::new();
    let mut rx_batch = UdpRecvBatch::new(UDP_MMSG_BATCH);
    let mut tx_batch = UdpSendBatch::new(UDP_MMSG_BATCH);
    let mut events = [EpollEvent { events: 0, data: 0 }; 128];
    let mut last_sweep = Instant::now();
    let mut fd_backoff_ms: i32 = 0;

    while !rt.stop.load(Ordering::Acquire) && !wake.is_woken() {
        let timeout_ms = udp_poll_timeout_ms(table.active_count, last_sweep);
        let count = match epoll.wait(&mut events, timeout_ms) {
            Ok(n) => n,
            Err(_) => break,
        };
        for ev in &events[..count] {
            if rt.stop.load(Ordering::Acquire) || wake.is_woken() {
                return;
            }
            let token = ev.data;
            if token == TOKEN_WAKE {
                return;
            }
            if token == TOKEN_LISTENER {
                let drain = drain_udp_client_packets_linux(
                    &sock,
                    &rt,
                    &wake,
                    &mut table,
                    &mut rx_batch,
                    &mut tx_batch,
                    max_sessions,
                    |idx, gen, fd| epoll.add(fd, EPOLLIN | EPOLLERR | EPOLLHUP, pack_udp_token(idx, gen)).is_ok(),
                    |fd| epoll.del(fd),
                );
                if !drain.keep_going { return; }
                if drain.fd_exhausted {
                    fd_backoff_ms = next_accept_backoff_ms(fd_backoff_ms);
                    if wake.wait_timeout(fd_backoff_ms) { return; }
                } else {
                    fd_backoff_ms = 0;
                }
                if !drain.progressed && (ev.events & (EPOLLERR | EPOLLHUP)) != 0 && wake.wait_timeout(25) {
                    return;
                }
            } else {
                let (slot_idx, expected_gen) = unpack_udp_token(token);
                drain_udp_upstream_replies_linux(
                    UdpReplyEvent {
                        slot_idx,
                        expected_gen,
                        had_err: (ev.events & EPOLLERR) != 0,
                        had_hup: (ev.events & EPOLLHUP) != 0,
                    },
                    &sock,
                    &rt,
                    &wake,
                    &mut table,
                    &mut rx_batch,
                    &mut tx_batch,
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
fn serve_udp(sock: UdpSocket, wake: Arc<WakePipe>, rt: GuardRuntime, max_sessions: usize) {
    use crate::sys::{poll_retry, PollFd, POLLERR, POLLHUP, POLLIN, POLLNVAL};

    let mut table = UdpSessionTable::new();
    let mut buf = vec![0u8; 65535];
    let mut poll_fds: Vec<PollFd> = Vec::with_capacity(64);
    let mut poll_slots: Vec<(usize, u32)> = Vec::with_capacity(64);
    let mut last_sweep = Instant::now();
    let mut fd_backoff_ms: i32 = 0;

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
        let timeout_ms = udp_poll_timeout_ms(table.active_count, last_sweep);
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
                    &sock, &rt, &wake, &mut table, &mut buf, max_sessions,
                    |_, _, _| true,
                    |_| {},
                );
                if !drain.keep_going { return; }
                if drain.fd_exhausted {
                    fd_backoff_ms = next_accept_backoff_ms(fd_backoff_ms);
                    if wake.wait_timeout(fd_backoff_ms) { return; }
                } else {
                    fd_backoff_ms = 0;
                }
                if !drain.progressed && (lrev & (POLLERR | POLLHUP)) != 0 && wake.wait_timeout(25) {
                    return;
                }
            }
            for (pos, &(slot_idx, expected_gen)) in poll_slots.iter().enumerate() {
                if rt.stop.load(Ordering::Acquire) || wake.is_woken() {
                    return;
                }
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
        if table.active_count == 0 && poll_fds.capacity() > 128 {
            poll_fds = Vec::with_capacity(64);
            poll_slots = Vec::with_capacity(64);
        }
    }
}
