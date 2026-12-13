use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::inspect::ProtocolInspection;
use crate::protocol::{format_blocked, GuardRuleSpec, GuardTrafficStat};
use crate::proxy_proto::{consume_proxy_protocol_from_stream, encode_proxy_protocol_stack, ProxyProtocolInfo};
use crate::ratelimit::{lock_unpoison, rate_burst, GuardRateHandle, RateDirection, RateLimiterRegistry, ShardedIpRateLimiter};
use crate::sys::{bind_tcp_dual_stack, bind_udp_dual_stack, copy_fastpath, set_tcp_keepalive, WakePipe};

const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const UDP_MAX_SESSIONS: usize = 4096;
const CONN_THREAD_STACK_SIZE: usize = 256 * 1024;
const HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(60);
const BLOCK_REPORT_COOLDOWN: Duration = Duration::from_secs(30);
static EPOCH_SEQ: AtomicU64 = AtomicU64::new(1);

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

pub struct FailoverTargets { targets: Vec<(String, u16)>, active: AtomicUsize }

impl FailoverTargets {
    pub fn from_rule(rule: &GuardRuleSpec) -> Self {
        let mut targets = Vec::with_capacity(1 + rule.backup_targets.len());
        targets.push((rule.target_ip.clone(), rule.target_port));
        targets.extend(rule.backup_targets.iter().cloned());
        Self { targets, active: AtomicUsize::new(0) }
    }

    #[cfg(test)]
    pub fn active_index(&self) -> usize { self.active.load(Ordering::Acquire) }

    fn dial_each<T>(&self, mut attempt: impl FnMut(&str, u16) -> std::io::Result<T>) -> std::io::Result<T> {
        let n = self.targets.len();
        let start = self.active.load(Ordering::Acquire) % n;
        let mut last = std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no target");
        for off in 0..n {
            let idx = (start + off) % n;
            let (ref host, port) = self.targets[idx];
            match attempt(host, port) {
                Ok(v) => { if idx != start { self.active.store(idx, Ordering::Release); } return Ok(v); }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    pub fn dial_tcp(&self, timeout: Duration) -> std::io::Result<TcpStream> {
        self.dial_each(|h, p| dial_tcp(h, p, timeout))
    }

    pub fn connect_udp(&self) -> std::io::Result<UdpSocket> {
        self.dial_each(|h, p| connect_udp_target(&format_host_port(h, p)))
    }
}

#[derive(Clone)]
struct GuardRuntime {
    rule: Arc<GuardRuleSpec>,
    targets: Arc<FailoverTargets>,
    stop: Arc<AtomicBool>,
    rates: Arc<GuardRateHandle>,
    ip_limiter: Arc<RwLock<Option<Arc<ShardedIpRateLimiter>>>>,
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
    fn start(rule: GuardRuleSpec, registry: Arc<RateLimiterRegistry>, emitter: EventEmitter, cooldown: Arc<BlockCooldown>) -> Result<Self, String> {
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
        let ip_limiter = Arc::new(RwLock::new(
            (rule.limit_in > 0 && per_ip)
                .then(|| Arc::new(ShardedIpRateLimiter::new(rule.limit_in as u64, rate_burst(rule.limit_in) as u64))),
        ));
        let rt = GuardRuntime {
            rule: Arc::new(rule), targets, stop: Arc::new(AtomicBool::new(false)), rates, ip_limiter,
            traffic_in: Arc::new(AtomicU64::new(0)), traffic_out: Arc::new(AtomicU64::new(0)),
            traffic_conns: Arc::new(AtomicU64::new(0)), emitter, cooldown,
        };
        let (mut tcp_wake, mut udp_wake, mut tcp_handle, mut udp_handle) = (None, None, None, None);
        let (tcp_ready, udp_ready) = (tcp_parts.is_some(), udp_parts.is_some());

        if let Some((ln, wake)) = tcp_parts {
            tcp_wake = Some(wake.clone());
            let rt_c = rt.clone();
            tcp_handle = Some(thread::Builder::new().spawn(move || serve_tcp(ln, wake, rt_c)).map_err(|e| {
                rt.stop.store(true, Ordering::Release); rt.rates.close(); format!("spawn tcp: {}", e)
            })?);
        }
        if let Some((sock, wake)) = udp_parts {
            udp_wake = Some(wake.clone());
            let rt_c = rt.clone();
            udp_handle = Some(thread::Builder::new().spawn(move || serve_udp(sock, wake, rt_c)).map_err(|e| {
                rt.stop.store(true, Ordering::Release); rt.rates.close();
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
        let next_ip = (rule.limit_in > 0 && per_ip)
            .then(|| Arc::new(ShardedIpRateLimiter::new(rule.limit_in as u64, rate_burst(rule.limit_in) as u64)));
        if let Ok(mut guard) = self.rt.ip_limiter.write() {
            *guard = next_ip;
        }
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
        self.rt.stop.store(true, Ordering::Release); self.rt.rates.close();
        for w in [&self.tcp_wake, &self.udp_wake].into_iter().flatten() { w.wake(); }
        for h in [self.tcp_handle.take(), self.udp_handle.take()].into_iter().flatten() { let _ = h.join(); }
    }
}

impl Drop for GuardServer { fn drop(&mut self) { self.stop(); } }

pub struct GuardManager {
    registry: Arc<RateLimiterRegistry>,
    emitter: EventEmitter,
    cooldown: Arc<BlockCooldown>,
    servers: HashMap<String, GuardServer>,
}

impl GuardManager {
    pub fn new(emitter: EventEmitter) -> Self {
        Self { registry: Arc::new(RateLimiterRegistry::new()), emitter, cooldown: Arc::new(BlockCooldown::new()), servers: HashMap::new() }
    }

    pub fn apply(&mut self, rules: Vec<GuardRuleSpec>) -> (Vec<String>, Option<String>) {
        let mut wanted = HashMap::with_capacity(rules.len());
        let mut first_err: Option<String> = None;
        for rule in rules {
            if rule.rule_id <= 0 || rule.listen_port == 0 || rule.target_ip.is_empty() || rule.target_port == 0 { continue; }
            wanted.insert(rule.guard_id(), (rule.routing_signature(), rule));
        }
        let stale: Vec<String> = self.servers.iter()
            .filter_map(|(id, srv)| match wanted.get(id) { Some((sig, _)) if &srv.signature == sig => None, _ => Some(id.clone()) })
            .collect();
        for id in stale { if let Some(mut srv) = self.servers.remove(&id) { srv.stop(); } }
        for (id, (_sig, rule)) in wanted {
            if let Some(existing) = self.servers.get_mut(&id) { existing.update_rates(&rule); continue; }
            match GuardServer::start(rule, self.registry.clone(), self.emitter.clone(), self.cooldown.clone()) {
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
    pub fn stop_all(&mut self) { for (_, mut srv) in self.servers.drain() { srv.stop(); } }

    #[cfg(test)]
    pub(crate) fn active_target_index(&self, guard_id: &str) -> Option<usize> { self.servers.get(guard_id).map(GuardServer::active_target_index) }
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

fn format_host_port(host: &str, port: u16) -> String {
    if host.is_empty() { format!("[::]:{}", port) } else if host.contains(':') { format!("[{}]:{}", host, port) } else { format!("{}:{}", host, port) }
}

fn dial_tcp(host: &str, port: u16, timeout: Duration) -> std::io::Result<TcpStream> {
    let mut last = std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no resolved address");
    for addr in format_host_port(host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, timeout) { Ok(s) => return Ok(s), Err(e) => last = e }
    }
    Err(last)
}

fn serve_tcp(listener: TcpListener, wake: Arc<WakePipe>, rt: GuardRuntime) {
    let fd = listener.as_raw_fd();
    while !rt.stop.load(Ordering::Acquire) {
        match wake.wait_readable(fd, 500) { Ok(true) => {}, Ok(false) => continue, Err(_) => break }
        loop {
            if rt.stop.load(Ordering::Acquire) { return; }
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false); let _ = stream.set_nodelay(true);
                    set_tcp_keepalive(&stream);
                    let rt_c = rt.clone();
                    if thread::Builder::new().stack_size(CONN_THREAD_STACK_SIZE).spawn(move || handle_tcp_conn(stream, rt_c)).is_err() && wake.wait_timeout(25) { return; }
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

fn handle_tcp_conn(mut client: TcpStream, rt: GuardRuntime) {
    let ip_lim = rt.ip_limiter.read().ok().and_then(|g| g.clone());
    if let (Some(ref lim), Ok(peer)) = (&ip_lim, client.peer_addr()) {
        if !lim.allow(peer.ip(), 1) { return; }
    }
    rt.traffic_conns.fetch_add(1, Ordering::Relaxed);
    let mut proxy_info = ProxyProtocolInfo::from_stream(&client);
    let mut first = Vec::new();
    if rt.rule.proxy_protocol_receive {
        let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
        let mut head = [0u8; 4096];
        let res = client.read(&mut head);
        let _ = client.set_read_timeout(None);
        match res { Ok(n) if n > 0 => first.extend_from_slice(&head[..n]), _ => return }
        match consume_proxy_protocol_from_stream(&mut client, &first, Duration::from_secs(5)) {
            Ok((parsed, rem, consumed)) => { if consumed && parsed.source_ip.is_some() { proxy_info = parsed; } first = rem; }
            Err(_) => return,
        }
    }
    let inspection = Arc::new(ProtocolInspection::new(rt.rule.policy));
    if !first.is_empty() {
        if let Some(proto) = inspection.inspect_client(&first) { rt.emit_blocked(proto); return; }
    }
    let Ok(mut target) = rt.targets.dial_tcp(Duration::from_secs(5)) else { return; };
    let _ = target.set_nodelay(true);
    set_tcp_keepalive(&target);
    if rt.rule.proxy_protocol_send {
        let hdr = encode_proxy_protocol_stack(rt.rule.normalized_proxy_version(), &proxy_info, client.peer_addr().ok(), target.local_addr().ok(), target.peer_addr().ok());
        if !hdr.is_empty() && target.write_all(hdr.as_slice()).is_err() { return; }
    }
    let conn_stop = Arc::new(AtomicBool::new(false));
    if !first.is_empty() {
        if !rt.rates.wait(RateDirection::In, first.len(), &conn_stop) || target.write_all(&first).is_err() { return; }
        rt.traffic_in.fetch_add(first.len() as u64, Ordering::Relaxed);
    }
    let (Ok(mut client_r), Ok(mut target_w)) = (client.try_clone(), target.try_clone()) else { return; };
    let ctx_out = TcpCopyCtx { rt, inspection, conn_stop };
    let ctx_in = ctx_out.clone();
    let Ok(t1) = thread::Builder::new().stack_size(CONN_THREAD_STACK_SIZE).spawn(move || run_tcp_direction(&mut client_r, &mut target_w, RateDirection::In, &ctx_in)) else { return; };
    run_tcp_direction(&mut target, &mut client, RateDirection::Out, &ctx_out);
    let _ = t1.join();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CopyExit { Eof, Abort }

#[derive(Clone)]
struct TcpCopyCtx { rt: GuardRuntime, inspection: Arc<ProtocolInspection>, conn_stop: Arc<AtomicBool> }

fn run_tcp_direction(src: &mut TcpStream, dst: &mut TcpStream, dir: RateDirection, ctx: &TcpCopyCtx) {
    let traffic = match dir { RateDirection::In => &ctx.rt.traffic_in, RateDirection::Out => &ctx.rt.traffic_out };
    match copy_tcp_direction(src, dst, dir, traffic, ctx) {
        CopyExit::Eof => {
            let _ = dst.shutdown(Shutdown::Write);
            // Bound how long the opposite direction can stay blocked waiting on a silent half-closed peer.
            let _ = dst.set_read_timeout(Some(HALF_CLOSE_DRAIN_TIMEOUT));
        }
        CopyExit::Abort => { ctx.conn_stop.store(true, Ordering::Release); let _ = src.shutdown(Shutdown::Both); let _ = dst.shutdown(Shutdown::Both); }
    }
}

fn copy_tcp_direction(src: &mut TcpStream, dst: &mut TcpStream, dir: RateDirection, traffic: &AtomicU64, ctx: &TcpCopyCtx) -> CopyExit {
    let mut buf = [0u8; 32 * 1024];
    let stopped = || ctx.conn_stop.load(Ordering::Acquire) || ctx.rt.stop.load(Ordering::Acquire);
    let eof_or_abort = || if stopped() { CopyExit::Abort } else { CopyExit::Eof };
    loop {
        if stopped() { return CopyExit::Abort; }
        let fast = match dir { RateDirection::In => ctx.inspection.can_promote_client_fastpath(), RateDirection::Out => ctx.inspection.can_promote_server_fastpath() };
        if fast && !ctx.rt.rates.has_limit(dir) {
            match copy_fastpath(src, dst, traffic, &ctx.conn_stop, || ctx.rt.stop.load(Ordering::Acquire) || ctx.rt.rates.has_limit(dir)) {
                Ok(true) => return eof_or_abort(), Ok(false) => continue, Err(_) => return CopyExit::Abort,
            }
        }
        let n = match src.read(&mut buf) { Ok(0) => return eof_or_abort(), Ok(n) => n, Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue, Err(_) => return CopyExit::Abort };
        let blocked = match dir { RateDirection::In => ctx.inspection.inspect_client(&buf[..n]), RateDirection::Out => ctx.inspection.inspect_server(&buf[..n]) };
        if let Some(proto) = blocked { ctx.rt.emit_blocked(proto); return CopyExit::Abort; }
        if !ctx.rt.rates.wait(dir, n, &ctx.conn_stop) || dst.write_all(&buf[..n]).is_err() { return CopyExit::Abort; }
        traffic.fetch_add(n as u64, Ordering::Relaxed);
    }
}

struct UdpSession { upstream: Arc<UdpSocket>, last: Instant }

fn remove_udp_if_same(sessions: &Mutex<HashMap<SocketAddr, UdpSession>>, addr: &SocketAddr, up: &Arc<UdpSocket>) {
    let mut g = lock_unpoison(sessions);
    if g.get(addr).is_some_and(|s| Arc::ptr_eq(&s.upstream, up)) { g.remove(addr); }
}

fn connect_udp_target(target_addr: &str) -> std::io::Result<UdpSocket> {
    if let Ok(addr) = target_addr.parse::<SocketAddr>() {
        return UdpSocket::bind(if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" })
            .and_then(|u| u.connect(addr).map(|()| u));
    }
    let mut last = std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no resolved address");
    for r in target_addr.to_socket_addrs()? {
        match UdpSocket::bind(if r.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }).and_then(|u| u.connect(r).map(|()| u)) {
            Ok(u) => return Ok(u), Err(e) => last = e,
        }
    }
    Err(last)
}

fn reap_finished(handles: &mut Vec<thread::JoinHandle<()>>) {
    let mut i = 0;
    while i < handles.len() { if handles[i].is_finished() { let _ = handles.swap_remove(i).join(); } else { i += 1; } }
}

enum UdpSend { Ok, Stopped, Failed }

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

fn serve_udp(sock: UdpSocket, wake: Arc<WakePipe>, rt: GuardRuntime) {
    let sock = Arc::new(sock);
    let sessions: Arc<Mutex<HashMap<SocketAddr, UdpSession>>> = Arc::new(Mutex::new(HashMap::new()));
    let mut handles: Vec<thread::JoinHandle<()>> = Vec::new();
    let (fd, mut buf, mut last_prune) = (sock.as_raw_fd(), vec![0u8; 65535], Instant::now());

    'outer: while !rt.stop.load(Ordering::Acquire) {
        if last_prune.elapsed() >= Duration::from_secs(30) {
            let now = Instant::now();
            lock_unpoison(&sessions).retain(|_, s| now.duration_since(s.last) <= UDP_IDLE_TIMEOUT);
            reap_finished(&mut handles); last_prune = now;
        }
        match wake.wait_readable(fd, 500) { Ok(true) => {}, Ok(false) => continue, Err(_) => break }
        for _ in 0..64 {
            if rt.stop.load(Ordering::Acquire) { break; }
            let (n, client_addr) = match sock.recv_from(&mut buf) {
                Ok(v) if v.0 > 0 => v, Ok(_) => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => { if rt.stop.load(Ordering::Acquire) || wake.wait_timeout(25) { break 'outer; } break; }
            };
            let ip_lim = rt.ip_limiter.read().ok().and_then(|g| g.clone());
            if let Some(ref lim) = ip_lim { if !lim.allow(client_addr.ip(), n as u64) { continue; } }
            if !rt.rates.wait(RateDirection::In, n, &rt.stop) { continue; }
            let existing = {
                let mut g = lock_unpoison(&sessions);
                if let Some(e) = g.get_mut(&client_addr) { e.last = Instant::now(); Some(e.upstream.clone()) } else { None }
            };
            let upstream = if let Some(up) = existing { up } else {
                let Ok(up) = rt.targets.connect_udp() else { continue; };
                if up.set_nonblocking(true).is_err() { continue; }
                let up = Arc::new(up);
                let (chosen, spawned) = {
                    let mut g = lock_unpoison(&sessions);
                    if let Some(e) = g.get_mut(&client_addr) { e.last = Instant::now(); (e.upstream.clone(), false) }
                    else {
                        if g.len() >= UDP_MAX_SESSIONS {
                            if let Some(oldest) = g.iter().min_by_key(|(_, s)| s.last).map(|(k, _)| *k) {
                                g.remove(&oldest);
                            }
                        }
                        rt.traffic_conns.fetch_add(1, Ordering::Relaxed);
                        g.insert(client_addr, UdpSession { upstream: up.clone(), last: Instant::now() });
                        (up, true)
                    }
                };
                if spawned {
                    reap_finished(&mut handles);
                    match spawn_udp_reply(client_addr, sock.clone(), chosen.clone(), wake.clone(), sessions.clone(), rt.clone()) {
                        Ok(h) => handles.push(h), Err(_) => { remove_udp_if_same(&sessions, &client_addr, &chosen); continue; }
                    }
                }
                chosen
            };
            if matches!(send_udp_retry(|| upstream.send(&buf[..n]), &rt.traffic_in, || rt.stop.load(Ordering::Acquire)), UdpSend::Failed) {
                remove_udp_if_same(&sessions, &client_addr, &upstream);
            }
        }
    }
    wake.wake(); lock_unpoison(&sessions).clear();
    for h in handles { let _ = h.join(); }
}

fn spawn_udp_reply(client_addr: SocketAddr, listener: Arc<UdpSocket>, upstream: Arc<UdpSocket>, wake: Arc<WakePipe>, sessions: Arc<Mutex<HashMap<SocketAddr, UdpSession>>>, rt: GuardRuntime) -> std::io::Result<thread::JoinHandle<()>> {
    thread::Builder::new().stack_size(CONN_THREAD_STACK_SIZE).spawn(move || {
        let (up_fd, mut buf) = (upstream.as_raw_fd(), vec![0u8; 65535]);
        let is_stopped = || rt.stop.load(Ordering::Acquire) || wake.is_woken();
        let mut transient_errs = 0u8;
        'outer: while !is_stopped() {
            match wake.wait_readable(up_fd, 5000) {
                Ok(true) => loop {
                    if is_stopped() { break 'outer; }
                    match upstream.recv(&mut buf) {
                        Ok(n) if n > 0 => {
                            transient_errs = 0;
                            if !rt.rates.wait(RateDirection::Out, n, &rt.stop) { break 'outer; }
                            if !matches!(send_udp_retry(|| listener.send_to(&buf[..n], client_addr), &rt.traffic_out, is_stopped), UdpSend::Ok) { break 'outer; }
                            if let Some(s) = lock_unpoison(&sessions).get_mut(&client_addr) { if Arc::ptr_eq(&s.upstream, &upstream) { s.last = Instant::now(); } }
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionRefused) => {
                            transient_errs = transient_errs.saturating_add(1);
                            if transient_errs > 5 { break 'outer; }
                            break;
                        }
                        Err(_) => break 'outer,
                    }
                },
                Ok(false) => {
                    if is_stopped() || !lock_unpoison(&sessions).get(&client_addr).is_some_and(|s| Arc::ptr_eq(&s.upstream, &upstream) && s.last.elapsed() <= UDP_IDLE_TIMEOUT) { break; }
                }
                Err(_) => break,
            }
        }
        remove_udp_if_same(&sessions, &client_addr, &upstream);
    })
}
