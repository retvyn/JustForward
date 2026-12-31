use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, ToSocketAddrs, UdpSocket};
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::ebpf_sockmap::configure_justforward_udp_socket;
use crate::epoll_proxy::{GenSlab, ListHead, ListLink, SlabKey};
use crate::protocol::{clean_host, format_blocked, BalanceStrategy, GuardRuleSpec, GuardTrafficStat};
use crate::ratelimit::{
    lock_unpoison, rate_burst, read_unpoison, write_unpoison, GuardRateHandle, RateDirection, RateLimiterRegistry,
    ShardedIpRateLimiter,
};
use crate::sys::platform::{EventPoller, UdpRecvIo, UdpSendIo, UDP_BATCH};
use crate::sys::{
    bind_tcp_dual_stack, bind_udp_dual_stack, connect_udp_with, init_poller, set_udp_socket_buffers, WakePipe, EV_ERR,
    EV_HUP, EV_IN, TOKEN_LISTENER, TOKEN_WAKE,
};
#[cfg(target_os = "linux")]
use crate::sys::{bind_tcp_reuseport_listeners, bind_udp_reuseport_sockets};

const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
pub(crate) const UDP_HALF_OPEN_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const UDP_SWEEP_INTERVAL: Duration = Duration::from_secs(5);
const UDP_BUF_IDLE_RELEASE: Duration = Duration::from_secs(60);
const UDP_MAX_SESSIONS: usize = 4096;
const UDP_DRAIN_ITERS: usize = if UDP_BATCH > 1 { 4 } else { 64 };
const DNS_THREAD_STACK_SIZE: usize = 256 * 1024;
const WORKER_THREAD_STACK_SIZE: usize = 512 * 1024;
const MAX_CONCURRENT_DNS_REFRESHES: usize = 32;
const HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(60);
const DNS_CACHE_TTL: Duration = Duration::from_secs(30);
const DNS_NEGATIVE_TTL: Duration = Duration::from_secs(5);
const DNS_MAX_RESOLVED_ADDRS: usize = 16;
const UDP_DNS_COLD_WAIT: Duration = Duration::from_millis(150);
const BLOCK_REPORT_COOLDOWN: Duration = Duration::from_secs(30);
pub(crate) const BLOCK_COOLDOWN_MAX_ENTRIES: usize = 2048;
const TARGET_FAIL_COOLDOWN_BASE_MS: u64 = 5_000;
const TARGET_FAIL_COOLDOWN_MAX_MS: u64 = 60_000;
const EWMA_RTT_MIN_US: u64 = 200;
const EWMA_RTT_MAX_US: u64 = 30_000_000;
const EWMA_RTT_DEFAULT_US: u64 = 2_000;

static EPOCH_SEQ: AtomicU64 = AtomicU64::new(1);
static DNS_REFRESH_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

#[cfg(test)]
pub(crate) struct DnsRefreshSaturationGuard(usize);
#[cfg(test)]
impl DnsRefreshSaturationGuard {
    pub(crate) fn saturate() -> Self {
        DNS_REFRESH_IN_FLIGHT.fetch_add(MAX_CONCURRENT_DNS_REFRESHES, Ordering::AcqRel);
        Self(MAX_CONCURRENT_DNS_REFRESHES)
    }
}
#[cfg(test)]
impl Drop for DnsRefreshSaturationGuard {
    fn drop(&mut self) {
        DNS_REFRESH_IN_FLIGHT.fetch_sub(self.0, Ordering::AcqRel);
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn max_tcp_conns_for_mem_kib(mem_kib: u64) -> usize {
    match mem_kib {
        0..=786_431 => 256,
        786_432..=2_097_151 => 512,
        2_097_152..=4_194_303 => 1024,
        _ => 2048,
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_cgroup_mem_limit_kib(raw: &str) -> Option<u64> {
    let t = raw.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("max") {
        return None;
    }
    Some((t.parse::<u64>().ok().filter(|&b| b > 0 && b < (1u64 << 50))? / 1024).max(1))
}

fn default_max_tcp_conns() -> usize {
    if let Some(v) =
        std::env::var("JUSTFORWARD_DATAPLANE_MAX_TCP_CONNS").ok().and_then(|s| s.trim().parse::<usize>().ok())
    {
        return v.clamp(16, 8192);
    }
    #[cfg(target_os = "linux")]
    {
        let mem = std::fs::read_to_string("/proc/meminfo").ok().and_then(|raw| {
            raw.lines().find_map(|l| l.strip_prefix("MemTotal:")?.split_whitespace().next()?.parse::<u64>().ok())
        });
        let cg = ["/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"]
            .into_iter()
            .find_map(|p| std::fs::read_to_string(p).ok().and_then(|s| parse_cgroup_mem_limit_kib(&s)));
        if let Some(kib) = mem.into_iter().chain(cg).min() {
            return max_tcp_conns_for_mem_kib(kib);
        }
    }
    512
}

fn atomic_inc_below(atom: &AtomicUsize, max: usize) -> bool {
    let mut cur = atom.load(Ordering::Acquire);
    while cur < max {
        match atom.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
    false
}

pub(crate) struct ConnLimiter {
    active: AtomicUsize,
    max: usize,
}
pub(crate) struct ConnPermit(Arc<ConnLimiter>);
impl Drop for ConnPermit {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::AcqRel);
    }
}
impl ConnLimiter {
    pub(crate) fn new(max: usize) -> Arc<Self> {
        Arc::new(Self { active: AtomicUsize::new(0), max: max.max(1) })
    }
    pub(crate) fn try_acquire(self: &Arc<Self>) -> Option<ConnPermit> {
        atomic_inc_below(&self.active, self.max).then(|| ConnPermit(Arc::clone(self)))
    }
    #[cfg(test)]
    pub(crate) fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }
}

fn next_epoch() -> String {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    format!("rs-{:x}-{:x}", nanos, EPOCH_SEQ.fetch_add(1, Ordering::Relaxed))
}

pub type EventEmitter = Arc<dyn Fn(String) + Send + Sync>;

pub(crate) struct BlockCooldown(Mutex<HashMap<(i64, &'static str), Instant>>);
impl BlockCooldown {
    pub(crate) fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }
    pub(crate) fn should_emit(&self, rule_id: i64, proto: &'static str) -> bool {
        self.should_emit_at(rule_id, proto, Instant::now())
    }
    pub(crate) fn should_emit_at(&self, rule_id: i64, proto: &'static str, now: Instant) -> bool {
        let (key, mut last) = ((rule_id, proto), lock_unpoison(&self.0));
        if last.get(&key).is_some_and(|&prev| now.saturating_duration_since(prev) < BLOCK_REPORT_COOLDOWN) {
            return false;
        }
        if !last.contains_key(&key) && last.len() >= BLOCK_COOLDOWN_MAX_ENTRIES {
            last.retain(|_, ts| now.saturating_duration_since(*ts) < BLOCK_REPORT_COOLDOWN);
            if last.len() >= BLOCK_COOLDOWN_MAX_ENTRIES {
                if let Some(oldest) = last.iter().min_by_key(|(_, &ts)| ts).map(|(&k, _)| k) {
                    last.remove(&oldest);
                }
            }
        }
        last.insert(key, now);
        true
    }
    pub(crate) fn clear(&self) {
        let mut last = lock_unpoison(&self.0);
        last.clear();
        if last.capacity() > 64 {
            last.shrink_to_fit();
        }
    }
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        lock_unpoison(&self.0).len()
    }
}

#[cfg(test)]
pub(crate) type TestDnsResolver = Arc<dyn Fn() -> Vec<SocketAddr> + Send + Sync>;

struct DnsCacheState {
    addrs: Arc<[SocketAddr]>,
    updated_at: Option<Instant>,
    last_failed_at: Option<Instant>,
    resolving: bool,
}
pub(crate) struct CachedHostname {
    host_port: String,
    epoch: Instant,
    addrs_gen: AtomicU64,
    next_refresh_ms: AtomicU64,
    state: Mutex<DnsCacheState>,
    cv: Condvar,
    #[cfg(test)]
    cache_ttl: Duration,
    #[cfg(test)]
    negative_ttl: Duration,
    #[cfg(test)]
    test_resolver: Option<TestDnsResolver>,
}
struct DnsRefreshGuard(Arc<CachedHostname>, bool);
impl Drop for DnsRefreshGuard {
    fn drop(&mut self) {
        DNS_REFRESH_IN_FLIGHT.fetch_sub(1, Ordering::AcqRel);
        if !self.1 {
            self.0.fail_resolve();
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
        Arc::new(Self {
            host_port: format_host_port(&host, port),
            epoch: Instant::now(),
            addrs_gen: AtomicU64::new(0),
            next_refresh_ms: AtomicU64::new(0),
            state: Mutex::new(DnsCacheState {
                addrs: Arc::from([]),
                updated_at: None,
                last_failed_at: None,
                resolving: false,
            }),
            cv: Condvar::new(),
            #[cfg(test)]
            cache_ttl: DNS_CACHE_TTL,
            #[cfg(test)]
            negative_ttl: DNS_NEGATIVE_TTL,
            #[cfg(test)]
            test_resolver: None,
        })
    }
    #[cfg(test)]
    pub(crate) fn new_with_test_resolver(
        host: String,
        port: u16,
        cache_ttl: Duration,
        negative_ttl: Duration,
        resolver: TestDnsResolver,
    ) -> Arc<Self> {
        Arc::new(Self {
            host_port: format_host_port(&host, port),
            epoch: Instant::now(),
            addrs_gen: AtomicU64::new(0),
            next_refresh_ms: AtomicU64::new(0),
            state: Mutex::new(DnsCacheState {
                addrs: Arc::from([]),
                updated_at: None,
                last_failed_at: None,
                resolving: false,
            }),
            cv: Condvar::new(),
            cache_ttl,
            negative_ttl,
            test_resolver: Some(resolver),
        })
    }
    #[inline]
    fn cache_ttl(&self) -> Duration {
        #[cfg(test)]
        {
            self.cache_ttl
        }
        #[cfg(not(test))]
        {
            DNS_CACHE_TTL
        }
    }
    #[inline]
    fn negative_ttl(&self) -> Duration {
        #[cfg(test)]
        {
            self.negative_ttl
        }
        #[cfg(not(test))]
        {
            DNS_NEGATIVE_TTL
        }
    }
    fn lookup_addrs(&self) -> Vec<SocketAddr> {
        #[cfg(test)]
        if let Some(ref f) = self.test_resolver {
            return dedup_cap_resolved_addrs(f());
        }
        self.host_port.to_socket_addrs().map(dedup_cap_resolved_addrs).unwrap_or_default()
    }
    #[inline]
    pub(crate) fn addrs_gen(&self) -> u64 {
        self.addrs_gen.load(Ordering::Acquire)
    }
    pub(crate) fn contains_addr_with_gen(&self, addr: SocketAddr) -> (bool, u64) {
        let st = lock_unpoison(&self.state);
        (st.addrs.contains(&addr), self.addrs_gen.load(Ordering::Acquire))
    }
    pub(crate) fn cached_addr_at(&self, idx: usize) -> Option<SocketAddr> {
        lock_unpoison(&self.state).addrs.get(idx).copied()
    }
    #[inline]
    fn deadline_ms(&self, deadline: Instant) -> u64 {
        let nanos = deadline.saturating_duration_since(self.epoch).as_nanos();
        (nanos.saturating_add(999_999) / 1_000_000).min(u128::from(u64::MAX - 1)) as u64
    }
    #[cfg(test)]
    pub(crate) fn next_refresh_ms_for_test(&self) -> u64 {
        self.next_refresh_ms.load(Ordering::Acquire)
    }
    #[inline]
    pub(crate) fn maybe_spawn_refresh(self: &Arc<Self>, now: Instant, stop: &AtomicBool) {
        let now_ms = now.saturating_duration_since(self.epoch).as_millis() as u64;
        if now_ms < self.next_refresh_ms.load(Ordering::Acquire) || stop.load(Ordering::Acquire) {
            return;
        }
        self.trigger_refresh_slow();
    }
    #[cold]
    fn trigger_refresh_slow(self: &Arc<Self>) {
        let mut st = lock_unpoison(&self.state);
        if st.resolving
            || st.updated_at.is_some_and(|t| t.elapsed() < self.cache_ttl())
            || st.last_failed_at.is_some_and(|t| t.elapsed() < self.negative_ttl())
        {
            return;
        }
        st.resolving = true;
        self.next_refresh_ms.store(u64::MAX, Ordering::Release);
        drop(st);
        let _ = self.spawn_refresh();
    }
    fn fail_resolve(&self) {
        let now = Instant::now();
        let next_ms = self.deadline_ms(now + self.negative_ttl());
        let mut st = lock_unpoison(&self.state);
        (st.resolving, st.last_failed_at) = (false, Some(now));
        self.next_refresh_ms.store(next_ms, Ordering::Release);
        drop(st);
        self.cv.notify_all();
    }
    fn spawn_refresh(self: &Arc<Self>) -> bool {
        if !atomic_inc_below(&DNS_REFRESH_IN_FLIGHT, MAX_CONCURRENT_DNS_REFRESHES) {
            self.fail_resolve();
            return false;
        }
        let mut guard = DnsRefreshGuard(Arc::clone(self), false);
        thread::Builder::new()
            .stack_size(DNS_THREAD_STACK_SIZE)
            .spawn(move || {
                let resolved = guard.0.lookup_addrs();
                let now = Instant::now();
                let mut st = lock_unpoison(&guard.0.state);
                if !resolved.is_empty() {
                    let same_set = st.addrs.len() == resolved.len() && st.addrs.iter().all(|a| resolved.contains(a));
                    if st.addrs.as_ref() != resolved.as_slice() {
                        st.addrs = Arc::from(resolved);
                        if !same_set {
                            guard.0.addrs_gen.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    (st.updated_at, st.last_failed_at) = (Some(now), None);
                    let next_ms = guard.0.deadline_ms(now + guard.0.cache_ttl());
                    guard.0.next_refresh_ms.store(next_ms, Ordering::Release);
                } else {
                    st.last_failed_at = Some(now);
                    let next_ms = guard.0.deadline_ms(now + guard.0.negative_ttl());
                    guard.0.next_refresh_ms.store(next_ms, Ordering::Release);
                }
                st.resolving = false;
                drop(st);
                guard.1 = true;
                guard.0.cv.notify_all();
            })
            .is_ok()
    }
    fn wait_resolving_with_gen(
        &self,
        mut st: MutexGuard<'_, DnsCacheState>,
        stop: &AtomicBool,
        cold_wait: Duration,
    ) -> (Arc<[SocketAddr]>, u64) {
        let deadline = Instant::now() + cold_wait;
        while st.resolving && !stop.load(Ordering::Acquire) {
            let Some(rem) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
                break;
            };
            st = self.cv.wait_timeout(st, rem.min(Duration::from_millis(25))).unwrap_or_else(|e| e.into_inner()).0;
        }
        (Arc::clone(&st.addrs), self.addrs_gen.load(Ordering::Acquire))
    }
    pub(crate) fn resolve_with_gen(
        self: &Arc<Self>,
        stop: &AtomicBool,
        cold_wait: Duration,
        wait_if_in_flight: bool,
    ) -> (Arc<[SocketAddr]>, u64) {
        if stop.load(Ordering::Acquire) {
            return (Arc::from([]), 0);
        }
        let mut st = lock_unpoison(&self.state);
        if !st.addrs.is_empty() {
            let refresh = !st.resolving
                && st.updated_at.is_none_or(|t| t.elapsed() >= self.cache_ttl())
                && st.last_failed_at.is_none_or(|t| t.elapsed() >= self.negative_ttl());
            let cached = Arc::clone(&st.addrs);
            let gen = self.addrs_gen.load(Ordering::Acquire);
            if refresh {
                st.resolving = true;
                self.next_refresh_ms.store(u64::MAX, Ordering::Release);
                drop(st);
                let _ = self.spawn_refresh();
            }
            return (cached, gen);
        }
        if st.resolving {
            if !wait_if_in_flight || cold_wait.is_zero() {
                return (Arc::from([]), 0);
            }
        } else {
            if st.last_failed_at.is_some_and(|t| t.elapsed() < self.negative_ttl()) {
                return (Arc::from([]), 0);
            }
            st.resolving = true;
            self.next_refresh_ms.store(u64::MAX, Ordering::Release);
            drop(st);
            if !self.spawn_refresh() || cold_wait.is_zero() {
                return (Arc::from([]), 0);
            }
            st = lock_unpoison(&self.state);
        }
        self.wait_resolving_with_gen(st, stop, cold_wait)
    }
    pub(crate) fn resolve(
        self: &Arc<Self>,
        stop: &AtomicBool,
        cold_wait: Duration,
        wait_if_in_flight: bool,
    ) -> Arc<[SocketAddr]> {
        self.resolve_with_gen(stop, cold_wait, wait_if_in_flight).0
    }
}

pub(crate) enum TargetEndpoint {
    Literal(SocketAddr),
    Hostname(Arc<CachedHostname>),
}

#[inline]
pub(crate) fn normalize_target_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// Returns the effective egress interface for `SO_BINDTODEVICE` on an outbound socket.
/// On Linux:
/// - Binding a loopback or unspecified destination (`127.0.0.0/8`, `::1`, `0.0.0.0`, `::`, or
///   IPv4-mapped forms) to a non-`lo` interface succeeds in `connect(2)` via the interface's
///   default route and then silently blackholes packets when `route_localnet=0`.
/// - Binding a non-loopback IPv4 destination to `"lo"` also succeeds in `connect(2)` (Linux
///   synthesizes an on-link route out of `lo` because `lo` is `IFF_UP`) and silently blackholes
///   packets, while IPv6 fails with `ENETUNREACH`.
///
/// Skip mismatched device bindings while preserving `SO_MARK`, and canonicalize `"lo"` casing
/// because Linux `SO_BINDTODEVICE` interface names are case-sensitive.
#[inline]
pub(crate) fn effective_egress_iface(target_ip: IpAddr, iface: &str) -> &str {
    let trimmed = iface.trim();
    if trimmed.is_empty() {
        return "";
    }
    let ip = normalize_target_ip(target_ip);
    let is_lo_target = ip.is_loopback() || ip.is_unspecified();
    let is_lo_iface = trimmed.eq_ignore_ascii_case("lo");
    if is_lo_target {
        if is_lo_iface {
            "lo"
        } else {
            ""
        }
    } else if is_lo_iface {
        ""
    } else {
        trimmed
    }
}

impl TargetEndpoint {
    fn new(host: &str, port: u16) -> Self {
        let clean = clean_host(host);
        clean.parse::<IpAddr>().map_or_else(
            |_| Self::Hostname(CachedHostname::new(clean.to_string(), port)),
            |ip| Self::Literal(SocketAddr::new(normalize_target_ip(ip), port)),
        )
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn worker_count_for_rules(cores: usize, total_rules: usize) -> usize {
    let cap = match total_rules {
        0..=8 => 4,
        9..=32 => 2,
        _ => 1,
    };
    cores.clamp(1, cap)
}

#[inline]
pub(crate) fn fail_cooldown_ms_for(consec_failures: u32) -> u64 {
    let shift = consec_failures.saturating_sub(1).min(4);
    TARGET_FAIL_COOLDOWN_BASE_MS.saturating_mul(1u64 << shift).min(TARGET_FAIL_COOLDOWN_MAX_MS)
}

pub(crate) struct TargetState {
    endpoint: TargetEndpoint,
    in_flight: AtomicUsize,
    ewma_rtt_us: AtomicU64,
    failed_at_ms: AtomicU64,
    consec_failures: AtomicU32,
    probe_in_flight: AtomicBool,
}

impl TargetState {
    fn new(host: &str, port: u16) -> Arc<Self> {
        Arc::new(Self {
            endpoint: TargetEndpoint::new(host, port),
            in_flight: AtomicUsize::new(0),
            ewma_rtt_us: AtomicU64::new(0),
            failed_at_ms: AtomicU64::new(0),
            consec_failures: AtomicU32::new(0),
            probe_in_flight: AtomicBool::new(false),
        })
    }
}

pub(crate) struct BackendLoadGuard(Option<Arc<TargetState>>);
impl Drop for BackendLoadGuard {
    fn drop(&mut self) {
        if let Some(st) = self.0.take() {
            st.in_flight.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

pub(crate) struct HalfOpenProbeGuard(Arc<TargetState>);
impl Drop for HalfOpenProbeGuard {
    fn drop(&mut self) {
        self.0.probe_in_flight.store(false, Ordering::Release);
    }
}

#[derive(Default)]
pub(crate) struct AttemptedTargets {
    low: u64,
    high: Vec<u64>,
}

impl AttemptedTargets {
    #[inline]
    pub(crate) fn insert(&mut self, idx: usize) {
        if idx < 64 {
            self.low |= 1u64 << idx;
        } else {
            let word = (idx - 64) / 64;
            if self.high.len() <= word {
                self.high.resize(word + 1, 0);
            }
            self.high[word] |= 1u64 << ((idx - 64) % 64);
        }
    }
    #[inline]
    pub(crate) fn contains(&self, idx: usize) -> bool {
        if idx < 64 {
            (self.low & (1u64 << idx)) != 0
        } else {
            self.high.get((idx - 64) / 64).is_some_and(|w| (w & (1u64 << ((idx - 64) % 64))) != 0)
        }
    }
    #[cfg(test)]
    pub(crate) fn from_mask(low: u64) -> Self {
        Self { low, high: Vec::new() }
    }
}

pub struct FailoverTargets {
    states: Vec<Arc<TargetState>>,
    keys: Vec<(String, u16)>,
    weights: Vec<u32>,
    total_weight: u64,
    strategy: BalanceStrategy,
    active: AtomicUsize,
    rr_cursor: AtomicUsize,
    rng_state: AtomicU64,
    epoch: Instant,
}

impl FailoverTargets {
    pub fn from_rule(rule: &GuardRuleSpec) -> Self {
        let mut states = Vec::with_capacity(1 + rule.backup_targets.len());
        let mut keys = Vec::with_capacity(1 + rule.backup_targets.len());
        let primary_host = clean_host(&rule.target_ip).to_ascii_lowercase();
        states.push(TargetState::new(&rule.target_ip, rule.target_port));
        keys.push((primary_host, rule.target_port));
        for (h, p) in &rule.backup_targets {
            states.push(TargetState::new(h, *p));
            keys.push((clean_host(h).to_ascii_lowercase(), *p));
        }
        let weights = rule.parsed_balance_weights(states.len());
        let total_weight = weights.iter().map(|&w| u64::from(w.max(1))).sum::<u64>().max(1);
        let seed = (rule.rule_id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ (u64::from(rule.listen_port) << 17)
            ^ 0xA076_1D64_78BD_642F;
        Self {
            states,
            keys,
            weights,
            total_weight,
            strategy: rule.normalized_balance_strategy(),
            active: AtomicUsize::new(0),
            rr_cursor: AtomicUsize::new(0),
            rng_state: AtomicU64::new(seed.max(1)),
            epoch: Instant::now(),
        }
    }
    /// Builds an updated target set while sharing per-endpoint runtime state (live in-flight counts,
    /// exact remaining cooldown & half-open probe state, EWMA RTT, warm DNS cache, and sticky active
    /// fallback target) across unchanged `(host, port)` endpoints for zero-drop hot reloads.
    pub fn from_rule_preserving(rule: &GuardRuleSpec, prev: &Self) -> Self {
        let mut next = Self::from_rule(rule);
        next.epoch = prev.epoch;
        let prev_active_key = prev.keys.get(prev.active.load(Ordering::Acquire));
        let mut used_prev = vec![false; prev.keys.len()];
        for (i, key) in next.keys.iter().enumerate() {
            if let Some(old_idx) = prev.keys.iter().enumerate().position(|(j, k)| !used_prev[j] && k == key) {
                used_prev[old_idx] = true;
                next.states[i] = Arc::clone(&prev.states[old_idx]);
                if next.strategy == BalanceStrategy::Fallback && prev_active_key == Some(key) {
                    next.active.store(i, Ordering::Release);
                }
            }
        }
        next.rr_cursor.store(prev.rr_cursor.load(Ordering::Relaxed), Ordering::Relaxed);
        next
    }
    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.states.len()
    }
    #[inline]
    pub(crate) fn strategy(&self) -> BalanceStrategy {
        self.strategy
    }
    #[cfg(test)]
    pub fn active_index(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }
    #[cfg(test)]
    pub(crate) fn in_flight_count(&self, idx: usize) -> usize {
        self.states.get(idx).map_or(0, |s| s.in_flight.load(Ordering::Acquire))
    }
    #[cfg(test)]
    pub(crate) fn ewma_rtt_us(&self, idx: usize) -> u64 {
        self.states.get(idx).map_or(0, |s| s.ewma_rtt_us.load(Ordering::Acquire))
    }
    #[cfg(test)]
    pub(crate) fn consec_failure_count(&self, idx: usize) -> u32 {
        self.states.get(idx).map_or(0, |s| s.consec_failures.load(Ordering::Acquire))
    }
    #[cfg(test)]
    pub(crate) fn with_test_hostname(mut self, idx: usize, cached: Arc<CachedHostname>) -> Self {
        if idx < self.states.len() {
            self.states[idx] = Arc::new(TargetState {
                endpoint: TargetEndpoint::Hostname(cached),
                in_flight: AtomicUsize::new(0),
                ewma_rtt_us: AtomicU64::new(0),
                failed_at_ms: AtomicU64::new(0),
                consec_failures: AtomicU32::new(0),
                probe_in_flight: AtomicBool::new(false),
            });
        }
        self
    }
    #[cfg(test)]
    pub(crate) fn with_backdated_failure(mut self, idx: usize, age: Duration, consec: u32) -> Self {
        if let Some(back) = self.epoch.checked_sub(age + Duration::from_secs(1)) {
            self.epoch = back;
            if let Some(st) = self.states.get(idx) {
                st.consec_failures.store(consec.max(1), Ordering::Release);
                st.failed_at_ms.store(1000, Ordering::Release);
            }
        }
        self
    }
    #[cfg(test)]
    pub(crate) fn is_probe_in_flight(&self, idx: usize) -> bool {
        self.states.get(idx).is_some_and(|s| s.probe_in_flight.load(Ordering::Acquire))
    }
    #[inline]
    pub(crate) fn acquire_load_guard(self: &Arc<Self>, idx: usize) -> BackendLoadGuard {
        if let Some(st) = self.states.get(idx) {
            st.in_flight.fetch_add(1, Ordering::AcqRel);
            BackendLoadGuard(Some(Arc::clone(st)))
        } else {
            BackendLoadGuard(None)
        }
    }
    #[inline]
    fn hash_ip(ip: IpAddr) -> u64 {
        let fnv = |bytes: &[u8]| {
            bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3))
        };
        match normalize_target_ip(ip) {
            IpAddr::V4(v4) => fnv(&v4.octets()),
            IpAddr::V6(v6) => fnv(&v6.octets()),
        }
    }
    #[inline]
    fn pick_weighted_index(&self, selector: u64) -> usize {
        let n = self.states.len();
        if n <= 1 {
            return 0;
        }
        let mut rem = selector % self.total_weight;
        for (i, &w) in self.weights.iter().enumerate() {
            let wu = u64::from(w.max(1));
            if rem < wu {
                return i;
            }
            rem -= wu;
        }
        0
    }
    #[inline]
    fn next_rand_u64(&self) -> u64 {
        let mut x = self.rng_state.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
        x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        x ^ (x >> 31)
    }
    #[inline]
    fn select_start_index(&self, client_ip: Option<IpAddr>) -> usize {
        let n = self.states.len();
        if n <= 1 {
            return 0;
        }
        match self.strategy {
            BalanceStrategy::Fallback => self.active.load(Ordering::Acquire) % n,
            BalanceStrategy::RoundRobin => {
                let c = self.rr_cursor.fetch_add(1, Ordering::Relaxed) as u64;
                if self.total_weight > n as u64 {
                    let weyl = ((u128::from((c as u32).wrapping_mul(2_654_435_761)) * u128::from(self.total_weight))
                        >> 32) as u64;
                    self.pick_weighted_index(weyl)
                } else {
                    (c as usize) % n
                }
            }
            BalanceStrategy::Random => self.pick_weighted_index(self.next_rand_u64()),
            BalanceStrategy::IpHash => {
                let h = client_ip
                    .map(Self::hash_ip)
                    .unwrap_or_else(|| self.rr_cursor.fetch_add(1, Ordering::Relaxed) as u64);
                self.pick_weighted_index(h)
            }
            BalanceStrategy::Latency | BalanceStrategy::LeastConn => self.rr_cursor.fetch_add(1, Ordering::Relaxed) % n,
        }
    }
    #[inline]
    fn now_ms(&self) -> u64 {
        (self.epoch.elapsed().as_millis() as u64).max(1)
    }
    #[inline]
    fn is_in_cooldown(&self, idx: usize, now_ms: u64) -> bool {
        let st = &self.states[idx];
        let ts = st.failed_at_ms.load(Ordering::Acquire);
        if ts == 0 {
            return false;
        }
        let cd = fail_cooldown_ms_for(st.consec_failures.load(Ordering::Acquire));
        now_ms.saturating_sub(ts) < cd
    }
    #[inline]
    fn is_half_open_due(&self, idx: usize, now_ms: u64) -> bool {
        let st = &self.states[idx];
        let ts = st.failed_at_ms.load(Ordering::Acquire);
        if ts == 0 {
            return false;
        }
        let cd = fail_cooldown_ms_for(st.consec_failures.load(Ordering::Acquire));
        now_ms.saturating_sub(ts) >= cd
    }
    #[inline]
    pub(crate) fn mark_failed(&self, idx: usize) {
        if let Some(st) = self.states.get(idx) {
            let mut cur = st.consec_failures.load(Ordering::Acquire);
            loop {
                let next = cur.saturating_add(1).min(10);
                match st.consec_failures.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
            st.failed_at_ms.store(self.now_ms(), Ordering::Release);
            if self.strategy == BalanceStrategy::Fallback && self.states.len() > 1 {
                let cur_active = self.active.load(Ordering::Acquire);
                if cur_active == idx {
                    let n = self.states.len();
                    for off in 1..n {
                        let cand = (idx + off) % n;
                        if self.states[cand].failed_at_ms.load(Ordering::Acquire) == 0 {
                            let _ = self.active.compare_exchange(cur_active, cand, Ordering::AcqRel, Ordering::Acquire);
                            break;
                        }
                    }
                }
            }
        }
    }
    #[inline]
    pub(crate) fn mark_healthy(&self, idx: usize) {
        if let Some(st) = self.states.get(idx) {
            if st.failed_at_ms.load(Ordering::Acquire) != 0 {
                st.failed_at_ms.store(0, Ordering::Release);
            }
            if st.consec_failures.load(Ordering::Acquire) != 0 {
                st.consec_failures.store(0, Ordering::Release);
            }
            if self.strategy == BalanceStrategy::Fallback && self.active.load(Ordering::Acquire) != idx {
                self.active.store(idx, Ordering::Release);
            }
        }
    }
    #[inline]
    pub(crate) fn record_connect_success(&self, idx: usize, rtt_us: u64) {
        self.mark_healthy(idx);
        if let Some(st) = self.states.get(idx) {
            let sample = rtt_us.clamp(EWMA_RTT_MIN_US, EWMA_RTT_MAX_US);
            let mut prev = st.ewma_rtt_us.load(Ordering::Acquire);
            loop {
                let next = if prev == 0 { sample } else { (prev.saturating_mul(7).saturating_add(sample)) / 8 };
                match st.ewma_rtt_us.compare_exchange_weak(prev, next, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => break,
                    Err(actual) => prev = actual,
                }
            }
        }
    }
    #[inline]
    fn try_claim_half_open_probe(&self, idx: usize) -> Option<HalfOpenProbeGuard> {
        let st = self.states.get(idx)?;
        st.probe_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| HalfOpenProbeGuard(Arc::clone(st)))
    }
    #[cfg(test)]
    pub(crate) fn claim_half_open_probe_for_test(&self, idx: usize) -> Option<HalfOpenProbeGuard> {
        self.try_claim_half_open_probe(idx)
    }
    #[inline]
    pub(crate) fn state_at(&self, idx: usize) -> Option<&Arc<TargetState>> {
        self.states.get(idx)
    }
    #[inline]
    pub(crate) fn index_of_state(&self, state: &Arc<TargetState>) -> Option<usize> {
        self.states.iter().position(|s| Arc::ptr_eq(s, state))
    }
    #[inline]
    pub(crate) fn should_failover_pinned(&self, idx: usize) -> bool {
        let n = self.states.len();
        if n <= 1 || idx >= n {
            return false;
        }
        if self.states[idx].failed_at_ms.load(Ordering::Acquire) == 0 {
            return false;
        }
        let now_ms = self.now_ms();
        // Fail over an unguarded UDP slot if any alternative backend is healthy or ready for an
        // unclaimed half-open probe, or if this backend itself is due for an unclaimed half-open
        // probe (so reconnecting establishes a bounded HalfOpenProbeGuard).
        (0..n).any(|j| {
            if j == idx {
                self.is_half_open_due(j, now_ms) && !self.states[j].probe_in_flight.load(Ordering::Acquire)
            } else {
                !self.is_in_cooldown(j, now_ms)
                    && !(self.is_half_open_due(j, now_ms) && self.states[j].probe_in_flight.load(Ordering::Acquire))
            }
        })
    }
    #[cfg(test)]
    pub(crate) fn is_target_cooled(&self, idx: usize) -> bool {
        self.is_in_cooldown(idx, self.now_ms())
    }
    #[cfg(test)]
    pub(crate) fn is_target_half_open(&self, idx: usize) -> bool {
        self.is_half_open_due(idx, self.now_ms())
    }
    pub(crate) fn hostname_addr_at(&self, target_idx: usize, sub_idx: usize) -> Option<SocketAddr> {
        match &self.states.get(target_idx)?.endpoint {
            TargetEndpoint::Literal(_) => None,
            TargetEndpoint::Hostname(e) => e.cached_addr_at(sub_idx),
        }
    }
    fn ordered_indices(&self, client_ip: Option<IpAddr>, tried: &AttemptedTargets) -> (usize, Vec<usize>, usize) {
        let (n, start, now_ms) = (self.states.len(), self.select_start_index(client_ip), self.now_ms());
        let (mut order, mut half_open, mut cooled) = (Vec::with_capacity(n), Vec::new(), Vec::new());
        for off in 0..n {
            let idx = (start + off) % n;
            if tried.contains(idx) {
                continue;
            }
            if n > 1 && self.is_in_cooldown(idx, now_ms) {
                cooled.push((idx, self.states[idx].failed_at_ms.load(Ordering::Acquire), off));
            } else if n > 1 && self.is_half_open_due(idx, now_ms) {
                if self.states[idx].probe_in_flight.load(Ordering::Acquire) {
                    // Another connection is already probing this recovering target; avoid thundering herd.
                    cooled.push((idx, self.states[idx].failed_at_ms.load(Ordering::Acquire), off));
                } else {
                    half_open.push((idx, off));
                }
            } else {
                order.push((idx, off));
            }
        }
        // Rank healthy targets for Latency / LeastConn adaptive traffic offloading.
        if order.len() > 1 && matches!(self.strategy, BalanceStrategy::Latency | BalanceStrategy::LeastConn) {
            let min_rtt = order
                .iter()
                .filter_map(|&(idx, _)| {
                    let r = self.states[idx].ewma_rtt_us.load(Ordering::Acquire);
                    (r > 0).then_some(r)
                })
                .min()
                .unwrap_or(EWMA_RTT_DEFAULT_US)
                .max(EWMA_RTT_MIN_US);
            let is_lat = self.strategy == BalanceStrategy::Latency;
            order.sort_by_key(|&(idx, off)| {
                let w = u64::from(self.weights[idx].max(1));
                let load = (self.states[idx].in_flight.load(Ordering::Acquire) as u64).saturating_add(1);
                let rtt = self.states[idx].ewma_rtt_us.load(Ordering::Acquire);
                let eff_rtt = if rtt == 0 { min_rtt } else { rtt.max(EWMA_RTT_MIN_US) };
                if is_lat {
                    (eff_rtt.saturating_mul(load) / w, load, off)
                } else {
                    (load.saturating_mul(1000) / w, eff_rtt, off)
                }
            });
        }
        let mut flat = Vec::with_capacity(order.len() + half_open.len() + cooled.len());
        match self.strategy {
            BalanceStrategy::Latency | BalanceStrategy::LeastConn => {
                // Prioritize due unclaimed half-open target(s) ahead of healthy targets so a SINGLE
                // connection claims HalfOpenProbeGuard and restores a recovered backend to the pool,
                // while all concurrent connections route immediately to the best healthy target.
                if !half_open.is_empty() {
                    half_open.sort_by_key(|&(_, off)| off);
                    flat.extend(half_open.into_iter().map(|(idx, _)| idx));
                }
                flat.extend(order.into_iter().map(|(idx, _)| idx));
            }
            _ => {
                // Keep unclaimed half-open targets in their natural rotation order (`off`) so
                // RoundRobin/Random/IpHash probe a recovered target as soon as traffic selects it
                // (with single-probe exclusion), while Fallback preserves sticky active target.
                if !half_open.is_empty() {
                    let mut merged: Vec<(usize, usize)> = order.into_iter().chain(half_open).collect();
                    merged.sort_by_key(|&(_, off)| off);
                    flat.extend(merged.into_iter().map(|(idx, _)| idx));
                } else {
                    flat.extend(order.into_iter().map(|(idx, _)| idx));
                }
            }
        }
        let healthy_len = flat.len();
        if cooled.len() > 1 {
            cooled.sort_by_key(|&(idx, ts, off)| (ts, idx == start, off));
        }
        flat.extend(cooled.into_iter().map(|(idx, _, _)| idx));
        (start, flat, healthy_len)
    }
    pub(crate) fn resolve_next_addr_for_connect(
        self: &Arc<Self>,
        client_ip: Option<IpAddr>,
        tried: &AttemptedTargets,
        stop: &AtomicBool,
        cold_wait: Duration,
    ) -> Option<(SocketAddr, usize, Option<HalfOpenProbeGuard>)> {
        if self.states.is_empty() || stop.load(Ordering::Acquire) {
            return None;
        }
        let now_ms = self.now_ms();
        let (_, order, _) = self.ordered_indices(client_ip, tried);
        let mut deferred_busy: Option<usize> = None;
        for idx in order {
            let mut probe_guard = None;
            if self.states.len() > 1 && self.is_half_open_due(idx, now_ms) {
                match self.try_claim_half_open_probe(idx) {
                    Some(g) => probe_guard = Some(g),
                    None => {
                        deferred_busy.get_or_insert(idx);
                        continue;
                    }
                }
            }
            let addr = match &self.states.get(idx)?.endpoint {
                TargetEndpoint::Literal(a) => Some(*a),
                TargetEndpoint::Hostname(e) => e.resolve(stop, cold_wait, !cold_wait.is_zero()).first().copied(),
            };
            if let Some(a) = addr {
                return Some((a, idx, probe_guard));
            }
        }
        if let Some(idx) = deferred_busy {
            let addr = match &self.states.get(idx)?.endpoint {
                TargetEndpoint::Literal(a) => Some(*a),
                TargetEndpoint::Hostname(e) => e.resolve(stop, cold_wait, !cold_wait.is_zero()).first().copied(),
            };
            if let Some(a) = addr {
                return Some((a, idx, None));
            }
        }
        None
    }
    #[cfg(test)]
    pub(crate) fn resolve_next_addr(
        &self,
        client_ip: Option<IpAddr>,
        tried_mask: u64,
        stop: &AtomicBool,
        cold_wait: Duration,
    ) -> Option<(SocketAddr, usize)> {
        if self.states.is_empty() || stop.load(Ordering::Acquire) {
            return None;
        }
        let tried = AttemptedTargets::from_mask(tried_mask);
        for idx in self.ordered_indices(client_ip, &tried).1 {
            let addr = match &self.states.get(idx)?.endpoint {
                TargetEndpoint::Literal(a) => Some(*a),
                TargetEndpoint::Hostname(e) => e.resolve(stop, cold_wait, !cold_wait.is_zero()).first().copied(),
            };
            if let Some(a) = addr {
                return Some((a, idx));
            }
        }
        None
    }
    pub(crate) fn connect_udp(
        self: &Arc<Self>,
        client_ip: Option<IpAddr>,
        stop: &AtomicBool,
        mark: u32,
        iface: &str,
    ) -> io::Result<(UdpSocket, usize, Option<HalfOpenProbeGuard>, SocketAddr, u64)> {
        let empty = AttemptedTargets::default();
        let (start, order, healthy_len) = self.ordered_indices(client_ip, &empty);
        let now_ms = self.now_ms();
        let mut last = io::Error::new(io::ErrorKind::AddrNotAvailable, "no target");
        let stopped_err = || io::Error::new(io::ErrorKind::Interrupted, "guard stopped");
        for (pos, idx) in order.into_iter().enumerate() {
            if stop.load(Ordering::Acquire) {
                return Err(stopped_err());
            }
            let was_half_open = self.states.len() > 1 && self.is_half_open_due(idx, now_ms);
            let probe_guard = if was_half_open {
                match self.try_claim_half_open_probe(idx) {
                    Some(g) => Some(g),
                    None if pos < healthy_len => continue,
                    None => None,
                }
            } else {
                None
            };
            let res = match &self.states[idx].endpoint {
                TargetEndpoint::Literal(a) => {
                    let norm = SocketAddr::new(normalize_target_ip(a.ip()), a.port());
                    connect_udp_addr(norm, mark, iface).map(|u| (u, norm, 0u64))
                }
                TargetEndpoint::Hostname(e) => {
                    let mut err = io::Error::new(io::ErrorKind::AddrNotAvailable, "no resolved address");
                    let mut ok = None;
                    let (addrs, gen) = e.resolve_with_gen(stop, UDP_DNS_COLD_WAIT, false);
                    for &a in addrs.iter() {
                        if stop.load(Ordering::Acquire) {
                            return Err(stopped_err());
                        }
                        match connect_udp_addr(a, mark, iface) {
                            Ok(u) => {
                                ok = Some((u, a, gen));
                                break;
                            }
                            Err(e) => err = e,
                        }
                    }
                    ok.ok_or(err)
                }
            };
            match res {
                Ok((sock, upstream_addr, dns_gen)) => {
                    // UDP connect(2) is purely local and never proves remote reachability; wait for
                    // an actual reply in drain_replies before calling mark_healthy, and only update
                    // Fallback active when shifting to a known-healthy target (never a speculative
                    // half-open probe or a cooled backend).
                    if self.strategy == BalanceStrategy::Fallback && !was_half_open && pos < healthy_len && idx != start
                    {
                        self.active.store(idx, Ordering::Release);
                    }
                    return Ok((sock, idx, probe_guard, upstream_addr, dns_gen));
                }
                Err(e) => {
                    if !stop.load(Ordering::Acquire) {
                        self.mark_failed(idx);
                    }
                    last = e;
                }
            }
        }
        Err(last)
    }
}

#[repr(align(64))]
pub(crate) struct AlignedCounter(pub(crate) AtomicU64);

pub(crate) struct GuardRuntimeInner {
    pub(crate) rule: GuardRuleSpec,
    targets: RwLock<Arc<FailoverTargets>>,
    udp_targets: RwLock<Arc<FailoverTargets>>,
    pub(crate) stop: AtomicBool,
    pub(crate) rates: GuardRateHandle,
    has_ip_limit: AtomicBool,
    ip_limiter: OnceLock<ShardedIpRateLimiter>,
    pub(crate) conn_limiter: Arc<ConnLimiter>,
    pub(crate) half_close_timeout: Duration,
    pub(crate) udp_probe_timeout: Duration,
    udp_expect_reply: AtomicBool,
    pub(crate) traffic_in: AlignedCounter,
    pub(crate) traffic_out: AlignedCounter,
    pub(crate) traffic_conns: AlignedCounter,
    emitter: EventEmitter,
    cooldown: Arc<BlockCooldown>,
}
pub(crate) type GuardRuntime = Arc<GuardRuntimeInner>;

impl GuardRuntimeInner {
    #[cfg(test)]
    pub(crate) fn new_for_test(rule: GuardRuleSpec) -> GuardRuntime {
        let targets = RwLock::new(Arc::new(FailoverTargets::from_rule(&rule)));
        let udp_targets = RwLock::new(Arc::new(FailoverTargets::from_rule(&rule)));
        let udp_expect_reply = AtomicBool::new(rule.udp_expect_reply);
        Arc::new(Self {
            rule,
            targets,
            udp_targets,
            stop: AtomicBool::new(false),
            rates: GuardRateHandle::new(Arc::new(RateLimiterRegistry::new())),
            has_ip_limit: AtomicBool::new(false),
            ip_limiter: OnceLock::new(),
            conn_limiter: ConnLimiter::new(16),
            half_close_timeout: Duration::from_secs(5),
            udp_probe_timeout: Duration::from_secs(3),
            udp_expect_reply,
            traffic_in: AlignedCounter(AtomicU64::new(0)),
            traffic_out: AlignedCounter(AtomicU64::new(0)),
            traffic_conns: AlignedCounter(AtomicU64::new(0)),
            emitter: Arc::new(|_| {}),
            cooldown: Arc::new(BlockCooldown::new()),
        })
    }
    #[inline]
    pub(crate) fn targets_snapshot(&self) -> Arc<FailoverTargets> {
        Arc::clone(&read_unpoison(&self.targets))
    }
    #[inline]
    pub(crate) fn udp_targets_snapshot(&self) -> Arc<FailoverTargets> {
        Arc::clone(&read_unpoison(&self.udp_targets))
    }
    #[inline]
    pub(crate) fn udp_expect_reply(&self) -> bool {
        self.udp_expect_reply.load(Ordering::Acquire)
    }
    pub(crate) fn update_targets(&self, rule: &GuardRuleSpec) {
        self.udp_expect_reply.store(rule.udp_expect_reply, Ordering::Release);
        {
            let mut guard = write_unpoison(&self.targets);
            *guard = Arc::new(FailoverTargets::from_rule_preserving(rule, &guard));
        }
        {
            let mut guard = write_unpoison(&self.udp_targets);
            *guard = Arc::new(FailoverTargets::from_rule_preserving(rule, &guard));
        }
    }
    pub(crate) fn emit_blocked(&self, proto: &'static str) {
        if self.cooldown.should_emit(self.rule.rule_id, proto) {
            (self.emitter)(format_blocked(self.rule.rule_id, self.rule.tunnel_id, self.rule.listen_port, proto));
        }
    }
    #[inline]
    pub(crate) fn allow_ip(&self, ip: IpAddr, cost: u64) -> bool {
        !self.has_ip_limit.load(Ordering::Acquire) || self.ip_limiter.get().is_none_or(|lim| lim.allow(ip, cost))
    }
    fn apply_rates(&self, rule: &GuardRuleSpec) {
        let per_ip = rule.rate_limit_scope.trim().eq_ignore_ascii_case("per-ip");
        let scope =
            if per_ip { format!("guard:{}:{}", rule.rule_id, rule.listen_port) } else { rule.normalized_rate_scope() };
        self.rates.update(scope, rule.limit_in, rule.limit_out);
        if rule.limit_in > 0 && per_ip {
            let (rate, burst) = (rule.limit_in as u64, rate_burst(rule.limit_in) as u64);
            self.ip_limiter.get_or_init(|| ShardedIpRateLimiter::new(rate, burst)).reconfigure(rate, burst);
            self.has_ip_limit.store(true, Ordering::Release);
        } else {
            self.has_ip_limit.store(false, Ordering::Release);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn bind_worker_sockets<T>(
    proto: &str,
    bind: &str,
    port: u16,
    total_rules: usize,
    #[cfg(target_os = "linux")] reuseport: fn(&str, u16, usize) -> io::Result<Vec<T>>,
    dual: fn(u16) -> io::Result<T>,
    single: fn(&str) -> io::Result<T>,
    prep: fn(&T) -> io::Result<()>,
) -> Result<Vec<T>, String> {
    let bind_one = || -> Result<Vec<T>, String> {
        let s = if !bind.is_empty() {
            let addr = format_host_port(bind, port);
            single(&addr).map_err(|e| format!("{} listen {}: {}", proto, addr, e))?
        } else {
            match dual(port) {
                Ok(s) => s,
                Err(e) if !matches!(e.kind(), io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied) => {
                    single(&format!("0.0.0.0:{}", port))
                        .map_err(|fe| format!("{} listen [::]:{} ({}); 0.0.0.0: {}", proto, port, e, fe))?
                }
                Err(e) => return Err(format!("{} listen [::]:{}: {}", proto, port, e)),
            }
        };
        prep(&s).map_err(|e| format!("{} nonblocking {}: {}", proto, port, e))?;
        Ok(vec![s])
    };
    #[cfg(target_os = "linux")]
    {
        let cores = thread::available_parallelism().map_or(1, |n| n.get());
        let w = worker_count_for_rules(cores, total_rules);
        if port > 0 && w > 1 {
            return match reuseport(bind, port, w) {
                Ok(s) => Ok(s),
                Err(e) if matches!(e.kind(), io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied) => {
                    Err(format!("{} listen {}: {}", proto, port, e))
                }
                Err(_) => bind_one(),
            };
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = total_rules;
    bind_one()
}

pub struct GuardServer {
    rt: GuardRuntime,
    listener_sig: String,
    target_sig: String,
    wake: Arc<WakePipe>,
    handles: Vec<thread::JoinHandle<()>>,
    epoch: String,
    #[cfg(all(target_os = "linux", test))]
    udp_listener_marks: Vec<u32>,
}

impl GuardServer {
    #[allow(clippy::too_many_arguments)]
    fn start(
        rule: GuardRuleSpec,
        total_rules: usize,
        registry: Arc<RateLimiterRegistry>,
        conn_limiter: Arc<ConnLimiter>,
        half_close_timeout: Duration,
        udp_probe_timeout: Duration,
        emitter: EventEmitter,
        cooldown: Arc<BlockCooldown>,
    ) -> Result<Self, String> {
        let clean_bind = clean_host(&rule.bind_address);
        let prep_udp = |s: &UdpSocket| {
            set_udp_socket_buffers(s.as_raw_fd());
            s.set_nonblocking(true)
        };
        let tcp_lns = rule
            .tcp_enabled()
            .then(|| {
                bind_worker_sockets(
                    "tcp",
                    clean_bind,
                    rule.listen_port,
                    total_rules,
                    #[cfg(target_os = "linux")]
                    bind_tcp_reuseport_listeners,
                    bind_tcp_dual_stack,
                    |a| TcpListener::bind(a),
                    |l| l.set_nonblocking(true),
                )
            })
            .transpose()?;
        let udp_socks = rule
            .udp_enabled()
            .then(|| {
                bind_worker_sockets(
                    "udp",
                    clean_bind,
                    rule.listen_port,
                    total_rules,
                    #[cfg(target_os = "linux")]
                    bind_udp_reuseport_sockets,
                    bind_udp_dual_stack,
                    |a| UdpSocket::bind(a),
                    prep_udp,
                )
            })
            .transpose()?;
        let wake = Arc::new(WakePipe::new().map_err(|e| e.to_string())?);
        let (listener_sig, target_sig) = (rule.listener_signature(), rule.target_routing_signature());
        let targets = RwLock::new(Arc::new(FailoverTargets::from_rule(&rule)));
        let udp_targets = RwLock::new(Arc::new(FailoverTargets::from_rule(&rule)));
        let udp_expect_reply = AtomicBool::new(rule.udp_expect_reply);
        let rt: GuardRuntime = Arc::new(GuardRuntimeInner {
            rule,
            targets,
            udp_targets,
            stop: AtomicBool::new(false),
            rates: GuardRateHandle::new(registry),
            has_ip_limit: AtomicBool::new(false),
            ip_limiter: OnceLock::new(),
            conn_limiter,
            half_close_timeout,
            udp_probe_timeout,
            udp_expect_reply,
            traffic_in: AlignedCounter(AtomicU64::new(0)),
            traffic_out: AlignedCounter(AtomicU64::new(0)),
            traffic_conns: AlignedCounter(AtomicU64::new(0)),
            emitter,
            cooldown,
        });
        rt.apply_rates(&rt.rule);

        let mut srv = Self {
            rt: rt.clone(),
            listener_sig,
            target_sig,
            wake: wake.clone(),
            handles: Vec::new(),
            epoch: next_epoch(),
            #[cfg(all(target_os = "linux", test))]
            udp_listener_marks: Vec::new(),
        };
        if let Some(lns) = tcp_lns {
            let (wn, cap_total) = (lns.len().max(1), rt.conn_limiter.max.max(1));
            for (idx, ln) in lns.into_iter().enumerate() {
                let (rt_c, wake_c, cap) =
                    (rt.clone(), wake.clone(), (cap_total / wn).max(1) + usize::from(idx < (cap_total % wn)));
                srv.spawn_worker("tcp", move || crate::epoll_proxy::serve_tcp_epoll(ln, wake_c, rt_c, cap))?;
            }
        }
        if let Some(socks) = udp_socks {
            let wcap = (UDP_MAX_SESSIONS / socks.len().max(1)).max(256);
            for sock in socks {
                configure_justforward_udp_socket(sock.as_raw_fd(), rt.rule.mark_value, "", false);
                #[cfg(all(target_os = "linux", test))]
                if let Ok(m) = crate::ebpf_sockmap::get_socket_mark(sock.as_raw_fd()) {
                    srv.udp_listener_marks.push(m);
                }
                let (rt_c, wake_c) = (rt.clone(), wake.clone());
                srv.spawn_worker("udp", move || serve_udp(sock, wake_c, rt_c, wcap))?;
            }
        }
        Ok(srv)
    }

    fn spawn_worker(&mut self, tag: &str, f: impl FnOnce() + Send + 'static) -> Result<(), String> {
        match thread::Builder::new().stack_size(WORKER_THREAD_STACK_SIZE).spawn(f) {
            Ok(h) => {
                self.handles.push(h);
                Ok(())
            }
            Err(e) => {
                self.stop();
                Err(format!("spawn {}: {}", tag, e))
            }
        }
    }

    fn stats(&self) -> GuardTrafficStat {
        let running = !self.rt.stop.load(Ordering::Acquire);
        GuardTrafficStat {
            rule_id: self.rt.rule.rule_id,
            listen_port: self.rt.rule.listen_port,
            protocol: self.rt.rule.normalized_protocol().to_string(),
            tcp_ready: self.rt.rule.tcp_enabled() && running,
            udp_ready: self.rt.rule.udp_enabled() && running,
            bytes_in: self.rt.traffic_in.0.load(Ordering::Relaxed),
            bytes_out: self.rt.traffic_out.0.load(Ordering::Relaxed),
            connections: self.rt.traffic_conns.0.load(Ordering::Relaxed),
            epoch: self.epoch.clone(),
        }
    }

    fn stop(&mut self) {
        self.rt.stop.store(true, Ordering::Release);
        self.wake.wake();
        self.rt.rates.close();
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

impl Drop for GuardServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn rules_listen_conflict(a: &GuardRuleSpec, b: &GuardRuleSpec) -> Option<&'static str> {
    let (tcp_ov, udp_ov) = (a.tcp_enabled() && b.tcp_enabled(), a.udp_enabled() && b.udp_enabled());
    if a.rule_id == b.rule_id || a.listen_port != b.listen_port || (!tcp_ov && !udp_ov) {
        return None;
    }
    fn scope(raw: &str) -> Result<Option<IpAddr>, &str> {
        let c = clean_host(raw);
        if c.is_empty() {
            return Ok(None);
        }
        c.parse::<IpAddr>()
            .map(|ip| match normalize_target_ip(ip) {
                IpAddr::V6(v6) if v6.is_unspecified() => None,
                norm => Some(norm),
            })
            .map_err(|_| c)
    }
    let conflict = match (scope(&a.bind_address), scope(&b.bind_address)) {
        (Ok(None), _) | (_, Ok(None)) => true,
        (Ok(Some(IpAddr::V4(x))), Ok(Some(IpAddr::V4(y)))) => x.is_unspecified() || y.is_unspecified() || x == y,
        (Ok(Some(IpAddr::V6(x))), Ok(Some(IpAddr::V6(y)))) => x == y,
        (Err(x), Err(y)) => x.eq_ignore_ascii_case(y),
        _ => false,
    };
    conflict.then_some(match (tcp_ov, udp_ov) {
        (true, true) => "tcp+udp",
        (true, false) => "tcp",
        _ => "udp",
    })
}

pub struct GuardManager {
    registry: Arc<RateLimiterRegistry>,
    conn_limiter: Arc<ConnLimiter>,
    half_close_timeout: Duration,
    udp_probe_timeout: Duration,
    emitter: EventEmitter,
    cooldown: Arc<BlockCooldown>,
    servers: HashMap<String, GuardServer>,
}

impl GuardManager {
    pub fn new(emitter: EventEmitter) -> Self {
        Self::with_limits(emitter, default_max_tcp_conns(), HALF_CLOSE_DRAIN_TIMEOUT)
    }
    pub(crate) fn with_limits(emitter: EventEmitter, max_tcp_conns: usize, half_close_timeout: Duration) -> Self {
        Self {
            registry: Arc::new(RateLimiterRegistry::new()),
            conn_limiter: ConnLimiter::new(max_tcp_conns),
            half_close_timeout,
            udp_probe_timeout: UDP_HALF_OPEN_PROBE_TIMEOUT,
            emitter,
            cooldown: Arc::new(BlockCooldown::new()),
            servers: HashMap::new(),
        }
    }
    #[cfg(test)]
    pub(crate) fn set_udp_probe_timeout(&mut self, timeout: Duration) {
        self.udp_probe_timeout = timeout;
    }
    #[cfg(test)]
    pub(crate) fn active_tcp_conns(&self) -> usize {
        self.conn_limiter.active()
    }
    #[cfg(test)]
    pub(crate) fn active_target_index(&self, guard_id: &str) -> Option<usize> {
        self.targets_snapshot_for(guard_id).map(|ts| ts.active_index())
    }
    #[cfg(test)]
    pub(crate) fn targets_snapshot_for(&self, guard_id: &str) -> Option<Arc<FailoverTargets>> {
        self.servers.get(guard_id).map(|s| {
            if !s.rt.rule.tcp_enabled() && s.rt.rule.udp_enabled() {
                s.rt.udp_targets_snapshot()
            } else {
                s.rt.targets_snapshot()
            }
        })
    }
    #[cfg(test)]
    pub(crate) fn udp_targets_snapshot_for(&self, guard_id: &str) -> Option<Arc<FailoverTargets>> {
        self.servers.get(guard_id).map(|s| s.rt.udp_targets_snapshot())
    }
    #[cfg(test)]
    pub(crate) fn replace_targets_for(&self, guard_id: &str, targets: Arc<FailoverTargets>) {
        if let Some(s) = self.servers.get(guard_id) {
            if !s.rt.rule.tcp_enabled() && s.rt.rule.udp_enabled() {
                *write_unpoison(&s.rt.udp_targets) = targets;
            } else {
                *write_unpoison(&s.rt.targets) = targets;
            }
        }
    }
    #[cfg(all(target_os = "linux", test))]
    pub(crate) fn udp_listener_marks_for(&self, guard_id: &str) -> Option<Vec<u32>> {
        self.servers.get(guard_id).map(|s| s.udp_listener_marks.clone())
    }

    pub fn apply(&mut self, rules: Vec<GuardRuleSpec>) -> (Vec<String>, Option<String>) {
        let had_servers = !self.servers.is_empty();
        let (mut deduped, mut first_err) = (HashMap::with_capacity(rules.len()), None);
        for rule in rules {
            if rule.rule_id > 0
                && rule.listen_port > 0
                && !clean_host(&rule.target_ip).is_empty()
                && rule.target_port > 0
            {
                deduped.insert(rule.guard_id(), (rule.listener_signature(), rule));
            }
        }
        // Track C (C-09): reject distinct rule_ids binding overlapping (addr/port, protocol), prioritizing active guards.
        let mut candidates: Vec<_> = deduped.into_iter().collect();
        candidates
            .sort_by(|(a, _), (b, _)| (!self.servers.contains_key(a), a).cmp(&(!self.servers.contains_key(b), b)));
        let mut wanted = Vec::<(String, String, GuardRuleSpec)>::with_capacity(candidates.len());
        for (id, (lsig, rule)) in candidates {
            if let Err(e) = rule.validate_balance_strategy() {
                first_err.get_or_insert(e);
                continue;
            }
            if let Some((owner_id, proto)) =
                wanted.iter().find_map(|(_, _, ex)| rules_listen_conflict(ex, &rule).map(|p| (ex.rule_id, p)))
            {
                first_err.get_or_insert_with(|| {
                    format!(
                        "listen conflict: rule {} conflicts with rule {} on {} {}",
                        rule.rule_id,
                        owner_id,
                        proto,
                        format_host_port(&rule.bind_address, rule.listen_port)
                    )
                });
                continue;
            }
            wanted.push((id, lsig, rule));
        }
        // Drop stale or listener-incompatible guards first; target/balance changes hot-swap in-place without drops.
        self.servers.retain(|id, srv| wanted.iter().any(|(wid, wlsig, _)| wid == id && wlsig == &srv.listener_sig));
        wanted.sort_by(|a, b| a.0.cmp(&b.0));
        let total_rules = wanted.len();
        for (id, _, rule) in wanted {
            if let Some(existing) = self.servers.get_mut(&id) {
                existing.rt.apply_rates(&rule);
                let next_tsig = rule.target_routing_signature();
                if existing.target_sig != next_tsig {
                    existing.rt.update_targets(&rule);
                    existing.target_sig = next_tsig;
                }
                continue;
            }
            match GuardServer::start(
                rule,
                total_rules,
                self.registry.clone(),
                self.conn_limiter.clone(),
                self.half_close_timeout,
                self.udp_probe_timeout,
                self.emitter.clone(),
                self.cooldown.clone(),
            ) {
                Ok(srv) => {
                    self.servers.insert(id, srv);
                }
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        if self.servers.capacity() > 64 && self.servers.len() * 4 < self.servers.capacity() {
            self.servers.shrink_to_fit();
        }
        if had_servers && self.servers.is_empty() {
            self.cooldown.clear();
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
        self.servers.clear();
        if self.servers.capacity() > 64 {
            self.servers.shrink_to_fit();
        }
        self.cooldown.clear();
    }
}

impl Drop for GuardManager {
    fn drop(&mut self) {
        self.stop_all();
    }
}

pub(crate) fn format_host_port(host: &str, port: u16) -> String {
    let h = clean_host(host);
    if h.is_empty() {
        format!("[::]:{}", port)
    } else if h.contains(':') {
        format!("[{}]:{}", h, port)
    } else {
        format!("{}:{}", h, port)
    }
}
#[inline]
pub(crate) fn next_accept_backoff_ms(cur_ms: i32) -> i32 {
    if cur_ms < 5 {
        5
    } else {
        cur_ms.saturating_mul(2).min(1000)
    }
}

struct UdpSlotRoute {
    upstream_addr: SocketAddr,
    dns_gen: u64,
    targets: Option<Arc<FailoverTargets>>,
    target_idx: usize,
    probe_guard: Option<HalfOpenProbeGuard>,
    probe_timeout: Duration,
}

struct UdpSlot<S = UdpSocket> {
    client_addr: SocketAddr,
    upstream: S,
    upstream_fd: RawFd,
    upstream_addr: SocketAddr,
    dns_gen: u64,
    targets: Option<Arc<FailoverTargets>>,
    target_idx: usize,
    probe_guard: Option<HalfOpenProbeGuard>,
    probe_deadline: Option<Instant>,
    pending_tx_at: Option<Instant>,
    first_unanswered_at: Option<Instant>,
    last_active: Instant,
    transient_errs: u8,
    lru_link: ListLink,
}
impl<S> UdpSlot<S> {
    #[inline]
    fn lru_link_mut(&mut self) -> &mut ListLink {
        &mut self.lru_link
    }
}

#[inline]
fn pack_udp_token(key: SlabKey) -> u64 {
    ((key.gen as u64) << 32) | (key.idx as u64 & 0xffff_ffff)
}
#[inline]
fn unpack_udp_token(token: u64) -> SlabKey {
    SlabKey { idx: (token & 0xffff_ffff) as usize, gen: (token >> 32) as u32 }
}

pub(crate) struct UdpSessionTable<S = UdpSocket> {
    slab: GenSlab<UdpSlot<S>>,
    by_client: HashMap<SocketAddr, SlabKey>,
    lru: ListHead,
    probe_keys: Vec<SlabKey>,
}

impl<S> UdpSessionTable<S> {
    pub(crate) fn new() -> Self {
        Self { slab: GenSlab::new(0), by_client: HashMap::new(), lru: ListHead::EMPTY, probe_keys: Vec::new() }
    }
    #[inline]
    pub(crate) fn active_count(&self) -> usize {
        self.slab.len()
    }
    #[inline]
    pub(crate) fn has_active_probes(&self) -> bool {
        !self.probe_keys.is_empty()
    }
    #[inline]
    pub(crate) fn next_probe_deadline(&self) -> Option<Instant> {
        self.probe_keys.iter().filter_map(|&k| self.slab.get(k)?.probe_deadline).min()
    }
    #[cfg(test)]
    pub(crate) fn lookup(&self, client_addr: &SocketAddr) -> Option<SlabKey> {
        self.by_client.get(client_addr).copied()
    }
    #[cfg(test)]
    pub(crate) fn slot_client_addr(&self, key: SlabKey) -> Option<SocketAddr> {
        self.slab.get(key).map(|s| s.client_addr)
    }
    pub(crate) fn touch(&mut self, key: SlabKey, now: Instant) {
        if let Some(slot) = self.slab.get_mut(key) {
            slot.last_active = now;
            self.slab.list_move_to_tail(&mut self.lru, key.idx, UdpSlot::lru_link_mut);
        }
    }
    pub(crate) fn mark_reply_received(&mut self, key: SlabKey) {
        if let Some(slot) = self.slab.get_mut(key) {
            slot.transient_errs = 0;
            slot.pending_tx_at = None;
            slot.first_unanswered_at = None;
            let had_deadline = slot.probe_deadline.take().is_some();
            let had_guard = slot.probe_guard.take().is_some();
            if had_deadline || had_guard {
                if let Some(pos) = self.probe_keys.iter().position(|&k| k == key) {
                    self.probe_keys.swap_remove(pos);
                }
            }
        }
    }
    pub(crate) fn mark_unanswered_tx(
        &mut self,
        key: SlabKey,
        now: Instant,
        track_reply_deadline: bool,
        probe_timeout: Duration,
    ) {
        if let Some(slot) = self.slab.get_mut(key) {
            if slot.pending_tx_at.is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(5)) {
                slot.pending_tx_at = Some(now);
            }
            if track_reply_deadline && slot.probe_guard.is_none() {
                // Preserve the timestamp of the first unanswered datagram sent under the reply
                // contract until an upstream reply arrives.
                let first_tx = *slot.first_unanswered_at.get_or_insert(now);
                if slot.probe_deadline.is_none() {
                    slot.probe_deadline = Some(first_tx + probe_timeout);
                    if !self.probe_keys.contains(&key) {
                        self.probe_keys.push(key);
                    }
                }
            } else if !track_reply_deadline && slot.probe_guard.is_none() {
                slot.first_unanswered_at = None;
            }
        }
    }
    fn settle_one_way_probes(&mut self, now: Instant) {
        let mut i = 0usize;
        while i < self.probe_keys.len() {
            let key = self.probe_keys[i];
            match self.slab.get_mut(key) {
                Some(s) if s.probe_guard.is_some() && s.probe_deadline.is_some_and(|dl| now < dl) => i += 1,
                Some(s) => {
                    // A one-way probe needs no reply. Explicit socket errors are handled by note_err.
                    if s.probe_guard.is_some() {
                        if let Some(ts) = &s.targets {
                            ts.mark_healthy(s.target_idx);
                        }
                        s.probe_guard = None;
                    }
                    s.probe_deadline = None;
                    s.first_unanswered_at = None;
                    self.probe_keys.swap_remove(i);
                }
                None => {
                    self.probe_keys.swap_remove(i);
                }
            }
        }
    }
    fn evict_inner(&mut self, key: SlabKey, fail_pending_probe: bool, mut on_del: impl FnMut(RawFd)) -> bool {
        if self.slab.get(key).is_none() {
            return false;
        }
        self.slab.list_unlink(&mut self.lru, key.idx, UdpSlot::lru_link_mut);
        let Some(mut entry) = self.slab.remove(key) else {
            return false;
        };
        if entry.probe_deadline.is_some() || entry.probe_guard.is_some() {
            if let Some(pos) = self.probe_keys.iter().position(|&k| k == key) {
                self.probe_keys.swap_remove(pos);
            }
            if fail_pending_probe && (entry.probe_guard.is_some() || entry.probe_deadline.is_some()) {
                if let Some(ts) = entry.targets.as_ref() {
                    // Mark failed BEFORE dropping probe_guard so probe_in_flight is released only
                    // after cooldown/backoff is recorded.
                    ts.mark_failed(entry.target_idx);
                }
            }
            entry.probe_guard = None;
        }
        if self.by_client.get(&entry.client_addr).copied() == Some(key) {
            self.by_client.remove(&entry.client_addr);
        }
        on_del(entry.upstream_fd);
        drop(entry);
        self.compact_if_needed();
        true
    }
    pub(crate) fn evict(&mut self, key: SlabKey, on_del: impl FnMut(RawFd)) -> bool {
        self.evict_inner(key, false, on_del)
    }
    pub(crate) fn evict_failing_probe(&mut self, key: SlabKey, on_del: impl FnMut(RawFd)) -> bool {
        self.evict_inner(key, true, on_del)
    }
    pub(crate) fn evict_oldest_at(&mut self, now: Instant, expect_silent_failover: bool, on_del: impl FnMut(RawFd)) {
        if let Some(oldest) = self.oldest_key() {
            let expired_probe = expect_silent_failover
                && self.slab.get(oldest).is_some_and(|s| s.probe_deadline.is_some_and(|dl| now >= dl));
            self.evict_inner(oldest, expired_probe, on_del);
        }
    }
    #[inline]
    pub(crate) fn oldest_key(&self) -> Option<SlabKey> {
        self.slab.get_by_idx(self.lru.head_idx()?).map(|(k, _)| k)
    }
    pub(crate) fn compact_if_needed(&mut self) {
        if self.slab.is_empty() {
            self.lru = ListHead::EMPTY;
            self.probe_keys.clear();
        }
        if self.by_client.capacity() > 64 && self.by_client.len() * 4 < self.by_client.capacity() {
            self.by_client.shrink_to_fit();
        }
        if self.probe_keys.capacity() > 32 && self.probe_keys.len() * 4 < self.probe_keys.capacity() {
            self.probe_keys.shrink_to_fit();
        }
        self.slab.compact_if_needed();
    }
    #[cfg(test)]
    pub(crate) fn insert_with_fd_and_target(
        &mut self,
        client_addr: SocketAddr,
        upstream: S,
        upstream_fd: RawFd,
        target_idx: usize,
        now: Instant,
        on_del: impl FnMut(RawFd),
    ) -> SlabKey {
        self.insert_with_targets(
            client_addr,
            upstream,
            upstream_fd,
            None,
            target_idx,
            None,
            UDP_HALF_OPEN_PROBE_TIMEOUT,
            now,
            on_del,
        )
    }
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn insert_with_targets(
        &mut self,
        client_addr: SocketAddr,
        upstream: S,
        upstream_fd: RawFd,
        targets: Option<Arc<FailoverTargets>>,
        target_idx: usize,
        probe_guard: Option<HalfOpenProbeGuard>,
        probe_timeout: Duration,
        now: Instant,
        on_del: impl FnMut(RawFd),
    ) -> SlabKey {
        self.insert_slot(
            client_addr,
            upstream,
            upstream_fd,
            UdpSlotRoute {
                upstream_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                dns_gen: 0,
                targets,
                target_idx,
                probe_guard,
                probe_timeout,
            },
            now,
            on_del,
        )
    }
    fn insert_slot(
        &mut self,
        client_addr: SocketAddr,
        upstream: S,
        upstream_fd: RawFd,
        route: UdpSlotRoute,
        now: Instant,
        on_del: impl FnMut(RawFd),
    ) -> SlabKey {
        if let Some(&existing) = self.by_client.get(&client_addr) {
            self.evict(existing, on_del);
        }
        let probe_deadline = route.probe_guard.is_some().then(|| now + route.probe_timeout);
        let key = self.slab.insert(UdpSlot {
            client_addr,
            upstream,
            upstream_fd,
            upstream_addr: route.upstream_addr,
            dns_gen: route.dns_gen,
            targets: route.targets,
            target_idx: route.target_idx,
            probe_guard: route.probe_guard,
            probe_deadline,
            pending_tx_at: None,
            first_unanswered_at: None,
            last_active: now,
            transient_errs: 0,
            lru_link: ListLink::UNLINKED,
        });
        self.slab.list_push_tail(&mut self.lru, key.idx, UdpSlot::lru_link_mut);
        self.by_client.insert(client_addr, key);
        if probe_deadline.is_some() {
            self.probe_keys.push(key);
        }
        key
    }
}

pub(crate) fn connect_udp_addr(addr: SocketAddr, mark: u32, iface: &str) -> io::Result<UdpSocket> {
    let norm = SocketAddr::new(normalize_target_ip(addr.ip()), addr.port());
    let eff_iface = effective_egress_iface(norm.ip(), iface);
    connect_udp_with_fallback(norm, mark, eff_iface)
}

pub(crate) fn connect_udp_with_fallback(norm: SocketAddr, mark: u32, eff_iface: &str) -> io::Result<UdpSocket> {
    let dial = |ifn: &str| {
        connect_udp_with(norm, |fd| {
            set_udp_socket_buffers(fd);
            configure_justforward_udp_socket(fd, mark, ifn, true);
        })
    };
    dial(eff_iface).or_else(|e| if !eff_iface.is_empty() { dial("") } else { Err(e) })
}

enum UdpSend {
    Ok,
    ConnRefused,
    Stopped,
    Failed,
}

fn send_udp_batch_retry(
    tx: &mut UdpSendIo,
    sock: &UdpSocket,
    target: Option<SocketAddr>,
    payloads: &[&[u8]],
    counter: &AtomicU64,
    stop: &AtomicBool,
) -> UdpSend {
    let (mut sent, mut wb) = (0usize, 0u8);
    while sent < payloads.len() {
        match tx.send_batch(sock, target, &payloads[sent..]) {
            Ok((n, bytes)) => {
                if bytes > 0 {
                    counter.fetch_add(bytes as u64, Ordering::Relaxed);
                }
                if n == 0 {
                    break;
                }
                (sent, wb) = (sent + n, 0);
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock) => {
                if stop.load(Ordering::Acquire) {
                    return UdpSend::Stopped;
                }
                if e.kind() == io::ErrorKind::WouldBlock {
                    wb += 1;
                    if wb > 4 {
                        return UdpSend::Ok;
                    }
                    thread::yield_now();
                }
            }
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => return UdpSend::ConnRefused,
            Err(_) => return UdpSend::Failed,
        }
    }
    UdpSend::Ok
}

const UDP_DISPATCH_MAX: usize = 32;
const _: () = assert!(UDP_BATCH <= UDP_DISPATCH_MAX);

pub(crate) struct UdpWorker {
    poller: EventPoller,
    sock: UdpSocket,
    wake: Arc<WakePipe>,
    rt: GuardRuntime,
    table: UdpSessionTable,
    rx: Option<Box<UdpRecvIo>>,
    tx: UdpSendIo,
    last_pkt: Option<Instant>,
    max_sessions: usize,
    fd_backoff_ms: i32,
}

impl UdpWorker {
    #[cfg(test)]
    pub(crate) fn new_for_test(
        sock: UdpSocket,
        rule: GuardRuleSpec,
        targets: Arc<FailoverTargets>,
        udp_probe_timeout: Duration,
    ) -> io::Result<Self> {
        sock.set_nonblocking(true)?;
        let wake = Arc::new(WakePipe::new()?);
        let poller = init_poller(wake.read_fd(), sock.as_raw_fd())?;
        let rt: GuardRuntime = Arc::new(GuardRuntimeInner {
            rule: rule.clone(),
            targets: RwLock::new(Arc::clone(&targets)),
            udp_targets: RwLock::new(targets),
            stop: AtomicBool::new(false),
            rates: GuardRateHandle::new(Arc::new(RateLimiterRegistry::new())),
            has_ip_limit: AtomicBool::new(false),
            ip_limiter: OnceLock::new(),
            conn_limiter: ConnLimiter::new(16),
            half_close_timeout: HALF_CLOSE_DRAIN_TIMEOUT,
            udp_probe_timeout,
            udp_expect_reply: AtomicBool::new(rule.udp_expect_reply),
            traffic_in: AlignedCounter(AtomicU64::new(0)),
            traffic_out: AlignedCounter(AtomicU64::new(0)),
            traffic_conns: AlignedCounter(AtomicU64::new(0)),
            emitter: Arc::new(|_| {}),
            cooldown: Arc::new(BlockCooldown::new()),
        });
        rt.apply_rates(&rule);
        Ok(Self {
            poller,
            sock,
            wake,
            rt,
            table: UdpSessionTable::new(),
            rx: None,
            tx: UdpSendIo::new(),
            last_pkt: None,
            max_sessions: 64,
            fd_backoff_ms: 0,
        })
    }
    #[cfg(test)]
    pub(crate) fn drain_in_rate_burst_for_test(&self, bytes: usize) {
        let _ = self.rt.rates.wait(RateDirection::In, bytes, &self.rt.stop);
    }
    #[cfg(test)]
    pub(crate) fn session_key_for_test(&self, client: &SocketAddr) -> Option<SlabKey> {
        self.table.lookup(client)
    }
    fn stopped(&self) -> bool {
        self.rt.stop.load(Ordering::Acquire) || self.wake.is_woken()
    }
    fn note_err(&mut self, key: SlabKey, targets: Option<Arc<FailoverTargets>>, tidx: Option<usize>, hard: bool) {
        let multi_target = targets.as_ref().is_some_and(|ts| ts.len() > 1);
        let evict = hard
            || self.table.slab.get_mut(key).is_some_and(|s| {
                if s.probe_guard.is_some() {
                    // A half-open UDP probe receiving ICMP Port Unreachable (ECONNREFUSED) or any
                    // socket error is a definitive probe failure; fail fast instead of stalling
                    // probe_in_flight until UDP_HALF_OPEN_PROBE_TIMEOUT.
                    return true;
                }
                s.transient_errs = s.transient_errs.saturating_add(1);
                if multi_target {
                    true
                } else {
                    s.transient_errs > 5
                }
            });
        if evict {
            if let (Some(ts), Some(t)) = (targets, tidx) {
                ts.mark_failed(t);
            }
            self.table.evict(key, |fd| self.poller.del(fd));
        }
    }
    fn route_client_pkt(
        &mut self,
        addr: SocketAddr,
        len: usize,
        now: &mut Instant,
    ) -> Result<(Option<SlabKey>, Option<SlabKey>), bool> {
        if !self.rt.allow_ip(addr.ip(), len as u64) {
            return Ok((None, None));
        }
        let limited = self.rt.rates.has_limit(RateDirection::In);
        if !self.rt.rates.wait(RateDirection::In, len, &self.rt.stop) {
            return Err(false);
        }
        if limited {
            *now = Instant::now();
        }
        let targets = self.rt.udp_targets_snapshot();
        let expect_silent_failover =
            targets.strategy() == BalanceStrategy::Fallback && targets.len() > 1 && self.rt.udp_expect_reply();
        let mut replaced_key = None;
        if let Some(&k) = self.table.by_client.get(&addr) {
            enum ReuseAction {
                Keep,
                Evict,
                FailProbeAndEvict,
            }
            let mut clear_stale_deadline = false;
            let action = match self.table.slab.get_mut(k) {
                None => ReuseAction::Evict,
                Some(slot) => {
                    if expect_silent_failover
                        && slot.probe_guard.is_some()
                        && slot.probe_deadline.is_some_and(|dl| *now >= dl)
                    {
                        ReuseAction::FailProbeAndEvict
                    } else if slot.probe_guard.is_none()
                        && expect_silent_failover
                        && slot
                            .first_unanswered_at
                            .is_some_and(|t0| now.saturating_duration_since(t0) >= self.rt.udp_probe_timeout)
                    {
                        if slot.probe_deadline.is_none() {
                            slot.probe_deadline = Some(*now);
                        }
                        ReuseAction::FailProbeAndEvict
                    } else {
                        if slot.probe_guard.is_none() && !expect_silent_failover {
                            slot.first_unanswered_at = None;
                            if slot.probe_deadline.is_some() {
                                slot.probe_deadline = None;
                                clear_stale_deadline = true;
                            }
                        }
                        // Preserve live UDP flows across zero-drop hot reloads (scale-out/weight changes)
                        // when the pinned TargetState still exists in the current snapshot; evict immediately
                        // if the backend was removed/replaced or entered cooldown while alternatives exist.
                        let aligned = match slot.targets.as_ref() {
                            Some(old_ts) if Arc::ptr_eq(old_ts, &targets) => Some(slot.target_idx),
                            Some(old_ts) => old_ts
                                .state_at(slot.target_idx)
                                .and_then(|st| targets.index_of_state(st))
                                .inspect(|&new_idx| {
                                    slot.targets = Some(Arc::clone(&targets));
                                    slot.target_idx = new_idx;
                                }),
                            None => None,
                        };
                        match aligned {
                            None => ReuseAction::Evict,
                            Some(idx) if slot.probe_guard.is_none() && targets.should_failover_pinned(idx) => {
                                ReuseAction::Evict
                            }
                            Some(idx) => {
                                let mut keep = true;
                                if let Some(st) = targets.state_at(idx) {
                                    if let TargetEndpoint::Hostname(ref cached) = st.endpoint {
                                        cached.maybe_spawn_refresh(*now, &self.rt.stop);
                                        let cur_gen = cached.addrs_gen();
                                        if cur_gen != slot.dns_gen {
                                            let (present, checked_gen) =
                                                cached.contains_addr_with_gen(slot.upstream_addr);
                                            if present {
                                                slot.dns_gen = checked_gen;
                                            } else {
                                                keep = false;
                                            }
                                        }
                                    }
                                }
                                if keep {
                                    ReuseAction::Keep
                                } else {
                                    ReuseAction::Evict
                                }
                            }
                        }
                    }
                }
            };
            if clear_stale_deadline {
                if let Some(pos) = self.table.probe_keys.iter().position(|&pk| pk == k) {
                    self.table.probe_keys.swap_remove(pos);
                }
            }
            match action {
                ReuseAction::Keep => {
                    self.table.touch(k, *now);
                    return Ok((Some(k), None));
                }
                ReuseAction::Evict => {
                    self.table.evict(k, |fd| self.poller.del(fd));
                    replaced_key = Some(k);
                }
                ReuseAction::FailProbeAndEvict => {
                    self.table.evict_failing_probe(k, |fd| self.poller.del(fd));
                    replaced_key = Some(k);
                }
            }
        }
        let (mark, iface) = (self.rt.rule.mark_value, self.rt.rule.interface_name.as_str());
        let mut conn_res = targets.connect_udp(Some(addr.ip()), &self.rt.stop, mark, iface);
        if conn_res.as_ref().is_err_and(|e| matches!(e.raw_os_error(), Some(23 | 24))) {
            self.table.evict_oldest_at(*now, expect_silent_failover, |fd| self.poller.del(fd));
            conn_res = targets.connect_udp(Some(addr.ip()), &self.rt.stop, mark, iface);
        }
        let (up, target_idx, probe_guard, upstream_addr, dns_gen) = match conn_res {
            Ok(v) => v,
            Err(e) if matches!(e.raw_os_error(), Some(23 | 24)) => return Err(true),
            Err(_) => return Ok((None, replaced_key)),
        };
        if up.set_nonblocking(true).is_err() {
            return Ok((None, replaced_key));
        }
        if self.table.active_count() >= self.max_sessions {
            self.table.evict_oldest_at(*now, expect_silent_failover, |fd| self.poller.del(fd));
        }
        let up_fd = up.as_raw_fd();
        let k = self.table.insert_slot(
            addr,
            up,
            up_fd,
            UdpSlotRoute {
                upstream_addr,
                dns_gen,
                targets: Some(targets),
                target_idx,
                probe_guard,
                probe_timeout: self.rt.udp_probe_timeout,
            },
            *now,
            |fd| self.poller.del(fd),
        );
        if self.poller.add(up_fd, EV_IN | EV_ERR | EV_HUP, pack_udp_token(k)).is_err() {
            self.table.evict(k, |_| {});
            return Ok((None, replaced_key));
        }
        self.rt.traffic_conns.0.fetch_add(1, Ordering::Relaxed);
        Ok((Some(k), replaced_key))
    }

    pub(crate) fn dispatch_client_pkts(&mut self, pkts: &[(SocketAddr, &[u8])], now: &mut Instant) -> (bool, bool) {
        let (mut alive, mut fd_exhausted) = (true, false);
        for chunk in pkts.chunks(UDP_DISPATCH_MAX) {
            let (mut routed, mut rlen) = ([(SlabKey { idx: 0, gen: 0 }, 0usize); UDP_DISPATCH_MAX], 0usize);
            for (i, &(addr, data)) in chunk.iter().enumerate() {
                if self.stopped() {
                    alive = false;
                    break;
                }
                if data.is_empty() {
                    continue;
                }
                match self.route_client_pkt(addr, data.len(), now) {
                    Ok((Some(k), replaced)) => {
                        if let Some(old_k) = replaced {
                            for entry in &mut routed[..rlen] {
                                if entry.0 == old_k {
                                    entry.0 = k;
                                }
                            }
                        }
                        routed[rlen] = (k, i);
                        rlen += 1;
                    }
                    Ok((None, _)) => {}
                    Err(true) => {
                        fd_exhausted = true;
                        break;
                    }
                    Err(false) => {
                        alive = false;
                        break;
                    }
                }
            }
            if !alive {
                return (false, fd_exhausted);
            }
            let mut done = [false; UDP_DISPATCH_MAX];
            for r_i in 0..rlen {
                if done[r_i] {
                    continue;
                }
                let (key, first) = routed[r_i];
                done[r_i] = true;
                let (res, targets, tidx) = self.table.slab.get_mut(key).map_or((UdpSend::Ok, None, None), |slot| {
                    let (mut slices, mut m) = ([&[][..]; UDP_DISPATCH_MAX], 1usize);
                    slices[0] = chunk[first].1;
                    for r_j in (r_i + 1)..rlen {
                        if !done[r_j] && routed[r_j].0 == key {
                            done[r_j] = true;
                            slices[m] = chunk[routed[r_j].1].1;
                            m += 1;
                        }
                    }
                    let r = send_udp_batch_retry(
                        &mut self.tx,
                        &slot.upstream,
                        None,
                        &slices[..m],
                        &self.rt.traffic_in.0,
                        &self.rt.stop,
                    );
                    (r, slot.targets.clone(), Some(slot.target_idx))
                });
                match res {
                    UdpSend::Ok => {
                        let track_reply_deadline = targets
                            .as_ref()
                            .is_some_and(|ts| ts.strategy() == BalanceStrategy::Fallback && ts.len() > 1)
                            && self.rt.udp_expect_reply();
                        self.table.mark_unanswered_tx(key, *now, track_reply_deadline, self.rt.udp_probe_timeout);
                    }
                    UdpSend::Stopped => return (false, fd_exhausted),
                    UdpSend::ConnRefused => self.note_err(key, targets, tidx, false),
                    UdpSend::Failed => self.note_err(key, targets, tidx, true),
                }
            }
            if fd_exhausted {
                break;
            }
        }
        (alive, fd_exhausted)
    }

    pub(crate) fn drain_client(&mut self, err_hup: bool) -> bool {
        let (mut now, mut progressed, mut fd_exhausted) = (Instant::now(), false, false);
        let mut rx = self.rx.take().unwrap_or_else(|| Box::new(UdpRecvIo::new()));
        let mut alive = true;
        let dummy_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        for _ in 0..UDP_DRAIN_ITERS {
            if self.stopped() {
                alive = false;
                break;
            }
            let count = match rx.recv(&self.sock, true) {
                Ok(0) => break,
                Ok(n) => {
                    progressed = true;
                    n
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    alive = !(self.rt.stop.load(Ordering::Acquire) || self.wake.wait_timeout(25));
                    break;
                }
            };
            let mut pkts = [(dummy_addr, &[][..]); UDP_BATCH];
            let mut plen = 0usize;
            for i in 0..count {
                let data = rx.packet_data(i);
                if let Some(addr) = (!data.is_empty()).then(|| rx.packet_addr(i)).flatten() {
                    pkts[plen] = (addr, data);
                    plen += 1;
                }
            }
            let (batch_alive, batch_fd_ex) = self.dispatch_client_pkts(&pkts[..plen], &mut now);
            alive = batch_alive;
            fd_exhausted = batch_fd_ex;
            if !alive || fd_exhausted || count < UDP_BATCH {
                break;
            }
        }
        self.rx = Some(rx);
        if progressed {
            self.last_pkt = Some(now);
        }
        if !alive {
            return false;
        }
        if fd_exhausted {
            self.fd_backoff_ms = next_accept_backoff_ms(self.fd_backoff_ms);
            return !self.wake.wait_timeout(self.fd_backoff_ms);
        }
        self.fd_backoff_ms = 0;
        !(!progressed && err_hup && self.wake.wait_timeout(25))
    }

    fn drain_replies(&mut self, key: SlabKey, ev: u32) {
        let (mut progressed, mut got_reply) = (false, false);
        let mut rx = self.rx.take().unwrap_or_else(|| Box::new(UdpRecvIo::new()));
        for _ in 0..UDP_DRAIN_ITERS {
            if self.stopped() {
                break;
            }
            let Some((client_addr, targets, target_idx, pending_tx_at, recv_res)) = self.table.slab.get(key).map(|s| {
                (s.client_addr, s.targets.clone(), s.target_idx, s.pending_tx_at, rx.recv(&s.upstream, false))
            }) else {
                break;
            };
            let count = match recv_res {
                Ok(0) => break,
                Ok(n) => {
                    progressed = true;
                    n
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    self.note_err(key, targets, Some(target_idx), e.kind() != io::ErrorKind::ConnectionRefused);
                    self.rx = Some(rx);
                    return;
                }
            };
            let recv_at = Instant::now();
            let (mut slices, mut m) = ([&[][..]; UDP_BATCH], 0usize);
            for i in 0..count {
                let data = rx.packet_data(i);
                if data.is_empty() {
                    continue;
                }
                got_reply = true;
                if !self.rt.rates.wait(RateDirection::Out, data.len(), &self.rt.stop) {
                    self.rx = Some(rx);
                    return;
                }
                slices[m] = data;
                m += 1;
            }
            if m > 0 {
                // Mark target healthy BEFORE releasing HalfOpenProbeGuard so concurrent packets
                // see the recovered state immediately instead of launching a redundant probe.
                if let Some(ts) = targets {
                    if let Some(sent_at) = pending_tx_at {
                        let rtt_us =
                            recv_at.saturating_duration_since(sent_at).as_micros().min(u128::from(u64::MAX)) as u64;
                        ts.record_connect_success(target_idx, rtt_us.max(1));
                    } else {
                        ts.mark_healthy(target_idx);
                    }
                }
                self.table.mark_reply_received(key);
                let res = send_udp_batch_retry(
                    &mut self.tx,
                    &self.sock,
                    Some(client_addr),
                    &slices[..m],
                    &self.rt.traffic_out.0,
                    &self.rt.stop,
                );
                if !matches!(res, UdpSend::Ok | UdpSend::ConnRefused) {
                    self.table.evict(key, |fd| self.poller.del(fd));
                    self.rx = Some(rx);
                    return;
                }
            }
            if count < UDP_BATCH {
                break;
            }
        }
        self.rx = Some(rx);
        if (ev & EV_HUP) != 0 || ((ev & EV_ERR) != 0 && !progressed) {
            self.table.evict_failing_probe(key, |fd| self.poller.del(fd));
        } else if got_reply {
            let now = Instant::now();
            self.last_pkt = Some(now);
            self.table.touch(key, now);
        }
    }
}

pub(crate) fn sweep_expired_udp_probes_at<S>(
    table: &mut UdpSessionTable<S>,
    now: Instant,
    mut on_del: impl FnMut(RawFd),
) -> usize {
    let mut evicted = 0usize;
    let mut i = 0usize;
    while i < table.probe_keys.len() {
        let key = table.probe_keys[i];
        match table.slab.get(key) {
            Some(s) if s.probe_deadline.is_some_and(|dl| now >= dl) => {
                if table.evict_failing_probe(key, &mut on_del) {
                    evicted += 1;
                }
            }
            Some(s) if s.probe_deadline.is_some() => {
                i += 1;
            }
            _ => {
                table.probe_keys.swap_remove(i);
            }
        }
    }
    evicted
}

pub(crate) fn sweep_idle_udp_sessions_at<S>(
    table: &mut UdpSessionTable<S>,
    now: Instant,
    idle_timeout: Duration,
    mut on_del: impl FnMut(RawFd),
) -> usize {
    let mut evicted = 0usize;
    while let Some(key) = table.oldest_key() {
        let Some(fail_on_idle) = table
            .slab
            .get(key)
            .filter(|s| now.saturating_duration_since(s.last_active) > idle_timeout)
            .map(|s| s.probe_guard.is_some() || s.probe_deadline.is_some_and(|dl| now >= dl))
        else {
            break;
        };
        if !table.evict_inner(key, fail_on_idle, &mut on_del) {
            break;
        }
        evicted += 1;
    }
    evicted
}

fn serve_udp(sock: UdpSocket, wake: Arc<WakePipe>, rt: GuardRuntime, max_sessions: usize) {
    let Ok(poller) = init_poller(wake.read_fd(), sock.as_raw_fd()) else {
        return;
    };
    let mut w = UdpWorker {
        poller,
        sock,
        wake,
        rt,
        table: UdpSessionTable::new(),
        rx: None,
        tx: UdpSendIo::new(),
        last_pkt: None,
        max_sessions,
        fd_backoff_ms: 0,
    };
    let (mut events, mut last_sweep) = ([(0u64, 0u32); 128], Instant::now());

    while !w.stopped() {
        let timeout_ms = if w.table.active_count() > 0 {
            let sweep_rem = UDP_SWEEP_INTERVAL.saturating_sub(last_sweep.elapsed());
            let rem = match w.table.next_probe_deadline() {
                Some(dl) => sweep_rem.min(dl.saturating_duration_since(Instant::now())),
                None => sweep_rem,
            };
            rem.as_millis().clamp(1, UDP_SWEEP_INTERVAL.as_millis()) as i32
        } else if w.rx.is_some() {
            let elapsed = w.last_pkt.map_or(UDP_BUF_IDLE_RELEASE, |t| t.elapsed());
            if elapsed >= UDP_BUF_IDLE_RELEASE {
                w.rx = None;
                -1
            } else {
                UDP_BUF_IDLE_RELEASE.saturating_sub(elapsed).as_millis().clamp(1, UDP_BUF_IDLE_RELEASE.as_millis())
                    as i32
            }
        } else {
            -1
        };
        let Ok(count) = w.poller.wait(&mut events, timeout_ms) else {
            break;
        };
        for &(tok, ev) in &events[..count] {
            if w.stopped() || tok == TOKEN_WAKE {
                return;
            }
            if tok == TOKEN_LISTENER {
                if !w.drain_client((ev & (EV_ERR | EV_HUP)) != 0) {
                    return;
                }
            } else {
                w.drain_replies(unpack_udp_token(tok), ev);
            }
        }
        if w.table.has_active_probes() {
            let cur_ts = w.rt.udp_targets_snapshot();
            let expect_silent =
                cur_ts.strategy() == BalanceStrategy::Fallback && cur_ts.len() > 1 && w.rt.udp_expect_reply();
            if expect_silent {
                sweep_expired_udp_probes_at(&mut w.table, Instant::now(), |fd| w.poller.del(fd));
            } else {
                w.table.settle_one_way_probes(Instant::now());
            }
        }
        if w.table.active_count() > 0 && last_sweep.elapsed() >= UDP_SWEEP_INTERVAL {
            let _ = sweep_idle_udp_sessions_at(&mut w.table, Instant::now(), UDP_IDLE_TIMEOUT, |fd| w.poller.del(fd));
            last_sweep = Instant::now();
        }
        if w.table.active_count() == 0
            && w.rx.is_some()
            && w.last_pkt.is_none_or(|t| t.elapsed() >= UDP_BUF_IDLE_RELEASE)
        {
            w.rx = None;
        }
    }
}
