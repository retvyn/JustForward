use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

#[inline]
pub(crate) fn lock_unpoison<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}
#[inline]
pub(crate) fn read_unpoison<T>(rw: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    rw.read().unwrap_or_else(|e| e.into_inner())
}
#[inline]
pub(crate) fn write_unpoison<T>(rw: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    rw.write().unwrap_or_else(|e| e.into_inner())
}
#[inline]
fn spin_or_yield(spins: &mut u32) {
    *spins += 1;
    if *spins < 16 {
        std::hint::spin_loop()
    } else {
        std::thread::yield_now()
    }
}

pub const BURST_MIN: i64 = 64 * 1024;
pub const BURST_MAX: i64 = 1024 * 1024;
pub const WAIT_CHUNK: usize = 16 * 1024;
const NANOS_PER_SEC: u128 = 1_000_000_000;
pub const SHARD_COUNT: usize = 64;
pub const SLOTS_PER_SHARD: usize = 4;

/// Canonical u128 IP key: IPv4 maps to ::ffff:a.b.c.d so IPv4 and v4-mapped IPv6 unify.
#[inline(always)]
pub fn ip_to_u128(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from_be_bytes(v4.to_ipv6_mapped().octets()),
        IpAddr::V6(v6) => u128::from_be_bytes(v6.octets()),
    }
}

/// Saturating integer nanosecond token-bucket step: guarantees `admitted <= burst + floor(rate * dt / 1e9)`.
#[inline(always)]
pub fn refill_and_take(tokens: u64, rem_ns: u64, rate: u64, burst: u64, dt_ns: u64, cost: u64) -> (u64, u64, bool) {
    let (mut cur, mut rem) = (tokens.min(burst), rem_ns);
    if rate > 0 && dt_ns > 0 {
        let num = (dt_ns as u128).saturating_mul(rate as u128).saturating_add(rem as u128);
        cur = cur.saturating_add((num / NANOS_PER_SEC).min(u64::MAX as u128) as u64);
        rem = (num % NANOS_PER_SEC) as u64;
        if cur >= burst {
            (cur, rem) = (burst, 0);
        }
    }
    let ok = cost <= cur;
    let next = if ok { cur - cost } else { cur };
    debug_assert!(next <= burst);
    (next, rem, ok)
}

/// 64-byte cache-line-aligned atomic token-bucket slot (zero heap alloc, zero Mutex, wait-free fast path).
#[repr(align(64))]
struct AlignedSlot {
    state: AtomicU8, // 0=empty, 1=locked(refill/init), 2=active
    key_lo: AtomicU64,
    key_hi: AtomicU64,
    tokens: AtomicU64,
    last_ns: AtomicU64,
    rem_ns: AtomicU64,
}

impl AlignedSlot {
    const fn new() -> Self {
        Self {
            state: AtomicU8::new(0),
            key_lo: AtomicU64::new(0),
            key_hi: AtomicU64::new(0),
            tokens: AtomicU64::new(0),
            last_ns: AtomicU64::new(0),
            rem_ns: AtomicU64::new(0),
        }
    }
    #[inline(always)]
    fn matches(&self, lo: u64, hi: u64) -> bool {
        self.key_lo.load(Ordering::Relaxed) == lo && self.key_hi.load(Ordering::Relaxed) == hi
    }
    #[inline(always)]
    fn lock_active(&self) -> bool {
        let mut spins = 0u32;
        loop {
            match self.state.compare_exchange_weak(2, 1, Ordering::Acquire, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(0) => return false,
                Err(_) => spin_or_yield(&mut spins),
            }
        }
    }
    #[inline]
    fn is_idle(&self, rate: u64, burst: u64, now_ns: u64) -> (bool, u64) {
        let prev = self.last_ns.load(Ordering::Relaxed);
        let (r, _, _) = refill_and_take(
            self.tokens.load(Ordering::Relaxed),
            self.rem_ns.load(Ordering::Relaxed),
            rate,
            burst,
            now_ns.saturating_sub(prev),
            0,
        );
        (r >= burst, prev)
    }
    #[inline]
    fn init_locked(&self, lo: u64, hi: u64, rate: u64, burst: u64, cost: u64, now_ns: u64) -> bool {
        let (nt, nr, ok) = refill_and_take(burst, 0, rate, burst, 0, cost);
        self.key_lo.store(lo, Ordering::Relaxed);
        self.key_hi.store(hi, Ordering::Relaxed);
        self.tokens.store(nt, Ordering::Relaxed);
        self.rem_ns.store(nr, Ordering::Relaxed);
        self.last_ns.store(now_ns, Ordering::Relaxed);
        self.state.store(2, Ordering::Release);
        ok
    }
    #[inline]
    fn refill_locked(&self, rate: u64, burst: u64, cost: u64, now_ns: u64) -> bool {
        let prev = self.last_ns.load(Ordering::Relaxed);
        let (dt, rem) = (now_ns.saturating_sub(prev), self.rem_ns.load(Ordering::Relaxed));
        loop {
            let cur = self.tokens.load(Ordering::Relaxed);
            let (nt, nr, ok) = refill_and_take(cur, rem, rate, burst, dt, cost);
            if self.tokens.compare_exchange_weak(cur, nt, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
                self.rem_ns.store(nr, Ordering::Relaxed);
                if now_ns > prev {
                    self.last_ns.store(now_ns, Ordering::Relaxed);
                }
                self.state.store(2, Ordering::Release);
                return ok;
            }
        }
    }
}

#[repr(align(64))]
struct ShardOverflow {
    lock: AtomicU8,
    bucket: AlignedSlot,
}
struct ShardLockGuard<'a>(&'a AtomicU8);
impl Drop for ShardLockGuard<'_> {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Release);
    }
}

/// 64 cache-line-aligned fixed-capacity open-addressed sharded atomic IP rate limiter
/// with per-shard overflow buckets isolating spoofed-IP floods from actively metered IPs.
pub struct ShardedIpRateLimiter {
    shards: Box<[[AlignedSlot; SLOTS_PER_SHARD]; SHARD_COUNT]>,
    overflow: Box<[ShardOverflow; SHARD_COUNT]>,
    rate: AtomicU64,
    burst: AtomicU64,
    epoch: Instant,
}

impl ShardedIpRateLimiter {
    pub fn new(rate_per_sec: u64, burst: u64) -> Self {
        Self {
            shards: Box::new(std::array::from_fn(|_| std::array::from_fn(|_| AlignedSlot::new()))),
            overflow: Box::new(std::array::from_fn(|_| ShardOverflow {
                lock: AtomicU8::new(0),
                bucket: AlignedSlot::new(),
            })),
            rate: AtomicU64::new(rate_per_sec),
            burst: AtomicU64::new(burst),
            epoch: Instant::now(),
        }
    }
    pub fn reconfigure(&self, rate_per_sec: u64, burst: u64) {
        if self.rate.load(Ordering::Acquire) == rate_per_sec && self.burst.load(Ordering::Acquire) == burst {
            return;
        }
        self.rate.store(rate_per_sec, Ordering::Release);
        self.burst.store(burst, Ordering::Release);
        for sidx in 0..SHARD_COUNT {
            let _g = self.lock_shard(sidx);
            for slot in &self.shards[sidx] {
                if slot.lock_active() {
                    slot.state.store(0, Ordering::Release);
                }
            }
            self.overflow[sidx].bucket.state.store(0, Ordering::Release);
        }
    }
    #[inline]
    fn lock_shard(&self, sidx: usize) -> ShardLockGuard<'_> {
        let (lock, mut spins) = (&self.overflow[sidx].lock, 0u32);
        while lock.compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed).is_err() {
            spin_or_yield(&mut spins);
        }
        ShardLockGuard(lock)
    }
    #[inline(always)]
    fn shard_and_slot(lo: u64, hi: u64) -> (usize, usize) {
        let h = lo.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ hi.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        (((h >> 58) as usize) & (SHARD_COUNT - 1), ((h >> 54) as usize) & (SLOTS_PER_SHARD - 1))
    }
    #[inline(always)]
    fn try_fast_take(&self, key: u128, cost: u64) -> bool {
        let (lo, hi) = (key as u64, (key >> 64) as u64);
        let (sidx, base) = Self::shard_and_slot(lo, hi);
        let slots = &self.shards[sidx];
        for step in 0..SLOTS_PER_SHARD {
            let slot = &slots[(base + step) & (SLOTS_PER_SHARD - 1)];
            let st = slot.state.load(Ordering::Acquire);
            if st == 0 {
                break;
            }
            if st == 2 && slot.matches(lo, hi) {
                let mut cur = slot.tokens.load(Ordering::Relaxed);
                while cur >= cost {
                    match slot.tokens.compare_exchange_weak(cur, cur - cost, Ordering::Relaxed, Ordering::Relaxed) {
                        Ok(_) => return true,
                        Err(actual) => cur = actual,
                    }
                }
                break;
            }
        }
        false
    }
    #[inline(always)]
    pub fn allow(&self, ip: IpAddr, cost: u64) -> bool {
        let key = ip_to_u128(ip);
        self.try_fast_take(key, cost) || self.allow_slow_now(key, cost)
    }
    #[cfg(test)]
    #[inline(always)]
    pub fn allow_key_at_ns(&self, key: u128, cost: u64, now_ns: u64) -> bool {
        self.try_fast_take(key, cost) || self.allow_slow(key, cost, now_ns)
    }
    #[cold]
    #[inline(never)]
    fn allow_slow_now(&self, key: u128, cost: u64) -> bool {
        self.allow_slow(key, cost, self.epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64)
    }
    #[cold]
    #[inline(never)]
    fn allow_slow(&self, key: u128, cost: u64, now_ns: u64) -> bool {
        let (lo, hi) = (key as u64, (key >> 64) as u64);
        let (sidx, base) = Self::shard_and_slot(lo, hi);
        let slots = &self.shards[sidx];
        let (burst, rate) = (self.burst.load(Ordering::Relaxed), self.rate.load(Ordering::Relaxed));

        // Pass 1: lock-free resident slot refill.
        for step in 0..SLOTS_PER_SHARD {
            let slot = &slots[(base + step) & (SLOTS_PER_SHARD - 1)];
            let st = slot.state.load(Ordering::Acquire);
            if st != 0 && (st == 1 || slot.matches(lo, hi)) && slot.lock_active() {
                if slot.matches(lo, hi) {
                    return slot.refill_locked(rate, burst, cost, now_ns);
                }
                slot.state.store(2, Ordering::Release);
            }
        }
        // Pass 2: shard-locked cold insert / oldest-idle eviction / overflow bucket.
        let shard_guard = self.lock_shard(sidx);
        let mut empty_idx = None;
        for step in 0..SLOTS_PER_SHARD {
            let idx = (base + step) & (SLOTS_PER_SHARD - 1);
            let slot = &slots[idx];
            if slot.state.load(Ordering::Acquire) == 0 {
                empty_idx.get_or_insert(idx);
            } else if slot.lock_active() {
                if slot.matches(lo, hi) {
                    drop(shard_guard);
                    return slot.refill_locked(rate, burst, cost, now_ns);
                }
                slot.state.store(2, Ordering::Release);
            }
        }
        if let Some(idx) = empty_idx {
            if slots[idx].state.compare_exchange(0, 1, Ordering::Acquire, Ordering::Acquire).is_ok() {
                return slots[idx].init_locked(lo, hi, rate, burst, cost, now_ns);
            }
        }
        // Pass 3: evict oldest fully-refilled (idle) slot only so floods never evict active IPs.
        // Note: `shard_guard` is still held and Pass 2 confirmed no slot matches `(lo, hi)`.
        let mut tried = 0u8;
        while let Some((_, idx)) = (0..SLOTS_PER_SHARD)
            .map(|step| (base + step) & (SLOTS_PER_SHARD - 1))
            .filter(|&i| (tried & (1 << i)) == 0)
            .filter_map(|i| {
                let (idle, prev) = slots[i].is_idle(rate, burst, now_ns);
                idle.then_some((prev, i))
            })
            .min()
        {
            tried |= 1 << idx;
            let slot = &slots[idx];
            if slot.lock_active() {
                if slot.is_idle(rate, burst, now_ns).0 {
                    return slot.init_locked(lo, hi, rate, burst, cost, now_ns);
                }
                slot.state.store(2, Ordering::Release);
            }
        }
        // Pass 4: all slots actively depleted -> meter via per-shard overflow bucket.
        let ov = &self.overflow[sidx].bucket;
        if ov.state.load(Ordering::Relaxed) == 0 {
            ov.init_locked(0, 0, rate, burst, cost, now_ns)
        } else {
            ov.refill_locked(rate, burst, cost, now_ns)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RateDirection {
    In,
    Out,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateConsume {
    Unlimited,
    Allowed(usize),
    Wait(Duration),
    Closed,
}

pub fn rate_burst(bps: i64) -> i64 {
    if bps <= 0 {
        BURST_MIN
    } else {
        (bps / 10).clamp(BURST_MIN, BURST_MAX)
    }
}

const SUB_SLEEP_YIELD_NS: u128 = 50_000;

struct BucketState {
    bps: u64,
    burst: u64,
    tokens: u64,
    rem_ns: u64,
    last_refill: Instant,
    closed: bool,
    refs: usize,
    next_ticket: u64,
    waiters: VecDeque<u64>,
}

impl BucketState {
    fn refill(&mut self, now: Instant, cost: u64) -> bool {
        let dt = now.saturating_duration_since(self.last_refill).as_nanos().min(u64::MAX as u128) as u64;
        let (nt, nr, ok) = refill_and_take(self.tokens, self.rem_ns, self.bps, self.burst, dt, cost);
        (self.tokens, self.rem_ns, self.last_refill) = (nt, nr, now);
        ok
    }
}

pub struct SharedRateLimiter {
    state: Mutex<BucketState>,
    cv: Condvar,
}

impl SharedRateLimiter {
    fn new(bps: i64) -> Self {
        let (rate, burst) = (bps.max(0) as u64, rate_burst(bps) as u64);
        Self {
            state: Mutex::new(BucketState {
                bps: rate,
                burst,
                tokens: burst,
                rem_ns: 0,
                last_refill: Instant::now(),
                closed: false,
                refs: 0,
                next_ticket: 0,
                waiters: VecDeque::new(),
            }),
            cv: Condvar::new(),
        }
    }

    pub fn set_rate(&self, bytes_per_second: i64) {
        let (bps, burst) = (bytes_per_second.max(0) as u64, rate_burst(bytes_per_second.max(0)) as u64);
        debug_assert!(WAIT_CHUNK as u64 <= burst);
        let mut st = lock_unpoison(&self.state);
        if st.bps == bps && st.burst == burst {
            return;
        }
        st.refill(Instant::now(), 0);
        (st.bps, st.burst, st.tokens) = (bps, burst, st.tokens.min(burst));
        if st.tokens >= burst {
            st.rem_ns = 0;
        }
        if !st.waiters.is_empty() {
            drop(st);
            self.cv.notify_all();
        }
    }

    /// Non-blocking token-bucket step for `epoll_proxy` pacing timers.
    pub fn try_consume(&self, max_bytes: usize) -> RateConsume {
        if max_bytes == 0 {
            return RateConsume::Allowed(0);
        }
        let mut st = lock_unpoison(&self.state);
        if st.closed {
            return RateConsume::Closed;
        }
        if st.bps == 0 {
            return RateConsume::Unlimited;
        }
        st.refill(Instant::now(), 0);
        let want = (max_bytes as u64).min((st.bps / 64).clamp(WAIT_CHUNK as u64, 64 * 1024)).max(1);
        let min_grant = want.min(4096);
        if st.tokens >= min_grant {
            let take = want.min(st.tokens);
            st.tokens -= take;
            RateConsume::Allowed(take as usize)
        } else {
            let wait_ns = (min_grant.saturating_sub(st.tokens).max(1) as u128).saturating_mul(NANOS_PER_SEC)
                / (st.bps as u128).max(1);
            RateConsume::Wait(Duration::from_nanos(wait_ns.clamp(2_000_000, 50_000_000) as u64))
        }
    }

    pub fn refund(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut st = lock_unpoison(&self.state);
        if st.closed || st.bps == 0 {
            return;
        }
        st.tokens = st.tokens.saturating_add(bytes as u64).min(st.burst);
        if st.tokens >= st.burst {
            st.rem_ns = 0;
        }
        if !st.waiters.is_empty() {
            drop(st);
            self.cv.notify_all();
        }
    }

    pub fn wait(&self, bytes: usize, stop: &AtomicBool, slot_gen: &AtomicBool) -> Result<(), (bool, usize)> {
        let mut rem = bytes;
        while rem > 0 {
            let mut st = lock_unpoison(&self.state);
            if stop.load(Ordering::Acquire) {
                return Err((false, rem));
            }
            if slot_gen.load(Ordering::Acquire) || st.closed {
                return Err((true, rem));
            }
            if st.bps == 0 {
                return Ok(());
            }
            let chunk = rem.min(WAIT_CHUNK) as u64;
            if st.waiters.is_empty() {
                let fast = (rem as u64).min(st.burst).max(1);
                if st.refill(Instant::now(), fast) {
                    rem -= fast as usize;
                    continue;
                }
                if chunk < fast && chunk <= st.tokens {
                    st.tokens -= chunk;
                    rem -= chunk as usize;
                    continue;
                }
            }
            let ticket = st.next_ticket;
            st.next_ticket = ticket.wrapping_add(1);
            st.waiters.push_back(ticket);
            let res: Result<bool, (bool, usize)> = loop {
                if stop.load(Ordering::Acquire) {
                    break Err((false, rem));
                }
                if slot_gen.load(Ordering::Acquire) || st.closed {
                    break Err((true, rem));
                }
                if st.bps == 0 {
                    break Ok(true);
                }
                let wait_dur = if st.waiters.front() != Some(&ticket) {
                    Duration::from_millis(50)
                } else if st.refill(Instant::now(), chunk) {
                    break Ok(false);
                } else {
                    let ns = (chunk.saturating_sub(st.tokens) as u128).saturating_mul(NANOS_PER_SEC)
                        / (st.bps as u128).max(1);
                    if ns < SUB_SLEEP_YIELD_NS {
                        drop(st);
                        std::thread::yield_now();
                        st = lock_unpoison(&self.state);
                        continue;
                    }
                    Duration::from_nanos(ns.min(250_000_000) as u64)
                };
                st = self.cv.wait_timeout(st, wait_dur).unwrap_or_else(|e| e.into_inner()).0;
            };
            let was_front = st.waiters.front() == Some(&ticket);
            if was_front {
                st.waiters.pop_front();
            } else if let Some(pos) = st.waiters.iter().position(|&t| t == ticket) {
                st.waiters.remove(pos);
            }
            let wake_next = was_front && !st.waiters.is_empty();
            drop(st);
            if wake_next {
                self.cv.notify_all();
            }
            if res? {
                return Ok(());
            }
            rem -= chunk as usize;
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct RateLimiterRegistry {
    map: Mutex<HashMap<(String, RateDirection), Arc<SharedRateLimiter>>>,
}

impl RateLimiterRegistry {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn acquire(&self, scope: &str, dir: RateDirection, bps: i64) -> Option<Arc<SharedRateLimiter>> {
        if bps <= 0 {
            return None;
        }
        let entry = {
            let mut g = lock_unpoison(&self.map);
            let e = g.entry((scope.to_string(), dir)).or_insert_with(|| Arc::new(SharedRateLimiter::new(bps))).clone();
            let mut st = lock_unpoison(&e.state);
            (st.refs, st.closed) = (st.refs + 1, false);
            drop(st);
            e
        };
        entry.set_rate(bps);
        Some(entry)
    }
    pub fn release(&self, scope: &str, dir: RateDirection, limiter: Option<Arc<SharedRateLimiter>>) {
        let Some(lim) = limiter else {
            return;
        };
        let key = (scope.to_string(), dir);
        let cancel = {
            let mut g = lock_unpoison(&self.map);
            let cancel = g.get(&key).is_some_and(|c| Arc::ptr_eq(c, &lim)) && {
                let mut st = lock_unpoison(&lim.state);
                st.refs = st.refs.saturating_sub(1);
                st.refs == 0
            };
            if cancel {
                g.remove(&key);
            }
            if g.capacity() > 64 && g.len() * 4 < g.capacity() {
                g.shrink_to_fit();
            }
            cancel
        };
        if cancel {
            lock_unpoison(&lim.state).closed = true;
            lim.cv.notify_all();
        }
    }
}

struct GuardRateSlots {
    scope: String,
    rate_in: Option<Arc<SharedRateLimiter>>,
    rate_out: Option<Arc<SharedRateLimiter>>,
    changed_flag: Arc<AtomicBool>,
}

impl GuardRateSlots {
    #[inline]
    fn get(&self, dir: RateDirection) -> Option<Arc<SharedRateLimiter>> {
        match dir {
            RateDirection::In => self.rate_in.clone(),
            RateDirection::Out => self.rate_out.clone(),
        }
    }
}

pub struct GuardRateHandle {
    registry: Arc<RateLimiterRegistry>,
    closed: AtomicBool,
    has_in: AtomicBool,
    has_out: AtomicBool,
    slots: RwLock<GuardRateSlots>,
}

impl GuardRateHandle {
    pub fn new(registry: Arc<RateLimiterRegistry>) -> Self {
        Self {
            registry,
            closed: AtomicBool::new(false),
            has_in: AtomicBool::new(false),
            has_out: AtomicBool::new(false),
            slots: RwLock::new(GuardRateSlots {
                scope: String::new(),
                rate_in: None,
                rate_out: None,
                changed_flag: Arc::new(AtomicBool::new(false)),
            }),
        }
    }
    #[inline]
    pub fn has_limit(&self, dir: RateDirection) -> bool {
        match dir {
            RateDirection::In => self.has_in.load(Ordering::Acquire),
            RateDirection::Out => self.has_out.load(Ordering::Acquire),
        }
    }
    fn release_pair(
        &self,
        scope: &str,
        ri: Option<Arc<SharedRateLimiter>>,
        ro: Option<Arc<SharedRateLimiter>>,
        notify: bool,
    ) {
        if notify {
            for lim in [&ri, &ro].into_iter().flatten() {
                lim.cv.notify_all();
            }
        }
        self.registry.release(scope, RateDirection::In, ri);
        self.registry.release(scope, RateDirection::Out, ro);
    }
    pub fn update(&self, scope: String, limit_in: i64, limit_out: i64) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let (ni, no) = (
            self.registry.acquire(&scope, RateDirection::In, limit_in),
            self.registry.acquire(&scope, RateDirection::Out, limit_out),
        );
        let same = |a: &Option<Arc<SharedRateLimiter>>, b: &Option<Arc<SharedRateLimiter>>| {
            a.as_ref().map(Arc::as_ptr) == b.as_ref().map(Arc::as_ptr)
        };
        let (os, oi, oo, notify) = {
            let mut st = write_unpoison(&self.slots);
            if self.closed.load(Ordering::Acquire) {
                drop(st);
                return self.release_pair(&scope, ni, no, false);
            }
            let changed = st.scope != scope || !same(&st.rate_in, &ni) || !same(&st.rate_out, &no);
            if changed {
                std::mem::replace(&mut st.changed_flag, Arc::new(AtomicBool::new(false)))
                    .store(true, Ordering::Release);
            }
            self.has_in.store(ni.is_some(), Ordering::Release);
            self.has_out.store(no.is_some(), Ordering::Release);
            (
                std::mem::replace(&mut st.scope, scope),
                std::mem::replace(&mut st.rate_in, ni),
                std::mem::replace(&mut st.rate_out, no),
                changed,
            )
        };
        self.release_pair(&os, oi, oo, notify);
    }
    pub fn close(&self) {
        let (os, oi, oo) = {
            let mut st = write_unpoison(&self.slots);
            self.closed.store(true, Ordering::Release);
            st.changed_flag.store(true, Ordering::Release);
            self.has_in.store(false, Ordering::Release);
            self.has_out.store(false, Ordering::Release);
            (std::mem::take(&mut st.scope), st.rate_in.take(), st.rate_out.take())
        };
        self.release_pair(&os, oi, oo, true);
    }
    #[inline]
    pub fn try_consume(&self, dir: RateDirection, max_bytes: usize) -> RateConsume {
        if self.closed.load(Ordering::Acquire) {
            return RateConsume::Closed;
        }
        if max_bytes == 0 || !self.has_limit(dir) {
            return RateConsume::Unlimited;
        }
        let lim = read_unpoison(&self.slots).get(dir);
        if self.closed.load(Ordering::Acquire) {
            RateConsume::Closed
        } else {
            lim.map_or(RateConsume::Unlimited, |l| l.try_consume(max_bytes))
        }
    }
    #[inline]
    pub fn refund(&self, dir: RateDirection, bytes: usize) {
        if bytes > 0 && self.has_limit(dir) {
            if let Some(l) = read_unpoison(&self.slots).get(dir) {
                l.refund(bytes);
            }
        }
    }
    pub fn wait(&self, dir: RateDirection, bytes: usize, stop: &AtomicBool) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        if bytes == 0 || !self.has_limit(dir) {
            return !stop.load(Ordering::Acquire);
        }
        let mut remaining = bytes;
        while !stop.load(Ordering::Acquire) && !self.closed.load(Ordering::Acquire) {
            let (lim, flag) = {
                let st = read_unpoison(&self.slots);
                (st.get(dir), st.changed_flag.clone())
            };
            let Some(lim) = lim else {
                return !self.closed.load(Ordering::Acquire);
            };
            match lim.wait(remaining, stop, &flag) {
                Ok(()) => return true,
                Err((true, rem)) => remaining = rem,
                Err((false, _)) => return false,
            }
        }
        false
    }
}
