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
fn wait_timeout_unpoison<'a, T>(cv: &Condvar, guard: MutexGuard<'a, T>, dur: Duration) -> MutexGuard<'a, T> {
    cv.wait_timeout(guard, dur).unwrap_or_else(|e| e.into_inner()).0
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
        let add = (num / NANOS_PER_SEC).min(u64::MAX as u128) as u64;
        rem = (num % NANOS_PER_SEC) as u64;
        cur = cur.saturating_add(add);
        if cur >= burst { cur = burst; rem = 0; }
    }
    if cost <= cur {
        let next = cur - cost;
        debug_assert!(next <= burst);
        (next, rem, true)
    } else {
        debug_assert!(cur <= burst);
        (cur, rem, false)
    }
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
            state: AtomicU8::new(0), key_lo: AtomicU64::new(0), key_hi: AtomicU64::new(0),
            tokens: AtomicU64::new(0), last_ns: AtomicU64::new(0), rem_ns: AtomicU64::new(0),
        }
    }

    #[inline(always)]
    fn lock_active(&self) -> bool {
        let mut spins = 0u32;
        loop {
            match self.state.compare_exchange_weak(2, 1, Ordering::Acquire, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(0) => return false,
                Err(_) => {
                    spins += 1;
                    if spins < 16 { std::hint::spin_loop(); } else { std::thread::yield_now(); }
                }
            }
        }
    }
}

#[repr(align(64))]
struct Shard { slots: [AlignedSlot; SLOTS_PER_SHARD] }
impl Shard {
    const fn new() -> Self { Self { slots: [AlignedSlot::new(), AlignedSlot::new(), AlignedSlot::new(), AlignedSlot::new()] } }
}

#[repr(align(64))]
struct ShardOverflow {
    lock: AtomicU8,
    bucket: AlignedSlot,
}
impl ShardOverflow {
    const fn new() -> Self {
        Self { lock: AtomicU8::new(0), bucket: AlignedSlot::new() }
    }
}

struct ShardLockGuard<'a>(&'a AtomicU8);
impl Drop for ShardLockGuard<'_> {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Release);
    }
}

/// 64 cache-line-aligned fixed-capacity open-addressed sharded atomic IP rate limiter.
/// Each shard also holds an isolated overflow token bucket so spoofed-IP floods cannot
/// evict actively rate-limited IPs or amplify admitted traffic beyond bounded burst+rate.
pub struct ShardedIpRateLimiter {
    shards: Box<[Shard; SHARD_COUNT]>,
    overflow: Box<[ShardOverflow; SHARD_COUNT]>,
    rate: AtomicU64,
    burst: AtomicU64,
    epoch: Instant,
}

impl ShardedIpRateLimiter {
    pub fn new(rate_per_sec: u64, burst: u64) -> Self {
        let shards: Box<[Shard; SHARD_COUNT]> = Box::new(std::array::from_fn(|_| Shard::new()));
        let overflow: Box<[ShardOverflow; SHARD_COUNT]> = Box::new(std::array::from_fn(|_| ShardOverflow::new()));
        Self { shards, overflow, rate: AtomicU64::new(rate_per_sec), burst: AtomicU64::new(burst), epoch: Instant::now() }
    }

    #[inline]
    fn lock_shard(&self, sidx: usize) -> ShardLockGuard<'_> {
        let lock = &self.overflow[sidx].lock;
        let mut spins = 0u32;
        loop {
            if lock.compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed).is_ok() {
                return ShardLockGuard(lock);
            }
            spins += 1;
            if spins < 16 { std::hint::spin_loop(); } else { std::thread::yield_now(); }
        }
    }

    #[inline]
    pub fn rate(&self) -> u64 {
        self.rate.load(Ordering::Relaxed)
    }

    #[inline(always)]
    fn shard_and_slot(lo: u64, hi: u64) -> (usize, usize) {
        let h = lo.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ hi.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        (((h >> 58) as usize) & (SHARD_COUNT - 1), ((h >> 54) as usize) & (SLOTS_PER_SHARD - 1))
    }

    #[cfg(test)]
    pub(crate) fn shard_index_for(ip: IpAddr) -> usize {
        let key = ip_to_u128(ip);
        Self::shard_and_slot(key as u64, (key >> 64) as u64).0
    }

    #[inline]
    pub fn allow(&self, ip: IpAddr, cost: u64) -> bool {
        let now_ns = self.epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        self.allow_key_at_ns(ip_to_u128(ip), cost, now_ns)
    }

    #[cfg(test)]
    #[inline(always)]
    pub fn allow_at_ns(&self, ip: IpAddr, cost: u64, now_ns: u64) -> bool {
        self.allow_key_at_ns(ip_to_u128(ip), cost, now_ns)
    }

    #[inline(always)]
    pub fn allow_key_at_ns(&self, key: u128, cost: u64, now_ns: u64) -> bool {
        let (lo, hi) = (key as u64, (key >> 64) as u64);
        let (sidx, base) = Self::shard_and_slot(lo, hi);
        let slots = &self.shards[sidx].slots;

        // Wait-free L1 fast path across the shard's 4 open-addressed cache-line slots.
        for step in 0..SLOTS_PER_SHARD {
            let slot = &slots[(base + step) & (SLOTS_PER_SHARD - 1)];
            let st = slot.state.load(Ordering::Acquire);
            if st == 0 { break; }
            if st == 2 && slot.key_lo.load(Ordering::Relaxed) == lo && slot.key_hi.load(Ordering::Relaxed) == hi {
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
        self.allow_slow(key, cost, now_ns)
    }

    #[inline]
    fn refill_locked_slot(slot: &AlignedSlot, rate: u64, burst: u64, cost: u64, now_ns: u64) -> bool {
        let prev_ns = slot.last_ns.load(Ordering::Relaxed);
        let dt = now_ns.saturating_sub(prev_ns);
        let rem_ns = slot.rem_ns.load(Ordering::Relaxed);
        loop {
            let cur_tokens = slot.tokens.load(Ordering::Relaxed);
            let (nt, nr, ok) = refill_and_take(cur_tokens, rem_ns, rate, burst, dt, cost);
            if slot
                .tokens
                .compare_exchange_weak(cur_tokens, nt, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                slot.rem_ns.store(nr, Ordering::Relaxed);
                if now_ns > prev_ns { slot.last_ns.store(now_ns, Ordering::Relaxed); }
                slot.state.store(2, Ordering::Release);
                return ok;
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn allow_slow(&self, key: u128, cost: u64, now_ns: u64) -> bool {
        let (lo, hi) = (key as u64, (key >> 64) as u64);
        let (sidx, base) = Self::shard_and_slot(lo, hi);
        let slots = &self.shards[sidx].slots;
        let (burst, rate) = (self.burst.load(Ordering::Relaxed), self.rate.load(Ordering::Relaxed));
        // Pass 1: refill an already-resident slot without taking the per-shard insert/evict lock.
        for step in 0..SLOTS_PER_SHARD {
            let slot = &slots[(base + step) & (SLOTS_PER_SHARD - 1)];
            let st = slot.state.load(Ordering::Acquire);
            if st == 0 { continue; }
            if (st == 1 || (slot.key_lo.load(Ordering::Relaxed) == lo && slot.key_hi.load(Ordering::Relaxed) == hi))
                && slot.lock_active()
            {
                if slot.key_lo.load(Ordering::Relaxed) == lo && slot.key_hi.load(Ordering::Relaxed) == hi {
                    return Self::refill_locked_slot(slot, rate, burst, cost, now_ns);
                }
                slot.state.store(2, Ordering::Release);
            }
        }
        // Pass 2: serialize cold insert / idle-slot eviction / overflow accounting per shard so
        // concurrent misses can never create duplicate key slots or reset an existing IP's tokens.
        let shard_guard = self.lock_shard(sidx);
        let mut empty_idx: Option<usize> = None;
        for step in 0..SLOTS_PER_SHARD {
            let idx = (base + step) & (SLOTS_PER_SHARD - 1);
            let slot = &slots[idx];
            let st = slot.state.load(Ordering::Acquire);
            if st == 0 {
                if empty_idx.is_none() { empty_idx = Some(idx); }
                continue;
            }
            if slot.lock_active() {
                if slot.key_lo.load(Ordering::Relaxed) == lo && slot.key_hi.load(Ordering::Relaxed) == hi {
                    drop(shard_guard);
                    return Self::refill_locked_slot(slot, rate, burst, cost, now_ns);
                }
                slot.state.store(2, Ordering::Release);
            }
        }
        if let Some(idx) = empty_idx {
            let slot = &slots[idx];
            if slot.state.compare_exchange(0, 1, Ordering::Acquire, Ordering::Acquire).is_ok() {
                let (nt, nr, ok) = refill_and_take(burst, 0, rate, burst, 0, cost);
                slot.key_lo.store(lo, Ordering::Relaxed);
                slot.key_hi.store(hi, Ordering::Relaxed);
                slot.tokens.store(nt, Ordering::Relaxed);
                slot.rem_ns.store(nr, Ordering::Relaxed);
                slot.last_ns.store(now_ns, Ordering::Relaxed);
                slot.state.store(2, Ordering::Release);
                return ok;
            }
        }
        // Pass 3: only evict slots that are fully refilled (idle -> zero rate-limit state lost),
        // picking the oldest idle slot first. Actively depleted slots stay pinned against spoofed floods.
        let mut idle_candidates: [(usize, u64); SLOTS_PER_SHARD] = [(0, u64::MAX); SLOTS_PER_SHARD];
        let mut idle_len = 0usize;
        for step in 0..SLOTS_PER_SHARD {
            let idx = (base + step) & (SLOTS_PER_SHARD - 1);
            let slot = &slots[idx];
            let prev_ns = slot.last_ns.load(Ordering::Relaxed);
            let cur_tokens = slot.tokens.load(Ordering::Relaxed);
            let rem_ns = slot.rem_ns.load(Ordering::Relaxed);
            let dt = now_ns.saturating_sub(prev_ns);
            let (refilled, _, _) = refill_and_take(cur_tokens, rem_ns, rate, burst, dt, 0);
            if refilled >= burst {
                idle_candidates[idle_len] = (idx, prev_ns);
                idle_len += 1;
            }
        }
        for i in 0..idle_len {
            let mut min_pos = i;
            for j in (i + 1)..idle_len {
                if idle_candidates[j].1 < idle_candidates[min_pos].1 {
                    min_pos = j;
                }
            }
            idle_candidates.swap(i, min_pos);
            let idx = idle_candidates[i].0;
            let slot = &slots[idx];
            if slot.lock_active() {
                if slot.key_lo.load(Ordering::Relaxed) == lo && slot.key_hi.load(Ordering::Relaxed) == hi {
                    drop(shard_guard);
                    return Self::refill_locked_slot(slot, rate, burst, cost, now_ns);
                }
                let prev_ns = slot.last_ns.load(Ordering::Relaxed);
                let cur_tokens = slot.tokens.load(Ordering::Relaxed);
                let rem_ns = slot.rem_ns.load(Ordering::Relaxed);
                let dt = now_ns.saturating_sub(prev_ns);
                let (refilled, _, _) = refill_and_take(cur_tokens, rem_ns, rate, burst, dt, 0);
                if refilled >= burst {
                    let (nt, nr, ok) = refill_and_take(burst, 0, rate, burst, 0, cost);
                    slot.key_lo.store(lo, Ordering::Relaxed);
                    slot.key_hi.store(hi, Ordering::Relaxed);
                    slot.tokens.store(nt, Ordering::Relaxed);
                    slot.rem_ns.store(nr, Ordering::Relaxed);
                    slot.last_ns.store(now_ns, Ordering::Relaxed);
                    slot.state.store(2, Ordering::Release);
                    return ok;
                }
                slot.state.store(2, Ordering::Release);
            }
        }
        // Pass 4: all slots in this shard are actively depleted; meter unslotted/spoofed traffic
        // through the shard's shared overflow bucket (capped at burst + rate * dt, O(1) memory).
        let ov = &self.overflow[sidx].bucket;
        let (nt, nr, ok) = if ov.state.load(Ordering::Relaxed) == 0 {
            ov.state.store(2, Ordering::Relaxed);
            ov.last_ns.store(now_ns, Ordering::Relaxed);
            refill_and_take(burst, 0, rate, burst, 0, cost)
        } else {
            let prev_ns = ov.last_ns.load(Ordering::Relaxed);
            let dt = now_ns.saturating_sub(prev_ns);
            let cur_tokens = ov.tokens.load(Ordering::Relaxed);
            let rem_ns = ov.rem_ns.load(Ordering::Relaxed);
            if now_ns > prev_ns {
                ov.last_ns.store(now_ns, Ordering::Relaxed);
            }
            refill_and_take(cur_tokens, rem_ns, rate, burst, dt, cost)
        };
        ov.tokens.store(nt, Ordering::Relaxed);
        ov.rem_ns.store(nr, Ordering::Relaxed);
        ok
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RateDirection { In, Out }

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RateKey { scope: String, direction: RateDirection }

pub fn rate_burst(bps: i64) -> i64 { if bps <= 0 { BURST_MIN } else { (bps / 10).clamp(BURST_MIN, BURST_MAX) } }

const MAX_POOLED_WAIT_CVS: usize = 256;
const SUB_SLEEP_YIELD_NS: u128 = 50_000;

struct WaitEntry {
    ticket: u64,
    cv: Arc<Condvar>,
}

struct BucketState {
    bps: u64,
    burst: u64,
    tokens: u64,
    rem_ns: u64,
    last_refill: Instant,
    closed: bool,
    refs: usize,
    next_ticket: u64,
    waiters: VecDeque<WaitEntry>,
    free_cvs: Vec<Arc<Condvar>>,
}

pub struct SharedRateLimiter {
    bps_fast: AtomicU64,
    state: Mutex<BucketState>,
}

impl SharedRateLimiter {
    fn new(bps: i64) -> Self {
        let (rate, burst) = (bps.max(0) as u64, rate_burst(bps) as u64);
        Self {
            bps_fast: AtomicU64::new(rate),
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
                free_cvs: Vec::new(),
            }),
        }
    }

    #[inline]
    pub fn bps(&self) -> u64 {
        self.bps_fast.load(Ordering::Acquire)
    }

    fn notify_all_waiters(&self) {
        let cvs: Vec<Arc<Condvar>> = {
            let st = lock_unpoison(&self.state);
            if st.waiters.is_empty() {
                return;
            }
            st.waiters.iter().map(|w| Arc::clone(&w.cv)).collect()
        };
        for cv in cvs {
            cv.notify_one();
        }
    }

    pub fn set_rate(&self, bytes_per_second: i64) {
        let (bps, burst) = (bytes_per_second.max(0) as u64, rate_burst(bytes_per_second.max(0)) as u64);
        debug_assert!(WAIT_CHUNK as u64 <= burst);
        let cvs: Vec<Arc<Condvar>> = {
            let mut st = lock_unpoison(&self.state);
            if st.bps == bps && st.burst == burst { return; }
            let now = Instant::now();
            let dt = now.saturating_duration_since(st.last_refill).as_nanos().min(u64::MAX as u128) as u64;
            let (nt, nr, _) = refill_and_take(st.tokens, st.rem_ns, st.bps, st.burst, dt, 0);
            st.last_refill = now;
            st.bps = bps;
            st.burst = burst;
            self.bps_fast.store(bps, Ordering::Release);
            st.tokens = nt.min(burst);
            st.rem_ns = if st.tokens >= burst { 0 } else { nr };
            if st.waiters.is_empty() {
                return;
            }
            st.waiters.iter().map(|w| Arc::clone(&w.cv)).collect()
        };
        for cv in cvs {
            cv.notify_one();
        }
    }

    fn cancel_waiters(&self) {
        let cvs: Vec<Arc<Condvar>> = {
            let mut st = lock_unpoison(&self.state);
            st.closed = true;
            st.free_cvs.clear();
            st.free_cvs.shrink_to_fit();
            if st.waiters.is_empty() {
                return;
            }
            st.waiters.iter().map(|w| Arc::clone(&w.cv)).collect()
        };
        for cv in cvs {
            cv.notify_one();
        }
    }

    fn leave_queue(st: &mut BucketState, ticket: u64) -> Option<Arc<Condvar>> {
        let was_front = st.waiters.front().is_some_and(|w| w.ticket == ticket);
        let removed = if was_front {
            st.waiters.pop_front()
        } else if let Some(pos) = st.waiters.iter().position(|w| w.ticket == ticket) {
            st.waiters.remove(pos)
        } else {
            None
        };
        if let Some(entry) = removed {
            if !st.closed && st.free_cvs.len() < MAX_POOLED_WAIT_CVS {
                st.free_cvs.push(entry.cv);
            }
        }
        if st.waiters.is_empty() && st.waiters.capacity() > 64 {
            st.waiters.shrink_to_fit();
        }
        if was_front {
            st.waiters.front().map(|w| Arc::clone(&w.cv))
        } else {
            None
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
            // Fast path when uncontended: take up to min(rem, burst) in one lock with 0 queue/condvar ops.
            if st.waiters.is_empty() {
                let fast_take = (rem as u64).min(st.burst).max(1);
                let now = Instant::now();
                let dt = now.saturating_duration_since(st.last_refill).as_nanos().min(u64::MAX as u128) as u64;
                let (nt, nr, ok) = refill_and_take(st.tokens, st.rem_ns, st.bps, st.burst, dt, fast_take);
                st.tokens = nt;
                st.rem_ns = nr;
                st.last_refill = now;
                if ok {
                    drop(st);
                    rem -= fast_take as usize;
                    continue;
                }
                let chunk = rem.min(WAIT_CHUNK) as u64;
                if chunk < fast_take && chunk <= st.tokens {
                    st.tokens -= chunk;
                    drop(st);
                    rem -= chunk as usize;
                    continue;
                }
            }
            let chunk = rem.min(WAIT_CHUNK) as u64;
            let ticket = st.next_ticket;
            st.next_ticket = st.next_ticket.wrapping_add(1);
            let my_cv = st.free_cvs.pop().unwrap_or_else(|| Arc::new(Condvar::new()));
            st.waiters.push_back(WaitEntry { ticket, cv: Arc::clone(&my_cv) });
            let mut err_res: Option<(bool, usize)> = None;
            let mut unlimited = false;
            let wake_next = loop {
                if stop.load(Ordering::Acquire) {
                    err_res = Some((false, rem));
                    break Self::leave_queue(&mut st, ticket);
                }
                if slot_gen.load(Ordering::Acquire) || st.closed {
                    err_res = Some((true, rem));
                    break Self::leave_queue(&mut st, ticket);
                }
                if st.bps == 0 {
                    unlimited = true;
                    break Self::leave_queue(&mut st, ticket);
                }
                if st.waiters.front().is_none_or(|w| w.ticket != ticket) {
                    st = wait_timeout_unpoison(&my_cv, st, Duration::from_millis(50));
                    continue;
                }
                let now = Instant::now();
                let dt = now.saturating_duration_since(st.last_refill).as_nanos().min(u64::MAX as u128) as u64;
                let (nt, nr, ok) = refill_and_take(st.tokens, st.rem_ns, st.bps, st.burst, dt, chunk);
                st.tokens = nt;
                st.rem_ns = nr;
                st.last_refill = now;
                if ok {
                    break Self::leave_queue(&mut st, ticket);
                }
                let needed_ns = (chunk.saturating_sub(st.tokens) as u128)
                    .saturating_mul(NANOS_PER_SEC)
                    / (st.bps as u128).max(1);
                if needed_ns < SUB_SLEEP_YIELD_NS {
                    drop(st);
                    std::thread::yield_now();
                    st = lock_unpoison(&self.state);
                } else {
                    let wait_ns = needed_ns.min(250_000_000) as u64;
                    st = wait_timeout_unpoison(&my_cv, st, Duration::from_nanos(wait_ns));
                }
            };
            drop(my_cv);
            drop(st);
            if let Some(next_cv) = wake_next {
                next_cv.notify_one();
            }
            if let Some(e) = err_res {
                return Err(e);
            }
            if unlimited {
                return Ok(());
            }
            rem -= chunk as usize;
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct RateLimiterRegistry { map: Mutex<HashMap<RateKey, Arc<SharedRateLimiter>>> }

impl RateLimiterRegistry {
    pub fn new() -> Self { Self::default() }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        lock_unpoison(&self.map).len()
    }

    #[cfg(test)]
    pub fn capacity(&self) -> usize {
        lock_unpoison(&self.map).capacity()
    }

    pub fn acquire(&self, scope: &str, direction: RateDirection, bps: i64) -> Option<Arc<SharedRateLimiter>> {
        if bps <= 0 { return None; }
        let entry = {
            let mut g = lock_unpoison(&self.map);
            let entry = g
                .entry(RateKey { scope: scope.to_string(), direction })
                .or_insert_with(|| Arc::new(SharedRateLimiter::new(bps)))
                .clone();
            {
                let mut st = lock_unpoison(&entry.state);
                st.refs += 1;
                st.closed = false;
            }
            entry
        };
        // Update rate & wake waiters outside global registry mutex to avoid lock contention.
        entry.set_rate(bps);
        Some(entry)
    }

    pub fn release(&self, scope: &str, direction: RateDirection, limiter: Option<Arc<SharedRateLimiter>>) {
        let Some(lim) = limiter else { return; };
        let key = RateKey { scope: scope.to_string(), direction };
        let cancel = {
            let mut g = lock_unpoison(&self.map);
            let cancel = if g.get(&key).is_some_and(|cur| Arc::ptr_eq(cur, &lim)) {
                let empty = { let mut st = lock_unpoison(&lim.state); st.refs = st.refs.saturating_sub(1); st.refs == 0 };
                if empty { g.remove(&key); }
                empty
            } else { false };
            if (g.is_empty() && g.capacity() > 64) || (g.capacity() > 256 && g.len().saturating_mul(4) < g.capacity()) {
                g.shrink_to_fit();
            }
            cancel
        };
        if cancel { lim.cancel_waiters(); }
    }
}

struct GuardRateSlots { scope: String, rate_in: Option<Arc<SharedRateLimiter>>, rate_out: Option<Arc<SharedRateLimiter>>, changed_flag: Arc<AtomicBool>, closed: bool }

pub struct GuardRateHandle { registry: Arc<RateLimiterRegistry>, has_in: AtomicBool, has_out: AtomicBool, slots: RwLock<GuardRateSlots> }

fn same_lim(a: &Option<Arc<SharedRateLimiter>>, b: &Option<Arc<SharedRateLimiter>>) -> bool {
    match (a, b) { (Some(x), Some(y)) => Arc::ptr_eq(x, y), (None, None) => true, _ => false }
}

impl GuardRateHandle {
    pub fn new(registry: Arc<RateLimiterRegistry>) -> Self {
        Self {
            registry, has_in: AtomicBool::new(false), has_out: AtomicBool::new(false),
            slots: RwLock::new(GuardRateSlots { scope: String::new(), rate_in: None, rate_out: None, changed_flag: Arc::new(AtomicBool::new(false)), closed: false }),
        }
    }

    #[inline]
    pub fn has_limit(&self, dir: RateDirection) -> bool {
        match dir { RateDirection::In => self.has_in.load(Ordering::Acquire), RateDirection::Out => self.has_out.load(Ordering::Acquire) }
    }

    fn release_pair(&self, scope: &str, ri: Option<Arc<SharedRateLimiter>>, ro: Option<Arc<SharedRateLimiter>>, notify: bool) {
        if notify { for lim in [&ri, &ro].into_iter().flatten() { lim.notify_all_waiters(); } }
        self.registry.release(scope, RateDirection::In, ri);
        self.registry.release(scope, RateDirection::Out, ro);
    }

    pub fn update(&self, scope: String, limit_in: i64, limit_out: i64) {
        // Fast path for unchanged or same-scope in-place rate updates: avoids write lock + registry churn on apply.
        let in_bps = limit_in.max(0) as u64;
        let out_bps = limit_out.max(0) as u64;
        {
            let st = read_unpoison(&self.slots);
            if st.closed {
                return;
            }
            if st.scope == scope
                && st.rate_in.is_some() == (in_bps > 0)
                && st.rate_out.is_some() == (out_bps > 0)
            {
                let in_same = st.rate_in.as_ref().is_none_or(|l| l.bps() == in_bps);
                let out_same = st.rate_out.as_ref().is_none_or(|l| l.bps() == out_bps);
                if in_same && out_same {
                    return;
                }
                let ri = (!in_same).then(|| st.rate_in.clone()).flatten();
                let ro = (!out_same).then(|| st.rate_out.clone()).flatten();
                drop(st);
                if let Some(lim) = ri { lim.set_rate(limit_in); }
                if let Some(lim) = ro { lim.set_rate(limit_out); }
                return;
            }
        }
        let (ni, no) = (self.registry.acquire(&scope, RateDirection::In, limit_in), self.registry.acquire(&scope, RateDirection::Out, limit_out));
        let (os, oi, oo, notify) = {
            let mut st = write_unpoison(&self.slots);
            if st.closed { drop(st); self.release_pair(&scope, ni, no, false); return; }
            let changed = st.scope != scope || !same_lim(&st.rate_in, &ni) || !same_lim(&st.rate_out, &no);
            if changed { std::mem::replace(&mut st.changed_flag, Arc::new(AtomicBool::new(false))).store(true, Ordering::Release); }
            let old = (std::mem::replace(&mut st.scope, scope), std::mem::replace(&mut st.rate_in, ni), std::mem::replace(&mut st.rate_out, no), changed);
            self.has_in.store(st.rate_in.is_some(), Ordering::Release);
            self.has_out.store(st.rate_out.is_some(), Ordering::Release);
            old
        };
        self.release_pair(&os, oi, oo, notify);
    }

    pub fn close(&self) {
        let (os, oi, oo) = {
            let mut st = write_unpoison(&self.slots);
            st.closed = true; st.changed_flag.store(true, Ordering::Release);
            self.has_in.store(false, Ordering::Release); self.has_out.store(false, Ordering::Release);
            (std::mem::take(&mut st.scope), st.rate_in.take(), st.rate_out.take())
        };
        self.release_pair(&os, oi, oo, true);
    }

    pub fn wait(&self, dir: RateDirection, bytes: usize, stop: &AtomicBool) -> bool {
        if bytes == 0 || !self.has_limit(dir) { return !stop.load(Ordering::Acquire); }
        let mut remaining = bytes;
        loop {
            if stop.load(Ordering::Acquire) { return false; }
            let (lim, flag, closed) = {
                let st = read_unpoison(&self.slots);
                (match dir { RateDirection::In => st.rate_in.clone(), RateDirection::Out => st.rate_out.clone() }, st.changed_flag.clone(), st.closed)
            };
            if closed { return false; }
            let Some(lim) = lim else { return true; };
            match lim.wait(remaining, stop, &flag) {
                Ok(()) => return true,
                Err((true, rem)) => { remaining = rem; continue; }
                Err((false, _)) => return false,
            }
        }
    }
}
