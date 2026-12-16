use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Instant;

use tokio::net::UdpSocket;
use tokio::sync::watch;

use super::batched::SockAddrStore;
use crate::endpoint::RemoteAddr;

pub const MAX_UDP_ASSOCIATIONS: usize = 16_384;
pub(crate) const NUM_SHARDS: usize = 16;

/// Minimum interval between `last_active_ns` atomic writes (100ms) to avoid cross-core
/// cache-line bouncing between forward (`udp_associate`) and reverse (`send_back`) tasks.
const TOUCH_COALESCE_NS: u64 = 100_000_000;

/// Monotonic nanosecond clock relative to process start (never jumps backwards).
#[inline]
pub fn monotonic_now_ns() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    let epoch = EPOCH.get_or_init(Instant::now);
    epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64
}

#[inline]
fn shard_index(addr: &SocketAddr) -> usize {
    let mut h: u64 = 0xcbf29ce484222325;
    match addr.ip() {
        IpAddr::V4(v4) => {
            for b in v4.octets() {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
        }
        IpAddr::V6(v6) => {
            for b in v6.octets() {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
        }
    }
    let port = addr.port();
    h ^= (port & 0xff) as u64;
    h = h.wrapping_mul(0x100000001b3);
    h ^= (port >> 8) as u64;
    h = h.wrapping_mul(0x100000001b3);
    ((h ^ (h >> 32)) as usize) & (NUM_SHARDS - 1)
}

pub struct UdpAssoc {
    pub sock: Arc<UdpSocket>,
    pub raddr: SockAddrStore,
    pub remote_key: RemoteAddr,
    pub cancel_tx: watch::Sender<bool>,
    last_active_ns: AtomicU64,
    #[cfg(feature = "balance")]
    pub token: realm_lb::Token,
    #[cfg(feature = "balance")]
    pub balancer: realm_lb::Balancer,
}

impl UdpAssoc {
    pub fn new(
        sock: Arc<UdpSocket>,
        raddr: SockAddrStore,
        remote_key: RemoteAddr,
        cancel_tx: watch::Sender<bool>,
        #[cfg(feature = "balance")] token: realm_lb::Token,
        #[cfg(feature = "balance")] balancer: realm_lb::Balancer,
    ) -> Self {
        Self {
            sock,
            raddr,
            remote_key,
            cancel_tx,
            last_active_ns: AtomicU64::new(monotonic_now_ns()),
            #[cfg(feature = "balance")]
            token,
            #[cfg(feature = "balance")]
            balancer,
        }
    }

    #[inline]
    pub fn touch(&self) {
        self.touch_at(monotonic_now_ns());
    }

    #[inline]
    pub fn touch_at(&self, now_ns: u64) {
        let prev = self.last_active_ns.load(Ordering::Relaxed);
        if now_ns.saturating_sub(prev) >= TOUCH_COALESCE_NS {
            self.last_active_ns.store(now_ns, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn last_active_ns(&self) -> u64 {
        self.last_active_ns.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn set_last_active_ns(&self, ns: u64) {
        self.last_active_ns.store(ns, Ordering::Relaxed);
    }
}

/// Cache-line-aligned shard preventing cross-core false sharing on `RwLock` counters.
#[repr(align(64))]
struct MapShard {
    map: RwLock<HashMap<SocketAddr, Arc<UdpAssoc>>>,
}

impl MapShard {
    fn new() -> Self {
        Self {
            map: RwLock::new(HashMap::new()),
        }
    }
}

/// 16-shard zero-allocation UDP association table storing `Arc<UdpAssoc>` with bounded capacity.
pub struct SockMap {
    shards: [MapShard; NUM_SHARDS],
    count: AtomicUsize,
    evict_cursor: AtomicUsize,
    max_entries: usize,
}

impl SockMap {
    pub fn new() -> Self {
        Self::with_capacity(MAX_UDP_ASSOCIATIONS)
    }

    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            shards: std::array::from_fn(|_| MapShard::new()),
            count: AtomicUsize::new(0),
            evict_cursor: AtomicUsize::new(0),
            max_entries: max_entries.max(1),
        }
    }

    #[cfg(test)]
    #[inline]
    pub fn len(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub fn exact_shard_len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.map.read().unwrap_or_else(|e| e.into_inner()).len())
            .sum()
    }

    #[inline]
    pub fn find(&self, addr: &SocketAddr) -> Option<Arc<UdpAssoc>> {
        let shard = &self.shards[shard_index(addr)];
        let map = shard.map.read().unwrap_or_else(|e| e.into_inner());
        map.get(addr).cloned()
    }

    /// Atomically reserve a capacity slot so total entries can NEVER exceed `max_entries`.
    #[inline]
    fn try_reserve_slot(&self) -> bool {
        let mut cur = self.count.load(Ordering::Acquire);
        loop {
            if cur >= self.max_entries {
                return false;
            }
            match self.count.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Evict one of the oldest idle entries without ever holding two shard locks.
    ///
    /// For small tables (`max_entries <= 256`), scans all shards for exact global oldest-idle
    /// eviction. For large production tables (`max_entries > 256`, e.g. `16_384`), uses O(1)
    /// rotating-shard sampled LRU (2 shards x up to 64 random-order entries = <= 128 buckets)
    /// so UDP source-port floods cannot force O(16,384) full-table scans per insert, falling
    /// back to a full scan only if the sampled shards have no evictable candidate.
    fn evict_oldest_idle(&self, exclude: &SocketAddr, require_unchanged_ts: bool) -> bool {
        if self.max_entries > 256 {
            let start = self.evict_cursor.fetch_add(2, Ordering::Relaxed) & (NUM_SHARDS - 1);
            if self.evict_from_window(start, 2, 64, exclude, require_unchanged_ts) {
                return true;
            }
        }
        self.evict_from_window(0, NUM_SHARDS, usize::MAX, exclude, require_unchanged_ts)
    }

    fn evict_from_window(
        &self,
        start_shard: usize,
        shard_count: usize,
        sample_per_shard: usize,
        exclude: &SocketAddr,
        require_unchanged_ts: bool,
    ) -> bool {
        const TOP_K: usize = 8;
        let mut candidates: [Option<(usize, SocketAddr, u64)>; TOP_K] = [None; TOP_K];
        let mut found = 0usize;

        for offset in 0..shard_count {
            let idx = (start_shard + offset) & (NUM_SHARDS - 1);
            let map = self.shards[idx].map.read().unwrap_or_else(|e| e.into_inner());
            for (k, v) in map.iter().take(sample_per_shard) {
                if k == exclude {
                    continue;
                }
                let ts = v.last_active_ns();
                if found < TOP_K {
                    let mut pos = found;
                    while pos > 0 && candidates[pos - 1].is_some_and(|c| ts < c.2) {
                        candidates[pos] = candidates[pos - 1];
                        pos -= 1;
                    }
                    candidates[pos] = Some((idx, *k, ts));
                    found += 1;
                } else if candidates[TOP_K - 1].is_some_and(|c| ts < c.2) {
                    let mut pos = TOP_K - 1;
                    while pos > 0 && candidates[pos - 1].is_some_and(|c| ts < c.2) {
                        candidates[pos] = candidates[pos - 1];
                        pos -= 1;
                    }
                    candidates[pos] = Some((idx, *k, ts));
                }
            }
        }

        for candidate in candidates.into_iter().take(found).flatten() {
            let (idx, victim_addr, victim_ts) = candidate;
            let mut map = self.shards[idx].map.write().unwrap_or_else(|e| e.into_inner());
            let should_evict = match map.get(&victim_addr) {
                Some(existing) => !require_unchanged_ts || existing.last_active_ns() == victim_ts,
                None => false,
            };
            if should_evict {
                if let Some(evicted) = map.remove(&victim_addr) {
                    self.count.fetch_sub(1, Ordering::AcqRel);
                    let _ = evicted.cancel_tx.send(true);
                    log::debug!(
                        "[udp]evicted oldest idle association {} (cap={})",
                        victim_addr,
                        self.max_entries
                    );
                    return true;
                }
            }
        }

        false
    }

    /// Insert or replace an association, strictly enforcing `max_entries` under concurrency.
    ///
    /// Returns `true` if inserted/replaced, or `false` if dropped under extreme contention
    /// (cancelling `assoc` so its caller does not spawn an unindexed `send_back` task).
    pub fn insert(&self, addr: SocketAddr, assoc: Arc<UdpAssoc>) -> bool {
        let idx = shard_index(&addr);

        // Fast path: replace an existing association or atomically reserve a free slot.
        {
            let mut map = self.shards[idx].map.write().unwrap_or_else(|e| e.into_inner());
            if let Some(prev) = map.get_mut(&addr) {
                let old = std::mem::replace(prev, assoc);
                let _ = old.cancel_tx.send(true);
                return true;
            }
            if self.try_reserve_slot() {
                map.insert(addr, assoc);
                return true;
            }
        }

        // Table is at capacity: loop eviction until we atomically reserve a slot (or `addr`
        // raced into the map and can be replaced without growing).
        const MAX_EVICT_ATTEMPTS: usize = 128;
        for attempt in 0..MAX_EVICT_ATTEMPTS {
            if self.try_reserve_slot() {
                let mut map = self.shards[idx].map.write().unwrap_or_else(|e| e.into_inner());
                if let Some(prev) = map.insert(addr, assoc) {
                    // Another task inserted `addr` while we were reserving: release extra slot.
                    self.count.fetch_sub(1, Ordering::AcqRel);
                    let _ = prev.cancel_tx.send(true);
                }
                return true;
            }

            // Re-check replacement before scanning shards.
            {
                let mut map = self.shards[idx].map.write().unwrap_or_else(|e| e.into_inner());
                if let Some(prev) = map.get_mut(&addr) {
                    let old = std::mem::replace(prev, assoc);
                    let _ = old.cancel_tx.send(true);
                    return true;
                }
            }

            let require_unchanged_ts = attempt < 8;
            if !self.evict_oldest_idle(&addr, require_unchanged_ts) {
                // Concurrent evictors may have removed the same candidates or a slot is momentarily
                // reserved mid-insert; check if table is completely empty/contended and yield.
                if self.count.load(Ordering::Acquire) < self.max_entries {
                    continue;
                }
                std::thread::yield_now();
            }
        }

        // Never exceed `max_entries` even under pathological contention.
        let _ = assoc.cancel_tx.send(true);
        log::warn!(
            "[udp]association table full (cap={}), dropping new association {}",
            self.max_entries,
            addr
        );
        false
    }

    #[inline]
    pub fn remove_if_same(&self, addr: &SocketAddr, rsock: &Arc<UdpSocket>) -> bool {
        let mut map = self.shards[shard_index(addr)]
            .map
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = map.get(addr) {
            if Arc::ptr_eq(&existing.sock, rsock) {
                if let Some(removed) = map.remove(addr) {
                    self.count.fetch_sub(1, Ordering::AcqRel);
                    let _ = removed.cancel_tx.send(true);
                    if map.capacity() > 128 && map.len().saturating_mul(4) <= map.capacity() {
                        map.shrink_to_fit();
                    }
                }
                return true;
            }
        }
        false
    }

    pub fn retain_remotes(&self, valid: &[RemoteAddr]) {
        for shard in &self.shards {
            let mut map = shard.map.write().unwrap_or_else(|e| e.into_inner());
            let before = map.len();
            map.retain(|_, assoc| {
                let keep = valid.iter().any(|r| r == &assoc.remote_key);
                if !keep {
                    let _ = assoc.cancel_tx.send(true);
                }
                keep
            });
            let removed = before - map.len();
            if removed > 0 {
                self.count.fetch_sub(removed, Ordering::AcqRel);
                if map.capacity() > 128 && map.len().saturating_mul(4) <= map.capacity() {
                    map.shrink_to_fit();
                }
            }
        }
    }

    pub fn clear(&self) {
        for shard in &self.shards {
            let mut map = shard.map.write().unwrap_or_else(|e| e.into_inner());
            let drained = map.len();
            for (_, assoc) in map.drain() {
                let _ = assoc.cancel_tx.send(true);
            }
            if drained > 0 {
                self.count.fetch_sub(drained, Ordering::AcqRel);
            }
            if map.capacity() > 64 {
                map.shrink_to_fit();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn dummy_assoc(remote: RemoteAddr, active_ns: u64) -> (Arc<UdpAssoc>, watch::Receiver<bool>) {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let raddr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let (tx, rx) = watch::channel(false);
        #[cfg(feature = "balance")]
        let assoc = Arc::new(UdpAssoc::new(
            sock,
            raddr.into(),
            remote,
            tx,
            realm_lb::Token(0),
            realm_lb::Balancer::Off,
        ));
        #[cfg(not(feature = "balance"))]
        let assoc = Arc::new(UdpAssoc::new(sock, raddr.into(), remote, tx));
        assoc.set_last_active_ns(active_ns);
        (assoc, rx)
    }

    #[tokio::test]
    async fn sharded_sockmap_enforces_cap_evicts_oldest_idle_and_zero_clones_arc() {
        let map = SockMap::with_capacity(3);
        let remote = RemoteAddr::SocketAddr("127.0.0.1:53".parse().unwrap());

        let a1: SocketAddr = "127.0.0.1:10001".parse().unwrap();
        let a2: SocketAddr = "127.0.0.1:10002".parse().unwrap();
        let a3: SocketAddr = "127.0.0.1:10003".parse().unwrap();
        let a4: SocketAddr = "127.0.0.1:10004".parse().unwrap();

        let (u1, rx1) = dummy_assoc(remote.clone(), 100).await;
        let (u2, rx2) = dummy_assoc(remote.clone(), 50).await; // oldest idle!
        let (u3, _rx3) = dummy_assoc(remote.clone(), 200).await;
        let (u4, _rx4) = dummy_assoc(remote.clone(), 300).await;

        assert!(map.insert(a1, u1.clone()));
        assert!(map.insert(a2, u2.clone()));
        assert!(map.insert(a3, u3.clone()));
        assert_eq!(map.len(), 3);

        // Lookup returns exact same Arc (zero RemoteAddr/String clone).
        let found = map.find(&a1).unwrap();
        assert!(Arc::ptr_eq(&found, &u1));

        // 4th insert must evict oldest idle (a2) and trigger its cancel_rx!
        assert!(map.insert(a4, u4));
        assert_eq!(map.len(), 3);
        assert_eq!(map.exact_shard_len(), 3);
        assert!(map.find(&a2).is_none(), "oldest idle association must be evicted");
        assert!(*rx2.borrow(), "evicted association must be cancelled");
        assert!(!*rx1.borrow(), "newer active association must survive");
        assert!(map.find(&a1).is_some());
        assert!(map.find(&a3).is_some());
        assert!(map.find(&a4).is_some());

        map.clear();
        assert_eq!(map.len(), 0);
        assert_eq!(map.exact_shard_len(), 0);
        assert!(*rx1.borrow());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sharded_sockmap_enforces_strict_cap_under_concurrent_inserts() {
        let cap = 16usize;
        let map = Arc::new(SockMap::with_capacity(cap));
        let remote = RemoteAddr::SocketAddr("127.0.0.1:53".parse().unwrap());
        let shared_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let raddr: SocketAddr = "127.0.0.1:9".parse().unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(32));
        let mut handles = Vec::with_capacity(32);

        for task_id in 0..32u16 {
            let map = map.clone();
            let remote = remote.clone();
            let sock = shared_sock.clone();
            let barrier = barrier.clone();
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                for seq in 0..20u16 {
                    let port = 20_000 + task_id * 32 + seq;
                    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
                    let (tx, _rx) = watch::channel(false);
                    #[cfg(feature = "balance")]
                    let assoc = Arc::new(UdpAssoc::new(
                        sock.clone(),
                        raddr.into(),
                        remote.clone(),
                        tx,
                        realm_lb::Token(0),
                        realm_lb::Balancer::Off,
                    ));
                    #[cfg(not(feature = "balance"))]
                    let assoc = Arc::new(UdpAssoc::new(sock.clone(), raddr.into(), remote.clone(), tx));
                    assoc.set_last_active_ns((task_id as u64) * 100 + (seq as u64));

                    map.insert(addr, assoc);
                    let observed = map.len();
                    assert!(
                        observed <= cap,
                        "SockMap count exceeded capacity under concurrency: observed={observed} > cap={cap}"
                    );
                }
            }));
        }

        for h in handles {
            h.await.unwrap();
        }

        assert!(map.len() <= cap, "final count {} exceeded cap {}", map.len(), cap);
        assert_eq!(
            map.len(),
            map.exact_shard_len(),
            "atomic count must match exact total shard entries"
        );
        map.clear();
        assert_eq!(map.len(), 0);
        assert_eq!(map.exact_shard_len(), 0);
    }

    #[tokio::test]
    async fn touch_at_coalesces_sub_100ms_writes() {
        let remote = RemoteAddr::SocketAddr("127.0.0.1:53".parse().unwrap());
        let (assoc, _rx) = dummy_assoc(remote, 1_000_000_000).await;

        assoc.touch_at(1_050_000_000); // +50ms < 100ms: coalesced
        assert_eq!(assoc.last_active_ns(), 1_000_000_000);

        assoc.touch_at(1_100_000_000); // +100ms: persisted
        assert_eq!(assoc.last_active_ns(), 1_100_000_000);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn bench_sockmap_concurrent_find_and_full_cap_eviction() {
        let cap = if cfg!(debug_assertions) { 512usize } else { 4_096usize };
        let map = Arc::new(SockMap::with_capacity(cap));
        let remote = RemoteAddr::SocketAddr("127.0.0.1:53".parse().unwrap());
        let shared_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let raddr: SocketAddr = "127.0.0.1:9".parse().unwrap();

        let make_assoc = |ts: u64| {
            let (tx, _rx) = watch::channel(false);
            #[cfg(feature = "balance")]
            let a = Arc::new(UdpAssoc::new(
                shared_sock.clone(),
                raddr.into(),
                remote.clone(),
                tx,
                realm_lb::Token(0),
                realm_lb::Balancer::Off,
            ));
            #[cfg(not(feature = "balance"))]
            let a = Arc::new(UdpAssoc::new(shared_sock.clone(), raddr.into(), remote.clone(), tx));
            a.set_last_active_ns(ts);
            a
        };

        let mut addrs = Vec::with_capacity(cap);
        for i in 0..cap {
            let a: SocketAddr = format!("10.0.{}.{}:{}", (i >> 8) & 0xff, i & 0xff, 10_000 + (i % 50_000))
                .parse()
                .unwrap();
            assert!(map.insert(a, make_assoc((i + 1) as u64)));
            addrs.push(a);
        }
        assert_eq!(map.len(), cap);

        // 1. Concurrent find() across 8 threads
        let find_threads = 8usize;
        let finds_per_thread = if cfg!(debug_assertions) { 5_000 } else { 50_000 };
        let addrs_arc = Arc::new(addrs);
        let t0 = Instant::now();
        let mut handles = Vec::with_capacity(find_threads);
        for tid in 0..find_threads {
            let map = Arc::clone(&map);
            let addrs = Arc::clone(&addrs_arc);
            handles.push(std::thread::spawn(move || {
                let mut hits = 0usize;
                for i in 0..finds_per_thread {
                    let idx = (i * 7 + tid * 31) % cap;
                    if map.find(&addrs[idx]).is_some() {
                        hits += 1;
                    }
                }
                hits
            }));
        }
        for h in handles {
            assert_eq!(h.join().unwrap(), finds_per_thread);
        }
        let find_elapsed = t0.elapsed();
        let find_total = (find_threads * finds_per_thread) as f64;
        eprintln!(
            "[bench] realm_core::SockMap::find (cap={}, {}x{}): {:.1} ns/op ({:.0} ops/s)",
            cap,
            find_threads,
            finds_per_thread,
            find_elapsed.as_nanos() as f64 / find_total,
            find_total / find_elapsed.as_secs_f64().max(1e-9)
        );

        // 2. Full-capacity eviction churn (UDP flood simulation)
        let evict_iters = if cfg!(debug_assertions) { 100usize } else { 1_000usize };
        let t1 = Instant::now();
        for seq in 0..evict_iters {
            let a: SocketAddr = format!("10.1.{}.{}:{}", (seq >> 8) & 0xff, seq & 0xff, 40_000 + (seq % 20_000))
                .parse()
                .unwrap();
            assert!(map.insert(a, make_assoc((cap + seq + 1) as u64)));
        }
        let evict_elapsed = t1.elapsed();
        assert_eq!(map.len(), cap);
        assert_eq!(map.exact_shard_len(), cap);
        eprintln!(
            "[bench] realm_core::SockMap::insert_evict (cap={}, {} inserts): {:.2} us/op ({:.0} ops/s)",
            cap,
            evict_iters,
            (evict_elapsed.as_nanos() as f64 / evict_iters as f64) / 1000.0,
            evict_iters as f64 / evict_elapsed.as_secs_f64().max(1e-9)
        );
        map.clear();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sharded_sockmap_skewed_shard_flood_eviction_16_threads() {
        // cap > 256 activates the O(1) 2-shard rotating sampled LRU path; concentrating
        // ALL entries into shards 0 and 1 forces heavy fallback to full-window eviction
        // under 16-thread contention without exceeding cap or livelocking.
        let cap = 512usize;
        let map = Arc::new(SockMap::with_capacity(cap));
        let remote = RemoteAddr::SocketAddr("127.0.0.1:53".parse().unwrap());
        let shared_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let raddr: SocketAddr = "127.0.0.1:9".parse().unwrap();

        let make_assoc = |ts: u64| {
            let (tx, _rx) = watch::channel(false);
            #[cfg(feature = "balance")]
            let a = Arc::new(UdpAssoc::new(
                shared_sock.clone(),
                raddr.into(),
                remote.clone(),
                tx,
                realm_lb::Token(0),
                realm_lb::Balancer::Off,
            ));
            #[cfg(not(feature = "balance"))]
            let a = Arc::new(UdpAssoc::new(shared_sock.clone(), raddr.into(), remote.clone(), tx));
            a.set_last_active_ns(ts);
            a
        };

        // Pre-compute 512 + 16*64 = 1536 distinct SocketAddrs that ALL hash to shard 0 or 1.
        let mut skewed = Vec::with_capacity(cap + 16 * 64);
        let mut seed: u32 = 1;
        while skewed.len() < cap + 16 * 64 {
            let ip = std::net::Ipv4Addr::new(
                10,
                ((seed >> 16) & 0xff) as u8,
                ((seed >> 8) & 0xff) as u8,
                (seed & 0xff) as u8,
            );
            let port = 10_000 + ((seed % 50_000) as u16);
            let addr = SocketAddr::new(IpAddr::V4(ip), port);
            if shard_index(&addr) < 2 {
                skewed.push(addr);
            }
            seed += 1;
        }

        // Fill table to exact capacity using only shards 0 & 1 (shards 2..15 remain empty).
        for (i, &addr) in skewed[..cap].iter().enumerate() {
            assert!(map.insert(addr, make_assoc((i + 1) as u64)));
        }
        assert_eq!(map.len(), cap);
        assert_eq!(map.exact_shard_len(), cap);

        // Hammer with 16 concurrent threads inserting brand-new skewed addresses.
        let flood = Arc::new(skewed[cap..].to_vec());
        let barrier = Arc::new(std::sync::Barrier::new(16));
        let mut handles = Vec::with_capacity(16);
        for tid in 0..16usize {
            let map = Arc::clone(&map);
            let flood = Arc::clone(&flood);
            let barrier = Arc::clone(&barrier);
            let sock = Arc::clone(&shared_sock);
            let remote = remote.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                for seq in 0..64usize {
                    let addr = flood[tid * 64 + seq];
                    let (tx, _rx) = watch::channel(false);
                    #[cfg(feature = "balance")]
                    let assoc = Arc::new(UdpAssoc::new(
                        sock.clone(),
                        raddr.into(),
                        remote.clone(),
                        tx,
                        realm_lb::Token(0),
                        realm_lb::Balancer::Off,
                    ));
                    #[cfg(not(feature = "balance"))]
                    let assoc = Arc::new(UdpAssoc::new(sock.clone(), raddr.into(), remote.clone(), tx));
                    assoc.set_last_active_ns((cap + tid * 64 + seq + 1) as u64);
                    let _ = map.insert(addr, assoc);
                    assert!(
                        map.len() <= cap,
                        "skewed flood exceeded cap: observed={} > cap={}",
                        map.len(),
                        cap
                    );
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert!(map.len() <= cap);
        assert_eq!(map.len(), map.exact_shard_len());
        map.clear();
        assert_eq!(map.len(), 0);
        assert_eq!(map.exact_shard_len(), 0);
    }
}
