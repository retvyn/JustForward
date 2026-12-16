use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

pub const NUM_SHARDS: usize = 16;

#[repr(align(64))]
struct Shard<T> {
    lock: Mutex<Vec<T>>,
}

impl<T> Shard<T> {
    const fn new() -> Self {
        Self {
            lock: Mutex::new(Vec::new()),
        }
    }
}

/// 16-shard cache-line-aligned object pool with a strict global active-instance bound.
///
/// Each item created via `try_acquire` owns one reservation in `active` until it is
/// destroyed (dropped), at which point the item's `Drop` implementation must call
/// [`ShardedPool::on_destroy`]. Pooled items retain their reservation while idle in a
/// shard so `active` bounds total live OS resources (pooled + in-use).
pub(crate) struct ShardedPool<T> {
    shards: [Shard<T>; NUM_SHARDS],
    shard_cap: usize,
    max_active: usize,
    active: AtomicUsize,
    cursor: AtomicUsize,
}

impl<T> ShardedPool<T> {
    pub const fn new(shard_cap: usize, max_active: usize) -> Self {
        Self {
            shards: [
                Shard::new(),
                Shard::new(),
                Shard::new(),
                Shard::new(),
                Shard::new(),
                Shard::new(),
                Shard::new(),
                Shard::new(),
                Shard::new(),
                Shard::new(),
                Shard::new(),
                Shard::new(),
                Shard::new(),
                Shard::new(),
                Shard::new(),
                Shard::new(),
            ],
            shard_cap,
            max_active,
            active: AtomicUsize::new(0),
            cursor: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub fn next_shard(&self) -> usize {
        self.cursor.fetch_add(1, Ordering::Relaxed) & (NUM_SHARDS - 1)
    }

    #[inline]
    #[allow(dead_code)]
    pub fn active_count(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    #[inline]
    pub fn on_destroy(&self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }

    #[inline]
    fn try_reserve_active(&self) -> bool {
        let mut cur = self.active.load(Ordering::Acquire);
        loop {
            if cur >= self.max_active {
                return false;
            }
            match self.active.compare_exchange_weak(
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

    fn pop_valid(&self, shard: usize, is_valid: &impl Fn(&T) -> bool) -> Option<T> {
        loop {
            let candidate = {
                let mut guard = self.shards[shard & (NUM_SHARDS - 1)]
                    .lock
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                guard.pop()
            };
            match candidate {
                Some(item) if is_valid(&item) => return Some(item),
                Some(stale) => drop(stale),
                None => return None,
            }
        }
    }

    pub fn try_acquire<E>(
        &self,
        shard: usize,
        is_valid: impl Fn(&T) -> bool,
        create: impl FnOnce() -> Result<T, E>,
    ) -> Result<Option<T>, E> {
        // Fast path: reuse an idle cached item from our local shard.
        if let Some(item) = self.pop_valid(shard, &is_valid) {
            return Ok(Some(item));
        }

        // Allocate a fresh item if under the global live resource cap.
        if self.try_reserve_active() {
            return match create() {
                Ok(item) => Ok(Some(item)),
                Err(err) => {
                    self.active.fetch_sub(1, Ordering::AcqRel);
                    Err(err)
                }
            };
        }

        // Slow path at global cap: steal an idle cached item from another shard if any exist.
        // Note `pop_valid` may also drop stale items in other shards, freeing active slots.
        for offset in 1..NUM_SHARDS {
            if let Some(item) = self.pop_valid((shard + offset) & (NUM_SHARDS - 1), &is_valid) {
                return Ok(Some(item));
            }
        }

        // If stale items were evicted across other shards above, retry reserving a fresh slot.
        if self.try_reserve_active() {
            return match create() {
                Ok(item) => Ok(Some(item)),
                Err(err) => {
                    self.active.fetch_sub(1, Ordering::AcqRel);
                    Err(err)
                }
            };
        }

        Ok(None)
    }

    pub fn release(&self, shard: usize, item: T, keep: bool) {
        if keep && self.shard_cap > 0 {
            let mut guard = self.shards[shard & (NUM_SHARDS - 1)]
                .lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if guard.len() < self.shard_cap {
                guard.push(item);
                return;
            }
        }
        // Dropped outside the shard mutex so OS close syscalls never run under lock.
        drop(item);
    }

    #[cfg(test)]
    pub fn pooled_count(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock.lock().unwrap_or_else(|e| e.into_inner()).len())
            .sum()
    }
}

#[cfg(test)]
pub(crate) struct PipePoolTestGuard;

#[cfg(test)]
static PIPE_POOL_TEST_LOCK: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
impl Drop for PipePoolTestGuard {
    fn drop(&mut self) {
        PIPE_POOL_TEST_LOCK.store(false, Ordering::Release);
    }
}

/// Async test serialization guard for tests sharing Linux's process-global `PIPE_POOL`.
/// Uses pure `std::sync::atomic::AtomicBool` + `tokio::time::sleep` (no `tokio/sync` feature).
#[cfg(test)]
pub(crate) async fn lock_pipe_pool_test() -> PipePoolTestGuard {
    while PIPE_POOL_TEST_LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }
    PipePoolTestGuard
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    struct DummyItem {
        pool: Arc<ShardedPool<DummyItem>>,
        gen: usize,
        destroyed: Arc<AtomicUsize>,
    }

    impl Drop for DummyItem {
        fn drop(&mut self) {
            self.destroyed.fetch_add(1, Ordering::Relaxed);
            self.pool.on_destroy();
        }
    }

    #[test]
    fn shard_is_cache_line_aligned() {
        assert!(std::mem::align_of::<Shard<usize>>() >= 64);
    }

    #[test]
    fn pool_reuses_respects_cap_invalidates_stale_and_tracks_active_zero_on_drop() {
        let pool = Arc::new(ShardedPool::<DummyItem>::new(2, 4));
        let created = Arc::new(AtomicUsize::new(0));
        let destroyed = Arc::new(AtomicUsize::new(0));

        let make = |pool: &Arc<ShardedPool<DummyItem>>, gen: usize| {
            created.fetch_add(1, Ordering::Relaxed);
            Ok::<DummyItem, ()>(DummyItem {
                pool: Arc::clone(pool),
                gen,
                destroyed: Arc::clone(&destroyed),
            })
        };

        // Acquire up to max_active (4) across shards.
        let i1 = pool.try_acquire(0, |x| x.gen == 1, || make(&pool, 1)).unwrap().unwrap();
        let i2 = pool.try_acquire(0, |x| x.gen == 1, || make(&pool, 1)).unwrap().unwrap();
        let i3 = pool.try_acquire(0, |x| x.gen == 1, || make(&pool, 1)).unwrap().unwrap();
        let i4 = pool.try_acquire(1, |x| x.gen == 1, || make(&pool, 1)).unwrap().unwrap();
        assert_eq!(pool.active_count(), 4);
        assert_eq!(created.load(Ordering::Relaxed), 4);

        // 5th acquire hits global cap cleanly with Ok(None).
        assert!(pool.try_acquire(2, |x| x.gen == 1, || make(&pool, 1)).unwrap().is_none());

        // Release 3 items into shard 0 (shard_cap = 2): 2 cached, 1 destroyed.
        pool.release(0, i1, true);
        pool.release(0, i2, true);
        pool.release(0, i3, true);
        assert_eq!(pool.pooled_count(), 2);
        assert_eq!(pool.active_count(), 3);
        assert_eq!(destroyed.load(Ordering::Relaxed), 1);

        // Acquire from shard 0 reuses cached item without calling create().
        let reused = pool.try_acquire(0, |x| x.gen == 1, || make(&pool, 1)).unwrap().unwrap();
        assert_eq!(created.load(Ordering::Relaxed), 4);
        assert_eq!(pool.pooled_count(), 1);

        // Acquire with gen == 2 invalidates stale gen == 1 item and allocates a fresh gen == 2 item.
        let fresh = pool.try_acquire(0, |x| x.gen == 2, || make(&pool, 2)).unwrap().unwrap();
        assert_eq!(fresh.gen, 2);
        assert_eq!(pool.pooled_count(), 0);
        assert_eq!(destroyed.load(Ordering::Relaxed), 2);

        // Error in create() releases reserved active slot.
        let before = pool.active_count();
        assert!(pool.try_acquire(3, |_| true, || Err::<DummyItem, _>("boom")).is_err());
        assert_eq!(pool.active_count(), before);

        // Releasing with keep = false destroys immediately (dirty pipe path).
        pool.release(1, i4, false);
        drop(reused);
        drop(fresh);
        assert_eq!(pool.active_count(), 0);
        assert_eq!(pool.pooled_count(), 0);
        assert_eq!(created.load(Ordering::Relaxed), destroyed.load(Ordering::Relaxed));
    }

    #[test]
    fn pool_steals_across_shards_when_at_global_cap() {
        let pool = Arc::new(ShardedPool::<DummyItem>::new(4, 2));
        let destroyed = Arc::new(AtomicUsize::new(0));

        let make = |pool: &Arc<ShardedPool<DummyItem>>| {
            Ok::<DummyItem, ()>(DummyItem {
                pool: Arc::clone(pool),
                gen: 1,
                destroyed: Arc::clone(&destroyed),
            })
        };

        let a = pool.try_acquire(0, |_| true, || make(&pool)).unwrap().unwrap();
        let b = pool.try_acquire(0, |_| true, || make(&pool)).unwrap().unwrap();
        // Both live items sit cached in shard 0 while active == max_active (2).
        pool.release(0, a, true);
        pool.release(0, b, true);
        assert_eq!(pool.active_count(), 2);

        // Shard 5 must steal from shard 0 instead of returning None!
        let stolen = pool.try_acquire(5, |_| true, || make(&pool)).unwrap();
        assert!(stolen.is_some());
        drop(stolen);
        // Drain remaining item from shard 0 so active returns to 0.
        let last = pool.try_acquire(0, |_| true, || make(&pool)).unwrap();
        drop(last);
        assert_eq!(pool.active_count(), 0);
    }

    #[test]
    fn pool_allocates_fresh_after_evicting_stale_items_from_other_shards_at_cap() {
        let pool = Arc::new(ShardedPool::<DummyItem>::new(4, 2));
        let destroyed = Arc::new(AtomicUsize::new(0));

        let make = |pool: &Arc<ShardedPool<DummyItem>>, gen: usize| {
            Ok::<DummyItem, ()>(DummyItem {
                pool: Arc::clone(pool),
                gen,
                destroyed: Arc::clone(&destroyed),
            })
        };

        // Fill global cap with stale gen=1 items cached in shard 1.
        let a = pool.try_acquire(1, |x| x.gen == 1, || make(&pool, 1)).unwrap().unwrap();
        let b = pool.try_acquire(1, |x| x.gen == 1, || make(&pool, 1)).unwrap().unwrap();
        pool.release(1, a, true);
        pool.release(1, b, true);
        assert_eq!(pool.active_count(), 2);

        // Acquiring gen=2 on shard 0 must evict stale gen=1 items from shard 1 and allocate gen=2.
        let fresh = pool
            .try_acquire(0, |x| x.gen == 2, || make(&pool, 2))
            .unwrap()
            .expect("must allocate fresh item after evicting stale cross-shard entries");
        assert_eq!(fresh.gen, 2);
        assert_eq!(destroyed.load(Ordering::Relaxed), 2);
        assert_eq!(pool.active_count(), 1);
        drop(fresh);
        assert_eq!(pool.active_count(), 0);
    }

    #[test]
    fn pool_enforces_strict_cap_under_multithreaded_contention() {
        let pool = Arc::new(ShardedPool::<DummyItem>::new(4, 16));
        let destroyed = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();

        for tid in 0..8 {
            let pool = Arc::clone(&pool);
            let destroyed = Arc::clone(&destroyed);
            handles.push(std::thread::spawn(move || {
                let shard = pool.next_shard();
                for iter in 0..200 {
                    if let Ok(Some(item)) = pool.try_acquire(shard, |_| true, || {
                        Ok::<DummyItem, ()>(DummyItem {
                            pool: Arc::clone(&pool),
                            gen: 1,
                            destroyed: Arc::clone(&destroyed),
                        })
                    }) {
                        assert!(pool.active_count() <= 16);
                        pool.release(shard, item, (tid + iter) % 5 != 0);
                    }
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }
        assert!(pool.active_count() <= 16);
        assert_eq!(pool.active_count(), pool.pooled_count());
        // Drop remaining pooled entries cleanly.
        for s in 0..NUM_SHARDS {
            while let Ok(Some(item)) = pool.try_acquire(s, |_| true, || Err::<DummyItem, ()>(())) {
                drop(item);
            }
        }
        assert_eq!(pool.active_count(), 0);
    }

    #[test]
    fn bench_sharded_pool_multithreaded_throughput() {
        let pool = Arc::new(ShardedPool::<DummyItem>::new(16, 2048));
        let destroyed = Arc::new(AtomicUsize::new(0));
        let threads = 8usize;
        let iters_per_thread = if cfg!(debug_assertions) { 5_000 } else { 50_000 };
        let start = std::time::Instant::now();
        let mut handles = Vec::with_capacity(threads);

        for _ in 0..threads {
            let pool = Arc::clone(&pool);
            let destroyed = Arc::clone(&destroyed);
            handles.push(std::thread::spawn(move || {
                let shard = pool.next_shard();
                for _ in 0..iters_per_thread {
                    let item = pool
                        .try_acquire(shard, |_| true, || {
                            Ok::<DummyItem, ()>(DummyItem {
                                pool: Arc::clone(&pool),
                                gen: 1,
                                destroyed: Arc::clone(&destroyed),
                            })
                        })
                        .unwrap()
                        .unwrap();
                    pool.release(shard, item, true);
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }
        let elapsed = start.elapsed();
        let total_ops = (threads * iters_per_thread) as f64;
        let ns_per_op = elapsed.as_nanos() as f64 / total_ops;
        let ops_per_sec = total_ops / elapsed.as_secs_f64().max(1e-9);
        eprintln!(
            "[bench] realm_io::ShardedPool ({} threads x {} ops): {:.1} ns/op ({:.0} ops/s), active={}, pooled={}",
            threads,
            iters_per_thread,
            ns_per_op,
            ops_per_sec,
            pool.active_count(),
            pool.pooled_count()
        );

        assert_eq!(pool.active_count(), pool.pooled_count());
        for s in 0..NUM_SHARDS {
            while let Ok(Some(item)) = pool.try_acquire(s, |_| true, || Err::<DummyItem, ()>(())) {
                drop(item);
            }
        }
        assert_eq!(pool.active_count(), 0);
    }
}
