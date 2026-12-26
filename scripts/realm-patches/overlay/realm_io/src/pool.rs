use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

pub const NUM_SHARDS: usize = 16;

#[repr(align(64))]
struct Shard<T>(Mutex<Vec<T>>);

pub(crate) struct ShardedPool<T> {
    shards: [Shard<T>; NUM_SHARDS],
    shard_cap: usize,
    max_active: usize,
    active: AtomicUsize,
    cursor: AtomicUsize,
}

impl<T> ShardedPool<T> {
    pub const fn new(shard_cap: usize, max_active: usize) -> Self {
        Self { shards: [const { Shard(Mutex::new(Vec::new())) }; NUM_SHARDS], shard_cap, max_active, active: AtomicUsize::new(0), cursor: AtomicUsize::new(0) }
    }
    #[inline] pub fn next_shard(&self) -> usize { self.cursor.fetch_add(1, Ordering::Relaxed) & (NUM_SHARDS - 1) }
    #[inline] #[allow(dead_code)] pub fn active_count(&self) -> usize { self.active.load(Ordering::Acquire) }
    #[inline] pub fn on_destroy(&self) { self.active.fetch_sub(1, Ordering::AcqRel); }

    #[inline]
    fn try_reserve(&self) -> bool {
        let mut cur = self.active.load(Ordering::Acquire);
        loop {
            if cur >= self.max_active { return false; }
            match self.active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true, Err(a) => cur = a,
            }
        }
    }

    fn pop_valid(&self, shard: usize, valid: &impl Fn(&T) -> bool) -> Option<T> {
        loop {
            match self.shards[shard & (NUM_SHARDS - 1)].0.lock().unwrap_or_else(|e| e.into_inner()).pop() {
                Some(x) if valid(&x) => return Some(x),
                Some(stale) => drop(stale),
                None => return None,
            }
        }
    }

    pub fn try_acquire<E, F: FnOnce() -> Result<T, E>>(&self, shard: usize, valid: impl Fn(&T) -> bool, create: F) -> Result<Option<T>, E> {
        if let Some(x) = self.pop_valid(shard, &valid) { return Ok(Some(x)); }
        let mut create = Some(create);
        let mk = |c: &mut Option<F>| -> Result<Option<T>, E> {
            if !self.try_reserve() { return Ok(None); }
            match c.take() {
                Some(f) => f().map(Some).inspect_err(|_| { self.active.fetch_sub(1, Ordering::AcqRel); }),
                None => { self.active.fetch_sub(1, Ordering::AcqRel); Ok(None) }
            }
        };
        if let Some(x) = mk(&mut create)? { return Ok(Some(x)); }
        for off in 1..NUM_SHARDS { if let Some(x) = self.pop_valid((shard + off) & (NUM_SHARDS - 1), &valid) { return Ok(Some(x)); } }
        mk(&mut create)
    }

    pub fn release(&self, shard: usize, item: T, keep: bool) {
        if keep && self.shard_cap > 0 {
            let mut g = self.shards[shard & (NUM_SHARDS - 1)].0.lock().unwrap_or_else(|e| e.into_inner());
            if g.len() < self.shard_cap { g.push(item); return; }
        }
        drop(item);
    }

    #[cfg(test)]
    pub fn pooled_count(&self) -> usize { self.shards.iter().map(|s| s.0.lock().unwrap_or_else(|e| e.into_inner()).len()).sum() }
}

#[cfg(test)] pub(crate) struct PipePoolTestGuard;
#[cfg(test)] static PIPE_POOL_TEST_LOCK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(test)] impl Drop for PipePoolTestGuard { fn drop(&mut self) { PIPE_POOL_TEST_LOCK.store(false, Ordering::Release); } }
#[cfg(test)] pub(crate) async fn lock_pipe_pool_test() -> PipePoolTestGuard {
    while PIPE_POOL_TEST_LOCK.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() { tokio::time::sleep(std::time::Duration::from_millis(2)).await; }
    PipePoolTestGuard
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    struct Item { pool: Arc<ShardedPool<Item>>, gen: usize }
    impl Drop for Item { fn drop(&mut self) { self.pool.on_destroy(); } }

    #[test]
    fn sharded_pool_cap_steal_and_stale() {
        let p = Arc::new(ShardedPool::<Item>::new(2, 2));
        let mk = |g| Ok::<Item, ()>(Item { pool: p.clone(), gen: g });
        let (a, b) = (p.try_acquire(0, |_| true, || mk(1)).unwrap().unwrap(), p.try_acquire(0, |_| true, || mk(1)).unwrap().unwrap());
        assert!(p.try_acquire(1, |_| true, || mk(1)).unwrap().is_none());
        p.release(0, a, true); p.release(0, b, true);
        let stolen = p.try_acquire(3, |x| x.gen == 1, || mk(1)).unwrap().unwrap();
        let fresh = p.try_acquire(0, |x| x.gen == 2, || mk(2)).unwrap().unwrap();
        assert_eq!((fresh.gen, p.pooled_count(), p.active_count()), (2, 0, 2));
        drop((stolen, fresh)); assert_eq!(p.active_count(), 0);
    }
}
