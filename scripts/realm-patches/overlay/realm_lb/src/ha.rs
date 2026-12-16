use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use super::{Balance, HealthCheckConfig, Token, now_ms, saturating_inc_u32};

#[derive(Debug)]
struct HaBackend {
    fails: AtomicU32,
    cooldown_until_ms: AtomicU64,
}

/// Active-standby (HA / FIFO) failover selector with passive recovery.
///
/// Semantics match JustForward's failover selector:
/// - Always prefers unfailed backends in configured priority order (`0..total`).
/// - An expired failure cooldown is NOT recovery evidence while an unfailed
///   lower-priority backup is healthy (avoiding flapping back to a broken primary).
/// - When every backend has failed, rotates among expired candidates (or all
///   backends if none has expired yet) and never returns `None`.
#[derive(Debug)]
pub struct Ha {
    backends: Vec<HaBackend>,
    total: u8,
    config: HealthCheckConfig,
    rotate_cursor: AtomicUsize,
}

impl Balance for Ha {
    type State = ();

    fn total(&self) -> u8 {
        self.total
    }

    fn new(weights: &[u8], config: Option<HealthCheckConfig>) -> Self {
        let weights = &weights[..weights.len().min(u8::MAX as usize)];
        let total = weights.len() as u8;
        let backends = (0..weights.len())
            .map(|_| HaBackend {
                fails: AtomicU32::new(0),
                cooldown_until_ms: AtomicU64::new(0),
            })
            .collect();
        Self {
            backends,
            total,
            config: config.unwrap_or_default(),
            rotate_cursor: AtomicUsize::new(0),
        }
    }

    fn next(&self, _: &Self::State) -> Option<Token> {
        if self.total == 0 {
            return None;
        }
        if self.total == 1 {
            return Some(Token(0));
        }

        let max_fails = self.config.max_fails.max(1);

        // 1. Prefer the highest-priority backend that has not tripped `max_fails`.
        for (idx, b) in self.backends.iter().enumerate() {
            if b.fails.load(Ordering::Acquire) < max_fails {
                return Some(Token(idx as u8));
            }
        }

        // 2. Every backend has failed: rotate among backends whose cooldown has expired.
        let now = now_ms();
        let len = self.backends.len();
        let start = self.rotate_cursor.fetch_add(1, Ordering::Relaxed) % len;
        for step in 0..len {
            let idx = (start + step) % len;
            let until = self.backends[idx].cooldown_until_ms.load(Ordering::Acquire);
            if now >= until {
                if until != 0 {
                    let probe_until = now.saturating_add(self.config.fail_timeout_ms.clamp(1, 2_000));
                    if self.backends[idx]
                        .cooldown_until_ms
                        .compare_exchange(until, probe_until, Ordering::AcqRel, Ordering::Relaxed)
                        .is_err()
                    {
                        continue;
                    }
                }
                return Some(Token(idx as u8));
            }
        }

        // 3. Every backend is still in cooldown: rotate across all candidates.
        Some(Token(start as u8))
    }

    #[inline]
    fn on_success(&self, token: Token) {
        if let Some(b) = self.backends.get(token.0 as usize) {
            if b.cooldown_until_ms.load(Ordering::Acquire) != 0 {
                b.cooldown_until_ms.store(0, Ordering::Release);
            }
            if b.fails.load(Ordering::Acquire) != 0 {
                b.fails.store(0, Ordering::Release);
            }
        }
    }

    fn on_failure(&self, token: Token) {
        if let Some(b) = self.backends.get(token.0 as usize) {
            // Publish cooldown BEFORE incrementing `fails` (Release -> Acquire edge).
            let until = now_ms().saturating_add(self.config.fail_timeout_ms);
            b.cooldown_until_ms.store(until, Ordering::Release);
            let _ = saturating_inc_u32(&b.fails);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ha_empty_returns_none_and_single_returns_zero() {
        let empty = Ha::new(&[], None);
        assert_eq!(empty.next(&()), None);
        let single = Ha::new(&[1], None);
        assert_eq!(single.next(&()), Some(Token(0)));
        let oversized = vec![1u8; 300];
        let clamped = Ha::new(&oversized, None);
        assert_eq!(clamped.total(), u8::MAX);
        assert_eq!(clamped.next(&()), Some(Token(0)));
    }

    #[test]
    fn ha_prefers_primary_fails_over_and_rotates_when_all_dead() {
        let cfg = HealthCheckConfig {
            max_fails: 2,
            fail_timeout_ms: 10,
        };
        let ha = Ha::new(&[1, 1, 1], Some(cfg));

        assert_eq!(ha.next(&()), Some(Token(0)));
        ha.on_failure(Token(0));
        assert_eq!(ha.next(&()), Some(Token(0)));
        ha.on_failure(Token(0));
        // Primary tripped -> falls over to backup 1.
        assert_eq!(ha.next(&()), Some(Token(1)));

        // Even after primary cooldown expires, healthy backup 1 is NOT preempted.
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert_eq!(ha.next(&()), Some(Token(1)));

        // If backup 1 also fails -> falls over to backup 2.
        ha.on_failure(Token(1));
        ha.on_failure(Token(1));
        assert_eq!(ha.next(&()), Some(Token(2)));

        // If backup 2 also fails -> rotates among expired/all candidates and never returns None.
        ha.on_failure(Token(2));
        ha.on_failure(Token(2));
        let picked = ha.next(&());
        assert!(picked.is_some());

        // If primary succeeds on probe, it regains priority 0.
        ha.on_success(Token(0));
        assert_eq!(ha.next(&()), Some(Token(0)));
    }

    #[test]
    fn ha_saturates_fails_and_preserves_cooldown_under_concurrency() {
        use std::sync::Arc;

        let cfg = HealthCheckConfig {
            max_fails: 1,
            fail_timeout_ms: 60_000,
        };
        let ha = Arc::new(Ha::new(&[1, 1], Some(cfg)));
        ha.backends[0].fails.store(u32::MAX, Ordering::Release);
        ha.on_failure(Token(0));
        assert_eq!(ha.backends[0].fails.load(Ordering::Acquire), u32::MAX);
        assert!(ha.backends[0].cooldown_until_ms.load(Ordering::Acquire) > now_ms());

        let mut handles = Vec::new();
        for _ in 0..4 {
            let ha = ha.clone();
            handles.push(std::thread::spawn(move || {
                for _ in 0..2_000 {
                    assert_eq!(ha.next(&()), Some(Token(1)));
                }
            }));
        }
        for _ in 0..500 {
            ha.on_failure(Token(0));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert!(ha.backends[0].cooldown_until_ms.load(Ordering::Acquire) > now_ms());
    }
}
