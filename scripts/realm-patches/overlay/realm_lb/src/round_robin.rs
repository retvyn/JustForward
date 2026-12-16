use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use super::{Balance, HealthCheckConfig, Token, now_ms, saturating_inc_u32};

/// Round-robin scheduling state (protected by mutex).
#[derive(Debug)]
struct Node {
    cw: i32,
    ew: u8,
    weight: u8,
    token: Token,
}

/// Lock-free passive health state so `on_success` never acquires the scheduling mutex.
#[derive(Debug)]
struct BackendHealth {
    fails: AtomicU32,
    cooldown_until_ms: AtomicU64,
}

/// Round robin balancer with optional passive health check & failover.
#[derive(Debug)]
pub struct RoundRobin {
    nodes: Mutex<Vec<Node>>,
    health: Vec<BackendHealth>,
    total: u8,
    config: Option<HealthCheckConfig>,
    fallback_cursor: AtomicU32,
}

impl Balance for RoundRobin {
    type State = ();

    fn total(&self) -> u8 {
        self.total
    }

    fn new(weights: &[u8], config: Option<HealthCheckConfig>) -> Self {
        let weights = &weights[..weights.len().min(u8::MAX as usize)];

        let health = (0..weights.len())
            .map(|_| BackendHealth {
                fails: AtomicU32::new(0),
                cooldown_until_ms: AtomicU64::new(0),
            })
            .collect();

        if weights.len() <= 1 {
            return Self {
                nodes: Mutex::new(Vec::new()),
                health,
                total: weights.len() as u8,
                config,
                fallback_cursor: AtomicU32::new(0),
            };
        }

        let nodes = weights
            .iter()
            .enumerate()
            .map(|(i, w)| {
                let effective = (*w).max(1);
                Node {
                    ew: effective,
                    cw: 0,
                    weight: effective,
                    token: Token(i as u8),
                }
            })
            .collect();
        Self {
            nodes: Mutex::new(nodes),
            health,
            total: weights.len() as u8,
            config,
            fallback_cursor: AtomicU32::new(0),
        }
    }

    #[allow(clippy::significant_drop_in_scrutinee)]
    fn next(&self, _: &Self::State) -> Option<Token> {
        if self.total == 0 {
            return None;
        }
        if self.total == 1 {
            return Some(Token(0));
        }

        let now = if self.config.is_some() { now_ms() } else { 0 };
        let mut nodes = self.nodes.lock().unwrap_or_else(|e| e.into_inner());
        let mut tw: i32 = 0;
        let mut best: Option<&mut Node> = None;
        let mut best_probe_until: Option<u64> = None;

        for p in nodes.iter_mut() {
            let mut candidate_probe_until: Option<u64> = None;
            if let Some(cfg) = &self.config {
                let h = &self.health[p.token.0 as usize];
                let fails = h.fails.load(Ordering::Acquire);
                if fails >= cfg.max_fails.max(1) {
                    let until = h.cooldown_until_ms.load(Ordering::Acquire);
                    if now < until {
                        continue;
                    }
                    // Cooldown expired: defer arming the half-open probe lease until AFTER
                    // this node actually wins `best`, so a lower-weight recovering node does
                    // not burn its probe window without ever being dispatched.
                    if until != 0 {
                        candidate_probe_until = Some(until);
                    }
                }
            }

            tw += p.ew as i32;
            p.cw += p.ew as i32;

            if let Some(ref x) = best {
                if p.cw > x.cw {
                    best = Some(p);
                    best_probe_until = candidate_probe_until;
                }
            } else {
                best = Some(p);
                best_probe_until = candidate_probe_until;
            }
        }

        if let Some(x) = best {
            let tok = x.token;
            x.cw -= tw;
            if x.ew < x.weight {
                x.ew += 1;
            }
            if let (Some(cfg), Some(until)) = (&self.config, best_probe_until) {
                let probe_until = now.saturating_add(cfg.fail_timeout_ms.clamp(1, 2_000));
                let _ = self.health[tok.0 as usize].cooldown_until_ms.compare_exchange(
                    until,
                    probe_until,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                );
            }
            return Some(tok);
        }

        // All backends are in cooldown: rotate across all candidates rather than returning None.
        if nodes.is_empty() {
            return None;
        }
        let idx = (self.fallback_cursor.fetch_add(1, Ordering::Relaxed) as usize) % nodes.len();
        Some(nodes[idx].token)
    }

    #[inline]
    fn on_success(&self, token: Token) {
        if self.config.is_none() {
            return;
        }
        if let Some(h) = self.health.get(token.0 as usize) {
            // Avoid dirtying cache lines on the healthy hot path.
            // Clear cooldown before `fails` so readers never observe `(fails >= max_fails, until == 0)`
            // produced by a partial reset.
            if h.cooldown_until_ms.load(Ordering::Acquire) != 0 {
                h.cooldown_until_ms.store(0, Ordering::Release);
            }
            if h.fails.load(Ordering::Acquire) != 0 {
                h.fails.store(0, Ordering::Release);
            }
        }
    }

    fn on_failure(&self, token: Token) {
        let Some(cfg) = self.config else {
            return;
        };
        if let Some(h) = self.health.get(token.0 as usize) {
            // Store cooldown BEFORE publishing `fails` (Release -> Acquire edge) so any reader
            // observing `fails >= max_fails` is guaranteed to see the armed cooldown even on ARM64.
            let until = now_ms().saturating_add(cfg.fail_timeout_ms);
            h.cooldown_until_ms.store(until, Ordering::Release);
            let fails = saturating_inc_u32(&h.fails);
            if fails >= cfg.max_fails.max(1) {
                let mut nodes = self.nodes.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(node) = nodes.get_mut(token.0 as usize) {
                    node.ew = 1;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rr_failover_skips_failed_and_recovers() {
        let cfg = HealthCheckConfig {
            max_fails: 2,
            fail_timeout_ms: 60_000,
        };
        let rr = RoundRobin::new(&[1, 1, 1], Some(cfg));

        rr.on_failure(Token(0));
        rr.on_failure(Token(0));

        for _ in 0..10 {
            let picked = rr.next(&()).unwrap();
            assert_ne!(picked, Token(0), "failed backend 0 must be skipped during cooldown");
        }

        // All failed still rotates and never returns None.
        rr.on_failure(Token(1));
        rr.on_failure(Token(1));
        rr.on_failure(Token(2));
        rr.on_failure(Token(2));
        let mut seen = [false; 3];
        for _ in 0..6 {
            let t = rr.next(&()).unwrap();
            seen[t.0 as usize] = true;
        }
        assert!(seen.iter().all(|&x| x));

        // Recording success clears failure state.
        rr.on_success(Token(1));
        for _ in 0..5 {
            assert_eq!(rr.next(&()).unwrap(), Token(1));
        }
    }

    #[test]
    fn rr_handles_max_weights_without_i16_overflow() {
        // 255 backends * weight 255 = 65025 > i16::MAX (32767).
        let weights = vec![255u8; 255];
        let rr = RoundRobin::new(&weights, None);
        for _ in 0..510 {
            assert!(rr.next(&()).is_some());
        }
    }

    #[test]
    fn rr_saturates_fails_and_preserves_cooldown_under_concurrency() {
        use std::sync::Arc;

        let cfg = HealthCheckConfig {
            max_fails: 1,
            fail_timeout_ms: 60_000,
        };
        let rr = Arc::new(RoundRobin::new(&[1, 1], Some(cfg)));

        // Saturating failure count must never wrap u32::MAX -> 0.
        rr.health[0].fails.store(u32::MAX, Ordering::Release);
        rr.on_failure(Token(0));
        assert_eq!(rr.health[0].fails.load(Ordering::Acquire), u32::MAX);
        assert!(rr.health[0].cooldown_until_ms.load(Ordering::Acquire) > now_ms());

        // Concurrent next() readers must never erase an active cooldown on backend 0.
        let mut handles = Vec::new();
        for _ in 0..4 {
            let rr = rr.clone();
            handles.push(std::thread::spawn(move || {
                for _ in 0..2_000 {
                    assert_eq!(rr.next(&()), Some(Token(1)));
                }
            }));
        }
        for _ in 0..500 {
            rr.on_failure(Token(0));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert!(rr.health[0].cooldown_until_ms.load(Ordering::Acquire) > now_ms());
    }

    #[test]
    fn rr_does_not_burn_half_open_probe_lease_before_node_is_selected() {
        let cfg = HealthCheckConfig {
            max_fails: 1,
            fail_timeout_ms: 25,
        };
        // Backend 1 has much higher weight (10) than failed backend 0 (ew=1 after failure).
        let rr = RoundRobin::new(&[1, 10], Some(cfg));
        rr.on_failure(Token(0));

        // Wait for backend 0's cooldown to expire.
        std::thread::sleep(std::time::Duration::from_millis(35));

        // Backend 0 MUST actually receive a half-open probe within a single smooth-WRR cycle
        // (<= 12 calls) rather than burning its probe lease while backend 1 wins `best`.
        let mut probed = false;
        for _ in 0..12 {
            if rr.next(&()) == Some(Token(0)) {
                probed = true;
                break;
            }
        }
        assert!(probed, "recovering lower-weight backend must not be starved of its half-open probe");
        // Immediately after being picked for probe, backend 0's probe lease is armed to prevent stampede.
        assert!(rr.health[0].cooldown_until_ms.load(Ordering::Acquire) > now_ms());
        assert_eq!(rr.next(&()), Some(Token(1)));
    }

    #[test]
    fn rr_handles_empty_and_clamps_over_u8_max_weights_without_panicking() {
        let empty = RoundRobin::new(&[], None);
        assert_eq!(empty.total(), 0);
        assert_eq!(empty.next(&()), None);

        let oversized = vec![1u8; 300];
        let clamped = RoundRobin::new(&oversized, None);
        assert_eq!(clamped.total(), u8::MAX);
        assert!(clamped.next(&()).is_some());
    }
}
