use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use super::{Balance, HealthCheckConfig, Token, now_ms, saturating_inc_u32};

/// Iphash node.
#[derive(Debug)]
struct Node {
    hash: u32,
    token: Token,
}

#[derive(Debug)]
struct BackendHealth {
    fails: AtomicU32,
    cooldown_until_ms: AtomicU64,
}

/// Iphash balancer with optional passive health check & failover.
#[derive(Debug)]
pub struct IpHash {
    nodes: Vec<Node>,
    total: u8,
    config: Option<HealthCheckConfig>,
    health: Vec<BackendHealth>,
}

#[inline]
fn bit_is_set(mask: &[u64; 4], idx: usize) -> bool {
    (mask[idx >> 6] & (1u64 << (idx & 63))) != 0
}

#[inline]
fn bit_set(mask: &mut [u64; 4], idx: usize) {
    mask[idx >> 6] |= 1u64 << (idx & 63);
}

#[inline]
fn backend_available(health: &BackendHealth, cfg: HealthCheckConfig, now: u64) -> bool {
    let fails = health.fails.load(Ordering::Acquire);
    if fails < cfg.max_fails.max(1) {
        return true;
    }
    let until = health.cooldown_until_ms.load(Ordering::Acquire);
    if now < until {
        return false;
    }
    if until != 0 {
        let probe_until = now.saturating_add(cfg.fail_timeout_ms.clamp(1, 2_000));
        return health
            .cooldown_until_ms
            .compare_exchange(until, probe_until, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok();
    }
    true
}

impl Balance for IpHash {
    type State = IpAddr;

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
                nodes: Vec::new(),
                total: weights.len() as u8,
                config,
                health,
            };
        }

        let ratio = replica_ratio(weights);
        let count = weights
            .iter()
            .map(|x| (*x).max(1) as usize * ratio as usize + 1)
            .sum();
        let mut nodes: Vec<Node> = Vec::with_capacity(count);

        for (n, weight) in weights
            .iter()
            .map(|x| (*x).max(1) as usize * ratio as usize)
            .enumerate()
        {
            let token = Token(n as u8);

            for vidx in 0..=weight {
                let buf = format!("{0} {1}", n, vidx);
                let hash = chash(buf.as_bytes());
                nodes.push(Node { hash, token });
            }
        }

        nodes.sort_unstable_by_key(|node| node.hash);

        Self {
            nodes,
            total: weights.len() as u8,
            config,
            health,
        }
    }

    fn next(&self, state: &Self::State) -> Option<Token> {
        if self.total == 0 {
            return None;
        }
        if self.total == 1 || self.nodes.is_empty() {
            return Some(Token(0));
        }

        let canonical = state.to_canonical();
        let hash = match canonical {
            IpAddr::V4(x) => chash_for_ip(&x.octets()),
            IpAddr::V6(x) => chash_for_ip(&x.octets()),
        };

        let idx = match self.nodes.binary_search_by_key(&hash, |node| node.hash) {
            Ok(idx) => idx,
            Err(idx) if idx >= self.nodes.len() => 0,
            Err(idx) => idx,
        };

        let initial_token = self.nodes[idx].token;
        let Some(cfg) = self.config else {
            return Some(initial_token);
        };

        let now = now_ms();
        let initial_backend = initial_token.0 as usize;

        if let Some(health) = self.health.get(initial_backend) {
            if backend_available(health, cfg, now) {
                return Some(initial_token);
            }
        }

        // Probe along the hash ring using a 256-bit visited mask (supports up to 255 backends).
        let mut visited = [0u64; 4];
        bit_set(&mut visited, initial_backend);
        let mut visited_count = 1usize;

        let nodes_len = self.nodes.len();
        for offset in 1..nodes_len {
            let probe_idx = (idx + offset) % nodes_len;
            let probe_token = self.nodes[probe_idx].token;
            let probe_backend = probe_token.0 as usize;

            if bit_is_set(&visited, probe_backend) {
                continue;
            }
            bit_set(&mut visited, probe_backend);
            visited_count += 1;

            if let Some(health) = self.health.get(probe_backend) {
                if backend_available(health, cfg, now) {
                    return Some(probe_token);
                }
            }

            if visited_count >= self.total as usize {
                break;
            }
        }

        // All backends are in cooldown: fall back to the primary without wiping its cooldown.
        Some(initial_token)
    }

    #[inline]
    fn on_success(&self, token: Token) {
        if self.config.is_none() {
            return;
        }
        if let Some(health) = self.health.get(token.0 as usize) {
            if health.cooldown_until_ms.load(Ordering::Acquire) != 0 {
                health.cooldown_until_ms.store(0, Ordering::Release);
            }
            if health.fails.load(Ordering::Acquire) != 0 {
                health.fails.store(0, Ordering::Release);
            }
        }
    }

    fn on_failure(&self, token: Token) {
        let Some(cfg) = self.config else {
            return;
        };
        if let Some(health) = self.health.get(token.0 as usize) {
            // Publish cooldown BEFORE incrementing `fails` (Release -> Acquire edge).
            let until = now_ms().saturating_add(cfg.fail_timeout_ms);
            health.cooldown_until_ms.store(until, Ordering::Release);
            let _ = saturating_inc_u32(&health.fails);
        }
    }
}

use chash::{chash, chash_for_ip};
mod chash {
    const SEED: u32 = 0xbc9f1d34;
    const M: u32 = 0xc6a4a793;

    macro_rules! c_add {
        ($a:expr, $b:expr) => {
            $a.wrapping_add($b)
        };
    }

    macro_rules! c_mul {
        ($a:expr, $b:expr) => {
            $a.wrapping_mul($b)
        };
    }

    pub fn chash(buf: &[u8]) -> u32 {
        let mut h = SEED ^ c_mul!(buf.len() as u32, M);
        let mut b = buf;
        let mut len = buf.len();

        while len >= 4 {
            h = c_add!(
                h,
                (b[0] as u32) | ((b[1] as u32) << 8) | ((b[2] as u32) << 16) | ((b[3] as u32) << 24)
            );

            h = c_mul!(h, M);
            h ^= h >> 16;
            b = &b[4..];
            len -= 4;
        }

        if len == 3 {
            h = c_add!(h, (b[2] as u32) << 16);
            len -= 1;
        }

        if len == 2 {
            h = c_add!(h, (b[1] as u32) << 8);
            len -= 1;
        }

        if len == 1 {
            h = c_add!(h, b[0] as u32);
            h = c_mul!(h, M);
            h ^= h >> 24;
        }

        h
    }

    #[allow(unknown_lints, clippy::chunks_exact_to_as_chunks)]
    pub fn chash_for_ip(buf: &[u8]) -> u32 {
        let mut h = SEED ^ c_mul!(buf.len() as u32, M);

        for chunk in buf.chunks_exact(4) {
            let b = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            h = c_add!(h, b);
            h = c_mul!(h, M);
            h ^= h >> 16;
        }

        h
    }
}

fn replica_ratio(weights: &[u8]) -> u8 {
    const MIN_REPLICA: u8 = 128;

    let max = weights.iter().copied().max().unwrap_or(1).max(1);

    if max >= MIN_REPLICA {
        1
    } else {
        f64::ceil(MIN_REPLICA as f64 / max as f64) as u8
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn ih_failover_handles_over_32_backends_and_v4_mapped_v6() {
        let cfg = HealthCheckConfig {
            max_fails: 1,
            fail_timeout_ms: 60_000,
        };
        let iphash = IpHash::new(&[1; 40], Some(cfg));
        let ip4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        let ip6_mapped = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc633, 0x6407));
        let initial = iphash.next(&ip4).unwrap();
        assert_eq!(initial, iphash.next(&ip6_mapped).unwrap());

        iphash.on_failure(initial);
        let failover = iphash.next(&ip4).unwrap();
        assert_ne!(failover, initial);
    }

    #[test]
    fn chash_for_ip_is_alignment_independent_and_matches_chash() {
        let ipv4 = [198u8, 51, 100, 7];
        let ipv6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3];

        let expected_v4 = chash(&ipv4);
        let expected_v6 = chash(&ipv6);

        let mut storage = [0u8; 32];
        for offset in 0..4 {
            storage[offset..offset + 4].copy_from_slice(&ipv4);
            assert_eq!(chash_for_ip(&storage[offset..offset + 4]), expected_v4);

            storage[offset..offset + 16].copy_from_slice(&ipv6);
            assert_eq!(chash_for_ip(&storage[offset..offset + 16]), expected_v6);
        }
    }

    #[test]
    fn ih_saturates_fails_and_preserves_cooldown_when_all_failed() {
        let cfg = HealthCheckConfig {
            max_fails: 1,
            fail_timeout_ms: 60_000,
        };
        let iphash = IpHash::new(&[1, 1], Some(cfg));
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let primary = iphash.next(&ip).unwrap();
        let backup = Token(1 - primary.0);

        iphash.health[primary.0 as usize].fails.store(u32::MAX, Ordering::Release);
        iphash.on_failure(primary);
        assert_eq!(iphash.health[primary.0 as usize].fails.load(Ordering::Acquire), u32::MAX);
        iphash.on_failure(backup);

        // Both in cooldown: falls back to primary without erasing primary's cooldown.
        assert_eq!(iphash.next(&ip), Some(primary));
        assert!(iphash.health[primary.0 as usize].cooldown_until_ms.load(Ordering::Acquire) > now_ms());

        // When backup recovers, primary is still in cooldown so traffic shifts cleanly to backup.
        iphash.on_success(backup);
        assert_eq!(iphash.next(&ip), Some(backup));
    }

    #[test]
    fn ih_handles_empty_and_clamps_over_u8_max_weights_without_panicking() {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let empty = IpHash::new(&[], None);
        assert_eq!(empty.total(), 0);
        assert_eq!(empty.next(&ip), None);

        let oversized = vec![1u8; 300];
        let clamped = IpHash::new(&oversized, None);
        assert_eq!(clamped.total(), u8::MAX);
        assert!(clamped.next(&ip).is_some());
    }
}
