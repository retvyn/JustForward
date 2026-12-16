use std::net::IpAddr;
use std::sync::Arc;
use std::fmt::{Display, Formatter};

use crate::{Balance, HealthCheckConfig, Token};
use crate::ha::Ha;
use crate::ip_hash::IpHash;
use crate::round_robin::RoundRobin;

/// Balance strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    Off,
    IpHash,
    RoundRobin,
    Ha,
}

impl Strategy {
    pub fn try_parse(s: &str) -> Result<Self, String> {
        use Strategy::*;
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(Off),
            "iphash" | "ip_hash" | "hash" => Ok(IpHash),
            "roundrobin" | "round_robin" | "rr" => Ok(RoundRobin),
            "ha" | "fifo" | "failover" => Ok(Ha),
            other => Err(format!("unknown balance strategy: {}", other)),
        }
    }
}

impl From<&str> for Strategy {
    fn from(s: &str) -> Self {
        Self::try_parse(s).unwrap_or_else(|e| panic!("{e}"))
    }
}

impl Display for Strategy {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Strategy::Off => write!(f, "off"),
            Strategy::IpHash => write!(f, "iphash"),
            Strategy::RoundRobin => write!(f, "roundrobin"),
            Strategy::Ha => write!(f, "ha"),
        }
    }
}

/// Balance context to select next peer.
#[derive(Debug)]
pub struct BalanceCtx<'a> {
    pub src_ip: &'a IpAddr,
}

/// Combined load balancer.
#[derive(Debug, Clone, Default)]
pub enum Balancer {
    #[default]
    Off,
    IpHash(Arc<IpHash>, bool),
    RoundRobin(Arc<RoundRobin>, bool),
    Ha(Arc<Ha>, bool),
}

impl Balancer {
    /// Constructor.
    pub fn new(strategy: Strategy, weights: &[u8], config: Option<HealthCheckConfig>) -> Self {
        let failover = config.is_some() || matches!(strategy, Strategy::Ha);
        match strategy {
            Strategy::Off => Self::Off,
            Strategy::IpHash => Self::IpHash(Arc::new(IpHash::new(weights, config)), failover),
            Strategy::RoundRobin => Self::RoundRobin(Arc::new(RoundRobin::new(weights, config)), failover),
            Strategy::Ha => Self::Ha(Arc::new(Ha::new(weights, config)), true),
        }
    }

    /// Get current balance strategy.
    pub fn strategy(&self) -> Strategy {
        match self {
            Balancer::Off => Strategy::Off,
            Balancer::IpHash(_, _) => Strategy::IpHash,
            Balancer::RoundRobin(_, _) => Strategy::RoundRobin,
            Balancer::Ha(_, _) => Strategy::Ha,
        }
    }

    /// Whether passive failover / immediate retry is active for this balancer.
    pub fn has_failover(&self) -> bool {
        match self {
            Balancer::Off => false,
            Balancer::IpHash(_, f) | Balancer::RoundRobin(_, f) | Balancer::Ha(_, f) => *f,
        }
    }

    /// Get total peers.
    pub fn total(&self) -> u8 {
        match self {
            Balancer::Off => 0,
            Balancer::IpHash(iphash, _) => iphash.total(),
            Balancer::RoundRobin(rr, _) => rr.total(),
            Balancer::Ha(ha, _) => ha.total(),
        }
    }

    /// Select next peer.
    pub fn next(&self, ctx: BalanceCtx) -> Option<Token> {
        match self {
            Balancer::Off => Some(Token(0)),
            Balancer::IpHash(iphash, _) => iphash.next(ctx.src_ip),
            Balancer::RoundRobin(rr, _) => rr.next(&()),
            Balancer::Ha(ha, _) => ha.next(&()),
        }
    }

    /// Record success for a peer.
    pub fn on_success(&self, token: Token) {
        match self {
            Balancer::Off => {}
            Balancer::IpHash(iphash, _) => iphash.on_success(token),
            Balancer::RoundRobin(rr, _) => rr.on_success(token),
            Balancer::Ha(ha, _) => ha.on_success(token),
        }
    }

    /// Record failure for a peer.
    pub fn on_failure(&self, token: Token) {
        match self {
            Balancer::Off => {}
            Balancer::IpHash(iphash, _) => iphash.on_failure(token),
            Balancer::RoundRobin(rr, _) => rr.on_failure(token),
            Balancer::Ha(ha, _) => ha.on_failure(token),
        }
    }

    /// Fallible parse from string with optional peer count and health-check config.
    /// Format: `$strategy` (for `ha`/`fifo`/`off`) or `$strategy: $w1, $w2, ...`
    pub fn try_parse_from_str(
        s: &str,
        total_peers: usize,
        config: Option<HealthCheckConfig>,
    ) -> Result<Self, String> {
        let trimmed = s.trim();
        let (strategy_str, weights_str) = match trimmed.split_once(':') {
            Some((st, ws)) => (st.trim(), Some(ws.trim())),
            None => (trimmed, None),
        };
        let strategy = Strategy::try_parse(strategy_str)?;
        if strategy == Strategy::Off {
            return Ok(Self::Off);
        }
        if total_peers > u8::MAX as usize {
            return Err(format!(
                "too many balance peers ({}, max {})",
                total_peers,
                u8::MAX
            ));
        }
        let mut weights: Vec<u8> = match weights_str {
            Some(ws) if !ws.is_empty() => {
                let mut parsed = Vec::new();
                for item in ws.split(',') {
                    let trimmed_item = item.trim();
                    if trimmed_item.is_empty() {
                        continue;
                    }
                    let w = trimmed_item
                        .parse::<u8>()
                        .map_err(|_| format!("invalid balance weight: {}", trimmed_item))?;
                    parsed.push(w);
                    if parsed.len() > u8::MAX as usize {
                        return Err(format!("too many balance weights (max {})", u8::MAX));
                    }
                }
                parsed
            }
            _ => vec![1u8; total_peers],
        };
        if total_peers > 0 {
            if weights.len() > total_peers {
                weights.truncate(total_peers);
            } else if weights.len() < total_peers {
                weights.resize(total_peers, 1);
            }
        }
        Ok(Self::new(strategy, &weights, config))
    }

    /// Backward-compatible parser from string.
    pub fn parse_from_str(s: &str) -> Self {
        Self::try_parse_from_str(s, 0, None).unwrap_or_else(|e| panic!("{e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_balancer_variants() {
        let rr = Balancer::try_parse_from_str("roundrobin: 1, 2, 3", 3, None).unwrap();
        assert_eq!(rr.strategy(), Strategy::RoundRobin);
        assert_eq!(rr.total(), 3);
        assert!(!rr.has_failover());

        let ha = Balancer::try_parse_from_str("ha", 3, Some(HealthCheckConfig::default())).unwrap();
        assert_eq!(ha.strategy(), Strategy::Ha);
        assert_eq!(ha.total(), 3);
        assert!(ha.has_failover());

        let fifo = Balancer::try_parse_from_str("fifo: 1, 1", 2, None).unwrap();
        assert_eq!(fifo.strategy(), Strategy::Ha);
        assert_eq!(fifo.total(), 2);
        assert!(fifo.has_failover());

        // Reject >255 peers or >255 explicit weights without panicking.
        assert!(Balancer::try_parse_from_str("ha", 256, None).is_err());
        let too_many_weights = format!("roundrobin: {}", vec!["1"; 256].join(","));
        assert!(Balancer::try_parse_from_str(&too_many_weights, 2, None).is_err());

        // Hot-reload mismatch normalization: excess weights truncate to total_peers,
        // missing/empty weights pad with default weight 1 so failover tokens stay in bounds.
        let truncated = Balancer::try_parse_from_str(
            "roundrobin: 1, 2, 3, 4",
            2,
            Some(HealthCheckConfig {
                max_fails: 1,
                fail_timeout_ms: 60_000,
            }),
        )
        .unwrap();
        assert_eq!(truncated.total(), 2);
        let ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        truncated.on_failure(Token(0));
        for _ in 0..8 {
            assert_eq!(
                truncated.next(BalanceCtx { src_ip: &ip }),
                Some(Token(1)),
                "truncated balancer must never emit out-of-range tokens or hammer failed backend 0"
            );
        }

        let padded = Balancer::try_parse_from_str("ha: 2", 3, Some(HealthCheckConfig::default())).unwrap();
        assert_eq!(padded.total(), 3);
        let empty_weights = Balancer::try_parse_from_str("roundrobin: , ,", 3, None).unwrap();
        assert_eq!(empty_weights.total(), 3);
    }
}
