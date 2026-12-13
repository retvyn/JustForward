use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

/// Peer token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token(pub u8);

/// Passive health check / automatic failover configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthCheckConfig {
    pub max_fails: u32,
    pub fail_timeout_ms: u64,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            max_fails: 2,
            fail_timeout_ms: 120_000,
        }
    }
}

/// Monotonic millisecond clock relative to process start (never jumps backwards).
#[inline]
pub(crate) fn now_ms() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    let epoch = EPOCH.get_or_init(Instant::now);
    // Offset by 1 so 0 can cleanly represent "not in cooldown".
    epoch.elapsed().as_millis() as u64 + 1
}

/// Atomically increment a failure counter with saturation (never wraps `u32::MAX` -> `0`)
/// using `AcqRel` ordering so a prior `Release` store to `cooldown_until_ms` happens-before
/// any `Acquire` load observing the incremented count.
#[inline]
pub(crate) fn saturating_inc_u32(atom: &AtomicU32) -> u32 {
    let mut cur = atom.load(Ordering::Acquire);
    loop {
        let next = cur.saturating_add(1);
        match atom.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return next,
            Err(actual) => cur = actual,
        }
    }
}

/// Load balance traits.
pub trait Balance {
    type State;

    /// Constructor.
    fn new(weights: &[u8], config: Option<HealthCheckConfig>) -> Self;

    /// Get next peer.
    fn next(&self, state: &Self::State) -> Option<Token>;

    /// Total peers.
    fn total(&self) -> u8;

    /// Record a successful upstream connection for a peer.
    fn on_success(&self, token: Token);

    /// Record a failed upstream connection for a peer.
    fn on_failure(&self, token: Token);
}

/// Active-standby HA / FIFO impl.
pub mod ha;

/// Iphash impl.
pub mod ip_hash;

/// Round-robin impl.
pub mod round_robin;

mod balancer;
pub use balancer::{Balancer, BalanceCtx, Strategy};
