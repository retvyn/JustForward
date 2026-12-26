use std::sync::atomic::{AtomicUsize, Ordering};
use super::{BackendHealth, Balance, HealthCheckConfig, Token, now_ms};

#[derive(Debug)]
pub struct Ha { backends: Vec<BackendHealth>, total: u8, config: HealthCheckConfig, rotate_cursor: AtomicUsize }

impl Balance for Ha {
    type State = ();
    fn total(&self) -> u8 { self.total }

    fn with_health(weights: &[u8], config: Option<HealthCheckConfig>) -> Self {
        let n = weights.len().min(u8::MAX as usize);
        Self { backends: (0..n).map(|_| BackendHealth::default()).collect(), total: n as u8, config: config.unwrap_or_default(), rotate_cursor: AtomicUsize::new(0) }
    }

    fn next(&self, _: &Self::State) -> Option<Token> {
        if self.total <= 1 { return (self.total == 1).then_some(Token(0)); }
        let max_fails = self.config.max_fails.max(1);
        if let Some(i) = self.backends.iter().position(|b| b.fails.load(Ordering::Acquire) < max_fails) { return Some(Token(i as u8)); }
        let (now, len) = (now_ms(), self.backends.len());
        let start = self.rotate_cursor.fetch_add(1, Ordering::Relaxed) % len;
        for step in 0..len {
            let idx = (start + step) % len;
            let until = self.backends[idx].cooldown_until_ms.load(Ordering::Acquire);
            if now >= until && self.backends[idx].try_arm_probe(until, now, self.config.fail_timeout_ms) { return Some(Token(idx as u8)); }
        }
        Some(Token(start as u8))
    }

    #[inline] fn on_success(&self, token: Token) { if let Some(b) = self.backends.get(token.0 as usize) { b.record_success(); } }
    fn on_failure(&self, token: Token) { if let Some(b) = self.backends.get(token.0 as usize) { let _ = b.record_failure(self.config.fail_timeout_ms); } }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ha_failover_and_recovery() {
        assert_eq!((Ha::new(&[]).next(&()), Ha::new(&[1]).next(&()), Ha::new(&vec![1; 300]).total()), (None, Some(Token(0)), u8::MAX));
        let ha = Ha::with_health(&[1, 1, 1], Some(HealthCheckConfig { max_fails: 2, fail_timeout_ms: 10 }));
        ha.on_failure(Token(0)); assert_eq!(ha.next(&()), Some(Token(0)));
        ha.on_failure(Token(0)); assert_eq!(ha.next(&()), Some(Token(1)));
        for t in [1, 1, 2, 2] { ha.on_failure(Token(t)); }
        assert!(ha.next(&()).is_some());
        ha.on_success(Token(0)); assert_eq!(ha.next(&()), Some(Token(0)));
    }
}
