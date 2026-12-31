use std::sync::atomic::{AtomicUsize, Ordering};
use super::{BackendHealth, Balance, HealthCheckConfig, Token, now_ms};

#[derive(Debug)]
pub struct Ha { backends: Vec<BackendHealth>, total: u8, config: HealthCheckConfig, active: AtomicUsize, rotate_cursor: AtomicUsize }

impl Balance for Ha {
    type State = ();
    fn total(&self) -> u8 { self.total }

    fn with_health(weights: &[u8], config: Option<HealthCheckConfig>) -> Self {
        let n = weights.len().min(u8::MAX as usize);
        Self { backends: (0..n).map(|_| BackendHealth::default()).collect(), total: n as u8, config: config.unwrap_or_default(), active: AtomicUsize::new(0), rotate_cursor: AtomicUsize::new(0) }
    }

    fn next(&self, _: &Self::State) -> Option<Token> {
        if self.total <= 1 { return (self.total == 1).then_some(Token(0)); }
        let (now, len) = (now_ms(), self.backends.len());
        if self.config.auto_failback {
            for i in 0..len {
                if self.backends[i].is_available(self.config, now) { return Some(Token(i as u8)); }
            }
        } else {
            let max_fails = self.config.max_fails.max(1);
            let cur = self.active.load(Ordering::Acquire).min(len - 1);
            if self.backends[cur].fails.load(Ordering::Acquire) < max_fails { return Some(Token(cur as u8)); }
            for i in 0..len {
                if i != cur && self.backends[i].fails.load(Ordering::Acquire) < max_fails {
                    self.active.store(i, Ordering::Release);
                    return Some(Token(i as u8));
                }
            }
            for i in 0..len {
                if i != cur && self.backends[i].is_available(self.config, now) {
                    return Some(Token(i as u8));
                }
            }
            if self.backends[cur].is_available(self.config, now) { return Some(Token(cur as u8)); }
        }
        let start = self.rotate_cursor.fetch_add(1, Ordering::Relaxed) % len;
        for step in 0..len {
            let idx = (start + step) % len;
            let until = self.backends[idx].cooldown_until_ms.load(Ordering::Acquire);
            if now >= until && self.backends[idx].try_arm_probe(until, now, self.config.fail_timeout_ms) { return Some(Token(idx as u8)); }
        }
        Some(Token(start as u8))
    }

    #[inline]
    fn on_success(&self, token: Token) {
        if let Some(b) = self.backends.get(token.0 as usize) {
            b.record_success();
            if !self.config.auto_failback {
                let cur = self.active.load(Ordering::Acquire).min(self.backends.len().saturating_sub(1));
                if self.backends.get(cur).is_some_and(|a| a.fails.load(Ordering::Acquire) >= self.config.max_fails.max(1)) {
                    self.active.store(token.0 as usize, Ordering::Release);
                }
            }
        }
    }
    fn on_failure(&self, token: Token) { if let Some(b) = self.backends.get(token.0 as usize) { let _ = b.record_failure(self.config.fail_timeout_ms); } }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn ha_failover_and_recovery() {
        assert_eq!((Ha::new(&[]).next(&()), Ha::new(&[1]).next(&()), Ha::new(&vec![1; 300]).total()), (None, Some(Token(0)), u8::MAX));
        let ha = Ha::with_health(&[1, 1, 1], Some(HealthCheckConfig { max_fails: 2, fail_timeout_ms: 25, auto_failback: true }));
        ha.on_failure(Token(0)); assert_eq!(ha.next(&()), Some(Token(0)));
        ha.on_failure(Token(0)); assert_eq!(ha.next(&()), Some(Token(1)));
        // Backup 1 stays continuously healthy while primary 0's cooldown expires:
        // Ha with auto_failback=true must probe primary 0 and allow recovery back to 0.
        ha.on_success(Token(1));
        assert_eq!(ha.next(&()), Some(Token(1)));
        std::thread::sleep(Duration::from_millis(35));
        assert_eq!(ha.next(&()), Some(Token(0)));
        // Concurrent request while probe is armed stays on healthy backup 1.
        assert_eq!(ha.next(&()), Some(Token(1)));
        ha.on_success(Token(0));
        assert_eq!(ha.next(&()), Some(Token(0)));
        // Sticky mode (auto_failback=false): stays on healthy backup 1 even after primary 0 cooldown expires.
        let sticky = Ha::with_health(&[1, 1], Some(HealthCheckConfig { max_fails: 1, fail_timeout_ms: 20, auto_failback: false }));
        sticky.on_failure(Token(0));
        assert_eq!(sticky.next(&()), Some(Token(1)));
        sticky.on_success(Token(1));
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(sticky.next(&()), Some(Token(1)));
        // When backup 1 later fails, sticky mode probes cooldown-expired primary 0 and promotes it on success.
        sticky.on_failure(Token(1));
        assert_eq!(sticky.next(&()), Some(Token(0)));
        sticky.on_success(Token(0));
        assert_eq!(sticky.next(&()), Some(Token(0)));
        // 3-backend sticky mode: when active backup 1 fails after primary 0's cooldown expired,
        // prefer known-healthy backup 2 over probing previously-failed primary 0.
        let sticky3 = Ha::with_health(&[1, 1, 1], Some(HealthCheckConfig { max_fails: 1, fail_timeout_ms: 20, auto_failback: false }));
        sticky3.on_failure(Token(0));
        assert_eq!(sticky3.next(&()), Some(Token(1)));
        sticky3.on_success(Token(1));
        std::thread::sleep(Duration::from_millis(30));
        sticky3.on_failure(Token(1));
        assert_eq!(sticky3.next(&()), Some(Token(2)));
        assert_eq!(sticky3.next(&()), Some(Token(2)));
    }
}
