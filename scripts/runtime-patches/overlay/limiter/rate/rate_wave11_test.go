package rate

import (
	"fmt"
	"testing"
)

func TestRateLimiterUnmatchedIPsDoNotLeakNilEntries(t *testing.T) {
	rl := NewRateLimiter(LimitsOption("192.168.1.1 10")).(*rateLimiter)
	defer rl.Close()

	// Configured IP must be loaded synchronously without sleeping.
	if lim := rl.Limiter("192.168.1.1"); lim == nil || lim.Limit() != 10 {
		t.Fatalf("expected configured IP limiter=10, got %v", lim)
	}

	for i := 0; i < maxRateLimitEntries+8000; i++ {
		ip := fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		if lim := rl.Limiter(ip); lim != nil {
			t.Fatalf("expected nil limiter for unmatched IP %s, got %v", ip, lim)
		}
	}

	rl.mu.Lock()
	cached := len(rl.limits)
	rl.mu.Unlock()
	if cached != 1 {
		t.Fatalf("unmatched IPs leaked into cache: len(limits)=%d, want 1", cached)
	}
}

func TestRateLimiterGlobalOnlyDoesNotCachePerIP(t *testing.T) {
	rl := NewRateLimiter(LimitsOption("$ 50")).(*rateLimiter)
	defer rl.Close()

	for i := 0; i < 5000; i++ {
		ip := fmt.Sprintf("10.1.%d.%d", (i>>8)&0xff, i&0xff)
		lim := rl.Limiter(ip)
		if lim == nil || lim.Limit() != 50 {
			t.Fatalf("expected global limiter 50 for %s, got %v", ip, lim)
		}
	}

	rl.mu.Lock()
	cached := len(rl.limits)
	rl.mu.Unlock()
	if cached != 0 {
		t.Fatalf("global-only rateLimiter cached %d per-IP entries; want 0", cached)
	}
}

func TestRateLimiterPerIPChurnBoundedAndCloseClears(t *testing.T) {
	rl := NewRateLimiter(LimitsOption("$$ 25", "$ 100000")).(*rateLimiter)

	for i := 0; i < maxRateLimitEntries+8000; i++ {
		ip := fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		lim := rl.Limiter(ip)
		if lim == nil || lim.Limit() != 25 {
			t.Fatalf("expected per-IP limiter 25 for %s, got %v", ip, lim)
		}
	}

	rl.mu.Lock()
	cached := len(rl.limits)
	seenLen := len(rl.limitLastSeen)
	rl.mu.Unlock()

	if cached > maxRateLimitEntries {
		t.Fatalf("rateLimiter cache grew to %d, exceeding cap %d", cached, maxRateLimitEntries)
	}
	if seenLen != cached {
		t.Fatalf("limitLastSeen len %d != limits len %d", seenLen, cached)
	}

	if err := rl.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	rl.mu.Lock()
	afterClose := len(rl.limits)
	afterSeen := len(rl.limitLastSeen)
	rl.mu.Unlock()
	if afterClose != 0 || afterSeen != 0 {
		t.Fatalf("expected Close to clear maps, got limits=%d lastSeen=%d", afterClose, afterSeen)
	}
}
