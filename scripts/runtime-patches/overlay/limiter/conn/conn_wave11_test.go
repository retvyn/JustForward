package conn

import (
	"fmt"
	"testing"
)

func TestConnLimiterGlobalOnlyDoesNotCachePerIP(t *testing.T) {
	cl := NewConnLimiter(LimitsOption("$ 3")).(*connLimiter)
	defer cl.Close()

	for i := 0; i < 5000; i++ {
		ip := fmt.Sprintf("10.0.%d.%d", (i>>8)&0xff, i&0xff)
		lim := cl.Limiter(ip)
		if lim == nil {
			t.Fatalf("expected global limiter for %s, got nil", ip)
		}
		if lim.Limit() != 3 {
			t.Fatalf("expected limit 3 for %s, got %d", ip, lim.Limit())
		}
	}

	cl.mu.Lock()
	cached := len(cl.limits)
	cl.mu.Unlock()
	if cached != 0 {
		t.Fatalf("global-only connLimiter cached %d per-IP entries; want 0", cached)
	}

	// Verify shared global enforcement across distinct source IPs.
	l1 := cl.Limiter("192.0.2.1")
	l2 := cl.Limiter("192.0.2.2")
	l3 := cl.Limiter("192.0.2.3")
	l4 := cl.Limiter("192.0.2.4")
	if !l1.Allow(1) || !l2.Allow(1) || !l3.Allow(1) {
		t.Fatal("first 3 global connections should be allowed")
	}
	if l4.Allow(1) {
		t.Fatal("4th global connection should be rejected")
	}
	l1.Allow(-1)
	if !l4.Allow(1) {
		t.Fatal("global connection should succeed after release")
	}
}

func TestConnLimiterPerIPChurnBoundedAndPreservesActive(t *testing.T) {
	cl := NewConnLimiter(LimitsOption("$$ 2", "$ 100000")).(*connLimiter)
	defer cl.Close()

	// Pin an active IP with 1 live connection before flooding idle IPs.
	activeIP := "10.255.0.1"
	activeLim := cl.Limiter(activeIP)
	if activeLim == nil || !activeLim.Allow(1) {
		t.Fatal("active IP first connection should be allowed")
	}

	// Flood well beyond maxConnLimitEntries with short-lived idle IPs.
	for i := 0; i < maxConnLimitEntries+8000; i++ {
		ip := fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		if ip == activeIP {
			continue
		}
		lim := cl.Limiter(ip)
		if lim == nil {
			t.Fatalf("expected limiter for %s", ip)
		}
		if i%3 == 0 {
			if !lim.Allow(1) {
				t.Fatalf("expected Allow(1) to succeed for %s", ip)
			}
			lim.Allow(-1)
		}
	}

	cl.mu.Lock()
	cached := len(cl.limits)
	metaLen := len(cl.limitMeta)
	_, activeStillCached := cl.limits[activeIP]
	cl.mu.Unlock()

	if cached > maxConnLimitEntries {
		t.Fatalf("connLimiter cache grew to %d, exceeding cap %d", cached, maxConnLimitEntries)
	}
	if metaLen != cached {
		t.Fatalf("limitMeta len %d != limits len %d", metaLen, cached)
	}
	if !activeStillCached {
		t.Fatal("active IP with Current() > 0 was evicted during idle sweep")
	}

	// Verify active IP still remembers its 1 open connection (limit 2 -> 2nd allowed, 3rd denied).
	again := cl.Limiter(activeIP)
	if !again.Allow(1) {
		t.Fatal("active IP 2nd concurrent connection should be allowed")
	}
	if again.Allow(1) {
		t.Fatal("active IP 3rd concurrent connection should be rejected (active state lost)")
	}
	again.Allow(-2)
}

func TestConnLimiterSaturatedActiveStaysBoundedAndCloseClears(t *testing.T) {
	cl := NewConnLimiter(LimitsOption("$$ 2")).(*connLimiter)

	active := make([]interface{ Allow(int) bool }, 0, maxConnLimitEntries)
	for i := 0; i < maxConnLimitEntries; i++ {
		ip := fmt.Sprintf("172.%d.%d.%d", 16+((i>>16)&0x0f), (i>>8)&0xff, i&0xff)
		lim := cl.Limiter(ip)
		if lim == nil || !lim.Allow(1) {
			t.Fatalf("expected active connection slot for %s", ip)
		}
		active = append(active, lim)
	}

	// Query extra IPs while all cached entries hold live connections.
	for i := 0; i < 500; i++ {
		ip := fmt.Sprintf("198.51.%d.%d", (i>>8)&0xff, i&0xff)
		lim := cl.Limiter(ip)
		if lim == nil || lim.Limit() != 2 {
			t.Fatalf("expected non-nil limiter with limit 2 for overflow IP %s", ip)
		}
	}

	cl.mu.Lock()
	cached := len(cl.limits)
	cl.mu.Unlock()
	if cached != maxConnLimitEntries {
		t.Fatalf("expected saturated cache size %d, got %d", maxConnLimitEntries, cached)
	}

	for _, lim := range active {
		lim.Allow(-1)
	}

	if err := cl.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	cl.mu.Lock()
	afterClose := len(cl.limits)
	afterMeta := len(cl.limitMeta)
	cl.mu.Unlock()
	if afterClose != 0 || afterMeta != 0 {
		t.Fatalf("expected Close to clear maps, got limits=%d meta=%d", afterClose, afterMeta)
	}
}
