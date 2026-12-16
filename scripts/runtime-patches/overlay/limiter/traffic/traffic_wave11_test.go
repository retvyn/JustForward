package traffic

import (
	"context"
	"fmt"
	"testing"

	"github.com/go-gost/core/limiter"
)

func TestTrafficLimiterConnAndCIDRFloodBounded(t *testing.T) {
	tl := NewTrafficLimiter(
		LimitsOption("$$ 1MB 1MB", "10.0.0.0/8 2MB 2MB"),
	).(*trafficLimiter)

	ctx := context.Background()
	totalKeys := maxTrafficCacheEntries + 4000
	for i := 0; i < totalKeys; i++ {
		key := fmt.Sprintf("10.%d.%d.%d:%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff, 10000+(i%50000))
		inLim := tl.In(ctx, key, limiter.ScopeOption(limiter.ScopeConn))
		if inLim == nil {
			t.Fatalf("expected non-nil In limiter for %s", key)
		}
		outLim := tl.Out(ctx, key, limiter.ScopeOption(limiter.ScopeConn))
		if outLim == nil {
			t.Fatalf("expected non-nil Out limiter for %s", key)
		}
	}

	if n := tl.connInLimits.ItemCount(); n > maxTrafficCacheEntries {
		t.Fatalf("connInLimits grew to %d, exceeding cap %d", n, maxTrafficCacheEntries)
	}
	if n := tl.connOutLimits.ItemCount(); n > maxTrafficCacheEntries {
		t.Fatalf("connOutLimits grew to %d, exceeding cap %d", n, maxTrafficCacheEntries)
	}
	if n := tl.inLimits.ItemCount(); n > maxTrafficCacheEntries {
		t.Fatalf("inLimits grew to %d, exceeding cap %d", n, maxTrafficCacheEntries)
	}
	if n := tl.outLimits.ItemCount(); n > maxTrafficCacheEntries {
		t.Fatalf("outLimits grew to %d, exceeding cap %d", n, maxTrafficCacheEntries)
	}

	if err := tl.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if tl.connInLimits.ItemCount() != 0 || tl.connOutLimits.ItemCount() != 0 ||
		tl.inLimits.ItemCount() != 0 || tl.outLimits.ItemCount() != 0 {
		t.Fatalf("expected Close to flush all caches, got connIn=%d connOut=%d in=%d out=%d",
			tl.connInLimits.ItemCount(), tl.connOutLimits.ItemCount(),
			tl.inLimits.ItemCount(), tl.outLimits.ItemCount())
	}
}
