package traffic

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickmn/go-cache"
)

func TestTrafficLimiterSetBoundedCacheBackwardClockJumpPrunesExpired(t *testing.T) {
	c := cache.New(15*time.Second, 30*time.Second)
	var lastPrune atomic.Int64

	// Saturate cache with already-expired entries so DeleteExpired() can reclaim all of them.
	for i := 0; i < maxTrafficCacheEntries; i++ {
		c.Set(fmt.Sprintf("expired-%d", i), i, time.Millisecond)
	}
	time.Sleep(10 * time.Millisecond)

	// Simulate an NTP backward wall-clock jump: lastPrune sits 1 hour in the future.
	future := time.Now().Add(time.Hour).UnixNano()
	lastPrune.Store(future)

	setBoundedCache(c, &lastPrune, "fresh-key", "ok", 15*time.Second)

	if v, ok := c.Get("fresh-key"); !ok || v != "ok" {
		t.Fatalf("backward clock jump wedged expired pruning: fresh-key missing (itemCount=%d)", c.ItemCount())
	}
	if got := lastPrune.Load(); got >= future {
		t.Fatalf("expected lastPrune to reset from future %d, still %d", future, got)
	}
}
