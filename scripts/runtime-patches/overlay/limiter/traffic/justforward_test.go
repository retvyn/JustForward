package traffic

import (
	"context"
	"testing"
	"time"

	"github.com/go-gost/core/limiter"
	tlim "github.com/go-gost/core/limiter/traffic"
	tcache "github.com/go-gost/x/limiter/traffic/cache"
	xlogger "github.com/go-gost/x/logger"
)

func TestTrafficLimitersInitAndCacheScope(t *testing.T) {
	ctx := context.Background()
	tl := NewTrafficLimiter(LimitsOption("$ 1MB 1MB 2MB"), LoggerOption(xlogger.Nop())).(*trafficLimiter)
	defer tl.Close()
	if tl.Version() == 0 || !tl.HasScope(limiter.ScopeService) || tl.HasScope(limiter.ScopeConn) {
		t.Fatal("static trafficLimiter must initialize synchronously with service scope")
	}
	if tl.In(ctx, "svc", limiter.ScopeOption(limiter.ScopeService)) == nil || tl.Out(ctx, "svc", limiter.ScopeOption(limiter.ScopeService)) == nil {
		t.Fatal("missing service in/out limiter")
	}
	cached := tcache.NewCachedTrafficLimiter(tl, tcache.RefreshIntervalOption(time.Second))
	if cached.In(ctx, "conn-1", limiter.ScopeOption(limiter.ScopeConn)) != nil || cached.In(ctx, "svc", limiter.ScopeOption(limiter.ScopeService)) == nil {
		t.Fatal("cached traffic limiter scope filtering failed")
	}
	var _ tlim.TrafficLimiter = cached
}
