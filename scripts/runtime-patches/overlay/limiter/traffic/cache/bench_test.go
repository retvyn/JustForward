package limiter

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/go-gost/core/limiter"
	xtraffic "github.com/go-gost/x/limiter/traffic"
)

func BenchmarkCacheTrafficLimiter_In_EmptyScope(b *testing.B) {
	inner := xtraffic.NewTrafficLimiter(xtraffic.LimitsOption("$ 10MB 10MB"))
	if closer, ok := inner.(io.Closer); ok {
		defer closer.Close()
	}
	cl := NewCachedTrafficLimiter(inner)
	ctx := context.Background()
	opts := []limiter.Option{limiter.ScopeOption(limiter.ScopeConn)}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if lim := cl.In(ctx, "10.0.0.1:41234", opts...); lim != nil {
				b.Fatal("expected nil conn limiter")
			}
		}
	})
}

func BenchmarkCacheTrafficLimiter_In_CachedServiceHit(b *testing.B) {
	inner := xtraffic.NewTrafficLimiter(xtraffic.LimitsOption("$ 10MB 10MB"))
	if closer, ok := inner.(io.Closer); ok {
		defer closer.Close()
	}
	cl := NewCachedTrafficLimiter(inner)
	ctx := context.Background()
	opts := []limiter.Option{limiter.ScopeOption(limiter.ScopeService)}
	deadline := time.Now().Add(2 * time.Second)
	for inner.In(ctx, xtraffic.ServiceLimitKey, opts...) == nil {
		if time.Now().After(deadline) {
			b.Fatal("service limiter did not initialize")
		}
		time.Sleep(time.Millisecond)
	}
	if lim := cl.In(ctx, xtraffic.ServiceLimitKey, opts...); lim == nil {
		b.Fatal("expected service limiter")
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if lim := cl.In(ctx, xtraffic.ServiceLimitKey, opts...); lim == nil {
				b.Fatal("expected cached service limiter")
			}
		}
	})
}

func TestCacheTrafficLimiter_HasScopeDelegates(t *testing.T) {
	inner := xtraffic.NewTrafficLimiter(xtraffic.LimitsOption("$ 10MB 10MB"))
	if closer, ok := inner.(io.Closer); ok {
		defer closer.Close()
	}
	deadline := time.Now().Add(2 * time.Second)
	for inner.In(context.Background(), xtraffic.ServiceLimitKey, limiter.ScopeOption(limiter.ScopeService)) == nil {
		if time.Now().After(deadline) {
			t.Fatal("service limiter did not initialize")
		}
		time.Sleep(time.Millisecond)
	}
	cl := NewCachedTrafficLimiter(inner).(*cachedTrafficLimiter)
	if !cl.HasScope(limiter.ScopeService) {
		t.Fatal("expected HasScope(ScopeService) == true")
	}
	if cl.HasScope(limiter.ScopeConn) {
		t.Fatal("expected HasScope(ScopeConn) == false when only service limits configured")
	}
	if cl.InScoped(context.Background(), limiter.ScopeService, xtraffic.ServiceLimitKey) == nil {
		t.Fatal("expected non-nil InScoped service limiter")
	}
	if cl.InScoped(context.Background(), limiter.ScopeConn, "10.0.0.1:1234") != nil {
		t.Fatal("expected nil InScoped conn limiter")
	}
}
