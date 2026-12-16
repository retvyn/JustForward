package traffic

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/go-gost/core/limiter"
	"github.com/go-gost/core/limiter/traffic"
)

func waitLimiterReady(b *testing.B, tl traffic.TrafficLimiter, key string, opts ...limiter.Option) {
	b.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if tl.In(context.Background(), key, opts...) != nil {
			return
		}
		time.Sleep(time.Millisecond)
	}
	b.Fatalf("limiter for key %q did not initialize in time", key)
}

func BenchmarkTrafficLimiter_In_ScopeConn_NoConnLimits(b *testing.B) {
	tl := NewTrafficLimiter(LimitsOption("$ 10MB 10MB"))
	if closer, ok := tl.(io.Closer); ok {
		defer closer.Close()
	}
	ctx := context.Background()
	opts := []limiter.Option{limiter.ScopeOption(limiter.ScopeConn)}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if lim := tl.In(ctx, "10.0.0.1:41234", opts...); lim != nil {
				b.Fatal("expected nil conn limiter")
			}
		}
	})
}

func BenchmarkTrafficLimiter_In_ScopeService_Hit(b *testing.B) {
	tl := NewTrafficLimiter(LimitsOption("$ 10MB 10MB"))
	if closer, ok := tl.(io.Closer); ok {
		defer closer.Close()
	}
	ctx := context.Background()
	opts := []limiter.Option{limiter.ScopeOption(limiter.ScopeService)}
	waitLimiterReady(b, tl, ServiceLimitKey, opts...)

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if lim := tl.In(ctx, ServiceLimitKey, opts...); lim == nil {
				b.Fatal("expected non-nil service limiter")
			}
		}
	})
}

func BenchmarkTrafficLimiter_In_ScopeConn_ActiveConnLimit(b *testing.B) {
	tl := NewTrafficLimiter(LimitsOption("$$ 10MB 10MB"))
	if closer, ok := tl.(io.Closer); ok {
		defer closer.Close()
	}
	ctx := context.Background()
	opts := []limiter.Option{limiter.ScopeOption(limiter.ScopeConn)}
	waitLimiterReady(b, tl, "10.0.0.1:41234", opts...)

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if lim := tl.In(ctx, "10.0.0.1:41234", opts...); lim == nil {
				b.Fatal("expected cached conn limiter")
			}
		}
	})
}

func BenchmarkTrafficLimiter_In_ScopeConn_ActiveIPLimit(b *testing.B) {
	tl := NewTrafficLimiter(LimitsOption("10.0.0.0/8 10MB 10MB"))
	if closer, ok := tl.(io.Closer); ok {
		defer closer.Close()
	}
	ctx := context.Background()
	opts := []limiter.Option{limiter.ScopeOption(limiter.ScopeConn)}
	waitLimiterReady(b, tl, "10.1.2.3:41234", opts...)

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if lim := tl.In(ctx, "10.1.2.3:41234", opts...); lim == nil {
				b.Fatal("expected cached IP limiter")
			}
		}
	})
}
