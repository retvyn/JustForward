package wrapper

import (
	"context"
	"io"
	"net"
	"testing"

	"github.com/go-gost/core/limiter"
	xtraffic "github.com/go-gost/x/limiter/traffic"
	cache_limiter "github.com/go-gost/x/limiter/traffic/cache"
)

func BenchmarkLimitConn_SplicePacer_PrepareActive(b *testing.B) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	tl := &mockTrafficLimiter{inLim: &mockLimiter{limit: 1 << 30}}
	lc := WrapConn(client, tl, xtraffic.ServiceLimitKey, limiter.ScopeOption(limiter.ScopeService)).(*limitConn)
	_, onRead, _, ok := lc.UnwrapSplicePacer(context.Background())
	if !ok || onRead == nil {
		b.Fatal("UnwrapSplicePacer failed")
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !onRead.Active() {
			b.Fatal("expected active")
		}
		waitFn := onRead.Prepare(65536)
		if waitFn == nil {
			b.Fatal("expected waitFn")
		}
		waitFn()
	}
}

func BenchmarkLimitConn_SplicePacer_CachedEmptyScope(b *testing.B) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	inner := xtraffic.NewTrafficLimiter(xtraffic.LimitsOption("$ 10MB 10MB"))
	if closer, ok := inner.(io.Closer); ok {
		defer closer.Close()
	}
	cl := cache_limiter.NewCachedTrafficLimiter(inner)
	lc := WrapConn(client, cl, "10.0.0.1:41234", limiter.ScopeOption(limiter.ScopeConn)).(*limitConn)
	_, onRead, _, ok := lc.UnwrapSplicePacer(context.Background())
	if !ok || onRead == nil {
		b.Fatal("UnwrapSplicePacer failed")
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if onRead.Active() {
			b.Fatal("expected inactive")
		}
		if onRead.Prepare(65536) != nil {
			b.Fatal("expected nil waitFn")
		}
	}
}
