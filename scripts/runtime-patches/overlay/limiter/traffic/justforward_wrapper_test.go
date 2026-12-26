package traffic_test

import (
	"context"
	"net"
	"sync"
	"testing"

	"github.com/go-gost/core/limiter"
	xio "github.com/go-gost/x/internal/io"
	xtraffic "github.com/go-gost/x/limiter/traffic"
	twrap "github.com/go-gost/x/limiter/traffic/wrapper"
	xlogger "github.com/go-gost/x/logger"
)

func TestTrafficWrapperUnwrapSplicePacerAndRace(t *testing.T) {
	ctx := context.Background()
	svcOnly := xtraffic.NewTrafficLimiter(xtraffic.LimitsOption("$ 2MB 2MB"), xtraffic.LoggerOption(xlogger.Nop()))
	defer svcOnly.(interface{ Close() error }).Close()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	wrapped := twrap.WrapConn(c1, svcOnly, "svc", limiter.ScopeOption(limiter.ScopeService))
	pc, ok := wrapped.(xio.SplicePacer)
	if !ok {
		t.Fatal("limitConn must implement xio.SplicePacer")
	}
	inner, inP, outP, uok := pc.UnwrapSplicePacer(ctx)
	if !uok || inner != c1 || inP == nil || outP == nil {
		t.Fatal("UnwrapSplicePacer failed")
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = c2.Write([]byte("hello")); _ = c2.Close() }()
	go func() {
		defer wg.Done()
		for range 16 {
			_, _, _, _ = pc.UnwrapSplicePacer(ctx)
		}
	}()
	_, _ = wrapped.Read(make([]byte, 5))
	wg.Wait()
}
