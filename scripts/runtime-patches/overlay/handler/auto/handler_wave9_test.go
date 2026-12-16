package auto

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/go-gost/core/handler"
	xlogger "github.com/go-gost/x/logger"
	xmd "github.com/go-gost/x/metadata"
)

func TestAutoHandlerSlowLorisTimeoutAndNilSubhandlerClose(t *testing.T) {
	h := NewHandler(handler.LoggerOption(xlogger.Nop()))
	if err := h.Init(xmd.NewMetadata(map[string]any{
		"readTimeout": "100ms",
	})); err != nil {
		t.Fatalf("init: %v", err)
	}

	// 1. Slow-loris 0-byte stall must time out on Peek(1) and close conn.
	c1, c2 := net.Pipe()
	defer c1.Close()
	start := time.Now()
	err := h.Handle(context.Background(), c2)
	if err == nil {
		t.Fatalf("expected timeout on 0-byte slow-loris conn")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected timeout error, got %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("timeout took too long: %v", time.Since(start))
	}

	// 2. Slow-loris 1-byte stall ('G' without 5 bytes for Sniff) must time out cleanly.
	ah := h.(*autoHandler)
	ah.httpHandler = nil
	ah.socks4Handler = nil
	ah.socks5Handler = nil

	p1, p2 := net.Pipe()
	defer p1.Close()
	go func() {
		_, _ = p1.Write([]byte{'G'})
	}()
	start = time.Now()
	_ = h.Handle(context.Background(), p2)
	if time.Since(start) > 2*time.Second {
		t.Fatalf("1-byte Sniff stall took too long: %v", time.Since(start))
	}
	// Because httpHandler is nil, Handle must have closed p2 so p1 sees closed pipe.
	if _, rerr := p1.Read(make([]byte, 8)); rerr == nil {
		t.Fatalf("expected conn to be closed when matched subhandler is nil")
	}
}
