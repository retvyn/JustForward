package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/go-gost/core/connector"
	xlogger "github.com/go-gost/x/logger"
	xmd "github.com/go-gost/x/metadata"
)

func TestRelayConnectorDefaultTimeoutAndTighterContextDeadline(t *testing.T) {
	c := NewConnector(connector.LoggerOption(xlogger.Nop()))
	if err := c.Init(xmd.NewMetadata(map[string]any{
		"nodelay": true,
	})); err != nil {
		t.Fatalf("init: %v", err)
	}
	rc := c.(*relayConnector)
	if rc.md.connectTimeout != defaultConnectTimeout {
		t.Fatalf("default connectTimeout = %v, want %v", rc.md.connectTimeout, defaultConnectTimeout)
	}

	// Tighter ctx.Deadline() must bound nodelay Connect against a silent peer.
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	go func() {
		_, _ = io.Copy(io.Discard, p1)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := c.Connect(ctx, p2, "tcp", "127.0.0.1:80")
	if err == nil {
		t.Fatalf("expected timeout error on silent relay peer")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected net timeout error, got %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("relay connect timeout took too long: %v", time.Since(start))
	}

	// Bind must also honor tighter ctx.Deadline() against a silent peer.
	b1, b2 := net.Pipe()
	defer b1.Close()
	defer b2.Close()
	go func() {
		_, _ = io.Copy(io.Discard, b1)
	}()

	bctx, bcancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer bcancel()
	start = time.Now()
	_, err = rc.Bind(bctx, b2, "tcp", "127.0.0.1:0")
	if err == nil {
		t.Fatalf("expected timeout error on silent relay bind peer")
	}
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected net timeout error on bind, got %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("relay bind timeout took too long: %v", time.Since(start))
	}
}
