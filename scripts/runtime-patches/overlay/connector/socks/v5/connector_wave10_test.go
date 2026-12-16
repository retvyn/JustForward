package v5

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

func TestSOCKS5ConnectorDefaultTimeoutAndTighterContextDeadline(t *testing.T) {
	c := NewConnector(connector.LoggerOption(xlogger.Nop()))
	if err := c.Init(xmd.NewMetadata(map[string]any{})); err != nil {
		t.Fatalf("init: %v", err)
	}
	sc := c.(*socks5Connector)
	if sc.md.connectTimeout != defaultConnectTimeout {
		t.Fatalf("default connectTimeout = %v, want %v", sc.md.connectTimeout, defaultConnectTimeout)
	}

	var ne net.Error

	// 1. Handshake honors tighter ctx.Deadline().
	h1, h2 := net.Pipe()
	defer h1.Close()
	defer h2.Close()
	go func() { _, _ = io.Copy(io.Discard, h1) }()
	hctx, hcancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer hcancel()
	if _, err := sc.Handshake(hctx, h2); !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("Handshake err = %v, want net timeout", err)
	}

	// 2. Connect honors tighter ctx.Deadline().
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() { _, _ = io.Copy(io.Discard, c1) }()
	cctx, ccancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer ccancel()
	if _, err := sc.Connect(cctx, c2, "tcp", "127.0.0.1:80"); !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("Connect err = %v, want net timeout", err)
	}

	// 3. Bind honors tighter ctx.Deadline().
	b1, b2 := net.Pipe()
	defer b1.Close()
	defer b2.Close()
	go func() { _, _ = io.Copy(io.Discard, b1) }()
	bctx, bcancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer bcancel()
	if _, err := sc.Bind(bctx, b2, "tcp", "127.0.0.1:0"); !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("Bind err = %v, want net timeout", err)
	}
}
