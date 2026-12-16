package v4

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

func TestSOCKS4ConnectorDefaultTimeoutAndTighterContextDeadline(t *testing.T) {
	c := NewConnector(connector.LoggerOption(xlogger.Nop()))
	if err := c.Init(xmd.NewMetadata(map[string]any{})); err != nil {
		t.Fatalf("init: %v", err)
	}
	sc := c.(*socks4Connector)
	if sc.md.connectTimeout != defaultConnectTimeout {
		t.Fatalf("default connectTimeout = %v, want %v", sc.md.connectTimeout, defaultConnectTimeout)
	}

	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	go func() { _, _ = io.Copy(io.Discard, p1) }()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	var ne net.Error
	if _, err := sc.Connect(ctx, p2, "tcp", "example.com:80"); !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("Connect err = %v, want net timeout", err)
	}
}
