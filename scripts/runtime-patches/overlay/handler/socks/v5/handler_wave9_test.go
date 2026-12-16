package v5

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

func TestSOCKS5HandlerSlowLorisHandshakeTimeout(t *testing.T) {
	h := NewHandler(handler.LoggerOption(xlogger.Nop()))
	if err := h.Init(xmd.NewMetadata(map[string]any{
		"readTimeout": "100ms",
	})); err != nil {
		t.Fatalf("init: %v", err)
	}
	defer h.(*socks5Handler).Close()

	c1, c2 := net.Pipe()
	defer c1.Close()

	// Send truncated SOCKS5 method greeting (VER=5, NMETHODS=1, missing method byte) and stall.
	go func() {
		_, _ = c1.Write([]byte{0x05, 0x01})
	}()

	start := time.Now()
	err := h.Handle(context.Background(), c2)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected timeout error on truncated SOCKS5 handshake, got nil")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected net timeout error, got %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("SOCKS5 handshake timeout took too long: %v", elapsed)
	}
}
