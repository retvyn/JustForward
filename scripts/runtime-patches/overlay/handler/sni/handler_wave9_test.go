package sni

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/handler"
	xchain "github.com/go-gost/x/chain"
	xlogger "github.com/go-gost/x/logger"
	xmd "github.com/go-gost/x/metadata"
)

func TestSNIHandlerSlowLorisClientHelloAfterRecordHeaderTimesOut(t *testing.T) {
	h := NewHandler(
		handler.RouterOption(xchain.NewRouter(chain.LoggerRouterOption(xlogger.Nop()))),
		handler.LoggerOption(xlogger.Nop()),
	)
	if err := h.Init(xmd.NewMetadata(map[string]any{
		"readTimeout": "100ms",
	})); err != nil {
		t.Fatalf("init: %v", err)
	}

	c1, c2 := net.Pipe()
	defer c1.Close()

	// Send 5-byte TLS Handshake record header advertising 512 bytes, then stall.
	// sniffing.Sniff succeeds on the 5-byte peek; HandleTLS ParseClientHello MUST
	// still enforce readTimeout instead of blocking forever.
	go func() {
		_, _ = c1.Write([]byte{0x16, 0x03, 0x01, 0x02, 0x00})
	}()

	start := time.Now()
	err := h.Handle(context.Background(), c2)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected timeout error on truncated TLS ClientHello, got nil")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected net timeout error, got %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("ClientHello slow-loris timeout took too long: %v", elapsed)
	}
}
