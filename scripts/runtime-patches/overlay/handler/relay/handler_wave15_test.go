package relay

import (
	"context"
	"net"
	"sync/atomic"
	"testing"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/hop"
)

type wave15Hop struct {
	closes atomic.Int32
}

func (h *wave15Hop) Nodes() []*chain.Node { return nil }
func (h *wave15Hop) Select(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
	return nil
}
func (h *wave15Hop) Close() error {
	h.closes.Add(1)
	return nil
}

type wave15NilAddrConn struct {
	net.Conn
}

func (c *wave15NilAddrConn) LocalAddr() net.Addr  { return nil }
func (c *wave15NilAddrConn) RemoteAddr() net.Addr { return nil }

func TestRelayHandlerWave15NilLoggerCloseIdempotentAndNilConnSafe(t *testing.T) {
	h := NewHandler(nil).(*relayHandler)
	if err := h.Handle(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil conn")
	}
	if !h.checkRateLimit(nil) {
		t.Fatal("checkRateLimit(nil) should return true")
	}

	// Closed peer with nil LocalAddr/RemoteAddr and no LoggerOption must not panic.
	c1, c2 := net.Pipe()
	_ = c2.Close()
	if err := h.Handle(context.Background(), &wave15NilAddrConn{Conn: c1}); err == nil {
		t.Fatal("expected EOF error on closed relay conn")
	}

	// Close is nil-safe, idempotent, drops hop ref without closing shared hop, and blocks late Forward.
	shared := &wave15Hop{}
	h.Forward(shared)
	var nilH *relayHandler
	if err := nilH.Close(); err != nil {
		t.Fatalf("nil Close failed: %v", err)
	}
	if err := h.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := h.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
	if shared.closes.Load() != 0 {
		t.Fatalf("relay Close must not close shared hop, got %d", shared.closes.Load())
	}
	if h.getHop() != nil {
		t.Fatal("expected hop cleared on Close")
	}
	h.Forward(shared)
	if h.getHop() != nil {
		t.Fatal("Forward after Close must not reinstall hop")
	}
}
