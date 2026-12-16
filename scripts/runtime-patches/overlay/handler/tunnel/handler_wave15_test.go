package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/go-gost/relay"
)

type wave15NilAddrConn struct {
	net.Conn
}

func (c *wave15NilAddrConn) LocalAddr() net.Addr  { return nil }
func (c *wave15NilAddrConn) RemoteAddr() net.Addr { return nil }

func TestTunnelHandlerWave15NilLoggerPreInitCloseAndNilConnSafe(t *testing.T) {
	// Pre-Init Close and nil-receiver Close must not panic even with nil pool.
	var nilH *tunnelHandler
	if err := nilH.Close(); err != nil {
		t.Fatalf("nil Close failed: %v", err)
	}
	uninit := NewHandler(nil).(*tunnelHandler)
	if err := uninit.Close(); err != nil {
		t.Fatalf("pre-Init Close failed: %v", err)
	}
	if err := uninit.Close(); err != nil {
		t.Fatalf("second pre-Init Close failed: %v", err)
	}

	h := NewHandler(nil).(*tunnelHandler)
	if err := h.Init(nil); err != nil {
		t.Fatalf("Init without LoggerOption failed: %v", err)
	}
	defer h.Close()

	if err := h.Handle(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil conn")
	}
	if !h.checkRateLimit(nil) {
		t.Fatal("checkRateLimit(nil) should return true")
	}

	// Valid relay v1 request with missing/zero tunnel ID writes bounded StatusBadRequest via writeResponse and returns ErrTunnelID.
	srv, cli := net.Pipe()
	defer cli.Close()
	respCh := make(chan relay.Response, 1)
	go func() {
		req := relay.Request{Version: relay.Version1, Cmd: relay.CmdConnect}
		_, _ = req.WriteTo(cli)
		var resp relay.Response
		_, _ = resp.ReadFrom(cli)
		respCh <- resp
		_, _ = io.Copy(io.Discard, cli)
	}()

	err := h.Handle(context.Background(), &wave15NilAddrConn{Conn: srv})
	if !errors.Is(err, ErrTunnelID) {
		t.Fatalf("got err %v, want %v", err, ErrTunnelID)
	}
	if got := <-respCh; got.Status != relay.StatusBadRequest {
		t.Fatalf("got response status %v, want %v", got.Status, relay.StatusBadRequest)
	}

	// Idempotent Close after Init.
	if err := h.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := h.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
}
