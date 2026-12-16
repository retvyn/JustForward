package ws

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-gost/core/dialer"
	xmd "github.com/go-gost/x/metadata"
	"github.com/gorilla/websocket"
)

type errNetDialer struct {
	err error
}

func (d errNetDialer) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return nil, d.err
}

func TestWSDialerWave16NilLoggerKeepaliveGuardAndExit(t *testing.T) {
	// Nil options and nil logger must not panic on Dial error or Handshake nil conn.
	d := NewDialer(nil).(*wsDialer)
	if err := d.Init(xmd.NewMetadata(map[string]any{
		"ws.keepalive": true,
		"ttl":          "10s",
	})); err != nil {
		t.Fatalf("init keepalive: %v", err)
	}
	if d.md.keepaliveInterval != 10*time.Second {
		t.Fatalf("keepaliveInterval = %v, want 10s", d.md.keepaliveInterval)
	}

	if _, err := d.Dial(context.Background(), "127.0.0.1:1", nil); err == nil {
		t.Fatalf("expected error on missing dialer")
	}
	boom := errors.New("dial failed")
	if conn, err := d.Dial(context.Background(), "127.0.0.1:1", dialer.NetDialerDialOption(errNetDialer{err: boom})); !errors.Is(err, boom) || conn != nil {
		t.Fatalf("Dial err path = (%v, %v), want (nil, %v)", conn, err, boom)
	}
	if _, err := d.Handshake(context.Background(), nil, nil); err == nil {
		t.Fatalf("expected error on nil Handshake conn")
	}

	// Non-positive interval in keepalive must return immediately without panicking.
	done := make(chan struct{})
	d.keepalive(nil, 0, done)
	d.keepalive(nil, -time.Second, done)

	// Re-Init with keepalive disabled must clear keepaliveInterval.
	if err := d.Init(xmd.NewMetadata(map[string]any{
		"ws.keepalive": false,
	})); err != nil {
		t.Fatalf("re-init: %v", err)
	}
	if d.md.keepaliveInterval != 0 {
		t.Fatalf("re-init keepaliveInterval = %v, want 0", d.md.keepaliveInterval)
	}

	// Live handshake with long keepalive interval: closing the returned conn must
	// close the keepalive done channel immediately instead of leaking a sleeping goroutine.
	if err := d.Init(xmd.NewMetadata(map[string]any{
		"ws.keepalive": true,
		"ttl":          "30s",
	})); err != nil {
		t.Fatalf("init live keepalive: %v", err)
	}

	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			if _, _, err := c.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	raw, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial test server: %v", err)
	}
	wsConn, err := d.Handshake(context.Background(), raw, dialer.AddrHandshakeOption(srv.Listener.Addr().String()))
	if err != nil {
		t.Fatalf("handshake failed: %v", err)
	}
	kc, ok := wsConn.(*keepaliveConn)
	if !ok {
		t.Fatalf("expected *keepaliveConn when keepalive enabled, got %T", wsConn)
	}

	// Verify keepalive goroutine returns promptly when done closes.
	exited := make(chan struct{})
	go func() {
		d.keepalive(kc, time.Hour, kc.done)
		close(exited)
	}()

	if err := kc.Close(); err != nil {
		t.Fatalf("close keepaliveConn: %v", err)
	}
	select {
	case <-exited:
	case <-time.After(time.Second):
		t.Fatalf("keepalive goroutine did not exit after conn.Close()")
	}
}
