package quic

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	xmd "github.com/go-gost/x/metadata"
)

type trackingPacketConn struct {
	net.PacketConn
	closed atomic.Int32
}

func (c *trackingPacketConn) Close() error {
	c.closed.Add(1)
	if c.PacketConn != nil {
		return c.PacketConn.Close()
	}
	return nil
}

func TestQUICDialerWave16NilSafetyCloseAndSessionBounds(t *testing.T) {
	// Nil option and nil logger must not panic.
	d := NewDialer(nil)
	if err := d.Init(xmd.NewMetadata(nil)); err != nil {
		t.Fatalf("init with nil metadata failed: %v", err)
	}
	qd := d.(*quicDialer)

	// Missing dialer option must return error instead of panicking.
	if _, err := qd.Dial(context.Background(), "127.0.0.1:443", nil); err == nil {
		t.Fatalf("expected error on missing dialer")
	}

	// Nil quicSession methods must be safe.
	var nilSess *quicSession
	if !nilSess.IsClosed() {
		t.Fatalf("nil session must report closed")
	}
	if _, err := nilSess.GetConn(context.Background()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("nil session GetConn = %v, want net.ErrClosed", err)
	}
	if err := nilSess.Close(); err != nil {
		t.Fatalf("nil session Close = %v", err)
	}

	// Cached sessions must have their underlying PacketConn closed when dialer.Close() runs.
	rawPC, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	tracked := &trackingPacketConn{PacketConn: rawPC}

	qd.sessionMutex.Lock()
	qd.sessions["127.0.0.1:10001"] = &quicSession{pc: tracked}
	qd.sessionMutex.Unlock()

	if err := qd.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := qd.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
	if got := tracked.closed.Load(); got != 1 {
		t.Fatalf("underlying PacketConn close count = %d, want 1", got)
	}

	// Dial after Close must fail fast with net.ErrClosed.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := qd.Dial(ctx, "127.0.0.1:443"); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Dial after Close = %v, want net.ErrClosed", err)
	}
}
