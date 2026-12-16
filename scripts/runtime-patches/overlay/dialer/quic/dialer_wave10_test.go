package quic

import (
	"context"
	"net"
	"testing"

	"github.com/go-gost/core/dialer"
	xlogger "github.com/go-gost/x/logger"
	xmd "github.com/go-gost/x/metadata"
)

func TestQUICDialerDefaultHandshakeTimeoutAndNilTLSConfigNoPanic(t *testing.T) {
	d := NewDialer(dialer.LoggerOption(xlogger.Nop()))
	if err := d.Init(xmd.NewMetadata(map[string]any{})); err != nil {
		t.Fatalf("init: %v", err)
	}
	qd := d.(*quicDialer)
	if qd.md.handshakeTimeout != defaultHandshakeTimeout {
		t.Fatalf("default handshakeTimeout = %v, want %v", qd.md.handshakeTimeout, defaultHandshakeTimeout)
	}

	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer pc.Close()

	// Previously panicked on nil TLSConfig when checking len(tlsCfg.NextProtos).
	if _, err := qd.initSession(context.Background(), pc.LocalAddr(), pc); err == nil {
		t.Fatalf("expected error on nil TLSConfig, got nil")
	}
}
