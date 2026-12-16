package tls

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/go-gost/core/dialer"
	xmd "github.com/go-gost/x/metadata"
)

type failTLSDialer struct{ err error }

func (f failTLSDialer) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return nil, f.err
}

func TestTLSDialerWave17NilGuardsAndErrorReturn(t *testing.T) {
	d := NewDialer(nil, dialer.ProxyProtocolOption(1)).(*tlsDialer)
	if err := d.Init(xmd.NewMetadata(nil)); err != nil {
		t.Fatalf("init: %v", err)
	}
	if _, err := d.Dial(context.Background(), "127.0.0.1:443", nil); err == nil {
		t.Fatalf("expected error on missing dialer")
	}
	boom := errors.New("connect refused")
	if c, err := d.Dial(context.Background(), "127.0.0.1:443", dialer.NetDialerDialOption(failTLSDialer{err: boom})); !errors.Is(err, boom) || c != nil {
		t.Fatalf("Dial err must return nil conn (not proxyproto-wrapped), got (%v, %v)", c, err)
	}
	if _, err := d.Handshake(context.Background(), nil, nil); err == nil {
		t.Fatalf("expected error on nil Handshake conn")
	}
}
