package tcp

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/go-gost/core/dialer"
	xmd "github.com/go-gost/x/metadata"
)

type failTCPDialer struct{ err error }

func (f failTCPDialer) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return nil, f.err
}

func TestTCPDialerWave17NilLoggerAndMissingDialer(t *testing.T) {
	d := NewDialer(nil)
	if err := d.Init(xmd.NewMetadata(nil)); err != nil {
		t.Fatalf("init: %v", err)
	}
	if _, err := d.Dial(context.Background(), "127.0.0.1:80", nil); err == nil {
		t.Fatalf("expected error on missing dialer")
	}
	boom := errors.New("connect refused")
	if c, err := d.Dial(context.Background(), "127.0.0.1:80", dialer.NetDialerDialOption(failTCPDialer{err: boom})); !errors.Is(err, boom) || c != nil {
		t.Fatalf("Dial err = (%v, %v), want (nil, %v)", c, err, boom)
	}
}
