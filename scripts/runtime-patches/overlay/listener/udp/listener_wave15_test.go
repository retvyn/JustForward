package udp

import (
	"errors"
	"net"
	"testing"

	"github.com/go-gost/core/listener"
)

func TestUDPListenerWave15NilLoggerUninitCloseAndIdempotent(t *testing.T) {
	var nilLn *udpListener
	if nilLn.Addr() != nil {
		t.Fatal("nil Addr should be nil")
	}
	if _, err := nilLn.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("nil Accept got %v, want net.ErrClosed", err)
	}
	if err := nilLn.Close(); err != nil {
		t.Fatalf("nil Close failed: %v", err)
	}

	uninit := NewListener(nil).(*udpListener)
	if uninit.Addr() != nil {
		t.Fatal("uninit Addr should be nil")
	}
	if _, err := uninit.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("uninit Accept got %v, want net.ErrClosed", err)
	}
	if err := uninit.Close(); err != nil {
		t.Fatalf("uninit Close failed: %v", err)
	}

	ln := NewListener(listener.AddrOption("127.0.0.1:0")).(*udpListener)
	if err := ln.Init(nil); err != nil {
		t.Fatalf("Init without logger failed: %v", err)
	}
	if ln.Addr() == nil {
		t.Fatal("expected non-nil Addr after Init")
	}
	if err := ln.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := ln.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
}
