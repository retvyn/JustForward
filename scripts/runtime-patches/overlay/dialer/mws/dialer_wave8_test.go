package mws

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/go-gost/core/dialer"
	xlogger "github.com/go-gost/x/logger"
	xmd "github.com/go-gost/x/metadata"
)

func TestMWSDialerDefaultAndBoundedHandshakeTimeout(t *testing.T) {
	dDef := NewDialer(dialer.LoggerOption(xlogger.Nop())).(*mwsDialer)
	if err := dDef.Init(xmd.NewMetadata(nil)); err != nil {
		t.Fatalf("init default: %v", err)
	}
	if dDef.md.handshakeTimeout != defaultHandshakeTimeout {
		t.Fatalf("default handshakeTimeout = %v, want %v", dDef.md.handshakeTimeout, defaultHandshakeTimeout)
	}

	d := NewDialer(dialer.LoggerOption(xlogger.Nop())).(*mwsDialer)
	if err := d.Init(xmd.NewMetadata(map[string]any{
		"handshakeTimeout": "120ms",
	})); err != nil {
		t.Fatalf("init bounded: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			defer c.Close()
			time.Sleep(2 * time.Second)
		}
	}()

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	start := time.Now()
	_, err = d.initSession(context.Background(), ln.Addr().String(), conn, xlogger.Nop(), ln.Addr().String())
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected MWS initSession handshake timeout against silent server")
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("MWS initSession handshake took %v, want < 1.5s", elapsed)
	}
}
