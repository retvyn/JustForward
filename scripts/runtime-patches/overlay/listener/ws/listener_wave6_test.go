package ws

import (
	"bufio"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-gost/core/listener"
	xlogger "github.com/go-gost/x/logger"
	xmd "github.com/go-gost/x/metadata"
	"github.com/gorilla/websocket"
)

func TestWSListenerDefaultHTTPServerHardening(t *testing.T) {
	ln := NewListener(
		listener.AddrOption("127.0.0.1:0"),
		listener.LoggerOption(xlogger.Nop()),
	)
	if err := ln.Init(xmd.NewMetadata(nil)); err != nil {
		t.Fatalf("init: %v", err)
	}
	defer ln.Close()

	wl := ln.(*wsListener)
	if wl.srv.ReadHeaderTimeout != defaultReadHeaderTimeout {
		t.Fatalf("ReadHeaderTimeout = %v, want %v", wl.srv.ReadHeaderTimeout, defaultReadHeaderTimeout)
	}
	if wl.srv.IdleTimeout != defaultIdleTimeout {
		t.Fatalf("IdleTimeout = %v, want %v", wl.srv.IdleTimeout, defaultIdleTimeout)
	}
	if wl.srv.MaxHeaderBytes != defaultMaxHeaderBytes {
		t.Fatalf("MaxHeaderBytes = %d, want %d", wl.srv.MaxHeaderBytes, defaultMaxHeaderBytes)
	}
	if wl.upgrader.HandshakeTimeout != defaultHandshakeTimeout {
		t.Fatalf("HandshakeTimeout = %v, want %v", wl.upgrader.HandshakeTimeout, defaultHandshakeTimeout)
	}
}

func TestWSListenerSlowLorisOversizedHeaderAndCloseDrain(t *testing.T) {
	ln := NewListener(
		listener.AddrOption("127.0.0.1:0"),
		listener.LoggerOption(xlogger.Nop()),
	)
	if err := ln.Init(xmd.NewMetadata(map[string]any{
		"readHeaderTimeout": "120ms",
	})); err != nil {
		t.Fatalf("init: %v", err)
	}
	defer ln.Close()

	// 1. Slow-loris partial HTTP request header must be closed promptly.
	slow, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial slow: %v", err)
	}
	defer slow.Close()
	if _, err := slow.Write([]byte("GET /ws HTTP/1.1\r\nHost: localhost\r\n")); err != nil {
		t.Fatalf("write partial: %v", err)
	}
	_ = slow.SetReadDeadline(time.Now().Add(2 * time.Second))
	start := time.Now()
	_, err = slow.Read(make([]byte, 64))
	if err == nil {
		t.Fatalf("expected slow-loris conn to close on ReadHeaderTimeout")
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("slow-loris close took %v, want < 1.5s", elapsed)
	}

	// 2. Oversized HTTP header (> 64 KiB) must be rejected with 431.
	big, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial big: %v", err)
	}
	defer big.Close()
	bigHdr := "GET /ws HTTP/1.1\r\nHost: localhost\r\nX-Pad: " + strings.Repeat("A", 70*1024) + "\r\n\r\n"
	_, _ = big.Write([]byte(bigHdr))
	_ = big.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(big), nil)
	if err != nil {
		t.Fatalf("read oversized response: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("oversized header status = %d, want 431", resp.StatusCode)
	}

	// 3. Queued upgraded WS connection not yet Accept()ed must be closed on Close().
	wsURL := "ws://" + ln.Addr().String() + "/ws"
	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer wsConn.Close()

	// Wait until server upgrade places the connection into cqueue.
	wl := ln.(*wsListener)
	deadline := time.Now().Add(2 * time.Second)
	for len(wl.cqueue) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(wl.cqueue) == 0 {
		t.Fatalf("expected upgraded WS conn in cqueue")
	}

	if err := ln.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	_ = wsConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := wsConn.ReadMessage(); err == nil {
		t.Fatalf("expected queued WS client to observe close after listener.Close()")
	}
	if _, err := ln.Accept(); !errors.Is(err, listener.ErrClosed) {
		t.Fatalf("Accept after Close = %v, want listener.ErrClosed", err)
	}
}
