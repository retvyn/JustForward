package mws

import (
	"errors"
	"testing"
	"time"

	"github.com/go-gost/core/listener"
	"github.com/go-gost/x/internal/util/mux"
	ws_util "github.com/go-gost/x/internal/util/ws"
	xlogger "github.com/go-gost/x/logger"
	xmd "github.com/go-gost/x/metadata"
	"github.com/gorilla/websocket"
)

func TestMWSListenerDefaultHTTPServerHardening(t *testing.T) {
	ln := NewListener(
		listener.AddrOption("127.0.0.1:0"),
		listener.LoggerOption(xlogger.Nop()),
	)
	if err := ln.Init(xmd.NewMetadata(nil)); err != nil {
		t.Fatalf("init: %v", err)
	}
	defer ln.Close()

	ml := ln.(*mwsListener)
	if ml.srv.ReadHeaderTimeout != defaultReadHeaderTimeout {
		t.Fatalf("ReadHeaderTimeout = %v, want %v", ml.srv.ReadHeaderTimeout, defaultReadHeaderTimeout)
	}
	if ml.srv.IdleTimeout != defaultIdleTimeout {
		t.Fatalf("IdleTimeout = %v, want %v", ml.srv.IdleTimeout, defaultIdleTimeout)
	}
	if ml.srv.MaxHeaderBytes != defaultMaxHeaderBytes {
		t.Fatalf("MaxHeaderBytes = %d, want %d", ml.srv.MaxHeaderBytes, defaultMaxHeaderBytes)
	}
	if ml.srv.ErrorLog == nil {
		t.Fatalf("expected non-nil ErrorLog on mws http.Server")
	}
	if ml.upgrader.HandshakeTimeout != defaultHandshakeTimeout {
		t.Fatalf("HandshakeTimeout = %v, want %v", ml.upgrader.HandshakeTimeout, defaultHandshakeTimeout)
	}
}

func TestMWSListenerCloseDrainsQueueAndRetiresSession(t *testing.T) {
	ln := NewListener(
		listener.AddrOption("127.0.0.1:0"),
		listener.LoggerOption(xlogger.Nop()),
	)
	if err := ln.Init(xmd.NewMetadata(nil)); err != nil {
		t.Fatalf("init: %v", err)
	}
	defer ln.Close()

	wsURL := "ws://" + ln.Addr().String() + "/ws"
	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial mws: %v", err)
	}
	defer wsConn.Close()

	clientSess, err := mux.ClientSession(ws_util.Conn(wsConn), nil)
	if err != nil {
		t.Fatalf("client mux session: %v", err)
	}
	defer clientSess.Close()

	stream, err := clientSess.GetConn()
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer stream.Close()
	if _, err := stream.Write([]byte("hi")); err != nil {
		t.Fatalf("write stream: %v", err)
	}

	ml := ln.(*mwsListener)
	deadline := time.Now().Add(2 * time.Second)
	for len(ml.cqueue) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(ml.cqueue) == 0 {
		t.Fatalf("expected mux stream queued in cqueue")
	}

	if err := ln.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Queued stream must be closed immediately by Close() draining cqueue.
	_ = stream.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := stream.Read(make([]byte, 8)); err == nil {
		t.Fatalf("expected queued mux stream to close after listener.Close()")
	}
	_ = stream.Close()

	// Once idle, server mux session must be retired and closed cleanly (~1s idle grace),
	// causing the peer's session.Accept() to unblock with transport EOF/error.
	acceptErrCh := make(chan error, 1)
	go func() {
		_, err := clientSess.Accept()
		acceptErrCh <- err
	}()
	select {
	case err := <-acceptErrCh:
		if err == nil {
			t.Fatalf("expected clientSess.Accept() to fail after server retired mux session")
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("expected idle server mws mux session to retire and close after listener.Close()")
	}

	if _, err := ln.Accept(); !errors.Is(err, listener.ErrClosed) {
		t.Fatalf("Accept after Close = %v, want listener.ErrClosed", err)
	}
}
