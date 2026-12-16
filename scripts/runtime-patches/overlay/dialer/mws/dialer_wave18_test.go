package mws

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/go-gost/x/internal/util/mux"
	xmd "github.com/go-gost/x/metadata"
)

type closedWave18MuxSession struct {
	mux.Session
}

func (closedWave18MuxSession) IsClosed() bool  { return true }
func (closedWave18MuxSession) NumStreams() int { return 0 }
func (closedWave18MuxSession) Close() error    { return nil }

func TestMWSDialerWave18NilSafetyKeepaliveResetCloseAndSessionPruning(t *testing.T) {
	var nilDialer *mwsDialer
	if _, err := nilDialer.Dial(context.Background(), "127.0.0.1:80"); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("nil Dial = %v, want net.ErrClosed", err)
	}
	if _, err := nilDialer.Handshake(context.Background(), nil); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("nil Handshake = %v, want net.ErrClosed", err)
	}
	if err := nilDialer.Close(); err != nil {
		t.Fatalf("nil Close = %v", err)
	}

	d := NewDialer(nil).(*mwsDialer)
	if err := d.Init(xmd.NewMetadata(map[string]any{
		"ws.keepalive": true,
		"ttl":          "10s",
	})); err != nil {
		t.Fatalf("init keepalive: %v", err)
	}
	if d.md.keepaliveInterval != 10*time.Second {
		t.Fatalf("keepaliveInterval = %v, want 10s", d.md.keepaliveInterval)
	}
	if err := d.Init(xmd.NewMetadata(map[string]any{
		"ws.keepalive": false,
	})); err != nil {
		t.Fatalf("re-init keepalive false: %v", err)
	}
	if d.md.keepaliveInterval != 0 {
		t.Fatalf("re-init keepaliveInterval = %v, want 0", d.md.keepaliveInterval)
	}

	if _, err := d.Dial(context.Background(), "127.0.0.1:80", nil); err == nil {
		t.Fatalf("expected error on missing dialer")
	}
	if _, err := d.Handshake(context.Background(), nil, nil); err == nil {
		t.Fatalf("expected error on nil Handshake conn")
	}

	// Dead established sessions must be pruned while in-flight placeholders stay untouched.
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	d.sessionMutex.Lock()
	for i := 0; i < 8; i++ {
		d.sessions[fmt.Sprintf("dead-%d:80", i)] = &muxSession{session: closedWave18MuxSession{}}
	}
	d.sessions["inflight:80"] = &muxSession{conn: p1}
	evicted := d.pruneSessionsLocked("new:80")
	remaining := len(d.sessions)
	_, hasPlaceholder := d.sessions["inflight:80"]
	d.sessionMutex.Unlock()
	closeMuxSessions(evicted)

	if len(evicted) != 8 {
		t.Fatalf("evicted = %d, want 8", len(evicted))
	}
	if remaining != 1 || !hasPlaceholder {
		t.Fatalf("remaining=%d hasPlaceholder=%v, want 1 and true", remaining, hasPlaceholder)
	}

	if err := d.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := d.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := d.Dial(context.Background(), "127.0.0.1:80"); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Dial after Close = %v, want net.ErrClosed", err)
	}
}
