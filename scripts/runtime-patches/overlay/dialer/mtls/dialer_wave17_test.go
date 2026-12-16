package mtls

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"

	"github.com/go-gost/x/internal/util/mux"
	xmd "github.com/go-gost/x/metadata"
)

type closedWave17MuxSession struct {
	mux.Session
}

func (closedWave17MuxSession) IsClosed() bool  { return true }
func (closedWave17MuxSession) NumStreams() int { return 0 }
func (closedWave17MuxSession) Close() error    { return nil }

func TestMTLSDialerWave17NilSafetyCloseAndSessionPruning(t *testing.T) {
	d := NewDialer(nil).(*mtlsDialer)
	if err := d.Init(xmd.NewMetadata(nil)); err != nil {
		t.Fatalf("init: %v", err)
	}
	if _, err := d.Dial(context.Background(), "127.0.0.1:443", nil); err == nil {
		t.Fatalf("expected error on missing dialer")
	}
	if _, err := d.Handshake(context.Background(), nil, nil); err == nil {
		t.Fatalf("expected error on nil Handshake conn")
	}

	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	d.sessionMutex.Lock()
	for i := 0; i < 8; i++ {
		d.sessions[fmt.Sprintf("dead-%d:443", i)] = &muxSession{session: closedWave17MuxSession{}}
	}
	d.sessions["inflight:443"] = &muxSession{conn: p1}
	evicted := d.pruneSessionsLocked("new:443")
	remaining := len(d.sessions)
	_, hasPlaceholder := d.sessions["inflight:443"]
	d.sessionMutex.Unlock()
	closeMuxSessions(evicted)

	if len(evicted) != 8 {
		t.Fatalf("evicted = %d, want 8", len(evicted))
	}
	if remaining != 1 || !hasPlaceholder {
		t.Fatalf("remaining=%d hasPlaceholder=%v, want 1 and true", remaining, hasPlaceholder)
	}

	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := d.Dial(context.Background(), "127.0.0.1:443"); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Dial after Close = %v, want net.ErrClosed", err)
	}
}
