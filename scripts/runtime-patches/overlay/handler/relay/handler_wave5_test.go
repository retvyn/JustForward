package relay

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/go-gost/core/auth"
	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/handler"
	"github.com/go-gost/core/hop"
	xmd "github.com/go-gost/x/metadata"
)

type wave5DenyAuther struct{}

func (wave5DenyAuther) Authenticate(context.Context, string, string, ...auth.Option) (string, bool) {
	return "", false
}

type wave5SlowWriteConn struct {
	net.Conn
	mu       sync.Mutex
	deadline time.Time
}

func (c *wave5SlowWriteConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(t)
}

func TestRelayHandlerForwardSwapConcurrentRaceFree(t *testing.T) {
	rh := newForwardHandler(t)
	rh.md.noDelay = true

	hopA := &mockHop{
		selectFn: func(ctx context.Context) *chain.Node {
			return makeTestNode("a.example.com:80")
		},
	}
	hopB := &mockHop{
		selectFn: func(ctx context.Context) *chain.Node {
			return makeTestNode("b.example.com:80")
		},
	}
	rh.Forward(hopA)

	reqBytes := buildRelayConnectRequest(t, "example.com:80", "")

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if i%2 == 0 {
				rh.Forward(hopB)
			} else {
				rh.Forward(hopA)
			}
		}
	}()

	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				fc := &fakeConn{buf: reqBytes}
				_ = rh.Handle(context.Background(), fc)
			}
		}()
	}

	time.Sleep(30 * time.Millisecond)
	close(stop)
	wg.Wait()
}

func TestRelayHandlerRejectionResponseWriteHasBoundedDeadline(t *testing.T) {
	rh := NewHandler(
		handler.LoggerOption(&testLogger{}),
		handler.AutherOption(wave5DenyAuther{}),
	).(*relayHandler)
	if err := rh.Init(xmd.NewMetadata(map[string]any{
		"readTimeout": "50ms",
	})); err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer rh.Close()

	// net.Pipe has zero write buffer: if the peer never reads the Unauthorized response,
	// resp.WriteTo(conn) would block forever without a write deadline!
	clientEnd, serverEnd := net.Pipe()
	defer clientEnd.Close()
	defer serverEnd.Close()

	reqBytes := buildRelayConnectRequest(t, "example.com:80", "")
	go func() {
		_, _ = clientEnd.Write(reqBytes)
		// Deliberately NEVER read from clientEnd to simulate a 0-window slow-loris probe.
	}()

	wrapped := &wave5SlowWriteConn{Conn: serverEnd}
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		done <- rh.Handle(context.Background(), wrapped)
	}()

	select {
	case err := <-done:
		if err != ErrUnauthorized {
			t.Fatalf("Handle() = %v, want ErrUnauthorized", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Handle() hung writing Unauthorized response to non-reading slow-loris client")
	}
	if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
		t.Fatalf("slow-loris rejection took %v, expected <= 400ms", elapsed)
	}
}

var _ hop.Hop = (*mockHop)(nil)
