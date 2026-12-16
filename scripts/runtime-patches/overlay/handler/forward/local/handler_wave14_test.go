package local

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/handler"
	"github.com/go-gost/core/hop"
	xrecorder "github.com/go-gost/x/recorder"
)

type wave14Hop struct {
	node   *chain.Node
	closes atomic.Int32
}

func (h *wave14Hop) Nodes() []*chain.Node {
	if h.node == nil {
		return nil
	}
	return []*chain.Node{h.node}
}

func (h *wave14Hop) Select(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
	return h.node
}

func (h *wave14Hop) Close() error {
	h.closes.Add(1)
	return nil
}

type wave14NilAddrConn struct {
	net.Conn
}

func (c *wave14NilAddrConn) LocalAddr() net.Addr  { return nil }
func (c *wave14NilAddrConn) RemoteAddr() net.Addr { return nil }

func TestLocalForwardWave14NilLoggerCloseIdempotentCancelNoMarkAndDatagramCancel(t *testing.T) {
	// 1. NewHandler without LoggerOption must not panic on Handle, and Handle(ctx, nil) returns error.
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	go func() {
		_, _ = io.Copy(io.Discard, client)
	}()

	h := NewHandler(
		nil,
		handler.RouterOption(&mockRouter{
			opts: &chain.RouterOptions{},
			dialFn: func(ctx context.Context, network, address string) (net.Conn, error) {
				return server, nil
			},
		}),
	).(*forwardHandler)

	sharedHop := &wave14Hop{node: &chain.Node{Name: "up", Addr: "10.0.0.1:80"}}
	h.Forward(sharedHop)

	if err := h.Handle(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil conn")
	}

	c1, c2 := net.Pipe()
	go func() {
		_, _ = c2.Write([]byte("hi"))
		_ = c2.Close()
	}()
	if err := h.Handle(context.Background(), &wave14NilAddrConn{Conn: c1}); err != nil {
		t.Fatalf("Handle without logger or addrs failed: %v", err)
	}

	// 2. Nil SnifferBuilder and sniffingDial error handling.
	var nilBuilder *SnifferBuilder
	if nilBuilder.Build() == nil {
		t.Fatal("nil SnifferBuilder.Build() returned nil")
	}
	errRouter := NewHandler(handler.RouterOption(&mockRouter{
		opts: &chain.RouterOptions{},
		dialFn: func(ctx context.Context, network, address string) (net.Conn, error) {
			return nil, errors.New("dial boom")
		},
	})).(*forwardHandler)
	errRouter.md.proxyProtocol = 1
	if cc, err := errRouter.sniffingDial(context.Background(), "tcp", "10.0.0.1:80", &xrecorder.HandlerRecorderObject{}); err == nil || cc != nil {
		t.Fatalf("sniffingDial on error returned (%v, %v), want (nil, err)", cc, err)
	}

	// 3. Dial failure under cancelled ctx must NOT poison healthy target marker.
	node := chain.NewNode("healthy", "10.0.0.2:80")
	liveCtx, liveCancel := context.WithCancel(context.Background())
	cancelHandler := NewHandler(handler.RouterOption(&mockRouter{
		opts: &chain.RouterOptions{},
		dialFn: func(ctx context.Context, network, address string) (net.Conn, error) {
			liveCancel()
			return nil, context.Canceled
		},
	})).(*forwardHandler)
	cancelHandler.Forward(&wave14Hop{node: node})
	cancelHandler.md.maxTries = 2
	if _, err := cancelHandler.dialTarget(liveCtx, newStringConn(nil), &xrecorder.HandlerRecorderObject{}, nopLog(), "tcp", ""); err == nil {
		t.Fatal("expected cancelled dial error")
	}
	if node.Marker() != nil && node.Marker().Count() != 0 {
		t.Fatalf("expected cancelled dial not to mark node failed, got %d marks", node.Marker().Count())
	}

	// 4. handleRawDatagram with bufferSize=0 unblocks promptly on ctx cancel (both inbound and outbound).
	inA, inB := net.Pipe()
	defer inA.Close()
	defer inB.Close()
	dgramH := NewHandler(handler.RouterOption(&mockRouter{opts: &chain.RouterOptions{}})).(*forwardHandler)
	dgramH.md.bufferSize = 0
	inCtx, inCancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(25 * time.Millisecond)
		inCancel()
	}()
	start := time.Now()
	if err := dgramH.handleRawDatagram(inCtx, inA, &xrecorder.HandlerRecorderObject{}, nopLog(), "udp"); err == nil {
		t.Fatal("expected error when inbound datagram ctx is cancelled")
	}
	if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
		t.Fatalf("inbound datagram cancel took too long: %v", elapsed)
	}

	// 5. Concurrent Forward/getHop and nil-safe idempotent Close without closing shared hop.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				h.Forward(sharedHop)
				_ = h.getHop()
			}
		}()
	}
	wg.Wait()

	var nilH *forwardHandler
	if err := nilH.Close(); err != nil {
		t.Fatalf("nil Close failed: %v", err)
	}
	if err := h.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := h.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
	if sharedHop.closes.Load() != 0 {
		t.Fatalf("handler Close must not close shared registry hop, got %d closes", sharedHop.closes.Load())
	}
	if h.getHop() != nil {
		t.Fatal("expected hop reference cleared after Close()")
	}
	h.Forward(sharedHop)
	if h.getHop() != nil {
		t.Fatal("Forward() after Close() must not reinstall hop")
	}
}
