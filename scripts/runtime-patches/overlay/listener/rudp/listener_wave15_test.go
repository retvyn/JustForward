package rudp

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/listener"
)

type wave15BindRouter struct {
	bindFn func(ctx context.Context, network, address string, opts ...chain.BindOption) (net.Listener, error)
}

func (r *wave15BindRouter) Dial(ctx context.Context, network, address string, opts ...chain.DialOption) (net.Conn, error) {
	return nil, errors.New("not implemented")
}

func (r *wave15BindRouter) Bind(ctx context.Context, network, address string, opts ...chain.BindOption) (net.Listener, error) {
	return r.bindFn(ctx, network, address, opts...)
}

func (r *wave15BindRouter) Options() *chain.RouterOptions { return &chain.RouterOptions{} }

type wave15StubListener struct {
	addr     net.Addr
	acceptCh chan struct{}
	closes   atomic.Int32
}

func (l *wave15StubListener) Accept() (net.Conn, error) {
	<-l.acceptCh
	return nil, net.ErrClosed
}

func (l *wave15StubListener) Close() error {
	if l.closes.Add(1) == 1 {
		close(l.acceptCh)
	}
	return nil
}

func (l *wave15StubListener) Addr() net.Addr { return l.addr }

func TestRUDPListenerWave15ConcurrentCloseCancelsBindAndUpdatesUDPAddr(t *testing.T) {
	// 1. bindAddr.Network() must report "udp" (not copy-pasted "tcp").
	ba := &bindAddr{addr: "127.0.0.1:0"}
	if got := ba.Network(); got != "udp" {
		t.Fatalf("bindAddr.Network() = %q, want %q", got, "udp")
	}

	// 2. Nil receiver and nil Router safety.
	var nilLn *rudpListener
	if nilLn.Addr() != nil {
		t.Fatal("nil Addr should be nil")
	}
	if _, err := nilLn.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("nil Accept got %v, want net.ErrClosed", err)
	}
	if err := nilLn.Close(); err != nil {
		t.Fatalf("nil Close failed: %v", err)
	}

	noRouter := NewListener(listener.AddrOption("127.0.0.1:0")).(*rudpListener)
	if err := noRouter.Init(nil); err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	if _, err := noRouter.Accept(); err == nil {
		t.Fatal("expected bind error when router is nil")
	}

	// 3. Negotiated bindAddr updates Addr(), and concurrent Close() wakes Accept() safely without race.
	negotiated := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}
	stub := &wave15StubListener{addr: negotiated, acceptCh: make(chan struct{})}
	bound := make(chan struct{})
	ln := NewListener(
		listener.AddrOption("127.0.0.1:0"),
		listener.RouterOption(&wave15BindRouter{
			bindFn: func(ctx context.Context, network, address string, opts ...chain.BindOption) (net.Listener, error) {
				close(bound)
				return stub, nil
			},
		}),
	).(*rudpListener)
	if err := ln.Init(nil); err != nil {
		t.Fatalf("Init failed: %v", err)
	}

	acceptErr := make(chan error, 1)
	go func() {
		_, err := ln.Accept()
		acceptErr <- err
	}()
	<-bound
	time.Sleep(15 * time.Millisecond)

	if got := ln.Addr(); got == nil || got.String() != negotiated.String() {
		t.Fatalf("Addr() = %v, want %v", got, negotiated)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = ln.Close()
		}()
	}
	wg.Wait()

	select {
	case err := <-acceptErr:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Accept after Close got %v, want net.ErrClosed", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Accept did not exit after Close()")
	}
}
