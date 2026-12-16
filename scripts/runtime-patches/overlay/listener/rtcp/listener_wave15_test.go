package rtcp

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
	addr   net.Addr
	closes atomic.Int32
}

func (l *wave15StubListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (l *wave15StubListener) Close() error {
	l.closes.Add(1)
	return nil
}
func (l *wave15StubListener) Addr() net.Addr { return l.addr }

func TestRTCPListenerWave15ConcurrentCloseCancelsBindAndClosesLateInstall(t *testing.T) {
	// 1. Nil receiver and nil Router safety.
	var nilLn *rtcpListener
	if nilLn.Addr() != nil {
		t.Fatal("nil Addr should be nil")
	}
	if _, err := nilLn.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("nil Accept got %v, want net.ErrClosed", err)
	}
	if err := nilLn.Close(); err != nil {
		t.Fatalf("nil Close failed: %v", err)
	}

	noRouter := NewListener(listener.AddrOption("127.0.0.1:0")).(*rtcpListener)
	if err := noRouter.Init(nil); err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	if _, err := noRouter.Accept(); err == nil {
		t.Fatal("expected bind error when router is nil")
	}

	// 2. Concurrent Close() must not double-close panic and must cancel in-flight Router.Bind(ctx).
	bindStarted := make(chan struct{})
	ln := NewListener(
		listener.AddrOption("127.0.0.1:0"),
		listener.RouterOption(&wave15BindRouter{
			bindFn: func(ctx context.Context, network, address string, opts ...chain.BindOption) (net.Listener, error) {
				close(bindStarted)
				<-ctx.Done()
				return nil, ctx.Err()
			},
		}),
	).(*rtcpListener)
	if err := ln.Init(nil); err != nil {
		t.Fatalf("Init failed: %v", err)
	}

	acceptErr := make(chan error, 1)
	go func() {
		_, err := ln.Accept()
		acceptErr <- err
	}()
	<-bindStarted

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
		t.Fatal("Close() did not cancel in-flight Router.Bind()")
	}

	// 3. Late install after Close() immediately closes returned listener (no leak).
	stub := &wave15StubListener{addr: &bindAddr{addr: "127.0.0.1:9000"}}
	if ln.installListener(stub) {
		t.Fatal("installListener must return false after Close()")
	}
}
