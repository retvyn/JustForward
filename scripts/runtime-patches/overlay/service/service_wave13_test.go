package service

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-gost/core/handler"
	"github.com/go-gost/core/metadata"
	"github.com/go-gost/core/observer"
)

type wave13Listener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
	closes atomic.Int32
}

func newWave13Listener() *wave13Listener {
	return &wave13Listener{
		conns:  make(chan net.Conn, 4),
		closed: make(chan struct{}),
	}
}

func (l *wave13Listener) Init(metadata.Metadata) error { return nil }
func (l *wave13Listener) Addr() net.Addr               { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 18080} }
func (l *wave13Listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}
func (l *wave13Listener) Close() error {
	l.closes.Add(1)
	l.once.Do(func() { close(l.closed) })
	return nil
}

type countingCloser struct {
	closes atomic.Int32
}

func (c *countingCloser) Close() error {
	c.closes.Add(1)
	return nil
}

type blockingCtxHandler struct {
	started chan struct{}
	closes  atomic.Int32
}

func (h *blockingCtxHandler) Init(metadata.Metadata) error { return nil }

func (h *blockingCtxHandler) Handle(ctx context.Context, conn net.Conn, opts ...handler.HandleOption) error {
	close(h.started)
	<-ctx.Done()
	return ctx.Err()
}

func (h *blockingCtxHandler) Close() error {
	h.closes.Add(1)
	return nil
}

type countingObserver struct {
	closes atomic.Int32
}

func (o *countingObserver) Observe(ctx context.Context, events []observer.Event, opts ...observer.Option) error {
	return nil
}

func (o *countingObserver) Close() error {
	o.closes.Add(1)
	return nil
}

func TestServiceCloseIdempotentAndUnblocksCtxHandlers(t *testing.T) {
	ln := newWave13Listener()
	h := &blockingCtxHandler{started: make(chan struct{})}
	obs := &countingObserver{}
	ms := newMockStats()
	extra := &countingCloser{}

	svc := NewService(
		"wave13-svc",
		ln,
		h,
		ObserverOption(obs),
		StatsOption(ms),
		ObserverPeriodOption(time.Second),
		ClosersOption(nil, extra),
	).(*defaultService)

	serveDone := make(chan error, 1)
	go func() {
		serveDone <- svc.Serve()
	}()

	// Deliver one connection whose handler blocks on ctx.Done().
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	ln.conns <- c1

	select {
	case <-h.started:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not start")
	}

	// Double Close must be idempotent and unblock Serve() by cancelling gctx before wg.Wait().
	if err := svc.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := svc.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}

	select {
	case <-serveDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not exit promptly after Close (gctx cancel vs wg.Wait deadlock)")
	}

	if got := ln.closes.Load(); got != 1 {
		t.Fatalf("expected listener.Close once, got %d", got)
	}
	if got := h.closes.Load(); got != 1 {
		t.Fatalf("expected handler.Close once, got %d", got)
	}
	if got := obs.closes.Load(); got != 1 {
		t.Fatalf("expected observer.Close once, got %d", got)
	}
	if got := extra.closes.Load(); got != 1 {
		t.Fatalf("expected extra closer.Close once, got %d", got)
	}

	var nilSvc *defaultService
	if err := nilSvc.Close(); err != nil {
		t.Fatalf("nil service Close error: %v", err)
	}
}
