package mtcp

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-gost/core/listener"
)

type tempAcceptErr struct{}

func (tempAcceptErr) Error() string   { return "temporary accept failure" }
func (tempAcceptErr) Temporary() bool { return true }
func (tempAcceptErr) Timeout() bool   { return false }

type backoffMockListener struct {
	addr      net.Addr
	calls     atomic.Int32
	closed    chan struct{}
	closeOnce sync.Once
}

func (m *backoffMockListener) Accept() (net.Conn, error) {
	select {
	case <-m.closed:
		return nil, net.ErrClosed
	default:
	}
	m.calls.Add(1)
	return nil, tempAcceptErr{}
}

func (m *backoffMockListener) Close() error {
	m.closeOnce.Do(func() { close(m.closed) })
	return nil
}

func (m *backoffMockListener) Addr() net.Addr { return m.addr }

func TestMTCPListenerCloseCancelsTempDelayImmediately(t *testing.T) {
	mock := &backoffMockListener{
		addr:   &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345},
		closed: make(chan struct{}),
	}
	ln := &mtcpListener{
		ln:      mock,
		cqueue:  make(chan net.Conn, 4),
		errChan: make(chan error, 1),
		closed:  make(chan struct{}),
	}

	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		ln.listenLoop()
	}()

	// Wait until tempDelay ramps up to >= 160ms (6th attempt: 5+10+20+40+80=155ms, sleeping 160ms..1s).
	deadline := time.Now().Add(2 * time.Second)
	for mock.calls.Load() < 6 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if mock.calls.Load() < 6 {
		t.Fatalf("expected tempDelay backoff to ramp up, got calls=%d", mock.calls.Load())
	}

	start := time.Now()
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
	case <-loopDone:
	case <-time.After(150 * time.Millisecond):
		t.Fatalf("mtcp listenLoop did not exit promptly on Close() (hung in tempDelay)")
	}
	if elapsed := time.Since(start); elapsed > 150*time.Millisecond {
		t.Fatalf("Close + listenLoop exit took %v, want < 150ms", elapsed)
	}

	if _, err := ln.Accept(); !errors.Is(err, listener.ErrClosed) {
		t.Fatalf("Accept after Close = %v, want listener.ErrClosed", err)
	}
}
