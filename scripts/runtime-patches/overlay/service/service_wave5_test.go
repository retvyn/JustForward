package service

import (
	"errors"
	"net"
	"testing"
	"time"
)

func TestServiceCloseCancelsTempDelayImmediately(t *testing.T) {
	ln := newMockListener()
	svc := NewService("wave5-close-backoff", ln, newMockHandler(nil)).(*defaultService)

	done := make(chan error, 1)
	go func() { done <- svc.Serve() }()

	// Trigger a Temporary() accept error, which enters the 1s..5s tempDelay backoff.
	ln.errCh <- &tempErr{}

	deadline := time.Now().Add(time.Second)
	for svc.Status().State() != StateFailed && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if svc.Status().State() != StateFailed {
		t.Fatalf("expected StateFailed during tempDelay backoff, got %q", svc.Status().State())
	}

	start := time.Now()
	if err := svc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Serve() = %v, want net.ErrClosed", err)
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("Serve() hung in 1s..5s tempDelay sleep after Service.Close()")
	}
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("Service.Close() + Serve() exit took %v, want < 250ms", elapsed)
	}
	if got := svc.Status().State(); got != StateClosed {
		t.Fatalf("State() = %q, want %q", got, StateClosed)
	}
}
