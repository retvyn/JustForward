package mux

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type trackedCloseConn struct {
	net.Conn
	closes atomic.Int32
}

func (c *trackedCloseConn) Close() error {
	c.closes.Add(1)
	return nil
}

func TestOpenAwaitedCancelStormClosesLateStreamsExactlyOnce(t *testing.T) {
	const N = 200
	conns := make([]*trackedCloseConn, N)
	release := make(chan struct{})
	var openDone sync.WaitGroup
	var callers sync.WaitGroup

	for i := 0; i < N; i++ {
		c := &trackedCloseConn{}
		conns[i] = c
		openDone.Add(1)
		callers.Add(1)
		idx := i
		go func() {
			defer callers.Done()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if idx%2 == 0 {
				go func() {
					time.Sleep(10 * time.Millisecond)
					cancel()
				}()
			}
			got, err := openAwaited(ctx, 15*time.Millisecond, func() (*trackedCloseConn, error) {
				defer openDone.Done()
				// Half block on release gate (after timeout), half race concurrently with timeout.
				if idx%3 == 0 {
					<-release
				} else {
					time.Sleep(time.Duration(12+idx%10) * time.Millisecond)
				}
				return c, nil
			})
			if err == nil {
				// Winner path: caller owns and closes stream.
				_ = got.Close()
				return
			}
			if !errors.Is(err, ErrOpenTimeout) && !errors.Is(err, context.Canceled) {
				t.Errorf("unexpected error at %d: %v", idx, err)
			}
		}()
	}

	callers.Wait()
	close(release)
	openDone.Wait()

	for i, c := range conns {
		if n := c.closes.Load(); n != 1 {
			t.Fatalf("conn[%d] closed %d times, want exactly 1", i, n)
		}
	}
}
