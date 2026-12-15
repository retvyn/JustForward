//go:build linux

package net

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func countSelfPipeFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("/proc/self/fd unavailable: %v", err)
	}
	count := 0
	for _, e := range entries {
		if target, rerr := os.Readlink(filepath.Join("/proc/self/fd", e.Name())); rerr == nil && strings.HasPrefix(target, "pipe:") {
			count++
		}
	}
	return count
}

func drainSplicePipePoolForTest() {
	for {
		select {
		case p := <-splicePipePool:
			p.close()
		default:
			return
		}
	}
}

func makeTCPPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvCh := make(chan net.Conn, 1)
	errCh := make(chan error, 1)
	go func() {
		c, e := ln.Accept()
		if e != nil {
			errCh <- e
			return
		}
		srvCh <- c
	}()

	cli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cli.Close() })

	select {
	case e := <-errCh:
		t.Fatal(e)
	case srv := <-srvCh:
		t.Cleanup(func() { _ = srv.Close() })
		return cli.(*net.TCPConn), srv.(*net.TCPConn)
	}
	return nil, nil
}

func TestSplicePipePoolBoundedAndNoFDLeakOnGC(t *testing.T) {
	drainSplicePipePoolForTest()
	basePipes := countSelfPipeFDs(t)

	for round := 0; round < 6; round++ {
		batch := make([]*splicePipe, 0, splicePipePoolCap+16)
		for i := 0; i < splicePipePoolCap+16; i++ {
			p, err := acquireSplicePipe()
			if err != nil {
				t.Fatalf("acquireSplicePipe failed round=%d i=%d: %v", round, i, err)
			}
			batch = append(batch, p)
		}
		for _, p := range batch {
			releaseSplicePipe(p, true)
		}
		runtime.GC()
	}

	if got := spliceActivePipes.Load(); got != 0 {
		t.Fatalf("spliceActivePipes = %d, want 0", got)
	}
	if got := len(splicePipePool); got > splicePipePoolCap {
		t.Fatalf("len(splicePipePool) = %d, want <= %d", got, splicePipePoolCap)
	}
	afterPipes := countSelfPipeFDs(t)
	if delta := afterPipes - basePipes; delta > splicePipePoolCap*2 {
		t.Fatalf("pipe FD leak detected across GC cycles: base=%d after=%d delta=%d max=%d", basePipes, afterPipes, delta, splicePipePoolCap*2)
	}

	// Verify active cap rejects excess pipes cleanly with EAGAIN so callers fall back to buffered copy.
	prev := spliceActivePipes.Swap(spliceMaxActivePipes)
	p, err := acquireSplicePipe()
	spliceActivePipes.Store(prev)
	if err != syscall.EAGAIN || p != nil {
		if p != nil {
			releaseSplicePipe(p, false)
		}
		t.Fatalf("expected EAGAIN at spliceMaxActivePipes, got p=%v err=%v", p, err)
	}
}

func TestPipeHalfSpliceMultiChunkAccountingAndActiveCapFallback(t *testing.T) {
	for _, capSaturated := range []bool{false, true} {
		name := "splice"
		if capSaturated {
			name = "cap_fallback"
		}
		t.Run(name, func(t *testing.T) {
			drainSplicePipePoolForTest()
			var savedActive int32
			if capSaturated {
				savedActive = spliceActivePipes.Swap(spliceMaxActivePipes)
				t.Cleanup(func() { spliceActivePipes.Store(savedActive) })
			}

			c1, s1 := makeTCPPair(t)
			u1, u2 := makeTCPPair(t)

			var inBytes, outBytes atomic.Int64
			wrapped := &countingSpliceConn{
				Conn:     s1,
				inBytes:  &inBytes,
				outBytes: &outBytes,
			}

			req := bytes.Repeat([]byte("0123456789abcdef"), 20*1024)  // 320 KiB (> 5 chunks)
			resp := bytes.Repeat([]byte("FEDCBA9876543210"), 12*1024) // 192 KiB (> 3 chunks)

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			pipeDone := make(chan error, 1)
			go func() {
				pipeDone <- Pipe(ctx, wrapped, u1)
			}()

			backendErr := make(chan error, 1)
			go func() {
				got, err := io.ReadAll(u2)
				if err != nil {
					backendErr <- err
					return
				}
				if !bytes.Equal(got, req) {
					backendErr <- io.ErrUnexpectedEOF
					return
				}
				if _, err := u2.Write(resp); err != nil {
					backendErr <- err
					return
				}
				backendErr <- u2.CloseWrite()
			}()

			if _, err := c1.Write(req); err != nil {
				t.Fatal(err)
			}
			if err := c1.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			gotResp, err := io.ReadAll(c1)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(gotResp, resp) {
				t.Fatalf("resp mismatch: got %d bytes, want %d", len(gotResp), len(resp))
			}
			if err := <-backendErr; err != nil {
				t.Fatalf("backend error: %v", err)
			}
			if err := <-pipeDone; err != nil {
				t.Fatalf("Pipe error: %v", err)
			}
			if inBytes.Load() != int64(len(req)) || outBytes.Load() != int64(len(resp)) {
				t.Fatalf("accounting mismatch: in=%d/%d out=%d/%d", inBytes.Load(), len(req), outBytes.Load(), len(resp))
			}
			if !capSaturated && spliceActivePipes.Load() != 0 {
				t.Fatalf("spliceActivePipes leaked: got %d, want 0", spliceActivePipes.Load())
			}
		})
	}
}

func TestPipeHalfSpliceDirtyPipeClosedOnPeerReset(t *testing.T) {
	drainSplicePipePoolForTest()
	c1, s1 := makeTCPPair(t)
	u1, u2 := makeTCPPair(t)

	// Force destination close while source is blasting data so pipe->dst splice fails mid-drain.
	_ = u2.SetLinger(0)
	_ = u2.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Pipe(ctx, s1, u1)
	}()

	payload := bytes.Repeat([]byte("X"), 256*1024)
	_, _ = c1.Write(payload)
	_ = c1.Close()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Pipe hung after peer reset")
	}
	if got := spliceActivePipes.Load(); got != 0 {
		t.Fatalf("spliceActivePipes = %d after reset, want 0", got)
	}

	// Verify next connection on the same pool gets clean bytes with zero stale data from the reset pipe.
	c2, s2 := makeTCPPair(t)
	v1, v2 := makeTCPPair(t)
	done2 := make(chan error, 1)
	go func() {
		done2 <- Pipe(ctx, s2, v1)
	}()
	want := []byte("clean-after-reset")
	if _, err := c2.Write(want); err != nil {
		t.Fatal(err)
	}
	_ = c2.CloseWrite()
	_ = v2.CloseWrite()
	got, err := io.ReadAll(v2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("stale pipe data leaked into next connection: got %q, want %q", string(got), string(want))
	}
	if err := <-done2; err != nil {
		t.Fatalf("second Pipe failed: %v", err)
	}
}
