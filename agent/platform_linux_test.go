//go:build linux

package main

import (
	"bytes"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func countAgentSelfPipeFDs(t *testing.T) int {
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

func TestAgentSplicePipePoolBoundedAndNoFDLeakOnGC(t *testing.T) {
	for {
		select {
		case p := <-agentSplicePipePool:
			p.close()
		default:
			goto drained
		}
	}
drained:
	basePipes := countAgentSelfPipeFDs(t)

	for round := 0; round < 6; round++ {
		batch := make([]*agentSplicePipe, 0, agentSplicePipePoolCap+16)
		for i := 0; i < agentSplicePipePoolCap+16; i++ {
			p, err := acquireAgentSplicePipe()
			if err != nil {
				t.Fatalf("acquireAgentSplicePipe failed round=%d i=%d: %v", round, i, err)
			}
			batch = append(batch, p)
		}
		for _, p := range batch {
			releaseAgentSplicePipe(p, true)
		}
		runtime.GC()
	}

	if got := agentSpliceActivePipes.Load(); got != 0 {
		t.Fatalf("agentSpliceActivePipes = %d, want 0", got)
	}
	if got := len(agentSplicePipePool); got > agentSplicePipePoolCap {
		t.Fatalf("len(agentSplicePipePool) = %d, want <= %d", got, agentSplicePipePoolCap)
	}
	afterPipes := countAgentSelfPipeFDs(t)
	if delta := afterPipes - basePipes; delta > agentSplicePipePoolCap*2 {
		t.Fatalf("agent pipe FD leak detected across GC cycles: base=%d after=%d delta=%d max=%d", basePipes, afterPipes, delta, agentSplicePipePoolCap*2)
	}

	prev := agentSpliceActivePipes.Swap(agentSpliceMaxActivePipes)
	p, err := acquireAgentSplicePipe()
	agentSpliceActivePipes.Store(prev)
	if err != unix.EAGAIN || p != nil {
		if p != nil {
			releaseAgentSplicePipe(p, false)
		}
		t.Fatalf("expected EAGAIN at agentSpliceMaxActivePipes, got p=%v err=%v", p, err)
	}
}

func makeLoopbackTCPPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenTCP failed: %v", err)
	}
	defer ln.Close()
	type res struct {
		c   *net.TCPConn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, aerr := ln.AcceptTCP()
		ch <- res{c, aerr}
	}()
	client, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatalf("DialTCP failed: %v", err)
	}
	srv := <-ch
	if srv.err != nil {
		_ = client.Close()
		t.Fatalf("AcceptTCP failed: %v", srv.err)
	}
	t.Cleanup(func() {
		_ = client.Close()
		_ = srv.c.Close()
	})
	return client, srv.c
}

func TestAgentSpliceTCPConnHalfTransferAndMidStreamCapFallback(t *testing.T) {
	// 1. Full splice transfer + EOF half-close leaves zero active pipes.
	srcWriter, srcReader := makeLoopbackTCPPair(t)
	dstWriter, dstReader := makeLoopbackTCPPair(t)
	done := make(chan struct{})
	var lastActive atomic.Int64

	payload := bytes.Repeat([]byte("justforward-splice-test-0123456789"), 4096)
	spliceDone := make(chan struct {
		handled bool
		err     error
	}, 1)
	go func() {
		h, err := spliceTCPConnHalf(dstWriter, srcReader, done, &lastActive)
		if err == nil {
			_ = dstWriter.CloseWrite()
		}
		spliceDone <- struct {
			handled bool
			err     error
		}{h, err}
	}()
	go func() {
		_, _ = srcWriter.Write(payload)
		_ = srcWriter.CloseWrite()
	}()
	_ = dstReader.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(dstReader)
	if err != nil {
		t.Fatalf("read spliced payload failed: %v", err)
	}
	sr := <-spliceDone
	if !sr.handled || sr.err != nil {
		t.Fatalf("expected handled=true err=nil, got handled=%v err=%v", sr.handled, sr.err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("spliced payload mismatch: got %d bytes, want %d bytes", len(got), len(payload))
	}
	if gotActive := agentSpliceActivePipes.Load(); gotActive != 0 {
		t.Fatalf("agentSpliceActivePipes = %d after transfer, want 0", gotActive)
	}

	// 2. Mid-stream active-pipe cap exhaustion seamlessly falls back to userspace copy without losing bytes.
	srcW2, srcR2 := makeLoopbackTCPPair(t)
	dstW2, dstR2 := makeLoopbackTCPPair(t)
	done2 := make(chan struct{})
	part1 := bytes.Repeat([]byte("A"), 16*1024)
	part2 := bytes.Repeat([]byte("B"), 24*1024)

	midDone := make(chan error, 1)
	go func() {
		handled, cerr := spliceTCPConnHalf(dstW2, srcR2, done2, &lastActive)
		if !handled {
			_, cerr = io.Copy(dstW2, srcR2)
		}
		if cerr == nil {
			_ = dstW2.CloseWrite()
		}
		midDone <- cerr
	}()

	if _, err := srcW2.Write(part1); err != nil {
		t.Fatalf("write part1 failed: %v", err)
	}
	gotPart1 := make([]byte, len(part1))
	_ = dstR2.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(dstR2, gotPart1); err != nil {
		t.Fatalf("read part1 failed: %v", err)
	}
	if !bytes.Equal(gotPart1, part1) {
		t.Fatalf("part1 mismatch")
	}

	// Wait until spliceTCPConnHalf finishes releasing the pipe back to pool before saturating the cap.
	if !waitUntil(2*time.Second, time.Millisecond, nil, func() bool { return agentSpliceActivePipes.Load() == 0 }) {
		t.Fatalf("timed out waiting for active splice pipes to reach 0, got %d", agentSpliceActivePipes.Load())
	}
	prev := agentSpliceActivePipes.Swap(agentSpliceMaxActivePipes)
	if _, err := srcW2.Write(part2); err != nil {
		agentSpliceActivePipes.Store(prev)
		t.Fatalf("write part2 failed: %v", err)
	}
	_ = srcW2.CloseWrite()
	gotPart2, err := io.ReadAll(dstR2)
	agentSpliceActivePipes.Store(prev)
	if err != nil {
		t.Fatalf("read part2 after mid-stream fallback failed: %v", err)
	}
	if cerr := <-midDone; cerr != nil {
		t.Fatalf("mid-stream fallback returned err=%v", cerr)
	}
	if !bytes.Equal(gotPart2, part2) {
		t.Fatalf("part2 mismatch after mid-stream fallback: got %d bytes, want %d bytes", len(gotPart2), len(part2))
	}
	if gotActive := agentSpliceActivePipes.Load(); gotActive != 0 {
		t.Fatalf("agentSpliceActivePipes = %d after mid-stream fallback, want 0", gotActive)
	}

	// 3. Verify seccomp EPERM and kernel unsupported splice errnos trigger userspace fallback.
	for _, err := range []error{unix.EINVAL, unix.ENOSYS, unix.EOPNOTSUPP, unix.EPERM} {
		if !isAgentSpliceUnsupported(err) {
			t.Fatalf("expected %v to be classified as splice-unsupported fallback", err)
		}
	}
	if isAgentSpliceUnsupported(unix.EPIPE) || isAgentSpliceUnsupported(unix.ECONNRESET) {
		t.Fatalf("EPIPE/ECONNRESET must not trigger splice-unsupported fallback")
	}
}
