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

func drainAgentSplicePipePool() {
	for i := range agentSplicePipePool {
		for {
			select {
			case p := <-agentSplicePipePool[i].ch:
				p.close()
			default:
				goto nextShard
			}
		}
	nextShard:
	}
}

func countAgentPooledSplicePipes() int {
	total := 0
	for i := range agentSplicePipePool {
		total += len(agentSplicePipePool[i].ch)
	}
	return total
}

func TestAgentSplicePipePoolBoundedAndNoFDLeakOnGC(t *testing.T) {
	drainAgentSplicePipePool()
	basePipes := countAgentSelfPipeFDs(t)

	for round := 0; round < 6; round++ {
		batch := make([]*agentSplicePipe, 0, agentSplicePipePoolCap+32)
		shards := make([]int, 0, agentSplicePipePoolCap+32)
		for i := 0; i < agentSplicePipePoolCap+32; i++ {
			shard := i & (agentSplicePipeShards - 1)
			p, err := acquireAgentSplicePipe(shard)
			if err != nil {
				t.Fatalf("acquireAgentSplicePipe failed round=%d i=%d: %v", round, i, err)
			}
			if p.cap <= 0 || p.cap > agentSpliceChunkSize {
				t.Fatalf("acquireAgentSplicePipe invalid cap=%d (want 1..%d)", p.cap, agentSpliceChunkSize)
			}
			batch = append(batch, p)
			shards = append(shards, shard)
		}
		for i, p := range batch {
			releaseAgentSplicePipe(shards[i], p, true)
		}
		runtime.GC()
	}

	if got := agentSpliceActivePipes.Load(); got != 0 {
		t.Fatalf("agentSpliceActivePipes = %d, want 0", got)
	}
	if got := countAgentPooledSplicePipes(); got > agentSplicePipePoolCap {
		t.Fatalf("pooled agent splice pipes = %d, want <= %d", got, agentSplicePipePoolCap)
	}
	afterPipes := countAgentSelfPipeFDs(t)
	if delta := afterPipes - basePipes; delta > agentSplicePipePoolCap*2 {
		t.Fatalf("agent pipe FD leak detected across GC cycles: base=%d after=%d delta=%d max=%d", basePipes, afterPipes, delta, agentSplicePipePoolCap*2)
	}

	prev := agentSpliceActivePipes.Swap(agentSpliceMaxActivePipes)
	p, err := acquireAgentSplicePipe(0)
	agentSpliceActivePipes.Store(prev)
	if err != unix.EAGAIN || p != nil {
		if p != nil {
			releaseAgentSplicePipe(0, p, false)
		}
		t.Fatalf("expected EAGAIN at agentSpliceMaxActivePipes, got p=%v err=%v", p, err)
	}
}

func makeLoopbackTCPPair(t testing.TB) (*net.TCPConn, *net.TCPConn) {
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

	payload := append(bytes.Repeat([]byte("justforward-splice-test-0123456789"), 20000), bytes.Repeat([]byte("Z"), 48*1024)...)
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

func TestAgentSpliceTCPConnHalfPacedReleasesPipeDuringWait(t *testing.T) {
	drainAgentSplicePipePool()
	srcWriter, srcReader := makeLoopbackTCPPair(t)
	dstWriter, dstReader := makeLoopbackTCPPair(t)
	done := make(chan struct{})
	var lastActive atomic.Int64
	var counted atomic.Int64
	var maxChunk atomic.Int64

	waitEntered := make(chan int64, 1)
	releaseWait := make(chan struct{})
	var blockedOnce atomic.Bool

	payload := bytes.Repeat([]byte("P"), 128*1024)
	spliceDone := make(chan struct {
		handled bool
		err     error
	}, 1)
	go func() {
		h, err := spliceTCPConnHalfWithOptions(dstWriter, srcReader, done, &lastActive, agentSpliceOptions{
			onBytes: func(n int64) {
				counted.Add(n)
				for {
					prev := maxChunk.Load()
					if n <= prev || maxChunk.CompareAndSwap(prev, n) {
						break
					}
				}
			},
			hasPace: func() bool { return true },
			waitPace: func(n int64) error {
				if blockedOnce.CompareAndSwap(false, true) {
					waitEntered <- n
					<-releaseWait
				}
				return nil
			},
		})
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

	var firstChunk int64
	select {
	case firstChunk = <-waitEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for paced splice waitPace entry")
	}
	if firstChunk <= 0 || firstChunk > agentSplicePacedChunkSize {
		t.Fatalf("first paced splice chunk = %d, want 1..%d", firstChunk, agentSplicePacedChunkSize)
	}
	if active := agentSpliceActivePipes.Load(); active != 0 {
		t.Fatalf("agentSpliceActivePipes = %d while blocked inside waitPace, want 0", active)
	}

	// Destination must receive the drained bytes BEFORE waitPace unblocks (zero head-of-line stall).
	head := make([]byte, int(firstChunk))
	_ = dstReader.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(dstReader, head); err != nil {
		close(releaseWait)
		t.Fatalf("reading first drained paced chunk failed while waitPace blocked: %v", err)
	}
	close(releaseWait)

	tail, err := io.ReadAll(dstReader)
	if err != nil {
		t.Fatalf("reading remaining paced payload failed: %v", err)
	}
	sr := <-spliceDone
	if !sr.handled || sr.err != nil {
		t.Fatalf("paced splice returned handled=%v err=%v", sr.handled, sr.err)
	}
	got := append(head, tail...)
	if !bytes.Equal(got, payload) {
		t.Fatalf("paced spliced payload mismatch: got %d bytes, want %d bytes", len(got), len(payload))
	}
	if counted.Load() != int64(len(payload)) {
		t.Fatalf("onBytes counted %d, want %d", counted.Load(), len(payload))
	}
	if maxChunk.Load() > agentSplicePacedChunkSize {
		t.Fatalf("max paced chunk = %d, want <= %d", maxChunk.Load(), agentSplicePacedChunkSize)
	}
	if active := agentSpliceActivePipes.Load(); active != 0 {
		t.Fatalf("agentSpliceActivePipes = %d after paced transfer, want 0", active)
	}
}

func benchmarkAgentSpliceTCPConnHalf(b *testing.B, paced bool) {
	const transferSize = 1 << 20
	payload := bytes.Repeat([]byte("S"), transferSize)
	b.SetBytes(transferSize)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		srcW, srcR := makeLoopbackTCPPair(b)
		dstW, dstR := makeLoopbackTCPPair(b)
		done := make(chan struct{})
		var lastActive atomic.Int64
		var bytesCounted atomic.Int64
		opts := agentSpliceOptions{
			onBytes: func(n int64) { bytesCounted.Add(n) },
		}
		if paced {
			opts.hasPace = func() bool { return true }
			opts.waitPace = func(int64) error { return nil }
		}
		errCh := make(chan error, 1)
		go func() {
			handled, err := spliceTCPConnHalfWithOptions(dstW, srcR, done, &lastActive, opts)
			if err == nil {
				_ = dstW.CloseWrite()
			}
			if !handled && err == nil {
				err = io.ErrUnexpectedEOF
			}
			errCh <- err
		}()
		go func() {
			_, _ = srcW.Write(payload)
			_ = srcW.CloseWrite()
		}()
		if n, err := io.Copy(io.Discard, dstR); err != nil || n != transferSize {
			b.Fatalf("spliced read failed: n=%d err=%v", n, err)
		}
		if err := <-errCh; err != nil {
			b.Fatalf("spliceTCPConnHalfWithOptions failed: %v", err)
		}
		_ = srcW.Close()
		_ = srcR.Close()
		_ = dstW.Close()
		_ = dstR.Close()
	}
}

func BenchmarkAgentSpliceTCPConnHalf_Unthrottled(b *testing.B) {
	benchmarkAgentSpliceTCPConnHalf(b, false)
}

func BenchmarkAgentSpliceTCPConnHalf_Paced(b *testing.B) {
	benchmarkAgentSpliceTCPConnHalf(b, true)
}
