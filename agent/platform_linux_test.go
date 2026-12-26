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
				goto next
			}
		}
	next:
	}
}

func countAgentPooledSplicePipes() (total int) {
	for i := range agentSplicePipePool {
		total += len(agentSplicePipePool[i].ch)
	}
	return total
}

func TestAgentSplicePipePoolBoundedAndNoFDLeakOnGC(t *testing.T) {
	drainAgentSplicePipePool()
	basePipes := countAgentSelfPipeFDs(t)
	for range 6 {
		batch, shards := make([]*agentSplicePipe, 0, agentSplicePipePoolCap+32), make([]int, 0, agentSplicePipePoolCap+32)
		for i := range agentSplicePipePoolCap + 32 {
			shard := i & (agentSplicePipeShards - 1)
			p, err := acquireAgentSplicePipe(shard)
			tAssert(t, err == nil && p.cap > 0 && p.cap <= agentSpliceChunkSize, "acquireAgentSplicePipe: %v", err)
			batch, shards = append(batch, p), append(shards, shard)
		}
		for i, p := range batch {
			releaseAgentSplicePipe(shards[i], p, true)
		}
		runtime.GC()
	}
	tAssert(t, agentSpliceActivePipes.Load() == 0 && countAgentPooledSplicePipes() <= agentSplicePipePoolCap, "pool leak")
	tAssert(t, countAgentSelfPipeFDs(t)-basePipes <= agentSplicePipePoolCap*2, "pipe FD leak")

	prev := agentSpliceActivePipes.Swap(agentSpliceMaxActivePipes)
	p, err := acquireAgentSplicePipe(0)
	agentSpliceActivePipes.Store(prev)
	if p != nil {
		releaseAgentSplicePipe(0, p, false)
	}
	tAssert(t, err == unix.EAGAIN && p == nil, "expected EAGAIN at cap: p=%v err=%v", p, err)
}

func makeLoopbackTCPPair(t testing.TB) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	tMust(t, err)
	defer ln.Close()
	type res struct {
		c   *net.TCPConn
		err error
	}
	ch := make(chan res, 1)
	go func() { c, aerr := ln.AcceptTCP(); ch <- res{c, aerr} }()
	client, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
	tMust(t, err)
	srv := <-ch
	if srv.err != nil {
		_ = client.Close()
		t.Fatal(srv.err)
	}
	t.Cleanup(func() { _, _ = client.Close(), srv.c.Close() })
	return client, srv.c
}

func TestAgentSpliceTCPConnHalfTransferAndMidStreamCapFallback(t *testing.T) {
	srcW, srcR := makeLoopbackTCPPair(t)
	dstW, dstR := makeLoopbackTCPPair(t)
	done, lastActive := make(chan struct{}), atomic.Int64{}
	payload := append(bytes.Repeat([]byte("justforward-splice-test-0123456789"), 20000), bytes.Repeat([]byte("Z"), 48*1024)...)
	type sres struct {
		h   bool
		err error
	}
	spliceDone := make(chan sres, 1)
	go func() {
		h, err := spliceTCPConnHalf(dstW, srcR, done, &lastActive)
		if err == nil {
			_ = dstW.CloseWrite()
		}
		spliceDone <- sres{h, err}
	}()
	go func() { _, _ = srcW.Write(payload); _ = srcW.CloseWrite() }()
	_ = dstR.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(dstR)
	sr := <-spliceDone
	tAssert(t, err == nil && sr.h && sr.err == nil && bytes.Equal(got, payload) && agentSpliceActivePipes.Load() == 0, "splice transfer: err=%v sr=%+v", err, sr)

	srcW2, srcR2 := makeLoopbackTCPPair(t)
	dstW2, dstR2 := makeLoopbackTCPPair(t)
	part1, part2, midDone := bytes.Repeat([]byte("A"), 16*1024), bytes.Repeat([]byte("B"), 24*1024), make(chan error, 1)
	go func() {
		handled, cerr := spliceTCPConnHalf(dstW2, srcR2, make(chan struct{}), &lastActive)
		if !handled {
			_, cerr = io.Copy(dstW2, srcR2)
		}
		if cerr == nil {
			_ = dstW2.CloseWrite()
		}
		midDone <- cerr
	}()
	_, err = srcW2.Write(part1)
	tMust(t, err)
	gotPart1 := make([]byte, len(part1))
	_ = dstR2.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = io.ReadFull(dstR2, gotPart1)
	tAssert(t, err == nil && bytes.Equal(gotPart1, part1), "part1")
	tAssert(t, waitUntil(2*time.Second, time.Millisecond, nil, func() bool { return agentSpliceActivePipes.Load() == 0 }), "active pipes drain")
	prev := agentSpliceActivePipes.Swap(agentSpliceMaxActivePipes)
	_, err = srcW2.Write(part2)
	if err != nil {
		agentSpliceActivePipes.Store(prev)
		t.Fatal(err)
	}
	_ = srcW2.CloseWrite()
	gotPart2, err := io.ReadAll(dstR2)
	agentSpliceActivePipes.Store(prev)
	tAssert(t, err == nil && <-midDone == nil && bytes.Equal(gotPart2, part2) && agentSpliceActivePipes.Load() == 0, "part2 fallback")

	for _, e := range []error{unix.EINVAL, unix.ENOSYS, unix.EOPNOTSUPP, unix.EPERM} {
		tAssert(t, isAgentSpliceUnsupported(e), "expected unsupported %v", e)
	}
	tAssert(t, !isAgentSpliceUnsupported(unix.EPIPE) && !isAgentSpliceUnsupported(unix.ECONNRESET), "EPIPE/ECONNRESET")
}

func TestAgentSpliceTCPConnHalfPacedReleasesPipeDuringWait(t *testing.T) {
	drainAgentSplicePipePool()
	srcW, srcR := makeLoopbackTCPPair(t)
	dstW, dstR := makeLoopbackTCPPair(t)
	var lastActive, counted, maxChunk atomic.Int64
	var blockedOnce atomic.Bool
	waitEntered, releaseWait, payload := make(chan int64, 1), make(chan struct{}), bytes.Repeat([]byte("P"), 128*1024)
	type sres struct {
		h   bool
		err error
	}
	spliceDone := make(chan sres, 1)
	go func() {
		h, err := spliceTCPConnHalfWithOptions(dstW, srcR, make(chan struct{}), &lastActive, agentSpliceOptions{
			onBytes: func(n int64) {
				counted.Add(n)
				for prev := maxChunk.Load(); n > prev && !maxChunk.CompareAndSwap(prev, n); prev = maxChunk.Load() {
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
			_ = dstW.CloseWrite()
		}
		spliceDone <- sres{h, err}
	}()
	go func() { _, _ = srcW.Write(payload); _ = srcW.CloseWrite() }()

	var firstChunk int64
	select {
	case firstChunk = <-waitEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for waitPace")
	}
	tAssert(t, firstChunk > 0 && firstChunk <= agentSplicePacedChunkSize && agentSpliceActivePipes.Load() == 0, "firstChunk=%d active=%d", firstChunk, agentSpliceActivePipes.Load())
	head := make([]byte, int(firstChunk))
	_ = dstR.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := io.ReadFull(dstR, head)
	close(releaseWait)
	tMust(t, err)
	tail, err := io.ReadAll(dstR)
	sr := <-spliceDone
	tAssert(t, err == nil && sr.h && sr.err == nil && bytes.Equal(append(head, tail...), payload) && counted.Load() == int64(len(payload)) && maxChunk.Load() <= agentSplicePacedChunkSize && agentSpliceActivePipes.Load() == 0, "paced splice")
}
