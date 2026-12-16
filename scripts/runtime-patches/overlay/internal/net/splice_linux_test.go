//go:build linux

package net

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	xio "github.com/go-gost/x/internal/io"
	"golang.org/x/time/rate"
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
	for i := range splicePipePool {
		for {
			select {
			case p := <-splicePipePool[i].ch:
				p.close()
			default:
				goto nextShard
			}
		}
	nextShard:
	}
}

func pooledSplicePipeCount() int {
	total := 0
	for i := range splicePipePool {
		total += len(splicePipePool[i].ch)
	}
	return total
}

func makeTCPPair(t testing.TB) (*net.TCPConn, *net.TCPConn) {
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
		batch := make([]*splicePipe, 0, splicePipePoolCap+32)
		shards := make([]int, 0, splicePipePoolCap+32)
		for i := 0; i < splicePipePoolCap+32; i++ {
			shardIdx := i & (splicePipeShards - 1)
			p, err := acquireSplicePipe(shardIdx)
			if err != nil {
				t.Fatalf("acquireSplicePipe failed round=%d i=%d: %v", round, i, err)
			}
			batch = append(batch, p)
			shards = append(shards, shardIdx)
		}
		for i, p := range batch {
			releaseSplicePipe(shards[i], p, true)
		}
		runtime.GC()
	}

	if got := spliceActivePipes.Load(); got != 0 {
		t.Fatalf("spliceActivePipes = %d, want 0", got)
	}
	if got := pooledSplicePipeCount(); got > splicePipePoolCap {
		t.Fatalf("pooledSplicePipeCount = %d, want <= %d", got, splicePipePoolCap)
	}
	afterPipes := countSelfPipeFDs(t)
	if delta := afterPipes - basePipes; delta > splicePipePoolCap*2 {
		t.Fatalf("pipe FD leak detected across GC cycles: base=%d after=%d delta=%d max=%d", basePipes, afterPipes, delta, splicePipePoolCap*2)
	}

	// Verify active cap rejects excess pipes cleanly with EAGAIN so callers fall back to buffered copy.
	prev := spliceActivePipes.Swap(spliceMaxActivePipes)
	p, err := acquireSplicePipe(0)
	spliceActivePipes.Store(prev)
	if err != syscall.EAGAIN || p != nil {
		if p != nil {
			releaseSplicePipe(0, p, false)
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

			req := bytes.Repeat([]byte("0123456789abcdef"), 20*1024)  // 320 KiB
			resp := bytes.Repeat([]byte("FEDCBA9876543210"), 12*1024) // 192 KiB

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

func TestPipeHalfSpliceMultiMBStreamingAndHalfClose(t *testing.T) {
	drainSplicePipePoolForTest()
	origTimeout := tcpWaitTimeout
	tcpWaitTimeout = 150 * time.Millisecond
	t.Cleanup(func() { tcpWaitTimeout = origTimeout })

	c1, s1 := makeTCPPair(t)
	u1, u2 := makeTCPPair(t)

	// 4 MiB upload, followed by client CloseWrite, then 4 MiB paced response
	// spanning > tcpWaitTimeout to verify half-close + greedy splice preservation.
	const uploadSize = 4 * 1024 * 1024
	const downloadSize = 4 * 1024 * 1024
	upload := make([]byte, uploadSize)
	download := make([]byte, downloadSize)
	for i := range upload {
		upload[i] = byte((i*31 + 7) & 0xff)
	}
	for i := range download {
		download[i] = byte((i*17 + 13) & 0xff)
	}
	wantUpSum := sha256.Sum256(upload)
	wantDownSum := sha256.Sum256(download)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pipeDone := make(chan error, 1)
	go func() {
		pipeDone <- Pipe(ctx, s1, u1)
	}()

	backendErr := make(chan error, 1)
	go func() {
		h := sha256.New()
		n, err := io.Copy(h, u2)
		if err != nil {
			backendErr <- err
			return
		}
		if n != uploadSize || !bytes.Equal(h.Sum(nil), wantUpSum[:]) {
			backendErr <- io.ErrUnexpectedEOF
			return
		}
		// Stream response in 8 chunks spaced 30ms apart (240ms > 150ms tcpWaitTimeout).
		const chunks = 8
		chunkSize := downloadSize / chunks
		for i := 0; i < chunks; i++ {
			time.Sleep(30 * time.Millisecond)
			if _, err := u2.Write(download[i*chunkSize : (i+1)*chunkSize]); err != nil {
				backendErr <- err
				return
			}
		}
		backendErr <- u2.CloseWrite()
	}()

	if _, err := c1.Write(upload); err != nil {
		t.Fatal(err)
	}
	if err := c1.CloseWrite(); err != nil {
		t.Fatal(err)
	}

	dh := sha256.New()
	gotN, err := io.Copy(dh, c1)
	if err != nil {
		t.Fatalf("client read failed: %v", err)
	}
	if gotN != downloadSize || !bytes.Equal(dh.Sum(nil), wantDownSum[:]) {
		t.Fatalf("download integrity mismatch: got %d bytes", gotN)
	}
	if err := <-backendErr; err != nil {
		t.Fatalf("backend error: %v", err)
	}
	if err := <-pipeDone; err != nil {
		t.Fatalf("Pipe error: %v", err)
	}
	if got := spliceActivePipes.Load(); got != 0 {
		t.Fatalf("spliceActivePipes = %d, want 0", got)
	}
}

type rateLimitedSpliceConn struct {
	net.Conn
	inLim   *rate.Limiter
	outLim  *rate.Limiter
	pacedIn atomic.Int64
}

func (c *rateLimitedSpliceConn) CloseRead() error {
	if cr, ok := c.Conn.(xio.CloseRead); ok {
		return cr.CloseRead()
	}
	return xio.ErrUnsupported
}

func (c *rateLimitedSpliceConn) CloseWrite() error {
	if cw, ok := c.Conn.(xio.CloseWrite); ok {
		return cw.CloseWrite()
	}
	return xio.ErrUnsupported
}

func (c *rateLimitedSpliceConn) UnwrapSplicePacer(ctx context.Context) (net.Conn, *xio.SplicePaceHook, *xio.SplicePaceHook, bool) {
	makeHook := func(lim *rate.Limiter, counter *atomic.Int64) *xio.SplicePaceHook {
		if lim == nil {
			return nil
		}
		return &xio.SplicePaceHook{
			Active: func() bool { return true },
			Prepare: func(n int64) func() {
				if n <= 0 {
					return nil
				}
				return func() {
					if counter != nil {
						counter.Add(n)
					}
					for rem := int(n); rem > 0; {
						chunk := rem
						if b := lim.Burst(); chunk > b {
							chunk = b
						}
						if err := lim.WaitN(ctx, chunk); err != nil {
							return
						}
						rem -= chunk
					}
				}
			},
		}
	}
	return c.Conn, makeHook(c.inLim, &c.pacedIn), makeHook(c.outLim, nil), true
}

func TestPipeHalfSpliceRateLimitedUnwrap(t *testing.T) {
	drainSplicePipePoolForTest()
	c1, s1 := makeTCPPair(t)
	u1, u2 := makeTCPPair(t)

	// 1 MiB/s with 64 KiB burst; 256 KiB payload should take >= ~120ms to pace.
	wrapped := &rateLimitedSpliceConn{
		Conn:  s1,
		inLim: rate.NewLimiter(rate.Limit(1024*1024), 64*1024),
	}

	payload := bytes.Repeat([]byte("R"), 256*1024)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pipeDone := make(chan error, 1)
	go func() {
		pipeDone <- Pipe(ctx, wrapped, u1)
	}()

	readDone := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(u2)
		_ = u2.CloseWrite()
		readDone <- data
	}()

	start := time.Now()
	if _, err := c1.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := c1.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got := <-readDone
	elapsed := time.Since(start)
	if err := <-pipeDone; err != nil {
		t.Fatalf("Pipe error: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %d want %d", len(got), len(payload))
	}
	if wrapped.pacedIn.Load() != int64(len(payload)) {
		t.Fatalf("expected splice callback to pace %d bytes, got %d", len(payload), wrapped.pacedIn.Load())
	}
	if elapsed < 120*time.Millisecond {
		t.Fatalf("rate-limited splice completed too fast (%v); pacing callback was not enforced", elapsed)
	}
	if gotActive := spliceActivePipes.Load(); gotActive != 0 {
		t.Fatalf("spliceActivePipes = %d, want 0", gotActive)
	}
}

type blockingPacerSpliceConn struct {
	net.Conn
	inWaitCh      chan int64
	releaseWaitCh chan struct{}
	once          sync.Once
}

func (c *blockingPacerSpliceConn) CloseRead() error {
	if cr, ok := c.Conn.(xio.CloseRead); ok {
		return cr.CloseRead()
	}
	return xio.ErrUnsupported
}

func (c *blockingPacerSpliceConn) CloseWrite() error {
	if cw, ok := c.Conn.(xio.CloseWrite); ok {
		return cw.CloseWrite()
	}
	return xio.ErrUnsupported
}

func (c *blockingPacerSpliceConn) UnwrapSplicePacer(ctx context.Context) (net.Conn, *xio.SplicePaceHook, *xio.SplicePaceHook, bool) {
	hook := &xio.SplicePaceHook{
		Active: func() bool { return true },
		Prepare: func(n int64) func() {
			return func() {
				c.once.Do(func() {
					c.inWaitCh <- n
					select {
					case <-c.releaseWaitCh:
					case <-ctx.Done():
					}
				})
			}
		},
	}
	return c.Conn, hook, nil, true
}

func TestPipeHalfSpliceRateLimitedReleasesPipeDuringWait(t *testing.T) {
	drainSplicePipePoolForTest()
	c1, s1 := makeTCPPair(t)
	u1, u2 := makeTCPPair(t)

	wrapped := &blockingPacerSpliceConn{
		Conn:          s1,
		inWaitCh:      make(chan int64, 1),
		releaseWaitCh: make(chan struct{}),
	}

	payload := bytes.Repeat([]byte("P"), 128*1024)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pipeDone := make(chan error, 1)
	go func() {
		pipeDone <- Pipe(ctx, wrapped, u1)
	}()

	go func() {
		_, _ = c1.Write(payload)
		_ = c1.CloseWrite()
	}()

	var firstChunk int64
	select {
	case firstChunk = <-wrapped.inWaitCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for splice pacer Wait")
	}

	// 1. Paced chunk must be capped to <= 64 KiB for smooth pacing.
	if firstChunk <= 0 || firstChunk > splicePacedChunkSize {
		t.Fatalf("paced chunk size = %d, want (0, %d]", firstChunk, splicePacedChunkSize)
	}
	// 2. Kernel pipe MUST be released BEFORE sleeping in lim.Wait (0 pinned pipe FDs).
	if got := spliceActivePipes.Load(); got != 0 {
		t.Fatalf("spliceActivePipes = %d while sleeping in rate-limit Wait, want 0", got)
	}
	// 3. First chunk MUST already be drained to destination BEFORE sleeping (zero head-of-line stall).
	firstBuf := make([]byte, firstChunk)
	_ = u2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(u2, firstBuf); err != nil {
		t.Fatalf("destination did not receive drained chunk before pacer wait: %v", err)
	}
	_ = u2.SetReadDeadline(time.Time{})

	// Unblock pacer and verify remaining bytes arrive intact.
	close(wrapped.releaseWaitCh)
	rest, err := io.ReadAll(u2)
	if err != nil {
		t.Fatalf("failed reading remainder: %v", err)
	}
	_ = u2.CloseWrite()
	if err := <-pipeDone; err != nil {
		t.Fatalf("Pipe error: %v", err)
	}
	if int64(len(firstBuf)+len(rest)) != int64(len(payload)) {
		t.Fatalf("total received = %d, want %d", len(firstBuf)+len(rest), len(payload))
	}
	if got := spliceActivePipes.Load(); got != 0 {
		t.Fatalf("spliceActivePipes = %d at end, want 0", got)
	}
}

func TestPipeHalfSpliceConcurrentStreamsZeroFDLeak(t *testing.T) {
	drainSplicePipePoolForTest()
	basePipes := countSelfPipeFDs(t)

	const numStreams = 160
	payload := bytes.Repeat([]byte("C"), 128*1024)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	errCh := make(chan error, numStreams)
	for i := 0; i < numStreams; i++ {
		c1, s1 := makeTCPPair(t)
		u1, u2 := makeTCPPair(t)
		wg.Add(1)
		go func(c1, s1, u1, u2 *net.TCPConn) {
			defer wg.Done()
			pipeErr := make(chan error, 1)
			go func() {
				pipeErr <- Pipe(ctx, s1, u1)
			}()
			backErr := make(chan error, 1)
			go func() {
				got, err := io.ReadAll(u2)
				if err != nil {
					backErr <- err
					return
				}
				if !bytes.Equal(got, payload) {
					backErr <- io.ErrUnexpectedEOF
					return
				}
				backErr <- u2.CloseWrite()
			}()
			if _, err := c1.Write(payload); err != nil {
				errCh <- err
				return
			}
			_ = c1.CloseWrite()
			_, _ = io.Copy(io.Discard, c1)
			if err := <-backErr; err != nil {
				errCh <- err
				return
			}
			if err := <-pipeErr; err != nil {
				errCh <- err
				return
			}
		}(c1, s1, u1, u2)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent stream failed: %v", err)
	}

	if got := spliceActivePipes.Load(); got != 0 {
		t.Fatalf("spliceActivePipes = %d after %d streams, want 0", got, numStreams)
	}
	if got := pooledSplicePipeCount(); got > splicePipePoolCap {
		t.Fatalf("pooledSplicePipeCount = %d, want <= %d", got, splicePipePoolCap)
	}
	drainSplicePipePoolForTest()
	afterPipes := countSelfPipeFDs(t)
	if afterPipes != basePipes {
		t.Fatalf("pipe FD leak after %d concurrent streams: base=%d after=%d", numStreams, basePipes, afterPipes)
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

	payload := bytes.Repeat([]byte("X"), 512*1024)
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

type secondWaitSpySpliceConn struct {
	net.Conn
	called atomic.Bool
}

func (c *secondWaitSpySpliceConn) CloseRead() error {
	if cr, ok := c.Conn.(xio.CloseRead); ok {
		return cr.CloseRead()
	}
	return xio.ErrUnsupported
}

func (c *secondWaitSpySpliceConn) CloseWrite() error {
	if cw, ok := c.Conn.(xio.CloseWrite); ok {
		return cw.CloseWrite()
	}
	return xio.ErrUnsupported
}

func (c *secondWaitSpySpliceConn) UnwrapSplicePacer(_ context.Context) (net.Conn, *xio.SplicePaceHook, *xio.SplicePaceHook, bool) {
	hook := &xio.SplicePaceHook{
		Active: func() bool { return true },
		Prepare: func(n int64) func() {
			return func() {
				c.called.Store(true)
			}
		},
	}
	return c.Conn, nil, hook, true
}

func TestPipeHalfSplicePacerCancelSkipsSubsequentWaitsAndLeaksZeroPipes(t *testing.T) {
	drainSplicePipePoolForTest()
	c1, s1 := makeTCPPair(t)
	u1, u2 := makeTCPPair(t)

	wrappedSrc := &blockingPacerSpliceConn{
		Conn:          s1,
		inWaitCh:      make(chan int64, 1),
		releaseWaitCh: make(chan struct{}),
	}
	wrappedDst := &secondWaitSpySpliceConn{Conn: u1}

	ctx, cancel := context.WithCancel(context.Background())
	pipeDone := make(chan error, 1)
	go func() {
		pipeDone <- Pipe(ctx, wrappedSrc, wrappedDst)
	}()

	go func() {
		_, _ = c1.Write(bytes.Repeat([]byte("Q"), 64*1024))
	}()

	select {
	case <-wrappedSrc.inWaitCh:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("timed out waiting for wait1")
	}

	// Cancel context while wait1 is blocked: wait2 MUST NOT run and zero pipes stay active.
	cancel()
	select {
	case err := <-pipeDone:
		if err == nil {
			t.Fatal("expected cancellation error from Pipe")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Pipe did not exit promptly after context cancel during pacer wait")
	}
	_ = u2.Close()
	if wrappedDst.called.Load() {
		t.Fatal("wait2 ran after context was already cancelled during wait1")
	}
	if got := spliceActivePipes.Load(); got != 0 {
		t.Fatalf("spliceActivePipes = %d after cancel, want 0", got)
	}
}

func BenchmarkPipeHalfSplice(b *testing.B) {
	const chunkSize = 1024 * 1024 // 1 MiB per iteration
	payload := bytes.Repeat([]byte("S"), chunkSize)

	c1, s1 := makeTCPPair(b)
	u1, u2 := makeTCPPair(b)

	ctx, cancel := context.WithCancel(context.Background())
	pipeDone := make(chan error, 1)
	go func() {
		pipeDone <- Pipe(ctx, s1, u1)
	}()

	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		buf := make([]byte, 256*1024)
		for {
			if _, err := u2.Read(buf); err != nil {
				return
			}
		}
	}()

	b.SetBytes(chunkSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c1.Write(payload); err != nil {
			b.Fatal(err)
		}
	}
	_ = c1.CloseWrite()
	<-drainDone
	b.StopTimer()
	cancel()
	<-pipeDone
}
