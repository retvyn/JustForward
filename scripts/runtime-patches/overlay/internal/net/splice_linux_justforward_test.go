//go:build linux

package net

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xio "github.com/go-gost/x/internal/io"
)

type pacedSpliceConn struct {
	net.Conn
	hook *xio.SplicePaceHook
}

func (c *pacedSpliceConn) UnwrapSplicePacer(_ context.Context) (net.Conn, *xio.SplicePaceHook, *xio.SplicePaceHook, bool) {
	return c.Conn, c.hook, nil, true
}

func TestSpliceLinuxPoolStreamingPacer(t *testing.T) {
	batch := make([]*splicePipe, splicePipePoolCap+8)
	for i := range batch {
		p, err := acquireSplicePipe(i & (splicePipeShards - 1))
		if err != nil {
			t.Fatal(err)
		}
		batch[i] = p
	}
	for i, p := range batch {
		releaseSplicePipe(i&(splicePipeShards-1), p, true)
	}
	if spliceActivePipes.Load() != 0 {
		t.Fatalf("spliceActivePipes = %d", spliceActivePipes.Load())
	}

	c1, s1 := dialTCPPair(t)
	u1, u2 := dialTCPPair(t)
	var inB, outB atomic.Int64
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pipeErr := make(chan error, 1)
	go func() { pipeErr <- Pipe(ctx, &countingSpliceConn{Conn: s1, inBytes: &inB, outBytes: &outB}, u1) }()
	payload := bytes.Repeat([]byte("justforward-splice-check-01234567"), 16*1024)
	wantSum, gotSumCh := sha256.Sum256(payload), make(chan [32]byte, 1)
	go func() {
		h := sha256.New()
		_, _ = io.Copy(h, u2)
		var sum [32]byte
		copy(sum[:], h.Sum(nil))
		gotSumCh <- sum
		_, _ = u2.Write([]byte("done"))
		_ = u2.CloseWrite()
	}()
	_, _ = c1.Write(payload)
	_ = c1.CloseWrite()
	if ack, err := io.ReadAll(c1); err != nil || string(ack) != "done" || <-pipeErr != nil || <-gotSumCh != wantSum || inB.Load() != int64(len(payload)) || outB.Load() != 4 {
		t.Fatalf("splice transfer failed: in=%d out=%d", inB.Load(), outB.Load())
	}

	pc1, ps1 := dialTCPPair(t)
	pu1, pu2 := dialTCPPair(t)
	pCtx, pCancel := context.WithCancel(context.Background())
	var sawZero atomic.Bool
	paced := &pacedSpliceConn{Conn: ps1, hook: &xio.SplicePaceHook{
		Active: func() bool { return true },
		Prepare: func(int64) func() {
			return func() {
				sawZero.Store(spliceActivePipes.Load() == 0)
				pCancel()
				<-pCtx.Done()
			}
		},
	}}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _ = Pipe(pCtx, paced, pu1) }()
	_, _ = pc1.Write(bytes.Repeat([]byte("P"), 8192))
	_ = pc1.CloseWrite()
	_, _ = io.Copy(io.Discard, pu2)
	wg.Wait()
	if !sawZero.Load() || spliceActivePipes.Load() != 0 {
		t.Fatalf("pacer pipe release failed: sawZero=%v active=%d", sawZero.Load(), spliceActivePipes.Load())
	}
}
