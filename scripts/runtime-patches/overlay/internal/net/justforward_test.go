package net

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	ictx "github.com/go-gost/x/internal/ctx"
	xio "github.com/go-gost/x/internal/io"
)

type countingSpliceConn struct {
	net.Conn
	inBytes, outBytes *atomic.Int64
}

func (c *countingSpliceConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.inBytes != nil {
		c.inBytes.Add(int64(n))
	}
	return n, err
}
func (c *countingSpliceConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && c.outBytes != nil {
		c.outBytes.Add(int64(n))
	}
	return n, err
}
func (c *countingSpliceConn) CloseRead() error {
	if cr, ok := c.Conn.(xio.CloseRead); ok {
		return cr.CloseRead()
	}
	return xio.ErrUnsupported
}
func (c *countingSpliceConn) CloseWrite() error {
	if cw, ok := c.Conn.(xio.CloseWrite); ok {
		return cw.CloseWrite()
	}
	return xio.ErrUnsupported
}
func (c *countingSpliceConn) UnwrapSpliceConn(_ context.Context) (net.Conn, func(int64), func(int64), bool) {
	var onR, onW func(int64)
	if c.inBytes != nil {
		onR = func(n int64) { c.inBytes.Add(n) }
	}
	if c.outBytes != nil {
		onW = func(n int64) { c.outBytes.Add(n) }
	}
	return c.Conn, onR, onW, true
}

func dialTCPPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		if c, e := ln.Accept(); e == nil {
			ch <- c
		}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	s := <-ch
	t.Cleanup(func() { _ = s.Close() })
	return c.(*net.TCPConn), s.(*net.TCPConn)
}

type deadlineCountingConn struct {
	chunks, readCalls int
	deadlineCalls     atomic.Int64
	written           bytes.Buffer
}

func (c *deadlineCountingConn) Read(p []byte) (int, error) {
	if c.readCalls >= c.chunks {
		return 0, io.EOF
	}
	c.readCalls++
	p[0] = 'x'
	return 1, nil
}
func (c *deadlineCountingConn) Write(p []byte) (int, error)       { return c.written.Write(p) }
func (c *deadlineCountingConn) Close() error                      { return nil }
func (c *deadlineCountingConn) CloseRead() error                  { return nil }
func (c *deadlineCountingConn) CloseWrite() error                 { return nil }
func (c *deadlineCountingConn) SetReadDeadline(_ time.Time) error { c.deadlineCalls.Add(1); return nil }

func TestMPTCPDefaultSpliceAccountingAndPipeHelpers(t *testing.T) {
	var lc ListenConfig
	eff := lc.effectiveListenConfig()
	lc.MPTCP = true
	effOn := lc.effectiveListenConfig()
	if eff.MultipathTCP() || !effOn.MultipathTCP() || ictx.MPTCPFromContext(context.Background()) || ictx.MPTCPFromContext(nil) || !ictx.MPTCPFromContext(ictx.ContextWithMPTCP(context.Background(), true)) {
		t.Fatal("MPTCP opt-in default check failed")
	}

	c1, s1 := dialTCPPair(t)
	u1, u2 := dialTCPPair(t)
	var outerIn, innerIn, outerOut, innerOut atomic.Int64
	wrapped := &countingSpliceConn{Conn: &countingSpliceConn{Conn: s1, inBytes: &innerIn, outBytes: &innerOut}, inBytes: &outerIn, outBytes: &outerOut}
	if tc, rCbs, _, ok := unwrapSpliceTCP(context.Background(), wrapped, true); !ok || tc == nil || len(rCbs) != 2 {
		t.Fatalf("unwrapSpliceTCP ok=%v cbs=%d", ok, len(rCbs))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Pipe(ctx, wrapped, u1) }()
	req, resp := bytes.Repeat([]byte("A"), 4096), bytes.Repeat([]byte("B"), 2048)
	go func() {
		buf := make([]byte, len(req))
		if _, err := io.ReadFull(u2, buf); err == nil {
			_, _ = u2.Write(resp)
		}
		_ = u2.CloseWrite()
	}()
	_, _ = c1.Write(req)
	_ = c1.CloseWrite()
	if got, err := io.ReadAll(c1); err != nil || !bytes.Equal(got, resp) || <-done != nil ||
		outerIn.Load() != int64(len(req)) || innerIn.Load() != int64(len(req)) || outerOut.Load() != int64(len(resp)) || innerOut.Load() != int64(len(resp)) {
		t.Fatal("Pipe accounting or transfer failed")
	}

	src, dst := &deadlineCountingConn{chunks: 200}, &deadlineCountingConn{}
	if err := Pipe(context.Background(), src, dst, WithReadTimeout(10*time.Second)); err != nil || dst.written.Len() != 200 || src.deadlineCalls.Load() < 1 || src.deadlineCalls.Load() > 4 {
		t.Fatalf("deadline coalescing failed: written=%d calls=%d", dst.written.Len(), src.deadlineCalls.Load())
	}

	p1, p2 := net.Pipe()
	q := make(chan net.Conn, 1)
	q <- p1
	DrainConnQueue(q)
	if _, err := p2.Read(make([]byte, 1)); err == nil {
		t.Fatal("DrainConnQueue did not close queued conn")
	}
	_ = p2.Close()
	closed := make(chan struct{})
	close(closed)
	var td time.Duration
	if WaitAcceptBackoff(&td, time.Second, closed, nil, errors.New("tmp")) {
		t.Fatal("WaitAcceptBackoff must return false when closed")
	}
}
