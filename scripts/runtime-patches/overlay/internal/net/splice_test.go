package net

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	xio "github.com/go-gost/x/internal/io"
)

type countingSpliceConn struct {
	net.Conn
	inBytes  *atomic.Int64
	outBytes *atomic.Int64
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
	var onRead, onWrite func(int64)
	if c.inBytes != nil {
		onRead = func(n int64) { c.inBytes.Add(n) }
	}
	if c.outBytes != nil {
		onWrite = func(n int64) { c.outBytes.Add(n) }
	}
	return c.Conn, onRead, onWrite, true
}

func TestUnwrapSpliceTCPAndPipeAccounting(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	clientCh := make(chan net.Conn, 1)
	go func() {
		c, e := ln.Accept()
		if e == nil {
			clientCh <- c
		}
	}()
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	s1 := <-clientCh
	defer s1.Close()

	var outerIn, innerIn, outerOut, innerOut atomic.Int64
	wrapped := &countingSpliceConn{
		Conn: &countingSpliceConn{
			Conn:     s1,
			inBytes:  &innerIn,
			outBytes: &innerOut,
		},
		inBytes:  &outerIn,
		outBytes: &outerOut,
	}

	ctx := context.Background()
	tc, rCbs, rPacers, ok := unwrapSpliceTCP(ctx, wrapped, true)
	if !ok || tc == nil || len(rCbs) != 2 || len(rPacers) != 0 {
		t.Fatalf("expected nested counting wrappers to unwrap to *net.TCPConn with 2 read callbacks, got ok=%v tc=%v cbs=%d pacers=%d", ok, tc, len(rCbs), len(rPacers))
	}
	_, wCbs, wPacers, ok := unwrapSpliceTCP(ctx, wrapped, false)
	if !ok || len(wCbs) != 2 || len(wPacers) != 0 {
		t.Fatalf("expected 2 write callbacks, got ok=%v cbs=%d pacers=%d", ok, len(wCbs), len(wPacers))
	}

	// Verify Pipe transfers payload bidirectionally and keeps both outer/inner stats accurate.
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()

	upCh := make(chan net.Conn, 1)
	go func() {
		c, e := ln2.Accept()
		if e == nil {
			upCh <- c
		}
	}()
	u1, err := net.Dial("tcp", ln2.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer u1.Close()
	u2 := <-upCh
	defer u2.Close()

	pipeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pipeDone := make(chan error, 1)
	go func() {
		pipeDone <- Pipe(pipeCtx, wrapped, u1)
	}()

	req := bytes.Repeat([]byte("A"), 4096)
	resp := bytes.Repeat([]byte("B"), 2048)
	go func() {
		got := make([]byte, len(req))
		if _, err := io.ReadFull(u2, got); err == nil {
			_, _ = u2.Write(resp)
		}
		_ = u2.(*net.TCPConn).CloseWrite()
	}()

	if _, err := c1.Write(req); err != nil {
		t.Fatal(err)
	}
	_ = c1.(*net.TCPConn).CloseWrite()
	gotResp, err := io.ReadAll(c1)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotResp, resp) {
		t.Fatalf("response mismatch: got %d bytes", len(gotResp))
	}
	if err := <-pipeDone; err != nil {
		t.Fatalf("Pipe error: %v", err)
	}
	if outerIn.Load() != int64(len(req)) || innerIn.Load() != int64(len(req)) {
		t.Fatalf("input accounting mismatch: outer=%d inner=%d want=%d", outerIn.Load(), innerIn.Load(), len(req))
	}
	if outerOut.Load() != int64(len(resp)) || innerOut.Load() != int64(len(resp)) {
		t.Fatalf("output accounting mismatch: outer=%d inner=%d want=%d", outerOut.Load(), innerOut.Load(), len(resp))
	}
}

type deadlineCountingConn struct {
	chunks        int
	readCalls     int
	deadlineCalls atomic.Int64
	written       bytes.Buffer
}

func (c *deadlineCountingConn) Read(p []byte) (int, error) {
	if c.readCalls >= c.chunks {
		return 0, io.EOF
	}
	c.readCalls++
	if len(p) == 0 {
		return 0, nil
	}
	p[0] = 'x'
	return 1, nil
}

func (c *deadlineCountingConn) Write(p []byte) (int, error) {
	return c.written.Write(p)
}

func (c *deadlineCountingConn) Close() error      { return nil }
func (c *deadlineCountingConn) CloseRead() error  { return nil }
func (c *deadlineCountingConn) CloseWrite() error { return nil }
func (c *deadlineCountingConn) SetReadDeadline(_ time.Time) error {
	c.deadlineCalls.Add(1)
	return nil
}

func TestPipeSetReadDeadlineThrottled(t *testing.T) {
	src := &deadlineCountingConn{chunks: 200}
	dst := &deadlineCountingConn{chunks: 0}

	if err := Pipe(context.Background(), src, dst, WithReadTimeout(10*time.Second)); err != nil {
		t.Fatalf("Pipe failed: %v", err)
	}
	if dst.written.Len() != 200 {
		t.Fatalf("written = %d, want 200", dst.written.Len())
	}
	if got := src.deadlineCalls.Load(); got > 4 {
		t.Fatalf("SetReadDeadline was not throttled: called %d times for 200 fast chunks", got)
	}
	if got := src.deadlineCalls.Load(); got < 1 {
		t.Fatalf("SetReadDeadline was never called")
	}
}

func TestListenConfigMPTCPDefaultOff(t *testing.T) {
	// Opt-in CVE-2026-98432 invariant: MPTCP MUST remain disabled by default.
	var lc ListenConfig
	defCfg := lc.effectiveListenConfig()
	if defCfg.MultipathTCP() {
		t.Fatal("default ListenConfig must keep MultipathTCP disabled")
	}
	lc.MPTCP = true
	optInCfg := lc.effectiveListenConfig()
	if !optInCfg.MultipathTCP() {
		t.Fatal("explicit MPTCP=true must enable MultipathTCP")
	}
}
