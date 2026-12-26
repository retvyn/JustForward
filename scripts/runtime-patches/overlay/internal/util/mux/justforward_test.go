package mux

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-gost/core/dialer"
	xio "github.com/go-gost/x/internal/io"
	xlogger "github.com/go-gost/x/logger"
)

type closedDummySession struct{ Session }

func (closedDummySession) IsClosed() bool  { return true }
func (closedDummySession) NumStreams() int { return 0 }
func (closedDummySession) Close() error    { return nil }

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

type closeCountingConn struct {
	net.Conn
	closes   atomic.Int32
	closedCh chan struct{}
}

func (c *closeCountingConn) Close() error {
	if c.closes.Add(1) == 1 && c.closedCh != nil {
		close(c.closedCh)
	}
	if c.Conn != nil {
		return c.Conn.Close()
	}
	return nil
}

type funcNetDialer func(context.Context, string, string) (net.Conn, error)

func (f funcNetDialer) Dial(ctx context.Context, n, a string) (net.Conn, error) { return f(ctx, n, a) }

func TestMuxStallHalfCloseAndPoolLifecycle(t *testing.T) {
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
	cConn, _ := net.Dial("tcp", ln.Addr().String())
	defer cConn.Close()
	sConn := <-ch
	defer sConn.Close()
	cli, err := ClientSession(cConn, &Config{Version: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srv, err := ServerSession(sConn, &Config{Version: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	srvCh := make(chan net.Conn, 1)
	go func() {
		if st, e := srv.Accept(); e == nil {
			srvCh <- st
		}
	}()
	st, err := cli.GetConnContext(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	peer := <-srvCh
	defer peer.Close()
	_, _ = st.Write([]byte("hello"))
	_ = st.(xio.CloseWrite).CloseWrite()
	req, _ := io.ReadAll(peer)
	_, _ = peer.Write([]byte("world"))
	_ = peer.Close()
	resp, _ := io.ReadAll(st)
	_ = st.(xio.CloseRead).CloseRead()
	if string(req) != "hello" || string(resp) != "world" || cli.IsClosed() || !IsGracefulDrainError(ErrOpenTimeout) {
		t.Fatalf("half-close/drain failed: req=%q resp=%q closed=%v", req, resp, cli.IsClosed())
	}

	stallClosed := make(chan struct{}, 1)
	ss := newSessionStall(20*time.Millisecond, func() error { stallClosed <- struct{}{}; return nil })
	ss.observe(timeoutErr{})
	ss.observe(nil)
	ss.observe(timeoutErr{})
	time.Sleep(30 * time.Millisecond)
	ss.observe(timeoutErr{})
	select {
	case <-stallClosed:
	case <-time.After(time.Second):
		t.Fatal("stall did not trip")
	}
	for i := range 6 {
		ctx, cancel := context.WithCancel(context.Background())
		late := &closeCountingConn{closedCh: make(chan struct{})}
		started, gate, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			if c, err := openAwaited(ctx, time.Second, func() (net.Conn, error) { close(started); <-gate; return late, nil }); err == nil && c != nil {
				_ = c.Close()
			}
		}()
		<-started
		cancel()
		if i%2 == 0 {
			<-done
			close(gate)
		} else {
			close(gate)
			<-done
		}
		select {
		case <-late.closedCh:
		case <-time.After(5 * time.Second):
			t.Fatalf("late conn not closed on iteration %d", i)
		}
		if late.closes.Load() != 1 {
			t.Fatalf("late close=%d", late.closes.Load())
		}
	}

	var nilPool *DialerPool
	if _, err := nilPool.Dial(context.Background(), "a:1", DialConfig{Protocol: "mtcp"}); !errors.Is(err, net.ErrClosed) {
		t.Fatal("nil Dial must return net.ErrClosed")
	}
	pool := NewDialerPool(xlogger.Nop())
	ln2, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln2.Close()
	closedCh, cqueue := make(chan struct{}), make(chan net.Conn, 16)
	defer close(closedCh)
	go func() {
		for {
			c, e := ln2.Accept()
			if e != nil {
				return
			}
			go func(conn net.Conn) { defer conn.Close(); ServeServerConn(conn, &Config{Version: 2}, cqueue, closedCh, nil) }(c)
		}
	}()
	go func() {
		for s := range cqueue {
			go func(c net.Conn) { defer c.Close(); _, _ = io.Copy(c, c) }(s)
		}
	}()
	addr := ln2.Addr().String()
	nd := funcNetDialer(func(ctx context.Context, n, a string) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, n, a) })
	var inits atomic.Int32
	initFn := func(_ context.Context, c net.Conn, _ *dialer.HandshakeOptions) (net.Conn, Session, error) {
		inits.Add(1)
		s, err := ClientSession(c, &Config{Version: 2})
		return c, s, err
	}
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			raw, err := pool.Dial(context.Background(), addr, DialConfig{Protocol: "mtcp"}, dialer.NetDialerDialOption(nd))
			if err != nil {
				t.Error(err)
				return
			}
			s, err := pool.Handshake(context.Background(), raw, "mtcp", 2*time.Second, initFn, dialer.AddrHandshakeOption(addr))
			if err != nil {
				t.Error(err)
				return
			}
			defer s.Close()
			_, _ = s.Write([]byte("ok"))
			buf := make([]byte, 2)
			if _, err := io.ReadFull(s, buf); err != nil || string(buf) != "ok" {
				t.Errorf("echo=%q err=%v", buf, err)
			}
		}()
	}
	wg.Wait()
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	pool.mu.Lock()
	for i := range 6 {
		pool.sessions[fmt.Sprintf("dead-%d:80", i)] = &pooledSession{session: closedDummySession{}}
	}
	pool.sessions["inflight:80"] = &pooledSession{conn: p1}
	evicted := pool.pruneSessionsLocked("new:80")
	_, kept := pool.sessions["inflight:80"]
	pool.mu.Unlock()
	closePooledSessions(evicted)
	_ = pool.Close()
	_ = pool.Close()
	_, postErr := pool.Dial(context.Background(), addr, DialConfig{Protocol: "mtcp"}, dialer.NetDialerDialOption(nd))
	if inits.Load() != 1 || len(evicted) != 6 || !kept || !errors.Is(postErr, net.ErrClosed) {
		t.Fatalf("pool invariants failed: inits=%d evicted=%d kept=%v err=%v", inits.Load(), len(evicted), kept, postErr)
	}
}
