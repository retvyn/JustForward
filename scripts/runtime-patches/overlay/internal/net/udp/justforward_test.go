package udp

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type capturePacketConn struct {
	local, lastAddr net.Addr
	readCh          chan struct {
		data []byte
		addr net.Addr
		err  error
	}
	closed   chan struct{}
	errReads atomic.Int32
}

type tempNetErr struct{}

func (tempNetErr) Error() string   { return "temp" }
func (tempNetErr) Timeout() bool   { return false }
func (tempNetErr) Temporary() bool { return true }

func (c *capturePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case it := <-c.readCh:
		if it.err != nil {
			c.errReads.Add(1)
			return 0, nil, it.err
		}
		return copy(p, it.data), it.addr, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}
func (c *capturePacketConn) WriteTo(p []byte, a net.Addr) (int, error) { c.lastAddr = a; return len(p), nil }
func (c *capturePacketConn) Close() error {
	select { case <-c.closed: default: close(c.closed) }
	return nil
}
func (c *capturePacketConn) LocalAddr() net.Addr              { return c.local }
func (c *capturePacketConn) SetDeadline(time.Time) error      { return nil }
func (c *capturePacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *capturePacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestUDPListenerFastPathAndResilience(t *testing.T) {
	local1 := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}
	local2 := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 5353}
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 41000}
	type item = struct {
		data []byte
		addr net.Addr
		err  error
	}
	pc := &capturePacketConn{local: local1, readCh: make(chan item, 8), closed: make(chan struct{})}
	ln := NewListener(pc, &ListenConfig{Addr: local1, Backlog: 16, ReadQueueSize: 4, ReadBufferSize: 1024, TTL: time.Minute, Keepalive: true, Logger: &nopLogger{}}).(*listener)
	p1 := &packetAddr{Addr: peer, local: local1, control: []byte{1}, ifIndex: 2}
	p2 := &packetAddr{Addr: peer, local: local1, control: []byte{2}, ifIndex: 3}
	p3 := &packetAddr{Addr: peer, local: local2, control: []byte{3}, ifIndex: 2}
	cPlain, c1, c2, c3 := ln.getConn(peer), ln.getConn(p1), ln.getConn(p2), ln.getConn(p3)
	if cPlain == c1 || c1 == c2 || c1 == c3 || c2 == c3 {
		t.Fatal("expected distinct UDP sessions per (local, ifIndex)")
	}
	if allocs := testing.AllocsPerRun(100, func() { _ = ln.getConn(peer); _ = ln.getConn(p1) }); allocs != 0 {
		t.Fatalf("getConn allocs = %.2f", allocs)
	}
	c := newConn(pc, local1, peer, 4, true)
	c.packet = p1
	payload := []byte("ping")
	if allocs := testing.AllocsPerRun(100, func() { _, _ = c.WriteTo(payload, peer) }); allocs != 0 || pc.lastAddr != p1 {
		t.Fatalf("WriteTo allocs=%.2f", allocs)
	}
	_ = c.Close()

	pc.readCh <- item{err: tempNetErr{}}
	pc.readCh <- item{data: []byte("hello"), addr: peer}
	buf := make([]byte, 32)
	_ = cPlain.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := cPlain.Read(buf); err != nil || string(buf[:n]) != "hello" || pc.errReads.Load() < 1 {
		t.Fatalf("transient read recovery failed: n=%d err=%v", n, err)
	}
	for range 4 {
		_, _ = ln.Accept()
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); _ = ln.Close() }()
	}
	wg.Wait()
	if _, err := ln.Accept(); err == nil {
		t.Fatal("expected error after Close")
	}
}
