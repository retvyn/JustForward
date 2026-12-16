package udp

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type capturePacketConn struct {
	local      net.Addr
	lastAddr   net.Addr
	readCh     chan readItem
	closed     chan struct{}
}

type readItem struct {
	data []byte
	addr net.Addr
}

func (c *capturePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case item := <-c.readCh:
		n := copy(p, item.data)
		return n, item.addr, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *capturePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.lastAddr = addr
	return len(p), nil
}

func (c *capturePacketConn) Close() error {
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return nil
}

func (c *capturePacketConn) LocalAddr() net.Addr                { return c.local }
func (c *capturePacketConn) SetDeadline(time.Time) error        { return nil }
func (c *capturePacketConn) SetReadDeadline(time.Time) error    { return nil }
func (c *capturePacketConn) SetWriteDeadline(time.Time) error   { return nil }

func TestListenerGetConnZeroAllocsAndDistinctIfIndex(t *testing.T) {
	local1 := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}
	local2 := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 5353}
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 41000}

	pc := &capturePacketConn{
		local:  local1,
		readCh: make(chan readItem),
		closed: make(chan struct{}),
	}
	ln := NewListener(pc, &ListenConfig{
		Addr:           local1,
		Backlog:        16,
		ReadQueueSize:  8,
		ReadBufferSize: 1024,
		TTL:            time.Minute,
		Keepalive:      true,
		Logger:         &nopLogger{},
	}).(*listener)
	defer ln.Close()

	// Seed plain UDPAddr and packetAddr sessions across distinct local IPs and ifIndex.
	p1 := &packetAddr{Addr: peer, local: local1, control: []byte{1, 2, 3}, ifIndex: 2}
	p2 := &packetAddr{Addr: peer, local: local1, control: []byte{4, 5, 6}, ifIndex: 3}
	p3 := &packetAddr{Addr: peer, local: local2, control: []byte{7, 8, 9}, ifIndex: 2}

	cPlain := ln.getConn(peer)
	c1 := ln.getConn(p1)
	c2 := ln.getConn(p2)
	c3 := ln.getConn(p3)
	if cPlain == nil || c1 == nil || c2 == nil || c3 == nil {
		t.Fatal("expected non-nil UDP sessions")
	}
	if cPlain == c1 || c1 == c2 || c1 == c3 || c2 == c3 {
		t.Fatal("expected distinct sessions for distinct local/ifIndex tuples")
	}

	// Steady-state lookups must allocate 0 bytes on both plain UDPAddr and *packetAddr.
	allocsPlain := testing.AllocsPerRun(200, func() {
		if got := ln.getConn(peer); got != cPlain {
			t.Fatal("unexpected conn mismatch")
		}
	})
	if allocsPlain != 0 {
		t.Fatalf("expected 0 allocs/op on plain UDPAddr getConn, got %.2f", allocsPlain)
	}

	allocsPkt := testing.AllocsPerRun(200, func() {
		if got := ln.getConn(p1); got != c1 {
			t.Fatal("unexpected packetAddr conn mismatch")
		}
	})
	if allocsPkt != 0 {
		t.Fatalf("expected 0 allocs/op on *packetAddr getConn, got %.2f", allocsPkt)
	}
}

func TestConnWriteToReusesPacketAddrZeroAllocs(t *testing.T) {
	local := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 20), Port: 42000}
	other := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 21), Port: 42001}
	pkt := &packetAddr{Addr: peer, local: local, control: []byte{9, 8, 7}, ifIndex: 4}

	pc := &capturePacketConn{local: local, closed: make(chan struct{})}
	c := newConn(pc, local, peer, 4, true)
	c.packet = pkt
	defer c.Close()

	payload := []byte("pong")
	if _, err := c.WriteTo(payload, peer); err != nil {
		t.Fatalf("WriteTo failed: %v", err)
	}
	if pc.lastAddr != pkt {
		t.Fatal("expected WriteTo(peer) to reuse c.packet pointer directly")
	}

	allocs := testing.AllocsPerRun(200, func() {
		if _, err := c.WriteTo(payload, peer); err != nil {
			t.Fatalf("WriteTo failed: %v", err)
		}
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs/op on WriteTo(c.remoteAddr), got %.2f", allocs)
	}

	// Writing to a different destination must still preserve control metadata without mutating c.packet.
	if _, err := c.WriteTo(payload, other); err != nil {
		t.Fatalf("WriteTo(other) failed: %v", err)
	}
	wrapped, ok := pc.lastAddr.(*packetAddr)
	if !ok || wrapped == pkt || wrapped.Addr != other || wrapped.ifIndex != pkt.ifIndex {
		t.Fatalf("expected wrapped *packetAddr for other destination, got %#v", pc.lastAddr)
	}
}

func TestListenLoopWriteQueueFullReturnsBuffersCleanly(t *testing.T) {
	local := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5354}
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 30), Port: 43000}
	pc := &capturePacketConn{
		local:  local,
		readCh: make(chan readItem, 16),
		closed: make(chan struct{}),
	}
	ln := NewListener(pc, &ListenConfig{
		Addr:           local,
		Backlog:        4,
		ReadQueueSize:  2,
		ReadBufferSize: 512,
		TTL:            time.Minute,
		Keepalive:      true,
		Logger:         &nopLogger{},
	})
	defer ln.Close()

	// Pump 8 packets into a ReadQueueSize=2 connection so 6 hit WriteQueue error and return buffers.
	for i := 0; i < 8; i++ {
		pc.readCh <- readItem{data: []byte{byte('a' + i)}, addr: peer}
	}

	c, err := ln.Accept()
	if err != nil {
		t.Fatalf("Accept failed: %v", err)
	}
	defer c.Close()

	buf := make([]byte, 16)
	n, err := c.Read(buf)
	if err != nil || n != 1 || buf[0] != 'a' {
		t.Fatalf("unexpected first queued packet: n=%d buf=%q err=%v", n, buf[:n], err)
	}
}

type tempUDPReadErr struct{}

func (tempUDPReadErr) Error() string   { return "temporary udp read error" }
func (tempUDPReadErr) Temporary() bool { return true }
func (tempUDPReadErr) Timeout() bool   { return false }

type transientPacketConn struct {
	local       net.Addr
	calls       atomic.Int32
	failCount   int32
	deliveredCh chan struct{}
	closed      chan struct{}
	closeOnce   sync.Once
}

func (c *transientPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-c.closed:
		return 0, nil, net.ErrClosed
	default:
	}
	n := c.calls.Add(1)
	if n <= c.failCount {
		return 0, nil, tempUDPReadErr{}
	}
	if n == c.failCount+1 {
		copy(p, []byte("recovered"))
		if c.deliveredCh != nil {
			select {
			case <-c.deliveredCh:
			default:
				close(c.deliveredCh)
			}
		}
		return len("recovered"), &net.UDPAddr{IP: net.IPv4(198, 51, 100, 44), Port: 44000}, nil
	}
	<-c.closed
	return 0, nil, net.ErrClosed
}

func (c *transientPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
func (c *transientPacketConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}
func (c *transientPacketConn) LocalAddr() net.Addr              { return c.local }
func (c *transientPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *transientPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *transientPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestListenLoopSurvivesTransientReadErrorsAndConcurrentCloseIsSafe(t *testing.T) {
	local := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5355}
	pc := &transientPacketConn{
		local:       local,
		failCount:   3,
		deliveredCh: make(chan struct{}),
		closed:      make(chan struct{}),
	}
	ln := NewListener(pc, &ListenConfig{
		Addr:           local,
		Backlog:        4,
		ReadQueueSize:  4,
		ReadBufferSize: 512,
		TTL:            time.Minute,
		Keepalive:      true,
		Logger:         &nopLogger{},
	})

	accepted := make(chan net.Conn, 1)
	errCh := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		accepted <- c
	}()

	select {
	case err := <-errCh:
		t.Fatalf("UDP listener died on transient ReadFrom error: %v", err)
	case c := <-accepted:
		buf := make([]byte, 32)
		n, err := c.Read(buf)
		if err != nil || string(buf[:n]) != "recovered" {
			t.Fatalf("expected recovered packet, got n=%d data=%q err=%v", n, buf[:n], err)
		}
		c.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for UDP listener to recover after transient ReadFrom errors")
	}

	// Concurrent Close() on both listener and connPool must never panic with double-close.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = ln.Close()
		}()
	}
	wg.Wait()

	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after Close = %v, want net.ErrClosed", err)
	}
}

func TestListenLoopCloseCancelsTransientBackoffPromptly(t *testing.T) {
	local := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5356}
	pc := &transientPacketConn{
		local:     local,
		failCount: 1000, // stay in transient error backoff up to 500ms
		closed:    make(chan struct{}),
	}
	ln := NewListener(pc, &ListenConfig{
		Addr:           local,
		Backlog:        4,
		ReadQueueSize:  4,
		ReadBufferSize: 512,
		TTL:            time.Minute,
		Keepalive:      true,
		Logger:         &nopLogger{},
	}).(*listener)

	// Wait until backoff ramps up (>= 4 failures -> 40ms..500ms timer).
	deadline := time.Now().Add(time.Second)
	for pc.calls.Load() < 5 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	start := time.Now()
	if err := ln.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after Close = %v, want net.ErrClosed", err)
	}
	if elapsed := time.Since(start); elapsed > 150*time.Millisecond {
		t.Fatalf("Close took %v while listener was in transient backoff", elapsed)
	}
}

func BenchmarkListenerGetConnPacketAddr(b *testing.B) {
	local := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 41000}
	pkt := &packetAddr{Addr: peer, local: local, control: []byte{1, 2, 3}, ifIndex: 2}

	pc := &capturePacketConn{local: local, readCh: make(chan readItem), closed: make(chan struct{})}
	ln := NewListener(pc, &ListenConfig{
		Addr:           local,
		Backlog:        16,
		ReadQueueSize:  8,
		ReadBufferSize: 1024,
		TTL:            time.Minute,
		Keepalive:      true,
		Logger:         &nopLogger{},
	}).(*listener)
	defer ln.Close()

	if c := ln.getConn(pkt); c == nil {
		b.Fatal("seed getConn failed")
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if c := ln.getConn(pkt); c == nil {
			b.Fatal("nil conn")
		}
	}
}

func BenchmarkConnWriteToPacketAddr(b *testing.B) {
	local := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 20), Port: 42000}
	pkt := &packetAddr{Addr: peer, local: local, control: []byte{9, 8, 7}, ifIndex: 4}

	pc := &capturePacketConn{local: local, closed: make(chan struct{})}
	c := newConn(pc, local, peer, 4, true)
	c.packet = pkt
	defer c.Close()

	payload := make([]byte, 1200)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.WriteTo(payload, peer); err != nil {
			b.Fatal(err)
		}
	}
}
