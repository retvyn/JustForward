package main

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"syscall"
	"time"
)

type jfTunnelProbeEndpoint struct {
	port      int
	tcpLn     net.Listener
	udpPc     net.PacketConn
	done      chan struct{}
	closeOnce sync.Once
}

func (e *jfTunnelProbeEndpoint) close() {
	if e == nil {
		return
	}
	e.closeOnce.Do(func() {
		close(e.done)
		if e.tcpLn != nil {
			_ = e.tcpLn.Close()
		}
		if e.udpPc != nil {
			_ = e.udpPc.Close()
		}
	})
}

type jfTunnelProbeRegistry struct {
	mu        sync.Mutex
	endpoints map[int]*jfTunnelProbeEndpoint
}

func (r *jfTunnelProbeRegistry) evict(ep *jfTunnelProbeEndpoint) {
	if ep == nil {
		return
	}
	r.mu.Lock()
	if r.endpoints[ep.port] == ep {
		delete(r.endpoints, ep.port)
	}
	r.mu.Unlock()
	ep.close()
}

func isTransientProbeAcceptErr(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) || errors.Is(err, syscall.ECONNABORTED)
}

var jfTunnelProbes = &jfTunnelProbeRegistry{
	endpoints: map[int]*jfTunnelProbeEndpoint{},
}

func ensureJustForwardTunnelProbeListener(port int) error {
	if !validActionPort(port) {
		return fmt.Errorf("invalid justforward tunnel probe port %d", port)
	}
	jfTunnelProbes.mu.Lock()
	if existing := jfTunnelProbes.endpoints[port]; existing != nil {
		jfTunnelProbes.mu.Unlock()
		return nil
	}
	jfTunnelProbes.mu.Unlock()

	addr := ":" + strconv.Itoa(port)
	tcpLn, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("bind justforward tunnel probe tcp %s: %w", addr, err)
	}
	udpPc, udpErr := net.ListenPacket("udp", addr)
	if udpErr != nil {
		udpPc = nil
	}

	ep := &jfTunnelProbeEndpoint{
		port:  port,
		tcpLn: tcpLn,
		udpPc: udpPc,
		done:  make(chan struct{}),
	}

	jfTunnelProbes.mu.Lock()
	if existing := jfTunnelProbes.endpoints[port]; existing != nil {
		jfTunnelProbes.mu.Unlock()
		ep.close()
		return nil
	}
	jfTunnelProbes.endpoints[port] = ep
	jfTunnelProbes.mu.Unlock()

	go func() {
		backoff := 50 * time.Millisecond
		for {
			conn, aerr := tcpLn.Accept()
			if aerr != nil {
				select {
				case <-ep.done:
					return
				default:
				}
				if isTransientProbeAcceptErr(aerr) {
					timer := time.NewTimer(backoff)
					select {
					case <-ep.done:
						timer.Stop()
						return
					case <-timer.C:
					}
					if backoff < 500*time.Millisecond {
						backoff *= 2
						if backoff > 500*time.Millisecond {
							backoff = 500 * time.Millisecond
						}
					}
					continue
				}
				jfTunnelProbes.evict(ep)
				return
			}
			backoff = 50 * time.Millisecond
			_ = conn.Close()
		}
	}()

	if udpPc != nil {
		go func() {
			buf := make([]byte, 2048)
			for {
				n, raddr, rerr := udpPc.ReadFrom(buf)
				if rerr != nil {
					select {
					case <-ep.done:
						return
					default:
						if isTransientProbeAcceptErr(rerr) {
							continue
						}
						return
					}
				}
				if n > 0 && raddr != nil {
					_, _ = udpPc.WriteTo(buf[:n], raddr)
				}
			}
		}()
	}

	return nil
}

func isJustForwardTunnelProbeListening(port int) bool {
	if !validActionPort(port) {
		return false
	}
	jfTunnelProbes.mu.Lock()
	defer jfTunnelProbes.mu.Unlock()
	return jfTunnelProbes.endpoints[port] != nil
}

func stopJustForwardTunnelProbeListener(port int) {
	if !validActionPort(port) {
		return
	}
	jfTunnelProbes.mu.Lock()
	ep := jfTunnelProbes.endpoints[port]
	delete(jfTunnelProbes.endpoints, port)
	jfTunnelProbes.mu.Unlock()
	if ep != nil {
		ep.close()
	}
}

func reconcileJustForwardTunnelProbes(desiredPorts map[int]bool) bool {
	var stale []*jfTunnelProbeEndpoint
	jfTunnelProbes.mu.Lock()
	for port, ep := range jfTunnelProbes.endpoints {
		if !desiredPorts[port] {
			stale = append(stale, ep)
			delete(jfTunnelProbes.endpoints, port)
		}
	}
	jfTunnelProbes.mu.Unlock()
	for _, ep := range stale {
		ep.close()
	}
	return len(stale) > 0
}

func stopAllJustForwardTunnelProbes() {
	var all []*jfTunnelProbeEndpoint
	jfTunnelProbes.mu.Lock()
	for port, ep := range jfTunnelProbes.endpoints {
		all = append(all, ep)
		delete(jfTunnelProbes.endpoints, port)
	}
	jfTunnelProbes.mu.Unlock()
	for _, ep := range all {
		ep.close()
	}
}

func activeJustForwardTunnelProbeFirewallPorts() []hostFirewallPortSpec {
	jfTunnelProbes.mu.Lock()
	defer jfTunnelProbes.mu.Unlock()
	if len(jfTunnelProbes.endpoints) == 0 {
		return nil
	}
	out := make([]hostFirewallPortSpec, 0, len(jfTunnelProbes.endpoints)*2)
	for port, ep := range jfTunnelProbes.endpoints {
		if ep == nil || !validActionPort(port) {
			continue
		}
		out = append(out, hostFirewallPortSpec{Proto: "tcp", Port: port})
		if ep.udpPc != nil {
			out = append(out, hostFirewallPortSpec{Proto: "udp", Port: port})
		}
	}
	return out
}
