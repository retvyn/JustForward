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
	if e != nil {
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
	var ne net.Error
	return err != nil && ((errors.As(err, &ne) && ne.Timeout()) || errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) || errors.Is(err, syscall.ECONNABORTED))
}

var jfTunnelProbes = &jfTunnelProbeRegistry{endpoints: map[int]*jfTunnelProbeEndpoint{}}

func ensureJustForwardTunnelProbeListener(port int) error {
	if !validActionPort(port) {
		return fmt.Errorf("invalid justforward tunnel probe port %d", port)
	}
	jfTunnelProbes.mu.Lock()
	if jfTunnelProbes.endpoints[port] != nil {
		jfTunnelProbes.mu.Unlock()
		return nil
	}
	jfTunnelProbes.mu.Unlock()
	addr := ":" + strconv.Itoa(port)
	tcpLn, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("bind justforward tunnel probe tcp %s: %w", addr, err)
	}
	udpPc, _ := net.ListenPacket("udp", addr)
	ep := &jfTunnelProbeEndpoint{port: port, tcpLn: tcpLn, udpPc: udpPc, done: make(chan struct{})}
	jfTunnelProbes.mu.Lock()
	if jfTunnelProbes.endpoints[port] != nil {
		jfTunnelProbes.mu.Unlock()
		ep.close()
		return nil
	}
	jfTunnelProbes.endpoints[port] = ep
	jfTunnelProbes.mu.Unlock()
	go func() {
		for backoff := 50 * time.Millisecond; ; {
			conn, aerr := tcpLn.Accept()
			if aerr != nil {
				if isChannelClosed(ep.done) {
					return
				}
				if isTransientProbeAcceptErr(aerr) {
					if waitSignalOrTimeoutBool(ep.done, backoff) {
						return
					}
					backoff = min(backoff*2, 500*time.Millisecond)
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
			for backoff := 50 * time.Millisecond; ; {
				n, raddr, rerr := udpPc.ReadFrom(buf)
				if rerr != nil {
					if isChannelClosed(ep.done) || !isTransientProbeAcceptErr(rerr) {
						return
					}
					if waitSignalOrTimeoutBool(ep.done, backoff) {
						return
					}
					backoff = min(backoff*2, 500*time.Millisecond)
					continue
				}
				backoff = 50 * time.Millisecond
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
	ep.close()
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

func stopAllJustForwardTunnelProbes() { reconcileJustForwardTunnelProbes(nil) }

func activeJustForwardTunnelProbeFirewallPorts() []hostFirewallPortSpec {
	jfTunnelProbes.mu.Lock()
	defer jfTunnelProbes.mu.Unlock()
	out := make([]hostFirewallPortSpec, 0, len(jfTunnelProbes.endpoints)*2)
	for port, ep := range jfTunnelProbes.endpoints {
		if ep != nil && validActionPort(port) {
			out = append(out, hostFirewallPortSpec{Proto: "tcp", Port: port})
			if ep.udpPc != nil {
				out = append(out, hostFirewallPortSpec{Proto: "udp", Port: port})
			}
		}
	}
	return out
}
