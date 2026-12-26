package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// --- Shared Behavioral Test Fixtures ---

func pickFreePort(t *testing.T, network string) int {
	t.Helper()
	if network == "udp" {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		tMust(t, err)
		port := pc.LocalAddr().(*net.UDPAddr).Port
		_ = pc.Close()
		return port
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	tMust(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func startEchoTCPServer(t *testing.T, prefix string) (string, int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	tMust(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if prefix != "" {
					_, _ = io.WriteString(conn, prefix)
				}
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	var stopOnce sync.Once
	stop := func() { stopOnce.Do(func() { _ = ln.Close(); <-done }) }
	t.Cleanup(stop)
	return addr.IP.String(), addr.Port, stop
}

func startEchoUDPServer(t *testing.T) (string, int, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	tMust(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for buf := make([]byte, 4096); ; {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	addr := pc.LocalAddr().(*net.UDPAddr)
	var stopOnce sync.Once
	stop := func() { stopOnce.Do(func() { _ = pc.Close(); <-done }) }
	t.Cleanup(stop)
	return addr.IP.String(), addr.Port, stop
}

func newEncryptedMockPanel(t *testing.T, token string, requireV2 bool, handler func(path string, payload map[string]any) any) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var v2Seen atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/agent/auth-challenge" {
			var batch []string
			for range 4 {
				var raw [64]byte
				_, _ = rand.Read(raw[:])
				batch = append(batch, base64.RawURLEncoding.EncodeToString(raw[:]))
			}
			w.Header().Set(agentAuthCapabilityHeader, agentAuthChallengeCapability)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"v": 2, "challenges": batch})
			return
		}
		body, _ := io.ReadAll(r.Body)
		auth := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if requireV2 && !strings.HasPrefix(auth, "v2.") {
			w.Header().Set(agentAuthCapabilityHeader, agentAuthChallengeCapability)
			w.Header().Set(agentAuthResultHeader, agentAuthResultRejected)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":"request timestamp expired"}`))
			return
		}
		if strings.HasPrefix(auth, "v2.") {
			if p := strings.Split(auth, "."); len(p) != 5 || p[4] != signAgentChallengeAuthProof(token, r.Method, r.URL.RequestURI(), body, p[2], p[3]) {
				http.Error(w, "invalid v2 sig", 401)
				return
			}
			v2Seen.Add(1)
		}
		var env envelope
		var req struct {
			Path    string         `json:"path"`
			Payload map[string]any `json:"payload"`
		}
		if json.Unmarshal(body, &env) != nil {
			http.Error(w, "bad envelope", 400)
			return
		}
		plain, err := decryptForPanel(env, token, "", "")
		if err != nil || json.Unmarshal(plain, &req) != nil {
			http.Error(w, "bad payload", 400)
			return
		}
		respObj := any(map[string]any{"ok": true})
		if handler != nil {
			respObj = handler(req.Path, req.Payload)
		}
		enc, err := encrypt(respObj, token)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set(agentAuthCapabilityHeader, agentAuthChallengeCapability)
		w.Header().Set(agentAuthResultHeader, agentAuthResultAccepted)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(enc)
	}))
	t.Cleanup(srv.Close)
	return srv, &v2Seen
}

func makeTestLinuxELF(arch string, fill byte) []byte {
	elf := make([]byte, 256)
	copy(elf, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	binary.LittleEndian.PutUint16(elf[16:18], 2)
	mach := uint16(62)
	if arch == "arm64" {
		mach = 183
	}
	binary.LittleEndian.PutUint16(elf[18:20], mach)
	binary.LittleEndian.PutUint32(elf[20:24], 1)
	for i := 64; i < len(elf); i++ {
		elf[i] = fill
	}
	return elf
}

type trickleConn struct {
	net.Conn
	r io.Reader
}

func (c *trickleConn) Read(p []byte) (int, error) { return c.r.Read(p[:min(len(p), 1)]) }

type mockDualStackFirewall struct {
	mu                  sync.Mutex
	ipv6Enabled, failV4 bool
	chains              map[string]map[string][][]string
	runs                []string
}

func newMockDualStackFirewall(ipv6 bool) *mockDualStackFirewall {
	return &mockDualStackFirewall{ipv6Enabled: ipv6, chains: map[string]map[string][][]string{"iptables": {"PREROUTING": nil, "OUTPUT": nil}, "ip6tables": {"PREROUTING": nil, "OUTPUT": nil}}}
}
func (m *mockDualStackFirewall) Available(bin string) bool {
	return bin == "iptables" || bin == "ip6tables"
}
func (m *mockDualStackFirewall) IPv6Enabled() bool { return m.ipv6Enabled }
func (m *mockDualStackFirewall) Run(bin string, args ...string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.runs = append(m.runs, bin+" "+strings.Join(args, " "))
	if m.failV4 && bin == "iptables" {
		return "", errors.New("simulated iptables v4 failure")
	}
	cs := m.chains[bin]
	if len(args) == 1 && args[0] == "-S" {
		var sb strings.Builder
		for ch := range cs {
			if ch != "PREROUTING" && ch != "OUTPUT" {
				fmt.Fprintf(&sb, "-N %s\n", ch)
			}
		}
		for ch, rs := range cs {
			for _, r := range rs {
				fmt.Fprintf(&sb, "-A %s %s\n", ch, strings.Join(r, " "))
			}
		}
		return sb.String(), nil
	}
	switch args[0] {
	case "-N", "-F":
		cs[args[1]] = nil
	case "-C":
		if slices.ContainsFunc(cs[args[1]], func(r []string) bool { return slices.Equal(r, args[2:]) }) {
			return "", nil
		}
		return "", errors.New("missing")
	case "-I":
		cs[args[1]] = append([][]string{slices.Clone(args[3:])}, cs[args[1]]...)
	case "-A":
		cs[args[1]] = append(cs[args[1]], slices.Clone(args[2:]))
	case "-D":
		if i := slices.IndexFunc(cs[args[1]], func(r []string) bool { return slices.Equal(r, args[2:]) }); i >= 0 {
			cs[args[1]] = slices.Delete(cs[args[1]], i, i+1)
		}
	case "-X":
		delete(cs, args[1])
	}
	return "", nil
}

type stallingWriteConn struct {
	mu                              sync.Mutex
	stallOnCall, writeCalls, dlSets int
	writeDL, lastSetDL              time.Time
	written                         bytes.Buffer
	closeOnce                       sync.Once
	closedCh                        chan struct{}
}

func newStallingWriteConn(stallOnCall int) *stallingWriteConn {
	return &stallingWriteConn{stallOnCall: stallOnCall, closedCh: make(chan struct{})}
}
func (c *stallingWriteConn) Read([]byte) (int, error) { <-c.closedCh; return 0, io.EOF }
func (c *stallingWriteConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writeCalls++
	dl := c.writeDL
	if c.writeCalls != c.stallOnCall {
		c.written.Write(p)
		c.mu.Unlock()
		return len(p), nil
	}
	c.mu.Unlock()
	if dl.IsZero() {
		<-c.closedCh
		return 0, net.ErrClosed
	}
	t := time.NewTimer(time.Until(dl))
	defer t.Stop()
	select {
	case <-t.C:
		return 0, os.ErrDeadlineExceeded
	case <-c.closedCh:
		return 0, net.ErrClosed
	}
}
func (c *stallingWriteConn) Close() error { c.closeOnce.Do(func() { close(c.closedCh) }); return nil }
func (c *stallingWriteConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}
func (c *stallingWriteConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}
}
func (c *stallingWriteConn) SetDeadline(t time.Time) error   { return c.SetWriteDeadline(t) }
func (c *stallingWriteConn) SetReadDeadline(time.Time) error { return nil }
func (c *stallingWriteConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDL, c.lastSetDL, c.dlSets = t, t, c.dlSets+1
	c.mu.Unlock()
	return nil
}

// --- 1. Protocol Guard Loopback Relay, Half-Close Drain & Rate-Limit Hot Reload ---

func TestBehavioralLoopbackTCPUDPRelayAndHalfClose(t *testing.T) {
	tcpHost, tcpPort, _ := startEchoTCPServer(t, "")
	_, udpPort, _ := startEchoUDPServer(t)

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	tMust(t, err)
	rule := guardRule{RuleID: 9101, ListenPort: tcpLn.Addr().(*net.TCPAddr).Port, BindAddress: "127.0.0.1", TargetIP: tcpHost, TargetPort: tcpPort, Protocol: "tcp", LimitIn: 100 << 20, LimitOut: 100 << 20, Policy: protocolPolicy{BlockHTTP: true}}
	tcpGuard := newProtocolGuardServer(rule)
	tcpGuard.tcpLn = tcpLn
	defer tcpGuard.close()
	go acceptWithRetry(tcpGuard.tcpLn, tcpGuard.done, func(time.Duration, error) {}, func(c net.Conn) { tcpGuard.handleConn(Config{PanelURL: "http://127.0.0.1:1", Token: "tok"}, c) })
	tAssert(t, tcpGuard.hasRateLimit(protocolGuardRateIn), "hasRateLimit=true")

	dialHalfClose := func(msg []byte) []byte {
		c, err := net.DialTimeout("tcp", tcpLn.Addr().String(), 2*time.Second)
		tMust(t, err)
		_, _ = c.Write(msg)
		_ = c.(*net.TCPConn).CloseWrite()
		got, err := io.ReadAll(c)
		_ = c.Close()
		tMust(t, err)
		return got
	}
	msg := bytes.Repeat([]byte("HALFCLOSE-PAYLOAD-"), 64)
	tAssert(t, bytes.Equal(dialHalfClose(msg), msg), "half-close echo")
	for dl := time.Now().Add(time.Second); time.Now().Before(dl) && (tcpGuard.trafficIn.Load() < uint64(len(msg)) || tcpGuard.trafficOut.Load() < uint64(len(msg))); {
		time.Sleep(5 * time.Millisecond)
	}
	tAssert(t, tcpGuard.trafficIn.Load() >= uint64(len(msg)) && tcpGuard.trafficOut.Load() >= uint64(len(msg)) && tcpGuard.trafficConns.Load() >= 1, "tcp stats")

	rule.LimitIn, rule.LimitOut = 0, 0
	tcpGuard.updateRateLimits(rule)
	tAssert(t, !tcpGuard.hasRateLimit(protocolGuardRateIn) && string(dialHalfClose([]byte("AFTER-RELOAD"))) == "AFTER-RELOAD", "post-reload")

	udpConn, err := listenUDPReplyConn("udp", "127.0.0.1:0")
	tMust(t, err)
	udpGuard := newProtocolGuardServer(guardRule{RuleID: 9102, ListenPort: udpConn.LocalAddr().(*net.UDPAddr).Port, BindAddress: "127.0.0.1", TargetIP: "127.0.0.1", TargetPort: udpPort, Protocol: "udp"})
	udpGuard.udpConn = udpConn
	defer udpGuard.close()
	go udpGuard.serveUDP()

	for _, payload := range [2]string{"udp-client-alpha", "udp-client-beta"} {
		c, err := net.DialTimeout("udp", udpConn.LocalAddr().String(), 2*time.Second)
		tMust(t, err)
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Write([]byte(payload))
		buf := make([]byte, 128)
		n, err := c.Read(buf)
		_ = c.Close()
		tAssert(t, err == nil && string(buf[:n]) == payload, "udp echo")
	}
	tAssert(t, udpGuard.trafficIn.Load() > 0 && udpGuard.trafficOut.Load() > 0, "udp stats")
}

// --- 2. Protocol Guard DPI Parity (Go <-> Rust) & PROXY Protocol v1/v2 ---

func TestBehavioralProtocolGuardDPIAndProxyProtocol(t *testing.T) {
	for _, tc := range []struct {
		ver  int
		info proxyProtocolInfo
	}{
		{1, proxyProtocolInfo{"203.0.113.7", "198.51.100.2", 54321, 443}},
		{1, proxyProtocolInfo{"2001:db8::1", "2001:db8::2", 12345, 8443}},
		{2, proxyProtocolInfo{"198.51.100.9", "203.0.113.4", 40001, 80}},
		{2, proxyProtocolInfo{"2001:db8:abcd::9", "2001:db8:abcd::1", 40002, 443}},
	} {
		wire := append(append([]byte(nil), buildProxyProtocol(tc.ver, tc.info, nil, nil, nil)...), "PAYLOAD"...)
		c1, c2 := net.Pipe()
		tcConn := &trickleConn{c1, bytes.NewReader(wire[1:])}
		info, rem, matched, err := consumeProxyProtocolFromConn(tcConn, wire[:1], 2*time.Second)
		_, _ = c1.Close(), c2.Close()
		rest, _ := io.ReadAll(io.MultiReader(bytes.NewReader(rem), tcConn.r))
		tAssert(t, err == nil && matched && info.SourceIP == tc.info.SourceIP && info.SourcePort == tc.info.SourcePort && string(rest) == "PAYLOAD", "v%d trickle", tc.ver)
	}

	for _, raw := range [][]byte{
		append(append([]byte(nil), proxyProtocolV2Signature...), 0x31, 0x11, 0x00, 0x0c),
		append(append([]byte(nil), proxyProtocolV2Signature...), 0x21, 0x11, 0x10, 0x01),
	} {
		c1, c2 := net.Pipe()
		st := time.Now()
		_, _, _, err := consumeProxyProtocolFromConn(c1, raw, 3*time.Second)
		_, _ = c1.Close(), c2.Close()
		tAssert(t, err != nil && time.Since(st) <= 500*time.Millisecond, "v2 fast-fail")
	}

	received := make(chan []byte, 1)
	beLn, err := net.Listen("tcp", "127.0.0.1:0")
	tMust(t, err)
	defer beLn.Close()
	go func() {
		if c, err := beLn.Accept(); err == nil {
			defer c.Close()
			b, _ := io.ReadAll(c)
			received <- b
		}
	}()
	gLn, err := net.Listen("tcp", "127.0.0.1:0")
	tMust(t, err)
	g := newProtocolGuardServer(guardRule{RuleID: 9301, ListenPort: gLn.Addr().(*net.TCPAddr).Port, BindAddress: "127.0.0.1", TargetIP: "127.0.0.1", TargetPort: beLn.Addr().(*net.TCPAddr).Port, Protocol: "tcp", ProxyProtocolReceive: true, ProxyProtocolSend: true, ProxyProtocolVersion: 2})
	g.tcpLn = gLn
	defer g.close()
	go acceptWithRetry(g.tcpLn, g.done, func(time.Duration, error) {}, func(c net.Conn) { g.handleConn(Config{}, c) })
	cli, err := net.DialTimeout("tcp", gLn.Addr().String(), 2*time.Second)
	tMust(t, err)
	_, _ = io.WriteString(cli, "PROXY TCP4 198.51.100.77 203.0.113.88 55111 443\r\nAPP-DATA-XYZ")
	_ = cli.Close()
	select {
	case raw := <-received:
		info, rem, matched, err := consumeProxyProtocol(raw)
		tAssert(t, err == nil && matched && bytes.HasPrefix(raw, proxyProtocolV2Signature) && info.SourceIP == "198.51.100.77" && string(rem) == "APP-DATA-XYZ", "v1->v2")
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for backend proxy frame")
	}

	runInitialWrite := func(stallAt int, timeout time.Duration) (*stallingWriteConn, chan struct{}) {
		sc := newStallingWriteConn(stallAt)
		gs := newProtocolGuardServer(guardRule{RuleID: 9302 + stallAt, ListenPort: 19302 + stallAt, TargetIP: "127.0.0.1", TargetPort: 80, Protocol: "tcp", ProxyProtocolSend: true, ProxyProtocolVersion: 2})
		gs.initialWriteTimeout, gs.tcpDialContext = timeout, func(context.Context, string, string) (net.Conn, error) { return sc, nil }
		t.Cleanup(gs.close)
		cIn, cOut := net.Pipe()
		done := make(chan struct{})
		go func() { gs.handleConn(Config{}, cOut); close(done) }()
		_, _ = cIn.Write([]byte("HELLO"))
		_ = cIn.Close()
		return sc, done
	}
	_, doneStall := runInitialWrite(1, 40*time.Millisecond)
	select {
	case <-doneStall:
	case <-time.After(time.Second):
		t.Fatal("stalled backend write hung")
	}
	healthy, doneOK := runInitialWrite(99, time.Second)
	for dl := time.Now().Add(time.Second); time.Now().Before(dl); {
		healthy.mu.Lock()
		n := healthy.written.Len()
		healthy.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	_ = healthy.Close()
	<-doneOK
	healthy.mu.Lock()
	tAssert(t, healthy.lastSetDL.IsZero() && healthy.written.Len() > 0, "healthy deadline clear")
	healthy.mu.Unlock()

	pol := protocolPolicy{BlockHTTP: true, BlockTLS: true, BlockSocks: true}
	insp := newProtocolGuardInspection(pol)
	proto, blk := insp.inspectClient([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
	tAssert(t, !blk && proto == "" && insp.canPromoteClientFastpath() && insp.canPromoteServerFastpath(), "SSH fastpath")
	inspS := newProtocolGuardInspection(pol)
	_, _ = inspS.inspectClient([]byte{0x05, 0x01, 0x00})
	_, blk = inspS.inspectServer([]byte{0x99, 0x88})
	tAssert(t, !blk && inspS.canPromoteClientFastpath() && inspS.canPromoteServerFastpath(), "non-SOCKS reply")

	tlsHello, multiRecTLS := make([]byte, 80), make([]byte, 75)
	tlsHello[0], tlsHello[1], tlsHello[2], tlsHello[5], tlsHello[8], tlsHello[9], tlsHello[10] = 0x16, 0x03, 0x03, 0x01, 70, 0x03, 0x03
	binary.BigEndian.PutUint16(tlsHello[3:5], 75)
	multiRecTLS[0], multiRecTLS[1], multiRecTLS[2], multiRecTLS[5], multiRecTLS[8], multiRecTLS[9], multiRecTLS[10], multiRecTLS[69], multiRecTLS[70], multiRecTLS[71] = 0x16, 0x03, 0x03, 0x01, 120, 0x03, 0x03, 0x16, 0x03, 0x03
	binary.BigEndian.PutUint16(multiRecTLS[3:5], 64)
	for _, tc := range []struct {
		name           string
		client, server []byte
		want           string
	}{
		{"http1-spill32B", []byte("GET /very-long-path-exceeding-32-bytes HTTP/1.1\r\nHost: a\r\n\r\n"), nil, "http"},
		{"http2-pri", []byte(http2Preface), nil, "http"},
		{"tls-single", tlsHello, nil, "tls"},
		{"tls-multi-record", multiRecTLS, nil, "tls"},
		{"socks5", []byte{0x05, 0x01, 0x00}, []byte{0x05, 0x00}, "socks"},
		{"socks5-ff-reply", []byte{0x05, 0x01, 0x00}, []byte{0x05, 0xff}, "socks"},
		{"socks4a", []byte{0x04, 0x01, 0x00, 0x50, 0, 0, 0, 1, 0x00, 'a', '.', 'c', 'o', 'm', 0x00}, []byte{0x00, 0x5a, 0, 0, 0, 0, 0, 0}, "socks"},
	} {
		in, got := newProtocolGuardInspection(pol), ""
		for i := range tc.client {
			if p, ok := in.inspectClient(tc.client[i : i+1]); ok {
				got = p
				break
			}
		}
		if got == "" {
			for i := range tc.server {
				if p, ok := in.inspectServer(tc.server[i : i+1]); ok {
					got = p
					break
				}
			}
		}
		tAssert(t, got == tc.want, "fragmented DPI %s: got %q want %q", tc.name, got, tc.want)
	}

	s4a512 := make([]byte, 512)
	s4a512[0], s4a512[1], s4a512[3], s4a512[7] = 0x04, 0x01, 0x50, 0x01
	for i := 9; i < 511; i++ {
		s4a512[i] = 'a'
	}
	inExact := newProtocolGuardInspection(pol)
	_, _ = inExact.inspectClient(s4a512)
	p, blk := inExact.inspectServer([]byte{0x00, 0x5a, 0, 0, 0, 0, 0, 0})
	tAssert(t, blk && p == "socks", "512B SOCKS4a")
	inOver := newProtocolGuardInspection(pol)
	_, _ = inOver.inspectClient(append(slices.Clone(s4a512), 'X'))
	tAssert(t, inOver.canPromoteClientFastpath() && inOver.canPromoteServerFastpath(), ">512B SOCKS4a")
	for _, bad := range [2][]byte{{0x05, 0x02, 0xff}, {0x05, 0x02, 0x00, 0x00}} {
		in := newProtocolGuardInspection(pol)
		_, _ = in.inspectClient(bad)
		tAssert(t, in.canPromoteClientFastpath() && in.canPromoteServerFastpath(), "invalid SOCKS5 %x", bad)
	}
}

// --- 3. Failover Proxy Strategies, Concurrency & DNS Watch Hysteresis ---

func TestBehavioralFailoverProxyAndDNSWatch(t *testing.T) {
	origDir := persistentFailoverDir
	persistentFailoverDir = filepath.Join(t.TempDir(), "failover")
	t.Cleanup(func() { persistentFailoverDir = origDir })

	hA, pA, stopA := startEchoTCPServer(t, "A:")
	hB, pB, _ := startEchoTCPServer(t, "B:")
	hC, pC, _ := startEchoTCPServer(t, "C:")
	listenPort, ruleID := pickFreePort(t, "tcp"), 9201
	t.Cleanup(func() { stopFailoverProxy(ruleID, listenPort) })

	readTag := func() string {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", listenPort), 2*time.Second)
		tMust(t, err)
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Write([]byte("ping"))
		_ = c.(*net.TCPConn).CloseWrite()
		out, err := io.ReadAll(c)
		tMust(t, err)
		return string(out)
	}

	spec := failoverSpec{Enabled: true, ListenPort: listenPort, BindAddress: "127.0.0.1", Protocol: "tcp", Strategy: "fallback", AutoFailback: true, FailoverSeconds: 1, RecoverSeconds: 1, Targets: []failoverTarget{{hA, pA}, {hB, pB}}}
	tAssert(t, startFailoverProxy(ruleID, listenPort, spec, nil) && desiredActionLocalRuntimeReady(action{Op: "apply", RuleID: ruleID, SourcePort: listenPort, KnownRunning: true, Failover: &spec}) && readTag() == "A:ping", "fallback A")
	stopA()
	tAssert(t, readTag() == "B:ping", "failover B")

	spec.Strategy, spec.Targets = "round_robin", []failoverTarget{{hB, pB}, {hC, pC}}
	tAssert(t, startFailoverProxy(ruleID, listenPort, spec, nil), "round_robin start")
	var seenB, seenC int
	for range 6 {
		if readTag() == "B:ping" {
			seenB++
		} else {
			seenC++
		}
	}
	tAssert(t, seenB == 3 && seenC == 3, "round_robin B=%d C=%d", seenB, seenC)

	spec.Strategy = "ip_hash"
	tAssert(t, startFailoverProxy(ruleID, listenPort, spec, nil), "ip_hash start")
	first := readTag()
	for range 4 {
		tAssert(t, readTag() == first, "ip_hash sticky")
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 30 {
			_ = isFailoverProxyReady(ruleID, listenPort, spec)
		}
	}()
	go func() {
		defer wg.Done()
		for range 30 {
			_ = startFailoverProxy(ruleID, listenPort, spec, nil)
		}
	}()
	wg.Wait()

	closedFP := &failoverProxy{done: make(chan struct{}), spec: normalizeFailoverSpec(spec)}
	close(closedFP.done)
	closedFP.checkHealth()

	dnsWatchMu.Lock()
	origSnap, origCand, origRet, origPending := dnsWatchSnapshot, dnsWatchCandidates, dnsWatchRetiredSnapshots, pendingDNSChanges
	dnsWatchSnapshot, dnsWatchCandidates, dnsWatchRetiredSnapshots, pendingDNSChanges = map[string][]string{}, map[string]dnsWatchCandidate{}, map[string]dnsWatchRetiredSnapshot{}, nil
	dnsWatchMu.Unlock()
	t.Cleanup(func() {
		dnsWatchMu.Lock()
		dnsWatchSnapshot, dnsWatchCandidates, dnsWatchRetiredSnapshots, pendingDNSChanges = origSnap, origCand, origRet, origPending
		dnsWatchMu.Unlock()
	})
	t0, items := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC), []dnsWatchItem{{Host: "cdn.example.test", Scope: "rule", RefID: 1}}
	_ = updateDNSWatchWithLookupAt(items, func(string) []string { return []string{"198.51.100.1", "198.51.100.2"} }, t0)
	tAssert(t, !updateDNSWatchWithLookupAt(items, func(string) []string { return []string{"198.51.100.2", "198.51.100.3"} }, t0.Add(time.Minute)), "overlapping CDN subset")
	_ = updateDNSWatchWithLookupAt(items, func(string) []string { return []string{"203.0.113.9"} }, t0.Add(2*time.Minute))
	_ = updateDNSWatchWithLookupAt(items, func(string) []string { return []string{"203.0.113.9"} }, t0.Add(3*time.Minute))
	dnsWatchMu.Lock()
	tAssert(t, len(pendingDNSChanges) == 0, "unconfirmed DNS report")
	dnsWatchMu.Unlock()
	tAssert(t, updateDNSWatchWithLookupAt(items, func(string) []string { return []string{"203.0.113.9"} }, t0.Add(4*time.Minute)), "3rd poll confirm")
	dnsWatchMu.Lock()
	tAssert(t, len(pendingDNSChanges) == 1, "confirmed DNS report")
	pendingDNSChanges = nil
	dnsWatchMu.Unlock()
	tAssert(t, !updateDNSWatchWithLookupAt(items, func(string) []string { return []string{"198.51.100.1"} }, t0.Add(4*time.Minute+5*time.Second)), "hold-down suppress")
}

// --- 4. Encrypted Panel, Challenge-v2, SSE Bounds & Heartbeat Caps ---

func TestBehavioralEncryptedPanelSSEAndHeartbeat(t *testing.T) {
	resetEncryptedPanelStateForTest()
	defer resetEncryptedPanelStateForTest()

	token := "behavioral-panel-token-999"
	srv, v2Calls := newEncryptedMockPanel(t, token, true, func(path string, _ map[string]any) any { return map[string]any{"echoPath": path, "ok": true} })
	agentAuthChallengeCache.Lock()
	agentAuthChallengeCache.panels = map[string]*agentAuthChallengePanelState{}
	agentAuthChallengeCache.Unlock()
	var out map[string]any
	tMust(t, postWithClientToPanelURL(&http.Client{Timeout: 5 * time.Second}, Config{PanelURL: srv.URL, Token: token}, srv.URL, "/api/agent/ping", map[string]any{"hello": "world"}, &out))
	tAssert(t, out["echoPath"] == "/api/agent/ping" && v2Calls.Load() >= 1, "V1->V2 upgrade")

	oversizedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		chunk := "data: " + strings.Repeat("a", 64*1024) + "\n"
		for range 150 {
			if _, err := io.WriteString(w, chunk); err != nil {
				return
			}
		}
	}))
	defer oversizedSrv.Close()
	tAssert(t, runAgentEventStream(Config{PanelURL: oversizedSrv.URL, Token: token}) != nil, "oversized SSE")

	stalledCh := make(chan struct{})
	stalledSrv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-stalledCh:
		case <-r.Context().Done():
		}
	}))
	defer func() { close(stalledCh); stalledSrv.Close() }()
	st := time.Now()
	chCtx, chCancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer chCancel()
	_, err := fetchAgentAuthChallenges(chCtx, &http.Client{Timeout: 0}, stalledSrv.URL)
	tAssert(t, err != nil && time.Since(st) <= time.Second, "stalled challenge timeout")

	tAssert(t, len(formatPanelErrorBody(bytes.Repeat([]byte("X"), 10000))) <= maxPanelErrorBodyBytes, "error body cap")
	_, err = decryptForPanel(envelope{V: 1, IV: strings.Repeat("00", 16), CT: "abc", MAC: strings.Repeat("00", 32), TS: time.Now().UnixMilli()}, token, "", "")
	tAssert(t, err != nil, "odd CT reject")

	agentAuthChallengeCache.Lock()
	agentAuthChallengeCache.panels = map[string]*agentAuthChallengePanelState{}
	agentAuthChallengeCache.Unlock()
	for i := range 80 {
		observeAgentAuthCapability(fmt.Sprintf("https://p-%d.example.test", i), agentAuthChallengeCapability)
		applyHeartbeatState(heartbeatResp{StateSignatures: map[string]string{fmt.Sprintf("k-%d", i): fmt.Sprintf("v-%d", i)}})
	}
	agentAuthChallengeCache.Lock()
	pCap := len(agentAuthChallengeCache.panels)
	agentAuthChallengeCache.Unlock()
	heartbeatStateMu.Lock()
	hbCap := len(heartbeatStateSignatures)
	heartbeatStateMu.Unlock()
	tAssert(t, pCap <= 64 && hbCap <= 64, "caps pCap=%d hbCap=%d", pCap, hbCap)

	agentShuttingDown.Store(true)
	t.Cleanup(func() { agentShuttingDown.Store(false) })
	ch, _, ok := takeAgentAuthChallenge(context.Background(), &http.Client{}, "http://127.0.0.1:1")
	tAssert(t, runAgentEventStream(Config{PanelURL: "http://127.0.0.1:1", Token: token}) != nil && !ok && ch == "", "shutdown abort")
	agentShuttingDown.Store(false)
}

// --- 5. Self-Upgrade Accelerator Fallback, Dataplane Upgrade, Reexec & Uninstall ---

func TestBehavioralUpgradeAcceleratorReexecAndUninstall(t *testing.T) {
	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		t.Skip("upgrade ELF tests require amd64 or arm64")
	}
	agentAsset, dpAsset := "justforward-agent-linux-"+arch, "justforward-dataplane-linux-"+arch
	agentELF, dpELF, usingRealDP := makeTestLinuxELF(arch, 0xA1), makeTestLinuxELF(arch, 0xD2), false
	if runtime.GOOS == "linux" {
		for _, cand := range [2]string{strings.TrimSpace(os.Getenv("JUSTFORWARD_DATAPLANE_BIN")), filepath.Join("..", "dataplane", "target", "release", "justforward-dataplane")} {
			if raw, rerr := os.ReadFile(cand); cand != "" && rerr == nil && verifyLinuxELFBinary(raw, arch) == nil {
				dpELF, usingRealDP = raw, true
				break
			}
		}
	}
	aSum, dpSum := sha256.Sum256(agentELF), sha256.Sum256(dpELF)
	sumsAll := fmt.Sprintf("%s  %s\n%s  %s\n", hex.EncodeToString(aSum[:]), agentAsset, hex.EncodeToString(dpSum[:]), dpAsset)

	directFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "blocked", 502) }))
	defer directFail.Close()
	var mirrorHits atomic.Int32
	mirrorOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mirrorHits.Add(1)
		switch {
		case strings.HasSuffix(r.URL.Path, "/SHA256SUMS"):
			_, _ = w.Write([]byte(sumsAll))
		case strings.HasSuffix(r.URL.Path, "/"+agentAsset):
			_, _ = w.Write(agentELF)
		case strings.HasSuffix(r.URL.Path, "/"+dpAsset):
			_, _ = w.Write(dpELF)
		default:
			http.NotFound(w, r)
		}
	}))
	defer mirrorOK.Close()

	tmp := t.TempDir()
	agentDest, dpDest := filepath.Join(tmp, "justforward-agent"), filepath.Join(tmp, "justforward-dataplane")
	_, _ = os.WriteFile(agentDest, []byte("old-agent"), 0755), os.WriteFile(dpDest, []byte("old-dp"), 0755)
	prevRepo, prevDest, prevRt, prevRlm, prevDp, prevRestart := upgradeReleaseRepoURL, upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath, upgradeDataplaneDestPath, upgradeServiceRestart
	t.Cleanup(func() {
		upgradeReleaseRepoURL, upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath, upgradeDataplaneDestPath, upgradeServiceRestart = prevRepo, prevDest, prevRt, prevRlm, prevDp, prevRestart
		clearSelfUpgradeRetryTimer()
		releaseSelfUpgradeLock()
		agentUpgradeHTTPTransport.CloseIdleConnections()
	})
	upgradeReleaseRepoURL, upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath, upgradeDataplaneDestPath = directFail.URL, agentDest, "", "", dpDest
	upgradeServiceRestart = func() error { return nil }

	err := performSelfUpgrade(Config{}, &agentUpgrade{ReleaseVersion: "0.2.0", GithubAccelerator: mirrorOK.URL})
	if runtime.GOOS == "linux" && !usingRealDP {
		tAssert(t, err != nil && strings.Contains(err.Error(), "self-check failed for "+dpAsset), "linux dp self-check: %v", err)
	} else {
		gotDP, _ := os.ReadFile(dpDest)
		tAssert(t, err == nil && bytes.Equal(gotDP, dpELF) && mirrorHits.Load() >= 2, "mirror fallback: %v hits=%d", err, mirrorHits.Load())
	}

	httpsOrig, _ := http.NewRequest("GET", "https://github.com/a", nil)
	httpsNext, _ := http.NewRequest("GET", "https://cdn.example/b", nil)
	httpsNext.Header.Set("Authorization", "Bearer x")
	httpsNext.Header.Set("Cookie", "sid=1")
	httpsNext.Header.Set("Proxy-Authorization", "Basic x")
	tAssert(t, checkReleaseUpgradeRedirect(httpsNext, []*http.Request{httpsOrig}) == nil && httpsNext.Header.Get("Authorization") == "" && httpsNext.Header.Get("Cookie") == "" && httpsNext.Header.Get("Proxy-Authorization") == "", "redirect header strip")

	bigSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.FormatInt(1024*1024+1024, 10))
		w.WriteHeader(200)
	}))
	defer bigSrv.Close()
	_, _, err = downloadReleaseAssetToFile(context.Background(), bigSrv.URL+"/big.bin", tmp, "big.bin", 1024*1024)
	tAssert(t, err != nil, "oversized Content-Length")
	for _, bad := range []string{"", "/", "relative/path", "../etc/passwd", "/tmp/a\x00b"} {
		tAssert(t, resolveUninstallPath(bad) == "", "resolveUninstallPath(%q)", bad)
	}

	_, _ = os.WriteFile(agentDest+".bak", []byte("bak"), 0644), os.WriteFile(filepath.Join(tmp, ".justforward-upgrade-stale"), []byte("tmp"), 0644)
	cleanupStaleUpgradeBackups()
	_, statErr := os.Stat(agentDest + ".bak")
	tAssert(t, os.IsNotExist(statErr), "stale .bak cleanup")
	agentShuttingDown.Store(true)
	tAssert(t, performSelfUpgrade(Config{}, &agentUpgrade{ReleaseVersion: "9.9.9"}) != nil, "shutdown upgrade abort")
	agentShuttingDown.Store(false)

	var shutCalled atomic.Int32
	reqReexec, reqStop, consumeReexec := newForegroundReexecCoordinator(func() { shutCalled.Add(1) })
	reqStop()
	tAssert(t, reqReexec("/tmp/new-bin") != nil && consumeReexec() == "", "SIGTERM wins over reexec")
	rbBin := filepath.Join(tmp, "reexec-bin")
	_, _ = os.WriteFile(rbBin, []byte("new-ver"), 0755), os.WriteFile(rbBin+".bak", []byte("old-ver"), 0755)
	upgradeForegroundMu.Lock()
	prevPendingRB := pendingForegroundRollback
	pendingForegroundRollback = []swappedExecutable{{dest: rbBin, backup: rbBin + ".bak", hadExisting: true}}
	upgradeForegroundMu.Unlock()
	t.Cleanup(func() {
		upgradeForegroundMu.Lock()
		pendingForegroundRollback = prevPendingRB
		upgradeForegroundMu.Unlock()
	})
	tAssert(t, executeForegroundReexec(rbBin, []string{"agent"}, nil, func(string, []string, []string) error { return errors.New("exec failed") }) != nil, "reexec err")
	gotRB, _ := os.ReadFile(rbBin)
	tAssert(t, string(gotRB) == "old-ver", "reexec rollback: %q", gotRB)
}

func TestSystemdSelfUpgradePrefersInPlaceForegroundReexec(t *testing.T) {
	prevH, prevD, prevT, prevRt, prevRlm := upgradeForegroundReexec, pendingForegroundDestPath, foregroundReexecTriggered, pendingForegroundReclaimRuntime, pendingForegroundReclaimRealm
	defer func() {
		upgradeForegroundMu.Lock()
		upgradeForegroundReexec, pendingForegroundDestPath, foregroundReexecTriggered, pendingForegroundReclaimRuntime, pendingForegroundReclaimRealm = prevH, prevD, prevT, prevRt, prevRlm
		upgradeForegroundMu.Unlock()
	}()
	calledPath := ""
	upgradeForegroundMu.Lock()
	upgradeForegroundReexec, pendingForegroundDestPath, foregroundReexecTriggered, pendingForegroundReclaimRuntime, pendingForegroundReclaimRealm = func(p string) error { calledPath = p; return nil }, "/usr/local/bin/justforward-agent-upgraded", false, true, true
	upgradeForegroundMu.Unlock()
	tMust(t, restartAgentServiceWith(serviceManagerSystemd, "/nonexistent/systemctl"))
	rt1, rlm1 := consumePendingForegroundRuntimeReclaim()
	rt2, rlm2 := consumePendingForegroundRuntimeReclaim()
	tAssert(t, calledPath == "/usr/local/bin/justforward-agent-upgraded" && rt1 && rlm1 && !rt2 && !rlm2, "reexec & reclaim flags")

	if runtime.GOOS != "windows" {
		tmpDir := t.TempDir()
		argsFile, fakeSC := filepath.Join(tmpDir, "args.txt"), filepath.Join(tmpDir, "systemctl")
		_ = os.WriteFile(fakeSC, []byte(fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %q\nexit 0\n", argsFile)), 0755)
		upgradeForegroundMu.Lock()
		upgradeForegroundReexec, foregroundReexecTriggered = nil, false
		upgradeForegroundMu.Unlock()
		tMust(t, restartAgentServiceWith(serviceManagerSystemd, fakeSC))
		rawArgs, _ := os.ReadFile(argsFile)
		tAssert(t, slices.Equal(strings.Fields(string(rawArgs)), []string{"restart", "--no-block", agentServiceName}), "fallback systemctl args")
	}
}

// --- 6. IPv6 Forwarding RA Preservation (Go + scripts/install-agent.sh) ---

func TestBehavioralIPv6ForwardingPreservesRA(t *testing.T) {
	setupFakeConf := func(fwd string) string {
		dir := t.TempDir()
		for iface, files := range map[string]map[string]string{
			"all": {"forwarding": fwd, "accept_ra": "1"}, "default": {"accept_ra": "1"}, "lo": {"accept_ra": "1"},
			"eth0": {"accept_ra": "1"}, "eth0.100": {"accept_ra": "1"}, "eth1": {"accept_ra": "0"},
		} {
			d := filepath.Join(dir, iface)
			tMust(t, os.MkdirAll(d, 0755))
			for name, val := range files {
				tMust(t, os.WriteFile(filepath.Join(d, name), []byte(val+"\n"), 0644))
			}
		}
		return dir
	}
	assertRA := func(dir string) {
		for iface, want := range map[string]string{"all": "2", "default": "2", "eth0": "2", "eth0.100": "2", "eth1": "0", "lo": "1"} {
			got, ok := readProcSysFlag(filepath.Join(dir, iface, "accept_ra"))
			tAssert(t, ok && got == want, "%s/accept_ra=%q want %q", iface, got, want)
		}
		got, ok := readProcSysFlag(filepath.Join(dir, "all", "forwarding"))
		tAssert(t, ok && got == "1", "all/forwarding=%q", got)
	}

	confDir, writes := setupFakeConf("0"), []string(nil)
	tMust(t, enableIPv6ForwardingPreservingRA(confDir, func(path, key, val string) error {
		writes = append(writes, key+"="+val)
		return os.WriteFile(path, []byte(val+"\n"), 0644)
	}))
	tAssert(t, len(writes) == 5 && writes[4] == "net.ipv6.conf.all.forwarding=1" && slices.Contains(writes, "net.ipv6.conf.eth0/100.accept_ra=2"), "writes=%v", writes)
	assertRA(confDir)

	failDir := setupFakeConf("0")
	err := enableIPv6ForwardingPreservingRA(failDir, func(path, key, val string) error {
		if strings.Contains(key, "eth0.accept_ra") {
			return os.ErrPermission
		}
		return os.WriteFile(path, []byte(val+"\n"), 0644)
	})
	gotFail, _ := readProcSysFlag(filepath.Join(failDir, "all", "forwarding"))
	tAssert(t, err != nil && gotFail == "0", "fail-closed")

	touched := false
	tAssert(t, enableIPv6ForwardingPreservingRA(setupFakeConf("1"), func(_, _, _ string) error { touched = true; return nil }) == nil && !touched, "idempotent")
	missingDir := setupFakeConf("0")
	_ = os.Remove(filepath.Join(missingDir, "all", "forwarding"))
	tAssert(t, enableIPv6ForwardingPreservingRA(missingDir, func(_, _, _ string) error { touched = true; return nil }) != nil && !touched, "missing forwarding")

	if runtime.GOOS != "windows" {
		scriptPath, err := filepath.Abs(filepath.Join("..", "scripts", "install-agent.sh"))
		tMust(t, err)
		runSh := func(dir string) {
			cmd := exec.Command("sh", "-eu", "-c", `JUSTFORWARD_INSTALLER_LIB_ONLY=1 . "$1"; enable_ip_forwarding_sysctl`, "sh", scriptPath)
			cmd.Env = []string{"PATH=/usr/bin:/bin", "JUSTFORWARD_PROC_NET_IPV6_CONF=" + dir}
			out, err := cmd.CombinedOutput()
			tAssert(t, err == nil, "install-agent.sh: %v (%s)", err, out)
		}
		shDir := setupFakeConf("0")
		runSh(shDir)
		assertRA(shDir)
		if os.Geteuid() != 0 {
			shFailDir := setupFakeConf("0")
			roPath := filepath.Join(shFailDir, "eth0", "accept_ra")
			_ = os.Chmod(roPath, 0444)
			t.Cleanup(func() { _ = os.Chmod(roPath, 0644) })
			runSh(shFailDir)
			got, _ := readProcSysFlag(filepath.Join(shFailDir, "all", "forwarding"))
			tAssert(t, got == "0", "sh fail-closed got %q", got)
		}
	}
}

// --- 7. Host Firewall, Dual-Stack IPv6 Access Limits & Partial Failure Rollback ---

func TestAdversarialWave6DualStackIPv6AccessLimitsAndPartialRecovery(t *testing.T) {
	fw, sets, destroyFailedOnce, destroyedSets := newMockDualStackFirewall(true), map[string]map[string]bool{}, false, []string(nil)
	runIPSet := func(input string, args ...string) (string, error) {
		if len(args) >= 1 && args[0] == "restore" {
			for raw := range strings.SplitSeq(input, "\n") {
				f := strings.Fields(raw)
				if len(f) < 2 {
					continue
				}
				switch f[0] {
				case "create":
					if sets[f[1]] == nil {
						sets[f[1]] = map[string]bool{}
					}
				case "flush":
					sets[f[1]] = map[string]bool{}
				case "add":
					if sets[f[1]] == nil {
						sets[f[1]] = map[string]bool{}
					}
					sets[f[1]][f[2]] = true
				case "swap":
					sets[f[1]], sets[f[2]] = sets[f[2]], sets[f[1]]
				case "destroy":
					if !strings.HasSuffix(f[1], "_T") && fw.failV4 && strings.HasPrefix(f[1], ipLimitSetV4Prefix) {
						return "", fmt.Errorf("set %s busy", f[1])
					}
					delete(sets, f[1])
				}
			}
			return "", nil
		}
		if len(args) == 2 && args[0] == "save" {
			s, ok := sets[args[1]]
			if !ok {
				return "", fmt.Errorf("missing set %s", args[1])
			}
			var sb strings.Builder
			for ip := range s {
				fmt.Fprintf(&sb, "add %s %s\n", args[1], ip)
			}
			return sb.String(), nil
		}
		if len(args) == 2 && args[0] == "list" && args[1] == "-name" {
			return strings.Join(slices.Sorted(maps.Keys(sets)), "\n"), nil
		}
		if len(args) == 2 && args[0] == "destroy" {
			destroyedSets = append(destroyedSets, args[1])
			if !destroyFailedOnce {
				destroyFailedOnce = true
				return "", fmt.Errorf("set %s busy", args[1])
			}
			delete(sets, args[1])
		}
		return "", nil
	}

	pols := []ipLimitPolicy{{Spec: ipAccessLimitSpec{UserID: 42, MaxIPs: 2, TCPPorts: []int{18443}}, IPs: []string{"203.0.113.5", "::ffff:203.0.113.5", "2001:0db8::1", "2001:db8::1"}, Full: true}}
	tMust(t, syncIPLimitFirewallWith(fw, pols, false, true, runIPSet))
	v4Set, v6Set := ipLimitSetName(42, false), ipLimitSetName(42, true)
	tAssert(t, len(sets[v4Set]) == 1 && sets[v4Set]["203.0.113.5"] && len(sets[v6Set]) == 1 && sets[v6Set]["2001:db8::1"], "canonical ipsets")
	tMust(t, syncIPLimitFirewallWith(fw, pols, true, true, runIPSet))

	fw.failV4 = true
	err := syncIPLimitFirewallWith(fw, nil, false, true, runIPSet)
	tAssert(t, err != nil && strings.Contains(err.Error(), "simulated iptables v4 failure") && strings.Contains(err.Error(), "busy") && len(fw.chains["ip6tables"]) == 2 && len(fw.chains["ip6tables"]["PREROUTING"]) == 0 && len(destroyedSets) == 2, "partial teardown")
}

func TestBehavioralHostFirewallAndAccessLimits(t *testing.T) {
	tAssert(t, nftForwardRuleMatchesSpec("ip6 daddr 2001:db8::1 ct original proto-dst 443 tcp dport 8443 accept comment \"jf\"", "2001:0db8::1", 443, 8443, "tcp") && !nftForwardRuleMatchesSpec("ip daddr 10.0.0.10 ct original proto-dst 4430 tcp dport 8443 accept", "10.0.0.1", 443, 8443, "tcp"), "nftForwardRuleMatchesSpec")
	tAssert(t, iptablesIPFieldMatches("2001:0db8::1/128", "2001:db8::1") && iptablesIPFieldMatches("0.0.0.0/0", ""), "iptablesIPFieldMatches")
	ip, port, ok := kernelLineDnatTarget("iifname \"eth-to-lan\" tcp dport 443 dnat to 198.51.100.5:8443")
	tAssert(t, ok && ip == "198.51.100.5" && port == 8443, "kernelLineDnatTarget")
	tAssert(t, iptablesLineIsRestrictiveInput("-A INPUT -j DROP", false) && iptablesLineIsRestrictiveInput("-A INPUT -j INPUT_ZONES", false) && !iptablesLineIsRestrictiveInput("-A INPUT -m comment --comment \"DROP\" -j ACCEPT", false), "restrictive input")
	chains := parseNftRulesetChains("table inet filter {\n\tchain forward { type filter hook forward priority 0; policy drop; }\n}\n")
	tAssert(t, len(chains) == 1 && chains[0].Chain == "forward", "parseNftRulesetChains")
	plan := connectionLimitPlan([]connectionLimitSpec{{UserID: 1, MaxConnections: 20, TCPPorts: []int{443}}}, connectionLimitSnapshot{})
	tAssert(t, strings.Index(plan, "ct state new") < strings.Index(plan, "ct count over"), "ct state ordering")

	var st ipLimitState
	st.configure([]ipAccessLimitSpec{{UserID: 9, MaxIPs: 1, TCPPorts: []int{9000}}})
	t0, v4, mapped, dst := time.Unix(2000, 0), netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("::ffff:203.0.113.10"), netip.MustParseAddr("198.51.100.1")
	fA, fB := ipLimitFlow{ipLimitFlowKey{9, 6, v4, dst, 40001, 9000}, v4, 6, 9, 512, 512, true}, ipLimitFlow{ipLimitFlowKey{9, 6, mapped, dst, 40002, 9000}, mapped, 6, 9, 512, 512, true}
	st.observe([]ipLimitFlow{fA, fB}, t0)
	pols1, pols2 := st.observe([]ipLimitFlow{fA, fB}, t0.Add(ipLimitProbation)), st.observe([]ipLimitFlow{fA, fB}, t0.Add(ipLimitProbation+time.Second))
	tAssert(t, len(pols1) == 1 && len(pols1[0].IPs) == 1 && pols1[0].Full && len(pols2) == 1 && slices.Equal(pols1[0].IPs, pols2[0].IPs), "mapped IPv6 dedup")

	fakeBinDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(fakeBinDir, "nft"), []byte("#!/bin/sh\nexit 0\n"), 0755)
	t.Setenv("PATH", fakeBinDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	origExec, nftCmds, addCalls := forwardExecCommand, []string(nil), 0
	forwardExecCommand = func(_ context.Context, name string, args ...string) ([]byte, error) {
		nftCmds = append(nftCmds, filepath.Base(name)+" "+strings.Join(args, " "))
		if filepath.Base(name) == "nft" && len(args) >= 2 && args[0] == "add" && args[1] == "rule" {
			addCalls++
			if addCalls == 2 {
				return nil, errors.New("nft add failed")
			}
			return nil, nil
		}
		if filepath.Base(name) == "nft" && slices.Contains(args, "list") && slices.Contains(args, "prerouting") {
			if addCalls == 0 {
				return []byte("chain prerouting {\n}\n"), nil
			}
			return []byte("chain prerouting {\n\tmeta l4proto tcp tcp dport 28080 dnat ip to 198.51.100.5:8080 comment \"jf-rule-0\" # handle 501\n}\n"), nil
		}
		if filepath.Base(name) == "nft" && slices.Contains(args, "list") && slices.Contains(args, "postrouting") {
			return []byte("chain postrouting {\n\tct status dnat masquerade comment \"jf-dnat-masquerade\" # handle 1\n}\n"), nil
		}
		return nil, nil
	}
	t.Cleanup(func() { forwardExecCommand = origExec })
	err := applyNftablesForward(PortForwardSpec{RuleID: 0, Tool: "nftables", Protocol: "tcp", ListenPort: 28080, TargetHost: "198.51.100.5", TargetPort: 8080})
	tAssert(t, err != nil && slices.ContainsFunc(nftCmds, func(s string) bool { return strings.Contains(s, "delete rule") && strings.Contains(s, "handle 501") }), "nft rollback handle 501")
}

// --- 8. Traffic Snapshot Persistence, Metrics, GOST Fast-Path & Host Sysinfo ---

func TestBehavioralTrafficPersistenceMetricsAndSysinfo(t *testing.T) {
	tmp, origAgentDir, origTrafficDir := t.TempDir(), agentStateDir, trafficStateDir
	agentStateDir, trafficStateDir = tmp, tmp
	trafficPrevMu.Lock()
	origPrevCache, origPrevLoaded := trafficPrevCache, trafficPrevLoadedDir
	trafficPrevCache, trafficPrevLoadedDir = map[string]trafficPrevState{}, ""
	trafficPrevMu.Unlock()
	t.Cleanup(func() {
		agentStateDir, trafficStateDir = origAgentDir, origTrafficDir
		trafficPrevMu.Lock()
		trafficPrevCache, trafficPrevLoadedDir = origPrevCache, origPrevLoaded
		trafficPrevMu.Unlock()
	})

	tMust(t, os.WriteFile(filepath.Join(tmp, "traffic_18080.prev"), []byte("55\n1000\n2000\n7\nconntrack\nguard-native-v1\nepoch-a\n"), 0644))
	gotL := readPrevState("18080")
	tAssert(t, gotL.ruleID == 55 && gotL.in == 1000 && gotL.out == 2000 && gotL.byteEpoch == "epoch-a", "legacy .prev")
	tMust(t, writePrevState("18081", trafficPrevState{56, 3333, 4444, 9, trafficConnectionSourceConntrack, trafficSourceJustForwardNative, "ep-2"}))
	_, statErr := os.Stat(filepath.Join(tmp, trafficPrevSnapshotFile))
	tMust(t, statErr)
	trafficPrevMu.Lock()
	trafficPrevCache, trafficPrevLoadedDir = map[string]trafficPrevState{}, ""
	trafficPrevMu.Unlock()
	rel := readPrevState("18081")
	tAssert(t, rel.ruleID == 56 && rel.in == 3333 && rel.out == 4444 && rel.byteEpoch == "ep-2", "reloaded snapshot")

	tMust(t, os.WriteFile(pendingTrafficReportPath(), []byte("{corrupt json"), 0644))
	_, ok, err := loadPendingTrafficReport("id-1")
	tAssert(t, err == nil && !ok, "corrupt pending self-heal")

	calls := 0
	refreshed := localAnalyticsAddrSetWith(time.Now(), func() ([]net.Addr, error) {
		calls++
		return []net.Addr{&net.IPNet{IP: net.IPv4(198, 51, 100, 9), Mask: net.CIDRMask(32, 32)}}, nil
	})
	tAssert(t, calls == 1 && len(refreshed) == 1, "localAnalyticsAddrSetWith")
	for _, s := range []string{"0", "42", " 12345 \n", "-9", "99999999999999999999999", "abc"} {
		want, _ := strconv.Atoi(strings.TrimSpace(s))
		tAssert(t, parseTrimmedASCIIInt([]byte(s)) == want, "parseTrimmedASCIIInt(%q)", s)
	}

	sockDir, err := os.MkdirTemp("/tmp", "jf-gstat-*")
	tMust(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	origGostDir, sockPath := gostAPIDir, filepath.Join(sockDir, runtimeServiceName+".sock")
	gostAPIDir = sockDir
	t.Cleanup(func() { closePooledUnixClientsForSocket(sockPath); gostAPIDir = origGostDir })

	const snapPayload = `{"services":[{"name":"jf-77-tcp","addr":":19077","metadata":{"enableStats":true},"listener":{"type":"tcp"},"status":{"createTime":1700000100,"state":"ready","stats":{"inputBytes":1234,"outputBytes":5678,"totalConns":9}}}]}`
	ln, err := net.Listen("unix", sockPath)
	tMust(t, err)
	var fastReqs, fullReqs, accepted atomic.Int32
	srv := &http.Server{
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateNew {
				accepted.Add(1)
			}
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/config/service-stats" {
				fastReqs.Add(1)
			} else {
				fullReqs.Add(1)
			}
			_, _ = w.Write([]byte(snapPayload))
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	states := []localRuleState{{Port: "19077", RuleID: 77, ForwardType: "gost", Protocol: "tcp"}}
	s1, s2 := gostNativeTrafficSnapshot(states), gostNativeTrafficSnapshot(states)
	_ = srv.Close()
	closePooledUnixClientsForSocket(sockPath)
	_ = os.Remove(sockPath)
	tAssert(t, s1["19077"].counters.In == 1234 && len(s2) == 1 && fastReqs.Load() == 2 && fullReqs.Load() == 0 && accepted.Load() == 1, "GOST keep-alive fastpath")

	gate, now := &forwardGroupHealthDecisionGate{states: map[string]forwardGroupHealthDecisionState{}}, time.Now()
	for i := range maxForwardGroupHealthStates + 20 {
		gate.observe(fmt.Sprintf("g-%d", i), false, 30, 30, now)
	}
	tAssert(t, len(gate.states) <= maxForwardGroupHealthStates && normalizeProbeMethod("rule", "icmp", "tcp", 443) == "ping_tcp", "gate cap & method")
	strictHostTrafficReporting.Store(false)
	tAssert(t, hostTrafficReportInterval() == 5*time.Minute, "5m default")
	strictHostTrafficReporting.Store(true)
	t.Cleanup(func() { strictHostTrafficReporting.Store(false) })
	tAssert(t, hostTrafficReportInterval() == 30*time.Second, "30s strict")
}

// --- 9. Managed Runtime (GOST/Realm/Rust Dataplane), Process Supervisor & Orphan Safety ---

func TestBehavioralManagedRuntimeProcessSupervisorAndRustDataplane(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "jf-rt-*")
	tMust(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	gostSock := filepath.Join(sockDir, "gost.sock")
	gostLn, err := net.Listen("unix", gostSock)
	tMust(t, err)
	var gostOps []string
	gostSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gostOps = append(gostOps, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/config" {
			_, _ = w.Write([]byte(`{"api":{"addr":"` + gostSock + `"},"chains":[],"services":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"code":0,"msg":"OK"}`))
	})}
	go func() { _ = gostSrv.Serve(gostLn) }()
	t.Cleanup(func() { _, _ = gostSrv.Close(), gostLn.Close() })

	api, closeAPI := localGostAPI(gostSock)
	defer closeAPI()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	plan, reason, err := planGostDelta(
		map[string]any{"api": map[string]any{"addr": gostSock}, "chains": []any{}, "services": []any{}},
		map[string]any{"api": map[string]any{"addr": gostSock}, "chains": []any{map[string]any{"name": "chain-1", "hops": []any{}}}, "services": []any{map[string]any{"name": "svc-1", "addr": ":18080"}}},
	)
	tAssert(t, err == nil && reason == "" && len(plan) == 2, "planGostDelta")
	tMust(t, applyGostDelta(ctx, api, plan, nil))
	tAssert(t, len(gostOps) >= 2 && gostOps[0] == "POST /config/chains" && gostOps[1] == "POST /config/services", "chains before services")
	_, _, err = planGostDelta(map[string]any{}, map[string]any{"services": []any{map[string]any{"name": "../evil"}}})
	tAssert(t, err != nil && prepareGostAPIPayload(map[string]any{"selector": map[string]any{"failTimeout": "5s"}}).(map[string]any)["selector"].(map[string]any)["failTimeout"] == int64(5*time.Second), "traversal & duration")
	repairPlan, _, err := planGostDelta(map[string]any{"services": []any{map[string]any{"name": "svc-1", "addr": ":18080", "status": map[string]any{"state": "closed"}}}}, map[string]any{"services": []any{map[string]any{"name": "svc-1", "addr": ":18080"}}})
	tAssert(t, err == nil && len(repairPlan) == 1 && repairPlan[0].method == "PUT", "closed service repair")

	origRtCfg, tmpGostCfg := runtimeConfigPath, filepath.Join(sockDir, "gost-udp.json")
	_ = os.WriteFile(tmpGostCfg, []byte(`{"services":[{"name":"q","addr":":24101","listener":{"type":"quic"}},{"name":"k","addr":":24102","listener":{"type":"kcp"}},{"name":"d","addr":":24103","listener":{"type":"dtls"}}]}`), 0644)
	runtimeConfigPath = tmpGostCfg
	invalidateLocalRuntimeReadinessCache()
	fwGot, _ := collectManagedHostFirewallPorts()
	runtimeConfigPath = origRtCfg
	invalidateLocalRuntimeReadinessCache()
	for _, p := range [3]int{24101, 24102, 24103} {
		tAssert(t, slices.Contains(fwGot, hostFirewallPortSpec{Proto: "udp", Port: p}), "QUIC/KCP/DTLS port %d", p)
	}

	var realmPorts []hostFirewallPortSpec
	collectRealmTomlFirewallPorts("[[endpoints]]\nlisten = \"0.0.0.0:24443\"\nremote = \"1.2.3.4:443\"\nnetwork = { use_udp = true }\n", "tcp", func(port int, proto string) {
		realmPorts = append(realmPorts, hostFirewallPortSpec{Proto: proto, Port: port})
	})
	tAssert(t, slices.Contains(realmPorts, hostFirewallPortSpec{Proto: "both", Port: 24443}), "realm inline use_udp")

	missingAPI, closeMissing := unixClient(filepath.Join(sockDir, "missing.sock"), false)
	defer closeMissing()
	cCtx, cCancel := context.WithCancel(context.Background())
	cCancel()
	_, err = missingAPI.pollGet(cCtx, "/health")
	tAssert(t, err != nil, "pollGet canceled ctx")

	if runtime.GOOS != "windows" {
		mockDP := filepath.Join(sockDir, "mock-dp.sh")
		_ = os.WriteFile(mockDP, []byte("#!/bin/sh\nwhile IFS= read -r line; do\n  case \"$line\" in\n    *'\"op\":\"snapshot\"'*) printf '{\"type\":\"stats\",\"id\":2,\"ok\":true,\"guards\":[{\"ruleId\":77,\"port\":18081,\"protocol\":\"tcp\",\"tcpReady\":true,\"in\":300,\"out\":600,\"conns\":3,\"epoch\":\"dp-ep-1\"}]}\\n' ;;\n    *) printf '{\"type\":\"ack\",\"id\":1,\"ok\":true}\\n' ;;\n  esac\ndone\n"), 0755)
		dp := &rustDataplaneClient{binaryPath: mockDP, pending: map[uint64]chan rustDataplaneMessage{}, activeRules: map[string]guardRule{}}
		dp.enabled.Store(true)
		t.Cleanup(dp.stop)
		_, _, err := dp.call("ping", nil, true)
		tMust(t, err)
		tAssert(t, dp.trafficSnapshot([]localRuleState{{Port: "18081", RuleID: 77, ForwardType: "guard"}})["18081"].counters.In == 300, "mock dp snapshot")
		dp.stop()

		hungDP := filepath.Join(sockDir, "hung-dp.sh")
		_ = os.WriteFile(hungDP, []byte("#!/bin/sh\nsleep 30\n"), 0755)
		hdp := &rustDataplaneClient{binaryPath: hungDP, pending: map[uint64]chan rustDataplaneMessage{}, activeRules: map[string]guardRule{}}
		hdp.enabled.Store(true)
		callDone := make(chan error, 1)
		go func() { _, _, cerr := hdp.call("ping", nil, true); callDone <- cerr }()
		time.Sleep(40 * time.Millisecond)
		st := time.Now()
		hdp.stop()
		select {
		case cerr := <-callDone:
			tAssert(t, cerr != nil && time.Since(st) <= 2*time.Second, "stop hung dp")
		case <-time.After(3 * time.Second):
			t.Fatal("deadlock stopping hung dp")
		}

		sup := &managedProcessSupervisor{processes: map[string]*supervisedProcess{}, opMu: map[string]*supervisedOpLock{}, onRestart: map[string]func(){}, fastExitWindow: 20 * time.Millisecond}
		sup.setOnRestart("test-proc", func() {})
		tMust(t, sup.startOrUpdate("test-proc", "/bin/sh", []string{"-c", "sleep 30"}, "test-sig"))
		tAssert(t, sup.isActive("test-proc"), "supervisor active")
		sup.stopAll()
		tAssert(t, !sup.isActive("test-proc"), "supervisor stopped")
	}

	closedSig, checks := make(chan struct{}), 0
	close(closedSig)
	_ = waitUntil(40*time.Millisecond, 15*time.Millisecond, closedSig, func() bool { checks++; return false })
	tAssert(t, checks <= 10 && countingRuleModeForForwardType("justforward") == countingRuleNone && countingRuleModeForForwardType("nftables") == countingRuleNone, "waitUntil & counting mode")

	for i := range maxActionEpochMapKeys + 20 {
		isOlderAction(action{RuleID: 90000 + i, SourcePort: 10000 + (i % 50000), Op: "apply", IssuedAt: int64(i + 1)}, true)
	}
	actionEpochMu.Lock()
	epochLen := len(latestActionIssuedAt)
	actionEpochMu.Unlock()
	tAssert(t, epochLen <= maxActionEpochMapKeys, "epoch cap")

	m1, ok1 := classifyOrphanedManagedProcess(osProcessEntry{PID: 1234, Args: []string{"socat", "TCP4-LISTEN:18080,fork,reuseaddr", "TCP:1.2.3.4:80"}})
	m2, ok2 := classifyOrphanedManagedProcess(osProcessEntry{PID: 1235, Args: []string{"socat", "UDP6-LISTEN:18081,fork,reuseaddr", "UDP:1.2.3.4:53"}})
	tAssert(t, ok1 && m1.Kind == "socat" && m1.Port == 18080 && ok2 && m2.Kind == "socat" && m2.Port == 18081, "orphan socat classifier")
}

// --- 10. Diagnostics, LinkSpeed End-to-End, SelfTest & Subprocess Bounds ---

func TestBehavioralDiagnosticsAndProbes(t *testing.T) {
	b := &cappedOutputBuf{limit: 64}
	b.appendLine(strings.Repeat("A", 200))
	for range 20 {
		b.appendLine("line-" + strings.Repeat("B", 20))
	}
	tAssert(t, len(b.string()) <= 64+len("\n... 输出已截断"), "cappedOutputBuf")
	tAssert(t, runLookingGlassTask(Config{}, lookingGlassTask{TaskID: "lg-bad", Method: "ping", Target: "-c 1 127.0.0.1"}).Error != "", "flag injection")

	_, openPort, _ := startEchoTCPServer(t, "")
	m, _ := connectTCPFallbackDetailed("127.0.0.1", openPort, time.Second, 1)
	tAssert(t, m.Reachable, "connectTCPFallbackDetailed")

	token := "selftest-panel-token-123"
	var gotSelfTest atomic.Bool
	srv, _ := newEncryptedMockPanel(t, token, false, func(path string, _ map[string]any) any {
		if path == "/api/agent/selftest-result" {
			gotSelfTest.Store(true)
		}
		return map[string]any{"ok": true}
	})
	handleSelfTest(Config{PanelURL: srv.URL, Token: token}, selfTest{TestID: 77001, TargetIP: "127.0.0.1", TargetPort: openPort, Protocol: "tcp"})
	tAssert(t, gotSelfTest.Load(), "selftest post")

	handleLinkSpeedTask(Config{}, linkSpeedTask{TaskID: "unknown-ls-stop", Op: "stop"})
	for _, rate := range [4]float64{-10, 0, math.NaN(), math.Inf(1)} {
		tAssert(t, newSpeedUDPStats(linkSpeedTask{Duration: -1, RateMbps: rate}) != nil, "newSpeedUDPStats")
	}
	if runtime.GOOS != "windows" {
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()
		st := time.Now()
		_, _ = runDirectCommand(ctx, "/bin/sh", "-c", "sleep 30 & wait")
		tAssert(t, time.Since(st) <= 2*time.Second, "runDirectCommand grandchild kill")
	}
}

func TestLinkSpeedUploadHalfClosePortReadyAndFirewall(t *testing.T) {
	staleStart := time.Now().Add(-600 * time.Millisecond)
	m := &speedMeter{start: staleStart, last: staleStart, direction: "upload"}
	m.add(64 * 1024)
	tAssert(t, m.started && m.result().DurationMs < 300, "speedMeter first-byte")

	probePort, lateDone, lateReady := pickFreePort(t, "tcp"), make(chan error, 1), make(chan struct{})
	var lateLn net.Listener
	go func() {
		defer close(lateReady)
		time.Sleep(60 * time.Millisecond)
		lateLn, _ = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", probePort))
	}()
	tMust(t, waitLinkSpeedPortReady(context.Background(), probePort, "127.0.0.1", "tcp", lateDone, nil, 3*time.Second))
	<-lateReady
	if lateLn != nil {
		_ = lateLn.Close()
	}
	earlyDone := make(chan error, 1)
	earlyDone <- errors.New("exit status 2")
	err := waitLinkSpeedPortReady(context.Background(), probePort, "127.0.0.1", "tcp", earlyDone, &cappedOutputBuf{text: "bind failed"}, 3*time.Second)
	tAssert(t, err != nil && strings.Contains(err.Error(), "bind failed"), "early exit err")

	recvPort, proxyPort, token := pickFreePort(t, "tcp"), pickFreePort(t, "tcp"), strings.Repeat("ab", 32)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	sess := &linkSpeedSession{ctx: ctx, cancel: cancel}
	defer sess.close()
	tcpTask := linkSpeedTask{Token: token, Protocol: "tcp", Duration: 1, RateMbps: 20, Target: fmt.Sprintf("127.0.0.1:%d", proxyPort)}
	tMust(t, prepareLinkSpeedComponent(sess, tcpTask, linkSpeedComponent{Kind: "receiver", Port: recvPort, ListenHost: "127.0.0.1"}))
	tMust(t, prepareLinkSpeedComponent(sess, tcpTask, linkSpeedComponent{Kind: "proxy", Port: proxyPort, ListenHost: "127.0.0.1", Target: fmt.Sprintf("127.0.0.1:%d", recvPort)}))
	var upSamples atomic.Int32
	upRes, err := runSpeedTCP(ctx, tcpTask, "upload", func(s speedSample) {
		if s.Direction == "upload" {
			upSamples.Add(1)
		}
	})
	tAssert(t, err == nil && upRes.Bytes > 0 && upRes.Mbps > 0 && upSamples.Load() > 0, "TCP upload: %+v %v", upRes, err)
	downRes, err := runSpeedTCP(ctx, tcpTask, "download", nil)
	tAssert(t, err == nil && downRes.Bytes > 0 && downRes.Mbps > 0, "TCP download: %+v %v", downRes, err)

	udpRecvPort, udpProxyPort := pickFreePort(t, "udp"), pickFreePort(t, "udp")
	udpSess := &linkSpeedSession{ctx: ctx, cancel: cancel}
	defer udpSess.close()
	udpTask := linkSpeedTask{Token: token, Protocol: "udp", Duration: 1, RateMbps: 5, Target: fmt.Sprintf("127.0.0.1:%d", udpProxyPort)}
	tMust(t, prepareLinkSpeedComponent(udpSess, udpTask, linkSpeedComponent{Kind: "receiver", Port: udpRecvPort, ListenHost: "127.0.0.1"}))
	tMust(t, prepareLinkSpeedComponent(udpSess, udpTask, linkSpeedComponent{Kind: "proxy", Port: udpProxyPort, ListenHost: "127.0.0.1", Target: fmt.Sprintf("127.0.0.1:%d", udpRecvPort)}))
	udpRes, err := runSpeedUDP(ctx, udpTask, "upload", nil)
	tAssert(t, err == nil && udpRes.Bytes > 0 && udpRes.Packets > 0, "UDP upload: %+v %v", udpRes, err)

	fwSpecs := linkSpeedComponentFirewallSpecs("udp", []linkSpeedComponent{
		{Kind: "gost", Port: 41201, Config: json.RawMessage(`{"services":[{"listener":{"type":"mtls"}}]}`)},
		{Kind: "gost", Port: 41202, Config: json.RawMessage(`{"services":[{"listener":{"type":"udp"}}]}`)},
		{Kind: "receiver", Port: 41203, ListenHost: "127.0.0.1"},
		{Kind: "proxy", Port: 41204},
	})
	wantFW := []hostFirewallPortSpec{{Proto: "tcp", Port: 41201}, {Proto: "udp", Port: 41202}, {Proto: "udp", Port: 41204}}
	tAssert(t, slices.Equal(fwSpecs, wantFW), "fwSpecs=%+v", fwSpecs)
	fwCtx, fwCancel := context.WithCancel(context.Background())
	fwSess := &linkSpeedSession{ctx: fwCtx, cancel: fwCancel, fwPorts: fwSpecs}
	linkSpeedSessionsMu.Lock()
	prevClosed := linkSpeedClosed
	linkSpeedClosed, linkSpeedSessions["test-ls-fw"] = false, fwSess
	linkSpeedSessionsMu.Unlock()
	defer func() {
		linkSpeedSessionsMu.Lock()
		delete(linkSpeedSessions, "test-ls-fw")
		linkSpeedClosed = prevClosed
		linkSpeedSessionsMu.Unlock()
		fwSess.close()
	}()
	portsBefore, _ := collectManagedHostFirewallPorts()
	for _, w := range wantFW {
		tAssert(t, slices.Contains(portsBefore, w), "missing %+v", w)
	}
	fwSess.close()
	portsAfter, _ := collectManagedHostFirewallPorts()
	for _, w := range wantFW {
		tAssert(t, !slices.Contains(portsAfter, w), "stale %+v", w)
	}
}

// --- 11. Multi-Instance Isolation, Atomic State & Main Lifecycle ---

func TestBehavioralMultiInstanceAndMainLifecycle(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("JUSTFORWARD_AGENT_LOCK_DIR", filepath.Join(tmp, "locks"))
	cfgPath := filepath.Join(tmp, "config.json")
	_ = os.WriteFile(cfgPath, []byte(`{"panelUrl":"https://panel-lock.example.test","token":"tok-lock-1"}`), 0600)
	lockA, err := acquireAgentInstanceLock(cfgPath)
	tMust(t, err)
	defer func() { _ = lockA.Close() }()
	_, err = acquireAgentInstanceLock(cfgPath)
	tAssert(t, err != nil && unlockAgentInstanceFile(nil) == nil, "instance lock")
	_ = canBindAddr("tcp", "::1", pickFreePort(t, "tcp"))

	t.Setenv("JUSTFORWARD_AGENT_PPROF_ADDR", "127.0.0.1:0")
	stopPprof := startOptionalAgentPprofServer()
	tAssert(t, stopPprof != nil, "pprof server")
	stopPprof()
	stopPprof()

	origStateDir := agentStateDir
	agentStateDir = tmp + "/"
	t.Cleanup(func() { agentStateDir = origStateDir })
	wfSt("sample.txt", "v1")
	wfStIfChanged("sample.txt", "v1")
	raw, _ := os.ReadFile(filepath.Join(tmp, "sample.txt"))
	tAssert(t, string(raw) == "v1", "wfSt")
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			setSocatPortOwned(25000+idx, true)
			setSocatPortOwned(25000+idx, false)
		}(i)
	}
	wg.Wait()
	closeAllPooledUnixClients()

	origShut, origSup := agentShuttingDown.Load(), agentSuperseded.Load()
	agentShuttingDown.Store(false)
	agentSuperseded.Store(false)
	t.Cleanup(func() { agentShuttingDown.Store(origShut); agentSuperseded.Store(origSup) })
	wakeDone := make(chan bool, 1)
	go func() { wakeDone <- sleepInterruptibleOnShutdown(5 * time.Second) }()
	time.Sleep(30 * time.Millisecond)
	beginAgentShutdown()
	select {
	case woke := <-wakeDone:
		tAssert(t, !woke, "sleepInterruptibleOnShutdown should return false")
	case <-time.After(time.Second):
		t.Fatal("sleepInterruptibleOnShutdown did not wake")
	}
}
