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
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func pickFreePort(t *testing.T, network string) int {
	t.Helper()
	if network == "udp" {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := pc.LocalAddr().(*net.UDPAddr).Port
		_ = pc.Close()
		return port
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func startEchoTCPServer(t *testing.T, prefix string) (string, int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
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
	stop := func() { _ = ln.Close(); <-done }
	t.Cleanup(stop)
	return addr.IP.String(), addr.Port, stop
}

func startEchoUDPServer(t *testing.T) (string, int, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	addr := pc.LocalAddr().(*net.UDPAddr)
	stop := func() { _ = pc.Close(); <-done }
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
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"request timestamp expired"}`))
			return
		}
		if strings.HasPrefix(auth, "v2.") {
			parts := strings.Split(auth, ".")
			if len(parts) != 5 {
				http.Error(w, "malformed v2 proof", http.StatusUnauthorized)
				return
			}
			want := signAgentChallengeAuthProof(token, r.Method, r.URL.RequestURI(), body, parts[2], parts[3])
			if parts[4] != want {
				http.Error(w, "invalid v2 sig", http.StatusUnauthorized)
				return
			}
			v2Seen.Add(1)
		}
		var env envelope
		if err := json.Unmarshal(body, &env); err != nil {
			http.Error(w, "bad envelope", http.StatusBadRequest)
			return
		}
		plain, err := decryptForPanel(env, token, "", "")
		if err != nil {
			http.Error(w, "decrypt failed: "+err.Error(), http.StatusBadRequest)
			return
		}
		var req struct {
			Path    string         `json:"path"`
			Payload map[string]any `json:"payload"`
		}
		if err := json.Unmarshal(plain, &req); err != nil {
			http.Error(w, "bad payload", http.StatusBadRequest)
			return
		}
		respObj := any(map[string]any{"ok": true})
		if handler != nil {
			respObj = handler(req.Path, req.Payload)
		}
		enc, err := encrypt(respObj, token)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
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

func TestBehavioralLoopbackTCPAndUDPRelay(t *testing.T) {
	tcpHost, tcpPort, _ := startEchoTCPServer(t, "")
	_, udpPort, _ := startEchoUDPServer(t)

	// Guard for TCP echo.
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpGuardPort := tcpLn.Addr().(*net.TCPAddr).Port
	tcpGuard := newProtocolGuardServer(guardRule{
		RuleID: 9101, ListenPort: tcpGuardPort, BindAddress: "127.0.0.1",
		TargetIP: tcpHost, TargetPort: tcpPort, Protocol: "tcp",
	})
	tcpGuard.tcpLn = tcpLn
	defer tcpGuard.close()
	go acceptWithRetry(tcpGuard.tcpLn, tcpGuard.done, func(time.Duration, error) {}, func(c net.Conn) {
		tcpGuard.handleConn(Config{PanelURL: "http://127.0.0.1:1", Token: "tok"}, c)
	})

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", tcpGuardPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp guard: %v", err)
	}
	msg := "HELLO-LOOPBACK-GUARD-TCP-12345"
	_, _ = conn.Write([]byte(msg))
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read tcp echo: %v", err)
	}
	_ = conn.Close()
	if string(got) != msg {
		t.Fatalf("tcp echo mismatch: got %q want %q", got, msg)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && (tcpGuard.trafficIn.Load() < uint64(len(msg)) || tcpGuard.trafficOut.Load() < uint64(len(msg))) {
		time.Sleep(5 * time.Millisecond)
	}
	if tcpGuard.trafficIn.Load() < uint64(len(msg)) || tcpGuard.trafficOut.Load() < uint64(len(msg)) || tcpGuard.trafficConns.Load() < 1 {
		t.Fatalf("expected non-zero tcp traffic stats, got in=%d out=%d conns=%d",
			tcpGuard.trafficIn.Load(), tcpGuard.trafficOut.Load(), tcpGuard.trafficConns.Load())
	}

	// Guard for UDP echo with two distinct client sockets verifying reply symmetry.
	udpConn, err := listenUDPReplyConn("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udpGuardPort := udpConn.LocalAddr().(*net.UDPAddr).Port
	udpGuard := newProtocolGuardServer(guardRule{
		RuleID: 9102, ListenPort: udpGuardPort, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: udpPort, Protocol: "udp",
	})
	udpGuard.udpConn = udpConn
	defer udpGuard.close()
	go udpGuard.serveUDP()

	for _, payload := range []string{"udp-client-alpha", "udp-client-beta"} {
		c, err := net.DialTimeout("udp", fmt.Sprintf("127.0.0.1:%d", udpGuardPort), 2*time.Second)
		if err != nil {
			t.Fatalf("dial udp guard: %v", err)
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write([]byte(payload)); err != nil {
			_ = c.Close()
			t.Fatalf("write udp: %v", err)
		}
		buf := make([]byte, 128)
		n, err := c.Read(buf)
		_ = c.Close()
		if err != nil || string(buf[:n]) != payload {
			t.Fatalf("udp echo mismatch: got %q err=%v want %q", buf[:n], err, payload)
		}
	}
	if udpGuard.trafficIn.Load() == 0 || udpGuard.trafficOut.Load() == 0 {
		t.Fatalf("expected non-zero udp traffic stats, got in=%d out=%d",
			udpGuard.trafficIn.Load(), udpGuard.trafficOut.Load())
	}
}

func TestBehavioralFailoverProxyStrategiesAndFailback(t *testing.T) {
	origDir := persistentFailoverDir
	persistentFailoverDir = filepath.Join(t.TempDir(), "failover")
	t.Cleanup(func() { persistentFailoverDir = origDir })

	hA, pA, stopA := startEchoTCPServer(t, "A:")
	hB, pB, _ := startEchoTCPServer(t, "B:")
	hC, pC, _ := startEchoTCPServer(t, "C:")
	listenPort := pickFreePort(t, "tcp")
	ruleID := 9201
	t.Cleanup(func() { stopFailoverProxy(ruleID, listenPort) })

	readTag := func() string {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", listenPort), 2*time.Second)
		if err != nil {
			t.Fatalf("dial failover proxy: %v", err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Write([]byte("ping"))
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		out, err := io.ReadAll(c)
		if err != nil {
			t.Fatalf("read failover response: %v", err)
		}
		return string(out)
	}

	spec := failoverSpec{
		Enabled: true, ListenPort: listenPort, BindAddress: "127.0.0.1", Protocol: "tcp",
		Strategy: "fallback", AutoFailback: true, FailoverSeconds: 1, RecoverSeconds: 1,
		Targets: []failoverTarget{{hA, pA}, {hB, pB}},
	}
	if !startFailoverProxy(ruleID, listenPort, spec, nil) {
		t.Fatal("startFailoverProxy fallback failed")
	}
	if got := readTag(); got != "A:ping" {
		t.Fatalf("expected primary A:ping, got %q", got)
	}

	// Kill backend A -> automatic fallback to B on next dial attempt.
	stopA()
	if got := readTag(); got != "B:ping" {
		t.Fatalf("expected failover to B:ping, got %q", got)
	}

	// Hot-update same bind port to round_robin across B & C without listener restart.
	spec.Strategy = "round_robin"
	spec.Targets = []failoverTarget{{hB, pB}, {hC, pC}}
	if !startFailoverProxy(ruleID, listenPort, spec, nil) {
		t.Fatal("hot-update failover proxy to round_robin failed")
	}
	seenB, seenC := 0, 0
	for range 6 {
		switch got := readTag(); got {
		case "B:ping":
			seenB++
		case "C:ping":
			seenC++
		default:
			t.Fatalf("unexpected round_robin output %q", got)
		}
	}
	if seenB != 3 || seenC != 3 {
		t.Fatalf("round_robin unbalanced: B=%d C=%d", seenB, seenC)
	}

	// Hot-update to ip_hash -> deterministic pinning.
	spec.Strategy = "ip_hash"
	if !startFailoverProxy(ruleID, listenPort, spec, nil) {
		t.Fatal("hot-update failover proxy to ip_hash failed")
	}
	first := readTag()
	for range 4 {
		if got := readTag(); got != first {
			t.Fatalf("ip_hash not sticky for same client IP: got %q want %q", got, first)
		}
	}
}

type trickleConn struct {
	net.Conn
	r io.Reader
}

func (c *trickleConn) Read(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:1]
	}
	return c.r.Read(p)
}

func TestBehavioralProxyProtocolV1AndV2EndToEnd(t *testing.T) {
	// 1) Unit round-trip of v1/v2 with 1-byte-at-a-time trickle reader.
	cases := []struct {
		ver  int
		info proxyProtocolInfo
	}{
		{1, proxyProtocolInfo{SourceIP: "203.0.113.7", DestIP: "198.51.100.2", SourcePort: 54321, DestPort: 443}},
		{1, proxyProtocolInfo{SourceIP: "2001:db8::1", DestIP: "2001:db8::2", SourcePort: 12345, DestPort: 8443}},
		{2, proxyProtocolInfo{SourceIP: "198.51.100.9", DestIP: "203.0.113.4", SourcePort: 40001, DestPort: 80}},
		{2, proxyProtocolInfo{SourceIP: "2001:db8:abcd::9", DestIP: "2001:db8:abcd::1", SourcePort: 40002, DestPort: 443}},
	}
	for _, tc := range cases {
		hdr := buildProxyProtocol(tc.ver, tc.info, nil, nil, nil)
		wire := append(append([]byte(nil), hdr...), []byte("PAYLOAD")...)
		c1, c2 := net.Pipe()
		tcConn := &trickleConn{Conn: c1, r: bytes.NewReader(wire[1:])}
		info, rem, matched, err := consumeProxyProtocolFromConn(tcConn, wire[:1], 2*time.Second)
		_ = c1.Close()
		_ = c2.Close()
		if err != nil || !matched {
			t.Fatalf("v%d consume failed: matched=%v err=%v", tc.ver, matched, err)
		}
		if info.SourceIP != tc.info.SourceIP || info.SourcePort != tc.info.SourcePort {
			t.Fatalf("v%d info mismatch: got %+v want %+v", tc.ver, info, tc.info)
		}
		rest, _ := io.ReadAll(io.MultiReader(bytes.NewReader(rem), tcConn.r))
		if string(rest) != "PAYLOAD" {
			t.Fatalf("v%d trailing payload mismatch: got %q", tc.ver, rest)
		}
	}

	// 2) End-to-end v1 -> v2 translation through live loopback protocolGuardServer.
	received := make(chan []byte, 1)
	beLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer beLn.Close()
	go func() {
		c, err := beLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b, _ := io.ReadAll(c)
		received <- b
	}()
	gLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := newProtocolGuardServer(guardRule{
		RuleID: 9301, ListenPort: gLn.Addr().(*net.TCPAddr).Port, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: beLn.Addr().(*net.TCPAddr).Port, Protocol: "tcp",
		ProxyProtocolReceive: true, ProxyProtocolSend: true, ProxyProtocolVersion: 2,
	})
	g.tcpLn = gLn
	defer g.close()
	go acceptWithRetry(g.tcpLn, g.done, func(time.Duration, error) {}, func(c net.Conn) {
		g.handleConn(Config{PanelURL: "http://127.0.0.1:1", Token: "tok"}, c)
	})

	cli, err := net.DialTimeout("tcp", gLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(cli, "PROXY TCP4 198.51.100.77 203.0.113.88 55111 443\r\nAPP-DATA-XYZ")
	_ = cli.Close()
	select {
	case raw := <-received:
		info, rem, matched, err := consumeProxyProtocol(raw)
		if err != nil || !matched || !bytes.HasPrefix(raw, proxyProtocolV2Signature) {
			t.Fatalf("backend did not receive valid proxy v2 header: matched=%v err=%v raw=%x", matched, err, raw)
		}
		if info.SourceIP != "198.51.100.77" || info.SourcePort != 55111 || string(rem) != "APP-DATA-XYZ" {
			t.Fatalf("unexpected translated proxy v2 frame: info=%+v rem=%q", info, rem)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for backend proxy protocol payload")
	}
}

func TestBehavioralEncryptedPanelAndRuntimeMocks(t *testing.T) {
	// 1) Encrypted panel HTTP mock forcing V1 -> V2 challenge-response upgrade.
	token := "behavioral-panel-token-999"
	srv, v2Calls := newEncryptedMockPanel(t, token, true, func(path string, payload map[string]any) any {
		return map[string]any{"echoPath": path, "ok": true}
	})
	agentAuthChallengeCache.Lock()
	agentAuthChallengeCache.panels = map[string]*agentAuthChallengePanelState{}
	agentAuthChallengeCache.Unlock()

	var out map[string]any
	cfg := Config{PanelURL: srv.URL, Token: token}
	err := postWithClientToPanelURL(&http.Client{Timeout: 5 * time.Second}, cfg, srv.URL, "/api/agent/ping", map[string]any{"hello": "world"}, &out)
	if err != nil {
		t.Fatalf("V1->V2 negotiated post failed: %v", err)
	}
	if out["echoPath"] != "/api/agent/ping" || v2Calls.Load() < 1 {
		t.Fatalf("expected V2 upgrade & echo, v2Calls=%d out=%v", v2Calls.Load(), out)
	}

	// 2) Local Unix-socket mock GOST control server: additive delta sync + metrics parsing.
	// Use short /tmp dir to stay well under macOS 104-byte Unix socket sun_path limit.
	sockDir, err := os.MkdirTemp("/tmp", "jf-behav-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	gostSock := filepath.Join(sockDir, "gost.sock")
	gostLn, err := net.Listen("unix", gostSock)
	if err != nil {
		t.Fatal(err)
	}
	var gostMu sync.Mutex
	gostState := map[string]any{
		"api":      map[string]any{"addr": gostSock},
		"chains":   []any{},
		"services": []any{},
	}
	var gostOps []string
	gostSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gostMu.Lock()
		defer gostMu.Unlock()
		gostOps = append(gostOps, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/config":
			_ = json.NewEncoder(w).Encode(gostState)
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/config/"):
			col := strings.TrimPrefix(r.URL.Path, "/config/")
			var obj map[string]any
			_ = json.NewDecoder(r.Body).Decode(&obj)
			list, _ := gostState[col].([]any)
			gostState[col] = append(list, obj)
			_, _ = w.Write([]byte(`{"code":0,"msg":"OK"}`))
		default:
			_, _ = w.Write([]byte(`{"code":0,"msg":"OK"}`))
		}
	})}
	go func() { _ = gostSrv.Serve(gostLn) }()
	t.Cleanup(func() { _ = gostSrv.Close(); _ = gostLn.Close() })

	api, closeAPI := localGostAPI(gostSock)
	defer closeAPI()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	liveRaw, err := api.request(ctx, "GET", "", nil)
	if err != nil {
		t.Fatalf("gost readLiveConfig: %v", err)
	}
	var live map[string]any
	_ = json.Unmarshal(liveRaw, &live)
	desired := map[string]any{
		"api":      map[string]any{"addr": gostSock},
		"chains":   []any{map[string]any{"name": "chain-1", "hops": []any{}}},
		"services": []any{map[string]any{"name": "svc-1", "addr": ":18080"}},
	}
	plan, reason, err := planGostDelta(live, desired)
	if err != nil || reason != "" || len(plan) == 0 {
		t.Fatalf("planGostDelta failed: reason=%q err=%v plan=%+v", reason, err, plan)
	}
	if err := applyGostDelta(ctx, api, plan, nil); err != nil {
		t.Fatalf("applyGostDelta failed: %v", err)
	}
	// Verify dependency order: chains posted before services.
	chainIdx, svcIdx := -1, -1
	for i, op := range gostOps {
		if op == "POST /config/chains" {
			chainIdx = i
		}
		if op == "POST /config/services" {
			svcIdx = i
		}
	}
	if chainIdx < 0 || svcIdx < 0 || chainIdx > svcIdx {
		t.Fatalf("expected chains before services, ops=%v", gostOps)
	}

	// Verify parseGostTrafficSnapshot against GOST JSON service status snapshot.
	gostSnapJSON := `{"services":[{"name":"jf-55-tcp","addr":":18080","metadata":{"enableStats":true},"listener":{"type":"tcp"},"status":{"createTime":1700000000,"state":"running","stats":{"inputBytes":4096,"outputBytes":8192,"totalConns":12}}}]}`
	snap, err := parseGostTrafficSnapshot([]byte(gostSnapJSON), []localRuleState{{Port: "18080", ForwardType: "gost", Protocol: "tcp", RuleID: 55}}, "epoch-1")
	if err != nil || snap["18080"].counters.In != 4096 || snap["18080"].counters.Out != 8192 || snap["18080"].counters.Connections != 12 {
		t.Fatalf("parseGostTrafficSnapshot mismatch: snap=%+v err=%v", snap, err)
	}

	// 3) Local Unix-socket mock Realm dynamic endpoint API.
	realmSock := filepath.Join(sockDir, "realm.sock")
	realmLn, err := net.Listen("unix", realmSock)
	if err != nil {
		t.Fatal(err)
	}
	var realmMu sync.Mutex
	realmEps := map[string]realmEndpointSnapshot{}
	realmSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		realmMu.Lock()
		defer realmMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/health":
			_, _ = w.Write([]byte(`{"ok":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/endpoints":
			out := make([]realmEndpointSnapshot, 0, len(realmEps))
			for _, e := range realmEps {
				out = append(out, e)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"endpoints": out})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/endpoints/"):
			id := strings.TrimPrefix(r.URL.Path, "/endpoints/")
			var conf struct{ Listen, Remote string }
			_ = json.NewDecoder(r.Body).Decode(&conf)
			realmEps[id] = realmEndpointSnapshot{ID: id, Listen: conf.Listen, Remote: conf.Remote}
			_, _ = w.Write([]byte(`{"code":0,"ok":true}`))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/endpoints/"):
			delete(realmEps, strings.TrimPrefix(r.URL.Path, "/endpoints/"))
			_, _ = w.Write([]byte(`{"code":0,"ok":true}`))
		}
	})}
	go func() { _ = realmSrv.Serve(realmLn) }()
	t.Cleanup(func() { _ = realmSrv.Close(); _ = realmLn.Close() })

	rAPI, closeRAPI := unixClient(realmSock, false)
	defer closeRAPI()
	if _, err := rAPI.pollGet(ctx, "/health"); err != nil {
		t.Fatalf("realm health: %v", err)
	}
	id := epID(19001, "tcp")
	pl := buildRealmAPIEndpointPayload(id, PortForwardSpec{ListenPort: 19001, TargetHost: "127.0.0.1", TargetPort: 8080, Protocol: "tcp"})
	if _, err := rAPI.request(ctx, "PUT", "/endpoints/"+id, pl); err != nil {
		t.Fatalf("realm putEndpoint: %v", err)
	}
	var epResp realmEndpointsResp
	if !rAPI.getJSON(ctx, "/endpoints", &epResp) || len(epResp.Endpoints) != 1 || epResp.Endpoints[0].ID != id {
		t.Fatalf("realm listEndpoints mismatch: eps=%+v", epResp.Endpoints)
	}
	rAPI.delEP(ctx, id)
	epResp = realmEndpointsResp{}
	if !rAPI.getJSON(ctx, "/endpoints", &epResp) || len(epResp.Endpoints) != 0 {
		t.Fatalf("expected 0 endpoints after delete, got %d", len(epResp.Endpoints))
	}

	// 4) Local mock Rust Dataplane subprocess over JSON-lines stdio.
	if runtime.GOOS != "windows" {
		mockDP := filepath.Join(sockDir, "mock-dp.sh")
		script := "#!/bin/sh\nwhile IFS= read -r line; do\n  case \"$line\" in\n    *\"\\\"op\\\":\\\"snapshot\\\"\"*) printf '{\"type\":\"stats\",\"id\":2,\"ok\":true,\"guards\":[{\"ruleId\":77,\"port\":18081,\"protocol\":\"tcp\",\"tcpReady\":true,\"in\":300,\"out\":600,\"conns\":3,\"epoch\":\"dp-ep-1\"}]}\\n' ;;\n    *) printf '{\"type\":\"ack\",\"id\":1,\"ok\":true}\\n' ;;\n  esac\ndone\n"
		if err := os.WriteFile(mockDP, []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
		dp := &rustDataplaneClient{
			binaryPath:  mockDP,
			pending:     map[uint64]chan rustDataplaneMessage{},
			activeRules: map[string]guardRule{},
		}
		dp.enabled.Store(true)
		t.Cleanup(func() { dp.stop() })
		if _, _, err := dp.call("ping", nil, true); err != nil {
			t.Fatalf("mock dataplane ping failed: %v", err)
		}
		stats := dp.trafficSnapshot([]localRuleState{{Port: "18081", RuleID: 77, ForwardType: "guard"}})
		if stats["18081"].counters.In != 300 || stats["18081"].counters.Out != 600 || !validTrafficByteIdentity(trafficSourceGuardNative, stats["18081"].epoch) {
			t.Fatalf("mock dataplane trafficSnapshot mismatch: %+v", stats)
		}
		dp.stop()
	}
}

func TestBehavioralDNSWatchRotationAndHoldDown(t *testing.T) {
	dnsWatchMu.Lock()
	dnsWatchSnapshot = map[string][]string{}
	dnsWatchCandidates = map[string]dnsWatchCandidate{}
	dnsWatchRetiredSnapshots = map[string]dnsWatchRetiredSnapshot{}
	pendingDNSChanges = nil
	dnsWatchMu.Unlock()

	items := []dnsWatchItem{{Host: "edge.example.com", Scope: "rule", RefID: 42}}
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// Initial discovery establishes baseline without needing confirmation or emitting change.
	if updateDNSWatchWithLookupAt(items, func(string) []string { return []string{"1.1.1.1"} }, t0) {
		t.Fatal("initial discovery should not require confirmation")
	}
	if len(takePendingDNSChanges()) != 0 {
		t.Fatal("initial discovery should not emit dns change")
	}
	// First observation of new IP starts candidate hold-down (returns pendingConfirm=true, emits nothing yet).
	if !updateDNSWatchWithLookupAt(items, func(string) []string { return []string{"2.2.2.2"} }, t0.Add(10*time.Second)) {
		t.Fatal("first observation should enter confirmation hold-down")
	}
	if len(takePendingDNSChanges()) != 0 {
		t.Fatal("unconfirmed observation should not emit change")
	}
	// Flap back to 1.1.1.1 cancels candidate.
	if updateDNSWatchWithLookupAt(items, func(string) []string { return []string{"1.1.1.1"} }, t0.Add(20*time.Second)) {
		t.Fatal("reverting to baseline should clear confirmation")
	}
	// Persistent new IP held past confirmation count & window emits confirmed rotation.
	tStart := t0.Add(30 * time.Second)
	for i := range dnsChangeConfirmations {
		_ = updateDNSWatchWithLookupAt(items, func(string) []string { return []string{"3.3.3.3"} }, tStart.Add(time.Duration(i)*(dnsChangeConfirmationWindow+time.Second)))
	}
	changes := takePendingDNSChanges()
	if len(changes) != 1 || changes[0].Host != "edge.example.com" || len(changes[0].New) != 1 || changes[0].New[0] != "3.3.3.3" {
		t.Fatalf("unexpected dns change report: %+v", changes)
	}
	// Rollback hold-down suppresses immediate flip back to retired 1.1.1.1.
	if updateDNSWatchWithLookupAt(items, func(string) []string { return []string{"1.1.1.1"} }, tStart.Add(time.Duration(dnsChangeConfirmations)*(dnsChangeConfirmationWindow+time.Second)+5*time.Second)) {
		t.Fatal("retired IP should be suppressed during rollback hold-down")
	}
}

func TestBehavioralDurableTrafficCounterPersistenceAcrossRestart(t *testing.T) {
	origDir := trafficStateDir
	trafficStateDir = t.TempDir()
	t.Cleanup(func() {
		trafficStateDir = origDir
		trafficPrevMu.Lock()
		trafficPrevCache = map[string]trafficPrevState{}
		trafficPrevMu.Unlock()
	})
	trafficPrevMu.Lock()
	trafficPrevCache = map[string]trafficPrevState{}
	trafficPrevMu.Unlock()

	id1 := strings.Repeat("a", 64)
	ep1 := strings.Repeat("1", 64)
	if err := ensureTrafficReportIdentity(id1); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(trafficStateDir, "port_8080.rule"), []byte("88\n"), 0644); err != nil {
		t.Fatal(err)
	}
	want := trafficPrevState{ruleID: 88, in: 12345, out: 67890, conns: 9, connSource: trafficSourceGostNative, byteSource: trafficSourceGostNative, byteEpoch: ep1}
	if err := writePrevState("8080", want); err != nil {
		t.Fatal(err)
	}
	// Clear in-memory cache to simulate Agent process restart.
	trafficPrevMu.Lock()
	trafficPrevCache = map[string]trafficPrevState{}
	trafficPrevMu.Unlock()
	if got := readPrevState("8080"); got != want {
		t.Fatalf("persisted baseline mismatch after restart: got %+v want %+v", got, want)
	}

	// Save pending report, recover across restart, and complete atomically.
	pending := pendingTrafficReport{
		Identity: id1, HasRuleTraffic: true, StatCount: 1,
		Payload:   map[string]any{"reportId": newTrafficReportID(), "reportProducerId": trafficReportProducerID(id1), "stats": []any{map[string]any{"ruleId": 88}}},
		Baselines: []persistedTrafficBaseline{{Port: "8080", RuleID: 88, In: 20000, Out: 90000, Conns: 15, ConnSource: trafficSourceGostNative, ByteSource: trafficSourceGostNative, ByteEpoch: ep1}},
	}
	if err := savePendingTrafficReport(pending); err != nil {
		t.Fatal(err)
	}
	loaded, ok, err := loadPendingTrafficReport(id1)
	if err != nil || !ok || loaded.Identity != id1 || len(loaded.Baselines) != 1 {
		t.Fatalf("loadPendingTrafficReport failed: ok=%v err=%v loaded=%+v", ok, err, loaded)
	}
	if err := completePendingTrafficReport(loaded); err != nil {
		t.Fatal(err)
	}
	if _, stillPending, _ := loadPendingTrafficReport(id1); stillPending {
		t.Fatal("pending report should be cleared after completion")
	}
	if got := readPrevState("8080"); got.in != 20000 || got.out != 90000 {
		t.Fatalf("baseline not updated after completion: %+v", got)
	}

	// Identity change wipes old baselines so counters never leak across panels.
	if err := ensureTrafficReportIdentity(strings.Repeat("b", 64)); err != nil {
		t.Fatal(err)
	}
	if got := readPrevState("8080"); got.in != 0 || got.out != 0 {
		t.Fatalf("identity change did not clear old baseline: %+v", got)
	}
}

func TestBehavioralProcessSupervisorAndServiceBatcher(t *testing.T) {
	// 1) managedServiceBatcher coalesces concurrent requests cleanly.
	var batchCalls atomic.Int32
	var seenNames sync.Map
	b := newManagedServiceBatcher(30*time.Millisecond, 16, func(reqs []managedServiceStartRequest) []bool {
		batchCalls.Add(1)
		res := make([]bool, len(reqs))
		for i, r := range reqs {
			seenNames.Store(r.name, true)
			res[i] = true
		}
		return res
	})
	t.Cleanup(func() { close(b.queue) })
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if !b.submit(fmt.Sprintf("svc-%d", idx%3), true, false) {
				t.Errorf("batcher submit %d failed", idx)
			}
		}(i)
	}
	wg.Wait()
	if batchCalls.Load() == 0 {
		t.Fatal("expected at least one batch execution")
	}
	for i := range 3 {
		if _, ok := seenNames.Load(fmt.Sprintf("svc-%d", i)); !ok {
			t.Fatalf("missing coalesced service svc-%d", i)
		}
	}

	// 2) Real subprocess supervision: start, backoff/restart callback, and clean stopAll.
	if runtime.GOOS != "windows" {
		sup := &managedProcessSupervisor{
			processes: map[string]*supervisedProcess{},
			opMu:      map[string]*supervisedOpLock{},
			onRestart: map[string]func(){},
		}
		t.Cleanup(func() { sup.stopAll() })
		restarted := make(chan struct{}, 2)
		sup.setOnRestart("short-job", func() {
			select {
			case restarted <- struct{}{}:
			default:
			}
		})
		if err := sup.startOrUpdate("short-job", "/bin/sh", []string{"-c", "sleep 0.35"}, "sig-1"); err != nil {
			t.Fatalf("supervisor startOrUpdate failed: %v", err)
		}
		if !sup.isActive("short-job") {
			t.Fatal("expected supervised process to be active")
		}
		// Wait briefly for at least one automatic backoff restart or graceful stop.
		select {
		case <-restarted:
		case <-time.After(2 * time.Second):
		}
		sup.stopAll()
		if sup.isActive("short-job") {
			t.Fatal("supervisor stopAll did not deactivate short-job")
		}
	}
}

func TestBehavioralMultiInstanceSlotIsolationAndLock(t *testing.T) {
	tmp := t.TempDir()
	def := deriveAgentInstanceLayout("/etc/justforward-agent/config.json", "https://panel-a.example.com")
	instA := deriveAgentInstanceLayout("/etc/justforward/instances/aabbcc112233/agent/config.json", "https://panel-a.example.com")
	instB := deriveAgentInstanceLayout("/etc/justforward/instances/ddeeff445566/agent/config.json", "https://panel-b.example.com")

	if def.IsNamedSlot || !instA.IsNamedSlot || !instB.IsNamedSlot {
		t.Fatalf("unexpected IsNamedSlot flags: def=%v instA=%v instB=%v", def.IsNamedSlot, instA.IsNamedSlot, instB.IsNamedSlot)
	}
	if instA.SlotKey == instB.SlotKey || instA.StateDir == instB.StateDir || instA.ServiceName == instB.ServiceName {
		t.Fatalf("distinct instances collided in slot layout: A=%+v B=%+v", instA, instB)
	}

	// Exclusive file lock contention and release.
	lockPath := filepath.Join(tmp, "agent.lock")
	lock1, busy, err := acquireAgentInstanceLockFromCandidates([]string{lockPath})
	if err != nil || busy || lock1 == nil {
		t.Fatalf("first lock acquire failed: busy=%v err=%v", busy, err)
	}
	lock2, busy2, err2 := acquireAgentInstanceLockFromCandidates([]string{lockPath})
	if err2 == nil || !busy2 || lock2 != nil {
		t.Fatalf("second concurrent lock should report busy: busy=%v err=%v", busy2, err2)
	}
	if err := lock1.Close(); err != nil {
		t.Fatal(err)
	}
	lock3, busy3, err3 := acquireAgentInstanceLockFromCandidates([]string{lockPath})
	if err3 != nil || busy3 || lock3 == nil {
		t.Fatalf("re-acquire after close failed: busy=%v err=%v", busy3, err3)
	}
	_ = lock3.Close()

	// Remap & iptables ownership isolation for named instance.
	applyAgentInstanceLayout(instB)
	prefixB := jfRuleCommentPrefix
	applyAgentInstanceLayout(instA)
	prefixA := jfRuleCommentPrefix
	t.Cleanup(func() { applyAgentInstanceLayout(def) })
	rawCfg := base64.StdEncoding.EncodeToString([]byte("addr: unix://" + primaryAgentRunDir + "/gost.sock\n"))
	remapped := remapManagedConfigSpec(managedConfigSpec{Path: "/etc/justforward/runtime/gost.yaml", ContentBase64: rawCfg, ServiceName: "justforward-gost"})
	decCfg, _ := base64.StdEncoding.DecodeString(remapped.ContentBase64)
	if !strings.Contains(remapped.Path, instA.SlotKey) || !strings.Contains(string(decCfg), instA.SlotKey) {
		t.Fatalf("expected named instance remap of path & content, got path=%q cfg=%q", remapped.Path, decCfg)
	}
	if !lineBelongsToCurrentInstanceIptables(`-A FORWARD -m comment --comment "` + prefixA + `10:in" -j ACCEPT`) {
		t.Fatal("current instance iptables line should match")
	}
	if lineBelongsToCurrentInstanceIptables(`-A FORWARD -m comment --comment "` + prefixB + `10:in" -j ACCEPT`) {
		t.Fatal("sibling instance iptables line must not match")
	}
}

func TestBehavioralSelfTestAndTCPUDPLinkProbes(t *testing.T) {
	// 1) TCPing & Connect probes against open vs closed loopback port.
	host, openPort, _ := startEchoTCPServer(t, "")
	closedPort := pickFreePort(t, "tcp")

	mOpen := tcpLatencyWithProbes(host, openPort, 2*time.Second, 2)
	if !mOpen.Reachable || mOpen.ProbeSuccesses != 2 || mOpen.LatencyMs < 1 {
		t.Fatalf("open tcp probe unexpected: %+v", mOpen)
	}
	mClosed := tcpLatencyWithProbes(host, closedPort, 500*time.Millisecond, 1)
	if mClosed.Reachable {
		t.Fatalf("closed tcp probe should be unreachable: %+v", mClosed)
	}
	mConnClosed, resolved := connectLatencyDetailed(host, closedPort, 500*time.Millisecond, 1)
	if !mConnClosed.Reachable || resolved == "" {
		t.Fatalf("connect probe should treat ECONNREFUSED on live host as reachable: %+v resolved=%q", mConnClosed, resolved)
	}

	// 2) Loopback TCP & UDP link speed measurement.
	speedTok := strings.Repeat("0123456789abcdef", 4)
	speedTask := linkSpeedTask{TaskID: "ls-1", JobID: "j-1", Token: speedTok, Duration: 1, RateMbps: 20}
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	srvTCPTask := speedTask
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go serveSpeedTCP(ctx, srvTCPTask, c)
		}
	}()
	clientTCPTask := speedTask
	clientTCPTask.Target = tcpLn.Addr().String()
	mTCP, err := runSpeedTCP(ctx, clientTCPTask, "upload", nil)
	if err != nil || mTCP.Bytes == 0 || mTCP.Mbps <= 0 {
		t.Fatalf("runSpeedTCP upload failed: m=%+v err=%v", mTCP, err)
	}

	udpPort := pickFreePort(t, "udp")
	sess := &linkSpeedSession{ctx: ctx, cancel: cancel}
	if err := startSpeedUDPReceiver(sess, speedTask, fmt.Sprintf("127.0.0.1:%d", udpPort)); err != nil {
		t.Fatalf("startSpeedUDPReceiver failed: %v", err)
	}
	defer sess.close()
	clientUDPTask := speedTask
	clientUDPTask.Target = fmt.Sprintf("127.0.0.1:%d", udpPort)
	mUDP, err := runSpeedUDP(ctx, clientUDPTask, "upload", nil)
	if err != nil || mUDP.Bytes == 0 {
		t.Fatalf("runSpeedUDP upload failed: m=%+v err=%v", mUDP, err)
	}

	// 3) handleSelfTest posts signed encrypted result to local mock panel.
	var reported atomic.Bool
	srv, _ := newEncryptedMockPanel(t, "selftest-tok", false, func(path string, payload map[string]any) any {
		if path == "/api/agent/selftest-result" && payload["testId"] != nil && payload["targetReachable"] == true {
			reported.Store(true)
		}
		return map[string]any{"ok": true}
	})
	handleSelfTest(Config{PanelURL: srv.URL, Token: "selftest-tok"}, selfTest{
		TestID: 707, RuleID: 12, ForwardType: "iptables", SourcePort: openPort,
		Protocol: "tcp", Method: "tcp", TargetIP: host, TargetPort: openPort,
	})
	if !reported.Load() {
		t.Fatal("handleSelfTest did not post result to mock panel")
	}
}

func makeTestLinuxELF(arch string, tag byte) []byte {
	elfBytes := make([]byte, 256)
	copy(elfBytes, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	binary.LittleEndian.PutUint16(elfBytes[16:18], 2) // ET_EXEC
	binary.LittleEndian.PutUint16(elfBytes[18:20], mapBool(arch == "arm64", uint16(183), uint16(62)))
	binary.LittleEndian.PutUint32(elfBytes[20:24], 1) // EV_CURRENT
	elfBytes[128] = tag
	return elfBytes
}

func TestBehavioralAgentUpgradeGithubAcceleratorFallbackAndRetry(t *testing.T) {
	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		t.Skipf("unsupported test arch %s", arch)
	}
	agentAsset := "justforward-agent-linux-" + arch
	rtAsset := "gost-" + arch

	prevRepo := upgradeReleaseRepoURL
	prevDest, prevRt, prevRlm, prevDP := upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath, upgradeDataplaneDestPath
	prevRestart := upgradeServiceRestart
	prevSumsTO, prevDirectTO, prevStallTO, prevRetryDelay := upgradeFetchSumsTimeout, upgradeDirectSumsTimeout, upgradeReadStallTimeout, upgradeRetryBaseDelay
	prevProbeTO, prevProbeMax, prevProbeBytes, prevProbeMinBPS := upgradeDirectProbeTimeout, upgradeDirectProbeMaxTotal, upgradeDirectProbeBytes, upgradeDirectProbeMinBPS
	prevFallLow, prevFallWin := upgradeFallbackLowSpeed, upgradeFallbackSpeedWin
	t.Cleanup(func() {
		upgradeReleaseRepoURL = prevRepo
		upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath, upgradeDataplaneDestPath = prevDest, prevRt, prevRlm, prevDP
		upgradeServiceRestart = prevRestart
		upgradeFetchSumsTimeout, upgradeDirectSumsTimeout, upgradeReadStallTimeout, upgradeRetryBaseDelay = prevSumsTO, prevDirectTO, prevStallTO, prevRetryDelay
		upgradeDirectProbeTimeout, upgradeDirectProbeMaxTotal, upgradeDirectProbeBytes, upgradeDirectProbeMinBPS = prevProbeTO, prevProbeMax, prevProbeBytes, prevProbeMinBPS
		upgradeFallbackLowSpeed, upgradeFallbackSpeedWin = prevFallLow, prevFallWin
		clearSelfUpgradeRetryTimer()
		releaseSelfUpgradeLock()
		agentUpgradeHTTPTransport.CloseIdleConnections()
	})

	upgradeServiceRestart = func() error { return nil }
	upgradeFetchSumsTimeout = 250 * time.Millisecond
	upgradeDirectSumsTimeout = 100 * time.Millisecond
	upgradeDirectProbeTimeout = 150 * time.Millisecond
	upgradeDirectProbeMaxTotal = 60 * time.Millisecond
	upgradeReadStallTimeout = 100 * time.Millisecond

	// Subcase 1: Direct GitHub is healthy and fast -> downloads binary directly without using accelerator.
	t.Run("FastDirectGithubSkipsAccelerator", func(t *testing.T) {
		tmp := t.TempDir()
		dest := filepath.Join(tmp, "justforward-agent")
		_ = os.WriteFile(dest, []byte("old-agent"), 0755)
		elfBin := makeTestLinuxELF(arch, 0xC1)
		sum := sha256.Sum256(elfBin)
		sumsText := hex.EncodeToString(sum[:]) + "  " + agentAsset + "\n"

		var sawScriptReq, ghProbeReqs, ghBinReqs, accelBinReqs, sawAuthHeader atomic.Int32
		ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" {
				sawAuthHeader.Add(1)
			}
			if strings.HasSuffix(r.URL.Path, ".sh") {
				sawScriptReq.Add(1)
			}
			if strings.HasSuffix(r.URL.Path, "/SHA256SUMS") {
				_, _ = w.Write([]byte(sumsText))
				return
			}
			if r.Header.Get("Range") != "" {
				ghProbeReqs.Add(1)
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(elfBin)
				return
			}
			ghBinReqs.Add(1)
			_, _ = w.Write(elfBin)
		}))
		defer ghSrv.Close()
		accelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" {
				sawAuthHeader.Add(1)
			}
			if strings.HasSuffix(r.URL.Path, "/"+agentAsset) {
				accelBinReqs.Add(1)
				_, _ = w.Write(elfBin)
				return
			}
			http.NotFound(w, r)
		}))
		defer accelSrv.Close()

		upgradeReleaseRepoURL = ghSrv.URL
		upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath, upgradeDataplaneDestPath = dest, "", "", ""
		if err := performSelfUpgrade(Config{Token: "secret-agent-token"}, &agentUpgrade{ReleaseVersion: "0.1.0", GithubAccelerator: accelSrv.URL + "/"}); err != nil {
			t.Fatalf("expected direct-preferred upgrade to succeed, got err=%v", err)
		}
		if sawScriptReq.Load() != 0 || sawAuthHeader.Load() != 0 {
			t.Fatalf("must not download shell script or leak Authorization header: script=%d auth=%d", sawScriptReq.Load(), sawAuthHeader.Load())
		}
		if ghProbeReqs.Load() != 1 || ghBinReqs.Load() != 1 || accelBinReqs.Load() != 0 {
			t.Fatalf("expected fast direct GitHub to skip accelerator, got probe=%d direct=%d accel=%d", ghProbeReqs.Load(), ghBinReqs.Load(), accelBinReqs.Load())
		}
		if got, _ := os.ReadFile(dest); !bytes.Equal(got, elfBin) {
			t.Fatalf("swapped binary does not match expected ELF")
		}
	})

	// Subcase 1b: Direct GitHub provides SHA256SUMS, but Range probe is slow -> accelerator serves agent ELF without full direct download.
	t.Run("SlowDirectGithubUsesAccelerator", func(t *testing.T) {
		tmp := t.TempDir()
		dest := filepath.Join(tmp, "justforward-agent")
		_ = os.WriteFile(dest, []byte("old-agent"), 0755)
		elfBin := makeTestLinuxELF(arch, 0xC2)
		sum := sha256.Sum256(elfBin)
		sumsText := hex.EncodeToString(sum[:]) + "  " + agentAsset + "\n"

		var ghProbeReqs, ghBinReqs, accelBinReqs atomic.Int32
		ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/SHA256SUMS") {
				_, _ = w.Write([]byte(sumsText))
				return
			}
			if r.Header.Get("Range") != "" {
				ghProbeReqs.Add(1)
				time.Sleep(85 * time.Millisecond)
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(elfBin)
				return
			}
			ghBinReqs.Add(1)
			_, _ = w.Write(elfBin)
		}))
		defer ghSrv.Close()
		accelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/"+agentAsset) {
				accelBinReqs.Add(1)
				_, _ = w.Write(elfBin)
				return
			}
			http.NotFound(w, r)
		}))
		defer accelSrv.Close()

		upgradeReleaseRepoURL = ghSrv.URL
		upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath, upgradeDataplaneDestPath = dest, "", "", ""
		if err := performSelfUpgrade(Config{Token: "secret-agent-token"}, &agentUpgrade{ReleaseVersion: "0.1.0", GithubAccelerator: accelSrv.URL + "/"}); err != nil {
			t.Fatalf("expected accelerated upgrade to succeed when direct is slow, got err=%v", err)
		}
		if ghProbeReqs.Load() != 1 || accelBinReqs.Load() != 1 || ghBinReqs.Load() != 0 {
			t.Fatalf("expected binary download via accelerator only after slow probe, got probe=%d accel=%d direct=%d", ghProbeReqs.Load(), accelBinReqs.Load(), ghBinReqs.Load())
		}
		if got, _ := os.ReadFile(dest); !bytes.Equal(got, elfBin) {
			t.Fatalf("swapped binary does not match expected ELF")
		}
	})

	// Subcase 1c: Direct GitHub Range probe returns hijacked HTML -> rejects direct and uses accelerator.
	t.Run("HijackedDirectProbeUsesAccelerator", func(t *testing.T) {
		tmp := t.TempDir()
		dest := filepath.Join(tmp, "justforward-agent")
		_ = os.WriteFile(dest, []byte("old-agent"), 0755)
		elfBin := makeTestLinuxELF(arch, 0xC3)
		sum := sha256.Sum256(elfBin)
		sumsText := hex.EncodeToString(sum[:]) + "  " + agentAsset + "\n"

		var ghBinReqs, accelBinReqs atomic.Int32
		ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/SHA256SUMS") {
				_, _ = w.Write([]byte(sumsText))
				return
			}
			if r.Header.Get("Range") != "" {
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte("<html>portal</html>"))
				return
			}
			ghBinReqs.Add(1)
			_, _ = w.Write(elfBin)
		}))
		defer ghSrv.Close()
		accelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/"+agentAsset) {
				accelBinReqs.Add(1)
				_, _ = w.Write(elfBin)
				return
			}
			http.NotFound(w, r)
		}))
		defer accelSrv.Close()

		upgradeReleaseRepoURL = ghSrv.URL
		upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath, upgradeDataplaneDestPath = dest, "", "", ""
		if err := performSelfUpgrade(Config{}, &agentUpgrade{ReleaseVersion: "0.1.0", GithubAccelerator: accelSrv.URL}); err != nil {
			t.Fatalf("expected accelerator upgrade after HTML direct probe, got err=%v", err)
		}
		if accelBinReqs.Load() != 1 || ghBinReqs.Load() != 0 {
			t.Fatalf("expected accel=1 direct=0 after HTML probe, got accel=%d direct=%d", accelBinReqs.Load(), ghBinReqs.Load())
		}
	})

	// Subcase 2: Direct GitHub returns HTML sinkhole -> SHA256SUMS and binary both succeed via accelerator fallback without wasting a Range probe.
	t.Run("AcceleratorFallbackWhenDirectGithubBlocked", func(t *testing.T) {
		tmp := t.TempDir()
		dest := filepath.Join(tmp, "justforward-agent")
		_ = os.WriteFile(dest, []byte("old-agent"), 0755)
		elfBin := makeTestLinuxELF(arch, 0xA1)
		sum := sha256.Sum256(elfBin)
		sumsText := hex.EncodeToString(sum[:]) + "  " + agentAsset + "\n"

		var ghProbeReqs, accelSumsReqs, accelBinReqs atomic.Int32
		ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Range") != "" {
				ghProbeReqs.Add(1)
			}
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html>blocked</html>"))
		}))
		defer ghSrv.Close()
		accelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/SHA256SUMS") {
				accelSumsReqs.Add(1)
				_, _ = w.Write([]byte(sumsText))
				return
			}
			if strings.HasSuffix(r.URL.Path, "/"+agentAsset) {
				accelBinReqs.Add(1)
				_, _ = w.Write(elfBin)
				return
			}
			http.NotFound(w, r)
		}))
		defer accelSrv.Close()

		upgradeReleaseRepoURL = ghSrv.URL
		upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath, upgradeDataplaneDestPath = dest, "", "", ""
		if err := performSelfUpgrade(Config{}, &agentUpgrade{ReleaseVersion: "0.1.0", GithubAccelerator: accelSrv.URL}); err != nil {
			t.Fatalf("expected accelerator fallback upgrade to succeed, got err=%v", err)
		}
		if ghProbeReqs.Load() != 0 {
			t.Fatalf("expected 0 direct Range probes when direct SHA256SUMS failed, got %d", ghProbeReqs.Load())
		}
		if accelSumsReqs.Load() != 1 || accelBinReqs.Load() != 1 {
			t.Fatalf("expected SHA256SUMS and binary from accelerator, got sums=%d bin=%d", accelSumsReqs.Load(), accelBinReqs.Load())
		}
		if got, _ := os.ReadFile(dest); !bytes.Equal(got, elfBin) {
			t.Fatalf("swapped binary does not match expected ELF")
		}
	})

	// Subcase 2b: Direct GitHub probe is fast, then full direct download trickles below low-speed floor -> falls back to accelerator and sticks to accelerator for runtime.
	t.Run("FastDirectSlowBodyFallsBackToAcceleratorAndSticksForRuntime", func(t *testing.T) {
		tmp := t.TempDir()
		dest := filepath.Join(tmp, "justforward-agent")
		rtDest := filepath.Join(tmp, "justforward-runtime")
		_ = os.WriteFile(dest, []byte("old-agent"), 0755)
		agentELF := makeTestLinuxELF(arch, 0xA2)
		rtELF := makeTestLinuxELF(arch, 0xA3)
		agentSum := sha256.Sum256(agentELF)
		rtSum := sha256.Sum256(rtELF)
		sumsText := hex.EncodeToString(agentSum[:]) + "  " + agentAsset + "\n" + hex.EncodeToString(rtSum[:]) + "  " + rtAsset + "\n"

		var ghAgentReqs, ghRtReqs, accelAgentReqs, accelRtReqs atomic.Int32
		ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/SHA256SUMS") {
				_, _ = w.Write([]byte(sumsText))
				return
			}
			if r.Header.Get("Range") != "" {
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(agentELF)
				return
			}
			if strings.HasSuffix(r.URL.Path, "/"+rtAsset) {
				ghRtReqs.Add(1)
				_, _ = w.Write(rtELF)
				return
			}
			ghAgentReqs.Add(1)
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			for i := 0; i < len(agentELF); i += 8 {
				if r.Context().Err() != nil {
					return
				}
				end := min(len(agentELF), i+8)
				_, _ = w.Write(agentELF[i:end])
				if flusher != nil {
					flusher.Flush()
				}
				time.Sleep(25 * time.Millisecond)
			}
		}))
		defer ghSrv.Close()
		accelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/"+rtAsset) {
				accelRtReqs.Add(1)
				_, _ = w.Write(rtELF)
				return
			}
			accelAgentReqs.Add(1)
			_, _ = w.Write(agentELF)
		}))
		defer accelSrv.Close()

		prevLow, prevWin := upgradeFallbackLowSpeed, upgradeFallbackSpeedWin
		upgradeFallbackLowSpeed = 64 << 10
		upgradeFallbackSpeedWin = 40 * time.Millisecond
		defer func() { upgradeFallbackLowSpeed, upgradeFallbackSpeedWin = prevLow, prevWin }()

		upgradeReleaseRepoURL = ghSrv.URL
		upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath, upgradeDataplaneDestPath = dest, rtDest, "", ""
		err := performSelfUpgrade(Config{}, &agentUpgrade{ReleaseVersion: "0.1.0", GithubAccelerator: accelSrv.URL})
		if runtime.GOOS != "linux" {
			if err != nil {
				t.Fatalf("expected low-speed direct fallback to accelerator to succeed, got err=%v", err)
			}
		} else if err != nil && !strings.Contains(err.Error(), "self-check failed for "+rtAsset) {
			t.Fatalf("unexpected upgrade error on linux: %v", err)
		}
		if ghAgentReqs.Load() != 1 || accelAgentReqs.Load() != 1 {
			t.Fatalf("expected ghAgent=1 accelAgent=1, got gh=%d accel=%d", ghAgentReqs.Load(), accelAgentReqs.Load())
		}
		if ghRtReqs.Load() != 0 || accelRtReqs.Load() != 1 {
			t.Fatalf("expected subsequent runtime download to stick to accelerator, got ghRt=%d accelRt=%d", ghRtReqs.Load(), accelRtReqs.Load())
		}
	})

	// Subcase 3: Direct probe is slow -> accelerator chosen, stalls mid-stream -> stall timeout falls back to direct GitHub and skips broken accelerator for runtime.
	t.Run("AcceleratorStallFallsBackToDirectAndSkipsForRuntime", func(t *testing.T) {
		tmp := t.TempDir()
		dest := filepath.Join(tmp, "justforward-agent")
		rtDest := filepath.Join(tmp, "justforward-runtime")
		_ = os.WriteFile(dest, []byte("old-agent"), 0755)
		agentELF := makeTestLinuxELF(arch, 0xB1)
		rtELF := makeTestLinuxELF(arch, 0xB2)
		agentSum := sha256.Sum256(agentELF)
		rtSum := sha256.Sum256(rtELF)
		sumsText := hex.EncodeToString(agentSum[:]) + "  " + agentAsset + "\n" + hex.EncodeToString(rtSum[:]) + "  " + rtAsset + "\n"

		var accelAgentReqs, accelRtReqs, ghAgentReqs, ghRtReqs atomic.Int32
		ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/SHA256SUMS") {
				_, _ = w.Write([]byte(sumsText))
				return
			}
			if r.Header.Get("Range") != "" {
				time.Sleep(85 * time.Millisecond)
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(agentELF)
				return
			}
			if strings.HasSuffix(r.URL.Path, "/"+rtAsset) {
				ghRtReqs.Add(1)
				_, _ = w.Write(rtELF)
				return
			}
			ghAgentReqs.Add(1)
			_, _ = w.Write(agentELF)
		}))
		defer ghSrv.Close()
		accelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/"+rtAsset) {
				accelRtReqs.Add(1)
				http.Error(w, "stalled", http.StatusBadGateway)
				return
			}
			accelAgentReqs.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(agentELF[:16])
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-r.Context().Done()
		}))
		defer accelSrv.Close()

		upgradeReleaseRepoURL = ghSrv.URL
		upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath, upgradeDataplaneDestPath = dest, rtDest, "", ""
		err := performSelfUpgrade(Config{}, &agentUpgrade{ReleaseVersion: "0.1.0", GithubAccelerator: accelSrv.URL})
		if runtime.GOOS != "linux" {
			if err != nil {
				t.Fatalf("expected stall fallback upgrade to succeed, got err=%v", err)
			}
		} else if err != nil && !strings.Contains(err.Error(), "self-check failed for "+rtAsset) {
			t.Fatalf("unexpected upgrade error on linux: %v", err)
		}
		if accelAgentReqs.Load() != 1 || ghAgentReqs.Load() != 1 {
			t.Fatalf("expected accelAgent=1 ghAgent=1, got accel=%d gh=%d", accelAgentReqs.Load(), ghAgentReqs.Load())
		}
		if accelRtReqs.Load() != 0 || ghRtReqs.Load() != 1 {
			t.Fatalf("expected direct GitHub to serve runtime without retrying broken accelerator, got accelRt=%d ghRt=%d", accelRtReqs.Load(), ghRtReqs.Load())
		}
	})

	// Subcase 4: Direct probe is slow -> tampered/HTML accelerator binary fails SHA-256 verification and falls back to direct GitHub.
	t.Run("AcceleratorBadMirrorFallsBackToDirect", func(t *testing.T) {
		tmp := t.TempDir()
		dest := filepath.Join(tmp, "justforward-agent")
		_ = os.WriteFile(dest, []byte("old-agent"), 0755)
		elfBin := makeTestLinuxELF(arch, 0xD1)
		sum := sha256.Sum256(elfBin)
		sumsText := hex.EncodeToString(sum[:]) + "  " + agentAsset + "\n"

		var accelReqs, ghBinReqs atomic.Int32
		ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/SHA256SUMS") {
				_, _ = w.Write([]byte(sumsText))
				return
			}
			if r.Header.Get("Range") != "" {
				time.Sleep(85 * time.Millisecond)
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(elfBin)
				return
			}
			ghBinReqs.Add(1)
			_, _ = w.Write(elfBin)
		}))
		defer ghSrv.Close()
		accelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			accelReqs.Add(1)
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html>mirror error</html>"))
		}))
		defer accelSrv.Close()

		upgradeReleaseRepoURL = ghSrv.URL
		upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath, upgradeDataplaneDestPath = dest, "", "", ""
		if err := performSelfUpgrade(Config{}, &agentUpgrade{ReleaseVersion: "0.1.0", GithubAccelerator: accelSrv.URL}); err != nil {
			t.Fatalf("expected direct fallback after bad mirror to succeed, got err=%v", err)
		}
		if accelReqs.Load() != 1 || ghBinReqs.Load() != 1 {
			t.Fatalf("expected accel=1 ghBin=1, got accel=%d ghBin=%d", accelReqs.Load(), ghBinReqs.Load())
		}
		if got, _ := os.ReadFile(dest); !bytes.Equal(got, elfBin) {
			t.Fatalf("swapped binary does not match direct GitHub ELF")
		}
	})

	// Subcase 5: Slow multi-chunk stream whose total duration exceeds upgradeReadStallTimeout succeeds because each chunk resets stall timer.
	t.Run("MultiChunkSlowStreamExceedingStallWindowSucceeds", func(t *testing.T) {
		tmp := t.TempDir()
		dest := filepath.Join(tmp, "justforward-agent")
		_ = os.WriteFile(dest, []byte("old-agent"), 0755)
		elfBin := makeTestLinuxELF(arch, 0xE1)
		sum := sha256.Sum256(elfBin)
		sumsText := hex.EncodeToString(sum[:]) + "  " + agentAsset + "\n"

		ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/SHA256SUMS") {
				_, _ = w.Write([]byte(sumsText))
				return
			}
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			chunks := 6
			step := max(1, (len(elfBin)+chunks-1)/chunks)
			for off := 0; off < len(elfBin); off += step {
				if off > 0 {
					time.Sleep(25 * time.Millisecond)
				}
				end := min(len(elfBin), off+step)
				_, _ = w.Write(elfBin[off:end])
				if flusher != nil {
					flusher.Flush()
				}
			}
		}))
		defer ghSrv.Close()

		prevStall := upgradeReadStallTimeout
		upgradeReadStallTimeout = 80 * time.Millisecond
		defer func() { upgradeReadStallTimeout = prevStall }()

		upgradeReleaseRepoURL = ghSrv.URL
		upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath, upgradeDataplaneDestPath = dest, "", "", ""
		if err := performSelfUpgrade(Config{}, &agentUpgrade{ReleaseVersion: "0.1.0"}); err != nil {
			t.Fatalf("expected slow multi-chunk stream exceeding stall window to succeed, got err=%v", err)
		}
		if got, _ := os.ReadFile(dest); !bytes.Equal(got, elfBin) {
			t.Fatalf("swapped binary does not match slow-streamed ELF")
		}
	})

	// Subcase 6: Transient upgrade failure releases lock and triggers retry heartbeat wake.
	t.Run("FailureSchedulesRetryHeartbeatWake", func(t *testing.T) {
		failSrv := httptest.NewServer(http.NotFoundHandler())
		defer failSrv.Close()
		upgradeReleaseRepoURL = failSrv.URL
		upgradeRetryBaseDelay = 40 * time.Millisecond
		clearSelfUpgradeRetryTimer()
		releaseSelfUpgradeLock()
		for {
			select {
			case <-heartbeatWakeCh:
			default:
				goto drained
			}
		}
	drained:
		selfUpgrade(Config{}, &agentUpgrade{TargetVersion: "9.9.8", ReleaseVersion: "9.9.8", GithubAccelerator: failSrv.URL})
		select {
		case <-heartbeatWakeCh:
		case <-time.After(2 * time.Second):
			t.Fatal("expected selfUpgrade failure to schedule a heartbeat retry wake")
		}
		if atomic.LoadInt32(&upgradeStarted) != 0 {
			t.Fatal("expected self-upgrade lock to be released after failure")
		}
	})

	// Subcase 7: isProcessTerminatedBySIGTERM detects SIGTERM exits (systemd self-restart race) without matching other failures.
	t.Run("IsProcessTerminatedBySIGTERM", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("unix signal semantics")
		}
		if isProcessTerminatedBySIGTERM(nil) || isProcessTerminatedBySIGTERM(context.DeadlineExceeded) {
			t.Fatal("non-signal error must not match SIGTERM")
		}
		if err := exec.Command("sh", "-c", "exit 1").Run(); isProcessTerminatedBySIGTERM(err) {
			t.Fatalf("exit status 1 must not match SIGTERM: %v", err)
		}
		if err := exec.Command("sh", "-c", "kill -TERM $$").Run(); !isProcessTerminatedBySIGTERM(err) {
			t.Fatalf("expected SIGTERM child exit to match isProcessTerminatedBySIGTERM, got err=%v", err)
		}
		if err := exec.Command("sh", "-c", "kill -KILL $$").Run(); isProcessTerminatedBySIGTERM(err) {
			t.Fatalf("SIGKILL child exit must not match SIGTERM: %v", err)
		}
	})
}

func TestForwardingStabilityRegressions(t *testing.T) {
	// 1. protocolGuardServer must preserve TCP half-close (CloseWrite) so backends
	// can finish streaming responses after client sends FIN.
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	defer backendLn.Close()
	go func() {
		conn, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req, err := io.ReadAll(conn)
		if err != nil {
			return
		}
		_, _ = conn.Write(append([]byte("HALFCLOSE:"), req...))
	}()
	bh, bpStr, _ := net.SplitHostPort(backendLn.Addr().String())
	bp, _ := strconv.Atoi(bpStr)
	guardPort := pickFreePort(t, "tcp")
	rule := guardRule{RuleID: 99101, ListenPort: guardPort, BindAddress: "127.0.0.1", TargetIP: bh, TargetPort: bp, Protocol: "tcp", Policy: protocolPolicy{BlockHTTP: true}}
	startProtocolGuard(Config{}, rule)
	defer stopProtocolGuard(guardID(rule))
	cli, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", guardPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial guard: %v", err)
	}
	defer cli.Close()
	if _, err := cli.Write([]byte("raw-payload")); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if err := cli.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	_ = cli.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp, err := io.ReadAll(cli)
	if err != nil || string(resp) != "HALFCLOSE:raw-payload" {
		t.Fatalf("expected full half-close response, got %q err=%v", string(resp), err)
	}

	// 2. prepareGostAPIPayload converts struct duration strings (failTimeout) to int64 ns
	// while preserving string metadata values (e.g. metadata.ttl = "120s").
	rawObj := map[string]any{
		"name": "jf-1-udp",
		"listener": map[string]any{
			"type":     "udp",
			"metadata": map[string]any{"ttl": "120s", "readQueueSize": "1024"},
		},
		"forwarder": map[string]any{
			"selector": map[string]any{"strategy": "round", "maxFails": 3, "failTimeout": "15s"},
		},
	}
	prepared := prepareGostAPIPayload(rawObj).(map[string]any)
	sel := prepared["forwarder"].(map[string]any)["selector"].(map[string]any)
	if sel["failTimeout"] != int64(15*time.Second) {
		t.Fatalf("expected failTimeout int64(%d), got %T(%v)", int64(15*time.Second), sel["failTimeout"], sel["failTimeout"])
	}
	meta := prepared["listener"].(map[string]any)["metadata"].(map[string]any)
	if meta["ttl"] != "120s" {
		t.Fatalf("expected metadata.ttl to stay string \"120s\", got %T(%v)", meta["ttl"], meta["ttl"])
	}

	// 3. planGostDelta must repair a single closed/failed service via per-service PUT
	// instead of rejecting incremental sync with "unhealthy-listener".
	liveCfg := map[string]any{
		"services": []any{
			map[string]any{"name": "svc-healthy", "addr": ":10001", "status": map[string]any{"state": "running"}},
			map[string]any{"name": "svc-broken", "addr": ":10002", "status": map[string]any{"state": "failed"}},
		},
	}
	desCfg := map[string]any{
		"services": []any{
			map[string]any{"name": "svc-healthy", "addr": ":10001"},
			map[string]any{"name": "svc-broken", "addr": ":10002"},
		},
	}
	ops, reason, err := planGostDelta(liveCfg, desCfg)
	if err != nil || reason != "" {
		t.Fatalf("expected incremental per-service repair, got reason=%q err=%v", reason, err)
	}
	if len(ops) != 1 || ops[0].method != "PUT" || ops[0].col != "services" || ops[0].name != "svc-broken" {
		t.Fatalf("expected single PUT services/svc-broken, got %+v", ops)
	}

	// 4. normalizedGostValue must keep chain dialer/connector type diffs while still
	// normalizing default forwarder node tcp/udp hints.
	chainA := map[string]any{"name": "c1", "hops": []any{map[string]any{"nodes": []any{map[string]any{"name": "n1", "dialer": map[string]any{"type": "tcp"}}}}}}
	chainB := map[string]any{"name": "c1", "hops": []any{map[string]any{"nodes": []any{map[string]any{"name": "n1", "dialer": map[string]any{"type": "udp"}}}}}}
	if reflect.DeepEqual(normalizedGostValue(chainA), normalizedGostValue(chainB)) {
		t.Fatal("normalizedGostValue must not erase chain node dialer type differences")
	}

	// 5. QUIC/KCP/DTLS GOST listeners must map to UDP instead of TCP.
	for _, proto := range []string{"quic", "kcp", "dtls", "udp", "rudp"} {
		if got := normalizeRuntimeProtocol(proto); got != "udp" {
			t.Fatalf("normalizeRuntimeProtocol(%q) = %q, want udp", proto, got)
		}
		if got := gostRuntimeListenProtocol("gost-tunnel-exit", proto); got != "udp" {
			t.Fatalf("gostRuntimeListenProtocol(exit, %q) = %q, want udp", proto, got)
		}
	}

	// 6. desiredActionLocalRuntimeReady must return true when matching failoverProxy is active.
	foPort := pickFreePort(t, "tcp")
	foSpec := failoverSpec{Enabled: true, ListenPort: foPort, BindAddress: "127.0.0.1", Protocol: "tcp", Strategy: "fallback", Targets: []failoverTarget{{bh, bp}, {bh, bp + 1}}}
	if !startFailoverProxy(99102, foPort, foSpec, nil) {
		t.Fatal("startFailoverProxy failed")
	}
	defer stopFailoverProxy(99102, foPort)
	if !desiredActionLocalRuntimeReady(action{Op: "apply", RuleID: 99102, SourcePort: foPort, Protocol: "tcp", ForwardType: "other", KnownRunning: true, Failover: &foSpec}) {
		t.Fatal("desiredActionLocalRuntimeReady returned false for active matching failoverProxy")
	}

	// 7. connectionLimitPlan must evaluate `ct state new` before `ct count over`.
	plan := connectionLimitPlan([]connectionLimitSpec{{UserID: 7, MaxConnections: 50, TCPPorts: []int{8080}}}, connectionLimitSnapshot{})
	if !strings.Contains(plan, "ct state new ct count over 50") {
		t.Fatalf("expected `ct state new ct count over 50` ordering in plan:\n%s", plan)
	}
}

func TestBehavioralP0StreamStabilityRegressions(t *testing.T) {
	// 1. collectRealmTomlFirewallPorts must parse inline per-endpoint `network = { use_udp = true }`
	// so UFW/firewalld allow Realm tunnel UDP ports instead of silently dropping 100% of UDP packets.
	tomlCfg := `[network]
no_tcp = false
use_udp = false

[[endpoints]]
id = "jf-exit-20443"
listen = "[::0]:20443"
remote = "127.0.0.1:443"
network = { use_udp = false, accept_proxy = true }

[[endpoints]]
id = "jf-exit-20444"
listen = "[::0]:20444"
remote = "127.0.0.1:444"
network = { use_udp = true, failover = true }
# use_udp = false comment must be ignored

[[endpoints]]
id = "jf-exit-20445"
listen = "[::0]:20445"
remote = "127.0.0.1:445"
network = { use_udp = true, no_tcp = true }
`
	gotPorts := map[string]bool{}
	collectRealmTomlFirewallPorts(tomlCfg, "tcp", func(port int, proto string) {
		for _, p := range expandForwardProtocols(proto) {
			gotPorts[fmt.Sprintf("%s:%d", p, port)] = true
		}
	})
	for _, want := range []string{"tcp:20443", "tcp:20444", "udp:20444", "udp:20445"} {
		if !gotPorts[want] {
			t.Fatalf("missing firewall port %s in %v", want, gotPorts)
		}
	}
	for _, forbid := range []string{"udp:20443", "tcp:20445"} {
		if gotPorts[forbid] {
			t.Fatalf("unexpected firewall port %s in %v", forbid, gotPorts)
		}
	}

	// 2. Overlapping CDN rotating DNS subsets must NOT trigger dnsChanged or forceReconcile.
	dnsWatchMu.Lock()
	dnsWatchSnapshot = map[string][]string{}
	dnsWatchCandidates = map[string]dnsWatchCandidate{}
	dnsWatchRetiredSnapshots = map[string]dnsWatchRetiredSnapshot{}
	pendingDNSChanges = nil
	dnsWatchMu.Unlock()
	items := []dnsWatchItem{{Host: "cdn.example.com", Scope: "rule", RefID: 99}}
	t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	_ = updateDNSWatchWithLookupAt(items, func(string) []string { return []string{"1.1.1.1", "1.1.1.2"} }, t0)
	if updateDNSWatchWithLookupAt(items, func(string) []string { return []string{"1.1.1.2", "1.1.1.3"} }, t0.Add(30*time.Second)) {
		t.Fatal("overlapping CDN DNS subset should not enter change confirmation")
	}
	if len(takePendingDNSChanges()) != 0 {
		t.Fatal("overlapping CDN DNS subset must not emit dnsChanged")
	}

	// 3. guardRoutingSignature must reflect BackupTargets changes, and resolvePortForwardSpec
	// must default ProxyProtocolVersion to 1 (matching Drizzle, TS, and Rust).
	g1 := guardRule{RuleID: 1, ListenPort: 8000, TargetIP: "1.1.1.1", TargetPort: 80, Protocol: "tcp"}
	g2 := g1
	g2.BackupTargets = []guardBackupTarget{{TargetIP: "2.2.2.2", TargetPort: 80}}
	if guardRoutingSignature(g1) == guardRoutingSignature(g2) {
		t.Fatal("guardRoutingSignature must change when BackupTargets changes")
	}
	spec, ok, err := resolvePortForwardSpec(action{
		ForwardType: "realm", SourcePort: 8080, TargetIP: "1.1.1.1", TargetPort: 443, Protocol: "tcp",
	}, true)
	if !ok || err != nil || spec.ProxyProtocolVersion != 1 {
		t.Fatalf("resolvePortForwardSpec proxyProtocolVersion default = %d (ok=%v err=%v), want 1", spec.ProxyProtocolVersion, ok, err)
	}

	// 4. hasTrackedRealmCoverage must require BOTH tcp and udp when checking proto="both".
	realmRuntimeMu.Lock()
	origTracked := maps.Clone(realmDynamicEndpoints)
	realmDynamicEndpoints = map[string]PortForwardSpec{
		epID(28888, "tcp"): {ListenPort: 28888, Protocol: "tcp"},
	}
	tcpOnlyCoversBoth := hasTrackedRealmCoverage(28888, "both")
	realmDynamicEndpoints[epID(28888, "udp")] = PortForwardSpec{ListenPort: 28888, Protocol: "udp"}
	bothCoversBoth := hasTrackedRealmCoverage(28888, "both")
	realmDynamicEndpoints = origTracked
	realmRuntimeMu.Unlock()
	if tcpOnlyCoversBoth || !bothCoversBoth {
		t.Fatalf("hasTrackedRealmCoverage mismatch: tcpOnly=%v both=%v", tcpOnlyCoversBoth, bothCoversBoth)
	}

	// 5. failoverProxy half-close drain timer must reset on active transfer progress instead of
	// cutting off active streams after a wall-clock timeout.
	origDrain := failoverHalfCloseDrainTimeoutOverride.Swap(int64(80 * time.Millisecond))
	t.Cleanup(func() { failoverHalfCloseDrainTimeoutOverride.Store(origDrain) })

	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	go func() {
		conn, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.ReadAll(conn)
		for range 5 {
			time.Sleep(35 * time.Millisecond)
			if _, err := conn.Write([]byte("OK!")); err != nil {
				return
			}
		}
	}()
	foPort := pickFreePort(t, "tcp")
	bPort := backendLn.Addr().(*net.TCPAddr).Port
	foSpec := failoverSpec{
		Enabled: true, ListenPort: foPort, BindAddress: "127.0.0.1", Protocol: "tcp", Strategy: "fallback",
		Targets: []failoverTarget{{TargetIP: "127.0.0.1", TargetPort: bPort}, {TargetIP: "127.0.0.1", TargetPort: bPort}},
	}
	if !startFailoverProxy(99103, foPort, foSpec, nil) {
		t.Fatal("startFailoverProxy failed")
	}
	defer stopFailoverProxy(99103, foPort)

	cli, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", foPort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if _, err := cli.Write([]byte("req")); err != nil {
		t.Fatal(err)
	}
	if tc, ok := cli.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	resp, err := io.ReadAll(cli)
	if err != nil {
		t.Fatalf("failoverProxy half-close active stream failed: %v", err)
	}
	if string(resp) != "OK!OK!OK!OK!OK!" {
		t.Fatalf("failoverProxy half-close truncated response: got %q, want %q", string(resp), "OK!OK!OK!OK!OK!")
	}
}

func TestBehavioralPingTCPFallbackAndStrictHostTraffic(t *testing.T) {
	// 1. normalizeProbeMethod maps ping_tcp / icmp_tcp / icmp to ping_tcp.
	if got := normalizeProbeMethod("tunnel", "ping_tcp", "", 443); got != "ping_tcp" {
		t.Fatalf("normalizeProbeMethod(ping_tcp) = %q, want ping_tcp", got)
	}
	if got := normalizeProbeMethod("tunnel", "icmp_tcp", "", 443); got != "ping_tcp" {
		t.Fatalf("normalizeProbeMethod(icmp_tcp) = %q, want ping_tcp", got)
	}
	if got := normalizeProbeMethod("tunnel", "", "ping_tcp", 443); got != "ping_tcp" {
		t.Fatalf("normalizeProbeMethod(proto=ping_tcp) = %q, want ping_tcp", got)
	}

	// 2. connectTCPFallbackDetailed succeeds on a live loopback listener and on a refused loopback port (real RTT, no UDP fake 1ms).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	livePort := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	defer ln.Close()

	liveRes, _ := connectTCPFallbackDetailed("127.0.0.1", livePort, 1*time.Second, 2)
	if !liveRes.Reachable || liveRes.ProbeSuccesses <= 0 || liveRes.LatencyMs <= 0 {
		t.Fatalf("expected live TCP fallback probe reachable, got %+v", liveRes)
	}

	closedPort := pickFreePort(t, "tcp")
	rstRes, _ := connectTCPFallbackDetailed("127.0.0.1", closedPort, 1*time.Second, 1)
	if !rstRes.Reachable || rstRes.ProbeSuccesses <= 0 {
		t.Fatalf("expected closed loopback port RST to count as reachable RTT, got %+v", rstRes)
	}

	// Unroutable target with short timeout must NOT return a fake reachable UDP result.
	// On macOS, use unconfigured loopback alias 127.254.254.254 so local transparent TUN proxies
	// do not intercept RFC 5737 TEST-NET-1 with an instant synthetic SYN-ACK.
	deadHost := "192.0.2.1"
	if runtime.GOOS == "darwin" {
		deadHost = "127.254.254.254"
	}
	deadRes, _ := connectTCPFallbackDetailed(deadHost, 65432, 120*time.Millisecond, 1)
	if deadRes.Reachable || deadRes.ProbeSuccesses != 0 {
		t.Fatalf("expected dead host connectTCPFallbackDetailed to be unreachable, got %+v", deadRes)
	}

	// 3. strictHostTrafficReporting switches idle host traffic reporting interval from 5m to 30s.
	origStrict := strictHostTrafficReporting.Load()
	t.Cleanup(func() { setStrictHostTrafficReporting(origStrict) })
	setStrictHostTrafficReporting(false)
	if got := hostTrafficReportInterval(); got != idleHostTrafficReportEvery {
		t.Fatalf("idle hostTrafficReportInterval = %v, want %v", got, idleHostTrafficReportEvery)
	}
	setStrictHostTrafficReporting(true)
	if got := hostTrafficReportInterval(); got != steadyTrafficReportEvery {
		t.Fatalf("strict hostTrafficReportInterval = %v, want %v", got, steadyTrafficReportEvery)
	}
}

func TestBehavioralGostServiceStatsFastPathAndDataplaneUpgrade(t *testing.T) {
	// 1. gostNativeTrafficSnapshot prefers GET /config/service-stats over a pooled keep-alive Unix socket,
	//    and transparently falls back to GET /config when /config/service-stats returns 404.
	sockDir, err := os.MkdirTemp("/tmp", "jf-gstat-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	origGostDir := gostAPIDir
	gostAPIDir = sockDir
	t.Cleanup(func() {
		closePooledUnixClientsForSocket(filepath.Join(sockDir, runtimeServiceName+".sock"))
		gostAPIDir = origGostDir
	})

	const snapPayload = `{"services":[{"name":"jf-77-tcp","addr":":19077","metadata":{"enableStats":true},"listener":{"type":"tcp"},"status":{"createTime":1700000100,"state":"ready","stats":{"inputBytes":1234,"outputBytes":5678,"totalConns":9}}}]}`
	states := []localRuleState{{Port: "19077", RuleID: 77, ForwardType: "gost", Protocol: "tcp"}}

	// Subcase 1a: /config/service-stats supported + keep-alive connection reuse.
	sockPath := filepath.Join(sockDir, runtimeServiceName+".sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	var fastReqs, fullReqs, acceptedConns atomic.Int32
	srv := &http.Server{
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateNew {
				acceptedConns.Add(1)
			}
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/config/service-stats":
				fastReqs.Add(1)
				_, _ = w.Write([]byte(snapPayload))
			case "/config":
				fullReqs.Add(1)
				_, _ = w.Write([]byte(snapPayload))
			default:
				http.NotFound(w, r)
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()

	s1 := gostNativeTrafficSnapshot(states)
	s2 := gostNativeTrafficSnapshot(states)
	_ = srv.Close()
	closePooledUnixClientsForSocket(sockPath)
	_ = os.Remove(sockPath)

	if len(s1) != 1 || s1["19077"].counters.In != 1234 || s1["19077"].counters.Out != 5678 || s1["19077"].counters.Connections != 9 {
		t.Fatalf("unexpected fast-path GOST snapshot: %+v", s1)
	}
	if len(s2) != 1 || fastReqs.Load() != 2 || fullReqs.Load() != 0 {
		t.Fatalf("expected 2 /config/service-stats calls and 0 /config calls, got fast=%d full=%d", fastReqs.Load(), fullReqs.Load())
	}
	if acceptedConns.Load() != 1 {
		t.Fatalf("expected pooled Unix keep-alive transport to reuse 1 connection, got %d", acceptedConns.Load())
	}

	// Subcase 1b: Legacy runtime returning 404 on /config/service-stats falls back to /config and remembers unsupported status.
	time.Sleep(5 * time.Millisecond)
	ln2, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	var legacyFastReqs, legacyFullReqs atomic.Int32
	srv2 := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/config/service-stats":
				legacyFastReqs.Add(1)
				http.NotFound(w, r)
			case "/config":
				legacyFullReqs.Add(1)
				_, _ = w.Write([]byte(snapPayload))
			default:
				http.NotFound(w, r)
			}
		}),
	}
	go func() { _ = srv2.Serve(ln2) }()
	ls1 := gostNativeTrafficSnapshot(states)
	ls2 := gostNativeTrafficSnapshot(states)
	_ = srv2.Close()
	closePooledUnixClientsForSocket(sockPath)

	if len(ls1) != 1 || len(ls2) != 1 || ls1["19077"].counters.In != 1234 {
		t.Fatalf("legacy /config fallback failed: ls1=%+v ls2=%+v", ls1, ls2)
	}
	if legacyFastReqs.Load() != 1 || legacyFullReqs.Load() != 2 {
		t.Fatalf("expected 1 probe to /service-stats and 2 calls to /config, got fast=%d full=%d", legacyFastReqs.Load(), legacyFullReqs.Load())
	}

	// 2. performSelfUpgrade downloads, SHA-256 verifies, and swaps justforward-dataplane-linux-<arch> when present in SHA256SUMS.
	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		return
	}
	agentAsset := "justforward-agent-linux-" + arch
	dpAsset := "justforward-dataplane-linux-" + arch
	agentELF := makeTestLinuxELF(arch, 0xA1)
	dpELF := makeTestLinuxELF(arch, 0xD2)
	usingRealDataplaneELF := false
	if runtime.GOOS == "linux" {
		for _, candidate := range []string{
			strings.TrimSpace(os.Getenv("JUSTFORWARD_DATAPLANE_BIN")),
			filepath.Join("..", "dataplane", "target", "release", "justforward-dataplane"),
		} {
			if candidate == "" {
				continue
			}
			if raw, rerr := os.ReadFile(candidate); rerr == nil && verifyLinuxELFBinary(raw, arch) == nil {
				dpELF = raw
				usingRealDataplaneELF = true
				break
			}
		}
	}
	agentSum := sha256.Sum256(agentELF)
	dpSum := sha256.Sum256(dpELF)
	sumsText := fmt.Sprintf("%s  %s\n%s  %s\n", hex.EncodeToString(agentSum[:]), agentAsset, hex.EncodeToString(dpSum[:]), dpAsset)

	tmp := t.TempDir()
	agentDest := filepath.Join(tmp, "justforward-agent")
	dpDest := filepath.Join(tmp, "justforward-dataplane")
	_ = os.WriteFile(agentDest, []byte("old-agent"), 0755)
	_ = os.WriteFile(dpDest, []byte("old-dp"), 0755)

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/SHA256SUMS"):
			_, _ = w.Write([]byte(sumsText))
		case strings.HasSuffix(r.URL.Path, "/"+agentAsset):
			_, _ = w.Write(agentELF)
		case strings.HasSuffix(r.URL.Path, "/"+dpAsset):
			_, _ = w.Write(dpELF)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghSrv.Close()

	prevRepo := upgradeReleaseRepoURL
	prevDest, prevRt, prevRlm, prevDp := upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath, upgradeDataplaneDestPath
	prevRestart := upgradeServiceRestart
	t.Cleanup(func() {
		upgradeReleaseRepoURL = prevRepo
		upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath, upgradeDataplaneDestPath = prevDest, prevRt, prevRlm, prevDp
		upgradeServiceRestart = prevRestart
		clearSelfUpgradeRetryTimer()
		releaseSelfUpgradeLock()
		agentUpgradeHTTPTransport.CloseIdleConnections()
	})
	upgradeReleaseRepoURL = ghSrv.URL
	upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath, upgradeDataplaneDestPath = agentDest, "", "", dpDest
	upgradeServiceRestart = func() error { return nil }

	err = performSelfUpgrade(Config{}, &agentUpgrade{ReleaseVersion: "0.2.0"})
	if runtime.GOOS == "linux" && !usingRealDataplaneELF {
		if err == nil || !strings.Contains(err.Error(), "self-check failed for "+dpAsset) {
			t.Fatalf("expected synthetic dataplane ELF to reach linux self-check, got err=%v", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("performSelfUpgrade with dataplane asset failed: %v", err)
	}
	gotDP, err := os.ReadFile(dpDest)
	if err != nil || !bytes.Equal(gotDP, dpELF) {
		t.Fatalf("expected upgraded dataplane ELF at %s, err=%v len=%d", dpDest, err, len(gotDP))
	}
}

func TestBehavioralIPv6ForwardingPreservesRA(t *testing.T) {
	setupFakeConf := func(t *testing.T, fwd string) string {
		t.Helper()
		dir := t.TempDir()
		for iface, files := range map[string]map[string]string{
			"all":      {"forwarding": fwd, "accept_ra": "1"},
			"default":  {"accept_ra": "1"},
			"lo":       {"accept_ra": "1"},
			"eth0":     {"accept_ra": "1"},
			"eth0.100": {"accept_ra": "1"},
			"eth1":     {"accept_ra": "0"},
		} {
			d := filepath.Join(dir, iface)
			if err := os.MkdirAll(d, 0755); err != nil {
				t.Fatal(err)
			}
			for name, val := range files {
				if err := os.WriteFile(filepath.Join(d, name), []byte(val+"\n"), 0644); err != nil {
					t.Fatal(err)
				}
			}
		}
		return dir
	}

	// 1. Happy path: all accept_ra=1 non-lo entries (including VLAN dots) promoted to 2 BEFORE all/forwarding=1; accept_ra=0 preserved.
	confDir := setupFakeConf(t, "0")
	var writes []string
	err := enableIPv6ForwardingPreservingRA(confDir, func(path, sysctlKey, val string) error {
		writes = append(writes, sysctlKey+"="+val)
		return os.WriteFile(path, []byte(val+"\n"), 0644)
	})
	if err != nil {
		t.Fatalf("enableIPv6ForwardingPreservingRA failed: %v", err)
	}
	if len(writes) != 5 || writes[len(writes)-1] != "net.ipv6.conf.all.forwarding=1" {
		t.Fatalf("expected forwarding=1 to be written last after 4 accept_ra=2 promotions, got %v", writes)
	}
	if !slices.Contains(writes, "net.ipv6.conf.eth0/100.accept_ra=2") {
		t.Fatalf("expected VLAN interface dot-escaped sysctl key, got %v", writes)
	}
	for iface, want := range map[string]string{"all": "2", "default": "2", "eth0": "2", "eth0.100": "2", "eth1": "0", "lo": "1"} {
		if got, ok := readProcSysFlag(filepath.Join(confDir, iface, "accept_ra")); !ok || got != want {
			t.Fatalf("%s/accept_ra = %q (ok=%v), want %q", iface, got, ok, want)
		}
	}
	if got, ok := readProcSysFlag(filepath.Join(confDir, "all", "forwarding")); !ok || got != "1" {
		t.Fatalf("all/forwarding = %q (ok=%v), want 1", got, ok)
	}

	// 2. Fail-closed: if promoting an accept_ra=1 interface fails, forwarding MUST stay 0.
	failDir := setupFakeConf(t, "0")
	err = enableIPv6ForwardingPreservingRA(failDir, func(path, sysctlKey, val string) error {
		if strings.Contains(sysctlKey, "eth0.accept_ra") {
			return os.ErrPermission
		}
		return os.WriteFile(path, []byte(val+"\n"), 0644)
	})
	if err == nil {
		t.Fatalf("expected error when eth0 accept_ra promotion fails")
	}
	if got, _ := readProcSysFlag(filepath.Join(failDir, "all", "forwarding")); got != "0" {
		t.Fatalf("all/forwarding must remain 0 when accept_ra promotion fails, got %q", got)
	}

	// 3. Idempotent: already-enabled forwarding does not mutate accept_ra.
	alreadyDir := setupFakeConf(t, "1")
	touched := false
	if err := enableIPv6ForwardingPreservingRA(alreadyDir, func(_, _, _ string) error {
		touched = true
		return nil
	}); err != nil || touched {
		t.Fatalf("expected no-op when forwarding already 1, err=%v touched=%v", err, touched)
	}

	// 3b. Missing all/forwarding fails fast without mutating any interface accept_ra.
	missingFwdDir := setupFakeConf(t, "0")
	if err := os.Remove(filepath.Join(missingFwdDir, "all", "forwarding")); err != nil {
		t.Fatal(err)
	}
	touchedMissing := false
	if err := enableIPv6ForwardingPreservingRA(missingFwdDir, func(_, _, _ string) error {
		touchedMissing = true
		return nil
	}); err == nil || touchedMissing {
		t.Fatalf("expected fast fail without mutating accept_ra when all/forwarding missing, err=%v touched=%v", err, touchedMissing)
	}

	// 4. Verify scripts/install-agent.sh enable_ip_forwarding_sysctl enforces the same invariant.
	if runtime.GOOS != "windows" {
		shDir := setupFakeConf(t, "0")
		scriptPath, err := filepath.Abs(filepath.Join("..", "scripts", "install-agent.sh"))
		if err != nil {
			t.Fatal(err)
		}
		// Extract and run only enable_ip_forwarding_sysctl in a clean POSIX sh with PATH stripped of sysctl.
		cmd := exec.Command("sh", "-eu", "-c", `
			fn="$(awk '/^enable_ip_forwarding_sysctl\(\)/,/^}/' "$1")"
			eval "$fn"
			enable_ip_forwarding_sysctl
		`, "sh", scriptPath)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "JUSTFORWARD_PROC_NET_IPV6_CONF=" + shDir}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("install-agent.sh enable_ip_forwarding_sysctl failed: %v (%s)", err, string(out))
		}
		for iface, want := range map[string]string{"all": "2", "default": "2", "eth0": "2", "eth0.100": "2", "eth1": "0", "lo": "1"} {
			if got, ok := readProcSysFlag(filepath.Join(shDir, iface, "accept_ra")); !ok || got != want {
				t.Fatalf("sh %s/accept_ra = %q (ok=%v), want %q", iface, got, ok, want)
			}
		}
		if got, ok := readProcSysFlag(filepath.Join(shDir, "all", "forwarding")); !ok || got != "1" {
			t.Fatalf("sh all/forwarding = %q (ok=%v), want 1", got, ok)
		}

		// Fail-closed in install-agent.sh: read-only eth0/accept_ra=1 prevents flipping all/forwarding to 1.
		if os.Geteuid() != 0 {
			shFailDir := setupFakeConf(t, "0")
			roPath := filepath.Join(shFailDir, "eth0", "accept_ra")
			if err := os.Chmod(roPath, 0444); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(roPath, 0644) })
			cmd2 := exec.Command("sh", "-eu", "-c", `
				fn="$(awk '/^enable_ip_forwarding_sysctl\(\)/,/^}/' "$1")"
				eval "$fn"
				enable_ip_forwarding_sysctl
			`, "sh", scriptPath)
			cmd2.Env = []string{"PATH=/usr/bin:/bin", "JUSTFORWARD_PROC_NET_IPV6_CONF=" + shFailDir}
			if out, err := cmd2.CombinedOutput(); err != nil {
				t.Fatalf("install-agent.sh fail-closed enable_ip_forwarding_sysctl exited nonzero: %v (%s)", err, string(out))
			}
			if got, _ := readProcSysFlag(filepath.Join(shFailDir, "all", "forwarding")); got != "0" {
				t.Fatalf("sh all/forwarding must remain 0 when eth0/accept_ra cannot be promoted, got %q", got)
			}
		}
	}
}

func TestBehavioralHostFirewallReposDeletesLowerDuplicateByRuleNumber(t *testing.T) {
	origExec := forwardExecCommand
	origKnown := maps.Clone(hostFirewallIptChainKnown)
	t.Cleanup(func() {
		forwardExecCommand = origExec
		hostFirewallIptChainKnown = origKnown
	})

	inputRules := []string{
		"-A INPUT -j ufw-before-input",
		"-A INPUT -j DROP",
		"-A INPUT -m comment --comment jf-hostfw-input -j " + jfHostFwInputChain,
	}
	chainRules := []string{
		"-A " + jfHostFwInputChain + " -p tcp --dport 8080 -m comment --comment jf-hostfw-tcp-8080 -j ACCEPT",
	}

	forwardExecCommand = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		// Strip "-w 5 -t filter".
		rest := args
		if len(rest) >= 2 && rest[0] == "-w" {
			rest = rest[2:]
		}
		if len(rest) >= 2 && rest[0] == "-t" && rest[1] == "filter" {
			rest = rest[2:]
		}
		if len(rest) < 2 {
			return nil, fmt.Errorf("unexpected iptables args: %v", args)
		}
		op, ch := rest[0], rest[1]
		switch op {
		case "-S":
			if ch == "INPUT" {
				return []byte("-P INPUT DROP\n" + strings.Join(inputRules, "\n") + "\n"), nil
			}
			if ch == jfHostFwInputChain {
				return []byte("-N " + jfHostFwInputChain + "\n" + strings.Join(chainRules, "\n") + "\n"), nil
			}
		case "-I":
			if ch == "INPUT" && len(rest) >= 4 && rest[2] == "1" {
				rule := "-A INPUT -m comment --comment jf-hostfw-input -j " + jfHostFwInputChain
				inputRules = append([]string{rule}, inputRules...)
				return nil, nil
			}
		case "-D":
			if ch == "INPUT" && len(rest) == 3 {
				num, err := strconv.Atoi(rest[2])
				if err != nil || num < 1 || num > len(inputRules) {
					return nil, fmt.Errorf("bad rule num %q", rest[2])
				}
				inputRules = append(inputRules[:num-1], inputRules[num:]...)
				return nil, nil
			}
			// Simulate real iptables first-match deletion when given a rule spec.
			if ch == "INPUT" && len(rest) > 3 {
				for i, r := range inputRules {
					if isHostFirewallJumpRule(r, jfHostFwInputChain, jfHostFwCommentPrefix+"input") {
						inputRules = append(inputRules[:i], inputRules[i+1:]...)
						return nil, nil
					}
				}
				return nil, errors.New("no matching rule")
			}
		case "-C":
			return nil, nil
		}
		return nil, fmt.Errorf("unhandled iptables args: %v", args)
	}

	initialList := "-P INPUT DROP\n" + strings.Join(inputRules, "\n") + "\n"
	ok, active := reconcileIptablesHostFirewallInput("/usr/sbin/iptables", initialList, true, true, []hostFirewallPortSpec{{Proto: "tcp", Port: 8080}})
	if !ok || !active {
		t.Fatalf("reconcileIptablesHostFirewallInput returned ok=%v active=%v, want true/true", ok, active)
	}
	if len(inputRules) != 3 {
		t.Fatalf("expected 3 INPUT rules after reposition, got %d: %v", len(inputRules), inputRules)
	}
	if !isHostFirewallJumpRule(inputRules[0], jfHostFwInputChain, jfHostFwCommentPrefix+"input") {
		t.Fatalf("expected JF_INPUT jump at rule #1, got rules=%v", inputRules)
	}
	for i := 1; i < len(inputRules); i++ {
		if isHostFirewallJumpRule(inputRules[i], jfHostFwInputChain, jfHostFwCommentPrefix+"input") {
			t.Fatalf("expected stale duplicate jump removed, still found at #%d: %v", i+1, inputRules)
		}
	}
}

func TestBehavioralIPv6CanonicalTargetNotSelfDeletedInForwardRules(t *testing.T) {
	spec, ok, err := resolvePortForwardSpec(action{
		RuleID:      55,
		ForwardType: "iptables",
		Protocol:    "tcp",
		SourcePort:  18443,
		TargetIP:    "2001:0DB8::0001",
		TargetPort:  443,
		PortForward: &PortForwardSpec{
			RuleID:       55,
			Tool:         "iptables",
			Protocol:     "tcp",
			ListenPort:   18443,
			BindIP:       "[2001:0DB8::0002]",
			TargetHost:   "[2001:0DB8::0001]",
			TargetPort:   443,
			ExtraRemotes: []string{"[2001:0DB8::0003]:8443"},
		},
	}, true)
	if err != nil || !ok {
		t.Fatalf("resolvePortForwardSpec failed: ok=%v err=%v", ok, err)
	}
	if spec.TargetHost != "2001:db8::1" || spec.BindIP != "2001:db8::2" || len(spec.ExtraRemotes) != 1 || spec.ExtraRemotes[0] != "[2001:db8::3]:8443" {
		t.Fatalf("expected canonical IPv6 addresses, got target=%q bind=%q extra=%v", spec.TargetHost, spec.BindIP, spec.ExtraRemotes)
	}

	if _, hasSysctl := resolveSysctlExecutable(); !hasSysctl {
		t.Skip("sysctl binary not found")
	}
	origExec := forwardExecCommand
	t.Cleanup(func() { forwardExecCommand = origExec })

	var deletedSpecs []string
	var natPre, natPost, filterFwd []string
	forwardExecCommand = func(_ context.Context, bin string, args ...string) ([]byte, error) {
		base := filepath.Base(bin)
		if base == "sysctl" {
			return nil, nil
		}
		if base == "nft" {
			return nil, nil
		}
		rest := args
		if len(rest) >= 2 && rest[0] == "-w" {
			rest = rest[2:]
		}
		tbl := ""
		if len(rest) >= 2 && rest[0] == "-t" {
			tbl = rest[1]
			rest = rest[2:]
		}
		if len(rest) < 1 {
			return nil, nil
		}
		ch := ""
		if len(rest) >= 2 {
			ch = rest[1]
		}
		switch rest[0] {
		case "-C":
			return nil, errors.New("not present")
		case "-A", "-I":
			if strings.Contains(base, "ip6tables") {
				// Simulate ip6tables canonical IPv6 output format.
				if tbl == "nat" && ch == "PREROUTING" {
					natPre = append(natPre, "-A PREROUTING -d 2001:db8::2/128 -p tcp -m tcp --dport 18443 -m comment --comment jf-rule-55 -j DNAT --to-destination [2001:db8::1]:443")
				} else if tbl == "nat" && ch == "POSTROUTING" {
					natPost = append(natPost, "-A POSTROUTING -d 2001:db8::1/128 -p tcp -m tcp --dport 443 -m comment --comment jf-rule-55 -j MASQUERADE")
				} else if tbl == "filter" && ch == "FORWARD" {
					if slices.Contains(rest, "--dport") {
						filterFwd = append(filterFwd, "-A FORWARD -d 2001:db8::1/128 -p tcp -m tcp --dport 443 -m comment --comment jf-rule-55 -j ACCEPT")
					} else {
						filterFwd = append(filterFwd, "-A FORWARD -s 2001:db8::1/128 -p tcp -m tcp --sport 443 -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment jf-rule-55 -j ACCEPT")
					}
				}
			}
			return nil, nil
		case "-S":
			if strings.Contains(base, "ip6tables") {
				if tbl == "nat" && ch == "PREROUTING" {
					return []byte(strings.Join(natPre, "\n") + "\n"), nil
				}
				if tbl == "nat" && ch == "POSTROUTING" {
					return []byte(strings.Join(natPost, "\n") + "\n"), nil
				}
				if tbl == "filter" && ch == "FORWARD" {
					return []byte(strings.Join(filterFwd, "\n") + "\n"), nil
				}
			}
			return []byte(""), nil
		case "-D":
			if strings.Contains(base, "ip6tables") {
				deletedSpecs = append(deletedSpecs, tbl+":"+strings.Join(rest, " "))
			}
			return nil, nil
		}
		return nil, nil
	}

	rawSpec := PortForwardSpec{
		RuleID:     55,
		Tool:       "iptables",
		Protocol:   "tcp",
		ListenPort: 18443,
		BindIP:     "2001:0DB8::0002",
		TargetHost: "2001:0DB8::0001",
		TargetPort: 443,
	}
	if err := applyIptablesForward(rawSpec); err != nil {
		t.Fatalf("applyIptablesForward failed: %v", err)
	}
	if len(deletedSpecs) != 0 {
		t.Fatalf("applyIptablesForward self-deleted newly added canonical IPv6 rules: %v", deletedSpecs)
	}
	if len(natPre) != 1 || len(natPost) != 1 || len(filterFwd) != 2 {
		t.Fatalf("expected all ip6tables rules created, got natPre=%d natPost=%d filterFwd=%d", len(natPre), len(natPost), len(filterFwd))
	}
}

func TestBehavioralClassifyOrphanedSocatTCPAndUDP(t *testing.T) {
	tcpProc, ok := classifyOrphanedManagedProcess(osProcessEntry{
		PID:  1201,
		Exe:  "/usr/bin/socat",
		Args: []string{"/usr/bin/socat", "TCP6-LISTEN:19080,fork,reuseaddr,backlog=1024,ipv6only=0", "TCP:1.2.3.4:80"},
	})
	if !ok || tcpProc.Kind != "socat" || tcpProc.Port != 19080 || tcpProc.Protocol != "tcp" || tcpProc.ServiceName != "justforward-socat-tcp-19080" {
		t.Fatalf("failed to classify TCP socat: ok=%v proc=%+v", ok, tcpProc)
	}

	udpProc, ok := classifyOrphanedManagedProcess(osProcessEntry{
		PID:  1202,
		Exe:  "/usr/bin/socat",
		Args: []string{"/usr/bin/socat", "-T", "60", "UDP6-LISTEN:19081,fork,reuseaddr,max-children=1024,ipv6only=0", "UDP:1.2.3.4:53"},
	})
	if !ok || udpProc.Kind != "socat" || udpProc.Port != 19081 || udpProc.Protocol != "udp" || udpProc.ServiceName != "justforward-socat-udp-19081" {
		t.Fatalf("failed to classify UDP socat (-T 60): ok=%v proc=%+v", ok, udpProc)
	}

	if _, ok := classifyOrphanedManagedProcess(osProcessEntry{
		PID:  1203,
		Exe:  "/usr/bin/socat",
		Args: []string{"/usr/bin/socat", "-", "UNIX-CONNECT:/tmp/foo.sock"},
	}); ok {
		t.Fatalf("unrelated socat must not be classified as managed orphan")
	}
}

func TestBehavioralSupervisedProcessRetriesTransientStartErrorOnRestart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("posix shell script test")
	}
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "worker.sh")
	markerPath := filepath.Join(dir, "runs.log")
	script := "#!/bin/sh\necho run >> " + strconv.Quote(markerPath) + "\nsleep 0.25\n"
	if err := os.WriteFile(scriptPath, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}

	sup := &managedProcessSupervisor{
		processes: map[string]*supervisedProcess{},
		opMu:      map[string]*supervisedOpLock{},
		onRestart: map[string]func(){},
	}
	t.Cleanup(func() { sup.stopAll() })

	if err := sup.startOrUpdate("test-retry-worker", scriptPath, nil, "sig-1"); err != nil {
		t.Fatalf("initial startOrUpdate failed: %v", err)
	}
	// Make binary temporarily non-executable before the first run exits so restart cmd.Start fails with EACCES.
	if err := os.Chmod(scriptPath, 0644); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	if err := os.Chmod(scriptPath, 0755); err != nil {
		t.Fatal(err)
	}

	recovered := waitUntil(5*time.Second, 100*time.Millisecond, nil, func() bool {
		raw, err := os.ReadFile(markerPath)
		return err == nil && len(strings.Fields(string(raw))) >= 2
	})
	if !recovered {
		raw, _ := os.ReadFile(markerPath)
		t.Fatalf("expected superviseLoop to retry and restart after transient EACCES, runs=%q", string(raw))
	}
}

func TestBehavioralRustDataplaneStopInterruptsHungRPCAndTimeoutRecovers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("posix shell script test")
	}
	dir := t.TempDir()
	hungBin := filepath.Join(dir, "hung-dp.sh")
	if err := os.WriteFile(hungBin, []byte("#!/bin/sh\nexec sleep 30\n"), 0755); err != nil {
		t.Fatal(err)
	}

	// 1. stop() must interrupt an in-flight hung call() promptly without deadlocking on rpcMu.
	dp1 := &rustDataplaneClient{
		binaryPath:  hungBin,
		rpcTimeout:  10 * time.Second,
		pending:     map[uint64]chan rustDataplaneMessage{},
		activeRules: map[string]guardRule{},
	}
	dp1.enabled.Store(true)
	callDone := make(chan error, 1)
	go func() {
		_, _, err := dp1.call("apply", []guardRule{}, true)
		callDone <- err
	}()
	if !waitUntil(2*time.Second, 20*time.Millisecond, nil, dp1.live) {
		t.Fatal("expected hung mock dataplane to start")
	}
	stopStart := time.Now()
	dp1.stop()
	if el := time.Since(stopStart); el > 3*time.Second {
		t.Fatalf("dp.stop() took too long (%v) while call() was blocked", el)
	}
	select {
	case err := <-callDone:
		if err == nil {
			t.Fatal("expected call() to fail after stop()")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("call() did not unblock after stop()")
	}

	// 2. RPC timeout kills the wedged child so dp.live() becomes false instead of wedging forever.
	dp2 := &rustDataplaneClient{
		binaryPath:  hungBin,
		rpcTimeout:  150 * time.Millisecond,
		pending:     map[uint64]chan rustDataplaneMessage{},
		activeRules: map[string]guardRule{},
	}
	dp2.enabled.Store(true)
	t.Cleanup(func() { dp2.stop() })
	_, _, err := dp2.call("apply", []guardRule{}, true)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected timeout error from hung dataplane, got %v", err)
	}
	if dp2.live() {
		t.Fatal("expected hung dataplane to be killed on RPC timeout so live() is false")
	}
}

func TestBehavioralFailoverProxyReadyConcurrentUpdateNoRace(t *testing.T) {
	port := pickFreePort(t, "tcp")
	ruleID := 987654
	t.Cleanup(func() { stopFailoverProxy(ruleID, port) })

	specA := failoverSpec{
		Enabled:     true,
		ListenPort:  port,
		BindAddress: "127.0.0.1",
		Strategy:    "fallback",
		Targets:     []failoverTarget{{TargetIP: "127.0.0.1", TargetPort: 1}, {TargetIP: "127.0.0.1", TargetPort: 2}},
	}
	specB := failoverSpec{
		Enabled:     true,
		ListenPort:  port,
		BindAddress: "127.0.0.1",
		Strategy:    "round_robin",
		Targets:     []failoverTarget{{TargetIP: "127.0.0.1", TargetPort: 1}, {TargetIP: "127.0.0.1", TargetPort: 3}},
	}
	if !startFailoverProxy(ruleID, port, specA, nil) {
		t.Fatal("initial startFailoverProxy failed")
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 30 {
			if i%2 == 0 {
				startFailoverProxy(ruleID, port, specB, nil)
			} else {
				startFailoverProxy(ruleID, port, specA, nil)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for range 60 {
			_ = isFailoverProxyReady(ruleID, port, specA)
			_ = isFailoverProxyReady(ruleID, port, specB)
		}
	}()
	wg.Wait()
}

type failingPacketConn struct {
	reads atomic.Int64
}

func (c *failingPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	c.reads.Add(1)
	return 0, nil, errors.New("simulated persistent udp error")
}
func (c *failingPacketConn) WriteTo([]byte, net.Addr) (int, error) { return 0, nil }
func (c *failingPacketConn) Close() error                          { return nil }
func (c *failingPacketConn) LocalAddr() net.Addr                   { return &net.UDPAddr{} }
func (c *failingPacketConn) SetDeadline(time.Time) error           { return nil }
func (c *failingPacketConn) SetReadDeadline(time.Time) error       { return nil }
func (c *failingPacketConn) SetWriteDeadline(time.Time) error      { return nil }

func TestBehavioralProtocolGuardUDPServeBacksOffOnPersistentError(t *testing.T) {
	fc := &failingPacketConn{}
	s := newProtocolGuardServer(guardRule{RuleID: 99, ListenPort: 19999, TargetIP: "127.0.0.1", TargetPort: 1, Protocol: "udp"})
	s.udpConn = fc
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.serveUDP()
	}()
	time.Sleep(120 * time.Millisecond)
	s.close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serveUDP did not exit after close()")
	}
	if reads := fc.reads.Load(); reads > 15 {
		t.Fatalf("expected exponential backoff on persistent UDP read error (<=15 reads in 120ms), got %d reads", reads)
	}
}

func TestBehavioralUpgradeRollbackAtomicRename(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "justforward-agent")
	bak := dest + ".bak"
	if err := os.WriteFile(dest, []byte("new-broken-bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bak, []byte("old-good-bin"), 0755); err != nil {
		t.Fatal(err)
	}
	rollbackSwappedSlice([]swappedExecutable{{dest: dest, backup: bak, hadExisting: true}})
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != "old-good-bin" {
		t.Fatalf("expected rolled back content, got=%q err=%v", string(got), err)
	}
	if _, err := os.Stat(bak); !os.IsNotExist(err) {
		t.Fatalf("expected backup removed after atomic rename rollback, stat err=%v", err)
	}
}

func TestBehavioralProtocolGuardDPIFastpathAndFragmentation(t *testing.T) {
	allPolicy := protocolPolicy{BlockHTTP: true, BlockTLS: true, BlockSocks: true}

	// 1. < 512B non-blocked client payloads must promote BOTH client and server fastpaths immediately.
	for _, tc := range []struct {
		name   string
		policy protocolPolicy
		data   []byte
	}{
		{"ssh-banner", allPolicy, []byte("SSH-2.0-OpenSSH_9.6\r\n")},
		{"custom-binary-16b", allPolicy, []byte{0x99, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}},
		{"custom-c-prefix", allPolicy, []byte("CUSTOM-PROTO-HELLO-123456")},
		{"invalid-http-line", allPolicy, []byte("GET /bad\r\n")},
		{"invalid-tls-short-record", allPolicy, []byte{0x16, 0x03, 0x03, 0x00, 0x10, 0x01, 0x00, 0x00, 0x0c}},
		{"invalid-socks5-zero-methods", allPolicy, []byte{0x05, 0x00}},
		{"invalid-socks4a-empty-domain", allPolicy, []byte{0x04, 0x01, 0x00, 0x50, 0, 0, 0, 1, 0x00, 0x00}},
		{"http-allowed-block-socks-tls", protocolPolicy{BlockHTTP: false, BlockTLS: true, BlockSocks: true}, []byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n")},
	} {
		insp := newProtocolGuardInspection(tc.policy)
		if proto, blocked := insp.inspectClient(tc.data); blocked {
			t.Fatalf("%s unexpectedly blocked as %q", tc.name, proto)
		}
		if !insp.canPromoteClientFastpath() || !insp.canPromoteServerFastpath() {
			t.Fatalf("%s (< 512B) failed to promote fastpaths: client=%v server=%v", tc.name, insp.canPromoteClientFastpath(), insp.canPromoteServerFastpath())
		}
	}

	// Partial HTTP rules out SOCKS immediately for server fastpath while keeping client inspection active.
	partialHTTP := newProtocolGuardInspection(protocolPolicy{BlockHTTP: true, BlockSocks: true})
	if _, blocked := partialHTTP.inspectClient([]byte("GET /partial")); blocked {
		t.Fatal("partial HTTP prefix must not block prematurely")
	}
	if !partialHTTP.canPromoteServerFastpath() {
		t.Fatal("partial HTTP prefix should immediately rule out SOCKS for server fastpath")
	}
	if partialHTTP.canPromoteClientFastpath() {
		t.Fatal("partial HTTP prefix must keep client inspection active")
	}
	if proto, blocked := partialHTTP.inspectClient([]byte(" HTTP/1.1\r\n")); !blocked || proto != "http" {
		t.Fatalf("completing fragmented HTTP must block, got proto=%q blocked=%v", proto, blocked)
	}

	// 2. Non-SOCKS server rejection immediately promotes BOTH client and server fastpaths.
	s5Reject := newProtocolGuardInspection(allPolicy)
	if _, blocked := s5Reject.inspectClient([]byte{0x05, 0x01, 0x00}); blocked {
		t.Fatal("SOCKS5 client greeting must wait for server confirmation")
	}
	if s5Reject.canPromoteClientFastpath() || s5Reject.canPromoteServerFastpath() {
		t.Fatal("SOCKS5 candidate must not promote before server verdict")
	}
	if _, blocked := s5Reject.inspectServer([]byte{0x48}); blocked {
		t.Fatal("1-byte non-SOCKS5 reply must wait for 2nd byte")
	}
	if s5Reject.canPromoteServerFastpath() {
		t.Fatal("1-byte server reply must not finalize SOCKS5 yet")
	}
	if _, blocked := s5Reject.inspectServer([]byte{0x49}); blocked {
		t.Fatal("non-SOCKS5 server reply must not block")
	}
	if !s5Reject.canPromoteClientFastpath() || !s5Reject.canPromoteServerFastpath() {
		t.Fatalf("non-SOCKS5 server rejection must promote both fastpaths: client=%v server=%v", s5Reject.canPromoteClientFastpath(), s5Reject.canPromoteServerFastpath())
	}

	s4Reject := newProtocolGuardInspection(allPolicy)
	if _, blocked := s4Reject.inspectClient([]byte{0x04, 0x01, 0x00, 0x50, 93, 184, 216, 34, 0x00}); blocked {
		t.Fatal("SOCKS4 client greeting must wait for server confirmation")
	}
	if _, blocked := s4Reject.inspectServer([]byte("NOTSOCKS")); blocked {
		t.Fatal("non-SOCKS4 server reply must not block")
	}
	if !s4Reject.canPromoteClientFastpath() || !s4Reject.canPromoteServerFastpath() {
		t.Fatalf("non-SOCKS4 server rejection must promote both fastpaths: client=%v server=%v", s4Reject.canPromoteClientFastpath(), s4Reject.canPromoteServerFastpath())
	}

	// 3. 1-byte-at-a-time fragmented HTTP/1.1, HTTP/2 PRI, TLS, SOCKS4, SOCKS4a, and SOCKS5 blocking.
	tlsHello := make([]byte, 80)
	tlsHello[0], tlsHello[1], tlsHello[2], tlsHello[5] = 0x16, 0x03, 0x03, 0x01
	binary.BigEndian.PutUint16(tlsHello[3:5], 75)
	tlsHello[8] = 70

	for _, tc := range []struct {
		name      string
		client    []byte
		wantProto string
	}{
		{"http1-get", []byte("GET /index.html HTTP/1.1\r\nHost: a\r\n\r\n"), "http"},
		{"http1-post", []byte("POST /api HTTP/1.0\r\n"), "http"},
		{"http1-connect", []byte("CONNECT example.com:443 HTTP/1.1\r\n"), "http"},
		{"http1-options", []byte("OPTIONS * HTTP/1.1\r\n"), "http"},
		{"http2-pri", http2Preface, "http"},
		{"tls-hello", tlsHello, "tls"},
	} {
		insp := newProtocolGuardInspection(allPolicy)
		blockedProto := ""
		for idx := range tc.client {
			proto, blocked := insp.inspectClient(tc.client[idx : idx+1])
			if blocked {
				blockedProto = proto
				break
			}
			if insp.canPromoteClientFastpath() {
				t.Fatalf("%s promoted client fastpath early at byte %d", tc.name, idx)
			}
		}
		if blockedProto != tc.wantProto {
			t.Fatalf("%s 1-byte fragmented block = %q, want %q", tc.name, blockedProto, tc.wantProto)
		}
	}

	for _, tc := range []struct {
		name   string
		client []byte
		server []byte
	}{
		{"socks5", []byte{0x05, 0x02, 0x00, 0x02}, []byte{0x05, 0x02}},
		{"socks4", []byte{0x04, 0x01, 0x00, 0x50, 93, 184, 216, 34, 'u', 's', 'r', 0x00}, []byte{0x00, 0x5a, 0, 0, 0, 0, 0, 0}},
		{"socks4a", []byte{0x04, 0x01, 0x00, 0x50, 0, 0, 0, 1, 0x00, 'e', 'x', '.', 'c', 'o', 'm', 0x00}, []byte{0x00, 0x5a, 0, 0, 0, 0, 0, 0}},
	} {
		insp := newProtocolGuardInspection(allPolicy)
		for idx := range tc.client {
			if _, blocked := insp.inspectClient(tc.client[idx : idx+1]); blocked {
				t.Fatalf("%s blocked prematurely on client byte %d", tc.name, idx)
			}
			if insp.canPromoteClientFastpath() || insp.canPromoteServerFastpath() {
				t.Fatalf("%s promoted fastpath early at client byte %d", tc.name, idx)
			}
		}
		blockedProto := ""
		for idx := range tc.server {
			proto, blocked := insp.inspectServer(tc.server[idx : idx+1])
			if blocked {
				blockedProto = proto
				break
			}
		}
		if blockedProto != "socks" {
			t.Fatalf("%s 1-byte fragmented server block = %q, want socks", tc.name, blockedProto)
		}
	}
}

func TestBehavioralCollectTrafficSkipsNetfilterWhenNativeCoversAndCachesLocalAddrs(t *testing.T) {
	stateDir := t.TempDir()
	stubDir := t.TempDir()
	callsFile := filepath.Join(stubDir, "netfilter.calls")

	nftStub := fmt.Sprintf(`#!/bin/sh
echo "$0 $*" >> %q
cat <<'EOF'
table inet justforward_traffic {
	chain input {
		meta l4proto tcp tcp dport 18090 counter packets 10 bytes 5000 comment "jf-stat-18090:in"
		meta l4proto tcp tcp dport 18090 ct state new ct status != confirmed counter packets 4 bytes 240 comment "jf-stat-18090:conn"
		meta l4proto tcp tcp dport 18091 counter packets 10 bytes 5000 comment "jf-stat-18091:in"
		meta l4proto tcp tcp dport 18091 ct state new ct status != confirmed counter packets 4 bytes 240 comment "jf-stat-18091:conn"
	}
	chain output {
		meta l4proto tcp tcp sport 18090 counter packets 12 bytes 6000 comment "jf-stat-18090:out"
		meta l4proto tcp tcp sport 18091 counter packets 12 bytes 6000 comment "jf-stat-18091:out"
	}
}
EOF
`, callsFile)
	if err := os.WriteFile(filepath.Join(stubDir, "nft"), []byte(nftStub), 0755); err != nil {
		t.Fatal(err)
	}
	iptStub := fmt.Sprintf("#!/bin/sh\necho \"$0 $*\" >> %q\nexit 1\n", callsFile)
	for _, bin := range []string{"iptables", "ip6tables"} {
		if err := os.WriteFile(filepath.Join(stubDir, bin), []byte(iptStub), 0755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", stubDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	// Local Unix-socket mock GOST server for mixed gost + guard native coverage test.
	sockDir, err := os.MkdirTemp("/tmp", "jf-traffic-gost-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, runtimeServiceName+".sock")
	gostLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	var gostIn atomic.Uint64
	gostIn.Store(2000)
	gostSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		in := gostIn.Load()
		fmt.Fprintf(w, `{"services":[{"name":"jf-103-tcp","addr":":18092","metadata":{"enableStats":true},"listener":{"type":"tcp"},"status":{"createTime":1700000200,"state":"ready","stats":{"inputBytes":%d,"outputBytes":3000,"totalConns":5}}}]}`, in)
	})}
	go func() { _ = gostSrv.Serve(gostLn) }()

	origAgentDir, origTrafficDir, origGostDir := agentStateDir, trafficStateDir, gostAPIDir
	origKernelUnavail := kernelTrafficUnavailable
	origLastRule, origLastHost := lastRuleTrafficReportAt, lastHostTrafficReportAt
	origCompact := compactAgentReports.Load()
	origSourceAnalytics := sourceAnalyticsEnabled.Load()

	protocolGuardMu.Lock()
	origGuards := protocolGuards
	protocolGuards = map[string]*protocolGuardServer{}
	protocolGuardMu.Unlock()

	agentStateDir, trafficStateDir, gostAPIDir = stateDir, stateDir, sockDir
	kernelTrafficUnavailable = func() bool { return false }
	compactAgentReports.Store(false)
	sourceAnalyticsEnabled.Store(false)
	trafficPrevMu.Lock()
	origPrevCache := trafficPrevCache
	trafficPrevCache = map[string]trafficPrevState{}
	trafficPrevMu.Unlock()

	t.Cleanup(func() {
		_ = gostSrv.Close()
		closePooledUnixClientsForSocket(sockPath)
		protocolGuardMu.Lock()
		for _, g := range protocolGuards {
			g.close()
		}
		protocolGuards = origGuards
		protocolGuardMu.Unlock()
		agentStateDir, trafficStateDir, gostAPIDir = origAgentDir, origTrafficDir, origGostDir
		kernelTrafficUnavailable = origKernelUnavail
		lastRuleTrafficReportAt, lastHostTrafficReportAt = origLastRule, origLastHost
		compactAgentReports.Store(origCompact)
		sourceAnalyticsEnabled.Store(origSourceAnalytics)
		trafficPrevMu.Lock()
		trafficPrevCache = origPrevCache
		trafficPrevMu.Unlock()
	})

	var reportMu sync.Mutex
	var reportedStats []map[string]any
	token := "traffic-native-token-1"
	panelSrv, _ := newEncryptedMockPanel(t, token, false, func(path string, payload map[string]any) any {
		if path == "/api/agent/traffic" {
			if rawStats, ok := payload["stats"].([]any); ok {
				reportMu.Lock()
				for _, item := range rawStats {
					if m, ok := item.(map[string]any); ok {
						reportedStats = append(reportedStats, m)
					}
				}
				reportMu.Unlock()
			}
		}
		return map[string]any{"ok": true}
	})
	cfg := Config{PanelURL: panelSrv.URL, Token: token}

	// Write a guard rule (18090) AND a gost rule (18092), both covered natively.
	for _, f := range [][2]string{
		{"port_18090.rule", "101\n"},
		{"port_18090.fwtype", "guard\n"},
		{"target_18090.info", "127.0.0.1\n19090\ntcp\n"},
		{"port_18092.rule", "103\n"},
		{"port_18092.fwtype", "gost\n"},
		{"target_18092.info", "127.0.0.1\n19092\ntcp\n"},
	} {
		if err := os.WriteFile(filepath.Join(stateDir, f[0]), []byte(f[1]), 0644); err != nil {
			t.Fatal(err)
		}
	}
	gSrv := newProtocolGuardServer(guardRule{RuleID: 101, ListenPort: 18090, TargetIP: "127.0.0.1", TargetPort: 19090, Protocol: "tcp"})
	gSrv.trafficIn.Store(4096)
	gSrv.trafficOut.Store(8192)
	gSrv.trafficConns.Store(3)
	protocolGuardMu.Lock()
	protocolGuards[guardID(gSrv.rule)] = gSrv
	protocolGuardMu.Unlock()

	// Tick 1: baseline creation; Tick 2: delta reporting. Neither may invoke nft/iptables.
	lastRuleTrafficReportAt = time.Time{}
	lastHostTrafficReportAt = time.Now()
	_ = collectTraffic(cfg)
	gSrv.trafficIn.Add(1024)
	gSrv.trafficOut.Add(2048)
	gSrv.trafficConns.Add(2)
	gostIn.Add(512)
	lastRuleTrafficReportAt = time.Time{}
	_ = collectTraffic(cfg)

	if raw, err := os.ReadFile(callsFile); err == nil && len(bytes.TrimSpace(raw)) > 0 {
		t.Fatalf("expected 0 nft/iptables subprocess calls when gost+guard native stats cover all rules, got:\n%s", string(raw))
	}
	reportMu.Lock()
	gotStats := slices.Clone(reportedStats)
	reportMu.Unlock()
	if len(gotStats) != 2 {
		t.Fatalf("expected 2 reported native stats (guard+gost), got %+v", gotStats)
	}
	byRule := map[int]map[string]any{}
	for _, st := range gotStats {
		byRule[int(st["ruleId"].(float64))] = st
	}
	if byRule[101] == nil || byRule[101]["bytesIn"].(float64) != 1024 || byRule[101]["bytesOut"].(float64) != 2048 || byRule[101]["connections"].(float64) != 2 {
		t.Fatalf("unexpected reported native guard traffic stats: %+v", byRule[101])
	}
	if byRule[103] == nil || byRule[103]["bytesIn"].(float64) != 512 {
		t.Fatalf("unexpected reported native gost traffic stats: %+v", byRule[103])
	}

	// Adding a non-native realm rule must trigger netfilter fallback for that rule.
	for _, f := range [][2]string{
		{"port_18091.rule", "102\n"},
		{"port_18091.fwtype", "realm\n"},
		{"target_18091.info", "127.0.0.1\n19091\ntcp\n"},
	} {
		if err := os.WriteFile(filepath.Join(stateDir, f[0]), []byte(f[1]), 0644); err != nil {
			t.Fatal(err)
		}
	}
	_ = collectTraffic(cfg)
	if raw, err := os.ReadFile(callsFile); err != nil || !strings.Contains(string(raw), "nft") || strings.Contains(string(raw), "iptables") {
		t.Fatalf("expected nft-only fallback when non-native realm rule is active with complete nft layout, err=%v calls=%q", err, string(raw))
	}

	// Removing realm rule and stopping the guard server must also trigger netfilter fallback for uncovered guard rule.
	_ = os.Remove(callsFile)
	_ = os.Remove(filepath.Join(stateDir, "port_18091.rule"))
	gSrv.close()
	_ = collectTraffic(cfg)
	if raw, err := os.ReadFile(callsFile); err != nil || !strings.Contains(string(raw), "nft") {
		t.Fatalf("expected nft fallback when guard native server is stopped, err=%v calls=%q", err, string(raw))
	}

	// Verify 15-second TTL cache on localAnalyticsAddrSetWith.
	localAnalyticsAddrCache.mu.Lock()
	origCacheAddrs, origCacheExp := localAnalyticsAddrCache.addrs, localAnalyticsAddrCache.expiresAt
	localAnalyticsAddrCache.addrs, localAnalyticsAddrCache.expiresAt = nil, time.Time{}
	localAnalyticsAddrCache.mu.Unlock()
	t.Cleanup(func() {
		localAnalyticsAddrCache.mu.Lock()
		localAnalyticsAddrCache.addrs, localAnalyticsAddrCache.expiresAt = origCacheAddrs, origCacheExp
		localAnalyticsAddrCache.mu.Unlock()
	})

	fetchCalls := 0
	mockAddr := &net.IPNet{IP: net.IPv4(192, 0, 2, 10), Mask: net.CIDRMask(24, 32)}
	okFetch := func() ([]net.Addr, error) {
		fetchCalls++
		return []net.Addr{mockAddr}, nil
	}
	t0 := time.Unix(2000, 0)
	s1 := localAnalyticsAddrSetWith(t0, okFetch)
	s2 := localAnalyticsAddrSetWith(t0.Add(localAnalyticsAddrCacheTTL-time.Second), okFetch)
	if fetchCalls != 1 || len(s1) != 1 || len(s2) != 1 {
		t.Fatalf("expected cached localAnalyticsAddrSet within 15s TTL: fetchCalls=%d len=%d/%d", fetchCalls, len(s1), len(s2))
	}
	_ = localAnalyticsAddrSetWith(t0.Add(localAnalyticsAddrCacheTTL), okFetch)
	if fetchCalls != 2 {
		t.Fatalf("expected localAnalyticsAddrSet refresh at TTL boundary, got fetchCalls=%d", fetchCalls)
	}
	errFetch := func() ([]net.Addr, error) {
		fetchCalls++
		return nil, errors.New("transient interface error")
	}
	_ = localAnalyticsAddrSetWith(t0.Add(2*localAnalyticsAddrCacheTTL), errFetch)
	_ = localAnalyticsAddrSetWith(t0.Add(2*localAnalyticsAddrCacheTTL+time.Second), okFetch)
	if fetchCalls != 4 {
		t.Fatalf("transient fetch error must not be cached, expected fetchCalls=4 got %d", fetchCalls)
	}
}

func TestBehavioralAccessLimitsMatcherReuseAndLegacyCleanupGate(t *testing.T) {
	// 1. ipLimitState.observe reuses ipAccessMatcher pointer when admitted IP set is unchanged,
	//    and rebuilds immediately on admission or grace expiry.
	var st ipLimitState
	spec := ipAccessLimitSpec{UserID: 7, MaxIPs: 2, TCPPorts: []int{9000}}
	st.configure([]ipAccessLimitSpec{spec})
	t0 := time.Unix(5000, 0)
	ip1 := netip.MustParseAddr("203.0.113.10")
	ip2 := netip.MustParseAddr("203.0.113.11")
	dst := netip.MustParseAddr("198.51.100.1")
	f1 := ipLimitFlow{ipLimitFlowKey{7, 6, ip1, dst, 40000, 9000}, ip1, 6, 7, 1024, 1024, true}
	f2 := ipLimitFlow{ipLimitFlowKey{7, 6, ip2, dst, 40001, 9000}, ip2, 6, 7, 1024, 1024, true}

	st.observe([]ipLimitFlow{f1}, t0)
	pols := st.observe([]ipLimitFlow{f1}, t0.Add(ipLimitProbation))
	if len(pols) != 1 || len(pols[0].IPs) != 1 || pols[0].IPs[0] != ip1.String() {
		t.Fatalf("expected ip1 admitted, got %+v", pols)
	}
	m1 := st.users[7].matcher
	if m1 == nil {
		t.Fatal("expected non-nil matcher after admission")
	}

	// Steady-state ticks with active ip1 must NOT rebuild matcher.
	for i := 1; i <= 5; i++ {
		f1.in += 1024
		f1.out += 1024
		pols = st.observe([]ipLimitFlow{f1}, t0.Add(ipLimitProbation+time.Duration(i)*2*time.Second))
		if st.users[7].matcher != m1 {
			t.Fatalf("tick %d needlessly rebuilt ipAccessMatcher when admitted IP set was unchanged", i)
		}
		if len(pols[0].IPs) != 1 || pols[0].IPs[0] != ip1.String() {
			t.Fatalf("tick %d altered policy IPs unexpectedly: %+v", i, pols[0].IPs)
		}
	}

	// Admitting ip2 MUST rebuild matcher and include both IPs.
	tAdmit2 := t0.Add(ipLimitProbation + 12*time.Second)
	st.observe([]ipLimitFlow{f1, f2}, tAdmit2)
	pols = st.observe([]ipLimitFlow{f1, f2}, tAdmit2.Add(ipLimitProbation))
	m2 := st.users[7].matcher
	if m2 == m1 || len(pols[0].IPs) != 2 || !pols[0].Full || !st.isAdmitted(7, ip2) {
		t.Fatalf("expected matcher rebuild on new IP admission: samePtr=%v pols=%+v", m2 == m1, pols)
	}

	// Steady-state tick with both active IPs reuses m2.
	pols = st.observe([]ipLimitFlow{f1, f2}, tAdmit2.Add(ipLimitProbation+2*time.Second))
	if st.users[7].matcher != m2 {
		t.Fatal("expected matcher reuse when full admitted IP set is unchanged")
	}

	// Expiry past ipLimitReleaseGrace MUST rebuild matcher and revoke both IPs.
	pols = st.observe(nil, tAdmit2.Add(ipLimitProbation+2*time.Second+ipLimitReleaseGrace))
	if st.users[7].matcher == m2 || len(pols[0].IPs) != 0 || pols[0].Full {
		t.Fatalf("expected matcher rebuild and IP revocation after release grace: samePtr=%v pols=%+v", st.users[7].matcher == m2, pols)
	}

	// 2. Legacy IP connection caps cleanup runs once until enforcement reset or error.
	var ctrl distinctIPControllerState
	calls := 0
	okCleanup := func() error {
		calls++
		return nil
	}
	failCleanup := func() error {
		calls++
		return errors.New("iptables busy")
	}
	if err := ctrl.cleanupLegacyCapsLocked(false, okCleanup); err != nil || calls != 1 {
		t.Fatalf("expected initial cleanup to run once: err=%v calls=%d", err, calls)
	}
	for range 5 {
		if err := ctrl.cleanupLegacyCapsLocked(false, okCleanup); err != nil {
			t.Fatalf("unexpected steady-state cleanup error: %v", err)
		}
	}
	if calls != 1 {
		t.Fatalf("expected steady-state ticks to skip cleanupLegacyIPConnectionCaps, got %d calls", calls)
	}
	if err := ctrl.cleanupLegacyCapsLocked(true, okCleanup); err != nil || calls != 2 {
		t.Fatalf("expected forced cleanup after enforcement reset to run once: err=%v calls=%d", err, calls)
	}
	if err := ctrl.cleanupLegacyCapsLocked(false, okCleanup); err != nil || calls != 2 {
		t.Fatalf("expected subsequent steady-state tick to skip after reset cleanup: err=%v calls=%d", err, calls)
	}
	if err := ctrl.cleanupLegacyCapsLocked(true, failCleanup); err == nil || calls != 3 || ctrl.legacyCapsCleaned {
		t.Fatalf("expected failed cleanup to clear verified state: err=%v calls=%d cleaned=%v", err, calls, ctrl.legacyCapsCleaned)
	}
	if err := ctrl.cleanupLegacyCapsLocked(false, okCleanup); err != nil || calls != 4 || !ctrl.legacyCapsCleaned {
		t.Fatalf("expected next tick after failure to retry and re-verify: err=%v calls=%d cleaned=%v", err, calls, ctrl.legacyCapsCleaned)
	}
}

func TestBehavioralProtocolGuardRateLimitHotReloadAndHalfClose(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	go func() {
		for {
			c, err := backendLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				n, _ := io.Copy(io.Discard, conn)
				_, _ = fmt.Fprintf(conn, "OK:%d", n)
			}(c)
		}
	}()

	guardLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bPort := backendLn.Addr().(*net.TCPAddr).Port
	gPort := guardLn.Addr().(*net.TCPAddr).Port
	rule := guardRule{
		RuleID: 188, ListenPort: gPort, TargetIP: "127.0.0.1", TargetPort: bPort, Protocol: "tcp",
		LimitIn: 512 * 1024,
	}
	srv := newProtocolGuardServer(rule)
	srv.tcpLn = guardLn
	go acceptWithRetry(srv.tcpLn, srv.done, func(time.Duration, error) {}, func(c net.Conn) { srv.handleConn(Config{}, c) })
	defer srv.close()

	if !srv.hasRateLimit(protocolGuardRateIn) || srv.hasRateLimit(protocolGuardRateOut) {
		t.Fatalf("unexpected initial hasRateLimit state: in=%v out=%v", srv.hasRateLimit(protocolGuardRateIn), srv.hasRateLimit(protocolGuardRateOut))
	}

	// 1. Rate-limited transfer + client CloseWrite half-close preserves full response.
	sendHalfClose := func(size int) {
		t.Helper()
		c, err := net.DialTimeout("tcp", guardLn.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		tc := c.(*net.TCPConn)
		payload := bytes.Repeat([]byte("R"), size)
		if _, err := tc.Write(payload); err != nil {
			t.Fatal(err)
		}
		if err := tc.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		_ = tc.SetReadDeadline(time.Now().Add(5 * time.Second))
		resp, err := io.ReadAll(tc)
		if err != nil {
			t.Fatalf("half-close read failed: %v", err)
		}
		want := fmt.Sprintf("OK:%d", size)
		if string(resp) != want {
			t.Fatalf("half-close response = %q, want %q", string(resp), want)
		}
	}
	sendHalfClose(96 * 1024)

	// 2. Hot-reload removing rate limit flips lock-free hasRateLimit to false and continues forwarding cleanly.
	rule.LimitIn = 0
	srv.updateRateLimits(rule)
	if srv.hasRateLimit(protocolGuardRateIn) {
		t.Fatal("expected hasRateLimit(in) == false after hot-reload to unlimited")
	}
	sendHalfClose(64 * 1024)
	if got := srv.trafficIn.Load(); got != uint64((96+64)*1024) {
		t.Fatalf("trafficIn = %d, want %d", got, (96+64)*1024)
	}
}

func TestBehavioralManagedRuntimeCountingChainsAndStateWriteDedup(t *testing.T) {
	// 1. countingRuleModeForForwardType must skip kernel/process counting chains for non-billed tunnel & nftables types.
	for _, ft := range []string{"nftables", "gost-tunnel", "gost-tunnel-exit", "gost-tunnel-hop", "justforward", "justforward-relay"} {
		if got := countingRuleModeForForwardType(ft); got != countingRuleNone {
			t.Fatalf("countingRuleModeForForwardType(%q) = %q, want %q", ft, got, countingRuleNone)
		}
	}
	if got := countingRuleModeForForwardType("iptables"); got != countingRuleKernel {
		t.Fatalf("countingRuleModeForForwardType(iptables) = %q, want %q", got, countingRuleKernel)
	}
	for _, ft := range []string{"gost", "guard", "realm", "socat"} {
		if got := countingRuleModeForForwardType(ft); got != countingRuleProcess {
			t.Fatalf("countingRuleModeForForwardType(%q) = %q, want %q", ft, got, countingRuleProcess)
		}
	}

	// 2. ensureCountingChainsWithCleanup performs a single `nft list table` when rules exist,
	//    and batches missing setup + rules into a single `nft -f -` when missing.
	stubDir := t.TempDir()
	callsFile := filepath.Join(stubDir, "nft.calls")
	stdinFile := filepath.Join(stubDir, "nft.stdin")
	modeFile := filepath.Join(stubDir, "nft.mode")

	nftStub := fmt.Sprintf(`#!/bin/sh
echo "$*" >> %q
MODE=$(cat %q 2>/dev/null || echo present)
if [ "$1" = "-n" ] && [ "$2" = "list" ] && [ "$3" = "table" ]; then
	if [ "$MODE" = "present" ]; then
		cat <<'EOF'
table inet justforward_traffic {
	chain input {
		type filter hook input priority mangle; policy accept;
		meta l4proto tcp tcp dport 18200 counter packets 1 bytes 64 comment "jf-stat-18200:in"
		meta l4proto tcp tcp dport 18200 ct state new ct status != confirmed counter packets 1 bytes 64 comment "jf-stat-18200:conn"
	}
	chain output {
		type filter hook output priority mangle; policy accept;
		meta l4proto tcp tcp sport 18200 counter packets 1 bytes 64 comment "jf-stat-18200:out"
	}
}
EOF
		exit 0
	fi
	exit 1
fi
if [ "$1" = "-f" ] && [ "$2" = "-" ]; then
	cat > %q
	exit 0
fi
exit 0
`, callsFile, modeFile, stdinFile)
	if err := os.WriteFile(filepath.Join(stubDir, "nft"), []byte(nftStub), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", stubDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	origKernelUnavail := kernelTrafficUnavailable
	kernelTrafficUnavailable = func() bool { return false }
	t.Cleanup(func() { kernelTrafficUnavailable = origKernelUnavail })

	rule := runningRule{RuleID: 200, SourcePort: 18200, ForwardType: "realm", Protocol: "tcp", TargetIP: "127.0.0.1", TargetPort: 19200}
	if err := os.WriteFile(modeFile, []byte("present"), 0644); err != nil {
		t.Fatal(err)
	}
	if !ensureCountingChainsWithCleanup(rule, false) {
		t.Fatal("expected ensureCountingChainsWithCleanup(present) to succeed")
	}
	rawCalls, err := os.ReadFile(callsFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawCalls)), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "list table inet") {
		t.Fatalf("expected exactly 1 nft list table call when rules already exist, got %d: %q", len(lines), string(rawCalls))
	}

	_ = os.Remove(callsFile)
	if err := os.WriteFile(modeFile, []byte("missing"), 0644); err != nil {
		t.Fatal(err)
	}
	if !ensureCountingChainsWithCleanup(rule, false) {
		t.Fatal("expected ensureCountingChainsWithCleanup(missing) to succeed via batched nft -f -")
	}
	rawCalls, err = os.ReadFile(callsFile)
	if err != nil {
		t.Fatal(err)
	}
	lines = strings.Split(strings.TrimSpace(string(rawCalls)), "\n")
	if len(lines) != 2 || lines[1] != "-f -" {
		t.Fatalf("expected 1 list table + 1 batched 'nft -f -' call, got %d: %q", len(lines), string(rawCalls))
	}
	batchScript, err := os.ReadFile(stdinFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"add table inet justforward_traffic", "add chain inet justforward_traffic input", "add chain inet justforward_traffic output", "jf-stat-18200:in", "jf-stat-18200:out", "jf-stat-18200:conn"} {
		if !strings.Contains(string(batchScript), want) {
			t.Fatalf("batched nft script missing %q:\n%s", want, string(batchScript))
		}
	}

	// 3. writeRunningRuleState skips rewriting unchanged state files.
	stateDir := t.TempDir()
	origAgentDir := agentStateDir
	agentStateDir = stateDir
	t.Cleanup(func() { agentStateDir = origAgentDir })

	writeRunningRuleState(rule)
	past := time.Unix(1700000000, 0)
	ruleFile := filepath.Join(stateDir, "port_18200.rule")
	targetFile := filepath.Join(stateDir, "target_18200.info")
	for _, f := range []string{ruleFile, filepath.Join(stateDir, "port_18200.fwtype"), targetFile} {
		if err := os.Chtimes(f, past, past); err != nil {
			t.Fatal(err)
		}
	}
	writeRunningRuleState(rule)
	if fi, err := os.Stat(ruleFile); err != nil || !fi.ModTime().Equal(past) {
		t.Fatalf("unchanged writeRunningRuleState rewrote %s: mod=%v want=%v", ruleFile, fi.ModTime(), past)
	}
	if fi, err := os.Stat(targetFile); err != nil || !fi.ModTime().Equal(past) {
		t.Fatalf("unchanged writeRunningRuleState rewrote %s: mod=%v want=%v", targetFile, fi.ModTime(), past)
	}
	rule.TargetPort = 19201
	writeRunningRuleState(rule)
	if fi, err := os.Stat(ruleFile); err != nil || !fi.ModTime().Equal(past) {
		t.Fatalf("unchanged ruleFile should not be rewritten on TargetPort update: mod=%v", fi.ModTime())
	}
	if got, err := os.ReadFile(targetFile); err != nil || !strings.Contains(string(got), "19201") {
		t.Fatalf("changed targetFile was not updated: got=%q err=%v", string(got), err)
	}
}

func TestBehavioralReadinessLazyListenAndKernelSnapshotReuse(t *testing.T) {
	stateDir := t.TempDir()
	stubDir := t.TempDir()
	callsFile := filepath.Join(stubDir, "kernel.calls")
	stubScript := fmt.Sprintf("#!/bin/sh\necho \"$0 $*\" >> %q\nexit 0\n", callsFile)
	for _, bin := range []string{"nft", "iptables", "ip6tables"} {
		if err := os.WriteFile(filepath.Join(stubDir, bin), []byte(stubScript), 0755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", stubDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	var listenSnapCalls atomic.Int32
	origAgentDir, origTrafficDir := agentStateDir, trafficStateDir
	origCaptureFn := captureRuntimeListenSnapshotFn
	origKernelUnavail := kernelTrafficUnavailable
	origRtCfg, origTunCfg := runtimeConfigPath, tunnelRuntimeConfigPath
	agentStateDir, trafficStateDir = stateDir, stateDir
	runtimeConfigPath = filepath.Join(stateDir, "missing-gost.json")
	tunnelRuntimeConfigPath = filepath.Join(stateDir, "missing-tunnel.json")
	captureRuntimeListenSnapshotFn = func() *runtimeListenSnapshot {
		listenSnapCalls.Add(1)
		return &runtimeListenSnapshot{tcpPorts: map[int][]string{}, udpPorts: map[int][]string{}, usable: true}
	}
	kernelTrafficUnavailable = func() bool { return false }
	invalidateLocalRuntimeReadinessCache()
	t.Cleanup(func() {
		agentStateDir, trafficStateDir = origAgentDir, origTrafficDir
		captureRuntimeListenSnapshotFn = origCaptureFn
		kernelTrafficUnavailable = origKernelUnavail
		runtimeConfigPath, tunnelRuntimeConfigPath = origRtCfg, origTunCfg
		invalidateLocalRuntimeReadinessCache()
	})

	// Two heartbeats within the readiness TTL on an idle host:
	// - listenSnapshot must stay lazy (0 captures)
	// - kernelSnapshot cmdCache must be reused across both calls (only 1 set of nft/ipt calls)
	_, _ = localRuntimeStateForHeartbeat()
	raw1, _ := os.ReadFile(callsFile)
	_, _ = localRuntimeStateForHeartbeat()
	raw2, _ := os.ReadFile(callsFile)

	if got := listenSnapCalls.Load(); got != 0 {
		t.Fatalf("expected 0 lazy listenSnapshot captures on idle host, got %d", got)
	}
	if !bytes.Equal(raw1, raw2) {
		t.Fatalf("second localRuntimeStateForHeartbeat within cache TTL spawned extra kernel commands:\nbefore:\n%s\nafter:\n%s", string(raw1), string(raw2))
	}

	// Unprivileged host (kernelTrafficUnavailable == true) must skip nft/iptables scans completely.
	_ = os.Remove(callsFile)
	kernelTrafficUnavailable = func() bool { return true }
	invalidateLocalRuntimeReadinessCache()
	_, _ = localRuntimeStateForHeartbeat()
	if raw, err := os.ReadFile(callsFile); err == nil && len(bytes.TrimSpace(raw)) > 0 {
		t.Fatalf("expected 0 nft/iptables scans when kernelTrafficUnavailable is true, got:\n%s", string(raw))
	}
}

func TestBehavioralHostSysinfoSingleReadAndOSInfoCache(t *testing.T) {
	sample := []byte("Inter-|   Receive |  Transmit\n" +
		" face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n" +
		"    lo: 999999 10 0 0 0 0 0 0 888888 10 0 0 0 0 0 0\n" +
		"  eth0: 12345 10 0 0 0 0 0 0 67890 12 0 0 0 0 0 0\n" +
		"  eth1: 1000 1 0 0 0 0 0 0 2000 2 0 0 0 0 0 0\n")
	rx, tx := scanProcNetDevInOutBytes(sample)
	if rx != 13345 || tx != 69890 {
		t.Fatalf("scanProcNetDevInOutBytes = (%d, %d), want (13345, 69890)", rx, tx)
	}
	if scanProcNetDevBytes(sample, 0) != rx || scanProcNetDevBytes(sample, 1) != tx {
		t.Fatal("scanProcNetDevBytes diverged from scanProcNetDevInOutBytes")
	}

	osInfoCache.mu.Lock()
	origVal, origExp := osInfoCache.value, osInfoCache.expiresAt
	osInfoCache.value, osInfoCache.expiresAt = "", time.Time{}
	osInfoCache.mu.Unlock()
	t.Cleanup(func() {
		osInfoCache.mu.Lock()
		osInfoCache.value, osInfoCache.expiresAt = origVal, origExp
		osInfoCache.mu.Unlock()
	})

	reads := 0
	mockRead := func(string) ([]byte, error) {
		reads++
		return []byte("NAME=\"Debian GNU/Linux\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n"), nil
	}
	t0 := time.Unix(9000, 0)
	v1 := osInfoWith(t0, mockRead)
	v2 := osInfoWith(t0.Add(osInfoCacheTTL-time.Second), mockRead)
	if reads != 1 || v1 != "Debian GNU/Linux 12 (bookworm)" || v2 != v1 {
		t.Fatalf("expected osInfoWith to cache within TTL: reads=%d v1=%q v2=%q", reads, v1, v2)
	}
	_ = osInfoWith(t0.Add(osInfoCacheTTL), mockRead)
	if reads != 2 {
		t.Fatalf("expected osInfoWith to refresh at TTL boundary, got reads=%d", reads)
	}
}

func TestBehavioralSSEEventStreamBytesBufferAndKeepalive(t *testing.T) {
	token := "sse-stream-test-token-777"
	eventPayload := map[string]any{
		"type": "agent-refresh",
		"data": map[string]any{"urgent": true, "reason": "wave2-sse-test"},
	}
	env, err := encrypt(eventPayload, token)
	if err != nil {
		t.Fatal(err)
	}
	envJSON, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}

	sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/stream" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set(agentAuthResultHeader, agentAuthResultAccepted)
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, ": keepalive\n\n: keepalive\n\ndata: %s\n\n", string(envJSON))
	}))
	defer sseSrv.Close()

	origRegistered := agentInstallationRegistered.Swap(true)
	origSuperseded := agentSuperseded.Swap(false)
	origRuntimeURL := runtimePanelURL.Load()
	origWakeSSE := heartbeatWakeFromSSE.Swap(false)
	origUrgentSSE := heartbeatUrgentWakeFromSSE.Swap(false)
	t.Cleanup(func() {
		agentInstallationRegistered.Store(origRegistered)
		agentSuperseded.Store(origSuperseded)
		if s, ok := origRuntimeURL.(string); ok {
			runtimePanelURL.Store(s)
		} else {
			runtimePanelURL.Store("")
		}
		heartbeatWakeFromSSE.Store(origWakeSSE)
		heartbeatUrgentWakeFromSSE.Store(origUrgentSSE)
	})

	setRuntimePanelURL(sseSrv.URL)
	err = runAgentEventStream(Config{PanelURL: sseSrv.URL, Token: token})
	if !errors.Is(err, io.EOF) {
		t.Fatalf("expected clean EOF from test SSE server, got err=%v", err)
	}
	if !heartbeatWakeFromSSE.Load() || !heartbeatUrgentWakeFromSSE.Load() {
		t.Fatalf("expected SSE agent-refresh event to set urgent wake flags: wake=%v urgent=%v", heartbeatWakeFromSSE.Load(), heartbeatUrgentWakeFromSSE.Load())
	}
}

func TestBehavioralWave3ZeroAllocHotPathEquivalence(t *testing.T) {
	// 1. normalizeRuntimeProtocol exact equivalence across canonical, whitespace, separator, and fallback inputs.
	protoCases := []struct {
		in   string
		want string
	}{
		{"", "tcp"},
		{"tcp", "tcp"},
		{"TCP", "tcp"},
		{"  tCp \t", "tcp"},
		{"udp", "udp"},
		{"UDP", "udp"},
		{"  QUIC ", "udp"},
		{"rudp", "udp"},
		{"KCP", "udp"},
		{"dtls", "udp"},
		{"both", "both"},
		{"BOTH", "both"},
		{"  BoTh  ", "both"},
		{"tcp+udp", "both"},
		{"TCP / UDP", "both"},
		{"udp_and_tcp", "both"},
		{"TCP-AND-UDP", "both"},
		{"udp\t+\ttcp", "both"},
		{"tcp" + strings.Repeat(" ", 32) + "+udp", "both"},
		{"tcp+udp+extra", "tcp"},
		{"unknown", "tcp"},
	}
	for _, tc := range protoCases {
		if got := normalizeRuntimeProtocol(tc.in); got != tc.want {
			t.Fatalf("normalizeRuntimeProtocol(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// 2. parseTrimmedASCIIInt & readRuleIDFile edge cases including >64B fallback.
	tmpDir := t.TempDir()
	var buf [64]byte
	if got := parseTrimmedASCIIInt([]byte(" \t42\r\n")); got != 42 {
		t.Fatalf("parseTrimmedASCIIInt(42) = %d, want 42", got)
	}
	if got := parseTrimmedASCIIInt([]byte("-17\n")); got != -17 {
		t.Fatalf("parseTrimmedASCIIInt(-17) = %d, want -17", got)
	}
	if got := parseTrimmedASCIIInt([]byte("abc")); got != 0 {
		t.Fatalf("parseTrimmedASCIIInt(abc) = %d, want 0", got)
	}
	longRulePath := filepath.Join(tmpDir, "port_18080.rule")
	if err := os.WriteFile(longRulePath, []byte(strings.Repeat(" ", 70)+"9876\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if rid, ok := readRuleIDFile(longRulePath, buf[:]); !ok || rid != 9876 {
		t.Fatalf("readRuleIDFile(>64B) = (%d, %v), want (9876, true)", rid, ok)
	}
	if _, ok := readRuleIDFile(filepath.Join(tmpDir, "missing.rule"), buf[:]); ok {
		t.Fatal("expected missing rule file to return ok=false")
	}

	// 3. sourceAnalyticsSampler.scan multi-tick delta accumulation, JSON schema parity, and day rollover.
	localIP := netip.MustParseAddr("198.51.100.10")
	local := map[netip.Addr]struct{}{localIP: {}}
	states := []localRuleState{
		{Port: "15000", RuleID: 501, ForwardType: "guard", Protocol: "tcp+udp"},
	}
	tick1 := "ipv4 2 tcp 6 431999 ESTABLISHED src=203.0.113.5 dst=198.51.100.10 sport=40001 dport=15000 packets=10 bytes=1000 src=198.51.100.10 dst=203.0.113.5 sport=15000 dport=40001 packets=12 bytes=2000 [ASSURED]\n" +
		"ipv4 2 udp 17 120 src=203.0.113.5 dst=198.51.100.10 sport=40002 dport=15000 packets=5 bytes=500 src=198.51.100.10 dst=203.0.113.5 sport=15000 dport=40002 packets=6 bytes=600 [ASSURED]\n"
	tick2 := "ipv4 2 tcp 6 431999 ESTABLISHED src=203.0.113.5 dst=198.51.100.10 sport=40001 dport=15000 packets=20 bytes=1400 src=198.51.100.10 dst=203.0.113.5 sport=15000 dport=40001 packets=22 bytes=2900 [ASSURED]\n" +
		"ipv4 2 udp 17 120 src=203.0.113.5 dst=198.51.100.10 sport=40002 dport=15000 packets=8 bytes=750 src=198.51.100.10 dst=203.0.113.5 sport=15000 dport=40002 packets=9 bytes=950 [ASSURED]\n"
	var sampler sourceAnalyticsSampler
	day1 := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	rows1, status1 := sampler.scan(strings.NewReader(tick1), states, local, day1)
	if status1 != "sampled" || len(rows1) != 1 || rows1[0].BytesIn != 0 || rows1[0].BytesOut != 0 || !rows1[0].Accounting {
		t.Fatalf("tick1 unexpected: status=%q rows=%+v", status1, rows1)
	}
	rows2, status2 := sampler.scan(strings.NewReader(tick2), states, local, day1.Add(3*time.Second))
	if status2 != "sampled" || len(rows2) != 1 {
		t.Fatalf("tick2 unexpected: status=%q rows=%+v", status2, rows2)
	}
	if rows2[0].RuleID != 501 || rows2[0].IP != "203.0.113.5" || rows2[0].BytesIn != 650 || rows2[0].BytesOut != 1250 || !rows2[0].Accounting {
		t.Fatalf("tick2 delta mismatch: %+v", rows2[0])
	}
	rawJSON, err := json.Marshal(rows2)
	if err != nil {
		t.Fatal(err)
	}
	var decoded []map[string]any
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded) != 1 || decoded[0]["ruleId"] != float64(501) || decoded[0]["ip"] != "203.0.113.5" || decoded[0]["bytesIn"] != float64(650) || decoded[0]["bytesOut"] != float64(1250) || decoded[0]["accounting"] != true {
		t.Fatalf("sourceAnalyticsRow JSON mismatch: %s", string(rawJSON))
	}
	// Day rollover clears seen/ipStrings cleanly and keeps scanning accurately.
	rows3, status3 := sampler.scan(strings.NewReader(tick2), states, local, day1.Add(24*time.Hour))
	if status3 != "sampled" || len(rows3) != 1 || rows3[0].IP != "203.0.113.5" || rows3[0].BytesIn != 0 || rows3[0].BytesOut != 0 {
		t.Fatalf("day rollover unexpected: status=%q rows=%+v", status3, rows3)
	}

	// 4. scanIPLimitFlowsWithScratch equivalence with scanIPLimitFlows + burst shrink + ipLimitState double-buffer observe.
	rawBig, specs, _, ctLocal := makeConntrackBenchFixture(1500)
	coldBig, err := scanIPLimitFlows(bytes.NewReader(rawBig), specs, ctLocal)
	if err != nil {
		t.Fatal(err)
	}
	var scratch ipLimitScanScratch
	warmBig, err := scanIPLimitFlowsWithScratch(bytes.NewReader(rawBig), specs, ctLocal, &scratch)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(coldBig, warmBig) {
		t.Fatalf("scanIPLimitFlowsWithScratch mismatch: got %d flows, want %d", len(warmBig), len(coldBig))
	}
	// Shrink from 1500 flows down to 10 flows triggers burst-cap release without corrupting results.
	rawSmall, _, _, _ := makeConntrackBenchFixture(10)
	coldSmall, err := scanIPLimitFlows(bytes.NewReader(rawSmall), specs, ctLocal)
	if err != nil {
		t.Fatal(err)
	}
	warmSmall, err := scanIPLimitFlowsWithScratch(bytes.NewReader(rawSmall), specs, ctLocal, &scratch)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(coldSmall, warmSmall) {
		t.Fatalf("scanIPLimitFlowsWithScratch shrink mismatch: got %d flows, want %d", len(warmSmall), len(coldSmall))
	}
	if scratch.seen != nil {
		t.Fatal("expected oversized scratch.seen map to be released after >4x flow drop")
	}

	var ipSt ipLimitState
	ipSt.configure(specs)
	t0 := time.Unix(20000, 0)
	ipSt.observe(coldBig, t0)
	pols := ipSt.observe(coldBig, t0.Add(ipLimitProbation))
	if len(pols) != len(specs) || len(pols[0].IPs) == 0 {
		t.Fatalf("expected admitted IPs after probation, got %+v", pols)
	}
	// Drop to empty flows and expire past ipLimitReleaseGrace.
	polsAfter := ipSt.observe(nil, t0.Add(ipLimitProbation+ipLimitReleaseGrace))
	if ipSt.nextFlows != nil {
		t.Fatal("expected oversized ipLimitState.nextFlows to be released after >4x drop")
	}
	if len(polsAfter[0].IPs) != 0 {
		t.Fatalf("expected all IPs released after grace, got %+v", polsAfter[0].IPs)
	}

	// 5. protocolGuardInspection first-chunk zero-copy (>= 512B), fragmented > 32B spillover, and SOCKS rejection.
	allPol := protocolPolicy{BlockHTTP: true, BlockTLS: true, BlockSocks: true}
	bigNonBlocked := bytes.Repeat([]byte("X"), 600)
	inspBig := newProtocolGuardInspection(allPol)
	if proto, blocked := inspBig.inspectClient(bigNonBlocked); blocked || proto != "" {
		t.Fatalf("unexpected block on non-blocked 600B payload: %q", proto)
	}
	if !inspBig.canPromoteClientFastpath() || !inspBig.canPromoteServerFastpath() || len(inspBig.clientSample) != 0 {
		t.Fatalf("expected zero-copy first-chunk fastpath promotion with empty clientSample, got done=%v srv=%v sampleLen=%d", inspBig.canPromoteClientFastpath(), inspBig.canPromoteServerFastpath(), len(inspBig.clientSample))
	}
	// Fragmented HTTP request > 32 bytes (spills past inline clientBuf[32]) still blocks cleanly.
	longHTTP := []byte("GET /very/long/path/that/exceeds/thirty-two/bytes/before/version HTTP/1.1\r\n")
	inspFrag := newProtocolGuardInspection(allPol)
	blocked := false
	for i := range longHTTP {
		if proto, ok := inspFrag.inspectClient(longHTTP[i : i+1]); ok {
			if proto != "http" {
				t.Fatalf("expected http block, got %q", proto)
			}
			blocked = true
			break
		}
	}
	if !blocked {
		t.Fatal("expected >32B fragmented HTTP request to be blocked")
	}
	// First-chunk SOCKS5 candidate followed by non-SOCKS server reply promotes both fastpaths.
	inspS5 := newProtocolGuardInspection(allPol)
	if _, ok := inspS5.inspectClient([]byte{0x05, 0x01, 0x00}); ok {
		t.Fatal("did not expect SOCKS5 block before server reply")
	}
	if inspS5.canPromoteClientFastpath() || inspS5.canPromoteServerFastpath() {
		t.Fatal("expected SOCKS5 candidate to defer fastpath until server reply")
	}
	if _, ok := inspS5.inspectServer([]byte{0x48, 0x49}); ok {
		t.Fatal("did not expect non-SOCKS server reply to block")
	}
	if !inspS5.canPromoteClientFastpath() || !inspS5.canPromoteServerFastpath() {
		t.Fatal("expected non-SOCKS server reply to promote both client and server fastpaths")
	}
}

func TestAdversarialWave4VerifierAndBoundaryHardening(t *testing.T) {
	// 1. parseTrimmedASCIIInt boundary parity with strconv.Atoi (including 32-bit/64-bit digit limits & overflow).
	intCases := []string{
		"0",
		"  +123456789 \r\n",
		"-123456789",
		strconv.Itoa(math.MaxInt32),
		strconv.Itoa(math.MinInt32),
		strconv.Itoa(math.MaxInt),
		strconv.Itoa(math.MinInt),
		"99999999999999999999999999", // overflows int -> 0
		"-99999999999999999999999999",
		"123abc",
		"",
		"   ",
	}
	for _, raw := range intCases {
		want, _ := strconv.Atoi(strings.TrimSpace(raw))
		if got := parseTrimmedASCIIInt([]byte(raw)); got != want {
			t.Fatalf("parseTrimmedASCIIInt(%q) = %d, want %d", raw, got, want)
		}
	}

	// 2. sourceAnalyticsSampler.scan must NOT panic if caller pre-sets day with nil seen/ipStrings.
	day := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	preDay := day.UTC().Add(8 * time.Hour).Format("2006-01-02")
	sampler := &sourceAnalyticsSampler{day: preDay}
	localIP := netip.MustParseAddr("198.51.100.10")
	local := map[netip.Addr]struct{}{localIP: {}}
	states := []localRuleState{{Port: "16000", RuleID: 601, ForwardType: "guard", Protocol: "tcp"}}
	ctLine := "ipv4 2 tcp 6 431999 ESTABLISHED src=203.0.113.7 dst=198.51.100.10 sport=41001 dport=16000 packets=2 bytes=200 src=198.51.100.10 dst=203.0.113.7 sport=16000 dport=41001 packets=2 bytes=300 [ASSURED]\n"
	rows, status := sampler.scan(strings.NewReader(ctLine), states, local, day)
	if status != "sampled" || len(rows) != 1 || rows[0].IP != "203.0.113.7" || rows[0].RuleID != 601 {
		t.Fatalf("unexpected pre-set day scan result: status=%q rows=%+v", status, rows)
	}

	// 3. Cross-version wire compat: missing optional fields default safely.
	legacySpec, matched, err := resolvePortForwardSpec(action{
		ForwardType: "realm",
		Protocol:    "tcp",
		SourcePort:  18801,
		TargetIP:    "127.0.0.1",
		TargetPort:  28801,
		PortForward: &PortForwardSpec{Tool: "realm", ListenPort: 18801, TargetHost: "127.0.0.1", TargetPort: 28801},
	}, true)
	if err != nil || !matched || legacySpec.ProxyProtocolVersion != 1 {
		t.Fatalf("legacy PortForwardSpec compat failed: spec=%+v matched=%v err=%v", legacySpec, matched, err)
	}
	if _, _, badErr := resolvePortForwardSpec(action{
		PortForward: &PortForwardSpec{Tool: "realm", ListenPort: 18802, TargetHost: "127.0.0.1", TargetPort: 28802, ProxyProtocolVersion: 3},
	}, true); badErr == nil {
		t.Fatal("expected invalid proxyProtocolVersion=3 to be rejected")
	}
	var legacyGuard guardRule
	if err := json.Unmarshal([]byte(`{"ruleId":77,"listenPort":18803,"targetIp":"127.0.0.1","targetPort":28803,"protocol":"tcp"}`), &legacyGuard); err != nil {
		t.Fatalf("unmarshal legacy guardRule: %v", err)
	}
	if normalizeProxyProtocolVersion(legacyGuard.ProxyProtocolVersion) != 1 {
		t.Fatalf("expected legacy guardRule proxyProtocolVersion default 1, got %d", normalizeProxyProtocolVersion(legacyGuard.ProxyProtocolVersion))
	}
}

type mockAcceptEvent struct {
	conn net.Conn
	err  error
}

type mockAcceptBackoffListener struct {
	events chan mockAcceptEvent
	closed atomic.Bool
}

func (l *mockAcceptBackoffListener) Accept() (net.Conn, error) {
	if l.closed.Load() {
		return nil, net.ErrClosed
	}
	ev, ok := <-l.events
	if !ok {
		return nil, net.ErrClosed
	}
	return ev.conn, ev.err
}
func (l *mockAcceptBackoffListener) Close() error {
	if l.closed.CompareAndSwap(false, true) {
		close(l.events)
	}
	return nil
}
func (l *mockAcceptBackoffListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}

func TestAdversarialWave4AcceptBackoffAndShutdownCancel(t *testing.T) {
	emfileErr := errors.New("too many open files")
	ln := &mockAcceptBackoffListener{events: make(chan mockAcceptEvent, 32)}
	for range 4 {
		ln.events <- mockAcceptEvent{err: emfileErr}
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	ln.events <- mockAcceptEvent{conn: c1}

	done := make(chan struct{})
	var mu sync.Mutex
	var delays []time.Duration
	handled := make(chan struct{}, 1)
	loopDone := make(chan struct{})

	go func() {
		defer close(loopDone)
		acceptWithRetry(ln, done, func(d time.Duration, _ error) {
			mu.Lock()
			delays = append(delays, d)
			mu.Unlock()
		}, func(c net.Conn) {
			_ = c.Close()
			handled <- struct{}{}
		})
	}()

	select {
	case <-handled:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for acceptWithRetry to recover after transient EMFILE burst")
	}

	mu.Lock()
	gotDelays := slices.Clone(delays)
	mu.Unlock()
	wantDelays := []time.Duration{5 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond, 40 * time.Millisecond}
	if !slices.Equal(gotDelays, wantDelays) {
		t.Fatalf("acceptWithRetry exponential backoff mismatch: got=%v want=%v", gotDelays, wantDelays)
	}

	// Next transient errors after a successful accept must reset backoff back to 5ms,
	// and closing done must wake acceptWithRetry promptly without waiting for 1s max backoff.
	for range 12 {
		ln.events <- mockAcceptEvent{err: emfileErr}
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(delays)
		mu.Unlock()
		if n >= 7 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	if len(delays) < 6 || delays[4] != 5*time.Millisecond || delays[5] != 10*time.Millisecond {
		t.Fatalf("expected backoff reset to 5ms/10ms after successful accept, got delays=%v", delays)
	}
	mu.Unlock()

	cancelStart := time.Now()
	close(done)
	_ = ln.Close()
	select {
	case <-loopDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("acceptWithRetry did not exit promptly after done closed")
	}
	if elapsed := time.Since(cancelStart); elapsed > 400*time.Millisecond {
		t.Fatalf("acceptWithRetry shutdown took too long: %v", elapsed)
	}
}

func TestAdversarialWave4HalfCloseDrainProtocolGuardAndFailover(t *testing.T) {
	// Backend reads until client EOF (CloseWrite), computes SHA-256 + echoes full payload back in staggered chunks.
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	go func() {
		for {
			c, err := backendLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				req, err := io.ReadAll(conn)
				if err != nil {
					return
				}
				// Stream response back in 16 KiB chunks with tiny pauses to stress half-close drain & coalesced lastActive.
				for off := 0; off < len(req); off += 16 * 1024 {
					end := min(off+16*1024, len(req))
					if _, werr := conn.Write(req[off:end]); werr != nil {
						return
					}
					time.Sleep(2 * time.Millisecond)
				}
			}(c)
		}
	}()
	bPort := backendLn.Addr().(*net.TCPAddr).Port

	payload := make([]byte, 192*1024)
	for i := range payload {
		payload[i] = byte('A' + (i % 26))
	}
	// Ensure payload does not trigger HTTP/TLS/SOCKS DPI.
	copy(payload[:8], []byte("JFHALF01"))
	wantSum := sha256.Sum256(payload)

	verifyRoundTrip := func(name, addr string) {
		t.Helper()
		c, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatalf("%s dial: %v", name, err)
		}
		defer c.Close()
		tc := c.(*net.TCPConn)
		for off := 0; off < len(payload); off += 24 * 1024 {
			if _, err := tc.Write(payload[off:min(off+24*1024, len(payload))]); err != nil {
				t.Fatalf("%s write: %v", name, err)
			}
		}
		if err := tc.CloseWrite(); err != nil {
			t.Fatalf("%s CloseWrite: %v", name, err)
		}
		_ = tc.SetReadDeadline(time.Now().Add(8 * time.Second))
		resp, err := io.ReadAll(tc)
		if err != nil {
			t.Fatalf("%s ReadAll after half-close: %v", name, err)
		}
		if len(resp) != len(payload) {
			t.Fatalf("%s half-close byte count mismatch: got=%d want=%d", name, len(resp), len(payload))
		}
		if gotSum := sha256.Sum256(resp); gotSum != wantSum {
			t.Fatalf("%s half-close payload corruption detected", name)
		}
	}

	// 1. protocolGuardServer: DPI enabled + unthrottled AND DPI enabled + rate-limited.
	for _, tc := range []struct {
		name  string
		limit int64
	}{
		{"guard-dpi-unthrottled", 0},
		{"guard-dpi-ratelimited", 4 * 1024 * 1024},
	} {
		gLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		gPort := gLn.Addr().(*net.TCPAddr).Port
		srv := newProtocolGuardServer(guardRule{
			RuleID: 9401, ListenPort: gPort, TargetIP: "127.0.0.1", TargetPort: bPort, Protocol: "tcp",
			Policy: protocolPolicy{BlockHTTP: true, BlockTLS: true, BlockSocks: true}, LimitIn: tc.limit, LimitOut: tc.limit,
		})
		srv.tcpLn = gLn
		go acceptWithRetry(srv.tcpLn, srv.done, func(time.Duration, error) {}, func(c net.Conn) { srv.handleConn(Config{}, c) })
		verifyRoundTrip(tc.name, gLn.Addr().String())
		srv.close()
	}

	// 2. failoverProxy half-close drain + ctx-backed dial cancellation on stop().
	fPort := pickFreePort(t, "tcp")
	spec := failoverSpec{
		Enabled: true, ListenPort: fPort, BindAddress: "127.0.0.1", Protocol: "tcp", Strategy: "fallback",
		Targets: []failoverTarget{{TargetIP: "127.0.0.1", TargetPort: bPort}, {TargetIP: "127.0.0.1", TargetPort: bPort}},
	}
	origStateDir := agentStateDir
	agentStateDir = t.TempDir()
	t.Cleanup(func() { agentStateDir = origStateDir })
	if !startFailoverProxy(9402, fPort, spec, nil) {
		t.Fatal("startFailoverProxy failed")
	}
	defer stopFailoverProxy(9402, fPort)
	verifyRoundTrip("failover-halfclose", net.JoinHostPort("127.0.0.1", strconv.Itoa(fPort)))

	// 3. Verify idle half-close drain timeout closes a silent peer cleanly in protocolGuardServer.
	silentLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silentLn.Close()
	silentStop := make(chan struct{})
	defer close(silentStop)
	go func() {
		for {
			c, err := silentLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
				<-silentStop // intentionally never closes its write half
			}(c)
		}
	}()
	origOv := failoverHalfCloseDrainTimeoutOverride.Swap(int64(80 * time.Millisecond))
	t.Cleanup(func() { failoverHalfCloseDrainTimeoutOverride.Store(origOv) })
	sgLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sgSrv := newProtocolGuardServer(guardRule{
		RuleID: 9403, ListenPort: sgLn.Addr().(*net.TCPAddr).Port,
		TargetIP: "127.0.0.1", TargetPort: silentLn.Addr().(*net.TCPAddr).Port, Protocol: "tcp",
	})
	sgSrv.tcpLn = sgLn
	go acceptWithRetry(sgSrv.tcpLn, sgSrv.done, func(time.Duration, error) {}, func(c net.Conn) { sgSrv.handleConn(Config{}, c) })
	defer sgSrv.close()

	sc, err := net.DialTimeout("tcp", sgLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	_, _ = sc.Write([]byte("ping"))
	_ = sc.(*net.TCPConn).CloseWrite()
	_ = sc.SetReadDeadline(time.Now().Add(2 * time.Second))
	startWait := time.Now()
	_, rerr := io.ReadAll(sc)
	if rerr != nil {
		t.Fatalf("expected clean EOF on idle half-close drain timeout, got %v", rerr)
	}
	if elapsed := time.Since(startWait); elapsed > time.Second {
		t.Fatalf("protocolGuard idle half-close drain took %v, expected ~80ms", elapsed)
	}
}

func TestAdversarialWave4SlowLorisDPIAndSocksServerReject(t *testing.T) {
	// Smart backend:
	// - Exact SOCKS5 greeting [0x05,0x01,0x00]: reply valid SOCKS5 [0x05,0x00] (must be blocked).
	// - Exact SOCKS5-lookalike greeting [0x05,0x01,0x02]: reply non-SOCKS "OK-NOT-SOCKS\n" and echo tail (must pass!).
	// - SOCKS4a greeting (first byte 0x04): reply valid SOCKS4 granted [0x00,0x5a,0,0,0,0,0,0] (must be blocked).
	// - Otherwise echo back "ECHO:" + request.
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	go func() {
		for {
			c, err := backendLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var head [3]byte
				if _, err := io.ReadFull(conn, head[:]); err != nil {
					return
				}
				if head == [3]byte{0x05, 0x01, 0x00} {
					_, _ = conn.Write([]byte{0x05, 0x00})
					return
				}
				if head == [3]byte{0x05, 0x01, 0x02} {
					_, _ = conn.Write([]byte("OK-NOT-SOCKS\n"))
					rest, _ := io.ReadAll(conn)
					_, _ = conn.Write(rest)
					return
				}
				if head[0] == 0x04 {
					// Read exact remaining 12 bytes of SOCKS4a greeting, then send valid SOCKS4 reply.
					var rest [12]byte
					if _, err := io.ReadFull(conn, rest[:]); err == nil {
						_, _ = conn.Write([]byte{0x00, 0x5a, 0, 0, 0, 0, 0, 0})
					}
					return
				}
				rest, _ := io.ReadAll(conn)
				_, _ = conn.Write(append([]byte("ECHO:"), append(head[:], rest...)...))
			}(c)
		}
	}()

	gLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := newProtocolGuardServer(guardRule{
		RuleID: 9410, ListenPort: gLn.Addr().(*net.TCPAddr).Port,
		TargetIP: "127.0.0.1", TargetPort: backendLn.Addr().(*net.TCPAddr).Port, Protocol: "tcp",
		Policy: protocolPolicy{BlockHTTP: true, BlockTLS: true, BlockSocks: true},
	})
	srv.tcpLn = gLn
	go acceptWithRetry(srv.tcpLn, srv.done, func(time.Duration, error) {}, func(c net.Conn) { srv.handleConn(Config{}, c) })
	defer srv.close()

	sendByteByByte := func(payload []byte, closeWrite bool) ([]byte, error) {
		c, err := net.DialTimeout("tcp", gLn.Addr().String(), 2*time.Second)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		tc := c.(*net.TCPConn)
		_ = tc.SetNoDelay(true)
		for i := range payload {
			if _, werr := tc.Write(payload[i : i+1]); werr != nil {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if closeWrite {
			_ = tc.CloseWrite()
		}
		_ = tc.SetReadDeadline(time.Now().Add(2 * time.Second))
		return io.ReadAll(tc)
	}

	// 1. Slow-loris >32B HTTP request (spills inline clientBuf[32] -> heap) MUST be blocked.
	longHTTP := []byte("GET /slow-loris/path/exceeding/thirty-two/bytes/before/http/version HTTP/1.1\r\nHost: a\r\n\r\n")
	if out, _ := sendByteByByte(longHTTP, true); len(out) != 0 {
		t.Fatalf("expected >32B slow-loris HTTP to be blocked, got %q", string(out))
	}

	// 2. Slow-loris TLS ClientHello MUST be blocked.
	tlsHello := make([]byte, 72)
	tlsHello[0], tlsHello[1], tlsHello[2], tlsHello[5] = 0x16, 0x03, 0x03, 0x01
	binary.BigEndian.PutUint16(tlsHello[3:5], 67)
	tlsHello[8] = 60
	if out, _ := sendByteByByte(tlsHello[:16], true); len(out) != 0 {
		t.Fatalf("expected slow-loris TLS to be blocked, got %q", string(out))
	}

	// 3. Slow-loris SOCKS5 & SOCKS4a with valid server replies MUST be blocked.
	if out, _ := sendByteByByte([]byte{0x05, 0x01, 0x00}, false); len(out) != 0 {
		t.Fatalf("expected slow-loris SOCKS5 with server reply to be blocked, got %q", out)
	}
	socks4a := []byte{0x04, 0x01, 0x00, 0x50, 0, 0, 0, 1, 0x00, 'a', '.', 'c', 'o', 'm', 0x00}
	if out, _ := sendByteByByte(socks4a, false); len(out) != 0 {
		t.Fatalf("expected slow-loris SOCKS4a with server reply to be blocked, got %q", out)
	}

	// 4. Slow-loris SOCKS5-lookalike client where server replies non-SOCKS MUST pass cleanly + promote fastpath!
	c, err := net.DialTimeout("tcp", gLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tc := c.(*net.TCPConn)
	_ = tc.SetNoDelay(true)
	for _, b := range []byte{0x05, 0x01, 0x02} {
		if _, err := tc.Write([]byte{b}); err != nil {
			t.Fatalf("write lookalike byte: %v", err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	_ = tc.SetReadDeadline(time.Now().Add(2 * time.Second))
	hdrResp := make([]byte, len("OK-NOT-SOCKS\n"))
	if _, err := io.ReadFull(tc, hdrResp); err != nil || string(hdrResp) != "OK-NOT-SOCKS\n" {
		t.Fatalf("expected non-SOCKS server reply to pass cleanly, got %q err=%v", string(hdrResp), err)
	}
	bulkTail := bytes.Repeat([]byte("Q"), 32*1024)
	if _, err := tc.Write(bulkTail); err != nil {
		t.Fatalf("write bulk tail after server-reject promotion: %v", err)
	}
	_ = tc.CloseWrite()
	tailResp, err := io.ReadAll(tc)
	if err != nil || !bytes.Equal(tailResp, bulkTail) {
		t.Fatalf("bulk tail after SOCKS server-reject mismatch: got=%d want=%d err=%v", len(tailResp), len(bulkTail), err)
	}
}

func TestAdversarialWave4HotReloadAndRuleChurnUnderConnectionStorm(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	go func() {
		for {
			c, err := backendLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf, _ := io.ReadAll(conn)
				_, _ = conn.Write(buf)
			}(c)
		}
	}()
	bPort := backendLn.Addr().(*net.TCPAddr).Port

	origStateDir := agentStateDir
	agentStateDir = t.TempDir()
	t.Cleanup(func() { agentStateDir = origStateDir })

	gLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gPort := gLn.Addr().(*net.TCPAddr).Port
	baseRule := guardRule{
		RuleID: 9420, ListenPort: gPort, TargetIP: "127.0.0.1", TargetPort: bPort, Protocol: "tcp",
		Policy: protocolPolicy{BlockHTTP: true, BlockTLS: true, BlockSocks: true},
	}
	srv := newProtocolGuardServer(baseRule)
	srv.tcpLn = gLn
	go acceptWithRetry(srv.tcpLn, srv.done, func(time.Duration, error) {}, func(c net.Conn) { srv.handleConn(Config{}, c) })

	fPort := pickFreePort(t, "tcp")
	fSpec := failoverSpec{
		Enabled: true, ListenPort: fPort, BindAddress: "127.0.0.1", Protocol: "tcp", Strategy: "fallback",
		Targets: []failoverTarget{{TargetIP: "127.0.0.1", TargetPort: bPort}, {TargetIP: "127.0.0.1", TargetPort: bPort}},
	}
	if !startFailoverProxy(9421, fPort, fSpec, nil) {
		t.Fatal("startFailoverProxy failed")
	}

	stopStorm := make(chan struct{})
	var okGuard, okFailover atomic.Int64
	var wg sync.WaitGroup

	// 12 concurrent guard clients + 12 concurrent failover clients hammering both proxies with half-close.
	for i := range 12 {
		wg.Add(2)
		go func(id int) {
			defer wg.Done()
			msg := []byte(fmt.Sprintf("STORM-GUARD-%02d-PAYLOAD", id))
			for {
				select {
				case <-stopStorm:
					return
				default:
				}
				c, derr := net.DialTimeout("tcp", gLn.Addr().String(), 500*time.Millisecond)
				if derr != nil {
					continue
				}
				_ = c.SetDeadline(time.Now().Add(time.Second))
				_, _ = c.Write(msg)
				_ = c.(*net.TCPConn).CloseWrite()
				got, rerr := io.ReadAll(c)
				_ = c.Close()
				if rerr == nil && bytes.Equal(got, msg) {
					okGuard.Add(1)
				}
			}
		}(i)
		go func(id int) {
			defer wg.Done()
			msg := []byte(fmt.Sprintf("STORM-FO-%02d-PAYLOAD", id))
			addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(fPort))
			for {
				select {
				case <-stopStorm:
					return
				default:
				}
				c, derr := net.DialTimeout("tcp", addr, 500*time.Millisecond)
				if derr != nil {
					continue
				}
				_ = c.SetDeadline(time.Now().Add(time.Second))
				_, _ = c.Write(msg)
				_ = c.(*net.TCPConn).CloseWrite()
				got, rerr := io.ReadAll(c)
				_ = c.Close()
				if rerr == nil && bytes.Equal(got, msg) {
					okFailover.Add(1)
				}
			}
		}(i)
	}

	// Concurrent hot-reload reconciler mutating rate limits & failover strategy under active load.
	reconcileDone := make(chan struct{})
	go func() {
		defer close(reconcileDone)
		strategies := []string{"fallback", "round_robin", "ip_hash", "random"}
		limits := []int64{0, 2 * 1024 * 1024, 8 * 1024 * 1024, 0}
		for round := range 20 {
			r := baseRule
			r.LimitIn = limits[round%len(limits)]
			r.LimitOut = limits[(round+1)%len(limits)]
			if round%2 == 1 {
				r.RateLimitScope = "user:99"
			}
			srv.updateRateLimits(r)

			sp := fSpec
			sp.Strategy = strategies[round%len(strategies)]
			_ = startFailoverProxy(9421, fPort, sp, nil)
			time.Sleep(10 * time.Millisecond)
		}
	}()

	<-reconcileDone
	// Tear down BOTH proxies while clients are still actively storming to exercise shutdown races!
	srv.close()
	stopFailoverProxy(9421, fPort)
	close(stopStorm)
	wg.Wait()

	if okGuard.Load() == 0 || okFailover.Load() == 0 {
		t.Fatalf("expected successful storm requests before teardown: guard=%d failover=%d", okGuard.Load(), okFailover.Load())
	}

	// Verify rustDataplaneClient crash-loop backoff & stdin cleanup when binary exits immediately.
	if runtime.GOOS != "windows" {
		scriptDir := t.TempDir()
		failBin := filepath.Join(scriptDir, "fail-dp.sh")
		if err := os.WriteFile(failBin, []byte("#!/bin/sh\nexit 1\n"), 0755); err != nil {
			t.Fatal(err)
		}
		dp := &rustDataplaneClient{
			binaryPath:  failBin,
			rpcTimeout:  time.Second,
			pending:     map[uint64]chan rustDataplaneMessage{},
			activeRules: map[string]guardRule{},
		}
		dp.enabled.Store(true)
		defer dp.stop()
		if _, _, err := dp.call("ping", nil, true); err == nil {
			t.Fatal("expected immediate-exit dataplane binary call to fail")
		}
		// Wait briefly for readLoop to reap child and set crash-loop backoff.
		waitDeadline := time.Now().Add(time.Second)
		for time.Now().Before(waitDeadline) {
			dp.mu.Lock()
			hasBackoff := dp.consecutiveStartFails > 0 && !dp.nextStartAllowedAt.IsZero()
			dp.mu.Unlock()
			if hasBackoff {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if _, _, err := dp.call("ping", nil, true); err == nil || !strings.Contains(err.Error(), "backoff") {
			t.Fatalf("expected crash-loop backoff error on immediate retry, got: %v", err)
		}

		// Verify managedProcessSupervisor rapid start/stop churn leaves zero active processes & zero hangs.
		sup := &managedProcessSupervisor{
			processes: map[string]*supervisedProcess{},
			opMu:      map[string]*supervisedOpLock{},
			onRestart: map[string]func(){},
		}
		sleepBin := filepath.Join(scriptDir, "sleep-proc.sh")
		if err := os.WriteFile(sleepBin, []byte("#!/bin/sh\nsleep 30\n"), 0755); err != nil {
			t.Fatal(err)
		}
		for i := range 3 {
			name := fmt.Sprintf("test-wave4-churn-%d", i)
			if err := sup.startOrUpdate(name, sleepBin, nil, fmt.Sprintf("sig-%d", i)); err != nil {
				t.Fatalf("supervisor start %s failed: %v", name, err)
			}
			if !sup.isActive(name) {
				t.Fatalf("expected %s active after start", name)
			}
			sup.stop(name)
			if sup.isActive(name) {
				t.Fatalf("expected %s inactive after stop", name)
			}
		}
		sup.stopAll()
	}
}

func TestAdversarialWave5PendingTrafficCorruptRecovery(t *testing.T) {
	dir := t.TempDir()
	origAgentDir, origTrafficDir := agentStateDir, trafficStateDir
	origSync := trafficStateDirectorySync
	agentStateDir, trafficStateDir = dir, dir
	trafficStateDirectorySync = func(string) error { return nil }
	t.Cleanup(func() {
		agentStateDir, trafficStateDir = origAgentDir, origTrafficDir
		trafficStateDirectorySync = origSync
		trafficPrevMu.Lock()
		clear(trafficPrevCache)
		trafficPrevMu.Unlock()
	})

	id := strings.Repeat("a", 64)
	if err := ensureTrafficReportIdentity(id); err != nil {
		t.Fatal(err)
	}
	// 1. Truncated/corrupt JSON in traffic_report.pending must self-heal (discard & return ok=false, err=nil).
	pendingPath := pendingTrafficReportPath()
	if err := os.WriteFile(pendingPath, []byte(`{"identity":"`+id+`","payload":`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := loadPendingTrafficReport(id); err != nil || ok {
		t.Fatalf("expected corrupt pending JSON to self-heal, got ok=%v err=%v", ok, err)
	}
	if _, statErr := os.Stat(pendingPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected corrupt pending file removed, statErr=%v", statErr)
	}

	// 2. Valid JSON with invalid metadata must also self-heal cleanly.
	if err := os.WriteFile(pendingPath, []byte(`{"identity":"`+id+`","statCount":5,"hasRuleTraffic":true,"payload":{"reportId":"r1","reportProducerId":"agent-`+id+`"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := loadPendingTrafficReport(id); err != nil || ok {
		t.Fatalf("expected invalid pending metadata to self-heal, got ok=%v err=%v", ok, err)
	}
	if _, statErr := os.Stat(pendingPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected invalid pending metadata file removed, statErr=%v", statErr)
	}

	// 3. Valid pending report for a different panel identity still clears baselines cleanly.
	otherID := strings.Repeat("b", 64)
	validOther := pendingTrafficReport{
		Identity:       otherID,
		HasHostTraffic: true,
		Payload:        map[string]any{"reportId": newTrafficReportID(), "reportProducerId": trafficReportProducerID(otherID), "hostTraffic": map[string]any{"bytesIn": 1, "bytesOut": 2}},
	}
	if err := savePendingTrafficReport(validOther); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := loadPendingTrafficReport(id); err != nil || ok {
		t.Fatalf("expected mismatched-identity pending report cleared cleanly, got ok=%v err=%v", ok, err)
	}
	if _, statErr := os.Stat(pendingPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected mismatched-identity pending file removed, statErr=%v", statErr)
	}
}

func TestAdversarialWave5SSEOversizedEventAndChallengeV2Skew(t *testing.T) {
	token := "wave5-secret-token-0123456789abcdef"

	// 1. Oversized multi-line SSE event (> 8 MiB without blank line) must fail fast instead of growing unboundedly.
	sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set(agentAuthResultHeader, agentAuthResultAccepted)
		w.WriteHeader(http.StatusOK)
		chunk := "data: " + strings.Repeat("A", 32*1024) + "\n"
		for range 300 { // ~9.6 MiB with no blank line separator
			if _, err := io.WriteString(w, chunk); err != nil {
				return
			}
		}
	}))
	defer sseSrv.Close()

	origRegistered := agentInstallationRegistered.Swap(true)
	origSuperseded := agentSuperseded.Swap(false)
	origRuntimeURL := runtimePanelURL.Load()
	t.Cleanup(func() {
		agentInstallationRegistered.Store(origRegistered)
		agentSuperseded.Store(origSuperseded)
		if s, ok := origRuntimeURL.(string); ok {
			runtimePanelURL.Store(s)
		} else {
			runtimePanelURL.Store("")
		}
		resetEncryptedPanelStateForTest()
		agentAuthChallengeCache.Lock()
		clear(agentAuthChallengeCache.panels)
		agentAuthChallengeCache.Unlock()
	})
	setRuntimePanelURL(sseSrv.URL)
	if err := runAgentEventStream(Config{PanelURL: sseSrv.URL, Token: token}); err == nil || !strings.Contains(err.Error(), "8 MiB") {
		t.Fatalf("expected oversized multi-line SSE event to abort with 8 MiB limit error, got: %v", err)
	}

	// 2. Challenge-v2 clock-skew recovery + keep-alive challenge body drain.
	resetEncryptedPanelStateForTest()
	agentAuthChallengeCache.Lock()
	clear(agentAuthChallengeCache.panels)
	agentAuthChallengeCache.Unlock()

	var challengeBytes [64]byte
	for i := range challengeBytes {
		challengeBytes[i] = byte(i + 1)
	}
	validChallenge := base64.RawURLEncoding.EncodeToString(challengeBytes[:])
	skewedPanelNow := time.Now().Add(10 * time.Minute)
	var syncAttempts atomic.Int32
	var sawV2 atomic.Bool

	panelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(agentAuthCapabilityHeader, agentAuthChallengeCapability)
		if r.URL.Path == "/api/agent/auth-challenge" {
			w.Header().Set("Content-Type", "application/json")
			// Include trailing spaces/newlines to verify fetchAgentAuthChallenges drains remaining body bytes cleanly.
			_, _ = fmt.Fprintf(w, "{\"v\":2,\"challenges\":[%q]}   \n\n", validChallenge)
			return
		}
		if r.URL.Path == "/api/sync" {
			attempt := syncAttempts.Add(1)
			authHdr := r.Header.Get("Authorization")
			if attempt == 1 && strings.HasPrefix(authHdr, "Bearer v1.") {
				w.Header().Set(agentAuthResultHeader, agentAuthResultRejected)
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":"timestamp out of window"}`)
				return
			}
			if !strings.HasPrefix(authHdr, "Bearer v2.") {
				w.Header().Set(agentAuthResultHeader, agentAuthResultRejected)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			sawV2.Store(true)
			env, err := encryptAt(map[string]any{"ok": true, "skewRecovered": true}, token, skewedPanelNow.UnixMilli())
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set(agentAuthResultHeader, agentAuthResultAccepted)
			w.Header().Set(encryptedResponseClockHeader, strconv.FormatInt(skewedPanelNow.UnixMilli(), 10))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(env)
			return
		}
		http.NotFound(w, r)
	}))
	defer panelSrv.Close()

	var out map[string]any
	if err := postWithClientToPanelURL(panelSrv.Client(), Config{PanelURL: panelSrv.URL, Token: token}, panelSrv.URL, "/api/agent/heartbeat", map[string]any{"ping": 1}, &out); err != nil {
		t.Fatalf("expected challenge-v2 clock-skew recovery to succeed, got err=%v", err)
	}
	if !sawV2.Load() || syncAttempts.Load() != 2 || out["skewRecovered"] != true {
		t.Fatalf("unexpected challenge-v2 recovery state: sawV2=%v attempts=%d out=%+v", sawV2.Load(), syncAttempts.Load(), out)
	}
}

func TestAdversarialWave5FirewallPartialFailureRollback(t *testing.T) {
	origExec := forwardExecCommand
	origIPv6 := hostSupportsIPv6Fn
	t.Cleanup(func() {
		forwardExecCommand = origExec
		hostSupportsIPv6Fn = origIPv6
	})
	hostSupportsIPv6Fn = func() bool { return false }

	// 1. applyIptablesForward partial failure rolls back ONLY newly inserted rules, leaving pre-existing rules untouched.
	var iptMu sync.Mutex
	var iptInserted, iptDeleted []string
	forwardExecCommand = func(_ context.Context, bin string, args ...string) ([]byte, error) {
		if strings.HasSuffix(bin, "nft") {
			return nil, nil
		}
		joined := strings.Join(args, " ")
		// Pre-existing rule check (-C) returns 0 for nat/PREROUTING tcp (simulating live rule),
		// returns 1 (missing) for nat/POSTROUTING and filter/FORWARD.
		if strings.Contains(joined, " -C ") {
			if strings.Contains(joined, "-t nat -C PREROUTING") {
				return nil, nil
			}
			return nil, errors.New("not found")
		}
		if strings.Contains(joined, " -A ") || strings.Contains(joined, " -I ") {
			if strings.Contains(joined, "-t filter -I FORWARD") {
				return []byte("iptables: Resource temporarily unavailable"), errors.New("exit status 1")
			}
			iptMu.Lock()
			iptInserted = append(iptInserted, joined)
			iptMu.Unlock()
			return nil, nil
		}
		if strings.Contains(joined, " -D ") {
			iptMu.Lock()
			iptDeleted = append(iptDeleted, joined)
			iptMu.Unlock()
			return nil, nil
		}
		return nil, nil
	}

	err := applyIptablesForward(PortForwardSpec{
		RuleID: 771, Tool: "iptables", Protocol: "tcp", ListenPort: 19001, TargetHost: "198.51.100.20", TargetPort: 29001,
	})
	if err == nil {
		t.Fatal("expected applyIptablesForward to fail when filter/FORWARD insert fails")
	}
	iptMu.Lock()
	insCopy, delCopy := slices.Clone(iptInserted), slices.Clone(iptDeleted)
	iptMu.Unlock()
	if len(insCopy) != 1 || !strings.Contains(insCopy[0], "-t nat -A POSTROUTING") {
		t.Fatalf("expected only newly inserted POSTROUTING rule tracked, got inserted=%v", insCopy)
	}
	if len(delCopy) != 1 || !strings.Contains(delCopy[0], "-t nat -D POSTROUTING") {
		t.Fatalf("expected rollback to delete ONLY newly inserted POSTROUTING rule (preserving pre-existing PREROUTING), got deleted=%v", delCopy)
	}

	// 2. applyNftablesForward partial failure rolls back ONLY newly added handles (not pre-existing handle 101).
	var nftMu sync.Mutex
	var nftDeletedHandles []string
	var nftAddedCount int
	forwardExecCommand = func(_ context.Context, bin string, args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		if strings.HasSuffix(bin, "nft") {
			if strings.Contains(joined, "list chain inet "+nftForwardTableName+" prerouting") {
				nftMu.Lock()
				added := nftAddedCount
				nftMu.Unlock()
				if added == 0 {
					return []byte("table inet justforward {\n\tchain prerouting {\n\t\tmeta l4proto tcp tcp dport 19002 dnat ip to 198.51.100.20:29002 comment \"jf-rule-772\" # handle 101\n\t}\n}\n"), nil
				}
				return []byte("table inet justforward {\n\tchain prerouting {\n\t\tmeta l4proto tcp tcp dport 19002 dnat ip to 198.51.100.20:29002 comment \"jf-rule-772\" # handle 101\n\t\tmeta l4proto tcp tcp dport 19002 dnat ip to 198.51.100.21:29002 comment \"jf-rule-772\" # handle 201\n\t}\n}\n"), nil
			}
			if strings.Contains(joined, "list chain inet "+nftForwardTableName+" postrouting") {
				return []byte("comment \"jf-dnat-masquerade\" # handle 10\n"), nil
			}
			if strings.Contains(joined, "list chain inet "+nftForwardTableName+" forward") {
				nftMu.Lock()
				added := nftAddedCount
				nftMu.Unlock()
				if added == 0 {
					return nil, nil
				}
				return []byte("table inet justforward {\n\tchain forward {\n\t\tmeta l4proto tcp ip daddr 198.51.100.21 tcp dport 29002 accept comment \"jf-rule-772-in\" # handle 202\n\t}\n}\n"), nil
			}
			if strings.Contains(joined, "add rule inet "+nftForwardTableName) {
				nftMu.Lock()
				nftAddedCount++
				cnt := nftAddedCount
				nftMu.Unlock()
				if cnt >= 3 { // fail on 3rd add rule (forward-out)
					return []byte("nft: netlink failure"), errors.New("exit status 1")
				}
				return nil, nil
			}
			if strings.Contains(joined, "delete rule ") {
				nftMu.Lock()
				nftDeletedHandles = append(nftDeletedHandles, args[len(args)-1])
				nftMu.Unlock()
				return nil, nil
			}
			return nil, nil
		}
		return nil, nil
	}

	err = applyNftablesForward(PortForwardSpec{
		RuleID: 772, Tool: "nftables", Protocol: "tcp", ListenPort: 19002, TargetHost: "198.51.100.21", TargetPort: 29002,
	})
	if err == nil {
		t.Fatal("expected applyNftablesForward to fail on 3rd rule add")
	}
	nftMu.Lock()
	gotH := slices.Clone(nftDeletedHandles)
	nftMu.Unlock()
	if !slices.Contains(gotH, "201") || !slices.Contains(gotH, "202") || slices.Contains(gotH, "101") {
		t.Fatalf("expected rollback to delete ONLY new handles 201 & 202 while preserving pre-existing handle 101, got deleted=%v", gotH)
	}
}

func TestAdversarialWave5UpgradeRollbackAndDNSWatchHysteresis(t *testing.T) {
	// 1. Streaming rollback restores backup cleanly even when rename is unavailable, and oversized download leaves zero temp files.
	dir := t.TempDir()
	dest := filepath.Join(dir, "justforward-agent")
	bak := dest + ".bak"
	origContent := bytes.Repeat([]byte("OLD-BINARY-"), 4096)
	newContent := []byte("NEW-BROKEN")
	if err := os.WriteFile(bak, origContent, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dest, newContent, 0755); err != nil {
		t.Fatal(err)
	}
	rollbackSwappedSlice([]swappedExecutable{{dest: dest, backup: bak, hadExisting: true}})
	got, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(got, origContent) {
		t.Fatalf("rollbackSwappedSlice restore mismatch: len=%d want=%d err=%v", len(got), len(origContent), err)
	}
	if _, err := os.Stat(bak); !os.IsNotExist(err) {
		t.Fatalf("expected backup removed after successful rollback, err=%v", err)
	}

	dlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/notfound" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "mirror missing asset")
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("X"), 4096))
	}))
	defer dlSrv.Close()

	stageDir := t.TempDir()
	if _, _, err := downloadReleaseAssetToFile(context.Background(), dlSrv.URL+"/notfound", stageDir, ".stage-*", 1024); err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatalf("expected HTTP 404 error, got: %v", err)
	}
	if _, _, err := downloadReleaseAssetToFile(context.Background(), dlSrv.URL+"/oversized", stageDir, ".stage-*", 1024); err == nil || !strings.Contains(err.Error(), "invalid asset size") {
		t.Fatalf("expected oversized asset rejection, got: %v", err)
	}
	if entries, err := os.ReadDir(stageDir); err != nil || len(entries) != 0 {
		t.Fatalf("expected zero leaked staging files after failed downloads, got entries=%d err=%v", len(entries), err)
	}

	// 2. DNS watch re-resolution confirmation hysteresis & rollback hold-down.
	dnsWatchMu.Lock()
	origSnap, origRet, origCand, origPending := dnsWatchSnapshot, dnsWatchRetiredSnapshots, dnsWatchCandidates, pendingDNSChanges
	dnsWatchSnapshot = map[string][]string{}
	dnsWatchRetiredSnapshots = map[string]dnsWatchRetiredSnapshot{}
	dnsWatchCandidates = map[string]dnsWatchCandidate{}
	pendingDNSChanges = nil
	dnsWatchMu.Unlock()
	t.Cleanup(func() {
		dnsWatchMu.Lock()
		dnsWatchSnapshot, dnsWatchRetiredSnapshots, dnsWatchCandidates, pendingDNSChanges = origSnap, origRet, origCand, origPending
		dnsWatchMu.Unlock()
	})

	items := []dnsWatchItem{{Host: "edge.example.com", Scope: "rule", RefID: 55}}
	t0 := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	// Initial seed resolves IP1.
	updateDNSWatchWithLookupAt(items, func(string) []string { return []string{"203.0.113.1"} }, t0)
	if len(takePendingDNSChanges()) != 0 {
		t.Fatal("initial DNS snapshot should not emit a change report")
	}
	// First observation of IP2 must NOT emit yet (confirmation hysteresis).
	if !updateDNSWatchWithLookupAt(items, func(string) []string { return []string{"203.0.113.2"} }, t0.Add(time.Second)) {
		t.Fatal("expected needsConfirm=true on first candidate change")
	}
	if len(takePendingDNSChanges()) != 0 {
		t.Fatal("single unconfirmed DNS flip must not emit change report")
	}
	// Confirming across dnsChangeConfirmations and dnsChangeConfirmationWindow emits exactly 1 report.
	for step := 1; step <= dnsChangeConfirmations; step++ {
		updateDNSWatchWithLookupAt(items, func(string) []string { return []string{"203.0.113.2"} }, t0.Add(time.Second+dnsChangeConfirmationWindow+time.Duration(step)*time.Second))
	}
	changes := takePendingDNSChanges()
	if len(changes) != 1 || !slices.Equal(changes[0].New, []string{"203.0.113.2"}) {
		t.Fatalf("expected 1 confirmed DNS change report to 203.0.113.2, got %+v", changes)
	}
	// Flapping back to retired IP1 within dnsRollbackHoldDown must be suppressed.
	for step := 1; step <= dnsChangeConfirmations+1; step++ {
		updateDNSWatchWithLookupAt(items, func(string) []string { return []string{"203.0.113.1"} }, t0.Add(time.Minute+time.Duration(step)*time.Second))
	}
	if flap := takePendingDNSChanges(); len(flap) != 0 {
		t.Fatalf("expected rollback to recently retired IP suppressed during hold-down, got %+v", flap)
	}
}

func TestAdversarialWave6DiagnosticsIsolationBoundsAndSanitization(t *testing.T) {
	// 1. cappedOutputBuf strictly bounds BOTH first-line overflow and rolling-tail overflow.
	truncBuf := cappedOutputBuf{limit: 100}
	truncBuf.appendLine(strings.Repeat("A", 10000))
	if got := truncBuf.string(); len(got) > 140 || !strings.Contains(got, "输出已截断") {
		t.Fatalf("expected first-line truncate cap <= 140B, got len=%d", len(got))
	}
	truncBuf.appendLine("should-be-dropped")
	if strings.Contains(truncBuf.string(), "should-be-dropped") {
		t.Fatal("expected subsequent lines dropped after truncate limit reached")
	}

	rollBuf := cappedOutputBuf{limit: 100, keep: 60}
	rollBuf.appendLine(strings.Repeat("B", 10000))
	rollBuf.appendLine(strings.Repeat("C", 5000) + "TAIL_END")
	if got := rollBuf.string(); len(got) > 140 || !strings.HasSuffix(got, "TAIL_END") {
		t.Fatalf("expected rolling buffer bounded <= 140B with latest tail preserved, got len=%d tail=%q", len(got), got[max(len(got)-16, 0):])
	}

	// 2. Ping target sanitization rejects flag/shell injection and accepts valid IPs & hostnames.
	for _, bad := range []string{"", "-c", "--help", "1.2.3.4;id", "a b", "foo\nbar", "a/b", strings.Repeat("a", 254)} {
		if isSafeSystemPingTarget(bad) {
			t.Fatalf("expected isSafeSystemPingTarget(%q) == false", bad)
		}
	}
	for _, good := range []string{"1.1.1.1", "2001:db8::1", "edge-1.example.com"} {
		if !isSafeSystemPingTarget(good) {
			t.Fatalf("expected isSafeSystemPingTarget(%q) == true", good)
		}
	}

	// 3. runLookingGlassTask validates IP, family, and TCP port bounds.
	if res := runLookingGlassTask(Config{}, lookingGlassTask{Method: "ping", ResolvedAddress: "-c"}); res.ExitCode == nil || *res.ExitCode == 0 {
		t.Fatalf("expected flag-injection target rejected, got %+v", res)
	}
	if res := runLookingGlassTask(Config{}, lookingGlassTask{Method: "tcp", ResolvedAddress: "127.0.0.1", Port: 70000}); res.ExitCode == nil || *res.ExitCode == 0 {
		t.Fatalf("expected out-of-range TCP port rejected, got %+v", res)
	}
	if res := runLookingGlassTask(Config{}, lookingGlassTask{Method: "ping6", ResolvedAddress: "127.0.0.1"}); res.ExitCode == nil || *res.ExitCode == 0 {
		t.Fatalf("expected IPv4/ping6 mismatch rejected, got %+v", res)
	}

	// 4. prepareLinkSpeedComponent rejects invalid proxy targets and oversized gost config.
	sCtx, sCancel := context.WithCancel(context.Background())
	defer sCancel()
	sess := &linkSpeedSession{ctx: sCtx, cancel: sCancel}
	if err := prepareLinkSpeedComponent(sess, linkSpeedTask{Protocol: "tcp"}, linkSpeedComponent{Kind: "proxy", Port: 18999, ListenHost: "127.0.0.1", Target: "bad-target"}); err == nil {
		t.Fatal("expected invalid speed proxy target rejected")
	}
	bigCfg := json.RawMessage(bytes.Repeat([]byte(" "), (2<<20)+16))
	if err := prepareLinkSpeedComponent(sess, linkSpeedTask{Protocol: "tcp"}, linkSpeedComponent{Kind: "gost", Port: 18999, ListenHost: "127.0.0.1", Config: bigCfg}); err == nil || !strings.Contains(err.Error(), "2 MiB") {
		t.Fatalf("expected >2 MiB speed gost config rejected, got err=%v", err)
	}

	// 5. Setpgid process-group kill reaps orphan grandchildren holding stdout open on timeout.
	if runtime.GOOS != "windows" {
		pidFile := filepath.Join(t.TempDir(), "grandchild.pid")
		script := fmt.Sprintf("sleep 30 & echo $! > %q; wait", pidFile)
		start := time.Now()
		_, err := commandCombinedOutputWithTimeout(150*time.Millisecond, "/bin/sh", "-c", script)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("expected timed out command to return error")
		}
		if elapsed > 3*time.Second {
			t.Fatalf("commandCombinedOutputWithTimeout hung waiting on grandchild: %v", elapsed)
		}
		if raw, rerr := os.ReadFile(pidFile); rerr == nil {
			if gcPID, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && gcPID > 1 {
				// Poll briefly for kernel process-group SIGKILL delivery.
				deadline := time.Now().Add(time.Second)
				for time.Now().Before(deadline) && isOSPIDAlive(gcPID) {
					time.Sleep(15 * time.Millisecond)
				}
				if isOSPIDAlive(gcPID) {
					_ = killOSPID(gcPID, 9)
					t.Fatalf("orphan grandchild pid=%d survived process-group timeout kill", gcPID)
				}
			}
		}
	}
}

func TestAdversarialWave6LocalControlAPIBoundsAndCancel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix domain socket test requires unix")
	}
	// Use a short socket path under /tmp to stay well within 104-byte macOS sun_path limit.
	sockDir, err := os.MkdirTemp("", "jf-w6-sock-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "api.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/health":
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"code":0}`)
			case "/huge":
				w.Header().Set("Content-Type", "application/json")
				chunk := bytes.Repeat([]byte("A"), 64*1024)
				for range 260 { // > 16 MiB
					if _, werr := w.Write(chunk); werr != nil {
						return
					}
				}
			case "/err":
				w.WriteHeader(http.StatusConflict)
				_, _ = io.WriteString(w, `{"code":409}`)
			default:
				http.NotFound(w, r)
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		closePooledUnixClientsForSocket(sock)
	})

	api, closeIdle := unixClient(sock, false)
	defer closeIdle()

	// 1. Valid GET succeeds cleanly.
	if data, err := api.request(context.Background(), "GET", "/health", nil); err != nil || !bytes.Contains(data, []byte(`"code":0`)) {
		t.Fatalf("unix API GET /health failed: data=%q err=%v", string(data), err)
	}
	// 2. Oversized > 16 MiB response is rejected cleanly.
	if _, err := api.request(context.Background(), "GET", "/huge", nil); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("expected oversized unix API response rejected, got err=%v", err)
	}
	// 3. Non-200 returns typed *unixAPIError.
	var apiErr *unixAPIError
	if _, err := api.request(context.Background(), "POST", "/err", map[string]any{"x": 1}); !errors.As(err, &apiErr) || apiErr.status != http.StatusConflict {
		t.Fatalf("expected *unixAPIError 409, got err=%v", err)
	}
	// 4. pollGet respects immediate context cancellation on missing socket without sleeping 50ms.
	missingAPI, closeMissing := unixClient(filepath.Join(sockDir, "missing.sock"), false)
	defer closeMissing()
	cctx, ccancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(10 * time.Millisecond)
		ccancel()
	}()
	start := time.Now()
	if _, err := missingAPI.pollGet(cctx, "/health"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from pollGet, got err=%v", err)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("pollGet did not cancel promptly: %v", elapsed)
	}
}

type mockDualStackFirewall struct {
	mu          sync.Mutex
	ipv6Enabled bool
	failV4      bool
	chains      map[string]map[string][][]string // bin -> chain -> rules
	runs        []string
}

func newMockDualStackFirewall(ipv6 bool) *mockDualStackFirewall {
	return &mockDualStackFirewall{
		ipv6Enabled: ipv6,
		chains: map[string]map[string][][]string{
			"iptables":  {"PREROUTING": nil, "OUTPUT": nil},
			"ip6tables": {"PREROUTING": nil, "OUTPUT": nil},
		},
	}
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
	case "-N":
		cs[args[1]] = nil
	case "-C":
		ch, spec := args[1], args[2:]
		for _, r := range cs[ch] {
			if slices.Equal(r, spec) {
				return "", nil
			}
		}
		return "", errors.New("missing")
	case "-I":
		ch, spec := args[1], args[3:]
		cs[ch] = append([][]string{slices.Clone(spec)}, cs[ch]...)
	case "-A":
		ch, spec := args[1], args[2:]
		cs[ch] = append(cs[ch], slices.Clone(spec))
	case "-D":
		ch, spec := args[1], args[2:]
		for i, r := range cs[ch] {
			if slices.Equal(r, spec) {
				cs[ch] = append(cs[ch][:i], cs[ch][i+1:]...)
				return "", nil
			}
		}
	case "-F":
		cs[args[1]] = nil
	case "-X":
		delete(cs, args[1])
	}
	return "", nil
}

func TestAdversarialWave6DualStackIPv6AccessLimitsAndPartialRecovery(t *testing.T) {
	fw := newMockDualStackFirewall(true)
	sets := map[string]map[string]bool{}
	var destroyFailedOnce bool
	var destroyedSets []string
	runIPSet := func(input string, args ...string) (string, error) {
		if len(args) >= 1 && args[0] == "restore" {
			for _, raw := range strings.Split(input, "\n") {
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
					delete(sets, f[1])
				}
			}
			return "", nil
		}
		if len(args) == 2 && args[0] == "save" {
			name := args[1]
			s, ok := sets[name]
			if !ok {
				return "", fmt.Errorf("missing set %s", name)
			}
			var sb strings.Builder
			for ip := range s {
				fmt.Fprintf(&sb, "add %s %s\n", name, ip)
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
			return "", nil
		}
		return "", nil
	}

	// 1. Mixed IPv4, IPv4-mapped IPv6, and non-canonical duplicate IPv6 entries deduplicate cleanly across families.
	pols := []ipLimitPolicy{{
		Spec: ipAccessLimitSpec{UserID: 42, MaxIPs: 2, TCPPorts: []int{18443}},
		IPs:  []string{"203.0.113.5", "::ffff:203.0.113.5", "2001:0db8::1", "2001:db8::1"},
		Full: true,
	}}
	if err := syncIPLimitFirewallWith(fw, pols, false, true, runIPSet); err != nil {
		t.Fatalf("dual-stack apply failed: %v", err)
	}
	v4Set, v6Set := ipLimitSetName(42, false), ipLimitSetName(42, true)
	if len(sets[v4Set]) != 1 || !sets[v4Set]["203.0.113.5"] {
		t.Fatalf("expected canonical deduplicated v4 ipset, got %+v", sets[v4Set])
	}
	if len(sets[v6Set]) != 1 || !sets[v6Set]["2001:db8::1"] {
		t.Fatalf("expected canonical deduplicated v6 ipset, got %+v", sets[v6Set])
	}
	// checkOnly with non-canonical duplicates must NOT report false membership drift!
	if err := syncIPLimitFirewallWith(fw, pols, true, true, runIPSet); err != nil {
		t.Fatalf("expected dual-stack checkOnly to pass without drift, got: %v", err)
	}

	// 2. Partial failure during teardown (IPv4 fails + 1 stale ipset busy) STILL tears down IPv6 chains and destroys remaining stale sets.
	fw.failV4 = true
	err := syncIPLimitFirewallWith(fw, nil, false, true, runIPSet)
	if err == nil || !strings.Contains(err.Error(), "simulated iptables v4 failure") || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("expected combined v4 + busy-set error on partial teardown, got: %v", err)
	}
	// IPv6 chains must be completely removed even though IPv4 failed!
	if len(fw.chains["ip6tables"]) != 2 || len(fw.chains["ip6tables"]["PREROUTING"]) != 0 || len(fw.chains["ip6tables"]["OUTPUT"]) != 0 {
		t.Fatalf("expected ip6tables chains fully torn down despite v4 error, got %+v", fw.chains["ip6tables"])
	}
	// Both stale sets (v4 and v6) must have been attempted for destruction (one succeeded after the first failed).
	if len(destroyedSets) != 2 {
		t.Fatalf("expected both stale ipsets attempted during teardown despite first error, got %v", destroyedSets)
	}
}

type wave7StallingWriteConn struct {
	mu           sync.Mutex
	stallOnCall  int
	writeCalls   int
	deadlineSets int
	writeDL      time.Time
	lastSetDL    time.Time
	written      bytes.Buffer
	closeOnce    sync.Once
	closedCh     chan struct{}
}

func newWave7StallingWriteConn(stallOnCall int) *wave7StallingWriteConn {
	return &wave7StallingWriteConn{stallOnCall: stallOnCall, closedCh: make(chan struct{})}
}
func (c *wave7StallingWriteConn) Read(p []byte) (int, error) {
	<-c.closedCh
	return 0, io.EOF
}
func (c *wave7StallingWriteConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writeCalls++
	call := c.writeCalls
	dl := c.writeDL
	if c.stallOnCall <= 0 || call != c.stallOnCall {
		_, _ = c.written.Write(p)
		c.mu.Unlock()
		return len(p), nil
	}
	c.mu.Unlock()
	if dl.IsZero() {
		<-c.closedCh
		return 0, net.ErrClosed
	}
	wait := time.Until(dl)
	if wait <= 0 {
		return 0, os.ErrDeadlineExceeded
	}
	tm := time.NewTimer(wait)
	defer tm.Stop()
	select {
	case <-tm.C:
		return 0, os.ErrDeadlineExceeded
	case <-c.closedCh:
		return 0, net.ErrClosed
	}
}
func (c *wave7StallingWriteConn) Close() error {
	c.closeOnce.Do(func() { close(c.closedCh) })
	return nil
}
func (c *wave7StallingWriteConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 19998}
}
func (c *wave7StallingWriteConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 19999}
}
func (c *wave7StallingWriteConn) SetDeadline(t time.Time) error     { return c.SetWriteDeadline(t) }
func (c *wave7StallingWriteConn) SetReadDeadline(t time.Time) error { return nil }
func (c *wave7StallingWriteConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDL = t
	c.lastSetDL = t
	if !t.IsZero() {
		c.deadlineSets++
	}
	c.mu.Unlock()
	return nil
}
func (c *wave7StallingWriteConn) snapshot() (deadlineSets int, lastDL time.Time, written []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.deadlineSets, c.lastSetDL, append([]byte(nil), c.written.Bytes()...)
}

func TestAdversarialWave7GuardBackendWriteDeadlineAndProxyFastFail(t *testing.T) {
	// 1. Slow-loris / 0-window backend write deadline on ProxyProtocolSend header AND initial first payload.
	for _, tc := range []struct {
		name        string
		stallOnCall int
		wantMinSets int
	}{
		{"stall_on_proxy_header", 1, 1},
		{"stall_on_initial_payload", 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := newWave7StallingWriteConn(tc.stallOnCall)
			srv := newProtocolGuardServer(guardRule{
				RuleID: 701, ListenPort: 17001, TargetIP: "127.0.0.1", TargetPort: 17002,
				Protocol: "tcp", ProxyProtocolReceive: true, ProxyProtocolSend: true, ProxyProtocolVersion: 2,
			})
			defer srv.close()
			srv.initialWriteTimeout = 80 * time.Millisecond
			srv.tcpDialContext = func(context.Context, string, string) (net.Conn, error) {
				return backend, nil
			}
			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()

			done := make(chan struct{})
			start := time.Now()
			go func() {
				srv.handleConn(Config{}, serverConn)
				close(done)
			}()
			_, _ = clientConn.Write([]byte("PROXY TCP4 203.0.113.5 198.51.100.1 40001 443\r\nhello-wave7"))
			select {
			case <-done:
			case <-time.After(1500 * time.Millisecond):
				t.Fatalf("handleConn stalled against 0-window backend (case=%s)", tc.name)
			}
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("expected initial write deadline (~80ms), took %v", elapsed)
			}
			sets, lastDL, _ := backend.snapshot()
			if sets < tc.wantMinSets {
				t.Fatalf("expected at least %d non-zero SetWriteDeadline calls, got %d", tc.wantMinSets, sets)
			}
			if !lastDL.IsZero() {
				t.Fatalf("expected SetWriteDeadline cleared to zero after initial write, got %v", lastDL)
			}
		})
	}

	// 2. Healthy backend receives PROXY v2 header + initial payload, and write deadline is cleared before relay.
	t.Run("healthy_backend_clears_deadline", func(t *testing.T) {
		backend := newWave7StallingWriteConn(0)
		srv := newProtocolGuardServer(guardRule{
			RuleID: 702, ListenPort: 17003, TargetIP: "127.0.0.1", TargetPort: 17004,
			Protocol: "tcp", ProxyProtocolReceive: true, ProxyProtocolSend: true, ProxyProtocolVersion: 2,
		})
		defer srv.close()
		srv.initialWriteTimeout = 80 * time.Millisecond
		srv.tcpDialContext = func(context.Context, string, string) (net.Conn, error) {
			return backend, nil
		}
		clientConn, serverConn := net.Pipe()
		done := make(chan struct{})
		go func() {
			srv.handleConn(Config{}, serverConn)
			close(done)
		}()
		_, _ = clientConn.Write([]byte("PROXY TCP4 203.0.113.5 198.51.100.1 40001 443\r\nhello-initial"))
		// Wait past initialWriteTimeout and send a second chunk to confirm deadline was cleared for relay.
		time.Sleep(110 * time.Millisecond)
		if _, err := clientConn.Write([]byte("-after-deadline")); err != nil {
			t.Fatalf("second relay write failed: %v", err)
		}
		_ = clientConn.Close()
		srv.close()
		select {
		case <-done:
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("handleConn did not exit cleanly after client close")
		}
		sets, lastDL, written := backend.snapshot()
		if sets < 2 || !lastDL.IsZero() {
			t.Fatalf("expected >=2 deadline sets and cleared zero deadline, got sets=%d lastDL=%v", sets, lastDL)
		}
		info, rem, ok, err := consumeProxyProtocol(written)
		if err != nil || !ok || info.SourceIP != "203.0.113.5" || info.SourcePort != 40001 {
			t.Fatalf("unexpected backend PROXY v2 frame: ok=%v err=%v info=%+v", ok, err, info)
		}
		if string(rem) != "hello-initial-after-deadline" {
			t.Fatalf("unexpected relayed payload %q", string(rem))
		}
	})

	// 3. Guard shutdown mid-PROXY-header cancels immediately without waiting for the 5s read timeout.
	t.Run("shutdown_mid_proxy_header_cancels_fast", func(t *testing.T) {
		srv := newProtocolGuardServer(guardRule{
			RuleID: 703, ListenPort: 17005, TargetIP: "127.0.0.1", TargetPort: 17006,
			Protocol: "tcp", ProxyProtocolReceive: true,
		})
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		done := make(chan struct{})
		go func() {
			srv.handleConn(Config{}, serverConn)
			close(done)
		}()
		_, _ = clientConn.Write([]byte("P"))
		time.Sleep(30 * time.Millisecond)
		cancelStart := time.Now()
		srv.close()
		select {
		case <-done:
		case <-time.After(800 * time.Millisecond):
			t.Fatal("handleConn stalled on shutdown mid-PROXY header instead of canceling immediately")
		}
		if elapsed := time.Since(cancelStart); elapsed > 600*time.Millisecond {
			t.Fatalf("shutdown mid-PROXY took too long: %v", elapsed)
		}
	})

	// 4. Malformed or oversized PROXY v2 headers fail fast at byte 13/14/16 instead of stalling 5s.
	v2Sig := append([]byte(nil), proxyProtocolV2Signature...)
	for _, tc := range []struct {
		name       string
		payload    []byte
		wantSubstr string
	}{
		{"invalid_cmd_byte13", append(slices.Clone(v2Sig), 0x2f), "header"},
		{"invalid_version_byte13", append(slices.Clone(v2Sig), 0x31), "header"},
		{"invalid_fam_byte14", append(slices.Clone(v2Sig), 0x21, 0x99), "header"},
		{"short_tcp4_len_byte16", append(slices.Clone(v2Sig), 0x21, 0x11, 0x00, 0x04), "payload"},
		{"oversized_payload_byte16", append(slices.Clone(v2Sig), 0x21, 0x11, 0xff, 0xff), "oversized"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			defer serverConn.Close()
			start := time.Now()
			_, _, _, err := consumeProxyProtocolFromConn(serverConn, tc.payload, 5*time.Second)
			elapsed := time.Since(start)
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !strings.Contains(strings.ToLower(err.Error()), tc.wantSubstr) {
				t.Fatalf("expected error containing %q for %s, got %q", tc.wantSubstr, tc.name, err.Error())
			}
			if elapsed > 500*time.Millisecond {
				t.Fatalf("malformed PROXY v2 %s stalled for %v instead of failing fast", tc.name, elapsed)
			}
		})
	}
}

func TestAdversarialWave7EventStreamChallengeTimeoutAndErrorBodyCap(t *testing.T) {
	// 1. Coalesced st.fetchDone waiter honors bounded ctx deadline on Timeout:0 client (never hangs).
	t.Run("coalesced_waiter_bounded_timeout", func(t *testing.T) {
		panelURL := fmt.Sprintf("https://wave7-coalesced-%d.example.invalid", time.Now().UnixNano())
		key := normalizePanelURL(panelURL)
		fetchDone := make(chan struct{})
		withLock(&agentAuthChallengeCache.Mutex, func() {
			agentAuthChallengeCache.panels[key] = &agentAuthChallengePanelState{
				advertised: true,
				fetchDone:  fetchDone,
			}
		})
		defer func() {
			close(fetchDone)
			withLock(&agentAuthChallengeCache.Mutex, func() {
				delete(agentAuthChallengeCache.panels, key)
			})
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		auth, err := newAgentRequestAuthWithBodies(ctx, &http.Client{Timeout: 0}, panelURL, "test-token-wave7", http.MethodGet, "/api/stream", nil, []byte("{}"))
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("expected fallback v1 auth on challenge wait timeout, got err=%v", err)
		}
		if auth.version != "v1" {
			t.Fatalf("expected v1 fallback auth after challenge wait timeout, got %q", auth.version)
		}
		if elapsed > 800*time.Millisecond {
			t.Fatalf("coalesced challenge wait exceeded bounded timeout: %v", elapsed)
		}
	})

	// 2. Live stalled /api/agent/auth-challenge server on Timeout:0 client unblocks on ctx deadline.
	t.Run("stalled_challenge_server_bounded_timeout", func(t *testing.T) {
		handlerDone := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
			close(handlerDone)
		}))
		defer srv.Close()

		key := normalizePanelURL(srv.URL)
		withLock(&agentAuthChallengeCache.Mutex, func() {
			agentAuthChallengeCache.panels[key] = &agentAuthChallengePanelState{advertised: true}
		})
		defer withLock(&agentAuthChallengeCache.Mutex, func() {
			delete(agentAuthChallengeCache.panels, key)
		})

		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()
		start := time.Now()
		auth, err := newAgentRequestAuthWithBodies(ctx, &http.Client{Timeout: 0}, srv.URL, "test-token-wave7", http.MethodGet, "/api/stream", nil, []byte("{}"))
		elapsed := time.Since(start)
		if err != nil || auth.version != "v1" {
			t.Fatalf("expected v1 fallback on stalled challenge fetch, got auth=%+v err=%v", auth, err)
		}
		if elapsed > 900*time.Millisecond {
			t.Fatalf("stalled challenge fetch exceeded bounded timeout: %v", elapsed)
		}
		select {
		case <-handlerDone:
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("stalled challenge HTTP handler did not observe request context cancellation")
		}
	})

	// 3. runAgentEventStream cancels cleanly when streamCtx is canceled during a stalled non-200 error body.
	t.Run("event_stream_stalled_non200_cancels_cleanly", func(t *testing.T) {
		headersSent := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("partial-error"))
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			select {
			case <-headersSent:
			default:
				close(headersSent)
			}
			<-r.Context().Done()
		}))
		defer srv.Close()

		oldReg := agentInstallationRegistered.Swap(true)
		defer agentInstallationRegistered.Store(oldReg)
		oldSup := agentSuperseded.Swap(false)
		defer agentSuperseded.Store(oldSup)

		errCh := make(chan error, 1)
		go func() {
			errCh <- runAgentEventStream(Config{PanelURL: srv.URL, Token: "test-token-wave7-stream"})
		}()

		select {
		case <-headersSent:
		case <-time.After(2 * time.Second):
			t.Fatal("SSE server did not receive request")
		}
		time.Sleep(40 * time.Millisecond)
		withLock(&panelURLStream.Mutex, func() {
			if panelURLStream.cancel != nil {
				panelURLStream.cancel()
			}
		})
		select {
		case err := <-errCh:
			if err == nil || (!strings.Contains(err.Error(), "502") && !errors.Is(err, context.Canceled)) {
				t.Fatalf("expected 502 or context canceled event stream error, got %v", err)
			}
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("runAgentEventStream hung reading stalled 502 error body")
		}
	})
}

func TestAdversarialWave7UpgradeBoundsAndSocatPartialRollback(t *testing.T) {
	// 1. Redirect policy strips Authorization, Cookie, and Proxy-Authorization, and rejects downgrade/bad scheme/excess hops.
	httpsOrig, _ := http.NewRequest(http.MethodGet, "https://github.com/org/repo/releases/download/v1/bin", nil)
	httpsNext, _ := http.NewRequest(http.MethodGet, "https://objects.githubusercontent.com/asset", nil)
	httpsNext.Header.Set("Authorization", "Bearer secret")
	httpsNext.Header.Set("Cookie", "session=secret")
	httpsNext.Header.Set("Proxy-Authorization", "Basic secret")
	if err := checkReleaseUpgradeRedirect(httpsNext, []*http.Request{httpsOrig}); err != nil {
		t.Fatalf("expected valid https->https redirect to succeed, got %v", err)
	}
	for _, h := range []string{"Authorization", "Cookie", "Proxy-Authorization"} {
		if got := httpsNext.Header.Get(h); got != "" {
			t.Fatalf("expected redirect to strip %s header, got %q", h, got)
		}
	}
	fileNext, _ := http.NewRequest(http.MethodGet, "file:///etc/passwd", nil)
	if err := checkReleaseUpgradeRedirect(fileNext, []*http.Request{httpsOrig}); err == nil {
		t.Fatal("expected file:// redirect to be rejected")
	}
	tooManyVia := make([]*http.Request, 10)
	for i := range tooManyVia {
		tooManyVia[i] = httpsOrig
	}
	if err := checkReleaseUpgradeRedirect(httpsNext, tooManyVia); err == nil {
		t.Fatal("expected >=10 redirects to be rejected")
	}

	// 2. Oversized Content-Length fails fast without streaming or creating any temp file in destDir.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "999999999")
		w.WriteHeader(http.StatusOK)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		<-r.Context().Done()
	}))
	defer srv.Close()

	stageDir := t.TempDir()
	start := time.Now()
	if _, _, err := downloadReleaseAssetToFile(context.Background(), srv.URL+"/big", stageDir, ".stage-*", 1024); err == nil || !strings.Contains(err.Error(), "invalid asset size") {
		t.Fatalf("expected Content-Length fast-fail for downloadReleaseAssetToFile, got %v", err)
	}
	if _, err := downloadReleaseAsset(context.Background(), srv.URL+"/big", 1024); err == nil || !strings.Contains(err.Error(), "invalid asset size") {
		t.Fatalf("expected Content-Length fast-fail for downloadReleaseAsset, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("oversized Content-Length checks stalled for %v", elapsed)
	}
	if entries, err := os.ReadDir(stageDir); err != nil || len(entries) != 0 {
		t.Fatalf("expected zero temp files created on oversized Content-Length reject, got %d (err=%v)", len(entries), err)
	}
	if _, _, err := downloadReleaseAssetToFile(context.Background(), srv.URL+"/big", stageDir, ".stage-*", 0); err == nil || !strings.Contains(err.Error(), "invalid max asset size") {
		t.Fatalf("expected maxBytes<=0 rejection for downloadReleaseAssetToFile, got %v", err)
	}
	if _, err := downloadReleaseAsset(context.Background(), srv.URL+"/big", -1); err == nil || !strings.Contains(err.Error(), "invalid max asset size") {
		t.Fatalf("expected maxBytes<=0 rejection for downloadReleaseAsset, got %v", err)
	}

	// 3. startSocatLanes partial failure on protocol="both" rolls back newly-started TCP lane while preserving pre-existing lanes.
	if runtime.GOOS != "windows" {
		binDir := t.TempDir()
		fakeSocat := filepath.Join(binDir, "fake-socat.sh")
		script := "#!/bin/sh\nfor arg in \"$@\"; do\n  case \"$arg\" in\n    *UDP*) exit 1 ;;\n  esac\ndone\nexec sleep 30\n"
		if err := os.WriteFile(fakeSocat, []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
		// Pre-warm script execution before testing superviseLoop fast-exit detection under -race load.
		_ = exec.Command(fakeSocat, "UDP-WARM").Run()
		sup := &managedProcessSupervisor{
			processes:      map[string]*supervisedProcess{},
			opMu:           map[string]*supervisedOpLock{},
			onRestart:      map[string]func(){},
			fastExitWindow: 500 * time.Millisecond,
		}
		defer sup.stopAll()
		spec := PortForwardSpec{RuleID: 777, Tool: "socat", Protocol: "both", ListenPort: 27777, TargetHost: "127.0.0.1", TargetPort: 27778}
		if err := startSocatLanes(sup, spec, fakeSocat, []string{"tcp", "udp"}, false); err == nil {
			t.Fatal("expected startSocatLanes to fail when UDP lane exits immediately")
		}
		tcpName := socatProcessName(spec.ListenPort, "tcp")
		udpName := socatProcessName(spec.ListenPort, "udp")
		if sup.isActive(tcpName) || sup.isActive(udpName) {
			t.Fatalf("expected newly-started TCP lane rolled back after UDP failure, active tcp=%v udp=%v", sup.isActive(tcpName), sup.isActive(udpName))
		}
		// Pre-existing TCP lane must survive a subsequent failed UDP addition.
		if err := startSocatLanes(sup, spec, fakeSocat, []string{"tcp"}, false); err != nil {
			t.Fatalf("expected standalone TCP lane start to succeed, got %v", err)
		}
		if !sup.isActive(tcpName) {
			t.Fatal("expected standalone TCP lane active before dual-lane upgrade")
		}
		if err := startSocatLanes(sup, spec, fakeSocat, []string{"tcp", "udp"}, false); err == nil {
			t.Fatal("expected dual-lane upgrade to fail on UDP lane")
		}
		if !sup.isActive(tcpName) {
			t.Fatal("expected pre-existing TCP lane to remain active when newly-added UDP lane fails")
		}
		sup.stopAll()
	}
}

func TestAdversarialWave8DiagnosticsLinkSpeedLifecycleAndUDPBounds(t *testing.T) {
	// 1. newSpeedUDPStats handles negative, NaN, Inf, zero, and huge values without panic or OOM.
	for _, tc := range []struct {
		name string
		task linkSpeedTask
	}{
		{"negative_rate_and_dur", linkSpeedTask{RateMbps: -500, Duration: -100}},
		{"nan_rate", linkSpeedTask{RateMbps: math.NaN(), Duration: 10}},
		{"pos_inf_rate", linkSpeedTask{RateMbps: math.Inf(1), Duration: 10}},
		{"neg_inf_rate", linkSpeedTask{RateMbps: math.Inf(-1), Duration: 10}},
		{"zero_values", linkSpeedTask{RateMbps: 0, Duration: 0}},
		{"huge_values", linkSpeedTask{RateMbps: 1e12, Duration: 999999}},
	} {
		st := newSpeedUDPStats(tc.task)
		if len(st.seen) < 16 || len(st.seen) > 65536 {
			t.Fatalf("%s: expected seen len in [16, 65536], got %d", tc.name, len(st.seen))
		}
	}
	maxValid := newSpeedUDPStats(linkSpeedTask{RateMbps: 1000, Duration: 30})
	if !maxValid.record(3_000_000, 1000, 1200, "127.0.0.1:9999") {
		t.Fatal("expected max valid UDP stats (1000Mbps/30s) to record seq 3,000,000")
	}

	// 2. linkSpeedSession.addCleanup runs callback outside s.mu when session is already closed (no deadlock).
	{
		ctx, cancel := context.WithCancel(context.Background())
		sess := &linkSpeedSession{ctx: ctx, cancel: cancel}
		sess.close()
		done := make(chan struct{})
		go func() {
			sess.addCleanup(func() {
				sess.mu.Lock()
				_ = sess.closed
				sess.mu.Unlock()
			})
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("addCleanup deadlocked by invoking callback while holding s.mu")
		}
	}

	// 3. TCP speed proxy cancels active stalled upstream cleanly on session close.
	{
		upLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer upLn.Close()
		upAccepted := make(chan net.Conn, 1)
		go func() {
			if c, err := upLn.Accept(); err == nil {
				upAccepted <- c
			}
		}()

		ctx, cancel := context.WithCancel(context.Background())
		sess := &linkSpeedSession{ctx: ctx, cancel: cancel}
		proxyPort := pickFreePort(t, "tcp")
		task := linkSpeedTask{Protocol: "tcp", Duration: 5, Token: strings.Repeat("a", 64)}
		comp := linkSpeedComponent{Kind: "proxy", Port: proxyPort, ListenHost: "127.0.0.1", Target: upLn.Addr().String()}
		if err := prepareLinkSpeedComponent(sess, task, comp); err != nil {
			t.Fatalf("prepareLinkSpeedComponent proxy failed: %v", err)
		}
		cl, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", proxyPort), 2*time.Second)
		if err != nil {
			sess.close()
			t.Fatalf("dial speed proxy failed: %v", err)
		}
		defer cl.Close()
		var upConn net.Conn
		select {
		case upConn = <-upAccepted:
			defer upConn.Close()
		case <-time.After(2 * time.Second):
			sess.close()
			t.Fatal("upstream never received proxied connection")
		}

		readDone := make(chan error, 1)
		go func() {
			var b [16]byte
			_, rerr := cl.Read(b[:])
			readDone <- rerr
		}()
		sess.close()
		select {
		case err := <-readDone:
			if err == nil {
				t.Fatal("expected client read error/EOF after speed session close")
			}
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("speed proxy did not close stalled connections promptly on session close")
		}
	}

	// 4. runSpeedTCP upload waits for decoder goroutine exit before returning on cancellation (zero post-return emit race).
	{
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		tok := strings.Repeat("b", 64)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			var hdr [65]byte
			if _, err := io.ReadFull(c, hdr[:]); err != nil {
				return
			}
			_, _ = c.Write([]byte{1})
			enc := json.NewEncoder(c)
			_ = enc.Encode(speedTCPUpdate{Sample: &speedSample{Direction: "upload", Bytes: 1024, Mbps: 1}})
			_, _ = io.Copy(io.Discard, c)
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()
		var returned atomic.Bool
		var postReturnEmit atomic.Bool
		_, err = runSpeedTCP(ctx, linkSpeedTask{Protocol: "tcp", Duration: 5, RateMbps: 1, Token: tok, Target: ln.Addr().String()}, "upload", func(speedSample) {
			if returned.Load() {
				postReturnEmit.Store(true)
			}
		})
		returned.Store(true)
		time.Sleep(30 * time.Millisecond)
		if err == nil {
			t.Fatal("expected canceled error from runSpeedTCP upload")
		}
		if postReturnEmit.Load() {
			t.Fatal("runSpeedTCP leaked decoder goroutine that called emit after return")
		}
	}

	// 5. runSpeedUDP upload drains sender goroutine cleanly on context cancel.
	{
		ctx, cancel := context.WithCancel(context.Background())
		sess := &linkSpeedSession{ctx: ctx, cancel: cancel}
		defer sess.close()
		udpPort := pickFreePort(t, "udp")
		tok := strings.Repeat("c", 64)
		task := linkSpeedTask{Protocol: "udp", Duration: 5, RateMbps: 1, Token: tok, Target: fmt.Sprintf("127.0.0.1:%d", udpPort)}
		if err := startSpeedUDPReceiver(sess, task, task.Target); err != nil {
			t.Fatalf("startSpeedUDPReceiver failed: %v", err)
		}
		uctx, ucancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer ucancel()
		if _, err := runSpeedUDP(uctx, task, "upload", nil); err == nil {
			t.Fatal("expected context error from canceled runSpeedUDP upload")
		}
	}
}

func TestAdversarialWave8AtomicStatePersistenceAndCrashRecovery(t *testing.T) {
	dir := t.TempDir()
	oldAgentDir, oldTrafficDir := agentStateDir, trafficStateDir
	agentStateDir, trafficStateDir = dir, dir
	defer func() {
		agentStateDir, trafficStateDir = oldAgentDir, oldTrafficDir
		withLock(&trafficPrevMu, func() { clear(trafficPrevCache) })
		withLock(&loopbackRemapMu, func() {
			clear(guardBackendAssignments)
			clear(failoverBackendAssignments)
			loopbackRemapsLoadedDir = ""
		})
	}()
	withLock(&trafficPrevMu, func() { clear(trafficPrevCache) })

	// 1. wfSt / wfStIfChanged / persistLoopbackRemapsLocked write atomically without leftover temp files.
	wfSt("/port_18080.rule", "101")
	wfStIfChanged("/port_18080.rule", "101")
	wfStIfChanged("/port_18080.rule", "102")
	if got := readRuleIDByPort("18080"); got != 102 {
		t.Fatalf("expected atomic rule id 102, got %d", got)
	}
	withLock(&loopbackRemapMu, func() {
		clear(guardBackendAssignments)
		clear(failoverBackendAssignments)
		loopbackRemapsLoadedDir = dir
		guardBackendAssignments[102] = loopbackPortAssignment{desiredPort: 41000, actualPort: 41005, protocol: "tcp", forwardType: "gost"}
		persistLoopbackRemapsLocked()
		clear(guardBackendAssignments)
		loopbackRemapsLoadedDir = ""
		ensureLoopbackRemapsLoadedLocked()
		if got := guardBackendAssignments[102].actualPort; got != 41005 {
			t.Fatalf("expected persisted loopback remap 41005, got %d", got)
		}
	})
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".state-") || strings.HasPrefix(e.Name(), ".loopback-remaps-") || strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("unexpected leftover temp file %q after atomic persistence", e.Name())
		}
	}

	// 2. completePendingTrafficReport self-heals on corrupt/truncated port_<p>.rule without wedging traffic_report.pending.
	id1 := strings.Repeat("d", 64)
	ep1 := strings.Repeat("2", 64)
	if err := ensureTrafficReportIdentity(id1); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "port_18081.rule"), []byte("88\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// Simulate crash-truncated 0-byte rule file on another port.
	if err := os.WriteFile(filepath.Join(dir, "port_18082.rule"), []byte(""), 0644); err != nil {
		t.Fatal(err)
	}
	pending := pendingTrafficReport{
		Identity: id1, HasRuleTraffic: true, StatCount: 2,
		Payload: map[string]any{"reportId": newTrafficReportID(), "reportProducerId": trafficReportProducerID(id1), "stats": []any{}},
		Baselines: []persistedTrafficBaseline{
			{Port: "18081", RuleID: 88, In: 20000, Out: 90000, Conns: 15, ConnSource: trafficSourceGostNative, ByteSource: trafficSourceGostNative, ByteEpoch: ep1},
			{Port: "18082", RuleID: 89, In: 5000, Out: 6000, Conns: 3, ConnSource: trafficSourceGostNative, ByteSource: trafficSourceGostNative, ByteEpoch: ep1},
		},
	}
	if err := savePendingTrafficReport(pending); err != nil {
		t.Fatal(err)
	}
	if err := completePendingTrafficReport(pending); err != nil {
		t.Fatalf("expected completePendingTrafficReport to self-heal corrupt port_18082.rule, got err=%v", err)
	}
	if _, stillPending, err := loadPendingTrafficReport(id1); err != nil || stillPending {
		t.Fatalf("expected pending report cleared after self-healing commit, stillPending=%v err=%v", stillPending, err)
	}
	if got := readPrevState("18081"); got.in != 20000 || got.out != 90000 {
		t.Fatalf("expected valid port 18081 baseline committed, got %+v", got)
	}

	// 3. Identity rotation removes orphaned .traffic-state-* crash debris.
	orphanTmp := filepath.Join(dir, ".traffic-state-orphan-crash")
	if err := os.WriteFile(orphanTmp, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ensureTrafficReportIdentity(strings.Repeat("e", 64)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(orphanTmp); !os.IsNotExist(err) {
		t.Fatalf("expected orphaned .traffic-state-* file cleaned on identity reset, stat err=%v", err)
	}
}

func TestAdversarialWave8ShutdownDrainSchedulersAndIPv6Bind(t *testing.T) {
	// 1. beginAgentShutdown wakes and cleanly exits metrics, DNS watch, and action status reporter loops.
	oldShut := agentShuttingDown.Swap(false)
	oldSup := agentSuperseded.Swap(false)
	defer func() {
		agentShuttingDown.Store(oldShut)
		agentSuperseded.Store(oldSup)
	}()
	for _, ch := range []chan struct{}{agentMetricsWakeCh, agentDNSWatchWakeCh, actionStatusReporterWake} {
		select {
		case <-ch:
		default:
		}
	}

	metricsDone := make(chan struct{})
	dnsDone := make(chan struct{})
	reporterDone := make(chan struct{})
	go func() {
		agentMetricsScheduler(Config{})
		close(metricsDone)
	}()
	go func() {
		agentDNSWatchScheduler()
		close(dnsDone)
	}()
	go func() {
		runActionStatusReporterLoop()
		close(reporterDone)
	}()
	time.Sleep(30 * time.Millisecond)
	beginAgentShutdown()
	for _, item := range []struct {
		name string
		ch   chan struct{}
	}{
		{"agentMetricsScheduler", metricsDone},
		{"agentDNSWatchScheduler", dnsDone},
		{"runActionStatusReporterLoop", reporterDone},
	} {
		select {
		case <-item.ch:
		case <-time.After(1500 * time.Millisecond):
			t.Fatalf("%s did not exit promptly after beginAgentShutdown", item.name)
		}
	}

	// 2. actionStatusLatestIssued map is pruned and stays bounded under high rule churn.
	withLock(&actionStatusReportsMu, func() {
		clear(actionStatusReports)
		clear(actionStatusLatestIssued)
		actionStatusReportOrder = nil
	})
	defer withLock(&actionStatusReportsMu, func() {
		clear(actionStatusReports)
		clear(actionStatusLatestIssued)
		actionStatusReportOrder = nil
	})
	for i := 1; i <= 4200; i++ {
		withLock(&actionStatusReportsMu, func() {
			clear(actionStatusReports)
			actionStatusReportOrder = nil
		})
		enqueueActionStatusReport(Config{}, action{RuleID: i, SourcePort: 10000 + (i % 50000), IssuedAt: int64(i)}, true, "ok")
	}
	var issuedCount int
	withLock(&actionStatusReportsMu, func() { issuedCount = len(actionStatusLatestIssued) })
	if issuedCount > 4096 {
		t.Fatalf("expected actionStatusLatestIssued pruned <= 4096, got %d", issuedCount)
	}

	// 3. canBindAddr handles IPv6 loopback hosts cleanly without malformed ::1:port formatting.
	if ln6, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		port6 := ln6.Addr().(*net.TCPAddr).Port
		if canBindAddr("tcp", "::1", port6) {
			_ = ln6.Close()
			t.Fatalf("expected canBindAddr(::1, %d) false while listener active", port6)
		}
		_ = ln6.Close()
		if !canBindAddr("tcp", "::1", port6) {
			t.Fatalf("expected canBindAddr(::1, %d) true after listener closed", port6)
		}
	}

	// 4. runDirectCommand kills timed-out subprocess groups cleanly without hanging on background grandchildren.
	if runtime.GOOS != "windows" {
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := runDirectCommand(ctx, "/bin/sh", "-c", "sleep 30 & wait")
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("expected timeout error from runDirectCommand")
		}
		if elapsed > 2500*time.Millisecond {
			t.Fatalf("runDirectCommand hung waiting on child process group: %v", elapsed)
		}
	}
}

func TestAdversarialWave9PresenceShutdownWakeAndCryptoTransportBounds(t *testing.T) {
	// 1. agentPresenceLoop wakes immediately on beginAgentShutdown() instead of blocking in <-timer.C.
	oldShut := agentShuttingDown.Swap(false)
	oldSup := agentSuperseded.Swap(false)
	defer func() {
		agentShuttingDown.Store(oldShut)
		agentSuperseded.Store(oldSup)
	}()
	for _, ch := range []chan struct{}{agentPresenceWakeCh, agentMetricsWakeCh, agentDNSWatchWakeCh, actionStatusReporterWake} {
		select {
		case <-ch:
		default:
		}
	}
	presenceDone := make(chan struct{})
	go func() {
		agentPresenceLoop(Config{})
		close(presenceDone)
	}()
	time.Sleep(30 * time.Millisecond)
	start := time.Now()
	beginAgentShutdown()
	select {
	case <-presenceDone:
	case <-time.After(1000 * time.Millisecond):
		t.Fatal("agentPresenceLoop did not wake and exit promptly after beginAgentShutdown")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("agentPresenceLoop shutdown wake took too long: %v", elapsed)
	}

	// 2. decryptForPanel rejects odd-length CT and bad MAC cleanly, and observeAgentAuthCapability stays capped <= 64.
	token := "wave9-secret-token"
	if _, err := decryptForPanel(envelope{
		V:   1,
		IV:  strings.Repeat("ab", 16),
		CT:  "abc",
		MAC: strings.Repeat("cd", 32),
		TS:  time.Now().UnixMilli(),
	}, token, "", ""); !errors.Is(err, hex.ErrLength) {
		t.Fatalf("expected hex.ErrLength for odd-length CT, got %v", err)
	}
	if _, err := decryptForPanel(envelope{
		V:   1,
		IV:  strings.Repeat("ab", 16),
		CT:  strings.Repeat("00", 65536),
		MAC: strings.Repeat("cd", 32),
		TS:  time.Now().UnixMilli(),
	}, token, "", ""); err == nil || !strings.Contains(err.Error(), "mac verification failed") {
		t.Fatalf("expected mac verification failed for forged ciphertext, got %v", err)
	}

	withLock(&agentAuthChallengeCache.Mutex, func() {
		clear(agentAuthChallengeCache.panels)
	})
	defer withLock(&agentAuthChallengeCache.Mutex, func() {
		clear(agentAuthChallengeCache.panels)
	})
	for i := range 80 {
		observeAgentAuthCapability(fmt.Sprintf("https://panel-%d.example.invalid", i), agentAuthChallengeCapability)
	}
	var panelCapCount int
	withLock(&agentAuthChallengeCache.Mutex, func() {
		panelCapCount = len(agentAuthChallengeCache.panels)
	})
	if panelCapCount > 64 {
		t.Fatalf("expected agentAuthChallengeCache.panels bounded <= 64, got %d", panelCapCount)
	}

	// 3. postOnceWithClientToPanelURL guards nil HTTP client cleanly & postWithClientToPanelURL honors shutdown.
	agentSuperseded.Store(false)
	agentShuttingDown.Store(false)
	if err := postOnceWithClientToPanelURL(nil, Config{Token: token}, "https://panel.example.invalid", "/api/agent/heartbeat", map[string]any{}, &map[string]any{}); err == nil || !strings.Contains(err.Error(), "nil panel HTTP client") {
		t.Fatalf("expected nil panel HTTP client error, got %v", err)
	}
	agentShuttingDown.Store(true)
	oldReg := agentInstallationRegistered.Swap(true)
	defer agentInstallationRegistered.Store(oldReg)
	if err := postWithClientToPanelURL(&http.Client{Timeout: time.Second}, Config{Token: token}, "https://panel.example.invalid", "/api/agent/heartbeat", map[string]any{}, &map[string]any{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled during agent shutdown, got %v", err)
	}
}

func TestAdversarialWave9FirewallIPv6AndNftExactMatching(t *testing.T) {
	// 1. nftForwardRuleMatchesSpec rejects IP/port substring collisions and canonicalizes IPv6.
	oldRule8080 := `meta l4proto tcp ip daddr 10.0.0.1 tcp dport 8080 ct original proto-dst 80 accept comment "justforward-rule-7-in" # handle 12`
	if !nftForwardRuleMatchesSpec(oldRule8080, "10.0.0.1", 80, 8080, "tcp") {
		t.Fatal("expected exact match for 10.0.0.1:8080 listen=80 tcp")
	}
	if nftForwardRuleMatchesSpec(oldRule8080, "10.0.0.1", 80, 80, "tcp") {
		t.Fatal("substring bug: target port 8080 falsely matched target port 80")
	}
	if nftForwardRuleMatchesSpec(oldRule8080, "10.0.0.1", 80, 8080, "udp") {
		t.Fatal("protocol mismatch: tcp rule falsely matched udp")
	}
	otherIPRule := `meta l4proto tcp ip daddr 10.0.0.10 tcp dport 8080 ct original proto-dst 8081 accept comment "justforward-rule-7-in" # handle 13`
	if nftForwardRuleMatchesSpec(otherIPRule, "10.0.0.1", 80, 8080, "tcp") {
		t.Fatal("substring bug: 10.0.0.10 / proto-dst 8081 falsely matched 10.0.0.1 / 80")
	}
	v6Rule := `meta l4proto tcp ip6 daddr 2001:0db8::0001 tcp dport 443 ct original proto-dst 8443 accept comment "justforward-rule-8-in" # handle 14`
	if !nftForwardRuleMatchesSpec(v6Rule, "2001:db8::1", 8443, 443, "tcp") {
		t.Fatal("expected canonical IPv6 match for 2001:0db8::0001 == 2001:db8::1")
	}
	if nftForwardRuleMatchesSpec(v6Rule, "2001:db8::10", 8443, 443, "tcp") {
		t.Fatal("expected distinct IPv6 2001:db8::10 not to match 2001:db8::1")
	}

	// 2. parseNftRulesetChains preserves single-line restrictive external forward chains.
	singleLineRuleset := "table inet custom_fw {\n\tchain forward { type filter hook forward priority filter; policy drop; }\n}\n"
	chains := findRestrictiveExternalNftForwardChains(singleLineRuleset, "ip6", false)
	if len(chains) != 1 || chains[0].Table != "custom_fw" || chains[0].Chain != "forward" {
		t.Fatalf("expected single-line policy drop chain detected, got %+v", chains)
	}

	// 3. iptablesIPFieldMatches handles wildcard masks (0.0.0.0/0, ::/0) and non-canonical IPv6 /128.
	if !iptablesIPFieldMatches("", "") || !iptablesIPFieldMatches("0.0.0.0/0", "") || !iptablesIPFieldMatches("::/0", "") {
		t.Fatal("expected empty/wildcard destinations to match empty wantBind")
	}
	if iptablesIPFieldMatches("10.0.0.1/32", "") || iptablesIPFieldMatches("2001:db8::1/128", "") {
		t.Fatal("expected specific IP not to match empty wantBind")
	}
	if !iptablesIPFieldMatches("2001:0DB8::0001/128", "2001:db8::1") {
		t.Fatal("expected canonical IPv6 equality with /128 mask")
	}
	if iptablesIPFieldMatches("2001:db8::10/128", "2001:db8::1") {
		t.Fatal("expected distinct IPv6 addresses not to match")
	}

	// 4. kernelLineDnatTarget ignores earlier " to " inside interface names before " dnat ... to ".
	dnatLine := `iifname "link to wan" meta l4proto tcp tcp dport 8443 dnat ip6 to [2001:db8::2]:443 comment "justforward-rule-7"`
	ip, port, ok := kernelLineDnatTarget(dnatLine)
	if !ok || ip != "2001:db8::2" || port != 443 {
		t.Fatalf("expected dnat target (2001:db8::2, 443, true), got (%q, %d, %v)", ip, port, ok)
	}
}

func TestAdversarialWave10GoRustDPIParityMultiRecordTLSAndSocks5(t *testing.T) {
	// 1. Multi-record TLS ClientHello (record 1 = 64B, hsLen = 120B, record 2 header at offset 69) 1-byte-at-a-time.
	rec1 := make([]byte, 5+64)
	rec1[0], rec1[1], rec1[2] = 0x16, 0x03, 0x01
	binary.BigEndian.PutUint16(rec1[3:5], 64)
	rec1[5] = 0x01 // ClientHello
	rec1[6], rec1[7], rec1[8] = 0x00, 0x00, 120
	rec1[9], rec1[10] = 0x03, 0x03 // legacy_version TLS 1.2
	rec1[43] = 32                  // valid session_id_len <= 32
	rec2 := []byte{0x16, 0x03, 0x03, 0x00, 0x40}
	multiRecTLS := append(slices.Clone(rec1), rec2...)

	insp := newProtocolGuardInspection(protocolPolicy{BlockTLS: true})
	blockedAt := -1
	for idx := range len(multiRecTLS) {
		proto, blocked := insp.inspectClient(multiRecTLS[idx : idx+1])
		if blocked {
			if proto != "tls" {
				t.Fatalf("expected tls block, got %q", proto)
			}
			blockedAt = idx + 1
			break
		}
		if insp.canPromoteClientFastpath() {
			t.Fatalf("multi-record TLS promoted early at byte %d before record 2 arrived", idx+1)
		}
	}
	if blockedAt != 5+64+3 {
		t.Fatalf("expected multi-record TLS blocked at exact byte %d, got %d", 5+64+3, blockedAt)
	}
	if insp.clientSample != nil {
		t.Fatal("expected clientSample released after block")
	}

	// 2. Large multi-record TLS where record 2 starts beyond SAMPLE_MAX_BYTES (rlen=512, hsLen=900): blocks at byte 44.
	largeTLS := make([]byte, 64)
	largeTLS[0], largeTLS[1], largeTLS[2] = 0x16, 0x03, 0x01
	binary.BigEndian.PutUint16(largeTLS[3:5], 512)
	largeTLS[5] = 0x01
	largeTLS[6], largeTLS[7], largeTLS[8] = 0x00, 0x03, 0x84 // 900
	largeTLS[9], largeTLS[10] = 0x03, 0x03
	largeTLS[43] = 32
	inspLarge := newProtocolGuardInspection(protocolPolicy{BlockTLS: true})
	for idx := range 43 {
		if _, blocked := inspLarge.inspectClient(largeTLS[idx : idx+1]); blocked {
			t.Fatalf("large multi-record TLS blocked too early at byte %d", idx+1)
		}
		if inspLarge.canPromoteClientFastpath() {
			t.Fatalf("large multi-record TLS promoted early at byte %d", idx+1)
		}
	}
	if proto, blocked := inspLarge.inspectClient(largeTLS[43:44]); !blocked || proto != "tls" {
		t.Fatalf("expected large multi-record TLS blocked at byte 44, got proto=%q blocked=%v", proto, blocked)
	}

	// 3. Invalid multi-record TLS prefixes rule out and promote fastpath immediately (1:1 Rust parity).
	badSessID := slices.Clone(rec1[:44])
	badSessID[43] = 33
	badClientVer := slices.Clone(rec1[:11])
	badClientVer[10] = 0x05
	badRec2 := slices.Clone(multiRecTLS[:5+64+1])
	badRec2[5+64] = 0x17 // ApplicationData, not Handshake
	hugeHsLen := slices.Clone(rec1[:9])
	hugeHsLen[6], hugeHsLen[7], hugeHsLen[8] = 0x02, 0x00, 0x00 // 131072 > 65536
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"bad_session_id_len", badSessID},
		{"bad_client_version", badClientVer},
		{"bad_record2_type", badRec2},
		{"oversized_hs_len", hugeHsLen},
	} {
		if tlsPrefixPossible(tc.data) {
			t.Fatalf("%s: expected tlsPrefixPossible=false", tc.name)
		}
		bi := newProtocolGuardInspection(protocolPolicy{BlockTLS: true})
		if _, blocked := bi.inspectClient(tc.data); blocked {
			t.Fatalf("%s: unexpected block on invalid TLS", tc.name)
		}
		if !bi.canPromoteClientFastpath() {
			t.Fatalf("%s: expected immediate fastpath promotion", tc.name)
		}
	}

	// 4. Early partial SOCKS5 0xff & duplicate-method rejection promotes both client and server fastpaths immediately.
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"partial_0xff", []byte{0x05, 0x04, 0xff}},
		{"partial_dup_method", []byte{0x05, 0x04, 0x00, 0x00}},
		{"partial_dup_later", []byte{0x05, 0x05, 0x00, 0x02, 0x02}},
	} {
		if socksPrefixPossible(tc.data, false) {
			t.Fatalf("%s: expected socksPrefixPossible=false", tc.name)
		}
		si := newProtocolGuardInspection(protocolPolicy{BlockSocks: true})
		if _, blocked := si.inspectClient(tc.data); blocked {
			t.Fatalf("%s: unexpected block on invalid partial SOCKS5", tc.name)
		}
		if !si.canPromoteClientFastpath() || !si.canPromoteServerFastpath() {
			t.Fatalf("%s: expected immediate client & server fastpath promotion", tc.name)
		}
	}

	// 5. Fragmented valid SOCKS5, SOCKS4a, HTTP/2 PRI, and early-CRLF non-HTTP parity vectors.
	{
		si := newProtocolGuardInspection(protocolPolicy{BlockSocks: true})
		if _, blocked := si.inspectClient([]byte{0x05, 0x02, 0x00}); blocked || si.canPromoteClientFastpath() {
			t.Fatal("valid partial SOCKS5 should stay pending")
		}
		if _, blocked := si.inspectClient([]byte{0x02}); blocked {
			t.Fatal("SOCKS5 client greeting should wait for server reply before blocking")
		}
		if proto, blocked := si.inspectServer([]byte{0x05, 0x00}); !blocked || proto != "socks" {
			t.Fatalf("expected SOCKS5 server reply blocked, got proto=%q blocked=%v", proto, blocked)
		}
	}
	{
		s4a := []byte{0x04, 0x01, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 'u', 0x00, 'a', '.', 'b', 0x00}
		si4 := newProtocolGuardInspection(protocolPolicy{BlockSocks: true})
		for idx := range len(s4a) {
			if _, blocked := si4.inspectClient(s4a[idx : idx+1]); blocked {
				t.Fatalf("SOCKS4a blocked before server reply at byte %d", idx+1)
			}
		}
		if proto, blocked := si4.inspectServer([]byte{0x00, 0x5a, 0, 0, 0, 0, 0, 0}); !blocked || proto != "socks" {
			t.Fatalf("expected SOCKS4a server reply blocked, got proto=%q blocked=%v", proto, blocked)
		}
	}
	{
		hi := newProtocolGuardInspection(protocolPolicy{BlockHTTP: true})
		preface := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
		for idx := range len(preface) - 1 {
			if _, blocked := hi.inspectClient(preface[idx : idx+1]); blocked || hi.canPromoteClientFastpath() {
				t.Fatalf("HTTP/2 PRI byte %d failed parity (blocked=%v fast=%v)", idx+1, blocked, hi.canPromoteClientFastpath())
			}
		}
		if proto, blocked := hi.inspectClient(preface[len(preface)-1:]); !blocked || proto != "http" {
			t.Fatalf("expected HTTP/2 PRI blocked at byte 24, got proto=%q blocked=%v", proto, blocked)
		}
	}
	{
		hiBad := newProtocolGuardInspection(protocolPolicy{BlockHTTP: true})
		if _, blocked := hiBad.inspectClient([]byte("GET /not-http\r\n")); blocked || !hiBad.canPromoteClientFastpath() {
			t.Fatalf("expected early-CRLF non-HTTP promoted immediately (blocked=%v fast=%v)", blocked, hiBad.canPromoteClientFastpath())
		}
	}
}

func TestAdversarialWave10GuardUDPEvictionAndRuntimeSyncReconcile(t *testing.T) {
	// 1. UDP guard preserves active healthy sessions when a new session's dial fails and shuts down cleanly.
	echoConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoConn.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			n, addr, rerr := echoConn.ReadFrom(b)
			if rerr != nil {
				return
			}
			_, _ = echoConn.WriteTo(b[:n], addr)
		}
	}()
	echoPort := echoConn.LocalAddr().(*net.UDPAddr).Port

	guardUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	guardPort := guardUDP.LocalAddr().(*net.UDPAddr).Port
	var dialCount atomic.Int32
	srv := newProtocolGuardServer(guardRule{
		RuleID: 1001, ListenPort: guardPort, TargetIP: "127.0.0.1", TargetPort: echoPort, Protocol: "udp",
	})
	srv.udpConn = guardUDP
	srv.udpDialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if dialCount.Add(1) == 2 {
			return nil, errors.New("simulated dial failure for second UDP client")
		}
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, address)
	}
	udpDone := make(chan struct{})
	go func() {
		srv.serveUDP()
		close(udpDone)
	}()

	cl1, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: guardPort})
	if err != nil {
		srv.close()
		t.Fatal(err)
	}
	defer cl1.Close()
	cl2, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: guardPort})
	if err != nil {
		srv.close()
		t.Fatal(err)
	}
	defer cl2.Close()

	_, _ = cl1.Write([]byte("ping-1"))
	_ = cl1.SetReadDeadline(time.Now().Add(2 * time.Second))
	rb := make([]byte, 64)
	n, err := cl1.Read(rb)
	if err != nil || string(rb[:n]) != "ping-1" {
		srv.close()
		t.Fatalf("initial UDP relay failed: n=%d err=%v got=%q", n, err, string(rb[:n]))
	}
	// Trigger failed dial for cl2; cl1 must stay healthy and keep relaying.
	_, _ = cl2.Write([]byte("ping-fail"))
	time.Sleep(40 * time.Millisecond)
	_, _ = cl1.Write([]byte("ping-2"))
	_ = cl1.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = cl1.Read(rb)
	if err != nil || string(rb[:n]) != "ping-2" {
		srv.close()
		t.Fatalf("healthy UDP session broke after sibling dial failure: n=%d err=%v got=%q", n, err, string(rb[:n]))
	}
	srv.close()
	select {
	case <-udpDone:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("serveUDP did not exit cleanly after srv.close()")
	}

	// 2. planGostDelta rejects path-traversal object names "." and "..".
	for _, badName := range []string{".", ".."} {
		desired := map[string]any{
			"services": []any{map[string]any{"name": badName, "addr": ":8080"}},
		}
		if _, _, err := planGostDelta(map[string]any{}, desired); err == nil {
			t.Fatalf("expected planGostDelta to reject service name %q", badName)
		}
	}

	// 3. realmBinarySupportsUnixAPI does not poison cache on transient subprocess failure, then caches success.
	fakeRealm := filepath.Join(t.TempDir(), "realm")
	if err := os.WriteFile(fakeRealm, []byte("bin"), 0755); err != nil {
		t.Fatal(err)
	}
	oldRunCmdT := runCmdT
	defer func() {
		runCmdT = oldRunCmdT
		withLock(&realmCapCacheMu, func() { delete(realmCapCache, filepath.Clean(fakeRealm)) })
	}()
	withLock(&realmCapCacheMu, func() { delete(realmCapCache, filepath.Clean(fakeRealm)) })
	var probeCalls atomic.Int32
	runCmdT = func(timeout time.Duration, bin string, args ...string) ([]byte, error) {
		if probeCalls.Add(1) == 1 {
			return nil, context.DeadlineExceeded
		}
		return []byte("Usage: realm --api-unix <PATH>\n"), nil
	}
	if realmBinarySupportsUnixAPI(fakeRealm) {
		t.Fatal("expected false on transient timeout")
	}
	if !realmBinarySupportsUnixAPI(fakeRealm) {
		t.Fatal("expected true on retry after transient timeout was not poisoned into cache")
	}
	if !realmBinarySupportsUnixAPI(fakeRealm) {
		t.Fatal("expected cached true on third call")
	}
	if got := probeCalls.Load(); got != 2 {
		t.Fatalf("expected exactly 2 subprocess probes (1 transient fail + 1 cached success), got %d", got)
	}

	// 4. runDesiredActionRecordsFlusherLoop exits promptly on beginAgentShutdown().
	oldShut := agentShuttingDown.Swap(false)
	oldSup := agentSuperseded.Swap(false)
	defer func() {
		agentShuttingDown.Store(oldShut)
		agentSuperseded.Store(oldSup)
	}()
	select {
	case <-desiredActionFlushCh:
	default:
	}
	flushDone := make(chan struct{})
	go func() {
		runDesiredActionRecordsFlusherLoop()
		close(flushDone)
	}()
	time.Sleep(30 * time.Millisecond)
	beginAgentShutdown()
	select {
	case <-flushDone:
	case <-time.After(1000 * time.Millisecond):
		t.Fatal("runDesiredActionRecordsFlusherLoop did not exit promptly after beginAgentShutdown")
	}
}

func TestAdversarialWave11AtomicPersistenceLogStreamingAndFirewallParsing(t *testing.T) {
	// 1. Atomic persistence for socat ownership marker, desired version file, log trim, and streaming log rotation.
	dir := t.TempDir()
	oldStateDir := agentStateDir
	oldRecPath, oldVerPath := desiredStateRecordPath, desiredStateVersionPath
	agentStateDir = dir
	desiredStateRecordPath = filepath.Join(dir, "desired_state_records.json")
	desiredStateVersionPath = filepath.Join(dir, "desired_state_agent_version")
	defer func() {
		agentStateDir = oldStateDir
		desiredStateRecordPath, desiredStateVersionPath = oldRecPath, oldVerPath
		unmarkSocatPortOwned(19001)
	}()

	markSocatPortOwned(19001)
	if raw, err := os.ReadFile(filepath.Join(dir, "socat_19001.owned")); err != nil || string(raw) != "1\n" {
		t.Fatalf("expected atomic socat_19001.owned='1\\n', got %q err=%v", string(raw), err)
	}
	resetDesiredActionRecordsAfterAgentUpgrade()
	if raw, err := os.ReadFile(desiredStateVersionPath); err != nil || strings.TrimSpace(string(raw)) != Version {
		t.Fatalf("expected atomic desired version %q, got %q err=%v", Version, string(raw), err)
	}

	logPath := filepath.Join(dir, "agent-go.log")
	var bigLog strings.Builder
	for i := range 200 {
		fmt.Fprintf(&bigLog, "line-%03d-payload-0123456789\n", i)
	}
	if err := os.WriteFile(logPath, []byte(bigLog.String()), 0644); err != nil {
		t.Fatal(err)
	}
	trimLogFileTail(logPath, 256)
	trimmed, err := os.ReadFile(logPath)
	if err != nil || len(trimmed) == 0 || len(trimmed) > 256 || !strings.HasSuffix(string(trimmed), "line-199-payload-0123456789\n") {
		t.Fatalf("unexpected trimmed log len=%d err=%v content=%q", len(trimmed), err, string(trimmed))
	}

	// Streaming log rotation append into existing archive without loading whole file into memory.
	now := time.Now()
	yesterday := now.AddDate(0, 0, -1)
	arcPath := filepath.Join(dir, "agent-go."+yesterday.Format("2006-01-02")+".log")
	if err := os.WriteFile(arcPath, []byte("existing-arc\n"), 0644); err != nil {
		t.Fatal(err)
	}
	payload64K := strings.Repeat("rot-log-entry-0123456789abcdef\n", 2048)
	if err := os.WriteFile(logPath, []byte(payload64K), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(logPath, yesterday, yesterday); err != nil {
		t.Fatal(err)
	}
	if err := rotateAgentLogFile(logPath, now); err != nil {
		t.Fatalf("rotateAgentLogFile streaming append failed: %v", err)
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatalf("expected primary log removed after streaming append, stat err=%v", err)
	}
	arcData, err := os.ReadFile(arcPath)
	if err != nil || !strings.HasPrefix(string(arcData), "existing-arc\n") || len(arcData) != len("existing-arc\n")+len(payload64K) {
		t.Fatalf("unexpected archive after streaming append: len=%d err=%v", len(arcData), err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".socat-owned-") || strings.HasPrefix(e.Name(), ".desired-version-") || strings.HasPrefix(e.Name(), ".agent-log-trim-") {
			t.Fatalf("unexpected leftover temp file %q", e.Name())
		}
	}

	// 2. iptablesLineIsRestrictiveInput uses exact -j target (not comment substrings) and recognizes INPUT_ZONES/ufw-user-input.
	if !iptablesLineIsRestrictiveInput("-A INPUT -j INPUT_ZONES", false) {
		t.Fatal("expected firewalld INPUT_ZONES recognized as restrictive")
	}
	if !iptablesLineIsRestrictiveInput("-A INPUT -j ufw-user-input", true) {
		t.Fatal("expected ufw-user-input recognized when UFW active")
	}
	if iptablesLineIsRestrictiveInput(`-A INPUT -p tcp --dport 22 -m comment --comment "do not -j DROP" -j ACCEPT`, false) {
		t.Fatal("comment containing '-j DROP' must not falsely mark ACCEPT rule restrictive")
	}
	if got := extractNftRuleComment(`meta l4proto tcp tcp dport 8080 accept comment "jf-hostfw-tcp-8080" # handle 42`); got != "jf-hostfw-tcp-8080" {
		t.Fatalf("unexpected extracted nft comment %q", got)
	}
	if got := extractNftRuleComment(`meta l4proto tcp tcp dport 8080 accept # handle 42`); got != "" {
		t.Fatalf("expected empty comment when absent, got %q", got)
	}
}

func TestAdversarialWave11ActionEpochAndDesiredRecordCaps(t *testing.T) {
	// 1. isOlderAction bounds latestActionIssuedAt and latestActionConfigRevision <= maxActionEpochMapKeys under churn.
	withLock(&actionEpochMu, func() {
		clear(latestActionIssuedAt)
		clear(latestActionConfigRevision)
	})
	defer withLock(&actionEpochMu, func() {
		clear(latestActionIssuedAt)
		clear(latestActionConfigRevision)
	})
	baseTs := time.Now().UnixMilli()
	for i := 1; i <= 3000; i++ {
		_ = isOlderAction(action{
			RuleID:         i,
			SourcePort:     10000 + (i % 50000),
			Protocol:       "tcp",
			IssuedAt:       baseTs + int64(i),
			ConfigRevision: int64(i),
		}, true)
	}
	var issuedLen, revLen int
	var hasNewest bool
	withLock(&actionEpochMu, func() {
		issuedLen = len(latestActionIssuedAt)
		revLen = len(latestActionConfigRevision)
		hasNewest = latestActionIssuedAt["rule:3000"] == baseTs+3000
	})
	if issuedLen > maxActionEpochMapKeys || revLen > maxActionEpochMapKeys {
		t.Fatalf("expected action epoch maps bounded <= %d, got issued=%d rev=%d", maxActionEpochMapKeys, issuedLen, revLen)
	}
	if !hasNewest {
		t.Fatal("expected newest rule epoch retained after eviction")
	}

	// 2. rememberDesiredActionResult caps desiredActionRecordsMem <= maxDesiredActionRecordKeys with amortized batch eviction of oldest entries.
	withLock(&desiredActionRecordMu, func() {
		clear(desiredActionRecordsMem)
		desiredActionRecordsLoaded = true
		for i := range maxDesiredActionRecordKeys {
			desiredActionRecordsMem[fmt.Sprintf("k-%d", i)] = desiredActionRecord{
				Signature: "s", Success: true, UpdatedAt: int64(i + 1),
			}
		}
	})
	defer withLock(&desiredActionRecordMu, func() {
		clear(desiredActionRecordsMem)
		desiredActionRecordsDirty.Store(false)
	})
	rememberDesiredActionResult("wave11-fresh-key", "sig-fresh", true)
	for i := range 256 {
		rememberDesiredActionResult(fmt.Sprintf("wave11-churn-%d", i), "sig", true)
	}
	var recLen int
	var hasFresh, hasOldest, hasNewestExisting bool
	withLock(&desiredActionRecordMu, func() {
		recLen = len(desiredActionRecordsMem)
		_, hasFresh = desiredActionRecordsMem["wave11-fresh-key"]
		_, hasOldest = desiredActionRecordsMem["k-0"]
		_, hasNewestExisting = desiredActionRecordsMem[fmt.Sprintf("k-%d", maxDesiredActionRecordKeys-1)]
	})
	if recLen > maxDesiredActionRecordKeys || !hasFresh || hasOldest || !hasNewestExisting {
		t.Fatalf("expected desiredActionRecordsMem capped <= %d with k-0 evicted and fresh/newest retained: len=%d fresh=%v oldest=%v newest=%v", maxDesiredActionRecordKeys, recLen, hasFresh, hasOldest, hasNewestExisting)
	}

	// 3. hostFirewallStatusExec kills timed-out subprocess groups cleanly without hanging on grandchildren.
	if runtime.GOOS != "windows" {
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := hostFirewallStatusExec(ctx, "/bin/sh", "-c", "sleep 30 & wait")
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("expected timeout error from hostFirewallStatusExec")
		}
		if elapsed > 2500*time.Millisecond {
			t.Fatalf("hostFirewallStatusExec hung waiting on child process group: %v", elapsed)
		}
	}
}

func TestAdversarialWave12ProcessSupervisorOrphanRacesAndCleanup(t *testing.T) {
	dir := t.TempDir()
	realmCfgDir := filepath.Join(dir, "realm-cfg")
	gostAPIDirTmp := filepath.Join(dir, "gost-api")
	if err := os.MkdirAll(realmCfgDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(gostAPIDirTmp, 0755); err != nil {
		t.Fatal(err)
	}

	origList := listOSProcessesFn
	origKill := killOrphanPIDFn
	origAlive := isOrphanPIDAliveFn
	origRealmDir := orphanManagedRealmConfigDir
	origGostAPI := orphanGostAPIDir
	origGostCfg := orphanGostRuntimeConfigPath
	origPending := atomic.LoadInt64(&actionPendingCount)
	defer func() {
		listOSProcessesFn = origList
		killOrphanPIDFn = origKill
		isOrphanPIDAliveFn = origAlive
		orphanManagedRealmConfigDir = origRealmDir
		orphanGostAPIDir = origGostAPI
		orphanGostRuntimeConfigPath = origGostCfg
		atomic.StoreInt64(&actionPendingCount, origPending)
		invalidateOSProcessCache()
	}()

	orphanManagedRealmConfigDir = realmCfgDir
	orphanGostAPIDir = gostAPIDirTmp
	orphanGostRuntimeConfigPath = filepath.Join(dir, "runtime.json")
	if err := os.WriteFile(orphanGostRuntimeConfigPath, []byte(`{"services":[]}`), 0644); err != nil {
		t.Fatal(err)
	}

	// 1. scanOrphanedManagedProcesses skips direct children of os.Getpid() and newly registered supervised PIDs (TOCTOU fix).
	self := os.Getpid()
	const racePID, orphanPID = 91001, 91002
	procEntry := &supervisedProcess{name: "wave12-race-svc", running: true, pid: racePID}
	defer withLock(&processSupervisor.mu, func() { delete(processSupervisor.processes, "wave12-race-svc") })
	listOSProcessesFn = func() []osProcessEntry {
		// Simulate a supervised process starting concurrently while /proc scan is in progress.
		withLock(&processSupervisor.mu, func() { processSupervisor.processes["wave12-race-svc"] = procEntry })
		return []osProcessEntry{
			{PID: 91000, PPID: self, Exe: "/usr/local/bin/realm", Args: []string{"realm", "-c", filepath.Join(realmCfgDir, "realm-20001-tcp.toml")}},
			{PID: racePID, PPID: 1, Exe: "/usr/local/bin/realm", Args: []string{"realm", "-c", filepath.Join(realmCfgDir, "realm-20002-tcp.toml")}},
			{PID: orphanPID, PPID: 1, Exe: "/usr/local/bin/justforward-runtime", Args: []string{"justforward-runtime", "-C", orphanGostRuntimeConfigPath}},
		}
	}
	found := scanOrphanedManagedProcesses()
	if len(found) != 1 || found[0].PID != orphanPID {
		t.Fatalf("expected only true orphan pid=%d (skipping self-child and mid-scan supervised pid), got %+v", orphanPID, found)
	}

	// 2. invalidateOSProcessCache bumps generation so stale pre-invalidation snapshots cannot poison cache.
	osProcessCacheMu.Lock()
	osProcessCacheEntries = []osProcessEntry{{PID: 12345}}
	osProcessCacheAt = time.Now()
	genBefore := osProcessCacheGen
	osProcessCacheMu.Unlock()
	invalidateOSProcessCache()
	osProcessCacheMu.Lock()
	genAfter := osProcessCacheGen
	entriesAfter := osProcessCacheEntries
	osProcessCacheMu.Unlock()
	if genAfter != genBefore+1 || entriesAfter != nil {
		t.Fatalf("expected cache cleared and generation incremented: before=%d after=%d entries=%v", genBefore, genAfter, entriesAfter)
	}

	// 3. reconcileOrphanedManagedProcesses preserves realm-*.toml during in-flight actions,
	//    and cleans up both stale realm-*.toml/.sha256 and idle shared runtime .sock once idle.
	tomlPath := filepath.Join(realmCfgDir, "realm-20099-tcp.toml")
	shaPath := tomlPath + ".sha256"
	sockPath := filepath.Join(gostAPIDirTmp, runtimeServiceName+".sock")
	if err := os.WriteFile(tomlPath, []byte("[[endpoints]]\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(shaPath, []byte("abc"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sockPath, []byte("stale"), 0644); err != nil {
		t.Fatal(err)
	}
	var killed []int
	killOrphanPIDFn = func(pid int, sig syscall.Signal) error {
		killed = append(killed, pid)
		return nil
	}
	isOrphanPIDAliveFn = func(pid int) bool {
		return !slices.Contains(killed, pid)
	}

	atomic.StoreInt64(&actionPendingCount, 1)
	reconcileOrphanedManagedProcesses(nil, nil, nil, nil)
	if _, err := os.Stat(tomlPath); err != nil {
		t.Fatalf("in-flight action must protect realm-*.toml from premature deletion: %v", err)
	}
	if _, err := os.Stat(sockPath); err != nil {
		t.Fatalf("in-flight action must not reclaim idle shared gost socket: %v", err)
	}

	atomic.StoreInt64(&actionPendingCount, 0)
	reconcileOrphanedManagedProcesses(nil, nil, nil, nil)
	if !slices.Contains(killed, orphanPID) {
		t.Fatalf("expected idle orphan gost pid=%d terminated, killed=%v", orphanPID, killed)
	}
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected stale shared gost .sock removed after orphan kill, stat err=%v", err)
	}
	if _, err := os.Stat(tomlPath); !os.IsNotExist(err) {
		t.Fatalf("expected stale realm-*.toml removed when idle, stat err=%v", err)
	}
	if _, err := os.Stat(shaPath); !os.IsNotExist(err) {
		t.Fatalf("expected stale realm-*.toml.sha256 removed when idle, stat err=%v", err)
	}

	// 4. supervisedProcess.superviseLoop removes its dead map entry on exit even if startProcess didn't clean it.
	sup := &managedProcessSupervisor{processes: map[string]*supervisedProcess{}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	deadProc := &supervisedProcess{
		name:       "wave12-dead-entry",
		binary:     filepath.Join(dir, "nonexistent-binary-wave12"),
		cancel:     cancel,
		done:       make(chan struct{}),
		supervisor: sup,
	}
	sup.processes[deadProc.name] = deadProc
	startedCh := make(chan error, 1)
	go deadProc.superviseLoop(ctx, startedCh)
	<-deadProc.done
	if err := <-startedCh; err == nil {
		t.Fatal("expected start failure for nonexistent binary")
	}
	withLock(&sup.mu, func() {
		if _, exists := sup.processes[deadProc.name]; exists {
			t.Fatal("expected superviseLoop exit to remove dead process entry from supervisor map")
		}
	})
}

func TestAdversarialWave12UpgradeRollbackDebrisAndUninstallPathSafety(t *testing.T) {
	rootDir := t.TempDir()
	origRoot := uninstallRootDir
	origAgentBin := agentBinaryPath
	origRuntimeBin := runtimeBinaryPath
	origDataplaneBin := dataplaneBinaryPath
	origRealmBin := realmBinaryPath
	origUpBin := upgradeBinaryDestPath
	origUpRt := upgradeRuntimeDestPath
	origUpDp := upgradeDataplaneDestPath
	origUpRealm := upgradeRealmDestPath
	origShuttingDown := agentShuttingDown.Load()
	origSuperseded := agentSuperseded.Load()
	origUninstall := atomic.LoadInt32(&uninstallStarted)
	defer func() {
		uninstallRootDir = origRoot
		agentBinaryPath = origAgentBin
		runtimeBinaryPath = origRuntimeBin
		dataplaneBinaryPath = origDataplaneBin
		realmBinaryPath = origRealmBin
		upgradeBinaryDestPath = origUpBin
		upgradeRuntimeDestPath = origUpRt
		upgradeDataplaneDestPath = origUpDp
		upgradeRealmDestPath = origUpRealm
		agentShuttingDown.Store(origShuttingDown)
		agentSuperseded.Store(origSuperseded)
		atomic.StoreInt32(&uninstallStarted, origUninstall)
		releaseSelfUpgradeLock()
		setForegroundReexecHandler(nil)
		rollbackPendingForegroundUpgrade()
	}()

	// 1. resolveUninstallPath rejects root, relative, traversal, and NUL-byte paths.
	uninstallRootDir = rootDir
	for _, bad := range []string{"", " ", "/", ".", "..", "../etc/passwd", "relative/path", rootDir, "/etc/justforward\x00evil"} {
		if got := resolveUninstallPath(bad); got != "" {
			t.Fatalf("resolveUninstallPath(%q) must return empty string, got %q", bad, got)
		}
	}
	if got, want := resolveUninstallPath("/etc/justforward/agent"), filepath.Join(rootDir, "etc", "justforward", "agent"); got != want {
		t.Fatalf("resolveUninstallPath valid path got %q want %q", got, want)
	}

	// 2. cleanupStaleUpgradeBackups cleans .bak AND orphaned multi-MB staging/copy temp files when idle,
	//    but preserves active staging files while upgradeStarted != 0.
	binDir := filepath.Join(rootDir, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	agentDest := filepath.Join(binDir, "justforward-agent")
	rtDest := filepath.Join(binDir, "justforward-runtime")
	upgradeBinaryDestPath, agentBinaryPath = agentDest, agentDest
	upgradeRuntimeDestPath, runtimeBinaryPath = rtDest, rtDest
	upgradeDataplaneDestPath, dataplaneBinaryPath = "", ""
	upgradeRealmDestPath, realmBinaryPath = "", ""

	bakFile := agentDest + ".bak"
	stageFile := filepath.Join(binDir, ".justforward-upgrade-stage-deadbeef")
	copyFile := filepath.Join(binDir, ".justforward-agent-copy-cafebabe")
	keepFile := filepath.Join(binDir, "unrelated-binary")
	for _, f := range []string{bakFile, stageFile, copyFile, keepFile} {
		if err := os.WriteFile(f, []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	atomic.StoreInt32(&upgradeStarted, 1)
	cleanupStaleUpgradeBackups()
	if _, err := os.Stat(stageFile); err != nil {
		t.Fatalf("active upgrade staging file must not be deleted while upgradeStarted!=0: %v", err)
	}
	atomic.StoreInt32(&upgradeStarted, 0)
	cleanupStaleUpgradeBackups()
	for _, removed := range []string{bakFile, stageFile, copyFile} {
		if _, err := os.Stat(removed); !os.IsNotExist(err) {
			t.Fatalf("expected stale upgrade debris %q removed, stat err=%v", removed, err)
		}
	}
	if _, err := os.Stat(keepFile); err != nil {
		t.Fatalf("unrelated file must be preserved: %v", err)
	}

	// 3. Multi-binary rollback restores existing binaries and removes newly created ones cleanly.
	if err := os.WriteFile(rtDest, []byte("new-rt"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rtDest+".bak", []byte("old-rt"), 0755); err != nil {
		t.Fatal(err)
	}
	newOnlyDest := filepath.Join(binDir, "justforward-dataplane")
	if err := os.WriteFile(newOnlyDest, []byte("new-dp"), 0755); err != nil {
		t.Fatal(err)
	}
	withLock(&upgradeForegroundMu, func() {
		pendingForegroundDestPath = agentDest
		foregroundReexecTriggered = true
		pendingForegroundRollback = []swappedExecutable{
			{dest: rtDest, backup: rtDest + ".bak", hadExisting: true},
			{dest: newOnlyDest, backup: newOnlyDest + ".bak", hadExisting: false},
		}
	})
	rollbackPendingForegroundUpgrade()
	if raw, err := os.ReadFile(rtDest); err != nil || string(raw) != "old-rt" {
		t.Fatalf("expected existing runtime binary restored, got %q err=%v", string(raw), err)
	}
	if _, err := os.Stat(rtDest + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("expected restored .bak removed, stat err=%v", err)
	}
	if _, err := os.Stat(newOnlyDest); !os.IsNotExist(err) {
		t.Fatalf("expected newly introduced binary removed on rollback, stat err=%v", err)
	}
	withLock(&upgradeForegroundMu, func() {
		if pendingForegroundDestPath != "" || foregroundReexecTriggered || len(pendingForegroundRollback) != 0 {
			t.Fatalf("expected foreground rollback state cleared")
		}
	})

	// 4. performSelfUpgrade aborts immediately when agentShuttingDown is set.
	agentShuttingDown.Store(true)
	if err := performSelfUpgrade(Config{}, &agentUpgrade{ReleaseVersion: "v9.9.9"}); err == nil || !strings.Contains(err.Error(), "shutting down") {
		t.Fatalf("expected shutdown error from performSelfUpgrade, got %v", err)
	}
}

func TestAdversarialWave12KernelStateWaitUntilSpinAndCacheBounds(t *testing.T) {
	origShuttingDown := agentShuttingDown.Load()
	origSuperseded := agentSuperseded.Load()
	defer func() {
		agentShuttingDown.Store(origShuttingDown)
		agentSuperseded.Store(origSuperseded)
		withLock(&runtimeActionMu, func() { clear(runtimeActionCache) })
		invalidateLocalRuntimeReadinessCache()
	}()
	agentShuttingDown.Store(false)
	agentSuperseded.Store(false)

	// 1. waitUntil with an already-closed sig channel must NOT busy-spin at 100% CPU,
	//    and iv <= 0 must not panic.
	closedCh := make(chan struct{})
	close(closedCh)
	var checks atomic.Int64
	if ok := waitUntil(120*time.Millisecond, 30*time.Millisecond, closedCh, func() bool {
		checks.Add(1)
		return false
	}); ok {
		t.Fatal("expected waitUntil to time out when check is always false")
	}
	if got := checks.Load(); got > 15 {
		t.Fatalf("waitUntil busy-spun on closed signal channel: check called %d times in 120ms", got)
	}
	if ok := waitUntil(20*time.Millisecond, 0, nil, func() bool { return false }); ok {
		t.Fatal("expected timeout on iv=0 without panic")
	}

	// 2. waitUntilWithSignal using managedRuntimeListenReadySignal wakes cleanly across multiple broadcasts
	//    without spinning and exits immediately on beginAgentShutdown().
	var ready atomic.Bool
	var sigChecks atomic.Int64
	doneCh := make(chan bool, 1)
	go func() {
		doneCh <- waitUntilWithSignal(2*time.Second, 200*time.Millisecond, managedRuntimeListenReadySignal, nil, func() bool {
			sigChecks.Add(1)
			return ready.Load()
		})
	}()
	time.Sleep(20 * time.Millisecond)
	broadcastManagedRuntimeListenReady() // wake #1 while still false -> must re-arm without spinning
	time.Sleep(30 * time.Millisecond)
	if got := sigChecks.Load(); got > 8 {
		t.Fatalf("waitUntilWithSignal spun after first broadcast: %d checks", got)
	}
	ready.Store(true)
	broadcastManagedRuntimeListenReady() // wake #2 -> must succeed promptly
	select {
	case ok := <-doneCh:
		if !ok {
			t.Fatal("expected waitUntilWithSignal to succeed on second broadcast")
		}
	case <-time.After(time.Second):
		t.Fatal("waitUntilWithSignal did not wake on second broadcast")
	}

	// 3. readGostRuntimeServiceListens invalidates same-mtime + same-size updates via invalidateLocalRuntimeReadinessCache()
	//    and clears cache on missing/invalid file.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "runtime.json")
	fixedTime := time.Unix(1700000000, 0)
	body1 := []byte(`{"services":[{"addr":":18080","listener":{"type":"tcp"}}]}`)
	body2 := []byte(`{"services":[{"addr":":18081","listener":{"type":"tcp"}}]}`)
	if len(body1) != len(body2) {
		t.Fatalf("test invariant: expected equal lengths, got %d vs %d", len(body1), len(body2))
	}
	if err := os.WriteFile(cfgPath, body1, 0644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(cfgPath, fixedTime, fixedTime)
	ls1, ok1 := readGostRuntimeServiceListens(cfgPath)
	if !ok1 || len(ls1) != 1 || ls1[0].Addr != ":18080" {
		t.Fatalf("unexpected initial listens: ok=%v ls=%+v", ok1, ls1)
	}
	if err := os.WriteFile(cfgPath, body2, 0644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(cfgPath, fixedTime, fixedTime)
	invalidateLocalRuntimeReadinessCache()
	ls2, ok2 := readGostRuntimeServiceListens(cfgPath)
	if !ok2 || len(ls2) != 1 || ls2[0].Addr != ":18081" {
		t.Fatalf("expected invalidated listens cache to observe same-mtime/same-size port change, got ok=%v ls=%+v", ok2, ls2)
	}
	_ = os.Remove(cfgPath)
	if _, ok := readGostRuntimeServiceListens(cfgPath); ok {
		t.Fatal("expected deleted config to return ok=false")
	}
	gostRuntimeListensCacheMu.Lock()
	_, stillCached := gostRuntimeListensCache[filepath.Clean(cfgPath)]
	gostRuntimeListensCacheMu.Unlock()
	if stillCached {
		t.Fatal("expected deleted config evicted from gostRuntimeListensCache")
	}

	// 4. shouldSkipRuntimeAction bounds runtimeActionCache <= maxRuntimeActionCacheKeys under churn.
	withLock(&runtimeActionMu, func() { clear(runtimeActionCache) })
	for i := range maxRuntimeActionCacheKeys + 200 {
		_ = shouldSkipRuntimeAction(action{
			Op:          "apply",
			StatusType:  "runtime",
			ForwardType: fmt.Sprintf("custom-wave12-%d", i),
		})
	}
	var cacheLen int
	var hasLatest bool
	withLock(&runtimeActionMu, func() {
		cacheLen = len(runtimeActionCache)
		_, hasLatest = runtimeActionCache[fmt.Sprintf("custom-wave12-%d", maxRuntimeActionCacheKeys+199)]
	})
	if cacheLen > maxRuntimeActionCacheKeys || !hasLatest {
		t.Fatalf("expected runtimeActionCache bounded <= %d with newest retained, got len=%d hasLatest=%v", maxRuntimeActionCacheKeys, cacheLen, hasLatest)
	}
}

func TestAdversarialWave13DiagnosticsDeadlockTimerShutdownAndUDPBounds(t *testing.T) {
	origShuttingDown := agentShuttingDown.Load()
	origSuperseded := agentSuperseded.Load()
	defer func() {
		agentShuttingDown.Store(origShuttingDown)
		agentSuperseded.Store(origSuperseded)
		stopAllLinkSpeedSessions()
		withLock(&linkSpeedSessionsMu, func() {
			linkSpeedClosed = false
			clear(linkSpeedSessions)
			clear(linkSpeedSeen)
		})
	}()
	agentShuttingDown.Store(false)
	agentSuperseded.Store(false)
	withLock(&linkSpeedSessionsMu, func() {
		linkSpeedClosed = false
		clear(linkSpeedSessions)
		clear(linkSpeedSeen)
	})

	// 1. handleLinkSpeedTask(Op: "stop") on an unknown job must NOT deadlock on linkSpeedSessionsMu
	//    and must bound linkSpeedSeen <= maxLinkSpeedSeenKeys.
	var stoppedReported atomic.Bool
	srv, _ := newEncryptedMockPanel(t, "wave13-speed-tok", false, func(path string, payload map[string]any) any {
		if path == "/api/agent/link-speed-claim" {
			return map[string]any{"allowed": true}
		}
		if path == "/api/agent/link-speed-result" {
			if res, ok := payload["result"].(map[string]any); ok && res["state"] == "stopped" {
				stoppedReported.Store(true)
			}
		}
		return map[string]any{"ok": true}
	})
	withLock(&linkSpeedSessionsMu, func() {
		base := time.Now()
		for i := range maxLinkSpeedSeenKeys {
			linkSpeedSeen[fmt.Sprintf("pre-seen-%04d", i)] = base.Add(-time.Duration(i+1) * time.Millisecond)
		}
	})
	stopTask := linkSpeedTask{
		TaskID:    "11111111-1111-1111-1111-111111111111",
		JobID:     "22222222-2222-2222-2222-222222222222",
		Op:        "stop",
		Token:     strings.Repeat("a", 64),
		Protocol:  "tcp",
		Duration:  5,
		RateMbps:  10,
		ExpiresAt: time.Now().Add(time.Minute).UnixMilli(),
	}
	doneStop := make(chan struct{})
	go func() {
		defer close(doneStop)
		handleLinkSpeedTask(Config{PanelURL: srv.URL, Token: "wave13-speed-tok"}, stopTask)
	}()
	select {
	case <-doneStop:
	case <-time.After(3 * time.Second):
		t.Fatal("handleLinkSpeedTask(stop) deadlocked on linkSpeedSessionsMu")
	}
	if !stoppedReported.Load() {
		t.Fatal("expected stopped state reported for stop task")
	}
	var seenLen int
	var hasEvictTimer bool
	withLock(&linkSpeedSessionsMu, func() {
		seenLen = len(linkSpeedSeen)
		if s := linkSpeedSessions[stopTask.JobID]; s != nil {
			hasEvictTimer = s.evictTimer != nil
		}
	})
	if seenLen > maxLinkSpeedSeenKeys || !hasEvictTimer {
		t.Fatalf("expected linkSpeedSeen <= %d and tombstone evictTimer armed, got seen=%d timer=%v", maxLinkSpeedSeenKeys, seenLen, hasEvictTimer)
	}
	stopAllLinkSpeedSessions()
	withLock(&linkSpeedSessionsMu, func() {
		if len(linkSpeedSessions) != 0 || len(linkSpeedSeen) != 0 {
			t.Fatalf("expected stopAllLinkSpeedSessions to clear maps, got sessions=%d seen=%d", len(linkSpeedSessions), len(linkSpeedSeen))
		}
		linkSpeedClosed = false
	})

	// 2. sendSpeedUDP guards invalid dur <= 0 and rate <= 0 / NaN / Inf without flooding.
	var writes atomic.Int64
	writeFn := func([]byte) error { writes.Add(1); return nil }
	tok := bytes.Repeat([]byte{0x42}, 32)
	if sent, _, err := sendSpeedUDP(context.Background(), 0, 10, writeFn, tok, 'U'); err != nil || sent != 0 {
		t.Fatalf("expected zero-duration sendSpeedUDP no-op, got sent=%d err=%v", sent, err)
	}
	for _, badRate := range []float64{0, -5, math.NaN(), math.Inf(1), math.Inf(-1)} {
		if sent, _, err := sendSpeedUDP(context.Background(), 3, badRate, writeFn, tok, 'U'); err == nil || sent != 0 {
			t.Fatalf("expected error on bad rate=%v, got sent=%d err=%v", badRate, sent, err)
		}
	}
	if writes.Load() != 0 {
		t.Fatalf("invalid sendSpeedUDP parameters wrote %d packets", writes.Load())
	}

	// 3. sendSpeedFrames paced timer reuse exits cleanly on ctx cancellation.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		_, _ = io.Copy(io.Discard, c2)
	}()
	pctx, pcancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer pcancel()
	if err := sendSpeedFrames(pctx, c1, 5*time.Second, 0.2); !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context cancellation from paced sendSpeedFrames, got %v", err)
	}
	_ = c1.Close()
	<-drainDone

	// 4. startSpeedUDPProxy joins reader goroutines cleanly on session close.
	echoConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echoConn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, peer, rerr := echoConn.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			_, _ = echoConn.WriteToUDP(buf[:n], peer)
		}
	}()
	pPort := pickFreePort(t, "udp")
	sctx, scancel := context.WithCancel(context.Background())
	udpSess := &linkSpeedSession{ctx: sctx, cancel: scancel}
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", pPort)
	if err := startSpeedUDPProxy(udpSess, proxyAddr, echoConn.LocalAddr().String()); err != nil {
		t.Fatalf("startSpeedUDPProxy failed: %v", err)
	}
	clientConn, err := net.Dial("udp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()
	_ = clientConn.SetDeadline(time.Now().Add(time.Second))
	if _, err := clientConn.Write([]byte("ping-w13")); err != nil {
		t.Fatal(err)
	}
	replyBuf := make([]byte, 64)
	n, err := clientConn.Read(replyBuf)
	if err != nil || string(replyBuf[:n]) != "ping-w13" {
		t.Fatalf("unexpected UDP proxy echo: %q err=%v", string(replyBuf[:n]), err)
	}
	udpSess.close()

	// 5. sleepInterruptibleOnShutdown ignores non-shutdown broadcasts but wakes immediately on beginAgentShutdown.
	startSleep := time.Now()
	go func() {
		time.Sleep(15 * time.Millisecond)
		broadcastManagedRuntimeListenReady()
	}()
	if !sleepInterruptibleOnShutdown(60 * time.Millisecond) {
		t.Fatal("expected non-shutdown broadcast not to abort sleep")
	}
	if time.Since(startSleep) < 45*time.Millisecond {
		t.Fatalf("non-shutdown broadcast cut sleep short: %v", time.Since(startSleep))
	}
	wakeDone := make(chan bool, 1)
	go func() {
		wakeDone <- sleepInterruptibleOnShutdown(10 * time.Second)
	}()
	time.Sleep(20 * time.Millisecond)
	beginAgentShutdown()
	select {
	case ok := <-wakeDone:
		if ok {
			t.Fatal("expected sleepInterruptibleOnShutdown to return false on shutdown")
		}
	case <-time.After(time.Second):
		t.Fatal("sleepInterruptibleOnShutdown did not wake on beginAgentShutdown")
	}
}

func TestAdversarialWave13AccessLimitsMappedIPv6BoundsAndReloadSafety(t *testing.T) {
	// 1. IPv4-mapped IPv6 and IPv6-zone matching + identical token bucket sharding.
	m := newIPAccessMatcher([]string{"192.0.2.5", "198.51.100.0/24", "::ffff:203.0.113.0/120", "fe80::1%eth0"})
	for _, probe := range []string{"::ffff:192.0.2.5", "192.0.2.5", "::ffff:198.51.100.42", "203.0.113.7", "::ffff:203.0.113.7", "fe80::1", "fe80::1%en0"} {
		if !m.MatchAddr(netip.MustParseAddr(probe)) {
			t.Fatalf("expected matcher to match %q", probe)
		}
	}
	if addrShardIndex(netip.MustParseAddr("::ffff:203.0.113.9")) != addrShardIndex(netip.MustParseAddr("203.0.113.9")) {
		t.Fatal("expected IPv4-mapped IPv6 and IPv4 to hash to the exact same token bucket shard")
	}

	// 2. ipLimitState.observe & configure never double-count ::ffff:a.b.c.d alongside a.b.c.d (strictly <= MaxIPs).
	var st ipLimitState
	spec := ipAccessLimitSpec{UserID: 7, MaxIPs: 1, TCPPorts: []int{20001}}
	st.configure([]ipAccessLimitSpec{spec})
	t0 := time.Now()
	v4 := netip.MustParseAddr("203.0.113.10")
	mapped := netip.MustParseAddr("::ffff:203.0.113.10")
	dst := netip.MustParseAddr("198.51.100.1")
	fV4 := ipLimitFlow{key: ipLimitFlowKey{7, 6, v4, dst, 40001, 20001}, ip: v4, proto: 6, user: 7, in: 1024, out: 1024, business: true}
	fMapped := ipLimitFlow{key: ipLimitFlowKey{7, 6, mapped, dst, 40002, 20001}, ip: mapped, proto: 6, user: 7, in: 1024, out: 1024, business: true}
	st.observe([]ipLimitFlow{fV4}, t0)
	pols := st.observe([]ipLimitFlow{fV4}, t0.Add(ipLimitProbation))
	if len(pols) != 1 || !pols[0].Full || len(pols[0].IPs) != 1 || pols[0].IPs[0] != "203.0.113.10" {
		t.Fatalf("unexpected initial admission: %+v", pols)
	}
	pols = st.observe([]ipLimitFlow{fMapped}, t0.Add(ipLimitProbation+time.Second))
	if len(pols[0].IPs) != 1 || pols[0].IPs[0] != "203.0.113.10" || len(st.users[7].ips) != 1 {
		t.Fatalf("IPv4-mapped IPv6 double-counted admitted IP: pols=%+v ips=%v", pols, st.users[7].ips)
	}

	// Verify configure() deduplicates pre-existing mapped + unmapped keys.
	st.users[7].ips[mapped] = t0.Add(ipLimitProbation + 2*time.Second)
	st.configure([]ipAccessLimitSpec{spec})
	if len(st.users[7].ips) != 1 || !st.users[7].ips[v4].Equal(t0.Add(ipLimitProbation+2*time.Second)) {
		t.Fatalf("configure failed to canonicalize mapped IPv6 key: %v", st.users[7].ips)
	}

	// Verify scanIPLimitFlowsWithScratch canonicalizes mapped src & dst against unmapped local set.
	ctLine := "ipv6     10 tcp      6 431999 ESTABLISHED src=::ffff:203.0.113.10 dst=::ffff:198.51.100.1 sport=40010 dport=20001 packets=5 bytes=600 src=::ffff:198.51.100.1 dst=::ffff:203.0.113.10 sport=20001 dport=40010 packets=5 bytes=600 [ASSURED]\n"
	local := map[netip.Addr]struct{}{dst: {}}
	var scratch ipLimitScanScratch
	scanned, err := scanIPLimitFlowsWithScratch(strings.NewReader(ctLine), []ipAccessLimitSpec{spec}, local, &scratch)
	if err != nil || len(scanned) != 1 || scanned[0].ip != v4 || scanned[0].key.dst != dst {
		t.Fatalf("expected mapped conntrack line canonicalized to IPv4, got flows=%+v err=%v", scanned, err)
	}

	// 3. Flow map cap <= ipLimitMaxFlows and post-storm peak compaction on flows + user IPs.
	var stCap ipLimitState
	stCap.configure([]ipAccessLimitSpec{{UserID: 9, MaxIPs: 400, TCPPorts: []int{21000}}})
	stormFlows := make([]ipLimitFlow, 0, ipLimitMaxFlows+100)
	for i := range ipLimitMaxFlows + 100 {
		ip := netip.AddrFrom4([4]byte{10, byte((i >> 16) & 0xff), byte((i >> 8) & 0xff), byte(i & 0xff)})
		fk := ipLimitFlowKey{9, 6, ip, dst, uint16(1000 + (i % 60000)), 21000}
		stormFlows = append(stormFlows, ipLimitFlow{key: fk, ip: ip, proto: 6, user: 9, in: 1024, out: 1024, business: true})
	}
	stCap.observe(stormFlows, t0)
	if len(stCap.flows) > ipLimitMaxFlows {
		t.Fatalf("expected flows strictly bounded <= %d, got %d", ipLimitMaxFlows, len(stCap.flows))
	}
	// Second storm tick (>1024 flows) populates both s.flows and s.nextFlows peaks > 1024 and admits 400 IPs.
	stCap.observe(stormFlows[:2000], t0.Add(ipLimitProbation))
	if len(stCap.users[9].ips) != 400 || stCap.users[9].ipsPeakLen < 400 {
		t.Fatalf("expected 400 admitted IPs, got len=%d peak=%d", len(stCap.users[9].ips), stCap.users[9].ipsPeakLen)
	}
	// Quiet tick after release grace: both oversized flow maps (>1024 peak) are dropped and u.ips compacts.
	stCap.observe(nil, t0.Add(ipLimitProbation+ipLimitReleaseGrace))
	if stCap.nextFlows != nil || stCap.flowsPeakLen != 0 || stCap.nextFlowsPeakLen != 0 || stCap.users[9].ipsPeakLen != 0 || len(stCap.users[9].ips) != 0 {
		t.Fatalf("expected post-storm map compaction, got nextFlows=%v flowsPeak=%d nextPeak=%d ipsPeak=%d ips=%d", stCap.nextFlows != nil, stCap.flowsPeakLen, stCap.nextFlowsPeakLen, stCap.users[9].ipsPeakLen, len(stCap.users[9].ips))
	}

	// 4. observeIPAccessLimits exits promptly when agentShuttingDown is set.
	origShuttingDown := agentShuttingDown.Load()
	origSuperseded := agentSuperseded.Load()
	defer func() {
		agentShuttingDown.Store(origShuttingDown)
		agentSuperseded.Store(origSuperseded)
	}()
	agentShuttingDown.Store(true)
	obsStop := make(chan struct{})
	obsDone := make(chan struct{})
	go func() {
		defer close(obsDone)
		observeIPAccessLimits(obsStop)
	}()
	select {
	case <-obsDone:
	case <-time.After(time.Second):
		close(obsStop)
		t.Fatal("observeIPAccessLimits did not exit promptly on shutdown")
	}
}

func TestAdversarialWave14DPISocks4aOverflowAndBoundaryParity(t *testing.T) {
	allBlock := protocolPolicy{BlockHTTP: true, BlockTLS: true, BlockSocks: true}

	// Build an exact 512-byte valid SOCKS4a greeting: [0x04, 0x01, port, 0,0,0,1, 0, <502 'a'>, 0].
	s4a512 := make([]byte, 0, protocolGuardSampleMaxBytes)
	s4a512 = append(s4a512, 0x04, 0x01, 0x01, 0xbb, 0x00, 0x00, 0x00, 0x01, 0x00)
	for len(s4a512) < protocolGuardSampleMaxBytes-1 {
		s4a512 = append(s4a512, 'a')
	}
	s4a512 = append(s4a512, 0x00)
	if len(s4a512) != protocolGuardSampleMaxBytes {
		t.Fatalf("expected 512B SOCKS4a greeting, got %d", len(s4a512))
	}
	socks4OK := []byte{0x00, 0x5a, 0, 0, 0, 0, 0, 0}

	// 1. Genuine exact-512B SOCKS4a greeting (chunk 0) stays candidate and blocks on valid SOCKS4 reply.
	inspExact := newProtocolGuardInspection(allBlock)
	if proto, blk := inspExact.inspectClient(s4a512); blk || proto != "" {
		t.Fatalf("expected candidate on exact 512B SOCKS4a, got proto=%q blk=%v", proto, blk)
	}
	if inspExact.canPromoteServerFastpath() {
		t.Fatal("exact 512B SOCKS4a candidate must keep server inspection active")
	}
	if proto, blk := inspExact.inspectServer(socks4OK); !blk || proto != "socks" {
		t.Fatalf("expected exact 512B SOCKS4a blocked on reply, got proto=%q blk=%v", proto, blk)
	}

	// 2. >512B chunk 0 whose first 512B match SOCKS4a must NOT falsely become a SOCKS candidate.
	s4a600 := append(slices.Clone(s4a512), bytes.Repeat([]byte{0xde}, 88)...)
	inspOver0 := newProtocolGuardInspection(allBlock)
	if proto, blk := inspOver0.inspectClient(s4a600); blk || proto != "" {
		t.Fatalf("unexpected block on >512B chunk 0: proto=%q blk=%v", proto, blk)
	}
	if !inspOver0.canPromoteClientFastpath() || !inspOver0.canPromoteServerFastpath() {
		t.Fatal(">512B chunk 0 matching SOCKS4a prefix must promote both fastpaths immediately")
	}
	if proto, blk := inspOver0.inspectServer(socks4OK); blk || proto != "" {
		t.Fatalf(">512B stream must not falsely block on subsequent server reply: proto=%q blk=%v", proto, blk)
	}

	// 3. Fragmented 512B SOCKS4a followed by 4 non-SOCKS server bytes and a 513th client byte
	//    must clear SOCKS candidate and promote both fastpaths without false blocking.
	inspFragOver := newProtocolGuardInspection(allBlock)
	if _, blk := inspFragOver.inspectClient(s4a512[:200]); blk {
		t.Fatal("unexpected block on partial SOCKS4a")
	}
	if _, blk := inspFragOver.inspectClient(s4a512[200:]); blk {
		t.Fatal("unexpected block on exact 512B fragmented SOCKS4a")
	}
	if inspFragOver.canPromoteServerFastpath() {
		t.Fatal("fragmented 512B SOCKS4a must keep server inspection active prior to overflow")
	}
	if _, blk := inspFragOver.inspectServer([]byte("NOT4")); blk {
		t.Fatal("unexpected block on 4 non-SOCKS server bytes")
	}
	if _, blk := inspFragOver.inspectClient([]byte{0xaa}); blk {
		t.Fatal("unexpected block on 513th client byte")
	}
	if !inspFragOver.canPromoteClientFastpath() || !inspFragOver.canPromoteServerFastpath() {
		t.Fatal("513th client byte after 512B SOCKS4a must clear candidate and promote both fastpaths")
	}
	if proto, blk := inspFragOver.inspectServer(socks4OK); blk || proto != "" {
		t.Fatalf("overflowed fragmented stream must not falsely block on later server bytes: proto=%q blk=%v", proto, blk)
	}

	// 4. HTTP/1.1 exact 256B request-line boundary parity.
	http256 := append([]byte("GET /"), bytes.Repeat([]byte{'x'}, 256-5-11)...)
	http256 = append(http256, []byte(" HTTP/1.1\r\n")...)
	if len(http256) != 256 {
		t.Fatalf("expected 256B HTTP line, got %d", len(http256))
	}
	inspH256 := newProtocolGuardInspection(allBlock)
	blk256 := ""
	for _, b := range http256 {
		if proto, blk := inspH256.inspectClient([]byte{b}); blk {
			blk256 = proto
			break
		}
	}
	if blk256 != "http" {
		t.Fatalf("expected exact 256B HTTP line blocked, got %q", blk256)
	}
	http257 := append([]byte("GET /"), bytes.Repeat([]byte{'x'}, 257-5-11)...)
	http257 = append(http257, []byte(" HTTP/1.1\r\n")...)
	inspH257 := newProtocolGuardInspection(allBlock)
	if proto, blk := inspH257.inspectClient(http257); blk || proto != "" {
		t.Fatalf("expected 257B HTTP line not blocked, got proto=%q blk=%v", proto, blk)
	}
	if !inspH257.canPromoteClientFastpath() || !inspH257.canPromoteServerFastpath() {
		t.Fatal("257B HTTP line must promote both fastpaths")
	}

	// 5. TLS multi-record record-2 boundary: rlen=504 (rec2+3 == 512 checks rec2 type) vs rlen=505 (blocks at 44B).
	tls504Bad := make([]byte, 509, 512)
	copy(tls504Bad, []byte{0x16, 0x03, 0x01, 0x01, 0xf8, 0x01, 0x00, 0x03, 0x00, 0x03, 0x03})
	for idx := 11; idx < 509; idx++ {
		tls504Bad[idx] = 0x11
	}
	tls504Bad[43] = 0
	tls504Bad = append(tls504Bad, 0x17, 0x03, 0x01)
	if detectProtocolFast(tls504Bad) == protoTLS || tlsPrefixPossible(tls504Bad) {
		t.Fatal("rlen=504 with wrong record-2 type 0x17 must not match TLS")
	}
	tls504OK := slices.Clone(tls504Bad)
	tls504OK[509] = 0x16
	if detectProtocolFast(tls504OK) != protoTLS {
		t.Fatal("rlen=504 with valid record-2 type 0x16 must match TLS")
	}
	tls505 := make([]byte, 44)
	copy(tls505, []byte{0x16, 0x03, 0x01, 0x01, 0xf9, 0x01, 0x00, 0x03, 0x00, 0x03, 0x03})
	for idx := 11; idx < 44; idx++ {
		tls505[idx] = 0x11
	}
	tls505[43] = 32
	if detectProtocolFast(tls505) != protoTLS {
		t.Fatal("rlen=505 multi-record TLS must match at 44B")
	}

	// 6. SOCKS5 server-reply parity: 0xff blocks; unoffered method promotes both fastpaths.
	inspS5FF := newProtocolGuardInspection(allBlock)
	if _, blk := inspS5FF.inspectClient([]byte{0x05, 0x01, 0x00}); blk {
		t.Fatal("unexpected client-side block on SOCKS5 greeting")
	}
	if proto, blk := inspS5FF.inspectServer([]byte{0x05, 0xff}); !blk || proto != "socks" {
		t.Fatalf("expected SOCKS5 0xff reply blocked, got proto=%q blk=%v", proto, blk)
	}
	inspS5Unoffered := newProtocolGuardInspection(allBlock)
	_, _ = inspS5Unoffered.inspectClient([]byte{0x05, 0x01, 0x00})
	if proto, blk := inspS5Unoffered.inspectServer([]byte{0x05, 0x02}); blk || proto != "" {
		t.Fatalf("expected unoffered SOCKS5 method allowed, got proto=%q blk=%v", proto, blk)
	}
	if !inspS5Unoffered.canPromoteClientFastpath() || !inspS5Unoffered.canPromoteServerFastpath() {
		t.Fatal("rejected SOCKS5 candidate must promote both fastpaths")
	}
}

func TestAdversarialWave14PanelClientAndHeartbeatBoundsShutdown(t *testing.T) {
	origShuttingDown := agentShuttingDown.Load()
	origSuperseded := agentSuperseded.Load()
	origReg := agentInstallationRegistered.Load()
	defer func() {
		agentShuttingDown.Store(origShuttingDown)
		agentSuperseded.Store(origSuperseded)
		agentInstallationRegistered.Store(origReg)
		withLock(&actionStatusReportsMu, func() {
			clear(actionStatusReports)
			clear(actionStatusLatestIssued)
			actionStatusReportOrder = nil
		})
	}()

	// 1. formatPanelErrorBody caps multi-MB raw and JSON error bodies <= maxPanelErrorBodyBytes.
	hugeRaw := bytes.Repeat([]byte("X"), 1<<20)
	if got := formatPanelErrorBody(hugeRaw); len(got) > maxPanelErrorBodyBytes {
		t.Fatalf("expected raw error body capped <= %d, got %d", maxPanelErrorBodyBytes, len(got))
	}
	hugeJSON, _ := json.Marshal(map[string]string{"error": strings.Repeat("E", maxPanelErrorBodyBytes+500)})
	if got := formatPanelErrorBody(hugeJSON); len(got) > maxPanelErrorBodyBytes {
		t.Fatalf("expected JSON error body capped <= %d, got %d", maxPanelErrorBodyBytes, len(got))
	}

	// 2. runAgentEventStream and takeAgentAuthChallenge abort immediately on shutdown without network I/O.
	agentInstallationRegistered.Store(true)
	agentShuttingDown.Store(true)
	agentSuperseded.Store(false)
	if err := runAgentEventStream(Config{PanelURL: "http://127.0.0.1:1", Token: "tok"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from runAgentEventStream during shutdown, got %v", err)
	}
	if ch, gen, ok := takeAgentAuthChallenge(context.Background(), agentSyncHTTPClient, "http://127.0.0.1:1"); ok || ch != "" || gen != 0 {
		t.Fatalf("expected takeAgentAuthChallenge aborted on shutdown, got ch=%q gen=%d ok=%v", ch, gen, ok)
	}

	// 3. updateDNSWatchWithLookupAt aborts remaining lookups immediately when agentShuttingDown is set.
	var lookupCalls int
	items := []dnsWatchItem{
		{Host: "a.example.com", Scope: "rule", RefID: 1},
		{Host: "b.example.com", Scope: "rule", RefID: 2},
	}
	_ = updateDNSWatchWithLookupAt(items, func(string) []string {
		lookupCalls++
		return []string{"203.0.113.1"}
	}, time.Now())
	if lookupCalls != 0 {
		t.Fatalf("expected 0 DNS lookups when agentShuttingDown=true, got %d", lookupCalls)
	}

	// 4. enqueueActionStatusReport bounds actionStatusReports, actionStatusReportOrder,
	//    and actionStatusLatestIssued <= maxActionStatusReports under prolonged outage churn.
	agentShuttingDown.Store(false)
	withLock(&actionStatusReportsMu, func() {
		clear(actionStatusReports)
		clear(actionStatusLatestIssued)
		actionStatusReportOrder = nil
	})
	baseTs := time.Now().UnixMilli()
	const totalReports = maxActionStatusReports + 500
	for i := 1; i <= totalReports; i++ {
		enqueueActionStatusReport(Config{}, action{
			RuleID:     i,
			SourcePort: 10000 + (i % 50000),
			StatusType: "rule",
			IssuedAt:   baseTs + int64(i),
		}, true, "ok")
	}
	var repLen, ordLen, latestLen int
	var hasNewest bool
	withLock(&actionStatusReportsMu, func() {
		repLen = len(actionStatusReports)
		ordLen = len(actionStatusReportOrder)
		latestLen = len(actionStatusLatestIssued)
		newestKey := fmt.Sprintf("rule:%d:0:%d", totalReports, 10000+(totalReports%50000))
		_, hasNewest = actionStatusReports[newestKey]
	})
	if repLen > maxActionStatusReports || ordLen > maxActionStatusReports || latestLen > maxActionStatusReports || !hasNewest {
		t.Fatalf("expected action status maps bounded <= %d with newest kept, got rep=%d ord=%d latest=%d hasNewest=%v", maxActionStatusReports, repLen, ordLen, latestLen, hasNewest)
	}
}

func TestAdversarialWave15PlatformLocksRuntimeCachesAndMetricsBounds(t *testing.T) {
	origShuttingDown := agentShuttingDown.Load()
	origSuperseded := agentSuperseded.Load()
	origStateDir := trafficStateDir
	defer func() {
		agentShuttingDown.Store(origShuttingDown)
		agentSuperseded.Store(origSuperseded)
		trafficStateDir = origStateDir
		withLock(&svcActMu, func() { clear(svcActCache) })
		withLock(&trafficPrevMu, func() { clear(trafficPrevCache) })
		invalidateOccupiedPortsCache()
		localAnalyticsAddrCache.mu.Lock()
		localAnalyticsAddrCache.addrs = nil
		localAnalyticsAddrCache.expiresAt = time.Time{}
		localAnalyticsAddrCache.mu.Unlock()
	}()

	// 1. Platform lock helpers reject nil *os.File cleanly without panicking.
	for _, err := range []error{lockAgentStateFile(nil), unlockAgentStateFile(nil), lockBBRStateFile(nil, true), lockBBRStateFile(nil, false)} {
		if !errors.Is(err, os.ErrInvalid) {
			t.Fatalf("expected os.ErrInvalid on nil lock file, got %v", err)
		}
	}

	// 2. svcActCache uses monotonic timestamps and stays bounded <= 1024 under burst churn.
	withLock(&svcActMu, func() { clear(svcActCache) })
	for i := range 1200 {
		cacheManagedServiceActivity(fmt.Sprintf("justforward-realm-%d", i), i%2 == 0)
	}
	var svcLen int
	withLock(&svcActMu, func() { svcLen = len(svcActCache) })
	if svcLen > 1024 {
		t.Fatalf("expected svcActCache bounded <= 1024, got %d", svcLen)
	}

	// 3. invalidateOccupiedPortsCache clears payload and bumps generation counter.
	occupiedPortsCacheMu.Lock()
	occupiedPortsCachePayload = &occupiedPortsPayload{TCP: []int{80}}
	occupiedPortsCacheAt = time.Now()
	genBefore := occupiedPortsCacheGen
	occupiedPortsCacheMu.Unlock()
	invalidateOccupiedPortsCache()
	occupiedPortsCacheMu.Lock()
	genAfter := occupiedPortsCacheGen
	payloadAfter := occupiedPortsCachePayload
	occupiedPortsCacheMu.Unlock()
	if genAfter != genBefore+1 || payloadAfter != nil {
		t.Fatalf("expected occupiedPortsCache invalidated and gen bumped: before=%d after=%d payload=%v", genBefore, genAfter, payloadAfter)
	}

	// 4. sourceAnalyticsSampler canonicalizes IPv4-mapped IPv6 and compacts post-storm flow maps.
	var sampler sourceAnalyticsSampler
	dst := netip.MustParseAddr("198.51.100.1")
	local := map[netip.Addr]struct{}{dst: {}}
	states := []localRuleState{{Port: "25001", RuleID: 42, ForwardType: "iptables", Protocol: "tcp"}}
	t0 := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
	ctMapped := "ipv6     10 tcp      6 431999 ESTABLISHED src=::ffff:203.0.113.9 dst=::ffff:198.51.100.1 sport=41001 dport=25001 packets=5 bytes=1000 src=::ffff:198.51.100.1 dst=::ffff:203.0.113.9 sport=25001 dport=41001 packets=5 bytes=2000 [ASSURED]\n"
	rows, status := sampler.scan(strings.NewReader(ctMapped), states, local, t0)
	if status != "sampled" || len(rows) != 1 || rows[0].IP != "203.0.113.9" {
		t.Fatalf("expected mapped IPv6 conntrack canonicalized to 203.0.113.9, got status=%q rows=%+v", status, rows)
	}
	var storm strings.Builder
	for i := range 1500 {
		fmt.Fprintf(&storm, "ipv4     2 tcp      6 431999 ESTABLISHED src=203.0.%d.%d dst=198.51.100.1 sport=%d dport=25001 packets=5 bytes=500 src=198.51.100.1 dst=203.0.%d.%d sport=25001 dport=%d packets=5 bytes=500 [ASSURED]\n",
			(i/250)+1, (i%250)+1, 30000+i, (i/250)+1, (i%250)+1, 30000+i)
	}
	stormStr := storm.String()
	sampler.scan(strings.NewReader(stormStr), states, local, t0.Add(time.Second))
	sampler.scan(strings.NewReader(stormStr), states, local, t0.Add(2*time.Second))
	sampler.scan(strings.NewReader(""), states, local, t0.Add(3*time.Second))
	sampler.scan(strings.NewReader(""), states, local, t0.Add(4*time.Second))
	if sampler.scratch != nil || sampler.previousPeakLen != 0 || sampler.scratchPeakLen != 0 {
		t.Fatalf("expected post-storm sourceAnalyticsSampler maps compacted, got scratch=%v prevPeak=%d scratchPeak=%d", sampler.scratch != nil, sampler.previousPeakLen, sampler.scratchPeakLen)
	}

	// 5. localAnalyticsAddrSetWith refreshes on backward clock jump instead of serving stale cache.
	fetchCalls := 0
	mockFetch := func() ([]net.Addr, error) {
		fetchCalls++
		return []net.Addr{&net.IPNet{IP: net.ParseIP("198.51.100.1"), Mask: net.CIDRMask(32, 32)}}, nil
	}
	baseNow := time.Unix(2_000_000_000, 0)
	_ = localAnalyticsAddrSetWith(baseNow, mockFetch)
	_ = localAnalyticsAddrSetWith(baseNow.Add(5*time.Second), mockFetch) // cache hit
	_ = localAnalyticsAddrSetWith(baseNow.Add(-time.Hour), mockFetch)    // backward clock jump -> must refresh
	if fetchCalls != 2 {
		t.Fatalf("expected backward clock jump to bypass stale localAnalyticsAddrCache: fetchCalls=%d", fetchCalls)
	}

	// 6. forwardGroupHealthDecisionGate bounds states <= maxForwardGroupHealthStates.
	gate := &forwardGroupHealthDecisionGate{states: map[string]forwardGroupHealthDecisionState{}}
	now := time.Now()
	for i := range maxForwardGroupHealthStates + 200 {
		_, _ = gate.observe(fmt.Sprintf("fg-wave15-%d", i), false, 30, 60, now.Add(time.Duration(i)*time.Millisecond))
	}
	if len(gate.states) > maxForwardGroupHealthStates {
		t.Fatalf("expected forwardGroupHealthDecisionGate bounded <= %d, got %d", maxForwardGroupHealthStates, len(gate.states))
	}

	// 7. trafficPrevCache stays bounded <= maxTrafficPrevCacheEntries under churn.
	trafficStateDir = t.TempDir()
	withLock(&trafficPrevMu, func() { clear(trafficPrevCache) })
	for i := range maxTrafficPrevCacheEntries + 100 {
		_ = readPrevState(strconv.Itoa(10000 + i))
	}
	var prevLen int
	withLock(&trafficPrevMu, func() { prevLen = len(trafficPrevCache) })
	if prevLen > maxTrafficPrevCacheEntries {
		t.Fatalf("expected trafficPrevCache bounded <= %d, got %d", maxTrafficPrevCacheEntries, prevLen)
	}

	// 8. scheduleTrafficCollection, scheduleTCPingCollection, and waitForFlagQuiet abort promptly on shutdown.
	agentShuttingDown.Store(true)
	if scheduleTrafficCollection(Config{}) || scheduleTCPingCollection(Config{}, nil, nil, nil, true) {
		t.Fatal("expected traffic/tcping schedulers to refuse starting during shutdown")
	}
	if d := waitForFlagQuiet(func() bool { return true }, 5*time.Second, 50*time.Millisecond); d > 500*time.Millisecond {
		t.Fatalf("waitForFlagQuiet did not exit promptly on shutdown: %v", d)
	}
}

func TestAdversarialWave16MainLifecycleInstanceAndPortForwardHardening(t *testing.T) {
	origShutdown := agentShuttingDown.Load()
	origSuperseded := agentSuperseded.Load()
	origStateDir := agentStateDir
	origForwardExec := forwardExecCommand
	origHostIPv6 := hostSupportsIPv6Fn
	withLock(&heartbeatStateMu, func() {})
	origSigs := heartbeatStateSignaturePayload()
	origInst := agentInstallation
	origInstPath := agentInstallationPath
	defer func() {
		agentShuttingDown.Store(origShutdown)
		agentSuperseded.Store(origSuperseded)
		agentStateDir = origStateDir
		forwardExecCommand = origForwardExec
		hostSupportsIPv6Fn = origHostIPv6
		withLock(&heartbeatStateMu, func() {
			clear(heartbeatStateSignatures)
			maps.Copy(heartbeatStateSignatures, origSigs)
		})
		withLock(&agentInstallationMu, func() {
			agentInstallation = origInst
			agentInstallationPath = origInstPath
		})
		withLock(&upgradeForegroundMu, func() {
			pendingForegroundRollback = nil
			pendingForegroundDestPath = ""
			foregroundReexecTriggered = false
		})
	}()
	agentShuttingDown.Store(false)
	agentSuperseded.Store(false)

	// 1. startOptionalAgentPprofServer binds synchronously and stop() closes the listener idempotently.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate loopback port: %v", err)
	}
	pprofAddr := probeLn.Addr().String()
	_ = probeLn.Close()
	t.Setenv("JUSTFORWARD_AGENT_PPROF_ADDR", pprofAddr)
	stopPprof := startOptionalAgentPprofServer()
	if stopPprof == nil {
		t.Fatalf("expected pprof server to start on %s", pprofAddr)
	}
	if lnBusy, berr := net.Listen("tcp", pprofAddr); berr == nil {
		_ = lnBusy.Close()
		stopPprof()
		t.Fatalf("expected pprof server to hold %s before stop", pprofAddr)
	}
	stopPprof()
	stopPprof() // idempotent
	rebound := false
	for range 20 {
		if lnFree, ferr := net.Listen("tcp", pprofAddr); ferr == nil {
			_ = lnFree.Close()
			rebound = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !rebound {
		t.Fatalf("expected %s to be released after stopPprof()", pprofAddr)
	}

	// 2. newForegroundReexecCoordinator: SIGTERM/external shutdown wins over late re-exec; double & empty rejected.
	var triggered atomic.Int32
	reexecHandler, markExtShutdown, getPending := newForegroundReexecCoordinator(func() { triggered.Add(1) })
	if err := reexecHandler("   "); err == nil {
		t.Fatal("expected empty re-exec path to fail")
	}
	markExtShutdown()
	if err := reexecHandler("/usr/local/bin/justforward-agent"); err == nil {
		t.Fatal("expected foreground re-exec to fail after external shutdown")
	}
	if got := getPending(); got != "" {
		t.Fatalf("expected no pending re-exec after external shutdown, got %q", got)
	}
	reexecHandler2, _, getPending2 := newForegroundReexecCoordinator(func() {})
	if err := reexecHandler2("/usr/local/bin/justforward-agent"); err != nil {
		t.Fatalf("expected first re-exec to succeed: %v", err)
	}
	if err := reexecHandler2("/usr/local/bin/justforward-agent-2"); err == nil {
		t.Fatal("expected duplicate re-exec to fail")
	}
	if got := getPending2(); got != "/usr/local/bin/justforward-agent" {
		t.Fatalf("unexpected pending re-exec path: %q", got)
	}

	// 3. executeForegroundReexec closes active instance lock and rolls back binary on exec failure.
	reexecDir := t.TempDir()
	lockFile := filepath.Join(reexecDir, "panel-test.lock")
	lk, _, lerr := acquireAgentInstanceLockFromCandidates([]string{lockFile})
	if lerr != nil {
		t.Fatalf("acquire lock: %v", lerr)
	}
	setActiveAgentInstanceLock(lk)
	destBin := filepath.Join(reexecDir, "justforward-agent")
	bakBin := destBin + ".bak"
	if err := os.WriteFile(bakBin, []byte("OLD-BIN"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destBin, []byte("NEW-BAD-BIN"), 0755); err != nil {
		t.Fatal(err)
	}
	withLock(&upgradeForegroundMu, func() {
		pendingForegroundRollback = []swappedExecutable{{dest: destBin, backup: bakBin, hadExisting: true}}
		pendingForegroundDestPath = destBin
		foregroundReexecTriggered = true
	})
	execErr := executeForegroundReexec(destBin, []string{destBin}, nil, func(string, []string, []string) error {
		return errors.New("simulated EACCES")
	})
	if execErr == nil {
		t.Fatal("expected executeForegroundReexec to return exec error")
	}
	if raw, rerr := os.ReadFile(destBin); rerr != nil || string(raw) != "OLD-BIN" {
		t.Fatalf("expected rollback to restore OLD-BIN, got %q err=%v", string(raw), rerr)
	}
	lk2, contended, lerr2 := acquireAgentInstanceLockFromCandidates([]string{lockFile})
	if lerr2 != nil || contended {
		t.Fatalf("expected instance lock released before re-exec, contended=%v err=%v", contended, lerr2)
	}
	_ = lk2.Close()

	// 4. applyHeartbeatState bounds heartbeatStateSignatures <= 64.
	withLock(&heartbeatStateMu, func() { clear(heartbeatStateSignatures) })
	flood := make(map[string]string, 120)
	for i := range 120 {
		flood[fmt.Sprintf("sig-%03d", i)] = "v1"
	}
	applyHeartbeatState(heartbeatResp{StateSignatures: flood})
	if got := len(heartbeatStateSignaturePayload()); got > 64 {
		t.Fatalf("expected heartbeatStateSignatures bounded <= 64, got %d", got)
	}

	// 5. markAgentSuperseded handles empty installation ID without touching retired-installations dir
	// and immediately cancels SSE stream without setting agentShuttingDown.
	supDir := t.TempDir()
	retiredDir := filepath.Join(supDir, "retired-installations")
	if err := os.MkdirAll(retiredDir, 0755); err != nil {
		t.Fatal(err)
	}
	withLock(&agentInstallationMu, func() {
		agentInstallation = agentInstallationState{ID: ""}
		agentInstallationPath = filepath.Join(supDir, "installation.json")
	})
	var sseCanceled atomic.Bool
	withLock(&panelURLStream.Mutex, func() {
		panelURLStream.cancel = func() { sseCanceled.Store(true) }
	})
	defer withLock(&panelURLStream.Mutex, func() { panelURLStream.cancel = nil })
	markAgentSuperseded()
	if !sseCanceled.Load() {
		t.Fatal("expected markAgentSuperseded to cancel active SSE stream immediately")
	}
	if agentShuttingDown.Load() {
		t.Fatal("expected markAgentSuperseded to keep agentShuttingDown=false so forwarding stays alive")
	}
	if fi, serr := os.Stat(retiredDir); serr != nil || !fi.IsDir() {
		t.Fatalf("expected retired-installations directory intact, err=%v", serr)
	}
	agentSuperseded.Store(false)

	// 6. setSocatPortOwned serializes memory and on-disk marker updates under concurrency.
	agentStateDir = t.TempDir()
	const socatTestPort = 43210
	var swg sync.WaitGroup
	for g := range 4 {
		swg.Add(1)
		go func(id int) {
			defer swg.Done()
			for i := range 40 {
				setSocatPortOwned(socatTestPort, (id+i)%2 == 0)
			}
		}(g)
	}
	swg.Wait()
	ownedSocatPortsMu.RLock()
	inMem := ownedSocatPortsMem[socatTestPort]
	ownedSocatPortsMu.RUnlock()
	_, diskErr := os.Stat(filepath.Join(agentStateDir, fmt.Sprintf("socat_%d.owned", socatTestPort)))
	if inMem != (diskErr == nil) {
		t.Fatalf("socat owned memory/disk diverged: inMem=%v diskErr=%v", inMem, diskErr)
	}
	setSocatPortOwned(socatTestPort, false)

	// 7. closeAllPooledUnixClients clears unixClientPool cleanly.
	unixClientPoolMu.Lock()
	unixClientPool[unixClientPoolKey{sock: "/tmp/wave16-dummy.sock", gost: true, modTimeNano: 1}] = pooledUnixClientEntry{
		transport: newUnixTransport("/tmp/wave16-dummy.sock"),
		lastUsed:  monotonicNowNs(),
	}
	unixClientPoolMu.Unlock()
	closeAllPooledUnixClients()
	unixClientPoolMu.Lock()
	poolLen := len(unixClientPool)
	unixClientPoolMu.Unlock()
	if poolLen != 0 {
		t.Fatalf("expected closeAllPooledUnixClients to empty pool, got %d", poolLen)
	}

	// 8. managedProcessSupervisor.stopAll clears onRestart callbacks.
	sup := &managedProcessSupervisor{processes: map[string]*supervisedProcess{}, opMu: map[string]*supervisedOpLock{}, onRestart: map[string]func(){}}
	sup.setOnRestart("svc-a", func() {})
	sup.stopAll()
	sup.mu.Lock()
	restartLen := len(sup.onRestart)
	sup.mu.Unlock()
	if restartLen != 0 {
		t.Fatalf("expected stopAll to clear onRestart map, got %d", restartLen)
	}

	// 9. applyIptablesForward rolls back partially-inserted external companion nft rules on partial failure.
	hostSupportsIPv6Fn = func() bool { return false }
	var extMu sync.Mutex
	extAdded := false
	var extDeletedHandles []string
	forwardExecCommand = func(_ context.Context, bin string, args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		if strings.HasSuffix(bin, "nft") {
			if strings.Contains(joined, "list ruleset") {
				extMu.Lock()
				added := extAdded
				extMu.Unlock()
				if !added {
					return []byte("table inet firewalld {\n\tchain filter_FORWARD {\n\t\ttype filter hook forward priority filter; policy drop;\n\t\tmeta l4proto tcp ip daddr 198.51.100.10 tcp dport 29010 ct original proto-dst 19010 accept comment \"jf-rule-881-in\" # handle 501\n\t}\n}\n"), nil
				}
				return []byte("table inet firewalld {\n\tchain filter_FORWARD {\n\t\ttype filter hook forward priority filter; policy drop;\n\t\tmeta l4proto tcp ip daddr 198.51.100.10 tcp dport 29010 ct original proto-dst 19010 accept comment \"jf-rule-881-in\" # handle 501\n\t\tmeta l4proto tcp ip daddr 198.51.100.20 tcp dport 29010 ct original proto-dst 19010 accept comment \"jf-rule-881-in\" # handle 601\n\t}\n}\n"), nil
			}
			if strings.Contains(joined, "insert rule inet firewalld filter_FORWARD") {
				if strings.Contains(joined, "jf-rule-881-in") {
					extMu.Lock()
					extAdded = true
					extMu.Unlock()
					return nil, nil
				}
				return []byte("nft: simulated -out failure"), errors.New("exit status 1")
			}
			if strings.Contains(joined, "delete rule inet firewalld filter_FORWARD handle ") {
				extMu.Lock()
				extDeletedHandles = append(extDeletedHandles, args[len(args)-1])
				extMu.Unlock()
				return nil, nil
			}
			return nil, nil
		}
		if strings.Contains(joined, " -C ") {
			return nil, errors.New("not found")
		}
		return nil, nil
	}
	if err := applyIptablesForward(PortForwardSpec{
		RuleID: 881, Tool: "iptables", Protocol: "tcp", ListenPort: 19010, TargetHost: "198.51.100.20", TargetPort: 29010,
	}); err == nil {
		t.Fatal("expected applyIptablesForward to fail when companion external nft -out insert fails")
	}
	extMu.Lock()
	gotExtDel := slices.Clone(extDeletedHandles)
	extMu.Unlock()
	if !slices.Contains(gotExtDel, "601") || slices.Contains(gotExtDel, "501") {
		t.Fatalf("expected companion nft rollback to delete only new handle 601 and keep pre-existing 501, got %v", gotExtDel)
	}

	// 10. applyNftablesForward rolls back newly added rules even when RuleID == 0.
	var zeroMu sync.Mutex
	zeroAdded := 0
	var zeroDeleted []string
	forwardExecCommand = func(_ context.Context, bin string, args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		if strings.HasSuffix(bin, "nft") {
			if strings.Contains(joined, "list chain inet "+nftForwardTableName+" prerouting") {
				zeroMu.Lock()
				a := zeroAdded
				zeroMu.Unlock()
				if a == 0 {
					return []byte("table inet justforward {\n\tchain prerouting {\n\t\tmeta l4proto tcp tcp dport 19020 dnat ip to 198.51.100.10:29020 comment \"jf-rule-0\" # handle 701\n\t}\n}\n"), nil
				}
				return []byte("table inet justforward {\n\tchain prerouting {\n\t\tmeta l4proto tcp tcp dport 19020 dnat ip to 198.51.100.10:29020 comment \"jf-rule-0\" # handle 701\n\t\tmeta l4proto tcp tcp dport 19020 dnat ip to 198.51.100.20:29020 comment \"jf-rule-0\" # handle 801\n\t}\n}\n"), nil
			}
			if strings.Contains(joined, "list chain inet "+nftForwardTableName+" postrouting") {
				return []byte("comment \"jf-dnat-masquerade\" # handle 10\n"), nil
			}
			if strings.Contains(joined, "list chain inet "+nftForwardTableName+" forward") {
				zeroMu.Lock()
				a := zeroAdded
				zeroMu.Unlock()
				if a == 0 {
					return nil, nil
				}
				return []byte("table inet justforward {\n\tchain forward {\n\t\tmeta l4proto tcp ip daddr 198.51.100.20 tcp dport 29020 ct original proto-dst 19020 counter accept comment \"jf-rule-0-in\" # handle 802\n\t}\n}\n"), nil
			}
			if strings.Contains(joined, "add rule inet "+nftForwardTableName) {
				zeroMu.Lock()
				zeroAdded++
				c := zeroAdded
				zeroMu.Unlock()
				if c >= 3 {
					return []byte("nft: fail 3rd rule"), errors.New("exit status 1")
				}
				return nil, nil
			}
			if strings.Contains(joined, "delete rule ") {
				zeroMu.Lock()
				zeroDeleted = append(zeroDeleted, args[len(args)-1])
				zeroMu.Unlock()
				return nil, nil
			}
		}
		return nil, nil
	}
	if err := applyNftablesForward(PortForwardSpec{
		RuleID: 0, Tool: "nftables", Protocol: "tcp", ListenPort: 19020, TargetHost: "198.51.100.20", TargetPort: 29020,
	}); err == nil {
		t.Fatal("expected applyNftablesForward(RuleID=0) to fail on 3rd rule")
	}
	zeroMu.Lock()
	gotZeroDel := slices.Clone(zeroDeleted)
	zeroMu.Unlock()
	if !slices.Contains(gotZeroDel, "801") || !slices.Contains(gotZeroDel, "802") || slices.Contains(gotZeroDel, "701") {
		t.Fatalf("expected RuleID=0 rollback to delete only new handles 801/802 and preserve 701, got %v", gotZeroDel)
	}

	// 11. failoverProxy.checkHealth aborts immediately when p.done is already closed.
	doneCh := make(chan struct{})
	close(doneCh)
	fp := &failoverProxy{
		spec: failoverSpec{
			Targets: []failoverTarget{
				{TargetIP: "198.51.100.250", TargetPort: 65001},
				{TargetIP: "198.51.100.251", TargetPort: 65002},
				{TargetIP: "198.51.100.252", TargetPort: 65003},
			},
			FailoverSeconds: 5,
			RecoverSeconds:  5,
		},
		done: doneCh,
	}
	fp.resetHealthLocked(3)
	start := time.Now()
	fp.checkHealth()
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("expected closed failoverProxy.checkHealth to return immediately, took %v", elapsed)
	}
}

func TestSystemdSelfUpgradePrefersInPlaceForegroundReexec(t *testing.T) {
	prevHandler := upgradeForegroundReexec
	prevDest := pendingForegroundDestPath
	prevTriggered := foregroundReexecTriggered
	prevReclaimRt := pendingForegroundReclaimRuntime
	prevReclaimRealm := pendingForegroundReclaimRealm
	defer func() {
		upgradeForegroundMu.Lock()
		upgradeForegroundReexec = prevHandler
		pendingForegroundDestPath = prevDest
		foregroundReexecTriggered = prevTriggered
		pendingForegroundReclaimRuntime = prevReclaimRt
		pendingForegroundReclaimRealm = prevReclaimRealm
		upgradeForegroundMu.Unlock()
	}()

	// 1. On systemd, registered foreground re-exec handler runs in-place without calling systemctl.
	calledPath := ""
	upgradeForegroundMu.Lock()
	upgradeForegroundReexec = func(p string) error {
		calledPath = p
		return nil
	}
	pendingForegroundDestPath = "/usr/local/bin/justforward-agent-upgraded"
	foregroundReexecTriggered = false
	pendingForegroundReclaimRuntime = true
	pendingForegroundReclaimRealm = true
	upgradeForegroundMu.Unlock()

	if err := restartAgentServiceWith(serviceManagerSystemd, "/nonexistent/systemctl"); err != nil {
		t.Fatalf("expected systemd self-upgrade to prefer in-place foreground re-exec, got err=%v", err)
	}
	if calledPath != "/usr/local/bin/justforward-agent-upgraded" {
		t.Fatalf("expected foreground re-exec with upgraded binary path, got %q", calledPath)
	}
	upgradeForegroundMu.Lock()
	gotTriggered := foregroundReexecTriggered
	upgradeForegroundMu.Unlock()
	if !gotTriggered {
		t.Fatal("expected foregroundReexecTriggered to be true after in-place systemd self-upgrade")
	}

	// consumePendingForegroundRuntimeReclaim returns recorded upgrade flags once and clears them.
	rtFlag, realmFlag := consumePendingForegroundRuntimeReclaim()
	if !rtFlag || !realmFlag {
		t.Fatalf("expected pending runtime reclaim flags (true,true), got (%v,%v)", rtFlag, realmFlag)
	}
	rtFlag2, realmFlag2 := consumePendingForegroundRuntimeReclaim()
	if rtFlag2 || realmFlag2 {
		t.Fatalf("expected cleared runtime reclaim flags (false,false), got (%v,%v)", rtFlag2, realmFlag2)
	}

	// 2. When no foreground re-exec handler is registered, systemd falls back to `systemctl restart --no-block`.
	if runtime.GOOS != "windows" {
		tmpDir := t.TempDir()
		argsFile := filepath.Join(tmpDir, "args.txt")
		fakeSystemctl := filepath.Join(tmpDir, "systemctl")
		script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %q\nexit 0\n", argsFile)
		if err := os.WriteFile(fakeSystemctl, []byte(script), 0755); err != nil {
			t.Fatalf("write fake systemctl: %v", err)
		}
		upgradeForegroundMu.Lock()
		upgradeForegroundReexec = nil
		foregroundReexecTriggered = false
		upgradeForegroundMu.Unlock()

		if err := restartAgentServiceWith(serviceManagerSystemd, fakeSystemctl); err != nil {
			t.Fatalf("expected systemctl fallback to succeed, got %v", err)
		}
		rawArgs, err := os.ReadFile(argsFile)
		if err != nil {
			t.Fatalf("read fake systemctl args: %v", err)
		}
		got := strings.Fields(string(rawArgs))
		want := []string{"restart", "--no-block", agentServiceName}
		if !slices.Equal(got, want) {
			t.Fatalf("unexpected fallback systemctl args: got %v want %v", got, want)
		}
	}
}

func TestLinkSpeedUploadHalfClosePortReadyAndFirewall(t *testing.T) {
	// 1. speedMeter starts timing on first received data bytes (no pre-data RTT inflation).
	staleStart := time.Now().Add(-600 * time.Millisecond)
	m := &speedMeter{start: staleStart, last: staleStart, direction: "upload"}
	m.add(64 * 1024)
	res0 := m.result()
	if !m.started {
		t.Fatal("expected speedMeter.started to become true after first data bytes")
	}
	if res0.DurationMs >= 300 {
		t.Fatalf("expected pre-first-byte RTT dead time excluded from DurationMs, got %dms", res0.DurationMs)
	}

	// 2. waitLinkSpeedPortReady waits for actual listen socket and fails fast on early exit.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate probe tcp port: %v", err)
	}
	probePort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	lateDone := make(chan error, 1)
	var lateLn net.Listener
	lateReady := make(chan struct{})
	go func() {
		defer close(lateReady)
		time.Sleep(80 * time.Millisecond)
		if l, lerr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", probePort)); lerr == nil {
			lateLn = l
		}
	}()
	startWait := time.Now()
	if err := waitLinkSpeedPortReady(context.Background(), probePort, "127.0.0.1", "tcp", lateDone, nil, 3*time.Second); err != nil {
		t.Fatalf("waitLinkSpeedPortReady failed: %v", err)
	}
	<-lateReady
	if lateLn != nil {
		_ = lateLn.Close()
	}
	if elapsed := time.Since(startWait); elapsed > 2*time.Second {
		t.Fatalf("waitLinkSpeedPortReady took too long: %v", elapsed)
	}

	earlyDone := make(chan error, 1)
	earlyDone <- errors.New("exit status 2")
	earlyStart := time.Now()
	if err := waitLinkSpeedPortReady(context.Background(), probePort, "127.0.0.1", "tcp", earlyDone, &cappedOutputBuf{text: "bind failed"}, 3*time.Second); err == nil || !strings.Contains(err.Error(), "bind failed") {
		t.Fatalf("expected immediate exit error from waitLinkSpeedPortReady, got %v", err)
	}
	if elapsed := time.Since(earlyStart); elapsed > 500*time.Millisecond {
		t.Fatalf("waitLinkSpeedPortReady did not fail fast on process exit: %v", elapsed)
	}

	// 3. End-to-end TCP upload & download through `proxy` -> `receiver` (verifies symmetric half-close & Result JSON).
	allocFreeTCP := func() int {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("alloc free tcp port: %v", err)
		}
		p := l.Addr().(*net.TCPAddr).Port
		_ = l.Close()
		return p
	}
	recvPort := allocFreeTCP()
	proxyPort := allocFreeTCP()
	token := strings.Repeat("ab", 32)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	sess := &linkSpeedSession{ctx: ctx, cancel: cancel}
	defer sess.close()
	tcpTask := linkSpeedTask{
		Token:    token,
		Protocol: "tcp",
		Duration: 1,
		RateMbps: 20,
		Target:   fmt.Sprintf("127.0.0.1:%d", proxyPort),
	}
	if err := prepareLinkSpeedComponent(sess, tcpTask, linkSpeedComponent{Kind: "receiver", Port: recvPort, ListenHost: "127.0.0.1"}); err != nil {
		t.Fatalf("prepare tcp receiver: %v", err)
	}
	if err := prepareLinkSpeedComponent(sess, tcpTask, linkSpeedComponent{Kind: "proxy", Port: proxyPort, ListenHost: "127.0.0.1", Target: fmt.Sprintf("127.0.0.1:%d", recvPort)}); err != nil {
		t.Fatalf("prepare tcp proxy: %v", err)
	}
	var upSamples, downSamples atomic.Int32
	upRes, err := runSpeedTCP(ctx, tcpTask, "upload", func(s speedSample) {
		if s.Direction == "upload" {
			upSamples.Add(1)
		}
	})
	if err != nil {
		t.Fatalf("TCP upload through proxy failed: %v", err)
	}
	if upRes.Bytes == 0 || upRes.DurationMs <= 0 || upRes.Mbps <= 0 {
		t.Fatalf("unexpected TCP upload result: %+v", upRes)
	}
	if upSamples.Load() == 0 {
		t.Fatal("expected at least one live upload sample from receiver")
	}
	downRes, err := runSpeedTCP(ctx, tcpTask, "download", func(s speedSample) {
		if s.Direction == "download" {
			downSamples.Add(1)
		}
	})
	if err != nil {
		t.Fatalf("TCP download through proxy failed: %v", err)
	}
	if downRes.Bytes == 0 || downRes.DurationMs <= 0 || downRes.Mbps <= 0 {
		t.Fatalf("unexpected TCP download result: %+v", downRes)
	}

	// 4. End-to-end UDP upload through `startSpeedUDPProxy` -> `startSpeedUDPReceiver`.
	allocFreeUDP := func() int {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("alloc free udp port: %v", err)
		}
		p := pc.LocalAddr().(*net.UDPAddr).Port
		_ = pc.Close()
		return p
	}
	udpRecvPort := allocFreeUDP()
	udpProxyPort := allocFreeUDP()
	udpCtx, udpCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer udpCancel()
	udpSess := &linkSpeedSession{ctx: udpCtx, cancel: udpCancel}
	defer udpSess.close()
	udpTask := linkSpeedTask{
		Token:    token,
		Protocol: "udp",
		Duration: 1,
		RateMbps: 5,
		Target:   fmt.Sprintf("127.0.0.1:%d", udpProxyPort),
	}
	if err := prepareLinkSpeedComponent(udpSess, udpTask, linkSpeedComponent{Kind: "receiver", Port: udpRecvPort, ListenHost: "127.0.0.1"}); err != nil {
		t.Fatalf("prepare udp receiver: %v", err)
	}
	if err := prepareLinkSpeedComponent(udpSess, udpTask, linkSpeedComponent{Kind: "proxy", Port: udpProxyPort, ListenHost: "127.0.0.1", Target: fmt.Sprintf("127.0.0.1:%d", udpRecvPort)}); err != nil {
		t.Fatalf("prepare udp proxy: %v", err)
	}
	udpUpRes, err := runSpeedUDP(udpCtx, udpTask, "upload", nil)
	if err != nil {
		t.Fatalf("UDP upload through proxy failed: %v", err)
	}
	if udpUpRes.Bytes == 0 || udpUpRes.Packets == 0 || udpUpRes.DurationMs <= 0 {
		t.Fatalf("unexpected UDP upload result: %+v", udpUpRes)
	}

	// 5. Temporary public LinkSpeed ports are tracked for host firewall reconciliation and cleared on close.
	fwSpecs := linkSpeedComponentFirewallSpecs("udp", []linkSpeedComponent{
		{Kind: "gost", Port: 41201, ListenHost: "", Config: json.RawMessage(`{"services":[{"listener":{"type":"mtls"}}]}`)},
		{Kind: "gost", Port: 41202, ListenHost: "", Config: json.RawMessage(`{"services":[{"listener":{"type":"udp"}}]}`)},
		{Kind: "receiver", Port: 41203, ListenHost: "127.0.0.1"},
		{Kind: "proxy", Port: 41204, ListenHost: ""},
	})
	wantFW := []hostFirewallPortSpec{
		{Proto: "tcp", Port: 41201},
		{Proto: "udp", Port: 41202},
		{Proto: "udp", Port: 41204},
	}
	if !slices.Equal(fwSpecs, wantFW) {
		t.Fatalf("unexpected linkSpeedComponentFirewallSpecs: got %+v want %+v", fwSpecs, wantFW)
	}
	fwCtx, fwCancel := context.WithCancel(context.Background())
	fwSess := &linkSpeedSession{ctx: fwCtx, cancel: fwCancel, fwPorts: fwSpecs}
	jobKey := "test-linkspeed-fw-job"
	linkSpeedSessionsMu.Lock()
	prevClosed := linkSpeedClosed
	linkSpeedClosed = false
	linkSpeedSessions[jobKey] = fwSess
	linkSpeedSessionsMu.Unlock()
	defer func() {
		linkSpeedSessionsMu.Lock()
		delete(linkSpeedSessions, jobKey)
		linkSpeedClosed = prevClosed
		linkSpeedSessionsMu.Unlock()
		fwSess.close()
	}()
	portsBefore, _ := collectManagedHostFirewallPorts()
	for _, want := range wantFW {
		if !slices.Contains(portsBefore, want) {
			t.Fatalf("expected active LinkSpeed firewall port %+v in %+v", want, portsBefore)
		}
	}
	if slices.Contains(portsBefore, hostFirewallPortSpec{Proto: "udp", Port: 41203}) {
		t.Fatalf("loopback LinkSpeed port 41203 must not be added to host firewall: %+v", portsBefore)
	}
	fwSess.close()
	portsAfter, _ := collectManagedHostFirewallPorts()
	for _, want := range wantFW {
		if slices.Contains(portsAfter, want) {
			t.Fatalf("closed LinkSpeed firewall port %+v should be removed from %+v", want, portsAfter)
		}
	}
}
