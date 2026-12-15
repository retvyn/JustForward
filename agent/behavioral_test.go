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
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	prevDest, prevRt, prevRlm := upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath
	prevRestart := upgradeServiceRestart
	prevSumsTO, prevDirectTO, prevStallTO, prevRetryDelay := upgradeFetchSumsTimeout, upgradeDirectSumsTimeout, upgradeReadStallTimeout, upgradeRetryBaseDelay
	t.Cleanup(func() {
		upgradeReleaseRepoURL = prevRepo
		upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath = prevDest, prevRt, prevRlm
		upgradeServiceRestart = prevRestart
		upgradeFetchSumsTimeout, upgradeDirectSumsTimeout, upgradeReadStallTimeout, upgradeRetryBaseDelay = prevSumsTO, prevDirectTO, prevStallTO, prevRetryDelay
		clearSelfUpgradeRetryTimer()
		releaseSelfUpgradeLock()
		agentUpgradeHTTPTransport.CloseIdleConnections()
	})

	upgradeServiceRestart = func() error { return nil }
	upgradeFetchSumsTimeout = 250 * time.Millisecond
	upgradeDirectSumsTimeout = 100 * time.Millisecond
	upgradeReadStallTimeout = 100 * time.Millisecond

	// Subcase 1: Direct GitHub provides SHA256SUMS, accelerator serves agent ELF without hitting direct binary URL.
	t.Run("AcceleratorServesBinaryWithDirectChecksums", func(t *testing.T) {
		tmp := t.TempDir()
		dest := filepath.Join(tmp, "justforward-agent")
		_ = os.WriteFile(dest, []byte("old-agent"), 0755)
		elfBin := makeTestLinuxELF(arch, 0xC1)
		sum := sha256.Sum256(elfBin)
		sumsText := hex.EncodeToString(sum[:]) + "  " + agentAsset + "\n"

		var sawScriptReq, ghBinReqs, accelBinReqs, sawAuthHeader atomic.Int32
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
		upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath = dest, "", ""
		if err := performSelfUpgrade(Config{Token: "secret-agent-token"}, &agentUpgrade{ReleaseVersion: "0.1.0", GithubAccelerator: accelSrv.URL + "/"}); err != nil {
			t.Fatalf("expected accelerated upgrade to succeed, got err=%v", err)
		}
		if sawScriptReq.Load() != 0 || sawAuthHeader.Load() != 0 {
			t.Fatalf("must not download shell script or leak Authorization header: script=%d auth=%d", sawScriptReq.Load(), sawAuthHeader.Load())
		}
		if accelBinReqs.Load() != 1 || ghBinReqs.Load() != 0 {
			t.Fatalf("expected binary download via accelerator only, got accel=%d direct=%d", accelBinReqs.Load(), ghBinReqs.Load())
		}
		if got, _ := os.ReadFile(dest); !bytes.Equal(got, elfBin) {
			t.Fatalf("swapped binary does not match expected ELF")
		}
	})

	// Subcase 2: Direct GitHub returns HTML sinkhole -> SHA256SUMS and binary both succeed via accelerator fallback.
	t.Run("AcceleratorFallbackWhenDirectGithubBlocked", func(t *testing.T) {
		tmp := t.TempDir()
		dest := filepath.Join(tmp, "justforward-agent")
		_ = os.WriteFile(dest, []byte("old-agent"), 0755)
		elfBin := makeTestLinuxELF(arch, 0xA1)
		sum := sha256.Sum256(elfBin)
		sumsText := hex.EncodeToString(sum[:]) + "  " + agentAsset + "\n"

		var accelSumsReqs, accelBinReqs atomic.Int32
		ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath = dest, "", ""
		if err := performSelfUpgrade(Config{}, &agentUpgrade{ReleaseVersion: "0.1.0", GithubAccelerator: accelSrv.URL}); err != nil {
			t.Fatalf("expected accelerator fallback upgrade to succeed, got err=%v", err)
		}
		if accelSumsReqs.Load() != 1 || accelBinReqs.Load() != 1 {
			t.Fatalf("expected SHA256SUMS and binary from accelerator, got sums=%d bin=%d", accelSumsReqs.Load(), accelBinReqs.Load())
		}
		if got, _ := os.ReadFile(dest); !bytes.Equal(got, elfBin) {
			t.Fatalf("swapped binary does not match expected ELF")
		}
	})

	// Subcase 3: Accelerator stalls mid-stream -> stall timeout falls back to direct GitHub and skips broken accelerator for runtime.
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
		upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath = dest, rtDest, ""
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

	// Subcase 4: Tampered/HTML accelerator binary fails SHA-256 verification and falls back to direct GitHub.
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
		upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath = dest, "", ""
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

	// Subcase 5: Transient upgrade failure releases lock and triggers retry heartbeat wake.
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

	// Unroutable TEST-NET-1 target with short timeout must NOT return a fake reachable UDP result.
	deadRes, _ := connectTCPFallbackDetailed("192.0.2.1", 65432, 120*time.Millisecond, 1)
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
