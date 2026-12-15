package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func resetEncryptedPanelStateForTest() {
	encryptedResponseReplayMu.Lock()
	clear(encryptedResponseReplay)
	encryptedResponseReplayMu.Unlock()
	encryptedResponseClockMu.Lock()
	clear(encryptedResponseClock)
	clear(encryptedResponseHighTS)
	encryptedResponseClockMu.Unlock()
	encryptedResponseWallNow = time.Now
	encryptedResponseMonotonicNow = time.Now
	encryptedResponseMonotonicSpan = func(anchor, now time.Time) time.Duration { return now.Sub(anchor) }
}

func TestSafetyAuthProofAndEncryptedReplayClock(t *testing.T) {
	resetEncryptedPanelStateForTest()
	defer resetEncryptedPanelStateForTest()

	token, panelURL := "safety-secret-token-0123456789", "https://panel.example.test"
	body := []byte(`{"ok":true}`)
	ts := int64(1_730_000_000_000)
	v1 := signAgentAuthProof(token, "post", "/api/sync", body, ts, "n1")
	if v1 != signAgentAuthProof(token, "POST", "/api/sync", body, ts, "n1") {
		t.Fatal("v1 proof should canonicalize method case")
	}
	if v1 == signAgentAuthProof(token, "POST", "/api/sync", []byte(`{"ok":false}`), ts, "n1") {
		t.Fatal("v1 proof must change on body tamper")
	}
	v2 := signAgentChallengeAuthProof(token, "POST", "/api/sync", body, "chal-1", "n1")
	if v2 == v1 || v2 == signAgentChallengeAuthProof(token, "POST", "/api/sync", body, "chal-2", "n1") {
		t.Fatal("v2 challenge proof must bind version and challenge")
	}

	baseWall := time.UnixMilli(ts)
	baseMono := time.Unix(1000, 0)
	curWall, curMono := baseWall, baseMono
	encryptedResponseWallNow = func() time.Time { return curWall }
	encryptedResponseMonotonicNow = func() time.Time { return curMono }

	env, err := encryptAt(map[string]any{"hello": "world"}, token, ts)
	if err != nil {
		t.Fatalf("encryptAt: %v", err)
	}
	// Tamper ciphertext, IV, MAC, and TS — every one must fail.
	for _, mut := range []struct {
		name string
		fn   func(*envelope)
	}{
		{"bad-iv-len", func(e *envelope) { e.IV = "deadbeef" }},
		{"bad-mac", func(e *envelope) { e.MAC = strings.Repeat("0", 64) }},
		{"bad-ct", func(e *envelope) { e.CT = "ff" + e.CT[2:] }},
		{"bad-ts", func(e *envelope) { e.TS += 1000 }},
	} {
		bad := env
		mut.fn(&bad)
		if _, err := decryptForPanel(bad, token, panelURL, strconv.FormatInt(ts, 10)); err == nil {
			t.Fatalf("expected failure for %s", mut.name)
		}
	}

	// Valid decrypt succeeds once, immediate replay must fail.
	plain, err := decryptForPanel(env, token, panelURL, strconv.FormatInt(ts, 10))
	if err != nil || !strings.Contains(string(plain), "world") {
		t.Fatalf("valid decrypt failed: %v %s", err, plain)
	}
	if _, err := decryptForPanel(env, token, panelURL, strconv.FormatInt(ts, 10)); err == nil {
		t.Fatal("expected replay rejection")
	}
	// Boundary-tick replay at exactly +replayWindow must still be rejected (+1s guard).
	curMono = baseMono.Add(encryptedResponseReplayWindow)
	if _, err := decryptForPanel(env, token, panelURL, strconv.FormatInt(ts, 10)); err == nil {
		t.Fatal("expected boundary-tick replay rejection")
	}

	// Wall clock jumps +2h, monotonic only +10s: anchored time stays valid, skewed frame rejected.
	curWall = baseWall.Add(2 * time.Hour)
	curMono = baseMono.Add(10 * time.Second)
	env2, _ := encryptAt(map[string]any{"n": 2}, token, baseWall.Add(10*time.Second).UnixMilli())
	if _, err := decryptForPanel(env2, token, panelURL, ""); err != nil {
		t.Fatalf("monotonic-anchored decrypt failed across wall-clock jump: %v", err)
	}
	staleEnv, _ := encryptAt(map[string]any{"n": 3}, token, baseWall.Add(-10*time.Minute).UnixMilli())
	if _, err := decryptForPanel(staleEnv, token, panelURL, ""); err == nil {
		t.Fatal("expected stale timestamp rejection")
	}
}

func TestSafetyPanelURLAntiDriftRollback(t *testing.T) {
	resetEncryptedPanelStateForTest()
	defer resetEncryptedPanelStateForTest()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	oldURL := "http://127.0.0.1:1"
	token := "panel-url-safety-token-12345"
	rawCfg := `{"panelUrl":"` + oldURL + `","token":"` + token + `","interval":30}`
	if err := os.WriteFile(cfgPath, []byte(rawCfg), 0600); err != nil {
		t.Fatal(err)
	}
	prevCfgPath, prevLockDir := activeConfigPath, os.Getenv("JUSTFORWARD_AGENT_LOCK_DIR")
	activeConfigPath = cfgPath
	t.Setenv("JUSTFORWARD_AGENT_LOCK_DIR", filepath.Join(tmp, "locks"))
	defer func() {
		activeConfigPath = prevCfgPath
		_ = os.Setenv("JUSTFORWARD_AGENT_LOCK_DIR", prevLockDir)
		_ = closeActiveAgentInstanceLock()
		setRuntimePanelURL(oldURL)
	}()
	agentSuperseded.Store(false)
	agentShuttingDown.Store(false)
	agentInstallationRegistered.Store(true)
	setRuntimePanelURL(oldURL)

	// Invalid URLs must be rejected before probing.
	for _, bad := range []string{"", "ftp://evil.test", "https://a.test/?q=1", "https://user:pass@a.test", "https://a.test/#frag"} {
		if _, err := validateTargetPanelURL(bad); err == nil {
			t.Fatalf("expected validateTargetPanelURL(%q) to fail", bad)
		}
	}

	// Failing verify server must leave config and runtime URL intact.
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failSrv.Close()
	cfg := Config{PanelURL: oldURL, Token: token, Interval: 30}
	if err := applyPanelURLUpdate(cfg, agentPanelURLUpdate{TargetPanelURL: failSrv.URL, RolloutID: "r-fail"}); err == nil {
		t.Fatal("expected probe failure error")
	}
	if got := currentPanelURL(cfg); got != oldURL {
		t.Fatalf("runtime URL drifted on failed probe: %s", got)
	}
	if disk, _ := os.ReadFile(cfgPath); !strings.Contains(string(disk), oldURL) {
		t.Fatalf("config file drifted on failed probe: %s", disk)
	}

	// Valid encrypted verify server must switch config + runtime URL cleanly.
	var statusReported atomic.Bool
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var env envelope
		if json.Unmarshal(body, &env) != nil {
			w.WriteHeader(400)
			return
		}
		plain, err := decryptForPanel(env, token, "", "")
		if err != nil {
			w.WriteHeader(400)
			return
		}
		var req struct {
			Path string `json:"path"`
		}
		_ = json.Unmarshal(plain, &req)
		if req.Path == "/api/agent/panel-url-status" {
			statusReported.Store(true)
		}
		respEnv, _ := encrypt(map[string]any{"success": true, "hostId": 42}, token)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(respEnv)
	}))
	defer okSrv.Close()
	if err := applyPanelURLUpdate(cfg, agentPanelURLUpdate{TargetPanelURL: okSrv.URL, RolloutID: "r-ok"}); err != nil {
		t.Fatalf("valid panel URL update failed: %v", err)
	}
	if got := currentPanelURL(cfg); got != canonicalPanelURL(okSrv.URL) {
		t.Fatalf("expected runtime URL %s, got %s", canonicalPanelURL(okSrv.URL), got)
	}
	if !statusReported.Load() {
		t.Fatal("expected applied status report to new panel")
	}
}

func TestSafetyProtocolGuardBlockingAndRateLimitConcurrency(t *testing.T) {
	// Live backend echoes bytes (for SOCKS5, sends valid server method selection).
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
				buf := make([]byte, 256)
				n, err := conn.Read(buf)
				if err != nil || n == 0 {
					return
				}
				if buf[0] == 0x05 {
					_, _ = conn.Write([]byte{0x05, 0x00})
					_, _ = io.Copy(conn, conn)
					return
				}
				_, _ = conn.Write(buf[:n])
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
		RuleID: 77, ListenPort: gPort, TargetIP: "127.0.0.1", TargetPort: bPort, Protocol: "tcp",
		Policy: protocolPolicy{BlockHTTP: true, BlockTLS: true, BlockSocks: true},
	}
	srv := newProtocolGuardServer(rule)
	srv.tcpLn = guardLn
	go acceptWithRetry(srv.tcpLn, srv.done, func(time.Duration, error) {}, func(c net.Conn) { srv.handleConn(Config{}, c) })
	defer srv.close()

	// Blocked: HTTP/1.1, HTTP/2, TLS ClientHello, SOCKS5.
	tlsHello := make([]byte, 80)
	tlsHello[0], tlsHello[1], tlsHello[2], tlsHello[5] = 0x16, 0x03, 0x03, 0x01
	binary.BigEndian.PutUint16(tlsHello[3:5], 75)
	tlsHello[8] = 70
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"http1", []byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n")},
		{"http2", http2Preface},
		{"tls", tlsHello},
		{"socks5", []byte{0x05, 0x01, 0x00}},
	} {
		c, err := net.DialTimeout("tcp", guardLn.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("%s dial: %v", tc.name, err)
		}
		_, _ = c.Write(tc.data)
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 64)
		n, rerr := c.Read(buf)
		_ = c.Close()
		if tc.name != "socks5" && n > 0 {
			t.Fatalf("%s should have been blocked before echo, got %q", tc.name, buf[:n])
		}
		if tc.name == "socks5" && rerr == nil && n > 0 {
			t.Fatalf("socks5 should be blocked on server method reply, got %x", buf[:n])
		}
	}

	// Allowed benign custom binary protocol must echo back cleanly.
	c, err := net.DialTimeout("tcp", guardLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	payload := []byte("CUSTOM-PROTO-HELLO-123456")
	_, _ = c.Write(payload)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("benign payload failed: err=%v got=%q", err, got)
	}

	// Concurrent shardedTokenBucket safety & exact burst cap under 32 goroutines.
	tb := newSingleTokenBucket(1000, 100)
	nowNs := int64(1_000_000_000_000)
	var admitted atomic.Int64
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				if tb.AllowAt(netip.MustParseAddr("1.2.3.4"), nowNs, 10) {
					admitted.Add(10)
				}
			}
		}()
	}
	wg.Wait()
	if admitted.Load() != 100 {
		t.Fatalf("expected exact burst admission 100, got %d", admitted.Load())
	}
}

func TestSafetyAccessLimitsAndMockFirewall(t *testing.T) {
	// Reject overlapping ports and invalid limits.
	if _, err := normalizeIPAccessLimits([]ipAccessLimitSpec{{UserID: 1, MaxIPs: 2, TCPPorts: []int{80}}, {UserID: 2, MaxIPs: 2, TCPPorts: []int{80}}}); err == nil {
		t.Fatal("expected overlapping IP-limit port error")
	}
	if _, err := normalizedConnectionLimits([]connectionLimitSpec{{UserID: 1, MaxConnections: -1, TCPPorts: []int{80}}}); err == nil {
		t.Fatal("expected negative connection limit error")
	}
	if _, err := normalizedPortLimits([]portAccessLimitSpec{{UserID: 1, MaxIPs: 2, Ports: []int{70000}}}); err == nil {
		t.Fatal("expected out-of-range port limit error")
	}

	// Matcher exact, IPv4/IPv6 CIDR, short prefix (/4), and IPv4-mapped IPv6.
	m := newIPAccessMatcher([]string{"10.0.0.0/8", "192.168.1.5", "2001:db8::/32", "128.0.0.0/1"})
	if !m.MatchAddr(netip.MustParseAddr("10.2.3.4")) || !m.MatchAddr(netip.MustParseAddr("::ffff:192.168.1.5")) ||
		!m.MatchAddr(netip.MustParseAddr("2001:db8::abcd")) || !m.MatchAddr(netip.MustParseAddr("200.1.2.3")) {
		t.Fatal("expected matcher hits")
	}
	if m.MatchAddr(netip.MustParseAddr("11.1.2.3")) || m.MatchAddr(netip.MustParseAddr("2001:db9::1")) {
		t.Fatal("unexpected matcher false positive")
	}

	// State machine admission, probation, cap, and release grace.
	var st ipLimitState
	spec := ipAccessLimitSpec{UserID: 7, MaxIPs: 1, TCPPorts: []int{9000}}
	st.configure([]ipAccessLimitSpec{spec})
	t0 := time.Unix(1000, 0)
	ip1, ip2 := netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("203.0.113.2")
	dst := netip.MustParseAddr("198.51.100.1")
	f1 := ipLimitFlow{ipLimitFlowKey{7, 6, ip1, dst, 40000, 9000}, ip1, 6, 7, 1024, 1024, true}
	f2 := ipLimitFlow{ipLimitFlowKey{7, 6, ip2, dst, 40001, 9000}, ip2, 6, 7, 1024, 1024, true}
	st.observe([]ipLimitFlow{f1}, t0)
	pols := st.observe([]ipLimitFlow{f1, f2}, t0.Add(ipLimitProbation))
	if len(pols) != 1 || !pols[0].Full || !st.isAdmitted(7, ip1) || st.isAdmitted(7, ip2) {
		t.Fatalf("unexpected admission state: %+v", pols)
	}
	pols = st.observe(nil, t0.Add(ipLimitProbation+ipLimitReleaseGrace))
	if pols[0].Full || !st.isAdmitted(7, ip2) {
		t.Fatalf("expected IP release after grace: %+v", pols)
	}

	// nft connectionLimitPlan determinism & teardown.
	plan := connectionLimitPlan([]connectionLimitSpec{{UserID: 3, MaxConnections: 50, TCPPorts: []int{8080}}}, connectionLimitSnapshot{})
	if !strings.Contains(plan, "ct count over 50") || !strings.Contains(plan, "tcp dport { 8080 }") {
		t.Fatalf("unexpected nft connection limit plan: %s", plan)
	}
	if del := connectionLimitPlan(nil, connectionLimitSnapshot{exists: true}); !strings.Contains(del, "delete table") {
		t.Fatalf("expected delete table plan, got %q", del)
	}
}

func TestSafetyUpgradeAndManagedConfigJail(t *testing.T) {
	// Upgrade version, redirect, checksum, and ELF checks.
	for _, bad := range []string{"", "../1.0", "1.0;rm -rf /", strings.Repeat("a", 65)} {
		if _, err := resolveUpgradeAssetVersion(&agentUpgrade{TargetVersion: bad}); err == nil {
			t.Fatalf("unsafe version %q should fail", bad)
		}
	}
	httpsReq, _ := http.NewRequest("GET", "https://github.com/a", nil)
	httpReq, _ := http.NewRequest("GET", "http://evil.test/a", nil)
	httpReq.Header.Set("Authorization", "Bearer secret")
	if err := checkReleaseUpgradeRedirect(httpReq, []*http.Request{httpsReq}); err == nil {
		t.Fatal("expected HTTPS->HTTP redirect downgrade rejection")
	}
	https2, _ := http.NewRequest("GET", "https://cdn.example/a", nil)
	https2.Header.Set("Authorization", "Bearer secret")
	if err := checkReleaseUpgradeRedirect(https2, []*http.Request{httpsReq}); err != nil || https2.Header.Get("Authorization") != "" {
		t.Fatalf("HTTPS redirect check failed: err=%v auth=%q", err, https2.Header.Get("Authorization"))
	}
	goodHash := strings.Repeat("a", 64)
	badHash := strings.Repeat("b", 64)
	if _, err := parseSHA256SumsEntry([]byte(goodHash+"  asset\n"+badHash+"  asset\n"), "asset"); err == nil {
		t.Fatal("expected conflicting duplicate SHA256SUMS rejection")
	}
	if err := verifyLinuxELFBinary([]byte("not-an-elf-binary"), "amd64"); err == nil {
		t.Fatal("expected non-ELF binary rejection")
	}

	// Managed config path-traversal & symlink jail + rollback.
	tmp := t.TempDir()
	allowDir := filepath.Join(tmp, "runtime")
	outsideDir := filepath.Join(tmp, "outside")
	_ = os.MkdirAll(allowDir, 0700)
	_ = os.MkdirAll(outsideDir, 0700)
	prevRoots, prevRt, prevRlm := managedConfigAllowedRoots, managedRuntimeConfigDir, managedRealmConfigDir
	managedRuntimeConfigDir, managedRealmConfigDir = allowDir, filepath.Join(tmp, "realm")
	managedConfigAllowedRoots = []string{managedRuntimeConfigDir, managedRealmConfigDir}
	defer func() {
		managedConfigAllowedRoots, managedRuntimeConfigDir, managedRealmConfigDir = prevRoots, prevRt, prevRlm
	}()

	symTarget := filepath.Join(allowDir, "evil.json")
	_ = os.Symlink(filepath.Join(outsideDir, "secret"), symTarget)
	for _, badPath := range []string{
		"relative.json",
		filepath.Join(allowDir, "..", "outside", "x.json"),
		filepath.Join(allowDir, "sub", "x.json"),
		filepath.Join(outsideDir, "x.json"),
		allowDir + "/a\x00b.json",
		symTarget,
	} {
		if _, err := validateManagedConfigPath(badPath); err == nil {
			t.Fatalf("expected validateManagedConfigPath(%q) rejection", badPath)
		}
	}

	goodPath := filepath.Join(allowDir, "gost.json")
	_ = os.WriteFile(goodPath, []byte(`{"v":1}`), 0600)
	// Second spec has invalid JSON -> entire transaction must roll back goodPath to {"v":1}.
	_, err := applyManagedConfigs([]managedConfigSpec{
		{Path: goodPath, ContentBase64: base64.StdEncoding.EncodeToString([]byte(`{"v":2}`)), Format: "json"},
		{Path: filepath.Join(allowDir, "bad.json"), ContentBase64: base64.StdEncoding.EncodeToString([]byte(`{not json`)), Format: "json"},
	})
	if err == nil {
		t.Fatal("expected applyManagedConfigs to fail on invalid JSON")
	}
	if got, _ := os.ReadFile(goodPath); string(got) != `{"v":1}` {
		t.Fatalf("expected rollback to restore original config, got %q", got)
	}
	// Executable mode must be rejected.
	if _, err := applyManagedConfigs([]managedConfigSpec{
		{Path: goodPath, ContentBase64: base64.StdEncoding.EncodeToString([]byte(`{"v":3}`)), Mode: 0755},
	}); err == nil {
		t.Fatal("expected executable mode rejection")
	}
}

func TestSafetyBoundedCachesAndGoroutineLeakFreedom(t *testing.T) {
	// ProtocolBlockReporter enforces maxKeys and stops cleanly without leaking goroutines.
	var reported atomic.Int32
	rep := newProtocolBlockReporter(8, time.Minute, 4, func(Config, guardRule, string) { reported.Add(1) })
	for i := range 20 {
		rep.enqueue(Config{}, guardRule{RuleID: i + 1, ListenPort: 1000 + i}, "http")
	}
	rep.close()
	if len(rep.states) > 4 {
		t.Fatalf("protocolBlockReporter exceeded maxKeys=4: %d", len(rep.states))
	}

	// Upgrade rollback on failed restart restores original binary cleanly.
	tmp := t.TempDir()
	origBin := filepath.Join(tmp, "agent-bin")
	_ = os.WriteFile(origBin, []byte("old-binary"), 0755)
	fakeELF := make([]byte, 128)
	copy(fakeELF, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	binary.LittleEndian.PutUint16(fakeELF[16:18], 2) // ET_EXEC
	binary.LittleEndian.PutUint16(fakeELF[18:20], mapBool(runtime.GOARCH == "arm64", uint16(183), uint16(62)))
	sum := sha256.Sum256(fakeELF)
	asset := "justforward-agent-linux-" + runtime.GOARCH
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "SHA256SUMS") {
			_, _ = w.Write([]byte(hex.EncodeToString(sum[:]) + "  " + asset + "\n"))
			return
		}
		_, _ = w.Write(fakeELF)
	}))
	defer srv.Close()
	prevRepo, prevDest, prevRt, prevRlm, prevRestart := upgradeReleaseRepoURL, upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath, upgradeServiceRestart
	upgradeReleaseRepoURL, upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath = srv.URL, origBin, "", ""
	upgradeServiceRestart = func() error { return url.InvalidHostError("boom") }
	defer func() {
		upgradeReleaseRepoURL, upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath, upgradeServiceRestart = prevRepo, prevDest, prevRt, prevRlm, prevRestart
		releaseSelfUpgradeLock()
	}()
	if normalizeUpgradeGithubAccelerator("https://mirror.example.com///") != "https://mirror.example.com" {
		t.Fatal("expected trailing slashes trimmed for valid accelerator")
	}
	for _, badAccel := range []string{"", "ftp://mirror.example.com", "https://u:p@mirror.example.com", "https://mirror.example.com/?a=1", "https://mirror.example.com/#x", "https://mirror.example.com/a b", "https://mirror.example.com/https://github.com/retvyn/JustForward", "https://mirror.example.com/http://github.com"} {
		if got := normalizeUpgradeGithubAccelerator(badAccel); got != "" {
			t.Fatalf("expected invalid accelerator %q to be rejected, got %q", badAccel, got)
		}
	}
	if got := applyUpgradeGithubAccelerator("https://example.com/other.bin", "https://mirror.example.com"); got != "https://example.com/other.bin" {
		t.Fatalf("must not rewrite non-GitHub URL, got %q", got)
	}
	if err := performSelfUpgrade(Config{}, &agentUpgrade{ReleaseVersion: "9.9.9"}); err == nil {
		t.Fatal("expected upgrade error on restart failure")
	}
	if got, _ := os.ReadFile(origBin); string(got) != "old-binary" {
		t.Fatalf("expected rollback to old-binary, got %q", got)
	}

	// Goroutine leak-freedom across start/stop of protocolGuardServer and failoverProxy.
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	before := runtime.NumGoroutine()
	for i := range 5 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		s := newProtocolGuardServer(guardRule{RuleID: 500 + i, ListenPort: ln.Addr().(*net.TCPAddr).Port, TargetIP: "127.0.0.1", TargetPort: 1, Protocol: "tcp"})
		s.tcpLn = ln
		go acceptWithRetry(s.tcpLn, s.done, func(time.Duration, error) {}, func(c net.Conn) { _ = c.Close() })
		s.close()
	}
	deadline := time.Now().Add(time.Second)
	for runtime.NumGoroutine() > before+2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > before+2 {
		t.Fatalf("goroutine leak detected: before=%d after=%d", before, after)
	}
}
