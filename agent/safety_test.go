package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"go/ast"
	"go/parser"
	"go/token"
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

func tMust(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func tAssert(t testing.TB, cond bool, format string, args ...any) {
	t.Helper()
	if !cond {
		t.Fatalf(format, args...)
	}
}

func resetEncryptedPanelStateForTest() {
	encryptedResponseReplayMu.Lock()
	clear(encryptedResponseReplay)
	encryptedResponseReplayMu.Unlock()
	encryptedResponseClockMu.Lock()
	clear(encryptedResponseClock)
	clear(encryptedResponseHighTS)
	encryptedResponseClockMu.Unlock()
	encryptedResponseWallNow, encryptedResponseMonotonicNow = time.Now, time.Now
	encryptedResponseMonotonicSpan = func(anchor, now time.Time) time.Duration { return now.Sub(anchor) }
}

func TestSafetyAuthProofAndEncryptedReplayClock(t *testing.T) {
	resetEncryptedPanelStateForTest()
	defer resetEncryptedPanelStateForTest()

	token, panelURL, body, ts := "safety-secret-token-0123456789", "https://panel.example.test", []byte(`{"ok":true}`), int64(1_730_000_000_000)
	v1 := signAgentAuthProof(token, "post", "/api/sync", body, ts, "n1")
	tAssert(t, v1 == signAgentAuthProof(token, "POST", "/api/sync", body, ts, "n1"), "v1 method case")
	tAssert(t, v1 != signAgentAuthProof(token, "POST", "/api/sync", []byte(`{"ok":false}`), ts, "n1"), "v1 body tamper")
	v2 := signAgentChallengeAuthProof(token, "POST", "/api/sync", body, "chal-1", "n1")
	tAssert(t, v2 != v1 && v2 != signAgentChallengeAuthProof(token, "POST", "/api/sync", body, "chal-2", "n1"), "v2 challenge bind")

	baseWall, baseMono := time.UnixMilli(ts), time.Unix(1000, 0)
	curWall, curMono := baseWall, baseMono
	encryptedResponseWallNow, encryptedResponseMonotonicNow = func() time.Time { return curWall }, func() time.Time { return curMono }

	env, err := encryptAt(map[string]any{"hello": "world"}, token, ts)
	tMust(t, err)
	for _, fn := range []func(*envelope){
		func(e *envelope) { e.IV = "deadbeef" },
		func(e *envelope) { e.MAC = strings.Repeat("0", 64) },
		func(e *envelope) { e.CT = "ff" + e.CT[2:] },
		func(e *envelope) { e.TS += 1000 },
	} {
		bad := env
		fn(&bad)
		_, err := decryptForPanel(bad, token, panelURL, strconv.FormatInt(ts, 10))
		tAssert(t, err != nil, "expected tampered envelope failure")
	}

	plain, err := decryptForPanel(env, token, panelURL, strconv.FormatInt(ts, 10))
	tAssert(t, err == nil && strings.Contains(string(plain), "world"), "valid decrypt: %v %s", err, plain)
	_, err = decryptForPanel(env, token, panelURL, strconv.FormatInt(ts, 10))
	tAssert(t, err != nil, "expected immediate replay rejection")
	curMono = baseMono.Add(encryptedResponseReplayWindow)
	_, err = decryptForPanel(env, token, panelURL, strconv.FormatInt(ts, 10))
	tAssert(t, err != nil, "expected boundary-tick replay rejection")

	curWall, curMono = baseWall.Add(2*time.Hour), baseMono.Add(10*time.Second)
	env2, _ := encryptAt(map[string]any{"n": 2}, token, baseWall.Add(10*time.Second).UnixMilli())
	_, err = decryptForPanel(env2, token, panelURL, "")
	tMust(t, err)
	staleEnv, _ := encryptAt(map[string]any{"n": 3}, token, baseWall.Add(-10*time.Minute).UnixMilli())
	_, err = decryptForPanel(staleEnv, token, panelURL, "")
	tAssert(t, err != nil, "expected stale timestamp rejection")
}

func TestSafetyPanelURLAntiDriftRollback(t *testing.T) {
	resetEncryptedPanelStateForTest()
	defer resetEncryptedPanelStateForTest()

	tmp, oldURL, token := t.TempDir(), "http://127.0.0.1:1", "panel-url-safety-token-12345"
	cfgPath := filepath.Join(tmp, "config.json")
	tMust(t, os.WriteFile(cfgPath, []byte(`{"panelUrl":"`+oldURL+`","token":"`+token+`","interval":30}`), 0600))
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

	for _, bad := range []string{"", "ftp://evil.test", "https://a.test/?q=1", "https://user:pass@a.test", "https://a.test/#frag"} {
		_, err := validateTargetPanelURL(bad)
		tAssert(t, err != nil, "validateTargetPanelURL(%q) should fail", bad)
	}

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }))
	defer failSrv.Close()
	cfg := Config{PanelURL: oldURL, Token: token, Interval: 30}
	tAssert(t, applyPanelURLUpdate(cfg, agentPanelURLUpdate{TargetPanelURL: failSrv.URL, RolloutID: "r-fail"}) != nil, "expected probe failure")
	tAssert(t, currentPanelURL(cfg) == oldURL, "runtime URL drifted")
	disk, _ := os.ReadFile(cfgPath)
	tAssert(t, strings.Contains(string(disk), oldURL), "config file drifted")

	var statusReported atomic.Bool
	okSrv, _ := newEncryptedMockPanel(t, token, false, func(path string, _ map[string]any) any {
		if path == "/api/agent/panel-url-status" {
			statusReported.Store(true)
		}
		return map[string]any{"success": true, "hostId": 42}
	})
	tMust(t, applyPanelURLUpdate(cfg, agentPanelURLUpdate{TargetPanelURL: okSrv.URL, RolloutID: "r-ok"}))
	tAssert(t, currentPanelURL(cfg) == canonicalPanelURL(okSrv.URL) && statusReported.Load(), "panel URL switch or status report failed")
}

func TestSafetyProtocolGuardBlockingAndRateLimitConcurrency(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	tMust(t, err)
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
				if n, err := conn.Read(buf); err == nil && n > 0 {
					if buf[0] == 0x05 {
						_, _ = conn.Write([]byte{0x05, 0x00})
						_, _ = io.Copy(conn, conn)
						return
					}
					_, _ = conn.Write(buf[:n])
				}
			}(c)
		}
	}()

	guardLn, err := net.Listen("tcp", "127.0.0.1:0")
	tMust(t, err)
	srv := newProtocolGuardServer(guardRule{
		RuleID: 77, ListenPort: guardLn.Addr().(*net.TCPAddr).Port, TargetIP: "127.0.0.1",
		TargetPort: backendLn.Addr().(*net.TCPAddr).Port, Protocol: "tcp",
		Policy: protocolPolicy{BlockHTTP: true, BlockTLS: true, BlockSocks: true},
	})
	srv.tcpLn = guardLn
	go acceptWithRetry(srv.tcpLn, srv.done, func(time.Duration, error) {}, func(c net.Conn) { srv.handleConn(Config{}, c) })
	defer srv.close()

	tlsHello := make([]byte, 80)
	tlsHello[0], tlsHello[1], tlsHello[2], tlsHello[5], tlsHello[8] = 0x16, 0x03, 0x03, 0x01, 70
	binary.BigEndian.PutUint16(tlsHello[3:5], 75)
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"http1", []byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n")},
		{"http2", []byte(http2Preface)},
		{"tls", tlsHello},
		{"socks5", []byte{0x05, 0x01, 0x00}},
	} {
		c, err := net.DialTimeout("tcp", guardLn.Addr().String(), 2*time.Second)
		tMust(t, err)
		_, _ = c.Write(tc.data)
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 64)
		n, rerr := c.Read(buf)
		_ = c.Close()
		tAssert(t, !(tc.name != "socks5" && n > 0) && !(tc.name == "socks5" && rerr == nil && n > 0), "%s should be blocked, got %x", tc.name, buf[:n])
	}

	c, err := net.DialTimeout("tcp", guardLn.Addr().String(), 2*time.Second)
	tMust(t, err)
	defer c.Close()
	payload := []byte("CUSTOM-PROTO-HELLO-123456")
	_, _ = c.Write(payload)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, len(payload))
	_, err = io.ReadFull(c, got)
	tAssert(t, err == nil && bytes.Equal(got, payload), "benign payload failed: %v %q", err, got)

	tb := newSingleTokenBucket(1000, 100)
	var admitted atomic.Int64
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				if tb.AllowAt(netip.MustParseAddr("1.2.3.4"), 1_000_000_000_000, 10) {
					admitted.Add(10)
				}
			}
		}()
	}
	wg.Wait()
	tAssert(t, admitted.Load() == 100, "burst admission=%d want 100", admitted.Load())
}

func TestSafetyAccessLimitsAndMockFirewall(t *testing.T) {
	_, e1 := normalizeIPAccessLimits([]ipAccessLimitSpec{{UserID: 1, MaxIPs: 2, TCPPorts: []int{80}}, {UserID: 2, MaxIPs: 2, TCPPorts: []int{80}}})
	_, e2 := normalizedConnectionLimits([]connectionLimitSpec{{UserID: 1, MaxConnections: -1, TCPPorts: []int{80}}})
	_, e3 := normalizedPortLimits([]portAccessLimitSpec{{UserID: 1, MaxIPs: 2, Ports: []int{70000}}})
	tAssert(t, e1 != nil && e2 != nil && e3 != nil, "expected validation errors: %v %v %v", e1, e2, e3)

	m := newIPAccessMatcher([]string{"10.0.0.0/8", "192.168.1.5", "2001:db8::/32", "128.0.0.0/1"})
	for _, hit := range []string{"10.2.3.4", "::ffff:192.168.1.5", "2001:db8::abcd", "200.1.2.3"} {
		tAssert(t, m.MatchAddr(netip.MustParseAddr(hit)), "expected hit %s", hit)
	}
	for _, miss := range []string{"11.1.2.3", "2001:db9::1"} {
		tAssert(t, !m.MatchAddr(netip.MustParseAddr(miss)), "unexpected hit %s", miss)
	}

	var st ipLimitState
	st.configure([]ipAccessLimitSpec{{UserID: 7, MaxIPs: 1, TCPPorts: []int{9000}}})
	t0, ip1, ip2, dst := time.Unix(1000, 0), netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("203.0.113.2"), netip.MustParseAddr("198.51.100.1")
	f1 := ipLimitFlow{ipLimitFlowKey{7, 6, ip1, dst, 40000, 9000}, ip1, 6, 7, 1024, 1024, true}
	f2 := ipLimitFlow{ipLimitFlowKey{7, 6, ip2, dst, 40001, 9000}, ip2, 6, 7, 1024, 1024, true}
	st.observe([]ipLimitFlow{f1}, t0)
	pols := st.observe([]ipLimitFlow{f1, f2}, t0.Add(ipLimitProbation))
	tAssert(t, len(pols) == 1 && pols[0].Full && st.isAdmitted(7, ip1) && !st.isAdmitted(7, ip2), "admission: %+v", pols)
	pols = st.observe(nil, t0.Add(ipLimitProbation+ipLimitReleaseGrace))
	tAssert(t, !pols[0].Full && st.isAdmitted(7, ip2), "release after grace: %+v", pols)

	plan := connectionLimitPlan([]connectionLimitSpec{{UserID: 3, MaxConnections: 50, TCPPorts: []int{8080}}}, connectionLimitSnapshot{})
	tAssert(t, strings.Contains(plan, "ct count over 50") && strings.Contains(plan, "tcp dport { 8080 }"), "plan: %s", plan)
	tAssert(t, strings.Contains(connectionLimitPlan(nil, connectionLimitSnapshot{exists: true}), "delete table"), "expected delete table")
}

func TestSafetyUpgradeAndManagedConfigJail(t *testing.T) {
	for _, bad := range []string{"", "../1.0", "1.0;rm -rf /", strings.Repeat("a", 65)} {
		_, err := resolveUpgradeAssetVersion(&agentUpgrade{TargetVersion: bad})
		tAssert(t, err != nil, "unsafe version %q should fail", bad)
	}
	httpsReq, _ := http.NewRequest("GET", "https://github.com/a", nil)
	httpReq, _ := http.NewRequest("GET", "http://evil.test/a", nil)
	httpReq.Header.Set("Authorization", "Bearer secret")
	tAssert(t, checkReleaseUpgradeRedirect(httpReq, []*http.Request{httpsReq}) != nil, "expected HTTPS->HTTP rejection")
	https2, _ := http.NewRequest("GET", "https://cdn.example/a", nil)
	https2.Header.Set("Authorization", "Bearer secret")
	tAssert(t, checkReleaseUpgradeRedirect(https2, []*http.Request{httpsReq}) == nil && https2.Header.Get("Authorization") == "", "HTTPS redirect auth strip")
	_, err := parseSHA256SumsEntry([]byte(strings.Repeat("a", 64)+"  asset\n"+strings.Repeat("b", 64)+"  asset\n"), "asset")
	tAssert(t, err != nil && verifyLinuxELFBinary([]byte("not-an-elf-binary"), "amd64") != nil, "checksum/ELF rejection")

	tmp := t.TempDir()
	allowDir, outsideDir := filepath.Join(tmp, "runtime"), filepath.Join(tmp, "outside")
	_, _ = os.MkdirAll(allowDir, 0700), os.MkdirAll(outsideDir, 0700)
	prevRoots, prevRt, prevRlm := managedConfigAllowedRoots, managedRuntimeConfigDir, managedRealmConfigDir
	managedRuntimeConfigDir, managedRealmConfigDir = allowDir, filepath.Join(tmp, "realm")
	managedConfigAllowedRoots = []string{managedRuntimeConfigDir, managedRealmConfigDir}
	defer func() {
		managedConfigAllowedRoots, managedRuntimeConfigDir, managedRealmConfigDir = prevRoots, prevRt, prevRlm
	}()

	symTarget := filepath.Join(allowDir, "evil.json")
	_ = os.Symlink(filepath.Join(outsideDir, "secret"), symTarget)
	for _, badPath := range []string{"relative.json", filepath.Join(allowDir, "..", "outside", "x.json"), filepath.Join(allowDir, "sub", "x.json"), filepath.Join(outsideDir, "x.json"), allowDir + "/a\x00b.json", symTarget} {
		_, err := validateManagedConfigPath(badPath)
		tAssert(t, err != nil, "validateManagedConfigPath(%q) should fail", badPath)
	}

	goodPath := filepath.Join(allowDir, "gost.json")
	_ = os.WriteFile(goodPath, []byte(`{"v":1}`), 0600)
	_, err = applyManagedConfigs([]managedConfigSpec{
		{Path: goodPath, ContentBase64: base64.StdEncoding.EncodeToString([]byte(`{"v":2}`)), Format: "json"},
		{Path: filepath.Join(allowDir, "bad.json"), ContentBase64: base64.StdEncoding.EncodeToString([]byte(`{not json`)), Format: "json"},
	})
	tAssert(t, err != nil, "expected invalid JSON failure")
	got, _ := os.ReadFile(goodPath)
	tAssert(t, string(got) == `{"v":1}`, "rollback got %q", got)
	_, err = applyManagedConfigs([]managedConfigSpec{{Path: goodPath, ContentBase64: base64.StdEncoding.EncodeToString([]byte(`{"v":3}`)), Mode: 0755}})
	tAssert(t, err != nil, "expected executable mode rejection")
}

func TestSafetyBoundedCachesAndGoroutineLeakFreedom(t *testing.T) {
	var reported atomic.Int32
	rep := newProtocolBlockReporter(8, time.Minute, 4, func(Config, guardRule, string) { reported.Add(1) })
	for i := range 20 {
		rep.enqueue(Config{}, guardRule{RuleID: i + 1, ListenPort: 1000 + i}, "http")
	}
	rep.close()
	tAssert(t, len(rep.states) <= 4, "protocolBlockReporter exceeded maxKeys=4: %d", len(rep.states))

	tmp := t.TempDir()
	origBin := filepath.Join(tmp, "agent-bin")
	_ = os.WriteFile(origBin, []byte("old-binary"), 0755)
	fakeELF := makeTestLinuxELF(runtime.GOARCH, 0x42)
	sum, asset := sha256.Sum256(fakeELF), "justforward-agent-linux-"+runtime.GOARCH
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
	tAssert(t, normalizeUpgradeGithubAccelerator("https://mirror.example.com///") == "https://mirror.example.com", "trim trailing slashes")
	for _, bad := range []string{"", "ftp://mirror.example.com", "https://u:p@mirror.example.com", "https://mirror.example.com/?a=1", "https://mirror.example.com/#x", "https://mirror.example.com/a b", "https://mirror.example.com/https://github.com/retvyn/JustForward", "https://mirror.example.com/http://github.com"} {
		tAssert(t, normalizeUpgradeGithubAccelerator(bad) == "", "invalid accelerator %q accepted", bad)
	}
	tAssert(t, applyUpgradeGithubAccelerator("https://example.com/other.bin", "https://mirror.example.com") == "https://example.com/other.bin", "non-GitHub URL rewritten")
	tAssert(t, performSelfUpgrade(Config{}, &agentUpgrade{ReleaseVersion: "9.9.9"}) != nil, "expected restart error")
	got, _ := os.ReadFile(origBin)
	tAssert(t, string(got) == "old-binary", "rollback got %q", got)

	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	before := runtime.NumGoroutine()
	for i := range 5 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		tMust(t, err)
		s := newProtocolGuardServer(guardRule{RuleID: 500 + i, ListenPort: ln.Addr().(*net.TCPAddr).Port, TargetIP: "127.0.0.1", TargetPort: 1, Protocol: "tcp"})
		s.tcpLn = ln
		go acceptWithRetry(s.tcpLn, s.done, func(time.Duration, error) {}, func(c net.Conn) { _ = c.Close() })
		s.close()
	}
	for dl := time.Now().Add(time.Second); runtime.NumGoroutine() > before+2 && time.Now().Before(dl); {
		time.Sleep(10 * time.Millisecond)
	}
	tAssert(t, runtime.NumGoroutine() <= before+2, "goroutine leak: before=%d after=%d", before, runtime.NumGoroutine())
}

func isImmutablePkgVarInit(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && ((pkg.Name == "regexp" && sel.Sel.Name == "MustCompile") || (pkg.Name == "errors" && sel.Sel.Name == "New"))
}

func hasGoEmbedDirective(groups ...*ast.CommentGroup) bool {
	for _, cg := range groups {
		if cg != nil {
			for _, c := range cg.List {
				if strings.HasPrefix(c.Text, "//go:embed ") {
					return true
				}
			}
		}
	}
	return false
}

func isTrivialMicroClosureDecl(fn *ast.FuncDecl) bool {
	if fn.Recv != nil || fn.Body == nil || fn.Type.Params == nil {
		return false
	}
	fnParams := map[string]bool{}
	for _, p := range fn.Type.Params.List {
		if _, ok := p.Type.(*ast.FuncType); ok {
			for _, id := range p.Names {
				fnParams[id.Name] = true
			}
		}
	}
	if len(fnParams) == 0 {
		return false
	}
	stmts := fn.Body.List
	if len(stmts) == 1 {
		if ifS, ok := stmts[0].(*ast.IfStmt); ok && ifS.Init == nil && ifS.Else == nil && len(ifS.Body.List) == 1 {
			if es, ok := ifS.Body.List[0].(*ast.ExprStmt); ok {
				if call, ok := es.X.(*ast.CallExpr); ok {
					if id, ok := call.Fun.(*ast.Ident); ok && fnParams[id.Name] {
						return true
					}
				}
			}
		}
	}
	if len(stmts) == 3 {
		if es, ok := stmts[0].(*ast.ExprStmt); ok {
			if call, ok := es.X.(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Lock" {
					if def, ok := stmts[1].(*ast.DeferStmt); ok {
						if dsel, ok := def.Call.Fun.(*ast.SelectorExpr); ok && dsel.Sel.Name == "Unlock" {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

// TestAgentASTHygiene enforces AGENTS.md Go style invariants via go/parser + go/ast.
func TestAgentASTHygiene(t *testing.T) {
	const maxMutablePkgVars = 181
	forbiddenNames := map[string]bool{
		"doIf": true, "when": true, "withLock": true, "withMu": true, "each": true, "eachMap": true,
		"runErr": true, "errIf": true, "pick": true, "mapBool": true, "appendIf": true, "anyLine": true,
		"mapHas": true, "noopTrue": true, "readInstanceCtx": true,
	}
	entries, err := os.ReadDir(".")
	tMust(t, err)
	fset, mutableVars := token.NewFileSet(), 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.ParseComments)
		tMust(t, err)
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				if d.Tok != token.VAR {
					continue
				}
				for _, spec := range d.Specs {
					vs := spec.(*ast.ValueSpec)
					if hasGoEmbedDirective(d.Doc, vs.Doc) {
						continue
					}
					for i, id := range vs.Names {
						if id.Name != "Version" && id.Name != "_" && !(i < len(vs.Values) && isImmutablePkgVarInit(vs.Values[i])) {
							mutableVars++
						}
					}
				}
			case *ast.FuncDecl:
				if d.Recv == nil && forbiddenNames[d.Name.Name] {
					t.Errorf("%s: forbidden micro-closure helper %q", name, d.Name.Name)
				}
				if isTrivialMicroClosureDecl(d) {
					t.Errorf("%s: trivial micro-closure wrapper func %q", name, d.Name.Name)
				}
				if d.Recv != nil && d.Name.Name == "handleConn" && len(d.Recv.List) == 1 {
					if star, ok := d.Recv.List[0].Type.(*ast.StarExpr); ok {
						if id, ok := star.X.(*ast.Ident); ok && id.Name == "failoverProxy" && len(d.Recv.List[0].Names) == 1 {
							recv := d.Recv.List[0].Names[0].Name
							var walkBlock func([]ast.Stmt, int) int
							walkBlock = func(stmts []ast.Stmt, lockDepth int) int {
								for _, st := range stmts {
									if es, ok := st.(*ast.ExprStmt); ok {
										if call, ok := es.X.(*ast.CallExpr); ok {
											if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
												if muSel, ok := sel.X.(*ast.SelectorExpr); ok && muSel.Sel.Name == "mu" {
													if rid, ok := muSel.X.(*ast.Ident); ok && rid.Name == recv {
														if sel.Sel.Name == "Lock" || sel.Sel.Name == "RLock" {
															lockDepth++
															continue
														}
														if sel.Sel.Name == "Unlock" || sel.Sel.Name == "RUnlock" {
															lockDepth--
															continue
														}
													}
												}
											}
										}
									}
									if forS, ok := st.(*ast.ForStmt); ok && forS.Body != nil {
										walkBlock(forS.Body.List, lockDepth)
										continue
									}
									if ifS, ok := st.(*ast.IfStmt); ok {
										if ifS.Body != nil {
											walkBlock(ifS.Body.List, lockDepth)
										}
										if blk, ok := ifS.Else.(*ast.BlockStmt); ok {
											walkBlock(blk.List, lockDepth)
										}
										continue
									}
									if lockDepth <= 0 {
										ast.Inspect(st, func(n ast.Node) bool {
											if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "spec" {
												if rid, ok := sel.X.(*ast.Ident); ok && rid.Name == recv {
													t.Errorf("%s:%d: (*failoverProxy).handleConn accesses %s.spec without holding %s.mu lock", name, fset.Position(sel.Pos()).Line, recv, recv)
												}
											}
											return true
										})
									}
								}
								return lockDepth
							}
							walkBlock(d.Body.List, 0)
						}
					}
				}
			}
		}
	}
	t.Logf("mutableVars=%d (ratchet<=%d)", mutableVars, maxMutablePkgVars)
	tAssert(t, mutableVars <= maxMutablePkgVars, "mutable package-level var count %d > ratchet max %d", mutableVars, maxMutablePkgVars)
}

func TestCPUSpinGuards(t *testing.T) {
	// 1. scheduleTCPingCollection MUST NOT launch while actionPendingCount > 0 even with empty probe slices
	//    (prevents infinite back-to-back TCPing loop discarding results and re-waking metrics scheduler).
	prevPending := atomic.SwapInt64(&actionPendingCount, 1)
	prevRunning := atomic.SwapInt32(&metricsRuntime.tcpingCollectRunning, 0)
	defer func() {
		atomic.StoreInt64(&actionPendingCount, prevPending)
		atomic.StoreInt32(&metricsRuntime.tcpingCollectRunning, prevRunning)
	}()
	tAssert(t, !scheduleTCPingCollection(Config{}, nil, nil, nil, true), "scheduleTCPingCollection must skip while actionPendingCount > 0")

	// 2. syncDesiredState MUST throttle repeated consistency-repair re-enqueues on an unready guard action
	//    instead of creating a zero-delay wakeHeartbeat -> syncDesiredState -> re-enqueue 100% CPU storm.
	tmpDir := t.TempDir()
	origStateDir, origRecPath := agentStateDir, desiredStateRecordPath
	agentStateDir = tmpDir
	desiredStateRecordPath = filepath.Join(tmpDir, "desired_records.json")
	defer func() {
		agentStateDir, desiredStateRecordPath = origStateDir, origRecPath
	}()

	act := action{
		Op: "apply", StatusType: "rule", RuleID: 99101, SourcePort: 39101,
		TargetIP: "127.0.0.1", TargetPort: 39102, ForwardType: "guard", Protocol: "tcp",
		IssuedAt: time.Now().Unix(), ConfigRevision: 1,
	}
	key, sig := desiredActionKey(act), desiredActionSignature(act)
	actionRt.recordMu.Lock()
	origRecs, origLoaded, origRep := actionRt.records, actionRt.recordsLoaded, actionRt.repairAttempt
	actionRt.records = map[string]desiredActionRecord{
		key: {Signature: sig, Success: true, UpdatedAt: time.Now().Unix(), ApplySchema: currentDesiredActionApplySchema},
	}
	actionRt.repairAttempt = map[string]desiredActionRepairAttempt{}
	actionRt.recordsLoaded = true
	actionRt.recordMu.Unlock()
	desiredRevisionMu.Lock()
	origRecvRev := desiredLastReceivedRevision
	desiredLastReceivedRevision = 0
	desiredRevisionMu.Unlock()
	defer func() {
		actionRt.recordMu.Lock()
		actionRt.records, actionRt.recordsLoaded, actionRt.repairAttempt = origRecs, origLoaded, origRep
		actionRt.recordMu.Unlock()
		desiredRevisionMu.Lock()
		desiredLastReceivedRevision = origRecvRev
		desiredRevisionMu.Unlock()
	}()

	// First pass with unready guard triggers at most 1 repair attempt and records repairAttempt[key].
	st := &desiredState{ConfigRevision: 1, ConfigHash: "h-guard-spin", IssuedAt: act.IssuedAt, Actions: []action{act}}
	done1 := syncDesiredState(Config{}, st)
	tAssert(t, len(done1) == 1, "first unready guard pass should enqueue 1 repair job, got %d", len(done1))
	if job, ok := actionRt.ingress.pop(); ok {
		job.resultReady, job.resultOK = true, true
		finishActionJobOutcome(job, true)
	}
	select {
	case <-done1[0]:
	case <-time.After(3 * time.Second):
		t.Fatal("repair job did not complete within 3s")
	}
	// Restore Success=true (simulating guard/sockmap immediate ok while listener stays unready).
	actionRt.recordMu.Lock()
	actionRt.records[key] = desiredActionRecord{Signature: sig, Success: true, UpdatedAt: time.Now().Unix(), ApplySchema: currentDesiredActionApplySchema}
	actionRt.recordMu.Unlock()
	done2 := syncDesiredState(Config{}, st)
	tAssert(t, len(done2) == 0, "immediate second unready pass must be throttled by repair cooldown, got %d jobs", len(done2))

	// 3. Cached service-active and OS-process lookups respect invalidation cleanly.
	cacheManagedServiceActive("justforward-test-cache-svc", true)
	readinessCacheRt.svcMu.Lock()
	_, hitBefore := readinessCacheRt.svcActive["justforward-test-cache-svc"]
	readinessCacheRt.svcMu.Unlock()
	tAssert(t, hitBefore, "expected managed service active cache hit after store")
	invalidateManagedServiceActiveCache("justforward-test-cache-svc")
	readinessCacheRt.svcMu.Lock()
	_, hitAfter := readinessCacheRt.svcActive["justforward-test-cache-svc"]
	readinessCacheRt.svcMu.Unlock()
	tAssert(t, !hitAfter, "expected managed service active cache cleared after invalidation")
}
