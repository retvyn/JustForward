package main

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type wireContractVector struct {
	Token, Fingerprint, Method, Path, Body, Nonce, Challenge, V1Sig, V2Sig, V1Header, V2Header string
	TS                                                                                         int64
	Envelope                                                                                   envelope
	GuardRuleSample, JustForwardSpecSample                                                     map[string]any
}

func TestCrossLanguageWireContractTSGo(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "shared", "testdata", "agent_wire_contract.json"))
	tMust(t, err)
	var v wireContractVector
	tMust(t, json.Unmarshal(raw, &v))

	tAssert(t, agentTokenFingerprint(v.Token) == v.Fingerprint, "fingerprint mismatch")
	tAssert(t, signAgentAuthProof(v.Token, v.Method, v.Path, []byte(v.Body), v.TS, v.Nonce) == v.V1Sig, "v1 sig mismatch")
	tAssert(t, signAgentChallengeAuthProof(v.Token, v.Method, v.Path, []byte(v.Body), v.Challenge, v.Nonce) == v.V2Sig, "v2 sig mismatch")

	resetEncryptedPanelStateForTest()
	defer resetEncryptedPanelStateForTest()
	encryptedResponseWallNow = func() time.Time { return time.UnixMilli(v.TS) }
	plain, err := decryptForPanel(v.Envelope, v.Token, "", "")
	tAssert(t, err == nil && string(plain) == v.Body, "decryptForPanel: err=%v body=%q", err, plain)

	grBytes, err := json.Marshal(v.GuardRuleSample)
	tMust(t, err)
	var gr guardRule
	tMust(t, json.Unmarshal(grBytes, &gr))
	tAssert(t, gr.RuleID == 42 && gr.ListenPort == 18443 && gr.ProxyProtocolVersion == 1 && gr.Policy.BlockHTTP && len(gr.BackupTargets) == 1 && gr.BackupTargets[0].TargetPort == 28444, "guardRule parse: %+v", gr)

	jfBytes, err := json.Marshal(v.JustForwardSpecSample)
	tMust(t, err)
	var jfSpec PortForwardSpec
	tMust(t, json.Unmarshal(jfBytes, &jfSpec))
	res, ok, err := resolvePortForwardSpec(action{ForwardType: "justforward", PortForward: &jfSpec}, true)
	tAssert(t, err == nil && ok && res.Tool == "justforward" && res.JustForwardTCPMode == "tc_l4" && res.InterfaceName == "eth1" && res.RateLimitMbps == 100, "resolved jf spec: %+v ok=%v err=%v", res, ok, err)
}

func TestGoldenKernelAndRealmConfigSnapshots(t *testing.T) {
	plan := connectionLimitPlan([]connectionLimitSpec{{UserID: 7, MaxConnections: 64, TCPPorts: []int{8443}}}, connectionLimitSnapshot{})
	tAssert(t, strings.Contains(plan, "ct state new ct count over 64"), "nftables golden mismatch:\n%s", plan)
	tAssert(t, normalizeProxyProtocolVersion(0) == 1, "default proxyProtocolVersion must be 1")
}

func TestRealGoToRustDataplaneContractAndLoopbackE2E(t *testing.T) {
	binPath := ""
	for _, c := range []string{strings.TrimSpace(os.Getenv("JUSTFORWARD_TEST_DATAPLANE_BIN")), filepath.Join("..", "dataplane", "target", "release", "justforward-dataplane"), filepath.Join("..", "dataplane", "target", "debug", "justforward-dataplane")} {
		if info, err := os.Stat(c); c != "" && err == nil && !info.IsDir() {
			binPath = c
			break
		}
	}
	if binPath == "" {
		t.Skip("compiled justforward-dataplane binary not present; build with `pnpm build:dataplane`")
	}
	_, backendPort, _ := startEchoTCPServer(t, "")
	listenPort := pickFreePort(t, "tcp")

	dp := &rustDataplaneClient{binaryPath: binPath, pending: map[uint64]chan rustDataplaneMessage{}, activeRules: map[string]guardRule{}}
	dp.enabled.Store(true)
	defer dp.stop()

	pingResp, _, err := dp.call("ping", nil, true)
	tAssert(t, err == nil && pingResp.OK && pingResp.Type == "ack", "ping: %+v err=%v", pingResp, err)

	rule := guardRule{RuleID: 901, ListenPort: listenPort, BindAddress: "127.0.0.1", TargetIP: "127.0.0.1", TargetPort: backendPort, Protocol: "tcp", Policy: protocolPolicy{BlockHTTP: true}}
	applyResp, _, err := dp.call("apply", []guardRule{rule}, true)
	tAssert(t, err == nil && applyResp.OK && len(applyResp.ActiveGuards) == 1 && applyResp.ActiveGuards[0] == "901:"+itoa(listenPort), "apply: %+v err=%v", applyResp, err)

	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(listenPort)), 3*time.Second)
	tMust(t, err)
	const wantPayload = "hello-go-to-rust-dataplane-halfclose"
	_, _ = conn.Write([]byte(wantPayload))
	_ = conn.(*net.TCPConn).CloseWrite()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	gotPayload, err := io.ReadAll(conn)
	_ = conn.Close()
	tAssert(t, err == nil && string(gotPayload) == wantPayload, "relay: got=%q err=%v", gotPayload, err)

	snapResp, _, err := dp.call("snapshot", nil, false)
	tAssert(t, err == nil && snapResp.Type == "stats" && len(snapResp.Guards) == 1, "snapshot: %+v err=%v", snapResp, err)
	g := snapResp.Guards[0]
	tAssert(t, g.RuleID == 901 && g.TCPReady && g.In >= uint64(len(wantPayload)) && g.Out >= uint64(len(wantPayload)) && g.Conns >= 1, "stat: %+v", g)

	httpConn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(listenPort)), 3*time.Second)
	tMust(t, err)
	_, _ = httpConn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	_ = httpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	blockedResp, _ := io.ReadAll(httpConn)
	_ = httpConn.Close()
	tAssert(t, len(blockedResp) == 0, "expected HTTP blocked, got %q", blockedResp)
}

func TestRecheckMidRunRustCrashFallbackAndUnsupportedBalanceReport(t *testing.T) {
	binPath := ""
	for _, c := range []string{strings.TrimSpace(os.Getenv("JUSTFORWARD_TEST_DATAPLANE_BIN")), filepath.Join("..", "dataplane", "target", "release", "justforward-dataplane"), filepath.Join("..", "dataplane", "target", "debug", "justforward-dataplane")} {
		if info, err := os.Stat(c); c != "" && err == nil && !info.IsDir() {
			binPath = c
			break
		}
	}
	if binPath == "" {
		t.Skip("compiled justforward-dataplane binary not present; build with `pnpm build:dataplane`")
	}

	_, backendPort, _ := startEchoTCPServer(t, "")
	listenPort := pickFreePort(t, "tcp")
	badPort := pickFreePort(t, "tcp")

	prevBin, prevEnabled := rustDataplane.binaryPath, rustDataplane.enabled.Load()
	rustDataplane.stop()
	rustDataplane.mu.Lock()
	rustDataplane.binaryPath = binPath
	rustDataplane.consecutiveStartFails = 0
	rustDataplane.nextStartAllowedAt = time.Time{}
	rustDataplane.mu.Unlock()
	rustDataplane.stopping.Store(false)
	rustDataplane.enabled.Store(true)
	t.Cleanup(func() {
		syncProtocolGuards(Config{}, nil)
		rustDataplane.stop()
		rustDataplane.mu.Lock()
		rustDataplane.binaryPath = prevBin
		rustDataplane.mu.Unlock()
		rustDataplane.stopping.Store(false)
		rustDataplane.enabled.Store(prevEnabled)
	})

	// 1. Unsupported balance strategy while Rust dataplane IS enabled must be rejected and reported as failure!
	rawGood := guardRule{
		RuleID: 9401, ListenPort: listenPort, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: backendPort,
		Protocol: "tcp", EngineMode: "justforward_sockmap",
	}
	rawBad := guardRule{
		RuleID: 9402, ListenPort: badPort, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: backendPort,
		Protocol: "tcp", Balance: "bogus_rust_strategy",
		BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: backendPort}},
	}
	badKey := "rule:9402:0:" + itoa(badPort)
	hbRt.statusMu.Lock()
	delete(hbRt.statusReports, badKey)
	delete(hbRt.statusLatest, badKey)
	hbRt.statusMu.Unlock()
	t.Cleanup(func() {
		hbRt.statusMu.Lock()
		delete(hbRt.statusReports, badKey)
		delete(hbRt.statusLatest, badKey)
		hbRt.statusMu.Unlock()
	})

	syncProtocolGuards(Config{PanelURL: "http://127.0.0.1:1"}, []guardRule{rawGood, rawBad})
	tAssert(t, len(rustDataplane.activeGuardRules()) == 1 && rustDataplane.activeGuardRules()[0].RuleID == 9401,
		"expected only valid guard 9401 active in Rust, got %+v", rustDataplane.activeGuardRules())
	hbRt.statusMu.Lock()
	badRep, okBadRep := hbRt.statusReports[badKey]
	hbRt.statusMu.Unlock()
	tAssert(t, okBadRep && !badRep.payload.IsRunning && strings.Contains(badRep.payload.Message, "bogus_rust_strategy"),
		"unsupported strategy with Rust enabled must report failure: ok=%v rep=%+v", okBadRep, badRep)

	// Verify live traffic flows through Rust dataplane first.
	echoCheck := func(payload string) {
		t.Helper()
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(listenPort)), 3*time.Second)
		tMust(t, err)
		_, _ = c.Write([]byte(payload))
		_ = c.(*net.TCPConn).CloseWrite()
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		got, err := io.ReadAll(c)
		_ = c.Close()
		tAssert(t, err == nil && string(got) == payload, "echo mismatch: got=%q err=%v", got, err)
	}
	echoCheck("before-rust-crash-payload")

	// 1b. Direct Rust IPC verification: compiled justforward-dataplane binary itself must reject
	// unsupported balance strategies AND accept "leastconn: 2, 1" without Go pre-filtering.
	directBadPort := pickFreePort(t, "tcp")
	directBad := guardRule{
		RuleID: 9403, ListenPort: directBadPort, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: backendPort, Protocol: "tcp",
		Balance:       "bogus_direct_rust_algo",
		BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: backendPort}},
	}
	directLCPort := pickFreePort(t, "tcp")
	directLC := guardRule{
		RuleID: 9404, ListenPort: directLCPort, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: backendPort, Protocol: "tcp",
		Balance:       "leastconn: 2, 1",
		BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: backendPort}},
	}
	directResp, _, directErr := rustDataplane.call("apply", []guardRule{enrichGuardRuleForJustForwardSockmap(rawGood), directBad, directLC}, true)
	tMust(t, directErr)
	tAssert(t, !strings.Contains(strings.Join(directResp.ActiveGuards, ","), guardID(directBad)) && strings.Contains(directResp.Error, "bogus_direct_rust_algo"),
		"compiled Rust dataplane binary itself must reject bogus_direct_rust_algo: resp=%+v", directResp)
	tAssert(t, strings.Contains(strings.Join(directResp.ActiveGuards, ","), guardID(directLC)),
		"compiled Rust dataplane binary must accept leastconn: 2, 1: resp=%+v", directResp)
	lcConn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(directLCPort)), 3*time.Second)
	tMust(t, err)
	_, _ = lcConn.Write([]byte("leastconn-rust-e2e"))
	_ = lcConn.(*net.TCPConn).CloseWrite()
	_ = lcConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	lcGot, err := io.ReadAll(lcConn)
	_ = lcConn.Close()
	tAssert(t, err == nil && string(lcGot) == "leastconn-rust-e2e", "leastconn Rust E2E echo mismatch: got=%q err=%v", lcGot, err)
	// Restore single-rule state before crash test.
	_, _, restoreErr := rustDataplane.call("apply", []guardRule{enrichGuardRuleForJustForwardSockmap(rawGood)}, true)
	tMust(t, restoreErr)

	// 2. Kill live Rust dataplane process mid-run -> readLoop must automatically fall back to Go Guard
	// with enriched MarkValue and live userspace traffic accounting!
	rustDataplane.mu.Lock()
	proc := rustDataplane.cmd.Process
	rustDataplane.mu.Unlock()
	tAssert(t, proc != nil, "expected live rust dataplane child process")
	tMust(t, proc.Kill())

	if runtime.GOOS == "linux" && os.Geteuid() != 0 {
		// Unprivileged Linux: Go fallback must fail on SO_MARK (EPERM) and NOT silently run unmarked!
		failKey := "rule:9401:0:" + itoa(listenPort)
		deadline := time.Now().Add(4 * time.Second)
		gotFail := false
		for time.Now().Before(deadline) {
			hbRt.statusMu.Lock()
			r, ok := hbRt.statusReports[failKey]
			hbRt.statusMu.Unlock()
			if ok && !r.payload.IsRunning && strings.Contains(r.payload.Message, "SO_MARK") {
				gotFail = true
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		tAssert(t, gotFail, "unprivileged Linux Go fallback must propagate SO_MARK failure instead of running unmarked")
		return
	}

	var fbSrv *protocolGuardServer
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		protocolGuardMu.Lock()
		fbSrv = protocolGuards[guardID(rawGood)]
		protocolGuardMu.Unlock()
		if fbSrv != nil && fbSrv.tcpLn != nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	tAssert(t, fbSrv != nil && fbSrv.tcpLn != nil, "mid-run Rust crash must automatically start Go Guard fallback")
	wantMark := justforwardRuleMark(9401)
	tAssert(t, fbSrv.rule.MarkValue == wantMark, "mid-run Go Guard fallback must enrich MarkValue=%#x (got %#x)", wantMark, fbSrv.rule.MarkValue)

	const postCrashPayload = "after-rust-crash-go-fallback-traffic"
	echoCheck(postCrashPayload)
	snap := justforwardNativeTrafficSnapshotWithDP([]localRuleState{{RuleID: 9401, Port: itoa(listenPort), ForwardType: "justforward", Protocol: "tcp"}}, map[string]nativeTrafficSample{})
	s9401, okSnap := snap[itoa(listenPort)]
	tAssert(t, okSnap && s9401.counters.In >= uint64(len(postCrashPayload)) && s9401.counters.Out >= uint64(len(postCrashPayload)) && s9401.counters.Connections >= 1 && strings.Contains(s9401.epoch, fbSrv.trafficEpoch),
		"mid-run Go Guard fallback traffic must be accounted in justforwardNativeTrafficSnapshotWithDP: ok=%v got=%+v", okSnap, s9401)
}
