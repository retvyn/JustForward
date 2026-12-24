package main

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type wireContractVector struct {
	Token                 string         `json:"token"`
	Fingerprint           string         `json:"fingerprint"`
	Method                string         `json:"method"`
	Path                  string         `json:"path"`
	Body                  string         `json:"body"`
	TS                    int64          `json:"ts"`
	Nonce                 string         `json:"nonce"`
	Challenge             string         `json:"challenge"`
	V1Sig                 string         `json:"v1Sig"`
	V2Sig                 string         `json:"v2Sig"`
	V1Header              string         `json:"v1Header"`
	V2Header              string         `json:"v2Header"`
	Envelope              envelope       `json:"envelope"`
	GuardRuleSample       map[string]any `json:"guardRuleSample"`
	JustForwardSpecSample map[string]any `json:"justforwardSpecSample"`
}

func TestCrossLanguageWireContractTSGo(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "shared", "testdata", "agent_wire_contract.json"))
	if err != nil {
		t.Fatalf("read shared wire contract vector: %v", err)
	}
	var v wireContractVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse shared wire contract vector: %v", err)
	}

	if got := agentTokenFingerprint(v.Token); got != v.Fingerprint {
		t.Fatalf("fingerprint mismatch: got=%s want=%s", got, v.Fingerprint)
	}
	if got := signAgentAuthProof(v.Token, v.Method, v.Path, []byte(v.Body), v.TS, v.Nonce); got != v.V1Sig {
		t.Fatalf("v1 sig mismatch:\n got=%s\nwant=%s", got, v.V1Sig)
	}
	if got := signAgentChallengeAuthProof(v.Token, v.Method, v.Path, []byte(v.Body), v.Challenge, v.Nonce); got != v.V2Sig {
		t.Fatalf("v2 sig mismatch:\n got=%s\nwant=%s", got, v.V2Sig)
	}
	resetEncryptedPanelStateForTest()
	defer resetEncryptedPanelStateForTest()
	encryptedResponseWallNow = func() time.Time { return time.UnixMilli(v.TS) }
	plain, err := decryptForPanel(v.Envelope, v.Token, "", "")
	if err != nil {
		t.Fatalf("decryptForPanel failed on TS-encrypted envelope: %v", err)
	}
	if string(plain) != v.Body {
		t.Fatalf("decrypted body mismatch: got=%q want=%q", string(plain), v.Body)
	}

	// Verify guardRule JSON contract roundtrips BackupTargets and proxyProtocolVersion cleanly.
	grBytes, err := json.Marshal(v.GuardRuleSample)
	if err != nil {
		t.Fatalf("marshal guardRuleSample: %v", err)
	}
	var gr guardRule
	if err := json.Unmarshal(grBytes, &gr); err != nil {
		t.Fatalf("unmarshal guardRuleSample: %v", err)
	}
	if gr.RuleID != 42 || gr.ListenPort != 18443 || gr.ProxyProtocolVersion != 1 || !gr.Policy.BlockHTTP {
		t.Fatalf("unexpected guardRule parse: %+v", gr)
	}
	if len(gr.BackupTargets) != 1 || gr.BackupTargets[0].TargetPort != 28444 {
		t.Fatalf("expected backupTargets preserved across TS<->Go<->Rust contract, got %+v", gr.BackupTargets)
	}

	// Verify JustForward native PortForwardSpec JSON contract roundtrips cleanly.
	jfBytes, err := json.Marshal(v.JustForwardSpecSample)
	if err != nil {
		t.Fatalf("marshal justforwardSpecSample: %v", err)
	}
	var jfSpec PortForwardSpec
	if err := json.Unmarshal(jfBytes, &jfSpec); err != nil {
		t.Fatalf("unmarshal justforwardSpecSample: %v", err)
	}
	resolved, ok, err := resolvePortForwardSpec(action{ForwardType: "justforward", PortForward: &jfSpec}, true)
	if err != nil || !ok || resolved.Tool != "justforward" || resolved.JustForwardTCPMode != "tc_l4" || resolved.InterfaceName != "eth1" || resolved.RateLimitMbps != 100 {
		t.Fatalf("unexpected resolved justforward spec: spec=%+v ok=%v err=%v", resolved, ok, err)
	}
}

func TestGoldenKernelAndRealmConfigSnapshots(t *testing.T) {
	// Golden nftables connection-limit rule ordering: `ct state new` MUST precede `ct count over`.
	plan := connectionLimitPlan([]connectionLimitSpec{{UserID: 7, MaxConnections: 64, TCPPorts: []int{8443}}}, connectionLimitSnapshot{})
	if !strings.Contains(plan, "ct state new ct count over 64") {
		t.Fatalf("nftables connectionLimitPlan golden mismatch:\n%s", plan)
	}
	if got := normalizeProxyProtocolVersion(0); got != 1 {
		t.Fatalf("default proxyProtocolVersion must be 1, got %d", got)
	}
}

func TestRealGoToRustDataplaneContractAndLoopbackE2E(t *testing.T) {
	candidates := []string{
		strings.TrimSpace(os.Getenv("JUSTFORWARD_TEST_DATAPLANE_BIN")),
		filepath.Join("..", "dataplane", "target", "release", "justforward-dataplane"),
		filepath.Join("..", "dataplane", "target", "debug", "justforward-dataplane"),
	}
	binPath := ""
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			binPath = c
			break
		}
	}
	if binPath == "" {
		t.Skip("compiled justforward-dataplane binary not present; build with `pnpm build:dataplane` to run live Go<->Rust contract E2E")
	}

	// Start a real loopback TCP echo backend supporting half-close.
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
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
	backendPort := backendLn.Addr().(*net.TCPAddr).Port
	listenPort := pickFreePort(t, "tcp")

	dp := &rustDataplaneClient{
		binaryPath:  binPath,
		pending:     map[uint64]chan rustDataplaneMessage{},
		activeRules: map[string]guardRule{},
	}
	dp.enabled.Store(true)
	defer dp.stop()

	// 1. Verify "ping" contract against real Rust binary (previously drifted from mock-dp.sh).
	pingResp, _, err := dp.call("ping", nil, true)
	if err != nil || !pingResp.OK || pingResp.Type != "ack" {
		t.Fatalf("real Rust dataplane ping failed: resp=%+v err=%v", pingResp, err)
	}

	// 2. Apply a guard rule with HTTP DPI blocking enabled and verify live TCP forwarding + half-close.
	rule := guardRule{
		RuleID:      901,
		ListenPort:  listenPort,
		BindAddress: "127.0.0.1",
		TargetIP:    "127.0.0.1",
		TargetPort:  backendPort,
		Protocol:    "tcp",
		Policy:      protocolPolicy{BlockHTTP: true},
	}
	applyResp, _, err := dp.call("apply", []guardRule{rule}, true)
	if err != nil || !applyResp.OK || len(applyResp.ActiveGuards) != 1 || applyResp.ActiveGuards[0] != "901:"+itoa(listenPort) {
		t.Fatalf("real Rust dataplane apply failed: resp=%+v err=%v", applyResp, err)
	}

	// 3. Forward non-HTTP binary payload with TCP half-close drain.
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(listenPort)), 3*time.Second)
	if err != nil {
		t.Fatalf("dial dataplane listener: %v", err)
	}
	wantPayload := "hello-go-to-rust-dataplane-halfclose"
	_, _ = conn.Write([]byte(wantPayload))
	_ = conn.(*net.TCPConn).CloseWrite()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	gotPayload, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil || string(gotPayload) != wantPayload {
		t.Fatalf("dataplane TCP relay mismatch: got=%q want=%q err=%v", string(gotPayload), wantPayload, err)
	}

	// 4. Verify snapshot contract parses typed TCPReady/In/Out/Conns fields cleanly.
	snapResp, _, err := dp.call("snapshot", nil, false)
	if err != nil || snapResp.Type != "stats" || len(snapResp.Guards) != 1 {
		t.Fatalf("real Rust dataplane snapshot failed: resp=%+v err=%v", snapResp, err)
	}
	g := snapResp.Guards[0]
	if g.RuleID != 901 || !g.TCPReady || g.In < uint64(len(wantPayload)) || g.Out < uint64(len(wantPayload)) || g.Conns < 1 {
		t.Fatalf("unexpected real Rust dataplane stat contract: %+v", g)
	}

	// 5. Verify HTTP traffic is actively blocked by DPI.
	httpConn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(listenPort)), 3*time.Second)
	if err != nil {
		t.Fatalf("dial dataplane for HTTP DPI check: %v", err)
	}
	_, _ = httpConn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	_ = httpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	blockedResp, _ := io.ReadAll(httpConn)
	_ = httpConn.Close()
	if len(blockedResp) != 0 {
		t.Fatalf("expected HTTP payload blocked by dataplane DPI, got %q", string(blockedResp))
	}
}
