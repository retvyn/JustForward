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
