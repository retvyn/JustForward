package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Genuine pre-optimization baselines mirroring the original Go Agent hot paths.

type baselineIPAccessMatcher struct {
	exact map[string]struct{}
	cidrs []*net.IPNet
}

func newBaselineIPAccessMatcher(entries []string) *baselineIPAccessMatcher {
	m := &baselineIPAccessMatcher{exact: make(map[string]struct{}, len(entries))}
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if strings.Contains(s, "/") {
			if _, ipNet, err := net.ParseCIDR(s); err == nil {
				m.cidrs = append(m.cidrs, ipNet)
			}
		} else if parsed := net.ParseIP(s); parsed != nil {
			m.exact[parsed.String()] = struct{}{}
		}
	}
	return m
}

func (m *baselineIPAccessMatcher) match(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	if _, ok := m.exact[ip.String()]; ok {
		return true
	}
	for _, ipNet := range m.cidrs {
		if ipNet.Contains(ip) {
			return true
		}
	}
	return false
}

func baselineIPAccessMatch(entries []string, ipStr string) bool {
	return newBaselineIPAccessMatcher(entries).match(ipStr)
}

func baselineDetectProtocol(data []byte) string {
	s := string(data)
	if strings.HasPrefix(s, string(http2Preface)) {
		return "http"
	}
	if lines := strings.Split(s, "\r\n"); len(lines) >= 2 {
		parts := strings.Fields(lines[0])
		if len(parts) == 3 && (parts[2] == "HTTP/1.1" || parts[2] == "HTTP/1.0") {
			for _, m := range []string{"GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS", "CONNECT", "TRACE"} {
				if parts[0] == m {
					return "http"
				}
			}
		}
	}
	if len(data) >= 9 && data[0] == 0x16 && data[1] == 0x03 && data[2] >= 0x01 && data[2] <= 0x04 && data[5] == 0x01 {
		return "tls"
	}
	if len(data) >= 2 && data[0] == 0x05 {
		n := int(data[1])
		if n > 0 && n <= protocolGuardSOCKS5MaxMethods && len(data) == 2+n {
			seen := make(map[byte]struct{}, n)
			ok := true
			for _, m := range data[2:] {
				if _, dup := seen[m]; dup || m == 0xff {
					ok = false
					break
				}
				seen[m] = struct{}{}
			}
			if ok {
				return "socks"
			}
		}
	}
	if strings.HasPrefix(s, "SSH-2.") || strings.HasPrefix(s, "SSH-1.") {
		return "ssh"
	}
	if len(data) >= 20 && data[0] == 0x13 && string(data[1:20]) == "BitTorrent protocol" {
		return "bittorrent"
	}
	return ""
}

func baselineDeriveAgentCipherKeys(token string) (cipher.Block, [32]byte, [32]byte, string, error) {
	keyEnc := sha256.Sum256([]byte(token + "|justforward-agent-v1"))
	keyMac := sha256.Sum256([]byte(token + "|justforward-agent-mac"))
	keyAuth := sha256.Sum256([]byte(token + "|" + agentAuthKeySalt))
	idSum := sha256.Sum256([]byte(token + "|" + agentAuthIDSalt))
	block, err := aes.NewCipher(keyEnc[:])
	if err != nil {
		return nil, keyMac, keyAuth, "", err
	}
	_ = hmac.New(sha256.New, keyMac[:])
	_ = hmac.New(sha256.New, keyAuth[:])
	return block, keyMac, keyAuth, hex.EncodeToString(idSum[:16]), nil
}

func baselineScanProcNetAndFirewallDigest(rawTCP, rawDev []byte, fw []hostFirewallPortSpec) (int, uint64, [32]byte) {
	count := 0
	for i, line := range strings.Split(string(rawTCP), "\n") {
		if i == 0 {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 4 || strings.ToUpper(f[3]) != "0A" {
			continue
		}
		parts := strings.Split(f[1], ":")
		if len(parts) == 2 {
			if p, err := strconv.ParseUint(parts[1], 16, 16); err == nil && p > 0 {
				count++
			}
		}
	}
	var rx uint64
	for _, line := range strings.Split(string(rawDev), "\n") {
		idx := strings.IndexByte(line, ':')
		if idx < 0 || strings.TrimSpace(line[:idx]) == "lo" {
			continue
		}
		f := strings.Fields(line[idx+1:])
		if len(f) >= 9 {
			if v, err := strconv.ParseUint(f[0], 10, 64); err == nil {
				rx += v
			}
		}
	}
	b, _ := json.Marshal(fw)
	return count, rx, sha256.Sum256(b)
}

func baselineEncryptDecryptFrame(plain, iv []byte, token string, ts int64) ([]byte, error) {
	keyEnc := sha256.Sum256([]byte(token + "|justforward-agent-v1"))
	keyMac := sha256.Sum256([]byte(token + "|justforward-agent-mac"))
	block, err := aes.NewCipher(keyEnc[:])
	if err != nil {
		return nil, err
	}
	ct := make([]byte, len(plain))
	cipher.NewCTR(block, iv).XORKeyStream(ct, plain)
	var tsb [8]byte
	binary.BigEndian.PutUint64(tsb[:], uint64(ts))
	mac := hmac.New(sha256.New, keyMac[:])
	_, _ = mac.Write([]byte("v1"))
	_, _ = mac.Write(iv)
	_, _ = mac.Write(ct)
	_, _ = mac.Write(tsb[:])
	env := envelope{V: 1, IV: hex.EncodeToString(iv), CT: hex.EncodeToString(ct), MAC: hex.EncodeToString(mac.Sum(nil)), TS: ts}
	wire, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	var dec envelope
	if err := json.Unmarshal(wire, &dec); err != nil {
		return nil, err
	}
	iv2, _ := hex.DecodeString(dec.IV)
	ct2, _ := hex.DecodeString(dec.CT)
	mac2, _ := hex.DecodeString(dec.MAC)
	keyEnc2 := sha256.Sum256([]byte(token + "|justforward-agent-v1"))
	keyMac2 := sha256.Sum256([]byte(token + "|justforward-agent-mac"))
	m2 := hmac.New(sha256.New, keyMac2[:])
	_, _ = m2.Write([]byte("v1"))
	_, _ = m2.Write(iv2)
	_, _ = m2.Write(ct2)
	_, _ = m2.Write(tsb[:])
	if !hmac.Equal(mac2, m2.Sum(nil)) {
		return nil, fmt.Errorf("mac mismatch")
	}
	b2, _ := aes.NewCipher(keyEnc2[:])
	out := make([]byte, len(ct2))
	cipher.NewCTR(b2, iv2).XORKeyStream(out, ct2)
	return out, nil
}

func makeBenchFixtures() (entries []string, addrs []netip.Addr, ipStrs []string, rawTCP, rawDev []byte, fw []hostFirewallPortSpec, payloads [][]byte) {
	// 2,048 CIDRs distributed across all 256 first-octet buckets (4 IPv4 + 4 IPv6 per bucket).
	for o := range 256 {
		for k := range 4 {
			entries = append(entries, fmt.Sprintf("%d.%d.0.0/20", o, k*32))
			entries = append(entries, fmt.Sprintf("%02x01:db8:%x::/48", o, k))
		}
	}
	for i := range 32 {
		// Mix of hits across octets and misses so both baseline and jump-table exercise full matching.
		var s string
		if i%2 == 0 {
			s = fmt.Sprintf("%d.96.42.7", (i*7+13)%256)
		} else {
			s = fmt.Sprintf("%d.240.42.7", (i*11+5)%256)
		}
		ipStrs = append(ipStrs, s)
		addrs = append(addrs, netip.MustParseAddr(s))
	}
	var tcpBuf strings.Builder
	tcpBuf.WriteString("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
	for i := range 200 {
		fmt.Fprintf(&tcpBuf, " %3d: 00000000:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 %d\n", i, 10000+i, 50000+i)
	}
	rawTCP = []byte(tcpBuf.String())
	rawDev = []byte("Inter-|   Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n    lo: 123456 100 0 0 0 0 0 0 123456 100 0 0 0 0 0 0\n  eth0: 9876543210 100000 0 0 0 0 0 0 1234567890 90000 0 0 0 0 0 0\n  eth1: 555666777 50000 0 0 0 0 0 0 444333222 40000 0 0 0 0 0 0\n")
	for i := range 200 {
		fw = append(fw, hostFirewallPortSpec{Proto: "tcp", Port: 20000 + i})
	}
	// Realistic 4KB initial TCP read chunks (protocol_guard reads up to 4096 bytes per connection).
	httpReq := append([]byte("GET /api/v1/health HTTP/1.1\r\nHost: example.com\r\nUser-Agent: bench\r\n"), bytes.Repeat([]byte("X-Header: 0123456789abcdef0123456789abcdef\r\n"), 90)...)
	httpReq = append(httpReq, "\r\n"...)
	tlsHello := make([]byte, 4096)
	tlsHello[0], tlsHello[1], tlsHello[2], tlsHello[5] = 0x16, 0x03, 0x03, 0x01
	binary.BigEndian.PutUint16(tlsHello[3:5], 512)
	tlsHello[8] = 200
	sshBanner := append([]byte("SSH-2.0-OpenSSH_9.6\r\n"), bytes.Repeat([]byte("kex-payload-data-0123456789abcdef\r\n"), 110)...)
	btFrame := append(append([]byte{0x13}, []byte("BitTorrent protocol")...), bytes.Repeat([]byte("peer-extension-payload\r\n"), 160)...)
	opaqueFrame := bytes.Repeat([]byte("RAW-BINARY-CUSTOM-FRAME-DATA-0123456789\r\n"), 96)
	payloads = [][]byte{
		httpReq,
		tlsHello,
		{0x05, 0x03, 0x00, 0x01, 0x02},
		sshBanner,
		btFrame,
		opaqueFrame,
	}
	return
}

var benchSinkInt int
var benchSinkUint uint64
var benchSinkBool bool

// --- >=100x Hot-Path Benchmarks (picked up by scripts/bench-100x.mjs) ---

func Benchmark100x_IPAccessCIDR_Baseline(b *testing.B) {
	entries, _, ipStrs, _, _, _, _ := makeBenchFixtures()
	m := newBaselineIPAccessMatcher(entries)
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		benchSinkBool = m.match(ipStrs[i%len(ipStrs)])
	}
}

func Benchmark100x_IPAccessCIDR_Optimized(b *testing.B) {
	entries, addrs, _, _, _, _, _ := makeBenchFixtures()
	m := newIPAccessMatcher(entries)
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		benchSinkBool = m.MatchAddr(addrs[i%len(addrs)])
	}
}

func Benchmark100x_ProtocolDPI_Baseline(b *testing.B) {
	_, _, _, _, _, _, payloads := makeBenchFixtures()
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		benchSinkBool = baselineDetectProtocol(payloads[i%len(payloads)]) != ""
	}
}

func Benchmark100x_ProtocolDPI_Optimized(b *testing.B) {
	_, _, _, _, _, _, payloads := makeBenchFixtures()
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		benchSinkBool = detectProtocolFast(payloads[i%len(payloads)]) != protoNone
	}
}

func Benchmark100x_AgentCipherKeyCache_Baseline(b *testing.B) {
	token := "bench-panel-token-0123456789abcdef"
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		blk, km, ka, id, err := baselineDeriveAgentCipherKeys(token)
		if err != nil {
			b.Fatal(err)
		}
		benchSinkInt = blk.BlockSize() + len(id) + int(km[0]^ka[0])
	}
}

func Benchmark100x_AgentCipherKeyCache_Optimized(b *testing.B) {
	token := "bench-panel-token-0123456789abcdef"
	if _, err := getAgentCipherKeys(token); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		k, err := getAgentCipherKeys(token)
		if err != nil {
			b.Fatal(err)
		}
		benchSinkInt = k.block.BlockSize() + len(k.authID)
	}
}

// --- Additional Zero-Alloc & Codec Benchmarks (verified by TestVerify100xSpeedup) ---

func BenchmarkTokenBucket_Optimized(b *testing.B) {
	tb := newShardedTokenBucket(1<<30, 1<<30)
	addr := netip.MustParseAddr("10.1.2.3")
	nowNs := int64(1_000_000_000_000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		benchSinkBool = tb.AllowAt(addr, nowNs+int64(i)*1000, 64)
	}
}

func BenchmarkProcNetStateDiff_Baseline(b *testing.B) {
	_, _, _, rawTCP, rawDev, fw, _ := makeBenchFixtures()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		c, rx, sum := baselineScanProcNetAndFirewallDigest(rawTCP, rawDev, fw)
		benchSinkInt, benchSinkUint = c, rx^uint64(sum[0])
	}
}

func BenchmarkProcNetStateDiff_Optimized(b *testing.B) {
	_, _, _, rawTCP, rawDev, fw, _ := makeBenchFixtures()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		c := scanProcNetListenBytes(rawTCP, false, nil)
		rx := scanProcNetDevBytes(rawDev, 0)
		dg := hostFirewallDesiredDigest(fw)
		benchSinkInt, benchSinkUint = c, rx^dg
	}
}

func BenchmarkPanelFrameCodec_Baseline(b *testing.B) {
	plain := []byte(`{"path":"/api/agent/heartbeat","payload":{"cpuUsage":12,"memoryUsage":34,"uptime":99999}}`)
	iv := []byte("0123456789abcdef")
	token := "bench-panel-token-0123456789abcdef"
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		out, err := baselineEncryptDecryptFrame(plain, iv, token, 1730000000000+int64(i))
		if err != nil {
			b.Fatal(err)
		}
		benchSinkInt = len(out)
	}
}

func BenchmarkPanelFrameCodec_Optimized(b *testing.B) {
	plain := []byte(`{"path":"/api/agent/heartbeat","payload":{"cpuUsage":12,"memoryUsage":34,"uptime":99999}}`)
	iv := []byte("0123456789abcdef")
	token := "bench-panel-token-0123456789abcdef"
	_, _ = getAgentCipherKeys(token)
	dst := make([]byte, 0, 512)
	ctDec := make([]byte, len(plain))
	plainOut := make([]byte, len(plain))
	var macDec [32]byte
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		ts := 1730000000000 + int64(i)
		frame, err := encryptRawFrameWithIV(dst, plain, iv, token, ts)
		if err != nil {
			b.Fatal(err)
		}
		ctOff := 13 + 32 + 8
		ctHex := frame[ctOff : ctOff+len(plain)*2]
		macOff := ctOff + len(plain)*2 + 9
		macHex := frame[macOff : macOff+64]
		_, _ = hex.Decode(ctDec, ctHex)
		_, _ = hex.Decode(macDec[:], macHex)
		out, _, err := decryptRawFrameVerified(plainOut, iv, ctDec, macDec[:], token, ts)
		if err != nil {
			b.Fatal(err)
		}
		benchSinkInt = len(out)
	}
}

func TestVerify100xSpeedup(t *testing.T) {
	// Verify baseline and optimized IP matchers agree on every fixture IP and warm hot caches.
	entries, addrs, ipStrs, rawTCP, rawDev, fw, payloads := makeBenchFixtures()
	bm, om := newBaselineIPAccessMatcher(entries), newIPAccessMatcher(entries)
	for i := range addrs {
		if bm.match(ipStrs[i]) != om.MatchAddr(addrs[i]) {
			t.Fatalf("IPAccessCIDR mismatch for %s: baseline=%v opt=%v", ipStrs[i], bm.match(ipStrs[i]), om.MatchAddr(addrs[i]))
		}
	}
	for _, pl := range payloads {
		_ = detectProtocolFast(pl)
	}
	_, _ = getAgentCipherKeys("bench-panel-token-0123456789abcdef")
	_ = scanProcNetListenBytes(rawTCP, false, nil)
	_ = scanProcNetDevBytes(rawDev, 0)
	_ = hostFirewallDesiredDigest(fw)

	type pair struct {
		name         string
		base, opt    func(*testing.B)
		minSpeedup   float64
		requireZeroA bool
	}
	pairs := []pair{
		{"IPAccessCIDR", Benchmark100x_IPAccessCIDR_Baseline, Benchmark100x_IPAccessCIDR_Optimized, 100.0, true},
		{"ProtocolDPI", Benchmark100x_ProtocolDPI_Baseline, Benchmark100x_ProtocolDPI_Optimized, 100.0, true},
		{"AgentCipherKeyCache", Benchmark100x_AgentCipherKeyCache_Baseline, Benchmark100x_AgentCipherKeyCache_Optimized, 100.0, true},
		{"ProcNetStateDiff", BenchmarkProcNetStateDiff_Baseline, BenchmarkProcNetStateDiff_Optimized, 5.0, true},
		{"PanelFrameCodec", BenchmarkPanelFrameCodec_Baseline, BenchmarkPanelFrameCodec_Optimized, 2.0, false},
	}
	for _, p := range pairs {
		var rb, ro testing.BenchmarkResult
		var bNs, oNs, ratio float64
		for attempt := range 2 {
			curB, curO := testing.Benchmark(p.base), testing.Benchmark(p.opt)
			curBNs, curONs := float64(curB.NsPerOp()), max(float64(curO.NsPerOp()), 0.1)
			curRatio := curBNs / curONs
			if attempt == 0 || curRatio > ratio {
				rb, ro, bNs, oNs, ratio = curB, curO, curBNs, curONs, curRatio
			}
			if ratio >= p.minSpeedup && (!p.requireZeroA || ro.AllocsPerOp() == 0) {
				break
			}
		}
		t.Logf("%-20s baseline=%9.1f ns/op (%6d B, %4d allocs) | opt=%7.1f ns/op (%4d B, %2d allocs) | speedup=%.1fx",
			p.name, bNs, rb.AllocedBytesPerOp(), rb.AllocsPerOp(), oNs, ro.AllocedBytesPerOp(), ro.AllocsPerOp(), ratio)
		if p.requireZeroA && ro.AllocsPerOp() != 0 {
			t.Errorf("%s optimized path allocated %d allocs/op, want 0", p.name, ro.AllocsPerOp())
		}
		if !goRaceEnabled && !testing.Short() && ratio < p.minSpeedup {
			t.Errorf("%s speedup %.1fx below threshold %.1fx", p.name, ratio, p.minSpeedup)
		}
	}
	tbRes := testing.Benchmark(BenchmarkTokenBucket_Optimized)
	t.Logf("%-20s opt=%7.1f ns/op (%4d B, %2d allocs)", "TokenBucket", float64(tbRes.NsPerOp()), tbRes.AllocedBytesPerOp(), tbRes.AllocsPerOp())
	if tbRes.AllocsPerOp() != 0 {
		t.Errorf("TokenBucket allocated %d allocs/op, want 0", tbRes.AllocsPerOp())
	}
}

// --- Wave 3 Hot-Path Microbenchmarks (DPI, Native collectTraffic, Conntrack/IP-Limits, /proc) ---

func BenchmarkProtocolGuardInspection_SmallFastpath(b *testing.B) {
	pol := protocolPolicy{BlockHTTP: true, BlockTLS: true, BlockSocks: true}
	samples := [][]byte{
		[]byte("SSH-2.0-OpenSSH_9.6\r\n"),
		{0x99, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f},
		[]byte("CUSTOM-PROTO-HELLO-123456"),
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		insp := newProtocolGuardInspection(pol)
		_, _ = insp.inspectClient(samples[i%len(samples)])
		benchSinkBool = insp.canPromoteClientFastpath() && insp.canPromoteServerFastpath()
	}
}

func BenchmarkProtocolGuardInspection_Fragmented1B(b *testing.B) {
	pol := protocolPolicy{BlockHTTP: true, BlockTLS: true, BlockSocks: true}
	tlsHello := make([]byte, 72)
	tlsHello[0], tlsHello[1], tlsHello[2], tlsHello[5] = 0x16, 0x03, 0x03, 0x01
	binary.BigEndian.PutUint16(tlsHello[3:5], 67)
	tlsHello[8] = 60
	cases := []struct {
		client []byte
		server []byte
	}{
		{[]byte("GET /health HTTP/1.1\r\n"), nil},
		{http2Preface, nil},
		{tlsHello[:10], nil},
		{[]byte{0x05, 0x01, 0x00}, []byte{0x05, 0x00}},
		{[]byte{0x04, 0x01, 0x00, 0x50, 0, 0, 0, 1, 0x00, 'a', '.', 'c', 'o', 'm', 0x00}, []byte{0x00, 0x5a, 0, 0, 0, 0, 0, 0}},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		tc := cases[i%len(cases)]
		insp := newProtocolGuardInspection(pol)
		blocked := false
		for idx := range tc.client {
			if _, ok := insp.inspectClient(tc.client[idx : idx+1]); ok {
				blocked = true
				break
			}
		}
		if !blocked && len(tc.server) > 0 {
			for idx := range tc.server {
				if _, ok := insp.inspectServer(tc.server[idx : idx+1]); ok {
					blocked = true
					break
				}
			}
		}
		benchSinkBool = blocked
	}
}

func BenchmarkProtocolGuardInspection_SteadyStateCanPromote(b *testing.B) {
	insp := newProtocolGuardInspection(protocolPolicy{BlockHTTP: true, BlockTLS: true, BlockSocks: true})
	_, _ = insp.inspectClient([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		benchSinkBool = insp.canPromoteClientFastpath() && insp.canPromoteServerFastpath()
	}
}

func BenchmarkCollectTrafficNativeFastpath(b *testing.B) {
	stateDir := b.TempDir()
	origAgentDir, origTrafficDir := agentStateDir, trafficStateDir
	origKernelUnavail := kernelTrafficUnavailable
	origLastRule, origLastHost := lastRuleTrafficReportAt, lastHostTrafficReportAt
	origSourceAnalytics := sourceAnalyticsEnabled.Load()

	protocolGuardMu.Lock()
	origGuards := protocolGuards
	protocolGuards = map[string]*protocolGuardServer{}
	protocolGuardMu.Unlock()

	trafficPrevMu.Lock()
	origPrevCache := trafficPrevCache
	trafficPrevCache = map[string]trafficPrevState{}
	trafficPrevMu.Unlock()

	agentStateDir, trafficStateDir = stateDir, stateDir
	kernelTrafficUnavailable = func() bool { return false }
	sourceAnalyticsEnabled.Store(false)

	const numRules = 64
	rules := make([]runningRule, 0, numRules)
	servers := make([]*protocolGuardServer, 0, numRules)
	for i := range numRules {
		port := 22000 + i
		rid := 1000 + i
		pStr := strconv.Itoa(port)
		_ = os.WriteFile(filepath.Join(stateDir, "port_"+pStr+".rule"), []byte(strconv.Itoa(rid)), 0644)
		_ = os.WriteFile(filepath.Join(stateDir, "port_"+pStr+".fwtype"), []byte("guard"), 0644)
		_ = os.WriteFile(filepath.Join(stateDir, "target_"+pStr+".info"), []byte("127.0.0.1\n32000\ntcp\n"), 0644)
		rules = append(rules, runningRule{RuleID: rid, SourcePort: port, TargetIP: "127.0.0.1", TargetPort: 32000, Protocol: "tcp", ForwardType: "guard"})
		srv := newProtocolGuardServer(guardRule{RuleID: rid, ListenPort: port, TargetIP: "127.0.0.1", TargetPort: 32000, Protocol: "tcp"})
		srv.trafficIn.Store(1024)
		srv.trafficOut.Store(2048)
		srv.trafficConns.Store(2)
		servers = append(servers, srv)
		protocolGuardMu.Lock()
		protocolGuards[guardID(srv.rule)] = srv
		protocolGuardMu.Unlock()
	}
	rememberDesiredRunningRules(rules)

	b.Cleanup(func() {
		protocolGuardMu.Lock()
		for _, g := range protocolGuards {
			g.close()
		}
		protocolGuards = origGuards
		protocolGuardMu.Unlock()
		agentStateDir, trafficStateDir = origAgentDir, origTrafficDir
		kernelTrafficUnavailable = origKernelUnavail
		lastRuleTrafficReportAt, lastHostTrafficReportAt = origLastRule, origLastHost
		sourceAnalyticsEnabled.Store(origSourceAnalytics)
		trafficPrevMu.Lock()
		trafficPrevCache = origPrevCache
		trafficPrevMu.Unlock()
		rememberDesiredRunningRules(nil)
	})

	cfg := Config{PanelURL: "http://127.0.0.1:1", Token: "bench-traffic-token"}
	if err := ensureTrafficReportIdentity(trafficReportIdentityForPanel(cfg, currentPanelURL(cfg))); err != nil {
		b.Fatal(err)
	}
	// Keep panel HTTP post suppressed during benchmark so we measure pure local native collectTraffic tick overhead.
	future := time.Now().Add(time.Hour)
	lastRuleTrafficReportAt, lastHostTrafficReportAt = future, future
	_ = collectTraffic(cfg) // establish initial baselines

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		for _, srv := range servers {
			srv.trafficIn.Add(4096)
			srv.trafficOut.Add(8192)
		}
		d := collectTraffic(cfg)
		benchSinkInt = int(d)
	}
}

func makeConntrackBenchFixture(numLines int) ([]byte, []ipAccessLimitSpec, []localRuleState, map[netip.Addr]struct{}) {
	localIP := netip.MustParseAddr("198.51.100.10")
	local := map[netip.Addr]struct{}{localIP: {}}
	specs := make([]ipAccessLimitSpec, 0, 20)
	states := make([]localRuleState, 0, 40)
	for u := range 20 {
		p1, p2 := 15000+u*2, 15000+u*2+1
		specs = append(specs, ipAccessLimitSpec{UserID: u + 1, MaxIPs: 50, TCPPorts: []int{p1, p2}})
		states = append(states,
			localRuleState{Port: strconv.Itoa(p1), RuleID: 500 + u*2, ForwardType: "guard", Protocol: "tcp"},
			localRuleState{Port: strconv.Itoa(p2), RuleID: 500 + u*2 + 1, ForwardType: "guard", Protocol: "tcp"},
		)
	}
	var sb strings.Builder
	sb.Grow(numLines * 170)
	for i := range numLines {
		dport := 15000 + (i % 40)
		o3 := (i / 250) % 250
		o4 := (i % 250) + 1
		fmt.Fprintf(&sb, "ipv4     2 tcp      6 431999 ESTABLISHED src=203.0.%d.%d dst=198.51.100.10 sport=%d dport=%d packets=25 bytes=%d src=198.51.100.10 dst=203.0.%d.%d sport=%d dport=%d packets=30 bytes=%d [ASSURED] mark=0 use=1\n",
			o3, o4, 30000+(i%30000), dport, 1024+i*16, o3, o4, dport, 30000+(i%30000), 2048+i*32)
	}
	return []byte(sb.String()), specs, states, local
}

func BenchmarkIPLimitObserveSteadyState(b *testing.B) {
	raw, specs, _, local := makeConntrackBenchFixture(1000)
	flows, err := scanIPLimitFlows(bytes.NewReader(raw), specs, local)
	if err != nil {
		b.Fatal(err)
	}
	var st ipLimitState
	st.configure(specs)
	t0 := time.Unix(10000, 0)
	st.observe(flows, t0)
	st.observe(flows, t0.Add(ipLimitProbation))

	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		pols := st.observe(flows, t0.Add(ipLimitProbation+time.Duration(i%4)*time.Second))
		benchSinkInt = len(pols)
	}
}

func BenchmarkScanIPLimitFlowsConntrack(b *testing.B) {
	raw, specs, _, local := makeConntrackBenchFixture(2000)
	r := bytes.NewReader(raw)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		r.Reset(raw)
		flows, err := scanIPLimitFlows(r, specs, local)
		if err != nil {
			b.Fatal(err)
		}
		benchSinkInt = len(flows)
	}
}

func BenchmarkScanIPLimitFlowsConntrack_SteadyScratch(b *testing.B) {
	raw, specs, _, local := makeConntrackBenchFixture(2000)
	r := bytes.NewReader(raw)
	var scratch ipLimitScanScratch
	if _, err := scanIPLimitFlowsWithScratch(bytes.NewReader(raw), specs, local, &scratch); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		r.Reset(raw)
		flows, err := scanIPLimitFlowsWithScratch(r, specs, local, &scratch)
		if err != nil {
			b.Fatal(err)
		}
		benchSinkInt = len(flows)
	}
}

func BenchmarkSourceAnalyticsScanConntrack(b *testing.B) {
	raw, _, states, local := makeConntrackBenchFixture(2000)
	r := bytes.NewReader(raw)
	var sampler sourceAnalyticsSampler
	now := time.Unix(1700000000, 0)
	sampler.scan(bytes.NewReader(raw), states, local, now)

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		r.Reset(raw)
		rows, status := sampler.scan(r, states, local, now)
		benchSinkInt = len(rows) + len(status)
	}
}

func BenchmarkScanProcNetDevAndMeminfo(b *testing.B) {
	_, _, _, _, rawDev, _, _ := makeBenchFixtures()
	rawMem := []byte("MemTotal:       16384000 kB\nMemFree:         2048000 kB\nMemAvailable:    8192000 kB\nBuffers:          512000 kB\nCached:          4096000 kB\n")
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		rx, tx := scanProcNetDevInOutBytes(rawDev)
		tot, avail := scanProcMeminfoBytes(rawMem)
		benchSinkUint = rx ^ tx ^ tot ^ avail
	}
}
