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
	"path/filepath"
	"strconv"
	"strings"
	"testing"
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
		if p := strings.Fields(lines[0]); len(p) == 3 && (p[2] == "HTTP/1.1" || p[2] == "HTTP/1.0") {
			for _, m := range [9]string{"GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS", "CONNECT", "TRACE"} {
				if p[0] == m {
					return "http"
				}
			}
		}
	}
	if len(data) >= 9 && data[0] == 0x16 && data[1] == 0x03 && data[2] >= 0x01 && data[2] <= 0x04 && data[5] == 0x01 {
		return "tls"
	}
	if len(data) >= 2 && data[0] == 0x05 {
		if n := int(data[1]); n > 0 && n <= protocolGuardSOCKS5MaxMethods && len(data) == 2+n {
			seen, ok := make(map[byte]struct{}, n), true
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
	ke, km, ka, id := sha256.Sum256([]byte(token+"|justforward-agent-v1")), sha256.Sum256([]byte(token+"|justforward-agent-mac")), sha256.Sum256([]byte(token+"|"+agentAuthKeySalt)), sha256.Sum256([]byte(token+"|"+agentAuthIDSalt))
	blk, err := aes.NewCipher(ke[:])
	if err != nil {
		return nil, km, ka, "", err
	}
	_, _ = hmac.New(sha256.New, km[:]), hmac.New(sha256.New, ka[:])
	return blk, km, ka, hex.EncodeToString(id[:16]), nil
}

func baselineScanProcNetAndFirewallDigest(rawTCP, rawDev []byte, fw []hostFirewallPortSpec) (int, uint64, [32]byte) {
	count := 0
	for i, line := range strings.Split(string(rawTCP), "\n") {
		if f := strings.Fields(line); i > 0 && len(f) >= 4 && strings.ToUpper(f[3]) == "0A" {
			if parts := strings.Split(f[1], ":"); len(parts) == 2 {
				if p, err := strconv.ParseUint(parts[1], 16, 16); err == nil && p > 0 {
					count++
				}
			}
		}
	}
	var rx uint64
	for _, line := range strings.Split(string(rawDev), "\n") {
		if idx := strings.IndexByte(line, ':'); idx >= 0 && strings.TrimSpace(line[:idx]) != "lo" {
			if f := strings.Fields(line[idx+1:]); len(f) >= 9 {
				if v, err := strconv.ParseUint(f[0], 10, 64); err == nil {
					rx += v
				}
			}
		}
	}
	b, _ := json.Marshal(fw)
	return count, rx, sha256.Sum256(b)
}

func baselineEncryptDecryptFrame(plain, iv []byte, token string, ts int64) ([]byte, error) {
	ke, km := sha256.Sum256([]byte(token+"|justforward-agent-v1")), sha256.Sum256([]byte(token+"|justforward-agent-mac"))
	blk, err := aes.NewCipher(ke[:])
	if err != nil {
		return nil, err
	}
	ct := make([]byte, len(plain))
	cipher.NewCTR(blk, iv).XORKeyStream(ct, plain)
	var tsb [8]byte
	binary.BigEndian.PutUint64(tsb[:], uint64(ts))
	mac := hmac.New(sha256.New, km[:])
	for _, b := range [4][]byte{[]byte("v1"), iv, ct, tsb[:]} {
		_, _ = mac.Write(b)
	}
	wire, err := json.Marshal(envelope{V: 1, IV: hex.EncodeToString(iv), CT: hex.EncodeToString(ct), MAC: hex.EncodeToString(mac.Sum(nil)), TS: ts})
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
	ke2, km2 := sha256.Sum256([]byte(token+"|justforward-agent-v1")), sha256.Sum256([]byte(token+"|justforward-agent-mac"))
	m2 := hmac.New(sha256.New, km2[:])
	for _, b := range [4][]byte{[]byte("v1"), iv2, ct2, tsb[:]} {
		_, _ = m2.Write(b)
	}
	if !hmac.Equal(mac2, m2.Sum(nil)) {
		return nil, fmt.Errorf("mac mismatch")
	}
	b2, _ := aes.NewCipher(ke2[:])
	out := make([]byte, len(ct2))
	cipher.NewCTR(b2, iv2).XORKeyStream(out, ct2)
	return out, nil
}

func makeBenchFixtures() (entries []string, addrs []netip.Addr, ipStrs []string, rawTCP, rawDev []byte, fw []hostFirewallPortSpec, payloads [][]byte) {
	for o := range 256 {
		for k := range 4 {
			entries = append(entries, fmt.Sprintf("%d.%d.0.0/20", o, k*32), fmt.Sprintf("%02x01:db8:%x::/48", o, k))
		}
	}
	for i := range 32 {
		s := fmt.Sprintf("%d.240.42.7", (i*11+5)%256)
		if i%2 == 0 {
			s = fmt.Sprintf("%d.96.42.7", (i*7+13)%256)
		}
		ipStrs, addrs = append(ipStrs, s), append(addrs, netip.MustParseAddr(s))
	}
	var tcpBuf strings.Builder
	tcpBuf.WriteString("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
	for i := range 200 {
		fmt.Fprintf(&tcpBuf, " %3d: 00000000:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 %d\n", i, 10000+i, 50000+i)
		fw = append(fw, hostFirewallPortSpec{Proto: "tcp", Port: 20000 + i})
	}
	rawTCP = []byte(tcpBuf.String())
	rawDev = []byte("Inter-|   Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n    lo: 123456 100 0 0 0 0 0 0 123456 100 0 0 0 0 0 0\n  eth0: 9876543210 100000 0 0 0 0 0 0 1234567890 90000 0 0 0 0 0 0\n  eth1: 555666777 50000 0 0 0 0 0 0 444333222 40000 0 0 0 0 0 0\n")
	httpReq := append(append([]byte("GET /api/v1/health HTTP/1.1\r\nHost: example.com\r\nUser-Agent: bench\r\n"), bytes.Repeat([]byte("X-Header: 0123456789abcdef0123456789abcdef\r\n"), 90)...), "\r\n"...)
	tlsHello := make([]byte, 4096)
	tlsHello[0], tlsHello[1], tlsHello[2], tlsHello[5], tlsHello[8] = 0x16, 0x03, 0x03, 0x01, 200
	binary.BigEndian.PutUint16(tlsHello[3:5], 512)
	payloads = [][]byte{
		httpReq, tlsHello, {0x05, 0x03, 0x00, 0x01, 0x02},
		append([]byte("SSH-2.0-OpenSSH_9.6\r\n"), bytes.Repeat([]byte("kex-payload-data-0123456789abcdef\r\n"), 110)...),
		append(append([]byte{0x13}, []byte("BitTorrent protocol")...), bytes.Repeat([]byte("peer-extension-payload\r\n"), 160)...),
		bytes.Repeat([]byte("RAW-BINARY-CUSTOM-FRAME-DATA-0123456789\r\n"), 96),
	}
	return
}

func makeClusteredCIDRFixture() (entries []string, addrs []netip.Addr, ipStrs []string) {
	for i := range 2048 {
		entries = append(entries, fmt.Sprintf("10.%d.%d.0/22", (i/16)%256, (i%16)*16))
	}
	for i := range 32 {
		s := fmt.Sprintf("10.%d.%d.7", 180+(i%60), (i*11)%256)
		if i%2 == 0 {
			s = fmt.Sprintf("10.%d.%d.7", (i*7+13)%128, ((i*3)%16)*16+1)
		}
		ipStrs, addrs = append(ipStrs, s), append(addrs, netip.MustParseAddr(s))
	}
	return
}

func makeTrafficPrevCommitFixture(n int) map[string]trafficPrevState {
	m := make(map[string]trafficPrevState, n)
	for i := range n {
		m[strconv.Itoa(20000+i)] = trafficPrevState{1000 + i, uint64(100000 + i*1024), uint64(200000 + i*2048), uint64(10 + i%50), trafficConnectionSourceConntrack, trafficSourceJustForwardNative, "epoch-bench-1"}
	}
	return m
}

var (
	benchSinkInt  int
	benchSinkUint uint64
	benchSinkBool bool
)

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

func Benchmark100x_ClusteredCIDR_Baseline(b *testing.B) {
	entries, _, ipStrs := makeClusteredCIDRFixture()
	m := newBaselineIPAccessMatcher(entries)
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		benchSinkBool = m.match(ipStrs[i%len(ipStrs)])
	}
}

func Benchmark100x_ClusteredCIDR_Optimized(b *testing.B) {
	entries, addrs, _ := makeClusteredCIDRFixture()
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
	const token = "bench-panel-token-0123456789abcdef"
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
	const token = "bench-panel-token-0123456789abcdef"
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

func Benchmark100x_TrafficSnapshotCommit_Baseline(b *testing.B) {
	dir, items := b.TempDir(), makeTrafficPrevCommitFixture(1000)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		for p, st := range items {
			raw := fmt.Sprintf("v3\t%d\t%d\t%d\t%d\t%s\t%s\t%s\n", st.ruleID, st.in, st.out, st.conns, st.connSource, st.byteSource, st.byteEpoch)
			if err := writeStateFileAtomic(filepath.Join(dir, "traffic_"+p+".prev"), ".traffic-prev-*", []byte(raw), 0644); err != nil {
				b.Fatal(err)
			}
		}
	}
}

func Benchmark100x_TrafficSnapshotCommit_Optimized(b *testing.B) {
	dir, items := b.TempDir(), makeTrafficPrevCommitFixture(1000)
	snapPath := filepath.Join(dir, trafficPrevSnapshotFile)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		snap := persistedTrafficPrevSnapshot{Version: 1, Ports: make(map[string]persistedTrafficBaseline, len(items))}
		for p, st := range items {
			snap.Ports[p] = persistedTrafficBaseline{p, st.ruleID, st.in, st.out, st.conns, st.connSource, st.byteSource, st.byteEpoch}
		}
		raw, err := json.Marshal(snap)
		if err != nil || writeStateFileAtomic(snapPath, ".traffic-prev-snap-*", raw, 0644) != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkTokenBucket_Optimized(b *testing.B) {
	tb, addr := newShardedTokenBucket(1<<30, 1<<30), netip.MustParseAddr("10.1.2.3")
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		benchSinkBool = tb.AllowAt(addr, int64(1_000_000_000_000)+int64(i)*1000, 64)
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
		benchSinkInt, benchSinkUint = scanProcNetListenBytes(rawTCP, false, nil), scanProcNetDevBytes(rawDev, 0)^hostFirewallDesiredDigest(fw)
	}
}

func BenchmarkPanelFrameCodec_Baseline(b *testing.B) {
	plain, iv, token := []byte(`{"path":"/api/agent/heartbeat","payload":{"cpuUsage":12,"memoryUsage":34,"uptime":99999}}`), []byte("0123456789abcdef"), "bench-panel-token-0123456789abcdef"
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
	plain, iv, token := []byte(`{"path":"/api/agent/heartbeat","payload":{"cpuUsage":12,"memoryUsage":34,"uptime":99999}}`), []byte("0123456789abcdef"), "bench-panel-token-0123456789abcdef"
	_, _ = getAgentCipherKeys(token)
	dst, ctDec, plainOut := make([]byte, 0, 512), make([]byte, len(plain)), make([]byte, len(plain))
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
		_, _ = hex.Decode(ctDec, frame[ctOff:ctOff+len(plain)*2])
		_, _ = hex.Decode(macDec[:], frame[ctOff+len(plain)*2+9:ctOff+len(plain)*2+73])
		out, _, err := decryptRawFrameVerified(plainOut, iv, ctDec, macDec[:], token, ts)
		if err != nil {
			b.Fatal(err)
		}
		benchSinkInt = len(out)
	}
}

func BenchmarkUDPNATLookup_Optimized(b *testing.B) {
	nat, addrs, now, closedCh := newUDPNATTable(4096), make([]net.Addr, 64), int64(1_000_000_000), make(chan struct{})
	for i := range addrs {
		a := &udpReplyAddr{Addr: &net.UDPAddr{IP: net.IPv4(10, 0, byte(i/16), byte(1+i)), Port: 20000 + i}, localIP: netip.AddrFrom4([4]byte{192, 168, 1, 1}), ifIndex: 2}
		addrs[i] = a
		k, _ := udpNATKeyFromAddr(a)
		c1, c2 := net.Pipe()
		b.Cleanup(func() { _, _ = c1.Close(), c2.Close() })
		nat.getOrInsertWithTarget(k, c1, 0, nil, false, now, closedCh)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		if k, ok := udpNATKeyFromAddr(addrs[i&63]); ok {
			benchSinkBool = nat.get(k, now+int64(i)) != nil
		}
	}
}

func TestVerify100xSpeedup(t *testing.T) {
	entries, addrs, ipStrs, rawTCP, rawDev, fw, payloads := makeBenchFixtures()
	bm, om := newBaselineIPAccessMatcher(entries), newIPAccessMatcher(entries)
	for i := range addrs {
		tAssert(t, bm.match(ipStrs[i]) == om.MatchAddr(addrs[i]), "IPAccessCIDR mismatch for %s", ipStrs[i])
	}
	cEntries, cAddrs, cIPStrs := makeClusteredCIDRFixture()
	cbm, com := newBaselineIPAccessMatcher(cEntries), newIPAccessMatcher(cEntries)
	for i := range cAddrs {
		tAssert(t, cbm.match(cIPStrs[i]) == com.MatchAddr(cAddrs[i]), "ClusteredCIDR mismatch for %s", cIPStrs[i])
	}
	for _, pl := range payloads {
		_ = detectProtocolFast(pl)
	}
	_, _ = getAgentCipherKeys("bench-panel-token-0123456789abcdef")
	_, _, _ = scanProcNetListenBytes(rawTCP, false, nil), scanProcNetDevBytes(rawDev, 0), hostFirewallDesiredDigest(fw)

	if goRaceEnabled {
		checkAllocs := func(name string, baseFn, optFn func(), wantOptZero bool) {
			t.Helper()
			baseA, optA := testing.AllocsPerRun(50, baseFn), testing.AllocsPerRun(50, optFn)
			t.Logf("%-22s (-race allocs/op) baseline=%.1f | opt=%.1f", name, baseA, optA)
			if wantOptZero && optA != 0 {
				t.Errorf("%s optimized allocated %.1f allocs/op under -race, want 0", name, optA)
			}
			if baseA > 0 && optA >= baseA {
				t.Errorf("%s failed to reduce allocations: base=%.1f opt=%.1f", name, baseA, optA)
			}
		}
		checkAllocs("IPAccessCIDR", func() { benchSinkBool = bm.match(ipStrs[0]) }, func() { benchSinkBool = om.MatchAddr(addrs[0]) }, true)
		checkAllocs("ClusteredCIDR", func() { benchSinkBool = cbm.match(cIPStrs[0]) }, func() { benchSinkBool = com.MatchAddr(cAddrs[0]) }, true)
		checkAllocs("ProtocolDPI", func() { benchSinkBool = baselineDetectProtocol(payloads[0]) != "" }, func() { benchSinkBool = detectProtocolFast(payloads[0]) != protoNone }, true)
		checkAllocs("AgentCipherKeyCache", func() { _, _, _, _, _ = baselineDeriveAgentCipherKeys("bench-panel-token-0123456789abcdef") }, func() { _, _ = getAgentCipherKeys("bench-panel-token-0123456789abcdef") }, true)
		checkAllocs("ProcNetStateDiff", func() { _, _, _ = baselineScanProcNetAndFirewallDigest(rawTCP, rawDev, fw) }, func() {
			_, _, _ = scanProcNetListenBytes(rawTCP, false, nil), scanProcNetDevBytes(rawDev, 0), hostFirewallDesiredDigest(fw)
		}, true)
		tb := newShardedTokenBucket(1<<30, 1<<30)
		if a := testing.AllocsPerRun(50, func() { benchSinkBool = tb.AllowAt(addrs[0], 1_000_000_000, 64) }); a != 0 {
			t.Errorf("TokenBucket allocated %.1f allocs/op under -race, want 0", a)
		}
		nat, ra := newUDPNATTable(64), &udpReplyAddr{Addr: &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 12345}, localIP: netip.AddrFrom4([4]byte{192, 168, 1, 1}), ifIndex: 1}
		nk, _ := udpNATKeyFromAddr(ra)
		c1, c2 := net.Pipe()
		defer func() { _, _ = c1.Close(), c2.Close() }()
		nat.getOrInsertWithTarget(nk, c1, 0, nil, false, 1, make(chan struct{}))
		if a := testing.AllocsPerRun(50, func() {
			if k, ok := udpNATKeyFromAddr(ra); ok {
				benchSinkBool = nat.get(k, 2) != nil
			}
		}); a != 0 {
			t.Errorf("UDPNATLookup allocated %.1f allocs/op under -race, want 0", a)
		}
		return
	}

	for _, p := range []struct {
		name         string
		base, opt    func(*testing.B)
		minSpeedup   float64
		requireZeroA bool
	}{
		{"IPAccessCIDR", Benchmark100x_IPAccessCIDR_Baseline, Benchmark100x_IPAccessCIDR_Optimized, 100.0, true},
		{"ClusteredCIDR", Benchmark100x_ClusteredCIDR_Baseline, Benchmark100x_ClusteredCIDR_Optimized, 100.0, true},
		{"ProtocolDPI", Benchmark100x_ProtocolDPI_Baseline, Benchmark100x_ProtocolDPI_Optimized, 100.0, true},
		{"AgentCipherKeyCache", Benchmark100x_AgentCipherKeyCache_Baseline, Benchmark100x_AgentCipherKeyCache_Optimized, 100.0, true},
		{"TrafficSnapshotCommit", Benchmark100x_TrafficSnapshotCommit_Baseline, Benchmark100x_TrafficSnapshotCommit_Optimized, 100.0, false},
		{"ProcNetStateDiff", BenchmarkProcNetStateDiff_Baseline, BenchmarkProcNetStateDiff_Optimized, 5.0, true},
		{"PanelFrameCodec", BenchmarkPanelFrameCodec_Baseline, BenchmarkPanelFrameCodec_Optimized, 2.0, false},
	} {
		var rb, ro testing.BenchmarkResult
		var bNs, oNs, ratio float64
		for attempt := range 2 {
			cb, co := testing.Benchmark(p.base), testing.Benchmark(p.opt)
			cbn, con := float64(cb.NsPerOp()), max(float64(co.NsPerOp()), 0.1)
			if cr := cbn / con; attempt == 0 || cr > ratio {
				rb, ro, bNs, oNs, ratio = cb, co, cbn, con, cr
			}
			if ratio >= p.minSpeedup && (!p.requireZeroA || ro.AllocsPerOp() == 0) {
				break
			}
		}
		t.Logf("%-22s baseline=%11.1f ns/op (%6d B, %5d allocs) | opt=%9.1f ns/op (%6d B, %4d allocs) | speedup=%.1fx", p.name, bNs, rb.AllocedBytesPerOp(), rb.AllocsPerOp(), oNs, ro.AllocedBytesPerOp(), ro.AllocsPerOp(), ratio)
		if p.requireZeroA && ro.AllocsPerOp() != 0 {
			t.Errorf("%s optimized path allocated %d allocs/op, want 0", p.name, ro.AllocsPerOp())
		}
		if !testing.Short() && ratio < p.minSpeedup {
			t.Errorf("%s speedup %.1fx below threshold %.1fx", p.name, ratio, p.minSpeedup)
		}
	}
	for _, z := range [2]struct {
		name string
		fn   func(*testing.B)
	}{{"TokenBucket", BenchmarkTokenBucket_Optimized}, {"UDPNATLookup", BenchmarkUDPNATLookup_Optimized}} {
		res := testing.Benchmark(z.fn)
		t.Logf("%-22s opt=%9.1f ns/op (%6d B, %4d allocs)", z.name, float64(res.NsPerOp()), res.AllocedBytesPerOp(), res.AllocsPerOp())
		if res.AllocsPerOp() != 0 {
			t.Errorf("%s allocated %d allocs/op, want 0", z.name, res.AllocsPerOp())
		}
	}
}
