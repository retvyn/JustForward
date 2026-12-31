package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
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

func TestBugPropTrafficCounterRestartMonotonicity(t *testing.T) {
	type sample struct {
		ruleID           int
		in, out, conns   uint64
		src, epoch, cSrc string
		freshConn        bool
	}
	sources := []string{"", "native-nft-v1", "iptables-v1", trafficSourceGostNative, trafficSourceGuardNative}
	connSources := []string{trafficConnectionSourceConntrack, trafficConnectionSourceProcessNFT, trafficSourceGostNative, trafficSourceGuardNative}
	epochs := []string{"", strings.Repeat("1", 64), strings.Repeat("2", 64)}

	propCheck(t, "traffic-restart-monotonicity", 150,
		func(r *propRNG) []sample {
			n, seq := r.IntRange(2, 14), make([]sample, 0, 14)
			var curIn, curOut, curConn uint64
			curRule, curSrc, curEp, curCSrc := r.IntRange(1, 3), sources[r.Intn(len(sources))], epochs[r.Intn(len(epochs))], connSources[r.Intn(len(connSources))]
			for range n {
				if r.Intn(4) == 0 {
					curIn, curOut, curConn, curEp = r.Uint64()%500, r.Uint64()%500, r.Uint64()%20, epochs[r.Intn(len(epochs))]
				} else {
					curIn, curOut, curConn = curIn+r.Uint64()%50000, curOut+r.Uint64()%50000, curConn+r.Uint64()%50
				}
				if r.Intn(5) == 0 {
					curRule = r.IntRange(1, 3)
				}
				if r.Intn(5) == 0 {
					curSrc, curCSrc = sources[r.Intn(len(sources))], connSources[r.Intn(len(connSources))]
				}
				seq = append(seq, sample{curRule, curIn, curOut, curConn, curSrc, curEp, curCSrc, r.Intn(4) == 0})
			}
			return seq
		},
		shrinkSlice[sample],
		func(seq []sample) error {
			var prev trafficPrevState
			var cumIn, cumOut uint64
			for i, s := range seq {
				dIn, dOut, reset := trafficByteDeltas(prev, s.ruleID, trafficCounters{In: s.in, Out: s.out}, s.src, s.epoch)
				if dIn > s.in || dOut > s.out || cumIn+dIn < cumIn || cumOut+dOut < cumOut {
					return fmt.Errorf("step %d: invalid delta (%d,%d)", i, dIn, dOut)
				}
				if prev.ruleID == s.ruleID && prev.byteSource == s.src && prev.byteEpoch == s.epoch && s.in >= prev.in && s.out >= prev.out && (reset || dIn != s.in-prev.in || dOut != s.out-prev.out) {
					return fmt.Errorf("step %d: monotonic delta mismatch", i)
				}
				cumIn, cumOut = cumIn+dIn, cumOut+dOut
				st := localRuleState{Port: "18080", RuleID: s.ruleID, ForwardType: "iptables"}
				if s.freshConn {
					markFreshProcessConnectionCounter(18080, st.RuleID)
				}
				deltaC, normSrc, storedTotal := prepareConnectionCounterBaseline(st, prev, s.conns, s.cSrc)
				if deltaC > s.conns {
					return fmt.Errorf("step %d: conn delta %d > %d", i, deltaC, s.conns)
				}
				prev = trafficPrevState{s.ruleID, s.in, s.out, storedTotal, normSrc, s.src, s.epoch}
			}
			return nil
		})
}

func TestBugPropProtocolNarrowingAndDisjointPortIsolation(t *testing.T) {
	protos := []string{"tcp", "udp", "tcp+udp", "all", "", "TCP", "UDP", "TCP+UDP"}
	propCheck(t, "protocol-overlap-algebra", 200,
		func(r *propRNG) [2]string { return [2]string{protos[r.Intn(len(protos))], protos[r.Intn(len(protos))]} }, nil,
		func(p [2]string) error {
			ab, ba, na, nb := runtimeProtocolsOverlap(p[0], p[1]), runtimeProtocolsOverlap(p[1], p[0]), normalizeRuntimeProtocol(p[0]), normalizeRuntimeProtocol(p[1])
			if ab != ba || !runtimeProtocolsOverlap(p[0], p[0]) || ab != (na == nb || na == "both" || nb == "both") {
				return fmt.Errorf("overlap algebra failed for %v", p)
			}
			lanes := runtimeProtocols(p[0])
			if (na == "tcp" || na == "udp") && (len(lanes) != 1 || lanes[0] != na) || (na == "both" && len(lanes) != 2) {
				return fmt.Errorf("lanes(%q)=%v", p[0], lanes)
			}
			return nil
		})

	protocolGuardMu.Lock()
	origGuards := protocolGuards
	protocolGuards = map[string]*protocolGuardServer{
		"1:19999": newProtocolGuardServer(guardRule{RuleID: 1, ListenPort: 19999, Protocol: "tcp"}),
		"2:19999": newProtocolGuardServer(guardRule{RuleID: 2, ListenPort: 19999, Protocol: "udp"}),
	}
	protocolGuardMu.Unlock()
	t.Cleanup(func() {
		protocolGuardMu.Lock()
		for _, g := range protocolGuards {
			g.close()
		}
		protocolGuards = origGuards
		protocolGuardMu.Unlock()
	})
	stopProtocolGuardsBlockingPort(19999, "tcp")
	protocolGuardMu.Lock()
	_, hasTCP := protocolGuards["1:19999"]
	_, hasUDP := protocolGuards["2:19999"]
	protocolGuardMu.Unlock()
	tAssert(t, !hasTCP && hasUDP, "expected only tcp stopped: tcp=%v udp=%v", hasTCP, hasUDP)
}

func TestBugPropFirewallLifecycleAndMultiInstanceIsolation(t *testing.T) {
	propCheck(t, "firewall-digest-and-public-listen", 120,
		func(r *propRNG) []hostFirewallPortSpec {
			out := make([]hostFirewallPortSpec, r.IntRange(1, 20))
			for i := range out {
				out[i] = hostFirewallPortSpec{Proto: r.PickString("tcp", "udp"), Port: r.IntRange(1024, 65000)}
			}
			return out
		},
		shrinkSlice[hostFirewallPortSpec],
		func(specs []hostFirewallPortSpec) error {
			d1 := hostFirewallDesiredDigest(specs)
			if d1 != hostFirewallDesiredDigest(slices.Clone(specs)) {
				return fmt.Errorf("non-deterministic digest")
			}
			mut := slices.Clone(specs)
			mut[0].Port = (mut[0].Port % 64000) + 1025
			if mut[0].Port == specs[0].Port {
				mut[0].Port++
			}
			if hostFirewallDesiredDigest(mut) == d1 {
				return fmt.Errorf("digest collision")
			}
			p := specs[0].Port
			for _, lb := range [3]string{fmt.Sprintf("127.0.0.1:%d", p), fmt.Sprintf("[::1]:%d", p), fmt.Sprintf("localhost:%d", p)} {
				if _, ok := extractPublicListenPort(lb); ok {
					return fmt.Errorf("loopback %q treated public", lb)
				}
			}
			for _, pub := range [3]string{fmt.Sprintf(":%d", p), fmt.Sprintf("0.0.0.0:%d", p), fmt.Sprintf("[::]:%d", p)} {
				if got, ok := extractPublicListenPort(pub); !ok || got != p {
					return fmt.Errorf("public %q -> (%d,%v)", pub, got, ok)
				}
			}
			return nil
		})
}

func TestBugPropUDPReplyStickySourceSymmetry(t *testing.T) {
	type udpTuple struct {
		rip, lip     [4]byte
		rport, ifIdx int
	}
	propCheck(t, "udp-reply-sticky-symmetry", 150,
		func(r *propRNG) [2]udpTuple {
			mk := func() udpTuple {
				return udpTuple{[4]byte{10, byte(r.Intn(4)), byte(r.Intn(4)), byte(1 + r.Intn(10))}, [4]byte{192, 168, byte(r.Intn(3)), byte(1 + r.Intn(4))}, r.IntRange(1024, 65000), r.IntRange(1, 4)}
			}
			return [2]udpTuple{mk(), mk()}
		}, nil,
		func(p [2]udpTuple) error {
			toA := func(u udpTuple) net.Addr {
				return &udpReplyAddr{&net.UDPAddr{IP: net.IP(u.rip[:]), Port: u.rport}, netip.AddrFrom4(u.lip), u.ifIdx}
			}
			k1, ok1 := udpNATKeyFromAddr(toA(p[0]))
			k2, ok2 := udpNATKeyFromAddr(toA(p[1]))
			if !ok1 || !ok2 || (p[0] == p[1]) != (k1 == k2) {
				return fmt.Errorf("key bijection failed: %+v vs %+v", k1, k2)
			}
			return nil
		})

	nat, now, closedCh := newUDPNATTable(16), time.Now().UnixNano(), make(chan struct{})
	kA, kB := udpNATKey{remoteIP: netip.MustParseAddr("10.0.0.1"), remotePort: 10001}, udpNATKey{remoteIP: netip.MustParseAddr("10.0.0.2"), remotePort: 10002}
	cA1, cA2 := net.Pipe()
	cB1, cB2 := net.Pipe()
	defer func() { _, _, _, _ = cA1.Close(), cA2.Close(), cB1.Close(), cB2.Close() }()
	sA, insA, _ := nat.getOrInsertWithTarget(kA, cA1, 0, nil, false, now, closedCh)
	sB, insB, _ := nat.getOrInsertWithTarget(kB, cB1, 0, nil, false, now+1, closedCh)
	tAssert(t, insA && insB && sA != nil && sB != nil && nat.get(kB, now+2) == sB && (kA.shard() == kB.shard() || nat.get(kA, now+2) == sA), "udpNATTable")
}

func TestBugPropTCPingGateHysteresisAndCumulativeMonotonicity(t *testing.T) {
	type probeObs struct {
		latencyMs, count, succ, stepSec int
		timeout                         bool
	}
	propCheck(t, "tcping-gate-monotonicity", 80,
		func(r *propRNG) []probeObs {
			out := make([]probeObs, r.IntRange(3, 12))
			for i := range out {
				cnt, to := r.IntRange(1, 4), r.Intn(4) == 0
				succ := cnt
				if to {
					succ = 0
				} else if r.Bool() {
					succ = r.IntRange(1, cnt)
				}
				out[i] = probeObs{r.IntRange(5, 300), cnt, succ, r.IntRange(1, 45), to}
			}
			return out
		},
		shrinkSlice[probeObs],
		func(obs []probeObs) error {
			g, now, lastTot, lastSuc := newTCPingReportGate(), time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC), 0, 0
			for i, o := range obs {
				now = now.Add(time.Duration(o.stepSec) * time.Second)
				plan := g.plan([]map[string]any{{"ruleId": 10, "probeKey": "rule:10", "targetIp": "1.1.1.1", "targetPort": 443, "method": "tcp", "probeCount": o.count, "probeSuccesses": o.succ, "latencyMs": o.latencyMs, "isTimeout": o.timeout}}, nil, nil, true, now)
				if len(plan.results) != 1 {
					return fmt.Errorf("step %d: dropped result", i)
				}
				tot, suc := tcpingFieldInt(plan.results[0], "probeTotalCount"), tcpingFieldInt(plan.results[0], "probeTotalSuccesses")
				if tot != lastTot+o.count || suc != lastSuc+o.succ || suc > tot {
					return fmt.Errorf("step %d: counter mismatch", i)
				}
				lastTot, lastSuc = tot, suc
				g.commit(plan)
			}
			return nil
		})

	g, t0 := newTCPingReportGate(), time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	mkRep := func(ms int) []map[string]any {
		return []map[string]any{{"ruleId": 1, "probeKey": "r1", "probeCount": 1, "probeSuccesses": 1, "latencyMs": ms, "isTimeout": false}}
	}
	g.commit(g.plan(mkRep(150), nil, nil, false, t0))
	tAssert(t, len(g.plan(mkRep(148), nil, nil, false, t0.Add(5*time.Second)).results) == 0, "steady suppress")
	tAssert(t, len(g.plan(mkRep(30), nil, nil, false, t0.Add(10*time.Second)).results) == 1, "downward spike report")

	propCheck(t, "forward-group-health-hysteresis", 80,
		func(r *propRNG) []bool {
			seq := make([]bool, r.IntRange(4, 20))
			for i := range seq {
				seq[i] = r.Bool()
			}
			return seq
		},
		shrinkSlice[bool],
		func(timeouts []bool) error {
			gate, now := &forwardGroupHealthDecisionGate{states: map[string]forwardGroupHealthDecisionState{}}, time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
			if st, pend := gate.observe("g1", false, 30, 40, now); st != "healthy" || pend {
				return fmt.Errorf("init (%q,%v)", st, pend)
			}
			if st, pend := gate.observe("g1", true, 30, 40, now.Add(5*time.Second)); st != "healthy" || !pend {
				return fmt.Errorf("early flip (%q,%v)", st, pend)
			}
			if st, pend := gate.observe("g1", false, 30, 40, now.Add(10*time.Second)); st != "healthy" || pend {
				return fmt.Errorf("recovery (%q,%v)", st, pend)
			}
			for i, to := range timeouts {
				if st, _ := gate.observe("g1", to, 30, 40, now.Add(time.Duration(25+i*10)*time.Second)); st != "healthy" && st != "unhealthy" && st != "unknown" {
					return fmt.Errorf("invalid state %q", st)
				}
			}
			return nil
		})
}

func TestBugPropOutOfOrderActionHandoffAndSerialLocks(t *testing.T) {
	propCheck(t, "action-generation-order", 200,
		func(r *propRNG) [3]action {
			mk := func() action {
				return action{ConfigRevision: int64(r.IntRange(0, 5)), IssuedAt: int64(r.IntRange(0, 5))}
			}
			return [3]action{mk(), mk(), mk()}
		}, nil,
		func(g [3]action) error {
			if compareActionGeneration(g[0], g[0]) != 0 || compareActionGeneration(g[0], g[1]) != -compareActionGeneration(g[1], g[0]) ||
				(compareActionGeneration(g[0], g[1]) >= 0 && compareActionGeneration(g[1], g[2]) >= 0 && compareActionGeneration(g[0], g[2]) < 0) {
				return fmt.Errorf("weak order violated: %+v", g)
			}
			return nil
		})

	buf := &actionIngressBuffer{}
	older, newer := actionJob{action: action{RuleID: 7, SourcePort: 9000, Op: "apply", ConfigRevision: 1, IssuedAt: 100}}, actionJob{action: action{RuleID: 7, SourcePort: 9000, Op: "apply", ConfigRevision: 2, IssuedAt: 200}}
	_, r1 := buf.push(older)
	_, r2 := buf.push(newer)
	_, r3 := buf.push(older)
	got, ok := buf.pop()
	tAssert(t, r1 == nil && r2 != nil && r2.action.ConfigRevision == 1 && r3 != nil && r3.action.ConfigRevision == 1 && ok && got.action.ConfigRevision == 2, "ingress buffer coalescing")

	keysPool, doneCh := []string{"port:8080", "rule:1", "service:gost", "port:8081", "rule:2"}, make(chan struct{})
	go func() {
		var wg sync.WaitGroup
		for g := range 8 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				rng := newPropRNG(fmt.Sprintf("serial-lock-%d", id))
				for range 40 {
					acquireActionSerialLocks([]string{keysPool[rng.Intn(len(keysPool))], keysPool[rng.Intn(len(keysPool))], keysPool[rng.Intn(len(keysPool))]})()
				}
			}(g)
		}
		wg.Wait()
		close(doneCh)
	}()
	select {
	case <-doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("acquireActionSerialLocks deadlocked")
	}

	var committed, rolledBack atomic.Bool
	upstream := newActionJobResult()
	upstream.setFinalizers(func() { committed.Store(true) }, func() { rolledBack.Store(true) })
	upstream.addDependent()
	upstream.complete(true)
	isOlderAction(action{RuleID: 44, SourcePort: 14444, Op: "apply", ConfigRevision: 2, IssuedAt: 2000}, true)
	resolveFinalActionJobOutcome(actionJob{action: action{RuleID: 44, SourcePort: 14444, Op: "apply", ConfigRevision: 1, IssuedAt: 1000}, resultPrereqs: []*actionJobResult{upstream}})
	tAssert(t, committed.Load() && !rolledBack.Load(), "superseded dependent rollback")
}

func TestBugPropDNSCacheBoundingAndSingleflight(t *testing.T) {
	origLookup := lookupNetworkTargetIPs
	t.Cleanup(func() {
		lookupNetworkTargetIPs = origLookup
		metricsRuntime.dnsMu.Lock()
		metricsRuntime.dnsCache, metricsRuntime.dnsCalls = map[string]networkTargetDNSCacheEntry{}, map[string]*networkTargetDNSCall{}
		metricsRuntime.dnsMu.Unlock()
	})

	lookupNetworkTargetIPs = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("203.0.113.5")}}, nil
	}
	for i := range networkTargetDNSCacheMaxEntries + 150 {
		_ = resolveNetworkTargetIPs(fmt.Sprintf("flood-%d.example.test", i), time.Second)
	}
	metricsRuntime.dnsMu.Lock()
	cacheLen := len(metricsRuntime.dnsCache)
	metricsRuntime.dnsMu.Unlock()
	tAssert(t, cacheLen <= networkTargetDNSCacheMaxEntries, "DNS cache=%d", cacheLen)

	var lookupCalls atomic.Int32
	gate := make(chan struct{})
	lookupNetworkTargetIPs = func(context.Context, string) ([]net.IPAddr, error) {
		lookupCalls.Add(1)
		<-gate
		return []net.IPAddr{{IP: net.ParseIP("198.51.100.9")}}, nil
	}
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ips := resolveNetworkTargetIPs("singleflight.example.test", 2*time.Second); len(ips) != 1 || ips[0] != "198.51.100.9" {
				t.Errorf("singleflight ips=%v", ips)
			}
		}()
	}
	time.Sleep(30 * time.Millisecond)
	close(gate)
	wg.Wait()
	tAssert(t, lookupCalls.Load() == 1, "expected 1 DNS lookup, got %d", lookupCalls.Load())
}

func TestBugPropZeroAllocProcAndConntrackEquivalence(t *testing.T) {
	propCheck(t, "proc-net-listen-equivalence", 100,
		func(r *propRNG) []byte {
			var sb strings.Builder
			sb.WriteString("  sl  local_address rem_address   st tx_queue rx_queue\n")
			for i := range r.IntRange(1, 25) {
				remPort := 0
				if r.Bool() {
					remPort = r.IntRange(1, 65535)
				}
				fmt.Fprintf(&sb, " %3d: 00000000:%04X 00000000:%04X %s 00000000:00000000\n", i, r.IntRange(1, 65535), remPort, r.PickString("0A", "01", "07", "06", "0a"))
			}
			return []byte(sb.String())
		}, nil,
		func(raw []byte) error {
			for _, isUDP := range [2]bool{false, true} {
				var got, want []uint16
				gotCount := scanProcNetListenBytes(raw, isUDP, func(p uint16) { got = append(got, p) })
				for i, line := range strings.Split(string(raw), "\n") {
					f := strings.Fields(line)
					if i == 0 || len(f) < 4 {
						continue
					}
					if !isUDP {
						if strings.ToUpper(f[3]) != "0A" {
							continue
						}
					} else if rp := strings.Split(f[2], ":"); len(rp) != 2 {
						continue
					} else if rv, err := strconv.ParseUint(rp[1], 16, 16); err != nil || rv != 0 {
						continue
					}
					if parts := strings.Split(f[1], ":"); len(parts) == 2 {
						if p, err := strconv.ParseUint(parts[1], 16, 16); err == nil && p > 0 {
							want = append(want, uint16(p))
						}
					}
				}
				if gotCount != len(want) || !slices.Equal(got, want) {
					return fmt.Errorf("isUDP=%v mismatch", isUDP)
				}
			}
			return nil
		})

	propCheck(t, "proc-dev-stat-mem-conntrack-equivalence", 100,
		func(r *propRNG) [4]uint64 {
			return [4]uint64{r.Uint64() % 1e9, r.Uint64() % 1e9, r.Uint64() % 1e8, r.Uint64() % 1e8}
		}, nil,
		func(v [4]uint64) error {
			dev := fmt.Sprintf("Inter-|\n face |bytes\n  lo: %d 0 0 0 0 0 0 0 %d 0\n eth0: %d 1 0 0 0 0 0 0 %d 1\n", v[0], v[1], v[2], v[3])
			ct, ok := scanProcStatCPUBytes(fmt.Appendf(nil, "cpu  %d %d %d %d 0 0 0 0\n", v[0], v[1], v[2], v[3]))
			tot, avail := scanProcMeminfoBytes(fmt.Appendf(nil, "MemTotal:       %d kB\nMemAvailable:   %d kB\n", v[0]/1024+1, v[1]/1024+1))
			fl, fok := scanConntrackLineBytes(fmt.Appendf(nil, "ipv4 2 tcp 6 100 ESTABLISHED src=203.0.113.5 dst=10.0.0.1 sport=44444 dport=8080 bytes=%d src=10.0.0.1 dst=203.0.113.5 sport=8080 dport=44444 bytes=%d", v[2], v[3]))
			if scanProcNetDevBytes([]byte(dev), 0) != v[2] || scanProcNetDevBytes([]byte(dev), 8) != v[3] ||
				!ok || ct.Total != v[0]+v[1]+v[2]+v[3] || ct.Idle != v[3] ||
				tot != (v[0]/1024+1)*1024 || avail != (v[1]/1024+1)*1024 ||
				!fok || fl.proto != 6 || fl.dport != 8080 || fl.sport != 44444 || fl.inBytes != v[2] || fl.outBytes != v[3] || !fl.accounting || fl.src != netip.MustParseAddr("203.0.113.5") {
				return fmt.Errorf("proc/conntrack mismatch")
			}
			return nil
		})
}

func TestBugPropShardedTokenBucketAndCIDRMatcherEquivalence(t *testing.T) {
	type cidrCase struct {
		entries []string
		probes  []netip.Addr
	}
	propCheck(t, "cidr-matcher-equivalence", 120,
		func(r *propRNG) cidrCase {
			entries, probes := make([]string, r.IntRange(1, 24)), make([]netip.Addr, 10)
			for i := range entries {
				if r.Bool() {
					entries[i] = r.Prefix().String()
				} else {
					entries[i] = r.Addr().String()
				}
			}
			for i := range probes {
				probes[i] = r.Addr()
			}
			return cidrCase{entries, probes}
		}, nil,
		func(tc cidrCase) error {
			m := newIPAccessMatcher(tc.entries)
			for _, a := range tc.probes {
				if m.MatchAddr(a) != baselineIPAccessMatch(tc.entries, a.String()) {
					return fmt.Errorf("addr %s mismatch", a)
				}
			}
			return nil
		})

	type tbCase struct{ rate, burst, cost, startNs int64 }
	propCheck(t, "token-bucket-gcra-invariants", 150,
		func(r *propRNG) tbCase {
			rate, burst, startNs := int64(r.IntRange(100, 10_000_000)), int64(r.IntRange(64, 1_000_000)), int64(1_000_000_000_000)
			if r.Intn(10) == 0 {
				startNs = math.MaxInt64 - int64(time.Minute)
			}
			return tbCase{rate, burst, int64(r.IntRange(1, int(min(burst, 100000)))), startNs}
		}, nil,
		func(tc tbCase) error {
			tb, addr := newShardedTokenBucket(tc.rate, tc.burst), netip.MustParseAddr("10.0.0.1")
			if !tb.AllowAt(addr, tc.startNs, tc.cost) {
				return fmt.Errorf("idle bucket rejected cost=%d <= burst=%d", tc.cost, tc.burst)
			}
			admitted := tc.cost
			for range 64 {
				if !tb.AllowAt(addr, tc.startNs, tc.cost) {
					break
				}
				admitted += tc.cost
			}
			if admitted > tc.burst+tc.cost {
				return fmt.Errorf("burst exceeded: %d > %d", admitted, tc.burst+tc.cost)
			}
			return nil
		})
}

func TestBugPropProxyProtocolV1StrictParityCEX6(t *testing.T) {
	type p1Case struct {
		v6         bool
		src, dst   netip.Addr
		sport, dpt int
	}
	propCheck(t, "proxy-v1-valid-roundtrip", 150,
		func(r *propRNG) p1Case {
			v6 := r.Bool()
			var src, dst netip.Addr
			if v6 {
				var a, b [16]byte
				a[0], a[1], b[0], b[1] = 0x20, 0x01, 0x20, 0x01
				for i := 2; i < 16; i++ {
					a[i], b[i] = byte(r.Intn(256)), byte(r.Intn(256))
				}
				src, dst = netip.AddrFrom16(a), netip.AddrFrom16(b)
			} else {
				src = netip.AddrFrom4([4]byte{10, byte(r.Intn(256)), byte(r.Intn(256)), byte(1 + r.Intn(254))})
				dst = netip.AddrFrom4([4]byte{192, 168, byte(r.Intn(256)), byte(1 + r.Intn(254))})
			}
			return p1Case{v6, src, dst, r.IntRange(1, 65535), r.IntRange(1, 65535)}
		}, nil,
		func(tc p1Case) error {
			fam := "TCP4"
			if tc.v6 {
				fam = "TCP6"
			}
			hdr := fmt.Sprintf("PROXY %s %s %s %d %d\r\n", fam, tc.src, tc.dst, tc.sport, tc.dpt)
			info, rem, ok, err := consumeProxyProtocolV1(append([]byte(hdr), "PAYLOAD"...))
			rebuilt := buildProxyProtocol(1, info, nil, nil, nil)
			if err != nil || !ok || string(rem) != "PAYLOAD" || info.SourceIP != tc.src.String() || info.DestIP != tc.dst.String() || info.SourcePort != tc.sport || info.DestPort != tc.dpt || string(rebuilt) != hdr || bytes.Contains(rebuilt, []byte("UNKNOWN")) {
				return fmt.Errorf("v1 roundtrip failed for %q", hdr)
			}
			return nil
		})

	for _, raw := range []string{
		"PROXY TCP4 1.2.3.4 5.6.7.8 0 443\r\n", "PROXY TCP4 1.2.3.4 5.6.7.8 080 443\r\n", "PROXY TCP4 1.2.3.4 5.6.7.8 65536 443\r\n",
		"PROXY TCP4 2001:db8::1 5.6.7.8 1234 443\r\n", "PROXY TCP6 1.2.3.4 2001:db8::2 1234 443\r\n",
		"PROXY TCP6 ::ffff:1.2.3.4 2001:db8::2 1234 443\r\n", "PROXY TCP6 fe80::1%eth0 2001:db8::2 1234 443\r\n",
		"PROXY TCP4 1.2.3.4  5.6.7.8 1234 443\r\n", "PROXY TCP4\t1.2.3.4 5.6.7.8 1234 443\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 1234 443 \r\n", "PROXY TCP4 not-an-ip 5.6.7.8 1234 443\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 1234 443\n", "PROXY UNKNOWN" + strings.Repeat(" ", 100) + "\r\n",
		"PROXY UNKNOWN\x01\r\n", "PROXY TCP4 1.2.3.4 5.6.7.8 1234\r\n", "PROXY ",
	} {
		_, _, _, err := consumeProxyProtocol([]byte(raw))
		tAssert(t, err != nil, "strict PROXY v1 accepted %q", raw)
	}
	tAssert(t, buildProxyProtocol(1, proxyProtocolInfo{SourceIP: "bad-ip", SourcePort: 1234, DestIP: "1.2.3.4", DestPort: 443}, nil, nil, nil) == nil, "invalid SourceIP must return nil")

	c1, c2 := net.Pipe()
	defer func() { _, _ = c1.Close(), c2.Close() }()
	start := time.Now()
	_, _, _, err := consumeProxyProtocolFromConn(c1, []byte("PROXY BAD\tHEADER"), 2*time.Second)
	tAssert(t, err != nil && time.Since(start) <= 500*time.Millisecond, "expected fast-fail on bad v1 prefix")
}

func TestBugPropClusteredCIDRTrieAndConntrackBitmapEquivalence(t *testing.T) {
	entries := make([]string, 0, 520)
	for i := range 256 {
		entries = append(entries, fmt.Sprintf("10.%d.%d.0/22", i/4, (i%4)*16), fmt.Sprintf("2001:db8:%x:%x::/60", i/16, i%16))
	}
	entries = append(entries, "198.51.100.7/32", "2001:db8:ffff::1/128")
	fast, base := newIPAccessMatcher(entries), newBaselineIPAccessMatcher(entries)
	for _, s := range []string{"10.0.0.1", "10.0.3.255", "10.0.4.1", "10.63.51.9", "10.255.255.254", "::ffff:10.0.0.1", "::ffff:198.51.100.7", "::ffff:198.51.100.8", "2001:db8:0:0::1", "2001:db8:f:f::abcd", "2001:db8:10::1", "2001:db8:ffff::1"} {
		tAssert(t, fast.MatchAddr(netip.MustParseAddr(s)) == base.match(s), "clustered CIDR %s", s)
	}
	tAssert(t, newIPAccessMatcher([]string{"0.0.0.0/0"}).MatchAddr(netip.MustParseAddr("1.2.3.4")) && newIPAccessMatcher([]string{"::/0"}).MatchAddr(netip.MustParseAddr("2001:db8::1")), "/0 catch-all")

	type ctCase struct {
		lines []string
		ports []int
	}
	propCheck(t, "conntrack-bitmap-equivalence", 80,
		func(r *propRNG) ctCase {
			ports, dpPool := []int{8080, 9090, 443, 5300}, [6]int{8080, 9090, 443, 5300, 12345, 54321}
			lines := make([]string, 0, 42)
			for range r.IntRange(5, 40) {
				proto, pnum := r.PickString("tcp", "udp"), 6
				if proto == "udp" {
					pnum = 17
				}
				dp, sp := dpPool[r.Intn(len(dpPool))], r.IntRange(1024, 65000)
				if r.Bool() {
					lines = append(lines, fmt.Sprintf("ipv4 2 %s %d 100 ESTABLISHED src=203.0.113.5 dst=10.0.0.1 sport=%d dport=%d bytes=100 src=10.0.0.1 dst=203.0.113.5 sport=%d dport=%d bytes=200", proto, pnum, sp, dp, dp, sp))
				} else {
					lines = append(lines, fmt.Sprintf("ipv6 10 %s %d 100 src=2001:db8::5 dst=2001:db8::1 sport=%d dport=%d bytes=300 src=2001:db8::1 dst=2001:db8::5 sport=%d dport=%d bytes=400", proto, pnum, sp, dp, dp, sp))
				}
			}
			return ctCase{append(lines, "malformed garbage line", "ipv4 2 icmp 1 30 src=1.1.1.1 dst=2.2.2.2"), ports}
		}, nil,
		func(tc ctCase) error {
			var mask [65536]uint8
			want, got := map[uint16]map[conntrackTupleKey]struct{}{}, map[uint16]map[conntrackTupleKey]struct{}{}
			for _, p := range tc.ports {
				mask[p] = 3
			}
			scanConntrackConnectionsBitmap(strings.NewReader(strings.Join(tc.lines, "\n")+"\n"), &mask, nil, got)
			for _, l := range tc.lines {
				fl, ok := scanConntrackLineBytes([]byte(l))
				pbit := uint8(1)
				if fl.proto == 17 {
					pbit = 2
				}
				if !ok || mask[fl.dport]&pbit == 0 {
					continue
				}
				if want[fl.dport] == nil {
					want[fl.dport] = map[conntrackTupleKey]struct{}{}
				}
				want[fl.dport][conntrackTupleKey{fl.proto, fl.src, fl.dst, fl.sport, fl.dport}] = struct{}{}
			}
			for _, p := range tc.ports {
				if len(got[uint16(p)]) != len(want[uint16(p)]) {
					return fmt.Errorf("port %d count mismatch", p)
				}
			}
			if len(got) > len(want) {
				return fmt.Errorf("extra ports in bitmap map")
			}
			return nil
		})
}

func TestBugPropFailoverStickyActiveIndexCEX7AndSockmapGuardSignature(t *testing.T) {
	_, p1, _ := startEchoTCPServer(t, "")
	_, p2, _ := startEchoTCPServer(t, "")
	_, p3, _ := startEchoTCPServer(t, "")
	srcPort := pickFreePort(t, "tcp")
	prevDir := persistentFailoverDir
	persistentFailoverDir = t.TempDir()
	defer func() { stopFailoverProxy(777, srcPort); persistentFailoverDir = prevDir }()

	spec1 := failoverSpec{Enabled: true, ListenPort: srcPort, BindAddress: "127.0.0.1", Protocol: "tcp", Strategy: "fallback", AutoFailback: false, FailoverSeconds: 60, RecoverSeconds: 60, Targets: []failoverTarget{{"127.0.0.1", p1}, {"127.0.0.1", p2}}}
	var msg actionMessage
	tAssert(t, startFailoverProxy(777, srcPort, spec1, &msg), "initial failover: %s", msg.msg)
	failoverMu.Lock()
	fp := failoverProxies[failoverID(777, srcPort)]
	fp.mu.Lock()
	fp.activeIndex, fp.targetHealth[0], fp.targetHealth[1] = 1, true, true
	fp.mu.Unlock()
	failoverMu.Unlock()

	spec2 := spec1
	spec2.Targets = []failoverTarget{{"127.0.0.1", p1}, {"127.0.0.1", p3}, {"127.0.0.1", p2}}
	ok := startFailoverProxy(777, srcPort, spec2, &msg)
	fp.mu.Lock()
	gotIdx, gotPort := fp.activeIndex, fp.spec.Targets[fp.activeIndex].TargetPort
	fp.mu.Unlock()
	tAssert(t, ok && gotIdx == 2 && gotPort == p2, "CEX-7 sticky target failed: ok=%v idx=%d port=%d", ok, gotIdx, gotPort)

	spec3 := spec2
	spec3.AutoFailback = true
	_ = startFailoverProxy(777, srcPort, spec3, &msg)
	fp.mu.Lock()
	gotIdx3 := fp.activeIndex
	fp.mu.Unlock()
	tAssert(t, gotIdx3 == 0, "AutoFailback=true idx=%d want 0", gotIdx3)

	rawRule := guardRule{RuleID: 909, ListenPort: 29090, TargetIP: "198.51.100.2", TargetPort: 443, Protocol: "tcp", EngineMode: "justforward_sockmap"}
	enriched := enrichGuardRuleForJustForwardSockmap(rawRule)
	tAssert(t, guardRoutingSignature(enriched) == guardRoutingSignature(enrichGuardRuleForJustForwardSockmap(rawRule)) && enriched.MarkValue == justforwardRuleMark(909) && guardRoutingSignature(rawRule) != guardRoutingSignature(enriched), "sockmap guard signature")
}

func TestBugPropEBPFRuleIDBoundsAndNATPoolStrideCoprimality(t *testing.T) {
	for _, good := range []int{1, 42, jfExitRuleIDBit - 1} {
		tMust(t, validateJustForwardRuleID(good, false))
	}
	for _, bad := range []int{-1, 0, jfExitRuleIDBit, jfExitRuleIDBit + 1, int(jfBPFMarkRuleMask), int(jfBPFMarkRuleMask) + 1} {
		tAssert(t, validateJustForwardRuleID(bad, false) != nil, "expected bad ruleID %d", bad)
	}
	tMust(t, validateJustForwardRuleID(jfExitRuleIDBit|1, true))
	for _, bad := range []int{0, jfExitRuleIDBit, int(jfBPFMarkRuleMask) + 1} {
		tAssert(t, validateJustForwardRuleID(bad, true) != nil, "expected bad exit ruleID %d", bad)
	}
	m1, m2 := justforwardRuleMark(100), justforwardRuleMark(uint32(jfExitRuleIDBit|100))
	tAssert(t, m1 != m2 && m1&jfBPFMarkDirIn == 0 && m2&jfBPFMarkDirIn == 0, "rule marks")

	for _, raw := range []string{"", "50000-54095", "65000-65535", "65535-65536", "100-200", "60000-59000", "56000-56000"} {
		s, l := parseNatPortRangeEnv(raw)
		tAssert(t, s >= 1024 && l >= 2 && uint64(s)+uint64(l) <= 65536, "nat range %q: (%d,%d)", raw, s, l)
	}
	for _, poolLen := range []uint32{2, 7, 14, 21, 64, 127, 4096} {
		start, seen, base := uint32(65536)-poolLen, make([]bool, poolLen), uint32(3)%poolLen
		for i := range poolLen {
			slot := (base + i) % poolLen
			tAssert(t, start+slot <= 65535 && !seen[slot], "poolLen=%d collision", poolLen)
			seen[slot] = true
		}
	}
}

func TestBugPropTrackCAgentIdempotencyDoubleDelivery(t *testing.T) {
	t.Run("C-01_ReconcileRevisionMonotonicity", func(t *testing.T) {
		desiredRevisionMu.Lock()
		origRR, origAR, origRH, origAH, origAgg := desiredLastReceivedRevision, desiredLastAppliedRevision, desiredLastReceivedHash, desiredLastAppliedHash, desiredLastAppliedAggregate
		desiredLastReceivedRevision, desiredLastAppliedRevision, desiredLastReceivedHash, desiredLastAppliedHash, desiredLastAppliedAggregate = 0, 0, "", "", false
		desiredRevisionMu.Unlock()
		origStates := desiredRunningRuleStatesSnapshot()
		t.Cleanup(func() {
			desiredRevisionMu.Lock()
			desiredLastReceivedRevision, desiredLastAppliedRevision, desiredLastReceivedHash, desiredLastAppliedHash, desiredLastAppliedAggregate = origRR, origAR, origRH, origAH, origAgg
			desiredRevisionMu.Unlock()
			var restore []runningRule
			for _, s := range origStates {
				restore = append(restore, runningRule{RuleID: s.RuleID, SourcePort: atoi(s.Port), ForwardType: s.ForwardType, Protocol: s.Protocol})
			}
			rememberDesiredRunningRules(restore)
		})
		tAssert(t, applyReconcileResponse(Config{}, &heartbeatResp{DesiredState: &desiredState{ConfigRevision: 10, ConfigHash: "hash-10"}, RunningRules: []runningRule{{RuleID: 10, SourcePort: 10010, ForwardType: "iptables"}}}, false), "accept rev 10")
		tAssert(t, !applyReconcileResponse(Config{}, &heartbeatResp{DesiredState: &desiredState{ConfigRevision: 9, ConfigHash: "hash-9"}, RunningRules: []runningRule{{RuleID: 9, SourcePort: 10009, ForwardType: "iptables"}}}, true), "reject rev 9")
		tAssert(t, !applyReconcileResponse(Config{}, &heartbeatResp{DesiredState: &desiredState{ConfigRevision: 0, ConfigHash: "hash-0"}, RunningRules: []runningRule{{RuleID: 0, SourcePort: 10000, ForwardType: "iptables"}}}, true), "reject rev 0")
		rr, _, rh, _ := desiredRevisionSnapshot()
		gotRules := desiredRunningRuleStatesSnapshot()
		tAssert(t, rr == 10 && rh == "hash-10" && len(gotRules) == 1 && gotRules[0].RuleID == 10, "state preserved")
	})

	t.Run("C-02_GuardSyncWaiterDedup", func(t *testing.T) {
		blockCh, rules := make(chan struct{}), []guardRule{{RuleID: 201, ListenPort: 20101, TargetIP: "127.0.0.1", TargetPort: 80, Protocol: "tcp"}}
		w1, w2 := syncProtocolGuardsAfterActions(Config{}, rules, []<-chan struct{}{blockCh}, nil), syncProtocolGuardsAfterActions(Config{}, rules, []<-chan struct{}{blockCh}, nil)
		tAssert(t, w1 != nil && w1 == w2 && !isChannelClosed(w1.cancel), "guard sync waiter dedup")
		advanceProtocolGuardSyncWaiter("", nil)
		close(blockCh)
	})

	t.Run("C-05_Iperf3IdempotentStart", func(t *testing.T) {
		exited := make(chan struct{})
		proc := &iperf3Process{taskID: "iperf-task-1", port: 52010, startedAt: time.Now(), exited: exited, out: cappedOutputBuf{limit: 1024}}
		iperf3Mu.Lock()
		prevSrv, prevClosed := iperf3Server, iperf3Closed
		iperf3Server, iperf3Closed = proc, false
		iperf3Mu.Unlock()
		t.Cleanup(func() { iperf3Mu.Lock(); iperf3Server, iperf3Closed = prevSrv, prevClosed; iperf3Mu.Unlock() })
		res1, res2 := runIperf3Task(Config{}, iperf3Task{TaskID: "iperf-task-1", Op: "start", Port: 52010}), runIperf3Task(Config{}, iperf3Task{TaskID: "iperf-task-2", Op: "start", Port: 52010})
		tAssert(t, res1.Status == "running" && res2.Status == "running" && !isChannelClosed(exited), "iperf3 reuse")
	})

	t.Run("C-06_SelfUpgradeIdempotentSkip", func(t *testing.T) {
		tmp, fakeELF := t.TempDir(), makeTestLinuxELF(runtime.GOARCH, 0x33)
		binPath := filepath.Join(tmp, "agent-bin")
		tMust(t, os.WriteFile(binPath, fakeELF, 0755))
		sum, asset := sha256.Sum256(fakeELF), "justforward-agent-linux-"+runtime.GOARCH
		var dlHits, restarts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "SHA256SUMS") {
				_, _ = w.Write([]byte(hex.EncodeToString(sum[:]) + "  " + asset + "\n"))
				return
			}
			dlHits.Add(1)
			_, _ = w.Write(fakeELF)
		}))
		defer srv.Close()
		prevVer, prevRepo, prevDest, prevRt, prevRlm, prevRestart := Version, upgradeReleaseRepoURL, upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath, upgradeServiceRestart
		Version, upgradeReleaseRepoURL, upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath = "v1.2.3", srv.URL, binPath, "", ""
		upgradeServiceRestart = func() error { restarts.Add(1); return nil }
		t.Cleanup(func() {
			Version, upgradeReleaseRepoURL, upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeRealmDestPath, upgradeServiceRestart = prevVer, prevRepo, prevDest, prevRt, prevRlm, prevRestart
			releaseSelfUpgradeLock()
		})
		tMust(t, performSelfUpgrade(Config{}, &agentUpgrade{ReleaseVersion: "1.2.3"}))
		tAssert(t, dlHits.Load() == 0 && restarts.Load() == 0 && atomic.LoadInt32(&upgradeStarted) == 0, "idempotent skip")
	})

	t.Run("C-08_DirectActionDedup", func(t *testing.T) {
		a := action{Op: "apply", RuleID: 808, SourcePort: 28080, StatusType: "runtime", ForwardType: "gost-runtime-sync", ForceRuntimeSync: true, IssuedAt: 9999999999000, ConfigRevision: 88}
		sig, done1 := desiredActionSignature(a), make(chan struct{})
		ok1, ex1 := reserveQueuedAction(a, sig, done1)
		ok2, ex2 := reserveQueuedAction(a, sig, make(chan struct{}))
		tAssert(t, ok1 && ex1 == nil && !ok2 && ex2 == done1, "concurrent dedup")
		markDirectActionCompleted(a, sig)
		releaseQueuedAction(a, done1)
		close(done1)
		aNew := a
		aNew.ConfigRevision = 89
		beforePending := atomic.LoadInt64(&actionPendingCount)
		ch := enqueueAction(Config{}, a)
		tAssert(t, isDirectActionAlreadyCompleted(a, sig) && !isDirectActionAlreadyCompleted(aNew, desiredActionSignature(aNew)) && isChannelClosed(ch) && atomic.LoadInt64(&actionPendingCount) == beforePending, "sequential dedup")
	})

	t.Run("C-12_DiagnosticsDedup", func(t *testing.T) {
		diagDedup.mu.Lock()
		diagDedup.lgDone["lg-dup-1"], diagDedup.selfTestDone[1212] = time.Now().Add(time.Minute), time.Now().Add(time.Minute)
		diagDedup.mu.Unlock()
		t.Cleanup(func() {
			diagDedup.mu.Lock()
			delete(diagDedup.lgDone, "lg-dup-1")
			delete(diagDedup.selfTestDone, 1212)
			diagDedup.mu.Unlock()
		})
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); w.WriteHeader(200) }))
		defer srv.Close()
		cfg := Config{PanelURL: srv.URL, Token: "diag-dedup-token"}
		handleLookingGlassTask(cfg, lookingGlassTask{TaskID: "lg-dup-1", Method: "ping", Target: "127.0.0.1"})
		enqueueSelfTest(cfg, selfTest{TestID: 1212, TargetIP: "127.0.0.1", TargetPort: 80})
		tAssert(t, hits.Load() == 0, "expected 0 panel calls, got %d", hits.Load())
	})

	t.Run("C-13_PanelURLEpochFence", func(t *testing.T) {
		panelURLUpdateState.mu.Lock()
		origE, origI, origK := panelURLUpdateState.epoch, panelURLUpdateState.lastAppliedIssuedAt, panelURLUpdateState.lastAppliedKey
		panelURLUpdateState.epoch, panelURLUpdateState.lastAppliedIssuedAt = 50, 2_000_000_000_000
		panelURLUpdateState.mu.Unlock()
		t.Cleanup(func() {
			panelURLUpdateState.mu.Lock()
			panelURLUpdateState.epoch, panelURLUpdateState.lastAppliedIssuedAt, panelURLUpdateState.lastAppliedKey = origE, origI, origK
			panelURLUpdateState.mu.Unlock()
		})
		var probeHits atomic.Int32
		staleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { probeHits.Add(1); w.WriteHeader(500) }))
		defer staleSrv.Close()
		err := applyPanelURLUpdate(Config{PanelURL: "https://current.example.test", Token: "t"}, agentPanelURLUpdate{RolloutID: "stale-rollout", TargetPanelURL: staleSrv.URL, IssuedAt: 1_000_000_000_000})
		tAssert(t, err == nil && probeHits.Load() == 0, "stale panel_url_switch not fenced")
	})

	t.Run("C-14_LinkSpeedPreClaimAndDuplicateJumps", func(t *testing.T) {
		var claimHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { claimHits.Add(1); w.WriteHeader(200) }))
		defer srv.Close()
		taskID := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
		linkSpeedSessionsMu.Lock()
		linkSpeedSeen[taskID] = time.Now()
		linkSpeedSessionsMu.Unlock()
		t.Cleanup(func() { linkSpeedSessionsMu.Lock(); delete(linkSpeedSeen, taskID); linkSpeedSessionsMu.Unlock() })
		handleLinkSpeedTask(Config{PanelURL: srv.URL, Token: "ls-token"}, linkSpeedTask{JobID: "11111111-2222-3333-4444-555555555555", TaskID: taskID, Token: strings.Repeat("a", 64), Op: "prepare", Protocol: "tcp", Duration: 5, RateMbps: 10, ExpiresAt: time.Now().Add(time.Minute).UnixMilli()})
		tAssert(t, claimHits.Load() == 0, "duplicate linkSpeed claimed")

		origExec, cmds := forwardExecCommand, []string(nil)
		inputList := "-P INPUT DROP\n-A INPUT -m comment --comment \"justforward-fw:input\" -j JF_INPUT\n-A INPUT -m comment --comment \"justforward-fw:input\" -j JF_INPUT\n"
		forwardExecCommand = func(_ context.Context, name string, args ...string) ([]byte, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			if slices.Contains(args, "-S") && slices.Contains(args, "INPUT") {
				return []byte(inputList), nil
			}
			return nil, nil
		}
		t.Cleanup(func() { forwardExecCommand = origExec })
		ok, _ := reconcileIptablesHostFirewallInput("iptables", inputList, true, false, []hostFirewallPortSpec{{Proto: "tcp", Port: 443}})
		tAssert(t, ok && strings.Contains(strings.Join(cmds, "\n"), "-D INPUT 2"), "duplicate JF_INPUT cleanup: %v", cmds)
	})
}
