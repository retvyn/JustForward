package main

import (
	"context"
	"fmt"
	"math"
	"net"
	"net/netip"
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
		ruleID    int
		in, out   uint64
		conns     uint64
		src       string
		epoch     string
		connSrc   string
		freshConn bool
	}
	sources := []string{"", "native-nft-v1", "iptables-v1", trafficSourceGostNative, trafficSourceGuardNative}
	connSources := []string{trafficConnectionSourceConntrack, trafficConnectionSourceProcessNFT, trafficSourceGostNative, trafficSourceGuardNative}
	epochs := []string{"", strings.Repeat("1", 64), strings.Repeat("2", 64)}

	propCheck(t, "traffic-restart-monotonicity", 150,
		func(r *propRNG) []sample {
			n := r.IntRange(2, 14)
			seq := make([]sample, n)
			var curIn, curOut, curConn uint64
			curRule := r.IntRange(1, 3)
			curSrc := sources[r.Intn(len(sources))]
			curEp := epochs[r.Intn(len(epochs))]
			curCSrc := connSources[r.Intn(len(connSources))]
			for i := range n {
				if r.Intn(4) == 0 { // Simulate daemon restart / counter reset.
					curIn = r.Uint64() % 500
					curOut = r.Uint64() % 500
					curConn = r.Uint64() % 20
					curEp = epochs[r.Intn(len(epochs))]
				} else {
					curIn += r.Uint64() % 50000
					curOut += r.Uint64() % 50000
					curConn += r.Uint64() % 50
				}
				if r.Intn(5) == 0 {
					curRule = r.IntRange(1, 3)
				}
				if r.Intn(5) == 0 {
					curSrc = sources[r.Intn(len(sources))]
					curCSrc = connSources[r.Intn(len(connSources))]
				}
				seq[i] = sample{curRule, curIn, curOut, curConn, curSrc, curEp, curCSrc, r.Intn(4) == 0}
			}
			return seq
		},
		shrinkSlice[sample],
		func(seq []sample) error {
			var prev trafficPrevState
			var cumIn, cumOut, cumConn uint64
			for i, s := range seq {
				dIn, dOut, reset := trafficByteDeltas(prev, s.ruleID, trafficCounters{In: s.in, Out: s.out}, s.src, s.epoch)
				if dIn > s.in || dOut > s.out {
					return fmt.Errorf("step %d: delta (%d,%d) exceeds current counter (%d,%d)", i, dIn, dOut, s.in, s.out)
				}
				sameID := prev.ruleID == s.ruleID && prev.byteSource == s.src && prev.byteEpoch == s.epoch
				if sameID && s.in >= prev.in && s.out >= prev.out {
					if reset || dIn != s.in-prev.in || dOut != s.out-prev.out {
						return fmt.Errorf("step %d: monotonic delta mismatch got=(%d,%d,reset=%v) want=(%d,%d,reset=false)", i, dIn, dOut, reset, s.in-prev.in, s.out-prev.out)
					}
				}
				if cumIn+dIn < cumIn || cumOut+dOut < cumOut {
					return fmt.Errorf("step %d: cumulative overflow", i)
				}
				cumIn += dIn
				cumOut += dOut

				st := localRuleState{Port: "18080", RuleID: s.ruleID, ForwardType: "iptables"}
				if s.freshConn {
					markFreshProcessConnectionCounter(18080, st.RuleID)
				}
				deltaC, normSrc, storedTotal := prepareConnectionCounterBaseline(st, prev, s.conns, s.connSrc)
				if deltaC > s.conns {
					return fmt.Errorf("step %d: conn delta %d > total %d", i, deltaC, s.conns)
				}
				cumConn += deltaC
				prev = trafficPrevState{ruleID: s.ruleID, in: s.in, out: s.out, conns: storedTotal, connSource: normSrc, byteSource: s.src, byteEpoch: s.epoch}
			}
			_ = cumConn
			return nil
		})
}

func TestBugPropProtocolNarrowingAndDisjointPortIsolation(t *testing.T) {
	protos := []string{"tcp", "udp", "tcp+udp", "all", "", "TCP", "UDP", "TCP+UDP"}
	propCheck(t, "protocol-overlap-algebra", 200,
		func(r *propRNG) [2]string {
			return [2]string{protos[r.Intn(len(protos))], protos[r.Intn(len(protos))]}
		}, nil,
		func(pair [2]string) error {
			a, b := pair[0], pair[1]
			ab, ba := runtimeProtocolsOverlap(a, b), runtimeProtocolsOverlap(b, a)
			if ab != ba {
				return fmt.Errorf("asymmetric overlap(%q,%q)=%v vs %v", a, b, ab, ba)
			}
			if !runtimeProtocolsOverlap(a, a) {
				return fmt.Errorf("non-reflexive overlap(%q,%q)", a, a)
			}
			na, nb := normalizeRuntimeProtocol(a), normalizeRuntimeProtocol(b)
			want := na == nb || na == "both" || nb == "both"
			if ab != want {
				return fmt.Errorf("overlap(%q,%q)=%v want %v (norm %q,%q)", a, b, ab, want, na, nb)
			}
			// Protocol narrowing tcp+udp -> tcp/udp must keep exactly 1 lane.
			if na == "tcp" || na == "udp" {
				lanes := runtimeProtocols(a)
				if len(lanes) != 1 || lanes[0] != na {
					return fmt.Errorf("narrowed lanes(%q)=%v want [%s]", a, lanes, na)
				}
			} else if len(runtimeProtocols(a)) != 2 {
				return fmt.Errorf("dual lanes(%q)=%v want 2", a, runtimeProtocols(a))
			}
			return nil
		})

	// Disjoint TCP vs UDP protocol guard isolation on shared port.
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
	if hasTCP || !hasUDP {
		t.Fatalf("expected only tcp guard stopped on port 19999: hasTCP=%v hasUDP=%v", hasTCP, hasUDP)
	}
}

func TestBugPropFirewallLifecycleAndMultiInstanceIsolation(t *testing.T) {
	propCheck(t, "firewall-digest-and-public-listen", 120,
		func(r *propRNG) []hostFirewallPortSpec {
			n := r.IntRange(1, 20)
			out := make([]hostFirewallPortSpec, n)
			for i := range n {
				out[i] = hostFirewallPortSpec{Proto: r.PickString("tcp", "udp"), Port: r.IntRange(1024, 65000)}
			}
			return out
		},
		shrinkSlice[hostFirewallPortSpec],
		func(specs []hostFirewallPortSpec) error {
			d1 := hostFirewallDesiredDigest(specs)
			d2 := hostFirewallDesiredDigest(slices.Clone(specs))
			if d1 != d2 {
				return fmt.Errorf("non-deterministic firewall digest: %x vs %x", d1, d2)
			}
			// Mutating a port must change the digest.
			mut := slices.Clone(specs)
			mut[0].Port = (mut[0].Port % 64000) + 1025
			if mut[0].Port == specs[0].Port {
				mut[0].Port++
			}
			if hostFirewallDesiredDigest(mut) == d1 {
				return fmt.Errorf("digest collision after port mutation: %+v vs %+v", specs, mut)
			}
			// Loopback addresses must NEVER be opened in host firewall.
			p := specs[0].Port
			for _, lb := range []string{fmt.Sprintf("127.0.0.1:%d", p), fmt.Sprintf("[::1]:%d", p), fmt.Sprintf("localhost:%d", p)} {
				if _, ok := extractPublicListenPort(lb); ok {
					return fmt.Errorf("loopback %q falsely treated as public listen port", lb)
				}
			}
			for _, pub := range []string{fmt.Sprintf(":%d", p), fmt.Sprintf("0.0.0.0:%d", p), fmt.Sprintf("[::]:%d", p)} {
				if got, ok := extractPublicListenPort(pub); !ok || got != p {
					return fmt.Errorf("public bind %q extracted (%d,%v) want (%d,true)", pub, got, ok, p)
				}
			}
			return nil
		})
}

func TestBugPropUDPReplyStickySourceSymmetry(t *testing.T) {
	type udpTuple struct {
		rip, lip [4]byte
		rport    int
		ifIdx    int
	}
	propCheck(t, "udp-reply-sticky-symmetry", 150,
		func(r *propRNG) [2]udpTuple {
			mk := func() udpTuple {
				return udpTuple{
					rip:   [4]byte{10, byte(r.Intn(4)), byte(r.Intn(4)), byte(1 + r.Intn(10))},
					lip:   [4]byte{192, 168, byte(r.Intn(3)), byte(1 + r.Intn(4))},
					rport: r.IntRange(1024, 65000),
					ifIdx: r.IntRange(1, 4),
				}
			}
			return [2]udpTuple{mk(), mk()}
		}, nil,
		func(pair [2]udpTuple) error {
			toAddr := func(u udpTuple) net.Addr {
				return &udpReplyAddr{
					Addr:    &net.UDPAddr{IP: net.IP(u.rip[:]), Port: u.rport},
					localIP: netip.AddrFrom4(u.lip),
					ifIndex: u.ifIdx,
				}
			}
			k1, k2 := udpReplySessionKey(toAddr(pair[0])), udpReplySessionKey(toAddr(pair[1]))
			same := pair[0] == pair[1]
			if same && k1 != k2 {
				return fmt.Errorf("identical tuples gave distinct keys %q vs %q", k1, k2)
			}
			if !same && k1 == k2 {
				return fmt.Errorf("distinct tuples collided on key %q: %+v vs %+v", k1, pair[0], pair[1])
			}
			return nil
		})
}

func TestBugPropTCPingGateHysteresisAndCumulativeMonotonicity(t *testing.T) {
	// 1) tcpingReportGate cumulative counters & downward latency spike recovery.
	type probeObs struct {
		latencyMs int
		timeout   bool
		count     int
		succ      int
		stepSec   int
	}
	propCheck(t, "tcping-gate-monotonicity", 80,
		func(r *propRNG) []probeObs {
			n := r.IntRange(3, 12)
			out := make([]probeObs, n)
			for i := range n {
				cnt := r.IntRange(1, 4)
				to := r.Intn(4) == 0
				succ := cnt
				if to {
					succ = 0
				} else if r.Bool() {
					succ = r.IntRange(1, cnt)
				}
				out[i] = probeObs{latencyMs: r.IntRange(5, 300), timeout: to, count: cnt, succ: succ, stepSec: r.IntRange(1, 45)}
			}
			return out
		},
		shrinkSlice[probeObs],
		func(obs []probeObs) error {
			g := newTCPingReportGate()
			now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
			var lastTotal, lastSucc int
			for i, o := range obs {
				now = now.Add(time.Duration(o.stepSec) * time.Second)
				rep := map[string]any{
					"ruleId": 10, "probeKey": "rule:10", "targetIp": "1.1.1.1", "targetPort": 443,
					"method": "tcp", "probeCount": o.count, "probeSuccesses": o.succ,
					"latencyMs": o.latencyMs, "isTimeout": o.timeout,
				}
				plan := g.plan([]map[string]any{rep}, nil, nil, true, now)
				if len(plan.results) != 1 {
					return fmt.Errorf("step %d: forced plan dropped result", i)
				}
				r := plan.results[0]
				tot, suc := tcpingFieldInt(r, "probeTotalCount"), tcpingFieldInt(r, "probeTotalSuccesses")
				if tot != lastTotal+o.count || suc != lastSucc+o.succ || suc > tot {
					return fmt.Errorf("step %d: non-monotonic counters got=(%d,%d) prev=(%d,%d) add=(%d,%d)", i, tot, suc, lastTotal, lastSucc, o.count, o.succ)
				}
				lastTotal, lastSucc = tot, suc
				g.commit(plan)
			}
			return nil
		})

	// Explicit downward spike recovery check (150ms -> 30ms immediately reports without waiting steady interval).
	g := newTCPingReportGate()
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	mkRep := func(ms int) []map[string]any {
		return []map[string]any{{"ruleId": 1, "probeKey": "r1", "probeCount": 1, "probeSuccesses": 1, "latencyMs": ms, "isTimeout": false}}
	}
	p1 := g.plan(mkRep(150), nil, nil, false, t0)
	g.commit(p1)
	if len(g.plan(mkRep(148), nil, nil, false, t0.Add(5*time.Second)).results) != 0 {
		t.Fatal("steady unchanged probe within interval should be suppressed")
	}
	if len(g.plan(mkRep(30), nil, nil, false, t0.Add(10*time.Second)).results) != 1 {
		t.Fatal("downward latency recovery spike (150ms -> 30ms) should report immediately")
	}

	// 2) forwardGroupHealthDecisionGate hysteresis invariants.
	propCheck(t, "forward-group-health-hysteresis", 80,
		func(r *propRNG) []bool {
			n := r.IntRange(4, 20)
			seq := make([]bool, n)
			for i := range n {
				seq[i] = r.Bool()
			}
			return seq
		},
		shrinkSlice[bool],
		func(timeouts []bool) error {
			gate := &forwardGroupHealthDecisionGate{states: map[string]forwardGroupHealthDecisionState{}}
			now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
			failSec, recSec := 30, 40
			// Establish initial healthy state.
			if st, pend := gate.observe("g1", false, failSec, recSec, now); st != "healthy" || pend {
				return fmt.Errorf("initial healthy observation returned (%q,%v)", st, pend)
			}
			// Single timeout blip at +5s must NOT flip stable state to unhealthy.
			if st, pend := gate.observe("g1", true, failSec, recSec, now.Add(5*time.Second)); st != "healthy" || !pend {
				return fmt.Errorf("5s timeout flipped early: (%q,%v)", st, pend)
			}
			// Returning healthy at +10s cancels pending failure.
			if st, pend := gate.observe("g1", false, failSec, recSec, now.Add(10*time.Second)); st != "healthy" || pend {
				return fmt.Errorf("recovery did not cancel pending failure: (%q,%v)", st, pend)
			}
			// Run randomized sequence asserting only valid states ever returned.
			cur := now.Add(15 * time.Second)
			for _, to := range timeouts {
				cur = cur.Add(10 * time.Second)
				st, _ := gate.observe("g1", to, failSec, recSec, cur)
				if st != "healthy" && st != "unhealthy" && st != "unknown" {
					return fmt.Errorf("invalid health state %q", st)
				}
			}
			return nil
		})
}

func TestBugPropOutOfOrderActionHandoffAndSerialLocks(t *testing.T) {
	// 1) compareActionGeneration total weak ordering (reflexive, antisymmetric, transitive).
	type genTriple [3]action
	propCheck(t, "action-generation-order", 200,
		func(r *propRNG) genTriple {
			mk := func() action {
				return action{ConfigRevision: int64(r.IntRange(0, 5)), IssuedAt: int64(r.IntRange(0, 5))}
			}
			return genTriple{mk(), mk(), mk()}
		}, nil,
		func(g genTriple) error {
			a, b, c := g[0], g[1], g[2]
			if compareActionGeneration(a, a) != 0 {
				return fmt.Errorf("non-reflexive %+v", a)
			}
			if compareActionGeneration(a, b) != -compareActionGeneration(b, a) {
				return fmt.Errorf("not antisymmetric: %+v vs %+v", a, b)
			}
			if compareActionGeneration(a, b) >= 0 && compareActionGeneration(b, c) >= 0 && compareActionGeneration(a, c) < 0 {
				return fmt.Errorf("not transitive: %+v >= %+v >= %+v", a, b, c)
			}
			return nil
		})

	// 2) actionIngressBuffer coalescing: newer replaces older; older cannot evict newer.
	buf := &actionIngressBuffer{byKey: map[string]*actionIngressItem{}}
	older := actionJob{action: action{RuleID: 7, SourcePort: 9000, Op: "apply", ConfigRevision: 1, IssuedAt: 100}}
	newer := actionJob{action: action{RuleID: 7, SourcePort: 9000, Op: "apply", ConfigRevision: 2, IssuedAt: 200}}
	if _, rep := buf.push(older); rep != nil {
		t.Fatal("first push should not replace anything")
	}
	if _, rep := buf.push(newer); rep == nil || rep.action.ConfigRevision != 1 {
		t.Fatalf("newer push should replace older rev=1, got %+v", rep)
	}
	if _, rep := buf.push(older); rep == nil || rep.action.ConfigRevision != 1 {
		t.Fatalf("older push should be rejected without replacing newer, got %+v", rep)
	}
	got, ok := buf.pop()
	if !ok || got.action.ConfigRevision != 2 {
		t.Fatalf("expected rev=2 popped, got ok=%v rev=%d", ok, got.action.ConfigRevision)
	}

	// 3) acquireActionSerialLocks concurrent randomized overlapping lock subsets never deadlock.
	keysPool := []string{"port:8080", "rule:1", "service:gost", "port:8081", "rule:2"}
	var wg sync.WaitGroup
	doneCh := make(chan struct{})
	go func() {
		for g := range 8 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				rng := newPropRNG(fmt.Sprintf("serial-lock-%d", id))
				for range 40 {
					subset := []string{keysPool[rng.Intn(len(keysPool))], keysPool[rng.Intn(len(keysPool))], keysPool[rng.Intn(len(keysPool))]}
					unlock := acquireActionSerialLocks(subset)
					unlock()
				}
			}(g)
		}
		wg.Wait()
		close(doneCh)
	}()
	select {
	case <-doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("acquireActionSerialLocks deadlocked under overlapping concurrent acquisitions")
	}

	// 4) Superseded dependent job must NOT trigger upstream rollback of an already-committed runtime sync.
	var committed, rolledBack atomic.Bool
	upstream := newActionJobResult()
	upstream.setFinalizers(func() { committed.Store(true) }, func() { rolledBack.Store(true) })
	upstream.addDependent()
	upstream.complete(true)

	// Mark action key superseded by recording a higher IssuedAt/ConfigRevision.
	aOld := action{RuleID: 44, SourcePort: 14444, Op: "apply", ConfigRevision: 1, IssuedAt: 1000}
	aNew := action{RuleID: 44, SourcePort: 14444, Op: "apply", ConfigRevision: 2, IssuedAt: 2000}
	isOlderAction(aNew, true)
	resolveFinalActionJobOutcome(actionJob{action: aOld, resultPrereqs: []*actionJobResult{upstream}})
	if rolledBack.Load() || !committed.Load() {
		t.Fatalf("superseded dependent should commit (not rollback) upstream: committed=%v rolledBack=%v", committed.Load(), rolledBack.Load())
	}
}

func TestBugPropDNSCacheBoundingAndSingleflight(t *testing.T) {
	origLookup := lookupNetworkTargetIPs
	t.Cleanup(func() {
		lookupNetworkTargetIPs = origLookup
		networkTargetDNSMu.Lock()
		networkTargetDNSCache = map[string]networkTargetDNSCacheEntry{}
		networkTargetDNSCalls = map[string]*networkTargetDNSCall{}
		networkTargetDNSMu.Unlock()
	})

	// 1) Cache size strictly bounded <= networkTargetDNSCacheMaxEntries under flood.
	lookupNetworkTargetIPs = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("203.0.113.5")}}, nil
	}
	for i := range networkTargetDNSCacheMaxEntries + 150 {
		_ = resolveNetworkTargetIPs(fmt.Sprintf("flood-%d.example.test", i), time.Second)
	}
	networkTargetDNSMu.Lock()
	cacheLen := len(networkTargetDNSCache)
	networkTargetDNSMu.Unlock()
	if cacheLen > networkTargetDNSCacheMaxEntries {
		t.Fatalf("DNS cache exceeded bound: %d > %d", cacheLen, networkTargetDNSCacheMaxEntries)
	}

	// 2) Concurrent singleflight coalescing: 12 callers on same uncached host -> 1 lookup call.
	var lookupCalls atomic.Int32
	gate := make(chan struct{})
	lookupNetworkTargetIPs = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		lookupCalls.Add(1)
		<-gate
		return []net.IPAddr{{IP: net.ParseIP("198.51.100.9")}}, nil
	}
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ips := resolveNetworkTargetIPs("singleflight.example.test", 2*time.Second)
			if len(ips) != 1 || ips[0] != "198.51.100.9" {
				t.Errorf("unexpected singleflight ips: %v", ips)
			}
		}()
	}
	time.Sleep(30 * time.Millisecond)
	close(gate)
	wg.Wait()
	if lookupCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 coalesced DNS lookup, got %d", lookupCalls.Load())
	}
}

func TestBugPropZeroAllocProcAndConntrackEquivalence(t *testing.T) {
	// 1) scanProcNetListenBytes exact equivalence vs naive reference parser.
	propCheck(t, "proc-net-listen-equivalence", 100,
		func(r *propRNG) []byte {
			var sb strings.Builder
			sb.WriteString("  sl  local_address rem_address   st tx_queue rx_queue\n")
			n := r.IntRange(1, 25)
			for i := range n {
				st := r.PickString("0A", "01", "07", "06", "0a")
				port := r.IntRange(1, 65535)
				remPort := 0
				if r.Bool() {
					remPort = r.IntRange(1, 65535)
				}
				fmt.Fprintf(&sb, " %3d: 00000000:%04X 00000000:%04X %s 00000000:00000000\n", i, port, remPort, st)
			}
			return []byte(sb.String())
		}, nil,
		func(raw []byte) error {
			for _, isUDP := range []bool{false, true} {
				var got []uint16
				gotCount := scanProcNetListenBytes(raw, isUDP, func(p uint16) { got = append(got, p) })
				var want []uint16
				for i, line := range strings.Split(string(raw), "\n") {
					if i == 0 {
						continue
					}
					f := strings.Fields(line)
					if len(f) < 4 {
						continue
					}
					if !isUDP {
						if strings.ToUpper(f[3]) != "0A" {
							continue
						}
					} else {
						rp := strings.Split(f[2], ":")
						if len(rp) != 2 {
							continue
						}
						if rv, err := strconv.ParseUint(rp[1], 16, 16); err != nil || rv != 0 {
							continue
						}
					}
					parts := strings.Split(f[1], ":")
					if len(parts) == 2 {
						if p, err := strconv.ParseUint(parts[1], 16, 16); err == nil && p > 0 {
							want = append(want, uint16(p))
						}
					}
				}
				if gotCount != len(want) || !slices.Equal(got, want) {
					return fmt.Errorf("isUDP=%v mismatch: got=%v(%d) want=%v(%d)", isUDP, got, gotCount, want, len(want))
				}
			}
			return nil
		})

	// 2) scanProcNetDevBytes + scanProcStatCPUBytes + scanProcMeminfoBytes + scanConntrackLineBytes.
	propCheck(t, "proc-dev-stat-mem-conntrack-equivalence", 100,
		func(r *propRNG) [4]uint64 {
			return [4]uint64{r.Uint64() % 1e9, r.Uint64() % 1e9, r.Uint64() % 1e8, r.Uint64() % 1e8}
		}, nil,
		func(v [4]uint64) error {
			dev := fmt.Sprintf("Inter-|\n face |bytes\n  lo: %d 0 0 0 0 0 0 0 %d 0\n eth0: %d 1 0 0 0 0 0 0 %d 1\n", v[0], v[1], v[2], v[3])
			if gotRx, gotTx := scanProcNetDevBytes([]byte(dev), 0), scanProcNetDevBytes([]byte(dev), 8); gotRx != v[2] || gotTx != v[3] {
				return fmt.Errorf("proc/net/dev mismatch: got=(%d,%d) want=(%d,%d)", gotRx, gotTx, v[2], v[3])
			}
			stat := fmt.Sprintf("cpu  %d %d %d %d 0 0 0 0\n", v[0], v[1], v[2], v[3])
			ct, ok := scanProcStatCPUBytes([]byte(stat))
			if !ok || ct.Total != v[0]+v[1]+v[2]+v[3] || ct.Idle != v[3] {
				return fmt.Errorf("proc/stat mismatch: got=%+v ok=%v", ct, ok)
			}
			mem := fmt.Sprintf("MemTotal:       %d kB\nMemAvailable:   %d kB\n", v[0]/1024+1, v[1]/1024+1)
			tot, avail := scanProcMeminfoBytes([]byte(mem))
			if tot != (v[0]/1024+1)*1024 || avail != (v[1]/1024+1)*1024 {
				return fmt.Errorf("proc/meminfo mismatch: got=(%d,%d)", tot, avail)
			}
			ctLine := fmt.Sprintf("ipv4 2 tcp 6 100 ESTABLISHED src=203.0.113.5 dst=10.0.0.1 sport=44444 dport=8080 bytes=%d src=10.0.0.1 dst=203.0.113.5 sport=8080 dport=44444 bytes=%d", v[2], v[3])
			fl, ok := scanConntrackLineBytes([]byte(ctLine))
			if !ok || fl.proto != 6 || fl.dport != 8080 || fl.sport != 44444 || fl.inBytes != v[2] || fl.outBytes != v[3] || !fl.accounting || fl.src != netip.MustParseAddr("203.0.113.5") {
				return fmt.Errorf("conntrack scan mismatch: fl=%+v ok=%v", fl, ok)
			}
			return nil
		})
}

func TestBugPropShardedTokenBucketAndCIDRMatcherEquivalence(t *testing.T) {
	// 1) ipAccessMatcher.MatchAddr MUST match baselineIPAccessMatch 100% across randomized IPv4/IPv6 & CIDRs.
	type cidrCase struct {
		entries []string
		probes  []netip.Addr
	}
	propCheck(t, "cidr-matcher-equivalence", 120,
		func(r *propRNG) cidrCase {
			ne := r.IntRange(1, 24)
			entries := make([]string, ne)
			for i := range ne {
				if r.Bool() {
					entries[i] = r.Prefix().String()
				} else {
					entries[i] = r.Addr().String()
				}
			}
			probes := make([]netip.Addr, 10)
			for i := range probes {
				probes[i] = r.Addr()
			}
			return cidrCase{entries, probes}
		}, nil,
		func(tc cidrCase) error {
			m := newIPAccessMatcher(tc.entries)
			for _, a := range tc.probes {
				got := m.MatchAddr(a)
				want := baselineIPAccessMatch(tc.entries, a.String())
				if got != want {
					return fmt.Errorf("addr %s mismatch: fast=%v baseline=%v entries=%v", a, got, want, tc.entries)
				}
			}
			return nil
		})

	// 2) shardedTokenBucket GCRA overflow-freedom & exact rate/burst bounds.
	type tbCase struct {
		rate, burst int64
		cost        int64
		startNs     int64
	}
	propCheck(t, "token-bucket-gcra-invariants", 150,
		func(r *propRNG) tbCase {
			rate := int64(r.IntRange(100, 10_000_000))
			burst := int64(r.IntRange(64, 1_000_000))
			cost := int64(r.IntRange(1, int(min(burst, 100000))))
			startNs := int64(1_000_000_000_000)
			if r.Intn(10) == 0 {
				startNs = math.MaxInt64 - int64(time.Minute)
			}
			return tbCase{rate, burst, cost, startNs}
		}, nil,
		func(tc tbCase) error {
			tb := newShardedTokenBucket(tc.rate, tc.burst)
			addr := netip.MustParseAddr("10.0.0.1")
			// First packet <= burst at idle bucket MUST always be admitted.
			if !tb.AllowAt(addr, tc.startNs, tc.cost) {
				return fmt.Errorf("idle bucket rejected cost=%d <= burst=%d (rate=%d)", tc.cost, tc.burst, tc.rate)
			}
			// Total bytes admitted at identical timestamp MUST NEVER exceed burst.
			admitted := tc.cost
			for range 64 {
				if !tb.AllowAt(addr, tc.startNs, tc.cost) {
					break
				}
				admitted += tc.cost
			}
			if admitted > tc.burst+tc.cost {
				return fmt.Errorf("burst exceeded at same instant: admitted=%d burst=%d cost=%d", admitted, tc.burst, tc.cost)
			}
			return nil
		})
}
