package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	countingChainStateSchema, countingChainStatePrefix, countingChainStateSuffix = 1, "counting_", ".state"
	maxRuntimeActionCacheKeys                                                    = 256
)

type persistedCountingChainState struct {
	Schema    int    `json:"schema"`
	BootID    string `json:"bootId"`
	Signature string `json:"signature"`
	CheckedAt int64  `json:"checkedAt"`
}
type runtimeListenConfig struct{ Addr, Protocol string }
type managedRuntimeConfigEntry struct{ path, service string }
type kernelForwardSnapshot struct {
	mu           sync.Mutex
	cmdCache     map[string]string
	mangleLoaded bool
	markers      map[int]bool
}

var (
	readLocalRuntimeReadinessFn = readLocalRuntimeReadiness
	gostRuntimeNeedles          = []string{"gost", "justforward-run"}
	gostForwardTypes            = []string{"gost", "gost-tunnel", "gost-tunnel-exit", "gost-tunnel-hop"}
	countingChainStateIOMu      sync.Mutex
	desiredRunningRulesInit     bool
	desiredRunningRulesDigest   uint64
	desiredRunningRulesValidCnt int
)

func pick[T any](c bool, a, b T) T {
	if c {
		return a
	}
	return b
}
func appendIf[T any](s []T, c bool, v ...T) []T {
	if c {
		return append(s, v...)
	}
	return s
}
func doIf(c bool, fn func()) {
	if c {
		fn()
	}
}
func each[T any](xs []T, fn func(T)) {
	for _, x := range xs {
		fn(x)
	}
}
func anyLine(s string, fn func(string) bool) bool {
	for l := range strings.SplitSeq(s, "\n") {
		if fn(l) {
			return true
		}
	}
	return false
}
func runErr(fns ...func() error) error {
	for _, fn := range fns {
		if err := fn(); err != nil {
			return err
		}
	}
	return nil
}
func withLock(mu sync.Locker, fn func())    { mu.Lock(); defer mu.Unlock(); fn() }
func fnv64aAddBool(h uint64, v bool) uint64 { return fnv64aAddByte(h, pick[byte](v, 1, 0)) }
func fnv64aAddInts(h uint64, xs ...[]int) uint64 {
	for _, l := range xs {
		h = fnv64aAddInt(h, len(l))
		for _, x := range l {
			h = fnv64aAddInt(h, x)
		}
	}
	return h
}
func cutAffix(s, pre, suf string) (string, bool) {
	if len(s) < len(pre)+len(suf) || !strings.HasPrefix(s, pre) || !strings.HasSuffix(s, suf) {
		return "", false
	}
	return s[len(pre) : len(s)-len(suf)], true
}
func cloneBMap[K comparable](m map[K]bool) map[K]bool {
	return pick(m == nil, map[K]bool{}, maps.Clone(m))
}
func waitUntil(timeout, iv time.Duration, sig <-chan struct{}, check func() bool) bool {
	return waitUntilWithSignal(timeout, iv, nil, sig, check)
}
func waitUntilWithSignal(timeout, iv time.Duration, nextSig func() <-chan struct{}, staticSig <-chan struct{}, check func() bool) bool {
	var sig <-chan struct{}
	if nextSig != nil {
		sig = nextSig()
	} else {
		sig = staticSig
	}
	if check() {
		return true
	}
	if timeout <= 0 || agentShuttingDown.Load() || agentSuperseded.Load() {
		return false
	}
	if iv <= 0 {
		iv = 50 * time.Millisecond
	}
	dl := time.NewTimer(timeout)
	defer stopProtocolGuardRateTimer(dl)
	tk := time.NewTicker(iv)
	defer tk.Stop()
	for {
		if agentShuttingDown.Load() || agentSuperseded.Load() {
			return false
		}
		select {
		case _, ok := <-sig:
			if !ok && nextSig == nil {
				sig = nil
			}
		case <-tk.C:
		case <-dl.C:
			return check()
		}
		if nextSig != nil {
			sig = nextSig()
		}
		if check() {
			return true
		}
	}
}

type lazyRuntimeListenSnapshot struct {
	mu     sync.Mutex
	loaded bool
	snap   *runtimeListenSnapshot
}

func (l *lazyRuntimeListenSnapshot) get() *runtimeListenSnapshot {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.loaded {
		fn := captureRuntimeListenSnapshotFn
		if fn == nil {
			fn = newRuntimeListenSnapshot
		}
		l.snap = fn()
		l.loaded = true
	}
	return l.snap
}

func (r *localRuntimeReadiness) getListenSnapshot() *runtimeListenSnapshot {
	if r == nil {
		return nil
	}
	if r.listenSnapshot != nil {
		return r.listenSnapshot
	}
	return r.listenSnapshotLazy.get()
}

func readLocalRuntimeReadiness() localRuntimeReadiness {
	r := localRuntimeReadiness{runtimePorts: map[int]bool{}, gostRuntimePorts: map[int]bool{}, tunnelRuntimePorts: map[int]bool{}, gostRuntimePortProtocols: map[int]map[string]bool{}, tunnelRuntimePortProtocols: map[int]map[string]bool{}, gostRuntimeReady: true, tunnelRuntimeReady: true, sharedRuntimeReady: true, serviceActiveCache: map[string]bool{}, kernelSnapshot: newKernelForwardSnapshot(), listenSnapshotLazy: &lazyRuntimeListenSnapshot{}}
	load := func(path, svc, kind string, ports map[int]bool, protos map[int]map[string]bool, ready *bool) {
		ls, ok := readGostRuntimeServiceListens(path)
		hasWork := ok && len(ls) > 0
		logR := func(k string, d time.Duration) {
			logRateLimited(k+":"+kind, d, "%s kind=%s service=%s path=%s", k, kind, svc, path)
		}
		if !ok {
			if _, err := os.Stat(path); err == nil {
				logR("runtime-config-unreadable", agentReportLogInterval)
			}
		} else if !hasWork {
			logR("runtime-config-empty", 5*time.Minute)
		}
		for _, l := range ls {
			if p := addrPort(l.Addr); p > 0 {
				r.runtimePorts[p], ports[p] = true, true
				doIf(protos[p] == nil, func() { protos[p] = map[string]bool{} })
				each(runtimeProtocols(normalizeRuntimeProtocol(l.Protocol)), func(pr string) { protos[p][pr] = true })
			}
		}
		active := hasWork && managedServiceActive(svc)
		r.serviceActiveCache[svc], r.serviceStates = active, append(r.serviceStates, localRuntimeServiceState{Name: svc, Active: active, HasWork: hasWork})
		doIf(hasWork && !active, func() {
			logR("runtime-service-inactive", agentReportLogInterval)
			r.sharedRuntimeReady, *ready = false, false
		})
	}
	load(runtimeConfigPath, runtimeServiceName, "gost", r.gostRuntimePorts, r.gostRuntimePortProtocols, &r.gostRuntimeReady)
	load(tunnelRuntimeConfigPath, tunnelRuntimeServiceName, "tunnel-gost", r.tunnelRuntimePorts, r.tunnelRuntimePortProtocols, &r.tunnelRuntimeReady)
	return r
}
func readLocalRuntimeReadinessCached() localRuntimeReadiness {
	localRuntimeReadinessCacheMu.Lock()
	defer localRuntimeReadinessCacheMu.Unlock()
	if localRuntimeReadinessCacheInvalid || localRuntimeReadinessCacheResult == nil || time.Since(localRuntimeReadinessCachedAt) >= localRuntimeReadinessCacheTTL {
		r := readLocalRuntimeReadinessFn()
		localRuntimeReadinessCacheResult, localRuntimeReadinessCachedAt, localRuntimeReadinessCacheInvalid = &r, time.Now(), false
	}
	cloneP := func(m map[int]map[string]bool) map[int]map[string]bool {
		o := make(map[int]map[string]bool, len(m))
		for k, v := range m {
			o[k] = maps.Clone(v)
		}
		return o
	}
	s := *localRuntimeReadinessCacheResult
	s.runtimePorts, s.gostRuntimePorts, s.tunnelRuntimePorts, s.serviceActiveCache, s.gostRuntimePortProtocols, s.tunnelRuntimePortProtocols, s.serviceStates = cloneBMap(s.runtimePorts), cloneBMap(s.gostRuntimePorts), cloneBMap(s.tunnelRuntimePorts), cloneBMap(s.serviceActiveCache), cloneP(s.gostRuntimePortProtocols), cloneP(s.tunnelRuntimePortProtocols), slices.Clone(s.serviceStates)
	return s
}
func invalidateLocalRuntimeReadinessCache() {
	withLock(&localRuntimeReadinessCacheMu, func() { localRuntimeReadinessCacheInvalid = true })
	withLock(&desiredRuntimeReadyMu, func() { desiredGostRuntimeReadyCache = map[string]desiredRuntimeReadyCacheEntry{} })
	withLock(&gostRuntimeListensCacheMu, func() { clear(gostRuntimeListensCache) })
	invalidateOccupiedPortsCache()
	broadcastManagedRuntimeListenReady()
}
func (r *localRuntimeReadiness) gostReadyForPortInScope(port int, protocol, scope string) bool {
	if r == nil || port <= 0 {
		return false
	}
	tun := pick(strings.TrimSpace(scope) == desiredGostTunnelRuntimeScope, r.tunnelRuntimePorts[port], !r.gostRuntimePorts[port])
	protos := pick(tun, r.tunnelRuntimePortProtocols, r.gostRuntimePortProtocols)
	return pick(tun, r.tunnelRuntimeReady, r.gostRuntimeReady) && pick(tun, r.tunnelRuntimePorts, r.gostRuntimePorts)[port] && len(protos[port]) > 0 && !slices.ContainsFunc(runtimeProtocols(protocol), func(p string) bool { return !protos[port][p] && !protos[port]["both"] }) && runtimeListenPortReady(r.getListenSnapshot(), port, protocol, gostRuntimeNeedles)
}
func addrPort(addr string) int {
	t := strings.TrimSpace(addr)
	doIf(strings.LastIndex(t, "://") >= 0, func() { t = t[strings.LastIndex(t, "://")+3:] })
	_, raw, err := net.SplitHostPort(t)
	doIf(err != nil && strings.LastIndexByte(t, ':') >= 0, func() { raw = t[strings.LastIndexByte(t, ':')+1:] })
	port, err := strconv.Atoi(strings.Trim(strings.TrimSpace(raw), "[]"))
	return pick(err == nil && validActionPort(port), port, 0)
}
func localRuleManagedServiceGroups(ft string, port int, protocol string) [][]string {
	ft, p, pr := strings.TrimSpace(ft), strconv.Itoa(port), normalizeRuntimeProtocol(protocol)
	return pick(port <= 0 || (ft != "realm" && ft != "socat"), nil, pick(ft == "socat" && pr == "both", [][]string{{"justforward-socat-tcp-" + p}, {"justforward-socat-udp-" + p}}, [][]string{appendIf([]string{"justforward-" + ft + "-" + pr + "-" + p}, pr != "udp", "justforward-"+ft+"-"+p)}))
}
func managedRuleListenProcessNeedles(ft string) []string {
	ft = strings.TrimSpace(ft)
	return pick(ft == "realm" || ft == "socat", []string{ft}, nil)
}
func managedRuleServiceListenReady(ft string, port int, proto string, r *localRuntimeReadiness) bool {
	gs := localRuleManagedServiceGroups(ft, port, proto)
	if r == nil || len(gs) == 0 {
		return false
	}
	doIf(r.serviceActiveCache == nil, func() { r.serviceActiveCache = map[string]bool{} })
	act := func(n string) bool {
		n = sanitizeServiceName(n)
		v, ok := r.serviceActiveCache[n]
		doIf(n != "" && !ok, func() { v = managedServiceActive(n); r.serviceActiveCache[n] = v })
		return n != "" && v
	}
	return !slices.ContainsFunc(gs, func(a []string) bool { return !slices.ContainsFunc(a, act) }) && runtimeListenPortReady(r.getListenSnapshot(), port, proto, managedRuleListenProcessNeedles(ft))
}

func newKernelForwardSnapshot() *kernelForwardSnapshot {
	return &kernelForwardSnapshot{cmdCache: map[string]string{}, markers: map[int]bool{}}
}
func actionRequiresKernelForwardConsistency(a action) bool {
	ft, st := strings.TrimSpace(a.ForwardType), strings.TrimSpace(a.StatusType)
	return a.SourcePort > 0 && st != "runtime" && st != "tunnel" && (ft == "iptables" || ft == "nftables")
}
func (s *kernelForwardSnapshot) actionApplyReady(a action) bool {
	return s.kernelRuleApplyPresent(a.ForwardType, a.RuleID, a.SourcePort, a.TargetIP, a.TargetPort, a.Protocol)
}
func (s *kernelForwardSnapshot) desiredActionConsistent(a action) bool {
	op := strings.TrimSpace(a.Op)
	return !actionRequiresKernelForwardConsistency(a) || (op == "apply" && s.actionApplyReady(a)) || (op == "remove" && !s.kernelRuleResiduePresent(a.ForwardType, a.RuleID, a.SourcePort, a.Protocol)) || (op != "apply" && op != "remove")
}
func accessLimitActionSerialKeys(a action) []string {
	return appendIf(appendIf(appendIf(nil, a.PortAccessLimits != nil, "access-limit:port"), a.IPAccessLimits != nil, "access-limit:ip"), a.ConnectionLimits != nil, "access-limit:conn")
}
func (s *kernelForwardSnapshot) cachedCmd(key string, res func() (string, bool), args ...string) string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	doIf(s.cmdCache == nil, func() { s.cmdCache = map[string]string{} })
	out, ok := s.cmdCache[key]
	if !ok {
		if bin, found := res(); found {
			raw, err := commandOutputWithTimeout(5*time.Second, bin, args...)
			doIf(err == nil, func() { out = string(raw) })
		}
		s.cmdCache[key] = out
	}
	return out
}
func (s *kernelForwardSnapshot) nftText(k string, a ...string) string {
	return s.cachedCmd("nft:"+k, resolveNftExecutable, a...)
}
func (s *kernelForwardSnapshot) iptText(bin, tbl, ch string) string {
	if strings.TrimSpace(bin) == "" {
		return ""
	}
	isV6 := strings.Contains(strings.ToLower(filepath.Base(bin)), "ip6tables")
	return s.cachedCmd("ipt:"+bin+":"+tbl+":"+ch, func() (string, bool) { return resolveIptablesExecutable(isV6) }, appendIf([]string{"-w", "5", "-t", tbl, "-S"}, ch != "", ch)...)
}
func anyDnatLine(text, needle string, reqInst bool, fn func(string) bool) bool {
	return anyLine(text, func(r string) bool {
		l := kernelNormalizeLine(r)
		return strings.Contains(l, needle) && (!reqInst || lineBelongsToCurrentInstanceIptables(l)) && fn(l)
	})
}
func (s *kernelForwardSnapshot) externalForwardAllowPresent(ruleID int, target, iptBin string, assumeIpt bool) bool {
	fwd := s.iptText(iptBin, "filter", "FORWARD")
	if iptRest := iptablesFilterForwardIsRestrictive(fwd); iptRest && !lineHasJustForwardRuleMarker(fwd, ruleID) {
		return false
	} else if rs := s.nftText("ruleset", "-n", "-a", "list", "ruleset"); rs != "" {
		inC, outC := jfRuleComment(ruleID)+"-in", jfRuleComment(ruleID)+"-out"
		return !slices.ContainsFunc(findRestrictiveExternalNftForwardChains(rs, pick(isIPv6Host(target), "ip6", "ip"), assumeIpt || iptRest), func(c nftChainRef) bool { return !strings.Contains(c.Body, inC) || !strings.Contains(c.Body, outC) })
	}
	return true
}
func (s *kernelForwardSnapshot) kernelRuleApplyPresent(ft string, ruleID, srcPort int, targetIP string, targetPort int, proto string) bool {
	if srcPort <= 0 {
		return false
	}
	target, protos := strings.ToLower(cleanForwardHost(targetIP)), runtimeProtocols(proto)
	iptBin, ft := iptablesAgentBinaryForTarget(target), strings.TrimSpace(ft)
	match := func(text, needle string, reqInst bool, tgt string) bool {
		return !slices.ContainsFunc(protos, func(p string) bool {
			return !anyDnatLine(text, needle, reqInst, func(l string) bool {
				return kernelLineHasProtoDport(l, p, srcPort) && kernelLineDnatTargetMatches(l, tgt, targetPort)
			})
		})
	}
	if ft == "nftables" {
		t := s.nftText("table", "-n", "-a", "list", "table", "inet", nftForwardTableName)
		return t != "" && strings.Contains(t, "jf-dnat-masquerade") && match(t, "dnat", false, targetIP) && (ruleID <= 0 || (strings.Contains(t, jfRuleComment(ruleID)+"-in") && strings.Contains(t, jfRuleComment(ruleID)+"-out") && s.externalForwardAllowPresent(ruleID, target, iptBin, false)))
	}
	return ft != "iptables" || (match(s.iptText(iptBin, "nat", "PREROUTING"), "-j DNAT", true, target) && (ruleID <= 0 || s.externalForwardAllowPresent(ruleID, target, iptBin, true)))
}
func (s *kernelForwardSnapshot) kernelRuleResiduePresent(ft string, ruleID, srcPort int, proto string) bool {
	protos, ft := runtimeProtocols(proto), strings.TrimSpace(ft)
	hasP := func(l string) bool {
		return slices.ContainsFunc(protos, func(p string) bool { return kernelLineHasProtoDport(l, p, srcPort) })
	}
	return srcPort > 0 && ((ft == "nftables" && anyDnatLine(s.nftText("table", "-n", "-a", "list", "table", "inet", nftForwardTableName), "", false, func(l string) bool {
		return l != "" && ((ruleID > 0 && lineHasJustForwardRuleMarker(l, ruleID)) || (strings.Contains(l, "dnat") && hasP(l)))
	})) || (ft == "iptables" && slices.ContainsFunc(iptablesAgentBinaries(), func(b string) bool { return anyDnatLine(s.iptText(b, "nat", "PREROUTING"), "-j DNAT", true, hasP) })))
}
func kernelNormalizeLine(l string) string { return strings.Join(strings.Fields(l), " ") }
func kernelLineHasProtoDport(l, pr string, port int) bool {
	lp, p, ok := kernelLineDport(l)
	return port > 0 && ok && lp == strings.TrimSpace(pr) && p == port
}
func kernelLineDnatTargetMatches(line, targetIP string, targetPort int) bool {
	target := strings.ToLower(cleanForwardHost(targetIP))
	tp := net.ParseIP(target)
	lt, lp, ok := kernelLineDnatTarget(strings.ToLower(line))
	lc := strings.ToLower(cleanForwardHost(lt))
	parsed := net.ParseIP(lc)
	return target == "" || targetPort <= 0 || tp == nil || (ok && lp == targetPort && pick(parsed != nil, tp.Equal(parsed), lc == target))
}
func kernelLineDport(line string) (string, int, bool) {
	for _, pr := range [2]string{"tcp", "udp"} {
		if strings.Contains(line, "-p "+pr+" ") || strings.Contains(line, "meta l4proto "+pr) || strings.Contains(line, pr+" dport ") {
			for _, pfx := range [2]string{"--dport ", pr + " dport "} {
				_, after, ok := strings.Cut(line, pfx)
				tok, _, _ := strings.Cut(strings.TrimSpace(after), " ")
				if p, err := strconv.Atoi(strings.Trim(tok, "[];,")); ok && err == nil && validActionPort(p) {
					return pr, p, true
				}
			}
		}
	}
	return "", 0, false
}
func kernelLineDnatTarget(line string) (string, int, bool) {
	_, after, ok := strings.Cut(line, "--to-destination ")
	if !ok {
		if _, dnatRest, hasDnat := strings.Cut(line, " dnat "); hasDnat {
			_, after, ok = strings.Cut(dnatRest, " to ")
		}
		if !ok {
			_, after, ok = strings.Cut(line, " to ")
		}
	}
	tok, _, _ := strings.Cut(strings.TrimSpace(after), " ")
	tok = strings.Trim(tok, "\"'`;,")
	if h, ps, err := net.SplitHostPort(tok); ok && err == nil {
		if p := atoi(strings.Trim(ps, "[];,")); p > 0 {
			return strings.Trim(h, "[]"), p, true
		}
	}
	return pick(ok && tok != "", strings.Trim(tok, "[]"), ""), 0, false
}
func (s *kernelForwardSnapshot) iptablesJustForwardMarkerSeenForPort(port int) bool {
	if s == nil || port <= 0 {
		return false
	}
	var loaded bool
	withLock(&s.mu, func() { loaded = s.mangleLoaded })
	if !loaded {
		pat, found := jfStatPortPrefixRegex(), map[int]bool{}
		for _, bin := range iptablesAgentBinaries() {
			for _, m := range pat.FindAllSubmatch([]byte(s.iptText(bin, "mangle", "")), -1) {
				mp, ok := parseUint64Bytes(m[1])
				doIf(ok && mp > 0, func() { found[int(mp)] = true })
			}
		}
		withLock(&s.mu, func() {
			s.mangleLoaded = true
			doIf(s.markers == nil, func() { s.markers = map[int]bool{} })
			maps.Copy(s.markers, found)
		})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.markers[port]
}

func localRuntimeStateForHeartbeat() (string, *localRuntimeStatePayload) {
	rd, rs := readLocalRuntimeReadinessCached(), readLocalRuleStates()
	ks := rd.kernelSnapshot
	if ks == nil {
		ks = newKernelForwardSnapshot()
	}
	seen, byPort, resByPort := make(map[string]bool, len(rs)), map[string][]string{}, map[string]*localRuleState{}
	for _, s := range rs {
		if strings.TrimSpace(s.Port) != "" {
			byPort[s.Port] = append(byPort[s.Port], s.Protocol)
		}
	}
	rec := func(ft, line string, reqM bool) bool {
		proto, port, ok := kernelLineDport(line)
		p := strconv.Itoa(port)
		if !ok || len(byPort[p]) > 0 || (reqM && !ks.iptablesJustForwardMarkerSeenForPort(port)) {
			return false
		}
		ip, tp, _ := kernelLineDnatTarget(line)
		rid := pick(ft == "nftables", extractJustForwardRuleIDFromLine(line), 0)
		if it := resByPort[p]; it == nil {
			resByPort[p] = &localRuleState{Port: p, RuleID: rid, ForwardType: ft, TargetIP: ip, TargetPort: tp, Protocol: proto}
		} else {
			it.RuleID, it.TargetIP, it.TargetPort, it.Protocol = cmp.Or(it.RuleID, rid), cmp.Or(it.TargetIP, ip), cmp.Or(it.TargetPort, tp), pick(it.Protocol == proto, proto, "both")
		}
		return false
	}
	if !kernelTrafficUnavailable() {
		anyDnatLine(ks.nftText("table", "-n", "-a", "list", "table", "inet", nftForwardTableName), "dnat", false, func(l string) bool { return rec("nftables", l, false) })
		for _, b := range iptablesAgentBinaries() {
			anyDnatLine(ks.iptText(b, "nat", "PREROUTING"), "-j DNAT", true, func(l string) bool { return rec("iptables", l, true) })
		}
	}
	for _, it := range resByPort {
		rs, byPort[it.Port] = append(rs, *it), append(byPort[it.Port], it.Protocol)
	}
	for _, s := range rs {
		seen[fmt.Sprintf("%d:%s:%s", s.RuleID, s.Port, normalizeRuntimeProtocol(s.Protocol))] = true
	}
	for _, s := range desiredRunningRuleStatesSnapshot() {
		k := fmt.Sprintf("%d:%s:%s", s.RuleID, s.Port, normalizeRuntimeProtocol(s.Protocol))
		doIf(!seen[k] && slices.ContainsFunc(byPort[s.Port], func(rp string) bool { return !runtimeProtocolsOverlap(rp, s.Protocol) }), func() { seen[k], rs = true, append(rs, s) })
	}
	rules, tunnels := make([]localRuntimeRuleState, 0, len(rs)), []localRuntimeTunnelState{}
	for _, st := range rs {
		if port := atoi(st.Port); port > 0 {
			ft := strings.TrimSpace(st.ForwardType)
			ready := (ft == "guard" && protocolGuardRuleStateReady(st, &rd)) || (ft == "justforward" && isJustForwardLocalRuleReady(st, &rd)) || ((ft == "realm" || ft == "socat") && managedRuleServiceListenReady(ft, port, st.Protocol, &rd)) || ((ft == "iptables" || ft == "nftables") && rd.kernelSnapshot != nil && rd.kernelSnapshot.kernelRuleApplyPresent(ft, st.RuleID, port, st.TargetIP, st.TargetPort, st.Protocol)) || (slices.Contains(gostForwardTypes, ft) && rd.gostReadyForPortInScope(port, gostRuntimeListenProtocol(ft, st.Protocol), desiredGostRuntimeScope(ft))) || (!slices.Contains([]string{"guard", "justforward", "realm", "socat", "iptables", "nftables"}, ft) && !slices.Contains(gostForwardTypes, ft))
			rules = append(rules, localRuntimeRuleState{Port: port, RuleID: st.RuleID, TunnelID: st.TunnelID, ForwardType: ft, TargetIP: strings.TrimSpace(st.TargetIP), TargetPort: st.TargetPort, Protocol: strings.TrimSpace(st.Protocol), Ready: ready})
		}
	}
	if files, err := os.ReadDir(agentStateDir); err == nil {
		for _, f := range files {
			if p, ok := cutAffix(f.Name(), "tunnel_", ".id"); ok {
				pv, tid, ft := atoi(p), readTunnelIDByPort(p), strings.TrimSpace(readTunnelForwardTypeByPort(p))
				tunnels = appendIf(tunnels, pv > 0 && tid > 0, localRuntimeTunnelState{Port: pv, TunnelID: tid, ForwardType: ft, Ready: (ft != "gost-tunnel" || rd.gostReadyForPortInScope(pv, "tcp", desiredGostTunnelRuntimeScope)) && (ft != "justforward-tunnel-probe" || isJustForwardTunnelProbeListening(pv))})
			}
		}
	}
	slices.SortFunc(rules, func(a, b localRuntimeRuleState) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), cmp.Compare(a.RuleID, b.RuleID))
	})
	slices.SortFunc(tunnels, func(a, b localRuntimeTunnelState) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), cmp.Compare(a.TunnelID, b.TunnelID))
	})
	st, h := localRuntimeStatePayload{Rules: rules, Tunnels: tunnels, Services: rd.serviceStates}, fnv64aAddInt(fnv64aOffset, len(rules))
	for _, r := range rules {
		h = fnv64aAddBool(fnv64aAddField(fnv64aAddField(fnv64aAddInt(fnv64aAddField(fnv64aAddField(fnv64aAddInt(fnv64aAddInt(fnv64aAddInt(h, r.Port), r.RuleID), r.TunnelID), r.ForwardType), r.TargetIP), r.TargetPort), r.Protocol), r.TransportVersion), r.Ready)
	}
	h = fnv64aAddInt(fnv64aAddByte(h, 'T'), len(tunnels))
	for _, t := range tunnels {
		h = fnv64aAddBool(fnv64aAddField(fnv64aAddField(fnv64aAddInt(fnv64aAddInt(h, t.Port), t.TunnelID), t.ForwardType), t.TransportVersion), t.Ready)
	}
	h = fnv64aAddInt(fnv64aAddByte(h, 'S'), len(st.Services))
	for _, s := range st.Services {
		h = fnv64aAddByte(fnv64aAddField(fnv64aAddField(fnv64aAddField(fnv64aAddBool(fnv64aAddBool(fnv64aAddField(h, s.Name), s.Active), s.HasWork), s.Status), s.Message), s.ConnectionState), pick[byte](s.HooksReady == nil, 2, pick[byte](s.HooksReady != nil && *s.HooksReady, 1, 0)))
	}
	sig, send := strconv.FormatUint(h, 16), false
	localRuntimeStateMu.Lock()
	send = forceSendLocalRuntimeState || sig != lastLocalRuntimeStateSignature
	doIf(send, func() { lastLocalRuntimeStateSignature, forceSendLocalRuntimeState = sig, false })
	localRuntimeStateMu.Unlock()
	return sig, pick(send, &st, nil)
}
func requestLocalRuntimeStateUpload() {
	withLock(&localRuntimeStateMu, func() { forceSendLocalRuntimeState = true })
	invalidateLocalRuntimeReadinessCache()
}

func handleRuntimeAction(cfg Config, a action, actionMessage *actionMessage, jobResult *actionJobResult) bool {
	if shouldSkipRuntimeAction(a) {
		return true
	}
	ft := strings.TrimSpace(a.ForwardType)
	var lerr error
	var lpfx, lmsg string
	switch ft {
	case "ip-access-limit-sync":
		lerr, lpfx, lmsg = configureIPAccessLimits(a.IPAccessLimits, false), "IP限制未生效: ", fmt.Sprintf("IP限制已同步 users=%d; different source IPs share entry-host quota; probation=5s bidirectionalBytes>=512", len(a.IPAccessLimits))
	case "connection-limit-sync":
		lerr, lmsg = syncConnectionLimits(a.ConnectionLimits, false), fmt.Sprintf("连接数限制已同步 users=%d; TCP/UDP IPv4/IPv6 share entry-host user quota", len(a.ConnectionLimits))
	case "port-access-limit-sync":
		lerr, lmsg = syncPortAccessLimits(systemPortLimitFirewall{}, a.PortAccessLimits, false), fmt.Sprintf("TCP port access limits synchronized users=%d; existing forwarding connections preserved", len(a.PortAccessLimits))
	case "realm-tunnel-sync", "gost-runtime-sync":
	default:
		actionMessage.set("unsupported runtime action: %s", ft)
		return false
	}
	if lmsg != "" {
		ok := lerr == nil
		doIf(ft == "port-access-limit-sync", func() { rememberPortLimitHealth(a, ok) })
		rememberRuntimeActionResult(a, ok)
		doIf(lerr != nil, func() { lmsg = lpfx + lerr.Error(); logRateLimited(ft, agentReportLogInterval, "%s", lmsg) })
		doIf(a.ReportStatus != nil && *a.ReportStatus, func() { reportActionStatus(cfg, a, ok, lmsg) })
		return ok
	}
	isGost, ok := ft == "gost-runtime-sync", true
	var tx *managedConfigTransaction
	fail := func(f string, args ...any) { ok = false; actionMessage.set(f, args...); logf(f, args...) }
	if len(a.ManagedConfigs) > 0 {
		var err error
		if tx, err = applyManagedConfigs(a.ManagedConfigs); err != nil {
			fail("%s forwardType=%s: %v", pick(isGost, "managed config validation failed", "realm tunnel managed config failed"), ft, err)
		}
	}
	if ok && isGost {
		prepareGostRuntimeBeforeSync(tx, a.ForceRuntimeSync)
		doIf(!a.ForceRuntimeSync, func() { protectGostRuntimeRollback(tx) })
		if ok = syncGostRuntimeNative(tx, a.ForceRuntimeSync, actionMessage); ok && strings.TrimSpace(a.Op) == "apply" && len(a.ManagedConfigs) > 0 {
			invalidateLocalRuntimeReadinessCache()
			if !waitUntilWithSignal(12*time.Second, 300*time.Millisecond, managedRuntimeListenReadySignal, nil, func() bool { return managedRuntimeSyncReady(a) }) {
				fail("managed runtime listeners not ready after sync: %s", ft)
			}
		}
	} else if ok {
		if tx != nil {
			tx.setRuntimeRestore(realmTunnelExitConfigPath, func() bool {
				return syncRealmTunnelExitRuntime(false) == nil
			})
		}
		prepareRealmTunnelBeforeSync(a.ForceRuntimeSync)
		err := syncRealmTunnelExitRuntime(a.ForceRuntimeSync)
		doIf(err != nil, func() { fail("realm tunnel exit sync failed: %v", err) })
	}
	if tx != nil && !ok {
		logf("managed config rollback complete forwardType=%s ok=%v configs=%d", ft, tx.rollback(), len(a.ManagedConfigs))
	} else if tx != nil && isGost && jobResult != nil && jobResult.hasDependents() {
		jobResult.setFinalizers(tx.commit, func() {
			sharedGostRuntimeSyncGate.Lock()
			defer sharedGostRuntimeSyncGate.Unlock()
			if isOlderAction(a, false) {
				tx.commit()
			} else {
				rb := tx.rollback()
				requestLocalRuntimeStateUpload()
				logf("managed config dependent rollback complete forwardType=%s ok=%v configs=%d", ft, rb, len(a.ManagedConfigs))
			}
		})
	} else if tx != nil {
		tx.commit()
	}
	doIf(ok, func() { reconcileHostFirewallPortsIfChanged() })
	rememberRuntimeActionResult(a, ok)
	invalidateLocalRuntimeReadinessCache()
	if a.ReportStatus != nil && *a.ReportStatus {
		fm := cmp.Or(strings.TrimSpace(actionMessage.get()), strings.TrimSpace(a.FailureMessage), "runtime action failed: "+ft)
		doIf(isGost && !ok, func() { actionMessage.set("%s", fm) })
		reportActionStatus(cfg, a, ok, actionMessage.get())
	}
	return ok
}

func handleActionJobWithRuntimeSnapshot(cfg Config, a action, releaseGate func(), prev *localActionRuntimeSnapshot, jobResult *actionJobResult) bool {
	if agentSuperseded.Load() {
		return false
	}
	msg := &actionMessage{}
	if strings.TrimSpace(a.StatusType) == "runtime" {
		return handleRuntimeAction(cfg, a, msg, jobResult)
	}
	if a.HandoffOnly {
		defer invalidateLocalRuntimeReadinessCache()
		return cleanupStaleRuntimeBeforeApply(a, msg, prev)
	}
	ok, skipped, rep, kern := true, false, shouldReportActionStatus(a), actionRequiresKernelForwardConsistency(a)
	if a.Op == "apply" {
		if ok = cleanupStaleRuntimeBeforeApply(a, msg, prev); ok {
			cleanupKernelForwardPortBeforeApply(a)
			ft := strings.ToLower(strings.TrimSpace(a.ForwardType))
			if ft == "justforward-tunnel-probe" {
				if err := ensureJustForwardTunnelProbeListener(a.SourcePort); err != nil {
					msg.set("%s", err.Error())
					ok = false
				}
			} else if slices.Contains(portForwardTools, ft) || (!slices.Contains([]string{"gost-tunnel", "gost-tunnel-exit", "gost-tunnel-hop", "guard"}, ft) && a.PortForward != nil) {
				reclaimOrphanedPortProcessesBeforeApply(a)
				ok = applyPortForwardAction(a, msg) && ok
			}
			doIf(a.Failover != nil && a.Failover.Enabled, func() { ok = startFailoverProxy(a.RuleID, a.SourcePort, *a.Failover, msg) && ok })
		}
		doIf(releaseGate != nil, releaseGate)
		if ok && a.SourcePort > 0 && actionUsesManagedListener(a) {
			invalidateLocalRuntimeReadinessCache()
			if !waitForManagedRuntimeActionListenReady(a, 12*time.Second) {
				ok = false
				m := fmt.Sprintf("managed runtime listener not ready after apply port=%d protocol=%s forwardType=%s", a.SourcePort, normalizeRuntimeProtocol(a.Protocol), strings.TrimSpace(a.ForwardType))
				msg.set("%s", m)
				logRateLimited(fmt.Sprintf("managed-runtime-listen-missing:%d:%s:%s", a.SourcePort, normalizeRuntimeProtocol(a.Protocol), a.ForwardType), agentReportLogInterval, "%s %s owner=%s", m, actionLogSummary(a), listenPortOwnerSummary(a.SourcePort))
				requestLocalRuntimeStateUpload()
			}
		}
		doIf(ok && rep, func() { writeState(a) })
	} else {
		if skipped = shouldSkipRemoveForReassignedPort(a); !skipped {
			stopFailoverProxy(a.RuleID, a.SourcePort)
			if strings.EqualFold(strings.TrimSpace(a.ForwardType), "justforward-tunnel-probe") {
				stopJustForwardTunnelProbeListener(a.SourcePort)
			} else {
				ok = removePortForwardAction(a, msg) && ok
			}
			reclaimOrphanedPortProcesses(a.SourcePort, a.Protocol, "remove-action")
			cleanupLocalManagedRuleServices(a)
			doIf(rep && !kern && shouldRemovePortStateForAction(a), func() { removeState(a.SourcePort) })
		}
		doIf(releaseGate != nil, releaseGate)
	}
	if skipped {
		requestLocalRuntimeStateUpload()
		return ok
	}
	if ok && kern && !newKernelForwardSnapshot().desiredActionConsistent(a) {
		ok = false
		m := fmt.Sprintf("kernel firewall state mismatch after %s", strings.TrimSpace(a.Op))
		msg.set("%s", m)
		logRateLimited(fmt.Sprintf("kernel-forward-mismatch:%d:%d:%s:%s", a.RuleID, a.SourcePort, a.ForwardType, a.Op), agentReportLogInterval, "%s %s", m, actionLogSummary(a))
		requestLocalRuntimeStateUpload()
	}
	if ok && a.Op == "apply" {
		if d, ex := desiredRunningRuleForAction(a); ex && countingRuleModeForForwardType(d.ForwardType) == countingRuleProcess {
			ensureCountingChainsIfNeeded(d)
		}
	} else if ok && a.Op == "remove" && rep && kern && shouldRemovePortStateForAction(a) {
		removeState(a.SourcePort)
	}
	reconcileHostFirewallPortsIfChanged()
	doIf(rep, func() { reportActionStatus(cfg, a, ok && a.Op == "apply", msg.get()) })
	invalidateLocalRuntimeReadinessCache()
	return ok
}

func effectiveActionListenPort(a action) int {
	if a.PortForward != nil && a.PortForward.ListenPort > 0 {
		return a.PortForward.ListenPort
	}
	return a.SourcePort
}
func waitForManagedRuntimeActionListenReady(a action, timeout time.Duration) bool {
	first, port, ft := true, effectiveActionListenPort(a), strings.TrimSpace(a.ForwardType)
	return waitUntilWithSignal(timeout, 200*time.Millisecond, managedRuntimeListenReadySignal, nil, func() bool {
		uc := first
		first = false
		if ft == "realm" || ft == "socat" {
			r := pick(uc, readLocalRuntimeReadinessCached, readLocalRuntimeReadinessFn)()
			return managedRuleServiceListenReady(a.ForwardType, port, a.Protocol, &r)
		}
		if slices.Contains(gostForwardTypes, ft) {
			return (uc && desiredGostRuntimeReady(port, a.Protocol, a.ForwardType)) || (!uc && port > 0 && func(r localRuntimeReadiness) bool {
				return r.gostReadyForPortInScope(port, gostRuntimeListenProtocol(a.ForwardType, a.Protocol), desiredGostRuntimeScope(a.ForwardType))
			}(readLocalRuntimeReadinessFn()))
		}
		return true
	})
}
func reportActionStatus(cfg Config, a action, run bool, m string) {
	doIf(shouldReportActionStatus(a), func() { enqueueActionStatusReport(cfg, a, run, m) })
}
func shouldSkipRemoveForReassignedPort(a action) bool {
	if a.Op != "remove" || a.RuleID <= 0 || a.SourcePort <= 0 || strings.TrimSpace(a.StatusType) == "tunnel" {
		return false
	}
	if d, ok := desiredRunningRuleForAction(a); ok && d.RuleID > 0 && (d.RuleID != a.RuleID || (d.TunnelID != a.TunnelID && (d.TunnelID > 0 || a.TunnelID > 0)) || (strings.TrimSpace(d.ForwardType) != "" && strings.TrimSpace(a.ForwardType) != "" && strings.TrimSpace(d.ForwardType) != strings.TrimSpace(a.ForwardType)) || normalizeRuntimeProtocol(d.Protocol) != normalizeRuntimeProtocol(a.Protocol)) {
		return true
	}
	p := strconv.Itoa(a.SourcePort)
	lrid, ltid := readRuleIDByPort(p), readRuleTunnelIDByPort(p)
	_, _, lp, ok := readTargetInfo(p)
	return (lrid > 0 && lrid == a.RuleID && ltid != a.TunnelID && (ltid > 0 || a.TunnelID > 0)) || (lrid > 0 && lrid != a.RuleID && (!ok || runtimeProtocolsOverlap(lp, a.Protocol)))
}

func hashFailoverSpec(h uint64, f *failoverSpec) uint64 {
	if f == nil {
		return fnv64aAddByte(h, 0)
	}
	h = fnv64aAddInt(fnv64aAddBool(fnv64aAddInt(fnv64aAddInt(fnv64aAddField(fnv64aAddField(fnv64aAddField(fnv64aAddInt(fnv64aAddBool(fnv64aAddByte(h, 1), f.Enabled), f.ListenPort), f.BindAddress), f.Protocol), f.Strategy), f.FailoverSeconds), f.RecoverSeconds), f.AutoFailback), len(f.Targets))
	for _, t := range f.Targets {
		h = fnv64aAddInt(fnv64aAddField(h, t.TargetIP), t.TargetPort)
	}
	return h
}
func rememberDesiredRunningRules(rules []runningRule) {
	h, validCnt := fnv64aAddInt(fnv64aOffset, len(rules)), 0
	for _, r := range rules {
		if r.RuleID > 0 && r.SourcePort > 0 {
			validCnt++
			h = hashFailoverSpec(fnv64aAddField(fnv64aAddField(fnv64aAddInt(fnv64aAddField(fnv64aAddInt(fnv64aAddInt(fnv64aAddInt(h, r.RuleID), r.TunnelID), r.SourcePort), r.TargetIP), r.TargetPort), r.Protocol), r.ForwardType), r.Failover)
			if g := r.GroupHealth; g != nil {
				h = fnv64aAddInt(fnv64aAddInt(fnv64aAddInt(fnv64aAddInt(fnv64aAddByte(h, 1), g.GroupID), g.MemberID), g.FailoverSeconds), g.RecoverSeconds)
			}
		}
	}
	desiredRunningRuleMu.Lock()
	defer desiredRunningRuleMu.Unlock()
	if desiredRunningRulesInit && desiredRunningRulesDigest == h && desiredRunningRulesValidCnt == validCnt && len(desiredRunningRulesByRulePort) == validCnt {
		return
	}
	next, nextByRP := make(map[string]runningRule, validCnt), make(map[string]runningRule, validCnt)
	for _, r := range rules {
		if r.RuleID > 0 && r.SourcePort > 0 {
			next[actionPortProtocolKey(r.SourcePort, r.Protocol)], nextByRP[runningRuleIDPortKey(r.RuleID, r.SourcePort)] = r, r
		}
	}
	delete(nextByRP, "")
	desiredRunningRulesByPort, desiredRunningRulesByRulePort, desiredRunningRulesInit, desiredRunningRulesDigest, desiredRunningRulesValidCnt = next, nextByRP, true, h, len(nextByRP)
}
func desiredRunningRuleStatesSnapshot() []localRuleState {
	desiredRunningRuleMu.Lock()
	defer desiredRunningRuleMu.Unlock()
	out := make([]localRuleState, 0, len(desiredRunningRulesByRulePort))
	for _, r := range desiredRunningRulesByRulePort {
		out = appendIf(out, r.RuleID > 0 && r.SourcePort > 0, localRuleState{Port: strconv.Itoa(r.SourcePort), RuleID: r.RuleID, TunnelID: r.TunnelID, ForwardType: r.ForwardType, TargetIP: r.TargetIP, TargetPort: r.TargetPort, Protocol: normalizeRuntimeProtocol(r.Protocol)})
	}
	return out
}
func desiredRunningRuleForAction(a action) (runningRule, bool) {
	if a.SourcePort <= 0 {
		return runningRule{}, false
	}
	pr := normalizeRuntimeProtocol(a.Protocol)
	desiredRunningRuleMu.Lock()
	defer desiredRunningRuleMu.Unlock()
	for _, p := range append([]string{pr}, pick(pr == "both", []string{"tcp", "udp"}, []string{"both"})...) {
		if r, ok := desiredRunningRulesByPort[actionPortProtocolKey(a.SourcePort, p)]; ok {
			return r, true
		}
	}
	r, ok := desiredRunningRulesByRulePort[runningRuleIDPortKey(a.RuleID, a.SourcePort)]
	ok = ok && runtimeProtocolsOverlap(r.Protocol, a.Protocol)
	return pick(ok, r, runningRule{}), ok
}
func desiredRunningRuleForStatePort(id, port int) (runningRule, bool) {
	desiredRunningRuleMu.Lock()
	defer desiredRunningRuleMu.Unlock()
	r, ok := desiredRunningRulesByRulePort[runningRuleIDPortKey(id, port)]
	return r, id > 0 && port > 0 && ok
}
func hasDesiredRunningRuleOnPort(port int) bool {
	desiredRunningRuleMu.Lock()
	defer desiredRunningRuleMu.Unlock()
	return port > 0 && slices.ContainsFunc([]string{"both", "tcp", "udp"}, func(p string) bool { _, ok := desiredRunningRulesByPort[actionPortProtocolKey(port, p)]; return ok })
}
func shouldRemovePortStateForAction(a action) bool {
	return a.SourcePort > 0 && (a.RuleID <= 0 || func(id int) bool { return id == 0 || id == a.RuleID }(readRuleIDByPort(strconv.Itoa(a.SourcePort))))
}

func cleanupKernelForwardPortBeforeApply(a action) {
	if a.Op != "apply" || a.SourcePort <= 0 {
		return
	}
	p := strconv.Itoa(a.SourcePort)
	lrid, lft := readRuleIDByPort(p), readForwardTypeByPort(p)
	_, _, lp, hasLocal := readTargetInfo(p)
	cp := normalizeRuntimeProtocol(a.Protocol)
	rm := func(ft string, rid int, proto string) {
		doIf(ft == "iptables", func() { removeIptablesForwardForPort(rid, a.SourcePort, proto) })
		doIf(ft == "nftables", func() { removeNftablesForwardForPort(rid, a.SourcePort, proto) })
	}
	sameTool := lrid == a.RuleID && lft == a.ForwardType && (lft == "iptables" || lft == "nftables")
	if sameTool && hasLocal && normalizeRuntimeProtocol(lp) != cp {
		// Only remove stale protocol lane; applyIptablesForward/applyNftablesForward
		// refreshes active lanes without creating a triple-delete blackout window.
		rm(lft, lrid, normalizeRuntimeProtocol(lp))
	} else if lrid == a.RuleID && hasLocal && !sameTool {
		cp = normalizeRuntimeProtocol(lp)
		rm(lft, lrid, cp)
	}
	disjoint := a.RuleID > 0 && lrid > 0 && lrid != a.RuleID && hasLocal && !runtimeProtocolsOverlap(lp, a.Protocol)
	doIf(a.RuleID > 0 && lrid > 0 && lrid != a.RuleID && !disjoint && (lft == "iptables" || lft == "nftables") && lft != a.ForwardType, func() { rm(lft, lrid, cp) })
	doIf(!sameTool, func() {
		rm(a.ForwardType, pick(disjoint, a.RuleID, lrid), pick(disjoint, normalizeRuntimeProtocol(a.Protocol), cp))
	})
}
func shouldSkipRuntimeAction(a action) bool {
	if a.ForceRuntimeSync {
		return false
	}
	key, sig, now := runtimeActionKey(a), actionCommandSignature(a), time.Now()
	var st runtimeActionState
	withLock(&runtimeActionMu, func() { st = runtimeActionCache[key] })
	if st.Success && st.Signature == sig && !st.CheckedAt.IsZero() && now.Sub(st.CheckedAt) < runtimeActionRefreshInterval && runtimeActionReady(a) {
		return true
	}
	withLock(&runtimeActionMu, func() {
		if _, exists := runtimeActionCache[key]; !exists && len(runtimeActionCache) >= maxRuntimeActionCacheKeys {
			for k, v := range runtimeActionCache {
				if v.CheckedAt.IsZero() || now.Sub(v.CheckedAt) >= runtimeActionRefreshInterval {
					delete(runtimeActionCache, k)
				}
			}
			if len(runtimeActionCache) >= maxRuntimeActionCacheKeys {
				target := maxRuntimeActionCacheKeys - max(maxRuntimeActionCacheKeys/4, 1)
				drop := len(runtimeActionCache) - target
				if drop > 0 {
					allKeys := slices.Collect(maps.Keys(runtimeActionCache))
					slices.SortFunc(allKeys, func(x, y string) int {
						return cmp.Compare(runtimeActionCache[x].CheckedAt.UnixNano(), runtimeActionCache[y].CheckedAt.UnixNano())
					})
					for _, ek := range allKeys[:min(drop, len(allKeys))] {
						delete(runtimeActionCache, ek)
					}
				}
			}
		}
		runtimeActionCache[key] = runtimeActionState{Signature: sig, CheckedAt: now}
	})
	return false
}
func rememberRuntimeActionResult(a action, ok bool) {
	k, sig := runtimeActionKey(a), actionCommandSignature(a)
	withLock(&runtimeActionMu, func() {
		doIf(runtimeActionCache[k].Signature == sig, func() { runtimeActionCache[k] = runtimeActionState{Signature: sig, Success: ok, CheckedAt: time.Now()} })
	})
}
func runtimeActionKey(a action) string { return cmp.Or(strings.TrimSpace(a.ForwardType), "runtime") }
func runtimeActionReady(a action) bool {
	ft := strings.TrimSpace(a.ForwardType)
	if strings.TrimSpace(a.StatusType) == "runtime" && strings.TrimSpace(a.Op) == "apply" && len(a.ManagedConfigs) > 0 && ft == "gost-runtime-sync" {
		return managedRuntimeSyncReady(a)
	}
	if ft == "realm-tunnel-sync" {
		raw, err := os.ReadFile(realmTunnelExitConfigPath)
		return !slices.ContainsFunc(a.ManagedConfigs, func(s managedConfigSpec) bool { return !managedConfigMatchesDesired(s) }) && managedServiceActive(realmTunnelExitServiceName) == (err == nil && bytes.Contains(raw, []byte("[[endpoints]]")))
	}
	return (ft == "connection-limit-sync" && syncConnectionLimits(a.ConnectionLimits, true) == nil) || (ft == "port-access-limit-sync" && portAccessLimitsReady(a)) || (ft == "ip-access-limit-sync" && configureIPAccessLimits(a.IPAccessLimits, true) == nil) || (!slices.Contains([]string{"connection-limit-sync", "port-access-limit-sync", "ip-access-limit-sync"}, ft) && !slices.ContainsFunc([][2]string{{runtimeConfigPath, runtimeServiceName}, {tunnelRuntimeConfigPath, tunnelRuntimeServiceName}}, func(sc [2]string) bool { return gostRuntimeConfigHasServices(sc[0]) && !managedServiceActive(sc[1]) }))
}
func managedRuntimeSyncReady(a action) bool {
	snap := newRuntimeListenSnapshot()
	return !slices.ContainsFunc(a.ManagedConfigs, func(spec managedConfigSpec) bool {
		svc := sanitizeServiceName(spec.ServiceName)
		if !managedConfigMatchesDesired(spec) {
			return true
		}
		if svc == "" {
			return false
		}
		var ls []runtimeListenConfig
		if path := strings.TrimSpace(remapManagedConfigSpec(spec).Path); strings.HasSuffix(strings.ToLower(path), ".json") {
			var ok bool
			if ls, ok = readGostRuntimeServiceListens(path); !ok {
				return true
			}
		}
		return (len(ls) == 0 && managedServiceActive(svc)) || (len(ls) > 0 && (!managedServiceActive(svc) || slices.ContainsFunc(ls, func(l runtimeListenConfig) bool {
			return l.Protocol != "rtcp" && l.Protocol != "rudp" && (addrPort(l.Addr) <= 0 || !runtimeListenPortReady(snap, addrPort(l.Addr), l.Protocol, gostRuntimeNeedles))
		})))
	})
}
func validNetworkInterfaceName(n string) bool {
	n = strings.TrimSpace(n)
	return n != "" && len(n) <= 32 && !strings.ContainsFunc(n, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("_.-:@", r))
	})
}
func gostRuntimeConfigHasServices(p string) bool {
	ls, ok := readGostRuntimeServiceListens(p)
	return ok && len(ls) > 0
}

func actionCommandSignature(a action) string {
	h := fnv64aAddField(fnv64aAddField(fnv64aAddInt(fnv64aAddField(fnv64aAddInt(fnv64aAddInt(fnv64aAddInt(fnv64aAddField(fnv64aAddField(fnv64aAddField(fnv64aAddField(fnv64aOffset, a.Op), a.StatusType), a.ForwardType), strings.TrimSpace(a.RuntimeBackendForwardType)), a.RuleID), a.TunnelID), a.SourcePort), strings.TrimSpace(a.TargetIP)), a.TargetPort), normalizeRuntimeProtocol(a.Protocol)), strings.TrimSpace(a.NetworkInterface))
	if pf := a.PortForward; pf != nil {
		h = fnv64aAddInt(fnv64aAddField(fnv64aAddField(fnv64aAddBool(fnv64aAddBool(fnv64aAddInt(fnv64aAddInt(fnv64aAddBool(fnv64aAddBool(fnv64aAddField(fnv64aAddField(fnv64aAddField(fnv64aAddInt(fnv64aAddField(fnv64aAddInt(fnv64aAddField(fnv64aAddField(fnv64aAddField(fnv64aAddInt(fnv64aAddByte(h, 'P'), pf.RuleID), pf.Tool), pf.JustForwardTCPMode), pf.Protocol), pf.ListenPort), pf.TargetHost), pf.TargetPort), pf.Balance), pf.BindIP), pf.InterfaceName), pf.ProxyProtocolReceive), pf.ProxyProtocolSend), pf.ProxyProtocolVersion), pf.RateLimitMbps), pf.TCPFastOpen), pf.ZeroCopy), pf.ListenTransport), pf.RemoteTransport), len(pf.ExtraRemotes))
		each(pf.ExtraRemotes, func(r string) { h = fnv64aAddField(h, r) })
	}
	for _, s := range a.PortAccessLimits {
		h = fnv64aAddInts(fnv64aAddInt(fnv64aAddInt(fnv64aAddByte(h, 'L'), s.UserID), s.MaxIPs), s.Ports)
	}
	for _, s := range a.IPAccessLimits {
		h = fnv64aAddInts(fnv64aAddInt(fnv64aAddInt(fnv64aAddByte(h, 'I'), s.UserID), s.MaxIPs), s.TCPPorts, s.UDPPorts)
	}
	for _, s := range a.ConnectionLimits {
		h = fnv64aAddInts(fnv64aAddInt(fnv64aAddInt(fnv64aAddByte(h, 'C'), s.UserID), s.MaxConnections), s.TCPPorts, s.UDPPorts)
	}
	h = fnv64aAddInt(fnv64aAddBool(h, a.ForceRuntimeSync), len(a.ManagedConfigs))
	for _, c := range a.ManagedConfigs {
		h = fnv64aAddField(fnv64aAddUint64(fnv64aAddField(fnv64aAddField(fnv64aAddField(h, c.Path), c.ContentBase64), c.Format), uint64(c.Mode)), c.ServiceName)
	}
	return strconv.FormatUint(hashFailoverSpec(h, a.Failover), 16)
}

func stopPreviousSharedRuntimeForHandoff(a action, prev *localActionRuntimeSnapshot, msg *actionMessage) bool {
	if prev == nil || !prev.valid {
		return true
	}
	prevOwner, desiredOwner := sharedRuntimeOwnerForForwardType(prev.forwardType), sharedRuntimeOwnerForAction(a)
	if prevOwner == "" || prevOwner == desiredOwner {
		return true
	}
	doIf(prev.handoffState == nil, func() { prev.handoffState = &actionHandoffState{} })
	proto, svcs := pick(prev.hasProtocol, prev.protocol, a.Protocol), []string(nil)
	add := func(n string) {
		n = sanitizeServiceName(n)
		svcs = appendIf(svcs, n != "" && !slices.Contains(svcs, n), n)
	}
	if prevOwner == "gost-runtime-sync" {
		each(managedGostConfigPathsForListenPortProtocol(a.SourcePort, proto), func(p string) { add(managedGostServiceNameForConfig(p)) })
		if len(svcs) == 0 {
			isTun := desiredGostRuntimeScope(strings.TrimSpace(prev.forwardType)) == desiredGostTunnelRuntimeScope
			for _, p := range appendIf(pick(isTun, []string{tunnelRuntimeConfigPath}, []string{runtimeConfigPath}), !isNamedAgentInstance(), pick(isTun, []string{legacyTunnelRuntimeConfigPath, legacyTunnelConfigPath}, []string{legacyRuntimeConfigPath, legacyGostConfigPath})...) {
				doIf(managedRuntimeConfigUsesPort(p, a.SourcePort), func() { add(managedGostServiceNameForConfig(p)) })
			}
			doIf(len(svcs) == 0, func() { add(pick(isTun, tunnelRuntimeServiceName, runtimeServiceName)) })
		}
	}
	for _, svc := range svcs {
		// Prefer surgical per-port service deletion via GOST Unix API so switching
		// a single rule's engine never kills unrelated active GOST rules on the host.
		if prevOwner == "gost-runtime-sync" && removeGostServicesForPortViaAPI(svc, a.SourcePort, proto) {
			continue
		}
		if prev.handoffState.registerStoppedSharedService(svc) && !stopManagedServiceProcessForHandoff(svc) {
			msg.set("shared runtime handoff failed stopping %s for port=%d", svc, a.SourcePort)
			return false
		}
	}
	invalidateLocalRuntimeReadinessCache()
	old := a
	old.ForwardType, old.Protocol = prev.forwardType, proto
	if !waitForActionListenPortFree(old, 3*time.Second) {
		msg.set("shared runtime handoff port still busy after stopping owner=%s port=%d protocol=%s", prevOwner, a.SourcePort, normalizeRuntimeProtocol(proto))
		return false
	}
	return true
}
func cleanupUnknownPort(a action, port int, reqManaged, waitBefore, checkBusy bool) bool {
	proto := gostRuntimeListenProtocol(a.ForwardType, a.Protocol)
	if (!reqManaged || actionUsesManagedListener(a)) && unknownManagedListenerCleanupNeeded(port, proto) {
		removeRealmForwardForPort(port, proto)
		removeSocatForwardForPort(port, proto)
		reclaimOrphanedPortProcesses(port, proto, "unknown-managed-listener")
		each(managedListenerServiceNamesForProtocol(port, proto), cleanupManagedService)
		doIf(waitBefore, func() { waitForActionListenPortFree(a, 2*time.Second) })
	}
	doIf(checkBusy, func() { cleanupGostRuntimeIfPortBusy(port, proto); waitForActionListenPortFree(a, 2*time.Second) })
	return true
}
func cleanupStaleRuntimeBeforeApply(a action, msg *actionMessage, prev *localActionRuntimeSnapshot) bool {
	if a.Op != "apply" || !validActionPort(a.SourcePort) {
		return true
	}
	if a.HandoffOnly && !stopPreviousSharedRuntimeForHandoff(a, prev, msg) {
		return false
	}
	p, sp, ep, gb := strconv.Itoa(a.SourcePort), a.SourcePort, effectiveActionListenPort(a), isGuardedBackendAction(a)
	if a.StatusType == "tunnel" && a.TunnelID > 0 {
		ltid, lft := readTunnelIDByPort(p), readTunnelForwardTypeByPort(p)
		doIf(prev != nil && prev.valid && prev.tunnel && !tunnelActionNeedsPreRuntimeHandoff(a, ltid, lft) && tunnelActionNeedsPreRuntimeHandoff(a, prev.tunnelID, prev.forwardType) && !desiredActionLocalRuntimeReady(a), func() { ltid, lft = prev.tunnelID, prev.forwardType })
		if ltid <= 0 && lft == "" {
			return cleanupUnknownPort(a, sp, true, true, true)
		} else if ltid == a.TunnelID && (lft == "" || lft == a.ForwardType) {
			return desiredActionLocalRuntimeReady(a) || cleanupUnknownPort(a, sp, true, true, false)
		}
		cleanupAllPortForwardBackends(0, sp, a.Protocol)
		waitForActionListenPortFree(a, 2*time.Second)
		removeTunnelStateByPort(p)
		return true
	} else if a.RuleID <= 0 {
		return true
	}
	lrid, lft, ltid := readRuleIDByPort(p), readForwardTypeByPort(p), readRuleTunnelIDByPort(p)
	_, _, lp, hasLocal := readTargetInfo(p)
	if prev != nil && prev.valid && !prev.tunnel && !ruleActionNeedsPreRuntimeHandoff(a, lrid, lft, ltid, lp, hasLocal) && ruleActionNeedsPreRuntimeHandoff(a, prev.ruleID, prev.forwardType, prev.tunnelID, prev.protocol, prev.hasProtocol) && !desiredActionLocalRuntimeReady(a) {
		lrid, lft, ltid, lp, hasLocal = prev.ruleID, prev.forwardType, prev.tunnelID, prev.protocol, prev.hasProtocol
	}
	if lrid <= 0 && lft == "" {
		return cleanupUnknownPort(a, sp, true, true, true)
	}
	if !gb && strings.TrimSpace(a.ForwardType) != "guard" {
		if isJustForwardSockmapAction(a) {
			isCompetingGuard := func(r guardRule) bool {
				return r.ListenPort == sp && runtimeProtocolsOverlap(r.Protocol, a.Protocol) &&
					!(r.RuleID == a.RuleID && strings.EqualFold(strings.TrimSpace(r.EngineMode), "justforward_sockmap"))
			}
			rustDataplane.stopGuardsMatching(isCompetingGuard)
			stopProtocolGuardsMatching(isCompetingGuard)
		} else {
			stopProtocolGuardsBlockingPort(sp, a.Protocol)
		}
	}
	if lrid == a.RuleID && (ltid <= 0 || ltid == a.TunnelID) && (lft == "" || desiredActionForwardTypeCompatible(lft, a)) {
		ct, np := pick(lft == "guard" && gb, a.ForwardType, lft), normalizeRuntimeProtocol(a.Protocol)
		if hasLocal && normalizeRuntimeProtocol(lp) == "both" && np != "both" {
			if dropped := pick(np == "udp", "tcp", "udp"); cleanupManagedRuleProtocol(ct, ep, dropped) {
				invalidateLocalRuntimeReadinessCache()
				da := a
				da.Protocol = dropped
				waitForActionListenPortFree(da, 2*time.Second)
			}
		}
		if desiredActionLocalRuntimeReady(a) {
			return true
		}
		doIf(hasLocal && normalizeRuntimeProtocol(lp) != np && cleanupManagedRuleProtocol(ct, ep, lp), func() { waitForActionListenPortFree(a, 2*time.Second) })
		return cleanupUnknownPort(a, ep, true, true, false)
	} else if lrid > 0 && lrid != a.RuleID && hasLocal && !runtimeProtocolsOverlap(lp, a.Protocol) {
		if desiredActionLocalRuntimeReady(a) {
			return true
		}
		return cleanupUnknownPort(a, ep, false, false, true)
	}
	tp := pick(gb, ep, sp)
	doIf(!gb && lrid > 0, func() { stopFailoverProxyRuntime(lrid, sp) })
	if !gb || !isPortOwnedByAnotherActiveRule(a.RuleID, tp) {
		cleanupAllPortForwardBackends(lrid, tp, "both")
		reclaimOrphanedPortProcesses(tp, "both", "stale-runtime-cleanup")
	}
	waitForActionListenPortFree(a, 2*time.Second)
	return true
}
func actionUsesManagedListener(a action) bool {
	ft := strings.TrimSpace(a.ForwardType)
	return ft == "realm" || ft == "socat" || slices.Contains(gostForwardTypes, ft)
}
func managedListenerServiceNamesForProtocol(port int, protocol string) []string {
	if !validActionPort(port) {
		return nil
	}
	p, pr := strconv.Itoa(port), normalizeRuntimeProtocol(protocol)
	tcp, udp := []string{"justforward-socat-" + p, "justforward-socat-tcp-" + p, "justforward-realm-" + p, "justforward-realm-tcp-" + p, "justforward-realm-both-" + p}, []string{"justforward-socat-udp-" + p, "justforward-realm-udp-" + p, "justforward-realm-both-" + p}
	return pick(pr == "udp", udp, pick(pr == "tcp", tcp, append(tcp, udp[:2]...)))
}
func cleanupGostRuntimeIfPortBusy(port int, protocol string) {
	for _, proto := range pick(validActionPort(port), runtimeProtocols(protocol), nil) {
		if listenPortBusy(proto, port) {
			np := normalizeRuntimeProtocol(proto)
			for _, cfg := range managedGostConfigPathsForListenPortProtocol(port, proto) {
				if svc := managedGostServiceNameForConfig(cfg); svc != "" {
					ls, ok := readGostRuntimeServiceListens(cfg)
					doIf(!ok || !slices.ContainsFunc(ls, func(l runtimeListenConfig) bool {
						return addrPort(l.Addr) == port && normalizeRuntimeProtocol(l.Protocol) == np
					}), func() { pick(!ok || len(ls) > 0, restartManagedService, cleanupManagedService)(svc) })
				}
			}
		}
	}
}
func managedRuntimeConfigUsesPort(p string, port int) bool {
	ls, ok := readGostRuntimeServiceListens(p)
	return ok && port > 0 && slices.ContainsFunc(ls, func(l runtimeListenConfig) bool { return addrPort(l.Addr) == port })
}

type gostRuntimeListensCacheEntry struct {
	modTimeNano int64
	size        int64
	listens     []runtimeListenConfig
}

var (
	gostRuntimeListensCacheMu sync.Mutex
	gostRuntimeListensCache   = map[string]gostRuntimeListensCacheEntry{}
)

func readGostRuntimeServiceListens(path string) ([]runtimeListenConfig, bool) {
	cleanPath := filepath.Clean(path)
	info, statErr := os.Stat(cleanPath)
	if statErr == nil && info != nil {
		modNano, size := info.ModTime().UnixNano(), info.Size()
		gostRuntimeListensCacheMu.Lock()
		if entry, ok := gostRuntimeListensCache[cleanPath]; ok && entry.modTimeNano == modNano && entry.size == size {
			out := slices.Clone(entry.listens)
			gostRuntimeListensCacheMu.Unlock()
			return out, true
		}
		gostRuntimeListensCacheMu.Unlock()
	}
	f, err := os.Open(cleanPath)
	if err != nil {
		gostRuntimeListensCacheMu.Lock()
		delete(gostRuntimeListensCache, cleanPath)
		gostRuntimeListensCacheMu.Unlock()
		return nil, false
	}
	fi, fiErr := f.Stat()
	b, err := io.ReadAll(io.LimitReader(f, 32<<20))
	_ = f.Close()
	var cfg struct {
		Services []struct {
			Addr     string
			Listener struct{ Type string }
		}
	}
	if err != nil || json.Unmarshal(b, &cfg) != nil {
		gostRuntimeListensCacheMu.Lock()
		delete(gostRuntimeListensCache, cleanPath)
		gostRuntimeListensCacheMu.Unlock()
		return nil, false
	}
	out := make([]runtimeListenConfig, len(cfg.Services))
	for i, s := range cfg.Services {
		out[i] = runtimeListenConfig{Addr: s.Addr, Protocol: cmp.Or(strings.TrimSpace(s.Listener.Type), pick(strings.HasPrefix(strings.ToLower(strings.TrimSpace(s.Addr)), "udp://"), "udp", "tcp"))}
	}
	if fiErr == nil && fi != nil && int64(len(b)) == fi.Size() {
		gostRuntimeListensCacheMu.Lock()
		if len(gostRuntimeListensCache) >= 16 {
			clear(gostRuntimeListensCache)
		}
		gostRuntimeListensCache[cleanPath] = gostRuntimeListensCacheEntry{
			modTimeNano: fi.ModTime().UnixNano(),
			size:        fi.Size(),
			listens:     slices.Clone(out),
		}
		gostRuntimeListensCacheMu.Unlock()
	}
	return out, true
}
func managedGostConfigPathsForListenPortProtocol(port int, protocol string) []string {
	paths, cfgs := map[string]bool{}, managedRuntimeConfigs()
	for _, pid := range listenPortOwnerPIDsForProtocol(port, protocol) {
		if raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline"); err == nil {
			raw = bytes.ReplaceAll(raw, []byte{0}, []byte{' '})
			for _, it := range cfgs {
				doIf(bytes.Contains(raw, []byte(it.path)), func() { paths[it.path] = true })
			}
		}
	}
	return slices.Sorted(maps.Keys(paths))
}
func managedGostServiceNameForConfig(p string) string {
	cfgs := managedRuntimeConfigs()
	if i := slices.IndexFunc(cfgs, func(e managedRuntimeConfigEntry) bool { return e.path == p }); i >= 0 {
		return cfgs[i].service
	}
	return ""
}
func managedRuntimeConfigs() []managedRuntimeConfigEntry {
	return appendIf([]managedRuntimeConfigEntry{{runtimeConfigPath, runtimeServiceName}, {tunnelRuntimeConfigPath, tunnelRuntimeServiceName}}, !isNamedAgentInstance(), managedRuntimeConfigEntry{legacyRuntimeConfigPath, runtimeServiceName}, managedRuntimeConfigEntry{legacyTunnelRuntimeConfigPath, tunnelRuntimeServiceName}, managedRuntimeConfigEntry{legacyGostConfigPath, legacyGostServiceName}, managedRuntimeConfigEntry{legacyTunnelConfigPath, legacyTunnelServiceName})
}
func shouldReportActionStatus(a action) bool { return a.ReportStatus == nil || *a.ReportStatus }

// Counting chain state persistence across same-boot Agent restarts.
func ccPath(p string) string {
	return filepath.Join(trafficStateDir, countingChainStatePrefix+p+countingChainStateSuffix)
}
func ccPort(p string) bool {
	v, err := strconv.Atoi(p)
	return err == nil && validActionPort(v) && strconv.Itoa(v) == p
}
func restoreCountingChainStates(bootID string) {
	countingChainStateIOMu.Lock()
	defer countingChainStateIOMu.Unlock()
	bootID, sigs, checked := strings.TrimSpace(bootID), map[string]string{}, map[string]time.Time{}
	if files, err := os.ReadDir(trafficStateDir); err == nil {
		for _, f := range files {
			if port, ok := cutAffix(f.Name(), countingChainStatePrefix, countingChainStateSuffix); ok && !f.IsDir() && ccPort(port) {
				path, st := ccPath(port), persistedCountingChainState{}
				if raw, err := os.ReadFile(path); err != nil || json.Unmarshal(raw, &st) != nil || st.Schema != countingChainStateSchema || bootID == "" || strings.TrimSpace(st.BootID) != bootID || st.CheckedAt <= 0 || !strings.HasPrefix(st.Signature, countingLayoutVersion+"|"+port+"|") {
					_ = removeTrafficStateFile(path, trafficStateDir)
				} else {
					sigs[port], checked[port] = st.Signature, time.Time{}
				}
			}
		}
	}
	withLock(&countingChainMu, func() { countingChainSignatures, countingChainCheckedAt = sigs, checked })
}
func finishCountingChainRepair(rule runningRule, repaired bool) {
	port, sig := strconv.Itoa(rule.SourcePort), countingChainRuleSignature(rule)
	countingChainStateIOMu.Lock()
	defer countingChainStateIOMu.Unlock()
	cur, exists := desiredRunningRuleForStatePort(rule.RuleID, rule.SourcePort)
	desiredOK, checkedAt, proceed := exists && countingChainRuleSignature(cur) == sig, time.Now(), false
	withLock(&countingChainMu, func() {
		delete(countingChainRepairPending, port)
		delete(countingChainRepairCleanup, port)
		if countingChainSignatures[port] == sig {
			if !desiredOK || !repaired {
				doIf(!desiredOK, func() { delete(countingChainSignatures, port); delete(countingChainCheckedAt, port) })
				doIf(desiredOK, func() { countingChainCheckedAt[port] = time.Time{} })
				_ = removeTrafficStateFile(ccPath(port), trafficStateDir)
			} else {
				countingChainCheckedAt[port], proceed = checkedAt, true
			}
		}
	})
	if !proceed {
		return
	}
	bootID := strings.TrimSpace(agentBootID)
	raw, err := json.Marshal(persistedCountingChainState{Schema: countingChainStateSchema, BootID: bootID, Signature: sig, CheckedAt: checkedAt.Unix()})
	if err = cmp.Or(err, errIf(bootID == "", "Agent boot ID is empty")); err == nil {
		err = writeTrafficStateFile(ccPath(port), raw, 0600)
	}
	doIf(err != nil, func() {
		withLock(&countingChainMu, func() {
			doIf(countingChainSignatures[port] == sig && countingChainCheckedAt[port].Equal(checkedAt), func() { countingChainCheckedAt[port] = time.Time{} })
		})
		_ = removeTrafficStateFile(ccPath(port), trafficStateDir)
		logRateLimited("traffic-counting-state-write:"+port, agentReportLogInterval, "traffic counting state persist failed port=%s error=%v", port, err)
	})
}
func resetCountingChainState(port string, forget bool) (ok bool) {
	if !ccPort(port) {
		return false
	}
	countingChainStateIOMu.Lock()
	defer countingChainStateIOMu.Unlock()
	withLock(&countingChainMu, func() {
		ok = forget || !countingChainRepairPending[port]
		doIf(ok, func() {
			delete(countingChainCheckedAt, port)
			doIf(forget, func() { delete(countingChainSignatures, port); delete(countingChainRepairCleanup, port) })
		})
	})
	doIf(ok, func() { _ = removeTrafficStateFile(ccPath(port), trafficStateDir) })
	return ok
}
func forgetCountingChainState(port string)          { resetCountingChainState(port, true) }
func invalidateCountingChainState(port string) bool { return resetCountingChainState(port, false) }
