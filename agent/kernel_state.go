package main

import (
	"bytes"
	"cmp"
	"encoding/base64"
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

const maxRuntimeActionCacheKeys = 256

type runtimeListenConfig struct{ Addr, Protocol string }
type managedRuntimeConfigEntry struct{ path, service string }

type kernelForwardSnapshot struct {
	mu       sync.Mutex
	cmdCache map[string]string
}

type lazyRuntimeListenSnapshot struct {
	once sync.Once
	snap *runtimeListenSnapshot
}

var desiredRulesMeta struct {
	init     bool
	digest   uint64
	validCnt int
}

func isGostForwardType(ft string) bool {
	switch strings.TrimSpace(ft) {
	case "gost", "gost-tunnel", "gost-tunnel-exit", "gost-tunnel-hop":
		return true
	}
	return false
}

func fnv64aAddBool(h uint64, v bool) uint64 {
	if v {
		return fnv64aAddByte(h, 1)
	}
	return fnv64aAddByte(h, 0)
}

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

func waitUntil(timeout, iv time.Duration, sig <-chan struct{}, check func() bool) bool {
	return waitUntilWithSignal(timeout, iv, nil, sig, check)
}

func waitUntilWithSignal(timeout, iv time.Duration, nextSig func() <-chan struct{}, sig <-chan struct{}, check func() bool) bool {
	if nextSig != nil {
		sig = nextSig()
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
	dl, tk := time.NewTimer(timeout), time.NewTicker(iv)
	defer stopProtocolGuardRateTimer(dl)
	defer tk.Stop()
	for !agentShuttingDown.Load() && !agentSuperseded.Load() {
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
	return false
}

func (l *lazyRuntimeListenSnapshot) get() *runtimeListenSnapshot {
	if l == nil {
		return nil
	}
	l.once.Do(func() { l.snap = newRuntimeListenSnapshot() })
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
	r := localRuntimeReadiness{
		gostRuntimePorts: map[int]bool{}, tunnelRuntimePorts: map[int]bool{},
		gostRuntimePortProtocols: map[int]map[string]bool{}, tunnelRuntimePortProtocols: map[int]map[string]bool{},
		gostRuntimeReady: true, tunnelRuntimeReady: true,
		serviceActiveCache: map[string]bool{}, listenSnapshotLazy: &lazyRuntimeListenSnapshot{},
	}
	load := func(path, svc, kind string, ports map[int]bool, protos map[int]map[string]bool, ready *bool) {
		ls, ok := readGostRuntimeServiceListens(path)
		hasWork := ok && len(ls) > 0
		if !ok {
			if _, err := os.Stat(path); err == nil {
				logRateLimited("runtime-config-unreadable:"+kind, agentReportLogInterval, "runtime-config-unreadable kind=%s service=%s path=%s", kind, svc, path)
			}
		} else if !hasWork {
			logRateLimited("runtime-config-empty:"+kind, 5*time.Minute, "runtime-config-empty kind=%s service=%s path=%s", kind, svc, path)
		}
		for _, l := range ls {
			if p := addrPort(l.Addr); p > 0 {
				ports[p] = true
				if protos[p] == nil {
					protos[p] = map[string]bool{}
				}
				for _, pr := range runtimeProtocols(normalizeRuntimeProtocol(l.Protocol)) {
					protos[p][pr] = true
				}
			}
		}
		active := hasWork && managedServiceActive(svc)
		r.serviceActiveCache[svc] = active
		if hasWork && !active {
			logRateLimited("runtime-service-inactive:"+kind, agentReportLogInterval, "runtime-service-inactive kind=%s service=%s path=%s", kind, svc, path)
			*ready = false
		}
	}
	load(runtimeConfigPath, runtimeServiceName, "gost", r.gostRuntimePorts, r.gostRuntimePortProtocols, &r.gostRuntimeReady)
	load(tunnelRuntimeConfigPath, tunnelRuntimeServiceName, "tunnel-gost", r.tunnelRuntimePorts, r.tunnelRuntimePortProtocols, &r.tunnelRuntimeReady)
	return r
}

func readLocalRuntimeReadinessCached() localRuntimeReadiness {
	return readLocalRuntimeReadinessCachedWithMaxAge(localRuntimeReadinessCacheTTL)
}

func readLocalRuntimeReadinessCachedWithMaxAge(maxAge time.Duration) localRuntimeReadiness {
	if maxAge <= 0 {
		maxAge = localRuntimeReadinessCacheTTL
	}
	readinessCacheRt.mu.Lock()
	defer readinessCacheRt.mu.Unlock()
	if readinessCacheRt.invalid || readinessCacheRt.result == nil || time.Since(readinessCacheRt.cachedAt) >= maxAge {
		r := readLocalRuntimeReadiness()
		readinessCacheRt.result, readinessCacheRt.cachedAt, readinessCacheRt.invalid = &r, time.Now(), false
	}
	s := *readinessCacheRt.result
	s.serviceActiveCache = maps.Clone(s.serviceActiveCache)
	if s.serviceActiveCache == nil {
		s.serviceActiveCache = map[string]bool{}
	}
	return s
}

func invalidateLocalRuntimeReadinessCache() {
	readinessCacheRt.mu.Lock()
	readinessCacheRt.invalid = true
	readinessCacheRt.mu.Unlock()
	invalidateOSProcessCache()
	invalidateManagedServiceActiveCache("")
	invalidateOccupiedPortsCache()
	broadcastManagedRuntimeListenReady()
}

func (r *localRuntimeReadiness) gostReadyForPortInScope(port int, protocol, scope string) bool {
	if r == nil || port <= 0 {
		return false
	}
	tun := !r.gostRuntimePorts[port]
	if strings.TrimSpace(scope) == desiredGostTunnelRuntimeScope {
		tun = r.tunnelRuntimePorts[port]
	}
	ready, ports, protos := r.gostRuntimeReady, r.gostRuntimePorts, r.gostRuntimePortProtocols
	if tun {
		ready, ports, protos = r.tunnelRuntimeReady, r.tunnelRuntimePorts, r.tunnelRuntimePortProtocols
	}
	if !ready || !ports[port] || len(protos[port]) == 0 {
		return false
	}
	for _, p := range runtimeProtocols(protocol) {
		if !protos[port][p] && !protos[port]["both"] {
			return false
		}
	}
	return runtimeListenPortReady(r.getListenSnapshot(), port, protocol, []string{"gost", "justforward-run"})
}

func addrPort(addr string) int {
	t := strings.TrimSpace(addr)
	if idx := strings.LastIndex(t, "://"); idx >= 0 {
		t = t[idx+3:]
	}
	_, raw, err := net.SplitHostPort(t)
	if err != nil {
		if idx := strings.LastIndexByte(t, ':'); idx >= 0 {
			raw = t[idx+1:]
		}
	}
	if port, err := strconv.Atoi(strings.Trim(strings.TrimSpace(raw), "[]")); err == nil && validActionPort(port) {
		return port
	}
	return 0
}

func localRuleManagedServiceGroups(ft string, port int, protocol string) [][]string {
	ft, p, pr := strings.TrimSpace(ft), strconv.Itoa(port), normalizeRuntimeProtocol(protocol)
	if port <= 0 || (ft != "realm" && ft != "socat") {
		return nil
	}
	if ft == "socat" && pr == "both" {
		return [][]string{{"justforward-socat-tcp-" + p}, {"justforward-socat-udp-" + p}}
	}
	group := []string{"justforward-" + ft + "-" + pr + "-" + p}
	if pr != "udp" {
		group = append(group, "justforward-"+ft+"-"+p)
	}
	return [][]string{group}
}

func managedRuleListenProcessNeedles(ft string) []string {
	if ft = strings.TrimSpace(ft); ft == "realm" || ft == "socat" {
		return []string{ft}
	}
	return nil
}

func managedRuleServiceListenReady(ft string, port int, proto string, r *localRuntimeReadiness) bool {
	gs := localRuleManagedServiceGroups(ft, port, proto)
	if r == nil || len(gs) == 0 {
		return false
	}
	if r.serviceActiveCache == nil {
		r.serviceActiveCache = map[string]bool{}
	}
	act := func(n string) bool {
		if n = sanitizeServiceName(n); n == "" {
			return false
		}
		v, ok := r.serviceActiveCache[n]
		if !ok {
			v = managedServiceActive(n)
			r.serviceActiveCache[n] = v
		}
		return v
	}
	return !slices.ContainsFunc(gs, func(a []string) bool { return !slices.ContainsFunc(a, act) }) && runtimeListenPortReady(r.getListenSnapshot(), port, proto, managedRuleListenProcessNeedles(ft))
}

func newKernelForwardSnapshot() *kernelForwardSnapshot {
	return &kernelForwardSnapshot{cmdCache: map[string]string{}}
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
	var out []string
	if a.PortAccessLimits != nil {
		out = append(out, "access-limit:port")
	}
	if a.IPAccessLimits != nil {
		out = append(out, "access-limit:ip")
	}
	if a.ConnectionLimits != nil {
		out = append(out, "access-limit:conn")
	}
	return out
}

func (s *kernelForwardSnapshot) cachedCmd(key string, res func() (string, bool), args ...string) string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cmdCache == nil {
		s.cmdCache = map[string]string{}
	}
	out, ok := s.cmdCache[key]
	if !ok {
		if bin, found := res(); found {
			if raw, err := commandOutputWithTimeout(5*time.Second, bin, args...); err == nil {
				out = string(raw)
			}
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
	args := []string{"-w", "5", "-t", tbl, "-S"}
	if ch != "" {
		args = append(args, ch)
	}
	return s.cachedCmd("ipt:"+bin+":"+tbl+":"+ch, func() (string, bool) { return resolveIptablesExecutable(isV6) }, args...)
}

func anyDnatLine(text, needle string, reqInst bool, fn func(string) bool) bool {
	for r := range strings.SplitSeq(text, "\n") {
		l := kernelNormalizeLine(r)
		if strings.Contains(l, needle) && (!reqInst || lineBelongsToCurrentInstanceIptables(l)) && fn(l) {
			return true
		}
	}
	return false
}

func (s *kernelForwardSnapshot) externalForwardAllowPresent(ruleID int, target, iptBin string, assumeIpt bool) bool {
	fwd := s.iptText(iptBin, "filter", "FORWARD")
	if iptRest := iptablesFilterForwardIsRestrictive(fwd); iptRest && !lineHasJustForwardRuleMarker(fwd, ruleID) {
		return false
	} else if rs := s.nftText("ruleset", "-n", "-a", "list", "ruleset"); rs != "" {
		inC, outC, fam := jfRuleComment(ruleID)+"-in", jfRuleComment(ruleID)+"-out", "ip"
		if isIPv6Host(target) {
			fam = "ip6"
		}
		return !slices.ContainsFunc(findRestrictiveExternalNftForwardChains(rs, fam, assumeIpt || iptRest), func(c nftChainRef) bool {
			return !strings.Contains(c.Body, inC) || !strings.Contains(c.Body, outC)
		})
	}
	return true
}

func (s *kernelForwardSnapshot) kernelRuleApplyPresent(ft string, ruleID, srcPort int, targetIP string, targetPort int, proto string) bool {
	if srcPort <= 0 {
		return false
	}
	target, protos := strings.ToLower(cleanForwardHost(targetIP)), runtimeProtocols(proto)
	iptBin, ft := "iptables", strings.TrimSpace(ft)
	if strings.Contains(target, ":") {
		iptBin = "ip6tables"
	}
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
	})) || (ft == "iptables" && slices.ContainsFunc([]string{"iptables", "ip6tables"}, func(b string) bool { return anyDnatLine(s.iptText(b, "nat", "PREROUTING"), "-j DNAT", true, hasP) })))
}

func kernelNormalizeLine(l string) string { return strings.Join(strings.Fields(l), " ") }

func kernelLineHasProtoDport(l, pr string, port int) bool {
	lp, p, ok := kernelLineDport(l)
	return port > 0 && ok && lp == strings.TrimSpace(pr) && p == port
}

func kernelLineDnatTargetMatches(line, targetIP string, targetPort int) bool {
	target := strings.ToLower(cleanForwardHost(targetIP))
	tp := net.ParseIP(target)
	if target == "" || targetPort <= 0 || tp == nil {
		return true
	}
	lt, lp, ok := kernelLineDnatTarget(strings.ToLower(line))
	if !ok || lp != targetPort {
		return false
	}
	lc := strings.ToLower(cleanForwardHost(lt))
	if parsed := net.ParseIP(lc); parsed != nil {
		return tp.Equal(parsed)
	}
	return lc == target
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
	if ok && tok != "" {
		return strings.Trim(tok, "[]"), 0, false
	}
	return "", 0, false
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
		rememberRuntimeActionResult(a, ok)
		if lerr != nil {
			lmsg = lpfx + lerr.Error()
			logRateLimited(ft, agentReportLogInterval, "%s", lmsg)
		}
		if a.ReportStatus != nil && *a.ReportStatus {
			reportActionStatus(cfg, a, ok, lmsg)
		}
		return ok
	}
	isGost, ok := ft == "gost-runtime-sync", true
	var tx *managedConfigTransaction
	fail := func(f string, args ...any) { ok = false; actionMessage.set(f, args...); logf(f, args...) }
	if len(a.ManagedConfigs) > 0 {
		var err error
		if tx, err = applyManagedConfigs(a.ManagedConfigs); err != nil {
			label := "realm tunnel managed config failed"
			if isGost {
				label = "managed config validation failed"
			}
			fail("%s forwardType=%s: %v", label, ft, err)
		}
	}
	if ok && isGost {
		prepareGostRuntimeBeforeSync(tx, a.ForceRuntimeSync)
		if !a.ForceRuntimeSync {
			protectGostRuntimeRollback(tx)
		}
		if ok = syncGostRuntimeNative(tx, a.ForceRuntimeSync, actionMessage); ok && strings.TrimSpace(a.Op) == "apply" && len(a.ManagedConfigs) > 0 {
			invalidateLocalRuntimeReadinessCache()
			if !waitUntilWithSignal(12*time.Second, 300*time.Millisecond, managedRuntimeListenReadySignal, nil, func() bool { return managedRuntimeSyncReady(a) }) {
				fail("managed runtime listeners not ready after sync: %s", ft)
			}
		}
	} else if ok {
		if tx != nil {
			tx.setRuntimeRestore(realmTunnelExitConfigPath, func() bool { return syncRealmTunnelExitRuntime(false) == nil })
		}
		prepareRealmTunnelBeforeSync(a.ForceRuntimeSync)
		if err := syncRealmTunnelExitRuntime(a.ForceRuntimeSync); err != nil {
			fail("realm tunnel exit sync failed: %v", err)
			if tx != nil {
				for i := range tx.backups {
					b := &tx.backups[i]
					if b.spec.Path == realmTunnelExitConfigPath && b.hadPrevious {
						b.previous = unchangedRealmEndpoints(b.previous, desiredManagedConfigBytes(a.ManagedConfigs, realmTunnelExitConfigPath))
					}
				}
			}
		}
	}
	if tx != nil && !ok {
		logf("managed config rollback complete forwardType=%s ok=%v configs=%d", ft, tx.rollback(), len(a.ManagedConfigs))
	} else if tx != nil && isGost && jobResult != nil && jobResult.hasDependents() {
		jobResult.setFinalizers(tx.commit, func() {
			actionRt.gostSyncGate.Lock()
			defer actionRt.gostSyncGate.Unlock()
			if isOlderAction(a, false) {
				tx.commit()
			} else {
				rb := tx.rollback()
				invalidateLocalRuntimeReadinessCache()
				logf("managed config dependent rollback complete forwardType=%s ok=%v configs=%d", ft, rb, len(a.ManagedConfigs))
			}
		})
	} else if tx != nil {
		tx.commit()
	}
	if ok {
		reconcileHostFirewallPortsIfChanged()
	}
	rememberRuntimeActionResult(a, ok)
	invalidateLocalRuntimeReadinessCache()
	if a.ReportStatus != nil && *a.ReportStatus {
		if isGost && !ok {
			actionMessage.set("%s", cmp.Or(strings.TrimSpace(actionMessage.get()), strings.TrimSpace(a.FailureMessage), "runtime action failed: "+ft))
		}
		if ft == "gost-runtime-sync" || ft == "realm-tunnel-sync" {
			readyPorts := collectSharedRuntimeReadyTunnelPortsForAction(a)
			reportActionStatusWithReadyPorts(cfg, a, ok, actionMessage.get(), &readyPorts)
		} else {
			reportActionStatus(cfg, a, ok, actionMessage.get())
		}
	}
	return ok
}

func desiredManagedConfigBytes(specs []managedConfigSpec, path string) []byte {
	for _, raw := range specs {
		spec := remapManagedConfigSpec(raw)
		if filepath.Clean(spec.Path) == path {
			data, err := base64.StdEncoding.DecodeString(spec.ContentBase64)
			if err != nil {
				return nil
			}
			return data
		}
	}
	return nil
}

// A failed batch must not restore a changed or removed destination on a reused
// port. Compare whole generated sections so backup targets and policy count too.
func unchangedRealmEndpoints(previous, desired []byte) []byte {
	const delimiter = "[[endpoints]]"
	wanted := make(map[string]bool)
	for _, sec := range strings.Split(string(desired), delimiter)[1:] {
		wanted[strings.TrimSpace(sec)] = true
	}
	sections := strings.Split(string(previous), delimiter)
	kept := sections[:1]
	for _, sec := range sections[1:] {
		if wanted[strings.TrimSpace(sec)] {
			kept = append(kept, sec)
		}
	}
	return []byte(strings.Join(kept, delimiter))
}

func collectSharedRuntimeReadyTunnelPortsForAction(a action) []int {
	ft := strings.TrimSpace(a.ForwardType)
	portsSet := map[int]bool{}
	switch ft {
	case "gost-runtime-sync":
		listens, ok := parseGostRuntimeServiceListens(desiredManagedConfigBytes(a.ManagedConfigs, tunnelRuntimeConfigPath))
		if ok && len(listens) > 0 && managedServiceActive(tunnelRuntimeServiceName) {
			snap := newRuntimeListenSnapshot()
			needles := managedRuleListenProcessNeedles("gost")
			for _, l := range listens {
				if p := addrPort(l.Addr); validActionPort(p) && runtimeListenPortReady(snap, p, l.Protocol, needles) {
					portsSet[p] = true
				}
			}
		}
	case "realm-tunnel-sync":
		cfgBytes := desiredManagedConfigBytes(a.ManagedConfigs, realmTunnelExitConfigPath)
		installed := unchangedRealmEndpoints(readBytes(realmTunnelExitConfigPath), cfgBytes)
		desired := parseRealmTunnelExitDesiredEndpoints(string(installed))
		var resp realmEndpointsResp
		if len(desired) > 0 && probeUnixJSON(realmTunnelExitSocketPath(), "/endpoints", 2*time.Second, false, &resp) && resp.Code == 0 {
			for _, want := range desired {
				if slices.ContainsFunc(resp.Endpoints, want.matches) {
					portsSet[want.Port] = true
				}
			}
		}
	}
	out := make([]int, 0, len(portsSet))
	for p := range portsSet {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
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
			if a.Failover != nil && a.Failover.Enabled {
				ok = startFailoverProxy(a.RuleID, a.SourcePort, *a.Failover, msg) && ok
			}
		}
		if releaseGate != nil {
			releaseGate()
		}
		if ok && a.SourcePort > 0 && actionUsesManagedListener(a) {
			invalidateLocalRuntimeReadinessCache()
			if !waitForManagedRuntimeActionListenReady(a, 12*time.Second) {
				ok = false
				m := fmt.Sprintf("managed runtime listener not ready after apply port=%d protocol=%s forwardType=%s", a.SourcePort, normalizeRuntimeProtocol(a.Protocol), strings.TrimSpace(a.ForwardType))
				msg.set("%s", m)
				logRateLimited(fmt.Sprintf("managed-runtime-listen-missing:%d:%s:%s", a.SourcePort, normalizeRuntimeProtocol(a.Protocol), a.ForwardType), agentReportLogInterval, "%s %s", m, actionLogSummary(a))
				invalidateLocalRuntimeReadinessCache()
			}
		}
		if ok && rep {
			writeState(a)
		}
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
			if rep && !kern && shouldRemovePortStateForAction(a) {
				removeState(a.SourcePort)
			}
		}
		if releaseGate != nil {
			releaseGate()
		}
	}
	if skipped {
		invalidateLocalRuntimeReadinessCache()
		return ok
	}
	if ok && kern && !newKernelForwardSnapshot().desiredActionConsistent(a) {
		ok = false
		m := fmt.Sprintf("kernel firewall state mismatch after %s", strings.TrimSpace(a.Op))
		msg.set("%s", m)
		logRateLimited(fmt.Sprintf("kernel-forward-mismatch:%d:%d:%s:%s", a.RuleID, a.SourcePort, a.ForwardType, a.Op), agentReportLogInterval, "%s %s", m, actionLogSummary(a))
		invalidateLocalRuntimeReadinessCache()
	}
	if ok && a.Op == "apply" {
		if d, ex := desiredRunningRuleForAction(a); ex && countingRuleModeForForwardType(d.ForwardType) == countingRuleProcess {
			ensureCountingChainsIfNeeded(d)
		}
	} else if ok && a.Op == "remove" && rep && kern && shouldRemovePortStateForAction(a) {
		removeState(a.SourcePort)
	}
	reconcileHostFirewallPortsIfChanged()
	if rep {
		reportActionStatus(cfg, a, ok && a.Op == "apply", msg.get())
	}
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
	port, ft := effectiveActionListenPort(a), strings.TrimSpace(a.ForwardType)
	return waitUntilWithSignal(timeout, 200*time.Millisecond, managedRuntimeListenReadySignal, nil, func() bool {
		// Coalesce concurrent readiness checks across up to 16 action workers so a single
		// ss/systemctl//proc snapshot serves every worker within each 200ms polling window.
		r := readLocalRuntimeReadinessCachedWithMaxAge(200 * time.Millisecond)
		if ft == "realm" || ft == "socat" {
			return managedRuleServiceListenReady(a.ForwardType, port, a.Protocol, &r)
		}
		if isGostForwardType(ft) {
			return gostActionListenReady(&r, a)
		}
		return true
	})
}

func reportActionStatus(cfg Config, a action, run bool, m string) {
	if shouldReportActionStatus(a) {
		enqueueActionStatusReport(cfg, a, run, m)
	}
}

func reportActionStatusWithReadyPorts(cfg Config, a action, run bool, m string, readyPorts *[]int) {
	if shouldReportActionStatus(a) {
		enqueueActionStatusReportWithReadyPorts(cfg, a, run, m, readyPorts)
	}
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
	if desiredRulesMeta.init && desiredRulesMeta.digest == h && desiredRulesMeta.validCnt == validCnt && len(desiredRunningRulesByRulePort) == validCnt {
		return
	}
	next, nextByRP := make(map[string]runningRule, validCnt), make(map[string]runningRule, validCnt)
	for _, r := range rules {
		if r.RuleID > 0 && r.SourcePort > 0 {
			next[actionPortProtocolKey(r.SourcePort, r.Protocol)], nextByRP[runningRuleIDPortKey(r.RuleID, r.SourcePort)] = r, r
		}
	}
	delete(nextByRP, "")
	desiredRunningRulesByPort, desiredRunningRulesByRulePort = next, nextByRP
	desiredRulesMeta.init, desiredRulesMeta.digest, desiredRulesMeta.validCnt = true, h, len(nextByRP)
}

func desiredRunningRuleStatesSnapshot() []localRuleState {
	desiredRunningRuleMu.Lock()
	defer desiredRunningRuleMu.Unlock()
	out := make([]localRuleState, 0, len(desiredRunningRulesByRulePort))
	for _, r := range desiredRunningRulesByRulePort {
		if r.RuleID > 0 && r.SourcePort > 0 {
			out = append(out, localRuleState{Port: strconv.Itoa(r.SourcePort), RuleID: r.RuleID, TunnelID: r.TunnelID, ForwardType: r.ForwardType, TargetIP: r.TargetIP, TargetPort: r.TargetPort, Protocol: normalizeRuntimeProtocol(r.Protocol)})
		}
	}
	return out
}

func desiredRunningRuleForAction(a action) (runningRule, bool) {
	if a.SourcePort <= 0 {
		return runningRule{}, false
	}
	pr := normalizeRuntimeProtocol(a.Protocol)
	protos := []string{pr, "both"}
	if pr == "both" {
		protos = []string{"both", "tcp", "udp"}
	}
	desiredRunningRuleMu.Lock()
	defer desiredRunningRuleMu.Unlock()
	for _, p := range protos {
		if r, ok := desiredRunningRulesByPort[actionPortProtocolKey(a.SourcePort, p)]; ok {
			return r, true
		}
	}
	if r, ok := desiredRunningRulesByRulePort[runningRuleIDPortKey(a.RuleID, a.SourcePort)]; ok && runtimeProtocolsOverlap(r.Protocol, a.Protocol) {
		return r, true
	}
	return runningRule{}, false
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

func hasDesiredRunningRuleIDOnOtherPort(id, port int) bool {
	if id <= 0 {
		return false
	}
	desiredRunningRuleMu.Lock()
	defer desiredRunningRuleMu.Unlock()
	for _, r := range desiredRunningRulesByRulePort {
		if r.RuleID == id && r.SourcePort > 0 && r.SourcePort != port {
			return true
		}
	}
	return false
}

func shouldRemovePortStateForAction(a action) bool {
	if a.SourcePort <= 0 {
		return false
	}
	if a.RuleID <= 0 {
		return true
	}
	id := readRuleIDByPort(strconv.Itoa(a.SourcePort))
	return id == 0 || id == a.RuleID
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
		if ft == "iptables" {
			removeIptablesForwardForPort(rid, a.SourcePort, proto)
		} else if ft == "nftables" {
			removeNftablesForwardForPort(rid, a.SourcePort, proto)
		}
	}
	sameTool := lrid == a.RuleID && lft == a.ForwardType && (lft == "iptables" || lft == "nftables")
	if sameTool && hasLocal && normalizeRuntimeProtocol(lp) != cp {
		rm(lft, lrid, normalizeRuntimeProtocol(lp))
	} else if lrid == a.RuleID && hasLocal && !sameTool {
		cp = normalizeRuntimeProtocol(lp)
		rm(lft, lrid, cp)
	}
	disjoint := a.RuleID > 0 && lrid > 0 && lrid != a.RuleID && hasLocal && !runtimeProtocolsOverlap(lp, a.Protocol)
	if a.RuleID > 0 && lrid > 0 && lrid != a.RuleID && !disjoint && (lft == "iptables" || lft == "nftables") && lft != a.ForwardType {
		rm(lft, lrid, cp)
	}
	if !sameTool {
		if disjoint {
			rm(a.ForwardType, a.RuleID, normalizeRuntimeProtocol(a.Protocol))
		} else {
			rm(a.ForwardType, lrid, cp)
		}
	}
}

func shouldSkipRuntimeAction(a action) bool {
	if a.ForceRuntimeSync {
		return false
	}
	key, sig, now := runtimeActionKey(a), actionCommandSignature(a), time.Now()
	runtimeActionRt.mu.Lock()
	st := runtimeActionRt.cache[key]
	runtimeActionRt.mu.Unlock()
	if st.Success && st.Signature == sig && !st.CheckedAt.IsZero() && now.Sub(st.CheckedAt) < runtimeActionRefreshInterval && runtimeActionReady(a) {
		return true
	}
	runtimeActionRt.mu.Lock()
	if _, exists := runtimeActionRt.cache[key]; !exists && len(runtimeActionRt.cache) >= maxRuntimeActionCacheKeys {
		maps.DeleteFunc(runtimeActionRt.cache, func(_ string, v runtimeActionState) bool {
			return v.CheckedAt.IsZero() || now.Sub(v.CheckedAt) >= runtimeActionRefreshInterval
		})
		evictOldestMapEntries(runtimeActionRt.cache, maxRuntimeActionCacheKeys-1, max(maxRuntimeActionCacheKeys/4, 1), func(x, y runtimeActionState) int {
			return x.CheckedAt.Compare(y.CheckedAt)
		})
	}
	runtimeActionRt.cache[key] = runtimeActionState{Signature: sig, CheckedAt: now}
	runtimeActionRt.mu.Unlock()
	return false
}

func rememberRuntimeActionResult(a action, ok bool) {
	k, sig := runtimeActionKey(a), actionCommandSignature(a)
	runtimeActionRt.mu.Lock()
	if runtimeActionRt.cache[k].Signature == sig {
		runtimeActionRt.cache[k] = runtimeActionState{Signature: sig, Success: ok, CheckedAt: time.Now()}
	}
	runtimeActionRt.mu.Unlock()
}

func runtimeActionKey(a action) string { return cmp.Or(strings.TrimSpace(a.ForwardType), "runtime") }

func runtimeActionReady(a action) bool {
	ft := strings.TrimSpace(a.ForwardType)
	if strings.TrimSpace(a.StatusType) == "runtime" && strings.TrimSpace(a.Op) == "apply" && len(a.ManagedConfigs) > 0 && ft == "gost-runtime-sync" {
		return managedRuntimeSyncReady(a)
	}
	if ft == "realm-tunnel-sync" {
		raw, err := os.ReadFile(realmTunnelExitConfigPath)
		if slices.ContainsFunc(a.ManagedConfigs, func(s managedConfigSpec) bool { return !managedConfigMatchesDesired(s) }) {
			return false
		}
		wantActive := err == nil && bytes.Contains(raw, []byte("[[endpoints]]"))
		if !wantActive {
			return !managedServiceActive(realmTunnelExitServiceName)
		}
		if processSupervisor.isActive(realmTunnelExitServiceName) {
			if bin, berr := resolveRealmBinary(); berr == nil && !supervisedServiceMatchesBinary(realmTunnelExitServiceName, bin) {
				return false
			}
		}
		return managedServiceActive(realmTunnelExitServiceName) && realmTunnelExitRuntimeReady(string(raw))
	}
	switch ft {
	case "connection-limit-sync":
		return syncConnectionLimits(a.ConnectionLimits, true) == nil
	case "port-access-limit-sync":
		return portAccessLimitsReady(a)
	case "ip-access-limit-sync":
		return configureIPAccessLimits(a.IPAccessLimits, true) == nil
	default:
		for _, sc := range [2][2]string{{runtimeConfigPath, runtimeServiceName}, {tunnelRuntimeConfigPath, tunnelRuntimeServiceName}} {
			if gostRuntimeConfigHasServices(sc[0]) && !managedServiceActive(sc[1]) {
				return false
			}
		}
		return true
	}
}

func managedRuntimeSyncReady(a action) bool {
	snap := newRuntimeListenSnapshot()
	for _, spec := range a.ManagedConfigs {
		if !managedConfigMatchesDesired(spec) {
			return false
		}
		svc := sanitizeServiceName(spec.ServiceName)
		if svc == "" {
			continue
		}
		var ls []runtimeListenConfig
		if path := strings.TrimSpace(remapManagedConfigSpec(spec).Path); strings.HasSuffix(strings.ToLower(path), ".json") {
			var ok bool
			if ls, ok = readGostRuntimeServiceListens(path); !ok {
				return false
			}
		}
		if len(ls) == 0 {
			if managedServiceActive(svc) {
				return false
			}
			continue
		}
		if !managedServiceActive(svc) {
			return false
		}
		for _, l := range ls {
			if l.Protocol != "rtcp" && l.Protocol != "rudp" && (addrPort(l.Addr) <= 0 || !runtimeListenPortReady(snap, addrPort(l.Addr), l.Protocol, []string{"gost", "justforward-run"})) {
				return false
			}
		}
	}
	return true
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
		autoFailback := pf.AutoFailback == nil || *pf.AutoFailback
		h = fnv64aAddBool(fnv64aAddField(fnv64aAddInt(fnv64aAddField(fnv64aAddField(fnv64aAddBool(fnv64aAddBool(fnv64aAddInt(fnv64aAddInt(fnv64aAddBool(fnv64aAddBool(fnv64aAddField(fnv64aAddField(fnv64aAddField(fnv64aAddInt(fnv64aAddField(fnv64aAddInt(fnv64aAddField(fnv64aAddField(fnv64aAddField(fnv64aAddInt(fnv64aAddByte(h, 'P'), pf.RuleID), pf.Tool), pf.JustForwardTCPMode), pf.Protocol), pf.ListenPort), pf.TargetHost), pf.TargetPort), pf.Balance), pf.BindIP), pf.InterfaceName), pf.ProxyProtocolReceive), pf.ProxyProtocolSend), pf.ProxyProtocolVersion), pf.RateLimitMbps), pf.TCPFastOpen), pf.ZeroCopy), pf.ListenTransport), pf.RemoteTransport), len(pf.ExtraRemotes)), normalizeJustForwardUDPMode(pf.JustForwardUDPMode)), autoFailback)
		for _, r := range pf.ExtraRemotes {
			h = fnv64aAddField(h, r)
		}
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
	if prev.handoffState == nil {
		prev.handoffState = &actionHandoffState{}
	}
	proto := a.Protocol
	if prev.hasProtocol {
		proto = prev.protocol
	}
	var svcs []string
	add := func(n string) {
		if n = sanitizeServiceName(n); n != "" && !slices.Contains(svcs, n) {
			svcs = append(svcs, n)
		}
	}
	if prevOwner == "gost-runtime-sync" {
		for _, p := range managedGostConfigPathsForListenPortProtocol(a.SourcePort, proto) {
			add(managedGostServiceNameForConfig(p))
		}
		if len(svcs) == 0 {
			isTun := desiredGostRuntimeScope(strings.TrimSpace(prev.forwardType)) == desiredGostTunnelRuntimeScope
			paths, fallbackSvc := []string{runtimeConfigPath}, runtimeServiceName
			if isTun {
				paths, fallbackSvc = []string{tunnelRuntimeConfigPath}, tunnelRuntimeServiceName
			}
			if !isNamedAgentInstance() {
				if isTun {
					paths = append(paths, legacyTunnelRuntimeConfigPath, legacyTunnelConfigPath)
				} else {
					paths = append(paths, legacyRuntimeConfigPath, legacyGostConfigPath)
				}
			}
			for _, p := range paths {
				if managedRuntimeConfigUsesPort(p, a.SourcePort) {
					add(managedGostServiceNameForConfig(p))
				}
			}
			if len(svcs) == 0 {
				add(fallbackSvc)
			}
		}
	}
	for _, svc := range svcs {
		if prevOwner == "gost-runtime-sync" && removeGostServicesForPortViaAPI(svc, a.SourcePort, proto) {
			continue
		}
		if prev.handoffState.registerStoppedSharedService(svc) && !stopManagedServiceProcess(svc) {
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
		removeRealmForward(port, proto, true)
		removeSocatForward(port, proto, true)
		reclaimOrphanedPortProcesses(port, proto, "unknown-managed-listener")
		for _, svc := range managedListenerServiceNamesForProtocol(port, proto) {
			cleanupManagedService(svc)
		}
		if waitBefore {
			waitForActionListenPortFree(a, 2*time.Second)
		}
	}
	if checkBusy {
		cleanupGostRuntimeIfPortBusy(port, proto)
		waitForActionListenPortFree(a, 2*time.Second)
	}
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
		if prev != nil && prev.valid && prev.tunnel && !tunnelActionNeedsPreRuntimeHandoff(a, ltid, lft) && tunnelActionNeedsPreRuntimeHandoff(a, prev.tunnelID, prev.forwardType) && !desiredActionLocalRuntimeReady(a) {
			ltid, lft = prev.tunnelID, prev.forwardType
		}
		if ltid <= 0 && lft == "" {
			return cleanupUnknownPort(a, sp, true, true, true)
		}
		if ltid == a.TunnelID && (lft == "" || lft == a.ForwardType) {
			return desiredActionLocalRuntimeReady(a) || cleanupUnknownPort(a, sp, true, true, false)
		}
		cleanupAllPortForwardBackends(0, sp, a.Protocol)
		waitForActionListenPortFree(a, 2*time.Second)
		removeTunnelStateByPort(p)
		return true
	}
	if a.RuleID <= 0 {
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
		if isJustForwardDataplaneAction(a) {
			isCompeting := func(r guardRule) bool {
				return r.ListenPort == sp && runtimeProtocolsOverlap(r.Protocol, a.Protocol) && !(r.RuleID == a.RuleID && strings.EqualFold(strings.TrimSpace(r.EngineMode), "justforward_sockmap"))
			}
			rustDataplane.stopGuardsMatching(isCompeting)
			stopProtocolGuardsMatching(isCompeting)
		} else {
			stopProtocolGuardsBlockingPort(sp, a.Protocol)
		}
	}
	if lrid == a.RuleID && (ltid <= 0 || ltid == a.TunnelID) && (lft == "" || desiredActionForwardTypeCompatible(lft, a)) {
		ct, np := lft, normalizeRuntimeProtocol(a.Protocol)
		if lft == "guard" && gb {
			ct = a.ForwardType
		}
		if hasLocal && normalizeRuntimeProtocol(lp) == "both" && np != "both" {
			dropped := "udp"
			if np == "udp" {
				dropped = "tcp"
			}
			if cleanupManagedRuleProtocol(ct, ep, dropped) {
				invalidateLocalRuntimeReadinessCache()
				da := a
				da.Protocol = dropped
				waitForActionListenPortFree(da, 2*time.Second)
			}
		}
		if desiredActionLocalRuntimeReady(a) {
			return true
		}
		if hasLocal && normalizeRuntimeProtocol(lp) != np && cleanupManagedRuleProtocol(ct, ep, lp) {
			waitForActionListenPortFree(a, 2*time.Second)
		}
		return cleanupUnknownPort(a, ep, true, true, false)
	}
	if lrid > 0 && lrid != a.RuleID && hasLocal && !runtimeProtocolsOverlap(lp, a.Protocol) {
		return desiredActionLocalRuntimeReady(a) || cleanupUnknownPort(a, ep, false, false, true)
	}
	tp := sp
	if gb {
		tp = ep
	} else if lrid > 0 {
		stopFailoverProxyRuntime(lrid, sp)
	}
	if gb && sp != tp && !isPortOwnedByAnotherActiveRule(a.RuleID, sp) {
		// Guarded rules move the backend onto internal port ep while Protocol Guard owns public SourcePort.
		// Always clear any previous non-guard backend (including JustForward eBPF TC-L4, Realm, Socat, or
		// kernel NAT) still attached to public SourcePort so traffic is never blackholed by stale rules.
		cleanupAllPortForwardBackends(lrid, sp, "both")
		reclaimOrphanedPortProcesses(sp, "both", "stale-runtime-cleanup")
		pubCheck := a
		pubCheck.PortForward = nil
		waitForActionListenPortFree(pubCheck, 2*time.Second)
	}
	if !gb || !isPortOwnedByAnotherActiveRule(a.RuleID, tp) {
		cleanupAllPortForwardBackends(lrid, tp, "both")
		reclaimOrphanedPortProcesses(tp, "both", "stale-runtime-cleanup")
	}
	waitForActionListenPortFree(a, 2*time.Second)
	return true
}

func actionUsesManagedListener(a action) bool {
	ft := strings.TrimSpace(a.ForwardType)
	return ft == "realm" || ft == "socat" || isGostForwardType(ft)
}

func managedListenerServiceNamesForProtocol(port int, protocol string) []string {
	if !validActionPort(port) {
		return nil
	}
	p, pr := strconv.Itoa(port), normalizeRuntimeProtocol(protocol)
	tcp := []string{"justforward-socat-" + p, "justforward-socat-tcp-" + p, "justforward-realm-" + p, "justforward-realm-tcp-" + p, "justforward-realm-both-" + p}
	udp := []string{"justforward-socat-udp-" + p, "justforward-realm-udp-" + p, "justforward-realm-both-" + p}
	if pr == "udp" {
		return udp
	}
	if pr == "tcp" {
		return tcp
	}
	return append(tcp, udp[:2]...)
}

func cleanupGostRuntimeIfPortBusy(port int, protocol string) {
	if !validActionPort(port) {
		return
	}
	for _, proto := range runtimeProtocols(protocol) {
		if !listenPortBusy(proto, port) {
			continue
		}
		np := normalizeRuntimeProtocol(proto)
		for _, cfg := range managedGostConfigPathsForListenPortProtocol(port, proto) {
			if svc := managedGostServiceNameForConfig(cfg); svc != "" {
				ls, ok := readGostRuntimeServiceListens(cfg)
				if !ok || !slices.ContainsFunc(ls, func(l runtimeListenConfig) bool {
					return addrPort(l.Addr) == port && normalizeRuntimeProtocol(l.Protocol) == np
				}) {
					if !ok || len(ls) > 0 {
						restartManagedService(svc)
					} else {
						cleanupManagedService(svc)
					}
				}
			}
		}
	}
}

func managedRuntimeConfigUsesPort(p string, port int) bool {
	ls, ok := readGostRuntimeServiceListens(p)
	return ok && port > 0 && slices.ContainsFunc(ls, func(l runtimeListenConfig) bool { return addrPort(l.Addr) == port })
}

func parseGostRuntimeServiceListens(b []byte) ([]runtimeListenConfig, bool) {
	var cfg struct {
		Services []struct {
			Addr     string
			Listener struct{ Type string }
		}
	}
	if json.Unmarshal(b, &cfg) != nil {
		return nil, false
	}
	out := make([]runtimeListenConfig, len(cfg.Services))
	for i, s := range cfg.Services {
		proto := strings.TrimSpace(s.Listener.Type)
		if proto == "" {
			proto = "tcp"
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(s.Addr)), "udp://") {
				proto = "udp"
			}
		}
		out[i] = runtimeListenConfig{Addr: s.Addr, Protocol: proto}
	}
	return out, true
}

func readGostRuntimeServiceListens(path string) ([]runtimeListenConfig, bool) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, false
	}
	b, err := io.ReadAll(io.LimitReader(f, 32<<20))
	_ = f.Close()
	if err != nil {
		return nil, false
	}
	return parseGostRuntimeServiceListens(b)
}

func managedGostConfigPathsForListenPortProtocol(port int, protocol string) []string {
	paths, cfgs := map[string]bool{}, managedRuntimeConfigs()
	for _, pid := range listenPortOwnerPIDsForProtocol(port, protocol) {
		if raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline"); err == nil {
			raw = bytes.ReplaceAll(raw, []byte{0}, []byte{' '})
			for _, it := range cfgs {
				if bytes.Contains(raw, []byte(it.path)) {
					paths[it.path] = true
				}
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
	out := []managedRuntimeConfigEntry{{runtimeConfigPath, runtimeServiceName}, {tunnelRuntimeConfigPath, tunnelRuntimeServiceName}}
	if !isNamedAgentInstance() {
		out = append(out,
			managedRuntimeConfigEntry{legacyRuntimeConfigPath, runtimeServiceName},
			managedRuntimeConfigEntry{legacyTunnelRuntimeConfigPath, tunnelRuntimeServiceName},
			managedRuntimeConfigEntry{legacyGostConfigPath, legacyGostServiceName},
			managedRuntimeConfigEntry{legacyTunnelConfigPath, legacyTunnelServiceName},
		)
	}
	return out
}

func shouldReportActionStatus(a action) bool { return a.ReportStatus == nil || *a.ReportStatus }

func finishCountingChainRepair(rule runningRule, repaired bool) {
	port, sig := strconv.Itoa(rule.SourcePort), countingChainRuleSignature(rule)
	cur, exists := desiredRunningRuleForStatePort(rule.RuleID, rule.SourcePort)
	desiredOK := exists && countingChainRuleSignature(cur) == sig
	countingChainRt.mu.Lock()
	delete(countingChainRt.pending, port)
	delete(countingChainRt.cleanup, port)
	if countingChainRt.signatures[port] == sig {
		if !desiredOK {
			delete(countingChainRt.signatures, port)
			delete(countingChainRt.checkedAt, port)
		} else if !repaired {
			countingChainRt.checkedAt[port] = time.Time{}
		} else {
			countingChainRt.checkedAt[port] = time.Now()
		}
	}
	countingChainRt.mu.Unlock()
}

func resetCountingChainState(port string, forget bool) bool {
	if v, err := strconv.Atoi(port); err != nil || !validActionPort(v) || strconv.Itoa(v) != port {
		return false
	}
	countingChainRt.mu.Lock()
	ok := forget || !countingChainRt.pending[port]
	if ok {
		delete(countingChainRt.checkedAt, port)
		if forget {
			delete(countingChainRt.signatures, port)
			delete(countingChainRt.cleanup, port)
		}
	}
	countingChainRt.mu.Unlock()
	return ok
}

func forgetCountingChainState(port string)          { resetCountingChainState(port, true) }
func invalidateCountingChainState(port string) bool { return resetCountingChainState(port, false) }
