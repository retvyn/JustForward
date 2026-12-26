package main

import (
	"cmp"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type hostFirewallPortSpec struct {
	Proto string
	Port  int
}

type hostFirewallState struct {
	UfwActive, IptablesInputRestrictiveV4, IptablesInputRestrictiveV6 bool
	ExternalNftInputChains                                            []nftChainRef
	iptInputListV4, iptInputListV6, nftRuleset, iptV4Binary           string
	iptV6Binary, nftBinary                                            string
	nftAvailable, iptV4Available, iptV6Available                      bool
}

var (
	hostFw = struct {
		mu, logMu      sync.Mutex
		lastSummary    string
		lastReconcile  time.Time
		lastFailedAt   time.Time
		cacheValid     bool
		hasActiveRules bool
		lastDigest     uint64
		lastCount      int
		iptChainKnown  map[string]bool
	}{iptChainKnown: map[string]bool{}}
	realmTomlBoolFieldPattern = regexp.MustCompile(`(?i)\b(use_udp|no_tcp)\s*=\s*(true|false)\b`)
)

func hostFirewallDesiredDigest(desired []hostFirewallPortSpec) uint64 {
	if len(desired) == 0 {
		return 0
	}
	h := fnv64aOffset
	for _, s := range desired {
		h = fnv64aAddInt(fnv64aAddField(h, s.Proto), s.Port)
	}
	return h
}

func iptablesLineIsRestrictiveInput(line string, ufwActive bool) bool {
	if line == "-P INPUT DROP" || line == "-P INPUT REJECT" {
		return true
	}
	if !strings.HasPrefix(line, "-A INPUT ") {
		return false
	}
	t := iptablesRuleFlagValue(line, "-j")
	return t == "DROP" || t == "REJECT" || t == "ufw-reject-input" || t == "INPUT_ZONES" ||
		strings.HasPrefix(t, "IN_public") || strings.HasPrefix(t, "FIREWALLD") ||
		(ufwActive && (t == "ufw-before-input" || t == "ufw-user-input"))
}

func extractNftRuleComment(line string) string {
	if _, after, ok := strings.Cut(line, `comment "`); ok {
		if end := strings.IndexByte(after, '"'); end > 0 {
			return after[:end]
		}
	}
	return ""
}

func iptablesRuleFlagValue(line, flag string) string {
	f := splitIptablesRuleFields(line)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == flag {
			return f[i+1]
		}
	}
	return ""
}

func extractIptablesRuleComment(line string) string { return iptablesRuleFlagValue(line, "--comment") }

func isHostFirewallJumpRule(line, chain, jumpCmt string) bool {
	return extractIptablesRuleComment(line) == jumpCmt || (chain != "" && iptablesRuleFlagValue(line, "-j") == chain)
}

func nftLineHasCommentPrefix(text, prefix string) bool {
	return prefix != "" && strings.Contains(text, `comment "`+prefix)
}

func hostFirewallDesiredCommentSet(desired []hostFirewallPortSpec) map[string]bool {
	m := make(map[string]bool, len(desired))
	for _, s := range desired {
		m[jfHostFwCommentPrefix+s.Proto+"-"+strconv.Itoa(s.Port)] = true
	}
	return m
}

func detectHostFirewallState() hostFirewallState {
	var st hostFirewallState
	if runtime.GOOS != "linux" {
		return st
	}
	probeIpt := func(ipv6 bool) (avail bool, bin, inList string, inRestr bool) {
		var ok bool
		if bin, ok = resolveIptablesExecutable(ipv6); !ok {
			return
		}
		avail = true
		if out, err := iptablesExec(bin, "-t", "filter", "-S", "INPUT"); err == nil {
			inList = string(out)
			if !ipv6 && strings.Contains(inList, "-j ufw-before-input") && (strings.Contains(inList, "-P INPUT DROP") || strings.Contains(inList, "-j ufw-reject-input")) {
				st.UfwActive = true
			}
			for raw := range strings.SplitSeq(inList, "\n") {
				if l := strings.TrimSpace(raw); l != "" && iptablesLineIsRestrictiveInput(l, st.UfwActive) {
					inRestr = true
					break
				}
			}
		}
		return
	}
	st.iptV4Available, st.iptV4Binary, st.iptInputListV4, st.IptablesInputRestrictiveV4 = probeIpt(false)
	if hostSupportsIPv6Fn() {
		st.iptV6Available, st.iptV6Binary, st.iptInputListV6, st.IptablesInputRestrictiveV6 = probeIpt(true)
	}
	if nftBin, ok := resolveNftExecutable(); ok {
		st.nftAvailable, st.nftBinary = true, nftBin
		if out, err := runCmd(5, nftBin, "-n", "-a", "list", "ruleset"); err == nil && len(out) > 0 {
			st.nftRuleset = string(out)
			skipV4, skipV6 := st.IptablesInputRestrictiveV4 || st.UfwActive, st.IptablesInputRestrictiveV6 || st.UfwActive
			for _, ch := range parseNftRulesetChains(st.nftRuleset) {
				if (ch.Family == "inet" || ch.Family == "ip" || ch.Family == "ip6") && !isJustForwardOwnedNftTable(ch.Table) &&
					!(skipV4 && ch.Family == "ip" && ch.Table == "filter" && ch.Chain == "INPUT") &&
					!(skipV6 && ch.Family == "ip6" && ch.Table == "filter" && ch.Chain == "INPUT") &&
					strings.Contains(ch.Body, "type filter hook input") && (strings.Contains(ch.Body, "policy drop") || nftChainHasDropOrReject(ch.Body)) {
					st.ExternalNftInputChains = append(st.ExternalNftInputChains, ch)
				}
			}
		}
	}
	summary := fmt.Sprintf("ufw=%v restrIn=%v/%v nftIn=%d", st.UfwActive, st.IptablesInputRestrictiveV4, st.IptablesInputRestrictiveV6, len(st.ExternalNftInputChains))
	hostFw.logMu.Lock()
	changed := summary != hostFw.lastSummary
	if changed {
		hostFw.lastSummary = summary
	}
	hostFw.logMu.Unlock()
	if changed {
		logf("host firewall status: %s", summary)
	}
	return st
}

func isLoopbackBindHost(host string) bool {
	c := cleanForwardHost(host)
	if c == "" || c == "0.0.0.0" || c == "::" || c == "::0" || c == "*" {
		return false
	}
	a, err := netip.ParseAddr(c)
	return strings.EqualFold(c, "localhost") || (err == nil && a.IsLoopback())
}

func extractPublicListenPort(addr string) (int, bool) {
	t := strings.TrimSpace(addr)
	if idx := strings.Index(t, "://"); idx >= 0 {
		t = t[idx+3:]
	}
	if strings.HasPrefix(t, ":") {
		p, err := strconv.Atoi(t[1:])
		return p, err == nil && validActionPort(p)
	}
	h, ps, err := net.SplitHostPort(t)
	p, perr := strconv.Atoi(ps)
	return p, err == nil && perr == nil && !isLoopbackBindHost(h) && validActionPort(p)
}

func collectRealmTomlFirewallPorts(data, fallbackProto string, add func(int, string)) {
	secs := strings.Split(data, "[[endpoints]]")
	defU, defNT, sawGlobal := parseRealmTomlProtoFlags(secs[0], false, false)
	targets := secs[1:]
	if len(secs) == 1 {
		targets = []string{data}
	}
	for _, sec := range targets {
		u, nt, sawLocal := parseRealmTomlProtoFlags(sec, defU, defNT)
		proto := strings.TrimSpace(fallbackProto)
		if sawGlobal || sawLocal {
			if proto = realmProtoFromFlags(u, nt); proto == "" {
				continue
			}
		}
		proto = cmp.Or(proto, "tcp")
		for _, m := range managedRuntimePatterns.realmTomlListen.FindAllStringSubmatch(sec, -1) {
			if port, ok := extractPublicListenPort(m[1]); len(m) >= 2 && ok {
				add(port, proto)
			}
		}
	}
}

func collectManagedHostFirewallPorts(extra ...hostFirewallPortSpec) ([]hostFirewallPortSpec, uint64) {
	seen := map[hostFirewallPortSpec]bool{}
	add := func(port int, proto string) {
		if validActionPort(port) {
			for _, p := range expandForwardProtocols(proto) {
				seen[hostFirewallPortSpec{p, port}] = true
			}
		}
	}
	for _, r := range append(desiredRunningRuleStatesSnapshot(), readLocalRuleStates()...) {
		switch strings.ToLower(strings.TrimSpace(r.ForwardType)) {
		case "iptables", "nftables":
			if isLoopbackBindHost(r.TargetIP) && validActionPort(r.TargetPort) {
				add(r.TargetPort, r.Protocol)
			}
		case "realm", "socat", "gost", "gost-tunnel", "gost-tunnel-exit", "gost-tunnel-hop", "guard", "justforward", "justforward-tunnel-probe", "":
			add(atoi(r.Port), r.Protocol)
		}
	}
	for _, r := range activeAgentGuardRules() {
		add(r.ListenPort, r.Protocol)
	}
	failoverMu.Lock()
	for _, p := range failoverProxies {
		if p != nil {
			p.mu.RLock()
			lp, bind, proto := p.spec.ListenPort, p.spec.BindAddress, cmp.Or(strings.TrimSpace(p.spec.Protocol), "tcp")
			p.mu.RUnlock()
			if !isLoopbackBindHost(bind) {
				add(lp, proto)
			}
		}
	}
	failoverMu.Unlock()
	for _, cp := range [2]string{runtimeConfigPath, tunnelRuntimeConfigPath} {
		ls, _ := readGostRuntimeServiceListens(cp)
		for _, l := range ls {
			if port, ok := extractPublicListenPort(l.Addr); ok {
				switch strings.ToLower(strings.TrimSpace(l.Protocol)) {
				case "rtcp", "rudp":
				case "udp", "quic", "kcp", "dtls":
					seen[hostFirewallPortSpec{"udp", port}] = true
				case "tcp", "tls", "mtls", "mtcp", "ws", "wss", "mws", "mwss", "grpc", "h2", "h2c", "ssh", "sshd", "relay", "obfs4":
					seen[hostFirewallPortSpec{"tcp", port}] = true
				default:
					seen[hostFirewallPortSpec{"tcp", port}], seen[hostFirewallPortSpec{"udp", port}] = true, true
				}
			}
		}
	}
	for _, e := range readDir(managedRealmConfigDir) {
		if m := supervisorPatterns.realmPortCfg.FindStringSubmatch(e.Name()); !e.IsDir() && len(m) == 3 {
			if data := readBytes(managedRealmConfigDir + "/" + e.Name()); len(data) > 0 {
				collectRealmTomlFirewallPorts(string(data), m[2], add)
			} else {
				add(atoi(m[1]), m[2])
			}
		}
	}
	if data := readBytes(realmTunnelExitConfigPath); len(data) > 0 {
		collectRealmTomlFirewallPorts(string(data), "tcp", add)
	}
	supSocat := map[int]bool{}
	processSupervisor.mu.Lock()
	for name, proc := range processSupervisor.processes {
		if kind, proto, port, ok := parseManagedPerPortServiceName(name); proc != nil && proc.isRunning() && ok && kind == "socat" {
			supSocat[port] = true
			if len(proc.args) == 0 || !func() bool {
				_, rest, ok := strings.Cut(strings.ToLower(proc.args[0]), "bind=")
				h, _, _ := strings.Cut(rest, ",")
				return ok && isLoopbackBindHost(h)
			}() {
				add(port, proto)
			}
		}
	}
	processSupervisor.mu.Unlock()
	instanceRt.socatMu.RLock()
	for port := range instanceRt.ownedSocatPorts {
		if !supSocat[port] {
			add(port, "both")
		}
	}
	instanceRt.socatMu.RUnlock()
	for _, s := range slices.Concat(activeJustForwardFirewallPorts(), activeLinkSpeedFirewallPorts(), extra) {
		add(s.Port, s.Proto)
	}
	out := slices.Collect(maps.Keys(seen))
	slices.SortFunc(out, func(a, b hostFirewallPortSpec) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), cmp.Compare(a.Proto, b.Proto))
	})
	return out, hostFirewallDesiredDigest(out)
}

func reconcileHostFirewallPortsIfChanged(extra ...hostFirewallPortSpec) {
	reconcileHostFirewallPorts(0, extra...)
}

func maybeReconcileHostFirewallPeriodic(interval time.Duration) {
	if interval > 0 {
		reconcileHostFirewallPorts(interval)
	}
}

func reconcileHostFirewallPorts(minInterval time.Duration, extra ...hostFirewallPortSpec) {
	if runtime.GOOS != "linux" {
		return
	}
	if minInterval > 0 {
		hostFw.mu.Lock()
		due := hostFw.lastReconcile.IsZero() || time.Since(hostFw.lastReconcile) >= minInterval
		hostFw.mu.Unlock()
		if !due {
			return
		}
	}
	desired, digest := collectManagedHostFirewallPorts(extra...)
	hostFw.mu.Lock()
	defer hostFw.mu.Unlock()
	if minInterval > 0 {
		if !hostFw.lastReconcile.IsZero() && time.Since(hostFw.lastReconcile) < minInterval {
			return
		}
		if len(desired) == 0 && hostFw.cacheValid && hostFw.lastCount == 0 && !hostFw.hasActiveRules {
			hostFw.lastReconcile = time.Now()
			return
		}
	} else if hostFw.cacheValid && digest == hostFw.lastDigest && len(desired) == hostFw.lastCount && !hostFw.lastReconcile.IsZero() && time.Since(hostFw.lastReconcile) < 30*time.Second {
		return
	} else if !hostFw.cacheValid && !hostFw.lastFailedAt.IsZero() && time.Since(hostFw.lastFailedAt) < 15*time.Second {
		return
	}
	hostFw.lastReconcile = time.Now()
	st, allOK, hasActive := detectHostFirewallState(), true, false
	for _, f := range [2]struct {
		avail, restr bool
		bin, list    string
	}{{st.iptV4Available, st.IptablesInputRestrictiveV4 || st.UfwActive, st.iptV4Binary, st.iptInputListV4}, {st.iptV6Available, st.IptablesInputRestrictiveV6 || st.UfwActive, st.iptV6Binary, st.iptInputListV6}} {
		if f.avail {
			ok, act := reconcileIptablesHostFirewallInput(f.bin, f.list, f.restr, st.UfwActive, desired)
			allOK, hasActive = allOK && ok, hasActive || act
		}
	}
	if st.nftAvailable && st.nftRuleset != "" {
		ok, act := reconcileNftHostFirewallInput(st.nftBinary, st.ExternalNftInputChains, desired)
		allOK, hasActive = allOK && ok, hasActive || act
		restr := make(map[string]bool, len(st.ExternalNftInputChains))
		for _, ch := range st.ExternalNftInputChains {
			restr[ch.Family+"\x00"+ch.Table+"\x00"+ch.Chain] = true
		}
		var stale []nftChainRef
		for _, ch := range parseNftRulesetChains(st.nftRuleset) {
			if !isJustForwardOwnedNftTable(ch.Table) && !restr[ch.Family+"\x00"+ch.Table+"\x00"+ch.Chain] && nftLineHasCommentPrefix(ch.Body, jfHostFwCommentPrefix) {
				stale = append(stale, ch)
			}
		}
		if len(stale) > 0 {
			sok, _ := reconcileNftHostFirewallInput(st.nftBinary, stale, nil)
			allOK = allOK && sok
		}
	}
	hostFw.hasActiveRules, hostFw.cacheValid = hasActive, allOK
	if allOK {
		hostFw.lastDigest, hostFw.lastCount, hostFw.lastFailedAt = digest, len(desired), time.Time{}
	} else {
		hostFw.lastFailedAt = time.Now()
	}
}

func reconcileIptablesHostFirewallInput(binary, inputList string, restrictive, ufwActive bool, desired []hostFirewallPortSpec) (bool, bool) {
	chain, jumpCmt := jfHostFwInputChain, jfHostFwCommentPrefix+"input"
	present, repos, sawRestr, jumpCount := false, false, false, 0
	for raw := range strings.SplitSeq(inputList, "\n") {
		if l := strings.TrimSpace(raw); strings.HasPrefix(l, "-A INPUT ") {
			if isHostFirewallJumpRule(l, chain, jumpCmt) {
				present, jumpCount, repos = true, jumpCount+1, repos || sawRestr
			} else if iptablesLineIsRestrictiveInput(l, ufwActive) {
				sawRestr = true
			}
		}
	}
	if !restrictive || len(desired) == 0 {
		if present || hostFw.iptChainKnown[binary] {
			ok := teardownIptablesHostFirewallChain(binary, chain, jumpCmt)
			if ok {
				delete(hostFw.iptChainKnown, binary)
			}
			return ok, !ok
		}
		return true, false
	}
	existingOut, err := iptablesExec(binary, "-t", "filter", "-S", chain)
	if err != nil {
		if _, cerr := iptablesExec(binary, "-t", "filter", "-N", chain); cerr != nil {
			logf("host firewall chain create failed binary=%s chain=%s: %v", binary, chain, cerr)
			return false, hostFw.iptChainKnown[binary]
		}
		existingOut = nil
	}
	hostFw.iptChainKnown[binary] = true
	// C-14: Clean up duplicate JF_INPUT jumps whenever repos OR jumpCount > 1.
	reposOK := true
	if repos || jumpCount > 1 {
		if repos {
			if _, ierr := iptablesExec(binary, "-t", "filter", "-I", "INPUT", "1", "-j", chain, "-m", "comment", "--comment", jumpCmt); ierr != nil {
				logf("host firewall input jump failed binary=%s chain=%s: %v", binary, chain, ierr)
				return false, true
			}
		}
		if out, serr := iptablesExec(binary, "-t", "filter", "-S", "INPUT"); serr == nil {
			var dupRuleNums []int
			ruleNum, seenFirst := 0, false
			for raw := range strings.SplitSeq(string(out), "\n") {
				if l := strings.TrimSpace(raw); strings.HasPrefix(l, "-A INPUT ") {
					ruleNum++
					if isHostFirewallJumpRule(l, chain, jumpCmt) {
						if !seenFirst {
							seenFirst = true
						} else {
							dupRuleNums = append(dupRuleNums, ruleNum)
						}
					}
				}
			}
			for i := len(dupRuleNums) - 1; i >= 0; i-- {
				if _, derr := iptablesExec(binary, "-t", "filter", "-D", "INPUT", strconv.Itoa(dupRuleNums[i])); derr != nil {
					reposOK = false
				}
			}
		} else {
			reposOK = false
		}
		present = true
	}
	if !present {
		if _, err := iptRuleInserted(binary, "filter", "INPUT", []string{"-j", chain, "-m", "comment", "--comment", jumpCmt}, true); err != nil {
			logf("host firewall input jump failed binary=%s chain=%s: %v", binary, chain, err)
			return false, true
		}
	}
	desiredCmts := hostFirewallDesiredCommentSet(desired)
	allOK, existingCmts, lines := reposOK, map[string]bool{}, strings.Split(string(existingOut), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); strings.HasPrefix(l, "-A "+chain+" ") {
			if cmt := extractIptablesRuleComment(l); cmt != "" && desiredCmts[cmt] && !existingCmts[cmt] {
				existingCmts[cmt] = true
			} else if f := splitIptablesRuleFields(l); len(f) >= 3 {
				f[0] = "-D"
				if _, derr := iptablesExec(binary, append([]string{"-t", "filter"}, f...)...); derr != nil {
					allOK = false
				}
			}
		}
	}
	for _, s := range desired {
		if cmt := jfHostFwCommentPrefix + s.Proto + "-" + strconv.Itoa(s.Port); !existingCmts[cmt] {
			if iptablesEnsureRule(binary, "filter", chain, []string{"-p", s.Proto, "--dport", strconv.Itoa(s.Port), "-j", "ACCEPT", "-m", "comment", "--comment", cmt}) != nil {
				allOK = false
			}
		}
	}
	return allOK, true
}

func teardownIptablesHostFirewallChain(binary, chain, jumpCmt string) bool {
	deleteIptablesRulesMatching(binary, "filter", "INPUT", func(l string) bool { return isHostFirewallJumpRule(l, chain, jumpCmt) })
	_, fErr := iptablesExec(binary, "-t", "filter", "-F", chain)
	_, dErr := iptablesExec(binary, "-t", "filter", "-X", chain)
	if fErr == nil && dErr == nil {
		return true
	}
	_, chkErr := iptablesExec(binary, "-t", "filter", "-S", chain)
	return chkErr != nil
}

func cleanupHostFirewallInputRules() {
	hostFw.mu.Lock()
	defer hostFw.mu.Unlock()
	chain, jumpCmt := jfHostFwInputChain, jfHostFwCommentPrefix+"input"
	for _, ipv6 := range [2]bool{false, true} {
		bin := resolveIptablesBinary(ipv6)
		if out, err := iptablesExec(bin, "-t", "filter", "-S"); err == nil {
			for raw := range strings.SplitSeq(string(out), "\n") {
				if l := strings.TrimSpace(raw); l == "-N "+chain || isHostFirewallJumpRule(l, chain, jumpCmt) {
					teardownIptablesHostFirewallChain(bin, chain, jumpCmt)
					break
				}
			}
		}
	}
	hostFw.cacheValid, hostFw.lastDigest, hostFw.lastCount, hostFw.hasActiveRules = false, 0, 0, false
	hostFw.iptChainKnown = map[string]bool{}
}

func reconcileNftHostFirewallInput(nftBinary string, chains []nftChainRef, desired []hostFirewallPortSpec) (bool, bool) {
	desiredCmts, allOK, hasActive := hostFirewallDesiredCommentSet(desired), true, len(chains) > 0 && len(desired) > 0
	for _, ext := range chains {
		kept := map[string]bool{}
		for raw := range strings.SplitSeq(ext.Body, "\n") {
			if t := strings.TrimSpace(raw); t != "" && nftLineHasCommentPrefix(t, jfHostFwCommentPrefix) {
				if cmt := extractNftRuleComment(t); cmt != "" && desiredCmts[cmt] && !kept[cmt] {
					kept[cmt] = true
				} else if h, ok := parseNftRuleHandle(t); ok {
					_, err := runCmd(5, nftBinary, "delete", "rule", ext.Family, ext.Table, ext.Chain, "handle", h)
					allOK = allOK && err == nil
				}
			}
		}
		for _, s := range desired {
			if cmt := jfHostFwCommentPrefix + s.Proto + "-" + strconv.Itoa(s.Port); !kept[cmt] {
				_, err := runCmd(5, nftBinary, "insert", "rule", ext.Family, ext.Table, ext.Chain, "meta", "l4proto", s.Proto, s.Proto, "dport", strconv.Itoa(s.Port), "accept", "comment", fmt.Sprintf("%q", cmt))
				allOK = allOK && err == nil
			}
		}
	}
	return allOK, hasActive
}

func ensureCompanionExternalNftForwardRules(spec PortForwardSpec, skipIptablesFilterForward bool) error {
	spec.TargetHost = canonicalForwardIP(spec.TargetHost)
	out, err := nftExec("-n", "-a", "list", "ruleset")
	if err != nil || len(out) == 0 {
		return nil
	}
	fam := "ip"
	if isIPv6Host(spec.TargetHost) {
		fam = "ip6"
	}
	ps, tps, cmt := strconv.Itoa(spec.ListenPort), strconv.Itoa(spec.TargetPort), jfRuleComment(spec.RuleID)
	hasRule := func(body, proto, c string) bool {
		want := fmt.Sprintf("comment %q", c)
		for raw := range strings.SplitSeq(body, "\n") {
			if l := strings.TrimSpace(raw); l != "" && strings.Contains(l, want) && nftForwardRuleMatchesSpec(l, spec.TargetHost, spec.ListenPort, spec.TargetPort, proto) {
				return true
			}
		}
		return false
	}
	for _, ext := range findRestrictiveExternalNftForwardChains(string(out), fam, skipIptablesFilterForward) {
		for _, proto := range expandForwardProtocols(spec.Protocol) {
			for _, dir := range [2]struct {
				c    string
				args []string
			}{
				{cmt + "-in", []string{"insert", "rule", ext.Family, ext.Table, ext.Chain, "meta", "l4proto", proto, fam, "daddr", spec.TargetHost, proto, "dport", tps, "ct", "original", "proto-dst", ps, "accept", "comment", fmt.Sprintf("%q", cmt+"-in")}},
				{cmt + "-out", []string{"insert", "rule", ext.Family, ext.Table, ext.Chain, "meta", "l4proto", proto, fam, "saddr", spec.TargetHost, proto, "sport", tps, "ct", "original", "proto-dst", ps, "ct", "state", "established,related", "accept", "comment", fmt.Sprintf("%q", cmt+"-out")}},
			} {
				if !hasRule(ext.Body, proto, dir.c) {
					if o, err := nftExec(dir.args...); err != nil {
						return fmt.Errorf("nft companion %s %s %s failed: %w (%s)", ext.Family, ext.Table, ext.Chain, err, compactLogOutput(string(o)))
					}
				}
			}
		}
	}
	return nil
}
