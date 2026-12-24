package main

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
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
	UfwInstalled, UfwActive, FirewalldInstalled, FirewalldActive                    bool
	IptablesInputRestrictiveV4, IptablesInputRestrictiveV6                          bool
	IptablesFwdRestrictiveV4, IptablesFwdRestrictiveV6                              bool
	ExternalNftInputChains, ExternalNftForwardChainsV4, ExternalNftForwardChainsV6  []nftChainRef
	iptInputListV4, iptInputListV6, nftRuleset, iptV4Binary, iptV6Binary, nftBinary string
	nftAvailable, iptV4Available, iptV6Available                                    bool
}

var (
	hostFirewallMu, hostFirewallLogMu sync.Mutex
	hostFirewallGOOS                  = runtime.GOOS
	hostFirewallStatusExec            = func(ctx context.Context, bin string, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, bin, args...)
		configureKillableCommand(cmd)
		cmd.Env = append(envWithoutProxyVars(os.Environ()), "LC_ALL=C", "LANG=C")
		return cmd.CombinedOutput()
	}
	hostFirewallLookPath                               = exec.LookPath
	hostFirewallIsExecutable                           = isExecutableFile
	lastHostFirewallSummary                            string
	lastHostFirewallReconcile                          time.Time
	hostFirewallCacheValid, hostFirewallHasActiveRules bool
	lastHostFirewallDigest                             uint64
	lastHostFirewallCount                              int
	hostFirewallIptChainKnown                          = map[string]bool{}
	realmTomlBoolFieldPattern                          = regexp.MustCompile(`(?i)\b(use_udp|no_tcp)\s*=\s*(true|false)\b`)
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
	target := iptablesRuleFlagValue(line, "-j")
	return target == "DROP" || target == "REJECT" || target == "ufw-reject-input" || target == "INPUT_ZONES" ||
		strings.HasPrefix(target, "IN_public") || strings.HasPrefix(target, "FIREWALLD") ||
		(ufwActive && (target == "ufw-before-input" || target == "ufw-user-input"))
}
func extractNftRuleComment(line string) string {
	_, after, ok := strings.Cut(line, `comment "`)
	if !ok {
		return ""
	}
	end := strings.IndexByte(after, '"')
	if end <= 0 {
		return ""
	}
	return after[:end]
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

func detectHostFirewallState() hostFirewallState {
	var st hostFirewallState
	if hostFirewallGOOS != "linux" {
		return st
	}
	probeCmd := func(bin string, args ...string) (string, bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		out, err := hostFirewallStatusExec(ctx, bin, args...)
		return string(out), err == nil
	}
	if bin, ok := resolveExecutableWithFallback(hostFirewallLookPath, hostFirewallIsExecutable, "ufw", "/usr/sbin/ufw", "/sbin/ufw"); ok {
		st.UfwInstalled = true
		if out, ok := probeCmd(bin, "status"); ok && strings.Contains(strings.ToLower(out), "status: active") {
			st.UfwActive = true
		}
	}
	if bin, ok := resolveExecutableWithFallback(hostFirewallLookPath, hostFirewallIsExecutable, "firewall-cmd", "/usr/bin/firewall-cmd", "/bin/firewall-cmd"); ok {
		st.FirewalldInstalled = true
		if out, ok := probeCmd(bin, "--state"); ok && strings.TrimSpace(strings.ToLower(out)) == "running" {
			st.FirewalldActive = true
		}
	} else if hostFirewallIsExecutable("/usr/sbin/firewalld") {
		st.FirewalldInstalled = true
	}
	probeIpt := func(name string, detectMgr bool) (avail bool, bin, inList string, inRestr, fwdRestr bool) {
		var ok bool
		if bin, ok = resolveExecutableWithFallback(hostFirewallLookPath, hostFirewallIsExecutable, name, "/usr/sbin/"+name, "/sbin/"+name); !ok {
			return
		}
		avail = true
		if out, err := iptablesExec(bin, "-t", "filter", "-S", "INPUT"); err == nil {
			inList = string(out)
			if detectMgr {
				if strings.Contains(inList, "-j ufw-before-input") && (strings.Contains(inList, "-P INPUT DROP") || strings.Contains(inList, "-j ufw-reject-input")) {
					st.UfwActive = true
				}
				if strings.Contains(inList, "IN_public") || strings.Contains(inList, "FIREWALLD") {
					st.FirewalldActive = true
				}
			}
			for _, raw := range strings.Split(inList, "\n") {
				if l := strings.TrimSpace(raw); l != "" && iptablesLineIsRestrictiveInput(l, st.UfwActive) {
					inRestr = true
					break
				}
			}
		}
		if out, err := iptablesExec(bin, "-t", "filter", "-S", "FORWARD"); err == nil {
			fwdRestr = iptablesFilterForwardIsRestrictive(string(out))
		}
		return
	}
	st.iptV4Available, st.iptV4Binary, st.iptInputListV4, st.IptablesInputRestrictiveV4, st.IptablesFwdRestrictiveV4 = probeIpt("iptables", true)
	if hostSupportsIPv6Fn() {
		st.iptV6Available, st.iptV6Binary, st.iptInputListV6, st.IptablesInputRestrictiveV6, st.IptablesFwdRestrictiveV6 = probeIpt("ip6tables", false)
	}
	if nftBin, ok := resolveExecutableWithFallback(hostFirewallLookPath, hostFirewallIsExecutable, "nft", "/usr/sbin/nft", "/sbin/nft"); ok {
		st.nftAvailable, st.nftBinary = true, nftBin
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		out, err := forwardExecCommand(ctx, nftBin, "-n", "-a", "list", "ruleset")
		cancel()
		if err == nil && len(out) > 0 {
			text := string(out)
			st.nftRuleset = text
			if strings.Contains(text, "table inet firewalld") || strings.Contains(text, "table ip firewalld") || strings.Contains(text, "table ip6 firewalld") {
				st.FirewalldActive = true
			}
			skipV4, skipV6 := st.IptablesInputRestrictiveV4 || st.UfwActive, st.IptablesInputRestrictiveV6 || st.UfwActive
			for _, ch := range parseNftRulesetChains(text) {
				if (ch.Family == "inet" || ch.Family == "ip" || ch.Family == "ip6") && !isJustForwardOwnedNftTable(ch.Table) &&
					!(skipV4 && ch.Family == "ip" && ch.Table == "filter" && ch.Chain == "INPUT") &&
					!(skipV6 && ch.Family == "ip6" && ch.Table == "filter" && ch.Chain == "INPUT") &&
					strings.Contains(ch.Body, "type filter hook input") && (strings.Contains(ch.Body, "policy drop") || nftChainHasDropOrReject(ch.Body)) {
					st.ExternalNftInputChains = append(st.ExternalNftInputChains, ch)
				}
			}
			st.ExternalNftForwardChainsV4 = findRestrictiveExternalNftForwardChains(text, "ip", st.IptablesFwdRestrictiveV4)
			st.ExternalNftForwardChainsV6 = findRestrictiveExternalNftForwardChains(text, "ip6", st.IptablesFwdRestrictiveV6)
		}
	}
	summary := fmt.Sprintf("ufw=%v/%v firewalld=%v/%v restrIn=%v/%v restrFwd=%v/%v nftIn=%d nftFwd=%d",
		st.UfwInstalled, st.UfwActive, st.FirewalldInstalled, st.FirewalldActive, st.IptablesInputRestrictiveV4, st.IptablesInputRestrictiveV6,
		st.IptablesFwdRestrictiveV4, st.IptablesFwdRestrictiveV6, len(st.ExternalNftInputChains), len(st.ExternalNftForwardChainsV4)+len(st.ExternalNftForwardChainsV6))
	changed := false
	withLock(&hostFirewallLogMu, func() {
		doIf(summary != lastHostFirewallSummary, func() { lastHostFirewallSummary, changed = summary, true })
	})
	doIf(changed, func() { logf("host firewall status: %s", summary) })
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
	if err != nil || isLoopbackBindHost(h) {
		return 0, false
	}
	p, err := strconv.Atoi(ps)
	return p, err == nil && validActionPort(p)
}
func collectRealmTomlFirewallPorts(data, fallbackProto string, add func(int, string)) {
	secs := strings.Split(data, "[[endpoints]]")
	defU, defNT, sawGlobal := parseRealmTomlProtoFlags(secs[0], false, false)
	if len(secs) > 1 {
		for _, sec := range secs[1:] {
			u, nt, sawLocal := parseRealmTomlProtoFlags(sec, defU, defNT)
			proto := strings.TrimSpace(fallbackProto)
			if sawGlobal || sawLocal {
				if proto = realmProtoFromFlags(u, nt); proto == "" {
					continue
				}
			}
			if proto == "" {
				proto = "tcp"
			}
			for _, m := range realmTomlListenLinePattern.FindAllStringSubmatch(sec, -1) {
				if len(m) >= 2 {
					if port, ok := extractPublicListenPort(m[1]); ok {
						add(port, proto)
					}
				}
			}
		}
		return
	}
	proto := strings.TrimSpace(fallbackProto)
	if sawGlobal {
		if proto = realmProtoFromFlags(defU, defNT); proto == "" {
			return
		}
	}
	if proto == "" {
		proto = "tcp"
	}
	for _, m := range realmTomlListenLinePattern.FindAllStringSubmatch(data, -1) {
		if len(m) >= 2 {
			if port, ok := extractPublicListenPort(m[1]); ok {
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
	addRule := func(r localRuleState) {
		switch strings.ToLower(strings.TrimSpace(r.ForwardType)) {
		case "iptables", "nftables":
			if isLoopbackBindHost(r.TargetIP) && validActionPort(r.TargetPort) {
				add(r.TargetPort, r.Protocol)
			}
		case "realm", "socat", "gost", "gost-tunnel", "gost-tunnel-exit", "gost-tunnel-hop", "guard", "justforward", "justforward-tunnel-probe", "":
			add(parseStatePort(r.Port), r.Protocol)
		}
	}
	each(desiredRunningRuleStatesSnapshot(), addRule)
	each(readLocalRuleStates(), addRule)
	each(activeAgentGuardRules(), func(r guardRule) { add(r.ListenPort, r.Protocol) })
	withLock(&failoverMu, func() {
		for _, p := range failoverProxies {
			doIf(p != nil, func() {
				p.mu.RLock()
				lp, bind, proto := p.spec.ListenPort, p.spec.BindAddress, strings.TrimSpace(p.spec.Protocol)
				p.mu.RUnlock()
				doIf(!isLoopbackBindHost(bind), func() { add(lp, mapBool(proto == "", "tcp", proto)) })
			})
		}
	})
	for _, cp := range []string{runtimeConfigPath, tunnelRuntimeConfigPath} {
		if ls, ok := readGostRuntimeServiceListens(cp); ok {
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
	}
	if entries, err := os.ReadDir(managedRealmConfigDir); err == nil {
		for _, e := range entries {
			if m := realmPortConfigFilePattern.FindStringSubmatch(e.Name()); !e.IsDir() && len(m) == 3 {
				if data, err := os.ReadFile(managedRealmConfigDir + "/" + e.Name()); err == nil && len(data) > 0 {
					collectRealmTomlFirewallPorts(string(data), m[2], add)
				} else if port, err := strconv.Atoi(m[1]); err == nil {
					add(port, m[2])
				}
			}
		}
	}
	if data, err := os.ReadFile(realmTunnelExitConfigPath); err == nil && len(data) > 0 {
		collectRealmTomlFirewallPorts(string(data), "tcp", add)
	}
	supSocat := map[int]bool{}
	withLock(&processSupervisor.mu, func() {
		for name, proc := range processSupervisor.processes {
			if kind, proto, port, ok := parseManagedPerPortServiceName(name); proc != nil && proc.isRunning() && ok && kind == "socat" {
				supSocat[port] = true
				lo := false
				if len(proc.args) > 0 {
					if _, rest, ok := strings.Cut(strings.ToLower(proc.args[0]), "bind="); ok {
						h, _, _ := strings.Cut(rest, ",")
						lo = isLoopbackBindHost(h)
					}
				}
				doIf(!lo, func() { add(port, proto) })
			}
		}
	})
	withLock(ownedSocatPortsMu.RLocker(), func() {
		for port := range ownedSocatPortsMem {
			doIf(!supSocat[port], func() { add(port, "both") })
		}
	})
	each(activeJustForwardFirewallPorts(), func(s hostFirewallPortSpec) { add(s.Port, s.Proto) })
	each(activeLinkSpeedFirewallPorts(), func(s hostFirewallPortSpec) { add(s.Port, s.Proto) })
	each(extra, func(s hostFirewallPortSpec) { add(s.Port, s.Proto) })
	out := slices.Collect(maps.Keys(seen))
	slices.SortFunc(out, func(a, b hostFirewallPortSpec) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), cmp.Compare(a.Proto, b.Proto))
	})
	return out, hostFirewallDesiredDigest(out)
}

func reconcileHostFirewallPortsIfChanged(extra ...hostFirewallPortSpec) {
	if hostFirewallGOOS != "linux" {
		return
	}
	desired, digest := collectManagedHostFirewallPorts(extra...)
	hostFirewallMu.Lock()
	defer hostFirewallMu.Unlock()
	if hostFirewallCacheValid && digest == lastHostFirewallDigest && len(desired) == lastHostFirewallCount && !lastHostFirewallReconcile.IsZero() && time.Since(lastHostFirewallReconcile) < 30*time.Second {
		return
	}
	reconcileHostFirewallPortsLocked(desired, digest)
}
func maybeReconcileHostFirewallPeriodic(interval time.Duration) {
	if hostFirewallGOOS != "linux" || interval <= 0 {
		return
	}
	hostFirewallMu.Lock()
	if !lastHostFirewallReconcile.IsZero() && time.Since(lastHostFirewallReconcile) < interval {
		hostFirewallMu.Unlock()
		return
	}
	hostFirewallMu.Unlock()
	desired, digest := collectManagedHostFirewallPorts()
	hostFirewallMu.Lock()
	defer hostFirewallMu.Unlock()
	if !lastHostFirewallReconcile.IsZero() && time.Since(lastHostFirewallReconcile) < interval {
		return
	}
	if len(desired) == 0 && hostFirewallCacheValid && lastHostFirewallCount == 0 && !hostFirewallHasActiveRules {
		lastHostFirewallReconcile = time.Now()
		return
	}
	reconcileHostFirewallPortsLocked(desired, digest)
}
func reconcileHostFirewallPortsLocked(desired []hostFirewallPortSpec, digest uint64) {
	lastHostFirewallReconcile = time.Now()
	st, allOK, hasActive := detectHostFirewallState(), true, false
	for _, f := range []struct {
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
	hostFirewallHasActiveRules, hostFirewallCacheValid = hasActive, allOK
	if allOK {
		lastHostFirewallDigest, lastHostFirewallCount = digest, len(desired)
	}
}

func reconcileIptablesHostFirewallInput(binary, inputList string, restrictive, ufwActive bool, desired []hostFirewallPortSpec) (bool, bool) {
	chain, jumpCmt := jfHostFwInputChain, jfHostFwCommentPrefix+"input"
	present, repos, sawRestr := false, false, false
	for _, raw := range strings.Split(inputList, "\n") {
		if l := strings.TrimSpace(raw); strings.HasPrefix(l, "-A INPUT ") {
			if isHostFirewallJumpRule(l, chain, jumpCmt) {
				present = true
				repos = repos || sawRestr
			} else if iptablesLineIsRestrictiveInput(l, ufwActive) {
				sawRestr = true
			}
		}
	}
	if !restrictive || len(desired) == 0 {
		if present || hostFirewallIptChainKnown[binary] {
			ok := teardownIptablesHostFirewallChain(binary, chain, jumpCmt)
			if ok {
				delete(hostFirewallIptChainKnown, binary)
			}
			return ok, !ok
		}
		return true, false
	}
	existingOut, err := iptablesExec(binary, "-t", "filter", "-S", chain)
	if err != nil {
		if _, cerr := iptablesExec(binary, "-t", "filter", "-N", chain); cerr != nil {
			logf("host firewall chain create failed binary=%s chain=%s: %v", binary, chain, cerr)
			return false, hostFirewallIptChainKnown[binary]
		}
		existingOut = nil
	}
	hostFirewallIptChainKnown[binary] = true
	reposOK := true
	if repos {
		// Insert the new jump at position 1 BEFORE deleting the old lower-priority
		// jump rule so active traffic never experiences a momentary drop window.
		if _, ierr := iptablesExec(binary, "-t", "filter", "-I", "INPUT", "1", "-j", chain, "-m", "comment", "--comment", jumpCmt); ierr != nil {
			logf("host firewall input jump failed binary=%s chain=%s: %v", binary, chain, ierr)
			return false, true
		}
		if out, serr := iptablesExec(binary, "-t", "filter", "-S", "INPUT"); serr == nil {
			var dupRuleNums []int
			ruleNum := 0
			seenFirst := false
			for _, raw := range strings.Split(string(out), "\n") {
				l := strings.TrimSpace(raw)
				if !strings.HasPrefix(l, "-A INPUT ") {
					continue
				}
				ruleNum++
				if !isHostFirewallJumpRule(l, chain, jumpCmt) {
					continue
				}
				if !seenFirst {
					seenFirst = true
					continue
				}
				dupRuleNums = append(dupRuleNums, ruleNum)
			}
			// Delete stale lower-priority duplicates by rule number from bottom up;
			// `-D INPUT <spec>` would always remove rule #1 (the newly inserted jump).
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
		if err := iptablesEnsureRuleFirst(binary, "filter", "INPUT", []string{"-j", chain, "-m", "comment", "--comment", jumpCmt}); err != nil {
			logf("host firewall input jump failed binary=%s chain=%s: %v", binary, chain, err)
			return false, true
		}
	}
	desiredCmts := make(map[string]bool, len(desired))
	for _, s := range desired {
		desiredCmts[jfHostFwCommentPrefix+s.Proto+"-"+strconv.Itoa(s.Port)] = true
	}
	allOK, existingCmts, lines := reposOK, map[string]bool{}, strings.Split(string(existingOut), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(l, "-A "+chain+" ") {
			continue
		}
		if cmt := extractIptablesRuleComment(l); cmt != "" && desiredCmts[cmt] && !existingCmts[cmt] {
			existingCmts[cmt] = true
			continue
		}
		if f := splitIptablesRuleFields(l); len(f) >= 3 {
			f[0] = "-D"
			if _, derr := iptablesExec(binary, append([]string{"-t", "filter"}, f...)...); derr != nil {
				allOK = false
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
	withLock(&hostFirewallMu, func() {
		chain, jumpCmt := jfHostFwInputChain, jfHostFwCommentPrefix+"input"
		for _, ipv6 := range []bool{false, true} {
			bin := resolveIptablesBinary(ipv6)
			if out, err := iptablesExec(bin, "-t", "filter", "-S"); err == nil {
				anyLine(string(out), func(l string) bool {
					if l == "-N "+chain || isHostFirewallJumpRule(l, chain, jumpCmt) {
						teardownIptablesHostFirewallChain(bin, chain, jumpCmt)
						return true
					}
					return false
				})
			}
		}
		hostFirewallCacheValid, lastHostFirewallDigest, lastHostFirewallCount, hostFirewallHasActiveRules = false, 0, 0, false
		hostFirewallIptChainKnown = map[string]bool{}
	})
}

func reconcileNftHostFirewallInput(nftBinary string, chains []nftChainRef, desired []hostFirewallPortSpec) (bool, bool) {
	desiredCmts := make(map[string]bool, len(desired))
	for _, s := range desired {
		desiredCmts[jfHostFwCommentPrefix+s.Proto+"-"+strconv.Itoa(s.Port)] = true
	}
	allOK, hasActive := true, len(chains) > 0 && len(desired) > 0
	for _, ext := range chains {
		kept := map[string]bool{}
		for _, raw := range strings.Split(ext.Body, "\n") {
			t := strings.TrimSpace(raw)
			if t == "" || !nftLineHasCommentPrefix(t, jfHostFwCommentPrefix) {
				continue
			}
			matched := ""
			if cmt := extractNftRuleComment(t); cmt != "" && desiredCmts[cmt] {
				matched = cmt
			}
			if matched != "" && !kept[matched] {
				kept[matched] = true
				continue
			}
			if idx := strings.LastIndex(t, "# handle "); idx >= 0 {
				if h := strings.TrimSpace(t[idx+9:]); atoi(h) > 0 || h == "0" {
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
	fam, ps, tps, cmt := mapBool(isIPv6Host(spec.TargetHost), "ip6", "ip"), strconv.Itoa(spec.ListenPort), strconv.Itoa(spec.TargetPort), jfRuleComment(spec.RuleID)
	hasRule := func(body, proto, c string) bool {
		want := fmt.Sprintf("comment %q", c)
		return anyLine(body, func(raw string) bool {
			l := strings.TrimSpace(raw)
			return l != "" && strings.Contains(l, want) && nftForwardRuleMatchesSpec(l, spec.TargetHost, spec.ListenPort, spec.TargetPort, proto)
		})
	}
	for _, ext := range findRestrictiveExternalNftForwardChains(string(out), fam, skipIptablesFilterForward) {
		for _, proto := range expandForwardProtocols(spec.Protocol) {
			for _, dir := range []struct {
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
