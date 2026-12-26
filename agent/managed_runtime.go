package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type countingRuleMode string

const (
	countingRuleNone      countingRuleMode = "none"
	countingRuleKernel    countingRuleMode = "kernel"
	countingRuleProcess   countingRuleMode = "process"
	countingLayoutVersion                  = "v2"
)

var (
	managedRuntimePatterns = struct {
		ssPID, realmTomlListen *regexp.Regexp
	}{
		ssPID:           regexp.MustCompile(`pid=([0-9]+)`),
		realmTomlListen: regexp.MustCompile(`(?m)^\s*listen\s*=\s*['"]([^'"]+)['"]`),
	}
	loopbackRemaps = struct {
		mu              sync.Mutex
		guard, failover map[int]loopbackPortAssignment
	}{
		guard:    map[int]loopbackPortAssignment{},
		failover: map[int]loopbackPortAssignment{},
	}
)

type svcActCacheEntry struct {
	active bool
	at     time.Time
}

func cacheManagedServiceActive(name string, active bool) {
	if name == "" {
		return
	}
	readinessCacheRt.svcMu.Lock()
	if readinessCacheRt.svcActive == nil || len(readinessCacheRt.svcActive) >= 512 {
		readinessCacheRt.svcActive = map[string]svcActCacheEntry{}
	}
	readinessCacheRt.svcActive[name] = svcActCacheEntry{active: active, at: time.Now()}
	readinessCacheRt.svcMu.Unlock()
}

func invalidateManagedServiceActiveCache(name string) {
	readinessCacheRt.svcMu.Lock()
	if name == "" {
		clear(readinessCacheRt.svcActive)
	} else {
		delete(readinessCacheRt.svcActive, sanitizeServiceName(name))
	}
	readinessCacheRt.svcMu.Unlock()
}

func invalidateOccupiedPortsCache() {
	readinessCacheRt.occMu.Lock()
	readinessCacheRt.occVal = nil
	readinessCacheRt.occAt = time.Time{}
	readinessCacheRt.occGen++
	readinessCacheRt.occMu.Unlock()
}

func itoa(v int) string { return strconv.Itoa(v) }

type runtimeListenSnapshot struct {
	tcpPorts, udpPorts map[int][]string
	usable             bool
}

type actionMessage struct {
	mu  sync.Mutex
	msg string
}

type occupiedPortsPayload struct {
	TCP []int `json:"tcp"`
	UDP []int `json:"udp"`
}

type loopbackPortAssignment struct {
	desiredPort, actualPort int
	protocol, forwardType   string
	removedAt               time.Time
}

func listenPortOwnerPIDsForProtocol(port int, proto string) []int {
	if port <= 0 {
		return nil
	}
	flag := "-ltnp"
	if normalizeRuntimeProtocol(proto) == "udp" {
		flag = "-lunp"
	}
	out, _ := runCmdT(3*time.Second, "ss", "-H", flag)
	var pids []int
	for _, m := range managedRuntimePatterns.ssPID.FindAllStringSubmatch(filterListenPortLines(string(out), itoa(port)), -1) {
		if pid := atoi(m[1]); pid > 0 && !slices.Contains(pids, pid) {
			pids = append(pids, pid)
		}
	}
	slices.Sort(pids)
	return pids
}

func netstatPort(t string) int {
	if p := addrPort(t); validActionPort(p) {
		return p
	}
	if i := strings.LastIndexByte(t, '.'); i >= 0 {
		if q := atoi(t[i+1:]); validActionPort(q) {
			return q
		}
	}
	return 0
}

func newProcNetListenSnapshot() *runtimeListenSnapshot {
	s := &runtimeListenSnapshot{tcpPorts: map[int][]string{}, udpPorts: map[int][]string{}}
	for i, p := range [4]string{"/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6"} {
		if raw, err := os.ReadFile(p); err == nil {
			s.usable = true
			proto := "tcp"
			if i >= 2 {
				proto = "udp"
			}
			scanProcNetListenBytes(raw, i >= 2, func(port uint16) {
				if port > 0 {
					s.add(proto, int(port), p)
				}
			})
		}
	}
	return s
}

func newRuntimeListenSnapshot() *runtimeListenSnapshot {
	s := &runtimeListenSnapshot{tcpPorts: map[int][]string{}, udpPorts: map[int][]string{}}
	if out, err := runCmdT(3*time.Second, "ss", "-H", "-ltnup"); err == nil {
		s.usable = true
		for raw := range strings.SplitSeq(string(out), "\n") {
			if f := strings.Fields(raw); len(f) >= 5 && addrPort(f[4]) > 0 {
				if pr := strings.ToLower(f[0]); strings.HasPrefix(pr, "udp") || strings.HasPrefix(pr, "tcp") {
					s.add(pr[:3], addrPort(f[4]), strings.TrimSpace(raw))
				}
			}
		}
		return s
	}
	if ps := newProcNetListenSnapshot(); ps.usable {
		return ps
	}
	if out, err := runCmdT(3*time.Second, "netstat", "-an"); err == nil && len(out) > 0 {
		for raw := range strings.SplitSeq(string(out), "\n") {
			f := strings.Fields(raw)
			if len(f) < 4 {
				continue
			}
			pr := strings.ToLower(f[0])
			if !strings.HasPrefix(pr, "tcp") && !strings.HasPrefix(pr, "udp") {
				continue
			}
			s.usable = true
			_, f1Num := parseUint64Bytes([]byte(f[1]))
			lf, ff := f[3], ""
			if (pr == "tcp" || pr == "udp") && strings.ContainsAny(f[1], ":.") && !f1Num {
				lf, ff = f[1], f[2]
			} else if len(f) >= 5 {
				ff = f[4]
			}
			port := netstatPort(lf)
			if !validActionPort(port) {
				continue
			}
			st, prev := strings.ToUpper(f[len(f)-1]), ""
			if len(f) >= 5 {
				prev = strings.ToUpper(f[len(f)-2])
			}
			if strings.HasPrefix(pr, "tcp") && (st == "LISTEN" || st == "LISTENING" || prev == "LISTEN" || prev == "LISTENING") {
				s.add("tcp", port, strings.TrimSpace(raw))
			} else if strings.HasPrefix(pr, "udp") && (ff == "" || slices.Contains([]string{"*.*", "*:*", "0.0.0.0:*", "[::]:*", "::*"}, ff) || (netstatPort(ff) == 0 && (strings.HasSuffix(ff, ":0") || strings.HasSuffix(ff, ".0") || strings.HasSuffix(ff, "*")))) {
				s.add("udp", port, strings.TrimSpace(raw))
			}
		}
	}
	return s
}

func (s *runtimeListenSnapshot) add(proto string, port int, line string) {
	if s == nil || port <= 0 {
		return
	}
	if normalizeRuntimeProtocol(proto) == "udp" {
		s.udpPorts[port], s.usable = append(s.udpPorts[port], line), true
	} else {
		s.tcpPorts[port], s.usable = append(s.tcpPorts[port], line), true
	}
}

func runtimeListenPortReady(snap *runtimeListenSnapshot, port int, proto string, needles []string) bool {
	if port <= 0 {
		return false
	}
	var cleanN []string
	for _, v := range needles {
		if v = strings.ToLower(strings.TrimSpace(v)); v != "" {
			cleanN = append(cleanN, v)
		}
	}
	enfPID, owned := isNamedAgentInstance() || hostHasOtherAgentInstances(), map[int]bool(nil)
	for _, p := range runtimeProtocols(proto) {
		if snap == nil || !snap.usable {
			if !listenPortBusy(p, port) {
				return false
			}
			continue
		}
		lines := snap.tcpPorts[port]
		if p == "udp" {
			lines = snap.udpPorts[port]
		}
		if len(lines) == 0 {
			return false
		}
		if len(cleanN) == 0 {
			continue
		}
		ownerSeen, matched := false, false
		for _, line := range lines {
			low := strings.ToLower(line)
			hasO := strings.Contains(low, "users:") || strings.Contains(low, "pid=")
			ownerSeen = ownerSeen || hasO
			if !hasO || !slices.ContainsFunc(cleanN, func(t string) bool { return strings.Contains(low, t) }) {
				continue
			}
			ms := managedRuntimePatterns.ssPID.FindAllStringSubmatch(line, -1)
			if enfPID && len(ms) > 0 && owned == nil {
				owned = instanceOwnedListenerPIDs()
			}
			if !enfPID || len(ms) == 0 || slices.ContainsFunc(ms, func(m []string) bool { return owned[atoi(m[1])] }) {
				matched = true
				break
			}
		}
		if ownerSeen && !matched {
			return false
		}
	}
	return true
}

func canBindAddr(proto, host string, port int) bool {
	if !validActionPort(port) {
		return false
	}
	isUDP, network := normalizeRuntimeProtocol(proto) == "udp", "tcp"
	if isUDP {
		network = "udp"
	}
	if host != "" {
		if isIPv6Host(host) {
			network += "6"
		} else {
			network += "4"
		}
	}
	a := net.JoinHostPort(host, itoa(port))
	var c io.Closer
	var err error
	if isUDP {
		c, err = net.ListenPacket(network, a)
	} else {
		c, err = net.Listen(network, a)
	}
	if err == nil {
		_ = c.Close()
	}
	return err == nil
}

func listenPortBusy(proto string, port int) bool { return port > 0 && !canBindAddr(proto, "", port) }

func waitForActionListenPortFree(a action, timeout time.Duration) bool {
	lp := effectiveActionListenPort(a)
	if lp <= 0 {
		return true
	}
	dl := time.Now().Add(timeout)
	for {
		busy := slices.ContainsFunc(runtimeProtocols(a.Protocol), func(p string) bool { return listenPortBusy(p, lp) })
		if !busy || agentShuttingDown.Load() || agentSuperseded.Load() {
			return !busy
		}
		rem := time.Until(dl)
		if rem <= 0 || !sleepInterruptibleOnShutdown(min(100*time.Millisecond, rem)) {
			return false
		}
	}
}

func runInitServiceAction(name string, restart bool) bool {
	if isNamedAgentInstance() {
		return false
	}
	_, alp := os.Stat("/etc/alpine-release")
	_, sys := os.Stat("/run/systemd/system")
	kind, bin := detectInitSystemWithSysV(alp == nil, sys == nil, findExecutableSysVScript(name), exec.LookPath)
	if kind == serviceManagerSystemd && restart {
		_, _ = runCmdT(10*time.Second, bin, "reset-failed", name+".service")
	}
	op := "status"
	timeout := 10 * time.Second
	if restart {
		op, timeout = "restart", 30*time.Second
	}
	var args []string
	switch kind {
	case serviceManagerOpenRC:
		args = []string{name, op}
	case serviceManagerSystemd:
		if restart {
			args = []string{"restart", name + ".service"}
		} else {
			args = []string{"is-active", "--quiet", name + ".service"}
		}
	case serviceManagerSysV:
		args = []string{op}
	default:
		return false
	}
	_, err := runCmdT(timeout, bin, args...)
	if restart {
		invalidateManagedServiceActiveCache(name)
	}
	return err == nil
}

func managedServiceActive(name string) bool {
	if name = sanitizeServiceName(name); name == "" {
		return false
	}
	if k, pr, p, ok := parseManagedPerPortServiceName(name); processSupervisor.isActive(name) || (ok && k == "realm" && name == realmProcessName(p, pr) && isDynamicRealmPortActive(p, pr)) {
		cacheManagedServiceActive(name, true)
		return true
	}
	readinessCacheRt.svcMu.Lock()
	entry, hit := readinessCacheRt.svcActive[name]
	if hit && time.Since(entry.at) >= 5*time.Second {
		delete(readinessCacheRt.svcActive, name)
		hit = false
	}
	readinessCacheRt.svcMu.Unlock()
	if hit {
		return entry.active
	}
	active := hasHealthyAdoptedUnmanagedService(name) || runInitServiceAction(name, false)
	cacheManagedServiceActive(name, active)
	return active
}

func cleanupManagedRuleProtocol(ft string, port int, proto string) bool {
	switch strings.TrimSpace(ft) {
	case "realm":
		removeRealmForward(port, proto, true)
	case "socat":
		removeSocatForward(port, proto, true)
	default:
		return false
	}
	seen := map[string]bool{}
	for _, n := range slices.Concat(localRuleManagedServiceGroups(ft, port, proto)...) {
		if n = sanitizeServiceName(n); n != "" && !seen[n] {
			seen[n] = true
			cleanupManagedService(n)
		}
	}
	return len(seen) > 0
}

func cleanupLocalManagedRuleServices(a action) {
	if p := itoa(a.SourcePort); a.RuleID > 0 && a.SourcePort > 0 && readRuleIDByPort(p) == a.RuleID {
		_, _, pr, ok := readTargetInfo(p)
		if !ok {
			pr = a.Protocol
		}
		cleanupManagedRuleProtocol(readForwardTypeByPort(p), a.SourcePort, pr)
	}
}

func rmSt(s string) { _ = os.Remove(agentStateDir + s) }

func writeStateFileAtomic(path, pattern string, data []byte, mode os.FileMode) error {
	tmp, err := writeTempFile(filepath.Dir(path), pattern, data, 0755, mode, true)
	if err != nil {
		return err
	}
	if err := replaceTrafficStateFileNoSync(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func wfSt(s, v string)   { _ = writeStateFileAtomic(agentStateDir+s, ".state-*", []byte(v), 0644) }
func asStr(v any) string { s, _ := v.(string); return s }

func cleanupManagedService(n string) {
	if stopManagedServiceProcess(n) {
		rmSt("/service_" + sanitizeServiceName(n) + ".signature")
	}
}

func stopManagedServiceProcess(name string) bool {
	if name = sanitizeServiceName(name); name == "" {
		return false
	}
	if k, pr, p, ok := parseManagedPerPortServiceName(name); ok && k == "realm" && name == realmProcessName(p, pr) {
		removeDynamicRealmEndpoint(p, pr)
	}
	processSupervisor.stop(name)
	reclaimOrphanedManagedServiceByName(name)
	if name == realmTunnelExitServiceName || name == realmRuntimeServiceName {
		_ = os.Remove(realmSock(name))
	}
	invalidateManagedServiceActiveCache(name)
	invalidateOccupiedPortsCache()
	return true
}

func unknownManagedListenerCleanupNeeded(port int, proto string) bool {
	return validActionPort(port) && (isDynamicRealmPortActive(port, proto) || slices.ContainsFunc(runtimeProtocols(proto), func(p string) bool { return listenPortBusy(p, port) }) || slices.ContainsFunc(managedListenerServiceNamesForProtocol(port, proto), processSupervisor.isActive))
}

func restartManagedService(name string) {
	switch name = sanitizeServiceName(name); name {
	case "":
	case runtimeServiceName:
		_ = startOrRestartManagedGostRuntime(name, runtimeConfigPath, true)
	case tunnelRuntimeServiceName:
		_ = startOrRestartManagedGostRuntime(name, tunnelRuntimeConfigPath, true)
	case realmTunnelExitServiceName:
		_ = syncRealmTunnelExitRuntime(true)
	default:
		_ = runInitServiceAction(name, true)
	}
}

func sanitizeServiceName(n string) string {
	n = strings.TrimSpace(n)
	if n == "" || strings.HasPrefix(n, "-") || n == "." || n == ".." || strings.Trim(n, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.@") != "" {
		return ""
	}
	return n
}

func wfStIfChanged(s, v string) {
	path := agentStateDir + s
	if cur, err := os.ReadFile(path); err == nil && string(cur) == v {
		return
	}
	_ = writeStateFileAtomic(path, ".state-*", []byte(v), 0644)
}

func writeRunningRuleState(r runningRule) {
	if r.RuleID <= 0 || r.SourcePort <= 0 {
		return
	}
	port := itoa(r.SourcePort)
	cur := readRuleIDByPort(port)
	if cur == 0 {
		_ = os.MkdirAll(agentStateDir, 0755)
	}
	if cur > 0 && cur != r.RuleID {
		rmSt("/traffic_" + port + ".prev")
		invalidateTrafficPrev(port)
	}
	wfStIfChanged("/port_"+port+".rule", itoa(r.RuleID))
	wfStIfChanged("/port_"+port+".fwtype", r.ForwardType)
	if r.TunnelID > 0 {
		wfStIfChanged("/port_"+port+".tunnel", itoa(r.TunnelID))
	} else {
		rmSt("/port_" + port + ".tunnel")
	}
	if r.TargetIP != "" && r.TargetPort > 0 {
		wfStIfChanged("/target_"+port+".info", fmt.Sprintf("%s\n%d\n%s\n", r.TargetIP, r.TargetPort, normalizeRuntimeProtocol(r.Protocol)))
	}
}

func writeState(a action) {
	if p := itoa(a.SourcePort); a.StatusType == "tunnel" && a.TunnelID > 0 && a.SourcePort > 0 {
		_ = os.MkdirAll(agentStateDir, 0755)
		wfSt("/tunnel_"+p+".id", itoa(a.TunnelID))
		wfSt("/tunnel_"+p+".fwtype", a.ForwardType)
	} else if a.RuleID > 0 {
		writeRunningRuleState(runningRule{RuleID: a.RuleID, TunnelID: a.TunnelID, SourcePort: a.SourcePort, ForwardType: a.ForwardType, TargetIP: a.TargetIP, TargetPort: a.TargetPort, Protocol: a.Protocol})
	}
}

func stTxt(r string) string                       { return strings.TrimSpace(string(readBytes(agentStateDir + "/" + r))) }
func readRuleIDByPort(p string) int               { return atoi(stTxt("port_" + p + ".rule")) }
func readForwardTypeByPort(p string) string       { return stTxt("port_" + p + ".fwtype") }
func readRuleTunnelIDByPort(p string) int         { return atoi(stTxt("port_" + p + ".tunnel")) }
func readTunnelIDByPort(p string) int             { return atoi(stTxt("tunnel_" + p + ".id")) }
func readTunnelForwardTypeByPort(p string) string { return stTxt("tunnel_" + p + ".fwtype") }
func atoi(s string) int                           { v, _ := strconv.Atoi(strings.TrimSpace(s)); return v }
func iptablesAgentAddress(v string) string        { return strings.Trim(strings.TrimSpace(v), "[]") }

func removeTunnelStateByPort(p string) {
	rmSt("/tunnel_" + p + ".id")
	rmSt("/tunnel_" + p + ".fwtype")
}

func removeState(port int) { removeStateByPort(itoa(port)) }

func removeStateByPort(p string) {
	for _, s := range [5]string{"/port_" + p + ".rule", "/port_" + p + ".fwtype", "/port_" + p + ".tunnel", "/target_" + p + ".info", "/traffic_" + p + ".prev"} {
		rmSt(s)
	}
	invalidateTrafficPrev(p)
	clearFreshProcessConnectionCounter(p, 0)
	removeTunnelStateByPort(p)
	forgetCountingChainState(p)
}

func syncRunningRuleState(rules []runningRule, protectedPorts map[string]bool) {
	wanted, wantedFO := map[string]bool{}, map[string]bool{}
	for _, r := range rules {
		if p := itoa(r.SourcePort); r.RuleID > 0 && r.SourcePort > 0 {
			wanted[p] = true
			if r.Failover != nil && r.Failover.Enabled {
				wantedFO[failoverID(r.RuleID, r.SourcePort)] = true
				if !protectedActionMatchesPort(protectedPorts, p, r.Protocol) {
					startFailoverProxy(r.RuleID, r.SourcePort, *r.Failover, nil)
				}
			}
		}
	}
	var staleFO []*failoverProxy
	failoverMu.Lock()
	for id, p := range failoverProxies {
		if !wantedFO[id] {
			staleFO = append(staleFO, p)
		}
	}
	failoverMu.Unlock()
	for _, p := range staleFO {
		stopFailoverProxy(p.ruleID, p.sourcePort)
	}
	removed := len(staleFO) > 0
	for _, f := range readDir(agentStateDir) {
		if p, ok := strings.CutPrefix(f.Name(), "port_"); ok && strings.HasSuffix(p, ".rule") && !wanted[p[:len(p)-5]] {
			port := p[:len(p)-5]
			ruleID, portNum := readRuleIDByPort(port), atoi(port)
			if des, ok := desiredRunningRuleForStatePort(ruleID, portNum); ok {
				writeRunningRuleState(des)
			} else if _, _, proto, _ := readTargetInfo(port); !protectedActionMatchesPort(protectedPorts, port, proto) {
				if ruleID > 0 {
					stopFailoverProxy(ruleID, portNum)
				}
				cleanupAllPortForwardBackends(ruleID, portNum, "both")
				reclaimOrphanedPortProcesses(portNum, "both", "reconcile-remove-port")
				removeStateByPort(port)
				removed = true
			}
		}
	}
	if removed {
		reconcileHostFirewallPortsIfChanged()
	}
}

func (m *actionMessage) remember(f string, a ...any) {
	if m == nil {
		return
	}
	s := fmt.Sprintf(f, a...)
	m.mu.Lock()
	m.msg = s
	m.mu.Unlock()
}

func (m *actionMessage) set(f string, a ...any) {
	if m != nil {
		m.remember(f, a...)
		logf("%s", m.get())
	}
}

func (m *actionMessage) get() string {
	if m == nil {
		return ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.msg
}

func normalizeRuntimeProtocol(p string) string {
	switch p {
	case "tcp", "TCP", "":
		return "tcp"
	case "udp", "UDP":
		return "udp"
	case "both", "BOTH":
		return "both"
	}
	low := strings.ToLower(strings.TrimSpace(p))
	switch low {
	case "udp", "rudp", "quic", "kcp", "dtls":
		return "udp"
	case "both":
		return "both"
	}
	compact := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '_' || r == '+' || r == '-' || r == '/' {
			return -1
		}
		return r
	}, low)
	switch compact {
	case "tcpudp", "udptcp", "tcpandudp", "udpandtcp":
		return "both"
	}
	return "tcp"
}

func runtimeProtocols(p string) []string {
	switch normalizeRuntimeProtocol(p) {
	case "udp":
		return []string{"udp"}
	case "both":
		return []string{"tcp", "udp"}
	default:
		return []string{"tcp"}
	}
}

func actionPortProtocolKey(p int, pr string) string {
	if !validActionPort(p) {
		return ""
	}
	return itoa(p) + ":" + normalizeRuntimeProtocol(pr)
}

func runningRuleIDPortKey(id, p int) string {
	if id <= 0 || !validActionPort(p) {
		return ""
	}
	return itoa(id) + ":" + itoa(p)
}

func runtimeProtocolsOverlap(l, r string) bool { return protoMask(l)&protoMask(r) != 0 }

func protectedActionMatchesPort(prot map[string]bool, port, proto string) bool {
	p, norm := atoi(port), normalizeRuntimeProtocol(proto)
	return len(prot) > 0 && strings.TrimSpace(port) != "" && (prot[port] || (p > 0 && (prot[actionPortProtocolKey(p, norm)] || prot[actionPortProtocolKey(p, "both")] || (norm == "both" && (prot[actionPortProtocolKey(p, "tcp")] || prot[actionPortProtocolKey(p, "udp")])))))
}

func countingRuleModeForForwardType(ft string) countingRuleMode {
	switch trafficCounterFamilyForForwardType(ft) {
	case trafficCounterFamilyNone, trafficCounterFamilyNativeNFT, trafficCounterFamilyNativeJustForward:
		return countingRuleNone
	case trafficCounterFamilyIptables:
		return countingRuleKernel
	default:
		return countingRuleProcess
	}
}

func countingChainRuleSignature(r runningRule) string {
	ft := strings.ToLower(strings.TrimSpace(r.ForwardType))
	pfx := fmt.Sprintf("%s|%d|%s|%s", countingLayoutVersion, r.SourcePort, ft, normalizeRuntimeProtocol(r.Protocol))
	if countingRuleModeForForwardType(ft) == countingRuleKernel {
		return fmt.Sprintf("%s|%s|%d", pfx, strings.TrimSpace(r.TargetIP), r.TargetPort)
	}
	return pfx
}

func nftHas(s string, ns ...string) bool {
	return slices.ContainsFunc(strings.Split(s, "\n"), func(l string) bool {
		return !slices.ContainsFunc(ns, func(n string) bool { return !strings.Contains(l, n) })
	})
}

func ensureCountingChainsWithCleanup(rule runningRule, cleanup bool) bool {
	p, mode, target := itoa(rule.SourcePort), countingRuleModeForForwardType(rule.ForwardType), iptablesAgentAddress(rule.TargetIP)
	if rule.SourcePort <= 0 || (mode != countingRuleNone && kernelTrafficUnavailable()) {
		return rule.SourcePort <= 0
	}
	if mode == countingRuleKernel && (net.ParseIP(target) == nil || rule.TargetPort <= 0) {
		logRateLimited("traffic-counting-unresolved:"+p, 5*time.Minute, "traffic counting repair deferred port=%s target=%s:%d type=%s reason=target-unresolved", p, rule.TargetIP, rule.TargetPort, rule.ForwardType)
		return false
	}
	if cleanup {
		removeCountingRulesNative(rule.SourcePort)
	}
	if mode == countingRuleNone {
		return true
	}
	ok, had, protos, cc := false, false, runtimeProtocols(rule.Protocol), jfStatComment(p, "conn")
	if mode == countingRuleKernel {
		bin, has := resolveIptablesExecutable(strings.Contains(target, ":"))
		if !has {
			return false
		}
		tp := itoa(rule.TargetPort)
		for _, pr := range protos {
			if iptablesEnsureRule(bin, "mangle", "FORWARD", []string{"-p", pr, "-m", "conntrack", "--ctorigdstport", p, "-d", target, "--dport", tp, "-m", "comment", "--comment", jfStatComment(p, "in")}) != nil ||
				iptablesEnsureRule(bin, "mangle", "FORWARD", []string{"-p", pr, "-m", "conntrack", "--ctorigdstport", p, "-s", target, "--sport", tp, "-m", "comment", "--comment", jfStatComment(p, "out")}) != nil {
				return false
			}
		}
		return true
	}
	if nftBin, nftOK := resolveNftExecutable(); nftOK {
		t, inOut, outOut := nftProcessTrafficTableName, "", ""
		hasTable, hasIn, hasOut := false, false, false
		if !cleanup {
			if raw, err := nftExec("-n", "list", "table", "inet", t); err == nil {
				hasTable = true
				for _, ch := range parseNftRulesetChains(string(raw)) {
					if ch.Table == t && ch.Chain == "input" {
						inOut, hasIn = ch.Body, true
					} else if ch.Table == t && ch.Chain == "output" {
						outOut, hasOut = ch.Body, true
					}
				}
				had = inOut != "" && !slices.ContainsFunc(protos, func(pr string) bool {
					return !nftHas(inOut, cc, pr+" dport "+p, "ct state new", "ct status != confirmed")
				})
			}
		}
		var script strings.Builder
		if !hasTable {
			fmt.Fprintf(&script, "add table inet %s\n", t)
		}
		if !hasIn {
			fmt.Fprintf(&script, "add chain inet %s input { type filter hook input priority mangle; policy accept; }\n", t)
		}
		if !hasOut {
			fmt.Fprintf(&script, "add chain inet %s output { type filter hook output priority mangle; policy accept; }\n", t)
		}
		for _, pr := range protos {
			if cleanup || !nftHas(inOut, jfStatComment(p, "in"), pr+" dport "+p) {
				fmt.Fprintf(&script, "add rule inet %s input meta l4proto %s %s dport %s counter comment %q\n", t, pr, pr, p, jfStatComment(p, "in"))
			}
			if cleanup || !nftHas(outOut, jfStatComment(p, "out"), pr+" sport "+p) {
				fmt.Fprintf(&script, "add rule inet %s output meta l4proto %s %s sport %s counter comment %q\n", t, pr, pr, p, jfStatComment(p, "out"))
			}
			if cleanup || !nftHas(inOut, cc, pr+" dport "+p, "ct state new", "ct status != confirmed") {
				fmt.Fprintf(&script, "add rule inet %s input meta l4proto %s %s dport %s ct state new ct status != confirmed counter comment %q\n", t, pr, pr, p, cc)
			}
		}
		if script.Len() == 0 {
			ok = true
		} else if _, err := runCmdWithInput(10*time.Second, nftBin, script.String(), "-f", "-"); err == nil {
			ok = true
		}
	}
	if !ok {
		if cleanup {
			removeCountingRulesNative(rule.SourcePort)
		}
		iptConn := func(pr string) []string {
			return []string{"-p", pr, "--dport", p, "-m", "conntrack", "--ctstate", "NEW", "!", "--ctstatus", "CONFIRMED", "-m", "comment", "--comment", cc}
		}
		v4, has4 := resolveIptablesExecutable(false)
		v6, has6 := resolveIptablesExecutable(true)
		var bins []string
		if has4 {
			bins = append(bins, v4)
		}
		if has6 {
			bins = append(bins, v6)
		}
		had = !cleanup && slices.ContainsFunc(bins, func(b string) bool {
			return !slices.ContainsFunc(protos, func(pr string) bool {
				_, e := iptablesExec(b, append([]string{"-t", "mangle", "-C", "INPUT"}, iptConn(pr)...)...)
				return e != nil
			})
		})
		ok = has4
		if has4 {
			for _, bin := range bins {
				for _, pr := range protos {
					bad := iptablesEnsureRule(bin, "mangle", "INPUT", []string{"-p", pr, "--dport", p, "-m", "comment", "--comment", jfStatComment(p, "in")}) != nil ||
						iptablesEnsureRule(bin, "mangle", "OUTPUT", []string{"-p", pr, "--sport", p, "-m", "comment", "--comment", jfStatComment(p, "out")}) != nil ||
						iptablesEnsureRule(bin, "mangle", "INPUT", iptConn(pr)) != nil
					ok = ok && (!bad || bin != v4)
				}
			}
		}
	}
	if ok {
		if had {
			clearFreshProcessConnectionCounter(p, rule.RuleID)
		} else {
			markFreshProcessConnectionCounter(rule.SourcePort, rule.RuleID)
		}
	}
	return ok
}

func ensureCountingChainsIfNeeded(r runningRule) {
	mode := countingRuleModeForForwardType(r.ForwardType)
	if agentShuttingDown.Load() || agentSuperseded.Load() || r.SourcePort <= 0 || (mode != countingRuleNone && kernelTrafficUnavailable()) {
		return
	}
	sig, key := countingChainRuleSignature(r), itoa(r.SourcePort)
	countingChainRt.mu.Lock()
	lastSig, lastChecked := countingChainRt.signatures[key], countingChainRt.checkedAt[key]
	if mode == countingRuleNone && lastSig == "" {
		countingChainRt.signatures[key], countingChainRt.checkedAt[key] = sig, time.Now()
		countingChainRt.mu.Unlock()
		return
	}
	if (lastSig == sig && !lastChecked.IsZero()) || countingChainRt.pending[key] {
		countingChainRt.mu.Unlock()
		return
	}
	countingChainRt.signatures[key], countingChainRt.cleanup[key], countingChainRt.pending[key] = sig, lastSig != sig, true
	if lastSig != sig {
		countingChainRt.checkedAt[key] = time.Time{}
	}
	countingChainRt.mu.Unlock()
	countingChainRt.workersOnce.Do(func() {
		go func() {
			for rule := range countingChainRt.queue {
				for (atomic.LoadInt64(&actionPendingCount) > 0 || time.Since(agentProcessStartedAt) < countingChainRepairInitialDelay) && !agentShuttingDown.Load() && !agentSuperseded.Load() {
					if !sleepInterruptibleOnShutdown(250 * time.Millisecond) {
						return
					}
				}
				if agentShuttingDown.Load() || agentSuperseded.Load() {
					return
				}
				countingChainRt.mu.Lock()
				v, ok := countingChainRt.cleanup[itoa(rule.SourcePort)]
				countingChainRt.mu.Unlock()
				cur, exists := desiredRunningRuleForStatePort(rule.RuleID, rule.SourcePort)
				finishCountingChainRepair(rule, exists && countingChainRuleSignature(cur) == countingChainRuleSignature(rule) && ensureCountingChainsWithCleanup(rule, !ok || v))
				if !sleepInterruptibleOnShutdown(countingChainRepairPace) {
					return
				}
			}
		}()
	})
	select {
	case countingChainRt.queue <- r:
	default:
		countingChainRt.mu.Lock()
		delete(countingChainRt.pending, key)
		delete(countingChainRt.cleanup, key)
		countingChainRt.checkedAt[key] = time.Time{}
		countingChainRt.mu.Unlock()
	}
}

func parseRealmTomlProtoFlags(section string, useUDP, noTCP bool) (bool, bool, bool) {
	saw := false
	for raw := range strings.SplitSeq(section, "\n") {
		line, _, _ := strings.Cut(raw, "#")
		for _, m := range realmTomlBoolFieldPattern.FindAllStringSubmatch(line, -1) {
			if len(m) == 3 {
				if strings.EqualFold(m[1], "use_udp") {
					useUDP, saw = strings.EqualFold(m[2], "true"), true
				} else if strings.EqualFold(m[1], "no_tcp") {
					noTCP, saw = strings.EqualFold(m[2], "true"), true
				}
			}
		}
	}
	return useUDP, noTCP, saw
}

func realmProtoFromFlags(useUDP, noTCP bool) string {
	switch {
	case noTCP && useUDP:
		return "udp"
	case noTCP:
		return ""
	case useUDP:
		return "both"
	default:
		return "tcp"
	}
}

func activeAgentGuardRules() []guardRule {
	out := rustDataplane.activeGuardRules()
	protocolGuardMu.Lock()
	for _, s := range protocolGuards {
		if s != nil {
			out = append(out, s.rule)
		}
	}
	protocolGuardMu.Unlock()
	return out
}

func collectExternalOccupiedPorts() *occupiedPortsPayload {
	readinessCacheRt.occMu.Lock()
	if readinessCacheRt.occVal != nil && time.Since(readinessCacheRt.occAt) < 5*time.Second {
		cached := &occupiedPortsPayload{
			TCP: slices.Clone(readinessCacheRt.occVal.TCP),
			UDP: slices.Clone(readinessCacheRt.occVal.UDP),
		}
		readinessCacheRt.occMu.Unlock()
		return cached
	}
	cacheGen := readinessCacheRt.occGen
	readinessCacheRt.occMu.Unlock()
	var snap *runtimeListenSnapshot
	if runtime.GOOS == "linux" {
		snap = newProcNetListenSnapshot()
	}
	if snap == nil || !snap.usable {
		snap = newRuntimeListenSnapshot()
	}
	if snap == nil || !snap.usable {
		return nil
	}
	owned := map[int]uint8{}
	fp := func(s string) string {
		if strings.TrimSpace(s) != "" {
			return s
		}
		return "tcp"
	}
	rec := func(p int, pr string) {
		if validActionPort(p) {
			bit := uint8(3)
			switch strings.ToLower(strings.TrimSpace(pr)) {
			case "tcp", "tcp4", "tcp6":
				bit = 1
			case "udp", "udp4", "udp6":
				bit = 2
			}
			owned[p] |= bit
		}
	}
	recSocat := func(p int) {
		t, u := processSupervisor.isActive(socatProcessName(p, "tcp")), processSupervisor.isActive(socatProcessName(p, "udp"))
		if t && !u {
			rec(p, "tcp")
		} else if u && !t {
			rec(p, "udp")
		} else {
			rec(p, "both")
		}
	}
	stateDirs := [2]string{filepath.Clean(strings.TrimSpace(agentStateDir)), filepath.Clean(strings.TrimSpace(trafficStateDir))}
	for i, dir := range stateDirs {
		if dir == "" || dir == "." || (i == 1 && dir == stateDirs[0]) {
			continue
		}
		for _, e := range readDir(dir) {
			if n := e.Name(); !e.IsDir() {
				if p, ok := strings.CutPrefix(n, "port_"); ok && strings.HasSuffix(p, ".rule") {
					_, _, tp, ok := readTargetInfo(p[:len(p)-5])
					if !ok || strings.TrimSpace(tp) == "" {
						tp = "both"
					}
					rec(atoi(p[:len(p)-5]), tp)
				} else if strings.HasPrefix(n, "tunnel_") && strings.HasSuffix(n, ".id") {
					rec(atoi(n[7:len(n)-3]), "tcp")
				} else if strings.HasPrefix(n, "socat_") && strings.HasSuffix(n, ".owned") {
					recSocat(atoi(n[6 : len(n)-6]))
				}
			}
		}
	}
	hb := heartbeatStateSnapshotCopy()
	desiredRunningRuleMu.Lock()
	rules := slices.Concat(hb.RunningRules, slices.Collect(maps.Values(desiredRunningRulesByPort)), slices.Collect(maps.Values(desiredRunningRulesByRulePort)))
	desiredRunningRuleMu.Unlock()
	for _, r := range rules {
		rec(r.SourcePort, r.Protocol)
		if r.Failover != nil && r.Failover.Enabled {
			rec(r.Failover.ListenPort, fp(r.Failover.Protocol))
		}
	}
	for _, g := range append(hb.GuardRules, activeAgentGuardRules()...) {
		rec(g.ListenPort, g.Protocol)
		rec(g.BackendPort, g.Protocol)
		if strings.TrimSpace(g.TargetIP) == "127.0.0.1" {
			rec(g.TargetPort, g.Protocol)
		}
	}
	loopbackRemaps.mu.Lock()
	for _, m := range [2]map[int]loopbackPortAssignment{loopbackRemaps.guard, loopbackRemaps.failover} {
		for _, e := range m {
			if e.removedAt.IsZero() {
				rec(e.actualPort, e.protocol)
			}
		}
	}
	loopbackRemaps.mu.Unlock()
	failoverMu.Lock()
	for _, p := range failoverProxies {
		if p != nil {
			p.mu.Lock()
			pr, lp := fp(p.spec.Protocol), p.spec.ListenPort
			p.mu.Unlock()
			rec(p.sourcePort, pr)
			rec(lp, pr)
			if p.ln != nil && p.ln.Addr() != nil {
				rec(addrPort(p.ln.Addr().String()), pr)
			}
		}
	}
	failoverMu.Unlock()
	instanceRt.socatMu.RLock()
	for p := range instanceRt.ownedSocatPorts {
		recSocat(p)
	}
	instanceRt.socatMu.RUnlock()
	processSupervisor.mu.Lock()
	for name, proc := range processSupervisor.processes {
		if proc != nil {
			if _, pr, p, ok := parseManagedPerPortServiceName(name); ok {
				rec(p, pr)
			} else if i := strings.LastIndexByte(name, '-'); i >= 0 {
				rec(atoi(name[i+1:]), "both")
			}
		}
	}
	processSupervisor.mu.Unlock()
	ls1, _ := readGostRuntimeServiceListens(runtimeConfigPath)
	ls2, _ := readGostRuntimeServiceListens(tunnelRuntimeConfigPath)
	for _, l := range append(ls1, ls2...) {
		if l.Protocol != "rtcp" && l.Protocol != "rudp" {
			rec(addrPort(l.Addr), l.Protocol)
		}
	}
	for _, e := range readDir(managedRealmConfigDir) {
		if m := supervisorPatterns.realmPortCfg.FindStringSubmatch(e.Name()); !e.IsDir() && len(m) == 3 {
			rec(atoi(m[1]), m[2])
		}
	}
	if raw := string(readBytes(realmTunnelExitConfigPath)); raw != "" {
		secs := strings.Split(raw, "[[endpoints]]")
		defU, defNT, _ := parseRealmTomlProtoFlags(secs[0], false, false)
		scan := secs
		if len(secs) > 1 {
			scan = secs[1:]
		}
		for _, s := range scan {
			u, nt, _ := parseRealmTomlProtoFlags(s, defU, defNT)
			if pr := realmProtoFromFlags(u, nt); pr != "" {
				for _, m := range managedRuntimePatterns.realmTomlListen.FindAllStringSubmatch(s, -1) {
					rec(addrPort(m[1]), pr)
				}
			}
		}
	}
	iperf3Mu.Lock()
	if iperf3Server != nil {
		rec(iperf3Server.port, "both")
	}
	iperf3Mu.Unlock()
	linkSpeedSessionsMu.Lock()
	for _, s := range linkSpeedSessions {
		if s != nil {
			s.mu.Lock()
			if !s.closed {
				for _, p := range s.ports {
					rec(p, "both")
				}
			}
			s.mu.Unlock()
		}
	}
	linkSpeedSessionsMu.Unlock()
	build := func(src map[int][]string, bit uint8) []int {
		out := slices.DeleteFunc(slices.AppendSeq(make([]int, 0, len(src)), maps.Keys(src)), func(p int) bool { return !validActionPort(p) || owned[p]&bit != 0 })
		slices.Sort(out)
		return out[:min(len(out), 8192)]
	}
	res := &occupiedPortsPayload{build(snap.tcpPorts, 1), build(snap.udpPorts, 2)}
	readinessCacheRt.occMu.Lock()
	if readinessCacheRt.occGen == cacheGen {
		readinessCacheRt.occVal = &occupiedPortsPayload{
			TCP: slices.Clone(res.TCP),
			UDP: slices.Clone(res.UDP),
		}
		readinessCacheRt.occAt = time.Now()
	}
	readinessCacheRt.occMu.Unlock()
	return res
}

func isLoopbackPortFree(port int, proto string) bool {
	return validActionPort(port) && !slices.ContainsFunc(runtimeProtocols(proto), func(p string) bool { return !canBindAddr(p, "127.0.0.1", port) })
}

func allocLoopbackPort(table map[int]loopbackPortAssignment, ruleID, desPort int, proto, ft, label string, reserved map[int]bool, usable func(int) bool) loopbackPortAssignment {
	actPort := desPort
	if prev := table[ruleID].actualPort; prev > 0 && usable(prev) {
		actPort = prev
	}
	if actPort == desPort && !usable(desPort) {
		start := desPort % 20000
		if desPort >= 40000 && desPort <= 59999 {
			start = (desPort - 40000 + 1) % 20000
		}
		for i := range 20000 {
			if c := 40000 + ((start + i) % 20000); c != desPort && !reserved[c] && usable(c) {
				actPort = c
				logf("%s port collision on 127.0.0.1:%d (rule=%d); auto-selected 127.0.0.1:%d", label, desPort, ruleID, actPort)
				break
			}
		}
	}
	reserved[actPort], table[ruleID] = true, loopbackPortAssignment{desPort, actPort, proto, ft, time.Time{}}
	return table[ruleID]
}

func remapLB(guardPtr *[]guardRule, desired *desiredState, runningRules []runningRule) {
	loopbackRemaps.mu.Lock()
	defer loopbackRemaps.mu.Unlock()
	gs, auth := *guardPtr, *guardPtr != nil
	if !auth {
		gs = heartbeatStateSnapshotCopy().GuardRules
	}
	desActions, reserved := desiredStateActions(desired), map[int]bool{}
	for _, r := range runningRules {
		reserved[r.SourcePort] = true
	}
	for _, g := range gs {
		reserved[g.ListenPort] = true
	}
	for _, a := range desActions {
		reserved[a.SourcePort] = true
	}
	activeIDs, guardRemaps, outGuards := map[int]bool{}, map[int]loopbackPortAssignment{}, slices.Clone(gs)
	activeGuards := activeAgentGuardRules()
	var gostSvcsLoaded, gostActive, orphansLoaded bool
	var gostSvcsList []any
	var orphans []orphanedManagedProcess
	checkGuardBackendOwned := func(ruleID, port int, ft, proto string) bool {
		if ruleID <= 0 || !validActionPort(port) {
			return false
		}
		if strings.EqualFold(strings.TrimSpace(proto), "udp") {
			proto = "udp"
		} else {
			proto = "tcp"
		}
		ft = strings.ToLower(strings.TrimSpace(ft))
		for _, r := range activeGuards {
			if r.RuleID == ruleID && (r.BackendPort == port || r.TargetPort == port) && ((proto == "tcp" && guardTCPEnabled(r)) || (proto == "udp" && guardUDPEnabled(r))) {
				return true
			}
		}
		if ft == "gost" {
			if !gostSvcsLoaded {
				gostSvcsLoaded, gostActive = true, managedServiceActive(runtimeServiceName)
				var doc map[string]any
				if gostActive && unmarshalJSON(readBytes(runtimeConfigPath), &doc) {
					gostSvcsList = gostSvcs(doc)
				}
			}
			if !gostActive {
				return false
			}
			pfx := fmt.Sprintf("jf-%d-", ruleID)
			for _, raw := range gostSvcsList {
				s := asMap(raw)
				name := asStr(s["name"])
				lt := strings.ToLower(strings.TrimSpace(asStr(asMap(s["listener"])["type"])))
				if lt == "" {
					if strings.Contains(strings.ToLower(name), "udp") {
						lt = "udp"
					} else {
						lt = "tcp"
					}
				}
				if strings.HasPrefix(name, pfx) && addrPort(asStr(s["addr"])) == port && lt == proto {
					return true
				}
			}
			return false
		}
		if ft == "realm" && (isDynamicRealmPortActive(port, proto) || processSupervisor.isActive(realmProcessName(port, proto)) || processSupervisor.isActive(realmProcessName(port, "both"))) {
			return true
		}
		if ft == "socat" && processSupervisor.isActive(socatProcessName(port, proto)) {
			return true
		}
		if ft == "realm" || (ft == "socat" && isPortTrackedByThisInstance(port)) {
			if !orphansLoaded {
				orphansLoaded, orphans = true, scanOrphanedManagedProcesses()
			}
			return slices.ContainsFunc(orphans, func(o orphanedManagedProcess) bool {
				return o.Kind == ft && o.Port == port && runtimeProtocolsOverlap(o.Protocol, proto)
			})
		}
		return false
	}
	for i := range outGuards {
		if g := &outGuards[i]; g.RuleID > 0 && g.BackendPort > 0 && g.BackendPort != g.ListenPort && strings.TrimSpace(g.TargetIP) == "127.0.0.1" {
			activeIDs[g.RuleID] = true
			desPort, proto, ft := g.BackendPort, normalizeRuntimeProtocol(g.Protocol), strings.ToLower(strings.TrimSpace(g.BackendForwardType))
			if !auth && loopbackRemaps.guard[g.RuleID].desiredPort > 0 && loopbackRemaps.guard[g.RuleID].actualPort == g.BackendPort {
				desPort = loopbackRemaps.guard[g.RuleID].desiredPort
			}
			asgn := allocLoopbackPort(loopbackRemaps.guard, g.RuleID, desPort, proto, ft, "protocol guard backend", reserved, func(port int) bool {
				return validActionPort(port) && !slices.ContainsFunc(runtimeProtocols(proto), func(p string) bool {
					return !checkGuardBackendOwned(g.RuleID, port, ft, p) && (reserved[port] || !isLoopbackPortFree(port, p))
				})
			})
			if asgn.actualPort != desPort {
				if g.TargetPort == desPort {
					g.TargetPort = asgn.actualPort
				}
				guardRemaps[g.RuleID], g.BackendPort = asgn, asgn.actualPort
			}
		}
	}
	setPF := func(a *action, lp, tp int) {
		cp := *a.PortForward
		if lp > 0 {
			cp.ListenPort = lp
		}
		if tp > 0 {
			cp.TargetPort = tp
		}
		a.PortForward = &cp
	}
	removeIDs, foRemaps, activeFO := map[int]bool{}, map[int]loopbackPortAssignment{}, map[int]bool{}
	for i := range desActions {
		a := &desActions[i]
		if rm, ok := guardRemaps[a.RuleID]; a.RuleID > 0 && ok && strings.TrimSpace(a.Op) == "apply" && a.PortForward != nil && strings.TrimSpace(a.PortForward.BindIP) == "127.0.0.1" && a.PortForward.ListenPort == rm.desiredPort {
			setPF(a, rm.actualPort, 0)
		} else if prev, ok := loopbackRemaps.guard[a.RuleID]; a.RuleID > 0 && ok && prev.actualPort > 0 && strings.TrimSpace(a.Op) == "remove" {
			removeIDs[a.RuleID] = true
			if a.PortForward != nil && a.PortForward.ListenPort > 0 && a.PortForward.ListenPort != a.SourcePort && a.PortForward.ListenPort != prev.actualPort {
				setPF(a, prev.actualPort, 0)
			}
		}
		if len(guardRemaps) > 0 && strings.TrimSpace(a.ForwardType) == "gost-runtime-sync" {
			for j := range a.ManagedConfigs {
				spec, doc := &a.ManagedConfigs[j], map[string]any(nil)
				if dec, err := base64.StdEncoding.DecodeString(spec.ContentBase64); spec.ContentBase64 != "" && (strings.HasSuffix(strings.ToLower(strings.TrimSpace(spec.Path)), "/gost.json") || spec.ServiceName == runtimeServiceName) && err == nil && unmarshalJSON(dec, &doc) {
					changed := false
					for _, raw := range gostSvcs(doc) {
						s := asMap(raw)
						for id, rm := range guardRemaps {
							if strings.HasPrefix(asStr(s["name"]), fmt.Sprintf("jf-%d-", id)) && (strings.TrimSpace(asStr(s["addr"])) == "127.0.0.1:"+itoa(rm.desiredPort) || addrPort(asStr(s["addr"])) == rm.desiredPort) {
								s["addr"], changed = "127.0.0.1:"+itoa(rm.actualPort), true
							}
						}
					}
					if enc, err := json.Marshal(doc); changed && err == nil {
						spec.ContentBase64 = base64.StdEncoding.EncodeToString(enc)
					}
				}
			}
		}
		if strings.TrimSpace(a.Op) == "apply" && a.Failover != nil && a.Failover.Enabled && strings.TrimSpace(a.TargetIP) == "127.0.0.1" && a.TargetPort == a.Failover.ListenPort && a.RuleID > 0 && a.Failover.ListenPort > 0 && a.Failover.ListenPort != a.SourcePort && (strings.TrimSpace(a.Failover.BindAddress) == "" || strings.TrimSpace(a.Failover.BindAddress) == "127.0.0.1") {
			activeFO[a.RuleID] = true
			if _, seen := foRemaps[a.RuleID]; !seen {
				foRemaps[a.RuleID] = allocLoopbackPort(loopbackRemaps.failover, a.RuleID, a.Failover.ListenPort, "tcp", "failover", "failover loopback", reserved, func(port int) bool {
					var own bool
					failoverMu.Lock()
					if ex := failoverProxies[failoverID(a.RuleID, a.SourcePort)]; ex != nil {
						ex.mu.Lock()
						own = ex.spec.ListenPort == port
						ex.mu.Unlock()
					}
					failoverMu.Unlock()
					return own || (!reserved[port] && isLoopbackPortFree(port, "tcp"))
				})
			}
			if rm := foRemaps[a.RuleID]; rm.actualPort != rm.desiredPort {
				cp := *a.Failover
				cp.BindAddress, cp.ListenPort, a.Failover, a.TargetPort = "127.0.0.1", rm.actualPort, &cp, rm.actualPort
				if a.PortForward != nil && strings.TrimSpace(a.PortForward.TargetHost) == "127.0.0.1" && a.PortForward.TargetPort == rm.desiredPort {
					setPF(a, 0, rm.actualPort)
				}
			}
		}
	}
	for i := range runningRules {
		if r := &runningRules[i]; r.Failover != nil && r.Failover.Enabled {
			activeFO[r.RuleID] = true
			if rm, ok := foRemaps[r.RuleID]; ok && rm.actualPort != rm.desiredPort && r.Failover.ListenPort == rm.desiredPort {
				cp := *r.Failover
				cp.BindAddress, cp.ListenPort, r.Failover = "127.0.0.1", rm.actualPort, &cp
				if strings.TrimSpace(r.TargetIP) == "127.0.0.1" && r.TargetPort == rm.desiredPort {
					r.TargetPort = rm.actualPort
				}
			}
		}
	}
	if auth {
		*guardPtr = outGuards
		now, liveIDs := time.Now(), map[int]bool{}
		for _, r := range activeAgentGuardRules() {
			liveIDs[r.RuleID] = true
		}
		for id, e := range loopbackRemaps.guard {
			if !activeIDs[id] {
				if removeIDs[id] || liveIDs[id] || e.removedAt.IsZero() {
					e.removedAt = now
					loopbackRemaps.guard[id] = e
				}
				if now.Sub(e.removedAt) >= 60*time.Second {
					delete(loopbackRemaps.guard, id)
				}
			}
		}
		maps.DeleteFunc(loopbackRemaps.failover, func(id int, _ loopbackPortAssignment) bool { return !activeFO[id] })
	}
}
