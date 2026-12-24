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
	"reflect"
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

const countingRuleNone, countingRuleKernel, countingRuleProcess, countingLayoutVersion = countingRuleMode("none"), countingRuleMode("kernel"), countingRuleMode("process"), "v2"

var (
	ssPIDPattern, realmTomlListenLinePattern                                    = regexp.MustCompile(`pid=([0-9]+)`), regexp.MustCompile(`(?m)^\s*listen\s*=\s*['"]([^'"]+)['"]`)
	nftProcessTrafficTable, loopbackRemapsLoadedDir, svcActCache                = "justforward_traffic", "", map[string]int64{}
	stopManagedServiceProcessForHandoff, restartManagedServiceProcessForHandoff = stopManagedServiceProcess, restartManagedService
	svcActMu, loopbackRemapMu                                                   sync.Mutex
	occupiedPortsCacheMu                                                        sync.Mutex
	occupiedPortsCachePayload                                                   *occupiedPortsPayload
	occupiedPortsCacheAt                                                        time.Time
	occupiedPortsCacheGen                                                       uint64
	systemdManagedServiceBatcher                                                = newManagedServiceBatcher(20*time.Millisecond, 128, executeSystemdManagedServiceBatch)
	guardBackendAssignments, failoverBackendAssignments                         = map[int]loopbackPortAssignment{}, map[int]loopbackPortAssignment{}
	captureRuntimeListenSnapshotFn, loopbackPortProbeFn, runtimeProtoList       = newRuntimeListenSnapshot, isLoopbackPortFreeByBind, map[string][]string{"tcp": {"tcp"}, "udp": {"udp"}, "both": {"tcp", "udp"}}
	occProtoBit, realmProtoTbl, itoa                                            = map[string]uint8{"tcp": 1, "tcp4": 1, "tcp6": 1, "udp": 2, "udp4": 2, "udp6": 2}, [4]string{"tcp", "both", "", "udp"}, strconv.Itoa
)

type runtimeListenSnapshot struct {
	tcpPorts, udpPorts map[int][]string
	usable             bool
}
type managedServiceStartRequest struct {
	name                      string
	changed, signatureMatches bool
	result                    chan bool
}
type managedServiceBatcher struct {
	once     sync.Once
	queue    chan managedServiceStartRequest
	window   time.Duration
	maxBatch int
	execute  func([]managedServiceStartRequest) []bool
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
type persistedLoopbackEntry struct {
	DesiredPort int    `json:"desiredPort"`
	ActualPort  int    `json:"actualPort"`
	Protocol    string `json:"protocol"`
	ForwardType string `json:"forwardType"`
}
type persistedLoopbackRemaps struct {
	Guard    map[string]persistedLoopbackEntry `json:"guard,omitempty"`
	Failover map[string]persistedLoopbackEntry `json:"failover,omitempty"`
}

func listenPortOwnerPIDsForProtocol(port int, proto string) []int {
	if port <= 0 {
		return nil
	}
	out, _ := runCmdT(3*time.Second, "ss", "-H", mapBool(normalizeRuntimeProtocol(proto) == "udp", "-lunp", "-ltnp"))
	var pids []int
	for _, m := range ssPIDPattern.FindAllStringSubmatch(filterListenPortLines(string(out), strconv.Itoa(port)), -1) {
		when(atoi(m[1]) > 0 && !slices.Contains(pids, atoi(m[1])), func() { pids = append(pids, atoi(m[1])) })
	}
	slices.Sort(pids)
	return pids
}
func netstatPort(t string) int {
	p, q := addrPort(t), atoi(t[strings.LastIndexByte(t, '.')+1:])
	return pick(validActionPort(p), p, pick(strings.Contains(t, ".") && validActionPort(q), q, 0))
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
func invalidateOccupiedPortsCache() {
	occupiedPortsCacheMu.Lock()
	occupiedPortsCachePayload = nil
	occupiedPortsCacheAt = time.Time{}
	occupiedPortsCacheGen++
	occupiedPortsCacheMu.Unlock()
}
func newRuntimeListenSnapshot() *runtimeListenSnapshot {
	s := &runtimeListenSnapshot{tcpPorts: map[int][]string{}, udpPorts: map[int][]string{}}
	if out, err := runCmdT(3*time.Second, "ss", "-H", "-ltnup"); err == nil {
		s.usable = true
		for _, raw := range strings.Split(string(out), "\n") {
			if f := strings.Fields(raw); len(f) >= 5 && addrPort(f[4]) > 0 {
				pr := strings.ToLower(f[0])
				when(strings.HasPrefix(pr, "udp") || strings.HasPrefix(pr, "tcp"), func() { s.add(pr[:3], addrPort(f[4]), strings.TrimSpace(raw)) })
			}
		}
	}
	if !s.usable {
		for i, p := range [4]string{"/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6"} {
			if raw, err := os.ReadFile(p); err == nil {
				s.usable = true
				scanProcNetListenBytes(raw, i >= 2, func(port uint16) { s.add(mapBool(i >= 2, "udp", "tcp"), int(port), p) })
			}
		}
	}
	if !s.usable {
		if out, err := runCmdT(3*time.Second, "netstat", "-an"); err == nil && len(out) > 0 {
			for _, raw := range strings.Split(string(out), "\n") {
				if f := strings.Fields(raw); len(f) >= 4 && (strings.HasPrefix(strings.ToLower(f[0]), "tcp") || strings.HasPrefix(strings.ToLower(f[0]), "udp")) {
					pr := strings.ToLower(f[0])
					s.usable = true
					_, f1Num := parseUint64Bytes([]byte(f[1]))
					win := (pr == "tcp" || pr == "udp") && strings.ContainsAny(f[1], ":.") && !f1Num
					lf, ff := mapBool(win, f[1], f[3]), mapBool(win, f[2], mapBool(len(f) >= 5, f[min(4, len(f)-1)], ""))
					if port := netstatPort(lf); validActionPort(port) {
						st, prev := strings.ToUpper(f[len(f)-1]), mapBool(len(f) >= 5, strings.ToUpper(f[len(f)-2]), "")
						tcpOK := strings.HasPrefix(pr, "tcp") && (st == "LISTEN" || st == "LISTENING" || prev == "LISTEN" || prev == "LISTENING")
						udpOK := !strings.HasPrefix(pr, "tcp") && (ff == "" || slices.Contains([]string{"*.*", "*:*", "0.0.0.0:*", "[::]:*", "::*"}, ff) || (netstatPort(ff) == 0 && (strings.HasSuffix(ff, ":0") || strings.HasSuffix(ff, ".0") || strings.HasSuffix(ff, "*"))))
						when(tcpOK || udpOK, func() { s.add(mapBool(tcpOK, "tcp", "udp"), port, strings.TrimSpace(raw)) })
					}
				}
			}
		}
	}
	return s
}
func (s *runtimeListenSnapshot) add(proto string, port int, line string) {
	if s != nil && port > 0 {
		m := pick(normalizeRuntimeProtocol(proto) == "udp", s.udpPorts, s.tcpPorts)
		m[port], s.usable = append(m[port], line), true
	}
}
func runtimeListenPortReady(snap *runtimeListenSnapshot, port int, proto string, needles []string) bool {
	if port <= 0 {
		return false
	}
	var cleanN []string
	each(needles, func(v string) {
		when(strings.TrimSpace(v) != "", func() { cleanN = append(cleanN, strings.ToLower(strings.TrimSpace(v))) })
	})
	enfPID, owned := isNamedAgentInstance() || hostHasOtherAgentInstances(), map[int]bool(nil)
	return !slices.ContainsFunc(runtimeProtocols(proto), func(p string) bool {
		if snap == nil || !snap.usable {
			return !listenPortBusy(p, port)
		}
		lines := pick(p == "udp", snap.udpPorts[port], snap.tcpPorts[port])
		ownerSeen := false
		return len(lines) == 0 || (len(cleanN) > 0 && !slices.ContainsFunc(lines, func(line string) bool {
			low := strings.ToLower(line)
			hasO := strings.Contains(low, "users:") || strings.Contains(low, "pid=")
			ownerSeen = ownerSeen || hasO
			if !hasO || !slices.ContainsFunc(cleanN, func(t string) bool { return strings.Contains(low, t) }) {
				return false
			}
			ms := ssPIDPattern.FindAllStringSubmatch(line, -1)
			when(enfPID && len(ms) > 0 && owned == nil, func() { owned = instanceOwnedListenerPIDs() })
			return !enfPID || len(ms) == 0 || slices.ContainsFunc(ms, func(m []string) bool { return owned[atoi(m[1])] })
		}) && ownerSeen)
	})
}
func canBindAddr(proto, host string, port int) bool {
	if !validActionPort(port) {
		return false
	}
	a := net.JoinHostPort(host, strconv.Itoa(port))
	isUDP := normalizeRuntimeProtocol(proto) == "udp"
	network := "tcp"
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
		if rem <= 0 {
			return false
		}
		if !sleepInterruptibleOnShutdown(min(100*time.Millisecond, rem)) {
			return false
		}
	}
}
func newManagedServiceBatcher(w time.Duration, maxB int, fn func([]managedServiceStartRequest) []bool) *managedServiceBatcher {
	return &managedServiceBatcher{queue: make(chan managedServiceStartRequest, actionQueueCapacity), window: max(w, time.Millisecond), maxBatch: max(maxB, 1), execute: fn}
}
func (b *managedServiceBatcher) submit(name string, changed, sigOK bool) bool {
	if b == nil || b.execute == nil {
		return false
	}
	b.once.Do(func() { go b.loop() })
	res := make(chan bool, 1)
	b.queue <- managedServiceStartRequest{name, changed, sigOK, res}
	return <-res
}
func (b *managedServiceBatcher) loop() {
	for first := range b.queue {
		batch, t := []managedServiceStartRequest{first}, time.NewTimer(b.window)
		for done := false; !done && len(batch) < b.maxBatch; {
			select {
			case req := <-b.queue:
				batch = append(batch, req)
			case <-t.C:
				done = true
			}
		}
		stopProtocolGuardRateTimer(t)
		res := b.execute(batch)
		for i, req := range batch {
			req.result <- i < len(res) && res[i]
		}
	}
}
func executeSystemdManagedServiceBatch(reqs []managedServiceStartRequest) []bool {
	results := make([]bool, len(reqs))
	type item struct {
		unit             string
		changed, canSkip bool
		ids              []int
	}
	byName, items := map[string]*item{}, []*item(nil)
	for i, r := range reqs {
		if n := sanitizeServiceName(r.name); n != "" {
			it := byName[n]
			when(it == nil, func() { it = &item{unit: n + ".service", canSkip: true}; byName[n], items = it, append(items, it) })
			it.changed, it.canSkip, it.ids = it.changed || r.changed, it.canSkip && !r.changed && r.signatureMatches, append(it.ids, i)
		}
	}
	run := func(a ...string) bool { _, e := runCmdT(90*time.Second, "systemctl", a...); return e == nil }
	set := func(ids []int, ok bool) { each(ids, func(i int) { results[i] = ok }) }
	reloadOK := !slices.ContainsFunc(items, func(it *item) bool { return it.changed }) || run("daemon-reload")
	var chkA, units []string
	each(items, func(it *item) { when(it.canSkip, func() { chkA = append(chkA, it.unit) }) })
	active := map[string]bool{}
	if len(chkA) > 0 {
		out, _ := runCmdT(10*time.Second, "systemctl", append([]string{"is-active"}, chkA...)...)
		for i, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			when(i < len(chkA), func() { active[chkA[i]] = strings.TrimSpace(l) == "active" })
		}
	}
	var restart []*item
	for _, it := range items {
		when(it.canSkip && active[it.unit], func() { set(it.ids, true) })
		when(!(it.canSkip && active[it.unit]) && (!it.changed || reloadOK), func() { restart, units = append(restart, it), append(units, it.unit) })
	}
	if len(units) > 0 {
		enableUnits := func(targets ...string) bool {
			if run(append([]string{"enable", "--no-reload"}, targets...)...) {
				return true
			}
			return run(append([]string{"enable"}, targets...)...)
		}
		_ = run(append([]string{"reset-failed"}, units...)...)
		bOK := enableUnits(units...) && run(append([]string{"restart"}, units...)...)
		each(restart, func(it *item) { set(it.ids, bOK || (enableUnits(it.unit) && run("restart", it.unit))) })
	}
	return results
}
func cacheManagedServiceActivity(n string, a bool) {
	n = sanitizeServiceName(n)
	if n == "" {
		return
	}
	now := monotonicNowNs() + 1
	v := now
	if !a {
		v = -now
	}
	withMu(&svcActMu, func() {
		if len(svcActCache) >= 512 {
			for k, ts := range svcActCache {
				if ts < 0 {
					ts = -ts
				}
				if now-ts >= int64(5*time.Second) {
					delete(svcActCache, k)
				}
			}
			if len(svcActCache) >= 1024 {
				clear(svcActCache)
			}
		}
		svcActCache[n] = v
	})
}
func runInitServiceAction(name string, restart bool) bool {
	if isNamedAgentInstance() {
		return false
	}
	_, alp := os.Stat("/etc/alpine-release")
	_, sys := os.Stat("/run/systemd/system")
	kind, bin := detectInitSystemWithSysV(alp == nil, sys == nil, findExecutableSysVScript(name), exec.LookPath)
	when(kind == serviceManagerSystemd && restart, func() { _, _ = runCmdT(10*time.Second, bin, "reset-failed", name+".service") })
	args := map[agentServiceManagerKind][]string{serviceManagerOpenRC: {name, mapBool(restart, "restart", "status")}, serviceManagerSystemd: pick(restart, []string{"restart", name + ".service"}, []string{"is-active", "--quiet", name + ".service"}), serviceManagerSysV: {mapBool(restart, "restart", "status")}}[kind]
	_, err := pick(len(args) == 0, func() ([]byte, error) { return nil, os.ErrNotExist }, func() ([]byte, error) { return runCmdT(pick(restart, 30*time.Second, 10*time.Second), bin, args...) })()
	return err == nil
}
func managedServiceActive(name string) bool {
	if name = sanitizeServiceName(name); name == "" {
		return false
	}
	if k, pr, p, ok := parseManagedPerPortServiceName(name); processSupervisor.isActive(name) || (ok && k == "realm" && name == realmProcessName(p, pr) && isDynamicRealmPortActive(p, pr)) {
		cacheSvc(name, true)
		return true
	}
	svcActMu.Lock()
	v, hit := svcActCache[name]
	if hit {
		ts := v
		if ts < 0 {
			ts = -ts
		}
		if (monotonicNowNs()+1)-ts >= int64(5*time.Second) {
			delete(svcActCache, name)
			hit = false
		}
	}
	svcActMu.Unlock()
	if !hit {
		v = pick[int64](hasHealthyAdoptedUnmanagedService(name) || runInitServiceAction(name, false), 1, -1)
		cacheSvc(name, v > 0)
	}
	return v > 0
}
func managedRuleProtocolServiceNames(ft string, port int, proto string) []string {
	var names []string
	for _, n := range slices.Concat(localRuleManagedServiceGroups(ft, port, proto)...) {
		when(sanitizeServiceName(n) != "" && !slices.Contains(names, sanitizeServiceName(n)), func() { names = append(names, sanitizeServiceName(n)) })
	}
	return names
}
func cleanupManagedRuleProtocol(ft string, port int, proto string) bool {
	if ft = strings.TrimSpace(ft); ft != "realm" && ft != "socat" {
		return false
	}
	pick(ft == "realm", removeRealmForwardForPort, removeSocatForwardForPort)(port, proto)
	names := managedRuleProtocolServiceNames(ft, port, proto)
	each(names, cleanupManagedService)
	return len(names) > 0
}
func cleanupLocalManagedRuleServices(a action) {
	if p := strconv.Itoa(a.SourcePort); a.RuleID > 0 && a.SourcePort > 0 && readRuleIDByPort(p) == a.RuleID {
		_, _, pr, ok := readTargetInfo(p)
		cleanupManagedRuleProtocol(readForwardTypeByPort(p), a.SourcePort, mapBool(ok, pr, a.Protocol))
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
	when(stopManagedServiceProcess(n), func() { rmSt("/service_" + sanitizeServiceName(n) + ".signature") })
}
func stopManagedServiceProcess(name string) bool {
	if name = sanitizeServiceName(name); name == "" {
		return false
	}
	k, pr, p, ok := parseManagedPerPortServiceName(name)
	when(ok && k == "realm" && name == realmProcessName(p, pr), func() { removeDynamicRealmEndpoint(p, pr) })
	processSupervisor.stop(name)
	reclaimOrphanedManagedServiceByName(name)
	if name == realmTunnelExitServiceName || name == realmRuntimeServiceName {
		sock := realmSock(name)
		closePooledUnixClientsForSocket(sock)
		_ = os.Remove(sock)
	}
	cacheSvc(name, false)
	return true
}
func unknownManagedListenerCleanupNeeded(port int, proto string) bool {
	return validActionPort(port) && (isDynamicRealmPortActive(port, proto) || slices.ContainsFunc(runtimeProtocols(proto), func(p string) bool { return listenPortBusy(p, port) }) || slices.ContainsFunc(managedListenerServiceNamesForProtocol(port, proto), processSupervisor.isActive))
}
func restartManagedService(name string) {
	if name = sanitizeServiceName(name); name == "" {
		return
	}
	if cfg := mapBool(name == runtimeServiceName, runtimeConfigPath, mapBool(name == tunnelRuntimeServiceName, tunnelRuntimeConfigPath, "")); cfg != "" || name == realmTunnelExitServiceName {
		err := pick(cfg != "", func() error { return startOrRestartManagedGostRuntime(name, cfg, true) }, func() error { return syncRealmTunnelExitRuntime(true) })()
		cacheSvc(name, err == nil && (processSupervisor.isActive(name) || hasHealthyAdoptedUnmanagedService(name)))
	} else {
		cacheSvc(name, runInitServiceAction(name, true))
	}
}
func sanitizeServiceName(n string) string {
	n = strings.TrimSpace(n)
	return mapBool(n == "" || strings.HasPrefix(n, "-") || n == "." || n == ".." || strings.Trim(n, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.@") != "", "", n)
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
		tInfo := fmt.Sprintf("%s\n%d\n%s\n", r.TargetIP, r.TargetPort, normalizeRuntimeProtocol(r.Protocol))
		wfStIfChanged("/target_"+port+".info", tInfo)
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
func runningRuleStateWriteProtected(r runningRule, p map[string]bool) bool {
	return r.SourcePort > 0 && protectedActionMatchesPort(p, itoa(r.SourcePort), r.Protocol)
}
func stTxt(r string) string                       { return strings.TrimSpace(string(readBytes(agentStateDir + "/" + r))) }
func readRuleIDByPort(p string) int               { return atoi(stTxt("port_" + p + ".rule")) }
func readForwardTypeByPort(p string) string       { return stTxt("port_" + p + ".fwtype") }
func readRuleTunnelIDByPort(p string) int         { return atoi(stTxt("port_" + p + ".tunnel")) }
func readTunnelIDByPort(p string) int             { return atoi(stTxt("tunnel_" + p + ".id")) }
func readTunnelForwardTypeByPort(p string) string { return stTxt("tunnel_" + p + ".fwtype") }
func atoi(s string) int                           { v, _ := strconv.Atoi(strings.TrimSpace(s)); return v }
func iptablesAgentBinaries() []string             { return []string{"iptables", "ip6tables"} }
func iptablesAgentAddress(v string) string        { return strings.Trim(strings.TrimSpace(v), "[]") }
func iptablesAgentBinaryForTarget(ip string) string {
	return mapBool(strings.Contains(ip, ":"), "ip6tables", "iptables")
}
func removeTunnelStateByPort(p string) {
	each([]string{".id", ".fwtype"}, func(s string) { rmSt("/tunnel_" + p + s) })
}
func removeState(port int) { removeStateByPort(strconv.Itoa(port)) }
func removeStateByPort(p string) {
	each([]string{"/port_" + p + ".rule", "/port_" + p + ".fwtype", "/port_" + p + ".tunnel", "/target_" + p + ".info", "/traffic_" + p + ".prev"}, rmSt)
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
			when(r.Failover != nil && r.Failover.Enabled, func() { wantedFO[failoverID(r.RuleID, r.SourcePort)] = true })
			when(r.Failover != nil && r.Failover.Enabled && !protectedActionMatchesPort(protectedPorts, p, r.Protocol), func() { startFailoverProxy(r.RuleID, r.SourcePort, *r.Failover, nil) })
		}
	}
	var staleFO []*failoverProxy
	withMu(&failoverMu, func() {
		eachMap(failoverProxies, func(id string, p *failoverProxy) { when(!wantedFO[id], func() { staleFO = append(staleFO, p) }) })
	})
	each(staleFO, func(p *failoverProxy) { stopFailoverProxy(p.ruleID, p.sourcePort) })
	removed := len(staleFO) > 0
	for _, f := range readDir(agentStateDir) {
		if p, ok := strings.CutPrefix(f.Name(), "port_"); ok && strings.HasSuffix(p, ".rule") && !wanted[p[:len(p)-5]] {
			port, ruleID, portNum := p[:len(p)-5], readRuleIDByPort(p[:len(p)-5]), atoi(p[:len(p)-5])
			if des, ok := desiredRunningRuleForStatePort(ruleID, portNum); ok {
				writeRunningRuleState(des)
			} else if _, _, proto, _ := readTargetInfo(port); !protectedActionMatchesPort(protectedPorts, port, proto) {
				when(ruleID > 0, func() { stopFailoverProxy(ruleID, portNum) })
				cleanupAllPortForwardBackends(ruleID, portNum, "both")
				reclaimOrphanedPortProcesses(portNum, "both", "reconcile-remove-port")
				removeStateByPort(port)
				removed = true
			}
		}
	}
	when(removed, func() { reconcileHostFirewallPortsIfChanged() })
}
func (m *actionMessage) remember(f string, a ...any) {
	when(m != nil, func() { s := fmt.Sprintf(f, a...); withMu(&m.mu, func() { m.msg = s }) })
}
func (m *actionMessage) set(f string, a ...any) {
	when(m != nil, func() { m.remember(f, a...); logf("%s", m.get()) })
}
func (m *actionMessage) get() string {
	var s string
	when(m != nil, func() { withMu(&m.mu, func() { s = m.msg }) })
	return s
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
	v := strings.TrimSpace(p)
	var lowBuf [8]byte
	var compactBuf [16]byte
	lowLen, compactLen := 0, 0
	compactOverflow := false
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if lowLen < len(lowBuf) {
			lowBuf[lowLen] = c
			lowLen++
		}
		if c != ' ' && c != '\t' && c != '_' && c != '+' && c != '-' && c != '/' {
			if compactLen < len(compactBuf) {
				compactBuf[compactLen] = c
				compactLen++
			} else {
				compactOverflow = true
			}
		}
	}
	if len(v) <= len(lowBuf) {
		switch string(lowBuf[:lowLen]) {
		case "udp", "rudp", "quic", "kcp", "dtls":
			return "udp"
		case "both":
			return "both"
		}
	}
	if !compactOverflow {
		switch string(compactBuf[:compactLen]) {
		case "tcpudp", "udptcp", "tcpandudp", "udpandtcp":
			return "both"
		}
	}
	return "tcp"
}
func runtimeProtocols(p string) []string { return runtimeProtoList[normalizeRuntimeProtocol(p)] }
func actionPortProtocolKey(p int, pr string) string {
	return mapBool(validActionPort(p), itoa(p)+":"+normalizeRuntimeProtocol(pr), "")
}
func runningRuleIDPortKey(id, p int) string {
	return mapBool(id > 0 && validActionPort(p), itoa(id)+":"+itoa(p), "")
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
	return mapBool(countingRuleModeForForwardType(ft) == countingRuleKernel, fmt.Sprintf("%s|%s|%d", pfx, strings.TrimSpace(r.TargetIP), r.TargetPort), pfx)
}
func nftHas(s string, ns ...string) bool {
	return slices.ContainsFunc(strings.Split(s, "\n"), func(l string) bool {
		return !slices.ContainsFunc(ns, func(n string) bool { return !strings.Contains(l, n) })
	})
}
func ensureCountingChainsWithCleanup(rule runningRule, cleanup bool) bool {
	p, mode, target := strconv.Itoa(rule.SourcePort), countingRuleModeForForwardType(rule.ForwardType), iptablesAgentAddress(rule.TargetIP)
	if rule.SourcePort <= 0 || (mode != countingRuleNone && kernelTrafficUnavailable()) {
		return rule.SourcePort <= 0
	}
	if mode == countingRuleKernel && (net.ParseIP(target) == nil || rule.TargetPort <= 0) {
		logRateLimited("traffic-counting-unresolved:"+p, 5*time.Minute, "traffic counting repair deferred port=%s target=%s:%d type=%s reason=target-unresolved", p, rule.TargetIP, rule.TargetPort, rule.ForwardType)
		return false
	}
	when(cleanup, func() { removeCountingRulesNative(rule.SourcePort) })
	if mode == countingRuleNone {
		return true
	}
	ok, had, protos, cc := false, false, runtimeProtocols(rule.Protocol), jfStatComment(p, "conn")
	if mode == countingRuleKernel {
		bin, has := resolveIptablesExecutable(strings.Contains(target, ":"))
		tp := strconv.Itoa(rule.TargetPort)
		return has && !slices.ContainsFunc(protos, func(pr string) bool {
			return iptablesEnsureRule(bin, "mangle", "FORWARD", []string{"-p", pr, "-m", "conntrack", "--ctorigdstport", p, "-d", target, "--dport", tp, "-m", "comment", "--comment", jfStatComment(p, "in")}) != nil || iptablesEnsureRule(bin, "mangle", "FORWARD", []string{"-p", pr, "-m", "conntrack", "--ctorigdstport", p, "-s", target, "--sport", tp, "-m", "comment", "--comment", jfStatComment(p, "out")}) != nil
		})
	}
	if nftBin, nftOK := resolveNftExecutable(); nftOK {
		type nftCountingRule struct {
			chain, proto, field, comment string
			isConn                       bool
		}
		t, inOut, outOut := nftProcessTrafficTable, "", ""
		hasTable, hasInputChain, hasOutputChain := false, false, false
		if !cleanup {
			if raw, err := nftExec("-n", "list", "table", "inet", t); err == nil {
				hasTable = true
				for _, ch := range parseNftRulesetChains(string(raw)) {
					if ch.Table == t && ch.Chain == "input" {
						inOut, hasInputChain = ch.Body, true
					} else if ch.Table == t && ch.Chain == "output" {
						outOut, hasOutputChain = ch.Body, true
					}
				}
				had = inOut != "" && !slices.ContainsFunc(protos, func(pr string) bool {
					return !nftHas(inOut, cc, pr+" dport "+p, "ct state new", "ct status != confirmed")
				})
			}
		}
		var missingRules []nftCountingRule
		for _, pr := range protos {
			for i, r := range [3][4]string{{"input", "dport", jfStatComment(p, "in"), inOut}, {"output", "sport", jfStatComment(p, "out"), outOut}, {"input", "dport", cc, inOut}} {
				ns := pick(i == 2, []string{r[2], pr + " dport " + p, "ct state new", "ct status != confirmed"}, []string{r[2], pr + " " + r[1] + " " + p})
				if cleanup || !nftHas(r[3], ns...) {
					missingRules = append(missingRules, nftCountingRule{chain: r[0], proto: pr, field: r[1], comment: r[2], isConn: i == 2})
				}
			}
		}
		if hasTable && hasInputChain && hasOutputChain && len(missingRules) == 0 {
			ok = true
		} else {
			var script strings.Builder
			if !hasTable {
				fmt.Fprintf(&script, "add table inet %s\n", t)
			}
			if !hasInputChain {
				fmt.Fprintf(&script, "add chain inet %s input { type filter hook input priority mangle; policy accept; }\n", t)
			}
			if !hasOutputChain {
				fmt.Fprintf(&script, "add chain inet %s output { type filter hook output priority mangle; policy accept; }\n", t)
			}
			for _, mr := range missingRules {
				if mr.isConn {
					fmt.Fprintf(&script, "add rule inet %s %s meta l4proto %s %s %s %s ct state new ct status != confirmed counter comment %q\n", t, mr.chain, mr.proto, mr.proto, mr.field, p, mr.comment)
				} else {
					fmt.Fprintf(&script, "add rule inet %s %s meta l4proto %s %s %s %s counter comment %q\n", t, mr.chain, mr.proto, mr.proto, mr.field, p, mr.comment)
				}
			}
			if _, err := runCmdWithInput(10*time.Second, nftBin, script.String(), "-f", "-"); err == nil {
				ok = true
			} else if _, err := nftExec("add", "table", "inet", t); err == nil {
				for _, c := range [2]string{"input", "output"} {
					_, _ = nftExec("add", "chain", "inet", t, c, "{ type filter hook "+c+" priority mangle; policy accept; }")
				}
				ok = true
				for _, mr := range missingRules {
					if !ok {
						break
					}
					base := []string{"add", "rule", "inet", t, mr.chain, "meta", "l4proto", mr.proto, mr.proto, mr.field, p}
					if mr.isConn {
						base = append(base, "ct", "state", "new", "ct", "status", "!=", "confirmed")
					}
					if _, e1 := nftExec(append(slices.Clone(base), "counter", "comment", fmt.Sprintf("%q", mr.comment))...); e1 != nil {
						_, e2 := nftExec(append(base, "comment", fmt.Sprintf("%q", mr.comment), "counter")...)
						ok = !mr.isConn && e2 == nil
					}
				}
			}
		}
	}
	if !ok {
		when(cleanup, func() { removeCountingRulesNative(rule.SourcePort) })
		iptConn := func(pr string) []string {
			return []string{"-p", pr, "--dport", p, "-m", "conntrack", "--ctstate", "NEW", "!", "--ctstatus", "CONFIRMED", "-m", "comment", "--comment", cc}
		}
		v4, has4 := resolveIptablesExecutable(false)
		v6, has6 := resolveIptablesExecutable(true)
		bins := append(pick(has4, []string{v4}, nil), pick(has6, []string{v6}, nil)...)
		chk := func(b, pr string) bool {
			_, e := iptablesExec(b, append([]string{"-t", "mangle", "-C", "INPUT"}, iptConn(pr)...)...)
			return e != nil
		}
		had = !cleanup && slices.ContainsFunc(bins, func(b string) bool { return !slices.ContainsFunc(protos, func(pr string) bool { return chk(b, pr) }) })
		ok = has4
		for _, bin := range pick(has4, bins, nil) {
			for _, pr := range protos {
				bad := iptablesEnsureRule(bin, "mangle", "INPUT", []string{"-p", pr, "--dport", p, "-m", "comment", "--comment", jfStatComment(p, "in")}) != nil || iptablesEnsureRule(bin, "mangle", "OUTPUT", []string{"-p", pr, "--sport", p, "-m", "comment", "--comment", jfStatComment(p, "out")}) != nil || iptablesEnsureRule(bin, "mangle", "INPUT", iptConn(pr)) != nil
				ok = ok && (!bad || bin != v4)
			}
		}
	}
	when(ok && had, func() { clearFreshProcessConnectionCounter(p, rule.RuleID) })
	when(ok && !had, func() { markFreshProcessConnectionCounter(rule.SourcePort, rule.RuleID) })
	return ok
}
func ensureCountingChainsIfNeeded(r runningRule) {
	if agentShuttingDown.Load() || agentSuperseded.Load() {
		return
	}
	mode := countingRuleModeForForwardType(r.ForwardType)
	if r.SourcePort <= 0 || (mode != countingRuleNone && kernelTrafficUnavailable()) {
		return
	}
	sig, key := countingChainRuleSignature(r), strconv.Itoa(r.SourcePort)
	countingChainMu.Lock()
	lastSig, lastChecked := countingChainSignatures[key], countingChainCheckedAt[key]
	if mode == countingRuleNone && lastSig == "" {
		countingChainSignatures[key] = sig
		countingChainCheckedAt[key] = time.Now()
		countingChainMu.Unlock()
		return
	}
	if (lastSig == sig && !lastChecked.IsZero()) || countingChainRepairPending[key] {
		countingChainMu.Unlock()
		return
	}
	countingChainSignatures[key], countingChainRepairCleanup[key], countingChainRepairPending[key] = sig, lastSig != sig, true
	when(lastSig != sig, func() { countingChainCheckedAt[key] = time.Time{} })
	countingChainMu.Unlock()
	countingChainRepairWorkersOnce.Do(func() {
		go func() {
			for rule := range countingChainRepairQueue {
				for (atomic.LoadInt64(&actionPendingCount) > 0 || time.Since(agentProcessStartedAt) < countingChainRepairInitialDelay) && !agentShuttingDown.Load() && !agentSuperseded.Load() {
					if !sleepInterruptibleOnShutdown(250 * time.Millisecond) {
						return
					}
				}
				if agentShuttingDown.Load() || agentSuperseded.Load() {
					return
				}
				countingChainMu.Lock()
				v, ok := countingChainRepairCleanup[strconv.Itoa(rule.SourcePort)]
				countingChainMu.Unlock()
				cur, exists := desiredRunningRuleForStatePort(rule.RuleID, rule.SourcePort)
				finishCountingChainRepair(rule, exists && countingChainRuleSignature(cur) == countingChainRuleSignature(rule) && ensureCountingChainsWithCleanup(rule, !ok || v))
				if !sleepInterruptibleOnShutdown(countingChainRepairPace) {
					return
				}
			}
		}()
	})
	select {
	case countingChainRepairQueue <- r:
	default:
		withMu(&countingChainMu, func() {
			delete(countingChainRepairPending, key)
			delete(countingChainRepairCleanup, key)
			countingChainCheckedAt[key] = time.Time{}
		})
	}
}
func ensureLoopbackRemapsLoadedLocked() {
	dir := filepath.Clean(strings.TrimSpace(agentStateDir))
	var doc persistedLoopbackRemaps
	if dir == "" || dir == "." || dir == loopbackRemapsLoadedDir {
		return
	}
	loopbackRemapsLoadedDir = dir
	if unmarshalJSON(readBytes(filepath.Join(dir, "loopback_remaps.json")), &doc) {
		for i, src := range [2]map[string]persistedLoopbackEntry{doc.Guard, doc.Failover} {
			dst := pick(i == 0, guardBackendAssignments, failoverBackendAssignments)
			for k, e := range src {
				id, v := atoi(k), loopbackPortAssignment{e.DesiredPort, e.ActualPort, normalizeRuntimeProtocol(e.Protocol), strings.ToLower(strings.TrimSpace(e.ForwardType)), time.Time{}}
				when(id > 0 && validActionPort(e.ActualPort) && dst[id].actualPort == 0, func() { dst[id] = v })
			}
		}
	}
}
func persistLoopbackRemapsLocked() {
	dir := strings.TrimSpace(agentStateDir)
	if _, err := os.Stat(dir); agentShuttingDown.Load() || agentSuperseded.Load() || dir == "" || err != nil {
		return
	}
	doc := persistedLoopbackRemaps{map[string]persistedLoopbackEntry{}, map[string]persistedLoopbackEntry{}}
	for i, src := range [2]map[int]loopbackPortAssignment{guardBackendAssignments, failoverBackendAssignments} {
		dst := pick(i == 0, doc.Guard, doc.Failover)
		for id, e := range src {
			p := persistedLoopbackEntry{e.desiredPort, e.actualPort, e.protocol, e.forwardType}
			when(id > 0 && e.actualPort > 0 && e.removedAt.IsZero(), func() { dst[strconv.Itoa(id)] = p })
		}
	}
	path := filepath.Join(dir, "loopback_remaps.json")
	if len(doc.Guard) == 0 && len(doc.Failover) == 0 {
		_ = os.Remove(path)
	} else if raw, err := json.Marshal(doc); err == nil {
		_ = writeStateFileAtomic(path, ".loopback-remaps-*", raw, 0644)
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
func realmProtoFromFlags(u, n bool) string { return realmProtoTbl[pick(n, 2, 0)+pick(u, 1, 0)] }
func activeAgentGuardRules() []guardRule {
	out := rustDataplane.activeGuardRules()
	protocolGuardMu.Lock()
	eachMap(protocolGuards, func(_ string, s *protocolGuardServer) { when(s != nil, func() { out = append(out, s.rule) }) })
	protocolGuardMu.Unlock()
	return out
}
func collectExternalOccupiedPorts() *occupiedPortsPayload {
	isDefaultSnapshotFn := captureRuntimeListenSnapshotFn == nil ||
		reflect.ValueOf(captureRuntimeListenSnapshotFn).Pointer() == reflect.ValueOf(newRuntimeListenSnapshot).Pointer()
	var cacheGen uint64
	if isDefaultSnapshotFn {
		occupiedPortsCacheMu.Lock()
		if occupiedPortsCachePayload != nil && time.Since(occupiedPortsCacheAt) < 5*time.Second {
			cached := &occupiedPortsPayload{
				TCP: slices.Clone(occupiedPortsCachePayload.TCP),
				UDP: slices.Clone(occupiedPortsCachePayload.UDP),
			}
			occupiedPortsCacheMu.Unlock()
			return cached
		}
		cacheGen = occupiedPortsCacheGen
		occupiedPortsCacheMu.Unlock()
	}
	var snap *runtimeListenSnapshot
	if isDefaultSnapshotFn {
		if runtime.GOOS == "linux" {
			snap = newProcNetListenSnapshot()
		}
		if snap == nil || !snap.usable {
			snap = newRuntimeListenSnapshot()
		}
	} else {
		snap = captureRuntimeListenSnapshotFn()
	}
	if snap == nil || !snap.usable {
		return nil
	}
	owned := map[int]uint8{}
	fp := func(s string) string { return mapBool(strings.TrimSpace(s) != "", s, "tcp") }
	rec := func(p int, pr string) {
		b := occProtoBit[strings.ToLower(strings.TrimSpace(pr))]
		when(validActionPort(p), func() { owned[p] |= pick[uint8](b != 0, b, 3) })
	}
	recB := func(p int) { rec(p, "both") }
	recSocat := func(p int) {
		t, u := processSupervisor.isActive(socatProcessName(p, "tcp")), processSupervisor.isActive(socatProcessName(p, "udp"))
		rec(p, mapBool(t && !u, "tcp", mapBool(u && !t, "udp", "both")))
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
					rec(atoi(p[:len(p)-5]), mapBool(ok && strings.TrimSpace(tp) != "", tp, "both"))
				}
				when(strings.HasPrefix(n, "tunnel_") && strings.HasSuffix(n, ".id"), func() { rec(atoi(n[7:len(n)-3]), "tcp") })
				when(strings.HasPrefix(n, "socat_") && strings.HasSuffix(n, ".owned"), func() { recSocat(atoi(n[6 : len(n)-6])) })
			}
		}
	}
	hb := heartbeatStateSnapshotCopy()
	desiredRunningRuleMu.Lock()
	rules := slices.Concat(hb.RunningRules, slices.Collect(maps.Values(desiredRunningRulesByPort)), slices.Collect(maps.Values(desiredRunningRulesByRulePort)))
	desiredRunningRuleMu.Unlock()
	for _, r := range rules {
		rec(r.SourcePort, r.Protocol)
		when(r.Failover != nil && r.Failover.Enabled, func() { rec(r.Failover.ListenPort, fp(r.Failover.Protocol)) })
	}
	for _, g := range append(hb.GuardRules, activeAgentGuardRules()...) {
		each([]int{g.ListenPort, g.BackendPort, pick(strings.TrimSpace(g.TargetIP) == "127.0.0.1", g.TargetPort, 0)}, func(p int) { rec(p, g.Protocol) })
	}
	recLB := func(_ int, e loopbackPortAssignment) { rec(pick(e.removedAt.IsZero(), e.actualPort, 0), e.protocol) }
	withMu(&loopbackRemapMu, func() { eachMap(guardBackendAssignments, recLB); eachMap(failoverBackendAssignments, recLB) })
	failoverMu.Lock()
	for _, p := range failoverProxies {
		if p != nil {
			p.mu.Lock()
			pr, lp := fp(p.spec.Protocol), p.spec.ListenPort
			p.mu.Unlock()
			each([]int{p.sourcePort, lp}, func(port int) { rec(port, pr) })
			when(p.ln != nil && p.ln.Addr() != nil, func() { rec(addrPort(p.ln.Addr().String()), pr) })
		}
	}
	failoverMu.Unlock()
	withMu(ownedSocatPortsMu.RLocker(), func() { eachMap(ownedSocatPortsMem, func(p int, _ bool) { recSocat(p) }) })
	processSupervisor.mu.Lock()
	for name, proc := range processSupervisor.processes {
		if _, pr, p, ok := parseManagedPerPortServiceName(name); proc != nil {
			i := strings.LastIndexByte(name, '-')
			rec(pick(ok, p, pick(i >= 0, atoi(name[i+1:]), 0)), mapBool(ok, pr, "both"))
		}
	}
	processSupervisor.mu.Unlock()
	ls1, _ := readGostRuntimeServiceListens(runtimeConfigPath)
	ls2, _ := readGostRuntimeServiceListens(tunnelRuntimeConfigPath)
	for _, l := range append(ls1, ls2...) {
		rec(pick(l.Protocol != "rtcp" && l.Protocol != "rudp", addrPort(l.Addr), 0), l.Protocol)
	}
	for _, e := range readDir(managedRealmConfigDir) {
		m := realmPortConfigFilePattern.FindStringSubmatch(e.Name())
		when(!e.IsDir() && len(m) == 3, func() { rec(atoi(m[1]), m[2]) })
	}
	if raw := string(readBytes(realmTunnelExitConfigPath)); raw != "" {
		secs := strings.Split(raw, "[[endpoints]]")
		defU, defNT, _ := parseRealmTomlProtoFlags(secs[0], false, false)
		for _, s := range pick(len(secs) > 1, secs[1:], secs) {
			u, nt, _ := parseRealmTomlProtoFlags(s, defU, defNT)
			if pr := realmProtoFromFlags(u, nt); pr != "" {
				each(realmTomlListenLinePattern.FindAllStringSubmatch(s, -1), func(m []string) { rec(addrPort(m[1]), pr) })
			}
		}
	}
	withMu(&iperf3Mu, func() { when(iperf3Server != nil, func() { recB(iperf3Server.port) }) })
	linkSpeedSessionsMu.Lock()
	for _, s := range linkSpeedSessions {
		when(s != nil, func() { withMu(&s.mu, func() { when(!s.closed, func() { each(s.ports, recB) }) }) })
	}
	linkSpeedSessionsMu.Unlock()
	build := func(src map[int][]string, bit uint8) []int {
		out := slices.DeleteFunc(slices.AppendSeq(make([]int, 0, len(src)), maps.Keys(src)), func(p int) bool { return !validActionPort(p) || owned[p]&bit != 0 })
		slices.Sort(out)
		return out[:min(len(out), 8192)]
	}
	res := &occupiedPortsPayload{build(snap.tcpPorts, 1), build(snap.udpPorts, 2)}
	if isDefaultSnapshotFn {
		occupiedPortsCacheMu.Lock()
		if occupiedPortsCacheGen == cacheGen {
			occupiedPortsCachePayload = &occupiedPortsPayload{
				TCP: slices.Clone(res.TCP),
				UDP: slices.Clone(res.UDP),
			}
			occupiedPortsCacheAt = time.Now()
		}
		occupiedPortsCacheMu.Unlock()
	}
	return res
}
func isLoopbackPortFreeByBind(port int, proto string) bool {
	return validActionPort(port) && !slices.ContainsFunc(runtimeProtocols(proto), func(p string) bool { return !canBindAddr(p, "127.0.0.1", port) })
}
func isLoopbackPortFree(p int, pr string) bool {
	return pick(loopbackPortProbeFn != nil, loopbackPortProbeFn, isLoopbackPortFreeByBind)(p, pr)
}
func isGuardBackendProtoOwned(ruleID, port int, ft, proto string) bool {
	if ruleID <= 0 || !validActionPort(port) {
		return false
	}
	proto, ft = mapBool(strings.EqualFold(strings.TrimSpace(proto), "udp"), "udp", "tcp"), strings.ToLower(strings.TrimSpace(ft))
	if slices.ContainsFunc(activeAgentGuardRules(), func(r guardRule) bool {
		return r.RuleID == ruleID && (r.BackendPort == port || r.TargetPort == port) && ((proto == "tcp" && guardTCPEnabled(r)) || (proto == "udp" && guardUDPEnabled(r)))
	}) {
		return true
	}
	var doc map[string]any
	if ft == "gost" {
		return managedServiceActive(runtimeServiceName) && unmarshalJSON(readBytes(runtimeConfigPath), &doc) && slices.ContainsFunc(gostSvcs(doc), func(raw any) bool {
			s := asMap(raw)
			name, lt := asStr(s["name"]), strings.ToLower(strings.TrimSpace(asStr(asMap(s["listener"])["type"])))
			return strings.HasPrefix(name, fmt.Sprintf("jf-%d-", ruleID)) && addrPort(asStr(s["addr"])) == port && mapBool(lt != "", lt, mapBool(strings.Contains(strings.ToLower(name), "udp"), "udp", "tcp")) == proto
		})
	}
	return (ft == "realm" && (isDynamicRealmPortActive(port, proto) || processSupervisor.isActive(realmProcessName(port, proto)) || processSupervisor.isActive(realmProcessName(port, "both")))) || (ft == "socat" && processSupervisor.isActive(socatProcessName(port, proto))) || ((ft == "realm" || (ft == "socat" && isPortTrackedByThisInstance(port))) && slices.ContainsFunc(scanOrphanedManagedProcesses(), func(o orphanedManagedProcess) bool {
		return o.Kind == ft && o.Port == port && runtimeProtocolsOverlap(o.Protocol, proto)
	}))
}
func allocLoopbackPort(table map[int]loopbackPortAssignment, ruleID, desPort int, proto, ft, label string, reserved map[int]bool, usable func(int) bool) loopbackPortAssignment {
	actPort := pick(table[ruleID].actualPort > 0 && usable(table[ruleID].actualPort), table[ruleID].actualPort, desPort)
	if actPort == desPort && !usable(desPort) {
		start := pick(desPort >= 40000 && desPort <= 59999, (desPort-40000+1)%20000, desPort%20000)
		for i := range 20000 {
			if c := 40000 + ((start + i) % 20000); c != desPort && !reserved[c] && isLoopbackPortFree(c, proto) {
				actPort = c
				logf("%s port collision on 127.0.0.1:%d (rule=%d); auto-selected 127.0.0.1:%d", label, desPort, ruleID, actPort)
				break
			}
		}
	}
	reserved[actPort], table[ruleID] = true, loopbackPortAssignment{desPort, actPort, proto, ft, time.Time{}}
	return table[ruleID]
}
func remapHeartbeatInternalLoopbackPorts(r *heartbeatResp) {
	when(r != nil, func() { remapLB(&r.GuardRules, r.DesiredState, r.Actions, r.RunningRules) })
}
func remapDesiredPushInternalLoopbackPorts(p *agentDesiredStatePush) {
	when(p != nil, func() { remapLB(&p.GuardRules, p.DesiredState, nil, p.RunningRules) })
}
func remapLB(guardPtr *[]guardRule, desired *desiredState, directActions []action, runningRules []runningRule) {
	loopbackRemapMu.Lock()
	defer loopbackRemapMu.Unlock()
	ensureLoopbackRemapsLoadedLocked()
	gs, auth := *guardPtr, *guardPtr != nil
	when(!auth, func() { gs = heartbeatStateSnapshotCopy().GuardRules })
	desActions, reserved := desiredStateActions(desired), map[int]bool{}
	each(runningRules, func(r runningRule) { reserved[r.SourcePort] = true })
	each(gs, func(g guardRule) { reserved[g.ListenPort] = true })
	each(slices.Concat(desActions, directActions), func(a action) { reserved[a.SourcePort] = true })
	activeIDs, guardRemaps, outGuards := map[int]bool{}, map[int]loopbackPortAssignment{}, slices.Clone(gs)
	activeGuards := activeAgentGuardRules()
	var gostSvcsLoaded bool
	var gostSvcsList []any
	var gostActive bool
	var orphansLoaded bool
	var orphans []orphanedManagedProcess
	checkGuardBackendOwned := func(ruleID, port int, ft, proto string) bool {
		if ruleID <= 0 || !validActionPort(port) {
			return false
		}
		proto = mapBool(strings.EqualFold(strings.TrimSpace(proto), "udp"), "udp", "tcp")
		ft = strings.ToLower(strings.TrimSpace(ft))
		for _, r := range activeGuards {
			if r.RuleID == ruleID && (r.BackendPort == port || r.TargetPort == port) &&
				((proto == "tcp" && guardTCPEnabled(r)) || (proto == "udp" && guardUDPEnabled(r))) {
				return true
			}
		}
		if ft == "gost" {
			if !gostSvcsLoaded {
				gostSvcsLoaded = true
				gostActive = managedServiceActive(runtimeServiceName)
				if gostActive {
					var doc map[string]any
					if unmarshalJSON(readBytes(runtimeConfigPath), &doc) {
						gostSvcsList = gostSvcs(doc)
					}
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
				orphansLoaded = true
				orphans = scanOrphanedManagedProcesses()
			}
			for _, o := range orphans {
				if o.Kind == ft && o.Port == port && runtimeProtocolsOverlap(o.Protocol, proto) {
					return true
				}
			}
		}
		return false
	}
	for i := range outGuards {
		if g := &outGuards[i]; g.RuleID > 0 && g.BackendPort > 0 && g.BackendPort != g.ListenPort && strings.TrimSpace(g.TargetIP) == "127.0.0.1" {
			activeIDs[g.RuleID] = true
			desPort, proto, ft := g.BackendPort, normalizeRuntimeProtocol(g.Protocol), strings.ToLower(strings.TrimSpace(g.BackendForwardType))
			when(!auth && guardBackendAssignments[g.RuleID].desiredPort > 0 && guardBackendAssignments[g.RuleID].actualPort == g.BackendPort, func() { desPort = guardBackendAssignments[g.RuleID].desiredPort })
			asgn := allocLoopbackPort(guardBackendAssignments, g.RuleID, desPort, proto, ft, "protocol guard backend", reserved, func(port int) bool {
				if !validActionPort(port) {
					return false
				}
				for _, p := range runtimeProtocols(proto) {
					if !checkGuardBackendOwned(g.RuleID, port, ft, p) && (reserved[port] || !isLoopbackPortFree(port, p)) {
						return false
					}
				}
				return true
			})
			tp := pick(g.TargetPort == desPort, asgn.actualPort, g.TargetPort)
			when(asgn.actualPort != desPort, func() { guardRemaps[g.RuleID], g.BackendPort, g.TargetPort = asgn, asgn.actualPort, tp })
		}
	}
	setPF := func(a *action, lp, tp int) {
		cp := *a.PortForward
		cp.ListenPort, cp.TargetPort, a.PortForward = pick(lp > 0, lp, cp.ListenPort), pick(tp > 0, tp, cp.TargetPort), &cp
	}
	removeIDs, foRemaps, activeFO := map[int]bool{}, map[int]loopbackPortAssignment{}, map[int]bool{}
	for _, list := range [2][]action{desActions, directActions} {
		for i := range list {
			a := &list[i]
			if rm, ok := guardRemaps[a.RuleID]; a.RuleID > 0 && ok && strings.TrimSpace(a.Op) == "apply" && a.PortForward != nil && strings.TrimSpace(a.PortForward.BindIP) == "127.0.0.1" && a.PortForward.ListenPort == rm.desiredPort {
				setPF(a, rm.actualPort, 0)
			} else if prev, ok := guardBackendAssignments[a.RuleID]; a.RuleID > 0 && ok && prev.actualPort > 0 && strings.TrimSpace(a.Op) == "remove" {
				removeIDs[a.RuleID] = true
				when(a.PortForward != nil && a.PortForward.ListenPort > 0 && a.PortForward.ListenPort != a.SourcePort && a.PortForward.ListenPort != prev.actualPort, func() { setPF(a, prev.actualPort, 0) })
			}
			for j := range pick(len(guardRemaps) > 0 && strings.TrimSpace(a.ForwardType) == "gost-runtime-sync", a.ManagedConfigs, nil) {
				spec, doc := &a.ManagedConfigs[j], map[string]any(nil)
				if dec, err := base64.StdEncoding.DecodeString(spec.ContentBase64); spec.ContentBase64 != "" && (strings.HasSuffix(strings.ToLower(strings.TrimSpace(spec.Path)), "/gost.json") || spec.ServiceName == runtimeServiceName) && err == nil && unmarshalJSON(dec, &doc) {
					changed := false
					for _, raw := range gostSvcs(doc) {
						s := asMap(raw)
						for id, rm := range guardRemaps {
							when(strings.HasPrefix(asStr(s["name"]), fmt.Sprintf("jf-%d-", id)) && (strings.TrimSpace(asStr(s["addr"])) == "127.0.0.1:"+itoa(rm.desiredPort) || addrPort(asStr(s["addr"])) == rm.desiredPort), func() { s["addr"], changed = "127.0.0.1:"+itoa(rm.actualPort), true })
						}
					}
					if enc, err := json.Marshal(doc); changed && err == nil {
						spec.ContentBase64 = base64.StdEncoding.EncodeToString(enc)
					}
				}
			}
			if strings.TrimSpace(a.Op) == "apply" && a.Failover != nil && a.Failover.Enabled && strings.TrimSpace(a.TargetIP) == "127.0.0.1" && a.TargetPort == a.Failover.ListenPort && a.RuleID > 0 && a.Failover.ListenPort > 0 && a.Failover.ListenPort != a.SourcePort && (strings.TrimSpace(a.Failover.BindAddress) == "" || strings.TrimSpace(a.Failover.BindAddress) == "127.0.0.1") {
				activeFO[a.RuleID] = true
				if _, seen := foRemaps[a.RuleID]; !seen {
					foRemaps[a.RuleID] = allocLoopbackPort(failoverBackendAssignments, a.RuleID, a.Failover.ListenPort, "tcp", "failover", "failover loopback", reserved, func(port int) bool {
						var own bool
						failoverMu.Lock()
						ex := failoverProxies[failoverID(a.RuleID, a.SourcePort)]
						when(ex != nil, func() { withMu(&ex.mu, func() { own = ex.spec.ListenPort == port }) })
						failoverMu.Unlock()
						return own || (!reserved[port] && isLoopbackPortFree(port, "tcp"))
					})
				}
				if rm := foRemaps[a.RuleID]; rm.actualPort != rm.desiredPort {
					cp := *a.Failover
					cp.BindAddress, cp.ListenPort, a.Failover, a.TargetPort = "127.0.0.1", rm.actualPort, &cp, rm.actualPort
					when(a.PortForward != nil && strings.TrimSpace(a.PortForward.TargetHost) == "127.0.0.1" && a.PortForward.TargetPort == rm.desiredPort, func() { setPF(a, 0, rm.actualPort) })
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
				r.TargetPort = pick(strings.TrimSpace(r.TargetIP) == "127.0.0.1" && r.TargetPort == rm.desiredPort, rm.actualPort, r.TargetPort)
			}
		}
	}
	if auth {
		*guardPtr = outGuards
		now, liveIDs := time.Now(), map[int]bool{}
		each(activeAgentGuardRules(), func(r guardRule) { liveIDs[r.RuleID] = true })
		for id, e := range guardBackendAssignments {
			when(!activeIDs[id] && (removeIDs[id] || liveIDs[id] || e.removedAt.IsZero()), func() { e.removedAt = now; guardBackendAssignments[id] = e })
			when(!activeIDs[id] && now.Sub(e.removedAt) >= 60*time.Second, func() { delete(guardBackendAssignments, id) })
		}
		maps.DeleteFunc(failoverBackendAssignments, func(id int, _ loopbackPortAssignment) bool { return !activeFO[id] })
	}
	persistLoopbackRemapsLocked()
}
