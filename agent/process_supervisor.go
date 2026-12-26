package main

import (
	"bytes"
	"cmp"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

type osProcessEntry struct {
	PID, PPID int
	Exe       string
	Args      []string
}

type orphanedManagedProcess struct {
	PID, Port                               int
	ServiceName, Kind, Protocol, ConfigPath string
	Legacy                                  bool
}

var supervisorPatterns = struct {
	realmPortCfg, perPortSvc, socatListen, socatDial *regexp.Regexp
}{
	realmPortCfg: regexp.MustCompile(`^realm-([0-9]+)-(tcp|udp|both)\.toml$`),
	perPortSvc:   regexp.MustCompile(`^justforward-(realm|socat)-(?:(tcp|udp|both)-)?([0-9]+)$`),
	socatListen:  regexp.MustCompile(`^(TCP4|TCP6|TCP|UDP4|UDP6|UDP)-LISTEN:([0-9]+),.*fork,reuseaddr`),
	socatDial:    regexp.MustCompile(`^(TCP|TCP6|UDP|UDP6):.+:[0-9]+$`),
}

func invalidateOSProcessCache() {
	readinessCacheRt.osMu.Lock()
	readinessCacheRt.osEntries = nil
	readinessCacheRt.osAt = time.Time{}
	readinessCacheRt.osGen++
	readinessCacheRt.osMu.Unlock()
}

func cachedOSProcesses() []osProcessEntry {
	readinessCacheRt.osMu.Lock()
	if readinessCacheRt.osEntries != nil && time.Since(readinessCacheRt.osAt) < 1500*time.Millisecond {
		out := slices.Clone(readinessCacheRt.osEntries)
		readinessCacheRt.osMu.Unlock()
		return out
	}
	gen := readinessCacheRt.osGen
	readinessCacheRt.osMu.Unlock()
	entries := listOSProcesses()
	readinessCacheRt.osMu.Lock()
	if readinessCacheRt.osGen == gen {
		readinessCacheRt.osEntries = slices.Clone(entries)
		readinessCacheRt.osAt = time.Now()
	}
	readinessCacheRt.osMu.Unlock()
	return entries
}

func isCandidateManagedProcessExe(base string) bool {
	switch base {
	case "justforward-runtime", "gost", "realm", "socat", "justforward-dataplane", "sh", "bash", "dash", "ash", "zsh", "busybox":
		return true
	}
	return false
}

func allowSocat() bool { return !isNamedAgentInstance() && !hostHasOtherAgentInstances() }

func protoMask(p string) uint8 {
	switch normalizeRuntimeProtocol(p) {
	case "tcp":
		return 1
	case "udp":
		return 2
	default:
		return 3
	}
}

func exactLaneMask(p string) uint8 {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "tcp":
		return 1
	case "udp":
		return 2
	case "both":
		return 4
	}
	return 0
}

func readBytes(p string) []byte      { b, _ := os.ReadFile(p); return b }
func readDir(d string) []os.DirEntry { e, _ := os.ReadDir(d); return e }

func gostCfg(s string) string {
	switch s {
	case runtimeServiceName:
		return runtimeConfigPath
	case tunnelRuntimeServiceName:
		return tunnelRuntimeConfigPath
	}
	return ""
}

func (s *managedProcessSupervisor) activePIDs() map[int]bool {
	s.mu.Lock()
	procs := slices.Collect(maps.Values(s.processes))
	s.mu.Unlock()
	pids := make(map[int]bool, len(procs))
	for _, p := range procs {
		if p != nil {
			p.mu.Lock()
			if p.running && p.pid > 0 {
				pids[p.pid] = true
			}
			p.mu.Unlock()
		}
	}
	return pids
}

func listOSProcesses() []osProcessEntry {
	if runtime.GOOS == "windows" {
		return nil
	}
	self, parent := os.Getpid(), os.Getppid()
	if entries := readDir("/proc"); len(entries) > 0 {
		out, sawNum := make([]osProcessEntry, 0, 64), false
		for _, d := range entries {
			if pidU, ok := parseUint64Bytes([]byte(d.Name())); d.IsDir() && ok && pidU > 1 {
				if sawNum = true; int(pidU) != self && int(pidU) != parent {
					dir := "/proc/" + d.Name()
					exe, _ := os.Readlink(dir + "/exe")
					exe = strings.TrimSuffix(strings.TrimSpace(exe), " (deleted)")
					raw, ppid, zombie := readBytes(dir+"/stat"), 0, false
					if i := bytes.LastIndexByte(raw, ')'); i >= 0 {
						stateTok, p := nextTokenBytes(raw[i+1:], 0)
						zombie = len(stateTok) == 1 && stateTok[0] == 'Z'
						t, _ := nextTokenBytes(raw[i+1:], p)
						v, _ := parseUint64Bytes(t)
						ppid = int(v)
					}
					if zombie {
						continue
					}
					var args []string
					if exe == "" || ppid == self || isCandidateManagedProcessExe(filepath.Base(exe)) {
						args = strings.FieldsFunc(string(readBytes(dir+"/cmdline")), func(r rune) bool { return r == 0 })
					}
					if exe != "" || len(args) > 0 {
						out = append(out, osProcessEntry{int(pidU), ppid, exe, args})
					}
				}
			}
		}
		if sawNum {
			return out
		}
	}
	outBytes, _ := commandOutputWithTimeout(3*time.Second, "ps", "-ax", "-o", "pid=,ppid=,command=")
	out := make([]osProcessEntry, 0, 64)
	for _, line := range strings.Split(string(outBytes), "\n") {
		if f := strings.Fields(line); len(f) >= 3 && atoi(f[0]) > 1 && atoi(f[0]) != self && atoi(f[0]) != parent {
			out = append(out, osProcessEntry{atoi(f[0]), atoi(f[1]), "", f[2:]})
		}
	}
	return out
}

func classifyOrphanedManagedProcess(e osProcessEntry) (orphanedManagedProcess, bool) {
	clean, base := filepath.Clean, func(s string) string { return filepath.Base(strings.TrimSpace(s)) }
	shells := []string{"sh", "bash", "dash", "ash", "zsh"}
	argv, bin := e.Args, base(e.Exe)
	if len(argv) >= 2 && slices.Contains(shells, base(argv[0])) && slices.Contains([]string{"justforward-runtime", "gost", "realm", "socat"}, base(argv[1])) {
		argv, bin = argv[1:], base(argv[1])
	} else if (bin == "." || slices.Contains(shells, bin)) && len(argv) > 0 {
		bin = base(argv[0])
	}
	flagVal := func(f string) string {
		for i, raw := range argv {
			if a := strings.TrimSpace(raw); a == f && i+1 < len(argv) {
				return strings.TrimSpace(argv[i+1])
			} else if v, ok := strings.CutPrefix(a, f+"="); ok {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	switch bin {
	case "justforward-runtime", "gost":
		if cfg := clean(flagVal("-C")); cfg != "." {
			for i, sp := range [][2]string{{runtimeConfigPath, runtimeServiceName}, {tunnelRuntimeConfigPath, tunnelRuntimeServiceName}, {legacyRuntimeConfigPath, runtimeServiceName}, {legacyGostConfigPath, runtimeServiceName}, {legacyTunnelRuntimeConfigPath, tunnelRuntimeServiceName}, {legacyTunnelConfigPath, tunnelRuntimeServiceName}} {
				if cfg == clean(sp[0]) {
					return orphanedManagedProcess{PID: e.PID, ServiceName: sp[1], Kind: "gost", ConfigPath: cfg, Legacy: i >= 2}, i < 2 || !isNamedAgentInstance()
				}
			}
			if dir := filepath.Dir(cfg); dir == clean(filepath.Dir(runtimeConfigPath)) || dir == clean(managedRuntimeConfigDir) {
				return orphanedManagedProcess{PID: e.PID, Kind: "gost", ConfigPath: cfg, Legacy: true}, true
			}
		}
	case "realm":
		cFlag, api := flagVal("-c"), clean(flagVal("--api-unix"))
		if api == clean(filepath.Join(realmAPIDir, realmRuntimeServiceName+".sock")) {
			return orphanedManagedProcess{PID: e.PID, ServiceName: realmRuntimeServiceName, Kind: "realm-shared"}, true
		}
		if api == clean(filepath.Join(realmAPIDir, realmTunnelExitServiceName+".sock")) || (cFlag != "" && clean(cFlag) == clean(realmTunnelExitConfigPath)) {
			return orphanedManagedProcess{PID: e.PID, ServiceName: realmTunnelExitServiceName, Kind: "realm-tunnel", ConfigPath: clean(cFlag)}, true
		}
		if cfg := clean(cFlag); cFlag != "" {
			if m := supervisorPatterns.realmPortCfg.FindStringSubmatch(filepath.Base(cfg)); filepath.Dir(cfg) == clean(managedRealmConfigDir) && len(m) == 3 && validActionPort(atoi(m[1])) {
				return orphanedManagedProcess{PID: e.PID, ServiceName: realmProcessName(atoi(m[1]), m[2]), Kind: "realm", Port: atoi(m[1]), Protocol: m[2], ConfigPath: cfg}, true
			}
		} else if l, r := flagVal("-l"), flagVal("-r"); l != "" && r != "" && allowSocat() && validActionPort(addrPort(l)) {
			return orphanedManagedProcess{PID: e.PID, ServiceName: "justforward-realm-" + strconv.Itoa(addrPort(l)), Kind: "realm", Port: addrPort(l), Protocol: "both", Legacy: true}, true
		}
	case "socat":
		var listenArg, dialArg string
		if len(argv) == 3 {
			listenArg, dialArg = strings.TrimSpace(argv[1]), strings.TrimSpace(argv[2])
		} else if len(argv) == 5 && strings.TrimSpace(argv[1]) == "-T" {
			listenArg, dialArg = strings.TrimSpace(argv[3]), strings.TrimSpace(argv[4])
		}
		if listenArg != "" && supervisorPatterns.socatDial.MatchString(dialArg) {
			if m := supervisorPatterns.socatListen.FindStringSubmatch(listenArg); len(m) == 3 && validActionPort(atoi(m[2])) {
				pr := "tcp"
				if strings.HasPrefix(strings.ToUpper(m[1]), "UDP") {
					pr = "udp"
				}
				return orphanedManagedProcess{PID: e.PID, ServiceName: socatProcessName(atoi(m[2]), pr), Kind: "socat", Port: atoi(m[2]), Protocol: pr}, true
			}
		}
	}
	return orphanedManagedProcess{}, false
}

func scanOrphanedManagedProcesses() []orphanedManagedProcess {
	self, sup := os.Getpid(), processSupervisor.activePIDs()
	out := make([]orphanedManagedProcess, 0, 8)
	for _, e := range cachedOSProcesses() {
		if e.PPID != self {
			if m, ok := classifyOrphanedManagedProcess(e); ok && !sup[e.PID] && (e.PPID <= 0 || !sup[e.PPID]) {
				out = append(out, m)
			}
		}
	}
	return out
}

func killOSPID(pid int, sig syscall.Signal) error {
	if pid <= 1 || pid == os.Getpid() || pid == os.Getppid() || signalOrphanProcessGroup(pid, sig) == nil {
		return nil
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	if sig == syscall.SIGKILL {
		return p.Kill()
	}
	return p.Signal(sig)
}

func isOSPIDAlive(pid int) bool {
	if proc, err := os.FindProcess(pid); pid <= 1 || err != nil || proc.Signal(syscall.Signal(0)) != nil {
		return false
	}
	if raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat"); err == nil {
		return !bytes.Contains(raw, []byte(") Z "))
	} else if runtime.GOOS == "linux" && errors.Is(err, os.ErrNotExist) {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	out, err := commandOutputWithTimeout(time.Second, "ps", "-o", "stat=", "-p", strconv.Itoa(pid))
	if err != nil {
		var exitErr *exec.ExitError
		return !errors.As(err, &exitErr)
	}
	st := strings.ToUpper(strings.TrimSpace(string(out)))
	return st != "" && !strings.HasPrefix(st, "Z")
}

func terminateOrphanPIDs(pids []int, reason string) int {
	self, parent, sup := os.Getpid(), os.Getppid(), processSupervisor.activePIDs()
	slices.Sort(pids)
	rem := slices.DeleteFunc(slices.Compact(pids), func(pid int) bool {
		return pid <= 1 || pid == self || pid == parent || sup[pid] || !isOSPIDAlive(pid)
	})
	total := len(rem)
	for _, step := range []struct {
		sig     syscall.Signal
		wait    time.Duration
		poll    time.Duration
		message string
	}{
		{syscall.SIGTERM, 1500 * time.Millisecond, 50 * time.Millisecond, "terminating orphaned managed forwarding process pid=%d reason=%s"},
		{syscall.SIGKILL, 500 * time.Millisecond, 25 * time.Millisecond, "escalating SIGKILL to orphaned managed forwarding process pid=%d reason=%s"},
	} {
		if len(rem) == 0 {
			break
		}
		for _, pid := range rem {
			logf(step.message, pid, reason)
			_ = killOSPID(pid, step.sig)
		}
		for dl := time.Now().Add(step.wait); len(rem) > 0 && time.Now().Before(dl); {
			time.Sleep(step.poll)
			rem = slices.DeleteFunc(rem, func(pid int) bool { return !isOSPIDAlive(pid) })
		}
	}
	if total > 0 {
		invalidateOSProcessCache()
	}
	return total
}

func reclaimOrphans(cond bool, reason string, match func(orphanedManagedProcess) bool) int {
	if !cond {
		return 0
	}
	allow, pids := allowSocat(), []int(nil)
	for _, p := range scanOrphanedManagedProcesses() {
		if (p.Kind != "socat" || allow || isPortTrackedByThisInstance(p.Port)) && match(p) {
			pids = append(pids, p.PID)
		}
	}
	return terminateOrphanPIDs(pids, reason)
}

func hasHealthyAdoptedUnmanagedService(name string) bool {
	if name == realmTunnelExitServiceName {
		return hasHealthyAdoptedRealmTunnelService()
	}
	if name == realmRuntimeServiceName {
		return hasHealthyAdoptedRealmSharedService()
	}
	n, leg, cfg := 0, false, gostCfg(name)
	for _, p := range scanOrphanedManagedProcesses() {
		if p.Kind == "gost" && p.ServiceName == name {
			n++
			leg = leg || p.Legacy
		}
	}
	var live map[string]any
	return cfg != "" && gostRuntimeConfigHasServices(cfg) && n == 1 && !leg && probeUnixJSON(filepath.Join(gostAPIDir, name+".sock"), "", 3*time.Second, true, &live)
}

func removeManagedServiceSocketIfInactive(name, dir string) {
	if dir != "" && !processSupervisor.isActive(name) {
		sock := filepath.Join(dir, name+".sock")
		closePooledUnixClientsForSocket(sock)
		_ = os.Remove(sock)
	}
}

func reclaimAllOrphanedManagedProcesses(r string) int {
	return reclaimOrphans(true, r, func(orphanedManagedProcess) bool { return true })
}

func reclaimOrphanedManagedServiceByName(name string) int {
	name = sanitizeServiceName(name)
	count := reclaimOrphans(name != "", "stop-service:"+name, func(p orphanedManagedProcess) bool {
		return p.ServiceName == name || (p.Port > 0 && ((p.Kind == "realm" && name == "justforward-realm-"+strconv.Itoa(p.Port) && runtimeProtocolsOverlap(p.Protocol, "tcp")) || (p.Kind == "socat" && name == "justforward-socat-"+strconv.Itoa(p.Port) && p.Protocol == "tcp")))
	})
	dir := ""
	switch name {
	case runtimeServiceName, tunnelRuntimeServiceName:
		dir = gostAPIDir
	case realmTunnelExitServiceName, realmRuntimeServiceName:
		dir = realmAPIDir
	}
	removeManagedServiceSocketIfInactive(name, dir)
	return count
}

func reclaimOrphanedKindPortLanes(kind string, port int, lanes []string, reason string) int {
	var mask uint8
	for _, l := range lanes {
		mask |= exactLaneMask(l)
	}
	return reclaimOrphans(mask != 0 && validActionPort(port) && (kind == "realm" || kind == "socat"), reason, func(p orphanedManagedProcess) bool {
		return p.Port == port && p.Kind == kind && (mask&exactLaneMask(p.Protocol) != 0 || (p.Legacy && p.Protocol == "both"))
	})
}

func reclaimOrphanedPortProcesses(port int, proto, reason string) int {
	return reclaimOrphans(validActionPort(port), reason, func(p orphanedManagedProcess) bool {
		return p.Port == port && (p.Kind == "realm" || p.Kind == "socat") && runtimeProtocolsOverlap(p.Protocol, proto)
	})
}

func reclaimOrphanedPortProcessesBeforeApply(a action) {
	if reclaimOrphanedPortProcesses(a.SourcePort, a.Protocol, "before-apply:"+strings.ToLower(strings.TrimSpace(a.ForwardType))+":"+strconv.Itoa(a.SourcePort)) > 0 {
		waitForActionListenPortFree(a, 2*time.Second)
	}
}

func prepareRealmTunnelBeforeSync(forceRestart bool) {
	reclaimOrphans(forceRestart || (!processSupervisor.isActive(realmTunnelExitServiceName) && !hasHealthyAdoptedRealmTunnelService()), "prepare-realm-tunnel-sync", func(p orphanedManagedProcess) bool {
		return p.Kind == "realm-tunnel" || p.ServiceName == realmTunnelExitServiceName
	})
}

func prepareGostRuntimeBeforeSync(tx *managedConfigTransaction, forceRestart bool) {
	orphans := scanOrphanedManagedProcesses()
	if len(orphans) == 0 {
		return
	}
	bySvc := map[string][]int{}
	for _, p := range orphans {
		if p.Kind == "gost" {
			k := p.ServiceName
			if p.Legacy {
				k = ""
			}
			bySvc[k] = append(bySvc[k], p.PID)
		}
	}
	terminateOrphanPIDs(bySvc[""], "legacy-gost-runtime")
	if tx == nil || len(tx.backups) == 0 {
		for _, svc := range []string{runtimeServiceName, tunnelRuntimeServiceName} {
			if !gostRuntimeConfigHasServices(gostCfg(svc)) && !processSupervisor.isActive(svc) && terminateOrphanPIDs(bySvc[svc], "idle-gost-runtime:"+svc) > 0 {
				removeManagedServiceSocketIfInactive(svc, gostAPIDir)
			}
		}
		return
	}
	for i := range tx.backups {
		b := &tx.backups[i]
		svc := normalizedGostManagedServiceName(b.spec.ServiceName, b.spec.Path)
		if svc != runtimeServiceName && svc != tunnelRuntimeServiceName {
			continue
		}
		listens, _ := readGostRuntimeServiceListens(b.spec.Path)
		for _, l := range listens {
			if port := addrPort(l.Addr); l.Protocol != "rtcp" && l.Protocol != "rudp" && validActionPort(port) {
				reclaimOrphanedPortProcesses(port, l.Protocol, "gost-port-takeover:"+strconv.Itoa(port))
			}
		}
		if pids := bySvc[svc]; len(pids) > 0 && processSupervisor.isActive(svc) {
			terminateOrphanPIDs(pids, "duplicate-gost-runtime:"+svc)
		} else if len(pids) > 0 {
			var des, prev, live map[string]any
			sock := filepath.Join(gostAPIDir, svc+".sock")
			adopt := !forceRestart && len(pids) == 1 && b.hadPrevious && unmarshalJSON(readBytes(b.spec.Path), &des) && unmarshalJSON(b.previous, &prev) && gostHasSock(des, sock, true) && gostHasSock(prev, sock, true)
			if svcs, _ := des["services"].([]any); (!adopt || len(svcs) == 0 || !probeUnixJSON(sock, "", 3*time.Second, true, &live) || checkGostGlobalSyncEligible(live, des) != "") && terminateOrphanPIDs(pids, "unadoptable-gost-runtime:"+svc) > 0 {
				removeManagedServiceSocketIfInactive(svc, gostAPIDir)
			}
		}
	}
}

func reconcileOrphanedManagedProcesses(runningRules []runningRule, guardRules []guardRule, state *desiredState, protectedPorts map[string]bool) {
	if agentShuttingDown.Load() || agentSuperseded.Load() {
		return
	}
	des, anyP := map[string]map[int]uint8{"realm": {}, "socat": {}}, map[int]bool{}
	rec := func(port int, ft, proto string) {
		if validActionPort(port) {
			anyP[port] = true
			if m := des[strings.ToLower(strings.TrimSpace(ft))]; m != nil {
				m[port] |= protoMask(proto)
			}
		}
	}
	want := func(k string, p int, pr string) bool { return des[k][p]&protoMask(pr) == protoMask(pr) }
	for _, r := range runningRules {
		if r.RuleID > 0 {
			rec(r.SourcePort, r.ForwardType, r.Protocol)
		}
	}
	for _, g := range guardRules {
		if g.RuleID > 0 {
			rec(g.ListenPort, "", "")
			rec(g.BackendPort, g.BackendForwardType, g.Protocol)
		}
	}
	for _, s := range desiredRunningRuleStatesSnapshot() {
		rec(atoi(s.Port), s.ForwardType, s.Protocol)
	}
	for _, a := range desiredStateActions(state) {
		if strings.TrimSpace(a.Op) == "apply" {
			pr := a.Protocol
			if strings.TrimSpace(pr) == "" && a.PortForward != nil {
				pr = a.PortForward.Protocol
			}
			rec(a.SourcePort, a.ForwardType, pr)
			rec(effectiveActionListenPort(a), a.ForwardType, pr)
		}
	}
	inFlight, reclaimedSocat, reclaimedShared := atomic.LoadInt64(&actionPendingCount) > 0, map[int]bool{}, map[string]string{}
	isProt := func(p int, pr string) bool {
		return validActionPort(p) && protectedActionMatchesPort(protectedPorts, strconv.Itoa(p), pr)
	}
	reclaimOrphans(true, "reconcile-orphans", func(p orphanedManagedProcess) bool {
		switch p.Kind {
		case "realm", "socat":
			if !isProt(p.Port, p.Protocol) && !want(p.Kind, p.Port, p.Protocol) {
				reclaimedSocat[p.Port] = reclaimedSocat[p.Port] || p.Kind == "socat"
				return true
			}
		case "realm-tunnel":
			if !inFlight && !bytes.Contains(readBytes(realmTunnelExitConfigPath), []byte("[[endpoints]]")) {
				reclaimedShared[realmTunnelExitServiceName] = realmAPIDir
				return true
			}
		case "realm-shared":
			if processSupervisor.isActive(realmRuntimeServiceName) || (!inFlight && len(des["realm"]) == 0) {
				reclaimedShared[realmRuntimeServiceName] = realmAPIDir
				return true
			}
		case "gost":
			cfg := gostCfg(p.ServiceName)
			if p.Legacy || p.ServiceName == "" || processSupervisor.isActive(p.ServiceName) || (!inFlight && cfg != "" && !gostRuntimeConfigHasServices(cfg)) {
				if p.ServiceName != "" {
					reclaimedShared[p.ServiceName] = gostAPIDir
				}
				return true
			}
		}
		return false
	})
	for svc, dir := range reclaimedShared {
		removeManagedServiceSocketIfInactive(svc, dir)
	}
	if !inFlight {
		pruneUndesiredDynamicRealmEndpoints(func(p int, pr string) bool { return want("realm", p, pr) }, isProt)
		for _, svc := range processSupervisor.activeNames() {
			if k, pr, port, ok := parseManagedPerPortServiceName(svc); ok && !isProt(port, pr) && !want(k, port, pr) {
				processSupervisor.stop(svc)
				reclaimedSocat[port] = reclaimedSocat[port] || k == "socat"
			}
		}
	}
	for port, isSocat := range reclaimedSocat {
		if isSocat && des["socat"][port] == 0 && !processSupervisor.isActive(socatProcessName(port, "tcp")) && !processSupervisor.isActive(socatProcessName(port, "udp")) {
			unmarkSocatPortOwned(port)
		}
	}
	if !inFlight {
		for _, e := range readDir(managedRealmConfigDir) {
			if m := supervisorPatterns.realmPortCfg.FindStringSubmatch(e.Name()); !e.IsDir() && len(m) == 3 && validActionPort(atoi(m[1])) && !want("realm", atoi(m[1]), m[2]) && (!anyP[atoi(m[1])] || des["realm"][atoi(m[1])] != 0) && !isProt(atoi(m[1]), m[2]) && !processSupervisor.isActive(realmProcessName(atoi(m[1]), m[2])) {
				p := filepath.Join(managedRealmConfigDir, e.Name())
				_, _ = os.Remove(p), os.Remove(p+".sha256")
			}
		}
	}
}

func parseManagedPerPortServiceName(name string) (kind, proto string, port int, ok bool) {
	if m := supervisorPatterns.perPortSvc.FindStringSubmatch(strings.TrimSpace(name)); len(m) == 4 && validActionPort(atoi(m[3])) {
		return m[1], cmp.Or(m[2], "both"), atoi(m[3]), true
	}
	return "", "", 0, false
}

func instanceOwnedListenerPIDs() map[int]bool {
	owned := processSupervisor.activePIDs()
	owned[os.Getpid()] = true
	for _, e := range cachedOSProcesses() {
		if m, ok := classifyOrphanedManagedProcess(e); (e.PPID > 0 && owned[e.PPID]) || (ok && (m.Kind != "socat" || isPortTrackedByThisInstance(m.Port))) {
			owned[e.PID] = true
		}
	}
	return owned
}
