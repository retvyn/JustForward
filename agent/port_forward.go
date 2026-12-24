package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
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
	"syscall"
	"time"
)

type PortForwardSpec struct {
	RuleID               int      `json:"ruleId"`
	Tool                 string   `json:"tool"`
	JustForwardTCPMode   string   `json:"justforwardTcpMode,omitempty"`
	Protocol             string   `json:"protocol"`
	ListenPort           int      `json:"listenPort"`
	TargetHost           string   `json:"targetHost"`
	TargetPort           int      `json:"targetPort"`
	ExtraRemotes         []string `json:"extraRemotes,omitempty"`
	Balance              string   `json:"balance,omitempty"`
	BindIP               string   `json:"bindIp,omitempty"`
	InterfaceName        string   `json:"interfaceName,omitempty"`
	ProxyProtocolReceive bool     `json:"proxyProtocolReceive,omitempty"`
	ProxyProtocolSend    bool     `json:"proxyProtocolSend,omitempty"`
	ProxyProtocolVersion int      `json:"proxyProtocolVersion,omitempty"`
	RateLimitMbps        int      `json:"rateLimitMbps,omitempty"`
	TCPFastOpen          bool     `json:"tcpFastOpen,omitempty"`
	ZeroCopy             bool     `json:"zeroCopy,omitempty"`
	ListenTransport      string   `json:"listenTransport,omitempty"`
	RemoteTransport      string   `json:"remoteTransport,omitempty"`
}
type supervisedProcess struct {
	name, binary, signature, lastErr string
	args                             []string
	cancel                           context.CancelFunc
	done                             chan struct{}
	supervisor                       *managedProcessSupervisor
	mu                               sync.Mutex
	pid                              int
	generation                       uint64
	running                          bool
}
type supervisedOpLock struct {
	mu   sync.Mutex
	refs int
}
type managedProcessSupervisor struct {
	mu             sync.Mutex
	shuttingDown   bool
	processes      map[string]*supervisedProcess
	opMu           map[string]*supervisedOpLock
	onRestart      map[string]func()
	fastExitWindow time.Duration
	nextGeneration atomic.Uint64
}
type nftChainRef struct{ Family, Table, Chain, Body string }

const realmTunnelExitServiceName = "justforward-realm-tunnel-exit"

var (
	validForwardHostPattern         = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	validForwardInterfacePattern    = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)
	validRealmTransportPattern      = regexp.MustCompile(`^[A-Za-z0-9._:/;=-]{1,256}$`)
	validRealmBalancePattern        = regexp.MustCompile(`^[A-Za-z0-9_:,.\s-]{1,256}$`)
	legacyManagedServiceNamePattern = regexp.MustCompile(`^justforward-(runtime|tunnel-runtime|gost|tunnels|realm-[0-9]+(?:-(?:tcp|udp|both))?|socat-(?:tcp|udp)-[0-9]+)$`)
	nftForwardTableName             = "justforward"
	nftProcessTrafficTableName      = "justforward_traffic"
	forwardExecCommand              = runDirectCommand
	realmTunnelExitConfigPath       = "/etc/justforward/realm/tunnel-exit.toml"
	teardownManagedDirs             = []string{managedRuntimeConfigDir, managedRealmConfigDir, "/run/justforward-agent"}
	portForwardTools                = []string{"iptables", "nftables", "realm", "socat", "gost", "justforward"}
	processSupervisor               = &managedProcessSupervisor{processes: map[string]*supervisedProcess{}, opMu: map[string]*supervisedOpLock{}, onRestart: map[string]func(){}}
	hostSupportsIPv6Fn              = func() bool {
		if runtime.GOOS != "linux" {
			return true
		}
		_, err := os.Stat("/proc/net/if_inet6")
		v, ok := readProcSysFlag("/proc/sys/net/ipv6/conf/all/disable_ipv6")
		return err == nil && (!ok || v != "1")
	}
)

func errIf(c bool, f string, a ...any) error {
	if c {
		return fmt.Errorf(f, a...)
	}
	return nil
}
func mapHas[K comparable, V any](mu *sync.Mutex, m map[K]V, fn func(K, V) bool) bool {
	mu.Lock()
	defer mu.Unlock()
	for k, v := range m {
		if fn(k, v) {
			return true
		}
	}
	return false
}
func runDirectCommand(ctx context.Context, b string, a ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, b, a...)
	configureKillableCommand(cmd)
	return cmd.CombinedOutput()
}
func runCmd(sec int, b string, a ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(sec)*time.Second)
	defer cancel()
	return forwardExecCommand(ctx, b, a...)
}
func sha256Hex(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func readProcSysFlag(p string) (string, bool) {
	raw, err := os.ReadFile(p)
	l, _, _ := bytes.Cut(raw, []byte{'\n'})
	return string(bytes.TrimSpace(l)), err == nil
}
func normalizeForwardProtocol(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return pick(s == "tcp" || s == "udp", s, "both")
}
func expandForwardProtocols(p string) []string {
	p = normalizeForwardProtocol(p)
	return pick(p == "both", []string{"tcp", "udp"}, []string{p})
}
func cleanForwardHost(s string) string {
	s = strings.TrimSpace(s)
	doIf(strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]"), func() { s = strings.TrimSpace(s[1 : len(s)-1]) })
	return s
}
func canonicalForwardIP(s string) string {
	h := cleanForwardHost(s)
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	return h
}
func isIPv6Host(h string) bool {
	p := net.ParseIP(cleanForwardHost(h))
	return p != nil && p.To4() == nil
}
func envWithoutProxyVars(env []string) []string {
	return slices.DeleteFunc(slices.Clone(env), func(e string) bool {
		k, _, _ := strings.Cut(e, "=")
		return strings.Contains("|HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY|", "|"+strings.ToUpper(strings.TrimSpace(k))+"|")
	})
}

func resolvePortForwardSpec(a action, reqTarget bool) (PortForwardSpec, bool, error) {
	var s PortForwardSpec
	if a.PortForward != nil {
		s = *a.PortForward
		s.RuleID, s.Tool, s.Protocol, s.ListenPort, s.TargetHost, s.TargetPort, s.InterfaceName = cmp.Or(s.RuleID, a.RuleID), cmp.Or(strings.TrimSpace(s.Tool), a.ForwardType), cmp.Or(strings.TrimSpace(s.Protocol), a.Protocol), cmp.Or(s.ListenPort, a.SourcePort), cmp.Or(strings.TrimSpace(s.TargetHost), a.TargetIP), cmp.Or(s.TargetPort, a.TargetPort), cmp.Or(strings.TrimSpace(s.InterfaceName), a.NetworkInterface)
	} else if tool := strings.ToLower(strings.TrimSpace(a.ForwardType)); slices.Contains(portForwardTools, tool) {
		s = PortForwardSpec{RuleID: a.RuleID, Tool: tool, Protocol: a.Protocol, ListenPort: a.SourcePort, TargetHost: a.TargetIP, TargetPort: a.TargetPort, InterfaceName: a.NetworkInterface}
	} else {
		return s, false, nil
	}
	checkHost := func(tool, host string) error {
		ip := net.ParseIP(host)
		return cmp.Or(errIf(host == "", "targetHost is required"), errIf(strings.ContainsAny(host, " \t\r\n;|$`&<>\"'\\"), "invalid targetHost %q", host), errIf((tool == "iptables" || tool == "nftables") && ip == nil, "%s requires numeric IP targetHost, got %q", tool, host), errIf(ip == nil && (len(host) > 253 || !validForwardHostPattern.MatchString(host)), "invalid targetHost %q", host))
	}
	s.Tool, s.Protocol, s.BindIP, s.TargetHost, s.ProxyProtocolVersion, s.InterfaceName, s.ListenTransport, s.RemoteTransport, s.Balance = strings.ToLower(strings.TrimSpace(s.Tool)), normalizeForwardProtocol(s.Protocol), canonicalForwardIP(s.BindIP), canonicalForwardIP(s.TargetHost), cmp.Or(s.ProxyProtocolVersion, 1), strings.TrimSpace(s.InterfaceName), strings.TrimSpace(s.ListenTransport), strings.TrimSpace(s.RemoteTransport), strings.TrimSpace(s.Balance)
	if s.Tool == "justforward" {
		s.JustForwardTCPMode = normalizeJustForwardTCPMode(s.JustForwardTCPMode)
	}
	if err := cmp.Or(errIf(!slices.Contains(portForwardTools, s.Tool), "unsupported port forward tool %q", s.Tool), errIf(!validActionPort(s.ListenPort), "invalid listenPort %d", s.ListenPort), errIf(s.BindIP != "" && net.ParseIP(s.BindIP) == nil, "invalid bindIp %q", s.BindIP), errIf(s.ProxyProtocolVersion != 1 && s.ProxyProtocolVersion != 2, "invalid proxyProtocolVersion %d", s.ProxyProtocolVersion), errIf(s.RateLimitMbps < 0, "invalid rateLimitMbps %d", s.RateLimitMbps), errIf(s.InterfaceName != "" && !validForwardInterfacePattern.MatchString(s.InterfaceName), "invalid interfaceName %q", s.InterfaceName), errIf(s.ListenTransport != "" && !validRealmTransportPattern.MatchString(s.ListenTransport), "invalid listenTransport %q", s.ListenTransport), errIf(s.RemoteTransport != "" && !validRealmTransportPattern.MatchString(s.RemoteTransport), "invalid remoteTransport %q", s.RemoteTransport), errIf(s.Balance != "" && !validRealmBalancePattern.MatchString(s.Balance), "invalid balance %q", s.Balance)); err != nil {
		return s, true, err
	}
	cleaned := make([]string, 0, len(s.ExtraRemotes))
	for _, item := range s.ExtraRemotes {
		if item = strings.TrimSpace(item); item != "" {
			host, pStr, err := net.SplitHostPort(item)
			pn, perr := strconv.Atoi(pStr)
			ch := canonicalForwardIP(host)
			if err := cmp.Or(errIf(err != nil || perr != nil || !validActionPort(pn), "invalid extraRemote %q", item), checkHost("realm", ch)); err != nil {
				return s, true, err
			}
			cleaned = append(cleaned, net.JoinHostPort(ch, strconv.Itoa(pn)))
		}
	}
	doIf(len(s.ExtraRemotes) > 0, func() { s.ExtraRemotes = cleaned })
	if reqTarget {
		return s, true, cmp.Or(errIf(!validActionPort(s.TargetPort), "invalid targetPort %d", s.TargetPort), checkHost(s.Tool, s.TargetHost))
	}
	if s.TargetHost != "" {
		return s, true, checkHost("realm", s.TargetHost)
	}
	return s, true, nil
}

// Managed Native Go Process Supervisor.
func (s *managedProcessSupervisor) setOnRestart(n string, fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	doIf(s.onRestart == nil, func() { s.onRestart = map[string]func(){} })
	delete(s.onRestart, n)
	doIf(fn != nil, func() { s.onRestart[n] = fn })
}
func (s *managedProcessSupervisor) generation(n string) (uint64, bool) {
	var p *supervisedProcess
	withLock(&s.mu, func() { p = s.processes[n] })
	if p == nil {
		return 0, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return pick(p.running, p.generation, 0), p.running
}
func (s *managedProcessSupervisor) lockName(n string) func() {
	s.mu.Lock()
	doIf(s.opMu == nil, func() { s.opMu = map[string]*supervisedOpLock{} })
	doIf(s.opMu[n] == nil, func() { s.opMu[n] = &supervisedOpLock{} })
	e := s.opMu[n]
	e.refs++
	s.mu.Unlock()
	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		s.mu.Lock()
		e.refs--
		doIf(e.refs <= 0 && s.opMu[n] == e, func() { delete(s.opMu, n) })
		s.mu.Unlock()
	}
}
func (s *managedProcessSupervisor) startProcess(name, bin string, args []string, sig string, force bool) error {
	if name == "" || bin == "" {
		return fmt.Errorf("invalid supervised process name=%q binary=%q", name, bin)
	}
	defer s.lockName(name)()
	doIf(force, func() { s.stopLocked(name) })
	s.mu.Lock()
	down, ex := s.shuttingDown || agentShuttingDown.Load(), s.processes[name]
	reuse := !down && ex != nil && ex.signature == sig && ex.isRunning()
	doIf(!down && !reuse, func() { delete(s.processes, name) })
	s.mu.Unlock()
	if down || reuse {
		return errIf(down, "agent is shutting down")
	}
	doIf(ex != nil, func() { ex.stop() })
	stopLegacyManagedSystemdService(name)
	ctx, cancel := context.WithCancel(context.Background())
	proc, started := &supervisedProcess{name: name, binary: bin, args: slices.Clone(args), signature: sig, cancel: cancel, done: make(chan struct{}), supervisor: s}, make(chan error, 1)
	s.mu.Lock()
	down = s.shuttingDown || agentShuttingDown.Load()
	var sup *supervisedProcess
	doIf(!down, func() { sup, s.processes[name] = s.processes[name], proc })
	s.mu.Unlock()
	if down {
		cancel()
		return fmt.Errorf("agent is shutting down")
	}
	doIf(sup != nil && sup != proc, func() { sup.stop() })
	go proc.superviseLoop(ctx, started)
	startTimer := time.NewTimer(5 * time.Second)
	defer stopProtocolGuardRateTimer(startTimer)
	select {
	case err := <-started:
		if err != nil {
			withLock(&s.mu, func() { doIf(s.processes[name] == proc, func() { delete(s.processes, name) }) })
			proc.stop()
		}
		return err
	case <-startTimer.C:
		return nil
	}
}
func (s *managedProcessSupervisor) startOrUpdate(n, b string, a []string, g string) error {
	return s.startProcess(n, b, a, g, false)
}
func (s *managedProcessSupervisor) restart(n, b string, a []string, g string) error {
	return s.startProcess(n, b, a, g, true)
}
func (s *managedProcessSupervisor) stop(n string) { defer s.lockName(n)(); s.stopLocked(n) }
func (s *managedProcessSupervisor) stopLocked(n string) {
	var p *supervisedProcess
	withLock(&s.mu, func() { p = s.processes[n]; delete(s.processes, n) })
	doIf(p != nil, func() { p.stop() })
	stopLegacyManagedSystemdService(n)
}
func (s *managedProcessSupervisor) stopAll() {
	var procs []*supervisedProcess
	withLock(&s.mu, func() {
		s.shuttingDown = true
		procs = slices.Collect(maps.Values(s.processes))
		clear(s.processes)
		clear(s.onRestart)
	})
	var wg sync.WaitGroup
	each(procs, func(p *supervisedProcess) {
		doIf(p != nil, func() { wg.Add(1); go func() { defer wg.Done(); p.stop() }() })
	})
	wg.Wait()
}
func (s *managedProcessSupervisor) isActive(n string) bool {
	var p *supervisedProcess
	withLock(&s.mu, func() { p = s.processes[n] })
	return p != nil && p.isRunning()
}
func (s *managedProcessSupervisor) activeNames() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var names []string
	for n, p := range s.processes {
		names = appendIf(names, p.isRunning(), n)
	}
	slices.Sort(names)
	return names
}
func (p *supervisedProcess) isRunning() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.running }
func (p *supervisedProcess) stop() {
	p.cancel()
	stopTimer := time.NewTimer(4 * time.Second)
	defer stopProtocolGuardRateTimer(stopTimer)
	select {
	case <-p.done:
	case <-stopTimer.C:
	}
}
func (p *supervisedProcess) setStopped(err error) {
	withLock(&p.mu, func() { p.running, p.pid = false, 0; doIf(err != nil, func() { p.lastErr = err.Error() }) })
	invalidateOSProcessCache()
}
func (p *supervisedProcess) superviseLoop(ctx context.Context, firstStart chan<- error) {
	defer func() {
		if p.supervisor != nil {
			withLock(&p.supervisor.mu, func() {
				if p.supervisor.processes[p.name] == p {
					delete(p.supervisor.processes, p.name)
				}
			})
		}
		close(p.done)
	}()
	backoff, reported := time.Second, false
	report := func(err error) { doIf(!reported, func() { reported = true; firstStart <- err }) }
	for ctx.Err() == nil {
		cmd := exec.Command(p.binary, p.args...)
		configureSupervisedProcessCommand(cmd)
		cmd.Env = append(envWithoutProxyVars(os.Environ()), "GODEBUG=disablethp=1")
		startedAt := time.Now()
		if err := cmd.Start(); err != nil {
			p.setStopped(err)
			logf("supervised process start failed name=%s binary=%s err=%v", p.name, p.binary, err)
			if !reported {
				report(err)
				return
			}
			retryTimer := time.NewTimer(backoff)
			select {
			case <-retryTimer.C:
				backoff = min(backoff*2, 10*time.Second)
			case <-ctx.Done():
				stopProtocolGuardRateTimer(retryTimer)
				return
			}
			continue
		}
		isRestart, gen := reported, uint64(0)
		doIf(p.supervisor != nil, func() { gen = p.supervisor.nextGeneration.Add(1) })
		withLock(&p.mu, func() { p.pid, p.generation, p.running, p.lastErr = cmd.Process.Pid, gen, true, "" })
		invalidateOSProcessCache()
		logf("supervised process started name=%s pid=%d binary=%s", p.name, cmd.Process.Pid, p.binary)
		if isRestart && ctx.Err() == nil && !agentShuttingDown.Load() {
			invalidateLocalRuntimeReadinessCache()
			var cb func()
			if p.supervisor != nil {
				p.supervisor.mu.Lock()
				if !p.supervisor.shuttingDown {
					cb = p.supervisor.onRestart[p.name]
				}
				p.supervisor.mu.Unlock()
			}
			if cb != nil {
				go cb()
			}
		}
		waitDone := make(chan error, 1)
		go func() { waitDone <- cmd.Wait() }()
		var fastTimer *time.Timer
		var fastC <-chan time.Time
		if !reported {
			win := 150 * time.Millisecond
			if p.supervisor != nil && p.supervisor.fastExitWindow > 0 {
				win = p.supervisor.fastExitWindow
			}
			fastTimer = time.NewTimer(win)
			fastC = fastTimer.C
		}
		stopFastTimer := func() {
			if fastTimer != nil {
				stopProtocolGuardRateTimer(fastTimer)
				fastTimer = nil
				fastC = nil
			}
		}
		var waitErr error
		for {
			select {
			case waitErr = <-waitDone:
				stopFastTimer()
				if !reported {
					p.setStopped(waitErr)
					report(cmp.Or(waitErr, fmt.Errorf("process %s exited immediately", p.name)))
					return
				}
				goto exited
			case <-fastC:
				fastTimer = nil
				fastC = nil
				report(nil)
			case <-ctx.Done():
				stopFastTimer()
				for i, sig := range [2]syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
					if cmd.Process != nil && signalSupervisedProcessGroup(cmd.Process.Pid, sig) != nil {
						_ = pick(sig == syscall.SIGKILL, cmd.Process.Kill, func() error { return cmd.Process.Signal(sig) })()
					}
					waitBudget := 2 * time.Second
					if i != 0 {
						waitBudget = time.Second
					}
					killTimer := time.NewTimer(waitBudget)
					select {
					case <-waitDone:
						stopProtocolGuardRateTimer(killTimer)
						goto stopped
					case <-killTimer.C:
					}
				}
			stopped:
				p.setStopped(nil)
				report(ctx.Err())
				return
			}
		}
	exited:
		p.setStopped(waitErr)
		invalidateLocalRuntimeReadinessCache()
		if ctx.Err() != nil {
			break
		}
		if time.Since(startedAt) >= 30*time.Second {
			backoff = time.Second
		}
		logf("supervised process exited name=%s err=%v; restarting in %s", p.name, waitErr, backoff)
		restartTimer := time.NewTimer(backoff)
		select {
		case <-restartTimer.C:
			backoff = min(backoff*2, 10*time.Second)
		case <-ctx.Done():
			stopProtocolGuardRateTimer(restartTimer)
			return
		}
	}
	report(ctx.Err())
}
func stopLegacyManagedSystemdService(name string) {
	if _, err := os.Stat("/run/systemd/system"); err != nil || isNamedAgentInstance() || hostHasOtherAgentInstances() || !legacyManagedServiceNamePattern.MatchString(name) {
		return
	}
	if sc, err := exec.LookPath("systemctl"); err == nil {
		if out, err := commandCombinedOutputWithTimeout(10*time.Second, sc, "is-active", name+".service"); err == nil && strings.TrimSpace(string(out)) == "active" {
			_, _ = commandCombinedOutputWithTimeout(10*time.Second, sc, "stop", name+".service")
			if _, derr := commandCombinedOutputWithTimeout(10*time.Second, sc, "disable", "--no-reload", name+".service"); derr != nil {
				_, _ = commandCombinedOutputWithTimeout(10*time.Second, sc, "disable", name+".service")
			}
		}
	}
}

// Native GOST / Realm / Socat Lifecycle & Port-Forward Dispatch.
func resolveExecutable(cands []string, fb, notFound string) (string, error) {
	if i := slices.IndexFunc(cands, isExecutableFile); i >= 0 {
		return strings.TrimSpace(cands[i]), nil
	}
	p, err := exec.LookPath(fb)
	return pick(err == nil && p != "", p, ""), errIf(err != nil || p == "", "%s", notFound)
}
func resolveRealmBinary() (string, error) {
	return resolveExecutable([]string{realmBinaryPath, primaryRealmBinaryPath}, "realm", "realm binary not found at /usr/local/bin/realm")
}
func resolveGostRuntimeBinary() (string, error) {
	return resolveExecutable([]string{runtimeBinaryPath, "/usr/local/bin/justforward-runtime", "/usr/local/bin/gost"}, "gost", "justforward-runtime (gost) binary not found")
}
func gostConfigHasActiveWork(data []byte) (bool, error) {
	var p map[string]any
	err := json.Unmarshal(data, &p)
	svcs, ok := p["services"].([]any)
	return err == nil && ok && len(svcs) > 0, err
}
func startOrRestartSupervisedService(svc, bin string, args []string, sig string, force bool) error {
	err := processSupervisor.startProcess(svc, bin, args, sig, force)
	cacheManagedServiceActivity(svc, err == nil)
	return err
}
func stopSupervisedService(svc, sock string) {
	processSupervisor.stop(svc)
	reclaimOrphanedManagedServiceByName(svc)
	closePooledUnixClientsForSocket(sock)
	_ = os.Remove(sock)
	cacheManagedServiceActivity(svc, false)
}
func stopManagedGostRuntime(svc string) { stopSupervisedService(svc, gostAPIDir+"/"+svc+".sock") }
func startOrRestartManagedGostRuntime(svc, cfgPath string, force bool) error {
	if !((svc == runtimeServiceName && cfgPath == runtimeConfigPath) || (svc == tunnelRuntimeServiceName && cfgPath == tunnelRuntimeConfigPath)) {
		return fmt.Errorf("invalid GOST runtime service=%q path=%q", svc, cfgPath)
	}
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return err
	}
	if hasWork, err := gostConfigHasActiveWork(data); err != nil {
		return fmt.Errorf("parse %s: %w", cfgPath, err)
	} else if !hasWork {
		stopManagedGostRuntime(svc)
		return nil
	}
	bin, err := resolveGostRuntimeBinary()
	if err = cmp.Or(err, os.MkdirAll(gostAPIDir, 0700)); err != nil {
		return err
	}
	return startOrRestartSupervisedService(svc, bin, []string{"-C", cfgPath}, sha256Hex(data), force)
}
func applyPortForwardAction(a action, msg *actionMessage) bool {
	spec, ok, err := resolvePortForwardSpec(a, true)
	if !ok || err != nil {
		msg.set("%s", pick(!ok, fmt.Sprintf("unsupported port forward action forwardType=%s", a.ForwardType), fmt.Sprintf("invalid portForward spec: %v", err)))
		return false
	}
	if spec.Tool == "gost" {
		cleanupNonGostBackendsForPort(spec.RuleID, spec.ListenPort, spec.Protocol)
		return true
	}
	err = map[string]func(PortForwardSpec) error{"iptables": applyIptablesForward, "nftables": applyNftablesForward, "realm": applyRealmForward, "socat": applySocatForward, "justforward": applyJustForwardForward}[spec.Tool](spec)
	doIf(err != nil, func() { msg.set("%s apply failed: %v", spec.Tool, err) })
	return err == nil
}
func isPortOwnedByAnotherActiveRule(id, port int) bool {
	mr := func(_ string, r runningRule) bool { return r.RuleID > 0 && r.RuleID != id && r.SourcePort == port }
	return validActionPort(port) && (slices.ContainsFunc(rustDataplane.activeGuardRules(), func(r guardRule) bool {
		return r.RuleID > 0 && r.RuleID != id && (r.ListenPort == port || r.BackendPort == port)
	}) || mapHas(&desiredRunningRuleMu, desiredRunningRulesByRulePort, mr) || mapHas(&desiredRunningRuleMu, desiredRunningRulesByPort, mr) || mapHas(&protocolGuardMu, protocolGuards, func(_ string, s *protocolGuardServer) bool {
		return s != nil && s.rule.RuleID > 0 && s.rule.RuleID != id && (s.rule.ListenPort == port || s.rule.BackendPort == port)
	}) || mapHas(&loopbackRemapMu, guardBackendAssignments, func(k int, e loopbackPortAssignment) bool {
		return k > 0 && k != id && e.removedAt.IsZero() && e.actualPort == port
	}))
}
func removePortForwardAction(a action, message *actionMessage) bool {
	spec, ok, err := resolvePortForwardSpec(a, false)
	if !ok || err != nil {
		doIf(ok && validActionPort(a.SourcePort), func() { cleanupAllPortForwardBackends(a.RuleID, a.SourcePort, a.Protocol) })
		return true
	}
	isLoop, owned := a.SourcePort > 0 && spec.ListenPort > 0 && spec.ListenPort != a.SourcePort, isPortOwnedByAnotherActiveRule(spec.RuleID, spec.ListenPort)
	if !isLoop || !owned {
		cleanupNonGostBackendsForPort(spec.RuleID, spec.ListenPort, spec.Protocol)
		removeCountingRulesForProtocol(spec.ListenPort, pick(owned, spec.Protocol, "both"))
	}
	doIf(isLoop && !isPortOwnedByAnotherActiveRule(spec.RuleID, a.SourcePort), func() { removeCountingRulesNative(a.SourcePort) })
	return true
}
func cleanupNonGostBackendsForPort(id, port int, proto string) {
	if !validActionPort(port) {
		return
	}
	removeIptablesForwardForPort(id, port, proto)
	removeNftablesForwardForPort(id, port, proto)
	removeJustForwardForwardForPort(id, port, proto)
	removeRealmForward(port, proto, false)
	removeSocatForward(port, proto, false)
	reclaimOrphanedPortProcesses(port, proto, "cleanup-non-gost:"+strconv.Itoa(port))
	doIf(!processSupervisor.isActive(socatProcessName(port, "tcp")) && !processSupervisor.isActive(socatProcessName(port, "udp")), func() { unmarkSocatPortOwned(port) })
}
func cleanupAllPortForwardBackends(id, p int, pr string) {
	cleanupNonGostBackendsForPort(id, p, pr)
	removeCountingRulesNative(p)
}
func removeOtherBackends(keep string, id, port int, proto string) {
	preserveCompanion := keep == "iptables" || keep == "nftables"
	if keep != "iptables" {
		removeIptablesForwardForPortWithOptions(id, port, proto, preserveCompanion)
	}
	if keep != "nftables" {
		removeNftablesForwardForPortWithOptions(id, port, proto, preserveCompanion)
	}
	if keep != "realm" {
		removeRealmForwardForPort(port, proto)
	}
	if keep != "socat" {
		removeSocatForwardForPort(port, proto)
	}
}

// Kernel Forwarding: sysctl, iptables/ip6tables, nftables.
func writeProcSysFlag(path, sysctlKey, val string) error {
	if v, ok := readProcSysFlag(path); ok && v == val {
		return nil
	}
	err := os.WriteFile(path, []byte(val+"\n"), 0644)
	if err != nil {
		if bin, ok := resolveSysctlExecutable(); ok {
			if _, serr := runCmd(5, bin, "-w", sysctlKey+"="+val); serr == nil {
				err = nil
			}
		}
	}
	return err
}
func enableIPv6ForwardingPreservingRA(confDir string, writeFlag func(path, sysctlKey, val string) error) error {
	fwdPath := filepath.Join(confDir, "all", "forwarding")
	curFwd, ok := readProcSysFlag(fwdPath)
	if !ok {
		return fmt.Errorf("read ipv6 forwarding flag %s: unavailable", fwdPath)
	}
	if curFwd == "1" {
		return nil
	}
	entries, err := os.ReadDir(confDir)
	if err != nil {
		return fmt.Errorf("read ipv6 conf dir %s: %w", confDir, err)
	}
	for _, entry := range entries {
		iface := entry.Name()
		if iface == "lo" {
			continue
		}
		if !entry.IsDir() {
			info, serr := os.Stat(filepath.Join(confDir, iface))
			if serr != nil || !info.IsDir() {
				continue
			}
		}
		raPath := filepath.Join(confDir, iface, "accept_ra")
		cur, ok := readProcSysFlag(raPath)
		if !ok || cur != "1" {
			continue
		}
		raKey := "net.ipv6.conf." + strings.ReplaceAll(iface, ".", "/") + ".accept_ra"
		if werr := writeFlag(raPath, raKey, "2"); werr != nil {
			return fmt.Errorf("preserve ipv6 accept_ra=2 on %s: %w", iface, werr)
		}
		if after, ok := readProcSysFlag(raPath); !ok || after != "2" {
			return fmt.Errorf("verify ipv6 accept_ra=2 on %s failed (got %q)", iface, after)
		}
	}
	return writeFlag(fwdPath, "net.ipv6.conf.all.forwarding", "1")
}
func enableIPForwarding(ipv6 bool) error {
	if err := writeProcSysFlag("/proc/sys/net/ipv4/ip_forward", "net.ipv4.ip_forward", "1"); err != nil {
		return fmt.Errorf("enable ipv4 forwarding: %w", err)
	}
	if ipv6 {
		if err := enableIPv6ForwardingPreservingRA("/proc/sys/net/ipv6/conf", writeProcSysFlag); err != nil {
			logRateLimited("ipv6-forwarding-preserve-ra", agentReportLogInterval, "skip enabling ipv6 forwarding to preserve RA routes: %v", err)
		}
	}
	return nil
}
func resolveIptablesBinary(v6 bool) string {
	p, ok := resolveIptablesExecutable(v6)
	return pick(ok, p, pick(v6, "/usr/sbin/ip6tables", "/usr/sbin/iptables"))
}
func iptablesExec(b string, a ...string) ([]byte, error) {
	return runCmd(10, b, append([]string{"-w", "5"}, a...)...)
}

type insertedIptablesRule struct {
	bin, tbl, ch string
	args         []string
}

func rollbackInsertedIptablesRules(rules []insertedIptablesRule) {
	for i := len(rules) - 1; i >= 0; i-- {
		r := rules[i]
		delArgs := make([]string, 0, len(r.args)+4)
		if r.tbl != "" {
			delArgs = append(delArgs, "-t", r.tbl)
		}
		delArgs = append(delArgs, "-D", r.ch)
		delArgs = append(delArgs, r.args...)
		_, _ = iptablesExec(r.bin, delArgs...)
	}
}
func iptRuleInserted(bin, tbl, ch string, ruleArgs []string, first bool) (bool, error) {
	pfx := pick(tbl != "", []string{"-t", tbl}, nil)
	if _, err := iptablesExec(bin, append(append(slices.Clone(pfx), "-C", ch), ruleArgs...)...); err == nil {
		return false, nil
	}
	addArgs := append(append(slices.Clone(pfx), pick(first, []string{"-I", ch, "1"}, []string{"-A", ch})...), ruleArgs...)
	out, err := iptablesExec(bin, addArgs...)
	if err != nil {
		return false, fmt.Errorf("%s %v failed: %w (%s)", bin, addArgs, err, compactLogOutput(string(out)))
	}
	return true, nil
}
func iptablesEnsureRule(b, t, c string, a []string) error {
	_, err := iptRuleInserted(b, t, c, a, false)
	return err
}
func iptablesEnsureRuleFirst(b, t, c string, a []string) error {
	_, err := iptRuleInserted(b, t, c, a, true)
	return err
}
func iptablesFilterForwardIsRestrictive(out string) bool {
	return anyLine(out, func(r string) bool {
		l := strings.TrimSpace(r)
		c := extractIptablesRuleComment(l)
		return l == "-P FORWARD DROP" || l == "-P FORWARD REJECT" || (strings.HasPrefix(l, "-A FORWARD ") && !strings.HasPrefix(c, jfRuleCommentPrefix) && !otherNamedInstanceIptablesCommentPattern.MatchString(c))
	})
}
func iptablesIPFieldMatches(raw, want string) bool {
	got, _, _ := strings.Cut(strings.TrimSpace(raw), "/")
	want = canonicalForwardIP(want)
	if want == "" {
		return got == "" || got == "0.0.0.0" || got == "::"
	}
	if got == "" {
		return false
	}
	gIP := net.ParseIP(cleanForwardHost(got))
	wIP := net.ParseIP(want)
	if gIP != nil && wIP != nil {
		return gIP.Equal(wIP)
	}
	return canonicalForwardIP(got) == want
}
func nftForwardRuleMatchesSpec(line, targetIP string, listenPort, targetPort int, proto string) bool {
	body := strings.TrimSpace(line)
	if body == "" {
		return false
	}
	if before, _, ok := strings.Cut(body, " comment "); ok {
		body = before
	}
	if before, _, ok := strings.Cut(body, "#"); ok {
		body = before
	}
	fields := strings.Fields(body)
	if len(fields) == 0 {
		return false
	}
	wantTargetIP := canonicalForwardIP(targetIP)
	wantIP := net.ParseIP(wantTargetIP)
	wantListen := strconv.Itoa(listenPort)
	wantTarget := strconv.Itoa(targetPort)
	wantProto := strings.ToLower(strings.TrimSpace(proto))
	protoOK := wantProto == ""
	ipOK, listenOK, targetOK := false, false, false
	for i := 0; i < len(fields); i++ {
		tok := strings.Trim(fields[i], ",;")
		if !protoOK && wantProto != "" {
			if tok == "l4proto" && i > 0 && fields[i-1] == "meta" && i+1 < len(fields) && strings.Trim(fields[i+1], ",;") == wantProto {
				protoOK = true
			} else if tok == wantProto && i+1 < len(fields) && (fields[i+1] == "dport" || fields[i+1] == "sport") {
				protoOK = true
			}
		}
		if (tok == "daddr" || tok == "saddr") && i+1 < len(fields) {
			rawIP := strings.Trim(fields[i+1], "[],;")
			if gIP := net.ParseIP(rawIP); wantIP != nil && gIP != nil {
				if wantIP.Equal(gIP) {
					ipOK = true
				}
			} else if canonicalForwardIP(rawIP) == wantTargetIP {
				ipOK = true
			}
		}
		if tok == "proto-dst" && i+1 < len(fields) && strings.Trim(fields[i+1], ",;") == wantListen {
			listenOK = true
		}
		if (tok == "dport" || tok == "sport") && i+1 < len(fields) && strings.Trim(fields[i+1], ",;") == wantTarget {
			targetOK = true
		}
	}
	return protoOK && ipOK && listenOK && targetOK
}
func ensureIptablesForwardAcceptRulesTracked(bin string, s PortForwardSpec, proto, tp, cmt string, added *[]insertedIptablesRule) error {
	for _, a := range [2][]string{{"-p", proto, "-d", s.TargetHost, "--dport", tp, "-j", "ACCEPT", "-m", "comment", "--comment", cmt}, {"-p", proto, "-s", s.TargetHost, "--sport", tp, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT", "-m", "comment", "--comment", cmt}} {
		ins, err := iptRuleInserted(bin, "filter", "FORWARD", a, true)
		if err != nil {
			return err
		}
		if ins && added != nil {
			*added = append(*added, insertedIptablesRule{bin: bin, tbl: "filter", ch: "FORWARD", args: slices.Clone(a)})
		}
	}
	return nil
}
func applyIptablesForward(s PortForwardSpec) error {
	s.TargetHost = canonicalForwardIP(s.TargetHost)
	s.BindIP = canonicalForwardIP(s.BindIP)
	ipv6 := isIPv6Host(s.TargetHost)
	if err := enableIPForwarding(ipv6); err != nil {
		return err
	}
	removeOtherBackends("iptables", s.RuleID, s.ListenPort, s.Protocol)
	bin, pStr, tpStr, cmt, dest := resolveIptablesBinary(ipv6), strconv.Itoa(s.ListenPort), strconv.Itoa(s.TargetPort), jfRuleComment(s.RuleID), net.JoinHostPort(s.TargetHost, strconv.Itoa(s.TargetPort))
	protos := expandForwardProtocols(s.Protocol)
	protoSet := make(map[string]bool, len(protos))
	for _, pr := range protos {
		protoSet[pr] = true
	}
	// Snapshot pre-existing external nft handles for this rule before adding new rules so we can
	// transition atomically without a FORWARD DROP blackout window on established streams, and
	// roll back any newly inserted external companion nft rules if partial setup fails.
	type nftHandleRef struct{ fam, tbl, ch, handle string }
	var oldExtNft []nftHandleRef
	preExistingExtNft := map[string]bool{}
	if out, err := nftExec("-n", "-a", "list", "ruleset"); err == nil && len(out) > 0 {
		for _, c := range parseNftRulesetChains(string(out)) {
			if isJustForwardOwnedNftTable(c.Table) {
				continue
			}
			for raw := range strings.SplitSeq(c.Body, "\n") {
				t := strings.TrimSpace(raw)
				if t == "" || !nftLineMatchesRuleOrZeroPort(t, s.RuleID, s.ListenPort) {
					continue
				}
				if i := strings.LastIndex(t, "# handle "); i >= 0 {
					if h := strings.TrimSpace(t[i+9:]); atoi(h) > 0 || h == "0" {
						preExistingExtNft[c.Family+"\x00"+c.Table+"\x00"+c.Chain+"\x00"+h] = true
						if s.RuleID > 0 {
							matchedProto := false
							for _, pr := range protos {
								if nftForwardRuleMatchesSpec(t, s.TargetHost, s.ListenPort, s.TargetPort, pr) {
									matchedProto = true
									break
								}
							}
							if !matchedProto {
								oldExtNft = append(oldExtNft, nftHandleRef{c.Family, c.Table, c.Chain, h})
							}
						}
					}
				}
			}
		}
	}
	// Add new desired iptables + companion nft rules FIRST (idempotent via -C), then prune stale rules.
	// Track newly inserted rules so partial failures roll back cleanly without disturbing pre-existing rules.
	var addedIpt []insertedIptablesRule
	for _, pr := range protos {
		pre := append(appendIf(appendIf([]string{"-p", pr, "--dport", pStr}, s.BindIP != "" && isIPv6Host(s.BindIP) == ipv6, "-d", s.BindIP), s.InterfaceName != "", "-i", s.InterfaceName), "-j", "DNAT", "--to-destination", dest, "-m", "comment", "--comment", cmt)
		post := []string{"-p", pr, "-d", s.TargetHost, "--dport", tpStr, "-j", "MASQUERADE", "-m", "comment", "--comment", cmt}
		ins, err := iptRuleInserted(bin, "nat", "PREROUTING", pre, false)
		if err != nil {
			rollbackInsertedIptablesRules(addedIpt)
			return err
		}
		if ins {
			addedIpt = append(addedIpt, insertedIptablesRule{bin: bin, tbl: "nat", ch: "PREROUTING", args: slices.Clone(pre)})
		}
		ins, err = iptRuleInserted(bin, "nat", "POSTROUTING", post, false)
		if err != nil {
			rollbackInsertedIptablesRules(addedIpt)
			return err
		}
		if ins {
			addedIpt = append(addedIpt, insertedIptablesRule{bin: bin, tbl: "nat", ch: "POSTROUTING", args: slices.Clone(post)})
		}
		if err := ensureIptablesForwardAcceptRulesTracked(bin, s, pr, tpStr, cmt, &addedIpt); err != nil {
			rollbackInsertedIptablesRules(addedIpt)
			return err
		}
		mangleIn := []string{"-p", pr, "-m", "conntrack", "--ctorigdstport", pStr, "-d", s.TargetHost, "--dport", tpStr, "-m", "comment", "--comment", jfStatComment(pStr, "in")}
		if ins, merr := iptRuleInserted(bin, "mangle", "FORWARD", mangleIn, false); merr == nil && ins {
			addedIpt = append(addedIpt, insertedIptablesRule{bin: bin, tbl: "mangle", ch: "FORWARD", args: slices.Clone(mangleIn)})
		}
		mangleOut := []string{"-p", pr, "-m", "conntrack", "--ctorigdstport", pStr, "-s", s.TargetHost, "--sport", tpStr, "-m", "comment", "--comment", jfStatComment(pStr, "out")}
		if ins, merr := iptRuleInserted(bin, "mangle", "FORWARD", mangleOut, false); merr == nil && ins {
			addedIpt = append(addedIpt, insertedIptablesRule{bin: bin, tbl: "mangle", ch: "FORWARD", args: slices.Clone(mangleOut)})
		}
	}
	if err := ensureCompanionExternalNftForwardRules(s, true); err != nil {
		rollbackInsertedIptablesRules(addedIpt)
		nftBin := resolveNftBinary()
		if out, lerr := runCmd(10, nftBin, "-n", "-a", "list", "ruleset"); lerr == nil && len(out) > 0 {
			for _, c := range parseNftRulesetChains(string(out)) {
				if isJustForwardOwnedNftTable(c.Table) {
					continue
				}
				for raw := range strings.SplitSeq(c.Body, "\n") {
					t := strings.TrimSpace(raw)
					if t == "" || !nftLineMatchesRuleOrZeroPort(t, s.RuleID, s.ListenPort) {
						continue
					}
					if i := strings.LastIndex(t, "# handle "); i >= 0 {
						h := strings.TrimSpace(t[i+9:])
						if (atoi(h) > 0 || h == "0") && !preExistingExtNft[c.Family+"\x00"+c.Table+"\x00"+c.Chain+"\x00"+h] {
							_, _ = runCmd(10, nftBin, "delete", "rule", c.Family, c.Table, c.Chain, "handle", h)
						}
					}
				}
			}
		}
		return err
	}
	// Now prune rules from the inactive IP family and any obsolete rules on the active IP family.
	otherBin := resolveIptablesBinary(!ipv6)
	removeIptablesRulesOnBinary(otherBin, s.RuleID, s.ListenPort, s.Protocol)
	lineMatchesDesiredTarget := func(tbl, ch, l string) bool {
		if extractJustForwardRuleIDFromLine(l) != s.RuleID && s.RuleID > 0 && tbl != "mangle" {
			return false
		}
		pr := iptablesRuleFlagValue(l, "-p")
		if !protoSet[pr] {
			return false
		}
		switch tbl + "/" + ch {
		case "nat/PREROUTING":
			if iptablesRuleFlagValue(l, "--dport") != pStr || !kernelLineDnatTargetMatches(l, s.TargetHost, s.TargetPort) {
				return false
			}
			wantBind := ""
			if s.BindIP != "" && isIPv6Host(s.BindIP) == ipv6 {
				wantBind = s.BindIP
			}
			return iptablesIPFieldMatches(iptablesRuleFlagValue(l, "-d"), wantBind) && iptablesRuleFlagValue(l, "-i") == s.InterfaceName
		case "nat/POSTROUTING":
			return iptablesIPFieldMatches(iptablesRuleFlagValue(l, "-d"), s.TargetHost) && iptablesRuleFlagValue(l, "--dport") == tpStr
		case "filter/FORWARD":
			return (iptablesIPFieldMatches(iptablesRuleFlagValue(l, "-d"), s.TargetHost) && iptablesRuleFlagValue(l, "--dport") == tpStr) || (iptablesIPFieldMatches(iptablesRuleFlagValue(l, "-s"), s.TargetHost) && iptablesRuleFlagValue(l, "--sport") == tpStr)
		case "mangle/FORWARD":
			return (iptablesIPFieldMatches(iptablesRuleFlagValue(l, "-d"), s.TargetHost) && iptablesRuleFlagValue(l, "--dport") == tpStr) || (iptablesIPFieldMatches(iptablesRuleFlagValue(l, "-s"), s.TargetHost) && iptablesRuleFlagValue(l, "--sport") == tpStr)
		}
		return false
	}
	disc := map[int]bool{}
	doIf(s.RuleID > 0, func() { disc[s.RuleID] = true })
	if validActionPort(s.ListenPort) {
		deleteIptablesRulesMatching(bin, "nat", "PREROUTING", func(l string) bool {
			if !strings.Contains(l, " -j DNAT ") || !lineBelongsToCurrentInstanceIptables(l) {
				return false
			}
			pr := iptablesRuleFlagValue(l, "-p")
			if !protoSet[pr] || iptablesRuleFlagValue(l, "--dport") != pStr {
				return false
			}
			if lineMatchesDesiredTarget("nat", "PREROUTING", l) {
				return false
			}
			if rid := extractJustForwardRuleIDFromLine(l); rid > 0 {
				disc[rid] = true
			}
			return true
		})
		mk := jfStatPrefixForPort(s.ListenPort)
		deleteIptablesRulesMatching(bin, "mangle", "FORWARD", func(l string) bool {
			if !strings.Contains(l, mk) {
				return false
			}
			pr := iptablesRuleFlagValue(l, "-p")
			if !protoSet[pr] {
				return false
			}
			return !lineMatchesDesiredTarget("mangle", "FORWARD", l)
		})
	}
	if len(disc) > 0 {
		m := matchAnyJustForwardRuleID(disc)
		for _, tc := range [3][2]string{{"nat", "PREROUTING"}, {"nat", "POSTROUTING"}, {"filter", "FORWARD"}} {
			deleteIptablesRulesMatching(bin, tc[0], tc[1], func(l string) bool {
				return m(l) && !lineMatchesDesiredTarget(tc[0], tc[1], l)
			})
		}
	}
	nftBin := resolveNftBinary()
	for _, ref := range oldExtNft {
		_, _ = runCmd(10, nftBin, "delete", "rule", ref.fam, ref.tbl, ref.ch, "handle", ref.handle)
	}
	return nil
}
func removeIptablesRulesOnBinary(bin string, ruleID, port int, proto string) map[int]bool {
	protos, disc := expandForwardProtocols(proto), map[int]bool{}
	doIf(ruleID > 0, func() { disc[ruleID] = true })
	if validActionPort(port) {
		pStr := strconv.Itoa(port)
		for _, p := range protos {
			deleteIptablesRulesMatching(bin, "nat", "PREROUTING", func(l string) bool {
				if !strings.Contains(l, " -p "+p+" ") || (!strings.Contains(l, " --dport "+pStr+" ") && !strings.HasSuffix(l, " --dport "+pStr)) || !strings.Contains(l, " -j DNAT ") || !lineBelongsToCurrentInstanceIptables(l) {
					return false
				}
				rid := extractJustForwardRuleIDFromLine(l)
				doIf(rid > 0, func() { disc[rid] = true })
				return true
			})
		}
		deleteIptMangleStat(bin, port, proto)
	}
	if len(disc) > 0 {
		m := matchAnyJustForwardRuleID(disc)
		for _, tc := range [3][2]string{{"nat", "PREROUTING"}, {"nat", "POSTROUTING"}, {"filter", "FORWARD"}} {
			deleteIptablesRulesMatching(bin, tc[0], tc[1], m)
		}
	}
	return disc
}
func nftLineMatchesRuleOrZeroPort(line string, ruleID, listenPort int) bool {
	if ruleID > 0 {
		return lineHasJustForwardRuleMarker(line, ruleID)
	}
	cmt := jfRuleComment(0)
	if !strings.Contains(line, `comment "`+cmt+`"`) && !strings.Contains(line, `comment "`+cmt+`-in"`) && !strings.Contains(line, `comment "`+cmt+`-out"`) {
		return false
	}
	if !validActionPort(listenPort) {
		return true
	}
	pStr := strconv.Itoa(listenPort)
	norm := kernelNormalizeLine(line)
	return strings.Contains(norm, " proto-dst "+pStr+" ") || strings.HasSuffix(norm, " proto-dst "+pStr) || kernelLineHasProtoDport(norm, "tcp", listenPort) || kernelLineHasProtoDport(norm, "udp", listenPort)
}
func lineHasJustForwardRuleMarker(line string, ruleID int) bool {
	pfx := jfRuleComment(ruleID)
	for off := 0; ruleID > 0 && off < len(line); {
		i := strings.Index(line[off:], pfx)
		if i < 0 {
			return false
		}
		st, end := off+i, off+i+len(pfx)
		if (st == 0 || !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-", rune(line[st-1]))) && (end == len(line) || line[end] < '0' || line[end] > '9') {
			return true
		}
		off = end
	}
	return false
}
func extractJustForwardRuleIDFromLine(l string) int {
	if m := jfRuleIDRegex().FindStringSubmatch(l); len(m) > 1 {
		return max(atoi(m[1]), 0)
	}
	return 0
}
func matchAnyJustForwardRuleID(ids map[int]bool) func(string) bool {
	ks := slices.Collect(maps.Keys(ids))
	return func(l string) bool {
		return slices.ContainsFunc(ks, func(id int) bool { return lineHasJustForwardRuleMarker(l, id) })
	}
}
func deleteIptMangleStat(bin string, port int, proto string) {
	mk, fp := jfStatPrefixForPort(port), normalizeRuntimeProtocol(proto)
	deleteIptablesRulesMatching(bin, "mangle", "", func(l string) bool {
		return strings.Contains(l, mk) && (fp == "both" || strings.Contains(l, " -p "+fp+" "))
	})
}
func removeIptablesForwardForPort(ruleID, port int, proto string) {
	removeIptablesForwardForPortWithOptions(ruleID, port, proto, false)
}
func removeIptablesForwardForPortWithOptions(ruleID, port int, proto string, preserveCompanion bool) {
	if !validActionPort(port) && ruleID <= 0 {
		return
	}
	protos, allDisc := expandForwardProtocols(proto), map[int]bool{}
	if ruleID > 0 {
		allDisc[ruleID] = true
	}
	for _, ipv6 := range [2]bool{false, true} {
		bin, disc := resolveIptablesBinary(ipv6), map[int]bool{}
		if ruleID > 0 {
			disc[ruleID] = true
		}
		if validActionPort(port) {
			pStr := strconv.Itoa(port)
			for _, p := range protos {
				deleteIptablesRulesMatching(bin, "nat", "PREROUTING", func(l string) bool {
					if !strings.Contains(l, " -p "+p+" ") || (!strings.Contains(l, " --dport "+pStr+" ") && !strings.HasSuffix(l, " --dport "+pStr)) || !strings.Contains(l, " -j DNAT ") || !lineBelongsToCurrentInstanceIptables(l) {
						return false
					}
					if rid := extractJustForwardRuleIDFromLine(l); rid > 0 {
						disc[rid], allDisc[rid] = true, true
					}
					return true
				})
			}
			deleteIptMangleStat(bin, port, proto)
		}
		if len(disc) > 0 {
			m := matchAnyJustForwardRuleID(disc)
			deleteIptablesRulesMatching(bin, "nat", "PREROUTING", m)
			deleteIptablesRulesMatching(bin, "nat", "POSTROUTING", m)
			if !preserveCompanion {
				deleteIptablesRulesMatching(bin, "filter", "FORWARD", m)
			}
		}
	}
	if !preserveCompanion && len(allDisc) > 0 {
		deleteExternalNftRulesMatching(resolveNftBinary(), matchAnyJustForwardRuleID(allDisc))
	}
}
func deleteIptablesRulesMatching(bin, tbl, ch string, match func(string) bool) {
	out, err := iptablesExec(bin, appendIf([]string{"-t", tbl, "-S"}, ch != "", ch)...)
	if err != nil {
		return
	}
	lines := strings.Split(string(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); strings.HasPrefix(l, "-A ") && match(l) {
			if fs := splitIptablesRuleFields(l); len(fs) >= 3 {
				fs[0] = "-D"
				_, _ = iptablesExec(bin, append([]string{"-t", tbl}, fs...)...)
			}
		}
	}
}
func splitIptablesRuleFields(line string) []string {
	var fs []string
	var cur strings.Builder
	inQ := false
	for i := 0; i < len(line); i++ {
		if ch := line[i]; ch == '"' {
			inQ = !inQ
		} else if !inQ && (ch == ' ' || ch == '\t') {
			doIf(cur.Len() > 0, func() { fs = append(fs, cur.String()); cur.Reset() })
		} else {
			cur.WriteByte(ch)
		}
	}
	return appendIf(fs, cur.Len() > 0, cur.String())
}
func removeCountingRulesForProtocol(port int, proto string) {
	if !validActionPort(port) {
		return
	}
	for _, ipv6 := range [2]bool{false, true} {
		if bin, ok := resolveIptablesExecutable(ipv6); ok {
			deleteIptMangleStat(bin, port, proto)
		}
	}
	if nft, ok := resolveNftExecutable(); ok {
		mk, fp := jfStatPrefixForPort(port), normalizeRuntimeProtocol(proto)
		for _, ch := range [3]string{"input", "output", "forward"} {
			deleteNftRulesMatching(nft, nftProcessTrafficTableName, ch, func(l string) bool {
				return strings.Contains(l, mk) && (fp == "both" || strings.Contains(l, " "+fp+" ") || strings.Contains(l, "meta l4proto "+fp))
			})
		}
	}
}
func removeCountingRulesNative(port int) { removeCountingRulesForProtocol(port, "both") }

func resolveNftBinary() string            { p, ok := resolveNftExecutable(); return pick(ok, p, "/usr/sbin/nft") }
func nftExec(a ...string) ([]byte, error) { return runCmd(10, resolveNftBinary(), a...) }
func applyNftablesForward(s PortForwardSpec) error {
	s.TargetHost = canonicalForwardIP(s.TargetHost)
	s.BindIP = canonicalForwardIP(s.BindIP)
	ipv6 := isIPv6Host(s.TargetHost)
	if err := enableIPForwarding(ipv6); err != nil {
		return err
	}
	removeOtherBackends("nftables", s.RuleID, s.ListenPort, s.Protocol)
	runNft := func(label string, cmds ...[]string) error {
		for _, a := range cmds {
			if out, err := nftExec(a...); err != nil {
				return fmt.Errorf("nft %s failed: %w (%s)", label, err, compactLogOutput(string(out)))
			}
		}
		return nil
	}
	if err := runNft("setup", []string{"add", "table", "inet", nftForwardTableName}, []string{"add", "chain", "inet", nftForwardTableName, "prerouting", "{ type nat hook prerouting priority dstnat; policy accept; }"}, []string{"add", "chain", "inet", nftForwardTableName, "postrouting", "{ type nat hook postrouting priority srcnat; policy accept; }"}, []string{"add", "chain", "inet", nftForwardTableName, "forward", "{ type filter hook forward priority filter; policy accept; }"}); err != nil {
		return err
	}
	// Snapshot pre-existing nft handles for this rule/port BEFORE adding replacements so we
	// add new rules first and delete old handles after, avoiding any DROP blackout window.
	type nftOldHandle struct{ fam, tbl, ch, handle string }
	var oldHandles []nftOldHandle
	disc := map[int]bool{}
	doIf(s.RuleID > 0, func() { disc[s.RuleID] = true })
	nftBin := resolveNftBinary()
	collectHandles := func(fam, tbl, ch, body string, match func(string) bool) {
		for raw := range strings.SplitSeq(body, "\n") {
			if t := strings.TrimSpace(raw); t != "" && match(t) {
				if i := strings.LastIndex(t, "# handle "); i >= 0 {
					if h := strings.TrimSpace(t[i+9:]); atoi(h) > 0 || h == "0" {
						oldHandles = append(oldHandles, nftOldHandle{fam, tbl, ch, h})
					}
				}
			}
		}
	}
	if validActionPort(s.ListenPort) {
		if preOut, err := runCmd(10, nftBin, "-n", "-a", "list", "chain", "inet", nftForwardTableName, "prerouting"); err == nil {
			protos := expandForwardProtocols(s.Protocol)
			collectHandles("inet", nftForwardTableName, "prerouting", string(preOut), func(l string) bool {
				norm := kernelNormalizeLine(l)
				if !strings.Contains(norm, " dnat ") {
					return false
				}
				matched := false
				for _, p := range protos {
					if kernelLineHasProtoDport(norm, p, s.ListenPort) {
						matched = true
						break
					}
				}
				if !matched {
					return false
				}
				if rid := extractJustForwardRuleIDFromLine(l); rid > 0 {
					disc[rid] = true
				}
				return true
			})
		}
	}
	if len(disc) > 0 {
		m := matchAnyJustForwardRuleID(disc)
		for _, ch := range [3]string{"prerouting", "postrouting", "forward"} {
			if out, err := runCmd(10, nftBin, "-n", "-a", "list", "chain", "inet", nftForwardTableName, ch); err == nil {
				collectHandles("inet", nftForwardTableName, ch, string(out), m)
			}
		}
		if out, err := runCmd(10, nftBin, "-n", "-a", "list", "ruleset"); err == nil && len(out) > 0 {
			for _, c := range parseNftRulesetChains(string(out)) {
				if !isJustForwardOwnedNftTable(c.Table) {
					collectHandles(c.Family, c.Table, c.Chain, c.Body, m)
				}
			}
		}
	}
	fam, pStr, tpStr, cmt, target := pick(ipv6, "ip6", "ip"), strconv.Itoa(s.ListenPort), strconv.Itoa(s.TargetPort), jfRuleComment(s.RuleID), net.JoinHostPort(s.TargetHost, strconv.Itoa(s.TargetPort))
	if out, err := nftExec("-n", "-a", "list", "chain", "inet", nftForwardTableName, "postrouting"); err != nil || !strings.Contains(string(out), `comment "jf-dnat-masquerade"`) {
		if err := runNft("postrouting masquerade rule", []string{"add", "rule", "inet", nftForwardTableName, "postrouting", "ct", "status", "dnat", "masquerade", "comment", `"jf-dnat-masquerade"`}); err != nil {
			return err
		}
	}
	preExistingHandles := make(map[string]bool, len(oldHandles))
	for _, h := range oldHandles {
		preExistingHandles[h.fam+"\x00"+h.tbl+"\x00"+h.ch+"\x00"+h.handle] = true
	}
	if s.RuleID <= 0 && validActionPort(s.ListenPort) {
		recordPre := func(fam, tbl, ch, body string) {
			for raw := range strings.SplitSeq(body, "\n") {
				t := strings.TrimSpace(raw)
				if t == "" || !nftLineMatchesRuleOrZeroPort(t, 0, s.ListenPort) {
					continue
				}
				if i := strings.LastIndex(t, "# handle "); i >= 0 {
					if h := strings.TrimSpace(t[i+9:]); atoi(h) > 0 || h == "0" {
						preExistingHandles[fam+"\x00"+tbl+"\x00"+ch+"\x00"+h] = true
					}
				}
			}
		}
		if out, err := runCmd(10, nftBin, "-n", "-a", "list", "chain", "inet", nftForwardTableName, "forward"); err == nil {
			recordPre("inet", nftForwardTableName, "forward", string(out))
		}
		if out, err := runCmd(10, nftBin, "-n", "-a", "list", "ruleset"); err == nil && len(out) > 0 {
			for _, c := range parseNftRulesetChains(string(out)) {
				if !isJustForwardOwnedNftTable(c.Table) {
					recordPre(c.Family, c.Table, c.Chain, c.Body)
				}
			}
		}
	}
	var addedCompanionIpt []insertedIptablesRule
	rollbackNewNft := func() {
		rollbackInsertedIptablesRules(addedCompanionIpt)
		if s.RuleID <= 0 && !validActionPort(s.ListenPort) {
			return
		}
		deleteNewHandles := func(fam, tbl, ch, body string) {
			for raw := range strings.SplitSeq(body, "\n") {
				t := strings.TrimSpace(raw)
				if t == "" || !nftLineMatchesRuleOrZeroPort(t, s.RuleID, s.ListenPort) {
					continue
				}
				if i := strings.LastIndex(t, "# handle "); i >= 0 {
					h := strings.TrimSpace(t[i+9:])
					if (atoi(h) > 0 || h == "0") && !preExistingHandles[fam+"\x00"+tbl+"\x00"+ch+"\x00"+h] {
						_, _ = runCmd(10, nftBin, "delete", "rule", fam, tbl, ch, "handle", h)
					}
				}
			}
		}
		for _, ch := range [2]string{"prerouting", "forward"} {
			if out, err := runCmd(10, nftBin, "-n", "-a", "list", "chain", "inet", nftForwardTableName, ch); err == nil {
				deleteNewHandles("inet", nftForwardTableName, ch, string(out))
			}
		}
		if out, err := runCmd(10, nftBin, "-n", "-a", "list", "ruleset"); err == nil && len(out) > 0 {
			for _, c := range parseNftRulesetChains(string(out)) {
				if !isJustForwardOwnedNftTable(c.Table) {
					deleteNewHandles(c.Family, c.Table, c.Chain, c.Body)
				}
			}
		}
	}
	protos := expandForwardProtocols(s.Protocol)
	for _, pr := range protos {
		pre := append(appendIf(appendIf([]string{"add", "rule", "inet", nftForwardTableName, "prerouting"}, s.InterfaceName != "", "iifname", fmt.Sprintf("%q", s.InterfaceName)), s.BindIP != "" && isIPv6Host(s.BindIP) == ipv6, fam, "daddr", s.BindIP), "meta", "l4proto", pr, pr, "dport", pStr, "dnat", fam, "to", target, "comment", fmt.Sprintf("%q", cmt))
		if err := runNft("rule", pre, []string{"add", "rule", "inet", nftForwardTableName, "forward", "meta", "l4proto", pr, fam, "daddr", s.TargetHost, pr, "dport", tpStr, "ct", "original", "proto-dst", pStr, "counter", "accept", "comment", fmt.Sprintf("%q", cmt+"-in")}, []string{"add", "rule", "inet", nftForwardTableName, "forward", "meta", "l4proto", pr, fam, "saddr", s.TargetHost, pr, "sport", tpStr, "ct", "original", "proto-dst", pStr, "ct", "state", "established,related", "counter", "accept", "comment", fmt.Sprintf("%q", cmt+"-out")}); err != nil {
			rollbackNewNft()
			return err
		}
	}
	iptBin, iptHandled := resolveIptablesBinary(ipv6), false
	if out, err := iptablesExec(iptBin, "-t", "filter", "-S", "FORWARD"); err == nil && iptablesFilterForwardIsRestrictive(string(out)) {
		for _, pr := range protos {
			if err := ensureIptablesForwardAcceptRulesTracked(iptBin, s, pr, tpStr, cmt, &addedCompanionIpt); err != nil {
				rollbackNewNft()
				return fmt.Errorf("nft companion iptables forward rule failed: %w", err)
			}
		}
		iptHandled = true
	}
	if err := ensureCompanionExternalNftForwardRules(s, iptHandled); err != nil {
		rollbackNewNft()
		return err
	}
	// Delete ONLY the pre-existing handles & obsolete companion iptables rules AFTER new rules are active.
	seenH := make(map[string]bool, len(oldHandles))
	for _, h := range oldHandles {
		k := h.fam + "\x00" + h.tbl + "\x00" + h.ch + "\x00" + h.handle
		if seenH[k] {
			continue
		}
		seenH[k] = true
		// Skip deleting an external nft rule if ensureCompanionExternalNftForwardRules reused it in-place.
		if !isJustForwardOwnedNftTable(h.tbl) {
			continue
		}
		_, _ = runCmd(10, nftBin, "delete", "rule", h.fam, h.tbl, h.ch, "handle", h.handle)
	}
	if len(disc) > 0 {
		m := matchAnyJustForwardRuleID(disc)
		protoSet := make(map[string]bool, len(protos))
		for _, pr := range protos {
			protoSet[pr] = true
		}
		// Clean up obsolete external nft forward rules that no longer match the current target.
		deleteExternalNftRulesMatching(nftBin, func(l string) bool {
			if !m(l) {
				return false
			}
			for _, pr := range protos {
				if nftForwardRuleMatchesSpec(l, s.TargetHost, s.ListenPort, s.TargetPort, pr) {
					return false
				}
			}
			return true
		})
		for _, famV6 := range [2]bool{false, true} {
			b := resolveIptablesBinary(famV6)
			deleteIptablesRulesMatching(b, "filter", "FORWARD", func(l string) bool {
				if !m(l) {
					return false
				}
				if famV6 != ipv6 || !iptHandled {
					return true
				}
				pr := iptablesRuleFlagValue(l, "-p")
				if !protoSet[pr] {
					return true
				}
				return !((iptablesIPFieldMatches(iptablesRuleFlagValue(l, "-d"), s.TargetHost) && iptablesRuleFlagValue(l, "--dport") == tpStr) || (iptablesIPFieldMatches(iptablesRuleFlagValue(l, "-s"), s.TargetHost) && iptablesRuleFlagValue(l, "--sport") == tpStr))
			})
		}
	}
	return nil
}
func isJustForwardOwnedNftTable(t string) bool {
	t = strings.TrimSpace(t)
	return t != "" && (t == "justforward" || t == nftForwardTableName || t == nftProcessTrafficTableName || t == connectionLimitTable || strings.HasPrefix(t, "justforward_") || strings.HasPrefix(t, "jf_"))
}
func nftChainHasDropOrReject(body string) bool {
	return anyLine(body, func(raw string) bool {
		l := strings.TrimSpace(raw)
		l, _, _ = strings.Cut(l, " comment ")
		l, _, _ = strings.Cut(l, "#")
		return l != "" && !strings.HasPrefix(l, "type ") && slices.ContainsFunc(strings.Fields(l), func(f string) bool { tok := strings.Trim(f, ";,"); return tok == "drop" || tok == "reject" })
	})
}
func parseNftRulesetChains(ruleset string) []nftChainRef {
	var out []nftChainRef
	var fam, tbl, ch string
	var body strings.Builder
	depth, inCh := 0, false
	flush := func() {
		doIf(inCh && fam != "" && tbl != "" && ch != "", func() { out = append(out, nftChainRef{fam, tbl, ch, body.String()}) })
		inCh, ch = false, ""
		body.Reset()
	}
	for raw := range strings.SplitSeq(ruleset, "\n") {
		t, d := strings.TrimSpace(raw), strings.Count(raw, "{")-strings.Count(raw, "}")
		fs := strings.Fields(t)
		if depth == 0 && strings.HasPrefix(t, "table ") && strings.Contains(t, "{") && len(fs) >= 3 {
			fam, tbl, depth = fs[1], strings.TrimSuffix(fs[2], "{"), max(d, 0)
		} else if depth == 1 && !inCh && strings.HasPrefix(t, "chain ") && strings.Contains(t, "{") && len(fs) >= 2 {
			ch, inCh, depth = strings.TrimSuffix(fs[1], "{"), true, depth+d
			body.Reset()
			if depth <= 1 {
				if oi, ci := strings.IndexByte(t, '{'), strings.LastIndexByte(t, '}'); oi >= 0 && ci > oi {
					if inline := strings.TrimSpace(t[oi+1 : ci]); inline != "" {
						body.WriteString(inline + "\n")
					}
				}
				flush()
			}
		} else if depth += d; inCh {
			l := pick(depth <= 1, strings.TrimSpace(strings.TrimSuffix(t, "}")), t)
			doIf(l != "", func() { body.WriteString(l + "\n") })
			doIf(depth <= 1, flush)
		}
		doIf(depth <= 0, func() { depth, fam, tbl = 0, "", "" })
	}
	return out
}
func findRestrictiveExternalNftForwardChains(ruleset, fam string, skipIpt bool) []nftChainRef {
	return slices.DeleteFunc(parseNftRulesetChains(ruleset), func(c nftChainRef) bool {
		return !((c.Family == "inet" || c.Family == fam) && !isJustForwardOwnedNftTable(c.Table) && !(skipIpt && c.Family == fam && c.Table == "filter" && c.Chain == "FORWARD") && strings.Contains(c.Body, "type filter hook forward") && (strings.Contains(c.Body, "policy drop") || nftChainHasDropOrReject(c.Body)))
	})
}
func deleteNftHandlesFromLines(nftBin, fam, tbl, ch, body string, match func(string) bool) {
	for raw := range strings.SplitSeq(body, "\n") {
		if t := strings.TrimSpace(raw); t != "" && match(t) {
			if i := strings.LastIndex(t, "# handle "); i >= 0 {
				h := strings.TrimSpace(t[i+9:])
				_, err := strconv.Atoi(h)
				doIf(err == nil, func() { _, _ = runCmd(10, nftBin, "delete", "rule", fam, tbl, ch, "handle", h) })
			}
		}
	}
}
func deleteExternalNftRulesMatching(nftBin string, match func(string) bool) {
	if out, err := runCmd(10, nftBin, "-n", "-a", "list", "ruleset"); err == nil && len(out) > 0 {
		for _, c := range parseNftRulesetChains(string(out)) {
			doIf(!isJustForwardOwnedNftTable(c.Table), func() { deleteNftHandlesFromLines(nftBin, c.Family, c.Table, c.Chain, c.Body, match) })
		}
	}
}
func deleteNftRulesMatching(nftBin, tbl, ch string, match func(string) bool) {
	if out, err := runCmd(10, nftBin, "-n", "-a", "list", "chain", "inet", tbl, ch); err == nil {
		deleteNftHandlesFromLines(nftBin, "inet", tbl, ch, string(out), match)
	}
}
func removeNftablesForwardForPort(ruleID, port int, proto string) {
	removeNftablesForwardForPortWithOptions(ruleID, port, proto, false)
}
func removeNftablesForwardForPortWithOptions(ruleID, port int, proto string, preserveCompanion bool) {
	nft, disc := resolveNftBinary(), map[int]bool{}
	if ruleID > 0 {
		disc[ruleID] = true
	}
	for _, p := range pick(validActionPort(port), expandForwardProtocols(proto), nil) {
		deleteNftRulesMatching(nft, nftForwardTableName, "prerouting", func(l string) bool {
			if norm := kernelNormalizeLine(l); !kernelLineHasProtoDport(norm, p, port) || !strings.Contains(norm, " dnat ") {
				return false
			}
			if rid := extractJustForwardRuleIDFromLine(l); rid > 0 {
				disc[rid] = true
			}
			return true
		})
	}
	if len(disc) > 0 {
		m := matchAnyJustForwardRuleID(disc)
		for _, ch := range [3]string{"prerouting", "postrouting", "forward"} {
			deleteNftRulesMatching(nft, nftForwardTableName, ch, m)
		}
		if !preserveCompanion {
			deleteExternalNftRulesMatching(nft, m)
			for _, ipv6 := range [2]bool{false, true} {
				deleteIptablesRulesMatching(resolveIptablesBinary(ipv6), "filter", "FORWARD", m)
			}
		}
	}
}

// Realm & Socat Forwarders.
func realmProcessName(p int, pr string) string {
	return fmt.Sprintf("justforward-realm-%s-%d", normalizeForwardProtocol(pr), p)
}
func realmRemovalLanes(pr string) []string {
	p := strings.ToLower(strings.TrimSpace(pr))
	return pick(p == "tcp" || p == "udp", []string{p, "both"}, []string{"tcp", "udp", "both"})
}
func stopRealmLane(port int, lane string, rmCfg bool) {
	processSupervisor.stop(realmProcessName(port, lane))
	if rmCfg {
		cfg := filepath.Join(managedRealmConfigDir, fmt.Sprintf("realm-%d-%s.toml", port, normalizeForwardProtocol(lane)))
		_, _ = os.Remove(cfg), os.Remove(cfg+".sha256")
	}
}
func syncRealmTunnelExitRuntime(force bool) error {
	cfgPath, err := validateManagedConfigPath(realmTunnelExitConfigPath)
	if err != nil {
		return err
	}
	if data, err := os.ReadFile(cfgPath); err != nil && !os.IsNotExist(err) {
		return err
	} else if err != nil || !bytes.Contains(data, []byte("[[endpoints]]")) {
		stopSupervisedService(realmTunnelExitServiceName, realmTunnelExitSocketPath())
		return nil
	} else if bin, err := resolveRealmBinary(); err != nil {
		return err
	} else if realmSupportsUnixAPIFn != nil && realmSupportsUnixAPIFn(bin) {
		return syncRealmTunnelExitRuntimeDynamic(bin, cfgPath, force)
	} else {
		return startOrRestartSupervisedService(realmTunnelExitServiceName, bin, []string{"-c", cfgPath}, sha256Hex(data), force)
	}
}
func applyRealmForward(s PortForwardSpec) error {
	removeOtherBackends("realm", s.RuleID, s.ListenPort, s.Protocol)
	cfgPath, err := validateManagedConfigPath(filepath.Join(managedRealmConfigDir, fmt.Sprintf("realm-%d-%s.toml", s.ListenPort, normalizeForwardProtocol(s.Protocol))))
	if err != nil {
		return err
	}
	listenHost, noTrans := s.BindIP, s.ListenTransport == "" && s.RemoteTransport == ""
	doIf(listenHost == "", func() { listenHost = pick(hostSupportsIPv6Fn(), "::0", "0.0.0.0") })
	var b strings.Builder
	fmt.Fprintf(&b, "[log]\nlevel = \"warn\"\n\n[network]\nuse_udp = %t\nno_tcp = %t\ntcp_timeout = 10\nudp_timeout = 60\ntcp_keepalive = 30\ntcp_keepalive_probe = 5\nipv6_only = false\nsend_proxy = %t\nsend_proxy_version = %d\naccept_proxy = %t\naccept_proxy_timeout = 5\n", (s.Protocol == "udp" || s.Protocol == "both") && noTrans, s.Protocol == "udp" && noTrans, s.ProxyProtocolSend, s.ProxyProtocolVersion, s.ProxyProtocolReceive)
	doIf(len(s.ExtraRemotes) > 0, func() { b.WriteString("failover = true\n") })
	fmt.Fprintf(&b, "\n[[endpoints]]\nlisten = %q\nremote = %q\n", net.JoinHostPort(listenHost, strconv.Itoa(s.ListenPort)), net.JoinHostPort(s.TargetHost, strconv.Itoa(s.TargetPort)))
	if len(s.ExtraRemotes) > 0 {
		q := make([]string, len(s.ExtraRemotes))
		for i, r := range s.ExtraRemotes {
			q[i] = fmt.Sprintf("%q", r)
		}
		fmt.Fprintf(&b, "extra_remotes = [%s]\nbalance = %q\n", strings.Join(q, ", "), cmp.Or(s.Balance, "roundrobin: "+strings.Join(slices.Repeat([]string{"1"}, 1+len(s.ExtraRemotes)), ", ")))
	}
	doIf(s.ListenTransport != "", func() { fmt.Fprintf(&b, "listen_transport = %q\n", s.ListenTransport) })
	doIf(s.RemoteTransport != "", func() { fmt.Fprintf(&b, "remote_transport = %q\n", s.RemoteTransport) })
	doIf(s.InterfaceName != "" && !isLoopbackBindHost(s.BindIP), func() { fmt.Fprintf(&b, "listen_interface = %q\n", s.InterfaceName) })
	tomlBytes := []byte(b.String())
	bin, berr := resolveRealmBinary()
	if err := runErr(func() error { return os.MkdirAll(filepath.Dir(cfgPath), 0700) }, func() error { return writeManagedConfigAtomic(cfgPath, tomlBytes, 0600) }, func() error { return berr }); err != nil {
		return err
	}
	lanes := realmRemovalLanes(s.Protocol)
	if realmSupportsUnixAPIFn != nil && realmSupportsUnixAPIFn(bin) {
		each(lanes, func(l string) { stopRealmLane(s.ListenPort, l, l != s.Protocol) })
		reclaimOrphanedKindPortLanes("realm", s.ListenPort, lanes, "apply-realm-dynamic:"+strconv.Itoa(s.ListenPort))
		return applyDynamicRealmEndpoint(bin, s)
	}
	var orphans []string
	for _, o := range lanes {
		doIf(o != s.Protocol, func() { stopRealmLane(s.ListenPort, o, true) })
		orphans = appendIf(orphans, o != s.Protocol || !processSupervisor.isActive(realmProcessName(s.ListenPort, s.Protocol)), o)
	}
	reclaimOrphanedKindPortLanes("realm", s.ListenPort, orphans, "apply-realm-lanes:"+strconv.Itoa(s.ListenPort))
	args := []string{"-c", cfgPath}
	return processSupervisor.startOrUpdate(realmProcessName(s.ListenPort, s.Protocol), bin, args, sha256Hex(append(slices.Clone(tomlBytes), strings.Join(args, "\x00")...)))
}
func removeRealmForward(port int, proto string, reclaim bool) {
	if !validActionPort(port) {
		return
	}
	removeDynamicRealmEndpoint(port, proto)
	lanes := realmRemovalLanes(proto)
	each(lanes, func(l string) { stopRealmLane(port, l, true) })
	stopLegacyManagedSystemdService(fmt.Sprintf("justforward-realm-%d", port))
	doIf(reclaim && len(lanes) > 0, func() { reclaimOrphanedKindPortLanes("realm", port, lanes, "remove-realm:"+strconv.Itoa(port)) })
}
func removeRealmForwardForPort(p int, pr string) { removeRealmForward(p, pr, true) }

func socatProcessName(p int, pr string) string { return fmt.Sprintf("justforward-socat-%s-%d", pr, p) }
func applySocatForward(s PortForwardSpec) error {
	removeOtherBackends("socat", s.RuleID, s.ListenPort, s.Protocol)
	bin, err := resolveExecutable([]string{"/usr/bin/socat"}, "socat", "socat binary not found at /usr/bin/socat")
	if err != nil {
		return err
	}
	wanted, orphans := expandForwardProtocols(s.Protocol), []string(nil)
	for _, p := range []string{"tcp", "udp"} {
		if !slices.Contains(wanted, p) {
			processSupervisor.stop(socatProcessName(s.ListenPort, p))
			reclaimOrphanedKindPortLanes("socat", s.ListenPort, []string{p}, "apply-socat-drop-lane:"+strconv.Itoa(s.ListenPort))
		}
	}
	for _, p := range wanted {
		orphans = appendIf(orphans, !processSupervisor.isActive(socatProcessName(s.ListenPort, p)), p)
	}
	reclaimOrphanedKindPortLanes("socat", s.ListenPort, orphans, "apply-socat-lanes:"+strconv.Itoa(s.ListenPort))
	v6 := (s.BindIP != "" && isIPv6Host(s.BindIP)) || (s.BindIP == "" && hostSupportsIPv6Fn())
	if err := startSocatLanes(processSupervisor, s, bin, wanted, v6); err != nil {
		return err
	}
	markSocatPortOwned(s.ListenPort)
	return nil
}
func startSocatLanes(sup *managedProcessSupervisor, s PortForwardSpec, bin string, wanted []string, v6 bool) error {
	bind, v6opt := pick(s.BindIP == "", "", pick(v6, ",bind=["+s.BindIP+"]", ",bind="+s.BindIP)), pick(s.BindIP == "" && v6, ",ipv6only=0", "")
	var startedNow []string
	for _, p := range wanted {
		name := socatProcessName(s.ListenPort, p)
		wasActive := sup.isActive(name)
		u := pick(p == "udp", "UDP", "TCP")
		listen := fmt.Sprintf("%s%s-LISTEN:%d%s,fork,reuseaddr%s%s", u, pick(v6, "6", "4"), s.ListenPort, bind, pick(p == "udp", ",max-children=1024", ",backlog=1024"), v6opt)
		dst := pick(isIPv6Host(s.TargetHost), fmt.Sprintf("%s6:[%s]:%d", u, s.TargetHost, s.TargetPort), fmt.Sprintf("%s:%s:%d", u, s.TargetHost, s.TargetPort))
		args := pick(p == "udp", []string{"-T", "60", listen, dst}, []string{listen, dst})
		if err := sup.startOrUpdate(name, bin, args, sha256Hex([]byte(strings.Join(args, "\x00")))); err != nil {
			for i := len(startedNow) - 1; i >= 0; i-- {
				sup.stop(startedNow[i])
			}
			return err
		}
		if !wasActive {
			startedNow = append(startedNow, name)
		}
	}
	return nil
}
func removeSocatForward(port int, proto string, reclaim bool) {
	if !validActionPort(port) {
		return
	}
	lanes := expandForwardProtocols(proto)
	each(lanes, func(p string) { processSupervisor.stop(socatProcessName(port, p)) })
	doIf(reclaim && len(lanes) > 0, func() { reclaimOrphanedKindPortLanes("socat", port, lanes, "remove-socat:"+strconv.Itoa(port)) })
	doIf(!processSupervisor.isActive(socatProcessName(port, "tcp")) && !processSupervisor.isActive(socatProcessName(port, "udp")), func() { unmarkSocatPortOwned(port) })
}
func removeSocatForwardForPort(p int, pr string) { removeSocatForward(p, pr, true) }

// Complete Teardown for Structured AgentUninstall.
func removeManagedUninstallDir(raw string) {
	clean := filepath.Clean(strings.TrimSpace(raw))
	doIf(strings.TrimSpace(raw) != "" && clean != "." && clean != "/" && filepath.IsAbs(clean) && (strings.HasPrefix(filepath.Base(clean), "justforward") || slices.Contains(strings.Split(filepath.ToSlash(clean), "/"), "justforward")), func() { _ = os.RemoveAll(clean) })
}
func teardownAllManagedForwarding() {
	beginAgentShutdown()
	agentDesiredStatePushes.stopAndWait(5 * time.Second)
	stopActionWorkersAndWait(5 * time.Second)
	processSupervisor.stopAll()
	withLock(&realmRuntimeMu, func() { realmDynamicEndpoints = map[string]PortForwardSpec{} })
	stopAllProtocolGuards()
	reclaimAllOrphanedManagedProcesses("agent-uninstall-teardown")
	stopAllFailoverProxies()
	shutdownIperf3Server("Agent 卸载中，已停止 iperf3 服务端")
	stopAllLinkSpeedSessions()
	closeAllPooledUnixClients()
	each([]string{nftForwardTableName, nftProcessTrafficTableName, connectionLimitTable}, func(tbl string) { _, _ = nftExec("delete", "table", "inet", tbl) })
	deleteExternalNftRulesMatching(resolveNftBinary(), func(l string) bool {
		return nftLineHasCommentPrefix(l, jfRuleCommentPrefix) || nftLineHasCommentPrefix(l, jfHostFwCommentPrefix)
	})
	cleanupHostFirewallInputRules()
	_ = configureIPAccessLimits(nil, false)
	_ = syncPortAccessLimits(systemPortLimitFirewall{}, nil, false)
	for _, ipv6 := range [2]bool{false, true} {
		bin := resolveIptablesBinary(ipv6)
		for _, table := range [3]string{"nat", "filter", "mangle"} {
			deleteIptablesRulesMatching(bin, table, "", func(l string) bool {
				return strings.Contains(l, jfRuleCommentPrefix) || strings.Contains(l, jfStatCommentPrefix)
			})
		}
	}
	each(teardownManagedDirs, func(dir string) { removeManagedUninstallDir(resolveUninstallPath(dir)) })
}
func drainManagedMap[K comparable, V any](mu *sync.Mutex, closed *bool, m map[K]V) []V {
	var vals []V
	withLock(mu, func() { *closed = true; vals = slices.Collect(maps.Values(m)); clear(m) })
	return vals
}
func stopAllProtocolGuards() {
	_ = advanceProtocolGuardSyncWaiter()
	guards := drainManagedMap(&protocolGuardMu, &protocolGuardsClosed, protocolGuards)
	stopRustDataplane()
	each(guards, func(g *protocolGuardServer) { doIf(g != nil, func() { g.close() }) })
}
func stopAllFailoverProxies() {
	failoverControlMu.Lock()
	defer failoverControlMu.Unlock()
	each(drainManagedMap(&failoverMu, &failoverProxiesClosed, failoverProxies), func(p *failoverProxy) { doIf(p != nil, func() { p.stop() }) })
}
