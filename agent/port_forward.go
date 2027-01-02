package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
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
	JustForwardUDPMode   string   `json:"justforwardUdpMode,omitempty"`
	Protocol             string   `json:"protocol"`
	ListenPort           int      `json:"listenPort"`
	TargetHost           string   `json:"targetHost"`
	TargetPort           int      `json:"targetPort"`
	ExtraRemotes         []string `json:"extraRemotes,omitempty"`
	Balance              string   `json:"balance,omitempty"`
	AutoFailback         *bool    `json:"autoFailback,omitempty"`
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
type nftHandleRef struct{ fam, tbl, ch, handle string }
type insertedIptablesRule struct {
	bin, tbl, ch string
	args         []string
}

const realmTunnelExitServiceName = "justforward-realm-tunnel-exit"

var (
	portForwardPatterns = struct {
		host, iface, realmTransport, realmBalance, legacySvc *regexp.Regexp
	}{
		host:           regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`),
		iface:          regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`),
		realmTransport: regexp.MustCompile(`^[A-Za-z0-9._:/;=-]{1,256}$`),
		realmBalance:   regexp.MustCompile(`^[A-Za-z0-9_:,.\s-]{1,256}$`),
		legacySvc:      regexp.MustCompile(`^justforward-(runtime|tunnel-runtime|gost|tunnels|realm-[0-9]+(?:-(?:tcp|udp|both))?|socat-(?:tcp|udp)-[0-9]+)$`),
	}
	nftForwardTableName        = "justforward"
	nftProcessTrafficTableName = "justforward_traffic"
	forwardExecCommand         = runDirectCommand
	realmTunnelExitConfigPath  = "/etc/justforward/realm/tunnel-exit.toml"
	teardownManagedDirs        = []string{managedRuntimeConfigDir, managedRealmConfigDir, "/run/justforward-agent"}
	portForwardTools           = []string{"iptables", "nftables", "realm", "socat", "gost", "justforward"}
	processSupervisor          = &managedProcessSupervisor{processes: map[string]*supervisedProcess{}, opMu: map[string]*supervisedOpLock{}, onRestart: map[string]func(){}}
)

func hostSupportsIPv6Fn() bool {
	if runtime.GOOS != "linux" {
		return true
	}
	_, err := os.Stat("/proc/net/if_inet6")
	v, ok := readProcSysFlag("/proc/sys/net/ipv6/conf/all/disable_ipv6")
	return err == nil && (!ok || v != "1")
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
	if s = strings.ToLower(strings.TrimSpace(s)); s == "tcp" || s == "udp" {
		return s
	}
	return "both"
}

func expandForwardProtocols(p string) []string {
	if p = normalizeForwardProtocol(p); p == "both" {
		return []string{"tcp", "udp"}
	}
	return []string{p}
}

func cleanForwardHost(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		return strings.TrimSpace(s[1 : len(s)-1])
	}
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

func validateForwardTargetHost(tool, host string) error {
	if host == "" {
		return errors.New("targetHost is required")
	}
	if strings.ContainsAny(host, " \t\r\n;|$`&<>\"'\\") {
		return fmt.Errorf("invalid targetHost %q", host)
	}
	ip := net.ParseIP(host)
	if (tool == "iptables" || tool == "nftables") && ip == nil {
		return fmt.Errorf("%s requires numeric IP targetHost, got %q", tool, host)
	}
	if ip == nil && (len(host) > 253 || !portForwardPatterns.host.MatchString(host)) {
		return fmt.Errorf("invalid targetHost %q", host)
	}
	return nil
}

func resolvePortForwardSpec(a action, reqTarget bool) (PortForwardSpec, bool, error) {
	var s PortForwardSpec
	if a.PortForward != nil {
		s = *a.PortForward
		s.RuleID = cmp.Or(s.RuleID, a.RuleID)
		s.Tool = cmp.Or(strings.TrimSpace(s.Tool), a.ForwardType)
		s.Protocol = cmp.Or(strings.TrimSpace(s.Protocol), a.Protocol)
		s.ListenPort = cmp.Or(s.ListenPort, a.SourcePort)
		s.TargetHost = cmp.Or(strings.TrimSpace(s.TargetHost), a.TargetIP)
		s.TargetPort = cmp.Or(s.TargetPort, a.TargetPort)
		s.InterfaceName = cmp.Or(strings.TrimSpace(s.InterfaceName), a.NetworkInterface)
	} else if tool := strings.ToLower(strings.TrimSpace(a.ForwardType)); slices.Contains(portForwardTools, tool) {
		s = PortForwardSpec{RuleID: a.RuleID, Tool: tool, Protocol: a.Protocol, ListenPort: a.SourcePort, TargetHost: a.TargetIP, TargetPort: a.TargetPort, InterfaceName: a.NetworkInterface}
	} else {
		return s, false, nil
	}
	s.Tool, s.Protocol = strings.ToLower(strings.TrimSpace(s.Tool)), normalizeForwardProtocol(s.Protocol)
	s.BindIP, s.TargetHost = canonicalForwardIP(s.BindIP), canonicalForwardIP(s.TargetHost)
	s.ProxyProtocolVersion = cmp.Or(s.ProxyProtocolVersion, 1)
	s.InterfaceName, s.ListenTransport, s.RemoteTransport, s.Balance = strings.TrimSpace(s.InterfaceName), strings.TrimSpace(s.ListenTransport), strings.TrimSpace(s.RemoteTransport), strings.TrimSpace(s.Balance)
	if s.Tool == "justforward" {
		s.JustForwardTCPMode = normalizeJustForwardTCPMode(s.JustForwardTCPMode)
		s.JustForwardUDPMode = normalizeJustForwardUDPMode(s.JustForwardUDPMode)
	}
	switch {
	case !slices.Contains(portForwardTools, s.Tool):
		return s, true, fmt.Errorf("unsupported port forward tool %q", s.Tool)
	case !validActionPort(s.ListenPort):
		return s, true, fmt.Errorf("invalid listenPort %d", s.ListenPort)
	case s.BindIP != "" && net.ParseIP(s.BindIP) == nil:
		return s, true, fmt.Errorf("invalid bindIp %q", s.BindIP)
	case s.ProxyProtocolVersion != 1 && s.ProxyProtocolVersion != 2:
		return s, true, fmt.Errorf("invalid proxyProtocolVersion %d", s.ProxyProtocolVersion)
	case s.RateLimitMbps < 0:
		return s, true, fmt.Errorf("invalid rateLimitMbps %d", s.RateLimitMbps)
	case s.InterfaceName != "" && !portForwardPatterns.iface.MatchString(s.InterfaceName):
		return s, true, fmt.Errorf("invalid interfaceName %q", s.InterfaceName)
	case s.ListenTransport != "" && !portForwardPatterns.realmTransport.MatchString(s.ListenTransport):
		return s, true, fmt.Errorf("invalid listenTransport %q", s.ListenTransport)
	case s.RemoteTransport != "" && !portForwardPatterns.realmTransport.MatchString(s.RemoteTransport):
		return s, true, fmt.Errorf("invalid remoteTransport %q", s.RemoteTransport)
	case s.Balance != "" && !portForwardPatterns.realmBalance.MatchString(s.Balance):
		return s, true, fmt.Errorf("invalid balance %q", s.Balance)
	}
	if len(s.ExtraRemotes) > 0 {
		cleaned := make([]string, 0, len(s.ExtraRemotes))
		for _, item := range s.ExtraRemotes {
			if item = strings.TrimSpace(item); item == "" {
				continue
			}
			host, pStr, err := net.SplitHostPort(item)
			pn, perr := strconv.Atoi(pStr)
			if err != nil || perr != nil || !validActionPort(pn) {
				return s, true, fmt.Errorf("invalid extraRemote %q", item)
			}
			ch := canonicalForwardIP(host)
			if err := validateForwardTargetHost("realm", ch); err != nil {
				return s, true, err
			}
			cleaned = append(cleaned, net.JoinHostPort(ch, strconv.Itoa(pn)))
		}
		s.ExtraRemotes = cleaned
	}
	if reqTarget {
		if !validActionPort(s.TargetPort) {
			return s, true, fmt.Errorf("invalid targetPort %d", s.TargetPort)
		}
		return s, true, validateForwardTargetHost(s.Tool, s.TargetHost)
	}
	if s.TargetHost != "" {
		return s, true, validateForwardTargetHost("realm", s.TargetHost)
	}
	return s, true, nil
}

// Managed Native Go Process Supervisor.
func (s *managedProcessSupervisor) setOnRestart(n string, fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.onRestart == nil {
		s.onRestart = map[string]func(){}
	}
	if fn == nil {
		delete(s.onRestart, n)
	} else {
		s.onRestart[n] = fn
	}
}

func (s *managedProcessSupervisor) generation(n string) (uint64, bool) {
	s.mu.Lock()
	p := s.processes[n]
	s.mu.Unlock()
	if p == nil {
		return 0, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.generation, p.running
}

func (s *managedProcessSupervisor) lockName(n string) func() {
	s.mu.Lock()
	if s.opMu == nil {
		s.opMu = map[string]*supervisedOpLock{}
	}
	e := s.opMu[n]
	if e == nil {
		e = &supervisedOpLock{}
		s.opMu[n] = e
	}
	e.refs++
	s.mu.Unlock()
	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		s.mu.Lock()
		e.refs--
		if e.refs <= 0 && s.opMu[n] == e {
			delete(s.opMu, n)
		}
		s.mu.Unlock()
	}
}

func (s *managedProcessSupervisor) startProcess(name, bin string, args []string, sig string, force bool) error {
	if name == "" || bin == "" {
		return fmt.Errorf("invalid supervised process name=%q binary=%q", name, bin)
	}
	defer s.lockName(name)()
	if force {
		s.stopLocked(name)
	}
	s.mu.Lock()
	down, ex := s.shuttingDown || agentShuttingDown.Load(), s.processes[name]
	reuse := !down && ex != nil && ex.signature == sig && ex.isRunning()
	if !down && !reuse {
		delete(s.processes, name)
	}
	s.mu.Unlock()
	if down {
		return errors.New("agent is shutting down")
	}
	if reuse {
		return nil
	}
	if ex != nil {
		ex.stop()
	}
	stopLegacyManagedSystemdService(name)
	ctx, cancel := context.WithCancel(context.Background())
	proc, started := &supervisedProcess{name: name, binary: bin, args: slices.Clone(args), signature: sig, cancel: cancel, done: make(chan struct{}), supervisor: s}, make(chan error, 1)
	s.mu.Lock()
	down = s.shuttingDown || agentShuttingDown.Load()
	var sup *supervisedProcess
	if !down {
		sup, s.processes[name] = s.processes[name], proc
	}
	s.mu.Unlock()
	if down {
		cancel()
		return errors.New("agent is shutting down")
	}
	if sup != nil && sup != proc {
		sup.stop()
	}
	go proc.superviseLoop(ctx, started)
	t := time.NewTimer(5 * time.Second)
	defer stopProtocolGuardRateTimer(t)
	select {
	case err := <-started:
		if err != nil {
			s.mu.Lock()
			if s.processes[name] == proc {
				delete(s.processes, name)
			}
			s.mu.Unlock()
			proc.stop()
		}
		invalidateOSProcessCache()
		invalidateManagedServiceActiveCache(name)
		return err
	case <-t.C:
		invalidateOSProcessCache()
		invalidateManagedServiceActiveCache(name)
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
	s.mu.Lock()
	p := s.processes[n]
	delete(s.processes, n)
	s.mu.Unlock()
	if p != nil {
		p.stop()
	}
	stopLegacyManagedSystemdService(n)
	invalidateOSProcessCache()
	invalidateManagedServiceActiveCache(n)
}

func (s *managedProcessSupervisor) stopAll() {
	s.mu.Lock()
	s.shuttingDown = true
	procs := slices.Collect(maps.Values(s.processes))
	clear(s.processes)
	clear(s.onRestart)
	s.mu.Unlock()
	var wg sync.WaitGroup
	for _, p := range procs {
		if p != nil {
			wg.Add(1)
			go func(proc *supervisedProcess) { defer wg.Done(); proc.stop() }(p)
		}
	}
	wg.Wait()
}

func (s *managedProcessSupervisor) isActive(n string) bool {
	s.mu.Lock()
	p := s.processes[n]
	s.mu.Unlock()
	return p != nil && p.isRunning()
}

func (s *managedProcessSupervisor) pidOf(n string) int {
	s.mu.Lock()
	p := s.processes[n]
	s.mu.Unlock()
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.running {
		return 0
	}
	return p.pid
}

func (s *managedProcessSupervisor) activeNames() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var names []string
	for n, p := range s.processes {
		if p.isRunning() {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	return names
}

func (p *supervisedProcess) isRunning() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.running }

func (p *supervisedProcess) stop() {
	p.cancel()
	waitSignalOrTimeout(p.done, 4*time.Second)
}

func (p *supervisedProcess) setStopped(err error) {
	p.mu.Lock()
	p.running, p.pid = false, 0
	if err != nil {
		p.lastErr = err.Error()
	}
	p.mu.Unlock()
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		stopProtocolGuardRateTimer(t)
		return false
	}
}

func (p *supervisedProcess) superviseLoop(ctx context.Context, firstStart chan<- error) {
	defer func() {
		if p.supervisor != nil {
			p.supervisor.mu.Lock()
			if p.supervisor.processes[p.name] == p {
				delete(p.supervisor.processes, p.name)
			}
			p.supervisor.mu.Unlock()
		}
		close(p.done)
	}()
	backoff, reported := time.Second, false
	report := func(err error) {
		if !reported {
			reported = true
			firstStart <- err
		}
	}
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
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, 10*time.Second)
			continue
		}
		isRestart, gen := reported, uint64(0)
		if p.supervisor != nil {
			gen = p.supervisor.nextGeneration.Add(1)
		}
		p.mu.Lock()
		p.pid, p.generation, p.running, p.lastErr = cmd.Process.Pid, gen, true, ""
		p.mu.Unlock()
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
		var waitErr error
		for {
			select {
			case waitErr = <-waitDone:
				stopProtocolGuardRateTimer(fastTimer)
				if !reported {
					p.setStopped(waitErr)
					report(cmp.Or(waitErr, fmt.Errorf("process %s exited immediately", p.name)))
					return
				}
				goto exited
			case <-fastC:
				fastTimer, fastC = nil, nil
				report(nil)
			case <-ctx.Done():
				stopProtocolGuardRateTimer(fastTimer)
				for i, sig := range [2]syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
					if cmd.Process != nil && signalSupervisedProcessGroup(cmd.Process.Pid, sig) != nil {
						if sig == syscall.SIGKILL {
							_ = cmd.Process.Kill()
						} else {
							_ = cmd.Process.Signal(sig)
						}
					}
					kt := time.NewTimer(time.Duration(2-i) * time.Second)
					select {
					case <-waitDone:
						stopProtocolGuardRateTimer(kt)
						goto stopped
					case <-kt.C:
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
		if !sleepCtx(ctx, backoff) {
			return
		}
		backoff = min(backoff*2, 10*time.Second)
	}
	report(ctx.Err())
}

func stopLegacyManagedSystemdService(name string) {
	if _, err := os.Stat("/run/systemd/system"); err != nil || isNamedAgentInstance() || hostHasOtherAgentInstances() || !portForwardPatterns.legacySvc.MatchString(name) {
		return
	}
	if sc, err := exec.LookPath("systemctl"); err == nil {
		if out, err := runCmdT(10*time.Second, sc, "is-active", name+".service"); err == nil && strings.TrimSpace(string(out)) == "active" {
			_, _ = runCmdT(10*time.Second, sc, "stop", name+".service")
			if _, derr := runCmdT(10*time.Second, sc, "disable", "--no-reload", name+".service"); derr != nil {
				_, _ = runCmdT(10*time.Second, sc, "disable", name+".service")
			}
		}
	}
}

// Native GOST / Realm / Socat Lifecycle & Port-Forward Dispatch.
func resolveExecutable(cands []string, fb, notFound string) (string, error) {
	if i := slices.IndexFunc(cands, isExecutableFile); i >= 0 {
		return strings.TrimSpace(cands[i]), nil
	}
	if p, err := exec.LookPath(fb); err == nil && p != "" {
		return p, nil
	}
	return "", errors.New(notFound)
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

func stopSupervisedService(svc, sock string) {
	processSupervisor.stop(svc)
	reclaimOrphanedManagedServiceByName(svc)
	closePooledUnixClientsForSocket(sock)
	_ = os.Remove(sock)
}

func stopManagedGostRuntime(svc string) { stopSupervisedService(svc, gostAPIDir+"/"+svc+".sock") }

func startOrRestartManagedGostRuntime(svc, cfgPath string, force bool) error {
	if !isGostPath(svc, cfgPath) {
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
	return processSupervisor.startProcess(svc, bin, []string{"-C", cfgPath}, sha256Hex(data), force)
}

func applyPortForwardAction(a action, msg *actionMessage) bool {
	spec, ok, err := resolvePortForwardSpec(a, true)
	if !ok {
		msg.set("unsupported port forward action forwardType=%s", a.ForwardType)
		return false
	}
	if err != nil {
		msg.set("invalid portForward spec: %v", err)
		return false
	}
	switch spec.Tool {
	case "gost":
		cleanupNonGostBackendsForPort(spec.RuleID, spec.ListenPort, spec.Protocol)
		return true
	case "iptables":
		err = applyIptablesForward(spec)
	case "nftables":
		err = applyNftablesForward(spec)
	case "realm":
		err = applyRealmForward(spec)
	case "socat":
		err = applySocatForward(spec)
	case "justforward":
		err = applyJustForwardForward(spec)
	}
	if err != nil {
		msg.set("%s apply failed: %v", spec.Tool, err)
		return false
	}
	return true
}

func isPortProtoOwnedByAnotherActiveRule(id, port int, proto string) bool {
	if !validActionPort(port) {
		return false
	}
	checkProto := strings.TrimSpace(proto) != ""
	protoMatches := func(other string) bool {
		return !checkProto || runtimeProtocolsOverlap(other, proto)
	}
	for _, r := range activeAgentGuardRules() {
		if r.RuleID > 0 && r.RuleID != id && (r.ListenPort == port || r.BackendPort == port) && protoMatches(r.Protocol) {
			return true
		}
	}
	desiredRunningRuleMu.Lock()
	for _, m := range [2]map[string]runningRule{desiredRunningRulesByRulePort, desiredRunningRulesByPort} {
		for _, r := range m {
			if r.RuleID > 0 && r.RuleID != id && r.SourcePort == port && protoMatches(r.Protocol) {
				desiredRunningRuleMu.Unlock()
				return true
			}
		}
	}
	desiredRunningRuleMu.Unlock()
	loopbackRemaps.mu.Lock()
	defer loopbackRemaps.mu.Unlock()
	for k, e := range loopbackRemaps.guard {
		if k > 0 && k != id && e.removedAt.IsZero() && e.actualPort == port && protoMatches(e.protocol) {
			return true
		}
	}
	return false
}

func isPortOwnedByAnotherActiveRule(id, port int) bool {
	return isPortProtoOwnedByAnotherActiveRule(id, port, "")
}

func splitUnownedRemoveProtocols(ruleID, port int, proto string) (freeProto, ownedProto string) {
	var free, owned []string
	for _, p := range expandForwardProtocols(proto) {
		if isPortProtoOwnedByAnotherActiveRule(ruleID, port, p) {
			owned = append(owned, p)
		} else {
			free = append(free, p)
		}
	}
	joinProto := func(ps []string) string {
		if len(ps) == 0 {
			return ""
		}
		if len(ps) == 2 {
			return "both"
		}
		return ps[0]
	}
	return joinProto(free), joinProto(owned)
}

func removePortForwardAction(a action, _ *actionMessage) bool {
	spec, ok, err := resolvePortForwardSpec(a, false)
	if !ok || err != nil {
		if ok && validActionPort(a.SourcePort) {
			cleanupAllPortForwardBackends(a.RuleID, a.SourcePort, a.Protocol)
		}
		return true
	}
	isLoop := a.SourcePort > 0 && spec.ListenPort > 0 && spec.ListenPort != a.SourcePort
	ownedAny := isPortOwnedByAnotherActiveRule(spec.RuleID, spec.ListenPort)
	if !ownedAny {
		cleanupNonGostBackendsForPort(spec.RuleID, spec.ListenPort, spec.Protocol)
		removeCountingRulesForProtocol(spec.ListenPort, "both")
	} else {
		freeProto, ownedProto := splitUnownedRemoveProtocols(spec.RuleID, spec.ListenPort, spec.Protocol)
		if freeProto != "" {
			// Another active rule owns only the non-overlapping protocol on spec.ListenPort (e.g. UDP vs TCP):
			// clean up this rule's protocol-scoped forwarders and counting rules without touching the sibling protocol.
			cleanupNonGostBackendsForPort(spec.RuleID, spec.ListenPort, freeProto)
			removeCountingRulesForProtocol(spec.ListenPort, freeProto)
		}
		if ownedProto != "" && !isLoop && spec.RuleID > 0 {
			// Another active rule now owns this protocol on spec.ListenPort: only remove backends matching BOTH ruleID and port,
			// never tear down port-keyed processes (realm/socat) or counting rules owned by the new rule.
			removeIptablesForwardForPort(spec.RuleID, spec.ListenPort, ownedProto)
			removeNftablesForwardForPort(spec.RuleID, spec.ListenPort, ownedProto)
			removeJustForwardForwardForPort(spec.RuleID, spec.ListenPort, ownedProto)
		}
	}
	if isLoop && !isPortOwnedByAnotherActiveRule(spec.RuleID, a.SourcePort) {
		removeCountingRulesNative(a.SourcePort)
	}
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
	reclaimOrphanedPortProcesses(port, proto, "cleanup-non-gost:"+itoa(port))
	if !processSupervisor.isActive(socatProcessName(port, "tcp")) && !processSupervisor.isActive(socatProcessName(port, "udp")) {
		unmarkSocatPortOwned(port)
	}
}

func cleanupAllPortForwardBackends(id, p int, pr string) {
	cleanupNonGostBackendsForPort(id, p, pr)
	removeCountingRulesNative(p)
}

func removeOtherBackends(keep string, id, port int, proto string) {
	preserve := keep == "iptables" || keep == "nftables"
	if keep != "iptables" {
		removeIptablesForwardForPortWithOptions(id, port, proto, preserve)
	}
	if keep != "nftables" {
		removeNftablesForwardForPortWithOptions(id, port, proto, preserve)
	}
	if keep != "justforward" {
		removeJustForwardForwardForPort(id, port, proto)
	}
	if keep != "realm" {
		removeRealmForward(port, proto, true)
	}
	if keep != "socat" {
		removeSocatForward(port, proto, true)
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
				return nil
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
			if info, serr := os.Stat(filepath.Join(confDir, iface)); serr != nil || !info.IsDir() {
				continue
			}
		}
		raPath := filepath.Join(confDir, iface, "accept_ra")
		if cur, ok := readProcSysFlag(raPath); !ok || cur != "1" {
			continue
		}
		if werr := writeFlag(raPath, "net.ipv6.conf."+strings.ReplaceAll(iface, ".", "/")+".accept_ra", "2"); werr != nil {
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
	if p, ok := resolveIptablesExecutable(v6); ok {
		return p
	}
	if v6 {
		return "/usr/sbin/ip6tables"
	}
	return "/usr/sbin/iptables"
}

func iptablesExec(b string, a ...string) ([]byte, error) {
	return runCmd(10, b, append([]string{"-w", "5"}, a...)...)
}

func rollbackInsertedIptablesRules(rules []insertedIptablesRule) {
	for i := len(rules) - 1; i >= 0; i-- {
		r := rules[i]
		args := make([]string, 0, len(r.args)+4)
		if r.tbl != "" {
			args = append(args, "-t", r.tbl)
		}
		_, _ = iptablesExec(r.bin, append(append(args, "-D", r.ch), r.args...)...)
	}
}

func iptRuleInserted(bin, tbl, ch string, ruleArgs []string, first bool) (bool, error) {
	var pfx []string
	if tbl != "" {
		pfx = []string{"-t", tbl}
	}
	if _, err := iptablesExec(bin, append(append(slices.Clone(pfx), "-C", ch), ruleArgs...)...); err == nil {
		return false, nil
	}
	op := []string{"-A", ch}
	if first {
		op = []string{"-I", ch, "1"}
	}
	addArgs := append(append(slices.Clone(pfx), op...), ruleArgs...)
	if out, err := iptablesExec(bin, addArgs...); err != nil {
		return false, fmt.Errorf("%s %v failed: %w (%s)", bin, addArgs, err, compactLogOutput(string(out)))
	}
	return true, nil
}

func iptablesEnsureRule(b, t, c string, a []string) error {
	_, err := iptRuleInserted(b, t, c, a, false)
	return err
}

func iptablesFilterForwardIsRestrictive(out string) bool {
	for r := range strings.SplitSeq(out, "\n") {
		l := strings.TrimSpace(r)
		c := extractIptablesRuleComment(l)
		if l == "-P FORWARD DROP" || l == "-P FORWARD REJECT" || (strings.HasPrefix(l, "-A FORWARD ") && !strings.HasPrefix(c, jfRuleCommentPrefix) && !otherNamedInstanceIptablesCommentPattern.MatchString(c)) {
			return true
		}
	}
	return false
}

func iptablesIPFieldMatches(raw, want string) bool {
	got, _, _ := strings.Cut(strings.TrimSpace(raw), "/")
	if want = canonicalForwardIP(want); want == "" {
		return got == "" || got == "0.0.0.0" || got == "::"
	}
	if got == "" {
		return false
	}
	if gIP, wIP := net.ParseIP(cleanForwardHost(got)), net.ParseIP(want); gIP != nil && wIP != nil {
		return gIP.Equal(wIP)
	}
	return canonicalForwardIP(got) == want
}

func nftForwardRuleMatchesSpec(line, targetIP string, listenPort, targetPort int, proto string) bool {
	body := strings.TrimSpace(line)
	body, _, _ = strings.Cut(body, " comment ")
	body, _, _ = strings.Cut(body, "#")
	fields := strings.Fields(body)
	if len(fields) == 0 {
		return false
	}
	wantTargetIP, wantListen, wantTarget, wantProto := canonicalForwardIP(targetIP), itoa(listenPort), itoa(targetPort), strings.ToLower(strings.TrimSpace(proto))
	wantIP := net.ParseIP(wantTargetIP)
	protoOK, ipOK, listenOK, targetOK := wantProto == "", false, false, false
	for i, rawTok := range fields {
		tok, next := strings.Trim(rawTok, ",;"), ""
		if i+1 < len(fields) {
			next = strings.Trim(fields[i+1], ",;")
		}
		if !protoOK && ((tok == "l4proto" && i > 0 && fields[i-1] == "meta" && next == wantProto) || (tok == wantProto && (next == "dport" || next == "sport"))) {
			protoOK = true
		}
		if (tok == "daddr" || tok == "saddr") && next != "" {
			rawIP := strings.Trim(next, "[]")
			if gIP := net.ParseIP(rawIP); wantIP != nil && gIP != nil {
				ipOK = ipOK || wantIP.Equal(gIP)
			} else {
				ipOK = ipOK || canonicalForwardIP(rawIP) == wantTargetIP
			}
		}
		listenOK = listenOK || (tok == "proto-dst" && next == wantListen)
		targetOK = targetOK || ((tok == "dport" || tok == "sport") && next == wantTarget)
	}
	return protoOK && ipOK && listenOK && targetOK
}

func (r nftHandleRef) key() string { return r.fam + "\x00" + r.tbl + "\x00" + r.ch + "\x00" + r.handle }

func parseNftRuleHandle(line string) (string, bool) {
	if i := strings.LastIndex(line, "# handle "); i >= 0 {
		h := strings.TrimSpace(line[i+9:])
		if _, err := strconv.Atoi(h); err == nil {
			return h, true
		}
	}
	return "", false
}

func collectNftHandles(fam, tbl, ch, body string, match func(string) bool) []nftHandleRef {
	var out []nftHandleRef
	for raw := range strings.SplitSeq(body, "\n") {
		if t := strings.TrimSpace(raw); t != "" && match(t) {
			if h, ok := parseNftRuleHandle(t); ok {
				out = append(out, nftHandleRef{fam, tbl, ch, h})
			}
		}
	}
	return out
}

func collectExternalNftHandles(nftBin string, match func(string) bool) []nftHandleRef {
	out, err := runCmd(10, nftBin, "-n", "-a", "list", "ruleset")
	if err != nil || len(out) == 0 {
		return nil
	}
	var refs []nftHandleRef
	for _, c := range parseNftRulesetChains(string(out)) {
		if !isJustForwardOwnedNftTable(c.Table) {
			refs = append(refs, collectNftHandles(c.Family, c.Table, c.Chain, c.Body, match)...)
		}
	}
	return refs
}

func deleteNftHandles(nftBin string, refs []nftHandleRef, skip map[string]bool) {
	seen := make(map[string]bool, len(refs))
	for _, r := range refs {
		if k := r.key(); !seen[k] && !skip[k] {
			seen[k] = true
			_, _ = runCmd(10, nftBin, "delete", "rule", r.fam, r.tbl, r.ch, "handle", r.handle)
		}
	}
}

func ensureIptablesForwardAcceptRulesTracked(bin string, s PortForwardSpec, proto, tp, cmt string, added *[]insertedIptablesRule) error {
	for _, a := range [2][]string{
		{"-p", proto, "-d", s.TargetHost, "--dport", tp, "-j", "ACCEPT", "-m", "comment", "--comment", cmt},
		{"-p", proto, "-s", s.TargetHost, "--sport", tp, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT", "-m", "comment", "--comment", cmt},
	} {
		ins, err := iptRuleInserted(bin, "filter", "FORWARD", a, true)
		if err != nil {
			return err
		}
		if ins && added != nil {
			*added = append(*added, insertedIptablesRule{bin, "filter", "FORWARD", slices.Clone(a)})
		}
	}
	return nil
}

func iptLineMatchesTargetEndpoint(l, host, port string) bool {
	return (iptablesIPFieldMatches(iptablesRuleFlagValue(l, "-d"), host) && iptablesRuleFlagValue(l, "--dport") == port) ||
		(iptablesIPFieldMatches(iptablesRuleFlagValue(l, "-s"), host) && iptablesRuleFlagValue(l, "--sport") == port)
}

func applyIptablesForward(s PortForwardSpec) error {
	s.TargetHost, s.BindIP = canonicalForwardIP(s.TargetHost), canonicalForwardIP(s.BindIP)
	ipv6 := isIPv6Host(s.TargetHost)
	if err := enableIPForwarding(ipv6); err != nil {
		return err
	}
	removeOtherBackends("iptables", s.RuleID, s.ListenPort, s.Protocol)
	bin, nftBin := resolveIptablesBinary(ipv6), resolveNftBinary()
	pStr, tpStr, cmt, dest := itoa(s.ListenPort), itoa(s.TargetPort), jfRuleComment(s.RuleID), net.JoinHostPort(s.TargetHost, itoa(s.TargetPort))
	protos, protoSet := expandForwardProtocols(s.Protocol), map[string]bool{}
	for _, pr := range protos {
		protoSet[pr] = true
	}
	var oldExtNft []nftHandleRef
	preExt := map[string]bool{}
	for _, ref := range collectExternalNftHandles(nftBin, func(t string) bool { return nftLineMatchesRuleOrZeroPort(t, s.RuleID, s.ListenPort) }) {
		preExt[ref.key()] = true
	}
	if s.RuleID > 0 {
		oldExtNft = collectExternalNftHandles(nftBin, func(t string) bool {
			return nftLineMatchesRuleOrZeroPort(t, s.RuleID, s.ListenPort) && !slices.ContainsFunc(protos, func(pr string) bool {
				return nftForwardRuleMatchesSpec(t, s.TargetHost, s.ListenPort, s.TargetPort, pr)
			})
		})
	}
	var added []insertedIptablesRule
	track := func(tbl, ch string, args []string, ignoreErr bool) error {
		ins, err := iptRuleInserted(bin, tbl, ch, args, false)
		if err != nil {
			if ignoreErr {
				return nil
			}
			rollbackInsertedIptablesRules(added)
			return err
		}
		if ins {
			added = append(added, insertedIptablesRule{bin, tbl, ch, slices.Clone(args)})
		}
		return nil
	}
	for _, pr := range protos {
		pre := []string{"-p", pr, "--dport", pStr}
		if s.BindIP != "" && isIPv6Host(s.BindIP) == ipv6 {
			pre = append(pre, "-d", s.BindIP)
		}
		if s.InterfaceName != "" {
			pre = append(pre, "-i", s.InterfaceName)
		}
		pre = append(pre, "-j", "DNAT", "--to-destination", dest, "-m", "comment", "--comment", cmt)
		if err := track("nat", "PREROUTING", pre, false); err != nil {
			return err
		}
		if err := track("nat", "POSTROUTING", []string{"-p", pr, "-d", s.TargetHost, "--dport", tpStr, "-j", "MASQUERADE", "-m", "comment", "--comment", cmt}, false); err != nil {
			return err
		}
		if err := ensureIptablesForwardAcceptRulesTracked(bin, s, pr, tpStr, cmt, &added); err != nil {
			rollbackInsertedIptablesRules(added)
			return err
		}
		_ = track("mangle", "FORWARD", []string{"-p", pr, "-m", "conntrack", "--ctorigdstport", pStr, "-d", s.TargetHost, "--dport", tpStr, "-m", "comment", "--comment", jfStatComment(pStr, "in")}, true)
		_ = track("mangle", "FORWARD", []string{"-p", pr, "-m", "conntrack", "--ctorigdstport", pStr, "-s", s.TargetHost, "--sport", tpStr, "-m", "comment", "--comment", jfStatComment(pStr, "out")}, true)
	}
	if err := ensureCompanionExternalNftForwardRules(s, true); err != nil {
		rollbackInsertedIptablesRules(added)
		deleteNftHandles(nftBin, collectExternalNftHandles(nftBin, func(t string) bool { return nftLineMatchesRuleOrZeroPort(t, s.RuleID, s.ListenPort) }), preExt)
		return err
	}
	removeIptablesRulesOnBinaryOpt(resolveIptablesBinary(!ipv6), s.RuleID, s.ListenPort, s.Protocol, true)
	matchesTarget := func(tbl, ch, l string) bool {
		if (s.RuleID > 0 && tbl != "mangle" && extractJustForwardRuleIDFromLine(l) != s.RuleID) || !protoSet[iptablesRuleFlagValue(l, "-p")] {
			return false
		}
		switch tbl + "/" + ch {
		case "nat/PREROUTING":
			wantBind := ""
			if s.BindIP != "" && isIPv6Host(s.BindIP) == ipv6 {
				wantBind = s.BindIP
			}
			return iptablesRuleFlagValue(l, "--dport") == pStr && kernelLineDnatTargetMatches(l, s.TargetHost, s.TargetPort) && iptablesIPFieldMatches(iptablesRuleFlagValue(l, "-d"), wantBind) && iptablesRuleFlagValue(l, "-i") == s.InterfaceName
		case "nat/POSTROUTING":
			return iptablesIPFieldMatches(iptablesRuleFlagValue(l, "-d"), s.TargetHost) && iptablesRuleFlagValue(l, "--dport") == tpStr
		default:
			return iptLineMatchesTargetEndpoint(l, s.TargetHost, tpStr)
		}
	}
	disc := map[int]bool{}
	if s.RuleID > 0 {
		disc[s.RuleID] = true
	}
	if validActionPort(s.ListenPort) {
		deleteIptablesRulesMatching(bin, "nat", "PREROUTING", func(l string) bool {
			if !strings.Contains(l, " -j DNAT ") || !lineBelongsToCurrentInstanceIptables(l) || !protoSet[iptablesRuleFlagValue(l, "-p")] || iptablesRuleFlagValue(l, "--dport") != pStr || matchesTarget("nat", "PREROUTING", l) {
				return false
			}
			if rid := extractJustForwardRuleIDFromLine(l); rid > 0 {
				disc[rid] = true
			}
			return true
		})
		mk := jfStatPrefixForPort(s.ListenPort)
		deleteIptablesRulesMatching(bin, "mangle", "FORWARD", func(l string) bool {
			return strings.Contains(l, mk) && protoSet[iptablesRuleFlagValue(l, "-p")] && !matchesTarget("mangle", "FORWARD", l)
		})
	}
	if len(disc) > 0 {
		m := matchAnyJustForwardRuleID(disc)
		for _, tc := range [3][2]string{{"nat", "PREROUTING"}, {"nat", "POSTROUTING"}, {"filter", "FORWARD"}} {
			deleteIptablesRulesMatching(bin, tc[0], tc[1], func(l string) bool { return m(l) && !matchesTarget(tc[0], tc[1], l) })
		}
	}
	deleteNftHandles(nftBin, oldExtNft, nil)
	return nil
}

func removeIptablesRulesOnBinaryOpt(bin string, ruleID, port int, proto string, includeFilter bool) map[int]bool {
	disc := map[int]bool{}
	migrated := ruleID > 0 && validActionPort(port) && hasDesiredRunningRuleIDOnOtherPort(ruleID, port)
	if ruleID > 0 && !validActionPort(port) {
		disc[ruleID] = true
	}
	if validActionPort(port) {
		pStr := itoa(port)
		for _, p := range expandForwardProtocols(proto) {
			deleteIptablesRulesMatching(bin, "nat", "PREROUTING", func(l string) bool {
				if !strings.Contains(l, " -p "+p+" ") || (!strings.Contains(l, " --dport "+pStr+" ") && !strings.HasSuffix(l, " --dport "+pStr)) || !strings.Contains(l, " -j DNAT ") || !lineBelongsToCurrentInstanceIptables(l) {
					return false
				}
				rid := extractJustForwardRuleIDFromLine(l)
				if ruleID > 0 && rid > 0 && rid != ruleID {
					return false
				}
				if rid > 0 && !(migrated && rid == ruleID) {
					disc[rid] = true
				}
				return true
			})
		}
		for _, p := range expandForwardProtocols(proto) {
			if ruleID <= 0 || !isPortProtoOwnedByAnotherActiveRule(ruleID, port, p) {
				deleteIptMangleStat(bin, port, p)
			}
		}
		if ruleID > 0 && !migrated && !disc[ruleID] {
			// Only clean orphaned POSTROUTING/FORWARD entries for ruleID if no PREROUTING DNAT for ruleID exists on another port.
			hasOtherPort := false
			if out, err := iptablesExec(bin, "-t", "nat", "-S", "PREROUTING"); err == nil {
				for l := range strings.SplitSeq(string(out), "\n") {
					if strings.HasPrefix(strings.TrimSpace(l), "-A ") && extractJustForwardRuleIDFromLine(l) == ruleID {
						hasOtherPort = true
						break
					}
				}
			}
			if !hasOtherPort {
				disc[ruleID] = true
			}
		}
	}
	if len(disc) > 0 {
		m := matchAnyJustForwardRuleID(disc)
		deleteIptablesRulesMatching(bin, "nat", "PREROUTING", m)
		deleteIptablesRulesMatching(bin, "nat", "POSTROUTING", m)
		if includeFilter {
			deleteIptablesRulesMatching(bin, "filter", "FORWARD", m)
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
	pStr, norm := itoa(listenPort), kernelNormalizeLine(line)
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
	allDisc := map[int]bool{}
	for _, ipv6 := range [2]bool{false, true} {
		maps.Copy(allDisc, removeIptablesRulesOnBinaryOpt(resolveIptablesBinary(ipv6), ruleID, port, proto, !preserveCompanion))
	}
	if !preserveCompanion && len(allDisc) > 0 {
		deleteExternalNftRulesMatching(resolveNftBinary(), matchAnyJustForwardRuleID(allDisc))
	}
}

func deleteIptablesRulesMatching(bin, tbl, ch string, match func(string) bool) {
	args := []string{"-t", tbl, "-S"}
	if ch != "" {
		args = append(args, ch)
	}
	out, err := iptablesExec(bin, args...)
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
			if cur.Len() > 0 {
				fs = append(fs, cur.String())
				cur.Reset()
			}
		} else {
			cur.WriteByte(ch)
		}
	}
	if cur.Len() > 0 {
		fs = append(fs, cur.String())
	}
	return fs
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

func resolveNftBinary() string {
	if p, ok := resolveNftExecutable(); ok {
		return p
	}
	return "/usr/sbin/nft"
}

func nftExec(a ...string) ([]byte, error) { return runCmd(10, resolveNftBinary(), a...) }

func collectOwnedNftHandles(nftBin, tbl string, chains []string, match func(string) bool) []nftHandleRef {
	var refs []nftHandleRef
	for _, ch := range chains {
		if out, err := runCmd(10, nftBin, "-n", "-a", "list", "chain", "inet", tbl, ch); err == nil {
			refs = append(refs, collectNftHandles("inet", tbl, ch, string(out), match)...)
		}
	}
	return refs
}

func applyNftablesForward(s PortForwardSpec) error {
	s.TargetHost, s.BindIP = canonicalForwardIP(s.TargetHost), canonicalForwardIP(s.BindIP)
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
	if err := runNft("setup",
		[]string{"add", "table", "inet", nftForwardTableName},
		[]string{"add", "chain", "inet", nftForwardTableName, "prerouting", "{ type nat hook prerouting priority dstnat; policy accept; }"},
		[]string{"add", "chain", "inet", nftForwardTableName, "postrouting", "{ type nat hook postrouting priority srcnat; policy accept; }"},
		[]string{"add", "chain", "inet", nftForwardTableName, "forward", "{ type filter hook forward priority filter; policy accept; }"},
	); err != nil {
		return err
	}
	nftBin, protos := resolveNftBinary(), expandForwardProtocols(s.Protocol)
	var oldHandles []nftHandleRef
	disc := map[int]bool{}
	if s.RuleID > 0 {
		disc[s.RuleID] = true
	}
	if validActionPort(s.ListenPort) {
		oldHandles = append(oldHandles, collectOwnedNftHandles(nftBin, nftForwardTableName, []string{"prerouting"}, func(l string) bool {
			norm := kernelNormalizeLine(l)
			if !strings.Contains(norm, " dnat ") || !slices.ContainsFunc(protos, func(p string) bool { return kernelLineHasProtoDport(norm, p, s.ListenPort) }) {
				return false
			}
			if rid := extractJustForwardRuleIDFromLine(l); rid > 0 {
				disc[rid] = true
			}
			return true
		})...)
	}
	if len(disc) > 0 {
		m := matchAnyJustForwardRuleID(disc)
		oldHandles = append(oldHandles, collectOwnedNftHandles(nftBin, nftForwardTableName, []string{"prerouting", "postrouting", "forward"}, m)...)
		oldHandles = append(oldHandles, collectExternalNftHandles(nftBin, m)...)
	}
	fam := "ip"
	if ipv6 {
		fam = "ip6"
	}
	pStr, tpStr, cmt, target := itoa(s.ListenPort), itoa(s.TargetPort), jfRuleComment(s.RuleID), net.JoinHostPort(s.TargetHost, itoa(s.TargetPort))
	if out, err := nftExec("-n", "-a", "list", "chain", "inet", nftForwardTableName, "postrouting"); err != nil || !strings.Contains(string(out), `comment "jf-dnat-masquerade"`) {
		if err := runNft("postrouting masquerade rule", []string{"add", "rule", "inet", nftForwardTableName, "postrouting", "ct", "status", "dnat", "masquerade", "comment", `"jf-dnat-masquerade"`}); err != nil {
			return err
		}
	}
	preExisting := make(map[string]bool, len(oldHandles))
	for _, h := range oldHandles {
		preExisting[h.key()] = true
	}
	if s.RuleID <= 0 && validActionPort(s.ListenPort) {
		matchZero := func(t string) bool { return nftLineMatchesRuleOrZeroPort(t, 0, s.ListenPort) }
		for _, h := range append(collectOwnedNftHandles(nftBin, nftForwardTableName, []string{"forward"}, matchZero), collectExternalNftHandles(nftBin, matchZero)...) {
			preExisting[h.key()] = true
		}
	}
	var addedCompanionIpt []insertedIptablesRule
	rollback := func() {
		rollbackInsertedIptablesRules(addedCompanionIpt)
		if s.RuleID <= 0 && !validActionPort(s.ListenPort) {
			return
		}
		matchCur := func(t string) bool { return nftLineMatchesRuleOrZeroPort(t, s.RuleID, s.ListenPort) }
		deleteNftHandles(nftBin, append(collectOwnedNftHandles(nftBin, nftForwardTableName, []string{"prerouting", "forward"}, matchCur), collectExternalNftHandles(nftBin, matchCur)...), preExisting)
	}
	for _, pr := range protos {
		pre := []string{"add", "rule", "inet", nftForwardTableName, "prerouting"}
		if s.InterfaceName != "" {
			pre = append(pre, "iifname", fmt.Sprintf("%q", s.InterfaceName))
		}
		if s.BindIP != "" && isIPv6Host(s.BindIP) == ipv6 {
			pre = append(pre, fam, "daddr", s.BindIP)
		}
		pre = append(pre, "meta", "l4proto", pr, pr, "dport", pStr, "dnat", fam, "to", target, "comment", fmt.Sprintf("%q", cmt))
		if err := runNft("rule", pre,
			[]string{"add", "rule", "inet", nftForwardTableName, "forward", "meta", "l4proto", pr, fam, "daddr", s.TargetHost, pr, "dport", tpStr, "ct", "original", "proto-dst", pStr, "counter", "accept", "comment", fmt.Sprintf("%q", cmt+"-in")},
			[]string{"add", "rule", "inet", nftForwardTableName, "forward", "meta", "l4proto", pr, fam, "saddr", s.TargetHost, pr, "sport", tpStr, "ct", "original", "proto-dst", pStr, "ct", "state", "established,related", "counter", "accept", "comment", fmt.Sprintf("%q", cmt+"-out")},
		); err != nil {
			rollback()
			return err
		}
	}
	iptBin, iptHandled := resolveIptablesBinary(ipv6), false
	if out, err := iptablesExec(iptBin, "-t", "filter", "-S", "FORWARD"); err == nil && iptablesFilterForwardIsRestrictive(string(out)) {
		for _, pr := range protos {
			if err := ensureIptablesForwardAcceptRulesTracked(iptBin, s, pr, tpStr, cmt, &addedCompanionIpt); err != nil {
				rollback()
				return fmt.Errorf("nft companion iptables forward rule failed: %w", err)
			}
		}
		iptHandled = true
	}
	if err := ensureCompanionExternalNftForwardRules(s, iptHandled); err != nil {
		rollback()
		return err
	}
	var ownedOld []nftHandleRef
	for _, h := range oldHandles {
		if isJustForwardOwnedNftTable(h.tbl) {
			ownedOld = append(ownedOld, h)
		}
	}
	deleteNftHandles(nftBin, ownedOld, nil)
	if len(disc) > 0 {
		m, protoSet := matchAnyJustForwardRuleID(disc), map[string]bool{}
		for _, pr := range protos {
			protoSet[pr] = true
		}
		deleteExternalNftRulesMatching(nftBin, func(l string) bool {
			return m(l) && !slices.ContainsFunc(protos, func(pr string) bool {
				return nftForwardRuleMatchesSpec(l, s.TargetHost, s.ListenPort, s.TargetPort, pr)
			})
		})
		for _, famV6 := range [2]bool{false, true} {
			deleteIptablesRulesMatching(resolveIptablesBinary(famV6), "filter", "FORWARD", func(l string) bool {
				if !m(l) {
					return false
				}
				if famV6 != ipv6 || !iptHandled || !protoSet[iptablesRuleFlagValue(l, "-p")] {
					return true
				}
				return !iptLineMatchesTargetEndpoint(l, s.TargetHost, tpStr)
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
	for raw := range strings.SplitSeq(body, "\n") {
		l, _, _ := strings.Cut(strings.TrimSpace(raw), " comment ")
		l, _, _ = strings.Cut(l, "#")
		if l != "" && !strings.HasPrefix(l, "type ") && slices.ContainsFunc(strings.Fields(l), func(f string) bool { tok := strings.Trim(f, ";,"); return tok == "drop" || tok == "reject" }) {
			return true
		}
	}
	return false
}

func parseNftRulesetChains(ruleset string) []nftChainRef {
	var out []nftChainRef
	var fam, tbl, ch string
	var body strings.Builder
	depth, inCh := 0, false
	flush := func() {
		if inCh && fam != "" && tbl != "" && ch != "" {
			out = append(out, nftChainRef{fam, tbl, ch, body.String()})
		}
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
			l := t
			if depth <= 1 {
				l = strings.TrimSpace(strings.TrimSuffix(t, "}"))
			}
			if l != "" {
				body.WriteString(l + "\n")
			}
			if depth <= 1 {
				flush()
			}
		}
		if depth <= 0 {
			depth, fam, tbl = 0, "", ""
		}
	}
	return out
}

func findRestrictiveExternalNftForwardChains(ruleset, fam string, skipIpt bool) []nftChainRef {
	return slices.DeleteFunc(parseNftRulesetChains(ruleset), func(c nftChainRef) bool {
		return !((c.Family == "inet" || c.Family == fam) && !isJustForwardOwnedNftTable(c.Table) && !(skipIpt && c.Family == fam && c.Table == "filter" && c.Chain == "FORWARD") && strings.Contains(c.Body, "type filter hook forward") && (strings.Contains(c.Body, "policy drop") || nftChainHasDropOrReject(c.Body)))
	})
}

func deleteExternalNftRulesMatching(nftBin string, match func(string) bool) {
	deleteNftHandles(nftBin, collectExternalNftHandles(nftBin, match), nil)
}

func deleteNftRulesMatching(nftBin, tbl, ch string, match func(string) bool) {
	deleteNftHandles(nftBin, collectOwnedNftHandles(nftBin, tbl, []string{ch}, match), nil)
}

func removeNftablesForwardForPort(ruleID, port int, proto string) {
	removeNftablesForwardForPortWithOptions(ruleID, port, proto, false)
}

func removeNftablesForwardForPortWithOptions(ruleID, port int, proto string, preserveCompanion bool) {
	nft, disc := resolveNftBinary(), map[int]bool{}
	migrated := ruleID > 0 && validActionPort(port) && hasDesiredRunningRuleIDOnOtherPort(ruleID, port)
	if ruleID > 0 && !validActionPort(port) {
		disc[ruleID] = true
	}
	if validActionPort(port) {
		for _, p := range expandForwardProtocols(proto) {
			deleteNftRulesMatching(nft, nftForwardTableName, "prerouting", func(l string) bool {
				if norm := kernelNormalizeLine(l); !kernelLineHasProtoDport(norm, p, port) || !strings.Contains(norm, " dnat ") {
					return false
				}
				rid := extractJustForwardRuleIDFromLine(l)
				if ruleID > 0 && rid > 0 && rid != ruleID {
					return false
				}
				if rid > 0 && !(migrated && rid == ruleID) {
					disc[rid] = true
				}
				return true
			})
		}
		if ruleID > 0 && !migrated && !disc[ruleID] {
			hasOtherPort := false
			if out, err := runCmd(10, nft, "-n", "-a", "list", "chain", "inet", nftForwardTableName, "prerouting"); err == nil {
				for l := range strings.SplitSeq(string(out), "\n") {
					if extractJustForwardRuleIDFromLine(l) == ruleID {
						hasOtherPort = true
						break
					}
				}
			}
			if !hasOtherPort {
				disc[ruleID] = true
			}
		}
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
	if p := strings.ToLower(strings.TrimSpace(pr)); p == "tcp" || p == "udp" {
		return []string{p, "both"}
	}
	return []string{"tcp", "udp", "both"}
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
	} else if realmBinarySupportsUnixAPI(bin) {
		return syncRealmTunnelExitRuntimeDynamic(bin, cfgPath, force)
	} else {
		if err := processSupervisor.startProcess(realmTunnelExitServiceName, bin, []string{"-c", cfgPath}, sha256Hex(data), force); err != nil {
			return err
		}
		desired := parseRealmTunnelExitDesiredEndpoints(string(data))
		if len(desired) == 0 {
			return errors.New("realm tunnel exit config contains no valid endpoints")
		}
		if !waitUntilWithSignal(5*time.Second, 200*time.Millisecond, nil, nil, func() bool {
			return managedServiceActive(realmTunnelExitServiceName) && realmTunnelExitListenersReady(desired)
		}) {
			return errors.New("realm tunnel exit endpoints failed to bind")
		}
		return nil
	}
}

func applyRealmForward(s PortForwardSpec) error {
	removeOtherBackends("realm", s.RuleID, s.ListenPort, s.Protocol)
	cfgPath, err := validateManagedConfigPath(filepath.Join(managedRealmConfigDir, fmt.Sprintf("realm-%d-%s.toml", s.ListenPort, normalizeForwardProtocol(s.Protocol))))
	if err != nil {
		return err
	}
	listenHost, noTrans := s.BindIP, s.ListenTransport == "" && s.RemoteTransport == ""
	if listenHost == "" {
		if hostSupportsIPv6Fn() {
			listenHost = "::0"
		} else {
			listenHost = "0.0.0.0"
		}
	}
	tcpTimeout := 10
	if len(s.ExtraRemotes) > 0 {
		tcpTimeout = 3
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[log]\nlevel = \"warn\"\n\n[network]\nuse_udp = %t\nno_tcp = %t\ntcp_timeout = %d\nudp_timeout = 60\ntcp_keepalive = 30\ntcp_keepalive_probe = 5\nipv6_only = false\nsend_proxy = %t\nsend_proxy_version = %d\naccept_proxy = %t\naccept_proxy_timeout = 5\n", (s.Protocol == "udp" || s.Protocol == "both") && noTrans, s.Protocol == "udp" && noTrans, tcpTimeout, s.ProxyProtocolSend, s.ProxyProtocolVersion, s.ProxyProtocolReceive)
	if len(s.ExtraRemotes) > 0 {
		b.WriteString("failover = true\nfail_timeout = 30000\n")
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(s.Balance)), "ha:") {
			b.WriteString("max_fails = 1\n")
		}
		if s.AutoFailback != nil && !*s.AutoFailback {
			b.WriteString("auto_failback = false\n")
		}
	}
	fmt.Fprintf(&b, "\n[[endpoints]]\nlisten = %q\nremote = %q\n", net.JoinHostPort(listenHost, itoa(s.ListenPort)), net.JoinHostPort(s.TargetHost, itoa(s.TargetPort)))
	if len(s.ExtraRemotes) > 0 {
		q := make([]string, len(s.ExtraRemotes))
		for i, r := range s.ExtraRemotes {
			q[i] = fmt.Sprintf("%q", r)
		}
		fmt.Fprintf(&b, "extra_remotes = [%s]\nbalance = %q\n", strings.Join(q, ", "), cmp.Or(s.Balance, "roundrobin: "+strings.Join(slices.Repeat([]string{"1"}, 1+len(s.ExtraRemotes)), ", ")))
	}
	if s.ListenTransport != "" {
		fmt.Fprintf(&b, "listen_transport = %q\n", s.ListenTransport)
	}
	if s.RemoteTransport != "" {
		fmt.Fprintf(&b, "remote_transport = %q\n", s.RemoteTransport)
	}
	if s.InterfaceName != "" && !isLoopbackBindHost(s.BindIP) {
		fmt.Fprintf(&b, "listen_interface = %q\n", s.InterfaceName)
	}
	tomlBytes := []byte(b.String())
	bin, berr := resolveRealmBinary()
	if err := cmp.Or(os.MkdirAll(filepath.Dir(cfgPath), 0700), writeManagedConfigAtomic(cfgPath, tomlBytes, 0600), berr); err != nil {
		return err
	}
	lanes := realmRemovalLanes(s.Protocol)
	if realmBinarySupportsUnixAPI(bin) {
		for _, l := range lanes {
			stopRealmLane(s.ListenPort, l, l != s.Protocol)
		}
		reclaimOrphanedKindPortLanes("realm", s.ListenPort, lanes, "apply-realm-dynamic:"+itoa(s.ListenPort))
		return applyDynamicRealmEndpoint(bin, s)
	}
	var orphans []string
	for _, o := range lanes {
		if o != s.Protocol {
			stopRealmLane(s.ListenPort, o, true)
		}
		if o != s.Protocol || !processSupervisor.isActive(realmProcessName(s.ListenPort, s.Protocol)) {
			orphans = append(orphans, o)
		}
	}
	reclaimOrphanedKindPortLanes("realm", s.ListenPort, orphans, "apply-realm-lanes:"+itoa(s.ListenPort))
	args := []string{"-c", cfgPath}
	return processSupervisor.startOrUpdate(realmProcessName(s.ListenPort, s.Protocol), bin, args, sha256Hex(append(slices.Clone(tomlBytes), strings.Join(args, "\x00")...)))
}

func removeRealmForward(port int, proto string, reclaim bool) {
	if !validActionPort(port) {
		return
	}
	removeDynamicRealmEndpoint(port, proto)
	lanes := realmRemovalLanes(proto)
	for _, l := range lanes {
		stopRealmLane(port, l, true)
	}
	stopLegacyManagedSystemdService(fmt.Sprintf("justforward-realm-%d", port))
	if reclaim {
		reclaimOrphanedKindPortLanes("realm", port, lanes, "remove-realm:"+itoa(port))
	}
}

func socatProcessName(p int, pr string) string { return fmt.Sprintf("justforward-socat-%s-%d", pr, p) }

func applySocatForward(s PortForwardSpec) error {
	removeOtherBackends("socat", s.RuleID, s.ListenPort, s.Protocol)
	bin, err := resolveExecutable([]string{"/usr/bin/socat"}, "socat", "socat binary not found at /usr/bin/socat")
	if err != nil {
		return err
	}
	wanted, orphans := expandForwardProtocols(s.Protocol), []string(nil)
	for _, p := range [2]string{"tcp", "udp"} {
		if !slices.Contains(wanted, p) {
			processSupervisor.stop(socatProcessName(s.ListenPort, p))
			reclaimOrphanedKindPortLanes("socat", s.ListenPort, []string{p}, "apply-socat-drop-lane:"+itoa(s.ListenPort))
		} else if !processSupervisor.isActive(socatProcessName(s.ListenPort, p)) {
			orphans = append(orphans, p)
		}
	}
	reclaimOrphanedKindPortLanes("socat", s.ListenPort, orphans, "apply-socat-lanes:"+itoa(s.ListenPort))
	v6 := (s.BindIP != "" && isIPv6Host(s.BindIP)) || (s.BindIP == "" && hostSupportsIPv6Fn())
	if err := startSocatLanes(processSupervisor, s, bin, wanted, v6); err != nil {
		return err
	}
	markSocatPortOwned(s.ListenPort)
	return nil
}

func startSocatLanes(sup *managedProcessSupervisor, s PortForwardSpec, bin string, wanted []string, v6 bool) error {
	bind, v6opt, ver := "", "", "4"
	if v6 {
		ver = "6"
	}
	if s.BindIP != "" {
		if v6 {
			bind = ",bind=[" + s.BindIP + "]"
		} else {
			bind = ",bind=" + s.BindIP
		}
	} else if v6 {
		v6opt = ",ipv6only=0"
	}
	var started []string
	for _, p := range wanted {
		name := socatProcessName(s.ListenPort, p)
		wasActive := sup.isActive(name)
		u, limitOpt := "TCP", ",backlog=1024"
		if p == "udp" {
			u, limitOpt = "UDP", ",max-children=1024"
		}
		listen := fmt.Sprintf("%s%s-LISTEN:%d%s,fork,reuseaddr%s%s", u, ver, s.ListenPort, bind, limitOpt, v6opt)
		dst := fmt.Sprintf("%s:%s:%d", u, s.TargetHost, s.TargetPort)
		if isIPv6Host(s.TargetHost) {
			dst = fmt.Sprintf("%s6:[%s]:%d", u, s.TargetHost, s.TargetPort)
		}
		args := []string{listen, dst}
		if p == "udp" {
			args = []string{"-T", "60", listen, dst}
		}
		if err := sup.startOrUpdate(name, bin, args, sha256Hex([]byte(strings.Join(args, "\x00")))); err != nil {
			for i := len(started) - 1; i >= 0; i-- {
				sup.stop(started[i])
			}
			return err
		}
		if !wasActive {
			started = append(started, name)
		}
	}
	return nil
}

func removeSocatForward(port int, proto string, reclaim bool) {
	if !validActionPort(port) {
		return
	}
	lanes := expandForwardProtocols(proto)
	for _, p := range lanes {
		processSupervisor.stop(socatProcessName(port, p))
	}
	if reclaim {
		reclaimOrphanedKindPortLanes("socat", port, lanes, "remove-socat:"+itoa(port))
	}
	if !processSupervisor.isActive(socatProcessName(port, "tcp")) && !processSupervisor.isActive(socatProcessName(port, "udp")) {
		unmarkSocatPortOwned(port)
	}
}

// Complete Teardown for Structured AgentUninstall.
func removeManagedUninstallDir(raw string) {
	clean := filepath.Clean(strings.TrimSpace(raw))
	if strings.TrimSpace(raw) != "" && clean != "." && clean != "/" && filepath.IsAbs(clean) && (strings.HasPrefix(filepath.Base(clean), "justforward") || slices.Contains(strings.Split(filepath.ToSlash(clean), "/"), "justforward")) {
		_ = os.RemoveAll(clean)
	}
}

func teardownAllManagedForwarding() {
	beginAgentShutdown()
	stopActionWorkersAndWait(5 * time.Second)
	processSupervisor.stopAll()
	realmRt.mu.Lock()
	realmRt.endpoints = map[string]PortForwardSpec{}
	realmRt.mu.Unlock()
	stopAllProtocolGuards()
	reclaimAllOrphanedManagedProcesses("agent-uninstall-teardown")
	stopAllFailoverProxies()
	shutdownIperf3Server("Agent 卸载中，已停止 iperf3 服务端")
	stopAllLinkSpeedSessions()
	for _, tbl := range []string{nftForwardTableName, nftProcessTrafficTableName, connectionLimitTable} {
		_, _ = nftExec("delete", "table", "inet", tbl)
	}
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
	for _, dir := range teardownManagedDirs {
		removeManagedUninstallDir(resolveUninstallPath(dir))
	}
}

func drainManagedMap[K comparable, V any](mu *sync.Mutex, closed *bool, m map[K]V) []V {
	mu.Lock()
	*closed = true
	vals := slices.Collect(maps.Values(m))
	clear(m)
	mu.Unlock()
	return vals
}

func stopAllProtocolGuards() {
	_ = advanceProtocolGuardSyncWaiter("", nil)
	guards := drainManagedMap(&protocolGuardMu, &protocolGuardsClosed, protocolGuards)
	stopRustDataplane()
	for _, g := range guards {
		if g != nil {
			g.close()
		}
	}
}

func stopAllFailoverProxies() {
	failoverControlMu.Lock()
	defer failoverControlMu.Unlock()
	for _, p := range drainManagedMap(&failoverMu, &failoverProxiesClosed, failoverProxies) {
		if p != nil {
			p.stop()
		}
	}
}
