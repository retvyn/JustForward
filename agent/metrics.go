package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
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

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

const (
	tcpingRuleBatchSize, tcpingMaxConcurrency, tcpingTCPProbeCount, tcpingPingProbeCount = 24, 16, 3, 5
	tcpingProbeTimeout, networkTargetDNSTTL, networkTargetDNSFailureTTL                  = 2 * time.Second, 30 * time.Second, 5 * time.Second
	networkTargetDNSCacheMaxEntries, tcpingCounterCapacity, tcpingCounterMax             = 1024, 32768, 1_000_000_000
	maxTrafficPrevCacheEntries, maxForwardGroupHealthStates                              = 8192, 4096
	activeTrafficReportEvery, steadyTrafficReportEvery, idleHostTrafficReportEvery       = 10 * time.Second, 30 * time.Second, 5 * time.Minute
	pendingTrafficReportFile, trafficReportIdentityFile, trafficPrevSnapshotFile         = "traffic_report.pending", "traffic_report.identity", "traffic_prev_snapshot.json"
	trafficConnectionSourceConntrack, trafficConnectionSourceProcessNFT                  = "conntrack-snapshot-v1", "process-nft-v1"
	trafficConnectionSourceProcessIptables, trafficSourceGostNative                      = "process-iptables-v1", "gost-native-v1"
	trafficSourceGuardNative, trafficSourceJustForwardNative                             = "guard-native-v1", "justforward-native-v1"
	tcpingSteadyReportEvery, tcpingTunnelReportEvery, tcpingHealthReportEvery            = 5 * time.Minute, time.Minute, time.Minute
	tcpingReportStateTTL, forwardGroupHealthDecisionTTL                                  = 30 * time.Minute, 30 * time.Minute
)

var (
	agentStateDir, trafficStateDir = "/var/lib/justforward-agent", "/var/lib/justforward-agent"
	lookupNetworkTargetIPs         = net.DefaultResolver.LookupIPAddr
	strictHostTrafficReporting     atomic.Bool
	lastRuleTrafficReportAt        time.Time
	lastHostTrafficReportAt        time.Time
	trafficPrevMu                  sync.Mutex
	trafficPrevCache               = map[string]trafficPrevState{}
	trafficPrevLoadedDir           string
	metricsRuntime                 = struct {
		tcpingCollectRunning        int32
		tcpingProbeRunning          atomic.Bool
		trafficLocalSnapshotRunning atomic.Bool
		trafficStateDirectoryDirty  atomic.Bool
		activeTrafficReportNanos    atomic.Int64
		trafficReportSequence       atomic.Uint64
		tcpingReportGate            *tcpingReportGate
		forwardGroupHealthDecisions *forwardGroupHealthDecisionGate
		systemPingSlots             chan struct{}
		tcpingCursorMu              sync.Mutex
		tcpingRuleCursor            int
		tcpingTunnelCursor          int
		tcpingForwardGroupCursor    int
		conntrackFlowMu             sync.Mutex
		conntrackFlowsByPort        map[uint16]map[conntrackTupleKey]struct{}
		conntrackTotalsByPort       map[uint16]uint64
		conntrackScanBuf            []byte
		freshProcessConnMu          sync.Mutex
		freshProcessConnRule        map[string]int
		dnsMu                       sync.Mutex
		dnsCache                    map[string]networkTargetDNSCacheEntry
		dnsCalls                    map[string]*networkTargetDNSCall
	}{
		tcpingReportGate:            newTCPingReportGate(),
		forwardGroupHealthDecisions: &forwardGroupHealthDecisionGate{states: map[string]forwardGroupHealthDecisionState{}},
		systemPingSlots:             make(chan struct{}, 8),
	}
)

type conntrackTupleKey struct {
	proto        uint8
	src, dst     netip.Addr
	sport, dport uint16
}
type networkTargetDNSCacheEntry struct {
	addresses []string
	expiresAt time.Time
}
type networkTargetDNSCall struct {
	done      chan struct{}
	addresses []string
}
type localRuleState struct {
	Port, ForwardType, TargetIP, Protocol string
	RuleID, TunnelID, TargetPort          int
}
type trafficCounters struct{ In, Out, Connections uint64 }
type trafficCounterFamily uint8

const (
	trafficCounterFamilyNone trafficCounterFamily = iota
	trafficCounterFamilyIptables
	trafficCounterFamilyNativeNFT
	trafficCounterFamilyNativeJustForward
	trafficCounterFamilyProcess
	trafficCounterFamilyCount
)

type trafficDiagnosticsSnapshot struct {
	iptablesMarkers, ip6tablesMarkers, nftProcessMarkers map[string]bool
}
type trafficPrevState struct {
	ruleID                            int
	in, out, conns                    uint64
	connSource, byteSource, byteEpoch string
}
type trafficRuleStat struct {
	RuleID      int    `json:"ruleId"`
	BytesIn     uint64 `json:"bytesIn"`
	BytesOut    uint64 `json:"bytesOut"`
	Connections uint64 `json:"connections"`
}
type persistedTrafficBaseline struct {
	Port       string `json:"port"`
	RuleID     int    `json:"ruleId"`
	In         uint64 `json:"in"`
	Out        uint64 `json:"out"`
	Conns      uint64 `json:"conns"`
	ConnSource string `json:"connSource,omitempty"`
	ByteSource string `json:"byteSource,omitempty"`
	ByteEpoch  string `json:"byteEpoch,omitempty"`
}
type persistedTrafficPrevSnapshot struct {
	Version int                                 `json:"v"`
	Ports   map[string]persistedTrafficBaseline `json:"ports"`
}
type pendingTrafficReport struct {
	Payload        map[string]any             `json:"payload"`
	Baselines      []persistedTrafficBaseline `json:"baselines,omitempty"`
	Identity       string                     `json:"identity"`
	HasRuleTraffic bool                       `json:"hasRuleTraffic"`
	HasHostTraffic bool                       `json:"hasHostTraffic"`
	StatCount      int                        `json:"statCount"`
}
type nativeTrafficSample struct {
	counters      trafficCounters
	epoch, source string
}
type agentStateLock struct{ file *os.File }

// Shared command & conntrack helpers.
func runCmdWithInput(timeout time.Duration, bin, input string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	configureKillableCommand(cmd)
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, errors.New(compactShellFailureOutput(out, err, ctx.Err() != nil))
	}
	return out, nil
}

func withConntrackReader(fn func(io.Reader) error) error {
	for _, p := range [2]string{"/proc/net/nf_conntrack", "/proc/net/ip_conntrack"} {
		if f, err := os.Open(p); err == nil {
			defer f.Close()
			return fn(f)
		}
	}
	bin, ok := resolveConntrackExecutable()
	if !ok {
		return errors.New("conntrack unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-L", "-o", "extended")
	configureKillableCommand(cmd)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return errors.New("conntrack start failed")
	}
	if err := cmd.Start(); err != nil {
		_ = pipe.Close()
		return errors.New("conntrack start failed")
	}
	scanErr := fn(pipe)
	if scanErr != nil {
		if cmd.Process != nil {
			_ = killProcessGroupOrProcess(cmd.Process)
		}
		_ = pipe.Close()
	}
	if waitErr := cmd.Wait(); scanErr == nil {
		return waitErr
	}
	return scanErr
}

// Traffic state durability & exclusive lock.
func syncTrafficStateDirectoryAfterMutation(dir string) error {
	metricsRuntime.trafficStateDirectoryDirty.Store(true)
	if err := syncTrafficStateDirectory(dir); err != nil {
		return err
	}
	metricsRuntime.trafficStateDirectoryDirty.Store(false)
	return nil
}

func ensureTrafficStateDirectoryDurable(dir string) error {
	if !metricsRuntime.trafficStateDirectoryDirty.Load() {
		return nil
	}
	return syncTrafficStateDirectoryAfterMutation(dir)
}

func acquireAgentStateLock(stateDir string) (*agentStateLock, error) {
	if stateDir = strings.TrimSpace(stateDir); stateDir == "" {
		return nil, errors.New("Agent state directory is empty")
	}
	if err := os.MkdirAll(stateDir, 0755); err != nil {
		return nil, fmt.Errorf("create Agent state directory: %w", err)
	}
	path := filepath.Join(stateDir, "justforward-agent.lock")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open Agent state lock: %w", err)
	}
	if err := lockAgentStateFile(file); err != nil {
		raw, _ := os.ReadFile(path)
		_ = file.Close()
		if owner := strings.TrimSpace(string(raw)); owner != "" {
			return nil, fmt.Errorf("another JustForward Agent is already using %s (pid %s): %w", stateDir, owner, err)
		}
		return nil, fmt.Errorf("another JustForward Agent is already using %s: %w", stateDir, err)
	}
	lock := &agentStateLock{file: file}
	if err := writeAgentLockPID(file, os.Getpid()); err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("record Agent state lock owner: %w", err)
	}
	return lock, nil
}

func (l *agentStateLock) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	f := l.file
	l.file = nil
	return cmp.Or(unlockAgentStateFile(f), f.Close())
}

// Traffic source & counter accounting helpers.
func isNativeTrafficSource(s string) bool {
	return s == trafficSourceGostNative || s == trafficSourceGuardNative || s == trafficSourceJustForwardNative
}
func isPersistentProcessConnectionSource(s string) bool {
	return s == trafficConnectionSourceProcessNFT || s == trafficConnectionSourceProcessIptables
}
func validTrafficConnectionSource(s string) bool {
	return s == "" || s == trafficConnectionSourceConntrack || isPersistentProcessConnectionSource(s) || isNativeTrafficSource(s)
}
func normalizeTrafficConnectionSource(s string) string {
	if s != "" && validTrafficConnectionSource(s) {
		return s
	}
	return trafficConnectionSourceConntrack
}
func kernelTrafficUnavailable() bool {
	data, err := os.ReadFile("/proc/self/status")
	if runtime.GOOS != "linux" || err != nil {
		return false
	}
	for l := range strings.SplitSeq(string(data), "\n") {
		if v, ok := strings.CutPrefix(l, "CapBnd:"); ok {
			if mask, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64); err == nil && mask&(1<<12) == 0 {
				return true
			}
		}
	}
	return false
}

func markFreshProcessConnectionCounter(port, ruleID int) {
	if port <= 0 || ruleID <= 0 {
		return
	}
	metricsRuntime.freshProcessConnMu.Lock()
	if metricsRuntime.freshProcessConnRule == nil {
		metricsRuntime.freshProcessConnRule = map[string]int{}
	}
	metricsRuntime.freshProcessConnRule[itoa(port)] = ruleID
	metricsRuntime.freshProcessConnMu.Unlock()
}

func freshProcessConnectionCounter(port string, ruleID int) bool {
	metricsRuntime.freshProcessConnMu.Lock()
	defer metricsRuntime.freshProcessConnMu.Unlock()
	return ruleID > 0 && metricsRuntime.freshProcessConnRule[port] == ruleID
}

func clearFreshProcessConnectionCounter(port string, ruleID int) {
	metricsRuntime.freshProcessConnMu.Lock()
	if ruleID <= 0 || metricsRuntime.freshProcessConnRule[port] == ruleID {
		delete(metricsRuntime.freshProcessConnRule, port)
	}
	metricsRuntime.freshProcessConnMu.Unlock()
}

func trafficCounterFamilyForForwardType(ft string) trafficCounterFamily {
	n := strings.ToLower(strings.TrimSpace(ft))
	switch {
	case n == "justforward":
		return trafficCounterFamilyNativeJustForward
	case strings.HasPrefix(n, "justforward-") || n == "gost-tunnel" || strings.HasPrefix(n, "gost-tunnel-"):
		return trafficCounterFamilyNone
	case n == "nftables":
		return trafficCounterFamilyNativeNFT
	case n == "iptables":
		return trafficCounterFamilyIptables
	}
	return trafficCounterFamilyProcess
}

func shouldCollectRuleTraffic(s localRuleState) bool {
	return s.RuleID > 0 && atoi(s.Port) > 0 && trafficCounterFamilyForForwardType(s.ForwardType) != trafficCounterFamilyNone
}

func hasCompleteProcessLayout(s localRuleState, markers map[string]bool, suffixes ...string) bool {
	if s.Port == "" {
		return false
	}
	for _, p := range runtimeProtocols(s.Protocol) {
		for _, suf := range suffixes {
			if !markers[s.Port+":"+p+":"+suf] {
				return false
			}
		}
	}
	return true
}

func processConnectionCounterSource(s localRuleState, d trafficDiagnosticsSnapshot) string {
	if trafficCounterFamilyForForwardType(s.ForwardType) != trafficCounterFamilyProcess {
		return ""
	}
	if hasCompleteProcessLayout(s, d.nftProcessMarkers, "in", "out") {
		if hasCompleteProcessLayout(s, d.nftProcessMarkers, "conn") {
			return trafficConnectionSourceProcessNFT
		}
		return ""
	}
	if hasCompleteProcessLayout(s, d.iptablesMarkers, "in", "out", "conn") || hasCompleteProcessLayout(s, d.ip6tablesMarkers, "in", "out", "conn") {
		return trafficConnectionSourceProcessIptables
	}
	return ""
}

func delta(cur, prev uint64) uint64 {
	if cur >= prev {
		return cur - prev
	}
	return cur
}

func trafficByteDeltas(prev trafficPrevState, ruleID int, c trafficCounters, src, epoch string) (uint64, uint64, bool) {
	if prev.ruleID <= 0 || prev.ruleID != ruleID ||
		(prev.byteSource != src && (prev.byteSource != "" || isNativeTrafficSource(src))) ||
		(isNativeTrafficSource(src) && (prev.byteEpoch != epoch || c.In < prev.in || c.Out < prev.out)) {
		return 0, 0, true
	}
	return delta(c.In, prev.in), delta(c.Out, prev.out), false
}

func prepareConnectionCounterBaseline(s localRuleState, prev trafficPrevState, total uint64, src string) (uint64, string, uint64) {
	if prev.ruleID == s.RuleID && isNativeTrafficSource(prev.connSource) && prev.connSource != src {
		return total, src, total
	}
	if trafficCounterFamilyForForwardType(s.ForwardType) == trafficCounterFamilyProcess && isPersistentProcessConnectionSource(prev.connSource) && src == trafficConnectionSourceConntrack {
		return prev.conns, prev.connSource, prev.conns
	}
	fresh := isPersistentProcessConnectionSource(src) && freshProcessConnectionCounter(s.Port, s.RuleID)
	prevTotal := prev.conns
	if fresh {
		prevTotal = 0
	} else if prev.ruleID > 0 && prev.ruleID == s.RuleID && prev.connSource != "" && prev.connSource != src {
		if prev.connSource == trafficConnectionSourceConntrack && isPersistentProcessConnectionSource(src) {
			prevTotal = 0
		} else {
			prevTotal = total
		}
	}
	return total, src, prevTotal
}

// Native GOST & Guard traffic snapshots.
func parseGostTrafficSnapshot(data []byte, states []localRuleState, runtimeEpoch string) (map[string]nativeTrafficSample, error) {
	return parseGostTrafficSnapshotWithGuards(data, states, runtimeEpoch, activeAgentGuardRules())
}

func parseGostTrafficSnapshotWithGuards(data []byte, states []localRuleState, runtimeEpoch string, guards []guardRule) (map[string]nativeTrafficSample, error) {
	var cfg struct {
		Services []struct {
			Name, Addr string
			Metadata   struct {
				EnableStats  bool `json:"enableStats"`
				ResetTraffic bool `json:"observer.resetTraffic"`
			} `json:"metadata"`
			Listener struct{ Type string } `json:"listener"`
			Status   *struct {
				CreateTime int64                                                 `json:"createTime"`
				State      string                                                `json:"state"`
				Stats      *struct{ InputBytes, OutputBytes, TotalConns uint64 } `json:"stats"`
			} `json:"status"`
		} `json:"services"`
	}
	if json.Unmarshal(data, &cfg) != nil {
		return nil, errors.New("invalid GOST traffic snapshot")
	}
	svcs, dups := make(map[string]int, len(cfg.Services)), map[string]bool{}
	for i, s := range cfg.Services {
		_, dups[s.Name] = svcs[s.Name]
		svcs[s.Name] = i
	}
	guardedGostTCPPort := func(ruleID int, listenPort string, host, port string) bool {
		if iptablesAgentAddress(host) != "127.0.0.1" {
			return false
		}
		lp, bp := atoi(listenPort), atoi(port)
		for _, g := range guards {
			if g.RuleID == ruleID && g.ListenPort == lp && g.BackendPort == bp && strings.EqualFold(strings.TrimSpace(g.BackendForwardType), "gost") && guardTCPEnabled(g) {
				return true
			}
		}
		return false
	}
	out := map[string]nativeTrafficSample{}
	for _, st := range states {
		if !strings.EqualFold(strings.TrimSpace(st.ForwardType), "gost") || !shouldCollectRuleTraffic(st) {
			continue
		}
		sample, epoch, complete := nativeTrafficSample{source: trafficSourceGostNative}, runtimeEpoch, true
		for _, proto := range runtimeProtocols(st.Protocol) {
			name := fmt.Sprintf("jf-%d-%s", st.RuleID, proto)
			idx, ok := svcs[name]
			if !ok || dups[name] {
				complete = false
				break
			}
			svc := cfg.Services[idx]
			host, port, err := net.SplitHostPort(svc.Addr)
			portMatch := err == nil && (port == st.Port || (proto == "tcp" && guardedGostTCPPort(st.RuleID, st.Port, host, port)))
			if !portMatch || svc.Listener.Type != proto || !svc.Metadata.EnableStats || svc.Metadata.ResetTraffic ||
				svc.Status == nil || svc.Status.Stats == nil || svc.Status.CreateTime <= 0 || (svc.Status.State != "running" && svc.Status.State != "ready") {
				complete = false
				break
			}
			s2 := svc.Status.Stats
			if ^uint64(0)-sample.counters.In < s2.InputBytes || ^uint64(0)-sample.counters.Out < s2.OutputBytes || ^uint64(0)-sample.counters.Connections < s2.TotalConns {
				complete = false
				break
			}
			sample.counters.In += s2.InputBytes
			sample.counters.Out += s2.OutputBytes
			sample.counters.Connections += s2.TotalConns
			epoch += ":" + name + ":" + strconv.FormatInt(svc.Status.CreateTime, 10)
		}
		if complete {
			sample.epoch = sha256Hex([]byte(epoch))
			out[st.Port] = sample
		}
	}
	return out, nil
}

func gostNativeTrafficSnapshot(states []localRuleState) map[string]nativeTrafficSample {
	if !slices.ContainsFunc(states, func(s localRuleState) bool { return strings.EqualFold(strings.TrimSpace(s.ForwardType), "gost") }) {
		return nil
	}
	sock := gostAPIDir + "/" + runtimeServiceName + ".sock"
	info, err := os.Stat(sock)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return nil
	}
	api, closeIdle := localGostAPI(sock)
	defer closeIdle()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	data, err := api.request(ctx, "GET", "/service-stats", nil)
	if err != nil {
		var apiErr *unixAPIError
		if errors.As(err, &apiErr) && apiErr.status == http.StatusNotFound {
			data, err = api.request(ctx, "GET", "", nil)
		}
	}
	if err == nil {
		samples, _ := parseGostTrafficSnapshot(data, states, strconv.FormatInt(info.ModTime().UnixNano(), 10))
		return samples
	}
	return nil
}

func guardNativeTrafficSnapshot(states []localRuleState) map[string]nativeTrafficSample {
	return guardNativeTrafficSnapshotWithDP(states, nil)
}

func guardNativeTrafficSnapshotWithDP(states []localRuleState, preFetchedDP map[string]nativeTrafficSample) map[string]nativeTrafficSample {
	if !slices.ContainsFunc(states, func(s localRuleState) bool { return strings.EqualFold(strings.TrimSpace(s.ForwardType), "guard") }) {
		return nil
	}
	if preFetchedDP == nil {
		preFetchedDP = rustDataplane.trafficSnapshot(states)
	}
	out := map[string]nativeTrafficSample{}
	protocolGuardMu.Lock()
	for _, st := range states {
		if strings.EqualFold(strings.TrimSpace(st.ForwardType), "guard") {
			if dp, ok := preFetchedDP[st.Port]; ok {
				out[st.Port] = dp
			}
			if srv := protocolGuards[gid(st.RuleID, atoi(st.Port))]; srv != nil && !isChannelClosed(srv.done) && srv.trafficEpoch != "" && normalizeRuntimeProtocol(srv.rule.Protocol) == normalizeRuntimeProtocol(st.Protocol) {
				out[st.Port] = nativeTrafficSample{trafficCounters{srv.trafficIn.Load(), srv.trafficOut.Load(), srv.trafficConns.Load()}, srv.trafficEpoch, trafficSourceGuardNative}
			}
		}
	}
	protocolGuardMu.Unlock()
	return out
}

func goProtocolGuardTrafficSnapshotForJustForward(states []localRuleState) map[string]nativeTrafficSample {
	if len(states) == 0 {
		return nil
	}
	var out map[string]nativeTrafficSample
	protocolGuardMu.Lock()
	for _, st := range states {
		if !strings.EqualFold(strings.TrimSpace(st.ForwardType), "justforward") {
			continue
		}
		if srv := protocolGuards[gid(st.RuleID, atoi(st.Port))]; srv != nil && !isChannelClosed(srv.done) && srv.trafficEpoch != "" && runtimeProtocolsOverlap(srv.rule.Protocol, st.Protocol) {
			if out == nil {
				out = make(map[string]nativeTrafficSample, len(states))
			}
			out[st.Port] = nativeTrafficSample{
				counters: trafficCounters{srv.trafficIn.Load(), srv.trafficOut.Load(), srv.trafficConns.Load()},
				epoch:    srv.trafficEpoch,
				source:   trafficSourceGuardNative,
			}
		}
	}
	protocolGuardMu.Unlock()
	return out
}

func mergeUserspaceDataplaneTrafficSamples(rustSamples, goSamples map[string]nativeTrafficSample) map[string]nativeTrafficSample {
	if len(goSamples) == 0 {
		return rustSamples
	}
	if len(rustSamples) == 0 {
		return goSamples
	}
	merged := make(map[string]nativeTrafficSample, len(rustSamples)+len(goSamples))
	for port, sample := range rustSamples {
		merged[port] = sample
	}
	for port, sample := range goSamples {
		if _, exists := merged[port]; !exists {
			merged[port] = sample
		}
	}
	return merged
}

func collectNativeTrafficSamples(states []localRuleState) map[string]nativeTrafficSample {
	out := gostNativeTrafficSnapshot(states)
	dpSamples := rustDataplane.trafficSnapshot(states)
	if dpSamples == nil {
		dpSamples = map[string]nativeTrafficSample{}
	}
	for port, sample := range guardNativeTrafficSnapshotWithDP(states, dpSamples) {
		if out == nil {
			out = map[string]nativeTrafficSample{}
		}
		if _, covered := out[port]; !covered {
			out[port] = sample
		}
	}
	for port, sample := range justforwardNativeTrafficSnapshotWithDP(states, dpSamples) {
		if out == nil {
			out = map[string]nativeTrafficSample{}
		}
		out[port] = sample
	}
	return out
}

// Durable single-snapshot traffic baseline checkpointing (G3: 1 atomic fsync+rename per commit).
func newTrafficReportID() string {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err == nil {
		return "agent-" + hex.EncodeToString(nonce[:])
	}
	return fmt.Sprintf("agent-%x-%x", time.Now().UnixNano(), metricsRuntime.trafficReportSequence.Add(1))
}
func pendingTrafficReportPath() string {
	return filepath.Join(trafficStateDir, pendingTrafficReportFile)
}
func writeTrafficStateFile(path string, data []byte, mode os.FileMode) error {
	if err := ensureTrafficStateDirectoryDurable(trafficStateDir); err != nil {
		return err
	}
	tmp, err := writeTempFile(trafficStateDir, ".traffic-state-*", data, 0755, mode, true)
	if err != nil {
		return err
	}
	if err = replaceTrafficStateFile(tmp, path, trafficStateDir); err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

func clearTrafficBaselinesForIdentityChange() error {
	if err := ensureTrafficStateDirectoryDurable(trafficStateDir); err != nil {
		return err
	}
	if files, err := os.ReadDir(trafficStateDir); err == nil {
		for _, f := range files {
			n := f.Name()
			if n == trafficPrevSnapshotFile || (strings.HasPrefix(n, "traffic_") && strings.HasSuffix(n, ".prev")) || strings.HasPrefix(n, ".traffic-state-") {
				if err := removeTrafficStateFile(filepath.Join(trafficStateDir, n), trafficStateDir); err != nil {
					return err
				}
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := removeTrafficStateFile(pendingTrafficReportPath(), trafficStateDir); err != nil {
		return err
	}
	trafficPrevMu.Lock()
	clear(trafficPrevCache)
	trafficPrevLoadedDir = ""
	trafficPrevMu.Unlock()
	metricsRuntime.conntrackFlowMu.Lock()
	clear(metricsRuntime.conntrackFlowsByPort)
	clear(metricsRuntime.conntrackTotalsByPort)
	metricsRuntime.conntrackFlowMu.Unlock()
	metricsRuntime.freshProcessConnMu.Lock()
	clear(metricsRuntime.freshProcessConnRule)
	metricsRuntime.freshProcessConnMu.Unlock()
	lastRuleTrafficReportAt, lastHostTrafficReportAt = time.Time{}, time.Time{}
	return nil
}

func validatePendingTrafficReport(r pendingTrafficReport) error {
	if d, err := hex.DecodeString(r.Identity); err != nil || len(d) != sha256.Size || r.Identity != strings.ToLower(r.Identity) {
		return errors.New("traffic report identity is invalid")
	}
	rid, ok1 := r.Payload["reportId"].(string)
	pid, ok2 := r.Payload["reportProducerId"].(string)
	if !ok1 || rid == "" || len(rid) > 128 || !ok2 || pid != "agent-"+strings.TrimSpace(r.Identity) ||
		r.StatCount != len(r.Baselines) || r.HasRuleTraffic != (r.StatCount > 0) || (r.StatCount == 0 && !r.HasHostTraffic) {
		return errors.New("traffic report metadata invalid")
	}
	ports := make(map[string]bool, len(r.Baselines))
	for _, b := range r.Baselines {
		var byteOK bool
		if isNativeTrafficSource(b.ByteSource) {
			d, err := hex.DecodeString(b.ByteEpoch)
			byteOK = err == nil && len(d) == sha256.Size
		} else {
			byteOK = (b.ByteSource == "" || b.ByteSource == "native-nft-v1" || b.ByteSource == "iptables-v1" || isPersistentProcessConnectionSource(b.ByteSource)) && b.ByteEpoch == ""
		}
		if p, err := strconv.Atoi(b.Port); err != nil || !validActionPort(p) || itoa(p) != b.Port || ports[b.Port] || b.RuleID <= 0 || !validTrafficConnectionSource(b.ConnSource) || !byteOK {
			return fmt.Errorf("traffic report baseline invalid port=%s", b.Port)
		}
		ports[b.Port] = true
	}
	return nil
}

func loadPendingTrafficReport(expectedID string) (r pendingTrafficReport, ok bool, err error) {
	if err = ensureTrafficStateDirectoryDurable(trafficStateDir); err != nil {
		return
	}
	path := pendingTrafficReportPath()
	raw, rerr := os.ReadFile(path)
	if rerr != nil {
		if os.IsNotExist(rerr) {
			return r, false, nil
		}
		return r, false, rerr
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if derr := cmp.Or(dec.Decode(&r), validatePendingTrafficReport(r)); derr != nil {
		logRateLimited("traffic-pending-corrupt", agentReportLogInterval, "discarding corrupt pending traffic report %s: %v", path, derr)
		return pendingTrafficReport{}, false, removeTrafficStateFile(path, trafficStateDir)
	}
	if expectedID != "" && r.Identity != expectedID {
		return pendingTrafficReport{}, false, clearTrafficBaselinesForIdentityChange()
	}
	return r, true, nil
}

func parseLegacyTrafficPrevFile(raw []byte) trafficPrevState {
	ls := strings.Split(strings.TrimSpace(string(raw)), "\n")
	get := func(i int) string {
		if i < len(ls) {
			return strings.TrimSpace(ls[i])
		}
		return ""
	}
	u := func(i int) uint64 { v, _ := strconv.ParseUint(get(i), 10, 64); return v }
	if len(ls) >= 3 {
		return trafficPrevState{atoi(get(0)), u(1), u(2), u(3), normalizeTrafficConnectionSource(get(4)), get(5), get(6)}
	}
	if len(ls) == 2 {
		return trafficPrevState{in: u(0), out: u(1), connSource: trafficConnectionSourceConntrack}
	}
	return trafficPrevState{}
}

func ensureTrafficPrevLoadedLocked() {
	dir := filepath.Clean(strings.TrimSpace(trafficStateDir))
	if dir == "" || dir == "." || trafficPrevLoadedDir == dir {
		return
	}
	trafficPrevLoadedDir = dir
	if raw, err := os.ReadFile(filepath.Join(dir, trafficPrevSnapshotFile)); err == nil && len(raw) > 0 {
		var snap persistedTrafficPrevSnapshot
		if json.Unmarshal(raw, &snap) == nil {
			for port, b := range snap.Ports {
				if _, exists := trafficPrevCache[port]; !exists {
					trafficPrevCache[port] = trafficPrevState{b.RuleID, b.In, b.Out, b.Conns, normalizeTrafficConnectionSource(b.ConnSource), b.ByteSource, b.ByteEpoch}
				}
			}
		}
	}
	for _, e := range readDir(dir) {
		if port, ok := cutAffix(e.Name(), "traffic_", ".prev"); ok && !e.IsDir() {
			if _, exists := trafficPrevCache[port]; !exists {
				if raw, rerr := os.ReadFile(filepath.Join(dir, e.Name())); rerr == nil {
					trafficPrevCache[port] = parseLegacyTrafficPrevFile(raw)
				}
			}
		}
	}
}

func setTrafficPrevEntryLocked(port string, next trafficPrevState) bool {
	next.connSource = normalizeTrafficConnectionSource(next.connSource)
	if prev, ok := trafficPrevCache[port]; ok && prev == next {
		return false
	}
	if _, ok := trafficPrevCache[port]; !ok && len(trafficPrevCache) >= maxTrafficPrevCacheEntries {
		clear(trafficPrevCache)
	}
	trafficPrevCache[port] = next
	return true
}

func marshalTrafficPrevSnapshotLocked() ([]byte, error) {
	ports := make(map[string]persistedTrafficBaseline, len(trafficPrevCache))
	for port, st := range trafficPrevCache {
		if st.ruleID > 0 || st.in != 0 || st.out != 0 || st.conns != 0 {
			ports[port] = persistedTrafficBaseline{port, st.ruleID, st.in, st.out, st.conns, normalizeTrafficConnectionSource(st.connSource), st.byteSource, st.byteEpoch}
		}
	}
	return json.Marshal(persistedTrafficPrevSnapshot{Version: 1, Ports: ports})
}

func commitTrafficPrevStates(entries []persistedTrafficBaseline) error {
	if len(entries) == 0 {
		return nil
	}
	changed := false
	trafficPrevMu.Lock()
	ensureTrafficPrevLoadedLocked()
	for _, b := range entries {
		if setTrafficPrevEntryLocked(b.Port, trafficPrevState{b.RuleID, b.In, b.Out, b.Conns, b.ConnSource, b.ByteSource, b.ByteEpoch}) {
			changed = true
		}
	}
	var raw []byte
	var err error
	if changed {
		raw, err = marshalTrafficPrevSnapshotLocked()
	}
	trafficPrevMu.Unlock()
	if err != nil {
		return err
	}
	if changed {
		if err := writeTrafficStateFile(filepath.Join(trafficStateDir, trafficPrevSnapshotFile), raw, 0644); err != nil {
			return err
		}
	}
	for _, b := range entries {
		if isPersistentProcessConnectionSource(normalizeTrafficConnectionSource(b.ConnSource)) {
			clearFreshProcessConnectionCounter(b.Port, b.RuleID)
		}
	}
	return nil
}

func completePendingTrafficReport(r pendingTrafficReport) error {
	if err := cmp.Or(ensureTrafficStateDirectoryDurable(trafficStateDir), validatePendingTrafficReport(r)); err != nil {
		return err
	}
	var updated []persistedTrafficBaseline
	for _, b := range r.Baselines {
		path := filepath.Join(trafficStateDir, "port_"+b.Port+".rule")
		curRID, ok := readRuleIDFile(path)
		if !ok {
			if _, serr := os.Stat(path); serr != nil && !os.IsNotExist(serr) {
				return serr
			}
			continue
		}
		if curRID <= 0 {
			logRateLimited("traffic-port-rule-corrupt:"+b.Port, agentReportLogInterval, "skipping baseline update for corrupt port_%s.rule during pending traffic commit", b.Port)
		} else if curRID == b.RuleID {
			updated = append(updated, b)
		}
	}
	if err := commitTrafficPrevStates(updated); err != nil {
		return err
	}
	if err := removeTrafficStateFile(pendingTrafficReportPath(), trafficStateDir); err != nil {
		return err
	}
	now := time.Now()
	if r.HasRuleTraffic {
		lastRuleTrafficReportAt = now
	}
	if r.HasHostTraffic {
		lastHostTrafficReportAt = now
	}
	return nil
}

func readPrevState(port string) trafficPrevState {
	trafficPrevMu.Lock()
	ensureTrafficPrevLoadedLocked()
	st, cached := trafficPrevCache[port]
	trafficPrevMu.Unlock()
	if cached {
		return st
	}
	if raw, err := os.ReadFile(filepath.Join(trafficStateDir, "traffic_"+port+".prev")); err == nil {
		st = parseLegacyTrafficPrevFile(raw)
	}
	trafficPrevMu.Lock()
	setTrafficPrevEntryLocked(port, st)
	trafficPrevMu.Unlock()
	return st
}

func writePrevState(port string, next trafficPrevState) error {
	return commitTrafficPrevStates([]persistedTrafficBaseline{{port, next.ruleID, next.in, next.out, next.conns, next.connSource, next.byteSource, next.byteEpoch}})
}

func invalidateTrafficPrev(port string) {
	trafficPrevMu.Lock()
	delete(trafficPrevCache, port)
	trafficPrevMu.Unlock()
}

// Traffic collection scheduling and kernel/conntrack snapshots.
func configuredActiveTrafficReportInterval() time.Duration {
	if d := time.Duration(metricsRuntime.activeTrafficReportNanos.Load()); d >= activeTrafficReportEvery && d <= steadyTrafficReportEvery {
		return d
	}
	return activeTrafficReportEvery
}

func setActiveTrafficReportIntervalSeconds(seconds int) {
	if seconds <= 0 {
		return
	}
	iv := min(max(time.Duration(seconds)*time.Second, activeTrafficReportEvery), steadyTrafficReportEvery)
	prev := configuredActiveTrafficReportInterval()
	metricsRuntime.activeTrafficReportNanos.Store(int64(iv))
	if iv < prev {
		trafficCollectRt.mu.Lock()
		trafficCollectRt.nextInterval = min(trafficCollectRt.nextInterval, iv)
		trafficCollectRt.mu.Unlock()
		wakeAgentMetricsScheduler()
	}
}

func hostTrafficReportInterval() time.Duration {
	if strictHostTrafficReporting.Load() {
		return steadyTrafficReportEvery
	}
	return idleHostTrafficReportEvery
}

func setStrictHostTrafficReporting(enabled bool) {
	if prev := strictHostTrafficReporting.Swap(enabled); enabled && !prev {
		trafficCollectRt.mu.Lock()
		trafficCollectRt.nextInterval = min(trafficCollectRt.nextInterval, steadyTrafficReportEvery)
		trafficCollectRt.mu.Unlock()
		wakeAgentMetricsScheduler()
	}
}

func trafficCollectBackoffInterval(base, elapsed time.Duration) time.Duration {
	if base >= idleHostTrafficReportEvery {
		return base
	}
	mult := time.Duration(1)
	if elapsed >= 5*time.Second {
		mult = 3
	} else if elapsed >= 2*time.Second {
		mult = 2
	}
	return min(max(base*mult, trafficCollectInterval), trafficCollectMaxInterval)
}

func scheduleTrafficCollection(cfg Config) bool {
	if agentShuttingDown.Load() || agentSuperseded.Load() {
		return false
	}
	now, started := time.Now(), false
	trafficCollectRt.mu.Lock()
	if !trafficCollectRt.running && (trafficCollectRt.lastAt.IsZero() || now.Sub(trafficCollectRt.lastAt) >= trafficCollectRt.nextInterval) && atomic.LoadInt64(&actionPendingCount) == 0 {
		trafficCollectRt.running, trafficCollectRt.lastAt, started = true, now, true
	}
	trafficCollectRt.mu.Unlock()
	if started {
		go func() {
			next := collectTraffic(cfg)
			trafficCollectRt.mu.Lock()
			trafficCollectRt.nextInterval, trafficCollectRt.lastAt, trafficCollectRt.running = next, time.Now(), false
			trafficCollectRt.mu.Unlock()
		}()
	}
	return started
}

func prioritizeTrafficCollectionForRules(n int) {
	if n <= 0 {
		return
	}
	trafficCollectRt.mu.Lock()
	if trafficCollectRt.nextInterval >= idleHostTrafficReportEvery {
		trafficCollectRt.lastAt, trafficCollectRt.nextInterval = time.Time{}, trafficCollectInterval
	}
	trafficCollectRt.mu.Unlock()
}

func postAndCompleteTrafficReport(cfg Config, panelURL string, pending pendingTrafficReport) {
	resp := map[string]any{}
	if err := postToPanelURL(cfg, panelURL, "/api/agent/traffic", pending.Payload, &resp); err != nil {
		logAgentCommError("traffic-report", err)
		return
	}
	if sec, ok := resp["trafficReportInterval"].(float64); ok {
		setActiveTrafficReportIntervalSeconds(int(sec))
	}
	if err := completePendingTrafficReport(pending); err != nil {
		logRateLimited("traffic-report-complete-failed", agentReportLogInterval, "traffic report baseline commit failed: %v", err)
	}
}

func collectTraffic(cfg Config) time.Duration {
	started := time.Now()
	states := slices.DeleteFunc(readLocalRuleStates(), func(s localRuleState) bool { return !shouldCollectRuleTraffic(s) })
	baseIv := hostTrafficReportInterval()
	if len(states) > 0 {
		base := trafficCollectInterval
		for _, t := range [4][2]int{{500, 15}, {300, 12}, {150, 8}, {50, 5}} {
			if len(states) >= t[0] {
				base = time.Duration(t[1]) * time.Second
				break
			}
		}
		baseIv = max(base, agentPeriodicInterval(configuredActiveTrafficReportInterval(), "traffic"))
	}
	panelURL := currentPanelURL(cfg)
	identity := sha256Hex([]byte(strings.TrimRight(strings.TrimSpace(panelURL), "/") + "\x00" + cfg.Token))
	idPath := filepath.Join(trafficStateDir, trafficReportIdentityFile)
	if err := ensureTrafficStateDirectoryDurable(trafficStateDir); err != nil {
		return trafficCollectBackoffInterval(baseIv, time.Since(started))
	}
	if raw, err := os.ReadFile(idPath); err != nil || strings.TrimSpace(string(raw)) != identity {
		if (err != nil && !os.IsNotExist(err)) || clearTrafficBaselinesForIdentityChange() != nil || writeTrafficStateFile(idPath, []byte(identity+"\n"), 0600) != nil {
			return trafficCollectBackoffInterval(baseIv, time.Since(started))
		}
	}
	if pending, has, err := loadPendingTrafficReport(identity); err != nil || has {
		if has {
			postAndCompleteTrafficReport(cfg, panelURL, pending)
		}
		return trafficCollectBackoffInterval(baseIv, time.Since(started))
	}
	var quietWait time.Duration
	if len(states) > 0 {
		quietWait = waitForFlagQuiet(metricsRuntime.tcpingProbeRunning.Load, 1500*time.Millisecond, 20*time.Millisecond)
	}
	metricsRuntime.trafficLocalSnapshotRunning.Store(true)
	defer metricsRuntime.trafficLocalSnapshotRunning.Store(false)
	stats, baselines, prevDirty := make([]trafficRuleStat, 0, len(states)), make([]persistedTrafficBaseline, 0, len(states)), false
	if len(states) > 0 {
		nativeSamples := collectNativeTrafficSamples(states)
		var need [trafficCounterFamilyCount]bool
		needKernel := false
		for _, s := range states {
			if _, covered := nativeSamples[s.Port]; !covered {
				f := trafficCounterFamilyForForwardType(s.ForwardType)
				need[f], needKernel = true, needKernel || f != trafficCounterFamilyNativeJustForward
			}
		}
		var (
			kernelUnavail bool
			iptCnt        map[string]trafficCounters
			nftCnt        map[int]trafficCounters
			nftProcCnt    map[string]trafficCounters
			diag          trafficDiagnosticsSnapshot
			connTotals    map[uint16]uint64
			missing       map[string]bool
		)
		if needKernel {
			kernelUnavail = kernelTrafficUnavailable()
			if !kernelUnavail {
				if need[trafficCounterFamilyNativeNFT] {
					nftCnt = nftablesCounterSnapshot()
				}
				if need[trafficCounterFamilyProcess] {
					nftProcCnt, diag.nftProcessMarkers = nftProcessCounterSnapshotWithDiagnostics()
				}
				needIpt := need[trafficCounterFamilyIptables] || (need[trafficCounterFamilyProcess] && slices.ContainsFunc(states, func(s localRuleState) bool {
					_, covered := nativeSamples[s.Port]
					return !covered && trafficCounterFamilyForForwardType(s.ForwardType) == trafficCounterFamilyProcess && !hasCompleteProcessLayout(s, diag.nftProcessMarkers, "in", "out")
				}))
				if needIpt {
					var id trafficDiagnosticsSnapshot
					iptCnt, id = iptablesCounterSnapshotWithDiagnostics()
					diag.iptablesMarkers, diag.ip6tablesMarkers = id.iptablesMarkers, id.ip6tablesMarkers
				}
			}
			var kernelStates, ctStates []localRuleState
			for _, s := range states {
				if _, ok := nativeSamples[s.Port]; !ok {
					kernelStates = append(kernelStates, s)
					if !kernelUnavail && processConnectionCounterSource(s, diag) == "" {
						ctStates = append(ctStates, s)
					}
				}
			}
			if !kernelUnavail && len(ctStates) > 0 {
				connTotals = conntrackConnectionsSnapshot(ctStates)
			}
			missing = repairMissingCountingLayouts(kernelStates, diag)
		}
		for _, s := range states {
			ns, native := nativeSamples[s.Port]
			if missing[s.Port] || (kernelUnavail && !native) {
				continue
			}
			var counters trafficCounters
			var byteSrc, byteEpoch string
			if native {
				counters, byteSrc, byteEpoch = ns.counters, ns.source, ns.epoch
			} else {
				switch trafficCounterFamilyForForwardType(s.ForwardType) {
				case trafficCounterFamilyIptables:
					counters, byteSrc = iptCnt[s.Port], "iptables-v1"
				case trafficCounterFamilyNativeNFT:
					counters, byteSrc = nftCnt[s.RuleID], "native-nft-v1"
				case trafficCounterFamilyProcess:
					if hasCompleteProcessLayout(s, diag.nftProcessMarkers, "in", "out") {
						counters, byteSrc = nftProcCnt[s.Port], trafficConnectionSourceProcessNFT
					} else {
						counters, byteSrc = iptCnt[s.Port], trafficConnectionSourceProcessIptables
					}
				}
			}
			prev := readPrevState(s.Port)
			prevConns, initial := prev.conns, prev.ruleID <= 0 || prev.ruleID != s.RuleID
			din, dout, newBase := trafficByteDeltas(prev, s.RuleID, counters, byteSrc, byteEpoch)
			var connTotal uint64
			var connSrc string
			if native {
				connTotal, connSrc = counters.Connections, ns.source
				if newBase || prev.connSource != connSrc || connTotal < prevConns {
					prevConns = connTotal
				}
			} else {
				if connTotal, connSrc = counters.Connections, processConnectionCounterSource(s, diag); connSrc == "" {
					connTotal, connSrc = connTotals[uint16(atoi(s.Port))], trafficConnectionSourceConntrack
				}
				connTotal, connSrc, prevConns = prepareConnectionCounterBaseline(s, prev, connTotal, connSrc)
			}
			dconns := delta(connTotal, prevConns)
			if initial && !(isPersistentProcessConnectionSource(connSrc) && freshProcessConnectionCounter(s.Port, s.RuleID)) {
				dconns = 0
			}
			next := trafficPrevState{s.RuleID, counters.In, counters.Out, connTotal, normalizeTrafficConnectionSource(connSrc), byteSrc, byteEpoch}
			if din > 0 || dout > 0 || dconns > 0 {
				stats = append(stats, trafficRuleStat{s.RuleID, din, dout, dconns})
				baselines = append(baselines, persistedTrafficBaseline{s.Port, next.ruleID, next.in, next.out, next.conns, next.connSource, next.byteSource, next.byteEpoch})
			} else {
				trafficPrevMu.Lock()
				ensureTrafficPrevLoadedLocked()
				if setTrafficPrevEntryLocked(s.Port, next) {
					prevDirty = true
				}
				trafficPrevMu.Unlock()
				if isPersistentProcessConnectionSource(next.connSource) {
					clearFreshProcessConnectionCounter(s.Port, next.ruleID)
				}
			}
		}
		if prevDirty {
			trafficPrevMu.Lock()
			ensureTrafficPrevLoadedLocked()
			raw, err := marshalTrafficPrevSnapshotLocked()
			trafficPrevMu.Unlock()
			if err == nil {
				_ = writeTrafficStateFile(filepath.Join(trafficStateDir, trafficPrevSnapshotFile), raw, 0644)
			}
		}
	}
	now := time.Now()
	repRule := len(stats) > 0 && (lastRuleTrafficReportAt.IsZero() || now.Sub(lastRuleTrafficReportAt) >= agentPeriodicInterval(configuredActiveTrafficReportInterval(), "traffic"))
	var hostTraffic map[string]any
	if repRule || lastHostTrafficReportAt.IsZero() || now.Sub(lastHostTrafficReportAt) >= hostTrafficReportInterval() {
		rx, tx := netInOutBytes()
		hostTraffic = map[string]any{"bytesIn": rx, "bytesOut": tx}
	}
	if repRule || hostTraffic != nil {
		payload := map[string]any{"stats": stats}
		if hbFlags.compactReports.Load() {
			cs := make([][4]uint64, len(stats))
			for i, st := range stats {
				cs[i] = [4]uint64{uint64(st.RuleID), st.BytesIn, st.BytesOut, st.Connections}
			}
			payload = map[string]any{"s": cs}
			if hostTraffic != nil {
				payload["h"] = []any{hostTraffic["bytesIn"], hostTraffic["bytesOut"]}
			}
		} else if hostTraffic != nil {
			payload["hostTraffic"] = hostTraffic
		}
		metricsRuntime.trafficLocalSnapshotRunning.Store(false)
		payload["reportId"], payload["reportProducerId"] = newTrafficReportID(), "agent-"+identity
		pending := pendingTrafficReport{payload, baselines, identity, len(stats) > 0, hostTraffic != nil, len(stats)}
		if validatePendingTrafficReport(pending) == nil {
			if raw, err := json.Marshal(pending); err == nil && writeTrafficStateFile(pendingTrafficReportPath(), raw, 0600) == nil {
				postAndCompleteTrafficReport(cfg, panelURL, pending)
			}
		}
	}
	return trafficCollectBackoffInterval(baseIv, max(time.Since(started)-quietWait, 0))
}

func countingLayoutPresentForTrafficState(s localRuleState, d trafficDiagnosticsSnapshot) bool {
	switch trafficCounterFamilyForForwardType(s.ForwardType) {
	case trafficCounterFamilyIptables:
		t := iptablesAgentAddress(s.TargetIP)
		if net.ParseIP(t) == nil || s.TargetPort <= 0 {
			return true
		}
		if strings.Contains(t, ":") {
			return d.ip6tablesMarkers[s.Port]
		}
		return d.iptablesMarkers[s.Port]
	case trafficCounterFamilyProcess:
		return hasCompleteProcessLayout(s, d.nftProcessMarkers, "in", "out") || hasCompleteProcessLayout(s, d.iptablesMarkers, "in", "out") || hasCompleteProcessLayout(s, d.ip6tablesMarkers, "in", "out")
	}
	return true
}

func repairMissingCountingLayouts(states []localRuleState, d trafficDiagnosticsSnapshot) map[string]bool {
	missing := map[string]bool{}
	for _, s := range states {
		if s.Port == "" {
			continue
		}
		present := countingLayoutPresentForTrafficState(s, d)
		connMiss := trafficCounterFamilyForForwardType(s.ForwardType) == trafficCounterFamilyProcess && present && processConnectionCounterSource(s, d) == ""
		if present && !connMiss {
			continue
		}
		if !present {
			missing[s.Port] = true
		}
		if port := atoi(s.Port); port > 0 && invalidateCountingChainState(s.Port) {
			if connMiss {
				markFreshProcessConnectionCounter(port, s.RuleID)
			}
			ensureCountingChainsIfNeeded(runningRule{RuleID: s.RuleID, SourcePort: port, TargetIP: s.TargetIP, TargetPort: s.TargetPort, Protocol: s.Protocol, ForwardType: s.ForwardType})
		}
	}
	return missing
}

func iptablesCounterSnapshotWithDiagnostics() (map[string]trafficCounters, trafficDiagnosticsSnapshot) {
	byKey := map[string]map[string]uint64{}
	diag := trafficDiagnosticsSnapshot{map[string]bool{}, map[string]bool{}, map[string]bool{}}
	pat := jfStatDirectionRegex()
	for i, markers := range [2]map[string]bool{diag.iptablesMarkers, diag.ip6tablesMarkers} {
		bin, ok := resolveIptablesExecutable(i == 1)
		if !ok {
			continue
		}
		raw, err := commandOutputWithTimeout(5*time.Second, bin, "-w", "5", "-t", "mangle", "-nvxL")
		if err != nil {
			continue
		}
		chain := ""
		for l := range strings.SplitSeq(string(raw), "\n") {
			f := strings.Fields(l)
			if strings.HasPrefix(l, "Chain ") && len(f) >= 2 {
				chain = f[1]
				continue
			}
			if m := pat.FindStringSubmatch(l); len(m) >= 3 && chain != "" {
				port, dir := m[1], m[2]
				markers[port] = true
				if p := nftProcessCounterProtocol(l); p != "" {
					markers[port+":"+p+":"+dir] = true
				}
				col := 1
				if dir == "conn" {
					col = 0
				}
				if len(f) >= 2 {
					if v, err := strconv.ParseUint(f[col], 10, 64); err == nil {
						k := port + ":" + dir
						if byKey[k] == nil {
							byKey[k] = map[string]uint64{}
						}
						byKey[k][chain] += v
					}
				}
			}
		}
	}
	out := map[string]trafficCounters{}
	for k, byChain := range byKey {
		port, dir, _ := strings.Cut(k, ":")
		var mx uint64
		for _, v := range byChain {
			mx = max(mx, v)
		}
		c := out[port]
		switch dir {
		case "in":
			c.In = mx
		case "out":
			c.Out = mx
		default:
			c.Connections = mx
		}
		out[port] = c
	}
	return out, diag
}

func listNftTableLines(table string) []string {
	if bin, ok := resolveNftExecutable(); ok {
		if raw, err := commandOutputWithTimeout(5*time.Second, bin, "-n", "-a", "list", "table", "inet", table); err == nil {
			return strings.Split(string(raw), "\n")
		}
	}
	return nil
}

func nftablesCounterSnapshot() map[int]trafficCounters {
	out, pat := map[int]trafficCounters{}, jfRuleDirectionRegex()
	for _, l := range listNftTableLines(nftForwardTableName) {
		if m := pat.FindStringSubmatch(strings.TrimSpace(l)); len(m) >= 3 {
			if rid := atoi(m[1]); rid > 0 {
				if v, ok := nftCounterValue(l, "bytes"); ok {
					c := out[rid]
					if m[2] == "in" {
						c.In += v
					} else {
						c.Out += v
					}
					out[rid] = c
				}
			}
		}
	}
	return out
}

func nftProcessCounterSnapshotWithDiagnostics() (map[string]trafficCounters, map[string]bool) {
	out, markers, dirs, pat, chain := map[string]trafficCounters{}, map[string]bool{}, map[string]uint8{}, jfStatDirectionRegex(), ""
	for _, l := range listNftTableLines(nftProcessTrafficTableName) {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "chain ") {
			if f := strings.Fields(l); len(f) >= 2 {
				chain = f[1]
			} else {
				chain = ""
			}
			continue
		}
		m := pat.FindStringSubmatch(l)
		if len(m) < 3 {
			continue
		}
		port, dir, proto := m[1], m[2], nftProcessCounterProtocol(l)
		if proto == "" || ((dir == "in" || dir == "conn") && chain != "input") || (dir == "out" && chain != "output") ||
			(dir == "conn" && (!strings.Contains(l, "ct state new") || !strings.Contains(l, "ct status != confirmed"))) {
			continue
		}
		markers[port+":"+proto+":"+dir] = true
		c, field, bit := out[port], "bytes", uint8(4)
		if dir == "conn" {
			field = "packets"
		} else if dir == "in" {
			bit = 1
		} else {
			bit = 2
		}
		if v, ok := nftCounterValue(l, field); ok {
			switch dir {
			case "in":
				c.In += v
			case "out":
				c.Out += v
			default:
				c.Connections += v
			}
		}
		dirs[port], out[port] = dirs[port]|bit, c
	}
	for p, mask := range dirs {
		markers[p] = mask == 7
	}
	return out, markers
}

func nftProcessCounterProtocol(line string) string {
	for _, f := range strings.Fields(line) {
		if f == "tcp" || f == "udp" {
			return f
		}
	}
	return ""
}

func nftCounterValue(line, name string) (uint64, bool) {
	f := strings.Fields(line)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == name {
			if v, err := strconv.ParseUint(f[i+1], 10, 64); err == nil {
				return v, true
			}
		}
	}
	return 0, false
}

// G2: Fused single-pass conntrack [65536]uint8 port bitmap + zero-alloc counter scanner.
func scanConntrackConnectionsBitmap(r io.Reader, portMask *[65536]uint8, scanBuf []byte, cur map[uint16]map[conntrackTupleKey]struct{}) int {
	if len(scanBuf) < 4096 {
		scanBuf = make([]byte, 4096)
	}
	bounded := io.LimitedReader{R: r, N: 8 * 1024 * 1024}
	sc := bufio.NewScanner(&bounded)
	sc.Buffer(scanBuf, 65536)
	matched := 0
	for lines := 0; sc.Scan() && lines < 100000; lines++ {
		if f, ok := scanConntrackLineFiltered(sc.Bytes(), portMask, false); ok {
			bucket := cur[f.dport]
			if bucket == nil {
				bucket = map[conntrackTupleKey]struct{}{}
				cur[f.dport] = bucket
			}
			bucket[conntrackTupleKey{f.proto, f.src, f.dst, f.sport, f.dport}] = struct{}{}
			matched++
		}
	}
	return matched
}

func conntrackConnectionsSnapshot(states []localRuleState) map[uint16]uint64 {
	var portMask [65536]uint8
	var activePorts []uint16
	seenPort := map[uint16]bool{}
	for _, s := range states {
		if p := atoi(s.Port); shouldCollectRuleTraffic(s) && p > 0 {
			up := uint16(p)
			for _, pr := range runtimeProtocols(s.Protocol) {
				if pr == "udp" {
					portMask[up] |= 2
				} else {
					portMask[up] |= 1
				}
			}
			if !seenPort[up] {
				seenPort[up], activePorts = true, append(activePorts, up)
			}
		}
	}
	totals := make(map[uint16]uint64, len(activePorts))
	if len(activePorts) == 0 {
		metricsRuntime.conntrackFlowMu.Lock()
		clear(metricsRuntime.conntrackFlowsByPort)
		clear(metricsRuntime.conntrackTotalsByPort)
		metricsRuntime.conntrackFlowMu.Unlock()
		return totals
	}
	baselines := make(map[uint16]uint64, len(activePorts))
	for _, p := range activePorts {
		baselines[p] = readPrevState(itoa(int(p))).conns
	}
	var ctFile *os.File
	for _, p := range [2]string{"/proc/net/nf_conntrack", "/proc/net/ip_conntrack"} {
		if f, err := os.Open(p); err == nil {
			ctFile = f
			break
		}
	}
	cur := make(map[uint16]map[conntrackTupleKey]struct{}, len(activePorts))
	if ctFile != nil {
		defer ctFile.Close()
		metricsRuntime.conntrackFlowMu.Lock()
		if len(metricsRuntime.conntrackScanBuf) < 4096 {
			metricsRuntime.conntrackScanBuf = make([]byte, 4096)
		}
		scanBuf := metricsRuntime.conntrackScanBuf
		metricsRuntime.conntrackFlowMu.Unlock()
		scanConntrackConnectionsBitmap(ctFile, &portMask, scanBuf, cur)
	}
	metricsRuntime.conntrackFlowMu.Lock()
	for _, p := range activePorts {
		t, ok := metricsRuntime.conntrackTotalsByPort[p]
		if !ok {
			t = baselines[p]
		}
		if ctFile != nil {
			if prev := metricsRuntime.conntrackFlowsByPort[p]; prev != nil {
				for k := range cur[p] {
					if _, ex := prev[k]; !ex {
						t++
					}
				}
			}
		}
		totals[p] = t
	}
	if ctFile != nil {
		metricsRuntime.conntrackFlowsByPort = cur
	}
	metricsRuntime.conntrackTotalsByPort = maps.Clone(totals)
	metricsRuntime.conntrackFlowMu.Unlock()
	return totals
}

func normalizedSourceIP(raw string) string {
	if a, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
		return a.Unmap().String()
	}
	return ""
}

func localAnalyticsAddrSetWith(_ time.Time, fetch func() ([]net.Addr, error)) map[netip.Addr]struct{} {
	out := map[netip.Addr]struct{}{}
	addrs, _ := fetch()
	for _, a := range addrs {
		if pfx, err := netip.ParsePrefix(a.String()); err == nil {
			out[pfx.Addr().Unmap()] = struct{}{}
		} else if addr, err := netip.ParseAddr(a.String()); err == nil {
			out[addr.Unmap()] = struct{}{}
		}
	}
	return out
}

func localAnalyticsAddrSet() map[netip.Addr]struct{} {
	return localAnalyticsAddrSetWith(time.Now(), net.InterfaceAddrs)
}

func parseTrimmedASCIIInt(b []byte) int { return atoi(string(b)) }

func readRuleIDFile(path string) (int, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	return atoi(string(raw)), true
}

// Local rule states & probing (TCPing, Connect, Native ICMP, System Ping, DNS cache).
func readLocalRuleStates() []localRuleState {
	files := readDir(agentStateDir)
	states := make([]localRuleState, 0, len(files)/4+1)
	for _, f := range files {
		if port, ok := cutAffix(f.Name(), "port_", ".rule"); ok {
			if rid, ok := readRuleIDFile(filepath.Join(agentStateDir, f.Name())); ok {
				if d, ok := desiredRunningRuleForStatePort(rid, atoi(port)); ok {
					states = append(states, localRuleState{port, d.ForwardType, d.TargetIP, d.Protocol, rid, d.TunnelID, d.TargetPort})
				} else {
					tip, tport, proto, _ := readTargetInfo(port)
					states = append(states, localRuleState{port, readForwardTypeByPort(port), tip, proto, rid, readRuleTunnelIDByPort(port), tport})
				}
			}
		}
	}
	slices.SortFunc(states, func(a, b localRuleState) int {
		return cmp.Or(cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.Port, b.Port))
	})
	return states
}

func readTargetInfo(port string) (string, int, string, bool) {
	b, err := os.ReadFile(filepath.Join(agentStateDir, "target_"+port+".info"))
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if err != nil || len(lines) < 2 {
		return "", 0, "tcp", false
	}
	tip, tport, proto := strings.TrimSpace(lines[0]), atoi(lines[1]), "tcp"
	if len(lines) >= 3 {
		proto = normalizeRuntimeProtocol(lines[2])
	}
	return tip, tport, proto, tip != "" && tport > 0
}

type tcpingTask struct {
	Kind, ProbeType, Method, TargetIP, SeriesKey, SeriesLabel, ProbeKey, TopologyKey string
	RuleID, TunnelID, GroupID, MemberID, TargetPort, HopIndex, HopCount              int
	FailoverSeconds, RecoverSeconds, SourcePort                                      int
	GroupHealth                                                                      *forwardGroupHealthSpec
	shared                                                                           *probeRoundCache
}
type probeCacheEntry struct {
	once sync.Once
	m    probeMeasurement
}
type probeRoundCache struct {
	mu      sync.Mutex
	entries map[string]*probeCacheEntry
}
type probeMeasurement struct {
	LatencyMs, ProbeCount, ProbeSuccesses int
	Reachable                             bool
	Detail                                string
}

func (c *probeRoundCache) measure(key string, fn func() probeMeasurement) probeMeasurement {
	if c == nil || key == "" {
		return fn()
	}
	c.mu.Lock()
	e := c.entries[key]
	if e == nil {
		e = &probeCacheEntry{}
		c.entries[key] = e
	}
	c.mu.Unlock()
	e.once.Do(func() { e.m = fn() })
	return e.m
}

func waitForFlagQuiet(check func() bool, maxWait, step time.Duration) time.Duration {
	if maxWait <= 0 || !check() {
		return 0
	}
	step, start := max(step, 20*time.Millisecond), time.Now()
	for dl := start.Add(maxWait); check(); {
		rem := time.Until(dl)
		if rem <= 0 || !sleepInterruptibleOnShutdown(min(step, rem)) {
			break
		}
	}
	return time.Since(start)
}

func scheduleTCPingCollection(cfg Config, ruleProbes []ruleLatencyProbe, probes []tunnelProbe, groupProbes []forwardGroupProbe, force bool) bool {
	if agentShuttingDown.Load() || agentSuperseded.Load() {
		return false
	}
	startEpoch, pending := runtimeActionEpoch.Load(), atomic.LoadInt64(&actionPendingCount) > 0
	if pending || !atomic.CompareAndSwapInt32(&metricsRuntime.tcpingCollectRunning, 0, 1) {
		return false
	}
	metricsRuntime.tcpingProbeRunning.Store(true)
	rp, tp, gp := slices.Clone(ruleProbes), slices.Clone(probes), slices.Clone(groupProbes)
	go func() {
		defer func() {
			metricsRuntime.tcpingProbeRunning.Store(false)
			atomic.StoreInt32(&metricsRuntime.tcpingCollectRunning, 0)
			if agentMetricsForceTCPing.Load() && atomic.LoadInt64(&actionPendingCount) == 0 {
				wakeAgentMetricsScheduler()
			}
		}()
		collectTCPing(cfg, rp, tp, gp, force, startEpoch, pending)
	}()
	return true
}

func normalizeProbeMethod(kind, raw, proto string, port int) string {
	m := strings.ToLower(strings.TrimSpace(raw))
	if m == "" && kind == "tunnel" {
		m = strings.ToLower(strings.TrimSpace(proto))
	}
	switch m {
	case "self":
		if kind == "forwardGroup" {
			return "self"
		}
	case "ping_tcp", "icmp_tcp", "icmp":
		return "ping_tcp"
	case "ping":
		return "ping"
	case "connect", "udp":
		return "connect"
	case "tcp", "tcping":
		if kind == "rule" {
			return "tcping"
		}
		return "tcp"
	}
	if kind == "rule" {
		return "tcping"
	}
	if kind == "forwardGroup" && port <= 0 {
		return "connect"
	}
	return "tcp"
}

func collectTCPing(cfg Config, ruleProbes []ruleLatencyProbe, probes []tunnelProbe, groupProbes []forwardGroupProbe, force bool, startEpoch uint64, startedPending bool) {
	defer metricsRuntime.tcpingProbeRunning.Store(false)
	waitForFlagQuiet(metricsRuntime.trafficLocalSnapshotRunning.Load, 1500*time.Millisecond, 20*time.Millisecond)
	directOv, seenDirect := map[int]ruleLatencyProbe{}, map[int]bool{}
	for _, p := range ruleProbes {
		if p.RuleID > 0 && p.TunnelID <= 0 {
			directOv[p.RuleID] = p
		}
	}
	var ruleTasks, tunnelTasks, fgTasks []tcpingTask
	for _, st := range readLocalRuleStates() {
		port := atoi(st.Port)
		var gh *forwardGroupHealthSpec
		if d, ok := desiredRunningRuleForStatePort(st.RuleID, port); ok {
			st.TunnelID, st.ForwardType, st.TargetIP, st.TargetPort, st.Protocol, gh = d.TunnelID, d.ForwardType, d.TargetIP, d.TargetPort, d.Protocol, d.GroupHealth
		}
		if st.TunnelID > 0 {
			continue
		}
		m, pk, tk := "tcping", "", ""
		if ov, ok := directOv[st.RuleID]; ok {
			if strings.TrimSpace(ov.Method) != "" {
				m = normalizeProbeMethod("rule", ov.Method, "", ov.TargetPort)
			}
			st.TargetIP = cmp.Or(strings.TrimSpace(ov.TargetIP), st.TargetIP)
			st.TargetPort = cmp.Or(ov.TargetPort, st.TargetPort)
			pk, tk = strings.TrimSpace(ov.ProbeKey), strings.TrimSpace(ov.TopologyKey)
			if ov.GroupHealth != nil {
				gh = ov.GroupHealth
			}
		}
		if normalizeRuntimeProtocol(st.Protocol) == "udp" && m == "tcping" {
			m = "connect"
		}
		tip := strings.TrimSpace(st.TargetIP)
		if st.RuleID <= 0 || port <= 0 || tip == "" || (m == "tcping" && st.TargetPort <= 0) {
			continue
		}
		pk = cmp.Or(pk, fmt.Sprintf("rule:%d:%s:%d:%s", st.RuleID, strings.ToLower(tip), st.TargetPort, m))
		seenDirect[st.RuleID] = true
		ruleTasks = append(ruleTasks, tcpingTask{Kind: "rule", RuleID: st.RuleID, Method: m, TargetIP: tip, TargetPort: st.TargetPort, SourcePort: port, ProbeKey: pk, TopologyKey: tk, GroupHealth: gh})
	}
	for _, p := range ruleProbes {
		m, tip := normalizeProbeMethod("rule", p.Method, "", p.TargetPort), strings.TrimSpace(p.TargetIP)
		if (p.TunnelID <= 0 && seenDirect[p.RuleID]) || p.RuleID <= 0 || tip == "" || (m == "tcping" && p.TargetPort <= 0) {
			continue
		}
		pk := strings.TrimSpace(p.ProbeKey)
		if pk == "" {
			if p.TunnelID > 0 {
				pk = fmt.Sprintf("rule:%d:tunnel:%d:%s:%d:%s", p.RuleID, p.TunnelID, strings.ToLower(tip), p.TargetPort, m)
			} else {
				pk = fmt.Sprintf("rule:%d:%s:%d:%s", p.RuleID, strings.ToLower(tip), p.TargetPort, m)
			}
		}
		ruleTasks = append(ruleTasks, tcpingTask{Kind: "rule", RuleID: p.RuleID, TunnelID: p.TunnelID, Method: m, TargetIP: tip, TargetPort: p.TargetPort, ProbeKey: pk, TopologyKey: strings.TrimSpace(p.TopologyKey), GroupHealth: p.GroupHealth})
	}
	for _, p := range probes {
		if m, tip := normalizeProbeMethod("tunnel", p.Method, p.Protocol, p.TargetPort), strings.TrimSpace(p.TargetIP); p.TunnelID > 0 && tip != "" && (m != "tcp" || p.TargetPort > 0) {
			tunnelTasks = append(tunnelTasks, tcpingTask{Kind: "tunnel", TunnelID: p.TunnelID, TargetIP: tip, TargetPort: p.TargetPort, Method: m, HopIndex: p.HopIndex, HopCount: p.HopCount, SeriesKey: p.SeriesKey, SeriesLabel: p.SeriesLabel, ProbeKey: p.ProbeKey, TopologyKey: p.TopologyKey})
		}
	}
	for _, p := range groupProbes {
		if m, tip := normalizeProbeMethod("forwardGroup", p.Method, "", p.TargetPort), strings.TrimSpace(p.TargetIP); p.GroupID > 0 && p.HopCount > 0 && (m == "self" || tip != "") && (m != "tcp" || p.TargetPort > 0) {
			fgTasks = append(fgTasks, tcpingTask{Kind: "forwardGroup", GroupID: p.GroupID, MemberID: p.MemberID, ProbeType: p.ProbeType, Method: m, TargetIP: tip, TargetPort: p.TargetPort, HopIndex: p.HopIndex, HopCount: p.HopCount, FailoverSeconds: p.FailoverSeconds, RecoverSeconds: p.RecoverSeconds, ProbeKey: p.ProbeKey, TopologyKey: p.TopologyKey})
		}
	}
	var healthRT, ordRT []tcpingTask
	for _, t := range ruleTasks {
		if t.GroupHealth != nil {
			healthRT = append(healthRT, t)
		} else {
			ordRT = append(ordRT, t)
		}
	}
	iv := tcpingDueInterval(len(ruleTasks), len(tunnelTasks)+len(fgTasks))
	rounds := max(int((3*time.Minute+iv-1)/max(iv, time.Second)), 1)
	rLim := min(max((len(ordRT)+rounds-1)/rounds, tcpingRuleBatchSize), 256)
	if force {
		rLim = len(ordRT)
	}
	rotate := func(tasks []tcpingTask, cur *int, lim int) []tcpingTask {
		if len(tasks) == 0 || lim <= 0 {
			return nil
		}
		if lim >= len(tasks) {
			*cur = 0
			return slices.Clone(tasks)
		}
		start, out := max(*cur%len(tasks), 0), make([]tcpingTask, lim)
		for i := range lim {
			out[i] = tasks[(start+i)%len(tasks)]
		}
		*cur = (start + lim) % len(tasks)
		return out
	}
	metricsRuntime.tcpingCursorMu.Lock()
	selected := slices.Concat(healthRT, rotate(ordRT, &metricsRuntime.tcpingRuleCursor, rLim), rotate(tunnelTasks, &metricsRuntime.tcpingTunnelCursor, len(tunnelTasks)), rotate(fgTasks, &metricsRuntime.tcpingForwardGroupCursor, len(fgTasks)))
	metricsRuntime.tcpingCursorMu.Unlock()
	if len(selected) == 0 {
		return
	}
	workers := min(min(max(runtime.NumCPU()*4, 8), tcpingMaxConcurrency), len(selected))
	if atomic.LoadInt64(&actionPendingCount) > 0 {
		workers = min(workers, 4)
	}
	type taskOut struct {
		kind string
		pl   map[string]any
	}
	outCh, jobs, shared := make(chan taskOut, len(selected)), make(chan tcpingTask, workers), &probeRoundCache{entries: map[string]*probeCacheEntry{}}
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				if !agentShuttingDown.Load() && !agentSuperseded.Load() {
					outCh <- taskOut{t.Kind, executeTCPingTask(t)}
				}
			}
		}()
	}
	for _, t := range selected {
		if agentShuttingDown.Load() || agentSuperseded.Load() {
			break
		}
		t.shared = shared
		jobs <- t
	}
	close(jobs)
	wg.Wait()
	close(outCh)
	metricsRuntime.tcpingProbeRunning.Store(false)
	if agentShuttingDown.Load() || agentSuperseded.Load() {
		return
	}
	buckets := map[string][]map[string]any{"rule": {}, "tunnel": {}, "forwardGroup": {}}
	for o := range outCh {
		if o.pl != nil {
			buckets[o.kind] = append(buckets[o.kind], o.pl)
		}
	}
	if startedPending || atomic.LoadInt64(&actionPendingCount) > 0 || runtimeActionEpoch.Load() != startEpoch {
		if force && len(buckets["rule"])+len(buckets["tunnel"])+len(buckets["forwardGroup"]) > 0 {
			retainForcedTCPingRequest()
		}
		return
	}
	plan := metricsRuntime.tcpingReportGate.plan(buckets["rule"], buckets["tunnel"], buckets["forwardGroup"], force, time.Now())
	if len(plan.results)+len(plan.tunnels)+len(plan.forwardGroups) == 0 {
		return
	}
	if err := post(cfg, "/api/agent/tcping", map[string]any{"results": plan.results, "tunnels": plan.tunnels, "forwardGroups": plan.forwardGroups, "force": force}, &map[string]any{}); err != nil {
		logAgentCommError("tcping-report", err)
		return
	}
	metricsRuntime.tcpingReportGate.commit(plan)
}

func executeTCPingTask(t tcpingTask) map[string]any {
	m, h := probeMeasurement{ProbeCount: 1}, strings.ToLower(strings.TrimSpace(t.TargetIP))
	rk := func(method string, port int) string {
		if h == "" {
			return ""
		}
		return method + "|" + h + "|" + itoa(port)
	}
	switch {
	case t.Kind == "forwardGroup" && t.Method == "self":
		m.Reachable, m.ProbeSuccesses = true, 1
	case t.Method == "ping_tcp":
		m = t.shared.measure(rk("ping", 0), func() probeMeasurement {
			return pingLatencyDetailed(t.TargetIP, tcpingProbeTimeout, tcpingPingProbeCount)
		})
		if !m.Reachable || m.ProbeSuccesses <= 0 {
			m = t.shared.measure(rk("connect_tcp", t.TargetPort), func() probeMeasurement {
				r, _ := connectTCPFallbackDetailed(t.TargetIP, t.TargetPort, tcpingProbeTimeout, tcpingTCPProbeCount)
				return r
			})
		}
	case t.Method == "ping":
		m = t.shared.measure(rk("ping", 0), func() probeMeasurement {
			return pingLatencyDetailed(t.TargetIP, tcpingProbeTimeout, tcpingPingProbeCount)
		})
	case t.Method == "connect":
		m = t.shared.measure(rk("connect", t.TargetPort), func() probeMeasurement {
			r, _ := probeTCPConnect(t.TargetIP, cmp.Or(t.TargetPort, 22), tcpingProbeTimeout, tcpingTCPProbeCount, true, true)
			return r
		})
	default:
		m = t.shared.measure(rk("tcp", t.TargetPort), func() probeMeasurement {
			r, _ := probeTCPConnect(t.TargetIP, t.TargetPort, tcpingProbeTimeout, tcpingTCPProbeCount, false, false)
			return r
		})
	}
	m.ProbeCount, m.ProbeSuccesses = max(m.ProbeCount, 1), min(max(m.ProbeSuccesses, 0), max(m.ProbeCount, 1))
	m.Reachable = m.Reachable && m.ProbeSuccesses > 0
	latMs := 0
	if m.Reachable {
		latMs = m.LatencyMs
	}
	pl := map[string]any{"probeCount": m.ProbeCount, "probeSuccesses": m.ProbeSuccesses, "latencyMs": latMs, "isTimeout": !m.Reachable}
	switch t.Kind {
	case "rule":
		pl["ruleId"], pl["tunnelId"], pl["sourcePort"] = t.RuleID, t.TunnelID, t.SourcePort
	case "tunnel":
		pl["tunnelId"] = t.TunnelID
		if t.HopCount > 0 {
			pl["hopIndex"], pl["hopCount"] = t.HopIndex, t.HopCount
		}
		if t.SeriesKey != "" {
			pl["seriesKey"] = t.SeriesKey
		}
		if t.SeriesLabel != "" {
			pl["seriesLabel"] = t.SeriesLabel
		}
	case "forwardGroup":
		pl["groupId"], pl["method"], pl["hopIndex"], pl["hopCount"] = t.GroupID, t.Method, t.HopIndex, t.HopCount
		if t.MemberID > 0 {
			pl["memberId"] = t.MemberID
		}
		if t.ProbeType != "" {
			pl["probeType"] = t.ProbeType
		}
	default:
		return nil
	}
	for _, kv := range [4][2]string{{"targetIp", t.TargetIP}, {"method", t.Method}, {"probeKey", t.ProbeKey}, {"topologyKey", t.TopologyKey}} {
		if kv[1] != "" {
			pl[kv[0]] = kv[1]
		}
	}
	if t.TargetPort > 0 {
		pl["targetPort"] = t.TargetPort
	}
	pt := strings.ToLower(strings.TrimSpace(t.ProbeType))
	isFG := t.Kind == "forwardGroup" && t.MemberID > 0 && (pt == "china" || pt == "entry")
	isMR := t.Kind == "rule" && t.GroupHealth != nil && t.GroupHealth.GroupID > 0 && t.GroupHealth.MemberID > 0
	if isFG || isMR {
		fSec, rSec, key := t.FailoverSeconds, t.RecoverSeconds, strings.TrimSpace(t.TopologyKey)
		if isMR {
			fSec, rSec, key = t.GroupHealth.FailoverSeconds, t.GroupHealth.RecoverSeconds, fmt.Sprintf("forward-group:%d:member:%d:rule:%d:%s", t.GroupHealth.GroupID, t.GroupHealth.MemberID, t.RuleID, strings.TrimSpace(t.ProbeKey))
		} else if key == "" {
			key = fmt.Sprintf("forward-group:%d:member:%d:%s", t.GroupID, t.MemberID, pt)
		}
		pl["healthStatus"], pl["healthPending"] = metricsRuntime.forwardGroupHealthDecisions.observe(key, !m.Reachable, fSec, rSec, time.Now())
	}
	return pl
}

func aggregateTCPProbeSamples(samples []int) int {
	if len(samples) == 0 {
		return 0
	}
	s := slices.Clone(samples)
	slices.Sort(s)
	if len(s) == 2 {
		if s[1] >= s[0]*3 && s[1]-s[0] >= 80 {
			return s[0]
		}
		return (s[0] + s[1]) / 2
	}
	return s[len(s)/2]
}
func clampLatencyMs(d time.Duration) int { return max(int(d.Milliseconds()), 1) }

func normalizeNetworkTargetHost(host string) string {
	t := strings.TrimSpace(strings.ReplaceAll(host, "：", ":"))
	for _, pfx := range [2]string{"tcp://", "udp://"} {
		if strings.HasPrefix(strings.ToLower(t), pfx) {
			t = strings.TrimSpace(t[len(pfx):])
			break
		}
	}
	if h, _, err := net.SplitHostPort(t); err == nil {
		return strings.TrimSpace(h)
	}
	if strings.HasPrefix(t, "[") {
		if end := strings.IndexByte(t, ']'); end > 0 {
			return strings.TrimSpace(t[1:end])
		}
	}
	return t
}

func resolveNetworkTargetIPs(host string, timeout time.Duration) []string {
	if host = strings.ToLower(strings.TrimSpace(host)); host == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	now := time.Now()
	metricsRuntime.dnsMu.Lock()
	if metricsRuntime.dnsCache == nil {
		metricsRuntime.dnsCache, metricsRuntime.dnsCalls = map[string]networkTargetDNSCacheEntry{}, map[string]*networkTargetDNSCall{}
	}
	if c, ok := metricsRuntime.dnsCache[host]; ok && now.Before(c.expiresAt) {
		out := slices.Clone(c.addresses)
		metricsRuntime.dnsMu.Unlock()
		return out
	}
	delete(metricsRuntime.dnsCache, host)
	if call := metricsRuntime.dnsCalls[host]; call != nil {
		done := call.done
		metricsRuntime.dnsMu.Unlock()
		select {
		case <-done:
			return slices.Clone(call.addresses)
		case <-ctx.Done():
			return nil
		}
	}
	call := &networkTargetDNSCall{done: make(chan struct{})}
	metricsRuntime.dnsCalls[host] = call
	metricsRuntime.dnsMu.Unlock()
	addrs, _ := lookupNetworkTargetIPs(ctx, host)
	seen, v4, v6 := map[string]bool{}, make([]string, 0, len(addrs)), make([]string, 0, len(addrs))
	for _, a := range addrs {
		if v := strings.TrimSpace(a.String()); v != "" && !seen[v] {
			seen[v] = true
			if a.IP != nil && a.IP.To4() != nil {
				v4 = append(v4, v)
			} else {
				v6 = append(v6, v)
			}
		}
	}
	targets, ttl := append(v4, v6...), networkTargetDNSTTL
	if len(targets) == 0 {
		ttl = networkTargetDNSFailureTTL
	}
	metricsRuntime.dnsMu.Lock()
	call.addresses, now = slices.Clone(targets), time.Now()
	metricsRuntime.dnsCache[host] = networkTargetDNSCacheEntry{slices.Clone(targets), now.Add(ttl)}
	for k, e := range metricsRuntime.dnsCache {
		if k != host && (!e.expiresAt.After(now) || len(metricsRuntime.dnsCache) > networkTargetDNSCacheMaxEntries) {
			delete(metricsRuntime.dnsCache, k)
		}
	}
	delete(metricsRuntime.dnsCalls, host)
	close(call.done)
	metricsRuntime.dnsMu.Unlock()
	return targets
}

func resolveProbeTargets(target string, timeout time.Duration) []string {
	if net.ParseIP(target) != nil {
		return []string{target}
	}
	return resolveNetworkTargetIPs(target, timeout)
}

func isConnRefusedError(err error) bool {
	if err == nil {
		return false
	}
	l := strings.ToLower(err.Error())
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.Errno(10061)) || strings.Contains(l, "connection refused") || strings.Contains(l, "actively refused")
}

func isUnroutableNetworkError(err error) bool {
	if err == nil {
		return false
	}
	l := strings.ToLower(err.Error())
	return slices.ContainsFunc([]error{syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.EADDRNOTAVAIL, syscall.Errno(10051), syscall.Errno(10065), syscall.Errno(10049)}, func(e error) bool { return errors.Is(err, e) }) ||
		slices.ContainsFunc([]string{"network is unreachable", "no route to host", "host is unreachable", "cannot assign requested address"}, func(s string) bool { return strings.Contains(l, s) })
}

func dialProbeAttempt(network, addr string, timeout time.Duration, acceptRefused bool) (int, bool, error) {
	start := time.Now()
	c, err := net.DialTimeout(network, addr, timeout)
	el := time.Since(start)
	if c != nil {
		_ = c.Close()
	}
	if err == nil || (acceptRefused && isConnRefusedError(err)) {
		return clampLatencyMs(el), true, nil
	}
	return 0, false, err
}

func probeTCPResolved(host string, port int, timeout time.Duration, acceptRefused, udpFallback bool) (int, bool, string) {
	m, res := probeTCPConnect(host, port, timeout, 1, acceptRefused, udpFallback)
	if !m.Reachable {
		return 0, false, ""
	}
	return m.LatencyMs, true, res
}
func tcpLatency(ip string, port int, timeout time.Duration) (int, bool) {
	lat, ok, _ := tcpLatencyResolved(ip, port, timeout)
	return lat, ok
}
func connectLatencyResolved(host string, port int, timeout time.Duration) (int, bool, string) {
	return probeTCPResolved(host, cmp.Or(port, 22), timeout, true, true)
}
func connectTCPFallbackDetailed(host string, port int, timeout time.Duration, count int) (probeMeasurement, string) {
	return probeTCPConnect(host, cmp.Or(port, 22), timeout, count, true, false)
}
func connectTCPFallbackResolved(host string, port int, timeout time.Duration) (int, bool, string) {
	return probeTCPResolved(host, cmp.Or(port, 22), timeout, true, false)
}
func pingLatency(host string, timeout time.Duration) (int, bool, string) {
	r := pingLatencyDetailed(host, timeout, 1)
	return r.LatencyMs, r.Reachable, r.Detail
}
func tcpLatencyResolved(host string, port int, timeout time.Duration) (int, bool, string) {
	return probeTCPResolved(host, port, cmp.Or(timeout, 3*time.Second), false, false)
}

func probeTCPConnect(host string, port int, timeout time.Duration, count int, acceptRefused, udpFallback bool) (probeMeasurement, string) {
	count, t := min(max(count, 1), tcpingTCPProbeCount), normalizeNetworkTargetHost(host)
	failCount := count
	if acceptRefused {
		failCount = 1
	}
	fail := probeMeasurement{ProbeCount: failCount}
	if t == "" || port <= 0 {
		return fail, ""
	}
	dl := time.Now().Add(cmp.Or(timeout, tcpingProbeTimeout))
	targets := resolveProbeTargets(t, time.Until(dl))
	if len(targets) == 0 {
		return fail, ""
	}
	ps, samples, resolved, unroutable := itoa(port), make([]int, 0, count), "", map[string]bool{}
	for _, dh := range targets {
		rem := time.Until(dl)
		if rem <= 0 {
			break
		}
		b := rem
		if acceptRefused {
			b = max(rem-min(250*time.Millisecond, rem/4), time.Millisecond)
		}
		if count > 1 {
			b = min(b, cmp.Or(timeout, tcpingProbeTimeout)*3/4)
		}
		if lat, ok, err := dialProbeAttempt("tcp", net.JoinHostPort(dh, ps), b, acceptRefused); ok {
			samples, resolved = append(samples, max(lat, 1)), dh
			break
		} else if isUnroutableNetworkError(err) {
			unroutable[dh] = true
		} else if acceptRefused {
			break
		}
	}
	if len(samples) > 0 {
		for i := 1; i < count && time.Until(dl) > 0; i++ {
			rem := time.Until(dl)
			if lat, ok, _ := dialProbeAttempt("tcp", net.JoinHostPort(resolved, ps), min(rem, max(rem/time.Duration(count-i), 650*time.Millisecond)), acceptRefused); ok {
				samples = append(samples, max(lat, 1))
			}
		}
		return probeMeasurement{max(aggregateTCPProbeSamples(samples), 1), count, len(samples), true, ""}, resolved
	}
	if udpFallback {
		for _, dh := range targets {
			if rem := time.Until(dl); rem <= 0 {
				break
			} else if !unroutable[dh] {
				if lat, ok, _ := dialProbeAttempt("udp", net.JoinHostPort(dh, ps), rem, false); ok {
					return probeMeasurement{lat, 1, 1, true, ""}, dh
				}
			}
		}
	}
	return fail, ""
}

// Native ICMP + system ping fallback.
var pingPatterns = struct {
	summary []*regexp.Regexp
	subMs   *regexp.Regexp
	time    *regexp.Regexp
	counts  []*regexp.Regexp
}{
	summary: []*regexp.Regexp{
		regexp.MustCompile(`(?i)(?:rtt|round-trip)[^=]*=\s*[0-9]+(?:\.[0-9]+)?/([0-9]+(?:\.[0-9]+)?)`),
		regexp.MustCompile(`(?i)Average\s*=\s*([0-9]+(?:\.[0-9]+)?)\s*ms`),
		regexp.MustCompile(`(?:平均|平均值)[^=：:]*[=：:]\s*([0-9]+(?:\.[0-9]+)?)\s*(?:毫秒|ms)`),
		regexp.MustCompile(`(?i)avg[/=]\s*([0-9]+(?:\.[0-9]+)?)`),
	},
	subMs: regexp.MustCompile(`(?i)(?:time|时间)\s*<\s*1\s*(?:ms|毫秒)`),
	time:  regexp.MustCompile(`(?i)(?:time|时间)[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*(?:ms|毫秒)`),
	counts: []*regexp.Regexp{
		regexp.MustCompile(`(?i)(\d+)\s+packets?\s+transmitted,\s*(\d+)\s+(?:packets?\s+)?received`),
		regexp.MustCompile(`(?i)packets?\s*[:：]\s*sent\s*[=:：]\s*(\d+)\s*[,，]\s*received\s*[=:：]\s*(\d+)`),
		regexp.MustCompile(`(?:数据包|数据包数)\s*[:：]?\s*(?:已发送|发送)\s*[=:：]\s*(\d+).*?(?:已接收|接收)\s*[=:：]\s*(\d+)`),
	},
}

func isSafeSystemPingTarget(t string) bool {
	return t != "" && !strings.HasPrefix(t, "-") && len(t) <= 253 && (net.ParseIP(t) != nil || (!strings.ContainsAny(t, " \t\r\n\x00;|$`&<>\"'\\/") && portForwardPatterns.host.MatchString(t)))
}

func pingLatencyDetailed(host string, timeout time.Duration, count int) probeMeasurement {
	t, count := normalizeNetworkTargetHost(host), min(max(count, 1), 1024)
	if !isSafeSystemPingTarget(t) {
		return probeMeasurement{ProbeCount: count, Detail: "目标无效"}
	}
	timeout = cmp.Or(timeout, tcpingProbeTimeout)
	if runtime.GOOS != "windows" {
		dl, targets, seen, lastErr := time.Now().Add(timeout), resolveProbeTargets(t, timeout), map[string]bool{}, error(nil)
		if len(targets) == 0 {
			return probeMeasurement{ProbeCount: count, Detail: "resolve failed"}
		}
		for _, s := range targets {
			if ip := net.ParseIP(s); ip != nil && !seen[ip.String()] && len(seen) < 8 {
				seen[ip.String()] = true
				if rem := time.Until(dl); rem <= 0 {
					break
				} else if lat, ok, err, sent, succ := nativePingIP(ip, rem, count); err != nil {
					lastErr = err
				} else {
					sent = max(sent, 1)
					if ok {
						succ = min(max(succ, 1), sent)
					}
					return probeMeasurement{lat, sent, succ, ok, ip.String()}
				}
			}
		}
		if lastErr == nil {
			return probeMeasurement{ProbeCount: count, Detail: "timeout"}
		}
	}
	start, ctxT := time.Now(), timeout+time.Second
	if count > 1 {
		ctxT = timeout*time.Duration(count) + 2*time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), ctxT)
	defer cancel()
	select {
	case metricsRuntime.systemPingSlots <- struct{}{}:
		defer func() { <-metricsRuntime.systemPingSlots }()
	case <-ctx.Done():
		return probeMeasurement{ProbeCount: count, Detail: "system ping queue timeout"}
	}
	var args []string
	if ip := net.ParseIP(t); ip != nil {
		if ip.To4() != nil {
			args = append(args, "-4")
		} else {
			args = append(args, "-6")
		}
	}
	if runtime.GOOS == "windows" {
		args = append(args, "-n", itoa(count), "-w", itoa(int(timeout.Milliseconds())), t)
	} else {
		args = append(args, "-c", itoa(count), "-W", itoa(max(int(timeout.Seconds()), 1)), "--", t)
	}
	cmd := exec.CommandContext(ctx, "ping", args...)
	configureKillableCommand(cmd)
	if runtime.GOOS != "windows" {
		cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C", "LANGUAGE=C")
	}
	outBuf := cappedOutputBuf{limit: 64 * 1024}
	cmd.Stdout, cmd.Stderr = &outBuf, &outBuf
	err := cmd.Run()
	el, text := clampLatencyMs(time.Since(start)), outBuf.string()
	sent, recv := parsePingProbeCounts(text, count)
	if lat := parsePingLatencyMs(text); lat > 0 {
		return probeMeasurement{lat, sent, min(max(recv, 1), sent), true, ""}
	}
	det := strings.TrimSpace(text)
	if ctx.Err() == context.DeadlineExceeded {
		det = "timeout"
	} else if det == "" && err != nil {
		det = err.Error()
	} else if det == "" && recv == 0 {
		det = "no ping replies"
	}
	latOut := 0
	if recv > 0 {
		latOut = el
		if err == nil && ctx.Err() == nil {
			det = ""
		}
	}
	return probeMeasurement{latOut, sent, min(recv, sent), recv > 0, det}
}

func nativePingIP(ip net.IP, timeout time.Duration, count int) (int, bool, error, int, int) {
	v4 := ip.To4()
	network, bind, proto, reqT, repT := "ip6:ipv6-icmp", "::", 58, icmp.Type(ipv6.ICMPTypeEchoRequest), icmp.Type(ipv6.ICMPTypeEchoReply)
	if v4 != nil {
		network, bind, proto, reqT, repT, ip = "ip4:icmp", "0.0.0.0", 1, ipv4.ICMPTypeEcho, ipv4.ICMPTypeEchoReply, v4
	}
	c, err := net.ListenPacket(network, bind)
	if err != nil {
		return 0, false, err, 0, 0
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(timeout)); err != nil {
		return 0, false, err, 0, 0
	}
	id, baseSeq, sentAt, payloads := os.Getpid()&0xffff, int(time.Now().UnixNano())&0xffff, map[int]time.Time{}, map[int][]byte{}
	for i := range count {
		seq, data := (baseSeq+i)&0xffff, make([]byte, 19)
		binary.BigEndian.PutUint64(data[:8], uint64(time.Now().UnixNano()))
		copy(data[8:], "justforward")
		pkt, err := (&icmp.Message{Type: reqT, Body: &icmp.Echo{ID: id, Seq: seq, Data: data}}).Marshal(nil)
		if err != nil {
			return 0, false, err, len(sentAt), 0
		}
		sentAt[seq], payloads[seq] = time.Now(), data
		if _, err := c.WriteTo(pkt, &net.IPAddr{IP: ip}); err != nil {
			return 0, false, err, len(sentAt), 0
		}
	}
	buf, totLat, succ := make([]byte, 1500), 0, 0
	for succ < count {
		n, addr, err := c.ReadFrom(buf)
		if err != nil {
			break
		}
		if ia, ok := addr.(*net.IPAddr); ok && !ia.IP.Equal(ip) {
			continue
		}
		raw := buf[:n]
		if v4 != nil && len(raw) >= 20 && raw[0]>>4 == 4 {
			if hl := int(raw[0]&0x0f) * 4; hl >= 20 && len(raw) >= hl+8 {
				raw = raw[hl:]
			}
		}
		if msg, err := icmp.ParseMessage(proto, raw); err == nil && msg.Type == repT {
			if echo, ok := msg.Body.(*icmp.Echo); ok && echo.ID == id {
				if st, ex := sentAt[echo.Seq]; ex && bytes.Equal(echo.Data, payloads[echo.Seq]) {
					delete(sentAt, echo.Seq)
					totLat, succ = totLat+clampLatencyMs(time.Since(st)), succ+1
				}
			}
		}
	}
	if succ > 0 {
		return max(totLat/succ, 1), true, nil, count, succ
	}
	return 0, false, nil, count, 0
}

func parsePingLatencyMs(out string) int {
	round := func(s string) int {
		if v, e := strconv.ParseFloat(s, 64); e == nil && v > 0 {
			return max(int(v+0.5), 1)
		}
		return 0
	}
	for _, p := range pingPatterns.summary {
		if m := p.FindStringSubmatch(out); len(m) >= 2 {
			if v := round(m[1]); v > 0 {
				return v
			}
		}
	}
	if pingPatterns.subMs.MatchString(out) {
		return 1
	}
	tot, n := 0, 0
	for _, m := range pingPatterns.time.FindAllStringSubmatch(out, -1) {
		if len(m) >= 2 {
			if v := round(m[1]); v > 0 {
				tot, n = tot+v, n+1
			}
		}
	}
	if n > 0 {
		return tot / n
	}
	return 0
}

func parsePingProbeCounts(out string, fb int) (int, int) {
	c := min(max(fb, 1), 1024)
	for _, p := range pingPatterns.counts {
		if m := p.FindStringSubmatch(out); len(m) >= 3 {
			s, e1 := strconv.Atoi(m[1])
			r, e2 := strconv.Atoi(m[2])
			if e1 == nil && e2 == nil && s >= 1 && r >= 0 {
				return min(max(s, 1), 1024), min(r, s)
			}
		}
	}
	if ms := pingPatterns.time.FindAllStringIndex(out, -1); len(ms) > 0 {
		return c, min(len(ms), c)
	}
	return c, 0
}

// Forward group health hysteresis gate.
type forwardGroupHealthDecisionState struct {
	stable, pending       string
	pendingAt, lastSeenAt time.Time
}
type forwardGroupHealthDecisionGate struct {
	mu     sync.Mutex
	states map[string]forwardGroupHealthDecisionState
}

func (g *forwardGroupHealthDecisionGate) observe(key string, timedOut bool, failoverSec, recoverSec int, now time.Time) (string, bool) {
	if key = strings.TrimSpace(key); key == "" {
		return "unknown", true
	}
	desired, winSec := "healthy", recoverSec
	if winSec < 10 {
		winSec = 120
	}
	if timedOut {
		desired, winSec = "unhealthy", failoverSec
		if winSec < 10 {
			winSec = 60
		}
	}
	win := time.Duration(winSec) * time.Second
	g.mu.Lock()
	defer g.mu.Unlock()
	maps.DeleteFunc(g.states, func(_ string, st forwardGroupHealthDecisionState) bool {
		return now.Sub(st.lastSeenAt) > forwardGroupHealthDecisionTTL
	})
	st, ok := g.states[key]
	if !ok {
		evictOldestMapEntries(g.states, maxForwardGroupHealthStates-1, max(maxForwardGroupHealthStates/8, 1), func(a, b forwardGroupHealthDecisionState) int { return a.lastSeenAt.Compare(b.lastSeenAt) })
		st = forwardGroupHealthDecisionState{stable: "unknown", lastSeenAt: now}
		if desired == "healthy" {
			st.stable = "healthy"
		} else {
			st.pending, st.pendingAt = desired, now
		}
		g.states[key] = st
		return st.stable, desired != "healthy"
	}
	st.lastSeenAt = now
	if st.stable == desired || (st.stable == "unknown" && desired == "healthy") || (st.pending == desired && !st.pendingAt.IsZero() && now.Sub(st.pendingAt) >= win) {
		st.stable, st.pending, st.pendingAt = desired, "", time.Time{}
		g.states[key] = st
		return st.stable, false
	}
	if st.pending != desired || st.pendingAt.IsZero() {
		st.pending, st.pendingAt = desired, now
	}
	g.states[key] = st
	return st.stable, true
}

// TCPing report gate.
type tcpingProbeCounter struct {
	epoch            string
	count, successes int
	seenAt           time.Time
}
type tcpingReportGateState struct {
	signature              string
	latencyMs              int
	reportedAt, lastSeenAt time.Time
}
type tcpingReportGate struct {
	mu       sync.Mutex
	states   map[string]tcpingReportGateState
	counters map[string]*tcpingProbeCounter
}
type tcpingReportGatePlan struct {
	results, tunnels, forwardGroups []map[string]any
	updates                         map[string]tcpingReportGateState
}

func newTCPingReportGate() *tcpingReportGate {
	return &tcpingReportGate{states: map[string]tcpingReportGateState{}, counters: map[string]*tcpingProbeCounter{}}
}

func tcpingFieldStr(m map[string]any, k string) string {
	if m[k] == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(m[k]))
}

func tcpingFieldInt(m map[string]any, k string) int {
	switch v := m[k].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	}
	return atoi(tcpingFieldStr(m, k))
}

func tcpingProbeKey(kind string, m map[string]any) string {
	if pk := tcpingFieldStr(m, "probeKey"); pk != "" {
		return pk
	}
	return strings.Join([]string{kind, tcpingFieldStr(m, "ruleId"), tcpingFieldStr(m, "tunnelId"), tcpingFieldStr(m, "groupId"), tcpingFieldStr(m, "memberId"), tcpingFieldStr(m, "targetIp"), tcpingFieldStr(m, "targetPort"), tcpingFieldStr(m, "method"), tcpingFieldStr(m, "hopIndex"), tcpingFieldStr(m, "hopCount"), tcpingFieldStr(m, "seriesKey")}, ":")
}

func tcpingUnitKey(kind string, m map[string]any) string {
	if kind == "tunnel" {
		return fmt.Sprintf("tunnel:%d:%s", tcpingFieldInt(m, "tunnelId"), tcpingFieldStr(m, "topologyKey"))
	}
	if kind == "forwardGroup" {
		return fmt.Sprintf("forward-group:%d:%s", tcpingFieldInt(m, "groupId"), tcpingFieldStr(m, "topologyKey"))
	}
	return kind + ":" + tcpingProbeKey(kind, m)
}

func (g *tcpingReportGate) countReports(kind string, reports []map[string]any, now time.Time) []map[string]any {
	out := make([]map[string]any, 0, len(reports))
	for _, r := range reports {
		if r == nil {
			continue
		}
		if tcpingFieldStr(r, "method") == "self" {
			out = append(out, r)
			continue
		}
		idRaw, _ := json.Marshal([]string{kind, tcpingFieldStr(r, "ruleId"), tcpingFieldStr(r, "tunnelId"), tcpingFieldStr(r, "groupId"), tcpingFieldStr(r, "memberId"), tcpingProbeKey(kind, r), tcpingFieldStr(r, "topologyKey"), tcpingFieldStr(r, "targetIp"), tcpingFieldStr(r, "targetPort"), tcpingFieldStr(r, "sourcePort"), tcpingFieldStr(r, "method"), tcpingFieldStr(r, "hopIndex"), tcpingFieldStr(r, "hopCount"), tcpingFieldStr(r, "seriesKey"), tcpingFieldStr(r, "probeType")})
		key, cnt := sha256Hex(idRaw), tcpingFieldInt(r, "probeCount")
		if cnt < 1 || cnt > 1024 {
			cnt = 1
		}
		to, _ := r["isTimeout"].(bool)
		var succ int
		if _, hasSucc := r["probeSuccesses"]; hasSucc {
			succ = tcpingFieldInt(r, "probeSuccesses")
		} else if !to {
			succ = cnt
		}
		succ = min(max(succ, 0), cnt)
		c := g.counters[key]
		if c != nil && c.count > tcpingCounterMax-cnt {
			delete(g.counters, key)
			c = nil
		}
		if c == nil {
			var rnd [16]byte
			if _, err := rand.Read(rnd[:]); err != nil {
				out = append(out, r)
				continue
			}
			c = &tcpingProbeCounter{epoch: hex.EncodeToString(rnd[:])}
			g.counters[key] = c
		}
		c.count, c.successes, c.seenAt = c.count+cnt, c.successes+succ, now
		cl := maps.Clone(r)
		cl["probeCounterEpoch"], cl["probeTotalCount"], cl["probeTotalSuccesses"] = c.epoch, c.count, c.successes
		out = append(out, cl)
		evictOldestMapEntries(g.counters, tcpingCounterCapacity, max(tcpingCounterCapacity/8, 1), func(a, b *tcpingProbeCounter) int { return a.seenAt.Compare(b.seenAt) })
	}
	return out
}

func (g *tcpingReportGate) plan(results, tunnels, forwardGroups []map[string]any, force bool, now time.Time) tcpingReportGatePlan {
	groups, lats, tunnelUnits, healthUnits := map[string][]string{}, map[string][2]int{}, map[string]bool{}, map[string]bool{}
	add := func(kind string, reps []map[string]any, bypassTunnel bool) {
		for _, r := range reps {
			if r == nil {
				continue
			}
			uk := tcpingUnitKey(kind, r)
			if kind == "tunnel" {
				tunnelUnits[uk] = true
			}
			if (kind == "rule" || kind == "forwardGroup") && tcpingFieldStr(r, "healthStatus") != "" {
				healthUnits[uk] = true
			}
			if bypassTunnel && tcpingFieldInt(r, "tunnelId") > 0 {
				continue
			}
			to, _ := r["isTimeout"].(bool)
			groups[uk] = append(groups[uk], fmt.Sprintf("%s=%t:%s:%d/%d", tcpingProbeKey(kind, r), to, tcpingFieldStr(r, "healthStatus"), tcpingFieldInt(r, "probeCount"), tcpingFieldInt(r, "probeSuccesses")))
			u := lats[uk]
			if to {
				u[1] = 1
			} else {
				u[0] = max(u[0], tcpingFieldInt(r, "latencyMs"))
			}
			lats[uk] = u
		}
	}
	add("rule", results, true)
	add("tunnel", tunnels, false)
	add("forwardGroup", forwardGroups, false)
	sel, upd := make(map[string]bool, len(groups)), make(map[string]tcpingReportGateState, len(groups))
	g.mu.Lock()
	maps.DeleteFunc(g.counters, func(_ string, c *tcpingProbeCounter) bool { return now.Sub(c.seenAt) > tcpingReportStateTTL })
	results, tunnels, forwardGroups = g.countReports("rule", results, now), g.countReports("tunnel", tunnels, now), g.countReports("forwardGroup", forwardGroups, now)
	maps.DeleteFunc(g.states, func(_ string, st tcpingReportGateState) bool { return now.Sub(st.lastSeenAt) > tcpingReportStateTTL })
	for uk, vals := range groups {
		slices.Sort(vals)
		sig, ul := strings.Join(vals, "|"), lats[uk]
		st, ex := g.states[uk]
		if ex {
			st.lastSeenAt = now
			g.states[uk] = st
		}
		every := tcpingSteadyReportEvery
		if healthUnits[uk] {
			every = tcpingHealthReportEvery
		} else if tunnelUnits[uk] {
			every = tcpingTunnelReportEvery
		}
		drop := st.latencyMs - ul[0]
		latRec := ex && ul[1] == 0 && ul[0] > 0 && st.latencyMs > ul[0] && ((st.latencyMs >= 50 && ul[0] <= st.latencyMs/2 && drop >= 35) || (st.latencyMs >= 100 && ul[0] < 100 && drop >= 40))
		if force || !ex || st.signature != sig || latRec || now.Sub(st.reportedAt) >= every {
			sel[uk], upd[uk] = true, tcpingReportGateState{sig, ul[0], now, now}
		}
	}
	g.mu.Unlock()
	filter := func(reps []map[string]any, kind string, bypassTunnel bool) []map[string]any {
		return slices.DeleteFunc(slices.Clone(reps), func(r map[string]any) bool {
			return !((bypassTunnel && tcpingFieldInt(r, "tunnelId") > 0) || sel[tcpingUnitKey(kind, r)])
		})
	}
	return tcpingReportGatePlan{filter(results, "rule", true), filter(tunnels, "tunnel", false), filter(forwardGroups, "forwardGroup", false), upd}
}

func (g *tcpingReportGate) commit(p tcpingReportGatePlan) {
	g.mu.Lock()
	defer g.mu.Unlock()
	maps.Copy(g.states, p.updates)
	if len(g.states) > tcpingCounterCapacity {
		now := time.Now()
		maps.DeleteFunc(g.states, func(_ string, st tcpingReportGateState) bool { return now.Sub(st.lastSeenAt) > tcpingReportStateTTL })
		evictOldestMapEntries(g.states, tcpingCounterCapacity, max(tcpingCounterCapacity/8, 1), func(a, b tcpingReportGateState) int { return a.lastSeenAt.Compare(b.lastSeenAt) })
	}
}
