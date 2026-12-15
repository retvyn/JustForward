package main

import (
	"bufio"
	"bytes"
	"cmp"
	"container/list"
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
	activeTrafficReportEvery, steadyTrafficReportEvery, idleHostTrafficReportEvery       = 10 * time.Second, 30 * time.Second, 5 * time.Minute
	pendingTrafficReportFile, trafficReportIdentityFile                                  = "traffic_report.pending", "traffic_report.identity"
	trafficConnectionSourceConntrack, trafficConnectionSourceProcessNFT                  = "conntrack-snapshot-v1", "process-nft-v1"
	trafficConnectionSourceProcessIptables, trafficSourceGostNative                      = "process-iptables-v1", "gost-native-v1"
	trafficSourceGuardNative                                                             = "guard-native-v1"
	tcpingSteadyReportEvery, tcpingTunnelReportEvery, tcpingHealthReportEvery            = 5 * time.Minute, time.Minute, time.Minute
	tcpingReportStateTTL, forwardGroupHealthDecisionTTL                                  = 30 * time.Minute, 30 * time.Minute
)

var (
	agentStateDir, trafficStateDir                                                                      = "/var/lib/justforward-agent", "/var/lib/justforward-agent"
	tcpingCursorMu, networkTargetDNSMu, trafficPrevMu, conntrackFlowMu                                  sync.Mutex
	freshProcessConnMu, trafficStateDurabilityMu                                                        sync.Mutex
	tcpingRuleCursor, tcpingTunnelCursor, tcpingForwardGroupCursor                                      int
	tcpingCollectRunning                                                                                int32
	tcpingProbeRunning, trafficLocalSnapshotRunning, sourceAnalyticsEnabled, strictHostTrafficReporting atomic.Bool
	trafficStateDirectoryDirty                                                                          atomic.Bool
	systemPingSlots                                                                                     = make(chan struct{}, 8)
	networkTargetDNSCache, networkTargetDNSCalls                                                        = map[string]networkTargetDNSCacheEntry{}, map[string]*networkTargetDNSCall{}
	lookupNetworkTargetIPs, dialNetworkTimeout                                                          = net.DefaultResolver.LookupIPAddr, net.DialTimeout
	trafficPrevCache                                                                                    = map[string]trafficPrevState{}
	conntrackFlowsByPort, conntrackTotalsByPort                                                         = map[uint16]map[conntrackTupleKey]struct{}{}, map[uint16]uint64{}
	freshProcessConnRule                                                                                = map[string]int{}
	lastRuleTrafficReportAt, lastHostTrafficReportAt                                                    time.Time
	activeTrafficReportNanos                                                                            atomic.Int64
	trafficReportSequence                                                                               atomic.Uint64
	kernelTrafficUnavailable, trafficStateDirectorySync                                                 = detectKernelTrafficUnavailable, syncTrafficStateDirectory
	sourceSampler                                                                                       = sourceAnalyticsSampler{}
	agentTCPingReportGate                                                                               = newTCPingReportGate()
	agentForwardGroupHealthDecisions                                                                    = &forwardGroupHealthDecisionGate{states: map[string]forwardGroupHealthDecisionState{}}
	trafficStateDirectoryMutationSeq                                                                    uint64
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
	trafficCounterFamilyProcess
)

type trafficDiagnosticsSnapshot struct {
	iptablesMarkers, ip6tablesMarkers, nftProcessMarkers map[string]bool
	nftMarkers                                           map[int]bool
}
type trafficPrevState struct {
	ruleID                            int
	in, out, conns                    uint64
	connSource, byteSource, byteEpoch string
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
	doIf(input != "", func() { cmd.Stdin = strings.NewReader(input) })
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, errors.New(compactShellFailureOutput(out, err, ctx.Err() != nil))
	}
	return out, nil
}
func withConntrackReader(fn func(io.Reader) error) error {
	for _, p := range []string{"/proc/net/nf_conntrack", "/proc/net/ip_conntrack"} {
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
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return errors.New("conntrack start failed")
	}
	if err := cmd.Start(); err != nil {
		_ = pipe.Close()
		return errors.New("conntrack start failed")
	}
	scanErr := fn(pipe)
	doIf(scanErr != nil && cmd.Process != nil, func() { _ = cmd.Process.Kill() })
	return mapBool(scanErr != nil, scanErr, cmd.Wait())
}

// Traffic state durability & exclusive lock.
func flushTrafficStateDir(dir string, markDirty bool) error {
	var seq uint64
	var skip bool
	withLock(&trafficStateDurabilityMu, func() {
		if markDirty {
			trafficStateDirectoryMutationSeq++
			trafficStateDirectoryDirty.Store(true)
		} else if !trafficStateDirectoryDirty.Load() {
			skip = true
		}
		seq = trafficStateDirectoryMutationSeq
	})
	if skip {
		return nil
	}
	if err := trafficStateDirectorySync(dir); err != nil {
		return err
	}
	withLock(&trafficStateDurabilityMu, func() {
		doIf(trafficStateDirectoryMutationSeq == seq, func() { trafficStateDirectoryDirty.Store(false) })
	})
	return nil
}
func syncTrafficStateDirectoryAfterMutation(dir string) error { return flushTrafficStateDir(dir, true) }
func ensureTrafficStateDirectoryDurable(dir string) error     { return flushTrafficStateDir(dir, false) }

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
		owner := strings.TrimSpace(string(raw))
		return nil, fmt.Errorf("another JustForward Agent is already using %s%s: %w", stateDir, mapBool(owner != "", " (pid "+owner+")", ""), err)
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
	uErr, cErr := unlockAgentStateFile(f), f.Close()
	return mapBool(uErr != nil, uErr, cErr)
}

// Traffic source & counter accounting helpers.
func isNativeTrafficSource(s string) bool {
	return s == trafficSourceGostNative || s == trafficSourceGuardNative
}
func isPersistentProcessConnectionSource(s string) bool {
	return s == trafficConnectionSourceProcessNFT || s == trafficConnectionSourceProcessIptables
}
func validTrafficConnectionSource(s string) bool {
	return s == "" || s == trafficConnectionSourceConntrack || isPersistentProcessConnectionSource(s) || isNativeTrafficSource(s)
}
func normalizeTrafficConnectionSource(s string) string {
	return mapBool(validTrafficConnectionSource(s) && s != "", s, trafficConnectionSourceConntrack)
}
func validTrafficByteIdentity(src, epoch string) bool {
	if isNativeTrafficSource(src) {
		d, err := hex.DecodeString(epoch)
		return err == nil && len(d) == sha256.Size
	}
	return (src == "" || src == "native-nft-v1" || src == "iptables-v1" || isPersistentProcessConnectionSource(src)) && epoch == ""
}
func detectKernelTrafficUnavailable() bool {
	data, err := os.ReadFile("/proc/self/status")
	if runtime.GOOS != "linux" || err != nil {
		return false
	}
	return anyLine(string(data), func(l string) bool {
		if v, ok := strings.CutPrefix(l, "CapBnd:"); ok {
			mask, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return err == nil && mask&(1<<12) == 0
		}
		return false
	})
}
func markFreshProcessConnectionCounter(port, ruleID int) {
	doIf(port > 0 && ruleID > 0, func() { withLock(&freshProcessConnMu, func() { freshProcessConnRule[strconv.Itoa(port)] = ruleID }) })
}
func freshProcessConnectionCounter(port string, ruleID int) (ok bool) {
	withLock(&freshProcessConnMu, func() { ok = ruleID > 0 && freshProcessConnRule[port] == ruleID })
	return ok
}
func clearFreshProcessConnectionCounter(port string, ruleID int) {
	withLock(&freshProcessConnMu, func() {
		doIf(ruleID <= 0 || freshProcessConnRule[port] == ruleID, func() { delete(freshProcessConnRule, port) })
	})
}
func trafficCounterFamilyForForwardType(ft string) trafficCounterFamily {
	n := strings.ToLower(strings.TrimSpace(ft))
	switch {
	case n == "justforward" || strings.HasPrefix(n, "justforward-") || n == "gost-tunnel" || strings.HasPrefix(n, "gost-tunnel-"):
		return trafficCounterFamilyNone
	case n == "nftables":
		return trafficCounterFamilyNativeNFT
	case n == "iptables":
		return trafficCounterFamilyIptables
	}
	return trafficCounterFamilyProcess
}
func shouldCollectRuleTraffic(s localRuleState) bool {
	return s.RuleID > 0 && parseStatePort(s.Port) > 0 && trafficCounterFamilyForForwardType(s.ForwardType) != trafficCounterFamilyNone
}
func hasCompleteProcessLayout(s localRuleState, markers map[string]bool, suffixes ...string) bool {
	return s.Port != "" && !slices.ContainsFunc(runtimeProtocols(s.Protocol), func(p string) bool {
		return slices.ContainsFunc(suffixes, func(suf string) bool { return !markers[s.Port+":"+p+":"+suf] })
	})
}
func processConnectionCounterSource(s localRuleState, d trafficDiagnosticsSnapshot) string {
	if trafficCounterFamilyForForwardType(s.ForwardType) != trafficCounterFamilyProcess {
		return ""
	}
	if hasCompleteProcessLayout(s, d.nftProcessMarkers, "in", "out") {
		return mapBool(hasCompleteProcessLayout(s, d.nftProcessMarkers, "conn"), trafficConnectionSourceProcessNFT, "")
	}
	return mapBool(hasCompleteProcessLayout(s, d.iptablesMarkers, "in", "out", "conn") || hasCompleteProcessLayout(s, d.ip6tablesMarkers, "in", "out", "conn"), trafficConnectionSourceProcessIptables, "")
}
func kernelTrafficByteSource(s localRuleState, d trafficDiagnosticsSnapshot) string {
	switch trafficCounterFamilyForForwardType(s.ForwardType) {
	case trafficCounterFamilyNativeNFT:
		return "native-nft-v1"
	case trafficCounterFamilyIptables:
		return "iptables-v1"
	case trafficCounterFamilyProcess:
		return mapBool(hasCompleteProcessLayout(s, d.nftProcessMarkers, "in", "out"), trafficConnectionSourceProcessNFT, trafficConnectionSourceProcessIptables)
	}
	return ""
}
func delta(cur, prev uint64) uint64 { return mapBool(cur >= prev, cur-prev, cur) }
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
	prevTotal := mapBool(fresh, uint64(0), prev.conns)
	if prev.ruleID > 0 && prev.ruleID == s.RuleID && prev.connSource != "" && prev.connSource != src && !fresh {
		prevTotal = mapBool(prev.connSource == trafficConnectionSourceConntrack && isPersistentProcessConnectionSource(src), uint64(0), total)
	}
	return total, src, prevTotal
}

// Native GOST & Guard traffic snapshots.
func parseGostTrafficSnapshot(data []byte, states []localRuleState, runtimeEpoch string) (map[string]nativeTrafficSample, error) {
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
	out := map[string]nativeTrafficSample{}
	for _, st := range states {
		if strings.ToLower(strings.TrimSpace(st.ForwardType)) != "gost" || !shouldCollectRuleTraffic(st) {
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
			_, port, err := net.SplitHostPort(svc.Addr)
			if err != nil || port != st.Port || svc.Listener.Type != proto || !svc.Metadata.EnableStats || svc.Metadata.ResetTraffic ||
				svc.Status == nil || svc.Status.Stats == nil || svc.Status.CreateTime <= 0 || (svc.Status.State != "running" && svc.Status.State != "ready") {
				complete = false
				break
			}
			s2 := svc.Status.Stats
			if ^uint64(0)-sample.counters.In < s2.InputBytes || ^uint64(0)-sample.counters.Out < s2.OutputBytes || ^uint64(0)-sample.counters.Connections < s2.TotalConns {
				complete = false
				break
			}
			sample.counters.In, sample.counters.Out, sample.counters.Connections = sample.counters.In+s2.InputBytes, sample.counters.Out+s2.OutputBytes, sample.counters.Connections+s2.TotalConns
			epoch += ":" + name + ":" + strconv.FormatInt(svc.Status.CreateTime, 10)
		}
		doIf(complete, func() { sample.epoch = sha256Hex([]byte(epoch)); out[st.Port] = sample })
	}
	return out, nil
}

var (
	gostServiceStatsUnsupportedMu sync.Mutex
	gostServiceStatsUnsupported   = map[string]bool{}
)

func gostNativeTrafficSnapshot(states []localRuleState) map[string]nativeTrafficSample {
	if !slices.ContainsFunc(states, func(s localRuleState) bool { return strings.ToLower(strings.TrimSpace(s.ForwardType)) == "gost" }) {
		return nil
	}
	sock := gostAPIDir + "/" + runtimeServiceName + ".sock"
	info, err := os.Stat(sock)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return nil
	}
	epoch := strconv.FormatInt(info.ModTime().UnixNano(), 10)
	sockKey := filepath.Clean(sock) + "@" + epoch
	gostServiceStatsUnsupportedMu.Lock()
	skipFast := gostServiceStatsUnsupported[sockKey]
	gostServiceStatsUnsupportedMu.Unlock()

	api, closeIdle := localGostAPI(sock)
	defer closeIdle()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var data []byte
	if !skipFast {
		data, err = api.request(ctx, "GET", "/service-stats", nil)
		if err != nil {
			var apiErr *unixAPIError
			if errors.As(err, &apiErr) && apiErr.status == http.StatusNotFound {
				gostServiceStatsUnsupportedMu.Lock()
				if len(gostServiceStatsUnsupported) >= 8 {
					clear(gostServiceStatsUnsupported)
				}
				gostServiceStatsUnsupported[sockKey] = true
				gostServiceStatsUnsupportedMu.Unlock()
				data, err = api.request(ctx, "GET", "", nil)
			}
		}
	} else {
		data, err = api.request(ctx, "GET", "", nil)
	}
	if err == nil {
		samples, _ := parseGostTrafficSnapshot(data, states, epoch)
		return samples
	}
	return nil
}
func guardNativeTrafficSnapshot(states []localRuleState) map[string]nativeTrafficSample {
	out := rustDataplane.trafficSnapshot(states)
	doIf(out == nil, func() { out = map[string]nativeTrafficSample{} })
	withLock(&protocolGuardMu, func() {
		for _, st := range states {
			if strings.ToLower(strings.TrimSpace(st.ForwardType)) == "guard" {
				if srv := protocolGuards[guardID(guardRule{RuleID: st.RuleID, ListenPort: parseStatePort(st.Port)})]; srv != nil && !isChannelClosed(srv.done) && srv.trafficEpoch != "" && normalizeRuntimeProtocol(srv.rule.Protocol) == normalizeRuntimeProtocol(st.Protocol) {
					out[st.Port] = nativeTrafficSample{trafficCounters{srv.trafficIn.Load(), srv.trafficOut.Load(), srv.trafficConns.Load()}, srv.trafficEpoch, trafficSourceGuardNative}
				}
			}
		}
	})
	return out
}

// Durable traffic persistence.
func newTrafficReportID() string {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err == nil {
		return "agent-" + hex.EncodeToString(nonce[:])
	}
	return fmt.Sprintf("agent-%x-%x", time.Now().UnixNano(), trafficReportSequence.Add(1))
}
func trafficReportProducerID(id string) string { return "agent-" + strings.TrimSpace(id) }
func pendingTrafficReportPath() string         { return trafficStateDir + "/" + pendingTrafficReportFile }
func trafficReportIdentityForPanel(cfg Config, panelURL string) string {
	return sha256Hex([]byte(strings.TrimRight(strings.TrimSpace(panelURL), "/") + "\x00" + cfg.Token))
}
func writeTrafficStateFile(path string, data []byte, mode os.FileMode) error {
	return writeTrafficStateFileOpt(path, data, mode, true)
}
func writeTrafficStateFileOpt(path string, data []byte, mode os.FileMode, syncDir bool) error {
	return runErr(
		func() error { return ensureTrafficStateDirectoryDurable(trafficStateDir) },
		func() error {
			tmp, err := writeTempFile(trafficStateDir, ".traffic-state-*", data, 0755, mode, true)
			if err != nil {
				return err
			}
			if syncDir {
				err = replaceTrafficStateFile(tmp, path, trafficStateDir)
			} else {
				err = replaceTrafficStateFileNoSync(tmp, path)
			}
			if err != nil {
				_ = os.Remove(tmp)
			}
			return err
		},
	)
}
func ensureTrafficReportIdentity(identity string) error {
	path := trafficStateDir + "/" + trafficReportIdentityFile
	return runErr(
		func() error { return errIf(strings.TrimSpace(identity) == "", "traffic report identity is empty") },
		func() error { return ensureTrafficStateDirectoryDurable(trafficStateDir) },
		func() error {
			if raw, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(raw)) == identity {
				return nil
			} else if err != nil && !os.IsNotExist(err) {
				return err
			}
			return runErr(clearTrafficBaselinesForIdentityChange, func() error { return writeTrafficStateFile(path, []byte(identity+"\n"), 0600) })
		},
	)
}
func clearTrafficBaselinesForIdentityChange() error {
	if err := ensureTrafficStateDirectoryDurable(trafficStateDir); err != nil {
		return err
	}
	if files, err := os.ReadDir(trafficStateDir); err == nil {
		for _, f := range files {
			if n := f.Name(); strings.HasPrefix(n, "traffic_") && strings.HasSuffix(n, ".prev") {
				if err := removeTrafficStateFile(trafficStateDir+"/"+n, trafficStateDir); err != nil {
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
	withLock(&trafficPrevMu, func() { clear(trafficPrevCache) })
	withLock(&conntrackFlowMu, func() { clear(conntrackFlowsByPort); clear(conntrackTotalsByPort) })
	withLock(&freshProcessConnMu, func() { clear(freshProcessConnRule) })
	lastRuleTrafficReportAt, lastHostTrafficReportAt = time.Time{}, time.Time{}
	return nil
}
func validatePendingTrafficReport(r pendingTrafficReport) error {
	if d, err := hex.DecodeString(r.Identity); err != nil || len(d) != sha256.Size || r.Identity != strings.ToLower(r.Identity) {
		return errors.New("traffic report identity is invalid")
	}
	rid, ok1 := r.Payload["reportId"].(string)
	pid, ok2 := r.Payload["reportProducerId"].(string)
	if !ok1 || rid == "" || len(rid) > 128 || !ok2 || pid != trafficReportProducerID(r.Identity) ||
		r.StatCount != len(r.Baselines) || r.HasRuleTraffic != (r.StatCount > 0) || (r.StatCount == 0 && !r.HasHostTraffic) {
		return errors.New("traffic report metadata invalid")
	}
	ports := map[string]bool{}
	for _, b := range r.Baselines {
		if p, err := strconv.Atoi(b.Port); err != nil || !validActionPort(p) || strconv.Itoa(p) != b.Port || ports[b.Port] || b.RuleID <= 0 || !validTrafficConnectionSource(b.ConnSource) || !validTrafficByteIdentity(b.ByteSource, b.ByteEpoch) {
			return fmt.Errorf("traffic report baseline invalid port=%s", b.Port)
		}
		ports[b.Port] = true
	}
	return nil
}
func savePendingTrafficReport(r pendingTrafficReport) error {
	var raw []byte
	return runErr(
		func() error { return validatePendingTrafficReport(r) },
		func() (err error) { raw, err = json.Marshal(r); return err },
		func() error { return writeTrafficStateFile(pendingTrafficReportPath(), raw, 0600) },
	)
}
func loadPendingTrafficReport(expectedID string) (r pendingTrafficReport, ok bool, err error) {
	if err = ensureTrafficStateDirectoryDurable(trafficStateDir); err != nil {
		return
	}
	raw, rerr := os.ReadFile(pendingTrafficReportPath())
	if rerr != nil {
		return r, false, mapBool(os.IsNotExist(rerr), error(nil), rerr)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err = runErr(func() error { return dec.Decode(&r) }, func() error { return validatePendingTrafficReport(r) }); err != nil {
		return pendingTrafficReport{}, false, err
	}
	if expectedID != "" && r.Identity != expectedID {
		return pendingTrafficReport{}, false, clearTrafficBaselinesForIdentityChange()
	}
	return r, true, nil
}
func completePendingTrafficReport(r pendingTrafficReport) error {
	if err := runErr(func() error { return ensureTrafficStateDirectoryDurable(trafficStateDir) }, func() error { return validatePendingTrafficReport(r) }); err != nil {
		return err
	}
	wroteAny := false
	for _, b := range r.Baselines {
		raw, err := os.ReadFile(trafficStateDir + "/port_" + b.Port + ".rule")
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		curRID, err := strconv.Atoi(strings.TrimSpace(string(raw)))
		if err != nil || curRID <= 0 {
			return fmt.Errorf("invalid current rule id for port %s", b.Port)
		}
		if curRID == b.RuleID {
			written, err := writePrevStateOpt(b.Port, trafficPrevState{b.RuleID, b.In, b.Out, b.Conns, normalizeTrafficConnectionSource(b.ConnSource), b.ByteSource, b.ByteEpoch}, false)
			if err != nil {
				return err
			}
			if written {
				wroteAny = true
			}
		}
	}
	if wroteAny {
		if err := syncTrafficStateDirectoryAfterMutation(trafficStateDir); err != nil {
			return err
		}
	}
	if err := removeTrafficStateFile(pendingTrafficReportPath(), trafficStateDir); err != nil {
		return err
	}
	now := time.Now()
	doIf(r.HasRuleTraffic, func() { lastRuleTrafficReportAt = now })
	doIf(r.HasHostTraffic, func() { lastHostTrafficReportAt = now })
	return nil
}
func readPrevState(port string) trafficPrevState {
	var st trafficPrevState
	var cached bool
	withLock(&trafficPrevMu, func() { st, cached = trafficPrevCache[port] })
	if cached {
		return st
	}
	if raw, err := os.ReadFile(trafficStateDir + "/traffic_" + port + ".prev"); err == nil {
		ls := strings.Split(strings.TrimSpace(string(raw)), "\n")
		get := func(i int) string { return mapBool(i < len(ls), strings.TrimSpace(ls[min(i, len(ls)-1)]), "") }
		u := func(i int) uint64 { v, _ := strconv.ParseUint(get(i), 10, 64); return v }
		if len(ls) >= 3 {
			rid, _ := strconv.Atoi(get(0))
			cs := get(4)
			st = trafficPrevState{rid, u(1), u(2), u(3), mapBool(validTrafficConnectionSource(cs), normalizeTrafficConnectionSource(cs), trafficConnectionSourceConntrack), get(5), get(6)}
		} else if len(ls) == 2 {
			st = trafficPrevState{in: u(0), out: u(1), connSource: trafficConnectionSourceConntrack}
		}
	}
	withLock(&trafficPrevMu, func() { trafficPrevCache[port] = st })
	return st
}
func writePrevState(port string, next trafficPrevState) error {
	_, err := writePrevStateOpt(port, next, true)
	return err
}
func writePrevStateOpt(port string, next trafficPrevState, syncDir bool) (bool, error) {
	next.connSource = normalizeTrafficConnectionSource(next.connSource)
	var prev trafficPrevState
	var ok bool
	withLock(&trafficPrevMu, func() { prev, ok = trafficPrevCache[port] })
	wrote := false
	if !ok || prev != next {
		data := []byte(fmt.Sprintf("%d\n%d\n%d\n%d\n%s\n%s\n%s\n", next.ruleID, next.in, next.out, next.conns, next.connSource, next.byteSource, next.byteEpoch))
		if err := writeTrafficStateFileOpt(trafficStateDir+"/traffic_"+port+".prev", data, 0644, syncDir); err != nil {
			return false, err
		}
		withLock(&trafficPrevMu, func() { trafficPrevCache[port] = next })
		wrote = true
	}
	doIf(isPersistentProcessConnectionSource(next.connSource), func() { clearFreshProcessConnectionCounter(port, next.ruleID) })
	return wrote, nil
}
func invalidateTrafficPrev(port string) {
	withLock(&trafficPrevMu, func() { delete(trafficPrevCache, port) })
}

// Traffic collection scheduling, kernel/conntrack snapshots, and source analytics.
func configuredActiveTrafficReportInterval() time.Duration {
	d := time.Duration(activeTrafficReportNanos.Load())
	return mapBool(d >= activeTrafficReportEvery && d <= steadyTrafficReportEvery, d, activeTrafficReportEvery)
}
func setActiveTrafficReportIntervalSeconds(seconds int) {
	doIf(seconds > 0, func() {
		iv, prev := min(max(time.Duration(seconds)*time.Second, activeTrafficReportEvery), steadyTrafficReportEvery), configuredActiveTrafficReportInterval()
		activeTrafficReportNanos.Store(int64(iv))
		doIf(iv < prev, func() {
			withLock(&trafficCollectMu, func() { nextTrafficCollectInterval = min(nextTrafficCollectInterval, iv) })
			wakeAgentMetricsScheduler()
		})
	})
}
func hostTrafficReportInterval() time.Duration {
	if strictHostTrafficReporting.Load() {
		return steadyTrafficReportEvery
	}
	return idleHostTrafficReportEvery
}
func setStrictHostTrafficReporting(enabled bool) {
	prev := strictHostTrafficReporting.Swap(enabled)
	if enabled && !prev {
		withLock(&trafficCollectMu, func() {
			if nextTrafficCollectInterval > steadyTrafficReportEvery {
				nextTrafficCollectInterval = steadyTrafficReportEvery
			}
		})
		wakeAgentMetricsScheduler()
	}
}
func trafficCollectionIntervalForRuleCount(n int) time.Duration {
	if n <= 0 {
		return hostTrafficReportInterval()
	}
	base := trafficCollectInterval
	for _, t := range [][2]int{{500, 15}, {300, 12}, {150, 8}, {50, 5}} {
		if n >= t[0] {
			base = time.Duration(t[1]) * time.Second
			break
		}
	}
	return max(base, agentPeriodicInterval(configuredActiveTrafficReportInterval(), "traffic"))
}
func trafficCollectBackoffInterval(base, elapsed time.Duration) time.Duration {
	if base >= idleHostTrafficReportEvery {
		return base
	}
	next := base * time.Duration(mapBool(elapsed >= 5*time.Second, 3, mapBool(elapsed >= 2*time.Second, 2, 1)))
	return min(max(next, trafficCollectInterval), trafficCollectMaxInterval)
}
func scheduleTrafficCollection(cfg Config) bool {
	now, started := time.Now(), false
	withLock(&trafficCollectMu, func() {
		if !trafficCollectRunning && (lastTrafficCollectAt.IsZero() || now.Sub(lastTrafficCollectAt) >= nextTrafficCollectInterval) && atomic.LoadInt64(&actionPendingCount) == 0 {
			trafficCollectRunning, lastTrafficCollectAt, started = true, now, true
		}
	})
	doIf(started, func() {
		go func() {
			next := collectTraffic(cfg)
			withLock(&trafficCollectMu, func() {
				nextTrafficCollectInterval, lastTrafficCollectAt, trafficCollectRunning = next, time.Now(), false
			})
		}()
	})
	return started
}
func prioritizeTrafficCollectionForRules(n int) {
	doIf(n > 0, func() {
		withLock(&trafficCollectMu, func() {
			doIf(nextTrafficCollectInterval >= idleHostTrafficReportEvery, func() { lastTrafficCollectAt, nextTrafficCollectInterval = time.Time{}, trafficCollectInterval })
		})
	})
}
func postAndCompleteTrafficReport(cfg Config, panelURL string, pending pendingTrafficReport) {
	resp := map[string]any{}
	if err := postToPanelURL(cfg, panelURL, "/api/agent/traffic", pending.Payload, &resp); err != nil {
		logAgentCommError("traffic-report", err)
		return
	}
	if en, ok := resp["sourceAnalyticsEnabled"].(bool); ok {
		sourceAnalyticsEnabled.Store(en)
	}
	if sec, ok := resp["trafficReportInterval"].(float64); ok {
		setActiveTrafficReportIntervalSeconds(int(sec))
	}
	if err := completePendingTrafficReport(pending); err != nil {
		logRateLimited("traffic-report-complete-failed", agentReportLogInterval, "traffic report baseline commit failed: %v", err)
	}
}

func collectTraffic(cfg Config) time.Duration {
	started, discovered := time.Now(), readLocalRuleStates()
	states := slices.DeleteFunc(slices.Clone(discovered), func(s localRuleState) bool { return !shouldCollectRuleTraffic(s) })
	baseIv, panelURL := trafficCollectionIntervalForRuleCount(len(states)), currentPanelURL(cfg)
	identity := trafficReportIdentityForPanel(cfg, panelURL)
	if err := ensureTrafficReportIdentity(identity); err != nil {
		return trafficCollectBackoffInterval(baseIv, time.Since(started))
	}
	if pending, has, err := loadPendingTrafficReport(identity); err != nil || has {
		doIf(has, func() { postAndCompleteTrafficReport(cfg, panelURL, pending) })
		return trafficCollectBackoffInterval(baseIv, time.Since(started))
	}
	quietWait := mapBool(len(states) > 0, waitForFlagQuiet(tcpingProbeRunning.Load, 1500*time.Millisecond, 20*time.Millisecond), time.Duration(0))
	trafficLocalSnapshotRunning.Store(true)
	defer trafficLocalSnapshotRunning.Store(false)
	stats, baselines := []map[string]any{}, make([]persistedTrafficBaseline, 0, len(states))
	if len(states) > 0 {
		nativeSamples := gostNativeTrafficSnapshot(states)
		if nativeSamples == nil {
			nativeSamples = map[string]nativeTrafficSample{}
		}
		kernelUnavail, need := kernelTrafficUnavailable(), [4]bool{}
		for _, s := range states {
			if _, covered := nativeSamples[s.Port]; !covered {
				need[trafficCounterFamilyForForwardType(s.ForwardType)] = true
			}
		}
		iptCnt, nftCnt, nftProcCnt := map[string]trafficCounters{}, map[int]trafficCounters{}, map[string]trafficCounters{}
		diag := trafficDiagnosticsSnapshot{map[string]bool{}, map[string]bool{}, map[string]bool{}, map[int]bool{}}
		if !kernelUnavail {
			if need[trafficCounterFamilyNativeNFT] {
				nftCnt, diag.nftMarkers = nftablesCounterSnapshotWithDiagnostics()
			}
			if need[trafficCounterFamilyProcess] {
				nftProcCnt, diag.nftProcessMarkers = nftProcessCounterSnapshotWithDiagnostics()
			}
			needIpt := need[trafficCounterFamilyIptables]
			if !needIpt && need[trafficCounterFamilyProcess] {
				for _, s := range states {
					if _, covered := nativeSamples[s.Port]; !covered && trafficCounterFamilyForForwardType(s.ForwardType) == trafficCounterFamilyProcess && !hasCompleteProcessLayout(s, diag.nftProcessMarkers, "in", "out") {
						needIpt = true
						break
					}
				}
			}
			if needIpt {
				var id trafficDiagnosticsSnapshot
				iptCnt, id = iptablesCounterSnapshotWithDiagnostics()
				diag.iptablesMarkers, diag.ip6tablesMarkers = id.iptablesMarkers, id.ip6tablesMarkers
			}
		}
		var fbStates, kernelStates, ctStates []localRuleState
		for _, s := range states {
			if _, covered := nativeSamples[s.Port]; !covered && (kernelUnavail || !countingLayoutPresentForTrafficState(s, diag)) {
				fbStates = append(fbStates, s)
			}
		}
		if len(fbStates) > 0 {
			maps.Copy(nativeSamples, guardNativeTrafficSnapshot(fbStates))
		}
		for _, s := range states {
			if _, ok := nativeSamples[s.Port]; !ok {
				kernelStates = append(kernelStates, s)
				if !kernelUnavail && processConnectionCounterSource(s, diag) == "" {
					ctStates = append(ctStates, s)
				}
			}
		}
		connTotals := map[uint16]uint64{}
		if !kernelUnavail && len(ctStates) > 0 {
			connTotals = conntrackConnectionsSnapshot(ctStates)
		}
		missing := repairMissingCountingLayouts(kernelStates, diag)
		for _, s := range states {
			ns, native := nativeSamples[s.Port]
			if missing[s.Port] || (kernelUnavail && !native) {
				continue
			}
			f := trafficCounterFamilyForForwardType(s.ForwardType)
			counters := mapBool(f == trafficCounterFamilyIptables, iptCnt[s.Port], mapBool(f == trafficCounterFamilyNativeNFT, nftCnt[s.RuleID],
				mapBool(f == trafficCounterFamilyProcess, mapBool(hasCompleteProcessLayout(s, diag.nftProcessMarkers, "in", "out"), nftProcCnt[s.Port], iptCnt[s.Port]), trafficCounters{})))
			byteSrc, byteEpoch := kernelTrafficByteSource(s, diag), ""
			doIf(native, func() { counters, byteSrc, byteEpoch = ns.counters, ns.source, ns.epoch })
			prev := readPrevState(s.Port)
			prevConns, initial := prev.conns, prev.ruleID <= 0 || prev.ruleID != s.RuleID
			din, dout, newBase := trafficByteDeltas(prev, s.RuleID, counters, byteSrc, byteEpoch)
			connTotal, connSrc := counters.Connections, processConnectionCounterSource(s, diag)
			doIf(connSrc == "", func() {
				connTotal, connSrc = connTotals[uint16(parseStatePort(s.Port))], trafficConnectionSourceConntrack
			})
			if native {
				connTotal, connSrc = counters.Connections, ns.source
				doIf(newBase || prev.connSource != connSrc || connTotal < prevConns, func() { prevConns = connTotal })
			} else {
				connTotal, connSrc, prevConns = prepareConnectionCounterBaseline(s, prev, connTotal, connSrc)
			}
			dconns := delta(connTotal, prevConns)
			doIf(initial && !(isPersistentProcessConnectionSource(connSrc) && freshProcessConnectionCounter(s.Port, s.RuleID)), func() { dconns = 0 })
			next := trafficPrevState{s.RuleID, counters.In, counters.Out, connTotal, connSrc, byteSrc, byteEpoch}
			if din > 0 || dout > 0 || dconns > 0 {
				stats = append(stats, map[string]any{"ruleId": s.RuleID, "bytesIn": din, "bytesOut": dout, "connections": dconns})
				baselines = append(baselines, persistedTrafficBaseline{s.Port, next.ruleID, next.in, next.out, next.conns, next.connSource, next.byteSource, next.byteEpoch})
			} else {
				_ = writePrevState(s.Port, next)
			}
		}
	}
	now := time.Now()
	repRule := len(stats) > 0 && (lastRuleTrafficReportAt.IsZero() || now.Sub(lastRuleTrafficReportAt) >= agentPeriodicInterval(configuredActiveTrafficReportInterval(), "traffic"))
	var hostTraffic map[string]any
	doIf(repRule || lastHostTrafficReportAt.IsZero() || now.Sub(lastHostTrafficReportAt) >= hostTrafficReportInterval(), func() {
		hostTraffic = map[string]any{"bytesIn": netBytes(0), "bytesOut": netBytes(1)}
	})
	if repRule || hostTraffic != nil {
		payload := map[string]any{"stats": stats}
		if compactAgentReports.Load() {
			cs := make([][]any, len(stats))
			for i, st := range stats {
				cs[i] = []any{st["ruleId"], st["bytesIn"], st["bytesOut"], st["connections"]}
			}
			payload = map[string]any{"s": cs}
			doIf(hostTraffic != nil, func() { payload["h"] = []any{hostTraffic["bytesIn"], hostTraffic["bytesOut"]} })
		} else {
			doIf(hostTraffic != nil, func() { payload["hostTraffic"] = hostTraffic })
		}
		srcRows, srcStatus := collectSourceAnalytics(discovered)
		trafficLocalSnapshotRunning.Store(false)
		doIf(sourceAnalyticsEnabled.Load(), func() {
			payload["sourceSamples"], payload["sourceStatus"], payload["sourceSampledAt"] = srcRows, srcStatus, time.Now().Unix()
		})
		payload["reportId"], payload["reportProducerId"] = newTrafficReportID(), trafficReportProducerID(identity)
		pending := pendingTrafficReport{payload, baselines, identity, len(stats) > 0, hostTraffic != nil, len(stats)}
		doIf(savePendingTrafficReport(pending) == nil, func() { postAndCompleteTrafficReport(cfg, panelURL, pending) })
	}
	return trafficCollectBackoffInterval(baseIv, max(time.Since(started)-quietWait, 0))
}

func countingLayoutPresentForTrafficState(s localRuleState, d trafficDiagnosticsSnapshot) bool {
	switch trafficCounterFamilyForForwardType(s.ForwardType) {
	case trafficCounterFamilyIptables:
		t := strings.Trim(strings.TrimSpace(s.TargetIP), "[]")
		if net.ParseIP(t) == nil || s.TargetPort <= 0 {
			return true
		}
		return mapBool(strings.Contains(t, ":"), d.ip6tablesMarkers[s.Port], d.iptablesMarkers[s.Port])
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
		doIf(!present, func() { missing[s.Port] = true })
		if port := parseStatePort(s.Port); port > 0 && invalidateCountingChainState(s.Port) {
			doIf(connMiss, func() { markFreshProcessConnectionCounter(port, s.RuleID) })
			ensureCountingChainsIfNeeded(runningRule{RuleID: s.RuleID, SourcePort: port, TargetIP: s.TargetIP, TargetPort: s.TargetPort, Protocol: s.Protocol, ForwardType: s.ForwardType})
		}
	}
	return missing
}

func iptablesCounterSnapshotWithDiagnostics() (map[string]trafficCounters, trafficDiagnosticsSnapshot) {
	byKey, diag := map[string]map[string]uint64{}, trafficDiagnosticsSnapshot{map[string]bool{}, map[string]bool{}, map[string]bool{}, map[int]bool{}}
	scan := func(ipv6 bool, markers map[string]bool) {
		bin, ok := resolveIptablesExecutable(ipv6)
		if !ok {
			return
		}
		raw, err := commandOutputWithTimeout(5*time.Second, bin, "-w", "5", "-t", "mangle", "-nvxL")
		if err != nil {
			return
		}
		pat, chain := jfStatDirectionRegex(), ""
		anyLine(string(raw), func(l string) bool {
			if f := strings.Fields(l); strings.HasPrefix(l, "Chain ") && len(f) >= 2 {
				chain = f[1]
			} else if m := pat.FindStringSubmatch(l); len(m) >= 3 && chain != "" {
				port, dir := m[1], m[2]
				markers[port] = true
				if p := nftProcessCounterProtocol(l); p != "" {
					markers[port+":"+p+":"+dir] = true
				}
				if len(f) >= 2 {
					if v, err := strconv.ParseUint(f[mapBool(dir == "conn", 0, 1)], 10, 64); err == nil {
						k := port + ":" + dir
						doIf(byKey[k] == nil, func() { byKey[k] = map[string]uint64{} })
						byKey[k][chain] += v
					}
				}
			}
			return false
		})
	}
	scan(false, diag.iptablesMarkers)
	scan(true, diag.ip6tablesMarkers)
	out := map[string]trafficCounters{}
	for k, byChain := range byKey {
		port, dir, _ := strings.Cut(k, ":")
		var mx uint64
		for _, v := range byChain {
			mx = max(mx, v)
		}
		c := out[port]
		doIf(dir == "in", func() { c.In = mx })
		doIf(dir == "out", func() { c.Out = mx })
		doIf(dir != "in" && dir != "out", func() { c.Connections = mx })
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
func nftablesCounterSnapshotWithDiagnostics() (map[int]trafficCounters, map[int]bool) {
	out, markers, pat := map[int]trafficCounters{}, map[int]bool{}, jfRuleDirectionRegex()
	for _, l := range listNftTableLines(nftForwardTableName) {
		if m := pat.FindStringSubmatch(strings.TrimSpace(l)); len(m) >= 3 {
			if rid, _ := strconv.Atoi(m[1]); rid > 0 {
				markers[rid] = true
				if v, ok := nftCounterValue(l, "bytes"); ok {
					c := out[rid]
					doIf(m[2] == "in", func() { c.In += v })
					doIf(m[2] != "in", func() { c.Out += v })
					out[rid] = c
				}
			}
		}
	}
	return out, markers
}
func nftProcessCounterSnapshotWithDiagnostics() (map[string]trafficCounters, map[string]bool) {
	out, markers, dirs, pat, chain := map[string]trafficCounters{}, map[string]bool{}, map[string]uint8{}, jfStatDirectionRegex(), ""
	for _, l := range listNftTableLines(nftProcessTrafficTable) {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "chain ") {
			f := strings.Fields(l)
			chain = mapBool(len(f) >= 2, f[min(1, len(f)-1)], "")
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
		c := out[port]
		if v, ok := nftCounterValue(l, mapBool(dir == "conn", "packets", "bytes")); ok {
			doIf(dir == "in", func() { c.In += v })
			doIf(dir == "out", func() { c.Out += v })
			doIf(dir == "conn", func() { c.Connections += v })
		}
		dirs[port], out[port] = dirs[port]|mapBool(dir == "in", uint8(1), mapBool(dir == "out", uint8(2), uint8(4))), c
	}
	for p, mask := range dirs {
		markers[p] = mask == 7
	}
	return out, markers
}
func nftProcessCounterProtocol(line string) string {
	if i := slices.IndexFunc(strings.Fields(line), func(f string) bool { return f == "tcp" || f == "udp" }); i >= 0 {
		return strings.Fields(line)[i]
	}
	return ""
}
func nftCounterValue(line, name string) (uint64, bool) {
	for f, i := strings.Fields(line), 0; i+1 < len(f); i++ {
		if f[i] == name {
			if v, err := strconv.ParseUint(f[i+1], 10, 64); err == nil {
				return v, true
			}
		}
	}
	return 0, false
}

// Zero-alloc conntrack connection counting snapshot & source analytics.
func conntrackConnectionsSnapshot(states []localRuleState) map[uint16]uint64 {
	protoMask := map[uint16]uint8{}
	for _, s := range states {
		if p := parseStatePort(s.Port); shouldCollectRuleTraffic(s) && p > 0 {
			for _, pr := range runtimeProtocols(s.Protocol) {
				protoMask[uint16(p)] |= mapBool(pr == "udp", uint8(2), uint8(1))
			}
		}
	}
	totals := map[uint16]uint64{}
	if len(protoMask) == 0 {
		withLock(&conntrackFlowMu, func() { clear(conntrackFlowsByPort); clear(conntrackTotalsByPort) })
		return totals
	}
	raw, err := os.ReadFile("/proc/net/nf_conntrack")
	if err != nil {
		raw, err = os.ReadFile("/proc/net/ip_conntrack")
	}
	baselines := make(map[uint16]uint64, len(protoMask))
	for p := range protoMask {
		baselines[p] = readPrevState(strconv.Itoa(int(p))).conns
	}
	if err != nil {
		withLock(&conntrackFlowMu, func() {
			for p := range protoMask {
				t, ok := conntrackTotalsByPort[p]
				doIf(!ok, func() { t = baselines[p]; conntrackTotalsByPort[p] = t })
				totals[p] = t
			}
		})
		return totals
	}
	cur := make(map[uint16]map[conntrackTupleKey]struct{}, len(protoMask))
	for sc := (procLineScanner{data: raw}); ; {
		line, ok := sc.nextLine()
		if !ok {
			break
		}
		if f, ok := scanConntrackLineBytes(line); ok && protoMask[f.dport]&mapBool(f.proto == 17, uint8(2), uint8(1)) != 0 {
			if cur[f.dport] == nil {
				cur[f.dport] = map[conntrackTupleKey]struct{}{}
			}
			cur[f.dport][conntrackTupleKey{f.proto, f.src, f.dst, f.sport, f.dport}] = struct{}{}
		}
	}
	withLock(&conntrackFlowMu, func() {
		for p := range protoMask {
			t, ok := conntrackTotalsByPort[p]
			doIf(!ok, func() { t = baselines[p] })
			if prev := conntrackFlowsByPort[p]; prev != nil {
				for k := range cur[p] {
					if _, ex := prev[k]; !ex {
						t++
					}
				}
			}
			totals[p] = t
		}
		conntrackFlowsByPort, conntrackTotalsByPort = cur, totals
	})
	return totals
}

type sourceFlowCounter struct {
	in, out    uint64
	accounting bool
}
type sourceAnalyticsSampler struct {
	previous map[conntrackTupleKey]sourceFlowCounter
	seen     map[string]bool
	day      string
}

func normalizedSourceIP(raw string) string {
	if a, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
		return a.Unmap().String()
	}
	return ""
}
func localAnalyticsAddrSet() map[netip.Addr]struct{} {
	out := map[netip.Addr]struct{}{}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if pfx, err := netip.ParsePrefix(a.String()); err == nil {
			out[pfx.Addr().Unmap()] = struct{}{}
		} else if addr, err := netip.ParseAddr(a.String()); err == nil {
			out[addr.Unmap()] = struct{}{}
		}
	}
	return out
}
func (s *sourceAnalyticsSampler) scan(r io.Reader, states []localRuleState, local map[netip.Addr]struct{}, now time.Time) ([]map[string]any, string) {
	if day := now.UTC().Add(8 * time.Hour).Format("2006-01-02"); s.day != day {
		s.day, s.seen = day, map[string]bool{}
	}
	byPort, protoMask := map[uint16]localRuleState{}, map[uint16]uint8{}
	for _, st := range states {
		if p := parseStatePort(st.Port); shouldCollectRuleTraffic(st) && p > 0 {
			byPort[uint16(p)] = st
			each(runtimeProtocols(st.Protocol), func(pr string) { protoMask[uint16(p)] |= mapBool(pr == "udp", uint8(2), uint8(1)) })
		}
	}
	cur, rows, limited := map[conntrackTupleKey]sourceFlowCounter{}, map[string]map[string]any{}, false
	bounded := &io.LimitedReader{R: r, N: 8 * 1024 * 1024}
	sc := bufio.NewScanner(bounded)
	sc.Buffer(make([]byte, 4096), 65536)
	for lines := 0; sc.Scan(); {
		if lines++; lines > 100000 || len(cur) >= 20000 {
			limited = true
			break
		}
		f, ok := scanConntrackLineBytes(sc.Bytes())
		st, found := byPort[f.dport]
		_, dstLocal := local[f.dst]
		_, srcLocal := local[f.src]
		if !ok || !found || protoMask[f.dport]&mapBool(f.proto == 17, uint8(2), uint8(1)) == 0 || f.src.IsLoopback() || f.src.IsUnspecified() || f.src.IsMulticast() || !dstLocal || srcLocal {
			continue
		}
		tk := conntrackTupleKey{f.proto, f.src, f.dst, f.sport, f.dport}
		if _, dup := cur[tk]; dup {
			continue
		}
		cnt := sourceFlowCounter{f.inBytes, f.outBytes, f.accounting}
		cur[tk] = cnt
		srcStr := f.src.String()
		key := strconv.Itoa(st.RuleID) + "|" + srcStr
		if (!s.seen[key] && len(s.seen) >= 5000) || (rows[key] == nil && len(rows) >= 1000) {
			limited = true
			continue
		}
		s.seen[key] = true
		row := rows[key]
		if row == nil {
			row = map[string]any{"ruleId": st.RuleID, "ip": srcStr, "bytesIn": uint64(0), "bytesOut": uint64(0), "accounting": cnt.accounting}
			rows[key] = row
		}
		row["accounting"] = row["accounting"].(bool) && cnt.accounting
		if prev, ex := s.previous[tk]; ex && prev.accounting && cnt.accounting {
			if cnt.in >= prev.in {
				row["bytesIn"] = row["bytesIn"].(uint64) + cnt.in - prev.in
			}
			if cnt.out >= prev.out {
				row["bytesOut"] = row["bytesOut"].(uint64) + cnt.out - prev.out
			}
		}
	}
	s.previous = cur
	return slices.Collect(maps.Values(rows)), mapBool(limited || sc.Err() != nil || bounded.N == 0, "limited", "sampled")
}
func collectSourceAnalytics(states []localRuleState) ([]map[string]any, string) {
	if !sourceAnalyticsEnabled.Load() || !slices.ContainsFunc(states, shouldCollectRuleTraffic) {
		sourceSampler = sourceAnalyticsSampler{}
		return nil, mapBool(!sourceAnalyticsEnabled.Load(), "disabled", "no_rules")
	}
	local, errLimited := localAnalyticsAddrSet(), errors.New("limited")
	var rows []map[string]any
	var status string
	if err := withConntrackReader(func(r io.Reader) error {
		rows, status = sourceSampler.scan(r, states, local, time.Now())
		return mapBool(status == "limited", errLimited, error(nil))
	}); err != nil && !errors.Is(err, errLimited) {
		return nil, "unavailable"
	}
	return rows, status
}

// Local rule states & probing (TCPing, Connect, Native ICMP, System Ping, DNS cache).
func readLocalRuleStates() []localRuleState {
	files, err := os.ReadDir(agentStateDir)
	if err != nil {
		return nil
	}
	states := make([]localRuleState, 0, len(files))
	for _, f := range files {
		if port, ok := cutAffix(f.Name(), "port_", ".rule"); ok {
			if b, err := os.ReadFile(agentStateDir + "/" + f.Name()); err == nil {
				rid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
				if d, ok := desiredRunningRuleForStatePort(rid, parseStatePort(port)); ok {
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
func parseStatePort(v string) int { p, _ := strconv.Atoi(strings.TrimSpace(v)); return p }
func readTargetInfo(port string) (string, int, string, bool) {
	b, err := os.ReadFile(agentStateDir + "/target_" + port + ".info")
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if err != nil || len(lines) < 2 {
		return "", 0, "tcp", false
	}
	tip, proto := strings.TrimSpace(lines[0]), "tcp"
	tport, _ := strconv.Atoi(strings.TrimSpace(lines[1]))
	doIf(len(lines) >= 3, func() { proto = normalizeRuntimeProtocol(lines[2]) })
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
	var e *probeCacheEntry
	withLock(&c.mu, func() {
		if e = c.entries[key]; e == nil {
			e = &probeCacheEntry{}
			c.entries[key] = e
		}
	})
	e.once.Do(func() { e.m = fn() })
	return e.m
}
func waitForFlagQuiet(check func() bool, maxWait, step time.Duration) time.Duration {
	if maxWait <= 0 || !check() {
		return 0
	}
	step, start := max(step, 20*time.Millisecond), time.Now()
	for dl := start.Add(maxWait); check() && time.Until(dl) > 0; {
		time.Sleep(min(step, time.Until(dl)))
	}
	return time.Since(start)
}
func scheduleTCPingCollection(cfg Config, ruleProbes []ruleLatencyProbe, probes []tunnelProbe, groupProbes []forwardGroupProbe, force bool) bool {
	startEpoch, pending := runtimeActionEpoch.Load(), atomic.LoadInt64(&actionPendingCount) > 0
	if (pending && len(ruleProbes)+len(probes)+len(groupProbes) > 0) || !atomic.CompareAndSwapInt32(&tcpingCollectRunning, 0, 1) {
		return false
	}
	tcpingProbeRunning.Store(true)
	rp, tp, gp := slices.Clone(ruleProbes), slices.Clone(probes), slices.Clone(groupProbes)
	go func() {
		defer func() {
			tcpingProbeRunning.Store(false)
			atomic.StoreInt32(&tcpingCollectRunning, 0)
			doIf(agentMetricsForceTCPing.Load(), wakeAgentMetricsScheduler)
		}()
		collectTCPing(cfg, rp, tp, gp, force, startEpoch, pending)
	}()
	return true
}
func normalizeProbeMethod(kind, raw, proto string, port int) string {
	m := strings.ToLower(strings.TrimSpace(raw))
	doIf(m == "" && kind == "tunnel", func() { m = strings.ToLower(strings.TrimSpace(proto)) })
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
		return mapBool(kind == "rule", "tcping", "tcp")
	}
	return mapBool(kind == "rule", "tcping", mapBool(kind == "forwardGroup" && port <= 0, "connect", "tcp"))
}

func collectTCPing(cfg Config, ruleProbes []ruleLatencyProbe, probes []tunnelProbe, groupProbes []forwardGroupProbe, force bool, startEpoch uint64, startedPending bool) {
	defer tcpingProbeRunning.Store(false)
	waitForFlagQuiet(trafficLocalSnapshotRunning.Load, 1500*time.Millisecond, 20*time.Millisecond)
	directOv, seenDirect := map[int]ruleLatencyProbe{}, map[int]bool{}
	each(ruleProbes, func(p ruleLatencyProbe) { doIf(p.RuleID > 0 && p.TunnelID <= 0, func() { directOv[p.RuleID] = p }) })
	var ruleTasks, tunnelTasks, fgTasks []tcpingTask
	for _, st := range readLocalRuleStates() {
		port := parseStatePort(st.Port)
		var gh *forwardGroupHealthSpec
		if d, ok := desiredRunningRuleForStatePort(st.RuleID, port); ok {
			st.TunnelID, st.ForwardType, st.TargetIP, st.TargetPort, st.Protocol, gh = d.TunnelID, d.ForwardType, d.TargetIP, d.TargetPort, d.Protocol, d.GroupHealth
		}
		if st.TunnelID > 0 {
			continue
		}
		m, pk, tk := mapBool(normalizeRuntimeProtocol(st.Protocol) == "udp", "connect", "tcping"), "", ""
		if ov, ok := directOv[st.RuleID]; ok {
			doIf(strings.TrimSpace(ov.Method) != "", func() { m = normalizeProbeMethod("rule", ov.Method, "", ov.TargetPort) })
			doIf(strings.TrimSpace(ov.TargetIP) != "", func() { st.TargetIP = strings.TrimSpace(ov.TargetIP) })
			doIf(ov.TargetPort > 0, func() { st.TargetPort = ov.TargetPort })
			pk, tk = strings.TrimSpace(ov.ProbeKey), strings.TrimSpace(ov.TopologyKey)
			doIf(ov.GroupHealth != nil, func() { gh = ov.GroupHealth })
		}
		doIf(normalizeRuntimeProtocol(st.Protocol) == "udp" && m == "tcping", func() { m = "connect" })
		tip := strings.TrimSpace(st.TargetIP)
		if st.RuleID <= 0 || port <= 0 || tip == "" || (m == "tcping" && st.TargetPort <= 0) {
			continue
		}
		doIf(pk == "", func() { pk = fmt.Sprintf("rule:%d:%s:%d:%s", st.RuleID, strings.ToLower(tip), st.TargetPort, m) })
		seenDirect[st.RuleID] = true
		ruleTasks = append(ruleTasks, tcpingTask{Kind: "rule", RuleID: st.RuleID, Method: m, TargetIP: tip, TargetPort: st.TargetPort, SourcePort: port, ProbeKey: pk, TopologyKey: tk, GroupHealth: gh})
	}
	for _, p := range ruleProbes {
		m, tip := normalizeProbeMethod("rule", p.Method, "", p.TargetPort), strings.TrimSpace(p.TargetIP)
		if (p.TunnelID <= 0 && seenDirect[p.RuleID]) || p.RuleID <= 0 || tip == "" || (m == "tcping" && p.TargetPort <= 0) {
			continue
		}
		pk := strings.TrimSpace(p.ProbeKey)
		doIf(pk == "", func() {
			pk = mapBool(p.TunnelID > 0, fmt.Sprintf("rule:%d:tunnel:%d:%s:%d:%s", p.RuleID, p.TunnelID, strings.ToLower(tip), p.TargetPort, m), fmt.Sprintf("rule:%d:%s:%d:%s", p.RuleID, strings.ToLower(tip), p.TargetPort, m))
		})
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
	each(ruleTasks, func(t tcpingTask) {
		healthRT, ordRT = appendIf(healthRT, t.GroupHealth != nil, t), appendIf(ordRT, t.GroupHealth == nil, t)
	})
	iv := tcpingDueInterval(len(ruleTasks), len(tunnelTasks)+len(fgTasks))
	rounds := max(int((3*time.Minute+iv-1)/max(iv, time.Second)), 1)
	rLim := mapBool(force, len(ordRT), min(max((len(ordRT)+rounds-1)/rounds, tcpingRuleBatchSize), 256))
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
	var selected []tcpingTask
	withLock(&tcpingCursorMu, func() {
		selected = slices.Concat(healthRT, rotate(ordRT, &tcpingRuleCursor, rLim), rotate(tunnelTasks, &tcpingTunnelCursor, len(tunnelTasks)), rotate(fgTasks, &tcpingForwardGroupCursor, len(fgTasks)))
	})
	if len(selected) == 0 {
		return
	}
	workers := min(min(max(runtime.NumCPU()*4, 8), tcpingMaxConcurrency), len(selected))
	doIf(atomic.LoadInt64(&actionPendingCount) > 0, func() { workers = min(workers, 4) })
	outCh, jobs, shared := make(chan struct {
		kind string
		pl   map[string]any
	}, len(selected)), make(chan tcpingTask, workers), &probeRoundCache{entries: map[string]*probeCacheEntry{}}
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				outCh <- struct {
					kind string
					pl   map[string]any
				}{t.Kind, executeTCPingTask(t)}
			}
		}()
	}
	each(selected, func(t tcpingTask) { t.shared = shared; jobs <- t })
	close(jobs)
	wg.Wait()
	close(outCh)
	tcpingProbeRunning.Store(false)
	buckets := map[string][]map[string]any{"rule": {}, "tunnel": {}, "forwardGroup": {}}
	for o := range outCh {
		doIf(o.pl != nil, func() { buckets[o.kind] = append(buckets[o.kind], o.pl) })
	}
	if startedPending || atomic.LoadInt64(&actionPendingCount) > 0 || runtimeActionEpoch.Load() != startEpoch {
		doIf(force && len(buckets["rule"])+len(buckets["tunnel"])+len(buckets["forwardGroup"]) > 0, retainForcedTCPingRequest)
		return
	}
	plan := agentTCPingReportGate.plan(buckets["rule"], buckets["tunnel"], buckets["forwardGroup"], force, time.Now())
	if len(plan.results)+len(plan.tunnels)+len(plan.forwardGroups) == 0 {
		return
	}
	if err := post(cfg, "/api/agent/tcping", map[string]any{"results": plan.results, "tunnels": plan.tunnels, "forwardGroups": plan.forwardGroups, "force": force}, &map[string]any{}); err != nil {
		logAgentCommError("tcping-report", err)
		return
	}
	agentTCPingReportGate.commit(plan)
}
func executeTCPingTask(t tcpingTask) map[string]any {
	m, h := probeMeasurement{ProbeCount: 1}, strings.ToLower(strings.TrimSpace(t.TargetIP))
	rk := func(method string, port int) string { return mapBool(h != "", method+"|"+h+"|"+strconv.Itoa(port), "") }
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
			r, _ := connectLatencyDetailed(t.TargetIP, t.TargetPort, tcpingProbeTimeout, tcpingTCPProbeCount)
			return r
		})
	default:
		m = t.shared.measure(rk("tcp", t.TargetPort), func() probeMeasurement {
			return tcpLatencyWithProbes(t.TargetIP, t.TargetPort, tcpingProbeTimeout, tcpingTCPProbeCount)
		})
	}
	m.ProbeCount, m.ProbeSuccesses = max(m.ProbeCount, 1), min(max(m.ProbeSuccesses, 0), max(m.ProbeCount, 1))
	m.Reachable = m.Reachable && m.ProbeSuccesses > 0
	pl := map[string]any{"probeCount": m.ProbeCount, "probeSuccesses": m.ProbeSuccesses, "latencyMs": mapBool(m.Reachable, m.LatencyMs, 0), "isTimeout": !m.Reachable}
	setNE := func(k, v string) { doIf(v != "", func() { pl[k] = v }) }
	switch t.Kind {
	case "rule":
		pl["ruleId"], pl["tunnelId"], pl["sourcePort"] = t.RuleID, t.TunnelID, t.SourcePort
	case "tunnel":
		pl["tunnelId"] = t.TunnelID
		doIf(t.HopCount > 0, func() { pl["hopIndex"], pl["hopCount"] = t.HopIndex, t.HopCount })
		setNE("seriesKey", t.SeriesKey)
		setNE("seriesLabel", t.SeriesLabel)
	case "forwardGroup":
		pl["groupId"], pl["method"], pl["hopIndex"], pl["hopCount"] = t.GroupID, t.Method, t.HopIndex, t.HopCount
		doIf(t.MemberID > 0, func() { pl["memberId"] = t.MemberID })
		setNE("probeType", t.ProbeType)
	default:
		return nil
	}
	for _, kv := range [][2]string{{"targetIp", t.TargetIP}, {"method", t.Method}, {"probeKey", t.ProbeKey}, {"topologyKey", t.TopologyKey}} {
		setNE(kv[0], kv[1])
	}
	doIf(t.TargetPort > 0, func() { pl["targetPort"] = t.TargetPort })
	applyForwardGroupHealthDecision(t, m.Reachable, pl, time.Now())
	return pl
}

func aggregateTCPProbeSamples(samples []int) int {
	if len(samples) == 0 {
		return 0
	}
	s := slices.Clone(samples)
	slices.Sort(s)
	if len(s) == 2 {
		return mapBool(s[1] >= s[0]*3 && s[1]-s[0] >= 80, s[0], (s[0]+s[1])/2)
	}
	return s[len(s)/2]
}
func clampLatencyMs(d time.Duration) int { return max(int(d.Milliseconds()), 1) }
func normalizeNetworkTargetHost(host string) string {
	t := strings.TrimSpace(strings.ReplaceAll(host, "：", ":"))
	for _, pfx := range []string{"tcp://", "udp://"} {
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
	networkTargetDNSMu.Lock()
	if c, ok := networkTargetDNSCache[host]; ok && now.Before(c.expiresAt) {
		out := slices.Clone(c.addresses)
		networkTargetDNSMu.Unlock()
		return out
	}
	delete(networkTargetDNSCache, host)
	if call := networkTargetDNSCalls[host]; call != nil {
		done := call.done
		networkTargetDNSMu.Unlock()
		select {
		case <-done:
			return slices.Clone(call.addresses)
		case <-ctx.Done():
			return nil
		}
	}
	call := &networkTargetDNSCall{done: make(chan struct{})}
	networkTargetDNSCalls[host] = call
	networkTargetDNSMu.Unlock()
	addrs, _ := lookupNetworkTargetIPs(ctx, host)
	seen, v4, v6 := map[string]bool{}, make([]string, 0, len(addrs)), make([]string, 0, len(addrs))
	for _, a := range addrs {
		if v := strings.TrimSpace(a.String()); v != "" && !seen[v] {
			seen[v] = true
			v4, v6 = appendIf(v4, a.IP != nil && a.IP.To4() != nil, v), appendIf(v6, a.IP == nil || a.IP.To4() == nil, v)
		}
	}
	targets := append(v4, v6...)
	ttl := mapBool(len(targets) == 0, networkTargetDNSFailureTTL, networkTargetDNSTTL)
	withLock(&networkTargetDNSMu, func() {
		call.addresses, now = slices.Clone(targets), time.Now()
		networkTargetDNSCache[host] = networkTargetDNSCacheEntry{slices.Clone(targets), now.Add(ttl)}
		for k, e := range networkTargetDNSCache {
			doIf(k != host && (!e.expiresAt.After(now) || len(networkTargetDNSCache) > networkTargetDNSCacheMaxEntries), func() { delete(networkTargetDNSCache, k) })
		}
		delete(networkTargetDNSCalls, host)
		close(call.done)
	})
	return targets
}
func resolveProbeTargets(target string, timeout time.Duration) []string {
	if net.ParseIP(target) != nil {
		return []string{target}
	}
	return resolveNetworkTargetIPs(target, timeout)
}
func isConnRefusedError(err error) bool {
	return err != nil && (errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.Errno(10061)) ||
		strings.Contains(strings.ToLower(err.Error()), "connection refused") || strings.Contains(strings.ToLower(err.Error()), "actively refused"))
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
	c, err := dialNetworkTimeout(network, addr, timeout)
	el := time.Since(start)
	doIf(c != nil, func() { _ = c.Close() })
	if err == nil || (acceptRefused && isConnRefusedError(err)) {
		return clampLatencyMs(el), true, nil
	}
	return 0, false, err
}
func tcpLatency(ip string, port int, timeout time.Duration) (int, bool) {
	lat, ok, _ := tcpLatencyResolved(ip, port, timeout)
	return lat, ok
}
func connectLatencyResolved(host string, port int, timeout time.Duration) (int, bool, string) {
	m, res := connectLatencyDetailed(host, port, timeout, 1)
	return mapBool(m.Reachable, m.LatencyMs, 0), m.Reachable, mapBool(m.Reachable, res, "")
}
func connectTCPFallbackDetailed(host string, port int, timeout time.Duration, count int) (probeMeasurement, string) {
	return probeTCPConnect(host, mapBool(port > 0, port, 22), timeout, count, true, false)
}
func connectTCPFallbackResolved(host string, port int, timeout time.Duration) (int, bool, string) {
	m, res := connectTCPFallbackDetailed(host, port, timeout, 1)
	return mapBool(m.Reachable, m.LatencyMs, 0), m.Reachable, mapBool(m.Reachable, res, "")
}
func pingLatency(host string, timeout time.Duration) (int, bool, string) {
	r := pingLatencyDetailed(host, timeout, 1)
	return r.LatencyMs, r.Reachable, r.Detail
}
func tcpLatencyResolved(host string, port int, timeout time.Duration) (int, bool, string) {
	m, res := probeTCPConnect(host, port, mapBool(timeout > 0, timeout, 3*time.Second), 1, false, false)
	return mapBool(m.Reachable, m.LatencyMs, 0), m.Reachable, mapBool(m.Reachable, res, "")
}
func tcpLatencyWithProbes(host string, port int, timeout time.Duration, count int) probeMeasurement {
	m, _ := probeTCPConnect(host, port, timeout, count, false, false)
	return m
}
func connectLatencyDetailed(host string, port int, timeout time.Duration, count int) (probeMeasurement, string) {
	return probeTCPConnect(host, mapBool(port > 0, port, 22), timeout, count, true, true)
}
func probeTCPConnect(host string, port int, timeout time.Duration, count int, acceptRefused, udpFallback bool) (probeMeasurement, string) {
	count, t := min(max(count, 1), tcpingTCPProbeCount), normalizeNetworkTargetHost(host)
	fail := probeMeasurement{ProbeCount: mapBool(acceptRefused, 1, count)}
	if t == "" || port <= 0 {
		return fail, ""
	}
	timeout = mapBool(timeout > 0, timeout, tcpingProbeTimeout)
	dl := time.Now().Add(timeout)
	targets := resolveProbeTargets(t, time.Until(dl))
	if len(targets) == 0 {
		return fail, ""
	}
	ps, samples, resolved, unroutable := strconv.Itoa(port), make([]int, 0, count), "", map[string]bool{}
	for _, dh := range targets {
		rem := time.Until(dl)
		if rem <= 0 {
			break
		}
		b := mapBool(acceptRefused, max(rem-min(250*time.Millisecond, rem/4), time.Millisecond), rem)
		doIf(count > 1, func() { b = min(b, timeout*3/4) })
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
var (
	pingSummaryPats = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(?:rtt|round-trip)[^=]*=\s*[0-9]+(?:\.[0-9]+)?/([0-9]+(?:\.[0-9]+)?)`),
		regexp.MustCompile(`(?i)Average\s*=\s*([0-9]+(?:\.[0-9]+)?)\s*ms`),
		regexp.MustCompile(`(?:平均|平均值)[^=：:]*[=：:]\s*([0-9]+(?:\.[0-9]+)?)\s*(?:毫秒|ms)`),
		regexp.MustCompile(`(?i)avg[/=]\s*([0-9]+(?:\.[0-9]+)?)`),
	}
	pingSubMsPat  = regexp.MustCompile(`(?i)(?:time|时间)\s*<\s*1\s*(?:ms|毫秒)`)
	pingTimePat   = regexp.MustCompile(`(?i)(?:time|时间)[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*(?:ms|毫秒)`)
	pingCountPats = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(\d+)\s+packets?\s+transmitted,\s*(\d+)\s+(?:packets?\s+)?received`),
		regexp.MustCompile(`(?i)packets?\s*[:：]\s*sent\s*[=:：]\s*(\d+)\s*[,，]\s*received\s*[=:：]\s*(\d+)`),
		regexp.MustCompile(`(?:数据包|数据包数)\s*[:：]?\s*(?:已发送|发送)\s*[=:：]\s*(\d+).*?(?:已接收|接收)\s*[=:：]\s*(\d+)`),
	}
)

func pingLatencyDetailed(host string, timeout time.Duration, count int) probeMeasurement {
	t, count := normalizeNetworkTargetHost(host), min(max(count, 1), 1024)
	if t == "" || strings.HasPrefix(t, "-") {
		return probeMeasurement{ProbeCount: count, Detail: "目标无效"}
	}
	timeout = mapBool(timeout > 0, timeout, tcpingProbeTimeout)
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
					return probeMeasurement{lat, max(sent, 1), mapBool(ok, min(max(succ, 1), max(sent, 1)), succ), ok, ip.String()}
				}
			}
		}
		if lastErr == nil {
			return probeMeasurement{ProbeCount: count, Detail: "timeout"}
		}
	}
	start, ctxT := time.Now(), mapBool(count > 1, timeout*time.Duration(count)+2*time.Second, timeout+time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), ctxT)
	defer cancel()
	select {
	case systemPingSlots <- struct{}{}:
		defer func() { <-systemPingSlots }()
	case <-ctx.Done():
		return probeMeasurement{ProbeCount: count, Detail: "system ping queue timeout"}
	}
	var args []string
	if ip := net.ParseIP(t); ip != nil {
		args = append(args, mapBool(ip.To4() != nil, "-4", "-6"))
	}
	args = append(args, mapBool(runtime.GOOS == "windows", []string{"-n", strconv.Itoa(count), "-w", strconv.Itoa(int(timeout.Milliseconds())), t}, []string{"-c", strconv.Itoa(count), "-W", strconv.Itoa(max(int(timeout.Seconds()), 1)), t})...)
	cmd := exec.CommandContext(ctx, "ping", args...)
	doIf(runtime.GOOS != "windows", func() { cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C", "LANGUAGE=C") })
	out, err := cmd.CombinedOutput()
	el, text := clampLatencyMs(time.Since(start)), string(out)
	sent, recv := parsePingProbeCounts(text, count)
	if lat := parsePingLatencyMs(text); lat > 0 {
		return probeMeasurement{lat, sent, min(max(recv, 1), sent), true, ""}
	}
	det := mapBool(ctx.Err() == context.DeadlineExceeded, "timeout", strings.TrimSpace(text))
	doIf(det == "" && err != nil, func() { det = err.Error() })
	doIf(det == "" && recv == 0, func() { det = "no ping replies" })
	return probeMeasurement{mapBool(recv > 0, el, 0), sent, min(recv, sent), recv > 0, mapBool(recv > 0 && err == nil && ctx.Err() == nil, "", det)}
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
	return mapBool(succ > 0, max(totLat/max(succ, 1), 1), 0), succ > 0, nil, count, succ
}
func parsePingLatencyMs(out string) int {
	round := func(s string) int {
		v, e := strconv.ParseFloat(s, 64)
		return mapBool(e == nil && v > 0, max(int(v+0.5), 1), 0)
	}
	for _, p := range pingSummaryPats {
		if m := p.FindStringSubmatch(out); len(m) >= 2 && round(m[1]) > 0 {
			return round(m[1])
		}
	}
	if pingSubMsPat.MatchString(out) {
		return 1
	}
	tot, n := 0, 0
	for _, m := range pingTimePat.FindAllStringSubmatch(out, -1) {
		if len(m) >= 2 && round(m[1]) > 0 {
			tot, n = tot+round(m[1]), n+1
		}
	}
	return mapBool(n > 0, tot/max(n, 1), 0)
}
func parsePingProbeCounts(out string, fb int) (int, int) {
	c := min(max(fb, 1), 1024)
	for _, p := range pingCountPats {
		if m := p.FindStringSubmatch(out); len(m) >= 3 {
			s, e1 := strconv.Atoi(m[1])
			r, e2 := strconv.Atoi(m[2])
			if e1 == nil && e2 == nil && s >= 1 && r >= 0 {
				return min(max(s, 1), 1024), min(r, s)
			}
		}
	}
	if ms := pingTimePat.FindAllStringIndex(out, -1); len(ms) > 0 {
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
	desired := mapBool(timedOut, "unhealthy", "healthy")
	win := time.Duration(mapBool(timedOut, mapBool(failoverSec < 10, 60, failoverSec), mapBool(recoverSec < 10, 120, recoverSec))) * time.Second
	g.mu.Lock()
	defer g.mu.Unlock()
	maps.DeleteFunc(g.states, func(_ string, st forwardGroupHealthDecisionState) bool {
		return now.Sub(st.lastSeenAt) > forwardGroupHealthDecisionTTL
	})
	st, ok := g.states[key]
	if !ok {
		st = forwardGroupHealthDecisionState{stable: mapBool(desired == "healthy", "healthy", "unknown"), lastSeenAt: now}
		doIf(desired != "healthy", func() { st.pending, st.pendingAt = desired, now })
		g.states[key] = st
		return st.stable, desired != "healthy"
	}
	st.lastSeenAt = now
	if st.stable == desired || (st.stable == "unknown" && desired == "healthy") || (st.pending == desired && !st.pendingAt.IsZero() && now.Sub(st.pendingAt) >= win) {
		st.stable, st.pending, st.pendingAt = desired, "", time.Time{}
		g.states[key] = st
		return st.stable, false
	}
	doIf(st.pending != desired || st.pendingAt.IsZero(), func() { st.pending, st.pendingAt = desired, now })
	g.states[key] = st
	return st.stable, true
}
func applyForwardGroupHealthDecision(t tcpingTask, reachable bool, pl map[string]any, now time.Time) {
	pt := strings.ToLower(strings.TrimSpace(t.ProbeType))
	isFG := t.Kind == "forwardGroup" && t.MemberID > 0 && (pt == "china" || pt == "entry")
	isMR := t.Kind == "rule" && t.GroupHealth != nil && t.GroupHealth.GroupID > 0 && t.GroupHealth.MemberID > 0
	if !isFG && !isMR {
		return
	}
	fSec, rSec, key := t.FailoverSeconds, t.RecoverSeconds, strings.TrimSpace(t.TopologyKey)
	if isMR {
		fSec, rSec, key = t.GroupHealth.FailoverSeconds, t.GroupHealth.RecoverSeconds, fmt.Sprintf("forward-group:%d:member:%d:rule:%d:%s", t.GroupHealth.GroupID, t.GroupHealth.MemberID, t.RuleID, strings.TrimSpace(t.ProbeKey))
	} else if key == "" {
		key = fmt.Sprintf("forward-group:%d:member:%d:%s", t.GroupID, t.MemberID, pt)
	}
	pl["healthStatus"], pl["healthPending"] = agentForwardGroupHealthDecisions.observe(key, !reachable, fSec, rSec, now)
}

// TCPing report gate.
type tcpingProbeCounter struct {
	key, epoch       string
	count, successes int
	seenAt           time.Time
}
type tcpingReportGateState struct {
	signature              string
	latencyMs              int
	reportedAt, lastSeenAt time.Time
}
type tcpingReportGate struct {
	mu           sync.Mutex
	states       map[string]tcpingReportGateState
	counters     map[string]*list.Element
	counterOrder *list.List
}
type tcpingReportGatePlan struct {
	results, tunnels, forwardGroups []map[string]any
	updates                         map[string]tcpingReportGateState
}

func newTCPingReportGate() *tcpingReportGate {
	return &tcpingReportGate{states: map[string]tcpingReportGateState{}, counters: map[string]*list.Element{}, counterOrder: list.New()}
}
func tcpingFieldStr(m map[string]any, k string) string {
	return mapBool(m[k] != nil, strings.TrimSpace(fmt.Sprint(m[k])), "")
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
	if kind == "tunnel" || kind == "forwardGroup" {
		return fmt.Sprintf("%s:%d:%s", mapBool(kind == "tunnel", "tunnel", "forward-group"), tcpingFieldInt(m, mapBool(kind == "tunnel", "tunnelId", "groupId")), tcpingFieldStr(m, "topologyKey"))
	}
	return kind + ":" + tcpingProbeKey(kind, m)
}
func (g *tcpingReportGate) evictOldestCounterLocked() {
	if old := g.counterOrder.Front(); old != nil {
		delete(g.counters, old.Value.(*tcpingProbeCounter).key)
		g.counterOrder.Remove(old)
	}
}
func (g *tcpingReportGate) countReports(kind string, reports []map[string]any, now time.Time) []map[string]any {
	out := make([]map[string]any, 0, len(reports))
	for _, r := range reports {
		if r == nil || tcpingFieldStr(r, "method") == "self" {
			out = appendIf(out, r != nil, r)
			continue
		}
		idRaw, _ := json.Marshal([]string{kind, tcpingFieldStr(r, "ruleId"), tcpingFieldStr(r, "tunnelId"), tcpingFieldStr(r, "groupId"), tcpingFieldStr(r, "memberId"), tcpingProbeKey(kind, r), tcpingFieldStr(r, "topologyKey"), tcpingFieldStr(r, "targetIp"), tcpingFieldStr(r, "targetPort"), tcpingFieldStr(r, "sourcePort"), tcpingFieldStr(r, "method"), tcpingFieldStr(r, "hopIndex"), tcpingFieldStr(r, "hopCount"), tcpingFieldStr(r, "seriesKey"), tcpingFieldStr(r, "probeType")})
		key, cnt := sha256Hex(idRaw), tcpingFieldInt(r, "probeCount")
		cnt = mapBool(cnt >= 1 && cnt <= 1024, cnt, 1)
		to, _ := r["isTimeout"].(bool)
		_, hasSucc := r["probeSuccesses"]
		succ := min(max(mapBool(hasSucc, tcpingFieldInt(r, "probeSuccesses"), mapBool(to, 0, cnt)), 0), cnt)
		el := g.counters[key]
		if el != nil && el.Value.(*tcpingProbeCounter).count > tcpingCounterMax-cnt {
			g.counterOrder.Remove(el)
			delete(g.counters, key)
			el = nil
		}
		if el == nil {
			var rnd [16]byte
			if _, err := rand.Read(rnd[:]); err != nil {
				out = append(out, r)
				continue
			}
			el = g.counterOrder.PushBack(&tcpingProbeCounter{key: key, epoch: hex.EncodeToString(rnd[:])})
			g.counters[key] = el
		}
		c := el.Value.(*tcpingProbeCounter)
		c.count, c.successes, c.seenAt = c.count+cnt, c.successes+succ, now
		g.counterOrder.MoveToBack(el)
		cl := maps.Clone(r)
		cl["probeCounterEpoch"], cl["probeTotalCount"], cl["probeTotalSuccesses"] = c.epoch, c.count, c.successes
		out = append(out, cl)
		for g.counterOrder.Len() > tcpingCounterCapacity {
			g.evictOldestCounterLocked()
		}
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
			doIf(kind == "tunnel", func() { tunnelUnits[uk] = true })
			doIf((kind == "rule" || kind == "forwardGroup") && tcpingFieldStr(r, "healthStatus") != "", func() { healthUnits[uk] = true })
			if bypassTunnel && tcpingFieldInt(r, "tunnelId") > 0 {
				continue
			}
			to, _ := r["isTimeout"].(bool)
			groups[uk] = append(groups[uk], fmt.Sprintf("%s=%t:%s:%d/%d", tcpingProbeKey(kind, r), to, tcpingFieldStr(r, "healthStatus"), tcpingFieldInt(r, "probeCount"), tcpingFieldInt(r, "probeSuccesses")))
			u := lats[uk]
			doIf(to, func() { u[1] = 1 })
			doIf(!to, func() { u[0] = max(u[0], tcpingFieldInt(r, "latencyMs")) })
			lats[uk] = u
		}
	}
	add("rule", results, true)
	add("tunnel", tunnels, false)
	add("forwardGroup", forwardGroups, false)
	sel, upd := make(map[string]bool, len(groups)), make(map[string]tcpingReportGateState, len(groups))
	withLock(&g.mu, func() {
		for old := g.counterOrder.Front(); old != nil && now.Sub(old.Value.(*tcpingProbeCounter).seenAt) > tcpingReportStateTTL; old = g.counterOrder.Front() {
			g.evictOldestCounterLocked()
		}
		results, tunnels, forwardGroups = g.countReports("rule", results, now), g.countReports("tunnel", tunnels, now), g.countReports("forwardGroup", forwardGroups, now)
		maps.DeleteFunc(g.states, func(_ string, st tcpingReportGateState) bool { return now.Sub(st.lastSeenAt) > tcpingReportStateTTL })
		for uk, vals := range groups {
			slices.Sort(vals)
			sig, ul := strings.Join(vals, "|"), lats[uk]
			st, ex := g.states[uk]
			doIf(ex, func() { st.lastSeenAt = now; g.states[uk] = st })
			every := mapBool(healthUnits[uk], tcpingHealthReportEvery, mapBool(tunnelUnits[uk], tcpingTunnelReportEvery, tcpingSteadyReportEvery))
			drop := st.latencyMs - ul[0]
			latRec := ex && ul[1] == 0 && ul[0] > 0 && st.latencyMs > ul[0] && ((st.latencyMs >= 50 && ul[0] <= st.latencyMs/2 && drop >= 35) || (st.latencyMs >= 100 && ul[0] < 100 && drop >= 40))
			doIf(force || !ex || st.signature != sig || latRec || now.Sub(st.reportedAt) >= every, func() {
				sel[uk], upd[uk] = true, tcpingReportGateState{sig, ul[0], now, now}
			})
		}
	})
	filter := func(reps []map[string]any, kind string, bypassTunnel bool) []map[string]any {
		return slices.DeleteFunc(slices.Clone(reps), func(r map[string]any) bool {
			return !((bypassTunnel && tcpingFieldInt(r, "tunnelId") > 0) || sel[tcpingUnitKey(kind, r)])
		})
	}
	return tcpingReportGatePlan{filter(results, "rule", true), filter(tunnels, "tunnel", false), filter(forwardGroups, "forwardGroup", false), upd}
}
func (g *tcpingReportGate) commit(p tcpingReportGatePlan) {
	withLock(&g.mu, func() { maps.Copy(g.states, p.updates) })
}
