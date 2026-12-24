package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	dnsChangeConfirmations      = 3
	dnsChangeConfirmationWindow = 10 * time.Second
	dnsRollbackHoldDown         = 5 * time.Minute
	maxActionStatusReports      = 4096
)

type heartbeatRequestLane uint8

const (
	heartbeatRequestLaneFull heartbeatRequestLane = iota
	heartbeatRequestLanePresence
	heartbeatRequestLaneCount
)

type heartbeatRetryState struct {
	failures int
	delay    time.Duration
	pending  bool
}
type heartbeatRequestCoordinator struct {
	mu                sync.Mutex
	inFlight          [heartbeatRequestLaneCount]bool
	successGeneration uint64
	successCh         chan struct{}
}
type agentPanelURLUpdate struct {
	TargetPanelURL string `json:"targetPanelUrl"`
	RolloutID      string `json:"rolloutId"`
	IssuedAt       int64  `json:"issuedAt,omitempty"`
}
type dnsWatchCandidate struct {
	IPs           []string
	Confirmations int
	FirstSeen     time.Time
}
type dnsWatchRetiredSnapshot struct {
	IPs        []string
	Recent     [][]string
	ReplacedAt time.Time
}
type actionStatusPayload struct {
	RuleID              int    `json:"ruleId"`
	TunnelID            int    `json:"tunnelId"`
	StatusType          string `json:"statusType,omitempty"`
	SourcePort          int    `json:"sourcePort,omitempty"`
	TargetPort          int    `json:"targetPort,omitempty"`
	IsRunning           bool   `json:"isRunning"`
	Message             string `json:"message,omitempty"`
	ForwardType         string `json:"forwardType,omitempty"`
	Protocol            string `json:"protocol,omitempty"`
	IssuedAt            int64  `json:"issuedAt,omitempty"`
	ConsecutiveFailures int    `json:"consecutiveFailures,omitempty"`
	RetryNotBefore      int64  `json:"retryNotBefore,omitempty"`
}
type actionStatusReport struct {
	key     string
	cfg     Config
	payload actionStatusPayload
}

var (
	errHeartbeatRequestInFlight, errHeartbeatRetrySuperseded = errors.New("another heartbeat request is already in flight"), errors.New("heartbeat retry canceled by a successful heartbeat")
	heartbeatRequests                                        = &heartbeatRequestCoordinator{successCh: make(chan struct{})}
	panelURLUpdateState                                      = struct {
		mu             sync.Mutex
		inFlight       bool
		inFlightKey    string
		pending        *agentPanelURLUpdate
		failedCooldown map[string]time.Time
	}{failedCooldown: map[string]time.Time{}}
	panelURLVerifyHTTPClientFn = func() *http.Client {
		return &http.Client{Timeout: 8 * time.Second, Transport: agentSyncHTTPClient.Transport}
	}
	dnsWatchScanMu, actionStatusReportsMu                              sync.Mutex
	agentDNSWatchWakeCh, actionStatusReporterWake, agentPresenceWakeCh = make(chan struct{}, 1), make(chan struct{}, 1), make(chan struct{}, 1)
	actionStatusReports, actionStatusLatestIssued                      = map[string]actionStatusReport{}, map[string]int64{}
	actionStatusReportOrder                                            []string
	actionStatusReporterOnce                                           sync.Once
)

func successfulHeartbeatDelaySeconds(serverInterval, fallbackInterval int, presenceSupported, eventStreamConnected bool) int {
	iv := mapBool(serverInterval > 0, serverInterval, fallbackInterval)
	if presenceSupported {
		if eventStreamConnected && iv > agentInteractiveHeartbeatMaxIntervalSeconds {
			iv = int(agentFullHeartbeatInterval / time.Second)
		} else if !eventStreamConnected && iv > agentIdleHeartbeatIntervalSeconds {
			iv = agentIdleHeartbeatIntervalSeconds
		}
	}
	return max(iv, 2)
}
func jitterSuccessfulHeartbeatDelaySeconds(seconds int) int {
	if seconds < 60 {
		return seconds
	}
	return max(2, int(stableIntervalJitterBelow(time.Duration(seconds)*time.Second, agentBootID+":full-heartbeat", agentPeriodicJitterPercent)/time.Second))
}
func heartbeatStateSnapshotCopyLocked() heartbeatStateSnapshot {
	return heartbeatStateSnapshot{
		slices.Clone(heartbeatStateCache.RunningRules), slices.Clone(heartbeatStateCache.RuleLatencyProbes),
		slices.Clone(heartbeatStateCache.TunnelProbes), slices.Clone(heartbeatStateCache.ForwardGroupProbes),
		slices.Clone(heartbeatStateCache.GuardRules), slices.Clone(heartbeatStateCache.DNSWatch),
	}
}
func heartbeatStateSnapshotCopy() (s heartbeatStateSnapshot) {
	withLock(&heartbeatStateMu, func() { s = heartbeatStateSnapshotCopyLocked() })
	return s
}
func (s *heartbeatRetryState) failure(err error) (time.Duration, bool) {
	s.pending = true
	if !isRetryableHeartbeatError(err) || s.failures >= 4 {
		s.failures, s.delay = 0, 0
		return time.Minute, false
	}
	s.failures++
	s.delay = mapBool(s.delay < 5*time.Second, 5*time.Second, min(s.delay*2, 30*time.Second))
	return s.delay, true
}
func (c *heartbeatRequestCoordinator) tryStart(lane heartbeatRequestLane) (func(bool), bool) {
	fn, _, ok := c.tryStartTracked(lane)
	return fn, ok
}
func (c *heartbeatRequestCoordinator) tryStartTracked(lane heartbeatRequestLane) (fn func(bool), gen uint64, ok bool) {
	withLock(&c.mu, func() {
		gen = c.successGeneration
		if !c.inFlight[lane] {
			fn, ok = c.startLocked(lane), true
		}
	})
	return
}
func (c *heartbeatRequestCoordinator) tryStartIfGeneration(lane heartbeatRequestLane, expected uint64) (fn func(bool), err error) {
	withLock(&c.mu, func() {
		if c.successGeneration != expected {
			err = errHeartbeatRetrySuperseded
		} else if c.inFlight[lane] {
			err = errHeartbeatRequestInFlight
		} else {
			fn = c.startLocked(lane)
		}
	})
	return
}
func (c *heartbeatRequestCoordinator) startLocked(lane heartbeatRequestLane) func(bool) {
	c.inFlight[lane] = true
	var once sync.Once
	return func(success bool) {
		once.Do(func() {
			withLock(&c.mu, func() {
				c.inFlight[lane] = false
				doIf(success, func() { c.successGeneration++; close(c.successCh); c.successCh = make(chan struct{}) })
			})
		})
	}
}
func (c *heartbeatRequestCoordinator) successSnapshot() (gen uint64, ch <-chan struct{}) {
	withLock(&c.mu, func() { gen, ch = c.successGeneration, c.successCh })
	return
}
func restoreHeartbeatWakeIntent(fromSSE, urgentRefresh, forceReconcile bool) {
	doIf(fromSSE, func() { heartbeatWakeFromSSE.Store(true) })
	doIf(urgentRefresh, func() { heartbeatUrgentWakeFromSSE.Store(true) })
	doIf(forceReconcile, func() { heartbeatForceReconcileWake.Store(true) })
}
func wakeHeartbeat()        { heartbeatForceReconcileWake.Store(true); signalChan(heartbeatWakeCh) }
func wakeHeartbeatPassive() { signalChan(heartbeatWakeCh) }
func wakeHeartbeatFromSSE(urgent bool) {
	heartbeatWakeFromSSE.Store(true)
	doIf(urgent, func() { heartbeatUrgentWakeFromSSE.Store(true) })
	signalChan(heartbeatWakeCh)
}
func shouldUseBusyHeartbeat(fromSSE, urgentRefresh bool, pending int64, lastFull, now time.Time) bool {
	return fromSSE && !urgentRefresh && pending > 0 && !lastFull.IsZero() && now.Sub(lastFull) < actionBacklogKeepaliveInterval
}
func shouldUseMetricsOnlyHeartbeat(metricsOnly, fromSSE, urgentRefresh, forceReconcile bool, pending int64, lastFull, now time.Time) bool {
	return metricsOnly && !fromSSE && !urgentRefresh && !forceReconcile && pending == 0 && !lastFull.IsZero() && now.Sub(lastFull) < agentFullHeartbeatInterval
}
func wakeAgentMetricsScheduler() { signalChan(agentMetricsWakeCh) }
func retainForcedTCPingRequest() {
	agentMetricsForceTCPing.Store(true)
	doIf(atomic.LoadInt32(&tcpingCollectRunning) == 0 && atomic.LoadInt64(&actionPendingCount) == 0, wakeAgentMetricsScheduler)
}
func agentPresenceLoop(cfg Config) {
	schedIv := func(sec int) time.Duration {
		iv := mapBool(sec > 0, time.Duration(sec)*time.Second, agentPresenceInterval)
		return max(stableIntervalJitterBelow(min(max(iv, agentPresenceMinInterval), agentPresenceMaxInterval), agentBootID+":presence", agentPeriodicJitterPercent), agentPresenceMinInterval)
	}
	delay, retryGen, retries := schedIv(0), uint64(0), heartbeatRetryState{}
	for !agentShuttingDown.Load() && !agentSuperseded.Load() {
		timer := time.NewTimer(delay)
		if retries.pending {
			gen, successCh := heartbeatRequests.successSnapshot()
			if gen != retryGen {
				stopProtocolGuardRateTimer(timer)
				retries, delay = heartbeatRetryState{}, schedIv(0)
				continue
			}
			select {
			case <-timer.C:
			case <-agentPresenceWakeCh:
				stopProtocolGuardRateTimer(timer)
				if agentShuttingDown.Load() || agentSuperseded.Load() {
					return
				}
				continue
			case <-successCh:
				stopProtocolGuardRateTimer(timer)
				retries, delay = heartbeatRetryState{}, schedIv(0)
				continue
			}
		} else {
			select {
			case <-timer.C:
			case <-agentPresenceWakeCh:
				stopProtocolGuardRateTimer(timer)
				if agentShuttingDown.Load() || agentSuperseded.Load() {
					return
				}
				continue
			}
		}
		if agentShuttingDown.Load() || agentSuperseded.Load() {
			return
		}
		if !agentPresenceSupported.Load() {
			retries, delay = heartbeatRetryState{}, schedIv(0)
			continue
		}
		expected := mapBool(retries.pending, &retryGen, (*uint64)(nil))
		nextIv, attemptGen, err := heartbeatPresenceRequest(cfg, expected)
		if errors.Is(err, errHeartbeatRetrySuperseded) || err == nil {
			retries, delay = heartbeatRetryState{}, schedIv(mapBool(err == nil, nextIv, 0))
		} else if errors.Is(err, errHeartbeatRequestInFlight) {
			delay = mapBool(expected != nil, agentPresenceMinInterval, schedIv(0))
		} else {
			logAgentCommError("presence", err)
			if curGen, _ := heartbeatRequests.successSnapshot(); curGen != attemptGen {
				retries, delay = heartbeatRetryState{}, schedIv(0)
			} else {
				delay, _ = retries.failure(err)
				retryGen = curGen
			}
		}
	}
}
func agentMetricsScheduler(cfg Config) {
	tk := time.NewTicker(5 * time.Second)
	defer tk.Stop()
	for !agentShuttingDown.Load() && !agentSuperseded.Load() {
		select {
		case <-tk.C:
			if agentShuttingDown.Load() || agentSuperseded.Load() {
				return
			}
			if force := agentMetricsForceTCPing.Swap(false); !scheduleAgentTCPing(cfg, force) && force {
				retainForcedTCPingRequest()
			}
			scheduleTrafficCollection(cfg)
		case <-agentMetricsWakeCh:
			if agentShuttingDown.Load() || agentSuperseded.Load() {
				return
			}
			if agentMetricsForceTCPing.Swap(false) && !scheduleAgentTCPing(cfg, true) {
				retainForcedTCPingRequest()
			}
			prioritizeTrafficCollectionForRules(len(heartbeatStateSnapshotCopy().RunningRules))
			scheduleTrafficCollection(cfg)
		}
	}
}
func scheduleAgentTCPing(cfg Config, force bool) bool {
	state := heartbeatStateSnapshotCopy()
	iv := agentPeriodicInterval(tcpingDueInterval(len(state.RunningRules)+len(state.RuleLatencyProbes), len(state.TunnelProbes)+len(state.ForwardGroupProbes)), "tcping")
	capFG := func(h *forwardGroupHealthSpec) {
		if h == nil {
			return
		}
		w := h.FailoverSeconds
		if w <= 0 || (h.RecoverSeconds > 0 && h.RecoverSeconds < w) {
			w = h.RecoverSeconds
		}
		iv = min(iv, min(max(time.Duration(mapBool(w <= 0, 60, w))*time.Second/2, 5*time.Second), 30*time.Second))
	}
	each(state.ForwardGroupProbes, func(p forwardGroupProbe) {
		if pt := strings.ToLower(strings.TrimSpace(p.ProbeType)); pt == "china" || pt == "entry" {
			capFG(&forwardGroupHealthSpec{FailoverSeconds: p.FailoverSeconds, RecoverSeconds: p.RecoverSeconds})
		}
	})
	each(state.RunningRules, func(r runningRule) { capFG(r.GroupHealth) })
	each(state.RuleLatencyProbes, func(p ruleLatencyProbe) { capFG(p.GroupHealth) })
	due := false
	withLock(&tcpingScheduleMu, func() { due = lastTCPingAt.IsZero() || time.Since(lastTCPingAt) >= iv })
	if (!force && !due) || !scheduleTCPingCollection(cfg, state.RuleLatencyProbes, state.TunnelProbes, state.ForwardGroupProbes, force) {
		return false
	}
	withLock(&tcpingScheduleMu, func() { lastTCPingAt = time.Now() })
	return true
}
func tcpingDueInterval(ruleCount, linkProbeCount int) time.Duration {
	for _, t := range [][2]int{{500, 15}, {200, 20}, {100, 30}} {
		if ruleCount+linkProbeCount >= t[0] {
			return time.Duration(t[1]) * time.Second
		}
	}
	return time.Minute
}

// Config & Panel URL Anti-Drift Updates.
func loadConfigWithFallback(path string) (string, Config, error) {
	if path = strings.TrimSpace(path); path == "" {
		path = defaultConfigPath
	}
	if cfg, err := loadConfig(path); err == nil {
		return path, cfg, nil
	} else if path != defaultConfigPath {
		return path, Config{}, err
	} else if raw, lerr := os.ReadFile(legacyConfigPath); lerr != nil {
		return path, Config{}, err
	} else if lcfg, uerr := loadConfig(legacyConfigPath); uerr != nil {
		return path, Config{}, err
	} else if writeConfigFileAtomic(defaultConfigPath, raw) == nil {
		return defaultConfigPath, lcfg, nil
	} else {
		return legacyConfigPath, lcfg, nil
	}
}
func loadConfig(path string) (cfg Config, err error) {
	var b []byte
	err = runErr(
		func() (e error) { b, e = os.ReadFile(path); return e },
		func() error { return json.Unmarshal(b, &cfg) },
		func() error { return errIf(cfg.PanelURL == "" || cfg.Token == "", "panelUrl/token required") },
	)
	return cfg, err
}
func writeConfigFileAtomic(path string, raw []byte) error {
	return writeTempFileAtomic(path, ".justforward-agent-config-*", raw, 0700, 0600, true)
}
func normalizePanelURL(raw string) string {
	p, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (p.Scheme != "http" && p.Scheme != "https") || p.Host == "" {
		return ""
	}
	p.RawQuery, p.Fragment = "", ""
	return strings.TrimRight(p.String(), "/")
}
func setRuntimePanelURL(panelURL string) {
	if n := normalizePanelURL(panelURL); n != "" {
		withLock(&panelURLStream.Mutex, func() {
			runtimePanelURL.Store(n)
			doIf(panelURLStream.cancel != nil && panelURLStream.url != n, func() { panelURLStream.cancel() })
		})
	}
}
func currentPanelURL(cfg Config) string {
	if v, ok := runtimePanelURL.Load().(string); ok && v != "" {
		return v
	}
	return strings.TrimRight(cfg.PanelURL, "/")
}
func validateTargetPanelURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 2048 || strings.ContainsAny(s, " \t\r\n\\?#") {
		return "", errors.New("invalid target panelUrl")
	}
	p, err := url.Parse(s)
	if err != nil || p.Hostname() == "" || (!strings.EqualFold(p.Scheme, "http") && !strings.EqualFold(p.Scheme, "https")) || p.User != nil {
		return "", errors.New("invalid target panelUrl")
	}
	if canon := canonicalPanelURL(s); canon != "" && normalizePanelURL(canon) != "" {
		return canon, nil
	}
	return "", errors.New("invalid canonical target panelUrl")
}
func updateConfigFilePanelURL(configPath, newPanelURL string) error {
	if configPath = strings.TrimSpace(configPath); configPath == "" {
		return nil
	}
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return fmt.Errorf("parse config %s: %v", configPath, err)
	}
	if existing, ok := doc["panelUrl"].(string); ok && existing == newPanelURL {
		return nil
	}
	doc["panelUrl"] = newPanelURL
	enc, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return writeConfigFileAtomic(configPath, append(enc, '\n'))
}
func handlePanelURLUpdateDirective(cfg Config, directive agentPanelURLUpdate) {
	if agentSuperseded.Load() || agentShuttingDown.Load() {
		return
	}
	dedupKey := func(d agentPanelURLUpdate) string {
		t := strings.TrimSpace(d.TargetPanelURL)
		if canon, err := validateTargetPanelURL(d.TargetPanelURL); err == nil {
			t = canon
		}
		return strings.TrimSpace(d.RolloutID) + "|" + t
	}
	dk, now, proceed := dedupKey(directive), time.Now(), false
	withLock(&panelURLUpdateState.mu, func() {
		if panelURLUpdateState.inFlight {
			doIf(dk != panelURLUpdateState.inFlightKey && (panelURLUpdateState.pending == nil || directive.IssuedAt == 0 || panelURLUpdateState.pending.IssuedAt == 0 || directive.IssuedAt >= panelURLUpdateState.pending.IssuedAt), func() {
				q := directive
				panelURLUpdateState.pending = &q
			})
			return
		}
		for k, until := range panelURLUpdateState.failedCooldown {
			doIf(!now.Before(until), func() { delete(panelURLUpdateState.failedCooldown, k) })
		}
		if until, ok := panelURLUpdateState.failedCooldown[dk]; !ok || !now.Before(until) {
			panelURLUpdateState.inFlight, panelURLUpdateState.inFlightKey, proceed = true, dk, true
		}
	})
	if !proceed {
		return
	}
	for cur, curKey := directive, dk; ; {
		err := applyPanelURLUpdate(cfg, cur)
		var next *agentPanelURLUpdate
		withLock(&panelURLUpdateState.mu, func() {
			if err != nil {
				doIf(len(panelURLUpdateState.failedCooldown) >= 64, func() { clear(panelURLUpdateState.failedCooldown) })
				panelURLUpdateState.failedCooldown[curKey] = time.Now().Add(45 * time.Second)
			} else {
				delete(panelURLUpdateState.failedCooldown, curKey)
			}
			for panelURLUpdateState.pending != nil {
				cand := panelURLUpdateState.pending
				panelURLUpdateState.pending = nil
				if agentSuperseded.Load() || agentShuttingDown.Load() {
					break
				}
				if ck := dedupKey(*cand); !time.Now().Before(panelURLUpdateState.failedCooldown[ck]) {
					next, curKey, panelURLUpdateState.inFlightKey = cand, ck, ck
					break
				}
			}
			doIf(next == nil, func() { panelURLUpdateState.inFlight, panelURLUpdateState.inFlightKey = false, "" })
		})
		if next == nil {
			return
		}
		cur = *next
	}
}
func applyPanelURLUpdate(cfg Config, directive agentPanelURLUpdate) error {
	if agentSuperseded.Load() || agentShuttingDown.Load() {
		return nil
	}
	vc, rawCur := panelURLVerifyHTTPClientFn(), currentPanelURL(cfg)
	prevURL := mapBool(canonicalPanelURL(rawCur) != "", canonicalPanelURL(rawCur), strings.TrimRight(strings.TrimSpace(rawCur), "/"))
	report := func(panelURL, status, target, curURL, errMsg string) {
		doIf(strings.TrimSpace(panelURL) != "", func() {
			pl := map[string]any{"rolloutId": directive.RolloutID, "status": status, "targetPanelUrl": target, "currentPanelUrl": curURL}
			doIf(errMsg != "", func() { pl["error"] = errMsg })
			_ = postWithClientToPanelURL(vc, cfg, panelURL, "/api/agent/panel-url-status", pl, &map[string]any{})
		})
	}
	fail := func(target string, err error) error {
		logf("panel URL update failed rollout=%s target=%s keeping=%s err=%v", compactLogField(directive.RolloutID, 64), compactLogField(target, 200), compactLogField(prevURL, 200), err)
		report(prevURL, "failed", target, prevURL, err.Error())
		return err
	}
	canonTarget, err := validateTargetPanelURL(directive.TargetPanelURL)
	if err != nil {
		return fail(strings.TrimSpace(directive.TargetPanelURL), err)
	}
	if canonTarget == prevURL {
		if err := updateConfigFilePanelURL(activeConfigPath, canonTarget); err != nil {
			return fail(canonTarget, err)
		}
		report(canonTarget, "applied", canonTarget, canonTarget, "")
		return nil
	}
	newKey, oldKey, lockSwapped := panelURLKey(canonTarget), currentInstancePanelKey(), false
	var acq *agentInstanceLock
	defer func() { doIf(acq != nil && !lockSwapped, func() { _ = acq.Close() }) }()
	if newKey != "" && newKey != oldKey {
		nl, contended, lerr := acquireAgentInstanceLockForPanelKey(activeConfigPath, newKey)
		if lerr != nil {
			return fail(canonTarget, mapBool(contended, fmt.Errorf("panel URL conflict: another Agent manages %s: %v", canonTarget, lerr), lerr))
		}
		acq = nl
	}
	var vresp struct {
		Success bool `json:"success"`
		HostID  int  `json:"hostId"`
	}
	if verr := postWithClientToPanelURL(vc, cfg, canonTarget, "/api/agent/panel-url-verify", map[string]any{"rolloutId": directive.RolloutID, "targetPanelUrl": canonTarget, "previousPanelUrl": prevURL, "agentVersion": Version}, &vresp); verr != nil || !vresp.Success || vresp.HostID <= 0 {
		return fail(canonTarget, mapBool(verr != nil, verr, errors.New("panel connectivity verification returned invalid response")))
	}
	if err := updateConfigFilePanelURL(activeConfigPath, canonTarget); err != nil {
		return fail(canonTarget, err)
	}
	doIf(acq != nil, func() { swapActiveAgentInstanceLock(acq); lockSwapped = true })
	doIf(newKey != "", func() { withLock(&instanceContextMu, func() { activeInstancePanelKey = newKey }) })
	setRuntimePanelURL(canonTarget)
	logf("panel URL updated rollout=%s from=%s to=%s", compactLogField(directive.RolloutID, 64), compactLogField(prevURL, 200), compactLogField(canonTarget, 200))
	cfg.PanelURL = canonTarget
	report(canonTarget, "applied", canonTarget, canonTarget, "")
	wakeHeartbeat()
	return nil
}

// Registration, Heartbeat & Zero-Alloc Route Scanners.
func register(cfg Config) error {
	if agentSuperseded.Load() {
		return nil
	}
	ipv4, ipv6 := publicIPs()
	v4s, v6s := publicAddressInventory()
	payload := map[string]any{
		"token": cfg.Token, "panelUrl": currentPanelURL(cfg), "ip": mapBool(ipv4 != "", ipv4, mapBool(ipv6 != "", ipv6, "unknown")),
		"ipv4": ipv4, "ipv6": ipv6, "osInfo": osInfo(), "cpuInfo": cpuInfo(), "memoryTotal": memTotal(),
		"agentVersion": Version, "ipv4Addresses": v4s, "ipv6Addresses": v6s,
	}
	if occ := collectExternalOccupiedPorts(); occ != nil {
		payload["occupiedPorts"] = occ
	}
	if err := post(cfg, "/api/agent/register", payload, &map[string]any{}); err != nil {
		return err
	}
	if !agentSuperseded.Load() {
		agentInstallationRegistered.Store(true)
	}
	return nil
}
func defaultIPv4NetworkInterface(raw []byte) string {
	sc := procLineScanner{data: raw}
	_, _ = sc.nextLine()
	for line, ok := sc.nextLine(); ok; line, ok = sc.nextLine() {
		f0, pos := nextTokenBytes(line, 0)
		f1, pos := nextTokenBytes(line, pos)
		_, pos = nextTokenBytes(line, pos)
		f3, _ := nextTokenBytes(line, pos)
		if len(f3) > 0 && string(f1) == "00000000" {
			if flags, okH := parseHexUint64Bytes(f3); okH && flags&0x1 != 0 && validNetworkInterfaceName(string(f0)) {
				return string(f0)
			}
		}
	}
	return ""
}
func defaultIPv6NetworkInterface(raw []byte) string {
	for sc := (procLineScanner{data: raw}); ; {
		line, ok := sc.nextLine()
		if !ok {
			return ""
		}
		f0, pos := nextTokenBytes(line, 0)
		f1, pos := nextTokenBytes(line, pos)
		if plen, okP := parseHexUint64Bytes(f1); len(f0) == 0 || !okP || plen != 0 || slices.ContainsFunc(f0, func(c byte) bool { return c != '0' }) {
			continue
		}
		var prev, last []byte
		count := 2
		for tok, np := nextTokenBytes(line, pos); len(tok) > 0; tok, np = nextTokenBytes(line, np) {
			prev, last, count = last, tok, count+1
		}
		if flags, okF := parseHexUint64Bytes(prev); count >= 10 && okF && flags&0x1 != 0 && flags&0x200 == 0 && string(last) != "lo" && validNetworkInterfaceName(string(last)) {
			return string(last)
		}
	}
}
func defaultNetworkInterface() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	if raw, err := os.ReadFile("/proc/net/route"); err == nil {
		if n := defaultIPv4NetworkInterface(raw); n != "" {
			return n
		}
	}
	if raw, err := os.ReadFile("/proc/net/ipv6_route"); err == nil {
		return defaultIPv6NetworkInterface(raw)
	}
	return ""
}
func buildHeartbeatBasePayload(includeStatic bool) (map[string]any, heartbeatStaticSnapshot, bool) {
	ipv4, ipv6 := publicIPs()
	primary := ipv6
	if ipv4 != "" {
		primary = ipv4
	}
	memTot, memAvail := readMemTotalAvail()
	var memUsed uint64
	if memTot > memAvail {
		memUsed = memTot - memAvail
	}
	cur := heartbeatStaticSnapshot{primary, ipv4, ipv6, defaultNetworkInterface(), osInfo(), Version, memTot, time.Time{}, false}
	var prev heartbeatStaticSnapshot
	withLock(&heartbeatStateMu, func() { prev = heartbeatStaticReport })
	shouldStatic := !prev.Initialized || time.Since(prev.ReportedAt) >= heartbeatStaticReportInterval ||
		cur.PrimaryIP != prev.PrimaryIP || cur.IPv4 != prev.IPv4 || cur.IPv6 != prev.IPv6 ||
		cur.DefaultNetworkInterface != prev.DefaultNetworkInterface || cur.OSInfo != prev.OSInfo || cur.MemoryTotal != prev.MemoryTotal || cur.Version != prev.Version
	rr, ar, rh, ah := desiredRevisionSnapshot()
	up := uptime()
	netIn, netOut := netInOutBytes()
	payload := map[string]any{
		"agentBootId": agentBootID, "agentBootedAt": time.Now().Unix() - up, "agentProcessId": os.Getpid(), "agentProcessStartedAt": agentProcessStartedAt.Unix(),
		"agentLastReceivedRevision": rr, "agentLastAppliedRevision": ar, "agentLastReceivedHash": rh, "agentLastAppliedHash": ah,
		"cpuUsage": cpuUsage(), "memoryUsage": usagePercent(memUsed, memTot), "memoryUsed": memUsed, "memoryTotal": memTot,
		"networkIn": netIn, "networkOut": netOut, "uptime": up,
	}
	payload["ipv4Addresses"], payload["ipv6Addresses"] = publicAddressInventory()
	if includeStatic || shouldStatic {
		payload["osInfo"], payload["agentVersion"] = cur.OSInfo, Version
		if primary != "" {
			payload["ip"] = primary
		}
		if ipv4 != "" {
			payload["ipv4"] = ipv4
		}
		if ipv6 != "" {
			payload["ipv6"] = ipv6
		}
	}
	if cur.DefaultNetworkInterface != "" {
		payload["defaultNetworkInterface"] = cur.DefaultNetworkInterface
	}
	if occ := collectExternalOccupiedPorts(); occ != nil {
		payload["occupiedPorts"] = occ
	}
	return payload, cur, shouldStatic
}
func applyCommonHeartbeatFlags(resp *heartbeatResp) bool {
	compactAgentReports.Store(resp.CompactReports)
	agentPresenceSupported.Store(resp.PresenceSupported)
	if resp.TrafficReportInterval > 0 {
		setActiveTrafficReportIntervalSeconds(resp.TrafficReportInterval)
	}
	setStrictHostTrafficReporting(resp.StrictHostTraffic)
	if resp.AgentUninstall != nil && resp.AgentUninstall.Requested {
		handleAgentUninstall(resp.AgentUninstall)
		return true
	}
	return false
}
func heartbeat(cfg Config, forceReconcile ...bool) (heartbeatResult, error) {
	if agentSuperseded.Load() || agentShuttingDown.Load() {
		return heartbeatResult{NextInterval: 300}, nil
	}
	pruneAgentRuntimeData()
	dnsChanges, compactEnabled := takePendingDNSChanges(), compactAgentReports.Load()
	payload, curStatic, shouldStatic := buildHeartbeatBasePayload(!compactEnabled)
	payload["panelUrl"], payload["linkSpeedSupported"] = currentPanelURL(cfg), true
	doIf(len(forceReconcile) > 0 && forceReconcile[0], func() { payload["forceReconcile"] = true })
	tools, toolReasons, toolsCheckedAt := forwardToolInventoryWithReasons()
	payload["forwardTools"], payload["forwardToolsCheckedAt"] = tools, toolsCheckedAt
	if len(toolReasons) > 0 {
		payload["forwardToolReasons"] = toolReasons
	}
	doIf(len(dnsChanges) > 0, func() { payload["dnsChanged"] = dnsChanges })
	if sigs := heartbeatStateSignaturePayload(); len(sigs) > 0 {
		payload["stateSignatures"] = sigs
	}
	if sig, localState := localRuntimeStateForHeartbeat(); sig != "" {
		payload["localStateSignature"] = sig
		doIf(localState != nil, func() { payload["localState"] = localState })
	}
	var resp heartbeatResp
	if err := postHeartbeat(cfg, "/api/agent/heartbeat", payload, &resp); err != nil {
		queuePendingDNSChanges(dnsChanges)
		return heartbeatResult{NextInterval: cfg.Interval}, err
	}
	if agentSuperseded.Load() || agentShuttingDown.Load() {
		return heartbeatResult{NextInterval: 300}, nil
	}
	if resp.ReconciliationCoalesced {
		queuePendingDNSChanges(dnsChanges)
	} else if !compactEnabled || shouldStatic {
		curStatic.ReportedAt, curStatic.Initialized = time.Now(), true
		withLock(&heartbeatStateMu, func() { heartbeatStaticReport = curStatic })
	}
	if applyCommonHeartbeatFlags(&resp) {
		return heartbeatResult{NextInterval: 300}, nil
	}
	if resp.AgentUpgrade != nil {
		go selfUpgrade(cfg, resp.AgentUpgrade)
	}
	if resp.PanelURLUpdate != nil {
		go handlePanelURLUpdateDirective(cfg, *resp.PanelURLUpdate)
	}
	for _, t := range resp.LookingGlassTests[:min(len(resp.LookingGlassTests), 16)] {
		go handleLookingGlassTask(cfg, t)
	}
	for _, t := range resp.Iperf3Tasks[:min(len(resp.Iperf3Tasks), 16)] {
		go handleIperf3Task(cfg, t)
	}
	for _, t := range resp.LinkSpeedTasks[:min(len(resp.LinkSpeedTasks), 32)] {
		go handleLinkSpeedTask(cfg, t)
	}
	if resp.RequestLocalState {
		requestLocalRuntimeStateUpload()
		return heartbeatResult{NextInterval: mapBool(resp.NextInterval > 0 && resp.NextInterval <= 2, resp.NextInterval, 2), ReconciliationCoalesced: resp.ReconciliationCoalesced}, nil
	}
	if resp.ReconciliationCoalesced {
		return heartbeatResult{NextInterval: resp.NextInterval, ReconciliationCoalesced: true, MetricsOnly: resp.MetricsOnly}, nil
	}
	remapHeartbeatInternalLoopbackPorts(&resp)
	state := applyHeartbeatState(resp)
	signalChan(agentDNSWatchWakeCh)
	rememberDesiredRunningRules(state.RunningRules)
	pendingPorts, dActions := map[string]bool{}, desiredStateActions(resp.DesiredState)
	markProtected := func(a action) {
		doIf(a.SourcePort > 0 && shouldReportActionStatus(a) && actionProtectedPort(a) != "", func() { pendingPorts[actionProtectedPort(a)] = true })
	}
	actionDone := make([]<-chan struct{}, 0, len(resp.Actions)+len(dActions))
	each(dActions, markProtected)
	doIf(resp.GuardRules != nil, func() { stopObsoleteProtocolGuardsBeforeActions(state.GuardRules, dActions) })
	actionDone = append(actionDone, syncDesiredState(cfg, resp.DesiredState)...)
	each(resp.Actions, func(a action) { markProtected(a); actionDone = append(actionDone, enqueueAction(cfg, a)) })
	var depSelfTests []selfTest
	each(resp.SelfTests, func(t selfTest) {
		doIf(selfTestDependsOnRuntime(t), func() { depSelfTests = append(depSelfTests, t) })
		doIf(!selfTestDependsOnRuntime(t), func() { enqueueSelfTest(cfg, t) })
	})
	enqueueSelfTestsAfterActions(cfg, depSelfTests, actionDone)
	for p := range snapshotProtectedActionPorts() {
		pendingPorts[p] = true
	}
	reconcileOrphanedManagedProcesses(state.RunningRules, state.GuardRules, resp.DesiredState, pendingPorts)
	syncRunningRuleState(state.RunningRules, pendingPorts)
	each(state.RunningRules, func(r runningRule) {
		doIf(!runningRuleStateWriteProtected(r, pendingPorts), func() { writeRunningRuleState(r); ensureCountingChainsIfNeeded(r) })
	})
	syncProtocolGuardsAfterActions(cfg, state.GuardRules, actionDone)
	maybeReconcileHostFirewallPeriodic(30 * time.Second)
	doIf(resp.ForceTCPing, func() { agentMetricsForceTCPing.Store(true) })
	wakeAgentMetricsScheduler()
	return heartbeatResult{NextInterval: resp.NextInterval, MetricsOnly: resp.MetricsOnly}, nil
}
func heartbeatKeepalive(cfg Config) (heartbeatResult, error) {
	if agentSuperseded.Load() {
		return heartbeatResult{NextInterval: 300}, nil
	}
	payload, _, _ := buildHeartbeatBasePayload(false)
	payload["busy"] = true
	var resp heartbeatResp
	if err := postHeartbeat(cfg, "/api/agent/heartbeat", payload, &resp); err != nil {
		return heartbeatResult{NextInterval: cfg.Interval}, err
	}
	if agentSuperseded.Load() || applyCommonHeartbeatFlags(&resp) {
		return heartbeatResult{NextInterval: 300}, nil
	}
	doIf(resp.RequestLocalState, requestLocalRuntimeStateUpload)
	return heartbeatResult{NextInterval: resp.NextInterval, MetricsOnly: resp.MetricsOnly}, nil
}
func heartbeatPresenceRequest(cfg Config, expectedGen *uint64) (int, uint64, error) {
	if agentSuperseded.Load() {
		return 300, 0, nil
	}
	rr, ar, rh, ah := desiredRevisionSnapshot()
	payload := map[string]any{
		"mode": "presence", "agentBootId": agentBootID, "agentProcessId": os.Getpid(), "agentProcessStartedAt": agentProcessStartedAt.Unix(),
		"agentLastReceivedRevision": rr, "agentLastAppliedRevision": ar, "agentLastReceivedHash": rh, "agentLastAppliedHash": ah,
	}
	if presenceNetworkMetricsRequested.Load() {
		netIn, netOut := netInOutBytes()
		payload["networkSample"] = map[string]any{"networkIn": netIn, "networkOut": netOut, "uptime": uptime()}
	}
	var resp heartbeatResp
	var reqGen uint64
	var err error
	if expectedGen == nil {
		reqGen, err = postHeartbeatWithClientTracked(agentPresenceHTTPClient, cfg, "/api/agent/presence", payload, &resp)
	} else {
		reqGen, err = *expectedGen, postHeartbeatWithClientIfGeneration(agentPresenceHTTPClient, cfg, "/api/agent/presence", payload, &resp, *expectedGen)
	}
	if err != nil {
		var se agentHTTPStatusError
		if errors.As(err, &se) && (se.StatusCode == http.StatusBadRequest || se.StatusCode == http.StatusNotFound || se.StatusCode == http.StatusMethodNotAllowed) {
			agentPresenceSupported.Store(false)
			wakeHeartbeat()
			return 0, reqGen, nil
		}
		return 0, reqGen, err
	}
	if !resp.Presence || !resp.PresenceSupported {
		agentPresenceSupported.Store(false)
		wakeHeartbeat()
		return 0, reqGen, nil
	}
	agentPresenceSupported.Store(true)
	presenceNetworkMetricsRequested.Store(resp.RefreshMetrics)
	if last := lastMetricsHeartbeatAt.Load(); resp.RefreshMetrics {
		elapsed := time.Now().UnixMilli() - last
		if last <= 0 || elapsed < 0 || elapsed >= 3000 {
			heartbeatMetricsWake.Store(true)
			signalChan(heartbeatWakeCh)
		}
	}
	return resp.NextPresenceInterval, reqGen, nil
}

// DNS Watch.
func takePendingDNSChanges() (out []dnsChangeReport) {
	withLock(&dnsWatchMu, func() { out, pendingDNSChanges = compactDNSChangeReports(pendingDNSChanges), nil })
	return out
}
func queuePendingDNSChanges(changes []dnsChangeReport) {
	doIf(len(changes) > 0, func() {
		withLock(&dnsWatchMu, func() { pendingDNSChanges = compactDNSChangeReports(append(pendingDNSChanges, changes...)) })
	})
}
func agentDNSWatchScheduler() {
	nextScanAt, lastSig := time.Now().Add(30*time.Second), ""
	for !agentShuttingDown.Load() && !agentSuperseded.Load() {
		timer, woke := time.NewTimer(max(time.Until(nextScanAt), 0)), false
		select {
		case <-timer.C:
		case <-agentDNSWatchWakeCh:
			woke = true
			stopProtocolGuardRateTimer(timer)
		}
		if agentShuttingDown.Load() || agentSuperseded.Load() {
			return
		}
		items := heartbeatStateSnapshotCopy().DNSWatch
		keys := make([]string, 0, len(items))
		for _, it := range items {
			if h := normalizeDNSWatchHost(it.Host); h != "" {
				keys = append(keys, strings.ToLower(h)+"\x00"+strings.TrimSpace(it.Scope)+"\x00"+strconv.Itoa(it.RefID))
			}
		}
		slices.Sort(keys)
		sig := strings.Join(keys, "\x01")
		if woke && sig == lastSig && time.Now().Before(nextScanAt) {
			continue
		}
		needsConfirm := updateDNSWatchWithLookupAt(items, func(host string) []string {
			if agentShuttingDown.Load() || agentSuperseded.Load() {
				return nil
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ips, _ := net.DefaultResolver.LookupIP(ctx, "ip", host)
			vals, seen := make([]string, 0, len(ips)), map[string]bool{}
			for _, ip := range ips {
				if ip != nil && !seen[ip.String()] {
					seen[ip.String()] = true
					vals = append(vals, ip.String())
				}
			}
			slices.Sort(vals)
			return vals
		}, time.Now())
		lastSig = sig
		var hasPending bool
		withLock(&dnsWatchMu, func() { hasPending = len(pendingDNSChanges) > 0 })
		doIf(hasPending, wakeHeartbeatPassive)
		nextScanAt = time.Now().Add(mapBool(needsConfirm, 2*time.Second, 30*time.Second))
	}
}
func updateDNSWatchWithLookupAt(items []dnsWatchItem, lookup func(string) []string, now time.Time) bool {
	dnsWatchScanMu.Lock()
	defer dnsWatchScanMu.Unlock()
	watched, watchedItems, resolved := map[string]string{}, map[string][]dnsWatchItem{}, map[string][]string{}
	for _, it := range items {
		if h := normalizeDNSWatchHost(it.Host); h != "" {
			it.Host, watched[strings.ToLower(h)], watchedItems[strings.ToLower(h)] = h, h, append(watchedItems[strings.ToLower(h)], it)
		}
	}
	for k, h := range watched {
		if agentShuttingDown.Load() || agentSuperseded.Load() {
			return false
		}
		if ips := lookup(h); len(ips) > 0 {
			resolved[k] = ips
		}
	}
	dnsWatchMu.Lock()
	defer dnsWatchMu.Unlock()
	nextSnap, nextRetired, nextCand := map[string][]string{}, map[string]dnsWatchRetiredSnapshot{}, map[string]dnsWatchCandidate{}
	for k, oldIPs := range dnsWatchSnapshot {
		doIf(watched[k] != "" && len(oldIPs) > 0, func() { nextSnap[k] = slices.Clone(oldIPs) })
	}
	for k, ret := range dnsWatchRetiredSnapshots {
		if watched[k] != "" && (len(ret.IPs) > 0 || len(ret.Recent) > 0) && now.Sub(ret.ReplacedAt) < dnsRollbackHoldDown {
			recent := make([][]string, 0, len(ret.Recent))
			for _, r := range ret.Recent {
				if len(r) > 0 {
					recent = append(recent, slices.Clone(r))
				}
			}
			nextRetired[k] = dnsWatchRetiredSnapshot{IPs: slices.Clone(ret.IPs), Recent: recent, ReplacedAt: ret.ReplacedAt}
		}
	}
	ipsOverlap := func(a, b []string) bool {
		for _, ip := range a {
			if slices.Contains(b, ip) {
				return true
			}
		}
		return false
	}
	matchesRetired := func(ret dnsWatchRetiredSnapshot, ips []string) bool {
		if len(ret.IPs) > 0 && (slices.Equal(ret.IPs, ips) || ipsOverlap(ret.IPs, ips)) {
			return true
		}
		for _, r := range ret.Recent {
			if slices.Equal(r, ips) || ipsOverlap(r, ips) {
				return true
			}
		}
		return false
	}
	var reports []dnsChangeReport
	pendingConfirm := false
	for k, host := range watched {
		ips := resolved[k]
		if len(ips) == 0 {
			continue
		}
		oldIPs := dnsWatchSnapshot[k]
		if len(oldIPs) == 0 || slices.Equal(oldIPs, ips) || ipsOverlap(oldIPs, ips) || matchesRetired(nextRetired[k], ips) {
			nextSnap[k] = slices.Clone(mapBool(len(oldIPs) == 0, ips, oldIPs))
			continue
		}
		cand := dnsWatchCandidates[k]
		if slices.Equal(cand.IPs, ips) {
			cand.Confirmations++
		} else {
			cand = dnsWatchCandidate{slices.Clone(ips), 1, now}
		}
		if cand.Confirmations < dnsChangeConfirmations || now.Sub(cand.FirstSeen) < dnsChangeConfirmationWindow {
			nextCand[k], pendingConfirm, nextSnap[k] = cand, true, slices.Clone(oldIPs)
			continue
		}
		recent := append([][]string{slices.Clone(oldIPs)}, nextRetired[k].Recent...)
		if len(recent) > 4 {
			recent = recent[:4]
		}
		nextSnap[k], nextRetired[k] = slices.Clone(ips), dnsWatchRetiredSnapshot{IPs: slices.Clone(oldIPs), Recent: recent, ReplacedAt: now}
		for _, it := range watchedItems[k] {
			reports = append(reports, dnsChangeReport{host, it.Scope, it.RefID, slices.Clone(oldIPs), slices.Clone(ips)})
		}
	}
	dnsWatchSnapshot, dnsWatchCandidates, dnsWatchRetiredSnapshots = nextSnap, nextCand, nextRetired
	doIf(len(reports) > 0, func() { pendingDNSChanges = compactDNSChangeReports(append(pendingDNSChanges, reports...)) })
	return pendingConfirm || len(reports) > 0
}
func compactDNSChangeReports(changes []dnsChangeReport) []dnsChangeReport {
	if len(changes) == 0 {
		return nil
	}
	seen, rev := map[string]bool{}, make([]dnsChangeReport, 0, min(len(changes), 512))
	for i := len(changes) - 1; i >= 0 && len(rev) < 512; i-- {
		k := strings.ToLower(strings.TrimSpace(changes[i].Host)) + "\x00" + strings.TrimSpace(changes[i].Scope) + "\x00" + strconv.Itoa(changes[i].RefID)
		if !seen[k] {
			seen[k] = true
			rev = append(rev, changes[i])
		}
	}
	slices.Reverse(rev)
	return rev
}
func normalizeDNSWatchHost(raw string) string {
	h := strings.TrimSuffix(strings.TrimSpace(raw), ".")
	if h == "" || len(h) > 253 || net.ParseIP(h) != nil || !dnsWatchHostPattern.MatchString(h) {
		return ""
	}
	return h
}

// Batched Action Status Reporter.
func enqueueActionStatusReport(cfg Config, a action, running bool, message string) {
	st := mapBool(strings.TrimSpace(a.StatusType) != "", strings.TrimSpace(a.StatusType), "rule")
	p := actionStatusPayload{a.RuleID, a.TunnelID, st, a.SourcePort, a.TargetPort, running, strings.TrimSpace(message), strings.TrimSpace(a.ForwardType), strings.TrimSpace(a.Protocol), a.IssuedAt, 0, 0}
	doIf(!running && st == "rule" && strings.TrimSpace(a.Op) == "apply" && a.ConfigRevision > 0, func() {
		withLock(&desiredActionRecordMu, func() {
			ensureDesiredActionRecordsLoadedLocked()
			prev, exists := desiredActionRecordsMem[desiredActionKey(a)]
			p.ConsecutiveFailures = mapBool(desiredActionRecordMatches(prev, exists, desiredActionSignature(a)) && !prev.Success, min(prev.Failures+1, 1000000), 1)
		})
		p.RetryNotBefore = time.Now().Add(desiredActionFailureRetryInterval).UnixMilli()
	})
	key, queued := mapBool(st == "runtime", "runtime:"+p.ForwardType, fmt.Sprintf("%s:%d:%d:%d", st, p.RuleID, p.TunnelID, p.SourcePort)), false
	withLock(&actionStatusReportsMu, func() {
		if latest := actionStatusLatestIssued[key]; latest > 0 && (p.IssuedAt <= 0 || p.IssuedAt < latest) {
			return
		} else if p.IssuedAt > latest {
			if len(actionStatusLatestIssued) >= maxActionStatusReports {
				for k := range actionStatusLatestIssued {
					if _, pending := actionStatusReports[k]; !pending {
						delete(actionStatusLatestIssued, k)
					}
				}
				if len(actionStatusLatestIssued) >= maxActionStatusReports {
					clear(actionStatusLatestIssued)
				}
			}
			actionStatusLatestIssued[key] = p.IssuedAt
		}
		if _, exists := actionStatusReports[key]; !exists {
			if len(actionStatusReports) >= maxActionStatusReports {
				dropped := false
				for len(actionStatusReportOrder) > 0 && len(actionStatusReports) >= maxActionStatusReports {
					oldKey := actionStatusReportOrder[0]
					actionStatusReportOrder = actionStatusReportOrder[1:]
					if _, ok := actionStatusReports[oldKey]; ok {
						delete(actionStatusReports, oldKey)
						dropped = true
					}
				}
				if !dropped && len(actionStatusReports) >= maxActionStatusReports {
					clear(actionStatusReports)
					actionStatusReportOrder = nil
				} else if cap(actionStatusReportOrder) > maxActionStatusReports*2 {
					actionStatusReportOrder = slices.Clone(actionStatusReportOrder)
				}
			}
			actionStatusReportOrder = append(actionStatusReportOrder, key)
		}
		actionStatusReports[key], queued = actionStatusReport{key, cfg, p}, true
	})
	doIf(queued, func() { signalChan(actionStatusReporterWake) })
}
func runActionStatusReporterLoop() {
	for retryDelay := time.Second; !agentShuttingDown.Load() && !agentSuperseded.Load(); {
		<-actionStatusReporterWake
		if agentShuttingDown.Load() || agentSuperseded.Load() {
			return
		}
		if !sleepInterruptibleOnShutdown(100 * time.Millisecond) {
			return
		}
		for !agentShuttingDown.Load() && !agentSuperseded.Load() {
			var reports []actionStatusReport
			withLock(&actionStatusReportsMu, func() {
				n, consumed := min(200, len(actionStatusReportOrder)), 0
				reports = make([]actionStatusReport, 0, n)
				for ; consumed < len(actionStatusReportOrder) && len(reports) < n; consumed++ {
					if k := actionStatusReportOrder[consumed]; actionStatusReports[k].key != "" {
						reports = append(reports, actionStatusReports[k])
						delete(actionStatusReports, k)
					}
				}
				actionStatusReportOrder = slices.Clone(actionStatusReportOrder[consumed:])
			})
			if len(reports) == 0 {
				break
			}
			if err := sendActionStatusReports(reports); err != nil {
				withLock(&actionStatusReportsMu, func() {
					var toRestore []string
					for _, r := range slices.Backward(reports) {
						if latest := actionStatusLatestIssued[r.key]; (latest <= 0 || r.payload.IssuedAt >= latest) && actionStatusReports[r.key].key == "" {
							actionStatusReports[r.key], toRestore = r, append(toRestore, r.key)
						}
					}
					slices.Reverse(toRestore)
					actionStatusReportOrder = append(toRestore, actionStatusReportOrder...)
				})
				if !sleepInterruptibleOnShutdown(retryDelay) {
					return
				}
				retryDelay = min(retryDelay*2, 30*time.Second)
				if !agentShuttingDown.Load() && !agentSuperseded.Load() {
					signalChan(actionStatusReporterWake)
				}
				break
			}
			retryDelay = time.Second
		}
	}
}
func startActionStatusReporter() {
	actionStatusReporterOnce.Do(func() {
		go runActionStatusReporterLoop()
	})
}
func sendActionStatusReports(reports []actionStatusReport) error {
	type grp struct {
		cfg     Config
		reports []actionStatusReport
	}
	byKey, order := map[string]*grp{}, make([]string, 0, 2)
	for _, r := range reports {
		k := strings.TrimSpace(r.cfg.PanelURL) + "\x00" + r.cfg.Token
		doIf(byKey[k] == nil, func() { byKey[k], order = &grp{cfg: r.cfg}, append(order, k) })
		byKey[k].reports = append(byKey[k].reports, r)
	}
	for _, k := range order {
		g := byKey[k]
		statuses := make([]actionStatusPayload, len(g.reports))
		for i, r := range g.reports {
			statuses[i] = r.payload
		}
		err := post(g.cfg, "/api/agent/rule-status-batch", map[string]any{"statuses": statuses}, &map[string]any{})
		if err == nil {
			continue
		}
		if !containsAnyMarker(strings.ToLower(err.Error()), []string{"404", "405", "not found", "invalid encrypted request"}) {
			return err
		}
		for _, r := range g.reports {
			if serr := post(r.cfg, "/api/agent/rule-status", r.payload, &map[string]any{}); serr != nil {
				return serr
			}
		}
	}
	return nil
}
