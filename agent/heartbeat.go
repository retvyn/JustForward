package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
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
	ReadyPorts          *[]int `json:"readyPorts,omitempty"`
}

type actionStatusReport struct {
	key     string
	cfg     Config
	payload actionStatusPayload
}

var (
	errHeartbeatRequestInFlight = errors.New("another heartbeat request is already in flight")
	errHeartbeatRetrySuperseded = errors.New("heartbeat retry canceled by a successful heartbeat")
	heartbeatRequests           = &heartbeatRequestCoordinator{successCh: make(chan struct{})}
	panelURLUpdateState         = struct {
		mu                  sync.Mutex
		inFlight            bool
		inFlightKey         string
		pending             *agentPanelURLUpdate
		failedCooldown      map[string]time.Time
		epoch               uint64
		lastAppliedIssuedAt int64
		lastAppliedKey      string
	}{failedCooldown: map[string]time.Time{}}
	hbRt = struct {
		dnsWatchScanMu sync.Mutex
		dnsWakeCh      chan struct{}
		presenceWakeCh chan struct{}
		statusMu       sync.Mutex
		statusWakeCh   chan struct{}
		statusReports  map[string]actionStatusReport
		statusLatest   map[string]int64
		statusOrder    []string
		statusOnce     sync.Once
	}{
		dnsWakeCh:      make(chan struct{}, 1),
		presenceWakeCh: make(chan struct{}, 1),
		statusWakeCh:   make(chan struct{}, 1),
		statusReports:  map[string]actionStatusReport{},
		statusLatest:   map[string]int64{},
	}
)

func successfulHeartbeatDelaySeconds(serverInterval, fallbackInterval int, presenceSupported, eventStreamConnected bool) int {
	iv := fallbackInterval
	if serverInterval > 0 {
		iv = serverInterval
	}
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

func heartbeatStateSnapshotCopy() heartbeatStateSnapshot {
	heartbeatStateMu.Lock()
	s := heartbeatStateSnapshotCopyLocked()
	heartbeatStateMu.Unlock()
	return s
}

func (s *heartbeatRetryState) failure(err error) (time.Duration, bool) {
	s.pending = true
	if !isRetryableHeartbeatError(err) || s.failures >= 4 {
		s.failures, s.delay = 0, 0
		return time.Minute, false
	}
	s.failures++
	s.delay = min(max(s.delay*2, 5*time.Second), 30*time.Second)
	return s.delay, true
}

func (c *heartbeatRequestCoordinator) tryStart(lane heartbeatRequestLane) (func(bool), bool) {
	fn, _, ok := c.tryStartTracked(lane)
	return fn, ok
}

func (c *heartbeatRequestCoordinator) tryStartTracked(lane heartbeatRequestLane) (fn func(bool), gen uint64, ok bool) {
	c.mu.Lock()
	gen = c.successGeneration
	if !c.inFlight[lane] {
		fn, ok = c.startLocked(lane), true
	}
	c.mu.Unlock()
	return
}

func (c *heartbeatRequestCoordinator) tryStartIfGeneration(lane heartbeatRequestLane, expected uint64) (fn func(bool), err error) {
	c.mu.Lock()
	if c.successGeneration != expected {
		err = errHeartbeatRetrySuperseded
	} else if c.inFlight[lane] {
		err = errHeartbeatRequestInFlight
	} else {
		fn = c.startLocked(lane)
	}
	c.mu.Unlock()
	return
}

func (c *heartbeatRequestCoordinator) startLocked(lane heartbeatRequestLane) func(bool) {
	c.inFlight[lane] = true
	var once sync.Once
	return func(success bool) {
		once.Do(func() {
			c.mu.Lock()
			c.inFlight[lane] = false
			if success {
				c.successGeneration++
				close(c.successCh)
				c.successCh = make(chan struct{})
			}
			c.mu.Unlock()
		})
	}
}

func (c *heartbeatRequestCoordinator) successSnapshot() (gen uint64, ch <-chan struct{}) {
	c.mu.Lock()
	gen, ch = c.successGeneration, c.successCh
	c.mu.Unlock()
	return
}

func restoreHeartbeatWakeIntent(fromSSE, urgentRefresh, forceReconcile bool) {
	if fromSSE {
		hbFlags.wakeFromSSE.Store(true)
	}
	if urgentRefresh {
		hbFlags.urgentWakeFromSSE.Store(true)
	}
	if forceReconcile {
		hbFlags.forceReconcileWake.Store(true)
	}
}

func wakeHeartbeat() { hbFlags.forceReconcileWake.Store(true); signalChan(heartbeatWakeCh) }

func wakeHeartbeatFromSSE(urgent bool) {
	hbFlags.wakeFromSSE.Store(true)
	if urgent {
		hbFlags.urgentWakeFromSSE.Store(true)
	}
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
	if atomic.LoadInt32(&metricsRuntime.tcpingCollectRunning) == 0 && atomic.LoadInt64(&actionPendingCount) == 0 {
		wakeAgentMetricsScheduler()
	}
}

func agentPresenceLoop(cfg Config) {
	schedIv := func(sec int) time.Duration {
		iv := agentPresenceInterval
		if sec > 0 {
			iv = time.Duration(sec) * time.Second
		}
		return max(stableIntervalJitterBelow(min(max(iv, agentPresenceMinInterval), agentPresenceMaxInterval), agentBootID+":presence", agentPeriodicJitterPercent), agentPresenceMinInterval)
	}
	delay, retryGen, retries := schedIv(0), uint64(0), heartbeatRetryState{}
	for !agentShuttingDown.Load() && !agentSuperseded.Load() {
		var successCh <-chan struct{}
		if retries.pending {
			var gen uint64
			gen, successCh = heartbeatRequests.successSnapshot()
			if gen != retryGen {
				retries, delay = heartbeatRetryState{}, schedIv(0)
				continue
			}
		}
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-hbRt.presenceWakeCh:
			stopProtocolGuardRateTimer(timer)
			continue
		case <-successCh:
			stopProtocolGuardRateTimer(timer)
			retries, delay = heartbeatRetryState{}, schedIv(0)
			continue
		}
		if agentShuttingDown.Load() || agentSuperseded.Load() {
			return
		}
		if !hbFlags.presenceSupported.Load() {
			retries, delay = heartbeatRetryState{}, schedIv(0)
			continue
		}
		var expected *uint64
		if retries.pending {
			expected = &retryGen
		}
		nextIv, attemptGen, err := heartbeatPresenceRequest(cfg, expected)
		if errors.Is(err, errHeartbeatRetrySuperseded) || err == nil {
			sec := 0
			if err == nil {
				sec = nextIv
			}
			retries, delay = heartbeatRetryState{}, schedIv(sec)
		} else if errors.Is(err, errHeartbeatRequestInFlight) {
			delay = schedIv(0)
			if expected != nil {
				delay = agentPresenceMinInterval
			}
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
		woke := false
		select {
		case <-tk.C:
		case <-agentMetricsWakeCh:
			woke = true
		}
		if agentShuttingDown.Load() || agentSuperseded.Load() {
			return
		}
		force := agentMetricsForceTCPing.Swap(false)
		if (!woke || force) && !scheduleAgentTCPing(cfg, force) && force {
			retainForcedTCPingRequest()
		}
		if woke {
			prioritizeTrafficCollectionForRules(len(heartbeatStateSnapshotCopy().RunningRules))
		}
		scheduleTrafficCollection(cfg)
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
		if w <= 0 {
			w = 60
		}
		iv = min(iv, min(max(time.Duration(w)*time.Second/2, 5*time.Second), 30*time.Second))
	}
	for _, p := range state.ForwardGroupProbes {
		if pt := strings.ToLower(strings.TrimSpace(p.ProbeType)); pt == "china" || pt == "entry" {
			capFG(&forwardGroupHealthSpec{FailoverSeconds: p.FailoverSeconds, RecoverSeconds: p.RecoverSeconds})
		}
	}
	for _, r := range state.RunningRules {
		capFG(r.GroupHealth)
	}
	for _, p := range state.RuleLatencyProbes {
		capFG(p.GroupHealth)
	}
	tcpingScheduleMu.Lock()
	due := lastTCPingAt.IsZero() || time.Since(lastTCPingAt) >= iv
	tcpingScheduleMu.Unlock()
	if (!force && !due) || !scheduleTCPingCollection(cfg, state.RuleLatencyProbes, state.TunnelProbes, state.ForwardGroupProbes, force) {
		return false
	}
	tcpingScheduleMu.Lock()
	lastTCPingAt = time.Now()
	tcpingScheduleMu.Unlock()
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

// Config & Panel URL Anti-Drift Updates (C-13 epoch-fenced).
func loadConfigWithFallback(path string) (string, Config, error) {
	if path = strings.TrimSpace(path); path == "" {
		path = defaultConfigPath
	}
	cfg, err := loadConfig(path)
	if err == nil || path != defaultConfigPath {
		return path, cfg, err
	}
	raw, lerr := os.ReadFile(legacyConfigPath)
	lcfg, uerr := loadConfig(legacyConfigPath)
	if lerr != nil || uerr != nil {
		return path, Config{}, err
	}
	if writeConfigFileAtomic(defaultConfigPath, raw) == nil {
		return defaultConfigPath, lcfg, nil
	}
	return legacyConfigPath, lcfg, nil
}

func loadConfig(path string) (Config, error) {
	var cfg Config
	b, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return cfg, err
	}
	if cfg.PanelURL == "" || cfg.Token == "" {
		return cfg, errors.New("panelUrl/token required")
	}
	return cfg, nil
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
		panelURLStream.Lock()
		runtimePanelURL.Store(n)
		if panelURLStream.cancel != nil && panelURLStream.url != n {
			panelURLStream.cancel()
		}
		panelURLStream.Unlock()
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
	p, err := url.Parse(s)
	if s == "" || len(s) > 2048 || strings.ContainsAny(s, " \t\r\n\\?#") || err != nil || p.Hostname() == "" || (!strings.EqualFold(p.Scheme, "http") && !strings.EqualFold(p.Scheme, "https")) || p.User != nil {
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

func panelURLDirectiveDedupKey(d agentPanelURLUpdate) string {
	t := strings.TrimSpace(d.TargetPanelURL)
	if canon, err := validateTargetPanelURL(d.TargetPanelURL); err == nil {
		t = canon
	}
	return strings.TrimSpace(d.RolloutID) + "|" + t
}

func panelURLDirectiveStaleLocked(issuedAt int64) bool {
	return issuedAt > 0 && panelURLUpdateState.lastAppliedIssuedAt > 0 && issuedAt < panelURLUpdateState.lastAppliedIssuedAt
}

func handlePanelURLUpdateDirective(cfg Config, directive agentPanelURLUpdate) {
	if agentSuperseded.Load() || agentShuttingDown.Load() {
		return
	}
	dk, now, proceed := panelURLDirectiveDedupKey(directive), time.Now(), false
	panelURLUpdateState.mu.Lock()
	if panelURLDirectiveStaleLocked(directive.IssuedAt) {
		panelURLUpdateState.mu.Unlock()
		return
	}
	if panelURLUpdateState.inFlight {
		if dk != panelURLUpdateState.inFlightKey && (panelURLUpdateState.pending == nil || directive.IssuedAt == 0 || panelURLUpdateState.pending.IssuedAt == 0 || directive.IssuedAt >= panelURLUpdateState.pending.IssuedAt) {
			q := directive
			panelURLUpdateState.pending = &q
		}
		panelURLUpdateState.mu.Unlock()
		return
	}
	maps.DeleteFunc(panelURLUpdateState.failedCooldown, func(_ string, until time.Time) bool { return !now.Before(until) })
	if !now.Before(panelURLUpdateState.failedCooldown[dk]) {
		panelURLUpdateState.inFlight, panelURLUpdateState.inFlightKey, proceed = true, dk, true
	}
	panelURLUpdateState.mu.Unlock()
	if !proceed {
		return
	}
	for cur, curKey := directive, dk; ; {
		err := applyPanelURLUpdate(cfg, cur)
		var next *agentPanelURLUpdate
		panelURLUpdateState.mu.Lock()
		if err != nil {
			if len(panelURLUpdateState.failedCooldown) >= 64 {
				clear(panelURLUpdateState.failedCooldown)
			}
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
			if !panelURLDirectiveStaleLocked(cand.IssuedAt) {
				if ck := panelURLDirectiveDedupKey(*cand); !time.Now().Before(panelURLUpdateState.failedCooldown[ck]) {
					next, curKey, panelURLUpdateState.inFlightKey = cand, ck, ck
					break
				}
			}
		}
		if next == nil {
			panelURLUpdateState.inFlight, panelURLUpdateState.inFlightKey = false, ""
		}
		panelURLUpdateState.mu.Unlock()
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
	panelURLUpdateState.mu.Lock()
	if panelURLDirectiveStaleLocked(directive.IssuedAt) {
		panelURLUpdateState.mu.Unlock()
		return nil
	}
	panelURLUpdateState.epoch++
	myEpoch := panelURLUpdateState.epoch
	panelURLUpdateState.mu.Unlock()

	fencedLocked := func() bool {
		return panelURLUpdateState.epoch != myEpoch || panelURLDirectiveStaleLocked(directive.IssuedAt)
	}
	vc := &http.Client{Timeout: 8 * time.Second, Transport: agentHTTP.sync.Transport}
	rawCur := currentPanelURL(cfg)
	prevURL := cmp.Or(canonicalPanelURL(rawCur), strings.TrimRight(strings.TrimSpace(rawCur), "/"))
	report := func(panelURL, status, target, curURL, errMsg string) {
		if strings.TrimSpace(panelURL) == "" {
			return
		}
		pl := map[string]any{"rolloutId": directive.RolloutID, "status": status, "targetPanelUrl": target, "currentPanelUrl": curURL}
		if errMsg != "" {
			pl["error"] = errMsg
		}
		_ = postWithClientToPanelURL(vc, cfg, panelURL, "/api/agent/panel-url-status", pl, &map[string]any{})
	}
	fail := func(target string, err error) error {
		panelURLUpdateState.mu.Lock()
		fenced := fencedLocked()
		panelURLUpdateState.mu.Unlock()
		if fenced {
			return nil
		}
		logf("panel URL update failed rollout=%s target=%s keeping=%s err=%v", compactLogField(directive.RolloutID, 64), compactLogField(target, 200), compactLogField(prevURL, 200), err)
		report(prevURL, "failed", target, prevURL, err.Error())
		return err
	}
	canonTarget, err := validateTargetPanelURL(directive.TargetPanelURL)
	if err != nil {
		return fail(strings.TrimSpace(directive.TargetPanelURL), err)
	}
	var acq *agentInstanceLock
	newKey, oldKey, lockSwapped := panelURLKey(canonTarget), currentInstancePanelKey(), false
	defer func() {
		if acq != nil && !lockSwapped {
			_ = acq.Close()
		}
	}()
	if canonTarget != prevURL {
		if newKey != "" && newKey != oldKey {
			nl, contended, lerr := acquireAgentInstanceLockForPanelKey(activeConfigPath, newKey)
			if lerr != nil {
				if contended {
					lerr = fmt.Errorf("panel URL conflict: another Agent manages %s: %v", canonTarget, lerr)
				}
				return fail(canonTarget, lerr)
			}
			acq = nl
		}
		var vresp struct {
			Success bool `json:"success"`
			HostID  int  `json:"hostId"`
		}
		if verr := postWithClientToPanelURL(vc, cfg, canonTarget, "/api/agent/panel-url-verify", map[string]any{"rolloutId": directive.RolloutID, "targetPanelUrl": canonTarget, "previousPanelUrl": prevURL, "agentVersion": Version}, &vresp); verr != nil || !vresp.Success || vresp.HostID <= 0 {
			return fail(canonTarget, cmp.Or(verr, errors.New("panel connectivity verification returned invalid response")))
		}
	}
	// C-13: Re-check epoch/generation under lock right before committing config & runtime switch.
	panelURLUpdateState.mu.Lock()
	if fencedLocked() {
		panelURLUpdateState.mu.Unlock()
		return nil
	}
	if err := updateConfigFilePanelURL(activeConfigPath, canonTarget); err != nil {
		panelURLUpdateState.mu.Unlock()
		return fail(canonTarget, err)
	}
	if canonTarget != prevURL {
		if acq != nil {
			swapActiveAgentInstanceLock(acq)
			lockSwapped = true
		}
		if newKey != "" {
			instanceRt.ctxMu.Lock()
			instanceRt.panelKey = newKey
			instanceRt.ctxMu.Unlock()
		}
		setRuntimePanelURL(canonTarget)
	}
	if directive.IssuedAt > panelURLUpdateState.lastAppliedIssuedAt {
		panelURLUpdateState.lastAppliedIssuedAt = directive.IssuedAt
	}
	panelURLUpdateState.lastAppliedKey = panelURLDirectiveDedupKey(directive)
	panelURLUpdateState.mu.Unlock()

	if canonTarget != prevURL {
		logf("panel URL updated rollout=%s from=%s to=%s", compactLogField(directive.RolloutID, 64), compactLogField(prevURL, 200), compactLogField(canonTarget, 200))
		cfg.PanelURL = canonTarget
		report(canonTarget, "applied", canonTarget, canonTarget, "")
		wakeHeartbeat()
	} else {
		report(canonTarget, "applied", canonTarget, canonTarget, "")
	}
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
		"token": cfg.Token, "panelUrl": currentPanelURL(cfg), "ip": cmp.Or(ipv4, ipv6, "unknown"),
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
	primary := cmp.Or(ipv4, ipv6)
	memTot, memAvail := readMemTotalAvail()
	var memUsed uint64
	if memTot > memAvail {
		memUsed = memTot - memAvail
	}
	cur := heartbeatStaticSnapshot{primary, ipv4, ipv6, defaultNetworkInterface(), osInfo(), Version, memTot, time.Time{}, false}
	heartbeatStateMu.Lock()
	prev := heartbeatStaticReport
	heartbeatStateMu.Unlock()
	shouldStatic := !prev.Initialized || time.Since(prev.ReportedAt) >= heartbeatStaticReportInterval ||
		cur.PrimaryIP != prev.PrimaryIP || cur.IPv4 != prev.IPv4 || cur.IPv6 != prev.IPv6 ||
		cur.DefaultNetworkInterface != prev.DefaultNetworkInterface || cur.OSInfo != prev.OSInfo || cur.MemoryTotal != prev.MemoryTotal || cur.Version != prev.Version
	rr, ar, rh, ah := desiredRevisionSnapshot()
	up := uptime()
	netIn, netOut := netInOutBytes()
	v4s, v6s := publicAddressInventory()
	payload := map[string]any{
		"agentBootId": agentBootID, "agentBootedAt": time.Now().Unix() - up, "agentProcessId": os.Getpid(), "agentProcessStartedAt": agentProcessStartedAt.Unix(),
		"agentLastReceivedRevision": rr, "agentLastAppliedRevision": ar, "agentLastReceivedHash": rh, "agentLastAppliedHash": ah,
		"cpuUsage": cpuUsage(), "memoryUsage": usagePercent(memUsed, memTot), "memoryUsed": memUsed, "memoryTotal": memTot,
		"networkIn": netIn, "networkOut": netOut, "uptime": up, "ipv4Addresses": v4s, "ipv6Addresses": v6s,
	}
	if includeStatic || shouldStatic {
		payload["osInfo"], payload["agentVersion"] = cur.OSInfo, Version
		for _, kv := range [3][2]string{{"ip", primary}, {"ipv4", ipv4}, {"ipv6", ipv6}} {
			if kv[1] != "" {
				payload[kv[0]] = kv[1]
			}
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
	hbFlags.compactReports.Store(resp.CompactReports)
	hbFlags.presenceSupported.Store(resp.PresenceSupported)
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

// applyReconcileResponse serializes SSE and heartbeat desired-state application (C-01).
func applyReconcileResponse(cfg Config, resp *heartbeatResp, fullReconcile bool) bool {
	if resp == nil || agentSuperseded.Load() || agentShuttingDown.Load() {
		return false
	}
	if !fullReconcile && resp.DesiredState == nil && resp.GuardRules == nil && resp.RunningRules == nil && resp.RuleLatencyProbes == nil && len(resp.StateSignatures) == 0 {
		return false
	}
	reconcileStateMu.Lock()
	defer reconcileStateMu.Unlock()
	if agentSuperseded.Load() || agentShuttingDown.Load() {
		return false
	}
	if resp.DesiredState != nil && !acceptDesiredStateRevision(resp.DesiredState) {
		wakeHeartbeatForStaleDesiredState()
		return false
	}
	if resp != nil {
		remapLB(&resp.GuardRules, resp.DesiredState, resp.RunningRules)
	}
	state := applyHeartbeatState(*resp)
	signalChan(hbRt.dnsWakeCh)
	rememberDesiredRunningRules(state.RunningRules)
	dActions := desiredStateActions(resp.DesiredState)
	if resp.GuardRules != nil {
		stopObsoleteProtocolGuardsBeforeActions(state.GuardRules, dActions)
	}
	actionDone := syncDesiredState(cfg, resp.DesiredState)
	if !fullReconcile {
		if resp.GuardRules != nil || resp.DesiredState != nil {
			syncProtocolGuardsAfterActions(cfg, state.GuardRules, actionDone, resp.DesiredState)
		}
		return true
	}
	pendingPorts := snapshotProtectedActionPorts()
	if pendingPorts == nil {
		pendingPorts = map[string]bool{}
	}
	for _, a := range dActions {
		if a.SourcePort > 0 && shouldReportActionStatus(a) {
			if p := actionProtectedPort(a); p != "" {
				pendingPorts[p] = true
			}
		}
	}
	var depSelfTests []selfTest
	for _, t := range resp.SelfTests {
		if selfTestDependsOnRuntime(t) {
			depSelfTests = append(depSelfTests, t)
		} else {
			enqueueSelfTest(cfg, t)
		}
	}
	enqueueSelfTestsAfterActions(cfg, depSelfTests, actionDone)
	reconcileOrphanedManagedProcesses(state.RunningRules, state.GuardRules, resp.DesiredState, pendingPorts)
	syncRunningRuleState(state.RunningRules, pendingPorts)
	for _, r := range state.RunningRules {
		if r.SourcePort <= 0 || !protectedActionMatchesPort(pendingPorts, itoa(r.SourcePort), r.Protocol) {
			writeRunningRuleState(r)
			ensureCountingChainsIfNeeded(r)
		}
	}
	syncProtocolGuardsAfterActions(cfg, state.GuardRules, actionDone, resp.DesiredState)
	maybeReconcileHostFirewallPeriodic(30 * time.Second)
	if resp.ForceTCPing {
		agentMetricsForceTCPing.Store(true)
	}
	wakeAgentMetricsScheduler()
	return true
}

func heartbeat(cfg Config, forceReconcile ...bool) (heartbeatResult, error) {
	if agentSuperseded.Load() || agentShuttingDown.Load() {
		return heartbeatResult{NextInterval: 300}, nil
	}
	pruneAgentMemoryCaches()
	dnsChanges, compactEnabled := takePendingDNSChanges(), hbFlags.compactReports.Load()
	payload, curStatic, shouldStatic := buildHeartbeatBasePayload(!compactEnabled)
	payload["panelUrl"], payload["linkSpeedSupported"] = currentPanelURL(cfg), true
	if len(forceReconcile) > 0 && forceReconcile[0] {
		payload["forceReconcile"] = true
	}
	tools, toolReasons, toolsCheckedAt := forwardToolInventoryWithReasons()
	payload["forwardTools"], payload["forwardToolsCheckedAt"] = tools, toolsCheckedAt
	if len(toolReasons) > 0 {
		payload["forwardToolReasons"] = toolReasons
	}
	if len(dnsChanges) > 0 {
		payload["dnsChanged"] = dnsChanges
	}
	if sigs := heartbeatStateSignaturePayload(); len(sigs) > 0 {
		payload["stateSignatures"] = sigs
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
		heartbeatStateMu.Lock()
		heartbeatStaticReport = curStatic
		heartbeatStateMu.Unlock()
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
	if resp.ReconciliationCoalesced {
		return heartbeatResult{NextInterval: resp.NextInterval, ReconciliationCoalesced: true, MetricsOnly: resp.MetricsOnly}, nil
	}
	applyReconcileResponse(cfg, &resp, true)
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
	if hbFlags.presenceNetMetricsReq.Load() {
		netIn, netOut := netInOutBytes()
		payload["networkSample"] = map[string]any{"networkIn": netIn, "networkOut": netOut, "uptime": uptime()}
	}
	var resp heartbeatResp
	var reqGen uint64
	var err error
	if expectedGen == nil {
		reqGen, err = postHeartbeatWithClientTracked(agentHTTP.presence, cfg, "/api/agent/presence", payload, &resp)
	} else {
		reqGen, err = *expectedGen, postHeartbeatWithClientIfGeneration(agentHTTP.presence, cfg, "/api/agent/presence", payload, &resp, *expectedGen)
	}
	if err != nil {
		var se agentHTTPStatusError
		if errors.As(err, &se) && (se.StatusCode == http.StatusBadRequest || se.StatusCode == http.StatusNotFound || se.StatusCode == http.StatusMethodNotAllowed) {
			hbFlags.presenceSupported.Store(false)
			wakeHeartbeat()
			return 0, reqGen, nil
		}
		return 0, reqGen, err
	}
	if !resp.Presence || !resp.PresenceSupported {
		hbFlags.presenceSupported.Store(false)
		wakeHeartbeat()
		return 0, reqGen, nil
	}
	hbFlags.presenceSupported.Store(true)
	hbFlags.presenceNetMetricsReq.Store(resp.RefreshMetrics)
	if last := hbFlags.lastMetricsAt.Load(); resp.RefreshMetrics {
		if elapsed := time.Now().UnixMilli() - last; last <= 0 || elapsed < 0 || elapsed >= 3000 {
			hbFlags.metricsWake.Store(true)
			signalChan(heartbeatWakeCh)
		}
	}
	return resp.NextPresenceInterval, reqGen, nil
}

// DNS Watch.
func takePendingDNSChanges() []dnsChangeReport {
	dnsWatchMu.Lock()
	out := compactDNSChangeReports(pendingDNSChanges)
	pendingDNSChanges = nil
	dnsWatchMu.Unlock()
	return out
}

func queuePendingDNSChanges(changes []dnsChangeReport) {
	if len(changes) == 0 {
		return
	}
	dnsWatchMu.Lock()
	pendingDNSChanges = compactDNSChangeReports(append(pendingDNSChanges, changes...))
	dnsWatchMu.Unlock()
}

func agentDNSWatchScheduler() {
	nextScanAt, lastSig := time.Now().Add(30*time.Second), ""
	for !agentShuttingDown.Load() && !agentSuperseded.Load() {
		timer, woke := time.NewTimer(max(time.Until(nextScanAt), 0)), false
		select {
		case <-timer.C:
		case <-hbRt.dnsWakeCh:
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
			vals := make([]string, 0, len(ips))
			for _, ip := range ips {
				if ip != nil {
					vals = append(vals, ip.String())
				}
			}
			slices.Sort(vals)
			return slices.Compact(vals)
		}, time.Now())
		lastSig = sig
		dnsWatchMu.Lock()
		hasPending := len(pendingDNSChanges) > 0
		dnsWatchMu.Unlock()
		if hasPending {
			signalChan(heartbeatWakeCh)
		}
		if needsConfirm {
			nextScanAt = time.Now().Add(2 * time.Second)
		} else {
			nextScanAt = time.Now().Add(30 * time.Second)
		}
	}
}

func updateDNSWatchWithLookupAt(items []dnsWatchItem, lookup func(string) []string, now time.Time) bool {
	hbRt.dnsWatchScanMu.Lock()
	defer hbRt.dnsWatchScanMu.Unlock()
	watched, watchedItems, resolved := map[string]string{}, map[string][]dnsWatchItem{}, map[string][]string{}
	for _, it := range items {
		if h := normalizeDNSWatchHost(it.Host); h != "" {
			lk := strings.ToLower(h)
			it.Host = h
			watched[lk] = h
			watchedItems[lk] = append(watchedItems[lk], it)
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
		if watched[k] != "" && len(oldIPs) > 0 {
			nextSnap[k] = slices.Clone(oldIPs)
		}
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
	overlaps := func(a, b []string) bool {
		return slices.ContainsFunc(a, func(ip string) bool { return slices.Contains(b, ip) })
	}
	matchesRetired := func(ret dnsWatchRetiredSnapshot, ips []string) bool {
		return overlaps(ret.IPs, ips) || slices.ContainsFunc(ret.Recent, func(r []string) bool { return overlaps(r, ips) })
	}
	var reports []dnsChangeReport
	pendingConfirm := false
	for k, host := range watched {
		ips := resolved[k]
		if len(ips) == 0 {
			continue
		}
		oldIPs := dnsWatchSnapshot[k]
		if len(oldIPs) == 0 || overlaps(oldIPs, ips) || matchesRetired(nextRetired[k], ips) {
			if len(oldIPs) == 0 {
				nextSnap[k] = slices.Clone(ips)
			} else {
				nextSnap[k] = slices.Clone(oldIPs)
			}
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
	if len(reports) > 0 {
		pendingDNSChanges = compactDNSChangeReports(append(pendingDNSChanges, reports...))
	}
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
	enqueueActionStatusReportWithReadyPorts(cfg, a, running, message, nil)
}

func enqueueActionStatusReportWithReadyPorts(cfg Config, a action, running bool, message string, readyPorts *[]int) {
	st := cmp.Or(strings.TrimSpace(a.StatusType), "rule")
	var rpCopy *[]int
	if readyPorts != nil {
		cp := slices.Clone(*readyPorts)
		if cp == nil {
			cp = []int{}
		}
		rpCopy = &cp
	}
	p := actionStatusPayload{a.RuleID, a.TunnelID, st, a.SourcePort, a.TargetPort, running, strings.TrimSpace(message), strings.TrimSpace(a.ForwardType), strings.TrimSpace(a.Protocol), a.IssuedAt, 0, 0, rpCopy}
	if !running && st == "rule" && strings.TrimSpace(a.Op) == "apply" && a.ConfigRevision > 0 {
		actionRt.recordMu.Lock()
		ensureDesiredActionRecordsLoadedLocked()
		prev, exists := actionRt.records[desiredActionKey(a)]
		if desiredActionRecordMatches(prev, exists, desiredActionSignature(a)) && !prev.Success {
			p.ConsecutiveFailures = min(prev.Failures+1, 1000000)
		} else {
			p.ConsecutiveFailures = 1
		}
		actionRt.recordMu.Unlock()
		p.RetryNotBefore = time.Now().Add(desiredActionFailureRetryInterval).UnixMilli()
	}
	key := fmt.Sprintf("%s:%d:%d:%d", st, p.RuleID, p.TunnelID, p.SourcePort)
	if st == "runtime" {
		key = "runtime:" + p.ForwardType
	}
	hbRt.statusMu.Lock()
	if latest := hbRt.statusLatest[key]; latest > 0 && (p.IssuedAt <= 0 || p.IssuedAt < latest) {
		hbRt.statusMu.Unlock()
		return
	} else if p.IssuedAt > latest {
		if len(hbRt.statusLatest) >= maxActionStatusReports {
			maps.DeleteFunc(hbRt.statusLatest, func(k string, _ int64) bool { _, ok := hbRt.statusReports[k]; return !ok })
			if len(hbRt.statusLatest) >= maxActionStatusReports {
				clear(hbRt.statusLatest)
			}
		}
		hbRt.statusLatest[key] = p.IssuedAt
	}
	if _, exists := hbRt.statusReports[key]; !exists {
		if len(hbRt.statusReports) >= maxActionStatusReports {
			for len(hbRt.statusOrder) > 0 && len(hbRt.statusReports) >= maxActionStatusReports {
				oldKey := hbRt.statusOrder[0]
				hbRt.statusOrder = hbRt.statusOrder[1:]
				delete(hbRt.statusReports, oldKey)
			}
			if len(hbRt.statusReports) >= maxActionStatusReports {
				clear(hbRt.statusReports)
				hbRt.statusOrder = nil
			} else if cap(hbRt.statusOrder) > maxActionStatusReports*2 {
				hbRt.statusOrder = slices.Clone(hbRt.statusOrder)
			}
		}
		hbRt.statusOrder = append(hbRt.statusOrder, key)
	}
	hbRt.statusReports[key] = actionStatusReport{key, cfg, p}
	hbRt.statusMu.Unlock()
	signalChan(hbRt.statusWakeCh)
}

func runActionStatusReporterLoop() {
	for retryDelay := time.Second; !agentShuttingDown.Load() && !agentSuperseded.Load(); {
		<-hbRt.statusWakeCh
		if !sleepInterruptibleOnShutdown(100 * time.Millisecond) {
			return
		}
		for !agentShuttingDown.Load() && !agentSuperseded.Load() {
			hbRt.statusMu.Lock()
			n, consumed := min(200, len(hbRt.statusOrder)), 0
			reports := make([]actionStatusReport, 0, n)
			for ; consumed < len(hbRt.statusOrder) && len(reports) < n; consumed++ {
				if k := hbRt.statusOrder[consumed]; hbRt.statusReports[k].key != "" {
					reports = append(reports, hbRt.statusReports[k])
					delete(hbRt.statusReports, k)
				}
			}
			hbRt.statusOrder = slices.Clone(hbRt.statusOrder[consumed:])
			hbRt.statusMu.Unlock()
			if len(reports) == 0 {
				break
			}
			if err := sendActionStatusReports(reports); err != nil {
				hbRt.statusMu.Lock()
				var toRestore []string
				for _, r := range slices.Backward(reports) {
					if latest := hbRt.statusLatest[r.key]; (latest <= 0 || r.payload.IssuedAt >= latest) && hbRt.statusReports[r.key].key == "" {
						hbRt.statusReports[r.key], toRestore = r, append(toRestore, r.key)
					}
				}
				slices.Reverse(toRestore)
				hbRt.statusOrder = append(toRestore, hbRt.statusOrder...)
				hbRt.statusMu.Unlock()
				if !sleepInterruptibleOnShutdown(retryDelay) {
					return
				}
				retryDelay = min(retryDelay*2, 30*time.Second)
				signalChan(hbRt.statusWakeCh)
				break
			}
			retryDelay = time.Second
		}
	}
}

func startActionStatusReporter() {
	hbRt.statusOnce.Do(func() { go runActionStatusReporterLoop() })
}

func sendActionStatusReports(reports []actionStatusReport) error {
	type grp struct {
		cfg      Config
		statuses []actionStatusPayload
	}
	byKey, order := map[string]*grp{}, make([]string, 0, 2)
	for _, r := range reports {
		k := strings.TrimSpace(r.cfg.PanelURL) + "\x00" + r.cfg.Token
		if byKey[k] == nil {
			byKey[k] = &grp{cfg: r.cfg}
			order = append(order, k)
		}
		byKey[k].statuses = append(byKey[k].statuses, r.payload)
	}
	for _, k := range order {
		if err := post(byKey[k].cfg, "/api/agent/rule-status-batch", map[string]any{"statuses": byKey[k].statuses}, &map[string]any{}); err != nil {
			return err
		}
	}
	return nil
}
