package main

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	desiredActionFailureRetryInterval = 30 * time.Second
	currentDesiredActionApplySchema   = 3
	desiredGostMainRuntimeScope       = "gost-main"
	desiredGostTunnelRuntimeScope     = "gost-tunnel"
	maxActionEpochMapKeys             = 8192
	maxDesiredActionRecordKeys        = 8192
	completedDirectActionTTL          = 5 * time.Minute
	maxCompletedDirectActionKeys      = 4096
)

type actionIngressBuffer struct {
	mu    sync.Mutex
	space *sync.Cond
	items []actionJob
	keys  []string
}

type actionSerialLock struct {
	mu   sync.Mutex
	refs int
}

type managedConfigSpec struct {
	Path          string `json:"path"`
	ContentBase64 string `json:"contentBase64"`
	Format        string `json:"format,omitempty"`
	Mode          uint32 `json:"mode,omitempty"`
	ServiceName   string `json:"serviceName,omitempty"`
}

type managedConfigBackup struct {
	spec           managedConfigSpec
	previous       []byte
	hadPrevious    bool
	generation     uint64
	restoreRuntime func() bool
}

type managedConfigTransaction struct {
	backups              []managedConfigBackup
	stateMu              sync.Mutex
	finished, rollbackOK bool
}

type persistedFailover struct {
	Version    int          `json:"version"`
	RuleID     int          `json:"ruleId"`
	SourcePort int          `json:"sourcePort"`
	Spec       failoverSpec `json:"spec"`
}

type desiredActionRepairAttempt struct {
	sig string
	at  time.Time
}

var (
	desiredRevisionMu                                       sync.Mutex
	desiredLastReceivedRevision, desiredLastAppliedRevision int64
	desiredLastReceivedHash, desiredLastAppliedHash         string
	desiredLastAppliedAggregate                             bool
	managedRuntimeConfigDir, managedRealmConfigDir          = "/etc/justforward/runtime", "/etc/justforward/realm"
	managedConfigAllowedRoots                               = []string{managedRuntimeConfigDir, managedRealmConfigDir}
	persistentFailoverDir                                   = "/var/lib/justforward-agent/failover"
	actionRt                                                = struct {
		recordMu       sync.Mutex
		records        map[string]desiredActionRecord
		repairAttempt  map[string]desiredActionRepairAttempt
		recordsLoaded  bool
		recordsDirty   atomic.Bool
		recordsRev     uint64
		flushCh        chan struct{}
		serialMu       sync.Mutex
		serialLocks    map[string]*actionSerialLock
		staleWakeNano  atomic.Int64
		gostSyncGate   sync.RWMutex
		ingress        actionIngressBuffer
		ingressWakeCh  chan struct{}
		workerStopMu   sync.Mutex
		workerStopCh   chan struct{}
		workerInFlight sync.WaitGroup
		cfgMu          sync.Mutex
		cfgGen         atomic.Uint64
		cfgCurGen      map[string]uint64
		persistMu      sync.Mutex
		inFlightDone   map[string]chan struct{}
		inFlightSig    map[string]string
		completed      map[string]time.Time
	}{
		records:       map[string]desiredActionRecord{},
		repairAttempt: map[string]desiredActionRepairAttempt{},
		flushCh:       make(chan struct{}, 1),
		serialLocks:   map[string]*actionSerialLock{},
		ingressWakeCh: make(chan struct{}, 1),
		workerStopCh:  make(chan struct{}),
		cfgCurGen:     map[string]uint64{},
		inFlightDone:  map[string]chan struct{}{},
		inFlightSig:   map[string]string{},
		completed:     map[string]time.Time{},
	}
)

func wakeHeartbeatForStaleDesiredState() bool {
	now := time.Now().UnixNano()
	for {
		last := actionRt.staleWakeNano.Load()
		if last > 0 && now-last < int64(5*time.Second) {
			return false
		}
		if actionRt.staleWakeNano.CompareAndSwap(last, now) {
			wakeHeartbeat()
			return true
		}
	}
}

func acceptDesiredStateRevision(state *desiredState) bool {
	if state == nil {
		return false
	}
	desiredRevisionMu.Lock()
	stale := desiredLastReceivedRevision > 0 && (state.ConfigRevision == 0 || state.ConfigRevision < desiredLastReceivedRevision)
	if h := strings.TrimSpace(state.ConfigHash); !stale && (state.ConfigRevision > desiredLastReceivedRevision || (state.ConfigRevision == desiredLastReceivedRevision && h != "" && h != desiredLastReceivedHash)) {
		desiredLastReceivedRevision, desiredLastReceivedHash = state.ConfigRevision, h
	}
	desiredRevisionMu.Unlock()
	return !stale
}

func desiredRevisionSnapshot() (rr, ar int64, rh, ah string) {
	desiredRevisionMu.Lock()
	rr, ar, rh, ah = desiredLastReceivedRevision, desiredLastAppliedRevision, desiredLastReceivedHash, desiredLastAppliedHash
	desiredRevisionMu.Unlock()
	return
}

func rememberDesiredActionApplied(a action) {
	if a.ConfigRevision <= 0 {
		return
	}
	desiredRevisionMu.Lock()
	if a.ConfigRevision > desiredLastAppliedRevision || (a.ConfigRevision == desiredLastAppliedRevision && !desiredLastAppliedAggregate) {
		desiredLastAppliedRevision, desiredLastAppliedHash, desiredLastAppliedAggregate = a.ConfigRevision, strings.TrimSpace(a.ConfigHash), false
	}
	desiredRevisionMu.Unlock()
}

func (b *actionIngressBuffer) push(job actionJob) (int, *actionJob) {
	key := actionQueueKey(job.action)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.space == nil {
		b.space = sync.NewCond(&b.mu)
	}
	findIdx := func() int {
		if key == "" {
			return -1
		}
		return slices.Index(b.keys, key)
	}
	idx := findIdx()
	for len(b.items) >= actionQueueCapacity && idx < 0 {
		b.space.Wait()
		idx = findIdx()
	}
	var replaced *actionJob
	if idx >= 0 {
		if compareActionGeneration(job.action, b.items[idx].action) < 0 {
			return len(b.items), &job
		}
		old := b.items[idx]
		replaced = &old
		b.items = slices.Delete(b.items, idx, idx+1)
		b.keys = slices.Delete(b.keys, idx, idx+1)
	}
	b.items, b.keys = append(b.items, job), append(b.keys, key)
	return len(b.items), replaced
}

func (b *actionIngressBuffer) pop() (actionJob, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.items) == 0 {
		return actionJob{}, false
	}
	job := b.items[0]
	b.items[0], b.keys[0] = actionJob{}, ""
	b.items, b.keys = b.items[1:], b.keys[1:]
	if len(b.items) == 0 {
		b.items, b.keys = nil, nil
	}
	if b.space != nil {
		b.space.Signal()
	}
	return job, true
}

func (b *actionIngressBuffer) len() int {
	b.mu.Lock()
	n := len(b.items)
	b.mu.Unlock()
	return n
}

func (b *actionIngressBuffer) reset() []actionJob {
	b.mu.Lock()
	defer b.mu.Unlock()
	pending := b.items
	b.items, b.keys = nil, nil
	if b.space != nil {
		b.space.Broadcast()
	}
	return pending
}

func directActionIdempotencyKey(a action, sig string) string {
	key := actionQueueKey(a)
	if key == "" || (a.IssuedAt <= 0 && a.ConfigRevision <= 0) {
		return ""
	}
	return fmt.Sprintf("%s|%d|%d|%s", key, a.IssuedAt, a.ConfigRevision, sig)
}

func isDirectActionAlreadyCompleted(a action, sig string) bool {
	ik := directActionIdempotencyKey(a, sig)
	if ik == "" {
		return false
	}
	now := time.Now()
	queuedActionRt.mu.Lock()
	exp, ok := actionRt.completed[ik]
	if ok && now.After(exp) {
		delete(actionRt.completed, ik)
		ok = false
	}
	queuedActionRt.mu.Unlock()
	return ok
}

func markDirectActionCompleted(a action, sig string) {
	ik := directActionIdempotencyKey(a, sig)
	if ik == "" {
		return
	}
	now := time.Now()
	queuedActionRt.mu.Lock()
	if len(actionRt.completed) >= maxCompletedDirectActionKeys {
		maps.DeleteFunc(actionRt.completed, func(_ string, exp time.Time) bool { return now.After(exp) })
		if len(actionRt.completed) >= maxCompletedDirectActionKeys {
			clear(actionRt.completed)
		}
	}
	actionRt.completed[ik] = now.Add(completedDirectActionTTL)
	queuedActionRt.mu.Unlock()
}

// reserveQueuedAction deduplicates concurrent action deliveries (C-02, C-08).
func reserveQueuedAction(a action, sig string, done chan struct{}) (bool, <-chan struct{}) {
	key := actionQueueKey(a)
	if key == "" {
		return true, nil
	}
	queuedActionRt.mu.Lock()
	defer queuedActionRt.mu.Unlock()
	if a.IssuedAt > 0 {
		if existing, exists := queuedActionRt.keys[key]; !exists {
			delete(queuedActionRt.revisions, key)
		} else if compareActionGeneration(a, action{IssuedAt: existing, ConfigRevision: queuedActionRt.revisions[key]}) <= 0 {
			return false, actionRt.inFlightDone[key]
		}
		queuedActionRt.keys[key], queuedActionRt.revisions[key] = a.IssuedAt, a.ConfigRevision
	} else if exDone := actionRt.inFlightDone[key]; exDone != nil && actionRt.inFlightSig[key] == sig {
		return false, exDone
	}
	if done != nil {
		actionRt.inFlightDone[key], actionRt.inFlightSig[key] = done, sig
	}
	return true, nil
}

func enqueueAction(cfg Config, a action) <-chan struct{} {
	sig, done := desiredActionSignature(a), make(chan struct{})
	if isDirectActionAlreadyCompleted(a, sig) || isOlderAction(a, true) {
		close(done)
		return done
	}
	reserved, existingDone := reserveQueuedAction(a, sig, done)
	if !reserved {
		if existingDone != nil {
			return existingDone
		}
		close(done)
		return done
	}
	atomic.AddInt64(&actionPendingCount, 1)
	runtimeActionEpoch.Add(1)
	enqueueActionJob(actionJob{cfg: cfg, action: a, previousRuntime: captureLocalActionRuntimeSnapshot(a), done: done, desiredSignature: sig})
	return done
}

func desiredStateActions(state *desiredState) []action {
	if state == nil {
		return nil
	}
	return state.Actions
}

func syncDesiredState(cfg Config, state *desiredState) []<-chan struct{} {
	if state == nil || agentSuperseded.Load() {
		return nil
	}
	if !acceptDesiredStateRevision(state) {
		wakeHeartbeatForStaleDesiredState()
		return nil
	}
	kernelSnap := newKernelForwardSnapshot()
	desiredProbePorts, desiredExitRuleIDs := map[int]bool{}, map[int]bool{}
	for _, a := range state.Actions {
		if strings.TrimSpace(a.Op) != "apply" {
			continue
		}
		ft := strings.ToLower(strings.TrimSpace(a.ForwardType))
		if ft == "justforward-tunnel-probe" && validActionPort(a.SourcePort) {
			desiredProbePorts[a.SourcePort] = true
		} else if ft == "justforward" && a.RuleID >= jfExitRuleIDBit {
			desiredExitRuleIDs[a.RuleID] = true
		}
	}
	probesChanged := reconcileJustForwardTunnelProbes(desiredProbePorts)
	exitRulesChanged := reconcileJustForwardExitRules(desiredExitRuleIDs)
	if probesChanged || exitRulesChanged {
		reconcileHostFirewallPortsIfChanged()
	}
	done, seen, pendingJobs := make([]<-chan struct{}, 0, len(state.Actions)), make(map[string]bool, len(state.Actions)), make([]actionJob, 0, len(state.Actions))
	var adoptedReports []action
	readiness := readLocalRuntimeReadinessCached()
	guardSyncInFlight := isProtocolGuardSyncInFlight()
	actionRt.recordMu.Lock()
	ensureDesiredActionRecordsLoadedLocked()
	records := maps.Clone(actionRt.records)
	for _, a := range state.Actions {
		if a.IssuedAt <= 0 {
			a.IssuedAt = state.IssuedAt
		}
		isOlderAction(a, true)
		key, sig := desiredActionKey(a), desiredActionSignature(a)
		if key == "" {
			ch := make(chan struct{})
			pendingJobs = append(pendingJobs, actionJob{cfg: cfg, action: a, previousRuntime: captureLocalActionRuntimeSnapshot(a), done: ch, desiredSignature: sig})
			done = append(done, ch)
			continue
		}
		rec, hasRec := records[key]
		seen[key] = true
		if desiredActionRecordMatches(rec, hasRec, sig) {
			if rec.Success {
				consistent := true
				if actionRequiresKernelForwardConsistency(a) {
					consistent = kernelSnap.desiredActionConsistent(a)
				} else if strings.TrimSpace(a.StatusType) == "runtime" {
					consistent = (!a.ForceRuntimeSync || isDirectActionAlreadyCompleted(a, sig)) && runtimeActionReady(a)
				} else if strings.TrimSpace(a.Op) == "apply" {
					consistent = canAdoptDesiredActionWithReadiness(a, &readiness)
				}
				if consistent {
					delete(actionRt.repairAttempt, key)
					if strings.TrimSpace(a.Op) == "apply" && a.ReportStatus != nil && *a.ReportStatus && strings.TrimSpace(a.StatusType) != "runtime" && shouldReportActionStatus(a) {
						writeState(a)
						adoptedReports = append(adoptedReports, a)
					}
					continue
				}
				// Prevent zero-delay heartbeat/reconcile/guard-sync livelock:
				// 1) Do not tear down & re-enqueue guard/sockmap actions while an async guard sync is still running.
				// 2) Throttle repeated consistency-repair attempts on the same (key, sig) with desiredActionFailureRetryInterval.
				if guardSyncInFlight && actionDependsOnProtocolGuard(a) {
					continue
				}
				if prev, ok := actionRt.repairAttempt[key]; ok && prev.sig == sig && time.Since(prev.at) < desiredActionFailureRetryInterval {
					continue
				}
				actionRt.repairAttempt[key] = desiredActionRepairAttempt{sig: sig, at: time.Now()}
				delete(records, key)
			} else if time.Since(time.Unix(rec.UpdatedAt, 0)) < desiredActionFailureRetryInterval {
				continue
			}
		}
		if !hasRec && canAdoptDesiredActionWithReadiness(a, &readiness) {
			records[key] = desiredActionRecord{Signature: sig, Success: true, UpdatedAt: time.Now().Unix(), ApplySchema: currentDesiredActionApplySchema}
			delete(actionRt.repairAttempt, key)
			rememberDesiredActionApplied(a)
			if strings.TrimSpace(a.StatusType) != "runtime" && shouldReportActionStatus(a) {
				writeState(a)
				adoptedReports = append(adoptedReports, a)
			}
			continue
		}
		if isOlderAction(a, true) {
			continue
		}
		ch := make(chan struct{})
		if reserved, existingDone := reserveQueuedAction(a, sig, ch); !reserved {
			if existingDone != nil {
				done = append(done, existingDone)
			}
			continue
		}
		pendingJobs = append(pendingJobs, actionJob{cfg: cfg, action: a, previousRuntime: captureLocalActionRuntimeSnapshot(a), done: ch, desiredKey: key, desiredSignature: sig})
		done = append(done, ch)
	}
	maps.DeleteFunc(records, func(k string, _ desiredActionRecord) bool { return !seen[k] })
	maps.DeleteFunc(actionRt.repairAttempt, func(k string, _ desiredActionRepairAttempt) bool { return !seen[k] })
	actionRt.records, actionRt.recordsLoaded = records, true
	actionRt.recordsRev++
	actionRt.recordsDirty.Store(true)
	signalChan(actionRt.flushCh)
	actionRt.recordMu.Unlock()

	pendingJobs = prepareDesiredActionJobsWithOwnerResolver(pendingJobs, localForwardTypeForAction)
	if len(adoptedReports) > 0 {
		go func(reports []action) {
			for _, a := range reports {
				reportActionStatus(cfg, a, true, "local runtime already matches desired state")
			}
		}(adoptedReports)
	}
	for _, job := range pendingJobs {
		if isOlderAction(job.action, true) {
			releaseQueuedAction(job.action, job.done)
			finishActionJobOutcome(job, false)
			continue
		}
		if job.desiredKey == "" {
			if reserved, _ := reserveQueuedAction(job.action, job.desiredSignature, job.done); !reserved {
				finishActionJobOutcome(job, false)
				continue
			}
		}
		atomic.AddInt64(&actionPendingCount, 1)
		runtimeActionEpoch.Add(1)
		enqueueActionJob(job)
	}
	snap := *state
	snap.Actions = slices.Clone(state.Actions)
	markApplied := func() {
		if snap.ConfigRevision < 0 || strings.TrimSpace(snap.ConfigHash) == "" {
			return
		}
		actionRt.recordMu.Lock()
		ensureDesiredActionRecordsLoadedLocked()
		allOK := !slices.ContainsFunc(snap.Actions, func(a action) bool {
			k := desiredActionKey(a)
			rec, ok := actionRt.records[k]
			return k == "" || !rec.Success || !desiredActionRecordMatches(rec, ok, desiredActionSignature(a))
		})
		actionRt.recordMu.Unlock()
		if allOK {
			desiredRevisionMu.Lock()
			if snap.ConfigRevision >= desiredLastAppliedRevision {
				desiredLastAppliedRevision, desiredLastAppliedHash, desiredLastAppliedAggregate = snap.ConfigRevision, strings.TrimSpace(snap.ConfigHash), true
			}
			desiredRevisionMu.Unlock()
		}
	}
	if len(done) == 0 {
		markApplied()
	} else {
		go func() {
			for _, ch := range done {
				if ch != nil {
					<-ch
				}
			}
			markApplied()
		}()
	}
	return done
}

func desiredActionKey(a action) string {
	st := strings.TrimSpace(a.StatusType)
	if st == "" {
		if a.RuleID > 0 {
			st = "rule"
		} else if a.TunnelID > 0 {
			st = "tunnel"
		}
	}
	switch {
	case st == "runtime":
		return "runtime:" + runtimeActionKey(a)
	case st == "tunnel" && a.TunnelID > 0:
		return fmt.Sprintf("tunnel:%d:%d:%s", a.TunnelID, a.SourcePort, a.ForwardType)
	case a.RuleID > 0:
		return fmt.Sprintf("rule:%d:%d:%d:%s", a.RuleID, a.TunnelID, a.SourcePort, a.ForwardType)
	case a.SourcePort > 0:
		return fmt.Sprintf("port:%d:%s", a.SourcePort, a.ForwardType)
	}
	return ""
}

func desiredActionSignature(a action) string { return actionCommandSignature(a) }

func desiredActionRecordMatches(r desiredActionRecord, exists bool, sig string) bool {
	return exists && r.ApplySchema == currentDesiredActionApplySchema && r.Signature == sig
}

func isGuardedBackendAction(a action) bool {
	return a.PortForward != nil && a.SourcePort > 0 && strings.TrimSpace(a.PortForward.BindIP) == "127.0.0.1" && a.PortForward.ListenPort > 0 && a.PortForward.ListenPort != a.SourcePort
}

func desiredActionForwardTypeCompatible(local string, a action) bool {
	l, d := strings.TrimSpace(local), strings.TrimSpace(a.ForwardType)
	return (l != "" && l == d) || (l == "guard" && isGuardedBackendAction(a))
}

func actionDependsOnProtocolGuard(a action) bool {
	ft := strings.ToLower(strings.TrimSpace(a.ForwardType))
	return ft == "guard" || isJustForwardDataplaneAction(a)
}

func canAdoptDesiredAction(a action) bool {
	return canAdoptDesiredActionWithReadiness(a, nil)
}

func canAdoptDesiredActionWithReadiness(a action, readiness *localRuntimeReadiness) bool {
	if strings.TrimSpace(a.Op) != "apply" || strings.TrimSpace(a.StatusType) == "runtime" || a.SourcePort <= 0 {
		return false
	}
	port := strconv.Itoa(a.SourcePort)
	if strings.TrimSpace(a.StatusType) == "tunnel" || (a.TunnelID > 0 && a.RuleID <= 0) {
		lt := strings.TrimSpace(readTunnelForwardTypeByPort(port))
		return readTunnelIDByPort(port) == a.TunnelID && lt != "" && lt == strings.TrimSpace(a.ForwardType) && desiredActionLocalRuntimeReadyWithReadiness(a, readiness)
	}
	if strings.EqualFold(strings.TrimSpace(a.ForwardType), "justforward") && a.RuleID >= jfExitRuleIDBit {
		return desiredActionLocalRuntimeReadyWithReadiness(a, readiness)
	}
	lt, lrid := readRuleTunnelIDByPort(port), readRuleIDByPort(port)
	if lrid == a.RuleID {
		return (lt <= 0 || lt == a.TunnelID) && desiredActionForwardTypeCompatible(readForwardTypeByPort(port), a) && desiredActionLocalRuntimeReadyWithReadiness(a, readiness)
	}
	if lrid > 0 {
		if _, _, lp, hasLocal := readTargetInfo(port); hasLocal && !runtimeProtocolsOverlap(lp, a.Protocol) {
			return desiredActionLocalRuntimeReadyWithReadiness(a, readiness)
		}
	}
	return false
}

func desiredActionLocalRuntimeReady(a action) bool {
	return desiredActionLocalRuntimeReadyWithReadiness(a, nil)
}

func desiredActionLocalRuntimeReadyWithReadiness(a action, readiness *localRuntimeReadiness) bool {
	if a.Failover != nil && a.Failover.Enabled && !isFailoverProxyReady(a.RuleID, a.SourcePort, *a.Failover) {
		return false
	}
	getReadiness := func() *localRuntimeReadiness {
		if readiness != nil {
			return readiness
		}
		cached := readLocalRuntimeReadinessCached()
		readiness = &cached
		return readiness
	}
	lp, ft := effectiveActionListenPort(a), strings.TrimSpace(a.ForwardType)
	switch ft {
	case "realm", "socat":
		return managedRuleServiceListenReady(ft, lp, a.Protocol, getReadiness())
	case "iptables", "nftables":
		return newKernelForwardSnapshot().actionApplyReady(a)
	case "guard":
		return protocolGuardRuleStateReady(localRuleState{Port: strconv.Itoa(a.SourcePort), RuleID: a.RuleID, ForwardType: "guard", Protocol: a.Protocol}, getReadiness())
	case "justforward":
		return isJustForwardActionReady(a)
	case "justforward-tunnel-probe":
		return isJustForwardTunnelProbeListening(a.SourcePort)
	case "gost", "gost-tunnel", "gost-tunnel-exit", "gost-tunnel-hop":
		if lp <= 0 {
			return false
		}
		return gostActionListenReady(getReadiness(), a)
	default:
		return a.KnownRunning
	}
}

func gostActionListenReady(r *localRuntimeReadiness, a action) bool {
	lp := effectiveActionListenPort(a)
	if r == nil || lp <= 0 {
		return false
	}
	scope := desiredGostRuntimeScope(a.ForwardType)
	if isGuardedBackendAction(a) && strings.TrimSpace(a.ForwardType) == "gost" && normalizeRuntimeProtocol(a.Protocol) == "both" {
		return r.gostReadyForPortInScope(lp, "tcp", scope) &&
			(r.gostReadyForPortInScope(a.SourcePort, "udp", scope) || r.gostReadyForPortInScope(lp, "udp", scope))
	}
	return r.gostReadyForPortInScope(lp, gostRuntimeListenProtocol(a.ForwardType, a.Protocol), scope)
}

func desiredGostRuntimeScope(ft string) string {
	if slices.Contains([]string{"gost-tunnel", "gost-tunnel-exit", "gost-tunnel-hop"}, strings.TrimSpace(ft)) {
		return desiredGostTunnelRuntimeScope
	}
	return desiredGostMainRuntimeScope
}

func gostRuntimeListenProtocol(ft, proto string) string {
	np := normalizeRuntimeProtocol(proto)
	if (strings.TrimSpace(ft) == "gost-tunnel-exit" || strings.TrimSpace(ft) == "gost-tunnel-hop") && np != "udp" {
		return "tcp"
	}
	return np
}

func ensureDesiredActionRecordsLoadedLocked() {
	if actionRt.recordsLoaded {
		return
	}
	records := map[string]desiredActionRecord{}
	if raw, err := os.ReadFile(desiredStateRecordPath); err == nil && len(raw) > 0 {
		_ = json.Unmarshal(raw, &records)
	}
	actionRt.records, actionRt.recordsLoaded = records, true
}

func flushDesiredActionRecordsOnce() {
	if agentShuttingDown.Load() || agentSuperseded.Load() {
		return
	}
	var rev uint64
	var snap map[string]desiredActionRecord
	actionRt.recordMu.Lock()
	ensureDesiredActionRecordsLoadedLocked()
	if actionRt.recordsDirty.Load() {
		rev, snap = actionRt.recordsRev, maps.Clone(actionRt.records)
	}
	actionRt.recordMu.Unlock()
	if snap == nil {
		return
	}
	raw, err := json.Marshal(snap)
	if err == nil {
		err = writeStateFileAtomic(desiredStateRecordPath, ".desired-records-*", raw, 0644)
	}
	actionRt.recordMu.Lock()
	if err == nil && actionRt.recordsRev == rev {
		actionRt.recordsDirty.Store(false)
	}
	still := actionRt.recordsDirty.Load()
	actionRt.recordMu.Unlock()
	if err != nil {
		logRateLimited("desired-state-record-flush", agentReportLogInterval, "desired state record flush failed: %v", err)
	}
	if still {
		signalChan(actionRt.flushCh)
	}
}

func startDesiredActionRecordsFlusher() {
	go func() {
		tk := time.NewTicker(5 * time.Second)
		defer tk.Stop()
		for !agentShuttingDown.Load() && !agentSuperseded.Load() {
			select {
			case <-actionRt.flushCh:
				if !sleepInterruptibleOnShutdown(250 * time.Millisecond) {
					return
				}
			case <-tk.C:
			}
			if agentShuttingDown.Load() || agentSuperseded.Load() {
				return
			}
			flushDesiredActionRecordsOnce()
		}
	}()
}

func rememberDesiredActionResult(key, sig string, ok bool) {
	actionRt.recordMu.Lock()
	defer actionRt.recordMu.Unlock()
	ensureDesiredActionRecordsLoadedLocked()
	rec := desiredActionRecord{Signature: sig, Success: ok, UpdatedAt: time.Now().Unix(), ApplySchema: currentDesiredActionApplySchema}
	if prev, exists := actionRt.records[key]; !ok {
		if desiredActionRecordMatches(prev, exists, sig) && !prev.Success {
			rec.Failures = min(prev.Failures+1, 1000000)
		} else {
			rec.Failures = 1
		}
	}
	if _, exists := actionRt.records[key]; !exists {
		evictOldestMapEntries(actionRt.records, maxDesiredActionRecordKeys-1, max(maxDesiredActionRecordKeys/8, 1), func(a, b desiredActionRecord) int {
			return cmp.Compare(a.UpdatedAt, b.UpdatedAt)
		})
	}
	actionRt.records[key] = rec
	actionRt.recordsRev++
	actionRt.recordsDirty.Store(true)
	signalChan(actionRt.flushCh)
}

func resetDesiredActionRecordsAfterAgentUpgrade() {
	actionRt.recordMu.Lock()
	defer actionRt.recordMu.Unlock()
	_ = os.MkdirAll(agentStateDir, 0755)
	raw, err := os.ReadFile(desiredStateVersionPath)
	prev := strings.TrimSpace(string(raw))
	if prev != "" && prev != Version {
		ensureDesiredActionRecordsLoadedLocked()
		for k, r := range actionRt.records {
			if !r.Success {
				delete(actionRt.records, k)
				actionRt.recordsRev++
				actionRt.recordsDirty.Store(true)
			}
		}
		if actionRt.recordsDirty.Load() {
			signalChan(actionRt.flushCh)
		}
	}
	if err != nil || prev != Version {
		_ = writeStateFileAtomic(desiredStateVersionPath, ".desired-version-*", []byte(Version+"\n"), 0644)
	}
}

// Action Worker Pool, Handoff & Serial Locks.
func enqueueActionJob(job actionJob) {
	if job.enqueuedAt.IsZero() {
		job.enqueuedAt = time.Now()
	}
	if job.protectedPort == "" {
		if p := actionProtectedPort(job.action); p != "" {
			protectedPortRt.mu.Lock()
			protectedPortRt.ports[p]++
			protectedPortRt.mu.Unlock()
			job.protectedPort = p
		}
	}
	if _, replaced := actionRt.ingress.push(job); replaced != nil {
		finishActionJobOutcome(*replaced, true)
	}
	signalChan(actionRt.ingressWakeCh)
}

func stopActionWorkersAndWait(timeout time.Duration) bool {
	actionRt.workerStopMu.Lock()
	if !isChannelClosed(actionRt.workerStopCh) {
		close(actionRt.workerStopCh)
	}
	actionRt.workerStopMu.Unlock()
	signalChan(actionRt.ingressWakeCh)
	done := make(chan struct{})
	go func() { actionRt.workerInFlight.Wait(); close(done) }()
	return waitSignalOrTimeoutBool(done, timeout)
}

func actionWorker() {
	actionRt.workerStopMu.Lock()
	stopCh := actionRt.workerStopCh
	actionRt.workerStopMu.Unlock()
	for i := 1; i <= max(actionWorkerBaseConcurrency, 1); i++ {
		go actionWorkerLoop(i, stopCh)
	}
}

func finishActionJobOutcome(job actionJob, releasePending bool) {
	finalize := func() {
		job.result.complete(resolveFinalActionJobOutcome(job))
		if job.done != nil {
			close(job.done)
		}
		if !releasePending {
			return
		}
		if p := strings.TrimSpace(job.protectedPort); p != "" {
			protectedPortRt.mu.Lock()
			if protectedPortRt.ports[p] <= 1 {
				delete(protectedPortRt.ports, p)
			} else {
				protectedPortRt.ports[p]--
			}
			protectedPortRt.mu.Unlock()
		}
		releaseQueuedAction(job.action, job.done)
		if atomic.AddInt64(&actionPendingCount, -1) == 0 {
			if agentMetricsForceTCPing.Load() {
				wakeAgentMetricsScheduler()
			}
			wakeHeartbeat()
		}
	}
	if !job.resultReady && (len(job.prerequisites) > 0 || len(job.resultPrereqs) > 0) {
		go finalize()
	} else {
		finalize()
	}
}

func resolveFinalActionJobOutcome(job actionJob) bool {
	prereqsOK := true
	for _, ch := range job.prerequisites {
		if ch != nil {
			<-ch
		}
	}
	for _, p := range job.resultPrereqs {
		prereqsOK = p.wait() && prereqsOK
	}
	ok := (job.resultReady && job.resultOK && prereqsOK) || (!job.resultReady && prereqsOK && !isOlderAction(job.action, false) && sharedRuntimeOwnerForAction(job.action) != "" && desiredActionLocalRuntimeReady(job.action))
	actionRt.workerStopMu.Lock()
	stopped := isChannelClosed(actionRt.workerStopCh)
	actionRt.workerStopMu.Unlock()
	depOK := ok || (!job.resultReady && prereqsOK && (isOlderAction(job.action, false) || agentShuttingDown.Load() || agentSuperseded.Load() || stopped))
	for _, p := range job.resultPrereqs {
		p.resolveDependent(depOK)
	}
	if job.previousRuntime.handoffState != nil && !job.action.HandoffOnly {
		finalizeActionHandoffState(job.action, job.previousRuntime.handoffState, !ok)
	}
	return ok
}

func finalizeActionHandoffState(guard action, state *actionHandoffState, rollback bool) bool {
	if state == nil {
		return false
	}
	if unlock := acquireActionSerialLocks(actionSerialKeys(guard)); unlock != nil {
		defer unlock()
	}
	if isOlderAction(guard, false) {
		state.cancel()
		return false
	}
	if rollback {
		state.runRollback()
	} else {
		state.finish()
	}
	return true
}

func actionWorkerLoop(workerID int, stopCh <-chan struct{}) {
	for {
		job, ok := actionRt.ingress.pop()
		if !ok {
			select {
			case <-stopCh:
				return
			case <-actionRt.ingressWakeCh:
				continue
			}
		}
		if actionRt.ingress.len() > 0 {
			signalChan(actionRt.ingressWakeCh)
		}
		if agentShuttingDown.Load() || agentSuperseded.Load() {
			finishActionJobOutcome(job, true)
			return
		}
		if isOlderAction(job.action, false) {
			finishActionJobOutcome(job, true)
			continue
		}
		actionRt.workerInFlight.Add(1)
		runActionWorkerJob(workerID, job)
		actionRt.workerInFlight.Done()
	}
}

func runActionWorkerJob(workerID int, job actionJob) {
	defer func() { finishActionJobOutcome(job, true) }()
	if agentShuttingDown.Load() || agentSuperseded.Load() || isOlderAction(job.action, false) {
		return
	}
	for _, ch := range job.prerequisites {
		if ch != nil {
			<-ch
		}
	}
	prereqsOK := true
	for _, r := range job.resultPrereqs {
		prereqsOK = r.wait() && prereqsOK
	}
	if !prereqsOK || agentShuttingDown.Load() || agentSuperseded.Load() || isOlderAction(job.action, false) {
		return
	}
	var releaseGate func()
	if strings.TrimSpace(job.action.StatusType) == "runtime" && strings.TrimSpace(job.action.ForwardType) == "gost-runtime-sync" {
		actionRt.gostSyncGate.Lock()
		releaseGate = actionRt.gostSyncGate.Unlock
	} else if strings.TrimSpace(job.action.StatusType) != "runtime" && sharedRuntimeOwnerForAction(job.action) == "gost-runtime-sync" {
		actionRt.gostSyncGate.RLock()
		releaseGate = actionRt.gostSyncGate.RUnlock
	}
	if releaseGate != nil {
		var once sync.Once
		orig := releaseGate
		releaseGate = func() { once.Do(orig) }
		defer releaseGate()
	}
	if unlock := acquireActionSerialLocks(actionSerialKeys(job.action)); unlock != nil {
		defer unlock()
	}
	if isOlderAction(job.action, false) || agentShuttingDown.Load() || agentSuperseded.Load() {
		return
	}
	if job.preRun != nil {
		job.preRun()
	}
	started := time.Now()
	ok := handleActionJobWithRuntimeSnapshot(job.cfg, job.action, releaseGate, &job.previousRuntime, job.result)
	job.resultOK, job.resultReady = ok, true
	if ok {
		rememberDesiredActionApplied(job.action)
		markDirectActionCompleted(job.action, cmp.Or(job.desiredSignature, desiredActionSignature(job.action)))
	} else if !agentSuperseded.Load() {
		logRateLimited("action-handle-failed:"+actionQueueKey(job.action), agentReportLogInterval, "action handle failed worker=%d dur=%s %s", workerID, time.Since(started).Round(time.Millisecond), actionLogSummary(job.action))
	}
	if job.desiredKey != "" && job.desiredSignature != "" {
		rememberDesiredActionResult(job.desiredKey, job.desiredSignature, ok)
	}
}

func prepareDesiredActionJobsWithOwnerResolver(jobs []actionJob, resolveOwner func(action) string) []actionJob {
	if len(jobs) < 2 {
		return jobs
	}
	sharedJobs, remJobs := make([]actionJob, 0, 2), make([]actionJob, 0, len(jobs))
	for _, j := range jobs {
		if ft := strings.TrimSpace(j.action.ForwardType); strings.TrimSpace(j.action.StatusType) == "runtime" && (ft == "gost-runtime-sync" || ft == "realm-tunnel-sync") {
			if j.result == nil {
				j.result = newActionJobResult()
			}
			sharedJobs = append(sharedJobs, j)
		} else {
			remJobs = append(remJobs, j)
		}
	}
	if len(sharedJobs) == 0 {
		return jobs
	}
	probe := func(a action) bool {
		return !desiredActionLocalRuntimeReady(a) && unknownManagedListenerCleanupNeeded(effectiveActionListenPort(a), a.Protocol)
	}
	prevFTs, needsHandoff, transitions := make([]string, len(remJobs)), make([]bool, len(remJobs)), map[string]map[string]bool{}
	for i := range remJobs {
		pft := strings.TrimSpace(remJobs[i].previousRuntime.forwardType)
		if pft == "" && resolveOwner != nil {
			pft = resolveOwner(remJobs[i].action)
		}
		prevFTs[i], needsHandoff[i] = pft, actionJobNeedsPreRuntimeHandoffWithListenerProbe(remJobs[i], probe)
		if po, do := sharedRuntimeOwnerForForwardType(pft), sharedRuntimeOwnerForAction(remJobs[i].action); needsHandoff[i] && po != "" && do != "" && po != do {
			if transitions[po] == nil {
				transitions[po] = map[string]bool{}
			}
			transitions[po][do] = true
		}
	}
	var handoffJobs []actionJob
	for i := range remJobs {
		j := &remJobs[i]
		var rel []int
		for ri := range sharedJobs {
			rt, jft := strings.TrimSpace(sharedJobs[ri].action.ForwardType), strings.TrimSpace(j.action.ForwardType)
			matchesRealmExitRelease := rt == "realm-tunnel-sync" && (jft == "justforward-tunnel-probe" || (jft == "justforward" && j.action.RuleID >= jfExitRuleIDBit))
			if strings.TrimSpace(j.action.StatusType) != "runtime" && (rt == sharedRuntimeOwnerForAction(j.action) || rt == sharedRuntimeOwnerForForwardType(prevFTs[i]) || matchesRealmExitRelease) {
				rel = append(rel, ri)
			}
		}
		if len(rel) == 0 {
			continue
		}
		for _, ri := range rel {
			rt := &sharedJobs[ri]
			if rt.done != nil {
				j.prerequisites = append(j.prerequisites, rt.done)
			}
			j.resultPrereqs = append(j.resultPrereqs, rt.result)
			rt.result.addDependent()
		}
		if !needsHandoff[i] {
			continue
		}
		res, ha := newActionJobResult(), j.action
		ha.HandoffOnly = true
		handoffJobs = append(handoffJobs, actionJob{cfg: j.cfg, action: ha, previousRuntime: j.previousRuntime, done: make(chan struct{}), result: res})
		for _, ri := range rel {
			sharedJobs[ri].resultPrereqs = append(sharedJobs[ri].resultPrereqs, res)
			res.addDependent()
		}
		hg, hs := j.action, j.previousRuntime.handoffState
		res.setFinalizers(nil, func() { finalizeActionHandoffState(hg, hs, true) })
	}
	linkSharedRuntimeTransitions(sharedJobs, transitions)
	return slices.Concat(handoffJobs, sharedJobs, remJobs)
}

func extractGostTunnelPorts(raw []byte) map[int]string {
	var doc struct {
		Services []struct {
			Name string `json:"name"`
			Addr string `json:"addr"`
		} `json:"services"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	out := make(map[int]string, len(doc.Services))
	for _, s := range doc.Services {
		if p := addrPort(s.Addr); validActionPort(p) {
			out[p] = strings.TrimSpace(s.Name)
		}
	}
	return out
}

func extractRealmTunnelPorts(raw []byte) map[int]string {
	if len(raw) == 0 {
		return nil
	}
	eps := parseRealmTunnelExitDesiredEndpoints(string(raw))
	if len(eps) == 0 {
		return nil
	}
	out := make(map[int]string, len(eps))
	for _, ep := range eps {
		if validActionPort(ep.Port) {
			out[ep.Port] = ep.ID
		}
	}
	return out
}

func linkSharedRuntimeTransitions(rtJobs []actionJob, transitions map[string]map[string]bool) {
	idx := make(map[string]int, len(rtJobs))
	for i := range rtJobs {
		idx[strings.TrimSpace(rtJobs[i].action.ForwardType)] = i
	}
	decodeCfg := func(a action, svc, suf string) ([]byte, bool) {
		for _, c := range a.ManagedConfigs {
			if strings.TrimSpace(c.ServiceName) == svc || strings.HasSuffix(strings.TrimSpace(c.Path), suf) {
				raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(c.ContentBase64))
				return raw, err == nil
			}
		}
		return nil, false
	}
	addEdge := func(before, after string) {
		if !transitions[after][before] {
			if transitions[before] == nil {
				transitions[before] = map[string]bool{}
			}
			transitions[before][after] = true
		}
	}
	if gi, gOK := idx["gost-runtime-sync"]; gOK {
		if ri, rOK := idx["realm-tunnel-sync"]; rOK {
			gRaw, ok1 := decodeCfg(rtJobs[gi].action, tunnelRuntimeServiceName, "/tunnel-gost.json")
			rRaw, ok2 := decodeCfg(rtJobs[ri].action, realmTunnelExitServiceName, "/tunnel-exit.toml")
			if ok1 && ok2 {
				gNew, rNew := extractGostTunnelPorts(gRaw), extractRealmTunnelPorts(rRaw)
				gOld, rOld := extractGostTunnelPorts(readBytes(tunnelRuntimeConfigPath)), extractRealmTunnelPorts(readBytes(realmTunnelExitConfigPath))
				var gostToRealm []int
				var realmToGostIDs []string
				for p := range gOld {
					if _, stillGost := gNew[p]; !stillGost {
						if _, wantRealm := rNew[p]; wantRealm {
							gostToRealm = append(gostToRealm, p)
						}
					}
				}
				for p, id := range rOld {
					if _, stillRealm := rNew[p]; !stillRealm {
						if _, wantGost := gNew[p]; wantGost {
							if id != "" {
								realmToGostIDs = append(realmToGostIDs, id)
							} else {
								realmToGostIDs = append(realmToGostIDs, fmt.Sprintf("jf-exit-%d", p))
							}
						}
					}
				}
				switch {
				case len(gostToRealm) > 0 && len(realmToGostIDs) > 0:
					// Bidirectional port swap across multiple tunnels on the same exit host:
					// release Realm->GOST ports via live Unix API first, then run GOST -> Realm.
					ids := slices.Clone(realmToGostIDs)
					prevPre := rtJobs[gi].preRun
					rtJobs[gi].preRun = func() {
						if prevPre != nil {
							prevPre()
						}
						releaseRealmTunnelEndpointsViaAPI(ids)
					}
					addEdge("gost-runtime-sync", "realm-tunnel-sync")
				case len(gostToRealm) > 0:
					addEdge("gost-runtime-sync", "realm-tunnel-sync")
				case len(realmToGostIDs) > 0:
					addEdge("realm-tunnel-sync", "gost-runtime-sync")
				default:
					if gAct, rAct := len(gNew) > 0, len(rNew) > 0; gAct != rAct {
						if gAct {
							addEdge("realm-tunnel-sync", "gost-runtime-sync")
						} else {
							addEdge("gost-runtime-sync", "realm-tunnel-sync")
						}
					}
				}
			}
		}
	}
	for po, dos := range transitions {
		if pi, ok := idx[po]; ok {
			for do := range dos {
				if di, ok := idx[do]; ok && di != pi && !transitions[do][po] {
					pj, dj := &rtJobs[pi], &rtJobs[di]
					if pj.done != nil && !slices.Contains(dj.prerequisites, pj.done) {
						dj.prerequisites = append(dj.prerequisites, pj.done)
					}
					if pj.result != nil && !slices.Contains(dj.resultPrereqs, pj.result) {
						dj.resultPrereqs = append(dj.resultPrereqs, pj.result)
						pj.result.addDependent()
					}
				}
			}
		}
	}
}

func actionJobNeedsPreRuntimeHandoffWithListenerProbe(job actionJob, needsCleanup func(action) bool) bool {
	a := job.action
	if strings.TrimSpace(a.Op) != "apply" || strings.TrimSpace(a.StatusType) == "runtime" || !validActionPort(a.SourcePort) ||
		!slices.Contains([]string{"realm", "socat", "gost", "gost-tunnel", "gost-tunnel-exit", "gost-tunnel-hop", "guard"}, strings.TrimSpace(a.ForwardType)) {
		return false
	}
	if sharedRuntimeOwnerForAction(a) != "" && needsCleanup != nil && needsCleanup(a) {
		return true
	}
	prev := job.previousRuntime
	if !prev.valid {
		if prev = captureLocalActionRuntimeSnapshot(a); !prev.valid {
			return false
		}
	}
	if prev.tunnel {
		return tunnelActionNeedsPreRuntimeHandoff(a, prev.tunnelID, prev.forwardType)
	}
	return ruleActionNeedsPreRuntimeHandoff(a, prev.ruleID, prev.forwardType, prev.tunnelID, prev.protocol, prev.hasProtocol)
}

func localForwardTypeForAction(a action) string {
	s := captureLocalActionRuntimeSnapshot(a)
	ft := strings.TrimSpace(s.forwardType)
	checkGost := func() string {
		if len(managedGostConfigPathsForListenPortProtocol(a.SourcePort, a.Protocol)) > 0 {
			return "gost"
		}
		for _, c := range managedRuntimeConfigs() {
			if managedRuntimeConfigUsesPort(c.path, a.SourcePort) {
				return "gost"
			}
		}
		return ""
	}
	if !s.valid || ft == "" {
		if af := strings.TrimSpace(a.ForwardType); sharedRuntimeOwnerForAction(a) != "" || af == "justforward" || af == "justforward-tunnel-probe" {
			return checkGost()
		}
		return ft
	}
	if ft != strings.TrimSpace(a.ForwardType) || desiredActionLocalRuntimeReady(a) {
		return ft
	}
	if checkGost() != "" {
		return "gost"
	}
	return ft
}

func captureLocalActionRuntimeSnapshot(a action) localActionRuntimeSnapshot {
	if !validActionPort(a.SourcePort) || strings.TrimSpace(a.StatusType) == "runtime" {
		return localActionRuntimeSnapshot{}
	}
	port := strconv.Itoa(a.SourcePort)
	if strings.TrimSpace(a.StatusType) == "tunnel" || (a.TunnelID > 0 && a.RuleID <= 0) {
		s := localActionRuntimeSnapshot{tunnel: true, tunnelID: readTunnelIDByPort(port), forwardType: strings.TrimSpace(readTunnelForwardTypeByPort(port)), handoffState: &actionHandoffState{}}
		s.valid = s.tunnelID > 0 || s.forwardType != ""
		return s
	}
	_, _, proto, hasProto := readTargetInfo(port)
	s := localActionRuntimeSnapshot{ruleID: readRuleIDByPort(port), tunnelID: readRuleTunnelIDByPort(port), forwardType: strings.TrimSpace(readForwardTypeByPort(port)), protocol: proto, hasProtocol: hasProto, handoffState: &actionHandoffState{}}
	s.valid = s.ruleID > 0 || s.forwardType != ""
	return s
}

func sharedRuntimeOwnerForForwardType(ft string) string {
	if isGostForwardType(ft) {
		return "gost-runtime-sync"
	}
	return ""
}

func sharedRuntimeOwnerForAction(a action) string {
	ft := a.ForwardType
	if strings.TrimSpace(ft) == "guard" {
		ft = a.RuntimeBackendForwardType
	}
	return sharedRuntimeOwnerForForwardType(ft)
}

func tunnelActionNeedsPreRuntimeHandoff(a action, localTID int, localFT string) bool {
	lft := strings.TrimSpace(localFT)
	return localTID > 0 && (localTID != a.TunnelID || (lft != "" && lft != strings.TrimSpace(a.ForwardType)))
}

func ruleActionNeedsPreRuntimeHandoff(a action, localRID int, localFT string, localTID int, localProto string, hasLocalProto bool) bool {
	lft := strings.TrimSpace(localFT)
	return localRID > 0 && (localRID != a.RuleID || (lft != "" && lft != strings.TrimSpace(a.ForwardType)) || (localTID != a.TunnelID && (localTID > 0 || a.TunnelID > 0)) || (hasLocalProto && normalizeRuntimeProtocol(localProto) != normalizeRuntimeProtocol(a.Protocol)))
}

func actionSerialKeys(a action) []string {
	if strings.TrimSpace(a.StatusType) == "runtime" {
		return []string{"runtime:" + runtimeActionKey(a)}
	}
	keys := make([]string, 0, 3)
	if a.RuleID > 0 {
		keys = append(keys, fmt.Sprintf("rule:%d", a.RuleID))
	} else if a.TunnelID > 0 {
		keys = append(keys, fmt.Sprintf("tunnel:%d", a.TunnelID))
	}
	if validActionPort(a.SourcePort) {
		keys = append(keys, fmt.Sprintf("port:%d", a.SourcePort))
	}
	keys = append(keys, accessLimitActionSerialKeys(a)...)
	slices.Sort(keys)
	return keys
}

func acquireActionSerialLocks(keys []string) func() {
	norm := make([]string, 0, len(keys))
	for _, k := range keys {
		if k = strings.TrimSpace(k); k != "" {
			norm = append(norm, k)
		}
	}
	slices.Sort(norm)
	uniq := slices.Compact(norm)
	if len(uniq) == 0 {
		return nil
	}
	unlocks := make([]func(), len(uniq))
	for i, key := range uniq {
		k := key
		actionRt.serialMu.Lock()
		lk := actionRt.serialLocks[k]
		if lk == nil {
			lk = &actionSerialLock{}
			actionRt.serialLocks[k] = lk
		}
		lk.refs++
		actionRt.serialMu.Unlock()
		lk.mu.Lock()
		unlocks[i] = func() {
			lk.mu.Unlock()
			actionRt.serialMu.Lock()
			if lk.refs--; lk.refs <= 0 {
				delete(actionRt.serialLocks, k)
			}
			actionRt.serialMu.Unlock()
		}
	}
	return func() {
		for i := len(unlocks) - 1; i >= 0; i-- {
			unlocks[i]()
		}
	}
}

func validActionPort(port int) bool { return port > 0 && port <= 65535 }

func actionProtectedPort(a action) string {
	if validActionPort(a.SourcePort) && strings.TrimSpace(a.StatusType) != "runtime" {
		return actionPortProtocolKey(a.SourcePort, a.Protocol)
	}
	return ""
}

func snapshotProtectedActionPorts() map[string]bool {
	protectedPortRt.mu.Lock()
	defer protectedPortRt.mu.Unlock()
	if len(protectedPortRt.ports) == 0 {
		return nil
	}
	ports := make(map[string]bool, len(protectedPortRt.ports))
	for p := range protectedPortRt.ports {
		ports[p] = true
	}
	return ports
}

func waitForActionBatch(done []<-chan struct{}, timeout time.Duration) bool {
	if len(done) == 0 {
		return true
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	for _, ch := range done {
		if ch != nil {
			select {
			case <-ch:
			case <-t.C:
				return false
			}
		}
	}
	return true
}

func actionLogSummary(a action) string {
	return fmt.Sprintf("op=%s statusType=%s rule=%d tunnel=%d port=%d ft=%s proto=%s issuedAt=%d", strings.TrimSpace(a.Op), strings.TrimSpace(a.StatusType), a.RuleID, a.TunnelID, a.SourcePort, strings.TrimSpace(a.ForwardType), strings.TrimSpace(a.Protocol), a.IssuedAt)
}

func compareActionGeneration(a, b action) int {
	if a.ConfigRevision > 0 || b.ConfigRevision > 0 {
		if a.ConfigRevision <= 0 {
			return -1
		}
		if b.ConfigRevision <= 0 {
			return 1
		}
		if c := cmp.Compare(a.ConfigRevision, b.ConfigRevision); c != 0 {
			return c
		}
	}
	return cmp.Compare(a.IssuedAt, b.IssuedAt)
}

func actionStaleKeys(a action) []string {
	st, isRm := strings.TrimSpace(a.StatusType), strings.TrimSpace(a.Op) == "remove"
	if st == "" {
		if a.RuleID > 0 {
			st = "rule"
		} else if a.TunnelID > 0 {
			st = "tunnel"
		}
	}
	if st == "runtime" {
		return []string{"runtime:" + runtimeActionKey(a)}
	}
	var keys []string
	if st == "tunnel" && a.TunnelID > 0 {
		keys = append(keys, fmt.Sprintf("tunnel:%d:%d", a.TunnelID, a.SourcePort))
		if !isRm {
			keys = append(keys, fmt.Sprintf("tunnel:%d", a.TunnelID))
		}
	}
	if a.RuleID > 0 {
		keys = append(keys, fmt.Sprintf("rule:%d:%d:%d", a.RuleID, a.TunnelID, a.SourcePort), fmt.Sprintf("rule:%d:%d", a.RuleID, a.SourcePort))
		if !isRm {
			keys = append(keys, fmt.Sprintf("rule:%d", a.RuleID))
		}
	}
	if validActionPort(a.SourcePort) {
		for _, p := range runtimeProtocols(a.Protocol) {
			keys = append(keys, fmt.Sprintf("port:%d:%s", a.SourcePort, p))
		}
	}
	return keys
}

func isOlderAction(a action, remember bool) bool {
	keys := actionStaleKeys(a)
	if a.IssuedAt <= 0 || len(keys) == 0 {
		return false
	}
	var latest action
	latestSet := false
	actionEpochMu.Lock()
	for _, k := range keys {
		if ts, ok := latestActionIssuedAt[k]; !ok {
			delete(latestActionConfigRevision, k)
		} else if cand := (action{IssuedAt: ts, ConfigRevision: latestActionConfigRevision[k]}); !latestSet || compareActionGeneration(cand, latest) > 0 {
			latest, latestSet = cand, true
		}
	}
	if remember {
		newKeys := 0
		for _, k := range keys {
			if _, ok := latestActionIssuedAt[k]; !ok {
				newKeys++
			}
		}
		if newKeys > 0 && len(latestActionIssuedAt)+newKeys > maxActionEpochMapKeys {
			now := time.Now()
			for k, v := range latestActionIssuedAt {
				at := time.Unix(v, 0)
				if v > 1_000_000_000_000 {
					at = time.UnixMilli(v)
				}
				if v <= 0 || now.Sub(at) > 24*time.Hour {
					delete(latestActionIssuedAt, k)
					delete(latestActionConfigRevision, k)
				}
			}
			if len(latestActionIssuedAt)+newKeys > maxActionEpochMapKeys {
				evictOldestMapEntries(latestActionIssuedAt, max(maxActionEpochMapKeys-newKeys, 0), max(maxActionEpochMapKeys/8, newKeys), cmp.Compare[int64])
				maps.DeleteFunc(latestActionConfigRevision, func(k string, _ int64) bool { _, ok := latestActionIssuedAt[k]; return !ok })
			}
		}
		for _, k := range keys {
			if _, ok := latestActionIssuedAt[k]; !ok || compareActionGeneration(a, action{IssuedAt: latestActionIssuedAt[k], ConfigRevision: latestActionConfigRevision[k]}) > 0 {
				latestActionIssuedAt[k], latestActionConfigRevision[k] = a.IssuedAt, a.ConfigRevision
			}
		}
		if !latestSet || compareActionGeneration(a, latest) > 0 {
			latest, latestSet = a, true
		}
	}
	actionEpochMu.Unlock()
	return latestSet && compareActionGeneration(a, latest) < 0
}

func actionQueueKey(a action) string {
	keys := actionStaleKeys(a)
	if len(keys) == 0 {
		return ""
	}
	if a.HandoffOnly {
		return "handoff:" + strings.Join(keys, "|")
	}
	return strings.Join(keys, "|")
}

func releaseQueuedAction(a action, done chan struct{}) {
	k := actionQueueKey(a)
	if k == "" {
		return
	}
	queuedActionRt.mu.Lock()
	if a.IssuedAt > 0 && queuedActionRt.keys[k] == a.IssuedAt && queuedActionRt.revisions[k] == a.ConfigRevision {
		delete(queuedActionRt.keys, k)
		delete(queuedActionRt.revisions, k)
	}
	if done == nil || actionRt.inFlightDone[k] == done {
		delete(actionRt.inFlightDone, k)
		delete(actionRt.inFlightSig, k)
	}
	queuedActionRt.mu.Unlock()
}

// Jailed Symlink-Safe Managed Configs & Persistent Failover.
func validateManagedConfigPath(rawPath string) (string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" || strings.ContainsRune(trimmed, 0) || !filepath.IsAbs(trimmed) || slices.Contains(strings.Split(filepath.ToSlash(trimmed), "/"), "..") {
		return "", fmt.Errorf("invalid managed config path: %q", rawPath)
	}
	cleaned, matchedRoot := filepath.Clean(trimmed), ""
	for _, root := range managedConfigAllowedRoots {
		cr := filepath.Clean(root)
		rel, err := filepath.Rel(cr, cleaned)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			continue
		}
		if strings.ContainsRune(rel, os.PathSeparator) || strings.Contains(rel, "/") {
			return "", fmt.Errorf("managed config path must be direct child: %q", rawPath)
		}
		matchedRoot = cr
		break
	}
	if matchedRoot == "" {
		return "", fmt.Errorf("managed config path outside allowed dirs: %q", rawPath)
	}
	darwinLinks := map[string]string{"/var": "private/var", "/tmp": "private/tmp", "/etc": "private/etc"}
	var anc []string
	for cur := matchedRoot; ; cur = filepath.Dir(cur) {
		anc = append(anc, cur)
		if filepath.Dir(cur) == cur {
			break
		}
	}
	for _, d := range slices.Backward(anc) {
		info, err := os.Lstat(d)
		if os.IsNotExist(err) {
			break
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if want := darwinLinks[filepath.Clean(d)]; runtime.GOOS == "darwin" && want != "" {
				t, rerr := os.Readlink(d)
				ri, serr := os.Stat(d)
				if rerr == nil && strings.TrimPrefix(filepath.Clean(t), "/") == want && serr == nil && ri.IsDir() {
					continue
				}
			}
			return "", fmt.Errorf("managed config directory is a symlink: %q", d)
		}
		if !info.IsDir() {
			return "", fmt.Errorf("managed config root not a directory: %q", d)
		}
	}
	if info, err := os.Lstat(cleaned); err == nil && (info.Mode()&os.ModeSymlink != 0 || info.IsDir()) {
		return "", fmt.Errorf("managed config target is symlink or directory: %q", cleaned)
	} else if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	return cleaned, nil
}

func managedConfigMatchesDesired(spec managedConfigSpec) bool {
	spec = remapManagedConfigSpec(spec)
	cleaned, err := validateManagedConfigPath(spec.Path)
	if err != nil {
		return false
	}
	desired, err := base64.StdEncoding.DecodeString(spec.ContentBase64)
	actual, rerr := os.ReadFile(cleaned)
	return err == nil && len(desired) > 0 && rerr == nil && bytes.Equal(actual, desired)
}

func writeManagedConfigAtomic(path string, data []byte, mode os.FileMode) error {
	perm := mode.Perm() &^ 0111
	if perm == 0 {
		perm = 0600
	}
	return writeTempFileAtomic(path, ".justforward-restore-*", data, 0700, perm, true)
}

func applyManagedConfigs(specs []managedConfigSpec) (*managedConfigTransaction, error) {
	actionRt.cfgMu.Lock()
	defer actionRt.cfgMu.Unlock()
	tx, gen := &managedConfigTransaction{backups: make([]managedConfigBackup, 0, len(specs))}, actionRt.cfgGen.Add(1)
	fail := func(staged string, err error) (*managedConfigTransaction, error) {
		if staged != "" {
			_ = os.Remove(staged)
		}
		tx.rollbackLocked()
		return nil, err
	}
	for _, raw := range specs {
		spec := remapManagedConfigSpec(raw)
		cleaned, err := validateManagedConfigPath(spec.Path)
		if err != nil {
			return fail("", err)
		}
		spec.Path = cleaned
		if spec.Mode != 0 && (spec.Mode > 0777 || spec.Mode&0111 != 0) {
			return fail("", fmt.Errorf("%s uses invalid or executable mode %#o", spec.Path, spec.Mode))
		}
		data, err := base64.StdEncoding.DecodeString(spec.ContentBase64)
		if err != nil || len(data) == 0 {
			return fail("", fmt.Errorf("decode %s failed or empty", spec.Path))
		}
		var dec any
		if f := strings.ToLower(strings.TrimSpace(spec.Format)); f == "json" && json.Unmarshal(data, &dec) != nil {
			return fail("", fmt.Errorf("%s invalid JSON", spec.Path))
		} else if !slices.Contains([]string{"", "text", "toml", "json"}, f) {
			return fail("", fmt.Errorf("%s unsupported format %q", spec.Path, spec.Format))
		}
		if err := os.MkdirAll(filepath.Dir(spec.Path), 0700); err != nil {
			return fail("", err)
		}
		if _, err := validateManagedConfigPath(spec.Path); err != nil {
			return fail("", err)
		}
		staged, err := writeTempFile(filepath.Dir(spec.Path), ".justforward-config-*", data, 0700, 0600, false)
		if err != nil {
			return fail("", err)
		}
		prev, rerr := os.ReadFile(spec.Path)
		hadPrev := rerr == nil
		if rerr != nil && !os.IsNotExist(rerr) {
			return fail(staged, rerr)
		}
		if hadPrev {
			if info, serr := os.Lstat(spec.Path); serr != nil || info.Mode()&os.ModeSymlink != 0 {
				return fail(staged, fmt.Errorf("managed config target invalid/symlink: %q", spec.Path))
			}
			if err := writeManagedConfigAtomic(spec.Path+".justforward-last-good", prev, 0600); err != nil {
				return fail(staged, err)
			}
		}
		tx.backups = append(tx.backups, managedConfigBackup{spec: spec, previous: prev, hadPrevious: hadPrev, generation: gen})
		if err := os.Rename(staged, spec.Path); err != nil {
			return fail(staged, err)
		}
		actionRt.cfgCurGen[spec.Path] = gen
	}
	return tx, nil
}

func (tx *managedConfigTransaction) rollback() bool {
	if tx == nil {
		return true
	}
	actionRt.cfgMu.Lock()
	ok := tx.rollbackLocked()
	actionRt.cfgMu.Unlock()
	return ok
}

func (tx *managedConfigTransaction) rollbackLocked() bool {
	if tx == nil {
		return true
	}
	tx.stateMu.Lock()
	defer tx.stateMu.Unlock()
	if tx.finished {
		return tx.rollbackOK
	}
	ok, svcs := true, map[string]bool{}
	for _, b := range slices.Backward(tx.backups) {
		if actionRt.cfgCurGen[b.spec.Path] != b.generation {
			continue
		}
		var err error
		if b.hadPrevious {
			err = writeManagedConfigAtomic(b.spec.Path, b.previous, 0600)
		} else if err = os.Remove(b.spec.Path); os.IsNotExist(err) {
			err = nil
		}
		if err != nil {
			ok = false
			continue
		}
		delete(actionRt.cfgCurGen, b.spec.Path)
		_ = os.Remove(b.spec.Path + ".sha256")
		if b.restoreRuntime != nil {
			if !b.restoreRuntime() {
				ok = false
				if svc := normalizedGostManagedServiceName(b.spec.ServiceName, b.spec.Path); svc != "" {
					svcs[svc] = svcs[svc] || b.hadPrevious
				}
			}
		} else if svc := normalizedGostManagedServiceName(b.spec.ServiceName, b.spec.Path); svc != "" {
			svcs[svc] = svcs[svc] || b.hadPrevious
		}
	}
	for svc, restore := range svcs {
		if restore {
			restartManagedService(svc)
		} else {
			cleanupManagedService(svc)
		}
	}
	tx.finished, tx.rollbackOK = true, ok
	return ok
}

func (tx *managedConfigTransaction) setRuntimeRestore(path string, restore func() bool) {
	if tx == nil {
		return
	}
	tx.stateMu.Lock()
	if i := slices.IndexFunc(tx.backups, func(b managedConfigBackup) bool { return b.spec.Path == path }); i >= 0 {
		tx.backups[i].restoreRuntime = restore
	}
	tx.stateMu.Unlock()
}

func (tx *managedConfigTransaction) commit() {
	if tx == nil {
		return
	}
	actionRt.cfgMu.Lock()
	tx.stateMu.Lock()
	if !tx.finished {
		for _, b := range tx.backups {
			if actionRt.cfgCurGen[b.spec.Path] == b.generation {
				delete(actionRt.cfgCurGen, b.spec.Path)
			}
		}
		tx.finished, tx.rollbackOK = true, true
	}
	tx.stateMu.Unlock()
	actionRt.cfgMu.Unlock()
}

func failoverPersistPath(ruleID, sourcePort int) string {
	return filepath.Join(persistentFailoverDir, fmt.Sprintf("failover-%d-%d.json", ruleID, sourcePort))
}

func persistFailoverSpec(ruleID, sourcePort int, spec failoverSpec) error {
	if ruleID <= 0 || sourcePort <= 0 {
		return fmt.Errorf("invalid failover persistence identity rule=%d port=%d", ruleID, sourcePort)
	}
	actionRt.persistMu.Lock()
	defer actionRt.persistMu.Unlock()
	raw, err := json.Marshal(persistedFailover{1, ruleID, sourcePort, normalizeFailoverSpec(spec)})
	if err != nil {
		return err
	}
	return writeTempFileAtomic(failoverPersistPath(ruleID, sourcePort), ".justforward-runtime-*", raw, 0700, 0600, true)
}

func removePersistedFailoverSpec(ruleID, sourcePort int) {
	if ruleID <= 0 || sourcePort <= 0 {
		return
	}
	actionRt.persistMu.Lock()
	_ = os.Remove(failoverPersistPath(ruleID, sourcePort))
	actionRt.persistMu.Unlock()
}

func loadPersistedFailovers() []persistedFailover {
	actionRt.persistMu.Lock()
	defer actionRt.persistMu.Unlock()
	entries, err := os.ReadDir(persistentFailoverDir)
	if err != nil {
		return nil
	}
	var out []persistedFailover
	for _, e := range entries {
		if _, ok := cutAffix(e.Name(), "failover-", ".json"); !e.IsDir() && ok {
			if raw, err := os.ReadFile(filepath.Join(persistentFailoverDir, e.Name())); err == nil {
				var s persistedFailover
				if json.Unmarshal(raw, &s) == nil {
					s.Spec = normalizeFailoverSpec(s.Spec)
					if s.RuleID > 0 && s.SourcePort > 0 && s.Spec.Enabled && s.Spec.ListenPort > 0 && len(s.Spec.Targets) >= 2 {
						out = append(out, s)
					}
				}
			}
		}
	}
	slices.SortFunc(out, func(a, b persistedFailover) int {
		return cmp.Or(cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.SourcePort, b.SourcePort))
	})
	return out
}

func restorePersistedJustForwardRuntimes(_ Config) {
	for _, cand := range loadPersistedFailovers() {
		if agentShuttingDown.Load() || agentSuperseded.Load() {
			return
		}
		failoverControlMu.Lock()
		startFailoverProxyLocked(cand.RuleID, cand.SourcePort, normalizeFailoverSpec(cand.Spec), nil)
		failoverControlMu.Unlock()
	}
}
