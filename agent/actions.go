package main

import (
	"bytes"
	"cmp"
	"container/list"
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
	desiredActionFailureRetryInterval, desiredRuntimeReadyCacheTTL, currentDesiredActionApplySchema = 30 * time.Second, 2 * time.Second, 3
	desiredGostMainRuntimeScope, desiredGostTunnelRuntimeScope                                      = "gost-main", "gost-tunnel"
	maxActionEpochMapKeys, maxDesiredActionRecordKeys                                               = 8192, 8192
)

type actionHandoffFinalization uint8

const (
	actionHandoffCommit actionHandoffFinalization = iota
	actionHandoffFinish
	actionHandoffRollback
)

type desiredRuntimeReadyCacheEntry struct {
	value     bool
	checkedAt time.Time
}
type actionIngressItem struct {
	job  actionJob
	key  string
	node *list.Element
}
type actionIngressBuffer struct {
	mu    sync.Mutex
	space *sync.Cond
	items list.List
	byKey map[string]*actionIngressItem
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

var (
	desiredActionRecordsMem           = map[string]desiredActionRecord{}
	desiredActionRecordsLoaded        bool
	desiredActionRecordsDirty         atomic.Bool
	desiredActionRecordsRevision      uint64
	desiredActionFlushCh              = make(chan struct{}, 1)
	writeDesiredActionRecordsSnapshot = func(records map[string]desiredActionRecord) error {
		raw, err := json.Marshal(records)
		if err != nil {
			return err
		}
		return writeStateFileAtomic(desiredStateRecordPath, ".desired-records-*", raw, 0644)
	}
	desiredRuntimeReadyMu, actionSerialMu, desiredActionRecordMu, desiredRevisionMu sync.Mutex
	desiredGostRuntimeReadyCache                                                    = map[string]desiredRuntimeReadyCacheEntry{}
	actionSerialLocks                                                               = map[string]*actionSerialLock{}
	desiredLastReceivedRevision, desiredLastAppliedRevision                         int64
	desiredLastReceivedHash, desiredLastAppliedHash                                 string
	desiredLastAppliedAggregate                                                     bool
	staleDesiredStateWakeLastNano                                                   atomic.Int64
	sharedGostRuntimeSyncGate                                                       sync.RWMutex
	actionIngress                                                                   = actionIngressBuffer{byKey: map[string]*actionIngressItem{}}
	actionIngressWakeCh, actionWorkerScaleCh, actionWorkerStopCh                    = make(chan struct{}, 1), make(chan struct{}, 1), make(chan struct{})
	actionWorkerStopMu, managedConfigMutationMu, persistentRuntimeMu                sync.Mutex
	actionWorkerInFlightWG                                                          sync.WaitGroup
	managedRuntimeConfigDir, managedRealmConfigDir                                  = "/etc/justforward/runtime", "/etc/justforward/realm"
	managedConfigAllowedRoots                                                       = []string{managedRuntimeConfigDir, managedRealmConfigDir}
	managedConfigGeneration                                                         atomic.Uint64
	managedConfigCurrentGeneration                                                  = map[string]uint64{}
	persistentRuntimeDir, persistentFailoverDir                                     = "/var/lib/justforward-agent", "/var/lib/justforward-agent/failover"
)

func wakeHeartbeatForStaleDesiredState() bool {
	now := time.Now().UnixNano()
	for {
		last := staleDesiredStateWakeLastNano.Load()
		if last > 0 && now-last < int64(5*time.Second) {
			return false
		}
		if staleDesiredStateWakeLastNano.CompareAndSwap(last, now) {
			wakeHeartbeat()
			return true
		}
	}
}
func desiredStateRevisionIsStale(state *desiredState) (stale bool) {
	if state == nil {
		return true
	}
	withLock(&desiredRevisionMu, func() {
		stale = desiredLastReceivedRevision > 0 && (state.ConfigRevision == 0 || state.ConfigRevision < desiredLastReceivedRevision)
	})
	return stale
}
func desiredRevisionSnapshot() (rr, ar int64, rh, ah string) {
	withLock(&desiredRevisionMu, func() {
		rr, ar, rh, ah = desiredLastReceivedRevision, desiredLastAppliedRevision, desiredLastReceivedHash, desiredLastAppliedHash
	})
	return
}
func rememberDesiredActionApplied(a action) {
	doIf(a.ConfigRevision > 0, func() {
		withLock(&desiredRevisionMu, func() {
			if a.ConfigRevision > desiredLastAppliedRevision || (a.ConfigRevision == desiredLastAppliedRevision && !desiredLastAppliedAggregate) {
				desiredLastAppliedRevision, desiredLastAppliedHash, desiredLastAppliedAggregate = a.ConfigRevision, strings.TrimSpace(a.ConfigHash), false
			}
		})
	})
}
func (b *actionIngressBuffer) push(job actionJob) (int, *actionJob) {
	key := actionQueueKey(job.action)
	b.mu.Lock()
	defer b.mu.Unlock()
	doIf(b.byKey == nil, func() { b.byKey = map[string]*actionIngressItem{} })
	doIf(b.space == nil, func() { b.space = sync.NewCond(&b.mu) })
	for b.items.Len() >= actionQueueCapacity && (key == "" || b.byKey[key] == nil) {
		b.space.Wait()
	}
	var replaced *actionJob
	if cur := b.byKey[key]; key != "" && cur != nil {
		if compareActionGeneration(job.action, cur.job.action) < 0 {
			return b.items.Len(), &job
		}
		b.items.Remove(cur.node)
		old := cur.job
		replaced = &old
	}
	item := &actionIngressItem{job: job, key: key}
	item.node = b.items.PushBack(item)
	doIf(key != "", func() { b.byKey[key] = item })
	return b.items.Len(), replaced
}
func (b *actionIngressBuffer) pop() (actionJob, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	front := b.items.Front()
	if front == nil {
		return actionJob{}, false
	}
	item := b.items.Remove(front).(*actionIngressItem)
	doIf(item.key != "", func() { delete(b.byKey, item.key) })
	doIf(b.space != nil, func() { b.space.Signal() })
	return item.job, true
}
func (b *actionIngressBuffer) len() (n int) { withLock(&b.mu, func() { n = b.items.Len() }); return n }
func (b *actionIngressBuffer) reset() []actionJob {
	b.mu.Lock()
	defer b.mu.Unlock()
	pending := make([]actionJob, 0, b.items.Len())
	for n := b.items.Front(); n != nil; n = n.Next() {
		pending = append(pending, n.Value.(*actionIngressItem).job)
	}
	b.items.Init()
	b.byKey = map[string]*actionIngressItem{}
	doIf(b.space != nil, func() { b.space.Broadcast() })
	return pending
}

func reserveQueuedAction(a action) bool {
	if key := actionQueueKey(a); key != "" && a.IssuedAt > 0 {
		ok := true
		withLock(&queuedActionMu, func() {
			if existing, exists := queuedActionKeys[key]; !exists {
				delete(queuedActionConfigRevision, key)
			} else if compareActionGeneration(a, action{IssuedAt: existing, ConfigRevision: queuedActionConfigRevision[key]}) <= 0 {
				ok = false
				return
			}
			queuedActionKeys[key], queuedActionConfigRevision[key] = a.IssuedAt, a.ConfigRevision
		})
		return ok
	}
	return true
}
func enqueueAction(cfg Config, a action) <-chan struct{} {
	done := make(chan struct{})
	if isOlderAction(a, true) || !reserveQueuedAction(a) {
		close(done)
		return done
	}
	atomic.AddInt64(&actionPendingCount, 1)
	runtimeActionEpoch.Add(1)
	enqueueActionJob(actionJob{cfg: cfg, action: a, previousRuntime: captureLocalActionRuntimeSnapshot(a), done: done})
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
	stale := false
	withLock(&desiredRevisionMu, func() {
		stale = desiredLastReceivedRevision > 0 && (state.ConfigRevision == 0 || state.ConfigRevision < desiredLastReceivedRevision)
		if h := strings.TrimSpace(state.ConfigHash); !stale && (state.ConfigRevision > desiredLastReceivedRevision || (state.ConfigRevision == desiredLastReceivedRevision && h != "" && h != desiredLastReceivedHash)) {
			desiredLastReceivedRevision, desiredLastReceivedHash = state.ConfigRevision, h
		}
	})
	if stale {
		wakeHeartbeatForStaleDesiredState()
		return nil
	}
	kernelSnap := newKernelForwardSnapshot()
	primeDesiredRuntimeReadyCacheForActions(state.Actions)
	desiredProbePorts := make(map[int]bool)
	desiredExitRuleIDs := make(map[int]bool)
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
	if reconcileJustForwardTunnelProbes(desiredProbePorts) || reconcileJustForwardExitRules(desiredExitRuleIDs) {
		reconcileHostFirewallPortsIfChanged()
	}
	done, seen, pendingJobs := make([]<-chan struct{}, 0, len(state.Actions)), make(map[string]bool, len(state.Actions)), make([]actionJob, 0, len(state.Actions))
	var adoptedReports []action
	withLock(&desiredActionRecordMu, func() {
		ensureDesiredActionRecordsLoadedLocked()
		records := maps.Clone(desiredActionRecordsMem)
		for _, a := range state.Actions {
			doIf(a.IssuedAt <= 0, func() { a.IssuedAt = state.IssuedAt })
			isOlderAction(a, true)
			key := desiredActionKey(a)
			if key == "" {
				ch := make(chan struct{})
				pendingJobs, done = append(pendingJobs, actionJob{cfg: cfg, action: a, previousRuntime: captureLocalActionRuntimeSnapshot(a), done: ch}), append(done, ch)
				continue
			}
			sig := desiredActionSignature(a)
			rec, hasRec := records[key]
			seen[key] = true
			if desiredActionRecordMatches(rec, hasRec, sig) {
				if rec.Success {
					consistent := true
					if actionRequiresKernelForwardConsistency(a) {
						consistent = kernelSnap.desiredActionConsistent(a)
					} else if strings.TrimSpace(a.StatusType) == "runtime" {
						consistent = !a.ForceRuntimeSync && runtimeActionReady(a)
					} else if strings.TrimSpace(a.Op) == "apply" {
						consistent = canAdoptDesiredAction(a)
					}
					if consistent {
						doIf(strings.TrimSpace(a.Op) == "apply" && a.ReportStatus != nil && *a.ReportStatus && strings.TrimSpace(a.StatusType) != "runtime" && shouldReportActionStatus(a), func() {
							writeState(a)
							adoptedReports = append(adoptedReports, a)
						})
						continue
					}
					delete(records, key)
				} else if time.Since(time.Unix(rec.UpdatedAt, 0)) < desiredActionFailureRetryInterval {
					continue
				}
			}
			if !hasRec && canAdoptDesiredAction(a) {
				records[key] = desiredActionRecord{Signature: sig, Success: true, UpdatedAt: time.Now().Unix(), ApplySchema: currentDesiredActionApplySchema}
				rememberDesiredActionApplied(a)
				doIf(strings.TrimSpace(a.StatusType) != "runtime" && shouldReportActionStatus(a), func() {
					writeState(a)
					adoptedReports = append(adoptedReports, a)
				})
				continue
			}
			if isOlderAction(a, true) || !reserveQueuedAction(a) {
				continue
			}
			ch := make(chan struct{})
			pendingJobs, done = append(pendingJobs, actionJob{cfg: cfg, action: a, previousRuntime: captureLocalActionRuntimeSnapshot(a), done: ch, desiredKey: key, desiredSignature: sig}), append(done, ch)
		}
		maps.DeleteFunc(records, func(k string, _ desiredActionRecord) bool { return !seen[k] })
		desiredActionRecordsMem, desiredActionRecordsLoaded = records, true
		desiredActionRecordsRevision++
		desiredActionRecordsDirty.Store(true)
		signalChan(desiredActionFlushCh)
	})
	pendingJobs = prepareDesiredActionJobsWithOwnerResolver(pendingJobs, localForwardTypeForAction)
	doIf(len(adoptedReports) > 0, func() {
		go each(adoptedReports, func(a action) { reportActionStatus(cfg, a, true, "local runtime already matches desired state") })
	})
	for _, job := range pendingJobs {
		if isOlderAction(job.action, true) {
			releaseQueuedAction(job.action)
			finishActionJobOutcome(job, false)
		} else if job.desiredKey == "" && !reserveQueuedAction(job.action) {
			finishActionJobOutcome(job, false)
		} else {
			atomic.AddInt64(&actionPendingCount, 1)
			runtimeActionEpoch.Add(1)
			enqueueActionJob(job)
		}
	}
	snap := *state
	snap.Actions = slices.Clone(state.Actions)
	markApplied := func() {
		if snap.ConfigRevision < 0 || strings.TrimSpace(snap.ConfigHash) == "" {
			return
		}
		allOK := false
		withLock(&desiredActionRecordMu, func() {
			ensureDesiredActionRecordsLoadedLocked()
			allOK = !slices.ContainsFunc(snap.Actions, func(a action) bool {
				k := desiredActionKey(a)
				rec, ok := desiredActionRecordsMem[k]
				return k == "" || !rec.Success || !desiredActionRecordMatches(rec, ok, desiredActionSignature(a))
			})
		})
		doIf(allOK, func() {
			withLock(&desiredRevisionMu, func() {
				doIf(snap.ConfigRevision >= desiredLastAppliedRevision, func() {
					desiredLastAppliedRevision, desiredLastAppliedHash, desiredLastAppliedAggregate = snap.ConfigRevision, strings.TrimSpace(snap.ConfigHash), true
				})
			})
		})
	}
	if len(done) == 0 {
		markApplied()
	} else {
		go func() {
			each(done, func(ch <-chan struct{}) { doIf(ch != nil, func() { <-ch }) })
			markApplied()
		}()
	}
	return done
}

func desiredActionKey(a action) string {
	st := strings.TrimSpace(a.StatusType)
	if st == "" {
		st = mapBool(a.RuleID > 0, "rule", mapBool(a.TunnelID > 0, "tunnel", ""))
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
func canAdoptDesiredAction(a action) bool {
	if strings.TrimSpace(a.Op) != "apply" || strings.TrimSpace(a.StatusType) == "runtime" || a.SourcePort <= 0 {
		return false
	}
	port := strconv.Itoa(a.SourcePort)
	if strings.TrimSpace(a.StatusType) == "tunnel" || (a.TunnelID > 0 && a.RuleID <= 0) {
		lt := strings.TrimSpace(readTunnelForwardTypeByPort(port))
		return readTunnelIDByPort(port) == a.TunnelID && lt != "" && lt == strings.TrimSpace(a.ForwardType) && desiredActionLocalRuntimeReady(a)
	}
	if strings.EqualFold(strings.TrimSpace(a.ForwardType), "justforward") && a.RuleID >= jfExitRuleIDBit {
		return desiredActionLocalRuntimeReady(a)
	}
	lt := readRuleTunnelIDByPort(port)
	lrid := readRuleIDByPort(port)
	if lrid == a.RuleID {
		return (lt <= 0 || lt == a.TunnelID) && desiredActionForwardTypeCompatible(readForwardTypeByPort(port), a) && desiredActionLocalRuntimeReady(a)
	}
	// When a non-overlapping protocol rule (e.g. TCP vs UDP) shares the same
	// listen port, adopt this rule if its own protocol runtime is already ready
	// instead of ping-pong killing the sibling protocol on every heartbeat.
	if lrid > 0 && lrid != a.RuleID {
		if _, _, lp, hasLocal := readTargetInfo(port); hasLocal && !runtimeProtocolsOverlap(lp, a.Protocol) {
			return desiredActionLocalRuntimeReady(a)
		}
	}
	return false
}
func desiredActionLocalRuntimeReady(a action) bool {
	if a.Failover != nil && a.Failover.Enabled && !isFailoverProxyReady(a.RuleID, a.SourcePort, *a.Failover) {
		return false
	}
	lp, ft := effectiveActionListenPort(a), strings.TrimSpace(a.ForwardType)
	switch ft {
	case "realm", "socat":
		r := readLocalRuntimeReadinessCached()
		return managedRuleServiceListenReady(ft, lp, a.Protocol, &r)
	case "iptables", "nftables":
		return newKernelForwardSnapshot().actionApplyReady(a)
	case "guard":
		r := readLocalRuntimeReadinessCached()
		return protocolGuardRuleStateReady(localRuleState{Port: strconv.Itoa(a.SourcePort), RuleID: a.RuleID, ForwardType: "guard", Protocol: a.Protocol}, &r)
	case "justforward":
		return isJustForwardActionReady(a)
	case "justforward-tunnel-probe":
		return isJustForwardTunnelProbeListening(a.SourcePort)
	case "gost", "gost-tunnel", "gost-tunnel-exit", "gost-tunnel-hop":
		return desiredGostRuntimeReady(lp, a.Protocol, a.ForwardType)
	default:
		return a.KnownRunning
	}
}
func desiredGostRuntimeScope(ft string) string {
	return mapBool(slices.Contains([]string{"gost-tunnel", "gost-tunnel-exit", "gost-tunnel-hop"}, strings.TrimSpace(ft)), desiredGostTunnelRuntimeScope, desiredGostMainRuntimeScope)
}
func gostRuntimeListenProtocol(ft, proto string) string {
	np := normalizeRuntimeProtocol(proto)
	if slices.Contains([]string{"gost-tunnel-exit", "gost-tunnel-hop"}, strings.TrimSpace(ft)) {
		return mapBool(np == "udp", "udp", "tcp")
	}
	return np
}
func desiredGostReadyCacheKey(scope string, port int, proto string) string {
	return fmt.Sprintf("%s:%d:%s", scope, port, normalizeRuntimeProtocol(proto))
}
func desiredGostRuntimeReady(port int, proto, ft string) bool {
	if port <= 0 {
		return false
	}
	p, scope := gostRuntimeListenProtocol(ft, proto), desiredGostRuntimeScope(ft)
	key, now := desiredGostReadyCacheKey(scope, port, p), time.Now()
	var hit, val bool
	withLock(&desiredRuntimeReadyMu, func() {
		if e, ok := desiredGostRuntimeReadyCache[key]; ok && now.Sub(e.checkedAt) <= desiredRuntimeReadyCacheTTL {
			hit, val = true, e.value
		}
	})
	if hit {
		return val
	}
	r := readLocalRuntimeReadinessCached()
	val = r.gostReadyForPortInScope(port, p, scope)
	withLock(&desiredRuntimeReadyMu, func() {
		desiredGostRuntimeReadyCache[key] = desiredRuntimeReadyCacheEntry{val, now}
		doIf(len(desiredGostRuntimeReadyCache) > 2048, func() {
			maps.DeleteFunc(desiredGostRuntimeReadyCache, func(_ string, e desiredRuntimeReadyCacheEntry) bool {
				return now.Sub(e.checkedAt) > desiredRuntimeReadyCacheTTL
			})
		})
	})
	return val
}
func primeDesiredRuntimeReadyCacheForActions(actions []action) {
	type pk struct {
		port         int
		proto, scope string
	}
	var need []pk
	seen, now := map[string]bool{}, time.Now()
	withLock(&desiredRuntimeReadyMu, func() {
		for _, a := range actions {
			if lp, ft := effectiveActionListenPort(a), strings.TrimSpace(a.ForwardType); lp > 0 && slices.Contains([]string{"gost", "gost-tunnel", "gost-tunnel-exit", "gost-tunnel-hop", "guard"}, ft) {
				p, sc := gostRuntimeListenProtocol(ft, a.Protocol), desiredGostRuntimeScope(ft)
				k := desiredGostReadyCacheKey(sc, lp, p)
				if e, ok := desiredGostRuntimeReadyCache[k]; !seen[k] && (!ok || now.Sub(e.checkedAt) > desiredRuntimeReadyCacheTTL) {
					seen[k], need = true, append(need, pk{lp, p, sc})
				}
			}
		}
	})
	if len(need) == 0 {
		return
	}
	r, now := readLocalRuntimeReadinessCached(), time.Now()
	withLock(&desiredRuntimeReadyMu, func() {
		if len(desiredGostRuntimeReadyCache) >= 1024 {
			for k, e := range desiredGostRuntimeReadyCache {
				if now.Sub(e.checkedAt) > desiredRuntimeReadyCacheTTL {
					delete(desiredGostRuntimeReadyCache, k)
				}
			}
			if len(desiredGostRuntimeReadyCache) >= 4096 {
				clear(desiredGostRuntimeReadyCache)
			}
		}
		each(need, func(k pk) {
			desiredGostRuntimeReadyCache[desiredGostReadyCacheKey(k.scope, k.port, k.proto)] = desiredRuntimeReadyCacheEntry{r.gostReadyForPortInScope(k.port, k.proto, k.scope), now}
		})
	})
}

func ensureDesiredActionRecordsLoadedLocked() {
	doIf(!desiredActionRecordsLoaded, func() {
		records := map[string]desiredActionRecord{}
		if raw, err := os.ReadFile(desiredStateRecordPath); err == nil && len(raw) > 0 {
			_ = json.Unmarshal(raw, &records)
		}
		desiredActionRecordsMem, desiredActionRecordsLoaded = records, true
	})
}
func flushDesiredActionRecordsOnce() {
	if agentShuttingDown.Load() || agentSuperseded.Load() {
		return
	}
	var rev uint64
	var snap map[string]desiredActionRecord
	withLock(&desiredActionRecordMu, func() {
		ensureDesiredActionRecordsLoadedLocked()
		doIf(desiredActionRecordsDirty.Load(), func() { rev, snap = desiredActionRecordsRevision, maps.Clone(desiredActionRecordsMem) })
	})
	if snap == nil {
		return
	}
	err := writeDesiredActionRecordsSnapshot(snap)
	still := false
	withLock(&desiredActionRecordMu, func() {
		doIf(err == nil && desiredActionRecordsRevision == rev, func() { desiredActionRecordsDirty.Store(false) })
		still = desiredActionRecordsDirty.Load()
	})
	doIf(err != nil, func() {
		logRateLimited("desired-state-record-flush", agentReportLogInterval, "desired state record flush failed: %v", err)
	})
	doIf(still, func() { signalChan(desiredActionFlushCh) })
}
func runDesiredActionRecordsFlusherLoop() {
	tk := time.NewTicker(5 * time.Second)
	defer tk.Stop()
	for !agentShuttingDown.Load() && !agentSuperseded.Load() {
		select {
		case <-desiredActionFlushCh:
			if agentShuttingDown.Load() || agentSuperseded.Load() {
				return
			}
			tm := time.NewTimer(250 * time.Millisecond)
			<-tm.C
		case <-tk.C:
		}
		if agentShuttingDown.Load() || agentSuperseded.Load() {
			return
		}
		flushDesiredActionRecordsOnce()
	}
}
func startDesiredActionRecordsFlusher() {
	go runDesiredActionRecordsFlusherLoop()
}
func rememberDesiredActionResult(key, sig string, ok bool) {
	withLock(&desiredActionRecordMu, func() {
		ensureDesiredActionRecordsLoadedLocked()
		rec := desiredActionRecord{Signature: sig, Success: ok, UpdatedAt: time.Now().Unix(), ApplySchema: currentDesiredActionApplySchema}
		if prev, exists := desiredActionRecordsMem[key]; !ok {
			rec.Failures = mapBool(desiredActionRecordMatches(prev, exists, sig) && !prev.Success, min(prev.Failures+1, 1000000), 1)
		}
		if _, exists := desiredActionRecordsMem[key]; !exists && len(desiredActionRecordsMem) >= maxDesiredActionRecordKeys {
			target := maxDesiredActionRecordKeys - max(maxDesiredActionRecordKeys/8, 1)
			drop := len(desiredActionRecordsMem) - target
			if drop > 0 {
				allKeys := slices.Collect(maps.Keys(desiredActionRecordsMem))
				slices.SortFunc(allKeys, func(x, y string) int {
					return cmp.Compare(desiredActionRecordsMem[x].UpdatedAt, desiredActionRecordsMem[y].UpdatedAt)
				})
				for _, ek := range allKeys[:min(drop, len(allKeys))] {
					delete(desiredActionRecordsMem, ek)
				}
			}
		}
		desiredActionRecordsMem[key] = rec
		desiredActionRecordsRevision++
		desiredActionRecordsDirty.Store(true)
		signalChan(desiredActionFlushCh)
	})
}
func resetDesiredActionRecordsAfterAgentUpgrade() {
	withLock(&desiredActionRecordMu, func() {
		_ = os.MkdirAll(agentStateDir, 0755)
		raw, err := os.ReadFile(desiredStateVersionPath)
		prev := strings.TrimSpace(string(raw))
		if prev != "" && prev != Version {
			ensureDesiredActionRecordsLoadedLocked()
			for k, r := range desiredActionRecordsMem {
				doIf(!r.Success, func() {
					delete(desiredActionRecordsMem, k)
					desiredActionRecordsRevision++
					desiredActionRecordsDirty.Store(true)
				})
			}
			doIf(desiredActionRecordsDirty.Load(), func() { signalChan(desiredActionFlushCh) })
		}
		if err != nil || prev != Version {
			_ = writeStateFileAtomic(desiredStateVersionPath, ".desired-version-*", []byte(Version+"\n"), 0644)
		}
	})
}

// Action Worker Pool, Handoff & Serial Locks.
func enqueueActionJob(job actionJob) {
	doIf(job.enqueuedAt.IsZero(), func() { job.enqueuedAt = time.Now() })
	if job.protectedPort == "" {
		if p := actionProtectedPort(job.action); p != "" {
			withLock(&protectedActionPortMu, func() { protectedActionPorts[p]++ })
			job.protectedPort = p
		}
	}
	if _, replaced := actionIngress.push(job); replaced != nil {
		finishActionJobOutcome(*replaced, true)
	}
	signalChan(actionIngressWakeCh)
	signalChan(actionWorkerScaleCh)
}
func stopActionWorkersAndWait(timeout time.Duration) bool {
	withLock(&actionWorkerStopMu, func() { doIf(!isChannelClosed(actionWorkerStopCh), func() { close(actionWorkerStopCh) }) })
	signalChan(actionIngressWakeCh)
	signalChan(actionWorkerScaleCh)
	done := make(chan struct{})
	go func() { actionWorkerInFlightWG.Wait(); close(done) }()
	return waitSignalOrTimeoutBool(done, timeout)
}
func actionWorker() {
	var stopCh chan struct{}
	withLock(&actionWorkerStopMu, func() { stopCh = actionWorkerStopCh })
	spawn := func(n int) {
		for range n {
			go actionWorkerLoop(int(atomic.AddInt64(&actionWorkerStartedCount, 1)), stopCh)
		}
	}
	go func() {
		for !agentShuttingDown.Load() {
			job, ok := actionIngress.pop()
			if !ok {
				select {
				case <-stopCh:
					return
				case <-actionIngressWakeCh:
					continue
				}
			}
			if isOlderAction(job.action, false) || agentShuttingDown.Load() {
				finishActionJobOutcome(job, true)
				continue
			}
			select {
			case actionQueue <- job:
			case <-stopCh:
				finishActionJobOutcome(job, true)
				return
			}
		}
	}()
	spawn(min(max(actionWorkerBaseConcurrency, 1), actionWorkerConcurrency))
	go func() {
		for {
			select {
			case <-stopCh:
				return
			case _, ok := <-actionWorkerScaleCh:
				if !ok || agentShuttingDown.Load() {
					return
				}
			}
			if pending, started := atomic.LoadInt64(&actionPendingCount), atomic.LoadInt64(&actionWorkerStartedCount); pending > started && started < int64(actionWorkerConcurrency) {
				spawn(int(min(max(pending, int64(actionWorkerBaseConcurrency)), int64(actionWorkerConcurrency)) - started))
			}
		}
	}()
}
func finishActionJobOutcome(job actionJob, releasePending bool) {
	finalize := func() {
		job.result.complete(resolveFinalActionJobOutcome(job))
		doIf(job.done != nil, func() { close(job.done) })
		if !releasePending {
			return
		}
		if p := strings.TrimSpace(job.protectedPort); p != "" {
			withLock(&protectedActionPortMu, func() {
				if protectedActionPorts[p] <= 1 {
					delete(protectedActionPorts, p)
				} else {
					protectedActionPorts[p]--
				}
			})
		}
		releaseQueuedAction(job.action)
		doIf(atomic.AddInt64(&actionPendingCount, -1) == 0, wakeHeartbeat)
	}
	if !job.resultReady && (len(job.prerequisites) > 0 || len(job.resultPrereqs) > 0) {
		go finalize()
	} else {
		finalize()
	}
}
func resolveFinalActionJobOutcome(job actionJob) bool {
	prereqsOK := true
	each(job.prerequisites, func(ch <-chan struct{}) { doIf(ch != nil, func() { <-ch }) })
	each(job.resultPrereqs, func(p *actionJobResult) { prereqsOK = p.wait() && prereqsOK })
	ok := (job.resultReady && job.resultOK && prereqsOK) || (!job.resultReady && prereqsOK && !isOlderAction(job.action, false) && sharedRuntimeOwnerForAction(job.action) != "" && desiredActionLocalRuntimeReady(job.action))
	stopped := false
	withLock(&actionWorkerStopMu, func() { stopped = isChannelClosed(actionWorkerStopCh) })
	depOK := ok || (!job.resultReady && prereqsOK && (isOlderAction(job.action, false) || agentShuttingDown.Load() || agentSuperseded.Load() || stopped))
	each(job.resultPrereqs, func(p *actionJobResult) { p.resolveDependent(depOK) })
	doIf(job.previousRuntime.handoffState != nil && !job.action.HandoffOnly, func() {
		finalizeActionHandoffState(job.action, job.previousRuntime.handoffState, mapBool(ok, actionHandoffCommit, actionHandoffRollback))
	})
	return ok
}
func finalizeActionHandoffState(guard action, state *actionHandoffState, fin actionHandoffFinalization) bool {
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
	switch fin {
	case actionHandoffCommit:
		state.runCommit()
	case actionHandoffFinish:
		state.finish()
	case actionHandoffRollback:
		state.runRollback()
	}
	return true
}
func actionWorkerLoop(workerID int, stopCh <-chan struct{}) {
	for {
		select {
		case <-stopCh:
			return
		case job, ok := <-actionQueue:
			if !ok {
				return
			}
			if agentShuttingDown.Load() || agentSuperseded.Load() {
				finishActionJobOutcome(job, true)
				return
			}
			actionWorkerInFlightWG.Add(1)
			runActionWorkerJob(workerID, job)
			actionWorkerInFlightWG.Done()
		}
	}
}
func runActionWorkerJob(workerID int, job actionJob) {
	defer func() { finishActionJobOutcome(job, true) }()
	if agentShuttingDown.Load() || agentSuperseded.Load() || isOlderAction(job.action, false) {
		return
	}
	each(job.prerequisites, func(ch <-chan struct{}) { doIf(ch != nil, func() { <-ch }) })
	prereqsOK := true
	each(job.resultPrereqs, func(r *actionJobResult) { prereqsOK = r.wait() && prereqsOK })
	if !prereqsOK || agentShuttingDown.Load() || agentSuperseded.Load() || isOlderAction(job.action, false) {
		return
	}
	var releaseGate func()
	if strings.TrimSpace(job.action.StatusType) == "runtime" && strings.TrimSpace(job.action.ForwardType) == "gost-runtime-sync" {
		sharedGostRuntimeSyncGate.Lock()
		releaseGate = sharedGostRuntimeSyncGate.Unlock
	} else if strings.TrimSpace(job.action.StatusType) != "runtime" && sharedRuntimeOwnerForAction(job.action) == "gost-runtime-sync" {
		sharedGostRuntimeSyncGate.RLock()
		releaseGate = sharedGostRuntimeSyncGate.RUnlock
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
	started := time.Now()
	ok := handleActionJobWithRuntimeSnapshot(job.cfg, job.action, releaseGate, &job.previousRuntime, job.result)
	job.resultOK, job.resultReady = ok, true
	doIf(ok, func() { rememberDesiredActionApplied(job.action) })
	doIf(!ok && !agentSuperseded.Load(), func() {
		logRateLimited("action-handle-failed:"+actionQueueKey(job.action), agentReportLogInterval, "action handle failed worker=%d dur=%s %s", workerID, time.Since(started).Round(time.Millisecond), actionLogSummary(job.action))
	})
	doIf(job.desiredKey != "" && job.desiredSignature != "", func() { rememberDesiredActionResult(job.desiredKey, job.desiredSignature, ok) })
}
func isSharedRuntimeSyncAction(a action) bool {
	ft := strings.TrimSpace(a.ForwardType)
	return strings.TrimSpace(a.StatusType) == "runtime" && (ft == "gost-runtime-sync" || ft == "realm-tunnel-sync")
}
func prepareDesiredActionJobsWithOwnerResolver(jobs []actionJob, resolveOwner func(action) string) []actionJob {
	if len(jobs) < 2 {
		return jobs
	}
	sharedJobs, remJobs := make([]actionJob, 0, 2), make([]actionJob, 0, len(jobs))
	for _, j := range jobs {
		if isSharedRuntimeSyncAction(j.action) {
			doIf(j.result == nil, func() { j.result = newActionJobResult() })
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
	addTrans := func(from, to string) {
		doIf(transitions[from] == nil, func() { transitions[from] = map[string]bool{} })
		transitions[from][to] = true
	}
	for i := range remJobs {
		pft := strings.TrimSpace(remJobs[i].previousRuntime.forwardType)
		doIf(pft == "" && resolveOwner != nil, func() { pft = resolveOwner(remJobs[i].action) })
		prevFTs[i], needsHandoff[i] = pft, actionJobNeedsPreRuntimeHandoffWithListenerProbe(remJobs[i], probe)
		if po, do := sharedRuntimeOwnerForForwardType(pft), sharedRuntimeOwnerForAction(remJobs[i].action); needsHandoff[i] && po != "" && do != "" && po != do {
			addTrans(po, do)
		}
	}
	var handoffJobs []actionJob
	for i := range remJobs {
		j := &remJobs[i]
		var rel []int
		for ri := range sharedJobs {
			rt := strings.TrimSpace(sharedJobs[ri].action.ForwardType)
			jft := strings.TrimSpace(j.action.ForwardType)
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
			j.prerequisites, j.resultPrereqs = appendIf(j.prerequisites, rt.done != nil, rt.done), append(j.resultPrereqs, rt.result)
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
		res.setFinalizers(nil, func() { finalizeActionHandoffState(hg, hs, actionHandoffRollback) })
	}
	linkSharedRuntimeTransitions(sharedJobs, transitions)
	return slices.Concat(handoffJobs, sharedJobs, remJobs)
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
	if gi, gOK := idx["gost-runtime-sync"]; gOK {
		if ri, rOK := idx["realm-tunnel-sync"]; rOK {
			gRaw, ok1 := decodeCfg(rtJobs[gi].action, "justforward-tunnel-runtime", "/tunnel-gost.json")
			rRaw, ok2 := decodeCfg(rtJobs[ri].action, "justforward-realm-tunnel-exit", "/tunnel-exit.toml")
			var gDoc struct {
				Services []json.RawMessage `json:"services"`
			}
			if ok1 && ok2 && json.Unmarshal(gRaw, &gDoc) == nil {
				if gAct, rAct := len(gDoc.Services) > 0, strings.Contains(string(rRaw), "[[endpoints]]"); gAct != rAct {
					stopO, startO := mapBool(gAct, "realm-tunnel-sync", "gost-runtime-sync"), mapBool(gAct, "gost-runtime-sync", "realm-tunnel-sync")
					doIf(!transitions[startO][stopO], func() {
						doIf(transitions[stopO] == nil, func() { transitions[stopO] = map[string]bool{} })
						transitions[stopO][startO] = true
					})
				}
			}
		}
	}
	for po, dos := range transitions {
		if pi, ok := idx[po]; ok {
			for do := range dos {
				if di, ok := idx[do]; ok && di != pi && !transitions[do][po] {
					pj, dj := &rtJobs[pi], &rtJobs[di]
					dj.prerequisites = appendIf(dj.prerequisites, pj.done != nil && !slices.Contains(dj.prerequisites, pj.done), pj.done)
					doIf(pj.result != nil && !slices.Contains(dj.resultPrereqs, pj.result), func() {
						dj.resultPrereqs = append(dj.resultPrereqs, pj.result)
						pj.result.addDependent()
					})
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
		prev = captureLocalActionRuntimeSnapshot(a)
		if !prev.valid {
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
		af := strings.TrimSpace(a.ForwardType)
		if sharedRuntimeOwnerForAction(a) != "" || af == "justforward" || af == "justforward-tunnel-probe" {
			return checkGost()
		}
		return ft
	}
	if ft != strings.TrimSpace(a.ForwardType) || desiredActionLocalRuntimeReady(a) {
		return ft
	}
	return mapBool(checkGost() != "", "gost", ft)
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
	return mapBool(slices.Contains([]string{"gost", "gost-tunnel", "gost-tunnel-exit", "gost-tunnel-hop"}, strings.TrimSpace(ft)), "gost-runtime-sync", "")
}
func sharedRuntimeOwnerForAction(a action) string {
	return sharedRuntimeOwnerForForwardType(mapBool(strings.TrimSpace(a.ForwardType) == "guard", a.RuntimeBackendForwardType, a.ForwardType))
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
	keys := appendIf(make([]string, 0, 3), a.RuleID > 0, fmt.Sprintf("rule:%d", a.RuleID))
	keys = appendIf(keys, a.RuleID <= 0 && a.TunnelID > 0, fmt.Sprintf("tunnel:%d", a.TunnelID))
	keys = appendIf(keys, validActionPort(a.SourcePort), fmt.Sprintf("port:%d", a.SourcePort))
	keys = append(keys, accessLimitActionSerialKeys(a)...)
	slices.Sort(keys)
	return keys
}
func acquireActionSerialLocks(keys []string) func() {
	norm := make([]string, 0, len(keys))
	each(keys, func(k string) { norm = appendIf(norm, strings.TrimSpace(k) != "", strings.TrimSpace(k)) })
	slices.Sort(norm)
	uniq := slices.Compact(norm)
	if len(uniq) == 0 {
		return nil
	}
	unlocks := make([]func(), len(uniq))
	for i, key := range uniq {
		k := key
		var lk *actionSerialLock
		withLock(&actionSerialMu, func() {
			if lk = actionSerialLocks[k]; lk == nil {
				lk = &actionSerialLock{}
				actionSerialLocks[k] = lk
			}
			lk.refs++
		})
		lk.mu.Lock()
		unlocks[i] = func() {
			lk.mu.Unlock()
			withLock(&actionSerialMu, func() {
				if lk.refs--; lk.refs <= 0 {
					delete(actionSerialLocks, k)
				}
			})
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
	return mapBool(validActionPort(a.SourcePort) && strings.TrimSpace(a.StatusType) != "runtime", actionPortProtocolKey(a.SourcePort, a.Protocol), "")
}
func snapshotProtectedActionPorts() (ports map[string]bool) {
	withLock(&protectedActionPortMu, func() {
		if len(protectedActionPorts) > 0 {
			ports = make(map[string]bool, len(protectedActionPorts))
			for p := range protectedActionPorts {
				ports[p] = true
			}
		}
	})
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
		st = mapBool(a.RuleID > 0, "rule", mapBool(a.TunnelID > 0, "tunnel", ""))
	}
	if st == "runtime" {
		return []string{"runtime:" + runtimeActionKey(a)}
	}
	var keys []string
	if st == "tunnel" && a.TunnelID > 0 {
		keys = appendIf(append(keys, fmt.Sprintf("tunnel:%d:%d", a.TunnelID, a.SourcePort)), !isRm, fmt.Sprintf("tunnel:%d", a.TunnelID))
	}
	if a.RuleID > 0 {
		keys = appendIf(append(keys, fmt.Sprintf("rule:%d:%d:%d", a.RuleID, a.TunnelID, a.SourcePort), fmt.Sprintf("rule:%d:%d", a.RuleID, a.SourcePort)), !isRm, fmt.Sprintf("rule:%d", a.RuleID))
	}
	doIf(validActionPort(a.SourcePort), func() {
		each(runtimeProtocols(a.Protocol), func(p string) { keys = append(keys, fmt.Sprintf("port:%d:%s", a.SourcePort, p)) })
	})
	return keys
}
func isOlderAction(a action, remember bool) bool {
	keys := actionStaleKeys(a)
	if a.IssuedAt <= 0 || len(keys) == 0 {
		return false
	}
	var latest action
	latestSet := false
	withLock(&actionEpochMu, func() {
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
					var at time.Time
					if v > 1_000_000_000_000 {
						at = time.UnixMilli(v)
					} else if v > 0 {
						at = time.Unix(v, 0)
					}
					if at.IsZero() || now.Sub(at) > 24*time.Hour {
						delete(latestActionIssuedAt, k)
						delete(latestActionConfigRevision, k)
					}
				}
				if len(latestActionIssuedAt)+newKeys > maxActionEpochMapKeys {
					target := max(maxActionEpochMapKeys-max(maxActionEpochMapKeys/8, newKeys), 0)
					drop := len(latestActionIssuedAt) - target
					if drop > 0 {
						allKeys := slices.Collect(maps.Keys(latestActionIssuedAt))
						slices.SortFunc(allKeys, func(x, y string) int {
							return cmp.Compare(latestActionIssuedAt[x], latestActionIssuedAt[y])
						})
						for _, ek := range allKeys[:min(drop, len(allKeys))] {
							delete(latestActionIssuedAt, ek)
							delete(latestActionConfigRevision, ek)
						}
					}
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
	})
	return latestSet && compareActionGeneration(a, latest) < 0
}
func actionQueueKey(a action) string {
	keys := actionStaleKeys(a)
	return mapBool(len(keys) == 0, "", mapBool(a.HandoffOnly, "handoff:", "")+strings.Join(keys, "|"))
}
func releaseQueuedAction(a action) {
	if k := actionQueueKey(a); k != "" && a.IssuedAt > 0 {
		withLock(&queuedActionMu, func() {
			doIf(queuedActionKeys[k] == a.IssuedAt && queuedActionConfigRevision[k] == a.ConfigRevision, func() {
				delete(queuedActionKeys, k)
				delete(queuedActionConfigRevision, k)
			})
		})
	}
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
	mode = mapBool(mode.Perm()&^0111 == 0, os.FileMode(0600), mode.Perm()&^0111)
	return writeTempFileAtomic(path, ".justforward-restore-*", data, 0700, mode, true)
}
func applyManagedConfigs(specs []managedConfigSpec) (*managedConfigTransaction, error) {
	managedConfigMutationMu.Lock()
	defer managedConfigMutationMu.Unlock()
	tx, gen := &managedConfigTransaction{backups: make([]managedConfigBackup, 0, len(specs))}, managedConfigGeneration.Add(1)
	fail := func(staged string, err error) (*managedConfigTransaction, error) {
		doIf(staged != "", func() { _ = os.Remove(staged) })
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
		var staged string
		if err := runErr(
			func() error { return os.MkdirAll(filepath.Dir(spec.Path), 0700) },
			func() error { _, e := validateManagedConfigPath(spec.Path); return e },
			func() (e error) {
				staged, e = writeTempFile(filepath.Dir(spec.Path), ".justforward-config-*", data, 0700, 0600, false)
				return e
			},
		); err != nil {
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
		managedConfigCurrentGeneration[spec.Path] = gen
	}
	return tx, nil
}
func (tx *managedConfigTransaction) rollback() (ok bool) {
	if tx == nil {
		return true
	}
	withLock(&managedConfigMutationMu, func() { ok = tx.rollbackLocked() })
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
		if managedConfigCurrentGeneration[b.spec.Path] != b.generation {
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
		delete(managedConfigCurrentGeneration, b.spec.Path)
		_ = os.Remove(b.spec.Path + ".sha256")
		if b.restoreRuntime != nil {
			ok = b.restoreRuntime() && ok
		} else if svc := normalizedGostManagedServiceName(b.spec.ServiceName, b.spec.Path); svc != "" {
			svcs[svc] = svcs[svc] || b.hadPrevious
		}
	}
	for svc, restore := range svcs {
		doIf(restore, func() { restartManagedService(svc) })
		doIf(!restore, func() { cleanupManagedService(svc) })
	}
	tx.finished, tx.rollbackOK = true, ok
	return ok
}
func (tx *managedConfigTransaction) setRuntimeRestore(path string, restore func() bool) {
	doIf(tx != nil, func() {
		withLock(&tx.stateMu, func() {
			if i := slices.IndexFunc(tx.backups, func(b managedConfigBackup) bool { return b.spec.Path == path }); i >= 0 {
				tx.backups[i].restoreRuntime = restore
			}
		})
	})
}
func (tx *managedConfigTransaction) commit() {
	doIf(tx != nil, func() {
		withLock(&managedConfigMutationMu, func() {
			withLock(&tx.stateMu, func() {
				doIf(!tx.finished, func() {
					each(tx.backups, func(b managedConfigBackup) {
						doIf(managedConfigCurrentGeneration[b.spec.Path] == b.generation, func() { delete(managedConfigCurrentGeneration, b.spec.Path) })
					})
					tx.finished, tx.rollbackOK = true, true
				})
			})
		})
	})
}
func persistFailoverSpec(ruleID, sourcePort int, spec failoverSpec) error {
	if ruleID <= 0 || sourcePort <= 0 {
		return fmt.Errorf("invalid failover persistence identity rule=%d port=%d", ruleID, sourcePort)
	}
	persistentRuntimeMu.Lock()
	defer persistentRuntimeMu.Unlock()
	raw, err := json.Marshal(persistedFailover{1, ruleID, sourcePort, normalizeFailoverSpec(spec)})
	if err != nil {
		return err
	}
	return writeTempFileAtomic(filepath.Join(persistentFailoverDir, fmt.Sprintf("failover-%d-%d.json", ruleID, sourcePort)), ".justforward-runtime-*", raw, 0700, 0600, true)
}
func removePersistedFailoverSpec(ruleID, sourcePort int) {
	doIf(ruleID > 0 && sourcePort > 0, func() {
		withLock(&persistentRuntimeMu, func() {
			_ = os.Remove(filepath.Join(persistentFailoverDir, fmt.Sprintf("failover-%d-%d.json", ruleID, sourcePort)))
		})
	})
}
func loadPersistedFailovers() (out []persistedFailover) {
	withLock(&persistentRuntimeMu, func() {
		entries, err := os.ReadDir(persistentFailoverDir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if _, ok := cutAffix(e.Name(), "failover-", ".json"); !e.IsDir() && ok {
				if raw, err := os.ReadFile(filepath.Join(persistentFailoverDir, e.Name())); err == nil {
					var s persistedFailover
					if json.Unmarshal(raw, &s) == nil {
						s.Spec = normalizeFailoverSpec(s.Spec)
						out = appendIf(out, s.RuleID > 0 && s.SourcePort > 0 && s.Spec.Enabled && s.Spec.ListenPort > 0 && len(s.Spec.Targets) >= 2, s)
					}
				}
			}
		}
		slices.SortFunc(out, func(a, b persistedFailover) int {
			return cmp.Or(cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.SourcePort, b.SourcePort))
		})
	})
	return out
}
func restorePersistedJustForwardRuntimes(cfg Config) {
	_ = cfg
	for _, cand := range loadPersistedFailovers() {
		if agentShuttingDown.Load() || agentSuperseded.Load() {
			return
		}
		withLock(&failoverControlMu, func() {
			cand.Spec = normalizeFailoverSpec(cand.Spec)
			wantSig := failoverSignature(cand.Spec)
			doIf(slices.ContainsFunc(loadPersistedFailovers(), func(x persistedFailover) bool {
				return x.RuleID == cand.RuleID && x.SourcePort == cand.SourcePort && failoverSignature(x.Spec) == wantSig
			}), func() { startFailoverProxyLocked(cand.RuleID, cand.SourcePort, cand.Spec, nil) })
		})
	}
}
