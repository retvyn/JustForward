package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/pprof"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var Version = "dev"

func mapBool[T any](ok bool, yes, no T) T {
	if ok {
		return yes
	}
	return no
}

const (
	selfUpgradeLockTimeout, encryptedResponseReplayWindow, encryptedResponseClockMaxOffset                      = 30 * time.Minute, 5 * time.Minute, 24 * time.Hour
	encryptedResponseReplayCacheLimit, encryptedResponseClockHeader                                             = 4096, "X-JustForward-Panel-Time"
	iperf3IdleTimeout, selfTestIdlePollInterval, selfTestActivePollInterval, selfTestActiveWindow               = 3 * time.Minute, 60 * time.Second, 2 * time.Second, 2 * time.Minute
	heartbeatStaticReportInterval, trafficCollectInterval, trafficCollectMaxInterval                            = 10 * time.Minute, 3 * time.Second, 30 * time.Second
	countingChainRepairInitialDelay, countingChainRepairPace, runtimeActionRefreshInterval                      = 2 * time.Second, 100 * time.Millisecond, 30 * time.Minute
	agentReportLogInterval, agentHeartbeatSummaryLogInterval, agentFullHeartbeatInterval                        = 30 * time.Second, 5 * time.Minute, 5 * time.Minute
	agentPresenceInterval, agentPresenceMinInterval, agentPresenceMaxInterval                                   = 5 * time.Second, 2 * time.Second, 5 * time.Second
	agentIdleHeartbeatIntervalSeconds, agentInteractiveHeartbeatMaxIntervalSeconds, actionQueueCapacity         = 60, 3, 4096
	actionBacklogKeepaliveInterval, actionShellSlowThreshold, localRuntimeReadinessCacheTTL                     = 10 * time.Second, 5 * time.Second, 5 * time.Second
	protocolGuardSampleMaxBytes, protocolGuardTLSMinRecordSize, protocolGuardSOCKS5MaxMethods                   = 512, 64, 16
	protocolGuardUDPIdleTimeout, protocolGuardUDPMaxSessions                                                    = 2 * time.Minute, 4096
	protocolGuardRateBurstMin, protocolGuardRateBurstMax, protocolGuardRateWaitChunk                            = 64 << 10, 1 << 20, 16 << 10
	protocolBlockReportQueueSize, protocolBlockReportCooldown, protocolBlockReportStateMaxKeys                  = 32, 30 * time.Second, 2048
	defaultConfigPath, legacyConfigPath                                                                         = "/etc/justforward/agent/config.json", "/etc/justforward-agent/config.json"
	runtimeServiceName, tunnelRuntimeServiceName, legacyGostServiceName, legacyTunnelServiceName                = "justforward-runtime", "justforward-tunnel-runtime", "justforward-gost", "justforward-tunnels"
	legacyGostConfigPath, legacyTunnelConfigPath, legacyRuntimeConfigPath, legacyTunnelRuntimeConfigPath        = "/etc/justforward-gost/config.json", "/etc/justforward-tunnels/config.json", "/etc/justforward-runtime/config.json", "/etc/justforward-tunnel-runtime/config.json"
	agentPeriodicJitterPercent                                                                                  = 10
	fnv64aOffset, fnv64aPrime                                                                            uint64 = 14695981039346656037, 1099511628211
)

var (
	agentProcessStartedAt, agentBootID                            = time.Now(), readAgentBootID()
	runtimeAgentToken, runtimePanelURL                            atomic.Value
	encryptedResponseReplayMu, actionEpochMu                      sync.Mutex
	encryptedResponseReplay                                       = map[[32]byte]time.Time{}
	encryptedResponseClockMu                                      sync.RWMutex
	encryptedResponseClock                                        = map[string]encryptedResponseClockAnchor{}
	actionWorkerBaseConcurrency                                   = min(max(runtime.NumCPU()*2, 8), 16)
	actionWorkerConcurrency                                       = max(min(max(runtime.NumCPU()*8, 16), 64), actionWorkerBaseConcurrency)
	actionWorkerStartedCount, actionPendingCount                  int64
	agentLogDir, agentLogPath                                     = "/var/log/justforward-agent", "/var/log/justforward-agent/agent-go.log"
	runtimeConfigPath, tunnelRuntimeConfigPath                    = "/etc/justforward/runtime/gost.json", "/etc/justforward/runtime/tunnel-gost.json"
	desiredStateRecordPath, desiredStateVersionPath               = "/var/lib/justforward-agent/desired_state_records.json", "/var/lib/justforward-agent/desired_state_agent_version"
	upgradeStarted, upgradeStartedAt                              = int32(0), int64(0)
	agentShuttingDown, agentMetricsForceTCPing                    atomic.Bool
	protocolGuardMu, protocolGuardSyncMu                          sync.Mutex
	protocolGuardSyncWaitMu, protocolGuardRateMu                  sync.Mutex
	protocolGuards, protocolGuardRates                            = map[string]*protocolGuardServer{}, map[protocolGuardRateKey]*protocolGuardSharedRateLimiter{}
	protocolGuardsClosed, failoverProxiesClosed                   bool
	protocolGuardSyncGeneration, runtimeActionEpoch               atomic.Uint64
	failoverControlMu, failoverMu, tcpingScheduleMu               sync.Mutex
	failoverProxies                                               = map[string]*failoverProxy{}
	lastTCPingAt, agentLogSizePrunedAt, agentLogRetentionPrunedAt time.Time
	agentMemoryPrunedAt                                           atomic.Int64
	agentMetricsWakeCh, heartbeatWakeCh                           = make(chan struct{}, 1), make(chan struct{}, 1)
	agentLogMu, desiredRunningRuleMu, iperf3Mu, dnsWatchMu        sync.Mutex
	agentLogMaintenanceOnce, countingChainRepairWorkersOnce       sync.Once
	activeConfigPath, lastLocalRuntimeStateSignature              string
	actionQueue                                                   = make(chan actionJob, actionQueueCapacity)
	latestActionIssuedAt, latestActionConfigRevision              = map[string]int64{}, map[string]int64{}
	desiredRunningRulesByPort, desiredRunningRulesByRulePort      = map[string]runningRule{}, map[string]runningRule{}
	iperf3Server                                                  *iperf3Process
	iperf3Closed, publicIPRefreshRunning                          bool
	dnsWatchSnapshot, dnsWatchCandidates                          = map[string][]string{}, map[string]dnsWatchCandidate{}
	dnsWatchRetiredSnapshots, pendingDNSChanges                   = map[string]dnsWatchRetiredSnapshot{}, []dnsChangeReport(nil)
	publicIPMu, trafficCollectMu, cpuUsageMu                      sync.Mutex
	publicIPv4Cache, publicIPv6Cache                              string
	publicIPCheckedAt, lastTrafficCollectAt                       time.Time
	nextTrafficCollectInterval                                    = trafficCollectInterval
	trafficCollectRunning, previousCPUReady                       bool
	previousCPUTimes                                              cpuTimes
	countingChainMu, runtimeActionMu                              sync.Mutex
	countingChainSignatures                                       = map[string]string{}
	countingChainCheckedAt, runtimeActionCache                    = map[string]time.Time{}, map[string]runtimeActionState{}
	countingChainRepairPending, countingChainRepairCleanup        = map[string]bool{}, map[string]bool{}
	countingChainRepairQueue                                      = make(chan runningRule, actionQueueCapacity)
	dnsWatchHostPattern                                           = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9\-_.]*[A-Za-z0-9])?$`)
	agentReportLogMu, queuedActionMu, protectedActionPortMu       sync.Mutex
	agentReportLogAt                                              = map[string]time.Time{}
	heartbeatWakeFromSSE, heartbeatUrgentWakeFromSSE              atomic.Bool
	heartbeatForceReconcileWake, heartbeatMetricsWake             atomic.Bool
	lastMetricsHeartbeatAt                                        atomic.Int64
	presenceNetworkMetricsRequested, agentEventStreamConnected    atomic.Bool
	agentVerboseLogs                                              = isEnvTruthy(os.Getenv("JUSTFORWARD_AGENT_VERBOSE_LOG"))
	queuedActionKeys, queuedActionConfigRevision                  = map[string]int64{}, map[string]int64{}
	protectedActionPorts                                          = map[string]int{}
	compactAgentReports, agentPresenceSupported                   atomic.Bool
	heartbeatStaticReport                                         heartbeatStaticSnapshot
	heartbeatStateMu, localRuntimeStateMu                         sync.Mutex
	heartbeatStateCache                                           heartbeatStateSnapshot
	heartbeatStateSignatures                                      = map[string]string{}
	forceSendLocalRuntimeState                                    = true
	localRuntimeReadinessCacheMu                                  sync.Mutex
	localRuntimeReadinessCacheResult                              *localRuntimeReadiness
	localRuntimeReadinessCachedAt                                 time.Time
	localRuntimeReadinessCacheInvalid                             bool
	managedRuntimeListenReadyMu                                   sync.Mutex
	managedRuntimeListenReadyCh                                   = make(chan struct{})
	agentDesiredStatePushes                                       = &desiredStatePushScheduler{process: handleAgentDesiredStatePush}
	agentBufPool32K                                               = sync.Pool{New: func() any { return make([]byte, 32<<10) }}
	agentBufPool65K                                               = sync.Pool{New: func() any { return make([]byte, 65<<10) }}
)

func fnv64aAddByte(h uint64, b byte) uint64 { return (h ^ uint64(b)) * fnv64aPrime }
func fnv64aAddString(h uint64, s string) uint64 {
	for i := range len(s) {
		h = (h ^ uint64(s[i])) * fnv64aPrime
	}
	return h
}
func fnv64aAddField(h uint64, s string) uint64 { return fnv64aAddByte(fnv64aAddString(h, s), 0) }
func fnv64aAddUint64(h, v uint64) uint64 {
	for range 8 {
		h = (h ^ (v & 0xff)) * fnv64aPrime
		v >>= 8
	}
	return h
}
func fnv64aAddInt(h uint64, v int) uint64 { return fnv64aAddUint64(h, uint64(v)) }
func stopAgentPanelSyncLoops() {
	var cancelStream context.CancelFunc
	withLock(&panelURLStream.Mutex, func() { cancelStream = panelURLStream.cancel })
	if cancelStream != nil {
		cancelStream()
	}
	clearSelfUpgradeRetryTimer()
	signalChan(heartbeatWakeCh)
	signalChan(agentMetricsWakeCh)
	signalChan(agentDNSWatchWakeCh)
	signalChan(actionStatusReporterWake)
	signalChan(agentPresenceWakeCh)
	signalChan(desiredActionFlushCh)
}
func beginAgentShutdown() {
	agentShuttingDown.Store(true)
	agentSuperseded.Store(true)
	stopAgentPanelSyncLoops()
	broadcastManagedRuntimeListenReady()
}
func managedRuntimeListenReadySignal() (ch <-chan struct{}) {
	withLock(&managedRuntimeListenReadyMu, func() { ch = managedRuntimeListenReadyCh })
	return ch
}
func broadcastManagedRuntimeListenReady() {
	withLock(&managedRuntimeListenReadyMu, func() { close(managedRuntimeListenReadyCh); managedRuntimeListenReadyCh = make(chan struct{}) })
}

type actionJob struct {
	cfg                                         Config
	action                                      action
	previousRuntime                             localActionRuntimeSnapshot
	done                                        chan struct{}
	result                                      *actionJobResult
	resultOK, resultReady                       bool
	desiredKey, desiredSignature, protectedPort string
	enqueuedAt                                  time.Time
	prerequisites                               []<-chan struct{}
	resultPrereqs                               []*actionJobResult
}
type localActionRuntimeSnapshot struct {
	valid, tunnel, hasProtocol bool
	ruleID, tunnelID           int
	forwardType, protocol      string
	handoffState               *actionHandoffState
}
type actionHandoffState struct {
	mu                      sync.Mutex
	once                    sync.Once
	commit, rollback        func()
	stoppedSharedServices   []string
	stoppedSharedServiceSet map[string]bool
}

func (s *actionHandoffState) setFinalizers(commit, rollback func()) {
	doIf(s != nil, func() { withLock(&s.mu, func() { s.commit, s.rollback = commit, rollback }) })
}
func (s *actionHandoffState) registerStoppedSharedService(name string) (added bool) {
	if name = sanitizeServiceName(name); s == nil || name == "" {
		return false
	}
	withLock(&s.mu, func() {
		doIf(s.stoppedSharedServiceSet == nil, func() { s.stoppedSharedServiceSet = map[string]bool{} })
		if !s.stoppedSharedServiceSet[name] {
			s.stoppedSharedServiceSet[name], s.stoppedSharedServices, added = true, append(s.stoppedSharedServices, name), true
		}
	})
	return added
}
func (s *actionHandoffState) finish() { doIf(s != nil, func() { s.once.Do(func() {}) }) }
func (s *actionHandoffState) cancel() { s.finish() }
func (s *actionHandoffState) runCommit() {
	doIf(s != nil, func() {
		var c func()
		withLock(&s.mu, func() { c = s.commit })
		s.once.Do(func() { doIf(c != nil, c) })
	})
}
func (s *actionHandoffState) runRollback() {
	doIf(s != nil, func() {
		var rb func()
		var stopped []string
		withLock(&s.mu, func() { rb, stopped = s.rollback, slices.Clone(s.stoppedSharedServices) })
		s.once.Do(func() {
			doIf(rb != nil, rb)
			each(stopped, restartManagedServiceProcessForHandoff)
			doIf(len(stopped) > 0, func() { invalidateLocalRuntimeReadinessCache(); requestLocalRuntimeStateUpload() })
		})
	})
}

type actionJobResult struct {
	done                 chan struct{}
	once, finalizerOnce  sync.Once
	ok                   atomic.Bool
	finalizerMu          sync.Mutex
	dependentCount       int
	dependentFailed      bool
	commitFn, rollbackFn func()
}

func newActionJobResult() *actionJobResult { return &actionJobResult{done: make(chan struct{})} }
func (r *actionJobResult) complete(ok bool) {
	doIf(r != nil, func() { r.once.Do(func() { r.ok.Store(ok); close(r.done) }) })
}
func (r *actionJobResult) wait() bool {
	if r == nil {
		return true
	}
	<-r.done
	return r.ok.Load()
}
func (r *actionJobResult) setFinalizers(commit, rollback func()) {
	doIf(r != nil, func() { withLock(&r.finalizerMu, func() { r.commitFn, r.rollbackFn = commit, rollback }) })
}
func (r *actionJobResult) addDependent() {
	doIf(r != nil, func() { withLock(&r.finalizerMu, func() { r.dependentCount++ }) })
}
func (r *actionJobResult) hasDependents() (has bool) {
	doIf(r != nil, func() { withLock(&r.finalizerMu, func() { has = r.dependentCount > 0 }) })
	return has
}
func (r *actionJobResult) resolveDependent(ok bool) {
	if r == nil {
		return
	}
	var ready bool
	var fn func()
	withLock(&r.finalizerMu, func() {
		if r.dependentCount > 0 {
			r.dependentFailed = r.dependentFailed || !ok
			r.dependentCount--
			ready, fn = r.dependentCount == 0, mapBool(r.dependentFailed, r.rollbackFn, r.commitFn)
		}
	})
	doIf(ready, func() { r.finalizerOnce.Do(func() { doIf(fn != nil, fn) }) })
}
func (r *actionJobResult) rollback() {
	if r != nil {
		var rb func()
		withLock(&r.finalizerMu, func() { rb = r.rollbackFn })
		r.finalizerOnce.Do(func() { doIf(rb != nil, rb) })
	}
}

type heartbeatStaticSnapshot struct {
	PrimaryIP, IPv4, IPv6, DefaultNetworkInterface, OSInfo, Version string
	MemoryTotal                                                     uint64
	ReportedAt                                                      time.Time
	Initialized                                                     bool
}
type runtimeActionState struct {
	Signature string
	CheckedAt time.Time
	Success   bool
}
type Config struct {
	PanelURL string `json:"panelUrl"`
	Token    string `json:"token"`
	Interval int    `json:"interval"`
	ProxyURL string `json:"proxyUrl,omitempty"`
}
type envelope struct {
	V   int    `json:"v"`
	IV  string `json:"iv"`
	CT  string `json:"ct"`
	MAC string `json:"mac"`
	TS  int64  `json:"ts"`
}
type panelErrorResp struct {
	Error   string `json:"error"`
	Message string `json:"message"`
	Hint    string `json:"hint"`
}
type agentHTTPStatusError struct {
	StatusCode     int
	Status, Detail string
}

func (e agentHTTPStatusError) Error() string {
	return mapBool(strings.TrimSpace(e.Detail) == "", e.Status, e.Status+": "+e.Detail)
}

type heartbeatResp struct {
	Actions                 []action                 `json:"actions"`
	DesiredState            *desiredState            `json:"desiredState,omitempty"`
	SelfTests               []selfTest               `json:"selfTests"`
	RunningRules            []runningRule            `json:"runningRules"`
	RuleLatencyProbes       []ruleLatencyProbe       `json:"ruleLatencyProbes"`
	TunnelProbes            []tunnelProbe            `json:"tunnelProbes"`
	ForwardGroupProbes      []forwardGroupProbe      `json:"forwardGroupProbes"`
	GuardRules              []guardRule              `json:"guardRules"`
	DNSWatch                []dnsWatchItem           `json:"dnsWatch"`
	LookingGlassTests       []lookingGlassTask       `json:"lookingGlassTests"`
	Iperf3Tasks             []iperf3Task             `json:"iperf3Tasks"`
	LinkSpeedTasks          []linkSpeedTask          `json:"linkSpeedTasks"`
	AgentUpgrade            *agentUpgrade            `json:"agentUpgrade"`
	AgentUninstall          *agentUninstallDirective `json:"agentUninstall,omitempty"`
	PanelURLUpdate          *agentPanelURLUpdate     `json:"panelUrlUpdate,omitempty"`
	StateSignatures         map[string]string        `json:"stateSignatures,omitempty"`
	RequestLocalState       bool                     `json:"requestLocalState,omitempty"`
	ForceTCPing             bool                     `json:"forceTcping"`
	NextInterval            int                      `json:"nextInterval"`
	CompactReports          bool                     `json:"compactReports"`
	Presence                bool                     `json:"presence,omitempty"`
	PresenceSupported       bool                     `json:"presenceSupported,omitempty"`
	ReconciliationCoalesced bool                     `json:"reconciliationCoalesced,omitempty"`
	NextPresenceInterval    int                      `json:"nextPresenceInterval,omitempty"`
	MetricsOnly             bool                     `json:"metricsOnly,omitempty"`
	RefreshMetrics          bool                     `json:"refreshMetrics,omitempty"`
	TrafficReportInterval   int                      `json:"trafficReportInterval,omitempty"`
	StrictHostTraffic       bool                     `json:"strictHostTraffic,omitempty"`
}
type heartbeatResult struct {
	NextInterval                         int
	ReconciliationCoalesced, MetricsOnly bool
}
type heartbeatStateSnapshot struct {
	RunningRules       []runningRule
	RuleLatencyProbes  []ruleLatencyProbe
	TunnelProbes       []tunnelProbe
	ForwardGroupProbes []forwardGroupProbe
	GuardRules         []guardRule
	DNSWatch           []dnsWatchItem
}
type localRuntimeStatePayload struct {
	Rules    []localRuntimeRuleState    `json:"rules,omitempty"`
	Tunnels  []localRuntimeTunnelState  `json:"tunnels,omitempty"`
	Services []localRuntimeServiceState `json:"services,omitempty"`
}
type localRuntimeRuleState struct {
	Port             int    `json:"port"`
	RuleID           int    `json:"ruleId"`
	TunnelID         int    `json:"tunnelId,omitempty"`
	ForwardType      string `json:"forwardType"`
	TargetIP         string `json:"targetIp,omitempty"`
	TargetPort       int    `json:"targetPort,omitempty"`
	Protocol         string `json:"protocol,omitempty"`
	TransportVersion string `json:"transportVersion,omitempty"`
	Ready            bool   `json:"ready"`
}
type localRuntimeTunnelState struct {
	Port             int    `json:"port"`
	TunnelID         int    `json:"tunnelId"`
	ForwardType      string `json:"forwardType"`
	TransportVersion string `json:"transportVersion,omitempty"`
	Ready            bool   `json:"ready"`
}
type localRuntimeServiceState struct {
	Name            string `json:"name"`
	Active          bool   `json:"active"`
	HasWork         bool   `json:"hasWork"`
	Status          string `json:"status,omitempty"`
	Message         string `json:"message,omitempty"`
	HooksReady      *bool  `json:"hooksReady,omitempty"`
	ConnectionState string `json:"connectionState,omitempty"`
}
type localRuntimeReadiness struct {
	runtimePorts, gostRuntimePorts, tunnelRuntimePorts       map[int]bool
	gostRuntimePortProtocols, tunnelRuntimePortProtocols     map[int]map[string]bool
	gostRuntimeReady, tunnelRuntimeReady, sharedRuntimeReady bool
	serviceStates                                            []localRuntimeServiceState
	serviceActiveCache                                       map[string]bool
	kernelSnapshot                                           *kernelForwardSnapshot
	listenSnapshot                                           *runtimeListenSnapshot
	listenSnapshotLazy                                       *lazyRuntimeListenSnapshot
}
type selfTestResp struct {
	SelfTests []selfTest `json:"selfTests"`
}
type action struct {
	TunnelID                  int                   `json:"tunnelId"`
	StatusType                string                `json:"statusType"`
	RuleID                    int                   `json:"ruleId"`
	IssuedAt                  int64                 `json:"issuedAt,omitempty"`
	ConfigRevision            int64                 `json:"configRevision,omitempty"`
	ConfigHash                string                `json:"configHash,omitempty"`
	KnownRunning              bool                  `json:"knownRunning,omitempty"`
	Op                        string                `json:"op"`
	ForwardType               string                `json:"forwardType"`
	RuntimeBackendForwardType string                `json:"runtimeBackendForwardType,omitempty"`
	SourcePort                int                   `json:"sourcePort"`
	TargetIP                  string                `json:"targetIp"`
	TargetPort                int                   `json:"targetPort"`
	Protocol                  string                `json:"protocol"`
	NetworkInterface          string                `json:"networkInterface,omitempty"`
	PortForward               *PortForwardSpec      `json:"portForward,omitempty"`
	ManagedConfigs            []managedConfigSpec   `json:"managedConfigs,omitempty"`
	Failover                  *failoverSpec         `json:"failover,omitempty"`
	ReportStatus              *bool                 `json:"reportStatus,omitempty"`
	FailureMessage            string                `json:"failureMessage,omitempty"`
	ForceRuntimeSync          bool                  `json:"forceRuntimeSync,omitempty"`
	HandoffOnly               bool                  `json:"-"`
	PortAccessLimits          []portAccessLimitSpec `json:"portAccessLimits,omitempty"`
	IPAccessLimits            []ipAccessLimitSpec   `json:"ipAccessLimits,omitempty"`
	ConnectionLimits          []connectionLimitSpec `json:"connectionLimits,omitempty"`
}
type desiredState struct {
	Version        int      `json:"version"`
	IssuedAt       int64    `json:"issuedAt,omitempty"`
	ConfigRevision int64    `json:"configRevision,omitempty"`
	ConfigHash     string   `json:"configHash,omitempty"`
	Actions        []action `json:"actions"`
}
type desiredActionRecord struct {
	Signature   string `json:"signature"`
	Success     bool   `json:"success"`
	UpdatedAt   int64  `json:"updatedAt"`
	ApplySchema int    `json:"applySchema,omitempty"`
	Failures    int    `json:"failures,omitempty"`
}
type runningRule struct {
	RuleID      int                     `json:"ruleId"`
	TunnelID    int                     `json:"tunnelId,omitempty"`
	SourcePort  int                     `json:"sourcePort"`
	TargetIP    string                  `json:"targetIp"`
	TargetPort  int                     `json:"targetPort"`
	Protocol    string                  `json:"protocol"`
	ForwardType string                  `json:"forwardType"`
	Failover    *failoverSpec           `json:"failover,omitempty"`
	GroupHealth *forwardGroupHealthSpec `json:"forwardGroupHealth,omitempty"`
}
type forwardGroupHealthSpec struct {
	GroupID         int `json:"groupId"`
	MemberID        int `json:"memberId"`
	FailoverSeconds int `json:"failoverSeconds"`
	RecoverSeconds  int `json:"recoverSeconds"`
}
type failoverTarget struct {
	TargetIP   string `json:"targetIp"`
	TargetPort int    `json:"targetPort"`
}
type failoverSpec struct {
	Enabled         bool             `json:"enabled"`
	ListenPort      int              `json:"listenPort"`
	BindAddress     string           `json:"bindAddress"`
	Protocol        string           `json:"protocol"`
	Strategy        string           `json:"strategy"`
	Targets         []failoverTarget `json:"targets"`
	FailoverSeconds int              `json:"failoverSeconds"`
	RecoverSeconds  int              `json:"recoverSeconds"`
	AutoFailback    bool             `json:"autoFailback"`
}
type tunnelProbe struct {
	TunnelID    int    `json:"tunnelId"`
	TargetIP    string `json:"targetIp"`
	TargetPort  int    `json:"targetPort"`
	Protocol    string `json:"protocol"`
	Method      string `json:"method,omitempty"`
	HopIndex    int    `json:"hopIndex"`
	HopCount    int    `json:"hopCount"`
	SeriesKey   string `json:"seriesKey"`
	SeriesLabel string `json:"seriesLabel"`
	ProbeKey    string `json:"probeKey,omitempty"`
	TopologyKey string `json:"topologyKey,omitempty"`
}
type ruleLatencyProbe struct {
	RuleID      int                     `json:"ruleId"`
	TunnelID    int                     `json:"tunnelId"`
	TargetIP    string                  `json:"targetIp"`
	TargetPort  int                     `json:"targetPort"`
	Method      string                  `json:"method"`
	ProbeKey    string                  `json:"probeKey,omitempty"`
	TopologyKey string                  `json:"topologyKey,omitempty"`
	GroupHealth *forwardGroupHealthSpec `json:"forwardGroupHealth,omitempty"`
}
type forwardGroupProbe struct {
	GroupID         int    `json:"groupId"`
	MemberID        int    `json:"memberId"`
	ProbeType       string `json:"probeType"`
	TargetIP        string `json:"targetIp"`
	TargetPort      int    `json:"targetPort"`
	Method          string `json:"method"`
	HopIndex        int    `json:"hopIndex"`
	HopCount        int    `json:"hopCount"`
	FailoverSeconds int    `json:"failoverSeconds,omitempty"`
	RecoverSeconds  int    `json:"recoverSeconds,omitempty"`
	ProbeKey        string `json:"probeKey,omitempty"`
	TopologyKey     string `json:"topologyKey,omitempty"`
}
type dnsWatchItem struct {
	Host  string `json:"host"`
	Scope string `json:"scope"`
	RefID int    `json:"refId"`
}
type dnsChangeReport struct {
	Host  string   `json:"host"`
	Scope string   `json:"scope,omitempty"`
	RefID int      `json:"refId,omitempty"`
	Old   []string `json:"old,omitempty"`
	New   []string `json:"new,omitempty"`
}
type agentUpgrade struct {
	TargetVersion     string `json:"targetVersion"`
	ReleaseVersion    string `json:"releaseVersion"`
	GithubAccelerator string `json:"githubAccelerator,omitempty"`
}
type agentEventMessage struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}
type agentRefreshEvent struct {
	Reason string `json:"reason"`
	Urgent bool   `json:"urgent"`
}
type agentDesiredStatePush struct {
	DesiredState      *desiredState      `json:"desiredState,omitempty"`
	RunningRules      []runningRule      `json:"runningRules,omitempty"`
	RuleLatencyProbes []ruleLatencyProbe `json:"ruleLatencyProbes,omitempty"`
	GuardRules        []guardRule        `json:"guardRules,omitempty"`
	StateSignatures   map[string]string  `json:"stateSignatures,omitempty"`
}
type selfTest struct {
	TestID               int    `json:"testId"`
	Kind                 string `json:"kind,omitempty"`
	RuleID               int    `json:"ruleId"`
	ForwardType          string `json:"forwardType"`
	SourcePort           int    `json:"sourcePort"`
	Protocol             string `json:"protocol"`
	Method               string `json:"method"`
	TargetIP             string `json:"targetIp"`
	TargetPort           int    `json:"targetPort"`
	TunnelID             int    `json:"tunnelId,omitempty"`
	runtimeActionsWaited bool
}
type protocolPolicy struct {
	BlockHTTP  bool `json:"blockHttp"`
	BlockSocks bool `json:"blockSocks"`
	BlockTLS   bool `json:"blockTls"`
}

func (p protocolPolicy) enabled() bool { return p.BlockHTTP || p.BlockSocks || p.BlockTLS }

type guardBackupTarget struct {
	TargetIP   string `json:"targetIp"`
	TargetPort int    `json:"targetPort"`
}

type guardRule struct {
	RuleID               int                 `json:"ruleId"`
	TunnelID             int                 `json:"tunnelId"`
	ListenPort           int                 `json:"listenPort"`
	BindAddress          string              `json:"bindAddress"`
	TargetIP             string              `json:"targetIp"`
	TargetPort           int                 `json:"targetPort"`
	BackupTargets        []guardBackupTarget `json:"backupTargets,omitempty"`
	BackendPort          int                 `json:"backendPort"`
	BackendForwardType   string              `json:"backendForwardType"`
	Protocol             string              `json:"protocol"`
	Policy               protocolPolicy      `json:"policy"`
	ProxyProtocolReceive bool                `json:"proxyProtocolReceive"`
	ProxyProtocolSend    bool                `json:"proxyProtocolSend"`
	ProxyProtocolVersion int                 `json:"proxyProtocolVersion"`
	LimitIn              int64               `json:"limitIn"`
	LimitOut             int64               `json:"limitOut"`
	RateLimitScope       string              `json:"rateLimitScope"`
	EngineMode           string              `json:"engineMode,omitempty"`
	SockhashMapPath      string              `json:"sockhashMapPath,omitempty"`
	SockMetaMapPath      string              `json:"sockMetaMapPath,omitempty"`
	MarkValue            uint32              `json:"markValue,omitempty"`
	InterfaceName        string              `json:"interfaceName,omitempty"`
	Balance              string              `json:"balance,omitempty"`
}

func (g *guardRule) UnmarshalJSON(data []byte) error {
	type alias guardRule
	var raw struct {
		alias
		SourcePort int  `json:"sourcePort"`
		BlockHTTP  bool `json:"blockHttp"`
		BlockSocks bool `json:"blockSocks"`
		BlockTLS   bool `json:"blockTls"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*g = guardRule(raw.alias)
	if g.ListenPort <= 0 && raw.SourcePort > 0 {
		g.ListenPort = raw.SourcePort
	}
	g.Policy.BlockHTTP, g.Policy.BlockSocks, g.Policy.BlockTLS = g.Policy.BlockHTTP || raw.BlockHTTP, g.Policy.BlockSocks || raw.BlockSocks, g.Policy.BlockTLS || raw.BlockTLS
	return nil
}

func getAgentByteBuffer(size int) []byte {
	switch {
	case size <= 0:
		return nil
	case size <= 32<<10:
		return agentBufPool32K.Get().([]byte)[:size]
	case size <= 65<<10:
		return agentBufPool65K.Get().([]byte)[:size]
	default:
		return make([]byte, size)
	}
}
func putAgentByteBuffer(buf []byte) {
	switch cap(buf) {
	case 32 << 10:
		agentBufPool32K.Put(buf[:cap(buf)])
	case 65 << 10:
		agentBufPool65K.Put(buf[:cap(buf)])
	}
}

func heartbeatStateSignaturePayload() (out map[string]string) {
	withLock(&heartbeatStateMu, func() {
		doIf(len(heartbeatStateSignatures) > 0, func() {
			out = make(map[string]string, len(heartbeatStateSignatures))
			for k, v := range heartbeatStateSignatures {
				doIf(strings.TrimSpace(v) != "", func() { out[k] = v })
			}
		})
	})
	return out
}
func syncHeartbeatSlice[T any](dst *[]T, src []T, key string, respSigs map[string]string) {
	doIf(src != nil, func() {
		*dst = slices.Clone(src)
		doIf(strings.TrimSpace(respSigs[key]) == "", func() { delete(heartbeatStateSignatures, key) })
	})
}
func applyHeartbeatState(resp heartbeatResp) (snap heartbeatStateSnapshot) {
	withLock(&heartbeatStateMu, func() {
		syncHeartbeatSlice(&heartbeatStateCache.RunningRules, resp.RunningRules, "runningRules", resp.StateSignatures)
		syncHeartbeatSlice(&heartbeatStateCache.RuleLatencyProbes, resp.RuleLatencyProbes, "ruleLatencyProbes", resp.StateSignatures)
		syncHeartbeatSlice(&heartbeatStateCache.TunnelProbes, resp.TunnelProbes, "tunnelProbes", resp.StateSignatures)
		syncHeartbeatSlice(&heartbeatStateCache.ForwardGroupProbes, resp.ForwardGroupProbes, "forwardGroupProbes", resp.StateSignatures)
		syncHeartbeatSlice(&heartbeatStateCache.GuardRules, resp.GuardRules, "guardRules", resp.StateSignatures)
		syncHeartbeatSlice(&heartbeatStateCache.DNSWatch, resp.DNSWatch, "dnsWatch", resp.StateSignatures)
		for k, v := range resp.StateSignatures {
			if strings.TrimSpace(v) == "" {
				continue
			}
			if _, exists := heartbeatStateSignatures[k]; !exists && len(heartbeatStateSignatures) >= 64 {
				continue
			}
			heartbeatStateSignatures[k] = v
		}
		snap = heartbeatStateSnapshotCopyLocked()
	})
	return snap
}

type desiredStatePushJob struct {
	cfg  Config
	push agentDesiredStatePush
}
type desiredStatePushScheduler struct {
	mu              sync.Mutex
	running, closed bool
	idleCh          chan struct{}
	pending         *desiredStatePushJob
	process         func(Config, agentDesiredStatePush)
}

func (s *desiredStatePushScheduler) schedule(cfg Config, push agentDesiredStatePush) {
	job, start := desiredStatePushJob{cfg, push}, false
	withLock(&s.mu, func() {
		if s.closed || agentShuttingDown.Load() || agentSuperseded.Load() {
			return
		}
		if s.running {
			s.pending = &job
			return
		}
		s.running, s.idleCh, start = true, make(chan struct{}), true
	})
	if !start {
		return
	}
	go func() {
		for {
			doIf(!agentShuttingDown.Load() && !agentSuperseded.Load(), func() { s.process(job.cfg, job.push) })
			stop := false
			withLock(&s.mu, func() {
				if s.pending == nil || s.closed || agentShuttingDown.Load() || agentSuperseded.Load() {
					s.pending, s.running, stop = nil, false, true
					doIf(s.idleCh != nil, func() { close(s.idleCh); s.idleCh = nil })
					return
				}
				job, s.pending = *s.pending, nil
			})
			if stop {
				return
			}
		}
	}()
}
func (s *desiredStatePushScheduler) stopAndWait(timeout time.Duration) bool {
	var ch chan struct{}
	var running bool
	withLock(&s.mu, func() { s.closed, s.pending, ch, running = true, nil, s.idleCh, s.running })
	return !running || ch == nil || waitSignalOrTimeoutBool(ch, timeout)
}

func stableIntervalJitter(base time.Duration, key string, pct int) time.Duration {
	if base <= 0 || pct <= 0 || key == "" {
		return base
	}
	sp := int64(min(pct, 20) * 100)
	return max(base+time.Duration(int64(base)*(int64(fnv64aAddString(fnv64aOffset, key)%uint64(sp*2+1))-sp)/10_000), time.Millisecond)
}
func stableIntervalJitterBelow(base time.Duration, key string, pct int) time.Duration {
	if base <= 0 || pct <= 0 || key == "" {
		return base
	}
	sp := uint64(min(pct, 20) * 100)
	return base - time.Duration(int64(base)*int64(fnv64aAddString(fnv64aOffset, key)%(sp+1))/10_000)
}
func agentPeriodicInterval(base time.Duration, scope string) time.Duration {
	return stableIntervalJitter(base, agentBootID+":"+scope, agentPeriodicJitterPercent)
}
func killProcessGroupOrProcess(p *os.Process) error {
	if p == nil {
		return nil
	}
	if err := signalSupervisedProcessGroup(p.Pid, syscall.SIGKILL); err != nil {
		return p.Kill()
	}
	return nil
}
func configureKillableCommand(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	configureSupervisedProcessCommand(cmd)
	cmd.Cancel = func() error {
		return killProcessGroupOrProcess(cmd.Process)
	}
	cmd.WaitDelay = 2 * time.Second
}
func runCommandWithTimeout(combined bool, timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), mapBool(timeout > 0, timeout, 5*time.Second))
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	configureKillableCommand(cmd)
	out, err := mapBool(combined, cmd.CombinedOutput, cmd.Output)()
	if ctx.Err() == context.DeadlineExceeded {
		return out, fmt.Errorf("%s timed out after %s: %w", name, timeout, ctx.Err())
	}
	return out, err
}
func commandOutputWithTimeout(t time.Duration, name string, args ...string) ([]byte, error) {
	return runCommandWithTimeout(false, t, name, args...)
}
func commandCombinedOutputWithTimeout(t time.Duration, name string, args ...string) ([]byte, error) {
	return runCommandWithTimeout(true, t, name, args...)
}
func compactShellFailureOutput(out []byte, err error, timedOut bool) string {
	d := strings.Join(strings.Fields(string(out)), " ")
	doIf(d == "", func() { d = mapBool(timedOut, "command timed out", mapBool(err != nil, fmt.Sprint(err), "")) })
	if r := []rune(d); len(r) > 240 {
		return "..." + string(r[len(r)-237:])
	}
	return d
}
func startOptionalAgentPprofServer() func() {
	addr := strings.TrimSpace(os.Getenv("JUSTFORWARD_AGENT_PPROF_ADDR"))
	if addr == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		logf("pprof disabled: invalid JUSTFORWARD_AGENT_PPROF_ADDR=%q: %v", addr, err)
		return nil
	}
	allowRemote := strings.TrimSpace(os.Getenv("JUSTFORWARD_AGENT_PPROF_ALLOW_REMOTE")) == "1"
	if !allowRemote && host != "127.0.0.1" && host != "::1" && !strings.EqualFold(host, "localhost") {
		logf("pprof disabled: refusing non-loopback address %q (set JUSTFORWARD_AGENT_PPROF_ALLOW_REMOTE=1 to override)", addr)
		return nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		logf("pprof server listen failed on %s: %v", addr, err)
		return nil
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	srv := &http.Server{Addr: ln.Addr().String(), Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	logf("pprof diagnostic server listening on %s", ln.Addr().String())
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logf("pprof server exited: %v", err)
		}
	}()
	var closeOnce sync.Once
	return func() {
		closeOnce.Do(func() {
			_ = srv.Close()
		})
	}
}
func newForegroundReexecCoordinator(triggerShutdown func()) (func(string) error, func(), func() string) {
	var mu sync.Mutex
	var pendingReexec string
	var shutdownRequested bool
	handler := func(bin string) error {
		bin = strings.TrimSpace(bin)
		if bin == "" {
			return errors.New("empty foreground re-exec binary path")
		}
		mu.Lock()
		if shutdownRequested || pendingReexec != "" || agentShuttingDown.Load() {
			mu.Unlock()
			return errors.New("agent is shutting down")
		}
		pendingReexec = bin
		shutdownRequested = true
		mu.Unlock()
		if triggerShutdown != nil {
			triggerShutdown()
		}
		return nil
	}
	markExternalShutdown := func() {
		mu.Lock()
		shutdownRequested = true
		mu.Unlock()
		if triggerShutdown != nil {
			triggerShutdown()
		}
	}
	getPending := func() string {
		mu.Lock()
		p := pendingReexec
		mu.Unlock()
		return p
	}
	return handler, markExternalShutdown, getPending
}
func executeForegroundReexec(reexecPath string, args, env []string, execFn func(string, []string, []string) error) error {
	_ = closeActiveAgentInstanceLock()
	if execFn == nil {
		execFn = execReplaceProcess
	}
	if err := execFn(reexecPath, args, env); err != nil {
		rollbackPendingForegroundUpgrade()
		return err
	}
	return nil
}

func waitSignalOrTimeoutBool(ch <-chan struct{}, timeout time.Duration) bool {
	if ch == nil {
		return true
	}
	if timeout <= 0 {
		<-ch
		return true
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-ch:
		return true
	case <-t.C:
		return false
	}
}
func waitSignalOrTimeout(ch <-chan struct{}, timeout time.Duration) {
	_ = waitSignalOrTimeoutBool(ch, timeout)
}

func main() {
	cfgPath, onceReg, showVer := flag.String("config", defaultConfigPath, "config file"), flag.Bool("register", false, "register and exit"), flag.Bool("version", false, "print version and exit")
	flag.BoolVar(showVer, "v", false, "print version and exit")
	flag.Parse()
	if *showVer {
		fmt.Println(Version)
		return
	}
	resolved, cfg, err := loadConfigWithFallback(*cfgPath)
	doIf(err != nil, func() { fatal("load config: %v", err) })
	cfg.Interval, activeConfigPath = mapBool(cfg.Interval <= 0, 30, cfg.Interval), resolved
	cfg.PanelURL = cmp.Or(canonicalPanelURL(cfg.PanelURL), strings.TrimRight(cfg.PanelURL, "/"))
	configureAgentInstanceContext(resolved, cfg.PanelURL)
	if err := runErr(func() error { return initializeAgentInstallation(resolved, cfg.Token) }, func() error { return configureAgentManagementProxy(cfg.ProxyURL) }); err != nil {
		fatal("startup configuration: %v", err)
	}
	setRuntimePanelURL(cfg.PanelURL)
	runtimeAgentToken.Store(cfg.Token)
	if *onceReg {
		doIf(register(cfg) != nil, func() { fatal("register failed") })
		return
	}
	lk, err := acquireAgentInstanceLock(resolved)
	doIf(err != nil, func() { fatal("single-instance lock: %v", err) })
	setActiveAgentInstanceLock(lk)
	defer closeActiveAgentInstanceLock()
	if reexecPath := runAgentLoop(cfg); reexecPath != "" {
		if err := executeForegroundReexec(reexecPath, os.Args, os.Environ(), execReplaceProcess); err != nil {
			fatal("re-exec upgraded agent %s: %v", reexecPath, err)
		}
	}
}
func runAgentLoop(cfg Config) string {
	stateLock, err := acquireAgentStateLock(trafficStateDir)
	doIf(err != nil, func() { fatal("acquire Agent state lock: %v", err) })
	defer stateLock.Close()
	sigCh, shutdownCh := make(chan os.Signal, 2), make(chan struct{})
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)
	var shutdownOnce sync.Once
	triggerShutdown := func() { beginAgentShutdown(); shutdownOnce.Do(func() { close(shutdownCh) }) }
	reexecHandler, triggerSignalShutdown, getReexec := newForegroundReexecCoordinator(triggerShutdown)
	setForegroundReexecHandler(reexecHandler)
	defer setForegroundReexecHandler(nil)
	go func() {
		select {
		case <-sigCh:
			triggerSignalShutdown()
		case <-shutdownCh:
		}
	}()
	restoreDone := make(chan struct{})
	var stopPprof func()
	defer func() {
		beginAgentShutdown()
		if stopPprof != nil {
			stopPprof()
		}
		agentDesiredStatePushes.stopAndWait(5 * time.Second)
		waitSignalOrTimeout(restoreDone, 5*time.Second)
		stopActionWorkersAndWait(5 * time.Second)
		flushDesiredActionRecordsOnce()
		processSupervisor.stopAll()
		if getReexec() != "" {
			rtUpgraded, realmUpgraded := consumePendingForegroundRuntimeReclaim()
			if rtUpgraded {
				reclaimOrphanedManagedServiceByName(runtimeServiceName)
				reclaimOrphanedManagedServiceByName(tunnelRuntimeServiceName)
			}
			if realmUpgraded {
				reclaimOrphanedManagedServiceByName(realmRuntimeServiceName)
				reclaimOrphanedManagedServiceByName(realmTunnelExitServiceName)
			}
		}
		stopRustDataplane()
		stopAllJustForwardTunnelProbes()
		stopJustForwardEBPFManager(getReexec() != "")
		stopAllProtocolGuards()
		stopAllFailoverProxies()
		shutdownIperf3Server("Agent 进程关闭")
		stopAllLinkSpeedSessions()
		closeAllPooledUnixClients()
	}()
	restoreCountingChainStates(agentBootID)
	startAgentLogMaintenance()
	stopPprof = startOptionalAgentPprofServer()
	enableRustDataplaneIfAvailable()
	if err := register(cfg); err != nil {
		logAgentCommError("register", err)
	} else {
		cleanupStaleUpgradeBackupsOnce()
	}
	resetDesiredActionRecordsAfterAgentUpgrade()
	startDesiredActionRecordsFlusher()
	startActionStatusReporter()
	for _, fn := range []func(){actionWorker, func() { selfTestPoller(cfg) }, func() { agentEventStream(cfg) }, func() { agentPresenceLoop(cfg) }, func() { agentMetricsScheduler(cfg) }, agentDNSWatchScheduler} {
		go fn()
	}
	go func() {
		defer close(restoreDone)
		doIf(!agentShuttingDown.Load() && !agentSuperseded.Load(), func() { restorePersistedJustForwardRuntimes(cfg); wakeHeartbeat() })
	}()
	var lastFull time.Time
	for metricsOnly := false; !isChannelClosed(shutdownCh); {
		if agentSuperseded.Load() {
			if waitSignalOrTimeoutBool(shutdownCh, time.Minute) {
				return getReexec()
			}
			continue
		}
		pending := atomic.LoadInt64(&actionPendingCount)
		fromSSE, urgent, forceRec, mWake, now := heartbeatWakeFromSSE.Swap(false), heartbeatUrgentWakeFromSSE.Swap(false), heartbeatForceReconcileWake.Swap(false), heartbeatMetricsWake.Swap(false), time.Now()
		useKeepalive := (!forceRec && shouldUseBusyHeartbeat(fromSSE, urgent, pending, lastFull, now)) || shouldUseMetricsOnlyHeartbeat(metricsOnly || mWake, fromSSE, urgent, forceRec, pending, lastFull, now)
		var res heartbeatResult
		var herr error
		var forceAudit bool
		if useKeepalive {
			res, herr = heartbeatKeepalive(cfg)
		} else {
			forceAudit = metricsOnly && !lastFull.IsZero() && now.Sub(lastFull) >= agentFullHeartbeatInterval
			res, herr = heartbeat(cfg, fromSSE || urgent || forceRec || forceAudit)
		}
		skipped := errors.Is(herr, errHeartbeatRequestInFlight)
		if skipped {
			restoreHeartbeatWakeIntent(fromSSE, urgent, forceRec || forceAudit)
			doIf(mWake, func() { heartbeatMetricsWake.Store(true) })
		} else if herr != nil {
			logAgentCommError(mapBool(useKeepalive, "heartbeat-keepalive", "heartbeat"), herr)
		} else {
			lastMetricsHeartbeatAt.Store(time.Now().UnixMilli())
			metricsOnly = res.MetricsOnly
			doIf(!useKeepalive && res.ReconciliationCoalesced, func() { restoreHeartbeatWakeIntent(fromSSE, urgent, forceRec || forceAudit) })
			doIf(!useKeepalive && !res.ReconciliationCoalesced, func() { lastFull = time.Now() })
		}
		iv := res.NextInterval
		switch {
		case skipped:
			iv = int(agentPresenceInterval / time.Second)
		case herr != nil:
			iv = cfg.Interval
		case useKeepalive:
			iv = mapBool(iv < 2, cfg.Interval, iv)
		case res.ReconciliationCoalesced:
			iv = 5
		default:
			iv = jitterSuccessfulHeartbeatDelaySeconds(successfulHeartbeatDelaySeconds(iv, cfg.Interval, agentPresenceSupported.Load(), agentEventStreamConnected.Load()))
		}
		wt := time.NewTimer(time.Duration(max(iv, 2)) * time.Second)
		select {
		case <-shutdownCh:
			stopProtocolGuardRateTimer(wt)
			return getReexec()
		case <-heartbeatWakeCh:
			stopProtocolGuardRateTimer(wt)
		case <-wt.C:
		}
	}
	return getReexec()
}
