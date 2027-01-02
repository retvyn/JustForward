//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	jfTCFilterPriority         uint16 = 42
	jfTCFilterHandle           uint32 = 0x4A000001
	jfDNSResolveTimeout               = 3 * time.Second
	jfHostPortsRefreshInterval        = 10 * time.Second
	jfBPFLoadFailureBackoff           = 30 * time.Second
)

type justforwardActiveRule struct {
	spec, lastAppliedSpec                  PortForwardSpec
	generation, backendStart, backendCount uint32
	hasBackendSlot, hasRateEntry           bool
	ruleKeys                               []jfBPFRuleKey
	resolvedAddrs                          []string
	backends                               []jfBPFBackendVal
	failCounts, succCounts                 []int
	ewmaRttUs                              []uint64
	lastBpsLimit                           uint64
	configSig                              string
}

type justforwardEBPFManager struct {
	mu                     sync.Mutex
	loaded, watcherStarted bool
	pinRoot, statsEpoch    string
	coll                   *ebpf.Collection
	lastLoadErr            error
	lastLoadFailedAt       time.Time
	attachedIfaces         map[int]string
	xdpAttachedIfaces      map[int]string
	explicitIfaces         map[string]bool
	rules                  map[int]*justforwardActiveRule
	slotPool               jfBackendSlotPool
	hostListeningPorts     []int
	hostPortsFetchedAtUnix atomic.Int64
	perCPUStats            []jfBPFRuleStats
	stopCh                 chan struct{}
	probeTrigger           chan struct{}
	bgCancel               context.CancelFunc
	stopping               atomic.Bool
	resolveFn              func(context.Context, PortForwardSpec) ([]jfBPFBackendVal, []string, []int, error)
}

var jfEBPFManager = &justforwardEBPFManager{
	attachedIfaces: map[int]string{}, xdpAttachedIfaces: map[int]string{},
	explicitIfaces: map[string]bool{}, rules: map[int]*justforwardActiveRule{},
}

func (m *justforwardEBPFManager) sockhashMapPath() string {
	return filepath.Join(m.pinDir(), "jf_sockhash_map")
}
func (m *justforwardEBPFManager) sockMetaMapPath() string {
	return filepath.Join(m.pinDir(), "jf_sock_meta_map")
}

func (m *justforwardEBPFManager) pinDir() string {
	if m.pinRoot != "" {
		return m.pinRoot
	}
	return justforwardBPFPinRoot()
}

func (m *justforwardEBPFManager) ensureLoadedLocked() error {
	if m.loaded && m.coll != nil {
		return nil
	}
	if m.lastLoadErr != nil && time.Since(m.lastLoadFailedAt) < jfBPFLoadFailureBackoff {
		return m.lastLoadErr
	}
	fail := func(err error) error {
		m.lastLoadErr, m.lastLoadFailedAt = err, time.Now()
		return err
	}
	if capRes := probeJustForwardCapability(); !capRes.Supported {
		return fail(fmt.Errorf("JustForward native engine unsupported on this host: %s", capRes.Reason))
	}
	_ = rlimit.RemoveMemlock()
	pinDir := m.pinDir()
	if err := os.MkdirAll(pinDir, 0755); err != nil {
		return fail(fmt.Errorf("create BPF pin directory %s: %w", pinDir, err))
	}
	spec, err := loadJustForwardCollectionSpec(runtime.GOARCH)
	if err != nil {
		return fail(err)
	}
	const bpfFNoCommonLRU uint32 = 1 << 1
	possibleCPUs := uint32(max(ebpf.MustPossibleCPU(), 1))
	for name, ms := range spec.Maps {
		if name != "jf_scratch_map" {
			ms.Pinning = ebpf.PinByName
			// Linux kernel rounds BPF_F_NO_COMMON_LRU max_entries up to a multiple of num_possible_cpus()
			// (e.g. 262144 -> 262152 on 12/24/48/96-core hosts). Align ms.MaxEntries with a compatible
			// existing pinned map so exec-upgrade reopens live NAT maps cleanly instead of wiping them.
			if ms.Type == ebpf.LRUHash && (ms.Flags&bpfFNoCommonLRU) != 0 {
				if pinned, perr := ebpf.LoadPinnedMap(filepath.Join(pinDir, name), nil); perr == nil {
					if info, ierr := pinned.Info(); ierr == nil &&
						info.Type == ms.Type &&
						info.KeySize == ms.KeySize &&
						info.ValueSize == ms.ValueSize &&
						info.Flags == ms.Flags &&
						info.MaxEntries >= ms.MaxEntries &&
						info.MaxEntries <= ms.MaxEntries+possibleCPUs*4 {
						ms.MaxEntries = info.MaxEntries
					}
					_ = pinned.Close()
				}
			}
		}
	}
	opts := ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: pinDir}}
	coll, err := ebpf.NewCollectionWithOptions(spec, opts)
	if err != nil {
		firstErr := err
		_ = removeBPFPinnedMaps(pinDir)
		if mkErr := os.MkdirAll(pinDir, 0755); mkErr != nil {
			return fail(fmt.Errorf("recreate BPF pin directory %s after %v: %w", pinDir, firstErr, mkErr))
		}
		if coll, err = ebpf.NewCollectionWithOptions(spec, opts); err != nil {
			return fail(fmt.Errorf("load JustForward BPF collection: %w (initial: %v)", err, firstErr))
		}
	}
	if err := attachSockmapPrograms(coll); err != nil {
		coll.Close()
		return fail(err)
	}
	m.lastLoadErr, m.lastLoadFailedAt = nil, time.Time{}
	m.coll, m.loaded, m.pinRoot, m.statsEpoch = coll, true, pinDir, loadOrCreateJustForwardBPFStatsEpoch()
	m.stopping.Store(false)
	if n := ebpf.MustPossibleCPU(); len(m.perCPUStats) != n {
		m.perCPUStats = make([]jfBPFRuleStats, n)
	}
	// C-04: enable IPv4/IPv6 kernel forwarding while preserving IPv6 RA (accept_ra=2).
	_ = enableIPForwarding(hostSupportsIPv6Fn())
	// C-03: rehydrate live pinned BPF rules & backend slots before touching jf_active_ports_map.
	m.rehydratePinnedRulesLocked()
	m.syncNatConfigLocked()
	m.syncInterfacesAndTCFiltersLocked()
	m.syncLocalPortsBitmapLocked()
	m.syncActivePortsBitmapLocked()
	m.startBackgroundLoopsLocked()
	return nil
}

func (m *justforwardEBPFManager) rehydratePinnedRulesLocked() {
	if m.coll == nil {
		return
	}
	rulesMap, backendsMap, genMap := m.coll.Maps["jf_rules_map"], m.coll.Maps["jf_backends_map"], m.coll.Maps["jf_rule_gen_map"]
	rateMap, lbRRMap, statsMap, sockMetaMap := m.coll.Maps["jf_rate_map"], m.coll.Maps["jf_lb_rr_map"], m.coll.Maps["jf_stats_map"], m.coll.Maps["jf_sock_meta_map"]
	if rulesMap == nil {
		return
	}
	liveSockmapRuleIDs := map[uint32]bool{}
	if sockMetaMap != nil {
		var smk uint64
		var smv jfBPFSockMeta
		for it := sockMetaMap.Iterate(); it.Next(&smk, &smv); {
			if smv.RuleID != 0 {
				liveSockmapRuleIDs[smv.RuleID] = true
			}
		}
	}
	type rehydratedMeta struct {
		hasTCP, hasUDP, hasTCPTCL4, hasTCPSockmap, hasRateLimited, hasCumulative bool
		lbStrategy                                                               uint8
	}
	metaByRule := map[int]*rehydratedMeta{}
	var rk jfBPFRuleKey
	var rv jfBPFRuleVal
	liveRuleIDs := map[uint32]bool{}
	for it := rulesMap.Iterate(); it.Next(&rk, &rv); {
		if rv.RuleID == 0 || (rv.Flags&jfBPFRuleFlagActive) == 0 {
			continue
		}
		rid := int(rv.RuleID)
		liveRuleIDs[rv.RuleID] = true
		meta := metaByRule[rid]
		if meta == nil {
			meta = &rehydratedMeta{lbStrategy: rv.LBStrategy}
			metaByRule[rid] = meta
		}
		if rk.Proto == jfBPFProtoTCP {
			meta.hasTCP = true
		} else if rk.Proto == jfBPFProtoUDP {
			meta.hasUDP = true
		}
		if (rv.Flags & jfBPFRuleFlagTCPTCL4) != 0 {
			meta.hasTCPTCL4 = true
		}
		if (rv.Flags & jfBPFRuleFlagTCPSockmap) != 0 {
			meta.hasTCPSockmap = true
		}
		if (rv.Flags & jfBPFRuleFlagRateLimited) != 0 {
			meta.hasRateLimited = true
		}
		if rv.TotalWeight > 0 {
			meta.hasCumulative = true
		}
		if meta.lbStrategy == 0 && rv.LBStrategy != 0 {
			meta.lbStrategy = rv.LBStrategy
		}
		active := m.rules[rid]
		if active == nil {
			listenPort := int(htonsU16(rk.ListenPort))
			bindIP := ""
			if addr, ok := jfIPToAddr(rk.BindIP, rk.Family); ok {
				bindIP = addr.String()
			}
			ifaceName := ""
			if (rv.Flags&jfBPFRuleFlagHasEgress) != 0 && rv.EgressIfindex > 0 {
				if l, err := netlink.LinkByIndex(int(rv.EgressIfindex)); err == nil && l.Attrs() != nil {
					ifaceName = l.Attrs().Name
				}
			}
			reSpec := PortForwardSpec{RuleID: rid, Tool: "justforward", ListenPort: listenPort, BindIP: bindIP, InterfaceName: ifaceName}
			active = &justforwardActiveRule{
				spec:            reSpec,
				lastAppliedSpec: reSpec,
				generation:      rv.Generation,
				backendStart:    rv.BackendStart,
				backendCount:    rv.BackendCount,
				hasBackendSlot:  true,
			}
			m.rules[rid] = active
			m.slotPool.reserve(rv.BackendStart)
		} else {
			active.generation = max(active.generation, rv.Generation)
			if !active.hasBackendSlot {
				active.backendStart, active.backendCount, active.hasBackendSlot = rv.BackendStart, rv.BackendCount, true
				m.slotPool.reserve(rv.BackendStart)
			}
		}
		active.ruleKeys = append(active.ruleKeys, rk)
		if genMap != nil {
			gv := justforwardRuleGenValue(active.generation, (rv.Flags&jfBPFRuleFlagRateLimited) != 0)
			_ = genMap.Update(&rv.RuleID, &gv, ebpf.UpdateAny)
		}
	}
	legacyWeightRules := map[int]bool{}
	for rid, meta := range metaByRule {
		active := m.rules[rid]
		if active == nil {
			continue
		}
		if backendsMap != nil && active.backendCount > 0 && len(active.backends) == 0 {
			cnt := min(int(active.backendCount), jfBPFMaxBackendsPerRule)
			pinned := make([]jfBPFBackendVal, 0, cnt)
			for i := range cnt {
				slot := active.backendStart + uint32(i)
				var bv jfBPFBackendVal
				if backendsMap.Lookup(&slot, &bv) == nil && bv.Port != 0 {
					pinned = append(pinned, bv)
				}
			}
			if len(pinned) > 0 {
				rawBackends := decodeJustForwardBPFBackends(pinned, meta.hasCumulative)
				addrs := make([]string, 0, len(rawBackends))
				for _, b := range rawBackends {
					if addr, ok := jfIPToAddr(b.IP, b.Family); ok {
						addrs = append(addrs, net.JoinHostPort(addr.String(), strconv.Itoa(int(htonsU16(b.Port)))))
					}
				}
				if len(addrs) == len(rawBackends) {
					active.backends = rawBackends
					active.resolvedAddrs = addrs
					active.failCounts = make([]int, len(rawBackends))
					active.succCounts = make([]int, len(rawBackends))
					active.ewmaRttUs = make([]uint64, len(rawBackends))
				}
			}
		}
		if !meta.hasCumulative && len(active.backends) > 0 {
			for _, k := range active.ruleKeys {
				if computeJustForwardHealthyTotalWeight(active.backends, k.Family) > 0 {
					legacyWeightRules[rid] = true
					break
				}
			}
		}
		proto, tcpMode := reconstructJustForwardRehydratedMode(meta.hasTCP, meta.hasUDP, meta.hasTCPTCL4, meta.hasTCPSockmap || liveSockmapRuleIDs[uint32(rid)])
		active.spec.Protocol = proto
		active.spec.JustForwardTCPMode = tcpMode
		if active.spec.Balance == "" {
			active.spec.Balance = justForwardBalanceStrategyName(meta.lbStrategy)
		}
		if meta.hasRateLimited && rateMap != nil {
			ridU32 := uint32(rid)
			var rs jfBPFRateState
			if rateMap.Lookup(&ridU32, &rs) == nil && rs.BpsOut > 0 {
				active.hasRateEntry, active.lastBpsLimit = true, rs.BpsOut
				active.spec.RateLimitMbps = int(rs.BpsOut / 125_000)
			}
		}
		active.lastAppliedSpec.Protocol = active.spec.Protocol
		active.lastAppliedSpec.JustForwardTCPMode = active.spec.JustForwardTCPMode
		active.lastAppliedSpec.Balance = active.spec.Balance
		active.lastAppliedSpec.RateLimitMbps = active.spec.RateLimitMbps
	}
	// Seamlessly upgrade legacy pre-weighted pinned maps to cumulative weights with ZERO generation bump.
	if backendsMap != nil {
		for rid := range legacyWeightRules {
			if active := m.rules[rid]; active != nil {
				m.syncRuleBackendsAndTotalsLocked(active, backendsMap, rulesMap)
			}
		}
	}
	for _, u32Map := range []*ebpf.Map{genMap, lbRRMap} {
		if u32Map == nil {
			continue
		}
		var k, v uint32
		var stale []uint32
		for it := u32Map.Iterate(); it.Next(&k, &v); {
			if !liveRuleIDs[k] {
				stale = append(stale, k)
			}
		}
		for _, k := range stale {
			_ = u32Map.Delete(&k)
		}
	}
	if rateMap != nil {
		var k uint32
		var rvRate jfBPFRateState
		var stale []uint32
		for it := rateMap.Iterate(); it.Next(&k, &rvRate); {
			if !liveRuleIDs[k] && !liveSockmapRuleIDs[k] {
				stale = append(stale, k)
			}
		}
		for _, k := range stale {
			_ = rateMap.Delete(&k)
		}
	}
	if statsMap != nil {
		var sk uint32
		perCPU := make([]jfBPFRuleStats, max(ebpf.MustPossibleCPU(), 1))
		var stale []uint32
		for it := statsMap.Iterate(); it.Next(&sk, &perCPU); {
			if !liveRuleIDs[sk] && !liveSockmapRuleIDs[sk] {
				stale = append(stale, sk)
			}
		}
		for _, k := range stale {
			_ = statsMap.Delete(&k)
		}
	}
}

func rawAttachOrReplaceSockmap(targetFD int, prog *ebpf.Program, attach ebpf.AttachType) error {
	err := link.RawAttachProgram(link.RawAttachProgramOptions{Target: targetFD, Program: prog, Attach: attach})
	if err == nil {
		return nil
	}
	if errors.Is(err, unix.EEXIST) {
		// On exec-upgrade, prefer replacing the previously attached verdict/parser program;
		// ignore EINVAL/EOPNOTSUPP on older kernels where sk_skb replace is unsupported.
		rerr := link.RawAttachProgram(link.RawAttachProgramOptions{Target: targetFD, Program: prog, Attach: attach, Flags: unix.BPF_F_REPLACE})
		if rerr == nil || errors.Is(rerr, unix.EINVAL) || errors.Is(rerr, unix.EOPNOTSUPP) || errors.Is(rerr, unix.EEXIST) {
			return nil
		}
		return rerr
	}
	return err
}

func attachSockmapPrograms(coll *ebpf.Collection) error {
	sockhash, parser, verdict := coll.Maps["jf_sockhash_map"], coll.Programs["jf_sockmap_parser"], coll.Programs["jf_sockmap_verdict"]
	if sockhash == nil || verdict == nil {
		return errors.New("JustForward BPF collection missing sockmap programs or map")
	}
	verdictErr := rawAttachOrReplaceSockmap(sockhash.FD(), verdict, ebpf.AttachSkSKBVerdict)
	if verdictErr == nil {
		return nil
	}
	if parser == nil {
		return fmt.Errorf("attach sk_skb verdict failed (%v) and stream_parser program missing", verdictErr)
	}
	for _, step := range []struct {
		name string
		prog *ebpf.Program
		att  ebpf.AttachType
	}{{"stream_parser", parser, ebpf.AttachSkSKBStreamParser}, {"stream_verdict", verdict, ebpf.AttachSkSKBStreamVerdict}} {
		if err := rawAttachOrReplaceSockmap(sockhash.FD(), step.prog, step.att); err != nil {
			return fmt.Errorf("attach sk_skb %s: %w (verdict: %v)", step.name, err, verdictErr)
		}
	}
	return nil
}

func loadOrCreateJustForwardBPFStatsEpoch() string {
	runDir := "/run/justforward"
	if os.MkdirAll(runDir, 0700) != nil {
		runDir = os.TempDir()
	}
	epochFile := filepath.Join(runDir, "ebpf_stats_epoch")
	if raw, err := os.ReadFile(epochFile); err == nil {
		if s := strings.TrimSpace(string(raw)); len(s) == 64 {
			return s
		}
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("justforward-bpf:%d:%d", os.Getpid(), time.Now().UnixNano())))
	ep := hex.EncodeToString(sum[:])
	_ = os.WriteFile(epochFile, []byte(ep+"\n"), 0600)
	return ep
}

func (m *justforwardEBPFManager) syncNatConfigLocked() {
	if m.coll == nil || m.coll.Maps["jf_nat_config_map"] == nil {
		return
	}
	start, length := parseNatPortRangeEnv(os.Getenv("JUSTFORWARD_NAT_PORT_RANGE"))
	key, val := uint32(0), jfBPFNatConfig{PoolStart: start, PoolLen: length}
	_ = m.coll.Maps["jf_nat_config_map"].Update(&key, &val, ebpf.UpdateAny)
}

func (m *justforwardEBPFManager) syncPortsBitmapLocked(mapName string, ports []int) {
	if m.coll == nil {
		return
	}
	bm := m.coll.Maps[mapName]
	if bm == nil {
		return
	}
	words := buildLocalPortsBitmap(ports)
	for i := uint32(0); i < jfBPFLocalPortWords; i++ {
		v := words[i]
		_ = bm.Update(&i, &v, ebpf.UpdateAny)
	}
}

func (m *justforwardEBPFManager) syncLocalPortsBitmapLocked() {
	ports := make([]int, 0, len(m.hostListeningPorts)+len(m.rules))
	ports = append(ports, m.hostListeningPorts...)
	for _, r := range m.rules {
		if r != nil && r.spec.ListenPort > 0 {
			ports = append(ports, r.spec.ListenPort)
		}
	}
	m.syncPortsBitmapLocked("jf_local_ports_map", ports)
}

func (m *justforwardEBPFManager) syncActivePortsBitmapLocked() {
	ports := make([]int, 0, len(m.rules))
	for _, r := range m.rules {
		if r != nil && len(r.ruleKeys) > 0 && r.spec.ListenPort > 0 {
			ports = append(ports, r.spec.ListenPort)
		}
	}
	m.syncPortsBitmapLocked("jf_active_ports_map", ports)
}

func collectHostListeningPorts() []int {
	var ports []int
	seen, scratch := map[int]bool{}, make([]byte, 64*1024)
	for _, pf := range []struct {
		path  string
		isTCP bool
	}{{"/proc/net/tcp", true}, {"/proc/net/tcp6", true}, {"/proc/net/udp", false}, {"/proc/net/udp6", false}} {
		if f, err := os.Open(pf.path); err == nil {
			ports = parseProcNetListeningPortsReader(f, pf.isTCP, scratch, seen, ports)
			_ = f.Close()
		}
	}
	return ports
}

func (m *justforwardEBPFManager) attachInterfaceLocked(linkObj netlink.Link) error {
	if m.coll == nil {
		return errors.New("BPF collection not loaded")
	}
	attrs := linkObj.Attrs()
	if attrs == nil {
		return nil
	}
	if err := ensureInterfaceFqQdisc(linkObj); err != nil {
		logRateLimited("jf-fq-"+attrs.Name, 2*time.Minute, "justforward fq qdisc setup skipped iface=%s: %v", attrs.Name, err)
	}
	// C-11: check QdiscList before adding clsact so we NEVER wipe live TC filters with QdiscReplace.
	qdiscs, qerr := netlink.QdiscList(linkObj)
	if qerr != nil || !slices.ContainsFunc(qdiscs, func(q netlink.Qdisc) bool {
		return q.Attrs() != nil && (q.Attrs().Parent == netlink.HANDLE_CLSACT || q.Type() == "clsact")
	}) {
		clsact := &netlink.GenericQdisc{QdiscAttrs: netlink.QdiscAttrs{LinkIndex: attrs.Index, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT}, QdiscType: "clsact"}
		if err := netlink.QdiscAdd(clsact); err != nil && !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("add clsact on %s: %w", attrs.Name, err)
		}
	}
	for _, hook := range []struct {
		name   string
		parent uint32
	}{{"jf_tc_ingress", netlink.HANDLE_MIN_INGRESS}, {"jf_tc_egress", netlink.HANDLE_MIN_EGRESS}} {
		prog := m.coll.Programs[hook.name]
		if prog == nil {
			return fmt.Errorf("missing %s in collection", hook.name)
		}
		if err := netlink.FilterReplace(&netlink.BpfFilter{
			FilterAttrs:  netlink.FilterAttrs{LinkIndex: attrs.Index, Parent: hook.parent, Handle: jfTCFilterHandle, Priority: jfTCFilterPriority, Protocol: unix.ETH_P_ALL},
			Fd:           prog.FD(),
			Name:         hook.name,
			DirectAction: true,
		}); err != nil {
			return fmt.Errorf("attach %s on %s: %w", hook.name, attrs.Name, err)
		}
	}
	m.attachedIfaces[attrs.Index] = attrs.Name
	m.syncInterfaceIPsLocked(linkObj)
	m.attachInterfaceXDPLocked(linkObj)
	return nil
}

func detachOwnedJustForwardXDPLocked(linkObj netlink.Link) {
	if linkObj == nil || linkObj.Attrs() == nil || linkObj.Attrs().Xdp == nil || !linkObj.Attrs().Xdp.Attached || linkObj.Attrs().Xdp.ProgId == 0 {
		return
	}
	prog, err := ebpf.NewProgramFromID(ebpf.ProgramID(linkObj.Attrs().Xdp.ProgId))
	if err != nil {
		return
	}
	defer prog.Close()
	if info, err := prog.Info(); err == nil && strings.HasPrefix(info.Name, "jf_xdp") {
		_ = netlink.LinkSetXdpFdWithFlags(linkObj, -1, int(link.XDPDriverMode))
		_ = netlink.LinkSetXdpFdWithFlags(linkObj, -1, 0)
	}
}

func (m *justforwardEBPFManager) xdpProgAlreadyAttachedLocked(linkObj netlink.Link) bool {
	if m.coll == nil || linkObj == nil || linkObj.Attrs() == nil || linkObj.Attrs().Xdp == nil || !linkObj.Attrs().Xdp.Attached || linkObj.Attrs().Xdp.ProgId == 0 {
		return false
	}
	prog := m.coll.Programs["jf_xdp_udp_ingress"]
	if prog == nil {
		return false
	}
	info, err := prog.Info()
	if err != nil {
		return false
	}
	id, ok := info.ID()
	return ok && uint32(id) == linkObj.Attrs().Xdp.ProgId
}

func (m *justforwardEBPFManager) attachInterfaceXDPLocked(linkObj netlink.Link) {
	if m.coll == nil || linkObj == nil || linkObj.Attrs() == nil || m.coll.Programs["jf_xdp_udp_ingress"] == nil {
		return
	}
	attrs, devMap := linkObj.Attrs(), m.coll.Maps["jf_tx_devmap"]
	ifIdx := uint32(attrs.Index)
	if !justforwardXDPEnabled() || !supportsNativeXDPInterfaceType(linkObj.Type()) {
		if devMap != nil {
			_ = devMap.Delete(&ifIdx)
		}
		detachOwnedJustForwardXDPLocked(linkObj)
		delete(m.xdpAttachedIfaces, attrs.Index)
		return
	}
	// Never re-issue LinkSetXdpFdWithFlags when our exact XDP program ID is already attached:
	// do_setlink() unconditionally emits RTM_NEWLINK which would create an infinite feedback storm.
	if !m.xdpProgAlreadyAttachedLocked(linkObj) {
		if err := netlink.LinkSetXdpFdWithFlags(linkObj, m.coll.Programs["jf_xdp_udp_ingress"].FD(), int(link.XDPDriverMode)); err != nil {
			if devMap != nil {
				_ = devMap.Delete(&ifIdx)
			}
			return
		}
	}
	if m.xdpAttachedIfaces == nil {
		m.xdpAttachedIfaces = map[int]string{}
	}
	m.xdpAttachedIfaces[attrs.Index] = attrs.Name
	if devMap != nil {
		_ = devMap.Update(&ifIdx, &ifIdx, ebpf.UpdateAny)
	}
}

func (m *justforwardEBPFManager) syncInterfaceIPsLocked(linkObj netlink.Link) {
	if m.coll == nil || m.coll.Maps["jf_iface_ip_map"] == nil {
		return
	}
	ipMap, idx := m.coll.Maps["jf_iface_ip_map"], uint32(linkObj.Attrs().Index)
	for _, fam := range [2][2]int{{netlink.FAMILY_V4, int(jfBPFAfInet)}, {netlink.FAMILY_V6, int(jfBPFAfInet6)}} {
		addrs, err := netlink.AddrList(linkObj, fam[0])
		if err != nil {
			continue
		}
		var best netip.Addr
		for _, a := range addrs {
			if parsed, ok := netip.AddrFromSlice(a.IP); ok {
				parsed = parsed.Unmap()
				if !parsed.IsLoopback() && !parsed.IsLinkLocalUnicast() && !parsed.IsMulticast() && (!best.IsValid() || (best.IsPrivate() && !parsed.IsPrivate())) {
					best = parsed
				}
			}
		}
		if ipVal, _, ok := addrToJFIP(best); ok {
			key := jfBPFIfaceKey{Ifindex: idx, Family: uint32(fam[1])}
			_ = ipMap.Update(&key, &ipVal, ebpf.UpdateAny)
		}
	}
}

func (m *justforwardEBPFManager) syncInterfacesAndTCFiltersLocked() {
	links, err := netlink.LinkList()
	if err != nil {
		return
	}
	for _, l := range links {
		if attrs := l.Attrs(); attrs != nil && isBusinessNetworkInterface(attrs.Name, attrs.Flags, m.explicitIfaces) {
			if err := m.attachInterfaceLocked(l); err != nil {
				logRateLimited("jf-tc-attach-"+attrs.Name, 2*time.Minute, "justforward TC attach failed iface=%s: %v", attrs.Name, err)
			}
		}
	}
}

func (m *justforwardEBPFManager) startBackgroundLoopsLocked() {
	if m.watcherStarted {
		return
	}
	m.watcherStarted, m.stopCh, m.probeTrigger = true, make(chan struct{}), make(chan struct{}, 1)
	bgCtx, bgCancel := context.WithCancel(context.Background())
	m.bgCancel = bgCancel
	stopCh, probeTrigger := m.stopCh, m.probeTrigger
	go func() {
		ch, done := make(chan netlink.LinkUpdate, 32), make(chan struct{})
		defer close(done)
		if netlink.LinkSubscribe(ch, done) != nil {
			return
		}
		for {
			select {
			case <-stopCh:
				return
			case upd, ok := <-ch:
				if !ok {
					return
				}
				if upd.Link != nil && upd.Link.Attrs() != nil {
					attrs := upd.Link.Attrs()
					m.mu.Lock()
					if m.loaded {
						if upd.Header.Type == unix.RTM_DELLINK {
							delete(m.attachedIfaces, attrs.Index)
							delete(m.xdpAttachedIfaces, attrs.Index)
							if m.coll != nil && m.coll.Maps["jf_tx_devmap"] != nil {
								idx := uint32(attrs.Index)
								_ = m.coll.Maps["jf_tx_devmap"].Delete(&idx)
							}
						} else if isBusinessNetworkInterface(attrs.Name, attrs.Flags, m.explicitIfaces) {
							wantXDP := justforwardXDPEnabled() && supportsNativeXDPInterfaceType(upd.Link.Type())
							xdpOK := (!wantXDP && (attrs.Xdp == nil || !attrs.Xdp.Attached)) || (wantXDP && m.xdpProgAlreadyAttachedLocked(upd.Link))
							if prevName, already := m.attachedIfaces[attrs.Index]; already && prevName == attrs.Name && xdpOK {
								m.syncInterfaceIPsLocked(upd.Link)
							} else {
								_ = m.attachInterfaceLocked(upd.Link)
							}
						}
					}
					m.mu.Unlock()
				}
			}
		}
	}()
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-t.C:
				if m.stopping.Load() {
					return
				}
				hostPorts := collectHostListeningPorts()
				m.mu.Lock()
				if m.loaded && !m.stopping.Load() {
					m.hostListeningPorts = hostPorts
					m.hostPortsFetchedAtUnix.Store(time.Now().Unix())
					m.syncLocalPortsBitmapLocked()
				}
				m.mu.Unlock()
				m.refreshDDNSBackends(bgCtx)
			}
		}
	}()
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-probeTrigger:
				if m.stopping.Load() {
					return
				}
				m.probeMultiBackendHealthContext(bgCtx)
			case <-t.C:
				if m.stopping.Load() {
					return
				}
				m.probeMultiBackendHealthContext(bgCtx)
			}
		}
	}()
}

func (m *justforwardEBPFManager) triggerMultiBackendProbeLocked() {
	if m.probeTrigger == nil || m.stopping.Load() {
		return
	}
	select {
	case m.probeTrigger <- struct{}{}:
	default:
	}
}

func (m *justforwardEBPFManager) syncRuleBackendsAndTotalsLocked(active *justforwardActiveRule, backendsMap, rulesMap *ebpf.Map) {
	if active == nil || backendsMap == nil || len(active.backends) == 0 {
		return
	}
	encoded, totals := encodeJustForwardBPFBackends(active.backends)
	type pendingRuleUpdate struct {
		key jfBPFRuleKey
		val jfBPFRuleVal
	}
	var growUpdates []pendingRuleUpdate
	// Shrink TotalWeight BEFORE rewriting backend slots so concurrent BPF picks never exceed the
	// updated cumulative sums; grow TotalWeight AFTER rewriting backend slots for the same reason.
	if rulesMap != nil {
		for _, rk := range active.ruleKeys {
			var rv jfBPFRuleVal
			if rulesMap.Lookup(&rk, &rv) == nil {
				tw := totals[rk.Family]
				if tw < rv.TotalWeight {
					rv.TotalWeight = tw
					_ = rulesMap.Update(&rk, &rv, ebpf.UpdateAny)
				} else if tw > rv.TotalWeight {
					rv.TotalWeight = tw
					growUpdates = append(growUpdates, pendingRuleUpdate{key: rk, val: rv})
				}
			}
		}
	}
	for idx, eb := range encoded {
		slot := active.backendStart + uint32(idx)
		_ = backendsMap.Update(&slot, &eb, ebpf.UpdateAny)
	}
	for _, upd := range growUpdates {
		_ = rulesMap.Update(&upd.key, &upd.val, ebpf.UpdateAny)
	}
}
func (m *justforwardEBPFManager) probeMultiBackendHealth() {
	m.probeMultiBackendHealthContext(context.Background())
}

func (m *justforwardEBPFManager) probeMultiBackendHealthContext(ctx context.Context) {
	type probeTarget struct {
		ruleID, idx int
		addr        string
	}
	m.mu.Lock()
	var targets []probeTarget
	uniqueIdx := map[string]int{}
	var uniqueAddrs []string
	if m.loaded && m.coll != nil {
		for rid, active := range m.rules {
			if active != nil && len(active.ruleKeys) > 0 && len(active.resolvedAddrs) > 1 && normalizeForwardProtocol(active.spec.Protocol) != "udp" {
				for i, addr := range active.resolvedAddrs {
					targets = append(targets, probeTarget{rid, i, addr})
					if _, exists := uniqueIdx[addr]; !exists {
						uniqueIdx[addr] = len(uniqueAddrs)
						uniqueAddrs = append(uniqueAddrs, addr)
					}
				}
			}
		}
	}
	m.mu.Unlock()
	if len(uniqueAddrs) == 0 || ctx.Err() != nil {
		return
	}
	type probeOutcome struct {
		ok    bool
		rttUs uint64
	}
	outcomes, sem, dialer := make([]probeOutcome, len(uniqueAddrs)), make(chan struct{}, 16), &net.Dialer{Timeout: 1500 * time.Millisecond}
	var wg sync.WaitGroup
probeLoop:
	for i, addr := range uniqueAddrs {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break probeLoop
		}
		wg.Add(1)
		go func(pos int, addr string) {
			defer wg.Done()
			defer func() { <-sem }()
			probeCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
			defer cancel()
			start := time.Now()
			if conn, err := dialer.DialContext(probeCtx, "tcp", addr); err == nil {
				rttUs := uint64(max(time.Since(start).Microseconds(), 1))
				_ = conn.Close()
				outcomes[pos] = probeOutcome{ok: true, rttUs: rttUs}
			}
		}(i, addr)
	}
	wg.Wait()
	if ctx.Err() != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.loaded || m.coll == nil || m.stopping.Load() || m.coll.Maps["jf_backends_map"] == nil {
		return
	}
	backendsMap, rulesMap := m.coll.Maps["jf_backends_map"], m.coll.Maps["jf_rules_map"]
	weightsDirtyRules, probedRules := map[int]bool{}, map[int]bool{}
	for _, tgt := range targets {
		active := m.rules[tgt.ruleID]
		if active == nil || tgt.idx >= len(active.backends) || tgt.idx >= len(active.resolvedAddrs) || active.resolvedAddrs[tgt.idx] != tgt.addr {
			continue
		}
		res := outcomes[uniqueIdx[tgt.addr]]
		probedRules[tgt.ruleID] = true
		if len(active.failCounts) != len(active.backends) {
			active.failCounts = make([]int, len(active.backends))
		}
		if len(active.succCounts) != len(active.backends) {
			active.succCounts = make([]int, len(active.backends))
		}
		if len(active.ewmaRttUs) != len(active.backends) {
			active.ewmaRttUs = make([]uint64, len(active.backends))
		}
		prevH, nextH := active.backends[tgt.idx].Healthy, active.backends[tgt.idx].Healthy
		if res.ok {
			active.failCounts[tgt.idx] = 0
			active.ewmaRttUs[tgt.idx] = updateJustForwardEwmaRttUs(active.ewmaRttUs[tgt.idx], res.rttUs)
			if prevH == 0 {
				if active.succCounts[tgt.idx]++; active.succCounts[tgt.idx] >= 2 {
					nextH, active.succCounts[tgt.idx] = 1, 0
				}
			}
		} else {
			active.succCounts[tgt.idx] = 0
			if active.failCounts[tgt.idx]++; active.failCounts[tgt.idx] >= 2 {
				nextH = 0
			}
		}
		if nextH != prevH {
			active.backends[tgt.idx].Healthy = nextH
			weightsDirtyRules[tgt.ruleID] = true
		}
	}
	// Adaptive latency traffic offloading: adjust healthy backend weights without bumping generation
	// so existing flows stay unbroken while new flows shift smoothly toward lower-latency backends.
	for rid := range probedRules {
		active := m.rules[rid]
		if active == nil || parseJustForwardBalanceStrategy(active.spec.Balance) != jfBPFLBLatency {
			continue
		}
		if nextWeights, changed := computeJustForwardLatencyWeights(active.backends, active.ewmaRttUs); changed {
			for idx, w := range nextWeights {
				if idx < len(active.backends) && active.backends[idx].Weight != w {
					active.backends[idx].Weight = w
					weightsDirtyRules[rid] = true
				}
			}
		}
	}
	// In-place cumulative weight + TotalWeight sync with ZERO generation bump and ZERO rule-key deletion:
	// flows on healthy backends keep running without drops, while eBPF selectively fails over
	// only flows pinned to an unhealthy backend slot when healthy alternatives remain.
	for rid := range weightsDirtyRules {
		m.syncRuleBackendsAndTotalsLocked(m.rules[rid], backendsMap, rulesMap)
	}
}

func firstNonLoopbackInterfaceAddr(linkObj netlink.Link, wantV6 bool) net.IP {
	nlFam := netlink.FAMILY_V4
	if wantV6 {
		nlFam = netlink.FAMILY_V6
	}
	addrs, err := netlink.AddrList(linkObj, nlFam)
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		if parsed, ok := netip.AddrFromSlice(a.IP); ok {
			parsed = parsed.Unmap()
			if !parsed.IsLoopback() && !parsed.IsLinkLocalUnicast() && !parsed.IsMulticast() && !parsed.IsUnspecified() && wantV6 == parsed.Is6() {
				return net.IP(parsed.AsSlice())
			}
		}
	}
	return nil
}

func extractRouteSnatAndLink(routes []netlink.Route, wantV6 bool) (jfBPFIPAddr, int, bool) {
	for _, r := range routes {
		if r.LinkIndex <= 0 {
			continue
		}
		if parsed, ok := netip.AddrFromSlice(r.Src); ok {
			parsed = parsed.Unmap()
			if !parsed.IsLoopback() && !parsed.IsUnspecified() && !parsed.IsMulticast() && parsed.Is6() == wantV6 {
				if ipVal, _, ok := addrToJFIP(parsed); ok {
					return ipVal, r.LinkIndex, true
				}
			}
		}
		return jfBPFIPAddr{}, r.LinkIndex, true
	}
	return jfBPFIPAddr{}, 0, false
}

func resolveKernelRouteForBackend(dst netip.Addr, explicitIface string) (jfBPFIPAddr, int) {
	if !dst.IsValid() {
		return jfBPFIPAddr{}, 0
	}
	unmapped := dst.Unmap()
	wantV6, dstIP := unmapped.Is6(), net.IP(unmapped.AsSlice())
	explicitIface = strings.TrimSpace(explicitIface)
	isLoDst := unmapped.IsLoopback() || unmapped.IsUnspecified()
	isLoIface := strings.EqualFold(explicitIface, "lo")
	if (isLoDst && !isLoIface) || (!isLoDst && isLoIface) {
		explicitIface = ""
	} else if isLoDst && isLoIface {
		explicitIface = "lo"
	}
	if explicitIface != "" {
		if routes, err := netlink.RouteGetWithOptions(dstIP, &netlink.RouteGetOptions{Oif: explicitIface}); err == nil {
			if snat, idx, ok := extractRouteSnatAndLink(routes, wantV6); ok {
				return snat, idx
			}
		}
		if l, err := netlink.LinkByName(explicitIface); err == nil {
			if srcIP := firstNonLoopbackInterfaceAddr(l, wantV6); srcIP != nil {
				if routes, err := netlink.RouteGetWithOptions(dstIP, &netlink.RouteGetOptions{Oif: explicitIface, SrcAddr: srcIP}); err == nil {
					if snat, idx, ok := extractRouteSnatAndLink(routes, wantV6); ok {
						if snat == (jfBPFIPAddr{}) {
							if p, ok := netip.AddrFromSlice(srcIP); ok {
								snat, _, _ = addrToJFIP(p.Unmap())
							}
						}
						return snat, idx
					}
				}
			}
		}
	}
	if routes, err := netlink.RouteGet(dstIP); err == nil {
		if snat, idx, ok := extractRouteSnatAndLink(routes, wantV6); ok {
			return snat, idx
		}
	}
	return jfBPFIPAddr{}, 0
}

func (m *justforwardEBPFManager) resolveEndpointsForSpec(ctx context.Context, spec PortForwardSpec) ([]jfBPFBackendVal, []string, []int, error) {
	type rawTarget struct {
		host string
		port int
	}
	targets := []rawTarget{{spec.TargetHost, spec.TargetPort}}
	for _, extra := range spec.ExtraRemotes {
		if h, pStr, err := net.SplitHostPort(extra); err == nil {
			if p, err := strconv.Atoi(pStr); err == nil && validActionPort(p) {
				targets = append(targets, rawTarget{cleanForwardHost(h), p})
			}
		}
	}
	if len(targets) > jfBPFMaxBackendsPerRule {
		return nil, nil, nil, fmt.Errorf("too many backends for rule %d: %d exceeds kernel limit %d", spec.RuleID, len(targets), jfBPFMaxBackendsPerRule)
	}
	backends, addrs, seenIface := make([]jfBPFBackendVal, 0, len(targets)), make([]string, 0, len(targets)), map[int]bool{}
	var routeIfaces []int
	for _, t := range targets {
		var resolved netip.Addr
		if ip, err := netip.ParseAddr(t.host); err == nil {
			resolved = ip.Unmap()
		} else {
			dnsCtx, cancel := context.WithTimeout(ctx, jfDNSResolveTimeout)
			ips, err := net.DefaultResolver.LookupNetIP(dnsCtx, "ip", t.host)
			cancel()
			if err != nil || len(ips) == 0 {
				continue
			}
			resolved = ips[0].Unmap()
			for _, cand := range ips {
				if cand.Unmap().Is4() {
					resolved = cand.Unmap()
					break
				}
			}
		}
		ipVal, fam, ok := addrToJFIP(resolved)
		if !ok {
			continue
		}
		snatVal, outIdx := resolveKernelRouteForBackend(resolved, spec.InterfaceName)
		if outIdx > 0 && !seenIface[outIdx] {
			seenIface[outIdx], routeIfaces = true, append(routeIfaces, outIdx)
		}
		backends = append(backends, jfBPFBackendVal{Family: fam, Healthy: 1, Port: htonsU16(uint16(t.port)), Weight: 1, IP: ipVal, SnatIP: snatVal})
		addrs = append(addrs, net.JoinHostPort(resolved.String(), strconv.Itoa(t.port)))
	}
	if len(backends) == 0 {
		return nil, nil, nil, fmt.Errorf("failed to resolve any backend address for rule %d (%s:%d)", spec.RuleID, spec.TargetHost, spec.TargetPort)
	}
	return backends, addrs, routeIfaces, nil
}

func isPureTCPSockmapSpec(spec PortForwardSpec) bool {
	return isPureJustForwardUserspaceSpec(spec)
}

func (m *justforwardEBPFManager) refreshDDNSBackends(ctx context.Context) {
	type cand struct {
		ruleID  int
		spec    PortForwardSpec
		prevSig string
	}
	m.mu.Lock()
	var cands []cand
	resolveFn := m.resolveFn
	if m.loaded && m.coll != nil && !m.stopping.Load() {
		for rid, active := range m.rules {
			if active != nil && len(active.ruleKeys) > 0 && strings.TrimSpace(active.spec.TargetHost) != "" {
				cands = append(cands, cand{rid, active.spec, active.configSig})
			}
		}
	}
	m.mu.Unlock()
	if resolveFn == nil {
		resolveFn = m.resolveEndpointsForSpec
	}
	for _, c := range cands {
		if ctx.Err() != nil || m.stopping.Load() {
			return
		}
		backends, addrs, routeIfaces, err := resolveFn(ctx, c.spec)
		if err != nil || justforwardRuleConfigSig(c.spec, addrs, backends) == c.prevSig {
			continue
		}
		m.mu.Lock()
		if m.loaded && m.coll != nil && !m.stopping.Load() {
			if active := m.rules[c.ruleID]; active != nil && active.configSig == c.prevSig {
				_ = m.writeRuleMapsLocked(active, backends, addrs, routeIfaces, true)
			}
		}
		m.mu.Unlock()
	}
}

func justforwardRuleConfigSig(spec PortForwardSpec, addrs []string, backends []jfBPFBackendVal) string {
	var snat strings.Builder
	for i, b := range backends {
		if i > 0 {
			snat.WriteByte(',')
		}
		fmt.Fprintf(&snat, "%x:%x:%x:%x", b.SnatIP.V[0], b.SnatIP.V[1], b.SnatIP.V[2], b.SnatIP.V[3])
	}
	return fmt.Sprintf("%d|%s|%s|%s|%s|%s|%s|%d|%s|%s", spec.ListenPort, normalizeForwardProtocol(spec.Protocol), spec.BindIP, spec.InterfaceName, normalizeJustForwardTCPMode(spec.JustForwardTCPMode), normalizeJustForwardUDPMode(spec.JustForwardUDPMode), spec.Balance, spec.RateLimitMbps, strings.Join(addrs, ","), snat.String())
}

func (m *justforwardEBPFManager) writeRuleMapsLocked(active *justforwardActiveRule, backends []jfBPFBackendVal, addrs []string, routeIfaces []int, forceGenBump bool) error {
	rulesMap, backendsMap, rateMap, genMap, lbRRMap := m.coll.Maps["jf_rules_map"], m.coll.Maps["jf_backends_map"], m.coll.Maps["jf_rate_map"], m.coll.Maps["jf_rule_gen_map"], m.coll.Maps["jf_lb_rr_map"]
	if rulesMap == nil || backendsMap == nil || rateMap == nil {
		return errors.New("JustForward BPF maps missing")
	}
	normProto := normalizeForwardProtocol(active.spec.Protocol)
	tcpMode := normalizeJustForwardTCPMode(active.spec.JustForwardTCPMode)
	udpMode := normalizeJustForwardUDPMode(active.spec.JustForwardUDPMode)
	wantUDP := (normProto == "udp" || normProto == "both") && udpMode == "tc_l4"
	wantTCPL4 := (normProto == "tcp" || normProto == "both") && tcpMode == "tc_l4"
	nextSig := justforwardRuleConfigSig(active.spec, addrs, backends)
	if !forceGenBump && active.configSig == nextSig && (len(active.ruleKeys) > 0 || (!wantUDP && !wantTCPL4)) {
		if !wantUDP && !wantTCPL4 {
			active.lastAppliedSpec = active.spec
		}
		return nil
	}
	ruleID, bps := uint32(active.spec.RuleID), uint64(0)
	if active.spec.RateLimitMbps > 0 {
		bps = uint64(active.spec.RateLimitMbps) * 125_000
	}
	if !wantUDP && !wantTCPL4 {
		// Pure TCP sockmap rule: Rust dataplane owns TCP dialing/failover and SOCKHASH promotion;
		// only jf_rate_map (for TC egress EDT) is needed in eBPF. Release any previously held
		// jf_rules_map keys, jf_backends_map slots, and TC-L4 per-rule hash entries.
		for _, rIdx := range routeIfaces {
			if rIdx > 0 {
				if l, err := netlink.LinkByIndex(rIdx); err == nil && l.Attrs() != nil && l.Attrs().Flags&net.FlagLoopback == 0 {
					if _, already := m.attachedIfaces[rIdx]; !already {
						m.explicitIfaces[l.Attrs().Name] = true
						_ = m.attachInterfaceLocked(l)
					}
				}
			}
		}
		if active.spec.InterfaceName != "" {
			m.explicitIfaces[active.spec.InterfaceName] = true
			if l, err := netlink.LinkByName(active.spec.InterfaceName); err == nil && l.Attrs() != nil && l.Attrs().Flags&net.FlagLoopback == 0 {
				if _, already := m.attachedIfaces[l.Attrs().Index]; !already {
					_ = m.attachInterfaceLocked(l)
				}
			}
		}
		if bps == 0 {
			_ = rateMap.Delete(&ruleID)
			active.hasRateEntry, active.lastBpsLimit = false, 0
		} else if !active.hasRateEntry || active.lastBpsLimit != bps {
			rateVal := jfBPFRateState{BpsOut: bps, BpsIn: bps, HorizonNs: jfBPFDefaultEDTHorizonNS}
			if err := rateMap.Update(&ruleID, &rateVal, ebpf.UpdateAny); err != nil {
				return fmt.Errorf("update jf_rate_map rule %d: %w", ruleID, err)
			}
			active.hasRateEntry, active.lastBpsLimit = true, bps
		}
		for _, oldKey := range active.ruleKeys {
			deleteRuleKeyIfOwnedLocked(rulesMap, oldKey, ruleID)
		}
		active.ruleKeys = nil
		if genMap != nil {
			_ = genMap.Delete(&ruleID)
		}
		if lbRRMap != nil {
			_ = lbRRMap.Delete(&ruleID)
		}
		if active.hasBackendSlot {
			m.clearBackendSlotsLocked(active.backendStart)
			m.slotPool.free(active.backendStart)
			active.hasBackendSlot, active.backendStart, active.backendCount = false, 0, 0
		}
		active.resolvedAddrs = slices.Clone(addrs)
		active.backends, active.failCounts, active.succCounts, active.ewmaRttUs = nil, nil, nil, nil
		active.lastAppliedSpec = active.spec
		active.configSig = nextSig
		return nil
	}
	lbStrategy, parsedWeights := parseJustForwardBalanceSpec(active.spec.Balance, len(backends))
	for i := range backends {
		backends[i].Weight = parsedWeights[i]
	}
	// Preserve per-backend health, EWMA RTT, and adaptive weights for unchanged endpoints.
	prevIdxByAddr := make(map[string]int, len(active.resolvedAddrs))
	for i, a := range active.resolvedAddrs {
		if _, exists := prevIdxByAddr[a]; !exists {
			prevIdxByAddr[a] = i
		}
	}
	nextFailCounts := make([]int, len(backends))
	nextSuccCounts := make([]int, len(backends))
	nextEwmaRttUs := make([]uint64, len(backends))
	hasAnyLatencyEwma := false
	for i, a := range addrs {
		if oldIdx, ok := prevIdxByAddr[a]; ok {
			if oldIdx < len(active.failCounts) {
				nextFailCounts[i] = active.failCounts[oldIdx]
			}
			if oldIdx < len(active.succCounts) {
				nextSuccCounts[i] = active.succCounts[oldIdx]
			}
			if oldIdx < len(active.ewmaRttUs) {
				nextEwmaRttUs[i] = active.ewmaRttUs[oldIdx]
			}
			if oldIdx < len(active.backends) {
				backends[i].Healthy = active.backends[oldIdx].Healthy
				// Only carry over adaptive latency weights when genuinely derived from EWMA RTT,
				// never stale manual weights from another strategy (e.g. round_robin: 10, 5).
				if lbStrategy == jfBPFLBLatency && nextEwmaRttUs[i] > 0 {
					backends[i].Weight = clampJustForwardWeight(active.backends[oldIdx].Weight)
					hasAnyLatencyEwma = true
				}
			}
		}
	}
	if lbStrategy == jfBPFLBLatency && hasAnyLatencyEwma {
		for i := range backends {
			if nextEwmaRttUs[i] == 0 {
				backends[i].Weight = 50
			}
		}
	}
	freshSlot := !active.hasBackendSlot
	if freshSlot {
		start, ok := m.slotPool.alloc()
		if !ok {
			return fmt.Errorf("JustForward backend slot table full (%d max slots)", jfBPFMaxBackends)
		}
		active.backendStart, active.hasBackendSlot = start, true
	}
	prevBackendCount := active.backendCount
	bumpGen := shouldBumpJustForwardRuleGen(active.generation, active.lastAppliedSpec, active.spec, active.resolvedAddrs, addrs, forceGenBump)
	if bumpGen {
		active.generation++
	}
	active.backendCount = uint32(len(backends))
	active.resolvedAddrs, active.backends = slices.Clone(addrs), slices.Clone(backends)
	active.failCounts, active.succCounts, active.ewmaRttUs = nextFailCounts, nextSuccCounts, nextEwmaRttUs
	encodedBackends, totals := encodeJustForwardBPFBackends(active.backends)
	// Write cumulative-weighted backend entries BEFORE updating jf_rules_map so eBPF never reads uninitialized slots.
	for i, b := range encodedBackends {
		slot := active.backendStart + uint32(i)
		if err := backendsMap.Update(&slot, &b, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("update jf_backends_map slot %d: %w", slot, err)
		}
	}
	if bps == 0 {
		_ = rateMap.Delete(&ruleID)
		active.hasRateEntry, active.lastBpsLimit = false, 0
	} else if !active.hasRateEntry || active.lastBpsLimit != bps {
		rateVal := jfBPFRateState{BpsOut: bps, BpsIn: bps, HorizonNs: jfBPFDefaultEDTHorizonNS}
		if err := rateMap.Update(&ruleID, &rateVal, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("update jf_rate_map rule %d: %w", ruleID, err)
		}
		active.hasRateEntry, active.lastBpsLimit = true, bps
	}
	flags := jfBPFRuleFlagActive
	if bps > 0 {
		flags |= jfBPFRuleFlagRateLimited
	}
	for _, rIdx := range routeIfaces {
		if rIdx > 0 {
			if l, err := netlink.LinkByIndex(rIdx); err == nil && l.Attrs() != nil && l.Attrs().Flags&net.FlagLoopback == 0 {
				if _, already := m.attachedIfaces[rIdx]; !already {
					m.explicitIfaces[l.Attrs().Name] = true
					_ = m.attachInterfaceLocked(l)
				}
			}
		}
	}
	var egressIdx uint32
	if active.spec.InterfaceName != "" {
		if l, err := netlink.LinkByName(active.spec.InterfaceName); err == nil && l.Attrs() != nil && l.Attrs().Flags&net.FlagLoopback == 0 {
			m.explicitIfaces[active.spec.InterfaceName] = true
			if _, already := m.attachedIfaces[l.Attrs().Index]; !already {
				_ = m.attachInterfaceLocked(l)
			}
			if len(routeIfaces) == 0 || slices.Contains(routeIfaces, l.Attrs().Index) {
				egressIdx, flags = uint32(l.Attrs().Index), flags|jfBPFRuleFlagHasEgress
			}
		}
	}
	var bindAddr jfBPFIPAddr
	var bindFamily uint8
	if parsed, err := netip.ParseAddr(active.spec.BindIP); active.spec.BindIP != "" && err == nil {
		if ipVal, fam, ok := addrToJFIP(parsed); ok {
			bindAddr, bindFamily, flags = ipVal, fam, flags|jfBPFRuleFlagHasSnatIP
		}
	}
	var families []uint8
	for _, b := range active.backends {
		if (bindFamily == 0 || b.Family == bindFamily) && !slices.Contains(families, b.Family) {
			families = append(families, b.Family)
		}
	}
	prevKeys := slices.Clone(active.ruleKeys)
	newKeys := make([]jfBPFRuleKey, 0, len(families)*2)
	writeKey := func(proto, fam uint8, extraFlags uint32) error {
		key := jfBPFRuleKey{Proto: proto, Family: fam, ListenPort: htonsU16(uint16(active.spec.ListenPort)), BindIP: bindAddr}
		totalWeight := totals[fam]
		val := jfBPFRuleVal{RuleID: ruleID, BackendStart: active.backendStart, BackendCount: active.backendCount, Flags: flags | extraFlags, EgressIfindex: egressIdx, Generation: active.generation, LBStrategy: lbStrategy, TotalWeight: totalWeight, SnatIP: bindAddr}
		if err := rulesMap.Update(&key, &val, ebpf.UpdateAny); err != nil {
			return err
		}
		newKeys = append(newKeys, key)
		return nil
	}
	udpExtraFlags := uint32(0)
	if normProto == "both" && !wantTCPL4 {
		udpExtraFlags = jfBPFRuleFlagTCPSockmap
	}
	// Atomic upsert-before-prune: insert/update all new rule keys FIRST so there is zero drop window.
	for _, fam := range families {
		if wantUDP {
			if err := writeKey(jfBPFProtoUDP, fam, udpExtraFlags); err != nil {
				return fmt.Errorf("update jf_rules_map UDP rule %d: %w", ruleID, err)
			}
		}
		if wantTCPL4 {
			if err := writeKey(jfBPFProtoTCP, fam, jfBPFRuleFlagTCPTCL4); err != nil {
				return fmt.Errorf("update jf_rules_map TCP tc_l4 rule %d: %w", ruleID, err)
			}
		}
	}
	if genMap != nil {
		genVal := justforwardRuleGenValue(active.generation, bps > 0)
		if err := genMap.Update(&ruleID, &genVal, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("update jf_rule_gen_map rule %d: %w", ruleID, err)
		}
	}
	for _, oldKey := range prevKeys {
		if !slices.Contains(newKeys, oldKey) {
			deleteRuleKeyIfOwnedLocked(rulesMap, oldKey, ruleID)
		}
	}
	clearUntil := prevBackendCount
	if freshSlot {
		clearUntil = jfBPFMaxBackendsPerRule
	}
	if active.backendCount < clearUntil {
		var zeroVal jfBPFBackendVal
		for i := active.backendCount; i < clearUntil && i < jfBPFMaxBackendsPerRule; i++ {
			slot := active.backendStart + i
			_ = backendsMap.Update(&slot, &zeroVal, ebpf.UpdateAny)
		}
	}
	active.ruleKeys = newKeys
	active.lastAppliedSpec = active.spec
	active.configSig = nextSig
	return nil
}

func applyJustForwardForward(spec PortForwardSpec) error {
	if err := validateJustForwardRuleID(spec.RuleID, spec.RuleID >= jfExitRuleIDBit); err != nil {
		return err
	}
	var (
		backends    []jfBPFBackendVal
		addrs       []string
		routeIfaces []int
		err         error
	)
	if !isPureTCPSockmapSpec(spec) {
		backends, addrs, routeIfaces, err = jfEBPFManager.resolveEndpointsForSpec(context.Background(), spec)
		if err != nil {
			return err
		}
	}
	nowSec := time.Now().Unix()
	needHostPorts := nowSec-jfEBPFManager.hostPortsFetchedAtUnix.Load() >= int64(jfHostPortsRefreshInterval/time.Second)
	var freshHostPorts []int
	if needHostPorts {
		freshHostPorts = collectHostListeningPorts()
	}
	jfEBPFManager.mu.Lock()
	defer jfEBPFManager.mu.Unlock()
	if needHostPorts {
		jfEBPFManager.hostListeningPorts = freshHostPorts
		jfEBPFManager.hostPortsFetchedAtUnix.Store(nowSec)
	}
	if err := jfEBPFManager.ensureLoadedLocked(); err != nil {
		return err
	}
	active, created := jfEBPFManager.rules[spec.RuleID], false
	if active == nil {
		active, created = &justforwardActiveRule{}, true
		jfEBPFManager.rules[spec.RuleID] = active
	}
	prevSpec := active.spec
	active.spec = spec
	if err := jfEBPFManager.writeRuleMapsLocked(active, backends, addrs, routeIfaces, false); err != nil {
		if created {
			if active.hasBackendSlot {
				jfEBPFManager.clearBackendSlotsLocked(active.backendStart)
				jfEBPFManager.slotPool.free(active.backendStart)
			}
			delete(jfEBPFManager.rules, spec.RuleID)
		} else {
			active.spec = prevSpec
		}
		return err
	}
	jfEBPFManager.syncLocalPortsBitmapLocked()
	jfEBPFManager.syncActivePortsBitmapLocked()
	if len(addrs) > 1 && normalizeForwardProtocol(spec.Protocol) != "udp" {
		jfEBPFManager.triggerMultiBackendProbeLocked()
	}
	return nil
}

func (m *justforwardEBPFManager) clearBackendSlotsLocked(start uint32) {
	if m.coll == nil {
		return
	}
	backendsMap := m.coll.Maps["jf_backends_map"]
	if backendsMap == nil {
		return
	}
	var zeroVal jfBPFBackendVal
	for i := uint32(0); i < jfBPFMaxBackendsPerRule; i++ {
		slot := start + i
		if slot >= jfBPFMaxBackends {
			break
		}
		_ = backendsMap.Update(&slot, &zeroVal, ebpf.UpdateAny)
	}
}

func deleteRuleKeyIfOwnedLocked(rulesMap *ebpf.Map, key jfBPFRuleKey, ownerRuleID uint32) {
	if rulesMap == nil {
		return
	}
	var cur jfBPFRuleVal
	if rulesMap.Lookup(&key, &cur) == nil && cur.RuleID == ownerRuleID {
		_ = rulesMap.Delete(&key)
	}
}

func (m *justforwardEBPFManager) deleteJustForwardRuleLocked(id int, active *justforwardActiveRule, proto string) {
	if active == nil {
		return
	}
	var rulesMap, rateMap, genMap, lbRRMap, statsMap *ebpf.Map
	if m.coll != nil {
		rulesMap = m.coll.Maps["jf_rules_map"]
		rateMap = m.coll.Maps["jf_rate_map"]
		genMap = m.coll.Maps["jf_rule_gen_map"]
		lbRRMap = m.coll.Maps["jf_lb_rr_map"]
		statsMap = m.coll.Maps["jf_stats_map"]
	}
	rid := uint32(id)
	if np := strings.ToLower(strings.TrimSpace(proto)); np == "tcp" || np == "udp" {
		curProto := normalizeForwardProtocol(active.spec.Protocol)
		if !runtimeProtocolsOverlap(curProto, np) {
			return
		}
		wantP := jfBPFProtoTCP
		if np == "udp" {
			wantP = jfBPFProtoUDP
		}
		kept := active.ruleKeys[:0]
		for _, k := range active.ruleKeys {
			if k.Proto == wantP {
				deleteRuleKeyIfOwnedLocked(rulesMap, k, rid)
			} else {
				kept = append(kept, k)
			}
		}
		active.ruleKeys = kept
		if curProto == "both" {
			remProto := "tcp"
			if np == "tcp" {
				remProto = "udp"
			}
			active.spec.Protocol = remProto
			active.lastAppliedSpec.Protocol = remProto
			if remProto == "udp" && rulesMap != nil {
				for _, k := range active.ruleKeys {
					var rv jfBPFRuleVal
					if rulesMap.Lookup(&k, &rv) == nil && rv.RuleID == rid && (rv.Flags&jfBPFRuleFlagTCPSockmap) != 0 {
						rv.Flags &^= jfBPFRuleFlagTCPSockmap
						_ = rulesMap.Update(&k, &rv, ebpf.UpdateAny)
					}
				}
			}
			if len(active.ruleKeys) == 0 {
				// Remaining protocol is pure TCP sockmap: release TC-L4/UDP backend slots & gen/RR
				// entries while preserving jf_rate_map (EDT), jf_stats_map, and m.rules[id].
				if genMap != nil {
					_ = genMap.Delete(&rid)
				}
				if lbRRMap != nil {
					_ = lbRRMap.Delete(&rid)
				}
				if active.hasBackendSlot {
					m.clearBackendSlotsLocked(active.backendStart)
					m.slotPool.free(active.backendStart)
					active.hasBackendSlot, active.backendStart, active.backendCount = false, 0, 0
				}
				active.resolvedAddrs, active.backends = nil, nil
				active.failCounts, active.succCounts, active.ewmaRttUs = nil, nil, nil
			}
			if strings.TrimSpace(active.spec.TargetHost) != "" {
				// Recompute configSig for the surviving protocol so refreshDDNSBackends does NOT
				// trigger a spurious generation bump (and drop live flows) 30s after partial delete.
				active.configSig = justforwardRuleConfigSig(active.spec, active.resolvedAddrs, active.backends)
			} else {
				active.configSig = ""
			}
			return
		}
	}
	for _, k := range active.ruleKeys {
		deleteRuleKeyIfOwnedLocked(rulesMap, k, rid)
	}
	if rateMap != nil {
		_ = rateMap.Delete(&rid)
	}
	if genMap != nil {
		_ = genMap.Delete(&rid)
	}
	if lbRRMap != nil {
		_ = lbRRMap.Delete(&rid)
	}
	if statsMap != nil {
		_ = statsMap.Delete(&rid)
	}
	if active.hasBackendSlot {
		m.clearBackendSlotsLocked(active.backendStart)
		m.slotPool.free(active.backendStart)
	}
	delete(m.rules, id)
}

func (m *justforwardEBPFManager) deleteOrphanRuleMapsLocked(id int, proto string) {
	if id <= 0 || m.coll == nil {
		return
	}
	if np := strings.TrimSpace(proto); np != "" && normalizeForwardProtocol(np) == "udp" {
		return
	}
	rid := uint32(id)
	for _, name := range []string{"jf_rate_map", "jf_rule_gen_map", "jf_lb_rr_map", "jf_stats_map"} {
		if mp := m.coll.Maps[name]; mp != nil {
			_ = mp.Delete(&rid)
		}
	}
}

func removeJustForwardForwardForPort(ruleID, port int, proto string) {
	jfEBPFManager.mu.Lock()
	defer jfEBPFManager.mu.Unlock()
	if !jfEBPFManager.loaded || jfEBPFManager.coll == nil {
		return
	}
	if ruleID > 0 {
		if active := jfEBPFManager.rules[ruleID]; active != nil {
			if matchJustForwardRuleRemoval(ruleID, active.spec.ListenPort, active.spec.Protocol, ruleID, port, proto) {
				jfEBPFManager.deleteJustForwardRuleLocked(ruleID, active, proto)
				jfEBPFManager.syncLocalPortsBitmapLocked()
				jfEBPFManager.syncActivePortsBitmapLocked()
			}
			return
		}
		// Pure-userspace rules preserved across exec-upgrade via liveSockmapRuleIDs have
		// jf_rate_map / jf_stats_map entries without an in-memory m.rules[ruleID] entry.
		if port <= 0 || !hasDesiredRunningRuleIDOnOtherPort(ruleID, port) {
			jfEBPFManager.deleteOrphanRuleMapsLocked(ruleID, proto)
		}
		return
	}
	if port > 0 && jfEBPFManager.coll.Maps["jf_rules_map"] != nil {
		removed := false
		for id, active := range jfEBPFManager.rules {
			if active != nil && matchJustForwardRuleRemoval(id, active.spec.ListenPort, active.spec.Protocol, 0, port, proto) {
				jfEBPFManager.deleteJustForwardRuleLocked(id, active, proto)
				removed = true
			}
		}
		if removed {
			jfEBPFManager.syncLocalPortsBitmapLocked()
			jfEBPFManager.syncActivePortsBitmapLocked()
		}
	}
}

func isJustForwardRuleReadyCore(ruleID, port int, matchSpec *PortForwardSpec, r *localRuntimeReadiness) bool {
	if ruleID <= 0 || !validActionPort(port) {
		return false
	}
	jfEBPFManager.mu.Lock()
	active, loaded := jfEBPFManager.rules[ruleID], jfEBPFManager.loaded && jfEBPFManager.coll != nil
	var wantMode, wantUDPMode, wantProto string
	bpfOK := false
	if loaded && active != nil && active.spec.ListenPort == port {
		wantMode, wantUDPMode, wantProto = normalizeJustForwardTCPMode(active.spec.JustForwardTCPMode), normalizeJustForwardUDPMode(active.spec.JustForwardUDPMode), normalizeForwardProtocol(active.spec.Protocol)
		specOK := matchSpec == nil || (normalizeForwardProtocol(matchSpec.Protocol) == wantProto &&
			normalizeJustForwardTCPMode(matchSpec.JustForwardTCPMode) == wantMode &&
			normalizeJustForwardUDPMode(matchSpec.JustForwardUDPMode) == wantUDPMode &&
			active.spec.TargetHost == matchSpec.TargetHost && active.spec.TargetPort == matchSpec.TargetPort &&
			active.spec.BindIP == matchSpec.BindIP && active.spec.InterfaceName == matchSpec.InterfaceName &&
			active.spec.Balance == matchSpec.Balance && active.spec.RateLimitMbps == matchSpec.RateLimitMbps &&
			slices.Equal(active.spec.ExtraRemotes, matchSpec.ExtraRemotes))
		wantTCPL4 := (wantProto == "tcp" || wantProto == "both") && wantMode == "tc_l4"
		wantUDPL4 := (wantProto == "udp" || wantProto == "both") && wantUDPMode == "tc_l4"
		bpfOK = specOK && ((!wantTCPL4 && !wantUDPL4) || len(active.ruleKeys) > 0)
	}
	jfEBPFManager.mu.Unlock()
	if !bpfOK {
		return false
	}
	needTCPDP := wantMode == "sockmap" && wantProto != "udp"
	needUDPDP := wantUDPMode == "userspace" && wantProto != "tcp"
	if needTCPDP || needUDPDP {
		dpProto := "tcp"
		if needTCPDP && needUDPDP {
			dpProto = "both"
		} else if needUDPDP {
			dpProto = "udp"
		}
		if r == nil {
			cached := readLocalRuntimeReadinessCached()
			r = &cached
		}
		return protocolGuardRuleStateReady(localRuleState{Port: strconv.Itoa(port), RuleID: ruleID, ForwardType: "guard", Protocol: dpProto}, r)
	}
	return true
}

func isJustForwardActionReady(a action) bool {
	spec, ok, err := resolvePortForwardSpec(a, true)
	return ok && err == nil && spec.Tool == "justforward" && isJustForwardRuleReadyCore(a.RuleID, spec.ListenPort, &spec, nil)
}

func isJustForwardLocalRuleReady(state localRuleState, r *localRuntimeReadiness) bool {
	return isJustForwardRuleReadyCore(state.RuleID, atoi(state.Port), nil, r)
}

func (m *justforwardEBPFManager) firewallPortsLocked() []hostFirewallPortSpec {
	var out []hostFirewallPortSpec
	for _, active := range m.rules {
		if active != nil && validActionPort(active.spec.ListenPort) {
			for _, p := range expandForwardProtocols(active.spec.Protocol) {
				out = append(out, hostFirewallPortSpec{Proto: p, Port: active.spec.ListenPort})
			}
		}
	}
	return out
}

func activeJustForwardFirewallPorts() []hostFirewallPortSpec {
	out := activeJustForwardTunnelProbeFirewallPorts()
	jfEBPFManager.mu.Lock()
	defer jfEBPFManager.mu.Unlock()
	return append(out, jfEBPFManager.firewallPortsLocked()...)
}

func reconcileJustForwardExitRules(desiredRuleIDs map[int]bool) bool {
	jfEBPFManager.mu.Lock()
	defer jfEBPFManager.mu.Unlock()
	if !jfEBPFManager.loaded || jfEBPFManager.coll == nil {
		return false
	}
	removed := false
	for id, active := range jfEBPFManager.rules {
		if id >= jfExitRuleIDBit && !desiredRuleIDs[id] {
			jfEBPFManager.deleteJustForwardRuleLocked(id, active, "")
			removed = true
		}
	}
	if removed {
		jfEBPFManager.syncLocalPortsBitmapLocked()
		jfEBPFManager.syncActivePortsBitmapLocked()
	}
	return removed
}

func justforwardNativeTrafficSnapshot(states []localRuleState) map[string]nativeTrafficSample {
	return justforwardNativeTrafficSnapshotWithDP(states, nil)
}

func justforwardNativeTrafficSnapshotWithDP(states []localRuleState, preFetchedDP map[string]nativeTrafficSample) map[string]nativeTrafficSample {
	jfStates := make([]localRuleState, 0, len(states))
	for _, s := range states {
		if strings.EqualFold(strings.TrimSpace(s.ForwardType), "justforward") {
			jfStates = append(jfStates, s)
		}
	}
	if len(jfStates) == 0 {
		return nil
	}
	dpSamples := preFetchedDP
	if dpSamples == nil {
		dpSamples = rustDataplane.trafficSnapshot(jfStates)
	}
	userspaceSamples := mergeUserspaceDataplaneTrafficSamples(dpSamples, goProtocolGuardTrafficSnapshotForJustForward(jfStates))
	jfEBPFManager.mu.Lock()
	defer jfEBPFManager.mu.Unlock()
	if !jfEBPFManager.loaded || jfEBPFManager.coll == nil || jfEBPFManager.coll.Maps["jf_stats_map"] == nil {
		return justforwardDPOnlySamples(jfStates, userspaceSamples)
	}
	statsMap, out := jfEBPFManager.coll.Maps["jf_stats_map"], make(map[string]nativeTrafficSample, len(jfStates))
	if len(jfEBPFManager.perCPUStats) == 0 {
		jfEBPFManager.perCPUStats = make([]jfBPFRuleStats, ebpf.MustPossibleCPU())
	}
	perCPU, epoch := jfEBPFManager.perCPUStats, jfEBPFManager.statsEpoch
	for _, st := range jfStates {
		var bpfIn, bpfOut uint64
		rid := uint32(st.RuleID)
		clear(perCPU)
		if statsMap.Lookup(&rid, &perCPU) == nil {
			for i := range perCPU {
				bpfIn += perCPU[i].RxBytes
				bpfOut += perCPU[i].TxBytes
			}
		}
		dp, hasDP := userspaceSamples[st.Port]
		out[st.Port] = mergeJustForwardTrafficSample(epoch, bpfIn, bpfOut, dp, hasDP)
	}
	return out
}

func justforwardSockmapPaths() (string, string, bool) {
	jfEBPFManager.mu.Lock()
	defer jfEBPFManager.mu.Unlock()
	if jfEBPFManager.ensureLoadedLocked() != nil {
		return "", "", false
	}
	return jfEBPFManager.sockhashMapPath(), jfEBPFManager.sockMetaMapPath(), true
}

func stopJustForwardEBPFManager(preserveForExecUpgrade bool) {
	jfEBPFManager.mu.Lock()
	defer jfEBPFManager.mu.Unlock()
	jfEBPFManager.stopping.Store(true)
	if jfEBPFManager.bgCancel != nil {
		jfEBPFManager.bgCancel()
		jfEBPFManager.bgCancel = nil
	}
	if jfEBPFManager.stopCh != nil {
		close(jfEBPFManager.stopCh)
		jfEBPFManager.stopCh, jfEBPFManager.watcherStarted = nil, false
	}
	if preserveForExecUpgrade {
		if jfEBPFManager.coll != nil {
			jfEBPFManager.coll.Close()
			jfEBPFManager.coll = nil
		}
		jfEBPFManager.loaded = false
		return
	}
	for ifIdx := range jfEBPFManager.xdpAttachedIfaces {
		if l, err := netlink.LinkByIndex(ifIdx); err == nil {
			_ = netlink.LinkSetXdpFdWithFlags(l, -1, int(link.XDPDriverMode))
			_ = netlink.LinkSetXdpFdWithFlags(l, -1, 0)
		}
	}
	clear(jfEBPFManager.xdpAttachedIfaces)
	for ifIdx := range jfEBPFManager.attachedIfaces {
		for _, parent := range []uint32{netlink.HANDLE_MIN_INGRESS, netlink.HANDLE_MIN_EGRESS} {
			_ = netlink.FilterDel(&netlink.BpfFilter{FilterAttrs: netlink.FilterAttrs{LinkIndex: ifIdx, Parent: parent, Handle: jfTCFilterHandle, Priority: jfTCFilterPriority, Protocol: unix.ETH_P_ALL}})
		}
	}
	clear(jfEBPFManager.attachedIfaces)
	clear(jfEBPFManager.rules)
	jfEBPFManager.slotPool.reset()
	jfEBPFManager.hostListeningPorts = nil
	jfEBPFManager.hostPortsFetchedAtUnix.Store(0)
	if jfEBPFManager.coll != nil {
		jfEBPFManager.coll.Close()
		jfEBPFManager.coll = nil
	}
	jfEBPFManager.loaded = false
	jfEBPFManager.lastLoadErr, jfEBPFManager.lastLoadFailedAt = nil, time.Time{}
	_ = removeBPFPinnedMaps(jfEBPFManager.pinDir())
}

func removeBPFPinnedMaps(pinDir string) error {
	if strings.TrimSpace(pinDir) == "" {
		return nil
	}
	entries, err := os.ReadDir(pinDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		_ = os.Remove(filepath.Join(pinDir, e.Name()))
	}
	return os.Remove(pinDir)
}
