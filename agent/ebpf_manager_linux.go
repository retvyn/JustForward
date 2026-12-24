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
)

type justforwardActiveRule struct {
	spec           PortForwardSpec
	generation     uint32
	backendStart   uint32
	backendCount   uint32
	hasBackendSlot bool
	ruleKeys       []jfBPFRuleKey
	resolvedAddrs  []string
	backends       []jfBPFBackendVal
	failCounts     []int
	lastBpsLimit   uint64
	hasRateEntry   bool
	configSig      string
}

type justforwardEBPFManager struct {
	mu                     sync.Mutex
	loaded                 bool
	pinRoot                string
	statsEpoch             string
	coll                   *ebpf.Collection
	attachedIfaces         map[int]string
	xdpAttachedIfaces      map[int]string
	explicitIfaces         map[string]bool
	rules                  map[int]*justforwardActiveRule
	slotPool               jfBackendSlotPool
	hostListeningPorts     []int
	hostPortsFetchedAtUnix atomic.Int64
	perCPUStats            []jfBPFRuleStats
	stopCh                 chan struct{}
	bgCancel               context.CancelFunc
	watcherStarted         bool
	stopping               atomic.Bool
}

var jfEBPFManager = &justforwardEBPFManager{
	attachedIfaces:    map[int]string{},
	xdpAttachedIfaces: map[int]string{},
	explicitIfaces:    map[string]bool{},
	rules:             map[int]*justforwardActiveRule{},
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
	capRes := probeJustForwardCapability()
	if !capRes.Supported {
		return fmt.Errorf("JustForward native engine unsupported on this host: %s", capRes.Reason)
	}
	_ = rlimit.RemoveMemlock()

	pinDir := m.pinDir()
	if err := os.MkdirAll(pinDir, 0755); err != nil {
		return fmt.Errorf("create BPF pin directory %s: %w", pinDir, err)
	}

	spec, err := loadJustForwardCollectionSpec(runtime.GOARCH)
	if err != nil {
		return err
	}
	for name, ms := range spec.Maps {
		if name != "jf_scratch_map" {
			ms.Pinning = ebpf.PinByName
		}
	}

	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		Maps: ebpf.MapOptions{PinPath: pinDir},
	})
	if err != nil {
		firstErr := err
		// If pinned maps had a schema mismatch across major upgrades, reset pin dir once and reload cleanly.
		_ = removeBPFPinnedMaps(pinDir)
		if mkErr := os.MkdirAll(pinDir, 0755); mkErr != nil {
			return fmt.Errorf("recreate BPF pin directory %s after %v: %w", pinDir, firstErr, mkErr)
		}
		coll, err = ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
			Maps: ebpf.MapOptions{PinPath: pinDir},
		})
		if err != nil {
			return fmt.Errorf("load JustForward BPF collection: %w (initial: %v)", err, firstErr)
		}
	}

	if err := attachSockmapPrograms(coll); err != nil {
		coll.Close()
		return err
	}

	m.coll = coll
	m.loaded = true
	m.pinRoot = pinDir
	m.statsEpoch = loadOrCreateJustForwardBPFStatsEpoch(pinDir)
	if n := ebpf.MustPossibleCPU(); len(m.perCPUStats) != n {
		m.perCPUStats = make([]jfBPFRuleStats, n)
	}
	// Ensure IPv4/IPv6 kernel forwarding is enabled so bpf_fib_lookup never returns BPF_FIB_LKUP_RET_FWD_DISABLED.
	_ = os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0644)
	_ = os.WriteFile("/proc/sys/net/ipv4/conf/default/forwarding", []byte("1\n"), 0644)
	_ = os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("1\n"), 0644)
	_ = os.WriteFile("/proc/sys/net/ipv6/conf/default/forwarding", []byte("1\n"), 0644)
	m.syncNatConfigLocked()
	m.syncInterfacesAndTCFiltersLocked()
	m.syncLocalPortsBitmapLocked()
	m.syncActivePortsBitmapLocked()
	m.startBackgroundLoopsLocked()
	return nil
}

func attachSockmapPrograms(coll *ebpf.Collection) error {
	sockhash := coll.Maps["jf_sockhash_map"]
	parser := coll.Programs["jf_sockmap_parser"]
	verdict := coll.Programs["jf_sockmap_verdict"]
	if sockhash == nil || verdict == nil {
		return errors.New("JustForward BPF collection missing sockmap programs or map")
	}
	// Prefer direct sk_skb/verdict (Linux >= 5.13, zero strparser overhead, does not require CONFIG_BPF_STREAM_PARSER).
	verdictErr := link.RawAttachProgram(link.RawAttachProgramOptions{
		Target:  sockhash.FD(),
		Program: verdict,
		Attach:  ebpf.AttachSkSKBVerdict,
	})
	if verdictErr == nil || errors.Is(verdictErr, unix.EEXIST) {
		return nil
	}
	// Fallback for Linux 5.10-5.12 kernels: stream_parser + stream_verdict (requires CONFIG_BPF_STREAM_PARSER).
	if parser == nil {
		return fmt.Errorf("attach sk_skb verdict failed (%v) and stream_parser program missing", verdictErr)
	}
	if err := link.RawAttachProgram(link.RawAttachProgramOptions{
		Target:  sockhash.FD(),
		Program: parser,
		Attach:  ebpf.AttachSkSKBStreamParser,
	}); err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("attach sk_skb verdict (%v) and stream_parser (%w) failed", verdictErr, err)
	}
	if err := link.RawAttachProgram(link.RawAttachProgramOptions{
		Target:  sockhash.FD(),
		Program: verdict,
		Attach:  ebpf.AttachSkSKBStreamVerdict,
	}); err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("attach sk_skb stream_verdict: %w", err)
	}
	return nil
}

func loadOrCreateJustForwardBPFStatsEpoch(_ string) string {
	// Never write regular files inside bpffs (/sys/fs/bpf): bpffs only permits BPF pins and dirs.
	// Store the epoch under /run/justforward (tmpfs, persists across exec self-upgrade, resets on reboot).
	runDir := "/run/justforward"
	if err := os.MkdirAll(runDir, 0700); err != nil {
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
	if m.coll == nil {
		return
	}
	cfgMap := m.coll.Maps["jf_nat_config_map"]
	if cfgMap == nil {
		return
	}
	start, length := parseNatPortRangeEnv(os.Getenv("JUSTFORWARD_NAT_PORT_RANGE"))
	key := uint32(0)
	val := jfBPFNatConfig{PoolStart: start, PoolLen: length}
	_ = cfgMap.Update(&key, &val, ebpf.UpdateAny)
}

func (m *justforwardEBPFManager) syncLocalPortsBitmapLocked() {
	if m.coll == nil {
		return
	}
	portMap := m.coll.Maps["jf_local_ports_map"]
	if portMap == nil {
		return
	}
	ports := make([]int, 0, len(m.hostListeningPorts)+len(m.rules))
	ports = append(ports, m.hostListeningPorts...)
	for _, r := range m.rules {
		if r != nil && r.spec.ListenPort > 0 {
			ports = append(ports, r.spec.ListenPort)
		}
	}
	words := buildLocalPortsBitmap(ports)
	for i := uint32(0); i < jfBPFLocalPortWords; i++ {
		v := words[i]
		_ = portMap.Update(&i, &v, ebpf.UpdateAny)
	}
}

func (m *justforwardEBPFManager) syncActivePortsBitmapLocked() {
	if m.coll == nil {
		return
	}
	activeMap := m.coll.Maps["jf_active_ports_map"]
	if activeMap == nil {
		return
	}
	ports := make([]int, 0, len(m.rules))
	for _, r := range m.rules {
		if r != nil && len(r.ruleKeys) > 0 && r.spec.ListenPort > 0 {
			ports = append(ports, r.spec.ListenPort)
		}
	}
	words := buildLocalPortsBitmap(ports)
	for i := uint32(0); i < jfBPFLocalPortWords; i++ {
		v := words[i]
		_ = activeMap.Update(&i, &v, ebpf.UpdateAny)
	}
}

func collectHostListeningPorts() []int {
	var ports []int
	seen := map[int]bool{}
	scratch := make([]byte, 64*1024)
	for _, procFile := range []struct {
		path  string
		isTCP bool
	}{
		{"/proc/net/tcp", true},
		{"/proc/net/tcp6", true},
		{"/proc/net/udp", false},
		{"/proc/net/udp6", false},
	} {
		f, err := os.Open(procFile.path)
		if err != nil {
			continue
		}
		ports = parseProcNetListeningPortsReader(f, procFile.isTCP, scratch, seen, ports)
		_ = f.Close()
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

	clsact := &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: attrs.Index,
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_CLSACT,
		},
		QdiscType: "clsact",
	}
	if err := netlink.QdiscReplace(clsact); err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("replace clsact on %s: %w", attrs.Name, err)
	}

	ingressProg := m.coll.Programs["jf_tc_ingress"]
	egressProg := m.coll.Programs["jf_tc_egress"]
	if ingressProg == nil || egressProg == nil {
		return errors.New("missing jf_tc_ingress or jf_tc_egress in collection")
	}

	if err := netlink.FilterReplace(&netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: attrs.Index,
			Parent:    netlink.HANDLE_MIN_INGRESS,
			Handle:    jfTCFilterHandle,
			Priority:  jfTCFilterPriority,
			Protocol:  unix.ETH_P_ALL,
		},
		Fd:           ingressProg.FD(),
		Name:         "jf_tc_ingress",
		DirectAction: true,
	}); err != nil {
		return fmt.Errorf("attach jf_tc_ingress on %s: %w", attrs.Name, err)
	}

	if err := netlink.FilterReplace(&netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: attrs.Index,
			Parent:    netlink.HANDLE_MIN_EGRESS,
			Handle:    jfTCFilterHandle,
			Priority:  jfTCFilterPriority,
			Protocol:  unix.ETH_P_ALL,
		},
		Fd:           egressProg.FD(),
		Name:         "jf_tc_egress",
		DirectAction: true,
	}); err != nil {
		return fmt.Errorf("attach jf_tc_egress on %s: %w", attrs.Name, err)
	}

	m.attachedIfaces[attrs.Index] = attrs.Name
	m.syncInterfaceIPsLocked(linkObj)
	m.attachInterfaceXDPLocked(linkObj)
	return nil
}

func detachOwnedJustForwardXDPLocked(linkObj netlink.Link) {
	if linkObj == nil || linkObj.Attrs() == nil {
		return
	}
	xdp := linkObj.Attrs().Xdp
	if xdp == nil || !xdp.Attached || xdp.ProgId == 0 {
		return
	}
	prog, err := ebpf.NewProgramFromID(ebpf.ProgramID(xdp.ProgId))
	if err != nil {
		return
	}
	defer prog.Close()
	info, err := prog.Info()
	if err != nil || !strings.HasPrefix(info.Name, "jf_xdp") {
		return
	}
	_ = netlink.LinkSetXdpFdWithFlags(linkObj, -1, int(link.XDPDriverMode))
	_ = netlink.LinkSetXdpFdWithFlags(linkObj, -1, 0)
}

func (m *justforwardEBPFManager) attachInterfaceXDPLocked(linkObj netlink.Link) {
	if m.coll == nil || linkObj == nil || linkObj.Attrs() == nil {
		return
	}
	xdpProg := m.coll.Programs["jf_xdp_udp_ingress"]
	if xdpProg == nil {
		return
	}
	attrs := linkObj.Attrs()
	devMap := m.coll.Maps["jf_tx_devmap"]
	ifIdx := uint32(attrs.Index)

	if !justforwardXDPEnabled() || !supportsNativeXDPInterfaceType(linkObj.Type()) {
		if devMap != nil {
			_ = devMap.Delete(&ifIdx)
		}
		// Cleanly detach any stale JustForward XDP program left behind from older versions
		// (e.g. upgrading from v0.0.8 where XDP was attached unconditionally) without touching third-party XDP programs.
		detachOwnedJustForwardXDPLocked(linkObj)
		delete(m.xdpAttachedIfaces, attrs.Index)
		return
	}
	if err := netlink.LinkSetXdpFdWithFlags(linkObj, xdpProg.FD(), int(link.XDPDriverMode)); err != nil {
		// Best-effort native driver XDP: fall back silently to TC-only if unsupported by NIC driver.
		if devMap != nil {
			_ = devMap.Delete(&ifIdx)
		}
		return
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
	if m.coll == nil {
		return
	}
	ipMap := m.coll.Maps["jf_iface_ip_map"]
	if ipMap == nil {
		return
	}
	idx := uint32(linkObj.Attrs().Index)
	for _, family := range []struct {
		nlFam  int
		bpfFam uint32
	}{
		{netlink.FAMILY_V4, uint32(jfBPFAfInet)},
		{netlink.FAMILY_V6, uint32(jfBPFAfInet6)},
	} {
		addrs, err := netlink.AddrList(linkObj, family.nlFam)
		if err != nil {
			continue
		}
		var best netip.Addr
		for _, a := range addrs {
			if a.IP == nil {
				continue
			}
			parsed, ok := netip.AddrFromSlice(a.IP)
			if !ok {
				continue
			}
			parsed = parsed.Unmap()
			if parsed.IsLoopback() || parsed.IsLinkLocalUnicast() || parsed.IsMulticast() {
				continue
			}
			if !best.IsValid() || (best.IsPrivate() && !parsed.IsPrivate()) {
				best = parsed
			}
		}
		if best.IsValid() {
			if ipVal, _, ok := addrToJFIP(best); ok {
				key := jfBPFIfaceKey{Ifindex: idx, Family: family.bpfFam}
				_ = ipMap.Update(&key, &ipVal, ebpf.UpdateAny)
			}
		}
	}
}

func (m *justforwardEBPFManager) syncInterfacesAndTCFiltersLocked() {
	links, err := netlink.LinkList()
	if err != nil {
		return
	}
	for _, l := range links {
		attrs := l.Attrs()
		if attrs == nil || !isBusinessNetworkInterface(attrs.Name, attrs.Flags, m.explicitIfaces) {
			continue
		}
		if err := m.attachInterfaceLocked(l); err != nil {
			logRateLimited("jf-tc-attach-"+attrs.Name, 2*time.Minute, "justforward TC attach failed iface=%s: %v", attrs.Name, err)
		}
	}
}

func (m *justforwardEBPFManager) startBackgroundLoopsLocked() {
	if m.watcherStarted {
		return
	}
	m.watcherStarted = true
	m.stopCh = make(chan struct{})
	bgCtx, bgCancel := context.WithCancel(context.Background())
	m.bgCancel = bgCancel
	stopCh := m.stopCh

	// Netlink interface hotplug watcher (supports dual-NIC / IX internal interface dynamic state).
	go func() {
		ch := make(chan netlink.LinkUpdate, 32)
		done := make(chan struct{})
		defer close(done)
		if err := netlink.LinkSubscribe(ch, done); err != nil {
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
				if upd.Link == nil || upd.Link.Attrs() == nil {
					continue
				}
				m.mu.Lock()
				if m.loaded && isBusinessNetworkInterface(upd.Link.Attrs().Name, upd.Link.Attrs().Flags, m.explicitIfaces) {
					_ = m.attachInterfaceLocked(upd.Link)
				}
				m.mu.Unlock()
			}
		}
	}()

	// Periodic local port bitmap & DDNS backend refresh (30s) — all /proc and DNS I/O runs unlocked.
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

	// Lightweight active TCP health prober (5s) for multi-backend TC-BPF rules so dead nodes never blackhole traffic.
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-t.C:
				if m.stopping.Load() {
					return
				}
				m.probeMultiBackendHealthContext(bgCtx)
			}
		}
	}()
}

func (m *justforwardEBPFManager) probeMultiBackendHealth() {
	m.probeMultiBackendHealthContext(context.Background())
}

func (m *justforwardEBPFManager) probeMultiBackendHealthContext(ctx context.Context) {
	type probeTarget struct {
		ruleID int
		idx    int
		addr   string
	}
	m.mu.Lock()
	if !m.loaded || m.coll == nil {
		m.mu.Unlock()
		return
	}
	var targets []probeTarget
	for rid, active := range m.rules {
		if active == nil || len(active.resolvedAddrs) <= 1 {
			continue
		}
		// Never TCP-probe pure UDP rules (UDP services often have no TCP listener on the same port).
		if active.spec.Protocol == "udp" {
			continue
		}
		for i, addr := range active.resolvedAddrs {
			targets = append(targets, probeTarget{ruleID: rid, idx: i, addr: addr})
		}
	}
	m.mu.Unlock()

	if len(targets) == 0 || ctx.Err() != nil {
		return
	}
	results := make([]bool, len(targets))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	dialer := &net.Dialer{Timeout: 1500 * time.Millisecond}
probeLoop:
	for i, tgt := range targets {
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
			conn, err := dialer.DialContext(probeCtx, "tcp", addr)
			if err == nil {
				_ = conn.Close()
				results[pos] = true
			}
		}(i, tgt.addr)
	}
	wg.Wait()
	if ctx.Err() != nil {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.loaded || m.coll == nil || m.stopping.Load() {
		return
	}
	backendsMap := m.coll.Maps["jf_backends_map"]
	if backendsMap == nil {
		return
	}
	affectedRules := map[int]bool{}
	for i, tgt := range targets {
		active := m.rules[tgt.ruleID]
		if active == nil || tgt.idx >= len(active.backends) || tgt.idx >= len(active.resolvedAddrs) || active.resolvedAddrs[tgt.idx] != tgt.addr {
			continue
		}
		if len(active.failCounts) != len(active.backends) {
			active.failCounts = make([]int, len(active.backends))
		}
		ok := results[i]
		prevHealthy := active.backends[tgt.idx].Healthy
		var nextHealthy uint8
		if ok {
			active.failCounts[tgt.idx] = 0
			nextHealthy = 1
		} else {
			active.failCounts[tgt.idx]++
			if active.failCounts[tgt.idx] >= 2 {
				nextHealthy = 0
			} else {
				nextHealthy = prevHealthy
			}
		}
		if nextHealthy != prevHealthy {
			active.backends[tgt.idx].Healthy = nextHealthy
			slot := active.backendStart + uint32(tgt.idx)
			_ = backendsMap.Update(&slot, &active.backends[tgt.idx], ebpf.UpdateAny)
			// Only bump generation when a backend transitions DOWN so active flows move off the dead node immediately
			// without disrupting existing flows when a node recovers.
			if nextHealthy == 0 {
				affectedRules[tgt.ruleID] = true
			}
		}
	}
	for rid := range affectedRules {
		if active := m.rules[rid]; active != nil {
			_ = m.writeRuleMapsLocked(active, active.backends, active.resolvedAddrs, nil, true)
		}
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
		if a.IP == nil {
			continue
		}
		parsed, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			continue
		}
		parsed = parsed.Unmap()
		if parsed.IsLoopback() || parsed.IsLinkLocalUnicast() || parsed.IsMulticast() || parsed.IsUnspecified() {
			continue
		}
		if wantV6 != parsed.Is6() {
			continue
		}
		return net.IP(parsed.AsSlice())
	}
	return nil
}

func extractRouteSnatAndLink(routes []netlink.Route, wantV6 bool) (jfBPFIPAddr, int, bool) {
	for _, r := range routes {
		if r.LinkIndex <= 0 {
			continue
		}
		if r.Src != nil {
			if parsed, ok := netip.AddrFromSlice(r.Src); ok {
				parsed = parsed.Unmap()
				if !parsed.IsLoopback() && !parsed.IsUnspecified() && !parsed.IsMulticast() && parsed.Is6() == wantV6 {
					if ipVal, _, ok := addrToJFIP(parsed); ok {
						return ipVal, r.LinkIndex, true
					}
				}
			}
		}
		return jfBPFIPAddr{}, r.LinkIndex, true
	}
	return jfBPFIPAddr{}, 0, false
}

// resolveKernelRouteForBackend asks the Linux kernel routing table (equivalent to `ip route get`)
// for the exact source IP (prefsrc) and egress interface to reach `dst`. This guarantees TC-BPF
// stamps the exact same source IP as userspace sockets on multi-IP NICs, VPC NATs, and dual-NIC IX hosts.
func resolveKernelRouteForBackend(dst netip.Addr, explicitIface string) (jfBPFIPAddr, int) {
	if !dst.IsValid() {
		return jfBPFIPAddr{}, 0
	}
	unmapped := dst.Unmap()
	wantV6 := unmapped.Is6()
	dstIP := net.IP(unmapped.AsSlice())

	if explicitIface != "" {
		if routes, err := netlink.RouteGetWithOptions(dstIP, &netlink.RouteGetOptions{Oif: explicitIface}); err == nil {
			if snat, idx, ok := extractRouteSnatAndLink(routes, wantV6); ok {
				return snat, idx
			}
		}
		// Policy-routed explicit NIC (e.g. `ip rule from <eth1_ip> table 101`): supply the NIC's own SrcAddr.
		if l, err := netlink.LinkByName(explicitIface); err == nil {
			if srcIP := firstNonLoopbackInterfaceAddr(l, wantV6); srcIP != nil {
				if routes, err := netlink.RouteGetWithOptions(dstIP, &netlink.RouteGetOptions{Oif: explicitIface, SrcAddr: srcIP}); err == nil {
					if snat, idx, ok := extractRouteSnatAndLink(routes, wantV6); ok {
						if snat == (jfBPFIPAddr{}) {
							if p, ok := netip.AddrFromSlice(srcIP); ok {
								if ipVal, _, ok := addrToJFIP(p.Unmap()); ok {
									snat = ipVal
								}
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
	targets := []rawTarget{{host: spec.TargetHost, port: spec.TargetPort}}
	for _, extra := range spec.ExtraRemotes {
		h, pStr, err := net.SplitHostPort(extra)
		if err != nil {
			continue
		}
		p, err := strconv.Atoi(pStr)
		if err != nil || p <= 0 || p > 65535 {
			continue
		}
		targets = append(targets, rawTarget{host: cleanForwardHost(h), port: p})
	}

	backends := make([]jfBPFBackendVal, 0, len(targets))
	addrs := make([]string, 0, len(targets))
	var routeIfaces []int
	seenIface := map[int]bool{}
	for _, t := range targets {
		if len(backends) >= jfBPFMaxBackendsPerRule {
			break
		}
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
			seenIface[outIdx] = true
			routeIfaces = append(routeIfaces, outIdx)
		}
		backends = append(backends, jfBPFBackendVal{
			Family:  fam,
			Healthy: 1,
			Port:    htonsU16(uint16(t.port)),
			Weight:  1,
			IP:      ipVal,
			SnatIP:  snatVal,
		})
		addrs = append(addrs, net.JoinHostPort(resolved.String(), strconv.Itoa(t.port)))
	}
	if len(backends) == 0 {
		return nil, nil, nil, fmt.Errorf("failed to resolve any backend address for rule %d (%s:%d)", spec.RuleID, spec.TargetHost, spec.TargetPort)
	}
	return backends, addrs, routeIfaces, nil
}

func (m *justforwardEBPFManager) refreshDDNSBackends(ctx context.Context) {
	type refreshCandidate struct {
		ruleID  int
		spec    PortForwardSpec
		prevSig string
	}
	m.mu.Lock()
	if !m.loaded || m.coll == nil || m.stopping.Load() {
		m.mu.Unlock()
		return
	}
	var candidates []refreshCandidate
	for rid, active := range m.rules {
		if active == nil {
			continue
		}
		candidates = append(candidates, refreshCandidate{
			ruleID:  rid,
			spec:    active.spec,
			prevSig: active.configSig,
		})
	}
	m.mu.Unlock()

	for _, cand := range candidates {
		if ctx.Err() != nil || m.stopping.Load() {
			return
		}
		backends, addrs, routeIfaces, err := m.resolveEndpointsForSpec(ctx, cand.spec)
		if err != nil {
			continue
		}
		nextSig := justforwardRuleConfigSig(cand.spec, addrs, backends)
		if nextSig == cand.prevSig {
			continue
		}
		m.mu.Lock()
		if m.loaded && m.coll != nil && !m.stopping.Load() {
			if active := m.rules[cand.ruleID]; active != nil && active.configSig == cand.prevSig {
				_ = m.writeRuleMapsLocked(active, backends, addrs, routeIfaces, true)
			}
		}
		m.mu.Unlock()
	}
}

func justforwardRuleConfigSig(spec PortForwardSpec, addrs []string, backends []jfBPFBackendVal) string {
	var snatParts strings.Builder
	for i, b := range backends {
		if i > 0 {
			snatParts.WriteByte(',')
		}
		fmt.Fprintf(&snatParts, "%x:%x:%x:%x", b.SnatIP.V[0], b.SnatIP.V[1], b.SnatIP.V[2], b.SnatIP.V[3])
	}
	return fmt.Sprintf("%d|%s|%s|%s|%s|%s|%d|%s|%s",
		spec.ListenPort, spec.Protocol, spec.BindIP, spec.InterfaceName,
		normalizeJustForwardTCPMode(spec.JustForwardTCPMode),
		spec.Balance, spec.RateLimitMbps, strings.Join(addrs, ","), snatParts.String())
}

func (m *justforwardEBPFManager) writeRuleMapsLocked(active *justforwardActiveRule, backends []jfBPFBackendVal, addrs []string, routeIfaces []int, forceGenBump bool) error {
	rulesMap := m.coll.Maps["jf_rules_map"]
	backendsMap := m.coll.Maps["jf_backends_map"]
	rateMap := m.coll.Maps["jf_rate_map"]
	if rulesMap == nil || backendsMap == nil || rateMap == nil {
		return errors.New("JustForward BPF maps missing")
	}

	tcpMode := normalizeJustForwardTCPMode(active.spec.JustForwardTCPMode)
	wantUDP := active.spec.Protocol == "udp" || active.spec.Protocol == "both"
	wantTCPL4 := (active.spec.Protocol == "tcp" || active.spec.Protocol == "both") && tcpMode == "tc_l4"

	nextSig := justforwardRuleConfigSig(active.spec, addrs, backends)
	addrsChanged := strings.Join(addrs, ",") != strings.Join(active.resolvedAddrs, ",")
	if !forceGenBump && active.configSig == nextSig && (len(active.ruleKeys) > 0 || (!wantUDP && !wantTCPL4)) {
		// Completely idempotent: do NOT touch jf_rules_map, generation, or jf_rate_map on unchanged reconciles.
		return nil
	}

	// Preserve existing per-backend health state if backend list did not change.
	if !addrsChanged && len(active.backends) == len(backends) {
		for i := range backends {
			backends[i].Healthy = active.backends[i].Healthy
		}
	}

	// Delete previous rule keys if listen port / bind IP / protocol changed.
	for _, oldKey := range active.ruleKeys {
		_ = rulesMap.Delete(&oldKey)
	}
	active.ruleKeys = nil

	if !active.hasBackendSlot {
		start, ok := m.slotPool.alloc()
		if !ok {
			return fmt.Errorf("JustForward backend slot table full (%d max slots)", jfBPFMaxBackends)
		}
		active.backendStart = start
		active.hasBackendSlot = true
	}
	active.backendCount = uint32(len(backends))
	if active.generation == 0 || addrsChanged || forceGenBump {
		active.generation++
	}
	active.resolvedAddrs = append([]string(nil), addrs...)
	active.backends = append([]jfBPFBackendVal(nil), backends...)
	if addrsChanged || len(active.failCounts) != len(backends) {
		active.failCounts = make([]int, len(backends))
	}

	for i, b := range active.backends {
		slot := active.backendStart + uint32(i)
		if err := backendsMap.Update(&slot, &b, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("update jf_backends_map slot %d: %w", slot, err)
		}
	}

	// Program unified tc egress EDT rate map ONLY when rate limited; DELETE when unlimited so
	// jf_tc_egress bypasses spinlock in ~10ns with zero multi-core contention.
	ruleID := uint32(active.spec.RuleID)
	bps := uint64(0)
	if active.spec.RateLimitMbps > 0 {
		bps = uint64(active.spec.RateLimitMbps) * 125_000
	}
	if bps == 0 {
		if active.hasRateEntry || active.lastBpsLimit != 0 {
			_ = rateMap.Delete(&ruleID)
			active.hasRateEntry = false
			active.lastBpsLimit = 0
		} else {
			_ = rateMap.Delete(&ruleID)
		}
	} else if !active.hasRateEntry || active.lastBpsLimit != bps {
		rateVal := jfBPFRateState{
			BpsOut:    bps,
			BpsIn:     bps,
			HorizonNs: jfBPFDefaultEDTHorizonNS,
		}
		if err := rateMap.Update(&ruleID, &rateVal, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("update jf_rate_map rule %d: %w", ruleID, err)
		}
		active.hasRateEntry = true
		active.lastBpsLimit = bps
	}

	// Determine egress interface & attach TC hooks to all kernel-selected egress NICs.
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
		m.explicitIfaces[active.spec.InterfaceName] = true
		if l, err := netlink.LinkByName(active.spec.InterfaceName); err == nil && l.Attrs() != nil {
			_ = m.attachInterfaceLocked(l)
			candIdx := l.Attrs().Index
			// Only force egress_ifindex if it matches the kernel route (or RouteGet returned nothing),
			// preventing a host's default public NIC setting from blackholing IX private-NIC traffic.
			matchesRoute := len(routeIfaces) == 0
			for _, rIdx := range routeIfaces {
				if rIdx == candIdx {
					matchesRoute = true
					break
				}
			}
			if matchesRoute {
				egressIdx = uint32(candIdx)
				flags |= jfBPFRuleFlagHasEgress
			}
		}
	}

	var bindAddr jfBPFIPAddr
	var bindFamily uint8
	if active.spec.BindIP != "" {
		if parsed, err := netip.ParseAddr(active.spec.BindIP); err == nil {
			if ipVal, fam, ok := addrToJFIP(parsed); ok {
				bindAddr = ipVal
				bindFamily = fam
				flags |= jfBPFRuleFlagHasSnatIP
			}
		}
	}

	lbStrategy := parseJustForwardBalanceStrategy(active.spec.Balance)

	// Match backend family for TC-BPF same-family rules (cross-family UDP falls back to userspace dataplane).
	families := []uint8{active.backends[0].Family}
	if bindFamily != 0 && bindFamily != active.backends[0].Family {
		// Cross-family bind -> leave TC-BPF unprogrammed for this family; dataplane handles it.
		families = nil
	}

	writeKey := func(proto uint8, fam uint8, extraFlags uint32) error {
		key := jfBPFRuleKey{
			Proto:      proto,
			Family:     fam,
			ListenPort: htonsU16(uint16(active.spec.ListenPort)),
			BindIP:     bindAddr,
		}
		val := jfBPFRuleVal{
			RuleID:        ruleID,
			BackendStart:  active.backendStart,
			BackendCount:  active.backendCount,
			Flags:         flags | extraFlags,
			EgressIfindex: egressIdx,
			Generation:    active.generation,
			LBStrategy:    lbStrategy,
			SnatIP:        bindAddr,
		}
		if err := rulesMap.Update(&key, &val, ebpf.UpdateAny); err != nil {
			return err
		}
		active.ruleKeys = append(active.ruleKeys, key)
		return nil
	}

	for _, fam := range families {
		if wantUDP {
			if err := writeKey(jfBPFProtoUDP, fam, 0); err != nil {
				return fmt.Errorf("update jf_rules_map UDP rule %d: %w", ruleID, err)
			}
		}
		if wantTCPL4 {
			if err := writeKey(jfBPFProtoTCP, fam, jfBPFRuleFlagTCPTCL4); err != nil {
				return fmt.Errorf("update jf_rules_map TCP tc_l4 rule %d: %w", ruleID, err)
			}
		}
	}
	active.configSig = nextSig
	return nil
}

func applyJustForwardForward(spec PortForwardSpec) error {
	// Resolve hostnames, kernel routes, and refresh host listening port cache outside m.mu so DNS/netlink/proc I/O
	// never blocks 2s traffic snapshots or concurrent rule syncs.
	backends, addrs, routeIfaces, err := jfEBPFManager.resolveEndpointsForSpec(context.Background(), spec)
	if err != nil {
		return err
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
	active := jfEBPFManager.rules[spec.RuleID]
	created := false
	if active == nil {
		active = &justforwardActiveRule{}
		jfEBPFManager.rules[spec.RuleID] = active
		created = true
	}
	prevSpec := active.spec
	active.spec = spec
	if err := jfEBPFManager.writeRuleMapsLocked(active, backends, addrs, routeIfaces, false); err != nil {
		if created {
			if active.hasBackendSlot {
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
	return nil
}

func deleteJustForwardRuleLocked(rulesMap, rateMap *ebpf.Map, id int, active *justforwardActiveRule, proto string) {
	if active == nil {
		return
	}
	normProto := strings.ToLower(strings.TrimSpace(proto))
	if normProto == "tcp" || normProto == "udp" {
		targetBPFProto := jfBPFProtoTCP
		if normProto == "udp" {
			targetBPFProto = jfBPFProtoUDP
		}
		kept := active.ruleKeys[:0]
		for _, k := range active.ruleKeys {
			if k.Proto == targetBPFProto {
				if rulesMap != nil {
					_ = rulesMap.Delete(&k)
				}
			} else {
				kept = append(kept, k)
			}
		}
		active.ruleKeys = kept
		if len(active.ruleKeys) > 0 {
			active.configSig = ""
			return
		}
		// Keep EDT rate entry if this rule is in sockmap mode and only its non-TCP key was untouched,
		// or fully delete when removing the entire rule.
		if normProto == "tcp" && normalizeJustForwardTCPMode(active.spec.JustForwardTCPMode) == "sockmap" && active.spec.Protocol == "both" {
			return
		}
	}
	for _, k := range active.ruleKeys {
		if rulesMap != nil {
			_ = rulesMap.Delete(&k)
		}
	}
	rid := uint32(id)
	if rateMap != nil {
		_ = rateMap.Delete(&rid)
	}
	if active.hasBackendSlot {
		jfEBPFManager.slotPool.free(active.backendStart)
	}
	delete(jfEBPFManager.rules, id)
}

func removeJustForwardForwardForPort(ruleID, port int, proto string) {
	jfEBPFManager.mu.Lock()
	defer jfEBPFManager.mu.Unlock()

	if !jfEBPFManager.loaded || jfEBPFManager.coll == nil {
		return
	}
	rulesMap := jfEBPFManager.coll.Maps["jf_rules_map"]
	rateMap := jfEBPFManager.coll.Maps["jf_rate_map"]

	if ruleID > 0 {
		if active, ok := jfEBPFManager.rules[ruleID]; ok && active != nil {
			deleteJustForwardRuleLocked(rulesMap, rateMap, ruleID, active, proto)
			jfEBPFManager.syncLocalPortsBitmapLocked()
			jfEBPFManager.syncActivePortsBitmapLocked()
			return
		}
	}
	if port > 0 && rulesMap != nil {
		for id, active := range jfEBPFManager.rules {
			if active != nil && active.spec.ListenPort == port && (proto == "" || proto == "both" || runtimeProtocolsOverlap(active.spec.Protocol, proto)) {
				deleteJustForwardRuleLocked(rulesMap, rateMap, id, active, proto)
			}
		}
		jfEBPFManager.syncLocalPortsBitmapLocked()
		jfEBPFManager.syncActivePortsBitmapLocked()
	}
}

func isJustForwardActionReady(a action) bool {
	if a.RuleID <= 0 || !validActionPort(effectiveActionListenPort(a)) {
		return false
	}
	spec, ok, err := resolvePortForwardSpec(a, true)
	if !ok || err != nil || spec.Tool != "justforward" {
		return false
	}
	wantPort := spec.ListenPort
	wantProto := normalizeForwardProtocol(spec.Protocol)
	wantMode := normalizeJustForwardTCPMode(spec.JustForwardTCPMode)

	jfEBPFManager.mu.Lock()
	loaded := jfEBPFManager.loaded && jfEBPFManager.coll != nil
	active := jfEBPFManager.rules[a.RuleID]
	bpfOK := false
	if loaded && active != nil &&
		active.spec.ListenPort == wantPort &&
		normalizeForwardProtocol(active.spec.Protocol) == wantProto &&
		normalizeJustForwardTCPMode(active.spec.JustForwardTCPMode) == wantMode &&
		active.spec.TargetHost == spec.TargetHost &&
		active.spec.TargetPort == spec.TargetPort &&
		active.spec.BindIP == spec.BindIP &&
		active.spec.InterfaceName == spec.InterfaceName &&
		active.spec.Balance == spec.Balance &&
		active.spec.RateLimitMbps == spec.RateLimitMbps &&
		strings.Join(active.spec.ExtraRemotes, ",") == strings.Join(spec.ExtraRemotes, ",") {
		wantBPFKey := wantProto != "tcp" || wantMode == "tc_l4"
		bpfOK = !wantBPFKey || len(active.ruleKeys) > 0
	}
	jfEBPFManager.mu.Unlock()
	if !bpfOK {
		return false
	}
	if wantMode == "sockmap" && wantProto != "udp" {
		r := readLocalRuntimeReadinessCached()
		return protocolGuardRuleStateReady(localRuleState{
			Port:        strconv.Itoa(wantPort),
			RuleID:      a.RuleID,
			ForwardType: "guard",
			Protocol:    "tcp",
		}, &r)
	}
	return true
}

func isJustForwardLocalRuleReady(state localRuleState, r *localRuntimeReadiness) bool {
	port := atoi(state.Port)
	if state.RuleID <= 0 || !validActionPort(port) {
		return false
	}
	jfEBPFManager.mu.Lock()
	loaded := jfEBPFManager.loaded && jfEBPFManager.coll != nil
	active := jfEBPFManager.rules[state.RuleID]
	var wantMode, wantProto string
	bpfOK := false
	if loaded && active != nil && active.spec.ListenPort == port {
		wantMode = normalizeJustForwardTCPMode(active.spec.JustForwardTCPMode)
		wantProto = normalizeForwardProtocol(active.spec.Protocol)
		wantBPFKey := wantProto != "tcp" || wantMode == "tc_l4"
		bpfOK = !wantBPFKey || len(active.ruleKeys) > 0
	}
	jfEBPFManager.mu.Unlock()
	if !bpfOK {
		return false
	}
	if wantMode == "sockmap" && wantProto != "udp" {
		return protocolGuardRuleStateReady(localRuleState{
			Port:        strconv.Itoa(port),
			RuleID:      state.RuleID,
			ForwardType: "guard",
			Protocol:    "tcp",
		}, r)
	}
	return true
}

func activeJustForwardFirewallPorts() []hostFirewallPortSpec {
	out := activeJustForwardTunnelProbeFirewallPorts()
	jfEBPFManager.mu.Lock()
	defer jfEBPFManager.mu.Unlock()
	for _, active := range jfEBPFManager.rules {
		if active == nil || !validActionPort(active.spec.ListenPort) {
			continue
		}
		for _, p := range expandForwardProtocols(active.spec.Protocol) {
			out = append(out, hostFirewallPortSpec{Proto: p, Port: active.spec.ListenPort})
		}
	}
	return out
}

func reconcileJustForwardExitRules(desiredRuleIDs map[int]bool) bool {
	jfEBPFManager.mu.Lock()
	defer jfEBPFManager.mu.Unlock()

	if !jfEBPFManager.loaded || jfEBPFManager.coll == nil {
		return false
	}
	rulesMap := jfEBPFManager.coll.Maps["jf_rules_map"]
	rateMap := jfEBPFManager.coll.Maps["jf_rate_map"]
	removed := false
	for id, active := range jfEBPFManager.rules {
		if id < jfExitRuleIDBit || desiredRuleIDs[id] {
			continue
		}
		if active != nil {
			for _, k := range active.ruleKeys {
				if rulesMap != nil {
					_ = rulesMap.Delete(&k)
				}
			}
			if active.hasBackendSlot {
				jfEBPFManager.slotPool.free(active.backendStart)
			}
		}
		rid := uint32(id)
		if rateMap != nil {
			_ = rateMap.Delete(&rid)
		}
		delete(jfEBPFManager.rules, id)
		removed = true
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

	// Reuse pre-fetched Rust dataplane snapshot when called from metrics.go to avoid duplicate IPC round-trips.
	dpSamples := preFetchedDP
	if dpSamples == nil {
		dpSamples = rustDataplane.trafficSnapshot(jfStates)
	}

	jfEBPFManager.mu.Lock()
	defer jfEBPFManager.mu.Unlock()

	if !jfEBPFManager.loaded || jfEBPFManager.coll == nil {
		return justforwardDPOnlySamples(jfStates, dpSamples)
	}
	statsMap := jfEBPFManager.coll.Maps["jf_stats_map"]
	if statsMap == nil {
		return justforwardDPOnlySamples(jfStates, dpSamples)
	}

	out := make(map[string]nativeTrafficSample, len(jfStates))
	if len(jfEBPFManager.perCPUStats) == 0 {
		jfEBPFManager.perCPUStats = make([]jfBPFRuleStats, ebpf.MustPossibleCPU())
	}
	perCPU := jfEBPFManager.perCPUStats
	epoch := jfEBPFManager.statsEpoch

	for _, st := range jfStates {
		var bpfIn, bpfOut uint64
		rid := uint32(st.RuleID)
		clear(perCPU)
		if err := statsMap.Lookup(&rid, &perCPU); err == nil {
			for i := range perCPU {
				bpfIn += perCPU[i].RxBytes
				bpfOut += perCPU[i].TxBytes
			}
		}
		dp, hasDP := dpSamples[st.Port]
		out[st.Port] = mergeJustForwardTrafficSample(epoch, bpfIn, bpfOut, dp, hasDP)
	}
	return out
}

func justforwardSockmapPaths() (sockhashPath, sockMetaPath string, ready bool) {
	jfEBPFManager.mu.Lock()
	defer jfEBPFManager.mu.Unlock()
	if err := jfEBPFManager.ensureLoadedLocked(); err != nil {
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
		jfEBPFManager.stopCh = nil
		jfEBPFManager.watcherStarted = false
	}
	if preserveForExecUpgrade {
		// Keep pinned maps and clsact hooks live in kernel across systemd exec self-upgrade (zero drops!).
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
			_ = netlink.FilterDel(&netlink.BpfFilter{
				FilterAttrs: netlink.FilterAttrs{
					LinkIndex: ifIdx,
					Parent:    parent,
					Handle:    jfTCFilterHandle,
					Priority:  jfTCFilterPriority,
					Protocol:  unix.ETH_P_ALL,
				},
			})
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
