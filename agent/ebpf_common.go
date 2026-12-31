package main

import (
	"bufio"
	"cmp"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	jfBPFMarkMask            uint32 = 0xFF000000
	jfBPFMarkPrefix          uint32 = 0x4A000000
	jfBPFMarkDirIn           uint32 = 0x00800000
	jfBPFMarkRuleMask        uint32 = 0x007FFFFF
	jfExitRuleIDBit                 = 0x00400000
	jfBPFLBFallback          uint8  = 0
	jfBPFLBRoundRobin        uint8  = 1
	jfBPFLBRandom            uint8  = 2
	jfBPFLBIPHash            uint8  = 3
	jfBPFLBLatency           uint8  = 4
	jfBPFMaxBackendWeight    uint32 = 1000
	jfBPFRuleFlagActive      uint32 = 1 << 0
	jfBPFRuleFlagTCPTCL4     uint32 = 1 << 1
	jfBPFRuleFlagHasSnatIP   uint32 = 1 << 2
	jfBPFRuleFlagHasEgress   uint32 = 1 << 3
	jfBPFRuleFlagRateLimited uint32 = 1 << 4
	jfBPFRuleFlagTCPSockmap  uint32 = 1 << 5
	jfBPFRuleGenRLBit        uint32 = 0x80000000
	jfBPFRuleGenMask         uint32 = 0x7FFFFFFF
	jfBPFMaxBackends                = 65536
	jfBPFMaxBackendsPerRule         = 24
	jfBPFLocalPortWords             = 1024
	jfBPFDefaultNatPoolStart uint32 = 56000
	jfBPFDefaultNatPoolLen   uint32 = 4096
	jfBPFDefaultEDTHorizonNS uint64 = 200 * 1_000_000
	jfBPFAfInet              uint8  = 2
	jfBPFAfInet6             uint8  = 10
	jfBPFProtoTCP            uint8  = 6
	jfBPFProtoUDP            uint8  = 17
	jfBPFPinRootDefault             = "/sys/fs/bpf/justforward"
)

type ebpfCapability struct {
	Supported, BtfAvailable, FqAvailable bool
	KernelVersion, Reason                string
}

// Binary-exact layouts matching bpf/justforward_common.h (little-endian BPF).
type jfBPFIPAddr struct{ V [4]uint32 }

type jfBPFRuleKey struct {
	Proto, Family uint8
	ListenPort    uint16
	BindIP        jfBPFIPAddr
}

type jfBPFRuleVal struct {
	RuleID, BackendStart, BackendCount, Flags, EgressIfindex, Generation uint32
	LBStrategy                                                           uint8
	Pad                                                                  [3]uint8
	TotalWeight                                                          uint32
	SnatIP                                                               jfBPFIPAddr
}

type jfBPFBackendVal struct {
	Family, Healthy uint8
	Port            uint16
	Weight          uint32
	IP, SnatIP      jfBPFIPAddr
}

type jfBPFIfaceKey struct{ Ifindex, Family uint32 }
type jfBPFNatConfig struct{ PoolStart, PoolLen uint32 }
type jfBPFRateState struct {
	LockVal, Pad                                          uint32
	BpsOut, BpsIn, HorizonNs, LastTstampOut, LastTstampIn uint64
}
type jfBPFRuleStats struct{ RxBytes, TxBytes, RxPackets, TxPackets uint64 }
type jfBPFSockMeta struct {
	PeerKey           uint64
	RuleID, Direction uint32
}
type jfBPFNatFwdKey struct {
	Proto, Family         uint8
	SrcPort, DstPort, Pad uint16
	SrcIP, DstIP          jfBPFIPAddr
}
type jfBPFNatFwdVal struct {
	RuleID, Generation, EgressIfindex, FibOutIfindex uint32
	BackendPort, SnatPort                            uint16
	TCPState, RateLimited, FibValid, Pad             uint8
	LastSeenNs, FibTsNs, RevTouchNs                  uint64
	BackendIP, SnatIP                                jfBPFIPAddr
	FibMacs                                          [3]uint32
	BackendSlot                                      uint32
}
type jfBPFNatRevKey struct {
	Proto, Family              uint8
	BackendPort, SnatPort, Pad uint16
	BackendIP, SnatIP          jfBPFIPAddr
}
type jfBPFNatRevVal struct {
	RuleID, IngressIfindex, FibOutIfindex uint32
	ClientPort, OrigDstPort               uint16
	TCPState, RateLimited, FibValid, Pad  uint8
	Generation                            uint32
	LastSeenNs, FibTsNs                   uint64
	ClientIP, OrigDstIP                   jfBPFIPAddr
	FibMacs                               [3]uint32
	Pad2                                  uint32
}

func validateJustForwardRuleID(ruleID int, allowExitBit bool) error {
	if ruleID <= 0 {
		return fmt.Errorf("justforward ruleId must be > 0 (got %d)", ruleID)
	}
	if !allowExitBit && ruleID >= jfExitRuleIDBit {
		return fmt.Errorf("justforward ruleId %d exceeds 22-bit limit (max %d)", ruleID, jfExitRuleIDBit-1)
	}
	if allowExitBit && (ruleID == jfExitRuleIDBit || ruleID > int(jfBPFMarkRuleMask)) {
		return fmt.Errorf("justforward ruleId %d out of 23-bit mark range", ruleID)
	}
	return nil
}

func justforwardRuleGenValue(generation uint32, rateLimited bool) uint32 {
	v := max(generation&jfBPFRuleGenMask, 1)
	if rateLimited {
		v |= jfBPFRuleGenRLBit
	}
	return v
}

func justforwardRuleMark(ruleID uint32) uint32 { return jfBPFMarkPrefix | (ruleID & jfBPFMarkRuleMask) }

func htonsU16(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.LittleEndian.Uint16(b[:])
}

func addrToJFIP(addr netip.Addr) (jfBPFIPAddr, uint8, bool) {
	var out jfBPFIPAddr
	if !addr.IsValid() {
		return out, 0, false
	}
	if u := addr.Unmap(); u.Is4() {
		b := u.As4()
		out.V[0] = binary.LittleEndian.Uint32(b[:])
		return out, jfBPFAfInet, true
	} else {
		b := u.As16()
		for i := range 4 {
			out.V[i] = binary.LittleEndian.Uint32(b[i*4 : (i+1)*4])
		}
		return out, jfBPFAfInet6, true
	}
}

func jfIPToAddr(ip jfBPFIPAddr, fam uint8) (netip.Addr, bool) {
	if ip == (jfBPFIPAddr{}) {
		return netip.Addr{}, false
	}
	switch fam {
	case jfBPFAfInet:
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], ip.V[0])
		return netip.AddrFrom4(b), true
	case jfBPFAfInet6:
		var b [16]byte
		for i := range 4 {
			binary.LittleEndian.PutUint32(b[i*4:(i+1)*4], ip.V[i])
		}
		return netip.AddrFrom16(b), true
	default:
		return netip.Addr{}, false
	}
}

func parseLinuxKernelVersion(release string) (int, int, bool) {
	parts := strings.SplitN(strings.TrimSpace(release), ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	maj, err1 := strconv.Atoi(parts[0])
	end := 0
	for end < len(parts[1]) && parts[1][end] >= '0' && parts[1][end] <= '9' {
		end++
	}
	minV, err2 := strconv.Atoi(parts[1][:end])
	if err1 != nil || maj < 0 || end == 0 || err2 != nil || minV < 0 {
		return 0, 0, false
	}
	return maj, minV, true
}

func isKernelAtLeast510(release string) bool {
	maj, minV, ok := parseLinuxKernelVersion(release)
	return ok && (maj > 5 || (maj == 5 && minV >= 10))
}

func parseNatPortRangeEnv(raw string) (uint32, uint32) {
	loS, hiS, ok := strings.Cut(strings.TrimSpace(raw), "-")
	if !ok {
		return jfBPFDefaultNatPoolStart, jfBPFDefaultNatPoolLen
	}
	lo, err1 := strconv.Atoi(strings.TrimSpace(loS))
	hi, err2 := strconv.Atoi(strings.TrimSpace(hiS))
	if err1 != nil || err2 != nil || lo < 1024 || hi > 65535 || hi-lo < 63 {
		return jfBPFDefaultNatPoolStart, jfBPFDefaultNatPoolLen
	}
	return uint32(lo), uint32(hi - lo + 1)
}

func buildLocalPortsBitmap(listenPorts []int) [jfBPFLocalPortWords]uint64 {
	var words [jfBPFLocalPortWords]uint64
	for _, p := range listenPorts {
		if validActionPort(p) {
			words[uint16(p)>>6] |= 1 << (uint16(p) & 63)
		}
	}
	return words
}

func selectInterfaceRootQdiscType(txQueues int) string {
	if txQueues > 1 {
		return "mq"
	}
	return "fq"
}

func countInterfaceTxQueuesFromSysfs(sysClassNetRoot, ifaceName string, netlinkTxQueues int) int {
	if name := strings.TrimSpace(ifaceName); sysClassNetRoot != "" && name != "" {
		if entries, err := os.ReadDir(filepath.Join(sysClassNetRoot, name, "queues")); err == nil {
			count := 0
			for _, e := range entries {
				if rest, ok := strings.CutPrefix(e.Name(), "tx-"); ok {
					if _, err := strconv.Atoi(rest); err == nil {
						count++
					}
				}
			}
			if count > 0 {
				return count
			}
		}
	}
	return max(netlinkTxQueues, 1)
}

func countInterfaceTxQueues(ifaceName string, netlinkTxQueues int) int {
	return countInterfaceTxQueuesFromSysfs("/sys/class/net", ifaceName, netlinkTxQueues)
}

func supportsNativeXDPInterfaceType(linkType string) bool {
	return !strings.EqualFold(strings.TrimSpace(linkType), "veth")
}

func isBusinessNetworkInterface(name string, flags net.Flags, explicit map[string]bool) bool {
	n := strings.TrimSpace(name)
	if n == "" || flags&net.FlagLoopback != 0 {
		return false
	}
	if explicit[n] {
		return true
	}
	if flags&net.FlagUp == 0 {
		return false
	}
	for _, p := range []string{"lo", "docker", "veth", "br-", "virbr", "cni", "kube-", "flannel", "cali", "podman", "lxc", "incus"} {
		if n == p || strings.HasPrefix(n, p) {
			return false
		}
	}
	return true
}

func justforwardBPFPinRoot() string {
	return cmp.Or(strings.TrimSpace(os.Getenv("JUSTFORWARD_BPF_PIN_PATH")), jfBPFPinRootDefault)
}

func normalizeJustForwardTCPMode(mode string) string {
	if strings.EqualFold(strings.TrimSpace(mode), "tc_l4") {
		return "tc_l4"
	}
	return "sockmap"
}

func normalizeJustForwardUDPMode(mode string) string {
	if strings.EqualFold(strings.TrimSpace(mode), "userspace") {
		return "userspace"
	}
	return "tc_l4"
}

func isJustForwardSockmapAction(a action) bool {
	return strings.EqualFold(strings.TrimSpace(a.ForwardType), "justforward") && a.PortForward != nil &&
		normalizeForwardProtocol(a.PortForward.Protocol) != "udp" &&
		normalizeJustForwardTCPMode(a.PortForward.JustForwardTCPMode) == "sockmap"
}

func isJustForwardUserspaceUDPAction(a action) bool {
	return strings.EqualFold(strings.TrimSpace(a.ForwardType), "justforward") && a.PortForward != nil &&
		normalizeForwardProtocol(a.PortForward.Protocol) != "tcp" &&
		normalizeJustForwardUDPMode(a.PortForward.JustForwardUDPMode) == "userspace"
}

func isJustForwardDataplaneAction(a action) bool {
	return isJustForwardSockmapAction(a) || isJustForwardUserspaceUDPAction(a)
}

func isPureJustForwardUserspaceSpec(spec PortForwardSpec) bool {
	normProto := normalizeForwardProtocol(spec.Protocol)
	wantUDP := (normProto == "udp" || normProto == "both") && normalizeJustForwardUDPMode(spec.JustForwardUDPMode) == "tc_l4"
	wantTCPL4 := (normProto == "tcp" || normProto == "both") && normalizeJustForwardTCPMode(spec.JustForwardTCPMode) == "tc_l4"
	return !wantUDP && !wantTCPL4
}

// matchJustForwardRuleRemoval decides whether an active JustForward rule (activeID, activePort, activeProto)
// matches a removal request (reqRuleID, reqPort, reqProto):
// - Both reqRuleID > 0 and reqPort > 0: BOTH must match (migrated ruleID on new port or different ruleID on old port is preserved).
// - Only reqRuleID > 0 (reqPort <= 0): rule-ID-only removal.
// - Only reqPort > 0 (reqRuleID <= 0): port-only removal (with protocol overlap check).
func matchJustForwardRuleRemoval(activeID, activePort int, activeProto string, reqRuleID, reqPort int, reqProto string) bool {
	if reqRuleID <= 0 && reqPort <= 0 {
		return false
	}
	if reqRuleID > 0 && activeID != reqRuleID {
		return false
	}
	if reqPort > 0 && activePort != reqPort {
		return false
	}
	if reqProto != "" && normalizeForwardProtocol(reqProto) != "both" && !runtimeProtocolsOverlap(activeProto, reqProto) {
		return false
	}
	return true
}

func justforwardXDPEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("JUSTFORWARD_ENABLE_XDP")))
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

func parseJustForwardBalanceStrategy(raw string) uint8 {
	s, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(raw)), ":")
	switch strings.TrimSpace(s) {
	case "round_robin", "roundrobin", "round", "rr":
		return jfBPFLBRoundRobin
	case "random", "rand":
		return jfBPFLBRandom
	case "ip_hash", "iphash", "hash":
		return jfBPFLBIPHash
	case "latency", "least_latency", "rtt", "ewma", "least_conn", "leastconn", "lc", "p2c":
		return jfBPFLBLatency
	default:
		return jfBPFLBFallback
	}
}

func justForwardBalanceStrategyName(strategy uint8) string {
	switch strategy {
	case jfBPFLBRoundRobin:
		return "round_robin"
	case jfBPFLBRandom:
		return "random"
	case jfBPFLBIPHash:
		return "ip_hash"
	case jfBPFLBLatency:
		return "latency"
	default:
		return "fallback"
	}
}

func reconstructJustForwardRehydratedMode(hasTCP, hasUDP, hasTCPTCL4, hasSockmap bool) (protocol, tcpMode string) {
	if hasTCPTCL4 {
		tcpMode = "tc_l4"
	} else {
		tcpMode = "sockmap"
	}
	switch {
	case hasTCP && hasUDP:
		protocol = "both"
	case hasTCP:
		protocol = "tcp"
	case hasUDP && hasSockmap:
		protocol = "both"
	case hasUDP:
		protocol = "udp"
	default:
		protocol = "tcp"
	}
	return protocol, tcpMode
}

func clampJustForwardWeight(w uint32) uint32 {
	if w == 0 {
		return 1
	}
	if w > jfBPFMaxBackendWeight {
		return jfBPFMaxBackendWeight
	}
	return w
}

func parseJustForwardBalanceSpec(raw string, count int) (uint8, []uint32) {
	strat := parseJustForwardBalanceStrategy(raw)
	if count <= 0 {
		return strat, nil
	}
	weights := make([]uint32, count)
	for i := range weights {
		weights[i] = 1
	}
	if _, rhs, ok := strings.Cut(raw, ":"); ok {
		parts := strings.Split(rhs, ",")
		for i := 0; i < count && i < len(parts); i++ {
			if v, err := strconv.Atoi(strings.TrimSpace(parts[i])); err == nil && v > 0 {
				weights[i] = clampJustForwardWeight(uint32(v))
			}
		}
	}
	return strat, weights
}

func computeJustForwardHealthyTotalWeight(backends []jfBPFBackendVal, family uint8) uint32 {
	var total uint32
	for _, b := range backends {
		if b.Healthy != 0 && b.Port != 0 && b.Family == family {
			total += clampJustForwardWeight(b.Weight)
		}
	}
	return total
}

// encodeJustForwardBPFBackends converts raw per-backend weights into per-family cumulative
// healthy weights stored in jf_backends_map so eBPF jf_pick_backend_fn selects weighted backends
// in a single zero-accumulator loop (O(count) BPF verifier states instead of O(2^count)).
func encodeJustForwardBPFBackends(raw []jfBPFBackendVal) ([]jfBPFBackendVal, map[uint8]uint32) {
	encoded := make([]jfBPFBackendVal, len(raw))
	totals := make(map[uint8]uint32, 2)
	for i, b := range raw {
		encoded[i] = b
		if b.Healthy != 0 && b.Port != 0 {
			totals[b.Family] += clampJustForwardWeight(b.Weight)
			encoded[i].Weight = totals[b.Family]
		} else {
			encoded[i].Weight = 0
		}
	}
	return encoded, totals
}

// decodeJustForwardBPFBackends recovers raw per-backend weights from pinned jf_backends_map entries
// during zero-drop exec-upgrade rehydration (supporting both cumulative and legacy pre-upgrade maps).
func decodeJustForwardBPFBackends(pinned []jfBPFBackendVal, isCumulative bool) []jfBPFBackendVal {
	raw := make([]jfBPFBackendVal, len(pinned))
	prevCum := make(map[uint8]uint32, 2)
	for i, b := range pinned {
		raw[i] = b
		if !isCumulative {
			raw[i].Weight = clampJustForwardWeight(b.Weight)
			continue
		}
		if b.Healthy != 0 && b.Port != 0 && b.Weight > prevCum[b.Family] {
			w := b.Weight - prevCum[b.Family]
			prevCum[b.Family] = b.Weight
			raw[i].Weight = clampJustForwardWeight(w)
		} else {
			raw[i].Weight = 1
		}
	}
	return raw
}

func shouldBumpJustForwardRuleGen(prevGen uint32, prevSpec, nextSpec PortForwardSpec, prevAddrs, nextAddrs []string, forceGenBump bool) bool {
	if prevGen == 0 || forceGenBump {
		return true
	}
	if prevSpec.ListenPort != nextSpec.ListenPort || prevSpec.BindIP != nextSpec.BindIP || prevSpec.InterfaceName != nextSpec.InterfaceName {
		return true
	}
	// Preserve existing live flows on scale-out (appending new backends) or strategy/rate updates;
	// bump generation only if any previously active backend address was removed or replaced.
	if len(nextAddrs) < len(prevAddrs) {
		return true
	}
	for i := range prevAddrs {
		if prevAddrs[i] != nextAddrs[i] {
			return true
		}
	}
	return false
}

func updateJustForwardEwmaRttUs(prevUs, sampleUs uint64) uint64 {
	s := min(max(sampleUs, 500), 30_000_000)
	if prevUs == 0 {
		return s
	}
	return (prevUs*3 + s) / 4
}

func computeJustForwardLatencyWeights(backends []jfBPFBackendVal, ewmaRttUs []uint64) ([]uint32, bool) {
	n := len(backends)
	if n == 0 {
		return nil, false
	}
	var minRtt uint64
	for i, b := range backends {
		if b.Healthy != 0 && i < len(ewmaRttUs) && ewmaRttUs[i] > 0 {
			if minRtt == 0 || ewmaRttUs[i] < minRtt {
				minRtt = ewmaRttUs[i]
			}
		}
	}
	next := make([]uint32, n)
	changed := false
	for i, b := range backends {
		cur := clampJustForwardWeight(b.Weight)
		if b.Healthy == 0 {
			next[i] = cur
			continue
		}
		var target uint32 = 100
		if minRtt > 0 {
			if i < len(ewmaRttUs) && ewmaRttUs[i] > 0 {
				raw := (100 * minRtt) / ewmaRttUs[i]
				target = uint32(min(max(raw, 5), 100))
			} else {
				target = 50
			}
		}
		next[i] = target
		diff := cur - target
		if target > cur {
			diff = target - cur
		}
		// Apply a 15% hysteresis deadband once initialized to avoid noisy weight churn.
		if cur == 1 || diff*100 >= cur*15 {
			changed = true
		}
	}
	return next, changed
}

type jfBackendSlotPool struct {
	nextStart  uint32
	freeStarts []uint32
	inUse      map[uint32]bool
}

func (p *jfBackendSlotPool) alloc() (uint32, bool) {
	if p.inUse == nil {
		p.inUse = map[uint32]bool{}
	}
	if n := len(p.freeStarts); n > 0 {
		start := p.freeStarts[n-1]
		p.freeStarts, p.inUse[start] = p.freeStarts[:n-1], true
		return start, true
	}
	if p.nextStart+jfBPFMaxBackendsPerRule > jfBPFMaxBackends {
		return 0, false
	}
	start := p.nextStart
	p.nextStart += jfBPFMaxBackendsPerRule
	p.inUse[start] = true
	return start, true
}

func (p *jfBackendSlotPool) reserve(start uint32) bool {
	if start%jfBPFMaxBackendsPerRule != 0 || start+jfBPFMaxBackendsPerRule > jfBPFMaxBackends {
		return false
	}
	if p.inUse == nil {
		p.inUse = map[uint32]bool{}
	}
	if p.inUse[start] {
		return true
	}
	p.inUse[start] = true
	if start+jfBPFMaxBackendsPerRule > p.nextStart {
		for s := p.nextStart; s < start; s += jfBPFMaxBackendsPerRule {
			if !p.inUse[s] {
				p.freeStarts = append(p.freeStarts, s)
			}
		}
		p.nextStart = start + jfBPFMaxBackendsPerRule
	} else {
		for i := range p.freeStarts {
			if p.freeStarts[i] == start {
				p.freeStarts[i] = p.freeStarts[len(p.freeStarts)-1]
				p.freeStarts = p.freeStarts[:len(p.freeStarts)-1]
				break
			}
		}
	}
	return true
}

func (p *jfBackendSlotPool) free(start uint32) {
	if !p.inUse[start] {
		return
	}
	delete(p.inUse, start)
	if len(p.inUse) == 0 {
		p.nextStart, p.freeStarts = 0, nil
		return
	}
	p.freeStarts = append(p.freeStarts, start)
}

func (p *jfBackendSlotPool) reset() {
	p.nextStart, p.freeStarts = 0, nil
	clear(p.inUse)
}

func parseProcNetListeningPortsReader(r io.Reader, isTCP bool, scratch []byte, seen map[int]bool, out []int) []int {
	if len(scratch) == 0 {
		scratch = make([]byte, 64*1024)
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(scratch, 256*1024)
	if !sc.Scan() {
		return out
	}
	for sc.Scan() {
		line := sc.Bytes()
		_, pos := nextTokenBytes(line, 0)
		localAddr, pos := nextTokenBytes(line, pos)
		_, pos = nextTokenBytes(line, pos)
		stateTok, _ := nextTokenBytes(line, pos)
		if isTCP && (len(stateTok) != 2 || stateTok[0] != '0' || stateTok[1] != 'A') {
			continue
		}
		if port, ok := parseHexPortBytes(localAddr); ok && port > 0 && !seen[int(port)] {
			seen[int(port)] = true
			out = append(out, int(port))
		}
	}
	return out
}

func combineJustForwardTrafficEpoch(bpfEpoch, dpEpoch string) string {
	b, d := strings.TrimSpace(bpfEpoch), strings.TrimSpace(dpEpoch)
	if b == "" || d == "" {
		return cmp.Or(b, d)
	}
	return b + ":" + d
}

func mergeJustForwardTrafficSample(bpfEpoch string, bpfIn, bpfOut uint64, dp nativeTrafficSample, hasDP bool) nativeTrafficSample {
	var conns uint64
	dpEpoch := ""
	if hasDP {
		bpfIn, bpfOut, conns, dpEpoch = bpfIn+dp.counters.In, bpfOut+dp.counters.Out, dp.counters.Connections, dp.epoch
	}
	return nativeTrafficSample{
		counters: trafficCounters{In: bpfIn, Out: bpfOut, Connections: conns},
		epoch:    combineJustForwardTrafficEpoch(bpfEpoch, dpEpoch),
		source:   trafficSourceJustForwardNative,
	}
}

func justforwardDPOnlySamples(jfStates []localRuleState, dpSamples map[string]nativeTrafficSample) map[string]nativeTrafficSample {
	if len(dpSamples) == 0 || len(jfStates) == 0 {
		return nil
	}
	out := make(map[string]nativeTrafficSample, len(jfStates))
	for _, st := range jfStates {
		if dp, ok := dpSamples[st.Port]; ok {
			out[st.Port] = mergeJustForwardTrafficSample("", 0, 0, dp, true)
		}
	}
	return out
}
