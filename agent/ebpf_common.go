package main

import (
	"bufio"
	"encoding/binary"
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
	jfBPFRuleFlagActive      uint32 = 1 << 0
	jfBPFRuleFlagTCPTCL4     uint32 = 1 << 1
	jfBPFRuleFlagHasSnatIP   uint32 = 1 << 2
	jfBPFRuleFlagHasEgress   uint32 = 1 << 3
	jfBPFRuleFlagRateLimited uint32 = 1 << 4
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
	Supported     bool
	KernelVersion string
	BtfAvailable  bool
	FqAvailable   bool
	Reason        string
}

// Binary-exact layouts matching bpf/justforward_common.h (little-endian BPF).
type jfBPFIPAddr struct {
	V [4]uint32
}

type jfBPFRuleKey struct {
	Proto      uint8
	Family     uint8
	ListenPort uint16 // network byte order
	BindIP     jfBPFIPAddr
}

type jfBPFRuleVal struct {
	RuleID        uint32
	BackendStart  uint32
	BackendCount  uint32
	Flags         uint32
	EgressIfindex uint32
	Generation    uint32
	LBStrategy    uint8
	Pad           [3]uint8
	Pad2          uint32
	SnatIP        jfBPFIPAddr
}

type jfBPFBackendVal struct {
	Family  uint8
	Healthy uint8
	Port    uint16 // network byte order
	Weight  uint32
	IP      jfBPFIPAddr
	SnatIP  jfBPFIPAddr
}

type jfBPFIfaceKey struct {
	Ifindex uint32
	Family  uint32
}

type jfBPFNatConfig struct {
	PoolStart uint32
	PoolLen   uint32
}

type jfBPFRateState struct {
	LockVal       uint32
	Pad           uint32
	BpsOut        uint64
	BpsIn         uint64
	HorizonNs     uint64
	LastTstampOut uint64
	LastTstampIn  uint64
}

type jfBPFRuleStats struct {
	RxBytes   uint64
	TxBytes   uint64
	RxPackets uint64
	TxPackets uint64
}

type jfBPFSockMeta struct {
	PeerKey   uint64
	RuleID    uint32
	Direction uint32
}

type jfBPFNatFwdKey struct {
	Proto   uint8
	Family  uint8
	SrcPort uint16
	DstPort uint16
	Pad     uint16
	SrcIP   jfBPFIPAddr
	DstIP   jfBPFIPAddr
}

type jfBPFNatFwdVal struct {
	RuleID        uint32
	Generation    uint32
	EgressIfindex uint32
	FibOutIfindex uint32
	BackendPort   uint16
	SnatPort      uint16
	TCPState      uint8
	RateLimited   uint8
	FibValid      uint8
	Pad           uint8
	LastSeenNs    uint64
	FibTsNs       uint64
	RevTouchNs    uint64
	BackendIP     jfBPFIPAddr
	SnatIP        jfBPFIPAddr
	FibMacs       [3]uint32
	Pad2          uint32
}

type jfBPFNatRevKey struct {
	Proto       uint8
	Family      uint8
	BackendPort uint16
	SnatPort    uint16
	Pad         uint16
	BackendIP   jfBPFIPAddr
	SnatIP      jfBPFIPAddr
}

type jfBPFNatRevVal struct {
	RuleID         uint32
	IngressIfindex uint32
	FibOutIfindex  uint32
	ClientPort     uint16
	OrigDstPort    uint16
	TCPState       uint8
	RateLimited    uint8
	FibValid       uint8
	Pad            [5]uint8
	LastSeenNs     uint64
	FibTsNs        uint64
	ClientIP       jfBPFIPAddr
	OrigDstIP      jfBPFIPAddr
	FibMacs        [3]uint32
	Pad2           uint32
}

func justforwardRuleMark(ruleID uint32) uint32 {
	return jfBPFMarkPrefix | (ruleID & jfBPFMarkRuleMask)
}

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
	unmapped := addr.Unmap()
	if unmapped.Is4() {
		b := unmapped.As4()
		out.V[0] = binary.LittleEndian.Uint32(b[:])
		return out, jfBPFAfInet, true
	}
	b := unmapped.As16()
	for i := 0; i < 4; i++ {
		out.V[i] = binary.LittleEndian.Uint32(b[i*4 : (i+1)*4])
	}
	return out, jfBPFAfInet6, true
}

func parseLinuxKernelVersion(release string) (major, minor int, ok bool) {
	s := strings.TrimSpace(release)
	if s == "" {
		return 0, 0, false
	}
	parts := strings.SplitN(s, ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	maj, err1 := strconv.Atoi(parts[0])
	if err1 != nil || maj < 0 {
		return 0, 0, false
	}
	minorPart := parts[1]
	end := 0
	for end < len(minorPart) && minorPart[end] >= '0' && minorPart[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0, 0, false
	}
	minV, err2 := strconv.Atoi(minorPart[:end])
	if err2 != nil || minV < 0 {
		return 0, 0, false
	}
	return maj, minV, true
}

func isKernelAtLeast510(release string) bool {
	maj, minV, ok := parseLinuxKernelVersion(release)
	if !ok {
		return false
	}
	return maj > 5 || (maj == 5 && minV >= 10)
}

func parseNatPortRangeEnv(raw string) (uint32, uint32) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return jfBPFDefaultNatPoolStart, jfBPFDefaultNatPoolLen
	}
	parts := strings.SplitN(s, "-", 2)
	if len(parts) != 2 {
		return jfBPFDefaultNatPoolStart, jfBPFDefaultNatPoolLen
	}
	lo, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	hi, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err1 != nil || err2 != nil || lo < 1024 || hi > 65535 || hi-lo < 63 {
		return jfBPFDefaultNatPoolStart, jfBPFDefaultNatPoolLen
	}
	return uint32(lo), uint32(hi - lo + 1)
}

func buildLocalPortsBitmap(listenPorts []int) [jfBPFLocalPortWords]uint64 {
	var words [jfBPFLocalPortWords]uint64
	for _, p := range listenPorts {
		if p > 0 && p <= 65535 {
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
	name := strings.TrimSpace(ifaceName)
	if sysClassNetRoot != "" && name != "" {
		if entries, err := os.ReadDir(filepath.Join(sysClassNetRoot, name, "queues")); err == nil {
			count := 0
			for _, e := range entries {
				en := e.Name()
				if !strings.HasPrefix(en, "tx-") {
					continue
				}
				if _, err := strconv.Atoi(en[3:]); err == nil {
					count++
				}
			}
			if count > 0 {
				return count
			}
		}
	}
	if netlinkTxQueues > 0 {
		return netlinkTxQueues
	}
	return 1
}

func countInterfaceTxQueues(ifaceName string, netlinkTxQueues int) int {
	return countInterfaceTxQueuesFromSysfs("/sys/class/net", ifaceName, netlinkTxQueues)
}

func supportsNativeXDPInterfaceType(linkType string) bool {
	// veth supports native XDP attach on Linux >= 5.10, but veth_xdp_xmit silently drops
	// XDP_TX / XDP_REDIRECT frames with -ENXIO whenever the peer veth lacks XDP/GRO.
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
	for _, prefix := range []string{"lo", "docker", "veth", "br-", "virbr", "cni", "kube-", "flannel", "cali", "podman", "lxc", "incus"} {
		if n == prefix || strings.HasPrefix(n, prefix) {
			return false
		}
	}
	return true
}

func justforwardBPFPinRoot() string {
	if p := strings.TrimSpace(os.Getenv("JUSTFORWARD_BPF_PIN_PATH")); p != "" {
		return p
	}
	return jfBPFPinRootDefault
}

func normalizeJustForwardTCPMode(mode string) string {
	if strings.EqualFold(strings.TrimSpace(mode), "tc_l4") {
		return "tc_l4"
	}
	return "sockmap"
}

func isJustForwardSockmapAction(a action) bool {
	if !strings.EqualFold(strings.TrimSpace(a.ForwardType), "justforward") {
		return false
	}
	if a.PortForward == nil {
		return false
	}
	return normalizeJustForwardTCPMode(a.PortForward.JustForwardTCPMode) == "sockmap"
}

func justforwardXDPEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("JUSTFORWARD_ENABLE_XDP")))
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

func parseJustForwardBalanceStrategy(raw string) uint8 {
	s := strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.IndexByte(s, ':'); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	switch s {
	case "round_robin", "roundrobin", "round", "rr":
		return jfBPFLBRoundRobin
	case "random", "rand":
		return jfBPFLBRandom
	case "ip_hash", "iphash", "hash":
		return jfBPFLBIPHash
	default:
		return jfBPFLBFallback
	}
}

// jfBackendSlotPool manages uniform jfBPFMaxBackendsPerRule-sized blocks inside jf_backends_map.
// Reusing freed blocks in O(1) prevents wrap-around collisions that would overwrite active rules.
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
		p.freeStarts = p.freeStarts[:n-1]
		p.inUse[start] = true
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

func (p *jfBackendSlotPool) free(start uint32) {
	if !p.inUse[start] {
		return
	}
	delete(p.inUse, start)
	if len(p.inUse) == 0 {
		p.nextStart = 0
		p.freeStarts = nil
		return
	}
	p.freeStarts = append(p.freeStarts, start)
}

func (p *jfBackendSlotPool) reset() {
	p.nextStart = 0
	p.freeStarts = nil
	clear(p.inUse)
}

func parseProcNetListeningPortsReader(r io.Reader, isTCP bool, scratch []byte, seen map[int]bool, out []int) []int {
	if len(scratch) == 0 {
		scratch = make([]byte, 64*1024)
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(scratch, 256*1024)
	if !sc.Scan() { // skip header
		return out
	}
	for sc.Scan() {
		line := sc.Bytes()
		_, pos := nextTokenBytes(line, 0)           // sl
		localAddr, pos := nextTokenBytes(line, pos) // local_address
		_, pos = nextTokenBytes(line, pos)          // rem_address
		stateTok, _ := nextTokenBytes(line, pos)    // st
		// TCP LISTEN (0A) or UDP bound sockets (07/01)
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
	b := strings.TrimSpace(bpfEpoch)
	d := strings.TrimSpace(dpEpoch)
	if b == "" {
		return d
	}
	if d == "" {
		return b
	}
	return b + ":" + d
}

func mergeJustForwardTrafficSample(bpfEpoch string, bpfIn, bpfOut uint64, dp nativeTrafficSample, hasDP bool) nativeTrafficSample {
	inBytes := bpfIn
	outBytes := bpfOut
	var conns uint64
	dpEpoch := ""
	if hasDP {
		inBytes += dp.counters.In
		outBytes += dp.counters.Out
		conns += dp.counters.Connections
		dpEpoch = dp.epoch
	}
	return nativeTrafficSample{
		counters: trafficCounters{In: inBytes, Out: outBytes, Connections: conns},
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
