package main

import (
	"bufio"
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"math/bits"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ipLimitProbation                    = 5 * time.Second
	ipLimitReleaseGrace                 = 10 * time.Second
	ipLimitUDPIdle                      = 20 * time.Second
	ipLimitSampleInterval               = 2 * time.Second
	ipLimitMaxFlows                     = 20000
	ipLimitSnapshotBytes                = 8 * 1024 * 1024
	accessLimitMaintenanceWindow        = 30 * time.Second
	cidrTrieTerm                 uint32 = 0xFFFFFFFF
)

// Flat arena multibit stride LPM CIDR trie (8-bit root + 4-bit nibbles, 0 allocs/lookup).
type cidrTrieNode struct {
	children  [16]uint32
	matchMask uint16
}

type ipAccessMatcher struct {
	v4All, v6All   bool
	v4Root, v6Root [256]uint32
	arena          []cidrTrieNode
}

func canonicalLimitAddr(addr netip.Addr) netip.Addr {
	if addr.Is6() {
		addr = addr.Unmap()
		if addr.Zone() != "" {
			addr = addr.WithZone("")
		}
	}
	return addr
}

func newIPAccessMatcher(entries []string) *ipAccessMatcher {
	m := &ipAccessMatcher{arena: make([]cidrTrieNode, 1, max(len(entries)*2, 16))}
	for _, raw := range entries {
		if s := strings.TrimSpace(raw); s != "" {
			if pfx, err := netip.ParsePrefix(s); err == nil {
				m.addPrefix(pfx.Masked())
			} else if addr, err := netip.ParseAddr(s); err == nil {
				a := canonicalLimitAddr(addr)
				m.addPrefix(netip.PrefixFrom(a, a.BitLen()))
			}
		}
	}
	return m
}

func (m *ipAccessMatcher) allocNode() uint32 {
	idx := uint32(len(m.arena))
	m.arena = append(m.arena, cidrTrieNode{})
	return idx
}

func (m *ipAccessMatcher) insertNibbles(nodeIdx uint32, tail []byte, remBits int) {
	nibAt := func(i int) uint8 {
		if i&1 == 0 {
			return tail[i>>1] >> 4
		}
		return tail[i>>1] & 0x0f
	}
	nibIdx := 0
	for remBits > 4 {
		nib := nibAt(nibIdx)
		if m.arena[nodeIdx].matchMask&(1<<nib) != 0 {
			return
		}
		next := m.arena[nodeIdx].children[nib]
		if next == 0 {
			next = m.allocNode()
			m.arena[nodeIdx].children[nib] = next
		}
		nodeIdx, nibIdx, remBits = next, nibIdx+1, remBits-4
	}
	span := uint(1) << uint(4-remBits)
	base := uint(nibAt(nibIdx)) &^ (span - 1)
	var mask uint16
	for i := range span {
		mask |= 1 << (base + i)
	}
	m.arena[nodeIdx].matchMask |= mask
}

func (m *ipAccessMatcher) addPrefix(pfx netip.Prefix) {
	if !pfx.IsValid() {
		return
	}
	origAddr, bitLen := pfx.Addr(), pfx.Bits()
	if origAddr.Is4In6() && bitLen >= 96 {
		origAddr, bitLen = origAddr.Unmap(), bitLen-96
	}
	if origAddr.Zone() != "" {
		origAddr = origAddr.WithZone("")
	}
	var (
		all  *bool
		root *[256]uint32
		raw  []byte
		maxB int
	)
	if origAddr.Is4() {
		b4 := origAddr.As4()
		all, root, raw, maxB = &m.v4All, &m.v4Root, b4[:], 32
	} else {
		b16 := origAddr.As16()
		all, root, raw, maxB = &m.v6All, &m.v6Root, b16[:], 128
	}
	if bitLen < 0 || bitLen > maxB {
		return
	}
	if bitLen == 0 {
		*all = true
		return
	}
	if bitLen <= 8 {
		count := 1 << (8 - bitLen)
		base := int(raw[0]) &^ (count - 1)
		for i := range count {
			root[base+i] = cidrTrieTerm
		}
		return
	}
	rootIdx := root[raw[0]]
	if rootIdx == cidrTrieTerm {
		return
	}
	if rootIdx == 0 {
		rootIdx = m.allocNode()
		root[raw[0]] = rootIdx
	}
	m.insertNibbles(rootIdx, raw[1:], bitLen-8)
}

func (m *ipAccessMatcher) MatchAddr(addr netip.Addr) bool {
	if m == nil || !addr.IsValid() {
		return false
	}
	if addr.Is6() {
		if addr.Is4In6() {
			addr = addr.Unmap()
		} else if addr.Zone() != "" {
			addr = addr.WithZone("")
		}
	}
	if addr.Is4() {
		if m.v4All {
			return true
		}
		b := addr.As4()
		idx := m.v4Root[b[0]]
		if idx == 0 {
			return false
		}
		if idx == cidrTrieTerm {
			return true
		}
		arena, rem := m.arena, uint32(b[1])<<16|uint32(b[2])<<8|uint32(b[3])
		for shift := uint(20); ; shift -= 4 {
			nib := (rem >> shift) & 0xf
			node := &arena[idx]
			if node.matchMask&(1<<nib) != 0 {
				return true
			}
			idx = node.children[nib]
			if idx == 0 || shift == 0 {
				return false
			}
		}
	}
	if m.v6All {
		return true
	}
	b := addr.As16()
	idx := m.v6Root[b[0]]
	if idx == 0 {
		return false
	}
	if idx == cidrTrieTerm {
		return true
	}
	arena := m.arena
	for i := 1; i < 16; i++ {
		v := b[i]
		for _, nib := range [2]uint8{v >> 4, v & 0x0f} {
			node := &arena[idx]
			if node.matchMask&(1<<nib) != 0 {
				return true
			}
			idx = node.children[nib]
			if idx == 0 {
				return false
			}
		}
	}
	return false
}

// Lock-free cache-line-padded GCRA atomic token bucket (0 B/op, 0 allocs/op).
var monotonicClockOrigin = time.Now()

func monotonicNowNs() int64 { return time.Since(monotonicClockOrigin).Nanoseconds() }

type atomicTokenBucketShard struct {
	tat atomic.Int64
	_   [56]byte
}
type shardedTokenBucket struct {
	ratePerSec, burst, burstNs int64
	shardMask                  uint64
	shards                     [64]atomicTokenBucketShard
}

func tokenCostNs(cost, ratePerSec int64) int64 {
	if cost <= 0 || ratePerSec <= 0 {
		return 0
	}
	hi, lo := bits.Mul64(uint64(cost), uint64(time.Second))
	if hi >= uint64(ratePerSec) {
		return math.MaxInt64 / 4
	}
	ns, _ := bits.Div64(hi, lo, uint64(ratePerSec))
	return int64(min(max(ns, 1), uint64(math.MaxInt64/4)))
}

func newTokenBucketWithMask(ratePerSec, burst int64, mask uint64) *shardedTokenBucket {
	ratePerSec = max(ratePerSec, 1)
	if burst <= 0 {
		burst = ratePerSec
	}
	b := &shardedTokenBucket{ratePerSec: ratePerSec, burst: burst, burstNs: tokenCostNs(burst, ratePerSec), shardMask: mask}
	for i := range b.shards {
		b.shards[i].tat.Store(math.MinInt64)
	}
	return b
}

func newShardedTokenBucket(ratePerSec, burst int64) *shardedTokenBucket {
	return newTokenBucketWithMask(ratePerSec, burst, 63)
}
func newSingleTokenBucket(ratePerSec, burst int64) *shardedTokenBucket {
	return newTokenBucketWithMask(ratePerSec, burst, 0)
}

func addrShardIndex(addr netip.Addr) uint64 {
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	if addr.Is4() {
		b := addr.As4()
		return (uint64(b[0]) ^ uint64(b[1])*31 ^ uint64(b[2])*131 ^ uint64(b[3])*257) & 63
	}
	b := addr.As16()
	return (uint64(b[0]) ^ uint64(b[7])*31 ^ uint64(b[14])*131 ^ uint64(b[15])*257) & 63
}

func (b *shardedTokenBucket) acquireGCRA(addr netip.Addr, nowNs, cost, maxWaitNs int64, tries int) (time.Duration, bool) {
	if b == nil || cost <= 0 {
		return 0, true
	}
	costNs, idx := tokenCostNs(cost, b.ratePerSec), uint64(0)
	if b.shardMask != 0 {
		idx = addrShardIndex(addr) & b.shardMask
	}
	sh, minStart := &b.shards[idx], nowNs-b.burstNs
	for range tries {
		cur := sh.tat.Load()
		next := max(cur, minStart) + costNs
		waitNs := max(next-nowNs, int64(0))
		if waitNs > maxWaitNs {
			return time.Duration(waitNs), false
		}
		if sh.tat.CompareAndSwap(cur, next) {
			return time.Duration(waitNs), true
		}
	}
	return time.Millisecond, false
}

func (b *shardedTokenBucket) tryAcquireAt(addr netip.Addr, nowNs, cost int64) (time.Duration, bool) {
	return b.acquireGCRA(addr, nowNs, cost, 0, 16)
}
func (b *shardedTokenBucket) reserveWaitAt(addr netip.Addr, nowNs, cost int64) (time.Duration, bool) {
	return b.acquireGCRA(addr, nowNs, cost, int64(2*time.Second), 32)
}
func (b *shardedTokenBucket) AllowAt(addr netip.Addr, nowNs, cost int64) bool {
	_, ok := b.tryAcquireAt(addr, nowNs, cost)
	return ok
}

// Limit spec types, digests & normalization.
type ipAccessLimitSpec struct {
	UserID   int   `json:"userId"`
	MaxIPs   int   `json:"maxIPs"`
	TCPPorts []int `json:"tcpPorts"`
	UDPPorts []int `json:"udpPorts"`
}
type portAccessLimitSpec struct {
	UserID int   `json:"userId"`
	MaxIPs int   `json:"maxIPs"`
	Ports  []int `json:"ports"`
}
type connectionLimitSpec struct {
	UserID         int   `json:"userId"`
	MaxConnections int   `json:"maxConnections"`
	TCPPorts       []int `json:"tcpPorts"`
	UDPPorts       []int `json:"udpPorts"`
}
type portLimitFirewall interface {
	Available(string) bool
	IPv6Enabled() bool
	Run(string, ...string) (string, error)
}
type portLimitBatchFirewall interface {
	RunRestore(bin, input string) (string, error)
}
type systemPortLimitFirewall struct{}

type ipLimitFlowKey struct {
	user         int
	proto        uint8
	src, dst     netip.Addr
	sport, dport uint16
}
type ipLimitFlow struct {
	key      ipLimitFlowKey
	ip       netip.Addr
	proto    uint8
	user     int
	in, out  uint64
	business bool
}
type ipLimitObservation struct {
	first, activity time.Time
	in, out         uint64
}
type ipLimitAdmission struct {
	spec      ipAccessLimitSpec
	ips       map[netip.Addr]time.Time
	matcher   *ipAccessMatcher
	sortedIPs []string
	dirty     bool
}
type ipLimitPolicy struct {
	Spec ipAccessLimitSpec
	IPs  []string
	Full bool
}
type ipLimitState struct {
	flows map[ipLimitFlowKey]ipLimitObservation
	users map[int]*ipLimitAdmission
}
type ipLimitScanScratch struct {
	portMask [65536]uint8
	owners   map[uint32]int
	seen     map[ipLimitFlowKey]struct{}
	flows    []ipLimitFlow
	scanBuf  []byte
}
type connectionLimitSnapshot struct {
	exists bool
	chains map[string]bool
	rules  map[string][]string
}
type distinctIPControllerState struct {
	sync.Mutex
	state                 ipLimitState
	scanScratch           ipLimitScanScratch
	specs                 []ipAccessLimitSpec
	stop                  chan struct{}
	specDigest, polDigest uint64
	ready, verified       time.Time
	legacyCapsCleaned     bool
}

func (c *distinctIPControllerState) cleanupLegacyCapsLocked(force bool, runCleanup func() error) error {
	if !force && c.legacyCapsCleaned {
		return nil
	}
	err := runCleanup()
	c.legacyCapsCleaned = err == nil
	return err
}

var (
	connectionLimitTable = "justforward_connection_limits"
	portLimitMu          sync.Mutex
	connectionLimitMu    sync.Mutex
	distinctIPController distinctIPControllerState
)

func ipAccessSpecsDigest(specs []ipAccessLimitSpec) uint64 {
	h := fnv64aOffset
	for _, s := range specs {
		h = fnv64aAddInts(fnv64aAddByte(fnv64aAddInts(fnv64aAddByte(fnv64aAddInt(fnv64aAddInt(h, s.UserID), s.MaxIPs), 'T'), s.TCPPorts), 'U'), s.UDPPorts)
	}
	return h
}

func ipPoliciesDigest(policies []ipLimitPolicy) uint64 {
	h := fnv64aOffset
	for _, p := range policies {
		var fullByte byte
		if p.Full {
			fullByte = 1
		}
		h = fnv64aAddByte(fnv64aAddInts(fnv64aAddByte(fnv64aAddInts(fnv64aAddByte(fnv64aAddInt(fnv64aAddInt(h, p.Spec.UserID), p.Spec.MaxIPs), fullByte), p.Spec.TCPPorts), '|'), p.Spec.UDPPorts), '#')
		for _, ip := range p.IPs {
			h = fnv64aAddField(h, ip)
		}
	}
	return h
}

func normalizeDualProtoPorts(owners map[uint32]int, userID int, ports []int, isUDP bool, label string) ([]int, error) {
	uniq := make(map[int]struct{}, len(ports))
	var flag uint32
	if isUDP {
		flag = 1 << 16
	}
	for _, p := range ports {
		k := flag | uint32(p)
		if !validActionPort(p) || (owners[k] != 0 && owners[k] != userID) {
			return nil, fmt.Errorf("invalid or overlapping %s port=%d", label, p)
		}
		owners[k], uniq[p] = userID, struct{}{}
	}
	return slices.Sorted(maps.Keys(uniq)), nil
}

func normalizeUserLimitSpec(users map[int]bool, owners map[uint32]int, uid, limit, maxLim int, tcp, udp []int, label string) ([]int, []int, bool, error) {
	if uid <= 0 || users[uid] || limit < 0 || (maxLim > 0 && limit > maxLim) {
		return nil, nil, false, fmt.Errorf("invalid %s user=%d", label, uid)
	}
	users[uid] = true
	if limit == 0 {
		return nil, nil, false, nil
	}
	t, err := normalizeDualProtoPorts(owners, uid, tcp, false, label)
	if err != nil {
		return nil, nil, false, err
	}
	u, err := normalizeDualProtoPorts(owners, uid, udp, true, label)
	return t, u, len(t)+len(u) > 0, err
}

func normalizeIPAccessLimits(specs []ipAccessLimitSpec) ([]ipAccessLimitSpec, error) {
	if len(specs) > 5000 {
		return nil, errors.New("too many IP-limit users")
	}
	out, users, owners := make([]ipAccessLimitSpec, 0, len(specs)), map[int]bool{}, map[uint32]int{}
	for _, s := range specs {
		t, u, keep, err := normalizeUserLimitSpec(users, owners, s.UserID, s.MaxIPs, 100000, s.TCPPorts, s.UDPPorts, "IP-limit")
		if err != nil {
			return nil, err
		}
		if keep {
			s.TCPPorts, s.UDPPorts = t, u
			out = append(out, s)
		}
	}
	slices.SortFunc(out, func(a, b ipAccessLimitSpec) int { return cmp.Compare(a.UserID, b.UserID) })
	return out, nil
}

func normalizedConnectionLimits(specs []connectionLimitSpec) ([]connectionLimitSpec, error) {
	if len(specs) > 5000 {
		return nil, errors.New("too many connection-limit users")
	}
	out, users, owners := make([]connectionLimitSpec, 0, len(specs)), map[int]bool{}, map[uint32]int{}
	for _, s := range specs {
		t, u, keep, err := normalizeUserLimitSpec(users, owners, s.UserID, s.MaxConnections, 0, s.TCPPorts, s.UDPPorts, "connection-limit")
		if err != nil {
			return nil, err
		}
		if keep {
			s.TCPPorts, s.UDPPorts = t, u
			out = append(out, s)
		}
	}
	slices.SortFunc(out, func(a, b connectionLimitSpec) int { return cmp.Compare(a.UserID, b.UserID) })
	return out, nil
}

func normalizedPortLimits(specs []portAccessLimitSpec) ([]portAccessLimitSpec, error) {
	out, users, owners := make([]portAccessLimitSpec, 0, len(specs)), map[int]bool{}, map[uint32]int{}
	for _, s := range specs {
		p, _, keep, err := normalizeUserLimitSpec(users, owners, s.UserID, s.MaxIPs, 0, s.Ports, nil, "port-limit")
		if err != nil {
			return nil, err
		}
		if keep {
			s.Ports = p
			out = append(out, s)
		}
	}
	slices.SortFunc(out, func(a, b portAccessLimitSpec) int { return cmp.Compare(a.UserID, b.UserID) })
	return out, nil
}

// Distinct source-IP state machine.
func (u *ipLimitAdmission) ensureMatcher() []string {
	if !u.dirty && u.matcher != nil && len(u.sortedIPs) == len(u.ips) {
		return u.sortedIPs
	}
	ips := make([]string, 0, len(u.ips))
	for ip := range u.ips {
		ips = append(ips, ip.String())
	}
	slices.Sort(ips)
	u.matcher, u.sortedIPs, u.dirty = newIPAccessMatcher(ips), ips, false
	return ips
}

func (s *ipLimitState) configure(specs []ipAccessLimitSpec) {
	users := make(map[int]*ipLimitAdmission, len(specs))
	for _, sp := range specs {
		st := s.users[sp.UserID]
		if st == nil {
			st = &ipLimitAdmission{ips: map[netip.Addr]time.Time{}, dirty: true}
		}
		st.spec = sp
		if len(st.ips) > sp.MaxIPs {
			ips := slices.Collect(maps.Keys(st.ips))
			slices.SortFunc(ips, func(a, b netip.Addr) int {
				if ta, tb := st.ips[a], st.ips[b]; ta.Equal(tb) {
					return a.Compare(b)
				} else if ta.After(tb) {
					return -1
				}
				return 1
			})
			for _, ip := range ips[sp.MaxIPs:] {
				delete(st.ips, ip)
			}
			st.dirty = true
		}
		st.ensureMatcher()
		users[sp.UserID] = st
	}
	s.users = users
}

func (s *ipLimitState) observe(flows []ipLimitFlow, now time.Time) []ipLimitPolicy {
	next := make(map[ipLimitFlowKey]ipLimitObservation, min(len(flows), ipLimitMaxFlows))
	type cand struct {
		user  int
		ip    netip.Addr
		first time.Time
	}
	var cands []cand
	for _, f := range flows {
		u := s.users[f.user]
		if u == nil {
			continue
		}
		ip, fk := canonicalLimitAddr(f.ip), f.key
		fk.src, fk.dst = canonicalLimitAddr(fk.src), canonicalLimitAddr(fk.dst)
		obs, found := s.flows[fk]
		if !found || f.in < obs.in || f.out < obs.out {
			obs = ipLimitObservation{first: now, activity: now}
		}
		if f.in != obs.in || f.out != obs.out {
			obs.activity = now
		}
		obs.in, obs.out = f.in, f.out
		if _, exists := next[fk]; exists || len(next) < ipLimitMaxFlows {
			next[fk] = obs
		}
		active := f.proto == 6 || now.Sub(obs.activity) <= ipLimitUDPIdle
		admitted := u.matcher != nil && u.matcher.MatchAddr(ip)
		if !admitted {
			_, admitted = u.ips[ip]
		}
		if admitted && active {
			if _, ex := u.ips[ip]; ex || len(u.ips) < u.spec.MaxIPs {
				if !ex {
					u.dirty = true
				}
				u.ips[ip] = now
			}
		} else if active && f.business && now.Sub(obs.first) >= ipLimitProbation && (f.proto == 6 || obs.activity.Equal(now)) {
			cands = append(cands, cand{f.user, ip, obs.first})
		}
	}
	s.flows = next
	for _, u := range s.users {
		for ip, last := range u.ips {
			if now.Sub(last) >= ipLimitReleaseGrace {
				delete(u.ips, ip)
				u.dirty = true
			}
		}
	}
	slices.SortFunc(cands, func(a, b cand) int {
		if a.first.Equal(b.first) {
			return a.ip.Compare(b.ip)
		}
		if a.first.Before(b.first) {
			return -1
		}
		return 1
	})
	for _, c := range cands {
		if u := s.users[c.user]; u != nil && len(u.ips) < u.spec.MaxIPs {
			if _, ex := u.ips[c.ip]; !ex {
				u.ips[c.ip], u.dirty = now, true
			}
		}
	}
	return s.policies()
}

func (s *ipLimitState) policies() []ipLimitPolicy {
	out := make([]ipLimitPolicy, 0, len(s.users))
	for _, u := range s.users {
		out = append(out, ipLimitPolicy{u.spec, u.ensureMatcher(), len(u.ips) >= u.spec.MaxIPs})
	}
	slices.SortFunc(out, func(a, b ipLimitPolicy) int { return cmp.Compare(a.Spec.UserID, b.Spec.UserID) })
	return out
}

func (s *ipLimitState) isAdmitted(userID int, addr netip.Addr) bool {
	if u := s.users[userID]; u != nil {
		return len(u.ips) < u.spec.MaxIPs || (u.matcher != nil && u.matcher.MatchAddr(addr))
	}
	return true
}

// scanIPLimitFlowsWithScratch uses a [65536]uint8 port bitmap pre-filter for single-pass conntrack scanning.
func scanIPLimitFlowsWithScratch(reader io.Reader, specs []ipAccessLimitSpec, local map[netip.Addr]struct{}, scratch *ipLimitScanScratch) ([]ipLimitFlow, error) {
	if scratch == nil {
		scratch = &ipLimitScanScratch{}
	}
	clear(scratch.portMask[:])
	if scratch.owners == nil {
		scratch.owners = make(map[uint32]int, len(specs)*4)
	} else {
		clear(scratch.owners)
	}
	if scratch.seen == nil {
		scratch.seen = make(map[ipLimitFlowKey]struct{}, 256)
	} else {
		clear(scratch.seen)
	}
	if len(scratch.scanBuf) < 4096 {
		scratch.scanBuf = make([]byte, 4096)
	}
	flows := scratch.flows[:0]
	for _, sp := range specs {
		for _, p := range sp.TCPPorts {
			if validActionPort(p) {
				scratch.portMask[p] |= 1
				scratch.owners[uint32(p)] = sp.UserID
			}
		}
		for _, p := range sp.UDPPorts {
			if validActionPort(p) {
				scratch.portMask[p] |= 2
				scratch.owners[(1<<16)|uint32(p)] = sp.UserID
			}
		}
	}
	bounded := io.LimitedReader{R: reader, N: ipLimitSnapshotBytes}
	sc := bufio.NewScanner(&bounded)
	sc.Buffer(scratch.scanBuf, 65536)
	for sc.Scan() {
		f, ok := scanConntrackLineFiltered(sc.Bytes(), &scratch.portMask, true)
		if !ok || f.unreplied || (f.proto == 6 && !f.established) {
			continue
		}
		portKey := uint32(f.dport)
		if f.proto == 17 {
			portKey |= 1 << 16
		}
		user := scratch.owners[portKey]
		if user == 0 {
			continue
		}
		src, dst := canonicalLimitAddr(f.src), canonicalLimitAddr(f.dst)
		if src.IsUnspecified() || src.IsMulticast() {
			continue
		}
		if _, isLocal := local[dst]; !isLocal {
			continue
		}
		if !f.accounting {
			return nil, errors.New("IP limit requires conntrack byte accounting (net.netfilter.nf_conntrack_acct=1)")
		}
		fk := ipLimitFlowKey{user, f.proto, src, dst, f.sport, f.dport}
		if _, dup := scratch.seen[fk]; dup {
			continue
		}
		if len(flows) >= ipLimitMaxFlows {
			return nil, errors.New("IP-limit flow observation budget exceeded")
		}
		scratch.seen[fk] = struct{}{}
		flows = append(flows, ipLimitFlow{fk, src, f.proto, user, f.inBytes, f.outBytes, f.inBytes > 0 && f.outBytes > 0 && f.inBytes+f.outBytes >= 512})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if bounded.N == 0 {
		return nil, errors.New("IP-limit conntrack snapshot exceeds observation budget")
	}
	scratch.flows = flows
	return flows, nil
}

func resolveConntrackExecutable() (string, bool) {
	return resolveExecutableWithFallback(exec.LookPath, isExecutableFile, "conntrack", "/usr/sbin/conntrack", "/sbin/conntrack", "/usr/bin/conntrack")
}

func readIPLimitFlowsWithScratch(specs []ipAccessLimitSpec, scratch *ipLimitScanScratch) ([]ipLimitFlow, error) {
	local := localAnalyticsAddrSet()
	var flows []ipLimitFlow
	err := withConntrackReader(func(r io.Reader) error {
		var e error
		flows, e = scanIPLimitFlowsWithScratch(r, specs, local, scratch)
		return e
	})
	return flows, err
}

// Batched Netfilter Reconciler (IP, Port & Connection Limits).
func resolvePortLimitFirewallBinary(bin string) (string, bool) {
	if bin == "iptables" || bin == "ip6tables" {
		return resolveIptablesExecutable(bin == "ip6tables")
	}
	return resolveExecutableWithFallback(exec.LookPath, isExecutableFile, bin)
}

func resolveIptablesRestoreBinary(ipv6 bool) (string, bool) {
	name := "iptables-restore"
	if ipv6 {
		name = "ip6tables-restore"
	}
	return resolveExecutableWithFallback(exec.LookPath, isExecutableFile, name, "/usr/sbin/"+name, "/sbin/"+name)
}

func (systemPortLimitFirewall) Available(bin string) bool {
	_, ok := resolvePortLimitFirewallBinary(bin)
	return ok
}

func (systemPortLimitFirewall) IPv6Enabled() bool {
	if _, err := os.Stat("/proc/net/if_inet6"); err != nil {
		return false
	}
	v, ok := readProcSysFlag("/proc/sys/net/ipv6/conf/all/disable_ipv6")
	return !ok || v != "1"
}

func (systemPortLimitFirewall) Run(bin string, args ...string) (string, error) {
	res := bin
	if p, ok := resolvePortLimitFirewallBinary(bin); ok {
		res = p
	}
	out, err := runCmdWithInput(10*time.Second, res, "", append([]string{"-w", "5", "-t", "mangle"}, args...)...)
	if err != nil {
		return string(out), fmt.Errorf("%s: %v", bin, err)
	}
	return string(out), nil
}

func (systemPortLimitFirewall) RunRestore(bin, input string) (string, error) {
	restoreBin, ok := resolveIptablesRestoreBinary(bin == "ip6tables")
	if !ok {
		return "", os.ErrNotExist
	}
	out, err := runCmdWithInput(10*time.Second, restoreBin, input, "-w", "5", "--noflush")
	if err != nil {
		return string(out), fmt.Errorf("%s-restore: %v", bin, err)
	}
	return string(out), nil
}

func portLimitChain(prefix string, value any) string {
	raw, _ := json.Marshal(value)
	h, n := sha256.Sum256(raw), 10
	if prefix != "" && limitChainHashHexLen > 0 && limitChainHashHexLen%2 == 0 && limitChainHashHexLen/2 <= len(h) {
		n = limitChainHashHexLen / 2
	}
	return fmt.Sprintf("%s%x", prefix, h[:n])
}

func managedLimitChain(name string, prefixes []string) bool {
	hexLen := cmp.Or(limitChainHashHexLen, 20)
	for _, p := range prefixes {
		if rest, ok := strings.CutPrefix(name, p); ok && len(rest) == hexLen {
			for i := range len(rest) {
				if c := rest[i]; !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
					return false
				}
			}
			return true
		}
	}
	return false
}

func appendMultiportJumps(dst [][]string, proto string, ports []int, target string) [][]string {
	for st := 0; st < len(ports); st += 15 {
		end := min(st+15, len(ports))
		ps := make([]string, end-st)
		for i, p := range ports[st:end] {
			ps[i] = itoa(p)
		}
		dst = append(dst, []string{"-p", proto, "-m", "multiport", "--dports", strings.Join(ps, ","), "-j", target})
	}
	return dst
}

func formatIptablesArgsLine(args []string) string {
	var b strings.Builder
	for i, a := range args {
		if i > 0 {
			b.WriteByte(' ')
		}
		if strings.ContainsAny(a, " \t\"") {
			fmt.Fprintf(&b, "%q", a)
		} else {
			b.WriteString(a)
		}
	}
	return b.String()
}

func reconcileLimitPlan(fw portLimitFirewall, bin, dispatch string, desired map[string][][]string, checkOnly bool, prefixes []string, hookFor func(string, string) []string) error {
	snap, err := fw.Run(bin, "-S")
	if err != nil {
		return err
	}
	existing, chainRules := map[string]bool{}, map[string]map[string]bool{}
	var obsHooks [][]string
	for raw := range strings.SplitSeq(snap, "\n") {
		a := splitIptablesRuleFields(strings.TrimSpace(raw))
		if len(a) == 2 && a[0] == "-N" && managedLimitChain(a[1], prefixes) {
			existing[a[1]] = true
		} else if len(a) >= 3 && a[0] == "-A" {
			if chainRules[a[1]] == nil {
				chainRules[a[1]] = map[string]bool{}
			}
			chainRules[a[1]][strings.Join(a[2:], " ")] = true
			if (a[1] == "PREROUTING" || a[1] == "OUTPUT") && len(a) >= 4 && a[len(a)-2] == "-j" && managedLimitChain(a[len(a)-1], prefixes) && a[len(a)-1] != dispatch {
				obsHooks = append(obsHooks, a)
			}
		}
	}
	names := slices.DeleteFunc(slices.Sorted(maps.Keys(desired)), func(n string) bool { return n == dispatch })
	if dispatch != "" {
		names = append(names, dispatch)
	}
	hasRule := func(ch string, r []string, checkFW bool) bool {
		if chainRules[ch][strings.Join(r, " ")] {
			return true
		}
		if checkFW {
			_, cerr := fw.Run(bin, append([]string{"-C", ch}, r...)...)
			return cerr == nil
		}
		return false
	}
	var missingChains []string
	var ops [][]string
	for _, n := range names {
		if !existing[n] {
			if checkOnly {
				return fmt.Errorf("%s limit chain missing", bin)
			}
			missingChains = append(missingChains, n)
		}
		for _, r := range desired[n] {
			if hasRule(n, r, existing[n]) {
				continue
			}
			if checkOnly {
				return fmt.Errorf("%s limit rule missing", bin)
			}
			if len(r) == 2 && r[0] == "-j" && (r[1] == "RETURN" || r[1] == "DROP") {
				ops = append(ops, append([]string{"-A", n}, r...))
			} else {
				ops = append(ops, append([]string{"-I", n, "1"}, r...))
			}
		}
	}
	if dispatch != "" {
		for _, base := range [2]string{"PREROUTING", "OUTPUT"} {
			if args := hookFor(dispatch, base); !hasRule(base, args, true) {
				if checkOnly {
					return fmt.Errorf("%s limit hook missing", bin)
				}
				ops = append(ops, append([]string{"-I", base, "1"}, args...))
			}
		}
	}
	if checkOnly {
		if len(obsHooks) > 0 {
			return fmt.Errorf("%s stale limit hooks", bin)
		}
		return nil
	}
	for _, h := range obsHooks {
		del := slices.Clone(h)
		del[0] = "-D"
		ops = append(ops, del)
	}
	var staleChains []string
	for n := range existing {
		if desired[n] == nil && managedLimitChain(n, prefixes) {
			staleChains = append(staleChains, n)
		}
	}
	slices.Sort(staleChains)
	for _, n := range staleChains {
		ops = append(ops, []string{"-F", n}, []string{"-X", n})
	}
	if len(missingChains)+len(ops) == 0 {
		return nil
	}
	if bfw, ok := fw.(portLimitBatchFirewall); ok {
		var b strings.Builder
		b.WriteString("*mangle\n")
		for _, n := range missingChains {
			fmt.Fprintf(&b, ":%s - [0:0]\n", n)
		}
		for _, op := range ops {
			fmt.Fprintf(&b, "%s\n", formatIptablesArgsLine(op))
		}
		b.WriteString("COMMIT\n")
		if _, rerr := bfw.RunRestore(bin, b.String()); rerr == nil {
			return nil
		}
	}
	for _, n := range missingChains {
		if _, err := fw.Run(bin, "-N", n); err != nil {
			return err
		}
	}
	for _, op := range ops {
		if _, err := fw.Run(bin, op...); err != nil {
			return err
		}
	}
	return nil
}

func ipLimitSetName(user int, ipv6 bool) string {
	pfx := ipLimitSetV4Prefix
	if ipv6 {
		pfx = ipLimitSetV6Prefix
	}
	return portLimitChain(pfx, user)
}

func ipsetCommand(input string, args ...string) (string, error) {
	bin, ok := resolveIPSetExecutable()
	if !ok {
		return "", errors.New("IP-limit ipset: ipset binary not found")
	}
	out, err := runCmdWithInput(5*time.Second, bin, input, args...)
	if err != nil {
		return string(out), fmt.Errorf("IP-limit ipset: %v", err)
	}
	return string(out), nil
}

func filterFamilyIPs(rawIPs []string, ipv6 bool) []string {
	seen, out := make(map[string]struct{}, len(rawIPs)), make([]string, 0, len(rawIPs))
	for _, raw := range rawIPs {
		if a, err := netip.ParseAddr(raw); err == nil && a.Unmap().Is6() == ipv6 {
			if canon := a.Unmap().String(); func() bool { _, dup := seen[canon]; return !dup }() {
				seen[canon] = struct{}{}
				out = append(out, canon)
			}
		}
	}
	return out
}

func parseIPSetSaveMembers(saved string) map[string]map[string]bool {
	parsed := map[string]map[string]bool{}
	for raw := range strings.SplitSeq(saved, "\n") {
		if f := strings.Fields(raw); len(f) >= 2 && (f[0] == "create" || f[0] == "add") {
			if parsed[f[1]] == nil {
				parsed[f[1]] = map[string]bool{}
			}
			if f[0] == "add" && len(f) >= 3 {
				if norm := normalizedSourceIP(f[2]); norm != "" {
					parsed[f[1]][norm] = true
				}
			}
		}
	}
	return parsed
}

func syncIPLimitFirewallWith(fw portLimitFirewall, policies []ipLimitPolicy, checkOnly, hasIPSet bool, runIPSet func(string, ...string) (string, error)) error {
	if len(policies) > 0 && (!hasIPSet || !fw.Available("iptables")) {
		return errors.New("IP限制需要 ipset、iptables 和 CAP_NET_ADMIN")
	}
	var fails []string
	var savedAllSets map[string]map[string]bool
	if checkOnly && hasIPSet && len(policies) > 0 {
		if saved, err := runIPSet("", "save"); err == nil && strings.TrimSpace(saved) != "" {
			if parsed := parseIPSetSaveMembers(saved); len(parsed) > 0 {
				savedAllSets = parsed
			}
		}
	}
	for _, bin := range [2]string{"iptables", "ip6tables"} {
		ipv6 := bin == "ip6tables"
		if ipv6 && !fw.IPv6Enabled() {
			continue
		}
		if !fw.Available(bin) {
			if len(policies) > 0 {
				fails = append(fails, fmt.Sprintf("IP限制未生效：缺少 %s", bin))
			}
			continue
		}
		familyFailed := false
		if checkOnly {
			for _, p := range policies {
				name, famIPs := ipLimitSetName(p.Spec.UserID, ipv6), filterFamilyIPs(p.IPs, ipv6)
				var act map[string]bool
				if savedAllSets != nil {
					var exists bool
					if act, exists = savedAllSets[name]; !exists {
						fails, familyFailed = append(fails, "IP-limit set missing: "+name), true
						break
					}
				} else if saved, err := runIPSet("", "save", name); err != nil {
					fails, familyFailed = append(fails, err.Error()), true
					break
				} else {
					act = parseIPSetSaveMembers(saved)[name]
				}
				if len(act) != len(famIPs) || slices.ContainsFunc(famIPs, func(ip string) bool { return !act[ip] }) {
					fails, familyFailed = append(fails, "IP-limit membership drift: "+name), true
					break
				}
			}
		} else if len(policies) > 0 {
			fam := "inet"
			if ipv6 {
				fam = "inet6"
			}
			var b strings.Builder
			for _, p := range policies {
				name, tmp := ipLimitSetName(p.Spec.UserID, ipv6), ipLimitSetName(p.Spec.UserID, ipv6)+"_T"
				fmt.Fprintf(&b, "create %s hash:ip family %s maxelem 100000 -exist\ncreate %s hash:ip family %s maxelem 100000 -exist\nflush %s\n", name, fam, tmp, fam, tmp)
				for _, ip := range filterFamilyIPs(p.IPs, ipv6) {
					fmt.Fprintf(&b, "add %s %s -exist\n", tmp, ip)
				}
				fmt.Fprintf(&b, "swap %s %s\ndestroy %s\n", tmp, name, tmp)
			}
			if _, err := runIPSet(b.String(), "restore"); err != nil {
				fails, familyFailed = append(fails, err.Error()), true
			}
		}
		if familyFailed {
			continue
		}
		rules, dispatch := map[string][][]string{}, ""
		if len(policies) > 0 {
			type sh struct {
				Spec ipAccessLimitSpec
				Full bool
			}
			shs := make([]sh, len(policies))
			for i, p := range policies {
				shs[i] = sh{p.Spec, p.Full}
			}
			dispatch = portLimitChain(ipLimitDispatchPrefix, shs)
			for _, p := range policies {
				ctr := portLimitChain(ipLimitCounterPrefix, []any{p.Spec.UserID, p.Full})
				if p.Full {
					rules[ctr] = [][]string{{"-m", "set", "--match-set", ipLimitSetName(p.Spec.UserID, ipv6), "src", "-j", "RETURN"}, {"-j", "DROP"}}
				} else {
					rules[ctr] = [][]string{{"-j", "RETURN"}}
				}
				rules[dispatch] = appendMultiportJumps(appendMultiportJumps(rules[dispatch], "tcp", p.Spec.TCPPorts, ctr), "udp", p.Spec.UDPPorts, ctr)
			}
			rules[dispatch] = append(rules[dispatch], []string{"-j", "RETURN"})
		}
		hook := func(d, base string) []string {
			a := []string{"-m", "conntrack", "--ctdir", "ORIGINAL", "-m", "addrtype", "--dst-type", "LOCAL"}
			if base == "PREROUTING" {
				a = append(a, "!", "-i", "lo")
			}
			return append(a, "-j", d)
		}
		if err := reconcileLimitPlan(fw, bin, dispatch, rules, checkOnly, []string{ipLimitDispatchPrefix, ipLimitCounterPrefix}, hook); err != nil {
			fails = append(fails, err.Error())
		}
	}
	if !checkOnly && hasIPSet {
		if names, err := runIPSet("", "list", "-name"); err != nil {
			fails = append(fails, err.Error())
		} else {
			keep := map[string]bool{}
			for _, p := range policies {
				keep[ipLimitSetName(p.Spec.UserID, false)], keep[ipLimitSetName(p.Spec.UserID, true)] = true, true
			}
			var stale []string
			var destroyBuf strings.Builder
			for _, n := range strings.Fields(names) {
				if !keep[n] && managedLimitChain(strings.TrimSuffix(n, "_T"), []string{ipLimitSetV4Prefix, ipLimitSetV6Prefix}) {
					stale = append(stale, n)
					fmt.Fprintf(&destroyBuf, "destroy %s\n", n)
				}
			}
			if len(stale) > 0 {
				if _, derr := runIPSet(destroyBuf.String(), "restore"); derr != nil {
					for _, n := range stale {
						if _, e2 := runIPSet("", "destroy", n); e2 != nil {
							fails = append(fails, e2.Error())
						}
					}
				}
			}
		}
	}
	if len(fails) > 0 {
		return errors.New(strings.Join(fails, "; "))
	}
	return nil
}

func cleanupLegacyIPConnectionCaps() error {
	if isNamedAgentInstance() {
		return nil
	}
	for _, ipv6 := range [2]bool{false, true} {
		res, ok := resolveIptablesExecutable(ipv6)
		if !ok || (ipv6 && !(systemPortLimitFirewall{}).IPv6Enabled()) {
			continue
		}
		out, err := runCmdT(5*time.Second, res, "-w", "5", "-S")
		if err != nil {
			return fmt.Errorf("旧 IP 连接限制清理失败: %s", compactShellFailureOutput(out, err, false))
		}
		for raw := range strings.SplitSeq(string(out), "\n") {
			f := strings.Fields(raw)
			if len(f) < 6 || f[0] != "-A" || !strings.HasPrefix(f[1], "JF_LIMIT_u") || !strings.Contains(raw, "--connlimit-above") {
				continue
			}
			for i := 2; i+1 < len(f); i++ {
				if f[i] == "--connlimit-mask" && (f[i+1] == "32" || f[i+1] == "128") {
					f[0] = "-D"
					if out, err = runCmdT(5*time.Second, res, append([]string{"-w", "5"}, f...)...); err != nil {
						return fmt.Errorf("旧 IP 连接限制清理失败: %s", compactShellFailureOutput(out, err, false))
					}
					break
				}
			}
		}
	}
	return nil
}

func configureIPAccessLimits(specs []ipAccessLimitSpec, checkOnly bool) error {
	norm, err := normalizeIPAccessLimits(specs)
	if err != nil {
		return err
	}
	digest, c := ipAccessSpecsDigest(norm), &distinctIPController
	c.Lock()
	defer c.Unlock()
	if checkOnly {
		if (c.stop == nil && len(norm) > 0) || c.specDigest != digest || (len(norm) > 0 && time.Since(c.ready) > 15*time.Second) {
			return errors.New("IP-limit observation is not healthy")
		}
		return nil
	}
	if len(norm) > 0 {
		if acct, ok := readProcSysFlag("/proc/sys/net/netfilter/nf_conntrack_acct"); !ok || acct != "1" {
			return errors.New("IP限制需要开启 net.netfilter.nf_conntrack_acct=1")
		}
		if _, err := readIPLimitFlowsWithScratch(norm, nil); err != nil {
			return err
		}
	}
	st := ipLimitState{flows: c.state.flows, users: map[int]*ipLimitAdmission{}}
	for uid, adm := range c.state.users {
		st.users[uid] = &ipLimitAdmission{spec: adm.spec, ips: maps.Clone(adm.ips), matcher: adm.matcher, sortedIPs: slices.Clone(adm.sortedIPs), dirty: adm.dirty || adm.matcher == nil}
	}
	st.configure(norm)
	policies, cleanupOnly := st.policies(), len(norm) == 0 && len(c.specs) == 0
	_, hasIPSet := resolveIPSetExecutable()
	forceLegacy := (len(norm) == 0 && len(c.specs) > 0) || (len(norm) > 0 && c.stop == nil)
	if err = syncIPLimitFirewallWith(systemPortLimitFirewall{}, policies, false, hasIPSet, ipsetCommand); err == nil {
		if err = syncPortAccessLimits(systemPortLimitFirewall{}, nil, false); err == nil {
			err = c.cleanupLegacyCapsLocked(forceLegacy, cleanupLegacyIPConnectionCaps)
		}
	}
	if err != nil {
		if !cleanupOnly {
			return err
		}
		logRateLimited("ip-access-limit-idle-cleanup", time.Hour, "IP限制旧清理未确认: %v", err)
	}
	c.state, c.specs, c.polDigest, c.specDigest, c.ready, c.verified = st, norm, ipPoliciesDigest(policies), digest, time.Now(), time.Now()
	if len(norm) == 0 {
		if c.stop != nil {
			close(c.stop)
			c.stop = nil
		}
		c.state, c.scanScratch = ipLimitState{}, ipLimitScanScratch{}
		return nil
	}
	if c.stop == nil && !agentShuttingDown.Load() && !agentSuperseded.Load() {
		c.stop = make(chan struct{})
		go observeIPAccessLimits(c.stop)
	}
	return nil
}

func observeIPAccessLimits(stop <-chan struct{}) {
	tk := time.NewTicker(ipLimitSampleInterval)
	defer tk.Stop()
	for !agentShuttingDown.Load() && !agentSuperseded.Load() {
		select {
		case <-stop:
			return
		case now := <-tk.C:
			if agentShuttingDown.Load() || agentSuperseded.Load() {
				return
			}
			c := &distinctIPController
			c.Lock()
			if isChannelClosed(stop) || agentShuttingDown.Load() || agentSuperseded.Load() {
				c.Unlock()
				return
			}
			flows, err := readIPLimitFlowsWithScratch(c.specs, &c.scanScratch)
			if err == nil {
				pols := c.state.observe(flows, now)
				pd := ipPoliciesDigest(pols)
				_, hasIPSet := resolveIPSetExecutable()
				if c.polDigest != pd {
					if err = syncIPLimitFirewallWith(systemPortLimitFirewall{}, pols, false, hasIPSet, ipsetCommand); err == nil {
						c.verified, c.polDigest = now, pd
					}
				} else if now.Sub(c.verified) >= 30*time.Second {
					reapplied := false
					if err = syncIPLimitFirewallWith(systemPortLimitFirewall{}, pols, true, hasIPSet, ipsetCommand); err != nil {
						reapplied = true
						err = syncIPLimitFirewallWith(systemPortLimitFirewall{}, pols, false, hasIPSet, ipsetCommand)
					}
					if err == nil {
						c.verified = now
						err = c.cleanupLegacyCapsLocked(reapplied, cleanupLegacyIPConnectionCaps)
					}
				}
			}
			if err == nil {
				c.ready = now
			} else {
				c.ready, c.verified, c.legacyCapsCleaned = time.Time{}, time.Time{}, false
				logRateLimited("ip-access-limit-observer", time.Minute, "IP限制未完整生效: %v", err)
			}
			c.Unlock()
		}
	}
}

func portAccessLimitsReady(a action) bool {
	return syncPortAccessLimits(systemPortLimitFirewall{}, a.PortAccessLimits, true) == nil
}

func syncPortAccessLimits(fw portLimitFirewall, specs []portAccessLimitSpec, checkOnly bool) error {
	portLimitMu.Lock()
	defer portLimitMu.Unlock()
	norm, err := normalizedPortLimits(specs)
	if err != nil {
		return err
	}
	var fails []string
	for _, bin := range [2]string{"iptables", "ip6tables"} {
		if bin == "ip6tables" && !fw.IPv6Enabled() {
			continue
		}
		if !fw.Available(bin) {
			if len(norm) > 0 {
				fails = append(fails, bin+" missing")
			}
			continue
		}
		mask := "32"
		if bin == "ip6tables" {
			mask = "128"
		}
		rules, dispatch := map[string][][]string{}, ""
		if len(norm) > 0 {
			dispatch = portLimitChain(portLimitDispatchPrefix, norm)
			for _, s := range norm {
				ctr := portLimitChain(portLimitCounterPrefix, []int{s.UserID, s.MaxIPs})
				if s.MaxIPs > 0 {
					rules[ctr] = append(rules[ctr], []string{"-p", "tcp", "-m", "connlimit", "--connlimit-above", itoa(s.MaxIPs), "--connlimit-mask", mask, "--connlimit-saddr", "-j", "DROP"})
				}
				rules[ctr] = append(rules[ctr], []string{"-j", "RETURN"})
				rules[dispatch] = appendMultiportJumps(rules[dispatch], "tcp", s.Ports, ctr)
			}
			rules[dispatch] = append(rules[dispatch], []string{"-j", "RETURN"})
		}
		hook := func(d, base string) []string {
			a := []string{"-p", "tcp", "-m", "tcp", "--syn", "-m", "conntrack", "--ctstate", "NEW", "--ctdir", "ORIGINAL", "-m", "addrtype", "--dst-type", "LOCAL"}
			if base == "PREROUTING" {
				a = append(a, "!", "-i", "lo")
			}
			return append(a, "-j", d)
		}
		if err := reconcileLimitPlan(fw, bin, dispatch, rules, checkOnly, []string{portLimitDispatchPrefix, portLimitCounterPrefix}, hook); err != nil {
			fails = append(fails, err.Error())
		}
	}
	if len(fails) > 0 {
		return fmt.Errorf("TCP port access limits failed: %s", strings.Join(fails, "; "))
	}
	return nil
}

func connectionLimitChain(s connectionLimitSpec) string {
	return fmt.Sprintf("user_%d_limit_%d", s.UserID, s.MaxConnections)
}

func connectionLimitMarker(specs []connectionLimitSpec) string {
	raw, _ := json.Marshal(specs)
	h := sha256.Sum256(raw)
	return fmt.Sprintf("jf-connections-%x", h[:16])
}

func readConnectionLimitSnapshot(raw []byte) (connectionLimitSnapshot, error) {
	res := connectionLimitSnapshot{chains: map[string]bool{}, rules: map[string][]string{}}
	var doc struct {
		NFTables []struct {
			Table *struct{ Family, Name string }                  `json:"table"`
			Chain *struct{ Family, Table, Name string }           `json:"chain"`
			Rule  *struct{ Family, Table, Chain, Comment string } `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return res, err
	}
	for _, it := range doc.NFTables {
		if it.Table != nil && it.Table.Family == "inet" && it.Table.Name == connectionLimitTable {
			res.exists = true
		}
		if it.Chain != nil && it.Chain.Family == "inet" && it.Chain.Table == connectionLimitTable {
			res.chains[it.Chain.Name] = true
		}
		if it.Rule != nil && it.Rule.Family == "inet" && it.Rule.Table == connectionLimitTable {
			res.rules[it.Rule.Chain] = append(res.rules[it.Rule.Chain], it.Rule.Comment)
		}
	}
	return res, nil
}

func connectionLimitPlan(specs []connectionLimitSpec, cur connectionLimitSnapshot) string {
	table := "inet " + connectionLimitTable
	if len(specs) == 0 {
		if cur.exists {
			return "delete table " + table + "\n"
		}
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "add table %s\n", table)
	for _, base := range [2][2]string{{"ingress", "prerouting"}, {"local", "output"}} {
		fmt.Fprintf(&b, "add chain %s %s { type filter hook %s priority -140; policy accept; }\nflush chain %s %s\n", table, base[0], base[1], table, base[0])
	}
	fmt.Fprintf(&b, "add chain %s dispatch\nflush chain %s dispatch\n", table, table)
	wanted := map[string]bool{"ingress": true, "local": true, "dispatch": true}
	for _, s := range specs {
		ch := connectionLimitChain(s)
		wanted[ch] = true
		if m := "jf-" + ch; !cur.chains[ch] || len(cur.rules[ch]) != 1 || cur.rules[ch][0] != m {
			fmt.Fprintf(&b, "add chain %s %s\nflush chain %s %s\nadd rule %s %s ct state new ct count over %d counter drop comment %q\n", table, ch, table, ch, table, ch, s.MaxConnections, m)
		}
		for _, g := range [2]struct {
			proto string
			ports []int
		}{{"tcp", s.TCPPorts}, {"udp", s.UDPPorts}} {
			if len(g.ports) > 0 {
				ps := make([]string, len(g.ports))
				for i, p := range g.ports {
					ps[i] = itoa(p)
				}
				fmt.Fprintf(&b, "add rule %s dispatch %s dport { %s } jump %s\n", table, g.proto, strings.Join(ps, ", "), ch)
			}
		}
	}
	m := connectionLimitMarker(specs)
	fmt.Fprintf(&b, "add rule %s ingress iifname != lo meta l4proto { tcp, udp } ct direction original fib daddr type local jump dispatch comment %q\nadd rule %s local meta l4proto { tcp, udp } ct direction original fib daddr type local jump dispatch comment %q\n", table, m, table, m)
	for _, ch := range slices.DeleteFunc(slices.Sorted(maps.Keys(cur.chains)), func(ch string) bool { return wanted[ch] }) {
		fmt.Fprintf(&b, "flush chain %s %s\ndelete chain %s %s\n", table, ch, table, ch)
	}
	return b.String()
}

func connectionLimitsHealthy(specs []connectionLimitSpec, cur connectionLimitSnapshot) bool {
	if len(specs) == 0 {
		return !cur.exists
	}
	m, cnt := connectionLimitMarker(specs), 0
	if len(cur.rules["ingress"]) != 1 || cur.rules["ingress"][0] != m || len(cur.rules["local"]) != 1 || cur.rules["local"][0] != m {
		return false
	}
	for _, s := range specs {
		ch := connectionLimitChain(s)
		if len(cur.rules[ch]) != 1 || cur.rules[ch][0] != "jf-"+ch {
			return false
		}
		if len(s.TCPPorts) > 0 {
			cnt++
		}
		if len(s.UDPPorts) > 0 {
			cnt++
		}
	}
	return len(cur.rules["dispatch"]) == cnt && len(cur.chains) == len(specs)+3
}

func syncConnectionLimits(specs []connectionLimitSpec, checkOnly bool) error {
	connectionLimitMu.Lock()
	defer connectionLimitMu.Unlock()
	norm, err := normalizedConnectionLimits(specs)
	if err != nil || (len(norm) == 0 && kernelTrafficUnavailable()) {
		return err
	}
	bin, ok := resolveNftExecutable()
	if !ok {
		if len(norm) == 0 {
			return nil
		}
		return errors.New("连接数限制需要 nftables 和 CAP_NET_ADMIN")
	}
	listSnap := func(args ...string) (connectionLimitSnapshot, error) {
		raw, err := runCmdWithInput(15*time.Second, bin, "", args...)
		if err != nil {
			return connectionLimitSnapshot{}, fmt.Errorf("连接数限制失败: %v", err)
		}
		return readConnectionLimitSnapshot(raw)
	}
	cur, err := listSnap("-j", "list", "tables")
	if err == nil && cur.exists {
		cur, err = listSnap("-j", "list", "table", "inet", connectionLimitTable)
	}
	if err != nil {
		return err
	}
	if connectionLimitsHealthy(norm, cur) {
		return nil
	}
	if checkOnly {
		return errors.New("connection limits need reconciliation")
	}
	if _, err = runCmdWithInput(15*time.Second, bin, connectionLimitPlan(norm, cur), "-f", "-"); err != nil {
		return fmt.Errorf("连接数限制失败: %v", err)
	}
	return nil
}
