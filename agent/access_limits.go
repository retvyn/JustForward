package main

import (
	"bufio"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ipLimitProbation             = 5 * time.Second
	ipLimitReleaseGrace          = 10 * time.Second
	ipLimitUDPIdle               = 20 * time.Second
	ipLimitSampleInterval        = 2 * time.Second
	ipLimitMaxFlows              = 20000
	ipLimitSnapshotBytes         = 8 * 1024 * 1024
	accessLimitMaintenanceWindow = 30 * time.Second
)

// Hot Path 1: Zero-allocation netip.Addr + 256-way first-octet jump-indexed CIDR matcher
// and 64-shard cache-line-padded lock-free GCRA atomic token bucket.
type ipv4PrefixEntry struct{ net, mask uint32 }
type ipv6PrefixEntry struct{ netHi, netLo, maskHi, maskLo uint64 }
type ipAccessMatcher struct {
	exact   map[netip.Addr]struct{}
	v4Jump  [256][]ipv4PrefixEntry
	v4Short []ipv4PrefixEntry
	v6Jump  [256][]ipv6PrefixEntry
	v6Short []ipv6PrefixEntry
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
	m := &ipAccessMatcher{exact: make(map[netip.Addr]struct{}, len(entries))}
	for _, raw := range entries {
		if s := strings.TrimSpace(raw); s == "" {
			continue
		} else if pfx, err := netip.ParsePrefix(s); err == nil {
			m.addPrefix(pfx.Masked())
		} else if addr, err := netip.ParseAddr(s); err == nil {
			m.exact[canonicalLimitAddr(addr)] = struct{}{}
		}
	}
	return m
}
func (m *ipAccessMatcher) addPrefix(pfx netip.Prefix) {
	if !pfx.IsValid() {
		return
	}
	origAddr, bitLen := pfx.Addr(), pfx.Bits()
	if origAddr.Is4In6() && bitLen >= 96 {
		origAddr, bitLen = origAddr.Unmap(), bitLen-96
	}
	if origAddr.Is4() {
		if bitLen < 0 || bitLen > 32 {
			return
		}
		if bitLen == 32 {
			m.exact[origAddr] = struct{}{}
			return
		}
		b, mask := origAddr.As4(), mapBool(bitLen > 0, ^uint32(0)<<(32-bitLen), uint32(0))
		e := ipv4PrefixEntry{binary.BigEndian.Uint32(b[:]) & mask, mask}
		if bitLen < 8 {
			m.v4Short = append(m.v4Short, e)
		} else {
			m.v4Jump[b[0]] = append(m.v4Jump[b[0]], e)
		}
		return
	}
	if bitLen < 0 || bitLen > 128 {
		return
	}
	if bitLen == 128 {
		m.exact[origAddr] = struct{}{}
		return
	}
	b := origAddr.As16()
	var mHi, mLo uint64
	if bitLen >= 64 {
		mHi = ^uint64(0)
		if bitLen > 64 {
			mLo = ^uint64(0) << (128 - bitLen)
		}
	} else if bitLen > 0 {
		mHi = ^uint64(0) << (64 - bitLen)
	}
	e := ipv6PrefixEntry{binary.BigEndian.Uint64(b[:8]) & mHi, binary.BigEndian.Uint64(b[8:]) & mLo, mHi, mLo}
	if bitLen < 8 {
		m.v6Short = append(m.v6Short, e)
	} else {
		m.v6Jump[b[0]] = append(m.v6Jump[b[0]], e)
	}
}
func (m *ipAccessMatcher) MatchAddr(addr netip.Addr) bool {
	if m == nil || !addr.IsValid() {
		return false
	}
	addr = canonicalLimitAddr(addr)
	if len(m.exact) > 0 {
		if _, ok := m.exact[addr]; ok {
			return true
		}
	}
	if addr.Is4() {
		b := addr.As4()
		ip := binary.BigEndian.Uint32(b[:])
		for _, e := range m.v4Jump[b[0]] {
			if ip&e.mask == e.net {
				return true
			}
		}
		for _, e := range m.v4Short {
			if ip&e.mask == e.net {
				return true
			}
		}
		return false
	}
	b := addr.As16()
	hi, lo := binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])
	for _, e := range m.v6Jump[b[0]] {
		if hi&e.maskHi == e.netHi && lo&e.maskLo == e.netLo {
			return true
		}
	}
	for _, e := range m.v6Short {
		if hi&e.maskHi == e.netHi && lo&e.maskLo == e.netLo {
			return true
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
func (b *shardedTokenBucket) tryAcquireAt(addr netip.Addr, nowNs, cost int64) (time.Duration, bool) {
	if b == nil || cost <= 0 {
		return 0, true
	}
	costNs, idx := tokenCostNs(cost, b.ratePerSec), uint64(0)
	if b.shardMask != 0 {
		idx = addrShardIndex(addr) & b.shardMask
	}
	sh, minStart := &b.shards[idx], nowNs-b.burstNs
	for range 16 {
		cur := sh.tat.Load()
		next := max(cur, minStart) + costNs
		if next > nowNs {
			return time.Duration(next - nowNs), false
		}
		if sh.tat.CompareAndSwap(cur, next) {
			return 0, true
		}
	}
	return time.Millisecond, false
}
func (b *shardedTokenBucket) reserveWaitAt(addr netip.Addr, nowNs, cost int64) (time.Duration, bool) {
	if b == nil || cost <= 0 {
		return 0, true
	}
	costNs, idx := tokenCostNs(cost, b.ratePerSec), uint64(0)
	if b.shardMask != 0 {
		idx = addrShardIndex(addr) & b.shardMask
	}
	sh, minStart := &b.shards[idx], nowNs-b.burstNs
	for range 32 {
		cur := sh.tat.Load()
		next := max(cur, minStart) + costNs
		waitNs := max(next-nowNs, int64(0))
		if waitNs > int64(2*time.Second) {
			return time.Duration(waitNs), false
		}
		if sh.tat.CompareAndSwap(cur, next) {
			return time.Duration(waitNs), true
		}
	}
	return time.Millisecond, false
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
	spec       ipAccessLimitSpec
	ips        map[netip.Addr]time.Time
	ipsPeakLen int
	matcher    *ipAccessMatcher
	sortedIPs  []string
	dirty      bool
}
type ipLimitPolicy struct {
	Spec ipAccessLimitSpec
	IPs  []string
	Full bool
}
type ipLimitState struct {
	flows            map[ipLimitFlowKey]ipLimitObservation
	flowsPeakLen     int
	nextFlows        map[ipLimitFlowKey]ipLimitObservation
	nextFlowsPeakLen int
	users            map[int]*ipLimitAdmission
}
type ipLimitScanScratch struct {
	owners        map[uint32]int
	ownersPeakLen int
	seen          map[ipLimitFlowKey]struct{}
	flows         []ipLimitFlow
	scanBuf       []byte
	seenPeakLen   int
	lastFlowsLen  int
}
type connectionLimitSnapshot struct {
	exists bool
	chains map[string]bool
	rules  map[string][]string
}

type distinctIPControllerState struct {
	sync.Mutex
	state             ipLimitState
	scanScratch       ipLimitScanScratch
	specs             []ipAccessLimitSpec
	stop              chan struct{}
	specDigest        uint64
	polDigest         uint64
	ready, verified   time.Time
	legacyCapsCleaned bool
}

func (c *distinctIPControllerState) cleanupLegacyCapsLocked(force bool, runCleanup func() error) error {
	if !force && c.legacyCapsCleaned {
		return nil
	}
	if err := runCleanup(); err != nil {
		c.legacyCapsCleaned = false
		return err
	}
	c.legacyCapsCleaned = true
	return nil
}

var (
	connectionLimitTable = "justforward_connection_limits"
	portLimitMu          sync.Mutex
	connectionLimitMu    sync.Mutex
	ipLimitLookPath      = exec.LookPath
	ipLimitIsExecutable  = isExecutableFile
	portLimitHealth      struct {
		sync.Mutex
		signature string
		digest    uint64
		checkedAt time.Time
	}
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
		h = fnv64aAddByte(fnv64aAddInts(fnv64aAddByte(fnv64aAddInts(fnv64aAddByte(fnv64aAddInt(fnv64aAddInt(h, p.Spec.UserID), p.Spec.MaxIPs), byte(mapBool(p.Full, 1, 0))), p.Spec.TCPPorts), '|'), p.Spec.UDPPorts), '#')
		for _, ip := range p.IPs {
			h = fnv64aAddField(h, ip)
		}
	}
	return h
}
func portLimitSpecsDigest(specs []portAccessLimitSpec) uint64 {
	h := fnv64aOffset
	for _, s := range specs {
		h = fnv64aAddByte(fnv64aAddInts(fnv64aAddInt(fnv64aAddInt(h, s.UserID), s.MaxIPs), s.Ports), ';')
	}
	return h
}
func normalizeDualProtoPorts(owners map[uint32]int, userID int, ports []int, isUDP bool, label string) ([]int, error) {
	uniq, flag := make(map[int]struct{}, len(ports)), mapBool(isUDP, uint32(1<<16), uint32(0))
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
		if t, u, keep, err := normalizeUserLimitSpec(users, owners, s.UserID, s.MaxIPs, 100000, s.TCPPorts, s.UDPPorts, "IP-limit"); err != nil {
			return nil, err
		} else if keep {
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
		if t, u, keep, err := normalizeUserLimitSpec(users, owners, s.UserID, s.MaxConnections, 0, s.TCPPorts, s.UDPPorts, "connection-limit"); err != nil {
			return nil, err
		} else if keep {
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
		if p, _, keep, err := normalizeUserLimitSpec(users, owners, s.UserID, s.MaxIPs, 0, s.Ports, nil, "port-limit"); err != nil {
			return nil, err
		} else if keep {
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
	return u.rebuildMatcher()
}
func (u *ipLimitAdmission) rebuildMatcher() []string {
	ips := make([]string, 0, len(u.ips))
	for ip := range u.ips {
		ips = append(ips, ip.String())
	}
	slices.Sort(ips)
	u.matcher = newIPAccessMatcher(ips)
	u.sortedIPs = ips
	u.dirty = false
	return ips
}
func (s *ipLimitState) configure(specs []ipAccessLimitSpec) {
	users := make(map[int]*ipLimitAdmission, len(specs))
	for _, sp := range specs {
		st := s.users[sp.UserID]
		if st == nil {
			st = &ipLimitAdmission{ips: map[netip.Addr]time.Time{}, dirty: true}
		} else if len(st.ips) > 0 {
			needsCanon := false
			for ip := range st.ips {
				if ip.Is6() && (ip.Is4In6() || ip.Zone() != "") {
					needsCanon = true
					break
				}
			}
			if needsCanon {
				canon := make(map[netip.Addr]time.Time, len(st.ips))
				for ip, at := range st.ips {
					c := canonicalLimitAddr(ip)
					if prev, exists := canon[c]; !exists || at.After(prev) {
						canon[c] = at
					}
				}
				st.ips = canon
				st.ipsPeakLen = len(canon)
				st.dirty = true
			}
		}
		st.spec = sp
		if len(st.ips) > sp.MaxIPs {
			ips := slices.Collect(maps.Keys(st.ips))
			slices.SortFunc(ips, func(a, b netip.Addr) int {
				ta, tb := st.ips[a], st.ips[b]
				return mapBool(ta.Equal(tb), a.Compare(b), mapBool(ta.After(tb), -1, 1))
			})
			for _, ip := range ips[sp.MaxIPs:] {
				delete(st.ips, ip)
			}
			st.dirty = true
		}
		if len(st.ips) > st.ipsPeakLen {
			st.ipsPeakLen = len(st.ips)
		}
		st.ensureMatcher()
		users[sp.UserID] = st
	}
	s.users = users
}
func (s *ipLimitState) observe(flows []ipLimitFlow, now time.Time) []ipLimitPolicy {
	next := s.nextFlows
	nextPeak := s.nextFlowsPeakLen
	if next == nil || nextPeak > max(len(flows)*4, 1024) {
		next = make(map[ipLimitFlowKey]ipLimitObservation, min(len(flows), ipLimitMaxFlows))
		nextPeak = 0
	} else {
		clear(next)
	}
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
		ip := canonicalLimitAddr(f.ip)
		fk := f.key
		if fk.src.Is6() {
			fk.src = canonicalLimitAddr(fk.src)
		}
		if fk.dst.Is6() {
			fk.dst = canonicalLimitAddr(fk.dst)
		}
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
				if len(u.ips) > u.ipsPeakLen {
					u.ipsPeakLen = len(u.ips)
				}
			}
		} else if active && f.business && now.Sub(obs.first) >= ipLimitProbation && (f.proto == 6 || obs.activity.Equal(now)) {
			cands = append(cands, cand{f.user, ip, obs.first})
		}
	}
	if len(next) > nextPeak {
		nextPeak = len(next)
	}
	prev, prevPeak := s.flows, s.flowsPeakLen
	s.flows, s.flowsPeakLen = next, nextPeak
	if prev != nil && prevPeak <= max(len(next)*4, 1024) {
		s.nextFlows, s.nextFlowsPeakLen = prev, prevPeak
	} else {
		s.nextFlows, s.nextFlowsPeakLen = nil, 0
	}
	for _, u := range s.users {
		for ip, last := range u.ips {
			if now.Sub(last) >= ipLimitReleaseGrace {
				delete(u.ips, ip)
				u.dirty = true
			}
		}
		if u.ipsPeakLen > 256 && len(u.ips)*4 < u.ipsPeakLen {
			compact := make(map[netip.Addr]time.Time, len(u.ips))
			maps.Copy(compact, u.ips)
			u.ips = compact
			u.ipsPeakLen = len(compact)
		}
	}
	if len(cands) > 1 {
		slices.SortFunc(cands, func(a, b cand) int {
			if a.first.Equal(b.first) {
				return a.ip.Compare(b.ip)
			}
			if a.first.Before(b.first) {
				return -1
			}
			return 1
		})
	}
	for _, c := range cands {
		if u := s.users[c.user]; u != nil && len(u.ips) < u.spec.MaxIPs {
			if _, ex := u.ips[c.ip]; !ex {
				u.ips[c.ip] = now
				if len(u.ips) > u.ipsPeakLen {
					u.ipsPeakLen = len(u.ips)
				}
				u.dirty = true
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
func scanIPLimitFlows(reader io.Reader, specs []ipAccessLimitSpec, local map[netip.Addr]struct{}) ([]ipLimitFlow, error) {
	return scanIPLimitFlowsWithScratch(reader, specs, local, nil)
}

// scanIPLimitFlowsWithScratch scans conntrack entries for distinct-IP observation.
// When scratch is non-nil, the returned slice aliases scratch.flows and is valid
// until the next call using the same scratch.
func scanIPLimitFlowsWithScratch(reader io.Reader, specs []ipAccessLimitSpec, local map[netip.Addr]struct{}, scratch *ipLimitScanScratch) ([]ipLimitFlow, error) {
	var (
		owners  map[uint32]int
		seen    map[ipLimitFlowKey]struct{}
		flows   []ipLimitFlow
		scanBuf []byte
	)
	if scratch != nil {
		if scratch.owners == nil {
			scratch.owners = make(map[uint32]int, len(specs)*4)
		} else {
			clear(scratch.owners)
		}
		owners = scratch.owners
		if scratch.seen == nil {
			scratch.seen = make(map[ipLimitFlowKey]struct{}, 256)
		} else {
			clear(scratch.seen)
		}
		seen = scratch.seen
		if scratch.flows != nil && cap(scratch.flows) > max(scratch.lastFlowsLen*4, 1024) {
			scratch.flows = nil
		}
		if scratch.flows == nil {
			scratch.flows = make([]ipLimitFlow, 0, max(scratch.lastFlowsLen, 256))
		}
		flows = scratch.flows[:0]
		if len(scratch.scanBuf) < 4096 {
			scratch.scanBuf = make([]byte, 4096)
		}
		scanBuf = scratch.scanBuf
	} else {
		owners = make(map[uint32]int, len(specs)*4)
		seen = make(map[ipLimitFlowKey]struct{}, 256)
		flows = make([]ipLimitFlow, 0, 256)
		scanBuf = make([]byte, 4096)
	}
	for _, sp := range specs {
		for _, p := range sp.TCPPorts {
			owners[uint32(p)] = sp.UserID
		}
		for _, p := range sp.UDPPorts {
			owners[(1<<16)|uint32(p)] = sp.UserID
		}
	}
	bounded := io.LimitedReader{R: reader, N: ipLimitSnapshotBytes}
	sc := bufio.NewScanner(&bounded)
	sc.Buffer(scanBuf, 65536)
	for sc.Scan() {
		f, ok := scanConntrackLineBytes(sc.Bytes())
		if !ok || f.unreplied || (f.proto == 6 && !f.established) {
			continue
		}
		portKey := uint32(f.dport)
		if f.proto == 17 {
			portKey |= 1 << 16
		}
		user := owners[portKey]
		src := canonicalLimitAddr(f.src)
		dst := canonicalLimitAddr(f.dst)
		if user == 0 || src.IsUnspecified() || src.IsMulticast() {
			continue
		}
		if _, isLocal := local[dst]; !isLocal {
			continue
		}
		if !f.accounting {
			return nil, errors.New("IP limit requires conntrack byte accounting (net.netfilter.nf_conntrack_acct=1)")
		}
		fk := ipLimitFlowKey{user, f.proto, src, dst, f.sport, f.dport}
		if _, dup := seen[fk]; dup {
			continue
		}
		if len(flows) >= ipLimitMaxFlows {
			return nil, errors.New("IP-limit flow observation budget exceeded")
		}
		seen[fk] = struct{}{}
		flows = append(flows, ipLimitFlow{fk, src, f.proto, user, f.inBytes, f.outBytes, f.inBytes > 0 && f.outBytes > 0 && f.inBytes+f.outBytes >= 512})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if bounded.N == 0 {
		return nil, errors.New("IP-limit conntrack snapshot exceeds observation budget")
	}
	if scratch != nil {
		scratch.flows = flows
		scratch.lastFlowsLen = len(flows)
		if len(owners) > scratch.ownersPeakLen {
			scratch.ownersPeakLen = len(owners)
		}
		if scratch.ownersPeakLen > max(len(owners)*4, 1024) {
			scratch.owners = nil
			scratch.ownersPeakLen = 0
		}
		if len(flows) > scratch.seenPeakLen {
			scratch.seenPeakLen = len(flows)
		}
		if scratch.seenPeakLen > max(len(flows)*4, 1024) {
			scratch.seen = nil
			scratch.seenPeakLen = 0
		}
	}
	return flows, nil
}
func resolveConntrackExecutable() (string, bool) {
	return resolveExecutableWithFallback(ipLimitLookPath, ipLimitIsExecutable, "conntrack", "/usr/sbin/conntrack", "/sbin/conntrack", "/usr/bin/conntrack")
}
func readIPLimitFlows(specs []ipAccessLimitSpec) ([]ipLimitFlow, error) {
	return readIPLimitFlowsWithScratch(specs, nil)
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

// Shared Netfilter Reconciler (IP, Port & Connection Limits).
func resolvePortLimitFirewallBinary(bin string) (string, bool) {
	if bin == "iptables" || bin == "ip6tables" {
		return resolveIptablesExecutable(bin == "ip6tables")
	}
	return resolveExecutableWithFallback(exec.LookPath, isExecutableFile, bin)
}
func (systemPortLimitFirewall) Available(bin string) bool {
	_, ok := resolvePortLimitFirewallBinary(bin)
	return ok
}
func (systemPortLimitFirewall) IPv6Enabled() bool {
	if _, err := os.Stat("/proc/net/if_inet6"); err != nil {
		return false
	}
	d, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/disable_ipv6")
	return err != nil || strings.TrimSpace(string(d)) != "1"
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
func portLimitChain(prefix string, value any) string {
	raw, _ := json.Marshal(value)
	h, n := sha256.Sum256(raw), 10
	if prefix != "" && limitChainHashHexLen > 0 && limitChainHashHexLen%2 == 0 && limitChainHashHexLen/2 <= len(h) {
		n = limitChainHashHexLen / 2
	}
	return fmt.Sprintf("%s%x", prefix, h[:n])
}
func managedLimitChain(name string, prefixes []string) bool {
	matched, hexLen := "", mapBool(limitChainHashHexLen > 0, limitChainHashHexLen, 20)
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			matched = p
			break
		}
	}
	if matched == "" || len(name) != len(matched)+hexLen {
		return false
	}
	for i := len(matched); i < len(name); i++ {
		if c := name[i]; !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
func appendMultiportJumps(dst [][]string, proto string, ports []int, target string) [][]string {
	for st := 0; st < len(ports); st += 15 {
		end := min(st+15, len(ports))
		ps := make([]string, end-st)
		for i, p := range ports[st:end] {
			ps[i] = strconv.Itoa(p)
		}
		dst = append(dst, []string{"-p", proto, "-m", "multiport", "--dports", strings.Join(ps, ","), "-j", target})
	}
	return dst
}
func reconcileLimitPlan(fw portLimitFirewall, bin, dispatch string, desired map[string][][]string, checkOnly bool, prefixes []string, hookFor func(string, string) []string) error {
	snap, err := fw.Run(bin, "-S")
	if err != nil {
		return err
	}
	existing, obsHooks := map[string]bool{}, [][]string(nil)
	anyLine(snap, func(l string) bool {
		a := strings.Fields(l)
		doIf(len(a) == 2 && a[0] == "-N" && managedLimitChain(a[1], prefixes), func() { existing[a[1]] = true })
		obsHooks = appendIf(obsHooks, len(a) >= 4 && a[0] == "-A" && (a[1] == "PREROUTING" || a[1] == "OUTPUT") && a[len(a)-2] == "-j" && managedLimitChain(a[len(a)-1], prefixes) && a[len(a)-1] != dispatch, a)
		return false
	})
	names := slices.DeleteFunc(slices.Sorted(maps.Keys(desired)), func(n string) bool { return n == dispatch })
	names = appendIf(names, dispatch != "", dispatch)
	for _, n := range names {
		if !existing[n] {
			if checkOnly {
				return fmt.Errorf("%s limit chain missing", bin)
			}
			if _, err := fw.Run(bin, "-N", n); err != nil {
				return err
			}
		}
		for _, r := range desired[n] {
			if _, err := fw.Run(bin, append([]string{"-C", n}, r...)...); err == nil {
				continue
			}
			if checkOnly {
				return fmt.Errorf("%s limit rule missing", bin)
			}
			op := mapBool(len(r) == 2 && r[0] == "-j" && (r[1] == "RETURN" || r[1] == "DROP"), []string{"-A", n}, []string{"-I", n, "1"})
			if _, err := fw.Run(bin, append(op, r...)...); err != nil {
				return err
			}
		}
	}
	for _, base := range mapBool(dispatch != "", []string{"PREROUTING", "OUTPUT"}, nil) {
		args := hookFor(dispatch, base)
		if _, err := fw.Run(bin, append([]string{"-C", base}, args...)...); err == nil {
			continue
		}
		if checkOnly {
			return fmt.Errorf("%s limit hook missing", bin)
		}
		if _, err := fw.Run(bin, append([]string{"-I", base, "1"}, args...)...); err != nil {
			return err
		}
	}
	if checkOnly {
		return mapBool(len(obsHooks) > 0, fmt.Errorf("%s stale limit hooks", bin), error(nil))
	}
	for _, h := range obsHooks {
		h[0] = "-D"
		if _, err := fw.Run(bin, h...); err != nil {
			return err
		}
	}
	for _, p := range prefixes {
		for n := range existing {
			if strings.HasPrefix(n, p) && desired[n] == nil {
				if err := runErr(func() error { _, e := fw.Run(bin, "-F", n); return e }, func() error { _, e := fw.Run(bin, "-X", n); return e }); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
func ipLimitSetName(user int, ipv6 bool) string {
	return portLimitChain(mapBool(ipv6, ipLimitSetV6Prefix, ipLimitSetV4Prefix), user)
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
func syncIPLimitFirewallWith(fw portLimitFirewall, policies []ipLimitPolicy, checkOnly, hasIPSet bool, runIPSet func(string, ...string) (string, error)) error {
	if len(policies) > 0 && (!hasIPSet || !fw.Available("iptables")) {
		return errors.New("IP限制需要 ipset、iptables 和 CAP_NET_ADMIN")
	}
	var fails []string
	for _, bin := range []string{"iptables", "ip6tables"} {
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
		for _, p := range policies {
			name := ipLimitSetName(p.Spec.UserID, ipv6)
			famIPs := []string(nil)
			seenFam := make(map[string]struct{}, len(p.IPs))
			for _, raw := range p.IPs {
				if a, err := netip.ParseAddr(raw); err == nil && a.Unmap().Is6() == ipv6 {
					canon := a.Unmap().String()
					if _, dup := seenFam[canon]; !dup {
						seenFam[canon] = struct{}{}
						famIPs = append(famIPs, canon)
					}
				}
			}
			if checkOnly {
				saved, err := runIPSet("", "save", name)
				if err != nil {
					fails = append(fails, err.Error())
					familyFailed = true
					break
				}
				act := map[string]bool{}
				for _, l := range strings.Split(saved, "\n") {
					if f := strings.Fields(l); len(f) >= 3 && f[0] == "add" && f[1] == name {
						if norm := normalizedSourceIP(f[2]); norm != "" {
							act[norm] = true
						}
					}
				}
				if len(act) != len(famIPs) || slices.ContainsFunc(famIPs, func(ip string) bool { return !act[ip] }) {
					fails = append(fails, fmt.Sprintf("IP-limit membership drift: %s", name))
					familyFailed = true
					break
				}
				continue
			}
			fam, tmp := mapBool(ipv6, "inet6", "inet"), name+"_T"
			var b strings.Builder
			fmt.Fprintf(&b, "create %s hash:ip family %s maxelem 100000 -exist\ncreate %s hash:ip family %s maxelem 100000 -exist\nflush %s\n", name, fam, tmp, fam, tmp)
			for _, ip := range famIPs {
				fmt.Fprintf(&b, "add %s %s -exist\n", tmp, ip)
			}
			fmt.Fprintf(&b, "swap %s %s\ndestroy %s\n", tmp, name, tmp)
			if _, err := runIPSet(b.String(), "restore"); err != nil {
				fails = append(fails, err.Error())
				familyFailed = true
				break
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
				rules[ctr] = mapBool(p.Full, [][]string{{"-m", "set", "--match-set", ipLimitSetName(p.Spec.UserID, ipv6), "src", "-j", "RETURN"}, {"-j", "DROP"}}, [][]string{{"-j", "RETURN"}})
				rules[dispatch] = appendMultiportJumps(appendMultiportJumps(rules[dispatch], "tcp", p.Spec.TCPPorts, ctr), "udp", p.Spec.UDPPorts, ctr)
			}
			rules[dispatch] = append(rules[dispatch], []string{"-j", "RETURN"})
		}
		hook := func(d, base string) []string {
			a := []string{"-m", "conntrack", "--ctdir", "ORIGINAL", "-m", "addrtype", "--dst-type", "LOCAL"}
			return append(mapBool(base == "PREROUTING", append(a, "!", "-i", "lo"), a), "-j", d)
		}
		if err := reconcileLimitPlan(fw, bin, dispatch, rules, checkOnly, []string{ipLimitDispatchPrefix, ipLimitCounterPrefix}, hook); err != nil {
			fails = append(fails, err.Error())
		}
	}
	if !checkOnly && hasIPSet {
		names, err := runIPSet("", "list", "-name")
		if err != nil {
			fails = append(fails, err.Error())
		} else {
			keep := map[string]bool{}
			for _, p := range policies {
				keep[ipLimitSetName(p.Spec.UserID, false)] = true
				keep[ipLimitSetName(p.Spec.UserID, true)] = true
			}
			for _, n := range strings.Fields(names) {
				if !keep[n] && managedLimitChain(strings.TrimSuffix(n, "_T"), []string{ipLimitSetV4Prefix, ipLimitSetV6Prefix}) {
					if _, err := runIPSet("", "destroy", n); err != nil {
						fails = append(fails, err.Error())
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
	for _, ipv6 := range []bool{false, true} {
		res, ok := resolveIptablesExecutable(ipv6)
		if !ok || (ipv6 && !(systemPortLimitFirewall{}).IPv6Enabled()) {
			continue
		}
		out, err := commandCombinedOutputWithTimeout(5*time.Second, res, "-w", "5", "-S")
		if err != nil {
			return fmt.Errorf("旧 IP 连接限制清理失败: %s", compactShellFailureOutput(out, err, false))
		}
		for _, l := range strings.Split(string(out), "\n") {
			f := strings.Fields(l)
			if len(f) < 6 || f[0] != "-A" || !strings.HasPrefix(f[1], "JF_LIMIT_u") || !strings.Contains(l, "--connlimit-above") {
				continue
			}
			for i := 2; i+1 < len(f); i++ {
				if f[i] == "--connlimit-mask" && (f[i+1] == "32" || f[i+1] == "128") {
					f[0] = "-D"
					if out, err = commandCombinedOutputWithTimeout(5*time.Second, res, append([]string{"-w", "5"}, f...)...); err != nil {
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
		return errIf((c.stop == nil && len(norm) > 0) || c.specDigest != digest || (len(norm) > 0 && time.Since(c.ready) > 15*time.Second), "IP-limit observation is not healthy")
	}
	if len(norm) > 0 {
		if acct, rerr := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_acct"); rerr != nil || strings.TrimSpace(string(acct)) != "1" {
			return errors.New("IP限制需要开启 net.netfilter.nf_conntrack_acct=1")
		}
		if _, err := readIPLimitFlows(norm); err != nil {
			return err
		}
	}
	st := ipLimitState{
		flows:            c.state.flows,
		flowsPeakLen:     c.state.flowsPeakLen,
		nextFlows:        c.state.nextFlows,
		nextFlowsPeakLen: c.state.nextFlowsPeakLen,
		users:            map[int]*ipLimitAdmission{},
	}
	for uid, adm := range c.state.users {
		st.users[uid] = &ipLimitAdmission{
			spec:       adm.spec,
			ips:        maps.Clone(adm.ips),
			ipsPeakLen: adm.ipsPeakLen,
			matcher:    adm.matcher,
			sortedIPs:  slices.Clone(adm.sortedIPs),
			dirty:      adm.dirty || adm.matcher == nil,
		}
	}
	st.configure(norm)
	policies, cleanupOnly := st.policies(), len(norm) == 0 && len(c.specs) == 0
	_, hasIPSet := resolveIPSetExecutable()
	forceLegacyCleanup := (len(norm) == 0 && len(c.specs) > 0) || (len(norm) > 0 && c.stop == nil)
	err = runErr(
		func() error {
			return syncIPLimitFirewallWith(systemPortLimitFirewall{}, policies, false, hasIPSet, ipsetCommand)
		},
		func() error { return syncPortAccessLimits(systemPortLimitFirewall{}, nil, false) },
		func() error { return c.cleanupLegacyCapsLocked(forceLegacyCleanup, cleanupLegacyIPConnectionCaps) },
	)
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
		c.state = ipLimitState{}
		c.scanScratch = ipLimitScanScratch{}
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
	for {
		if agentShuttingDown.Load() || agentSuperseded.Load() {
			return
		}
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
func rememberPortLimitHealth(a action, ok bool) {
	withLock(&portLimitHealth.Mutex, func() {
		portLimitHealth.signature, portLimitHealth.digest, portLimitHealth.checkedAt = actionCommandSignature(a), portLimitSpecsDigest(a.PortAccessLimits), mapBool(ok, time.Now(), time.Time{})
	})
}
func portAccessLimitsReady(a action) bool {
	sig, dg, recent := actionCommandSignature(a), portLimitSpecsDigest(a.PortAccessLimits), false
	withLock(&portLimitHealth.Mutex, func() {
		recent = portLimitHealth.signature == sig && portLimitHealth.digest == dg && !portLimitHealth.checkedAt.IsZero() && time.Since(portLimitHealth.checkedAt) < accessLimitMaintenanceWindow
	})
	if recent {
		return true
	}
	ok := syncPortAccessLimits(systemPortLimitFirewall{}, a.PortAccessLimits, true) == nil
	rememberPortLimitHealth(a, ok)
	return ok
}
func syncPortAccessLimits(fw portLimitFirewall, specs []portAccessLimitSpec, checkOnly bool) error {
	portLimitMu.Lock()
	defer portLimitMu.Unlock()
	norm, err := normalizedPortLimits(specs)
	if err != nil {
		return err
	}
	var fails []string
	for _, bin := range []string{"iptables", "ip6tables"} {
		if bin == "ip6tables" && !fw.IPv6Enabled() {
			continue
		}
		if !fw.Available(bin) {
			if len(norm) > 0 {
				fails = append(fails, bin+" missing")
			}
			continue
		}
		rules, dispatch, mask := map[string][][]string{}, "", mapBool(bin == "ip6tables", "128", "32")
		if len(norm) > 0 {
			dispatch = portLimitChain(portLimitDispatchPrefix, norm)
			for _, s := range norm {
				ctr := portLimitChain(portLimitCounterPrefix, []int{s.UserID, s.MaxIPs})
				if s.MaxIPs > 0 {
					rules[ctr] = append(rules[ctr], []string{"-p", "tcp", "-m", "connlimit", "--connlimit-above", strconv.Itoa(s.MaxIPs), "--connlimit-mask", mask, "--connlimit-saddr", "-j", "DROP"})
				}
				rules[ctr] = append(rules[ctr], []string{"-j", "RETURN"})
				rules[dispatch] = appendMultiportJumps(rules[dispatch], "tcp", s.Ports, ctr)
			}
			rules[dispatch] = append(rules[dispatch], []string{"-j", "RETURN"})
		}
		hook := func(d, base string) []string {
			a := []string{"-p", "tcp", "-m", "tcp", "--syn", "-m", "conntrack", "--ctstate", "NEW", "--ctdir", "ORIGINAL", "-m", "addrtype", "--dst-type", "LOCAL"}
			return append(mapBool(base == "PREROUTING", append(a, "!", "-i", "lo"), a), "-j", d)
		}
		if err := reconcileLimitPlan(fw, bin, dispatch, rules, checkOnly, []string{portLimitDispatchPrefix, portLimitCounterPrefix}, hook); err != nil {
			fails = append(fails, err.Error())
		}
	}
	return mapBool(len(fails) > 0, fmt.Errorf("TCP port access limits failed: %s", strings.Join(fails, "; ")), error(nil))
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
		doIf(it.Table != nil && it.Table.Family == "inet" && it.Table.Name == connectionLimitTable, func() { res.exists = true })
		doIf(it.Chain != nil && it.Chain.Family == "inet" && it.Chain.Table == connectionLimitTable, func() { res.chains[it.Chain.Name] = true })
		doIf(it.Rule != nil && it.Rule.Family == "inet" && it.Rule.Table == connectionLimitTable, func() { res.rules[it.Rule.Chain] = append(res.rules[it.Rule.Chain], it.Rule.Comment) })
	}
	return res, nil
}
func connectionLimitPlan(specs []connectionLimitSpec, cur connectionLimitSnapshot) string {
	table := "inet " + connectionLimitTable
	if len(specs) == 0 {
		return mapBool(cur.exists, "delete table "+table+"\n", "")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "add table %s\n", table)
	for _, base := range [][2]string{{"ingress", "prerouting"}, {"local", "output"}} {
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
		for _, g := range []struct {
			proto string
			ports []int
		}{{"tcp", s.TCPPorts}, {"udp", s.UDPPorts}} {
			if len(g.ports) > 0 {
				ps := make([]string, len(g.ports))
				for i, p := range g.ports {
					ps[i] = strconv.Itoa(p)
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
		cnt += mapBool(len(s.TCPPorts) > 0, 1, 0) + mapBool(len(s.UDPPorts) > 0, 1, 0)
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
		return mapBool(len(norm) == 0, error(nil), errors.New("连接数限制需要 nftables 和 CAP_NET_ADMIN"))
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
	if err != nil || connectionLimitsHealthy(norm, cur) || checkOnly {
		return mapBool(err != nil, err, errIf(checkOnly && !connectionLimitsHealthy(norm, cur), "connection limits need reconciliation"))
	}
	_, err = runCmdWithInput(15*time.Second, bin, connectionLimitPlan(norm, cur), "-f", "-")
	return mapBool(err != nil, fmt.Errorf("连接数限制失败: %v", err), error(nil))
}
