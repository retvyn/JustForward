package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type udpReplyAddr struct {
	net.Addr
	localIP netip.Addr
	ifIndex int
}

type udpNATKey struct {
	remoteIP, localIP netip.Addr
	remotePort        uint16
	ifIndex           int32
}

func udpNATKeyFromAddr(addr net.Addr) (udpNATKey, bool) {
	if addr == nil {
		return udpNATKey{}, false
	}
	var k udpNATKey
	if r, ok := addr.(*udpReplyAddr); ok {
		k.localIP, k.ifIndex, addr = r.localIP.Unmap(), int32(r.ifIndex), r.Addr
	}
	if ua, ok := addr.(*net.UDPAddr); ok {
		ip, ok := netip.AddrFromSlice(ua.IP)
		if !ok || ua.Port < 0 || ua.Port > 65535 {
			return udpNATKey{}, false
		}
		if ip = ip.Unmap(); ua.Zone != "" {
			ip = ip.WithZone(ua.Zone)
		}
		k.remoteIP, k.remotePort = ip, uint16(ua.Port)
		return k, true
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return udpNATKey{}, false
	}
	k.remoteIP, k.remotePort = ap.Addr().Unmap(), ap.Port()
	return k, true
}

func (k udpNATKey) shard() uint32 {
	r16, l16 := k.remoteIP.As16(), k.localIP.As16()
	h := (fnv64aOffset ^ binary.LittleEndian.Uint64(r16[:8])) * fnv64aPrime
	h = (h ^ binary.LittleEndian.Uint64(r16[8:])) * fnv64aPrime
	h = (h ^ binary.LittleEndian.Uint64(l16[:8])) * fnv64aPrime
	h = (h ^ binary.LittleEndian.Uint64(l16[8:])) * fnv64aPrime
	h = (h ^ (uint64(k.remotePort)<<32 | uint64(uint32(k.ifIndex)))) * fnv64aPrime
	return uint32((h ^ (h >> 32)) & (udpNATShardCount - 1))
}

const udpNATShardCount = 16

type protocolGuardUDPSession struct {
	key    udpNATKey
	target net.Conn
	lastNs atomic.Int64
}

type udpNATShard struct {
	mu       sync.RWMutex
	sessions map[udpNATKey]*protocolGuardUDPSession
}

type udpNATTable struct {
	shards      [udpNATShardCount]udpNATShard
	maxPerShard int
	count       atomic.Int64
}

func newUDPNATTable(maxTotal int) *udpNATTable {
	t := &udpNATTable{maxPerShard: max((maxTotal+udpNATShardCount-1)/udpNATShardCount, 1)}
	for i := range t.shards {
		t.shards[i].sessions = make(map[udpNATKey]*protocolGuardUDPSession)
	}
	return t
}

func (t *udpNATTable) get(key udpNATKey, nowNs int64) *protocolGuardUDPSession {
	sh := &t.shards[key.shard()]
	sh.mu.RLock()
	sess := sh.sessions[key]
	if sess != nil {
		sess.lastNs.Store(nowNs)
	}
	sh.mu.RUnlock()
	return sess
}

func (t *udpNATTable) getOrInsert(key udpNATKey, dialed net.Conn, nowNs int64, closed <-chan struct{}) (sess *protocolGuardUDPSession, inserted bool, evicted net.Conn) {
	sh := &t.shards[key.shard()]
	sh.mu.Lock()
	if isChannelClosed(closed) {
		sh.mu.Unlock()
		return nil, false, nil
	}
	if ex := sh.sessions[key]; ex != nil {
		ex.lastNs.Store(nowNs)
		sh.mu.Unlock()
		return ex, false, nil
	}
	if len(sh.sessions) >= t.maxPerShard {
		var oldKey udpNATKey
		var oldSess *protocolGuardUDPSession
		var oldNs int64
		for k, s := range sh.sessions {
			if ts := s.lastNs.Load(); oldSess == nil || ts < oldNs {
				oldKey, oldSess, oldNs = k, s, ts
			}
		}
		if oldSess != nil {
			delete(sh.sessions, oldKey)
			t.count.Add(-1)
			evicted = oldSess.target
		}
	}
	sess = &protocolGuardUDPSession{key: key, target: dialed}
	sess.lastNs.Store(nowNs)
	sh.sessions[key] = sess
	t.count.Add(1)
	sh.mu.Unlock()
	return sess, true, evicted
}

func (t *udpNATTable) deleteIfMatch(key udpNATKey, target *protocolGuardUDPSession) {
	sh := &t.shards[key.shard()]
	sh.mu.Lock()
	if sh.sessions[key] == target {
		delete(sh.sessions, key)
		t.count.Add(-1)
	}
	sh.mu.Unlock()
}

func (t *udpNATTable) expireIdle(nowNs, idleNs int64) (expired []net.Conn) {
	for i := range t.shards {
		sh := &t.shards[i]
		sh.mu.Lock()
		had := len(sh.sessions) > 0
		for k, s := range sh.sessions {
			if nowNs-s.lastNs.Load() > idleNs {
				delete(sh.sessions, k)
				t.count.Add(-1)
				expired = append(expired, s.target)
			}
		}
		if had && len(sh.sessions) == 0 {
			sh.sessions = make(map[udpNATKey]*protocolGuardUDPSession)
		}
		sh.mu.Unlock()
	}
	return expired
}

func (t *udpNATTable) closeAll() (toClose []net.Conn) {
	for i := range t.shards {
		sh := &t.shards[i]
		sh.mu.Lock()
		for _, s := range sh.sessions {
			toClose = append(toClose, s.target)
		}
		if n := len(sh.sessions); n > 0 {
			t.count.Add(-int64(n))
			sh.sessions = make(map[udpNATKey]*protocolGuardUDPSession)
		}
		sh.mu.Unlock()
	}
	return toClose
}

// Hot Path 1: Zero-allocation single-pass byte-prefix protocol DPI.
type detectedProto uint8

const (
	protoNone detectedProto = iota
	protoHTTP
	protoTLS
	protoSocks4
	protoSocks5
	protoSSH
	protoBitTorrent
)

func (p detectedProto) String() string {
	return [...]string{"", "http", "tls", "socks", "socks", "ssh", "bittorrent"}[p]
}

type socks5MethodSet [4]uint64

func (s *socks5MethodSet) set(m byte)     { s[m>>6] |= 1 << (m & 63) }
func (s socks5MethodSet) has(m byte) bool { return (s[m>>6] & (1 << (m & 63))) != 0 }

const http2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

func detectProtocolFast(data []byte) detectedProto {
	if len(data) < 2 {
		return protoNone
	}
	switch data[0] {
	case 0x16:
		if detectTLSProtocol(data) {
			return protoTLS
		}
	case 0x05:
		if _, ok := detectSocks5HandshakeFast(data); ok {
			return protoSocks5
		}
	case 0x04:
		if detectSocks4Request(data) {
			return protoSocks4
		}
	case 0x13:
		if len(data) >= 20 && string(data[1:20]) == "BitTorrent protocol" {
			return protoBitTorrent
		}
	case 'S':
		if len(data) >= 8 && data[1] == 'S' && data[2] == 'H' && data[3] == '-' && (data[4] == '2' || data[4] == '1') && data[5] == '.' {
			return protoSSH
		}
	case 'G', 'P', 'D', 'H', 'O', 'C', 'T':
		if detectHTTPProtocol(data) {
			return protoHTTP
		}
	}
	return protoNone
}

func detectHTTPProtocol(data []byte) bool {
	if len(data) >= len(http2Preface) && string(data[:len(http2Preface)]) == http2Preface {
		return true
	}
	limit := min(len(data), 256)
	if limit < 16 {
		return false
	}
	lineEnd := bytes.Index(data[:limit], []byte("\r\n"))
	if lineEnd < 14 {
		return false
	}
	line := data[:lineEnd]
	sp1 := bytes.IndexByte(line, ' ')
	if sp1 <= 0 {
		return false
	}
	isConnect, isOptions := false, false
	switch string(line[:sp1]) {
	case "GET", "PUT", "POST", "HEAD", "PATCH", "TRACE", "DELETE":
	case "CONNECT":
		isConnect = true
	case "OPTIONS":
		isOptions = true
	default:
		return false
	}
	rest := line[sp1+1:]
	sp2 := bytes.IndexByte(rest, ' ')
	if sp2 <= 0 {
		return false
	}
	target, ver := rest[:sp2], rest[sp2+1:]
	if string(ver) != "HTTP/1.0" && string(ver) != "HTTP/1.1" {
		return false
	}
	hasColon := false
	for _, v := range target {
		if v < 0x21 || v > 0x7e {
			return false
		}
		if v == ':' {
			hasColon = true
		}
	}
	if isConnect {
		return hasColon
	}
	if len(target) == 1 && target[0] == '*' {
		return isOptions
	}
	return target[0] == '/' || hasFoldPrefix(target, "http://") || hasFoldPrefix(target, "https://")
}

func hasFoldPrefix(b []byte, pfx string) bool {
	if len(b) < len(pfx) {
		return false
	}
	for i := range len(pfx) {
		c := b[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != pfx[i] {
			return false
		}
	}
	return true
}

func detectTLSProtocol(data []byte) bool {
	if len(data) < 9 || data[0] != 0x16 || data[1] != 0x03 || data[2] < 0x01 || data[2] > 0x04 || data[5] != 0x01 {
		return false
	}
	recLen, hsLen := int(binary.BigEndian.Uint16(data[3:5])), int(data[6])<<16|int(data[7])<<8|int(data[8])
	if recLen < protocolGuardTLSMinRecordSize || recLen > 18432 || hsLen == 0 {
		return false
	}
	if hsLen+4 <= recLen {
		return true
	}
	if hsLen > 65536 || len(data) < 44 || data[9] != 0x03 || data[10] < 0x01 || data[10] > 0x04 || data[43] > 32 {
		return false
	}
	rec2 := 5 + recLen
	return rec2+3 > protocolGuardSampleMaxBytes || (len(data) >= rec2+3 && data[rec2] == 0x16 && data[rec2+1] == 0x03 && data[rec2+2] >= 0x01 && data[rec2+2] <= 0x04)
}

func detectSocks5HandshakeFast(data []byte) (socks5MethodSet, bool) {
	var set socks5MethodSet
	if len(data) < 2 || data[0] != 0x05 {
		return set, false
	}
	n := int(data[1])
	if n <= 0 || n > protocolGuardSOCKS5MaxMethods || len(data) != 2+n {
		return set, false
	}
	for _, m := range data[2:] {
		if m == 0xff || set.has(m) {
			return socks5MethodSet{}, false
		}
		set.set(m)
	}
	return set, true
}

func detectSocks4Request(data []byte) bool {
	if len(data) < 9 || data[0] != 0x04 || (data[1] != 0x01 && data[1] != 0x02) {
		return false
	}
	ue := bytes.IndexByte(data[8:], 0x00)
	if ue < 0 {
		return false
	}
	end := 8 + ue + 1
	if data[4] == 0 && data[5] == 0 && data[6] == 0 && data[7] != 0 {
		de := bytes.IndexByte(data[end:], 0x00)
		if de <= 0 {
			return false
		}
		end += de + 1
	}
	return end == len(data)
}

// Protocol Guard Lock-Free Rate Limiting & Inspection.
type protocolGuardRateDirection uint8

const (
	protocolGuardRateIn protocolGuardRateDirection = iota
	protocolGuardRateOut
)

type protocolGuardRateKey struct {
	scope     string
	direction protocolGuardRateDirection
}

type protocolGuardSharedRateLimiter struct {
	mu             sync.Mutex
	bucket         atomic.Pointer[shardedTokenBucket]
	changed        chan struct{}
	bytesPerSecond int64
	burst, refs    int
}

func protocolGuardRateBurst(bps int64) int {
	if bps = max(bps, 0); bps <= 0 {
		return protocolGuardRateBurstMin
	}
	return int(min(max(bps/10, protocolGuardRateBurstMin), protocolGuardRateBurstMax))
}

func normalizeProtocolGuardRateLimitScope(scope string, ruleID, listenPort int) string {
	if scope = strings.ToLower(strings.TrimSpace(scope)); scope != "" {
		return scope
	}
	return fmt.Sprintf("guard:%d:%d", ruleID, listenPort)
}

func acquireProtocolGuardRateLimiter(scope string, dir protocolGuardRateDirection, bps int64) *protocolGuardSharedRateLimiter {
	if bps = max(bps, 0); bps <= 0 {
		return nil
	}
	key, burst := protocolGuardRateKey{scope, dir}, protocolGuardRateBurst(bps)
	var oldCh chan struct{}
	protocolGuardRateMu.Lock()
	l := protocolGuardRates[key]
	if l == nil {
		l = &protocolGuardSharedRateLimiter{changed: make(chan struct{}), bytesPerSecond: bps, burst: burst}
		l.bucket.Store(newSingleTokenBucket(bps, int64(burst)))
		protocolGuardRates[key] = l
	} else {
		l.mu.Lock()
		if l.bytesPerSecond != bps || l.burst != burst {
			l.bucket.Store(newSingleTokenBucket(bps, int64(burst)))
			oldCh, l.bytesPerSecond, l.burst, l.changed = l.changed, bps, burst, make(chan struct{})
		}
		l.mu.Unlock()
	}
	l.refs++
	protocolGuardRateMu.Unlock()
	if oldCh != nil {
		close(oldCh)
	}
	return l
}

func releaseProtocolGuardRateLimiter(scope string, dir protocolGuardRateDirection, l *protocolGuardSharedRateLimiter) {
	if l == nil {
		return
	}
	key, cancel := protocolGuardRateKey{scope, dir}, false
	protocolGuardRateMu.Lock()
	if protocolGuardRates[key] == l {
		if l.refs = max(l.refs-1, 0); l.refs == 0 {
			delete(protocolGuardRates, key)
			cancel = true
		}
	}
	protocolGuardRateMu.Unlock()
	if cancel {
		l.mu.Lock()
		ch := l.changed
		l.changed = nil
		l.bucket.Store(nil)
		l.mu.Unlock()
		if ch != nil {
			close(ch)
		}
	}
}

func stopProtocolGuardRateTimer(t *time.Timer) {
	if t != nil && !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
}

func prefixPossible(p protocolPolicy, sample []byte, socksRejected, clientOverflow bool) (anyPossible, socksPossible bool) {
	if len(sample) == 0 {
		return true, p.BlockSocks && !socksRejected && !clientOverflow
	}
	b0 := sample[0]
	tlsOK := p.BlockTLS && b0 == 0x16 && (len(sample) < 2 || sample[1] == 0x03) && (len(sample) < 3 || (sample[2] >= 0x01 && sample[2] <= 0x04))
	httpOK := false
	if p.BlockHTTP && len(sample) < 256 {
		n := min(len(sample), 4)
		for _, pfx := range [10]string{"GET ", "POST", "PUT ", "HEAD", "DELE", "OPTI", "PATC", "CONN", "TRAC", "PRI "} {
			if string(sample[:n]) == pfx[:n] {
				if pfx == "PRI " {
					httpOK = len(sample) < len(http2Preface) && strings.HasPrefix(http2Preface, string(sample))
				} else {
					httpOK = bytes.Index(sample, []byte("\r\n")) < 0
				}
				break
			}
		}
	}
	if p.BlockSocks && !socksRejected && !clientOverflow {
		switch b0 {
		case 0x05:
			if len(sample) < 2 {
				socksPossible = true
			} else if sample[1] > 0 && int(sample[1]) <= protocolGuardSOCKS5MaxMethods && len(sample) <= 2+int(sample[1]) {
				var set socks5MethodSet
				socksPossible = true
				for _, m := range sample[2:] {
					if m == 0xff || set.has(m) {
						socksPossible = false
						break
					}
					set.set(m)
				}
			}
		case 0x04:
			socksPossible = len(sample) < 2 || sample[1] == 0x01 || sample[1] == 0x02
		}
	}
	return tlsOK || httpOK || socksPossible, socksPossible
}

type protocolGuardInspection struct {
	clientSample                   []byte
	mu                             sync.Mutex
	socks5Methods                  socks5MethodSet
	clientBuf                      [32]byte
	serverBuf                      [16]byte
	policy                         protocolPolicy
	serverLen                      uint8
	socksVersion                   byte
	socksCandidate, clientDoneFast atomic.Bool
	socksRuledOut                  atomic.Bool
	clientInspectionDone, blocked  bool
	socksRejected, clientOverflow  bool
}

func newProtocolGuardInspection(p protocolPolicy) *protocolGuardInspection {
	i := &protocolGuardInspection{policy: p}
	if !p.enabled() {
		i.clientInspectionDone = true
		i.clientDoneFast.Store(true)
	}
	if !p.BlockSocks {
		i.socksRuledOut.Store(true)
	}
	return i
}

func (i *protocolGuardInspection) canPromoteClientFastpath() bool {
	return i == nil || !i.policy.enabled() || i.clientDoneFast.Load()
}
func (i *protocolGuardInspection) canPromoteServerFastpath() bool {
	return i == nil || !i.policy.BlockSocks || i.socksRuledOut.Load()
}

func (i *protocolGuardInspection) markBlockedLocked() {
	i.blocked, i.clientInspectionDone, i.clientSample = true, true, nil
	i.clientDoneFast.Store(true)
	i.socksCandidate.Store(false)
}

func (i *protocolGuardInspection) resetSocksLocked() {
	i.socksVersion, i.socks5Methods, i.serverLen = 0, socks5MethodSet{}, 0
	i.socksCandidate.Store(false)
}

func (i *protocolGuardInspection) updateFastpathLocked(sample []byte) {
	if i.blocked || i.clientInspectionDone {
		return
	}
	anyOK, socksOK := prefixPossible(i.policy, sample, i.socksRejected, i.clientOverflow)
	socksPossible := i.policy.BlockSocks && (i.socksCandidate.Load() || socksOK)
	if !socksPossible {
		i.socksRuledOut.Store(true)
	}
	if (!anyOK && !socksPossible) || len(sample) >= protocolGuardSampleMaxBytes {
		i.clientInspectionDone, i.clientSample = true, nil
		i.clientDoneFast.Store(true)
		if !i.socksCandidate.Load() {
			i.socksRuledOut.Store(true)
		}
	}
}

func (i *protocolGuardInspection) inspectClient(chunk []byte) (string, bool) {
	if i == nil || len(chunk) == 0 || !i.policy.enabled() || i.clientDoneFast.Load() {
		return "", false
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.blocked || i.clientInspectionDone {
		return "", false
	}
	firstChunk := len(i.clientSample) == 0
	var sample []byte
	if firstChunk {
		i.clientOverflow = len(chunk) > protocolGuardSampleMaxBytes
		sample = chunk[:min(protocolGuardSampleMaxBytes, len(chunk))]
	} else {
		if len(i.clientSample)+len(chunk) > protocolGuardSampleMaxBytes {
			i.clientOverflow = true
		}
		if rem := protocolGuardSampleMaxBytes - len(i.clientSample); rem > 0 {
			i.clientSample = append(i.clientSample, chunk[:min(rem, len(chunk))]...)
		}
		sample = i.clientSample
	}
	switch p := detectProtocolFast(sample); {
	case p == protoHTTP && i.policy.BlockHTTP, p == protoTLS && i.policy.BlockTLS:
		i.markBlockedLocked()
		return p.String(), true
	case (p == protoSocks4 || p == protoSocks5) && i.policy.BlockSocks && !i.socksRejected && !i.clientOverflow:
		var m socks5MethodSet
		if p == protoSocks5 {
			m, _ = detectSocks5HandshakeFast(sample)
			i.socksVersion = 0x05
		} else {
			i.socksVersion = 0x04
		}
		if firstChunk {
			i.clientSample = append(i.clientBuf[:0], sample...)
		}
		i.socks5Methods, i.serverLen = m, 0
		i.socksCandidate.Store(true)
		return "", false
	}
	i.resetSocksLocked()
	i.updateFastpathLocked(sample)
	if firstChunk && !i.clientInspectionDone {
		i.clientSample = append(i.clientBuf[:0], sample...)
	}
	return "", false
}

func (i *protocolGuardInspection) inspectServer(chunk []byte) (string, bool) {
	if i == nil || len(chunk) == 0 || !i.socksCandidate.Load() {
		return "", false
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.blocked || i.socksVersion == 0 {
		return "", false
	}
	if rem := len(i.serverBuf) - int(i.serverLen); rem > 0 {
		i.serverLen += uint8(copy(i.serverBuf[i.serverLen:], chunk[:min(rem, len(chunk))]))
	}
	srv := i.serverBuf[:i.serverLen]
	if i.socksVersion == 0x05 {
		if len(srv) < 2 {
			return "", false
		}
		if srv[0] == 0x05 && (srv[1] == 0xff || i.socks5Methods.has(srv[1])) {
			i.markBlockedLocked()
			return "socks", true
		}
	} else if i.socksVersion == 0x04 {
		if len(srv) < 8 {
			return "", false
		}
		if (srv[0] == 0x00 || srv[0] == 0x04) && srv[1] >= 0x5a && srv[1] <= 0x5d {
			i.markBlockedLocked()
			return "socks", true
		}
	}
	i.socksRejected = true
	i.resetSocksLocked()
	i.socksRuledOut.Store(true)
	i.updateFastpathLocked(i.clientSample)
	return "", false
}

const (
	protocolGuardInitialWriteTimeout    = 5 * time.Second
	protocolGuardMaxProxyV2PayloadBytes = 4096
	proxyProtocolV1MaxLen               = 107
)

// Protocol Guard Server & Lifecycle.
type protocolGuardServer struct {
	rule                                guardRule
	tcpLn                               net.Listener
	udpConn                             net.PacketConn
	done                                chan struct{}
	doneOnce                            sync.Once
	ctx                                 context.Context
	cancel                              context.CancelFunc
	tcpDialContext                      func(context.Context, string, string) (net.Conn, error)
	udpDialContext                      func(context.Context, string, string) (net.Conn, error)
	initialWriteTimeout                 time.Duration
	rateMu                              sync.RWMutex
	rateScope                           string
	rates                               [2]*protocolGuardSharedRateLimiter
	hasRate                             [2]atomic.Bool
	rateChanged                         chan struct{}
	closed                              bool
	trafficIn, trafficOut, trafficConns atomic.Uint64
	trafficEpoch                        string
}

func newProtocolGuardServer(rule guardRule) *protocolGuardServer {
	ctx, cancel := context.WithCancel(context.Background())
	s := &protocolGuardServer{rule: rule, done: make(chan struct{}), ctx: ctx, cancel: cancel, trafficEpoch: sha256Hex([]byte(newTrafficReportID()))}
	s.updateRateLimits(rule)
	return s
}

func (s *protocolGuardServer) updateRateLimits(rule guardRule) {
	if s == nil {
		return
	}
	scope := normalizeProtocolGuardRateLimitScope(rule.RateLimitScope, rule.RuleID, rule.ListenPort)
	next := [2]*protocolGuardSharedRateLimiter{
		acquireProtocolGuardRateLimiter(scope, protocolGuardRateIn, rule.LimitIn),
		acquireProtocolGuardRateLimiter(scope, protocolGuardRateOut, rule.LimitOut),
	}
	s.rateMu.Lock()
	if s.closed {
		s.rateMu.Unlock()
		for d, l := range next {
			releaseProtocolGuardRateLimiter(scope, protocolGuardRateDirection(d), l)
		}
		return
	}
	oldScope, old, oldCh := s.rateScope, s.rates, (chan struct{})(nil)
	if oldScope != scope || old != next {
		oldCh, s.rateChanged = s.rateChanged, make(chan struct{})
	}
	s.rateScope, s.rates = scope, next
	s.hasRate[protocolGuardRateIn].Store(next[protocolGuardRateIn] != nil)
	s.hasRate[protocolGuardRateOut].Store(next[protocolGuardRateOut] != nil)
	s.rateMu.Unlock()
	if oldCh != nil {
		close(oldCh)
	}
	for d, l := range old {
		releaseProtocolGuardRateLimiter(oldScope, protocolGuardRateDirection(d), l)
	}
}

func (s *protocolGuardServer) hasRateLimit(dir protocolGuardRateDirection) bool {
	return s != nil && s.hasRate[dir].Load()
}

func (s *protocolGuardServer) waitRate(ctx context.Context, dir protocolGuardRateDirection, total int) error {
	if s == nil || total <= 0 || !s.hasRate[dir].Load() {
		return nil
	}
	if ctx == nil {
		if s.ctx != nil {
			ctx = s.ctx
		} else {
			ctx = context.Background()
		}
	}
	for total > 0 {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if s.ctx != nil && s.ctx.Err() != nil {
			return s.ctx.Err()
		}
		s.rateMu.RLock()
		lim, guardCh := s.rates[dir], s.rateChanged
		s.rateMu.RUnlock()
		if lim == nil {
			return nil
		}
		b := lim.bucket.Load()
		if b == nil {
			t := time.NewTimer(time.Millisecond)
			select {
			case <-t.C:
			case <-ctx.Done():
				stopProtocolGuardRateTimer(t)
				return ctx.Err()
			case <-guardCh:
				stopProtocolGuardRateTimer(t)
			}
			continue
		}
		n := min(total, min(protocolGuardRateWaitChunk, int(max(b.burst, 1))))
		delay, reserved := b.reserveWaitAt(netip.Addr{}, monotonicNowNs(), int64(n))
		if reserved && delay <= 0 {
			total -= n
			continue
		}
		lim.mu.Lock()
		limCh := lim.changed
		lim.mu.Unlock()
		if limCh == nil {
			t := time.NewTimer(time.Millisecond)
			select {
			case <-t.C:
			case <-ctx.Done():
				stopProtocolGuardRateTimer(t)
				return ctx.Err()
			case <-guardCh:
				stopProtocolGuardRateTimer(t)
			}
			continue
		}
		sleepDur := max(delay, time.Millisecond)
		if !reserved {
			sleepDur = min(sleepDur, 50*time.Millisecond)
		}
		t := time.NewTimer(sleepDur)
		select {
		case <-t.C:
			if reserved {
				total -= n
			}
		case <-ctx.Done():
			stopProtocolGuardRateTimer(t)
			return ctx.Err()
		case <-guardCh:
			stopProtocolGuardRateTimer(t)
		case <-limCh:
			stopProtocolGuardRateTimer(t)
		}
	}
	return nil
}

func guardID(r guardRule) string { return itoa(r.RuleID) + ":" + itoa(r.ListenPort) }

func enrichGuardRuleForJustForwardSockmapWithPaths(r guardRule, shPath, metaPath string, hasPaths bool) guardRule {
	if strings.EqualFold(strings.TrimSpace(r.EngineMode), "justforward_sockmap") {
		if hasPaths {
			r.SockhashMapPath, r.SockMetaMapPath = shPath, metaPath
		}
		if r.MarkValue == 0 && r.RuleID > 0 {
			r.MarkValue = justforwardRuleMark(uint32(r.RuleID))
		}
	}
	return r
}

func resolveSockmapPathsForRules(rules []guardRule) (string, string, bool) {
	for _, r := range rules {
		if strings.EqualFold(strings.TrimSpace(r.EngineMode), "justforward_sockmap") {
			return justforwardSockmapPaths()
		}
	}
	return "", "", false
}

func enrichGuardRuleForJustForwardSockmap(r guardRule) guardRule {
	if strings.EqualFold(strings.TrimSpace(r.EngineMode), "justforward_sockmap") {
		shPath, metaPath, ok := justforwardSockmapPaths()
		return enrichGuardRuleForJustForwardSockmapWithPaths(r, shPath, metaPath, ok)
	}
	return r
}

func guardRoutingSignature(r guardRule) string {
	var backups strings.Builder
	for _, b := range r.BackupTargets {
		fmt.Fprintf(&backups, "|%s:%d", iptablesAgentAddress(b.TargetIP), b.TargetPort)
	}
	return fmt.Sprintf("%d|%d|%d|%s|%s|%d|%d|%s|%s|%v|%v|%v|%v|%v|%d|%s|%s|%s|%d|%s|%s%s",
		r.RuleID, r.TunnelID, r.ListenPort, iptablesAgentAddress(r.BindAddress),
		r.TargetIP, r.TargetPort, r.BackendPort, strings.TrimSpace(r.BackendForwardType),
		normalizeRuntimeProtocol(r.Protocol), r.Policy.BlockHTTP, r.Policy.BlockSocks, r.Policy.BlockTLS,
		r.ProxyProtocolReceive, r.ProxyProtocolSend, normalizeProxyProtocolVersion(r.ProxyProtocolVersion),
		strings.TrimSpace(r.EngineMode), strings.TrimSpace(r.SockhashMapPath), strings.TrimSpace(r.SockMetaMapPath),
		r.MarkValue, strings.TrimSpace(r.InterfaceName), strings.TrimSpace(r.Balance), backups.String())
}

func guardRulesListSignature(rules []guardRule) string {
	if len(rules) == 0 {
		return ""
	}
	shPath, metaPath, hasPaths := resolveSockmapPathsForRules(rules)
	parts := make([]string, len(rules))
	for i, raw := range rules {
		r := enrichGuardRuleForJustForwardSockmapWithPaths(raw, shPath, metaPath, hasPaths)
		parts[i] = fmt.Sprintf("%s|%d|%d|%s", guardRoutingSignature(r), max(r.LimitIn, 0), max(r.LimitOut, 0), normalizeProtocolGuardRateLimitScope(r.RateLimitScope, r.RuleID, r.ListenPort))
	}
	slices.Sort(parts)
	return strings.Join(parts, "\n")
}

func guardTCPEnabled(r guardRule) bool { return normalizeRuntimeProtocol(r.Protocol) != "udp" }
func guardUDPEnabled(r guardRule) bool { return normalizeRuntimeProtocol(r.Protocol) != "tcp" }
func isValidGuardRule(r guardRule) bool {
	return r.RuleID > 0 && r.ListenPort > 0 && r.TargetIP != "" && r.TargetPort > 0
}

func isChannelClosed(ch <-chan struct{}) bool {
	if ch == nil {
		return false
	}
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func protocolGuardTargetsOwnListener(r guardRule) bool {
	if r.ListenPort <= 0 || r.TargetPort != r.ListenPort {
		return false
	}
	h := iptablesAgentAddress(r.TargetIP)
	a, err := netip.ParseAddr(h)
	return strings.EqualFold(h, "localhost") || (err == nil && (a.IsLoopback() || a.IsUnspecified()))
}

func protocolGuardBackendReady(rule guardRule, r *localRuntimeReadiness) bool {
	if rule.BackendPort <= 0 {
		return true
	}
	if r == nil {
		return false
	}
	switch bt := strings.TrimSpace(rule.BackendForwardType); bt {
	case "gost", "gost-tunnel", "gost-tunnel-exit", "gost-tunnel-hop":
		return r.gostReadyForPortInScope(rule.BackendPort, gostRuntimeListenProtocol(bt, rule.Protocol), desiredGostRuntimeScope(bt))
	case "realm", "socat":
		return runtimeListenPortReady(r.getListenSnapshot(), rule.BackendPort, rule.Protocol, managedRuleListenProcessNeedles(bt))
	default:
		return runtimeListenPortReady(r.getListenSnapshot(), rule.BackendPort, rule.Protocol, nil)
	}
}

func protocolGuardRuleStateReady(state localRuleState, r *localRuntimeReadiness) bool {
	if handled, ready := rustDataplane.isRuleReady(state, r); handled {
		return ready
	}
	port := atoi(state.Port)
	if state.RuleID <= 0 || port <= 0 {
		return false
	}
	protocolGuardMu.Lock()
	srv := protocolGuards[gid(state.RuleID, port)]
	protocolGuardMu.Unlock()
	if srv == nil || isChannelClosed(srv.done) {
		return false
	}
	exp := guardRule{Protocol: state.Protocol}
	return (!guardTCPEnabled(exp) || srv.tcpLn != nil) && (!guardUDPEnabled(exp) || srv.udpConn != nil) && protocolGuardBackendReady(srv.rule, r)
}

type protocolGuardSyncWaiter struct {
	cancel, started, done chan struct{}
	sig                   string
	waits                 []<-chan struct{}
}

var protocolGuardSyncWaiterCurrent = &protocolGuardSyncWaiter{cancel: make(chan struct{}), started: make(chan struct{}), done: make(chan struct{})}

func isProtocolGuardSyncInFlight() bool {
	protocolGuardSyncWaitMu.Lock()
	cur := protocolGuardSyncWaiterCurrent
	protocolGuardSyncWaitMu.Unlock()
	return cur != nil && cur.sig != "" && !isChannelClosed(cur.done) && !isChannelClosed(cur.cancel)
}

func advanceProtocolGuardSyncWaiter(sig string, waits []<-chan struct{}) *protocolGuardSyncWaiter {
	next := &protocolGuardSyncWaiter{cancel: make(chan struct{}), started: make(chan struct{}), done: make(chan struct{}), sig: sig, waits: waits}
	protocolGuardSyncWaitMu.Lock()
	prev := protocolGuardSyncWaiterCurrent
	protocolGuardSyncWaiterCurrent = next
	protocolGuardSyncWaitMu.Unlock()
	if prev != nil {
		close(prev.cancel)
	}
	return next
}

func syncProtocolGuards(cfg Config, rules []guardRule) {
	protocolGuardSyncGeneration.Add(1)
	w := advanceProtocolGuardSyncWaiter(guardRulesListSignature(rules), nil)
	close(w.started)
	defer close(w.done)
	protocolGuardSyncMu.Lock()
	syncProtocolGuardsLocked(cfg, rules)
	protocolGuardSyncMu.Unlock()
}

func stopProtocolGuardsMatching(match func(guardRule) bool) (out []guardRule) {
	var ids []string
	protocolGuardMu.Lock()
	for id, srv := range protocolGuards {
		if srv != nil && match(srv.rule) {
			ids = append(ids, id)
		}
	}
	protocolGuardMu.Unlock()
	for _, id := range ids {
		if r, ok := stopProtocolGuard(id); ok {
			out = append(out, r)
		}
	}
	return out
}

func stopProtocolGuardsBlockingPort(port int, protocol string) {
	if port <= 0 {
		return
	}
	m := func(r guardRule) bool { return r.ListenPort == port && runtimeProtocolsOverlap(r.Protocol, protocol) }
	rustDataplane.stopGuardsMatching(m)
	stopProtocolGuardsMatching(m)
}

func cleanupStoppedGuardBackendRule(stopped guardRule, activeBackends map[string]bool) {
	bp, bt := stopped.BackendPort, strings.ToLower(strings.TrimSpace(stopped.BackendForwardType))
	if bp > 0 && bp != stopped.ListenPort && (bt == "realm" || bt == "socat") && !activeBackends[fmt.Sprintf("%s:%d", bt, bp)] && !hasDesiredRunningRuleOnPort(bp) {
		cleanupManagedRuleProtocol(bt, bp, "both")
	}
}

func activeGuardBackends(rules []guardRule) map[string]bool {
	out := map[string]bool{}
	for _, r := range rules {
		if bt := strings.ToLower(strings.TrimSpace(r.BackendForwardType)); isValidGuardRule(r) && !protocolGuardTargetsOwnListener(r) && r.BackendPort > 0 && bt != "" {
			out[fmt.Sprintf("%s:%d", bt, r.BackendPort)] = true
		}
	}
	return out
}

func stopObsoleteProtocolGuardsBeforeActions(rules []guardRule, actions []action) {
	wanted, wantedJF, activeBackends, nonGuarded := map[string]bool{}, map[int]string{}, activeGuardBackends(rules), map[int]string{}
	mergeProto := func(m map[int]string, port int, p string) {
		if prev := m[port]; prev != "" && prev != p {
			m[port] = "both"
		} else {
			m[port] = p
		}
	}
	for _, r := range rules {
		if isValidGuardRule(r) && !protocolGuardTargetsOwnListener(r) {
			wanted[guardID(r)] = true
			if strings.EqualFold(strings.TrimSpace(r.EngineMode), "justforward_sockmap") && r.ListenPort > 0 {
				mergeProto(wantedJF, r.ListenPort, normalizeRuntimeProtocol(r.Protocol))
			}
		}
	}
	for _, a := range actions {
		if strings.TrimSpace(a.Op) != "apply" || a.SourcePort <= 0 || strings.TrimSpace(a.ForwardType) == "guard" || isGuardedBackendAction(a) {
			continue
		}
		ap := normalizeRuntimeProtocol(a.Protocol)
		if jp, ok := wantedJF[a.SourcePort]; ok && isJustForwardSockmapAction(a) {
			if ap == jp || jp == "both" {
				continue
			}
			if ap == "both" {
				if jp == "tcp" {
					nonGuarded[a.SourcePort] = "udp"
				} else {
					nonGuarded[a.SourcePort] = "tcp"
				}
				continue
			}
		}
		mergeProto(nonGuarded, a.SourcePort, ap)
	}
	shouldStop := func(r guardRule) bool {
		p, ok := nonGuarded[r.ListenPort]
		return !wanted[guardID(r)] || (ok && runtimeProtocolsOverlap(r.Protocol, p))
	}
	for _, s := range append(rustDataplane.stopGuardsMatching(shouldStop), stopProtocolGuardsMatching(shouldStop)...) {
		cleanupStoppedGuardBackendRule(s, activeBackends)
	}
}

func syncProtocolGuardsAfterActions(cfg Config, rules []guardRule, completed []<-chan struct{}) *protocolGuardSyncWaiter {
	sig, waits := guardRulesListSignature(rules), slices.Clone(completed)
	protocolGuardSyncWaitMu.Lock()
	if cur := protocolGuardSyncWaiterCurrent; cur != nil && cur.sig == sig && !isChannelClosed(cur.done) && !isChannelClosed(cur.cancel) && !slices.ContainsFunc(waits, func(ch <-chan struct{}) bool {
		return ch != nil && !isChannelClosed(ch) && !slices.Contains(cur.waits, ch)
	}) {
		protocolGuardSyncWaitMu.Unlock()
		return cur
	}
	gen := protocolGuardSyncGeneration.Add(1)
	next := &protocolGuardSyncWaiter{cancel: make(chan struct{}), started: make(chan struct{}), done: make(chan struct{}), sig: sig, waits: waits}
	prev := protocolGuardSyncWaiterCurrent
	protocolGuardSyncWaiterCurrent = next
	protocolGuardSyncWaitMu.Unlock()
	if prev != nil {
		close(prev.cancel)
	}
	cloned := slices.Clone(rules)
	run := func() {
		protocolGuardSyncMu.Lock()
		if protocolGuardSyncGeneration.Load() == gen {
			syncProtocolGuardsLocked(cfg, cloned)
			invalidateLocalRuntimeReadinessCache()
		}
		protocolGuardSyncMu.Unlock()
	}
	if len(waits) == 0 {
		run()
		close(next.started)
		close(next.done)
		return next
	}
	go func() {
		close(next.started)
		defer close(next.done)
		for _, done := range waits {
			if done != nil {
				select {
				case <-done:
				case <-next.cancel:
					return
				}
			}
		}
		if !isChannelClosed(next.cancel) {
			run()
		}
	}()
	return next
}

func syncProtocolGuardsLocked(cfg Config, rules []guardRule) {
	activeBackends, readiness := activeGuardBackends(rules), readLocalRuntimeReadinessCached()
	stopAndClean := func(id string) {
		if s, ok := stopProtocolGuard(id); ok {
			cleanupStoppedGuardBackendRule(s, activeBackends)
		}
	}
	if rustDataplane.isEnabled() {
		activeRust := map[string]guardRule{}
		for _, r := range rustDataplane.activeGuardRules() {
			activeRust[guardID(r)] = r
		}
		shPath, metaPath, hasPaths := resolveSockmapPathsForRules(rules)
		ready := make([]guardRule, 0, len(rules))
		for _, raw := range rules {
			r := enrichGuardRuleForJustForwardSockmapWithPaths(raw, shPath, metaPath, hasPaths)
			ex, hasActive := activeRust[guardID(r)]
			if isValidGuardRule(r) && !protocolGuardTargetsOwnListener(r) && ((hasActive && guardRoutingSignature(ex) == guardRoutingSignature(r)) || protocolGuardBackendReady(r, &readiness)) {
				ready = append(ready, r)
			}
		}
		if stopped, err := rustDataplane.syncGuards(cfg, ready, rules); err == nil {
			for _, s := range stopped {
				cleanupStoppedGuardBackendRule(s, activeBackends)
			}
			reconcileHostFirewallPortsIfChanged()
			return
		} else if rustDataplane.live() {
			logf("rust dataplane sync error while live (%v); keeping existing Rust guards active for next retry", err)
			return
		} else {
			logf("rust dataplane sync failed (%v); falling back to Go protocol guard", err)
			rustDataplane.disableAndFallback()
		}
	}
	wanted, valid := map[string]string{}, make([]guardRule, 0, len(rules))
	for _, r := range rules {
		if isValidGuardRule(r) && !protocolGuardTargetsOwnListener(r) {
			wanted[guardID(r)] = guardRoutingSignature(r)
			valid = append(valid, r)
		}
	}
	for _, s := range stopProtocolGuardsMatching(func(r guardRule) bool { _, ok := wanted[guardID(r)]; return !ok }) {
		cleanupStoppedGuardBackendRule(s, activeBackends)
	}
	var toStart []guardRule
	for _, r := range valid {
		id := guardID(r)
		protocolGuardMu.Lock()
		ex := protocolGuards[id]
		protocolGuardMu.Unlock()
		if ex != nil && guardRoutingSignature(ex.rule) == wanted[id] {
			ex.updateRateLimits(r)
			continue
		}
		if !protocolGuardBackendReady(r, &readiness) {
			if ex != nil && (ex.rule.BackendPort != r.BackendPort || !strings.EqualFold(strings.TrimSpace(ex.rule.BackendForwardType), strings.TrimSpace(r.BackendForwardType)) || !protocolGuardBackendReady(ex.rule, &readiness)) {
				stopAndClean(id)
			}
			continue
		}
		if ex != nil {
			stopAndClean(id)
		}
		toStart = append(toStart, r)
	}
	if len(toStart) > 0 {
		for _, s := range stopProtocolGuardsMatching(func(r guardRule) bool {
			if sig, ok := wanted[guardID(r)]; ok && guardRoutingSignature(r) == sig {
				return false
			}
			return slices.ContainsFunc(toStart, func(n guardRule) bool {
				return r.ListenPort == n.ListenPort && runtimeProtocolsOverlap(r.Protocol, n.Protocol)
			})
		}) {
			cleanupStoppedGuardBackendRule(s, activeBackends)
		}
	}
	for _, r := range toStart {
		startProtocolGuard(cfg, r)
	}
	reconcileHostFirewallPortsIfChanged()
}

func prepareProtocolGuardPort(rule guardRule) {
	if rule.ListenPort <= 0 {
		return
	}
	backendPort := rule.TargetPort
	if rule.BackendPort > 0 {
		backendPort = rule.BackendPort
	}
	if backendPort != rule.ListenPort {
		cleanupGostRuntimeIfPortBusy(rule.ListenPort, rule.Protocol)
	}
	if strings.EqualFold(strings.TrimSpace(rule.EngineMode), "justforward_sockmap") {
		removeIptablesForwardForPort(rule.RuleID, rule.ListenPort, rule.Protocol)
		removeNftablesForwardForPort(rule.RuleID, rule.ListenPort, rule.Protocol)
		removeRealmForward(rule.ListenPort, rule.Protocol, false)
		removeSocatForward(rule.ListenPort, rule.Protocol, false)
		reclaimOrphanedPortProcesses(rule.ListenPort, rule.Protocol, "prepare-jf-sockmap:"+itoa(rule.ListenPort))
		return
	}
	cleanupNonGostBackendsForPort(rule.RuleID, rule.ListenPort, rule.Protocol)
}

func startProtocolGuard(cfg Config, rule guardRule) {
	protocolGuardMu.Lock()
	closed := protocolGuardsClosed || agentShuttingDown.Load()
	protocolGuardMu.Unlock()
	if closed {
		return
	}
	prepareProtocolGuardPort(rule)
	s, addr := newProtocolGuardServer(rule), net.JoinHostPort(iptablesAgentAddress(rule.BindAddress), itoa(rule.ListenPort))
	if guardTCPEnabled(rule) {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			s.close()
			logf("protocol guard tcp listen failed rule=%d port=%d: %v", rule.RuleID, rule.ListenPort, err)
			return
		}
		s.tcpLn = ln
	}
	if guardUDPEnabled(rule) {
		c, err := listenUDPReplyConn("udp", addr)
		if err != nil {
			s.close()
			logf("protocol guard udp listen failed rule=%d port=%d: %v", rule.RuleID, rule.ListenPort, err)
			return
		}
		s.udpConn = c
	}
	ok := false
	protocolGuardMu.Lock()
	if (s.tcpLn != nil || s.udpConn != nil) && !protocolGuardsClosed && !agentShuttingDown.Load() {
		protocolGuards[guardID(rule)], ok = s, true
	}
	protocolGuardMu.Unlock()
	if !ok {
		s.close()
		return
	}
	if s.tcpLn != nil {
		go acceptWithRetry(s.tcpLn, s.done, func(d time.Duration, err error) {
			logRateLimited(fmt.Sprintf("protocol-guard-tcp-accept:%d", s.rule.RuleID), agentReportLogInterval, "protocol guard accept error rule=%d (retry %v): %v", s.rule.RuleID, d, err)
		}, func(c net.Conn) { s.handleConn(cfg, c) })
	}
	if s.udpConn != nil {
		go s.serveUDP()
	}
}

func stopProtocolGuard(id string) (guardRule, bool) {
	protocolGuardMu.Lock()
	s := protocolGuards[id]
	delete(protocolGuards, id)
	protocolGuardMu.Unlock()
	if s == nil {
		return guardRule{}, false
	}
	s.close()
	return s.rule, true
}

func (s *protocolGuardServer) close() {
	s.doneOnce.Do(func() {
		if s.done != nil {
			close(s.done)
		}
		if s.cancel != nil {
			s.cancel()
		}
		if s.tcpLn != nil {
			_ = s.tcpLn.Close()
		}
		if s.udpConn != nil {
			_ = s.udpConn.Close()
		}
		s.rateMu.Lock()
		scope, rates, ch := s.rateScope, s.rates, s.rateChanged
		s.closed, s.rateScope, s.rates, s.rateChanged = true, "", [2]*protocolGuardSharedRateLimiter{}, nil
		s.hasRate[protocolGuardRateIn].Store(false)
		s.hasRate[protocolGuardRateOut].Store(false)
		s.rateMu.Unlock()
		if ch != nil {
			close(ch)
		}
		for d, l := range rates {
			releaseProtocolGuardRateLimiter(scope, protocolGuardRateDirection(d), l)
		}
	})
}

func acceptWithRetry(ln net.Listener, done <-chan struct{}, logErr func(time.Duration, error), handle func(net.Conn)) {
	var retry time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if isChannelClosed(done) || errors.Is(err, net.ErrClosed) {
				return
			}
			retry = min(max(retry*2, 5*time.Millisecond), time.Second)
			logErr(retry, err)
			t := time.NewTimer(retry)
			select {
			case <-done:
				stopProtocolGuardRateTimer(t)
				return
			case <-t.C:
			}
			continue
		}
		retry = 0
		go handle(c)
	}
}

func relayTCPHalfClose(done <-chan struct{}, cancel context.CancelFunc, client, target net.Conn, copyC2T, copyT2C func(*atomic.Int64) error) {
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	errCh := make(chan error, 2)
	runHalf := func(dst net.Conn, fn func(*atomic.Int64) error) {
		err := fn(&lastActive)
		if errors.Is(err, io.EOF) {
			err = nil
		}
		if err == nil {
			if cw, ok := dst.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}
		errCh <- err
	}
	go runHalf(target, copyC2T)
	go runHalf(client, copyT2C)
	abort := func(rem int) {
		if cancel != nil {
			cancel()
		}
		_, _ = client.Close(), target.Close()
		for range rem {
			<-errCh
		}
	}
	select {
	case firstErr := <-errCh:
		if firstErr != nil {
			abort(1)
			return
		}
	case <-done:
		abort(2)
		return
	}
	const idleDrain = 60 * time.Second
	lastActive.Store(time.Now().UnixNano())
	dt := time.NewTimer(idleDrain)
	defer stopProtocolGuardRateTimer(dt)
	for {
		select {
		case <-errCh:
			return
		case <-done:
			abort(1)
			return
		case <-dt.C:
			if idle := time.Since(time.Unix(0, lastActive.Load())); idle < idleDrain {
				dt.Reset(idleDrain - idle)
				continue
			}
			abort(1)
			return
		}
	}
}

func (s *protocolGuardServer) handleConn(cfg Config, client net.Conn) {
	s.trafficConns.Add(1)
	parentCtx := context.Background()
	if s.ctx != nil {
		parentCtx = s.ctx
	}
	connCtx, cancel := context.WithCancel(parentCtx)
	defer cancel()
	defer client.Close()
	defer context.AfterFunc(connCtx, func() { _ = client.Close() })()
	var proxyInfo proxyProtocolInfo
	if a, ok := client.RemoteAddr().(*net.TCPAddr); ok {
		proxyInfo.SourceIP, proxyInfo.SourcePort = a.IP.String(), a.Port
	}
	if a, ok := client.LocalAddr().(*net.TCPAddr); ok {
		proxyInfo.DestIP, proxyInfo.DestPort = a.IP.String(), a.Port
	}
	var first []byte
	if s.rule.ProxyProtocolReceive {
		proxyDeadline := time.Now().Add(5 * time.Second)
		_ = client.SetReadDeadline(proxyDeadline)
		buf := getAgentByteBuffer(4096)
		n, err := client.Read(buf)
		_ = client.SetReadDeadline(time.Time{})
		first = append(first, buf[:max(n, 0)]...)
		putAgentByteBuffer(buf)
		if err != nil && (len(first) == 0 || !errors.Is(err, io.EOF)) {
			return
		}
		parsed, rem, ok, perr := consumeProxyProtocolFromConn(client, first, max(time.Until(proxyDeadline), time.Nanosecond))
		if perr != nil {
			return
		}
		if ok {
			if parsed.SourceIP != "" {
				proxyInfo = parsed
			}
			first = rem
		}
	}
	var insp *protocolGuardInspection
	if s.rule.Policy.enabled() {
		insp = newProtocolGuardInspection(s.rule.Policy)
		if proto, blocked := insp.inspectClient(first); len(first) > 0 && blocked {
			enqueueProtocolBlockReport(cfg, s.rule, proto)
			return
		}
	}
	if tc, ok := client.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
	dialCtx := s.tcpDialContext
	if dialCtx == nil {
		dialCtx = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	}
	target, err := dialCtx(connCtx, "tcp", net.JoinHostPort(s.rule.TargetIP, itoa(s.rule.TargetPort)))
	if err != nil {
		return
	}
	defer target.Close()
	defer context.AfterFunc(connCtx, func() { _ = target.Close() })()
	writeTimeout := s.initialWriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = protocolGuardInitialWriteTimeout
	}
	if s.rule.ProxyProtocolSend {
		if hdr := buildProxyProtocol(s.rule.ProxyProtocolVersion, proxyInfo, client.RemoteAddr(), target.LocalAddr(), target.RemoteAddr()); len(hdr) > 0 {
			_ = target.SetWriteDeadline(time.Now().Add(writeTimeout))
			_, err := target.Write(hdr)
			_ = target.SetWriteDeadline(time.Time{})
			if err != nil {
				return
			}
		}
	}
	if len(first) > 0 {
		if s.waitRate(connCtx, protocolGuardRateIn, len(first)) != nil {
			return
		}
		_ = target.SetWriteDeadline(time.Now().Add(writeTimeout))
		n, err := target.Write(first)
		_ = target.SetWriteDeadline(time.Time{})
		if n > 0 {
			s.trafficIn.Add(uint64(n))
		}
		if err != nil {
			return
		}
	}
	var canFastC, canFastS func() bool
	var inspC, inspS func([]byte) (string, bool)
	if insp != nil {
		canFastC, inspC, canFastS, inspS = insp.canPromoteClientFastpath, insp.inspectClient, insp.canPromoteServerFastpath, insp.inspectServer
	}
	relayTCPHalfClose(connCtx.Done(), cancel, client, target,
		func(la *atomic.Int64) error {
			return s.copyTCPWithGuard(connCtx, cfg, client, target, &s.trafficIn, protocolGuardRateIn, canFastC, inspC, la)
		},
		func(la *atomic.Int64) error {
			return s.copyTCPWithGuard(connCtx, cfg, target, client, &s.trafficOut, protocolGuardRateOut, canFastS, inspS, la)
		},
	)
}

const agentLastActiveStepNs = int64(250 * time.Millisecond)

func touchLastActiveCoalesced(lastActive *atomic.Int64, lastUpdateNs *int64) {
	if lastActive == nil {
		return
	}
	if nowNs := time.Now().UnixNano(); nowNs-*lastUpdateNs >= agentLastActiveStepNs {
		lastActive.Store(nowNs)
		*lastUpdateNs = nowNs
	}
}

func (s *protocolGuardServer) copyTCPWithGuard(ctx context.Context, cfg Config, src, dst net.Conn, counter *atomic.Uint64, dir protocolGuardRateDirection, canFast func() bool, inspect func([]byte) (string, bool), lastActive *atomic.Int64) error {
	srcTCP, sOK := src.(*net.TCPConn)
	dstTCP, dOK := dst.(*net.TCPConn)
	var doneCh <-chan struct{}
	if ctx != nil {
		doneCh = ctx.Done()
	}
	var lastActiveUpdateNs int64
	spliceFallback := false
	var buf []byte
	defer func() {
		if buf != nil {
			putAgentByteBuffer(buf)
		}
	}()
	for {
		if !spliceFallback && sOK && dOK && (canFast == nil || canFast()) {
			if ctx != nil && ctx.Err() != nil {
				return ctx.Err()
			}
			if buf != nil {
				putAgentByteBuffer(buf)
				buf = nil
			}
			if handled, sErr := spliceTCPConnHalfWithOptions(dstTCP, srcTCP, doneCh, lastActive, agentSpliceOptions{
				onBytes:  func(n int64) { counter.Add(uint64(max(n, 0))) },
				hasPace:  func() bool { return s.hasRateLimit(dir) },
				waitPace: func(n int64) error { return s.waitRate(ctx, dir, int(n)) },
			}); handled {
				if sErr == nil && ctx != nil && ctx.Err() != nil {
					return ctx.Err()
				}
				return sErr
			}
			spliceFallback = true
		}
		if buf == nil {
			buf = getAgentByteBuffer(32 * 1024)
		}
		n, err := src.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if inspect != nil {
				if proto, blocked := inspect(chunk); blocked {
					enqueueProtocolBlockReport(cfg, s.rule, proto)
					return fmt.Errorf("protocol blocked: %s", proto)
				}
			}
			if wErr := s.waitRate(ctx, dir, len(chunk)); wErr != nil {
				return wErr
			}
			wn, wErr := dst.Write(chunk)
			if wn > 0 {
				counter.Add(uint64(wn))
				touchLastActiveCoalesced(lastActive, &lastActiveUpdateNs)
			}
			if wErr != nil {
				return wErr
			}
		}
		if err != nil {
			return err
		}
	}
}

func (s *protocolGuardServer) serveUDP() {
	table := newUDPNATTable(protocolGuardUDPMaxSessions)
	closeAll := func() {
		for _, c := range table.closeAll() {
			_ = c.Close()
		}
	}
	tk, stop := time.NewTicker(30*time.Second), make(chan struct{})
	defer func() { close(stop); tk.Stop(); closeAll() }()
	go func() {
		idleNs := int64(protocolGuardUDPIdleTimeout)
		for {
			select {
			case <-s.done:
				closeAll()
				return
			case <-stop:
				return
			case now := <-tk.C:
				for _, c := range table.expireIdle(now.UnixNano(), idleNs) {
					_ = c.Close()
				}
			}
		}
	}()
	buf := getAgentByteBuffer(65535)
	defer putAgentByteBuffer(buf)
	targetAddr := net.JoinHostPort(s.rule.TargetIP, itoa(s.rule.TargetPort))
	dialFn := s.udpDialContext
	if dialFn == nil {
		dialFn = (&net.Dialer{Timeout: 5 * time.Second}).DialContext
	}
	dialCtx := context.Background()
	if s.ctx != nil {
		dialCtx = s.ctx
	}
	var readErrBackoff time.Duration
	for {
		n, clientAddr, err := s.udpConn.ReadFrom(buf)
		if err != nil {
			if isChannelClosed(s.done) || errors.Is(err, net.ErrClosed) {
				return
			}
			readErrBackoff = min(max(readErrBackoff*2, 5*time.Millisecond), time.Second)
			t := time.NewTimer(readErrBackoff)
			select {
			case <-s.done:
				stopProtocolGuardRateTimer(t)
				return
			case <-t.C:
			}
			continue
		}
		readErrBackoff = 0
		if n <= 0 || clientAddr == nil {
			continue
		}
		pkt := buf[:n]
		if s.waitRate(s.ctx, protocolGuardRateIn, len(pkt)) != nil {
			if isChannelClosed(s.done) {
				return
			}
			continue
		}
		key, ok := udpNATKeyFromAddr(clientAddr)
		if !ok {
			continue
		}
		sess := table.get(key, time.Now().UnixNano())
		var redundant, evicted net.Conn
		if sess == nil {
			dialed, derr := dialFn(dialCtx, "udp", targetAddr)
			if derr != nil {
				if isChannelClosed(s.done) {
					return
				}
				continue
			}
			var inserted bool
			sess, inserted, evicted = table.getOrInsert(key, dialed, time.Now().UnixNano(), s.done)
			if sess == nil {
				_ = dialed.Close()
				return
			}
			if !inserted {
				redundant = dialed
			} else {
				s.trafficConns.Add(1)
				go func(k udpNATKey, ca net.Addr, activeSess *protocolGuardUDPSession) {
					t, rb, transient := activeSess.target, getAgentByteBuffer(65535), 0
					defer func() { putAgentByteBuffer(rb); table.deleteIfMatch(k, activeSess); _ = t.Close() }()
					for {
						_ = t.SetReadDeadline(time.Now().Add(protocolGuardUDPIdleTimeout))
						rn, rerr := t.Read(rb)
						if rerr != nil {
							var ne net.Error
							if !isChannelClosed(s.done) && errors.As(rerr, &ne) && ne.Timeout() && time.Now().UnixNano()-activeSess.lastNs.Load() <= int64(protocolGuardUDPIdleTimeout) {
								continue
							}
							if !isChannelClosed(s.done) && !errors.Is(rerr, net.ErrClosed) && isTransientUDPError(rerr) && transient < 5 {
								transient++
								continue
							}
							return
						}
						transient = 0
						if rn > 0 {
							if s.waitRate(s.ctx, protocolGuardRateOut, rn) != nil {
								return
							}
							w, werr := s.udpConn.WriteTo(rb[:rn], ca)
							if w > 0 {
								s.trafficOut.Add(uint64(w))
							}
							if werr != nil && !isTransientUDPError(werr) {
								return
							}
						}
						activeSess.lastNs.Store(time.Now().UnixNano())
					}
				}(key, clientAddr, sess)
			}
		}
		if redundant != nil {
			_ = redundant.Close()
		}
		if evicted != nil {
			_ = evicted.Close()
		}
		w, werr := sess.target.Write(pkt)
		if w > 0 {
			s.trafficIn.Add(uint64(w))
		}
		if werr != nil && !isTransientUDPError(werr) {
			table.deleteIfMatch(key, sess)
			_ = sess.target.Close()
		}
	}
}

func isTransientUDPError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EAGAIN) || strings.Contains(msg, "connection refused") || strings.Contains(msg, "no buffer space") || strings.Contains(msg, "host is unreachable") || strings.Contains(msg, "network is unreachable")
}

// Bounded Protocol Block Reporter.
type protocolBlockReportEvent struct {
	cfg        Config
	rule       guardRule
	proto, key string
}
type protocolBlockReportState struct {
	last    time.Time
	pending bool
}
type protocolBlockReporter struct {
	mu         sync.Mutex
	queue      chan protocolBlockReportEvent
	stop, done chan struct{}
	closeOnce  sync.Once
	closed     bool
	cooldown   time.Duration
	maxKeys    int
	states     map[string]*protocolBlockReportState
	report     func(Config, guardRule, string)
}

func newProtocolBlockReporter(qSize int, cd time.Duration, maxK int, report func(Config, guardRule, string)) *protocolBlockReporter {
	qSize, cd = max(qSize, 1), max(cd, 0)
	if maxK <= 0 {
		maxK = qSize * 4
	}
	r := &protocolBlockReporter{queue: make(chan protocolBlockReportEvent, qSize), stop: make(chan struct{}), done: make(chan struct{}), cooldown: cd, maxKeys: maxK, states: map[string]*protocolBlockReportState{}, report: report}
	go func() {
		defer close(r.done)
		for {
			select {
			case <-r.stop:
				return
			case ev := <-r.queue:
				func() {
					defer func() {
						_ = recover()
						r.mu.Lock()
						if st := r.states[ev.key]; st != nil {
							st.pending, st.last = false, time.Now()
						}
						r.mu.Unlock()
					}()
					if r.report != nil {
						r.report(ev.cfg, ev.rule, ev.proto)
					}
				}()
			}
		}
	}()
	return r
}

func (r *protocolBlockReporter) enqueue(cfg Config, rule guardRule, proto string) bool {
	if r == nil {
		return false
	}
	p := strings.ToLower(strings.TrimSpace(proto))
	key, now := guardRoutingSignature(rule)+"|"+p, time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	for k, st := range r.states {
		if st != nil && !st.pending && !st.last.IsZero() && (r.cooldown <= 0 || !now.Before(st.last.Add(r.cooldown))) {
			delete(r.states, k)
		}
	}
	st := r.states[key]
	if st != nil && (st.pending || (r.cooldown > 0 && now.Before(st.last.Add(r.cooldown)))) {
		return false
	}
	if st == nil {
		if len(r.states) >= r.maxKeys {
			oldK, oldT := "", time.Time{}
			for k, v := range r.states {
				if v != nil && !v.pending && (oldK == "" || v.last.Before(oldT)) {
					oldK, oldT = k, v.last
				}
			}
			if oldK == "" {
				return false
			}
			delete(r.states, oldK)
		}
		st = &protocolBlockReportState{}
		r.states[key] = st
	}
	st.last, st.pending = now, true
	select {
	case r.queue <- protocolBlockReportEvent{cfg, rule, p, key}:
		return true
	default:
		st.pending = false
		return false
	}
}

func (r *protocolBlockReporter) close() {
	if r != nil {
		r.closeOnce.Do(func() {
			r.mu.Lock()
			r.closed = true
			r.mu.Unlock()
			close(r.stop)
			<-r.done
		})
	}
}

var protocolBlockReports = newProtocolBlockReporter(protocolBlockReportQueueSize, protocolBlockReportCooldown, protocolBlockReportStateMaxKeys, func(cfg Config, rule guardRule, proto string) {
	if err := post(cfg, "/api/agent/protocol-block", map[string]any{"ruleId": rule.RuleID, "tunnelId": rule.TunnelID, "sourcePort": rule.ListenPort, "protocol": proto}, &map[string]any{}); err != nil {
		logAgentCommError("protocol-block", err)
	}
})

func enqueueProtocolBlockReport(cfg Config, rule guardRule, proto string) {
	_ = protocolBlockReports.enqueue(cfg, rule, proto)
}

// PROXY Protocol v1 & v2 (strict Rust-parity parser & validator, CEX-6 safe).
type proxyProtocolInfo struct {
	SourceIP, DestIP     string
	SourcePort, DestPort int
}

var (
	proxyProtocolV2Signature = []byte{0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a}
	errProxyProtoIncomplete  = errors.New("incomplete proxy protocol header")
)

func normalizeProxyProtocolVersion(v int) int {
	if v == 2 {
		return 2
	}
	return 1
}

func parseProxyV1PortStrict(b []byte) (int, bool) {
	if len(b) == 0 || len(b) > 5 || b[0] == '0' {
		return 0, false
	}
	acc := 0
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		acc = acc*10 + int(c-'0')
	}
	return acc, validActionPort(acc)
}

func consumeProxyProtocolV1(data []byte) (proxyProtocolInfo, []byte, bool, error) {
	if !bytes.HasPrefix(data, []byte("PROXY ")) {
		return proxyProtocolInfo{}, data, false, nil
	}
	scanEnd, end, spaces, firstSp, trailCR := min(len(data), proxyProtocolV1MaxLen), -1, 0, -1, -1
	for i := 6; i < scanEnd; i++ {
		if b := data[i]; b == '\r' {
			if i+1 < scanEnd {
				if data[i+1] != '\n' {
					return proxyProtocolInfo{}, nil, false, errors.New("invalid bare CR in proxy protocol v1 header")
				}
				end = i
			} else {
				trailCR = i - 6
			}
			break
		} else if b == ' ' {
			if firstSp < 0 {
				firstSp = i - 6
			}
			spaces++
		} else if b < 0x20 || b > 0x7e {
			return proxyProtocolInfo{}, nil, false, errors.New("invalid control byte in proxy protocol v1 header")
		}
	}
	if end < 0 {
		if len(data) >= proxyProtocolV1MaxLen {
			return proxyProtocolInfo{}, nil, false, errors.New("oversized proxy protocol v1 header")
		}
		body := data[6:]
		if len(body) > 0 {
			if body[0] == ' ' {
				return proxyProtocolInfo{}, nil, false, errors.New("invalid proxy protocol v1 header")
			}
			if firstSp >= 0 {
				proto := body[:firstSp]
				if (!bytes.Equal(proto, []byte("TCP4")) && !bytes.Equal(proto, []byte("TCP6")) && !bytes.Equal(proto, []byte("UNKNOWN"))) ||
					(!bytes.Equal(proto, []byte("UNKNOWN")) && (spaces > 4 || bytes.Contains(body, []byte("  ")))) {
					return proxyProtocolInfo{}, nil, false, errors.New("invalid proxy protocol v1 header")
				}
			} else if trailCR >= 0 {
				if !bytes.Equal(body[:trailCR], []byte("UNKNOWN")) {
					return proxyProtocolInfo{}, nil, false, errors.New("invalid proxy protocol v1 header")
				}
			} else if !bytes.HasPrefix([]byte("TCP4"), body) && !bytes.HasPrefix([]byte("TCP6"), body) && !bytes.HasPrefix([]byte("UNKNOWN"), body) {
				return proxyProtocolInfo{}, nil, false, errors.New("invalid proxy protocol v1 header")
			}
		}
		return proxyProtocolInfo{}, nil, false, errProxyProtoIncomplete
	}
	rem, body := data[end+2:], data[6:end]
	if bytes.Equal(body, []byte("UNKNOWN")) || bytes.HasPrefix(body, []byte("UNKNOWN ")) {
		return proxyProtocolInfo{}, rem, true, nil
	}
	var parts [6][]byte
	count, start := 0, 0
	for i := 0; i <= end; i++ {
		if i == end || data[i] == ' ' {
			if i == start {
				return proxyProtocolInfo{}, nil, false, errors.New("invalid proxy protocol v1 spacing")
			}
			if count < 6 {
				parts[count] = data[start:i]
			}
			count, start = count+1, i+1
		}
	}
	if count != 6 || string(parts[0]) != "PROXY" {
		return proxyProtocolInfo{}, nil, false, errors.New("unsupported proxy protocol header")
	}
	sp, ok1 := parseProxyV1PortStrict(parts[4])
	dp, ok2 := parseProxyV1PortStrict(parts[5])
	srcIP, err1 := netip.ParseAddr(string(parts[2]))
	dstIP, err2 := netip.ParseAddr(string(parts[3]))
	if !ok1 || !ok2 || err1 != nil || err2 != nil || srcIP.Zone() != "" || dstIP.Zone() != "" {
		return proxyProtocolInfo{}, nil, false, errors.New("invalid proxy protocol v1 endpoint")
	}
	switch string(parts[1]) {
	case "TCP4":
		if !srcIP.Is4() || !dstIP.Is4() {
			return proxyProtocolInfo{}, nil, false, errors.New("invalid proxy protocol tcp4 address")
		}
	case "TCP6":
		if !srcIP.Is6() || srcIP.Is4In6() || !dstIP.Is6() || dstIP.Is4In6() {
			return proxyProtocolInfo{}, nil, false, errors.New("invalid proxy protocol tcp6 address")
		}
	default:
		return proxyProtocolInfo{}, nil, false, errors.New("unsupported proxy protocol header")
	}
	return proxyProtocolInfo{srcIP.String(), dstIP.String(), sp, dp}, rem, true, nil
}

func consumeProxyProtocolV2(data []byte) (proxyProtocolInfo, []byte, bool, error) {
	if !bytes.HasPrefix(data, proxyProtocolV2Signature) {
		return proxyProtocolInfo{}, data, false, nil
	}
	if len(data) < 16 {
		if len(data) >= 13 && (data[12]>>4 != 0x2 || data[12]&0x0f > 0x1 || (len(data) >= 14 && data[12]&0x0f == 0x1 && data[13] != 0x00 && data[13] != 0x11 && data[13] != 0x21)) {
			return proxyProtocolInfo{}, nil, false, errors.New("invalid proxy protocol v2 header")
		}
		return proxyProtocolInfo{}, nil, false, errProxyProtoIncomplete
	}
	if data[12]>>4 != 0x2 {
		return proxyProtocolInfo{}, nil, false, errors.New("invalid proxy protocol v2 header")
	}
	cmd, fam, n := data[12]&0x0f, data[13], int(binary.BigEndian.Uint16(data[14:16]))
	if n > protocolGuardMaxProxyV2PayloadBytes {
		return proxyProtocolInfo{}, nil, false, errors.New("oversized proxy protocol v2 payload")
	}
	if cmd > 0x1 || (cmd == 0x1 && fam != 0x00 && fam != 0x11 && fam != 0x21) || (cmd == 0x1 && ((fam == 0x11 && n < 12) || (fam == 0x21 && n < 36))) {
		return proxyProtocolInfo{}, nil, false, errors.New("unsupported or invalid proxy v2 payload")
	}
	if len(data) < 16+n {
		return proxyProtocolInfo{}, nil, false, errProxyProtoIncomplete
	}
	pl, rem := data[16:16+n], data[16+n:]
	if cmd == 0x0 || fam == 0x00 {
		return proxyProtocolInfo{}, rem, true, nil
	}
	addrLen := 4
	if fam == 0x21 {
		addrLen = 16
	}
	return proxyProtocolInfo{net.IP(pl[:addrLen]).String(), net.IP(pl[addrLen : addrLen*2]).String(), int(binary.BigEndian.Uint16(pl[addrLen*2 : addrLen*2+2])), int(binary.BigEndian.Uint16(pl[addrLen*2+2 : addrLen*2+4]))}, rem, true, nil
}

func consumeProxyProtocol(data []byte) (proxyProtocolInfo, []byte, bool, error) {
	if bytes.HasPrefix(data, []byte("PROXY ")) {
		return consumeProxyProtocolV1(data)
	}
	if bytes.HasPrefix(data, proxyProtocolV2Signature) {
		return consumeProxyProtocolV2(data)
	}
	if len(data) > 0 && ((len(data) < 6 && bytes.HasPrefix([]byte("PROXY "), data)) || (len(data) < len(proxyProtocolV2Signature) && bytes.HasPrefix(proxyProtocolV2Signature, data))) {
		return proxyProtocolInfo{}, nil, false, errProxyProtoIncomplete
	}
	return proxyProtocolInfo{}, data, false, nil
}

func consumeProxyProtocolFromConn(conn net.Conn, data []byte, timeout time.Duration) (proxyProtocolInfo, []byte, bool, error) {
	buf := slices.Clone(data)
	if len(buf) == 0 {
		return consumeProxyProtocol(buf)
	}
	var dl time.Time
	if timeout > 0 {
		dl = time.Now().Add(timeout)
	}
	maxLen := 16 + protocolGuardMaxProxyV2PayloadBytes
	for {
		info, rem, ok, err := consumeProxyProtocol(buf)
		if !errors.Is(err, errProxyProtoIncomplete) {
			return info, rem, ok, err
		}
		target := proxyProtocolV1MaxLen
		if bytes.HasPrefix(proxyProtocolV2Signature, buf) {
			target = 16
		} else if bytes.HasPrefix(buf, proxyProtocolV2Signature) {
			if len(buf) < 16 {
				target = 16
			} else {
				target = min(16+int(binary.BigEndian.Uint16(buf[14:16])), maxLen)
			}
		}
		if len(buf) >= target {
			return info, rem, ok, err
		}
		if !dl.IsZero() {
			_ = conn.SetReadDeadline(dl)
		}
		tmp := make([]byte, target-len(buf))
		n, rerr := conn.Read(tmp)
		if !dl.IsZero() {
			_ = conn.SetReadDeadline(time.Time{})
		}
		buf = append(buf, tmp[:n]...)
		if rerr != nil {
			info, rem, ok, perr := consumeProxyProtocol(buf)
			if !errors.Is(perr, errProxyProtoIncomplete) {
				return info, rem, ok, perr
			}
			return proxyProtocolInfo{}, nil, false, rerr
		}
		if n == 0 {
			return proxyProtocolInfo{}, nil, false, err
		}
	}
}

func buildProxyProtocol(version int, info proxyProtocolInfo, fbSrc, tgtLocal, tgtRemote net.Addr) []byte {
	sIP, dIP, sPort, dPort := strings.TrimSpace(info.SourceIP), strings.TrimSpace(info.DestIP), info.SourcePort, info.DestPort
	if a, ok := fbSrc.(*net.TCPAddr); ok {
		if sIP == "" {
			sIP, sPort = a.IP.String(), a.Port
		} else if sPort <= 0 {
			sPort = a.Port
		}
	}
	if a, ok := tgtRemote.(*net.TCPAddr); ok {
		if dIP == "" {
			dIP, dPort = a.IP.String(), a.Port
		} else if dPort <= 0 {
			dPort = a.Port
		}
	}
	if a, ok := tgtLocal.(*net.TCPAddr); dIP == "" && ok {
		dIP = a.IP.String()
	}
	src, dst, isV2 := net.ParseIP(sIP), net.ParseIP(dIP), normalizeProxyProtocolVersion(version) == 2
	if (sIP != "" && src == nil) || (dIP != "" && dst == nil) {
		return nil
	}
	v2Frame := func(cmd, fam byte, s, d []byte) []byte {
		b := make([]byte, 16+len(s)+len(d)+min(len(s), 1)*4)
		copy(b, proxyProtocolV2Signature)
		b[12], b[13] = 0x20|cmd, fam
		if len(s) > 0 {
			binary.BigEndian.PutUint16(b[14:16], uint16(len(s)+len(d)+4))
			copy(b[16:], s)
			copy(b[16+len(s):], d)
			binary.BigEndian.PutUint16(b[16+len(s)+len(d):], uint16(sPort))
			binary.BigEndian.PutUint16(b[18+len(s)+len(d):], uint16(dPort))
		}
		return b
	}
	if src == nil || !validActionPort(sPort) || !validActionPort(dPort) {
		if isV2 {
			return v2Frame(0, 0, nil, nil)
		}
		return []byte("PROXY UNKNOWN\r\n")
	}
	if src4 := src.To4(); src4 != nil && (dst == nil || dst.To4() != nil) {
		dst4 := net.IPv4(127, 0, 0, 1).To4()
		if dst != nil {
			dst4 = dst.To4()
		}
		if isV2 {
			return v2Frame(1, 0x11, src4, dst4)
		}
		return fmt.Appendf(nil, "PROXY TCP4 %s %s %d %d\r\n", src4, dst4, sPort, dPort)
	}
	src16, dst16 := src.To16(), net.IPv6loopback.To16()
	if dst != nil && dst.To16() != nil {
		dst16 = dst.To16()
	}
	if isV2 {
		return v2Frame(1, 0x21, src16, dst16)
	}
	fmt6 := func(ip net.IP) string {
		if ip == nil {
			return "::1"
		}
		if v4 := ip.To4(); v4 != nil {
			return "::ffff:" + v4.String()
		}
		return ip.To16().String()
	}
	return fmt.Appendf(nil, "PROXY TCP6 %s %s %d %d\r\n", fmt6(src), fmt6(dst), sPort, dPort)
}

// Failover TCP Proxy.
type failoverProxy struct {
	ruleID, sourcePort, activeIndex, roundRobinNext int
	spec                                            failoverSpec
	signature                                       string
	targetHealth                                    []bool
	dialFailures                                    []int
	failureSince, recoveredSince                    []time.Time
	rng                                             *mathrand.Rand
	ln                                              net.Listener
	ctx                                             context.Context
	cancel                                          context.CancelFunc
	done, healthTrigger                             chan struct{}
	closeOnce                                       sync.Once
	mu                                              sync.RWMutex
}

func (p *failoverProxy) stop() {
	if p == nil {
		return
	}
	p.closeOnce.Do(func() {
		if p.cancel != nil {
			p.cancel()
		}
		if p.done != nil {
			close(p.done)
		}
		if p.ln != nil {
			_ = p.ln.Close()
		}
	})
}

func failoverID(ruleID, sourcePort int) string { return itoa(ruleID) + ":" + itoa(sourcePort) }

func failoverSignature(spec failoverSpec) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d|%s|%s|%s|%d|%d|%v", spec.ListenPort, spec.BindAddress, spec.Protocol, spec.Strategy, spec.FailoverSeconds, spec.RecoverSeconds, spec.AutoFailback)
	for _, t := range spec.Targets {
		fmt.Fprintf(&b, "|%s|%d", t.TargetIP, t.TargetPort)
	}
	return b.String()
}

func normalizeFailoverSpec(s failoverSpec) failoverSpec {
	if s.BindAddress == "" {
		s.BindAddress = "127.0.0.1"
	}
	s.Strategy, _, _ = strings.Cut(strings.ToLower(strings.TrimSpace(s.Strategy)), ":")
	if s.Strategy = strings.TrimSpace(s.Strategy); s.Strategy == "latency" || s.Strategy == "roundrobin" || s.Strategy == "round" || s.Strategy == "least_conn" {
		s.Strategy = "round_robin"
	} else if s.Strategy == "iphash" || s.Strategy == "hash" {
		s.Strategy = "ip_hash"
	} else if s.Strategy == "rand" {
		s.Strategy = "random"
	} else if !slices.Contains([]string{"round_robin", "random", "ip_hash", "fallback"}, s.Strategy) {
		s.Strategy = "fallback"
	}
	if s.FailoverSeconds <= 0 {
		s.FailoverSeconds = 60
	}
	if s.RecoverSeconds <= 0 {
		s.RecoverSeconds = 120
	}
	out := make([]failoverTarget, 0, min(len(s.Targets), 11))
	for _, t := range s.Targets {
		if t.TargetIP = strings.TrimSpace(t.TargetIP); t.TargetIP != "" && validActionPort(t.TargetPort) {
			if out = append(out, t); len(out) >= 11 {
				break
			}
		}
	}
	s.Targets = out
	return s
}

func (p *failoverProxy) resetHealthLocked(n int) {
	p.targetHealth, p.dialFailures, p.failureSince, p.recoveredSince = make([]bool, n), make([]int, n), make([]time.Time, n), make([]time.Time, n)
	for i := range p.targetHealth {
		p.targetHealth[i] = true
	}
}

func startFailoverProxy(ruleID, sourcePort int, spec failoverSpec, msg *actionMessage) bool {
	failoverControlMu.Lock()
	defer failoverControlMu.Unlock()
	return startFailoverProxyLocked(ruleID, sourcePort, spec, msg)
}

func startFailoverProxyLocked(ruleID, sourcePort int, spec failoverSpec, msg *actionMessage) bool {
	if agentShuttingDown.Load() {
		return false
	}
	spec = normalizeFailoverSpec(spec)
	if !spec.Enabled || spec.ListenPort <= 0 || len(spec.Targets) < 2 {
		stopFailoverProxyRuntime(ruleID, sourcePort)
		removePersistedFailoverSpec(ruleID, sourcePort)
		return true
	}
	id, sig := failoverID(ruleID, sourcePort), failoverSignature(spec)
	failoverMu.Lock()
	if failoverProxiesClosed || agentShuttingDown.Load() {
		failoverMu.Unlock()
		return false
	}
	if ex := failoverProxies[id]; ex != nil {
		reuse := ex.signature == sig
		if !reuse {
			ex.mu.Lock()
			if reuse = ex.spec.ListenPort == spec.ListenPort && ex.spec.BindAddress == spec.BindAddress; reuse {
				type targetState struct {
					healthy             bool
					failSince, recSince time.Time
				}
				prevHealth, prevActiveKey := make(map[string]targetState, len(ex.spec.Targets)), ""
				if ex.activeIndex >= 0 && ex.activeIndex < len(ex.spec.Targets) {
					at := ex.spec.Targets[ex.activeIndex]
					prevActiveKey = net.JoinHostPort(at.TargetIP, itoa(at.TargetPort))
				}
				for i, t := range ex.spec.Targets {
					if i < len(ex.targetHealth) {
						prevHealth[net.JoinHostPort(t.TargetIP, itoa(t.TargetPort))] = targetState{ex.targetHealth[i], ex.failureSince[i], ex.recoveredSince[i]}
					}
				}
				ex.spec, ex.roundRobinNext = spec, 0
				ex.resetHealthLocked(len(spec.Targets))
				nextActive := 0
				for i, t := range spec.Targets {
					k := net.JoinHostPort(t.TargetIP, itoa(t.TargetPort))
					if k == prevActiveKey {
						nextActive = i
					}
					if st, ok := prevHealth[k]; ok {
						ex.targetHealth[i], ex.failureSince[i], ex.recoveredSince[i] = st.healthy, st.failSince, st.recSince
					}
				}
				ex.activeIndex = nextActive
				ex.updateFallbackLocked()
			}
			ex.mu.Unlock()
			if reuse {
				ex.signature = sig
			}
		}
		if reuse {
			failoverMu.Unlock()
			_ = persistFailoverSpec(ruleID, sourcePort, spec)
			return true
		}
	}
	failoverMu.Unlock()
	addr := net.JoinHostPort(spec.BindAddress, itoa(spec.ListenPort))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		msg.set("failover proxy listen failed rule=%d addr=%s: %v", ruleID, addr, err)
		return false
	}
	pCtx, pCancel := context.WithCancel(context.Background())
	p := &failoverProxy{ruleID: ruleID, sourcePort: sourcePort, spec: spec, signature: sig, rng: mathrand.New(mathrand.NewSource(time.Now().UnixNano() + int64(ruleID*100000+sourcePort))), ln: ln, ctx: pCtx, cancel: pCancel, done: make(chan struct{}), healthTrigger: make(chan struct{}, 1)}
	p.resetHealthLocked(len(spec.Targets))
	failoverMu.Lock()
	if failoverProxiesClosed || agentShuttingDown.Load() {
		failoverMu.Unlock()
		pCancel()
		_ = ln.Close()
		return false
	}
	prev := failoverProxies[id]
	failoverProxies[id] = p
	failoverMu.Unlock()
	go p.healthLoop()
	go acceptWithRetry(p.ln, p.done, func(d time.Duration, err error) {
		logf("failover accept failed rule=%d (retry %v): %v", p.ruleID, d, err)
	}, p.handleConn)
	prev.stop()
	_ = persistFailoverSpec(ruleID, sourcePort, spec)
	return true
}

func isFailoverProxyReady(ruleID, sourcePort int, raw failoverSpec) bool {
	spec := normalizeFailoverSpec(raw)
	if !spec.Enabled || spec.ListenPort <= 0 || len(spec.Targets) < 2 {
		return true
	}
	if ruleID <= 0 || sourcePort <= 0 {
		return false
	}
	failoverMu.Lock()
	ex := failoverProxies[failoverID(ruleID, sourcePort)]
	exSig := ""
	if ex != nil {
		exSig = ex.signature
	}
	failoverMu.Unlock()
	return ex != nil && !isChannelClosed(ex.done) && exSig == failoverSignature(spec)
}

func stopFailoverProxy(ruleID, sourcePort int) {
	failoverControlMu.Lock()
	stopFailoverProxyRuntime(ruleID, sourcePort)
	removePersistedFailoverSpec(ruleID, sourcePort)
	failoverControlMu.Unlock()
}

func stopFailoverProxyRuntime(ruleID, sourcePort int) {
	if ruleID <= 0 || sourcePort <= 0 {
		return
	}
	id := failoverID(ruleID, sourcePort)
	failoverMu.Lock()
	p := failoverProxies[id]
	delete(failoverProxies, id)
	failoverMu.Unlock()
	p.stop()
}

func (p *failoverProxy) ensureHealthLocked() {
	if len(p.targetHealth) != len(p.spec.Targets) {
		p.resetHealthLocked(len(p.spec.Targets))
	}
	if p.activeIndex < 0 || p.activeIndex >= len(p.spec.Targets) {
		p.activeIndex = 0
	}
}

func (p *failoverProxy) pickTarget(client net.Conn, exclude map[int]bool) (failoverTarget, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ensureHealthLocked()
	var healthy, all []int
	for i := range p.spec.Targets {
		if !exclude[i] {
			all = append(all, i)
			if p.targetHealth[i] {
				healthy = append(healthy, i)
			}
		}
	}
	cands := all
	if len(healthy) > 0 {
		cands = healthy
	}
	if len(cands) == 0 {
		return failoverTarget{}, -1
	}
	idx := cands[0]
	switch p.spec.Strategy {
	case "round_robin":
		idx, p.roundRobinNext = cands[p.roundRobinNext%len(cands)], (p.roundRobinNext+1)%1000000
	case "random":
		if p.rng == nil {
			p.rng = mathrand.New(mathrand.NewSource(time.Now().UnixNano()))
		}
		idx = cands[p.rng.Intn(len(cands))]
	case "ip_hash":
		key := itoa(p.sourcePort)
		if client != nil && client.RemoteAddr() != nil {
			if h, _, err := net.SplitHostPort(client.RemoteAddr().String()); err == nil && h != "" {
				key = h
			}
		}
		idx = cands[int(fnv64aAddString(fnv64aOffset, key)%uint64(len(cands)))]
	default:
		if p.targetHealth[p.activeIndex] && !exclude[p.activeIndex] {
			idx = p.activeIndex
		}
	}
	return p.spec.Targets[idx], idx
}

func (p *failoverProxy) updateFallbackLocked() {
	if len(p.spec.Targets) == 0 || p.spec.Strategy != "fallback" {
		return
	}
	p.ensureHealthLocked()
	if p.targetHealth[p.activeIndex] && !p.spec.AutoFailback {
		return
	}
	limit := len(p.spec.Targets)
	if p.targetHealth[p.activeIndex] {
		limit = p.activeIndex
	}
	for i := range limit {
		if p.targetHealth[i] {
			p.activeIndex = i
			return
		}
	}
}

func (p *failoverProxy) healthLoop() {
	tk := time.NewTicker(5 * time.Second)
	defer tk.Stop()
	var last time.Time
	for {
		select {
		case <-p.done:
			return
		case <-tk.C:
			last = time.Now()
			p.checkHealth()
		case <-p.healthTrigger:
			if last.IsZero() || time.Since(last) >= 2*time.Second {
				last = time.Now()
				p.checkHealth()
			}
		}
	}
}

func (p *failoverProxy) checkHealth() {
	now := time.Now()
	p.mu.RLock()
	targets, failSec, recSec, sig := slices.Clone(p.spec.Targets), p.spec.FailoverSeconds, p.spec.RecoverSeconds, failoverSignature(p.spec)
	p.mu.RUnlock()
	if len(targets) == 0 {
		return
	}
	res := make([]bool, len(targets))
	for i, t := range targets {
		if isChannelClosed(p.done) {
			return
		}
		_, res[i], _ = tcpLatencyResolved(t.TargetIP, t.TargetPort, 2*time.Second)
	}
	if isChannelClosed(p.done) {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if failoverSignature(p.spec) != sig {
		return
	}
	p.ensureHealthLocked()
	for i := range min(len(res), len(p.spec.Targets)) {
		ok := res[i]
		since, other, win := &p.failureSince[i], &p.recoveredSince[i], time.Duration(failSec)*time.Second
		if ok {
			since, other, win = &p.recoveredSince[i], &p.failureSince[i], time.Duration(recSec)*time.Second
		}
		*other = time.Time{}
		if p.targetHealth[i] == ok {
			*since = time.Time{}
			if ok && i < len(p.dialFailures) {
				p.dialFailures[i] = 0
			}
		} else if since.IsZero() {
			*since = now
		} else if now.Sub(*since) >= win {
			p.targetHealth[i], *since = ok, time.Time{}
			if ok && i < len(p.dialFailures) {
				p.dialFailures[i] = 0
			}
		}
	}
	p.updateFallbackLocked()
}

func (p *failoverProxy) copyHalfTCP(dst, src net.Conn, lastActive *atomic.Int64) error {
	if dstTCP, ok1 := dst.(*net.TCPConn); ok1 {
		if srcTCP, ok2 := src.(*net.TCPConn); ok2 {
			if handled, err := spliceTCPConnHalf(dstTCP, srcTCP, p.done, lastActive); handled {
				return err
			}
		}
	}
	var lastActiveUpdateNs int64
	buf := getAgentByteBuffer(32 * 1024)
	defer putAgentByteBuffer(buf)
	for {
		nr, rErr := src.Read(buf)
		if nr > 0 {
			if _, wErr := dst.Write(buf[:nr]); wErr != nil {
				return wErr
			}
			touchLastActiveCoalesced(lastActive, &lastActiveUpdateNs)
		}
		if rErr != nil {
			return rErr
		}
	}
}

func (p *failoverProxy) handleConn(client net.Conn) {
	defer client.Close()
	parent := context.Background()
	if p.ctx != nil {
		parent = p.ctx
	}
	dialCtx, cancelDial := context.WithCancel(parent)
	defer cancelDial()
	if p.ctx == nil {
		go func() {
			select {
			case <-p.done:
				cancelDial()
			case <-dialCtx.Done():
			}
		}()
	}
	var upstream net.Conn
	var err error
	dialer, attempted := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}, map[int]bool{}
	for !isChannelClosed(p.done) {
		t, idx := p.pickTarget(client, attempted)
		if idx < 0 {
			if len(attempted) == 0 {
				return
			}
			break
		}
		if upstream, err = dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(t.TargetIP, itoa(t.TargetPort))); err == nil {
			p.mu.Lock()
			p.ensureHealthLocked()
			if idx < len(p.dialFailures) {
				p.dialFailures[idx] = 0
			}
			p.mu.Unlock()
			break
		}
		attempted[idx] = true
		p.mu.Lock()
		p.ensureHealthLocked()
		if idx < len(p.spec.Targets) {
			p.dialFailures[idx]++
			if p.targetHealth[idx] && p.dialFailures[idx] >= 2 {
				p.targetHealth[idx], p.failureSince[idx], p.recoveredSince[idx] = false, time.Now(), time.Time{}
			}
		}
		p.updateFallbackLocked()
		n := len(p.spec.Targets)
		p.mu.Unlock()
		signalChan(p.healthTrigger)
		if len(attempted) >= n {
			break
		}
	}
	cancelDial()
	if err != nil || upstream == nil {
		signalChan(p.healthTrigger)
		return
	}
	defer upstream.Close()
	relayTCPHalfClose(p.done, nil, client, upstream,
		func(la *atomic.Int64) error { return p.copyHalfTCP(upstream, client, la) },
		func(la *atomic.Int64) error { return p.copyHalfTCP(client, upstream, la) },
	)
}
