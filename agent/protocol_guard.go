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
	"strconv"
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

func udpReplySessionKey(addr net.Addr) string {
	if r, ok := addr.(*udpReplyAddr); ok {
		return r.Addr.String() + "@" + r.localIP.String() + "%" + strconv.Itoa(r.ifIndex)
	}
	return addr.String()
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

var http2Preface = []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")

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
		if len(data) >= 20 && bytes.Equal(data[1:20], []byte("BitTorrent protocol")) {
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
	if len(data) >= len(http2Preface) && bytes.Equal(data[:len(http2Preface)], http2Preface) {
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
	m, isConnect, isOptions := line[:sp1], false, false
	switch string(m) {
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
	if len(ver) != 8 || ver[0] != 'H' || ver[1] != 'T' || ver[2] != 'T' || ver[3] != 'P' || ver[4] != '/' || ver[5] != '1' || ver[6] != '.' || (ver[7] != '0' && ver[7] != '1') {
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
func detectTLSMultiRecord(data []byte, recLen, hsLen int) bool {
	if hsLen > 65536 || len(data) < 44 || data[9] != 0x03 || data[10] < 0x01 || data[10] > 0x04 || data[43] > 32 {
		return false
	}
	rec2 := 5 + recLen
	if rec2+3 <= protocolGuardSampleMaxBytes {
		return len(data) >= rec2+3 && data[rec2] == 0x16 && data[rec2+1] == 0x03 && data[rec2+2] >= 0x01 && data[rec2+2] <= 0x04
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
	return detectTLSMultiRecord(data, recLen, hsLen)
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

var errProtocolGuardRateLimiterChanged = errors.New("protocol guard rate limiter changed")

func normalizeProtocolGuardRateLimit(v int64) int64 { return max(v, 0) }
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
func (l *protocolGuardSharedRateLimiter) setRate(bps int64) {
	if l == nil {
		return
	}
	bps, burst := max(bps, 0), protocolGuardRateBurst(bps)
	var old chan struct{}
	withLock(&l.mu, func() {
		doIf(l.bytesPerSecond != bps || l.burst != burst, func() {
			l.bucket.Store(newSingleTokenBucket(bps, int64(burst)))
			old, l.bytesPerSecond, l.burst, l.changed = l.changed, bps, burst, make(chan struct{})
		})
	})
	doIf(old != nil, func() { close(old) })
}
func acquireProtocolGuardRateLimiter(scope string, dir protocolGuardRateDirection, bps int64) *protocolGuardSharedRateLimiter {
	if bps = max(bps, 0); bps <= 0 {
		return nil
	}
	key := protocolGuardRateKey{scope, dir}
	var l *protocolGuardSharedRateLimiter
	withLock(&protocolGuardRateMu, func() {
		if l = protocolGuardRates[key]; l == nil {
			burst := protocolGuardRateBurst(bps)
			l = &protocolGuardSharedRateLimiter{changed: make(chan struct{}), bytesPerSecond: bps, burst: burst}
			l.bucket.Store(newSingleTokenBucket(bps, int64(burst)))
			protocolGuardRates[key] = l
		} else {
			l.setRate(bps)
		}
		l.refs++
	})
	return l
}
func releaseProtocolGuardRateLimiter(scope string, dir protocolGuardRateDirection, l *protocolGuardSharedRateLimiter) {
	if l == nil {
		return
	}
	key, cancel := protocolGuardRateKey{scope, dir}, false
	withLock(&protocolGuardRateMu, func() {
		if protocolGuardRates[key] == l {
			l.refs = max(l.refs-1, 0)
			if cancel = l.refs == 0; cancel {
				delete(protocolGuardRates, key)
			}
		}
	})
	doIf(cancel, func() {
		var ch chan struct{}
		withLock(&l.mu, func() { ch, l.changed = l.changed, nil; l.bucket.Store(nil) })
		doIf(ch != nil, func() { close(ch) })
	})
}
func stopProtocolGuardRateTimer(t *time.Timer) {
	if t != nil && !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
}
func (l *protocolGuardSharedRateLimiter) wait(ctx context.Context, guardChanged <-chan struct{}, bytes int) error {
	if l == nil || bytes <= 0 {
		return nil
	}
	ctx = mapBool(ctx != nil, ctx, context.Background())
	for bytes > 0 {
		b := l.bucket.Load()
		if b == nil {
			return errProtocolGuardRateLimiterChanged
		}
		n := min(bytes, min(protocolGuardRateWaitChunk, int(max(b.burst, 1))))
		delay, reserved := b.reserveWaitAt(netip.Addr{}, monotonicNowNs(), int64(n))
		if reserved && delay <= 0 {
			bytes -= n
			continue
		}
		var limChanged chan struct{}
		withLock(&l.mu, func() { limChanged = l.changed })
		if limChanged == nil {
			return errProtocolGuardRateLimiterChanged
		}
		sleepDur := max(delay, time.Millisecond)
		if !reserved && sleepDur > 50*time.Millisecond {
			sleepDur = 50 * time.Millisecond
		}
		timer := time.NewTimer(sleepDur)
		select {
		case <-timer.C:
			if reserved {
				bytes -= n
			}
		case <-ctx.Done():
			stopProtocolGuardRateTimer(timer)
			return ctx.Err()
		case <-guardChanged:
			stopProtocolGuardRateTimer(timer)
			return errProtocolGuardRateLimiterChanged
		case <-limChanged:
			stopProtocolGuardRateTimer(timer)
		}
	}
	return nil
}

func tlsPrefixPossible(sample []byte) bool {
	n := len(sample)
	if n == 0 {
		return true
	}
	if sample[0] != 0x16 || (n >= 2 && sample[1] != 0x03) || (n >= 3 && (sample[2] < 0x01 || sample[2] > 0x04)) {
		return false
	}
	if n < 5 {
		return true
	}
	recLen := int(binary.BigEndian.Uint16(sample[3:5]))
	if recLen < protocolGuardTLSMinRecordSize || recLen > 18432 {
		return false
	}
	if n < 6 {
		return true
	}
	if sample[5] != 0x01 {
		return false
	}
	if n < 9 {
		return true
	}
	hsLen := int(sample[6])<<16 | int(sample[7])<<8 | int(sample[8])
	if hsLen == 0 || hsLen > 65536 {
		return false
	}
	if hsLen+4 <= recLen {
		return true
	}
	// Multi-record TLS ClientHello prefix (RFC 5246/8446 fragmented across handshake records).
	if (n >= 10 && sample[9] != 0x03) || (n >= 11 && (sample[10] < 0x01 || sample[10] > 0x04)) || (n >= 44 && sample[43] > 32) {
		return false
	}
	rec2 := 5 + recLen
	if rec2+3 <= protocolGuardSampleMaxBytes {
		if n > rec2 && sample[rec2] != 0x16 {
			return false
		}
		if n > rec2+1 && sample[rec2+1] != 0x03 {
			return false
		}
		if n > rec2+2 && (sample[rec2+2] < 0x01 || sample[rec2+2] > 0x04) {
			return false
		}
	}
	return true
}

func httpPrefixPossible(sample []byte) bool {
	if len(sample) == 0 {
		return true
	}
	switch sample[0] {
	case 'G', 'P', 'H', 'D', 'O', 'C', 'T':
	default:
		return false
	}
	if len(sample) < 4 {
		prefixes := [10]string{"GET ", "POST", "PUT ", "HEAD", "DELE", "OPTI", "PATC", "CONN", "TRAC", "PRI "}
		for _, p := range prefixes {
			if p[:len(sample)] == string(sample) {
				return true
			}
		}
		return false
	}
	switch string(sample[:4]) {
	case "PRI ":
		return len(sample) < len(http2Preface) && bytes.HasPrefix(http2Preface, sample)
	case "GET ", "POST", "PUT ", "HEAD", "DELE", "OPTI", "PATC", "CONN", "TRAC":
		limit := min(len(sample), 256)
		return len(sample) < 256 && bytes.Index(sample[:limit], []byte("\r\n")) < 0
	default:
		return false
	}
}

func socks4PrefixPossible(sample []byte) bool {
	if len(sample) < 2 {
		return true
	}
	if sample[1] != 0x01 && sample[1] != 0x02 {
		return false
	}
	if len(sample) < 9 {
		return true
	}
	ue := bytes.IndexByte(sample[8:], 0x00)
	if ue < 0 {
		return len(sample) < protocolGuardSampleMaxBytes
	}
	end := 8 + ue + 1
	if sample[4] == 0 && sample[5] == 0 && sample[6] == 0 && sample[7] != 0 {
		de := bytes.IndexByte(sample[end:], 0x00)
		if de < 0 {
			return len(sample) < protocolGuardSampleMaxBytes
		}
		return de > 0 && len(sample) == end+de+1
	}
	return len(sample) == end
}

func socksPrefixPossible(sample []byte, socksRejected bool) bool {
	if socksRejected {
		return false
	}
	if len(sample) == 0 {
		return true
	}
	if sample[0] == 0x05 {
		if len(sample) < 2 {
			return true
		}
		n := int(sample[1])
		if n <= 0 || n > protocolGuardSOCKS5MaxMethods || len(sample) > 2+n {
			return false
		}
		var set socks5MethodSet
		for _, m := range sample[2:] {
			if m == 0xff || set.has(m) {
				return false
			}
			set.set(m)
		}
		return true
	}
	if sample[0] == 0x04 {
		return socks4PrefixPossible(sample)
	}
	return false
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
	i.blocked = true
	i.clientInspectionDone = true
	i.clientSample = nil
	i.clientDoneFast.Store(true)
	i.socksCandidate.Store(false)
}
func (i *protocolGuardInspection) resetSocksLocked() {
	i.socksVersion = 0
	i.socks5Methods = socks5MethodSet{}
	i.serverLen = 0
	i.socksCandidate.Store(false)
}
func (i *protocolGuardInspection) updateFastpathLocked(sample []byte) {
	if i.blocked || i.clientInspectionDone {
		return
	}
	socksPossible := i.policy.BlockSocks && (i.socksCandidate.Load() || (!i.clientOverflow && socksPrefixPossible(sample, i.socksRejected)))
	if !i.policy.BlockSocks || !socksPossible {
		i.socksRuledOut.Store(true)
	}
	httpPossible := i.policy.BlockHTTP && httpPrefixPossible(sample)
	tlsPossible := i.policy.BlockTLS && tlsPrefixPossible(sample)
	if (!httpPossible && !tlsPossible && !socksPossible) || len(sample) >= protocolGuardSampleMaxBytes {
		i.clientInspectionDone = true
		i.clientSample = nil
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
		if len(chunk) > protocolGuardSampleMaxBytes {
			i.clientOverflow = true
		}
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
	case (p == protoSocks4 || p == protoSocks5) && i.policy.BlockSocks:
		if !i.socksRejected && !i.clientOverflow {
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
			i.socks5Methods = m
			i.serverLen = 0
			i.socksCandidate.Store(true)
			return "", false
		}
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
		n := copy(i.serverBuf[i.serverLen:], chunk[:min(rem, len(chunk))])
		i.serverLen += uint8(n)
	}
	srv := i.serverBuf[:i.serverLen]
	if i.socksVersion == 0x05 {
		if len(srv) < 2 {
			return "", false
		}
		if m := srv[1]; srv[0] == 0x05 && (m == 0xff || i.socks5Methods.has(m)) {
			i.markBlockedLocked()
			return "socks", true
		}
	} else if i.socksVersion == 0x04 {
		if len(srv) < 8 {
			return "", false
		}
		if st := srv[1]; (srv[0] == 0x00 || srv[0] == 0x04) && st >= 0x5a && st <= 0x5d {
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
func (s *protocolGuardServer) rateWaitState(dir protocolGuardRateDirection) (*protocolGuardSharedRateLimiter, <-chan struct{}) {
	if s == nil {
		return nil, nil
	}
	s.rateMu.RLock()
	defer s.rateMu.RUnlock()
	return s.rates[dir], s.rateChanged
}
func (s *protocolGuardServer) waitRate(ctx context.Context, dir protocolGuardRateDirection, bytes int) error {
	if s == nil || bytes <= 0 || !s.hasRate[dir].Load() {
		return nil
	}
	ctx = mapBool(ctx != nil, ctx, mapBool(s.ctx != nil, s.ctx, context.Background()))
	for bytes > 0 {
		n := min(bytes, protocolGuardRateWaitChunk)
		for {
			if s.ctx != nil && s.ctx.Err() != nil {
				return s.ctx.Err()
			}
			lim, ch := s.rateWaitState(dir)
			if lim == nil {
				return nil
			}
			if err := lim.wait(ctx, ch, n); err == nil {
				break
			} else if ctx.Err() != nil {
				return ctx.Err()
			} else if s.ctx != nil && s.ctx.Err() != nil {
				return s.ctx.Err()
			} else if !errors.Is(err, errProtocolGuardRateLimiterChanged) {
				return err
			}
		}
		bytes -= n
	}
	return nil
}

func guardID(r guardRule) string { return strconv.Itoa(r.RuleID) + ":" + strconv.Itoa(r.ListenPort) }
func guardRoutingSignature(r guardRule) string {
	var backups strings.Builder
	for _, b := range r.BackupTargets {
		fmt.Fprintf(&backups, "|%s:%d", strings.Trim(strings.TrimSpace(b.TargetIP), "[]"), b.TargetPort)
	}
	return fmt.Sprintf("%d|%d|%d|%s|%s|%d|%d|%s|%s|%v|%v|%v|%v|%v|%d|%s|%s|%s|%d|%s|%s%s",
		r.RuleID, r.TunnelID, r.ListenPort, strings.Trim(strings.TrimSpace(r.BindAddress), "[]"),
		r.TargetIP, r.TargetPort, r.BackendPort, strings.TrimSpace(r.BackendForwardType),
		normalizeRuntimeProtocol(r.Protocol), r.Policy.BlockHTTP, r.Policy.BlockSocks, r.Policy.BlockTLS,
		r.ProxyProtocolReceive, r.ProxyProtocolSend, normalizeProxyProtocolVersion(r.ProxyProtocolVersion),
		strings.TrimSpace(r.EngineMode), strings.TrimSpace(r.SockhashMapPath), strings.TrimSpace(r.SockMetaMapPath),
		r.MarkValue, strings.TrimSpace(r.InterfaceName), strings.TrimSpace(r.Balance), backups.String())
}
func guardTCPEnabled(r guardRule) bool { return normalizeRuntimeProtocol(r.Protocol) != "udp" }
func guardUDPEnabled(r guardRule) bool { return normalizeRuntimeProtocol(r.Protocol) != "tcp" }
func isValidGuardRule(r guardRule) bool {
	return r.RuleID > 0 && r.ListenPort > 0 && r.TargetIP != "" && r.TargetPort > 0
}
func isChannelClosed(ch <-chan struct{}) bool {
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
	h := strings.Trim(strings.TrimSpace(r.TargetIP), "[]")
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
	srv := protocolGuards[guardID(guardRule{RuleID: state.RuleID, ListenPort: port})]
	protocolGuardMu.Unlock()
	if srv == nil || isChannelClosed(srv.done) {
		return false
	}
	exp := guardRule{Protocol: state.Protocol}
	return (!guardTCPEnabled(exp) || srv.tcpLn != nil) && (!guardUDPEnabled(exp) || srv.udpConn != nil) && protocolGuardBackendReady(srv.rule, r)
}

type protocolGuardSyncWaiter struct{ cancel, started, done chan struct{} }

var protocolGuardSyncWaiterCurrent = &protocolGuardSyncWaiter{make(chan struct{}), make(chan struct{}), make(chan struct{})}

func advanceProtocolGuardSyncWaiter() *protocolGuardSyncWaiter {
	next, prev := &protocolGuardSyncWaiter{make(chan struct{}), make(chan struct{}), make(chan struct{})}, (*protocolGuardSyncWaiter)(nil)
	withLock(&protocolGuardSyncWaitMu, func() { prev, protocolGuardSyncWaiterCurrent = protocolGuardSyncWaiterCurrent, next })
	doIf(prev != nil, func() { close(prev.cancel) })
	return next
}
func syncProtocolGuards(cfg Config, rules []guardRule) {
	protocolGuardSyncGeneration.Add(1)
	w := advanceProtocolGuardSyncWaiter()
	close(w.started)
	defer close(w.done)
	withLock(&protocolGuardSyncMu, func() { syncProtocolGuardsLocked(cfg, rules) })
}
func stopProtocolGuardsMatching(match func(guardRule) bool) []guardRule {
	var ids []string
	withLock(&protocolGuardMu, func() {
		for id, srv := range protocolGuards {
			ids = appendIf(ids, srv != nil && match(srv.rule), id)
		}
	})
	out := make([]guardRule, 0, len(ids))
	each(ids, func(id string) {
		if r, ok := stopProtocolGuard(id); ok {
			out = append(out, r)
		}
	})
	return out
}
func stopProtocolGuardsBlockingPort(port int, protocol string) {
	doIf(port > 0, func() {
		m := func(r guardRule) bool { return r.ListenPort == port && runtimeProtocolsOverlap(r.Protocol, protocol) }
		rustDataplane.stopGuardsMatching(m)
		stopProtocolGuardsMatching(m)
	})
}
func cleanupStoppedGuardBackendRule(stopped guardRule, activeBackends map[string]bool) {
	bp, bt := stopped.BackendPort, strings.ToLower(strings.TrimSpace(stopped.BackendForwardType))
	doIf(bp > 0 && bp != stopped.ListenPort && (bt == "realm" || bt == "socat") && !activeBackends[fmt.Sprintf("%s:%d", bt, bp)] && !hasDesiredRunningRuleOnPort(bp), func() {
		cleanupManagedRuleProtocol(bt, bp, "both")
	})
}
func activeGuardBackends(rules []guardRule) map[string]bool {
	out := map[string]bool{}
	each(rules, func(r guardRule) {
		if bt := strings.ToLower(strings.TrimSpace(r.BackendForwardType)); isValidGuardRule(r) && !protocolGuardTargetsOwnListener(r) && r.BackendPort > 0 && bt != "" {
			out[fmt.Sprintf("%s:%d", bt, r.BackendPort)] = true
		}
	})
	return out
}
func stopObsoleteProtocolGuardsBeforeActions(rules []guardRule, actions []action) {
	wanted, wantedJFPortProto, activeBackends, nonGuarded := map[string]bool{}, map[int]string{}, activeGuardBackends(rules), map[int]string{}
	each(rules, func(r guardRule) {
		if isValidGuardRule(r) && !protocolGuardTargetsOwnListener(r) {
			wanted[guardID(r)] = true
			if strings.EqualFold(strings.TrimSpace(r.EngineMode), "justforward_sockmap") && r.ListenPort > 0 {
				p := normalizeRuntimeProtocol(r.Protocol)
				wantedJFPortProto[r.ListenPort] = mapBool(wantedJFPortProto[r.ListenPort] != "" && wantedJFPortProto[r.ListenPort] != p, "both", p)
			}
		}
	})
	each(actions, func(a action) {
		if strings.TrimSpace(a.Op) == "apply" && a.SourcePort > 0 && strings.TrimSpace(a.ForwardType) != "guard" && !isGuardedBackendAction(a) {
			// A JustForward rule in sockmap mode pairs its eBPF UDP/EDT action with a companion
			// justforward_sockmap guard on the same listen port; never treat it as a competing listener.
			if isJustForwardSockmapAction(a) {
				if jp, ok := wantedJFPortProto[a.SourcePort]; ok {
					ap := normalizeRuntimeProtocol(a.Protocol)
					if ap == jp || jp == "both" {
						return
					}
					if ap == "both" {
						nonGuarded[a.SourcePort] = mapBool(jp == "tcp", "udp", "tcp")
						return
					}
				}
			}
			p := normalizeRuntimeProtocol(a.Protocol)
			nonGuarded[a.SourcePort] = mapBool(nonGuarded[a.SourcePort] != "" && nonGuarded[a.SourcePort] != p, "both", p)
		}
	})
	shouldStop := func(r guardRule) bool {
		p, ok := nonGuarded[r.ListenPort]
		return !wanted[guardID(r)] || (ok && runtimeProtocolsOverlap(r.Protocol, p))
	}
	each(append(rustDataplane.stopGuardsMatching(shouldStop), stopProtocolGuardsMatching(shouldStop)...), func(s guardRule) {
		cleanupStoppedGuardBackendRule(s, activeBackends)
	})
}
func syncProtocolGuardsAfterActions(cfg Config, rules []guardRule, completed []<-chan struct{}) *protocolGuardSyncWaiter {
	gen, w, rules := protocolGuardSyncGeneration.Add(1), advanceProtocolGuardSyncWaiter(), slices.Clone(rules)
	run := func() {
		withLock(&protocolGuardSyncMu, func() {
			doIf(protocolGuardSyncGeneration.Load() == gen, func() { syncProtocolGuardsLocked(cfg, rules) })
		})
	}
	if len(completed) == 0 {
		run()
		close(w.started)
		close(w.done)
		return w
	}
	waits := slices.Clone(completed)
	go func() {
		close(w.started)
		defer close(w.done)
		for _, done := range waits {
			if done != nil {
				select {
				case <-done:
				case <-w.cancel:
					return
				}
			}
		}
		doIf(!isChannelClosed(w.cancel), run)
	}()
	return w
}
func syncProtocolGuardsLocked(cfg Config, rules []guardRule) {
	activeBackends, readiness := activeGuardBackends(rules), readLocalRuntimeReadinessCached()
	clean := func(s guardRule) { cleanupStoppedGuardBackendRule(s, activeBackends) }
	stopAndClean := func(id string) {
		if s, ok := stopProtocolGuard(id); ok {
			clean(s)
		}
	}
	if rustDataplane.isEnabled() {
		activeRust := map[string]guardRule{}
		each(rustDataplane.activeGuardRules(), func(r guardRule) { activeRust[guardID(r)] = r })
		ready := make([]guardRule, 0, len(rules))
		each(rules, func(r guardRule) {
			ex, hasActive := activeRust[guardID(r)]
			keepRunning := hasActive && guardRoutingSignature(ex) == guardRoutingSignature(r)
			ready = appendIf(ready, isValidGuardRule(r) && !protocolGuardTargetsOwnListener(r) && (keepRunning || protocolGuardBackendReady(r, &readiness)), r)
		})
		if stopped, err := rustDataplane.syncGuards(cfg, ready, rules); err == nil {
			each(stopped, clean)
			reconcileHostFirewallPortsIfChanged()
			return
		} else if rustDataplane.live() {
			// Keep the healthy live Rust dataplane running (preserving all active connections)
			// when a single-rule apply or transient RPC error occurs instead of killing it.
			logf("rust dataplane sync error while live (%v); keeping existing Rust guards active for next retry", err)
			return
		} else {
			logf("rust dataplane sync failed (%v); falling back to Go protocol guard", err)
			rustDataplane.disableAndFallback()
		}
	}
	wanted, valid := map[string]string{}, make([]guardRule, 0, len(rules))
	each(rules, func(r guardRule) {
		doIf(isValidGuardRule(r) && !protocolGuardTargetsOwnListener(r), func() { wanted[guardID(r)], valid = guardRoutingSignature(r), append(valid, r) })
	})
	each(stopProtocolGuardsMatching(func(r guardRule) bool { _, ok := wanted[guardID(r)]; return !ok }), clean)
	var toStart []guardRule
	for _, r := range valid {
		id := guardID(r)
		var ex *protocolGuardServer
		withLock(&protocolGuardMu, func() { ex = protocolGuards[id] })
		if ex != nil && guardRoutingSignature(ex.rule) == wanted[id] {
			ex.updateRateLimits(r)
			continue
		}
		if !protocolGuardBackendReady(r, &readiness) {
			doIf(ex != nil && (ex.rule.BackendPort != r.BackendPort || !strings.EqualFold(strings.TrimSpace(ex.rule.BackendForwardType), strings.TrimSpace(r.BackendForwardType)) || !protocolGuardBackendReady(ex.rule, &readiness)), func() { stopAndClean(id) })
			continue
		}
		doIf(ex != nil, func() { stopAndClean(id) })
		toStart = append(toStart, r)
	}
	doIf(len(toStart) > 0, func() {
		each(stopProtocolGuardsMatching(func(r guardRule) bool {
			if sig, ok := wanted[guardID(r)]; ok && guardRoutingSignature(r) == sig {
				return false
			}
			return slices.ContainsFunc(toStart, func(n guardRule) bool {
				return r.ListenPort == n.ListenPort && runtimeProtocolsOverlap(r.Protocol, n.Protocol)
			})
		}), clean)
	})
	each(toStart, func(r guardRule) { startProtocolGuard(cfg, r) })
	reconcileHostFirewallPortsIfChanged()
}
func prepareProtocolGuardPort(rule guardRule) {
	if rule.ListenPort <= 0 {
		return
	}
	if mapBool(rule.BackendPort > 0, rule.BackendPort, rule.TargetPort) != rule.ListenPort {
		cleanupGostRuntimeIfPortBusy(rule.ListenPort, rule.Protocol)
	}
	if strings.EqualFold(strings.TrimSpace(rule.EngineMode), "justforward_sockmap") {
		// Preserve companion JustForward eBPF UDP rules and EDT rate-limit map entries on this rule/port.
		removeIptablesForwardForPort(rule.RuleID, rule.ListenPort, rule.Protocol)
		removeNftablesForwardForPort(rule.RuleID, rule.ListenPort, rule.Protocol)
		removeRealmForward(rule.ListenPort, rule.Protocol, false)
		removeSocatForward(rule.ListenPort, rule.Protocol, false)
		reclaimOrphanedPortProcesses(rule.ListenPort, rule.Protocol, "prepare-jf-sockmap:"+strconv.Itoa(rule.ListenPort))
		return
	}
	cleanupNonGostBackendsForPort(rule.RuleID, rule.ListenPort, rule.Protocol)
}
func startProtocolGuard(cfg Config, rule guardRule) {
	closed := false
	withLock(&protocolGuardMu, func() { closed = protocolGuardsClosed || agentShuttingDown.Load() })
	if closed {
		return
	}
	prepareProtocolGuardPort(rule)
	s, addr := newProtocolGuardServer(rule), net.JoinHostPort(strings.Trim(strings.TrimSpace(rule.BindAddress), "[]"), strconv.Itoa(rule.ListenPort))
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
	withLock(&protocolGuardMu, func() {
		if (s.tcpLn != nil || s.udpConn != nil) && !protocolGuardsClosed && !agentShuttingDown.Load() {
			protocolGuards[guardID(rule)], ok = s, true
		}
	})
	if !ok {
		s.close()
		return
	}
	doIf(s.tcpLn != nil, func() {
		go acceptWithRetry(s.tcpLn, s.done, func(d time.Duration, err error) {
			logRateLimited(fmt.Sprintf("protocol-guard-tcp-accept:%d", s.rule.RuleID), agentReportLogInterval, "protocol guard accept error rule=%d (retry %v): %v", s.rule.RuleID, d, err)
		}, func(c net.Conn) { s.handleConn(cfg, c) })
	})
	doIf(s.udpConn != nil, func() { go s.serveUDP() })
}
func stopProtocolGuard(id string) (guardRule, bool) {
	var s *protocolGuardServer
	withLock(&protocolGuardMu, func() { s = protocolGuards[id]; delete(protocolGuards, id) })
	if s == nil {
		return guardRule{}, false
	}
	s.close()
	return s.rule, true
}
func (s *protocolGuardServer) close() {
	s.doneOnce.Do(func() {
		doIf(s.done != nil, func() { close(s.done) })
		doIf(s.cancel != nil, s.cancel)
		doIf(s.tcpLn != nil, func() { _ = s.tcpLn.Close() })
		doIf(s.udpConn != nil, func() { _ = s.udpConn.Close() })
		var scope string
		var rates [2]*protocolGuardSharedRateLimiter
		var ch chan struct{}
		withLock(&s.rateMu, func() {
			scope, rates, ch = s.rateScope, s.rates, s.rateChanged
			s.closed, s.rateScope, s.rates, s.rateChanged = true, "", [2]*protocolGuardSharedRateLimiter{}, nil
			s.hasRate[protocolGuardRateIn].Store(false)
			s.hasRate[protocolGuardRateOut].Store(false)
		})
		doIf(ch != nil, func() { close(ch) })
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
func (s *protocolGuardServer) handleConn(cfg Config, client net.Conn) {
	s.trafficConns.Add(1)
	connCtx, cancel := context.WithCancel(mapBool(s.ctx != nil, s.ctx, context.Background()))
	defer cancel()
	defer client.Close()
	defer context.AfterFunc(connCtx, func() { _ = client.Close() })()
	proxyInfo, first := proxyProtocolInfoFromConn(client), []byte(nil)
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
		remBudget := time.Until(proxyDeadline)
		if remBudget <= 0 {
			remBudget = time.Nanosecond
		}
		parsed, rem, ok, perr := consumeProxyProtocolFromConn(client, first, remBudget)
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
	target, err := dialCtx(connCtx, "tcp", net.JoinHostPort(s.rule.TargetIP, strconv.Itoa(s.rule.TargetPort)))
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
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	errCh := make(chan error, 2)
	var (
		canFastClient func() bool
		inspectClient func([]byte) (string, bool)
		canFastServer func() bool
		inspectServer func([]byte) (string, bool)
	)
	if insp != nil {
		canFastClient = insp.canPromoteClientFastpath
		inspectClient = insp.inspectClient
		canFastServer = insp.canPromoteServerFastpath
		inspectServer = insp.inspectServer
	}
	go func() {
		err := s.copyTCPWithGuard(connCtx, cfg, client, target, &s.trafficIn, protocolGuardRateIn, canFastClient, inspectClient, &lastActive)
		if err == nil || errors.Is(err, io.EOF) {
			if cw, ok := target.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}
		errCh <- err
	}()
	go func() {
		err := s.copyTCPWithGuard(connCtx, cfg, target, client, &s.trafficOut, protocolGuardRateOut, canFastServer, inspectServer, &lastActive)
		if err == nil || errors.Is(err, io.EOF) {
			if cw, ok := client.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}
		errCh <- err
	}()
	firstErr := <-errCh
	if firstErr != nil && !errors.Is(firstErr, io.EOF) {
		cancel()
		_, _ = client.Close(), target.Close()
		<-errCh
		return
	}
	idleDrainTimeout := 60 * time.Second
	if ov := failoverHalfCloseDrainTimeoutOverride.Load(); ov > 0 {
		idleDrainTimeout = time.Duration(ov)
	}
	lastActive.Store(time.Now().UnixNano())
	drainTimer := time.NewTimer(idleDrainTimeout)
	defer stopProtocolGuardRateTimer(drainTimer)
	for {
		select {
		case <-errCh:
			return
		case <-connCtx.Done():
			_, _ = client.Close(), target.Close()
			<-errCh
			return
		case <-drainTimer.C:
			idle := time.Since(time.Unix(0, lastActive.Load()))
			if idle < idleDrainTimeout {
				drainTimer.Reset(idleDrainTimeout - idle)
				continue
			}
			cancel()
			_, _ = client.Close(), target.Close()
			<-errCh
			return
		}
	}
}

const agentLastActiveStepNs = int64(250 * time.Millisecond)

func touchLastActiveCoalesced(lastActive *atomic.Int64, lastUpdateNs *int64) {
	if lastActive == nil {
		return
	}
	step := agentLastActiveStepNs
	if ov := failoverHalfCloseDrainTimeoutOverride.Load(); ov > 0 && ov/4 < step {
		step = max(ov/4, int64(time.Millisecond))
	}
	if nowNs := time.Now().UnixNano(); nowNs-*lastUpdateNs >= step {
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
		if sOK && dOK && (canFast == nil || canFast()) {
			if ctx != nil && ctx.Err() != nil {
				return ctx.Err()
			}
			if !spliceFallback {
				if buf != nil {
					putAgentByteBuffer(buf)
					buf = nil
				}
				handled, sErr := spliceTCPConnHalfWithOptions(dstTCP, srcTCP, doneCh, lastActive, agentSpliceOptions{
					onBytes: func(n int64) {
						if n > 0 {
							counter.Add(uint64(n))
						}
					},
					hasPace: func() bool {
						return s.hasRateLimit(dir)
					},
					waitPace: func(n int64) error {
						return s.waitRate(ctx, dir, int(n))
					},
				})
				if handled {
					if sErr == nil && ctx != nil && ctx.Err() != nil {
						return ctx.Err()
					}
					return sErr
				}
				spliceFallback = true
			}
			for {
				if ctx != nil && ctx.Err() != nil {
					return ctx.Err()
				}
				if s.hasRateLimit(dir) {
					break
				}
				if buf != nil {
					putAgentByteBuffer(buf)
					buf = nil
				}
				n, err := io.Copy(dstTCP, io.LimitReader(srcTCP, 256<<10))
				if n > 0 {
					counter.Add(uint64(n))
					touchLastActiveCoalesced(lastActive, &lastActiveUpdateNs)
				}
				if err != nil || n < 256<<10 {
					return err
				}
			}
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

type protocolGuardUDPSession struct {
	target net.Conn
	lastNs atomic.Int64
}

func (s *protocolGuardServer) serveUDP() {
	sessions := map[string]*protocolGuardUDPSession{}
	var mu sync.Mutex
	closeAll := func() {
		var toClose []net.Conn
		withLock(&mu, func() {
			if len(sessions) > 0 {
				toClose = make([]net.Conn, 0, len(sessions))
				for k, sess := range sessions {
					toClose = append(toClose, sess.target)
					delete(sessions, k)
				}
				sessions = map[string]*protocolGuardUDPSession{}
			}
		})
		for _, c := range toClose {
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
				nowNs := now.UnixNano()
				var expired []net.Conn
				withLock(&mu, func() {
					hadSessions := len(sessions) > 0
					for k, sess := range sessions {
						if nowNs-sess.lastNs.Load() > idleNs {
							expired = append(expired, sess.target)
							delete(sessions, k)
						}
					}
					if hadSessions && len(sessions) == 0 {
						sessions = map[string]*protocolGuardUDPSession{}
					}
				})
				for _, c := range expired {
					_ = c.Close()
				}
			}
		}
	}()
	buf := getAgentByteBuffer(65535)
	defer putAgentByteBuffer(buf)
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
		var target, redundant, evicted net.Conn
		key := udpReplySessionKey(clientAddr)
		mu.Lock()
		sess := sessions[key]
		if sess == nil {
			mu.Unlock()
			dialFn := mapBool(s.udpDialContext != nil, s.udpDialContext, (&net.Dialer{Timeout: 5 * time.Second}).DialContext)
			dialed, derr := dialFn(mapBool(s.ctx != nil, s.ctx, context.Background()), "udp", net.JoinHostPort(s.rule.TargetIP, strconv.Itoa(s.rule.TargetPort)))
			if derr != nil {
				if isChannelClosed(s.done) {
					return
				}
				continue
			}
			mu.Lock()
			if isChannelClosed(s.done) {
				mu.Unlock()
				_ = dialed.Close()
				return
			}
			if ex := sessions[key]; ex != nil {
				sess, redundant = ex, dialed
			} else {
				if len(sessions) >= protocolGuardUDPMaxSessions {
					var oldKey string
					var oldSess *protocolGuardUDPSession
					var oldNs int64
					for k, candidate := range sessions {
						candNs := candidate.lastNs.Load()
						if oldSess == nil || candNs < oldNs {
							oldKey, oldSess, oldNs = k, candidate, candNs
						}
					}
					if oldSess != nil {
						delete(sessions, oldKey)
						evicted = oldSess.target
					}
				}
				sess = &protocolGuardUDPSession{target: dialed}
				sess.lastNs.Store(time.Now().UnixNano())
				s.trafficConns.Add(1)
				sessions[key] = sess
				go func(k string, ca net.Addr, activeSess *protocolGuardUDPSession) {
					t := activeSess.target
					rb := getAgentByteBuffer(65535)
					defer putAgentByteBuffer(rb)
					transientErrs := 0
					for {
						_ = t.SetReadDeadline(time.Now().Add(protocolGuardUDPIdleTimeout))
						rn, rerr := t.Read(rb)
						if rerr != nil {
							var ne net.Error
							if !isChannelClosed(s.done) && errors.As(rerr, &ne) && ne.Timeout() {
								if time.Now().UnixNano()-activeSess.lastNs.Load() <= int64(protocolGuardUDPIdleTimeout) {
									continue
								}
							}
							if !isChannelClosed(s.done) && !errors.Is(rerr, net.ErrClosed) && isTransientUDPError(rerr) {
								transientErrs++
								if transientErrs <= 5 {
									continue
								}
							}
							break
						}
						transientErrs = 0
						if rn > 0 {
							if s.waitRate(s.ctx, protocolGuardRateOut, rn) != nil {
								break
							}
							w, werr := s.udpConn.WriteTo(rb[:rn], ca)
							if w > 0 {
								s.trafficOut.Add(uint64(w))
							}
							if werr != nil && !isTransientUDPError(werr) {
								break
							}
						}
						activeSess.lastNs.Store(time.Now().UnixNano())
					}
					withLock(&mu, func() {
						if sessions[k] == activeSess {
							delete(sessions, k)
						}
					})
					_ = t.Close()
				}(key, clientAddr, sess)
			}
		}
		sess.lastNs.Store(time.Now().UnixNano())
		target = sess.target
		mu.Unlock()
		if redundant != nil {
			_ = redundant.Close()
		}
		if evicted != nil {
			_ = evicted.Close()
		}
		w, werr := target.Write(pkt)
		if w > 0 {
			s.trafficIn.Add(uint64(w))
		}
		if werr != nil && !isTransientUDPError(werr) {
			withLock(&mu, func() {
				if sessions[key] == sess {
					delete(sessions, key)
				}
			})
			_ = target.Close()
		}
	}
}

func isTransientUDPError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EAGAIN) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection refused") || strings.Contains(msg, "no buffer space") || strings.Contains(msg, "host is unreachable") || strings.Contains(msg, "network is unreachable")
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
	maxK = mapBool(maxK > 0, maxK, qSize*4)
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
						withLock(&r.mu, func() {
							doIf(r.states[ev.key] != nil, func() { r.states[ev.key].pending, r.states[ev.key].last = false, time.Now() })
						})
					}()
					doIf(r.report != nil, func() { r.report(ev.cfg, ev.rule, ev.proto) })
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
		doIf(st != nil && !st.pending && !st.last.IsZero() && (r.cooldown <= 0 || !now.Before(st.last.Add(r.cooldown))), func() { delete(r.states, k) })
	}
	st := r.states[key]
	if st != nil && (st.pending || (r.cooldown > 0 && now.Before(st.last.Add(r.cooldown)))) {
		return false
	}
	if st == nil {
		if len(r.states) >= r.maxKeys {
			oldK, oldT := "", time.Time{}
			for k, v := range r.states {
				doIf(v != nil && !v.pending && (oldK == "" || v.last.Before(oldT)), func() { oldK, oldT = k, v.last })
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
	doIf(r != nil, func() {
		r.closeOnce.Do(func() { withLock(&r.mu, func() { r.closed = true }); close(r.stop); <-r.done })
	})
}

var protocolBlockReports = newProtocolBlockReporter(protocolBlockReportQueueSize, protocolBlockReportCooldown, protocolBlockReportStateMaxKeys, func(cfg Config, rule guardRule, proto string) {
	if err := post(cfg, "/api/agent/protocol-block", map[string]any{"ruleId": rule.RuleID, "tunnelId": rule.TunnelID, "sourcePort": rule.ListenPort, "protocol": proto}, &map[string]any{}); err != nil {
		logAgentCommError("protocol-block", err)
	}
})

func enqueueProtocolBlockReport(cfg Config, rule guardRule, proto string) {
	_ = protocolBlockReports.enqueue(cfg, rule, proto)
}

// PROXY Protocol v1 & v2.
type proxyProtocolInfo struct {
	SourceIP, DestIP     string
	SourcePort, DestPort int
}

var proxyProtocolV2Signature = []byte{0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a}

func normalizeProxyProtocolVersion(v int) int { return mapBool(v == 2, 2, 1) }
func proxyProtocolInfoFromConn(c net.Conn) (info proxyProtocolInfo) {
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		info.SourceIP, info.SourcePort = a.IP.String(), a.Port
	}
	if a, ok := c.LocalAddr().(*net.TCPAddr); ok {
		info.DestIP, info.DestPort = a.IP.String(), a.Port
	}
	return info
}
func consumeProxyProtocolV1(data []byte) (proxyProtocolInfo, []byte, bool, error) {
	if !bytes.HasPrefix(data, []byte("PROXY ")) {
		return proxyProtocolInfo{}, data, false, nil
	}
	end := bytes.Index(data, []byte("\r\n"))
	if end < 0 {
		return proxyProtocolInfo{}, nil, false, errors.New("incomplete proxy protocol header")
	}
	p := strings.Fields(string(data[:end]))
	if len(p) < 2 || p[0] != "PROXY" {
		return proxyProtocolInfo{}, nil, false, errors.New("invalid proxy protocol header")
	}
	if p[1] == "UNKNOWN" {
		return proxyProtocolInfo{}, data[end+2:], true, nil
	}
	if len(p) != 6 || (p[1] != "TCP4" && p[1] != "TCP6") {
		return proxyProtocolInfo{}, nil, false, errors.New("unsupported proxy protocol header")
	}
	sp, e1 := strconv.Atoi(p[4])
	dp, e2 := strconv.Atoi(p[5])
	if e1 != nil || sp < 0 || sp > 65535 || e2 != nil || dp < 0 || dp > 65535 {
		return proxyProtocolInfo{}, nil, false, errors.New("invalid proxy protocol port")
	}
	return proxyProtocolInfo{p[2], p[3], sp, dp}, data[end+2:], true, nil
}
func consumeProxyProtocolV2(data []byte) (proxyProtocolInfo, []byte, bool, error) {
	if !bytes.HasPrefix(data, proxyProtocolV2Signature) {
		return proxyProtocolInfo{}, data, false, nil
	}
	if len(data) < 16 || data[12]>>4 != 0x2 {
		return proxyProtocolInfo{}, nil, false, errors.New("invalid or incomplete proxy protocol v2 header")
	}
	cmd, fam, n := data[12]&0x0f, data[13], int(binary.BigEndian.Uint16(data[14:16]))
	if n > protocolGuardMaxProxyV2PayloadBytes {
		return proxyProtocolInfo{}, nil, false, errors.New("oversized proxy protocol v2 payload")
	}
	if len(data) < 16+n {
		return proxyProtocolInfo{}, nil, false, errors.New("incomplete proxy protocol v2 payload")
	}
	pl, rem := data[16:16+n], data[16+n:]
	if cmd == 0x0 || (cmd == 0x1 && fam == 0x00) {
		return proxyProtocolInfo{}, rem, true, nil
	}
	if cmd != 0x1 {
		return proxyProtocolInfo{}, nil, false, errors.New("unsupported proxy protocol v2 command")
	}
	addrLen := mapBool(fam == 0x11, 4, mapBool(fam == 0x21, 16, 0))
	if addrLen == 0 || len(pl) < addrLen*2+4 {
		return proxyProtocolInfo{}, nil, false, errors.New("unsupported or invalid proxy v2 payload")
	}
	return proxyProtocolInfo{
		net.IP(pl[:addrLen]).String(), net.IP(pl[addrLen : addrLen*2]).String(),
		int(binary.BigEndian.Uint16(pl[addrLen*2 : addrLen*2+2])), int(binary.BigEndian.Uint16(pl[addrLen*2+2 : addrLen*2+4])),
	}, rem, true, nil
}
func consumeProxyProtocol(data []byte) (proxyProtocolInfo, []byte, bool, error) {
	if bytes.HasPrefix(data, []byte("PROXY ")) {
		return consumeProxyProtocolV1(data)
	}
	if bytes.HasPrefix(data, proxyProtocolV2Signature) {
		return consumeProxyProtocolV2(data)
	}
	if len(data) > 0 && len(data) < len(proxyProtocolV2Signature) && bytes.HasPrefix(proxyProtocolV2Signature, data) {
		return proxyProtocolInfo{}, nil, false, errors.New("incomplete proxy protocol v2 header")
	}
	return proxyProtocolInfo{}, data, false, nil
}
func consumeProxyProtocolFromConn(conn net.Conn, data []byte, timeout time.Duration) (proxyProtocolInfo, []byte, bool, error) {
	buf := slices.Clone(data)
	if len(buf) == 0 {
		return consumeProxyProtocol(buf)
	}
	dl := mapBool(timeout > 0, time.Now().Add(timeout), time.Time{})
	readMore := func(limit int) ([]byte, error) {
		if limit <= 0 {
			return nil, nil
		}
		if !dl.IsZero() {
			_ = conn.SetReadDeadline(dl)
			defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
		}
		tmp := make([]byte, limit)
		n, err := conn.Read(tmp)
		return tmp[:n], err
	}
	isPfx := func(b, sig []byte) bool { return bytes.HasPrefix(b, sig) || bytes.HasPrefix(sig, b) }
	v1Sig := []byte("PROXY ")
	if isPfx(buf, v1Sig) {
		for len(buf) > 0 && len(buf) < 108 && isPfx(buf, v1Sig) && bytes.Index(buf, []byte("\r\n")) < 0 {
			more, err := readMore(108 - len(buf))
			buf = append(buf, more...)
			if err != nil {
				if bytes.HasPrefix(buf, v1Sig) && bytes.Index(buf, []byte("\r\n")) < 0 {
					return proxyProtocolInfo{}, nil, false, err
				}
				if !bytes.HasPrefix(buf, v1Sig) && isPfx(buf, v1Sig) {
					return proxyProtocolInfo{}, nil, false, err
				}
				break
			}
			if len(more) == 0 {
				break
			}
		}
		return consumeProxyProtocolV1(buf)
	}
	if isPfx(buf, proxyProtocolV2Signature) {
		readUntil := func(target int, checkHeader bool, msg string) error {
			for len(buf) < target {
				if checkHeader && len(buf) >= 13 && bytes.HasPrefix(buf, proxyProtocolV2Signature) {
					vc := buf[12]
					cmd := vc & 0x0f
					if vc>>4 != 0x2 || cmd > 0x1 {
						return nil
					}
					if len(buf) >= 14 && cmd == 0x1 && buf[13] != 0x00 && buf[13] != 0x11 && buf[13] != 0x21 {
						return nil
					}
				}
				more, err := readMore(target - len(buf))
				buf = append(buf, more...)
				if (checkHeader && !isPfx(buf, proxyProtocolV2Signature)) || (len(buf) >= target && errors.Is(err, io.EOF)) {
					return nil
				}
				if err != nil || len(more) == 0 {
					return mapBool(err != nil, err, errors.New(msg))
				}
			}
			return nil
		}
		if err := readUntil(16, true, "incomplete proxy protocol v2 header"); err != nil {
			return proxyProtocolInfo{}, nil, false, err
		}
		if len(buf) >= 16 && bytes.HasPrefix(buf, proxyProtocolV2Signature) {
			vc := buf[12]
			cmd, fam, plen := vc&0x0f, buf[13], int(binary.BigEndian.Uint16(buf[14:16]))
			if vc>>4 == 0x2 && cmd <= 0x1 {
				if plen > protocolGuardMaxProxyV2PayloadBytes {
					return proxyProtocolInfo{}, nil, false, errors.New("oversized proxy protocol v2 payload")
				}
				validLen := cmd == 0x0 || fam == 0x00 || (fam == 0x11 && plen >= 12) || (fam == 0x21 && plen >= 36)
				if validLen {
					if err := readUntil(16+plen, false, "incomplete proxy protocol v2 payload"); err != nil {
						return proxyProtocolInfo{}, nil, false, err
					}
				}
			}
		}
	}
	return consumeProxyProtocol(buf)
}
func buildProxyProtocol(version int, info proxyProtocolInfo, fbSrc, tgtLocal, tgtRemote net.Addr) []byte {
	sIP, dIP, sPort, dPort := strings.TrimSpace(info.SourceIP), strings.TrimSpace(info.DestIP), info.SourcePort, info.DestPort
	fillAddr := func(addr net.Addr, ip *string, port *int) {
		if a, ok := addr.(*net.TCPAddr); ok {
			if *ip == "" {
				*ip, *port = a.IP.String(), a.Port
			} else if port != nil && *port <= 0 {
				*port = a.Port
			}
		}
	}
	fillAddr(fbSrc, &sIP, &sPort)
	fillAddr(tgtRemote, &dIP, &dPort)
	if a, ok := tgtLocal.(*net.TCPAddr); dIP == "" && ok {
		dIP = a.IP.String()
	}
	src, dst, isV2 := net.ParseIP(sIP), net.ParseIP(dIP), normalizeProxyProtocolVersion(version) == 2
	v2Frame := func(cmd, fam byte, s, d []byte) []byte {
		b := make([]byte, 16+len(s)+len(d)+mapBool(len(s) > 0, 4, 0))
		copy(b, proxyProtocolV2Signature)
		b[12], b[13] = 0x20|cmd, fam
		doIf(len(s) > 0, func() {
			binary.BigEndian.PutUint16(b[14:16], uint16(len(s)+len(d)+4))
			copy(b[16:], s)
			copy(b[16+len(s):], d)
			binary.BigEndian.PutUint16(b[16+len(s)+len(d):], uint16(sPort))
			binary.BigEndian.PutUint16(b[18+len(s)+len(d):], uint16(dPort))
		})
		return b
	}
	if src == nil || (dIP != "" && dst == nil) || sPort <= 0 || dPort <= 0 {
		return mapBool(isV2, v2Frame(0, 0, nil, nil), []byte("PROXY UNKNOWN\r\n"))
	}
	if src4 := src.To4(); src4 != nil && (dst == nil || dst.To4() != nil) {
		dst4 := net.IPv4(127, 0, 0, 1).To4()
		doIf(dst != nil && dst.To4() != nil, func() { dst4 = dst.To4() })
		return mapBool(isV2, v2Frame(1, 0x11, src4, dst4), []byte(fmt.Sprintf("PROXY TCP4 %s %s %d %d\r\n", src4, dst4, sPort, dPort)))
	}
	src16 := src.To16()
	if src16 == nil {
		return mapBool(isV2, v2Frame(0, 0, nil, nil), []byte("PROXY UNKNOWN\r\n"))
	}
	dst16 := net.IPv6loopback.To16()
	doIf(dst != nil && dst.To16() != nil, func() { dst16 = dst.To16() })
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
	return []byte(fmt.Sprintf("PROXY TCP6 %s %s %d %d\r\n", fmt6(src), fmt6(dst), sPort, dPort))
}

// Failover TCP Proxy.
var failoverHalfCloseDrainTimeoutOverride atomic.Int64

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
func failoverID(ruleID, sourcePort int) string {
	return strconv.Itoa(ruleID) + ":" + strconv.Itoa(sourcePort)
}
func failoverSignature(spec failoverSpec) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d|%s|%s|%s|%d|%d|%v", spec.ListenPort, spec.BindAddress, spec.Protocol, spec.Strategy, spec.FailoverSeconds, spec.RecoverSeconds, spec.AutoFailback)
	each(spec.Targets, func(t failoverTarget) { fmt.Fprintf(&b, "|%s|%d", t.TargetIP, t.TargetPort) })
	return b.String()
}
func normalizeFailoverSpec(s failoverSpec) failoverSpec {
	s.BindAddress = mapBool(s.BindAddress != "", s.BindAddress, "127.0.0.1")
	s.Strategy = mapBool(slices.Contains([]string{"round_robin", "random", "ip_hash", "fallback"}, strings.TrimSpace(s.Strategy)), strings.TrimSpace(s.Strategy), "fallback")
	s.FailoverSeconds, s.RecoverSeconds = mapBool(s.FailoverSeconds > 0, s.FailoverSeconds, 60), mapBool(s.RecoverSeconds > 0, s.RecoverSeconds, 120)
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
func startFailoverProxy(ruleID, sourcePort int, spec failoverSpec, msg *actionMessage) (ok bool) {
	withLock(&failoverControlMu, func() { ok = startFailoverProxyLocked(ruleID, sourcePort, spec, msg) })
	return ok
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
					healthy   bool
					failSince time.Time
					recSince  time.Time
				}
				prevHealth := make(map[string]targetState, len(ex.spec.Targets))
				for i, t := range ex.spec.Targets {
					if i < len(ex.targetHealth) {
						k := net.JoinHostPort(t.TargetIP, strconv.Itoa(t.TargetPort))
						prevHealth[k] = targetState{healthy: ex.targetHealth[i], failSince: ex.failureSince[i], recSince: ex.recoveredSince[i]}
					}
				}
				ex.spec, ex.activeIndex, ex.roundRobinNext = spec, 0, 0
				ex.resetHealthLocked(len(spec.Targets))
				for i, t := range spec.Targets {
					k := net.JoinHostPort(t.TargetIP, strconv.Itoa(t.TargetPort))
					if st, ok := prevHealth[k]; ok {
						ex.targetHealth[i], ex.failureSince[i], ex.recoveredSince[i] = st.healthy, st.failSince, st.recSince
					}
				}
				ex.updateFallbackLocked()
			}
			ex.mu.Unlock()
			doIf(reuse, func() { ex.signature = sig })
		}
		if reuse {
			failoverMu.Unlock()
			_ = persistFailoverSpec(ruleID, sourcePort, spec)
			return true
		}
	}
	failoverMu.Unlock()
	addr := net.JoinHostPort(spec.BindAddress, strconv.Itoa(spec.ListenPort))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		doIf(msg != nil, func() { msg.set("failover proxy listen failed rule=%d addr=%s: %v", ruleID, addr, err) })
		return false
	}
	pCtx, pCancel := context.WithCancel(context.Background())
	p := &failoverProxy{ruleID: ruleID, sourcePort: sourcePort, spec: spec, signature: sig, rng: mathrand.New(mathrand.NewSource(time.Now().UnixNano() + int64(ruleID*100000+sourcePort))), ln: ln, ctx: pCtx, cancel: pCancel, done: make(chan struct{}), healthTrigger: make(chan struct{}, 1)}
	p.resetHealthLocked(len(spec.Targets))
	var prev *failoverProxy
	failoverMu.Lock()
	if failoverProxiesClosed || agentShuttingDown.Load() {
		failoverMu.Unlock()
		pCancel()
		_ = ln.Close()
		return false
	}
	prev, failoverProxies[id] = failoverProxies[id], p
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
	id, sig := failoverID(ruleID, sourcePort), failoverSignature(spec)
	failoverMu.Lock()
	ex := failoverProxies[id]
	exSig := ""
	if ex != nil {
		exSig = ex.signature
	}
	failoverMu.Unlock()
	return ex != nil && !isChannelClosed(ex.done) && exSig == sig
}
func stopFailoverProxy(ruleID, sourcePort int) {
	withLock(&failoverControlMu, func() {
		stopFailoverProxyRuntime(ruleID, sourcePort)
		removePersistedFailoverSpec(ruleID, sourcePort)
	})
}
func stopFailoverProxyRuntime(ruleID, sourcePort int) {
	doIf(ruleID > 0 && sourcePort > 0, func() {
		id := failoverID(ruleID, sourcePort)
		var p *failoverProxy
		withLock(&failoverMu, func() { p = failoverProxies[id]; delete(failoverProxies, id) })
		p.stop()
	})
}
func (p *failoverProxy) ensureHealthLocked() {
	doIf(len(p.targetHealth) != len(p.spec.Targets), func() { p.resetHealthLocked(len(p.spec.Targets)) })
	doIf(p.activeIndex < 0 || p.activeIndex >= len(p.spec.Targets), func() { p.activeIndex = 0 })
}
func (p *failoverProxy) pickTarget(client net.Conn, exclude map[int]bool) (failoverTarget, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ensureHealthLocked()
	var healthy, all []int
	for i := range p.spec.Targets {
		if !exclude[i] {
			all, healthy = append(all, i), appendIf(healthy, p.targetHealth[i], i)
		}
	}
	cands := mapBool(len(healthy) > 0, healthy, all)
	if len(cands) == 0 {
		return failoverTarget{}, -1
	}
	idx := cands[0]
	switch p.spec.Strategy {
	case "round_robin":
		idx, p.roundRobinNext = cands[p.roundRobinNext%len(cands)], (p.roundRobinNext+1)%1000000
	case "random":
		doIf(p.rng == nil, func() { p.rng = mathrand.New(mathrand.NewSource(time.Now().UnixNano())) })
		idx = cands[p.rng.Intn(len(cands))]
	case "ip_hash":
		key := strconv.Itoa(p.sourcePort)
		if client != nil && client.RemoteAddr() != nil {
			if h, _, err := net.SplitHostPort(client.RemoteAddr().String()); err == nil && h != "" {
				key = h
			}
		}
		idx = cands[int(fnv64aAddString(fnv64aOffset, key)%uint64(len(cands)))]
	default:
		doIf(p.targetHealth[p.activeIndex] && !exclude[p.activeIndex], func() { idx = p.activeIndex })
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
	limit := mapBool(p.targetHealth[p.activeIndex], p.activeIndex, len(p.spec.Targets))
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
			doIf(last.IsZero() || time.Since(last) >= 2*time.Second, func() { last = time.Now(); p.checkHealth() })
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
		since, other, win := mapBool(ok, &p.recoveredSince[i], &p.failureSince[i]), mapBool(ok, &p.failureSince[i], &p.recoveredSince[i]), time.Duration(mapBool(ok, recSec, failSec))*time.Second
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
func (p *failoverProxy) handleConn(client net.Conn) {
	defer client.Close()
	var upstream net.Conn
	var err error
	var dialCtx context.Context
	var cancelDial context.CancelFunc
	if p.ctx != nil {
		dialCtx, cancelDial = context.WithCancel(p.ctx)
	} else {
		dialCtx, cancelDial = context.WithCancel(context.Background())
		go func() {
			select {
			case <-p.done:
				cancelDial()
			case <-dialCtx.Done():
			}
		}()
	}
	defer cancelDial()
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	attempted := map[int]bool{}
	for !isChannelClosed(p.done) {
		t, idx := p.pickTarget(client, attempted)
		if idx < 0 {
			if len(attempted) == 0 {
				return
			}
			break
		}
		if upstream, err = dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(t.TargetIP, strconv.Itoa(t.TargetPort))); err == nil {
			withLock(&p.mu, func() {
				p.ensureHealthLocked()
				if idx < len(p.dialFailures) {
					p.dialFailures[idx] = 0
				}
			})
			break
		}
		attempted[idx] = true
		var n int
		withLock(&p.mu, func() {
			p.ensureHealthLocked()
			if idx < len(p.spec.Targets) {
				p.dialFailures[idx]++
				if p.targetHealth[idx] && p.dialFailures[idx] >= 2 {
					p.targetHealth[idx], p.failureSince[idx], p.recoveredSince[idx] = false, time.Now(), time.Time{}
				}
			}
			p.updateFallbackLocked()
			n = len(p.spec.Targets)
		})
		signalChan(p.healthTrigger)
		if len(attempted) >= n {
			break
		}
	}
	if err != nil || upstream == nil {
		cancelDial()
		signalChan(p.healthTrigger)
		return
	}
	cancelDial()
	defer upstream.Close()
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	copyDone := make(chan error, 2)
	copyHalf := func(dst, src net.Conn) {
		var cErr error
		dstTCP, ok1 := dst.(*net.TCPConn)
		srcTCP, ok2 := src.(*net.TCPConn)
		handled := false
		if ok1 && ok2 {
			handled, cErr = spliceTCPConnHalf(dstTCP, srcTCP, p.done, &lastActive)
		}
		if !handled {
			var lastActiveUpdateNs int64
			buf := getAgentByteBuffer(32 * 1024)
			defer putAgentByteBuffer(buf)
			for {
				nr, rErr := src.Read(buf)
				if nr > 0 {
					if _, wErr := dst.Write(buf[:nr]); wErr != nil {
						cErr = wErr
						break
					}
					touchLastActiveCoalesced(&lastActive, &lastActiveUpdateNs)
				}
				if rErr != nil {
					if !errors.Is(rErr, io.EOF) {
						cErr = rErr
					}
					break
				}
			}
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); cErr == nil && ok {
			_ = cw.CloseWrite()
		}
		copyDone <- cErr
	}
	go copyHalf(upstream, client)
	go copyHalf(client, upstream)
	drainClose := func(rem int) {
		_, _ = client.Close(), upstream.Close()
		for range rem {
			<-copyDone
		}
	}
	select {
	case firstErr := <-copyDone:
		if firstErr != nil {
			drainClose(1)
			return
		}
	case <-p.done:
		drainClose(2)
		return
	}
	idleDrain := mapBool(failoverHalfCloseDrainTimeoutOverride.Load() > 0, time.Duration(failoverHalfCloseDrainTimeoutOverride.Load()), 60*time.Second)
	lastActive.Store(time.Now().UnixNano())
	dt := time.NewTimer(idleDrain)
	defer stopProtocolGuardRateTimer(dt)
	for {
		select {
		case <-copyDone:
			return
		case <-dt.C:
			idle := time.Since(time.Unix(0, lastActive.Load()))
			if idle < idleDrain {
				dt.Reset(idleDrain - idle)
				continue
			}
			drainClose(1)
			return
		case <-p.done:
			drainClose(1)
			return
		}
	}
}
