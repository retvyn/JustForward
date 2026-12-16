package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	agentAuthKeySalt                 = "justforward-agent-auth"
	agentAuthIDSalt                  = "justforward-agent-auth-id"
	agentAuthCapabilityHeader        = "X-JustForward-Agent-Auth"
	agentAuthChallengeCapability     = "challenge-v2"
	agentAuthResultHeader            = "X-JustForward-Agent-Auth-Result"
	agentAuthResultAccepted          = "accepted"
	agentAuthResultRejected          = "rejected"
	agentAuthChallengeBatchSize      = 32
	agentAuthChallengeRequestTimeout = 8 * time.Second
	agentAuthChallengeWaitTimeout    = 10 * time.Second
	maxPanelErrorBodyBytes           = 4096
)

type cachedAgentCipherKey struct {
	token, authID     string
	block             cipher.Block
	keyMac, keyAuth   [32]byte
	macPool, authPool sync.Pool
}
type encryptedResponseClockAnchor struct{ panelTime, localAt time.Time }
type agentAuthChallengePanelState struct {
	advertised, refreshNeeded bool
	challenges                []string
	expiresAt, retryAfter     time.Time
	fetchDone                 chan struct{}
	generation                uint64
}
type agentRequestAuth struct {
	proof, version        string
	challengeGeneration   uint64
	challengeKnownAtStart bool
}
type agentRequestAttemptError struct {
	err                   error
	auth                  agentRequestAuth
	authResult            string
	responseAuthenticated bool
}

func (e *agentRequestAttemptError) Error() string { return e.err.Error() }
func (e *agentRequestAttemptError) Unwrap() error { return e.err }

var (
	agentSyncHTTPClient     = &http.Client{Timeout: 60 * time.Second, Transport: newAgentHTTPTransport()}
	agentPresenceHTTPClient = &http.Client{Timeout: 8 * time.Second, Transport: newAgentHTTPTransport()}
	agentEventHTTPClient    = &http.Client{Transport: func() *http.Transport {
		t := newAgentHTTPTransport()
		t.ResponseHeaderTimeout = 30 * time.Second
		return t
	}()}
	agentPublicHTTPClient     = &http.Client{Timeout: 5 * time.Second, Transport: newAgentHTTPTransport()}
	agentUpgradeHTTPTransport = func() *http.Transport {
		t := newAgentHTTPTransport()
		t.DialContext = (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext
		t.TLSHandshakeTimeout = 15 * time.Second
		t.ResponseHeaderTimeout = 30 * time.Second
		t.IdleConnTimeout = 30 * time.Second
		return t
	}()
	panelURLStream struct {
		sync.Mutex
		generation uint64
		url        string
		cancel     context.CancelFunc
	}
	agentCipherKeyMu               sync.RWMutex
	agentCipherKeyHot              atomic.Pointer[cachedAgentCipherKey]
	agentCipherKeyCache            = map[string]*cachedAgentCipherKey{}
	panelFrameBufPool              = sync.Pool{New: func() any { b := make([]byte, 0, 4096); return &b }}
	encryptedResponseHighTS        = map[string]int64{}
	encryptedResponseWallNow       = time.Now
	encryptedResponseMonotonicNow  = time.Now
	encryptedResponseMonotonicSpan = func(anchor, now time.Time) time.Duration { return now.Sub(anchor) }
	agentAuthChallengeCache        = struct {
		sync.Mutex
		panels map[string]*agentAuthChallengePanelState
	}{panels: map[string]*agentAuthChallengePanelState{}}
)

func newAgentHTTPTransport() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy, tr.MaxIdleConns, tr.MaxIdleConnsPerHost, tr.MaxConnsPerHost = nil, 64, 32, 64
	tr.IdleConnTimeout, tr.TLSHandshakeTimeout, tr.ExpectContinueTimeout, tr.ForceAttemptHTTP2 = 90*time.Second, 10*time.Second, time.Second, true
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		tr.TLSClientConfig = tr.TLSClientConfig.Clone()
		tr.TLSClientConfig.MinVersion = tls.VersionTLS12
	}
	return tr
}
func configureAgentManagementProxy(raw string) error {
	var u *url.URL
	if s := strings.TrimSpace(raw); s != "" {
		var err error
		if u, err = url.Parse(s); err != nil || u.Hostname() == "" || u.Port() == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("invalid proxyUrl format")
		}
		if p, err := strconv.Atoi(u.Port()); err != nil || !validActionPort(p) {
			return errors.New("proxyUrl port must be 1-65535")
		}
		doIf(u.Scheme == "socks5", func() { u.Scheme = "socks5h" })
		if !slices.Contains([]string{"http", "https", "socks5h"}, u.Scheme) {
			return fmt.Errorf("unsupported proxyUrl scheme %q", u.Scheme)
		}
	}
	each([]*http.Transport{
		agentSyncHTTPClient.Transport.(*http.Transport),
		agentPresenceHTTPClient.Transport.(*http.Transport),
		agentEventHTTPClient.Transport.(*http.Transport),
		agentUpgradeHTTPTransport,
	}, func(tr *http.Transport) {
		tr.CloseIdleConnections()
		tr.Proxy = mapBool(u == nil, (func(*http.Request) (*url.URL, error))(nil), http.ProxyURL(u))
	})
	return nil
}

// Cached Per-Token AES-256-CTR + Pooled HMAC-SHA256 Frame Codec.
func getAgentCipherKeys(token string) (*cachedAgentCipherKey, error) {
	if hot := agentCipherKeyHot.Load(); hot != nil && hot.token == token {
		return hot, nil
	}
	agentCipherKeyMu.RLock()
	cached := agentCipherKeyCache[token]
	agentCipherKeyMu.RUnlock()
	if cached != nil {
		agentCipherKeyHot.Store(cached)
		return cached, nil
	}
	keyEnc, keyMac, keyAuth, idSum := sha256.Sum256([]byte(token+"|justforward-agent-v1")), sha256.Sum256([]byte(token+"|justforward-agent-mac")), sha256.Sum256([]byte(token+"|"+agentAuthKeySalt)), sha256.Sum256([]byte(token+"|"+agentAuthIDSalt))
	block, err := aes.NewCipher(keyEnc[:])
	if err != nil {
		return nil, err
	}
	e := &cachedAgentCipherKey{token: token, authID: hex.EncodeToString(idSum[:16]), block: block, keyMac: keyMac, keyAuth: keyAuth}
	e.macPool.New = func() any { return hmac.New(sha256.New, e.keyMac[:]) }
	e.authPool.New = func() any { return hmac.New(sha256.New, e.keyAuth[:]) }
	agentCipherKeyMu.Lock()
	if len(agentCipherKeyCache) >= 64 {
		clear(agentCipherKeyCache)
	}
	agentCipherKeyCache[token] = e
	agentCipherKeyHot.Store(e)
	agentCipherKeyMu.Unlock()
	return e, nil
}
func (k *cachedAgentCipherKey) calcMACInto(dst, iv, ct []byte, ts int64) []byte {
	var tsb [8]byte
	binary.BigEndian.PutUint64(tsb[:], uint64(ts))
	m := k.macPool.Get().(hash.Hash)
	m.Reset()
	_, _ = m.Write([]byte{'v', '1'})
	_, _ = m.Write(iv)
	_, _ = m.Write(ct)
	_, _ = m.Write(tsb[:])
	out := m.Sum(dst[:0])
	k.macPool.Put(m)
	return out
}
func getFrameBuf(minCap int) *[]byte {
	bp := panelFrameBufPool.Get().(*[]byte)
	if cap(*bp) < minCap {
		*bp = make([]byte, 0, minCap)
	}
	*bp = (*bp)[:0]
	return bp
}
func putFrameBuf(bp *[]byte) {
	if bp != nil && cap(*bp) <= 256*1024 {
		panelFrameBufPool.Put(bp)
	}
}
func encryptRawFrameWithIV(dst, plain, iv []byte, token string, ts int64) ([]byte, error) {
	keys, err := getAgentCipherKeys(token)
	if err != nil {
		return nil, err
	}
	ctBufP := getFrameBuf(len(plain))
	ct := (*ctBufP)[:len(plain)]
	cipher.NewCTR(keys.block, iv).XORKeyStream(ct, plain)
	var macArr [32]byte
	mac := keys.calcMACInto(macArr[:0], iv, ct, ts)
	needed := 48 + len(iv)*2 + len(ct)*2 + len(mac)*2 + 24
	if cap(dst) < needed {
		dst = make([]byte, 0, needed)
	} else {
		dst = dst[:0]
	}
	dst = append(dst, `{"v":1,"iv":"`...)
	dst = hex.AppendEncode(dst, iv)
	dst = append(dst, `","ct":"`...)
	dst = hex.AppendEncode(dst, ct)
	dst = append(dst, `","mac":"`...)
	dst = hex.AppendEncode(dst, mac)
	dst = append(dst, `","ts":`...)
	dst = strconv.AppendInt(dst, ts, 10)
	dst = append(dst, '}')
	putFrameBuf(ctBufP)
	return dst, nil
}
func decryptRawFrameVerified(dst, iv, ct, gotMAC []byte, token string, ts int64) ([]byte, [32]byte, error) {
	var wantArr [32]byte
	if len(iv) != aes.BlockSize {
		return nil, wantArr, errors.New("invalid encrypted response iv length")
	}
	keys, err := getAgentCipherKeys(token)
	if err != nil {
		return nil, wantArr, err
	}
	if !hmac.Equal(gotMAC, keys.calcMACInto(wantArr[:0], iv, ct, ts)) {
		return nil, wantArr, errors.New("mac verification failed")
	}
	if cap(dst) < len(ct) {
		dst = make([]byte, len(ct))
	} else {
		dst = dst[:len(ct)]
	}
	cipher.NewCTR(keys.block, iv).XORKeyStream(dst, ct)
	return dst, wantArr, nil
}
func encrypt(payload any, token string) (envelope, error) {
	return encryptAt(payload, token, time.Now().UnixMilli())
}
func encryptAt(payload any, token string, ts int64) (envelope, error) {
	plain, err := json.Marshal(payload)
	if err != nil {
		return envelope{}, err
	}
	keys, err := getAgentCipherKeys(token)
	if err != nil {
		return envelope{}, err
	}
	var iv [aes.BlockSize]byte
	if _, err := rand.Read(iv[:]); err != nil {
		return envelope{}, err
	}
	ctBufP := getFrameBuf(len(plain))
	ct := (*ctBufP)[:len(plain)]
	cipher.NewCTR(keys.block, iv[:]).XORKeyStream(ct, plain)
	var macArr [32]byte
	mac := keys.calcMACInto(macArr[:0], iv[:], ct, ts)
	env := envelope{V: 1, IV: hex.EncodeToString(iv[:]), CT: hex.EncodeToString(ct), MAC: hex.EncodeToString(mac), TS: ts}
	putFrameBuf(ctBufP)
	return env, nil
}
func absDuration(v time.Duration) time.Duration { return mapBool(v < 0, -v, v) }
func parseEncryptedResponseClockOffsetAt(raw string, now time.Time) (time.Duration, bool) {
	v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || v <= 0 {
		return 0, false
	}
	off := time.UnixMilli(v).Sub(now)
	return off, absDuration(off) <= encryptedResponseClockMaxOffset
}
func encryptedResponseAnchorPanelNow(a encryptedResponseClockAnchor, monoNow time.Time) time.Time {
	return a.panelTime.Add(max(encryptedResponseMonotonicSpan(a.localAt, monoNow), 0))
}
func decryptForPanel(env envelope, token, panelURL, serverTimeHeader string) ([]byte, error) {
	var iv [aes.BlockSize]byte
	if len(env.IV) != aes.BlockSize*2 {
		return nil, errors.New("invalid encrypted response iv length")
	}
	if _, err := hex.Decode(iv[:], []byte(env.IV)); err != nil {
		return nil, errors.New("invalid encrypted response iv length")
	}
	if len(env.CT)%2 != 0 {
		return nil, hex.ErrLength
	}
	ctBufP := getFrameBuf(hex.DecodedLen(len(env.CT)))
	defer putFrameBuf(ctBufP)
	nCT, err := hex.Decode((*ctBufP)[:hex.DecodedLen(len(env.CT))], []byte(env.CT))
	if err != nil {
		return nil, err
	}
	ct := (*ctBufP)[:nCT]
	var gotMAC [32]byte
	if len(env.MAC) != 64 {
		return nil, errors.New("mac verification failed")
	}
	if _, err := hex.Decode(gotMAC[:], []byte(env.MAC)); err != nil {
		return nil, errors.New("mac verification failed")
	}
	plain, wantArr, err := decryptRawFrameVerified(nil, iv[:], ct, gotMAC[:], token, env.TS)
	if err != nil {
		return nil, err
	}
	if env.TS <= 0 {
		return nil, errors.New("encrypted response timestamp out of window")
	}
	wallNow, monoNow, envTime, normPanel := encryptedResponseWallNow(), encryptedResponseMonotonicNow(), time.UnixMilli(env.TS), normalizePanelURL(panelURL)
	encryptedResponseClockMu.RLock()
	anchor, hasAnchor := encryptedResponseClock[normPanel]
	highTS := encryptedResponseHighTS[normPanel]
	encryptedResponseClockMu.RUnlock()
	if highTS > 0 && envTime.Before(time.UnixMilli(highTS).Add(-encryptedResponseReplayWindow)) {
		return nil, errors.New("encrypted response timestamp out of window")
	}
	hOff, hasHdr := parseEncryptedResponseClockOffsetAt(serverTimeHeader, wallNow)
	hdrTime := mapBool(hasHdr, wallNow.Add(hOff).Round(0), time.Time{})
	shouldUpd, nextAnchor := false, encryptedResponseClockAnchor{hdrTime, monoNow}
	if hasAnchor {
		expNow := encryptedResponseAnchorPanelNow(anchor, monoNow)
		if absDuration(expNow.Sub(envTime)) <= encryptedResponseReplayWindow {
			shouldUpd = normPanel != "" && hasHdr && absDuration(hdrTime.Sub(expNow)) <= encryptedResponseReplayWindow && absDuration(hdrTime.Sub(envTime)) <= encryptedResponseReplayWindow
		} else if normPanel != "" && hasHdr && hdrTime.After(expNow) && absDuration(hdrTime.Sub(envTime)) <= encryptedResponseReplayWindow {
			shouldUpd = true
		} else {
			return nil, errors.New("encrypted response timestamp out of window")
		}
	} else {
		effNow := wallNow
		if normPanel != "" && hasHdr {
			effNow, shouldUpd = hdrTime, true
		}
		if absDuration(effNow.Sub(envTime)) > encryptedResponseReplayWindow {
			return nil, errors.New("encrypted response timestamp out of window")
		}
	}
	encryptedResponseReplayMu.Lock()
	if exp, exists := encryptedResponseReplay[wantArr]; exists && !exp.Before(monoNow) {
		encryptedResponseReplayMu.Unlock()
		return nil, errors.New("encrypted response replay detected")
	}
	if len(encryptedResponseReplay) >= encryptedResponseReplayCacheLimit/2 {
		maps.DeleteFunc(encryptedResponseReplay, func(_ [32]byte, exp time.Time) bool { return exp.Before(monoNow) })
	}
	if len(encryptedResponseReplay) >= encryptedResponseReplayCacheLimit {
		type replayEntry struct {
			k   [32]byte
			exp time.Time
		}
		entries := make([]replayEntry, 0, len(encryptedResponseReplay))
		for k, exp := range encryptedResponseReplay {
			entries = append(entries, replayEntry{k, exp})
		}
		slices.SortFunc(entries, func(a, b replayEntry) int {
			return a.exp.Compare(b.exp)
		})
		drop := max(encryptedResponseReplayCacheLimit/16, 1)
		for _, e := range entries[:min(drop, len(entries))] {
			delete(encryptedResponseReplay, e.k)
		}
	}
	encryptedResponseReplay[wantArr] = monoNow.Add(encryptedResponseReplayWindow + time.Second)
	encryptedResponseReplayMu.Unlock()
	if normPanel != "" {
		withLock(&encryptedResponseClockMu, func() {
			if shouldUpd {
				if len(encryptedResponseClock) >= 64 {
					clear(encryptedResponseClock)
				}
				encryptedResponseClock[normPanel] = nextAnchor
			}
			if len(encryptedResponseHighTS) >= 64 {
				clear(encryptedResponseHighTS)
			}
			encryptedResponseHighTS[normPanel] = max(encryptedResponseHighTS[normPanel], env.TS)
		})
	}
	return plain, nil
}

// V1 / V2 Auth Proofs & Challenge Negotiation.
func agentTokenFingerprint(token string) string {
	if keys, err := getAgentCipherKeys(token); err == nil {
		return keys.authID
	}
	sum := sha256.Sum256([]byte(token + "|" + agentAuthIDSalt))
	return hex.EncodeToString(sum[:16])
}
func signAgentAuthProofCore(token, ver, method, path, third, nonce string, body []byte) string {
	bh := sha256.Sum256(body)
	var bHex [64]byte
	hex.Encode(bHex[:], bh[:])
	keys, err := getAgentCipherKeys(token)
	var m hash.Hash
	if err == nil {
		m = keys.authPool.Get().(hash.Hash)
		m.Reset()
	} else {
		k := sha256.Sum256([]byte(token + "|" + agentAuthKeySalt))
		m = hmac.New(sha256.New, k[:])
	}
	var mBuf [16]byte
	var mBytes []byte
	if len(method) <= len(mBuf) {
		for i := range len(method) {
			c := method[i]
			if c >= 'a' && c <= 'z' {
				c -= 'a' - 'A'
			}
			mBuf[i] = c
		}
		mBytes = mBuf[:len(method)]
	} else {
		mBytes = []byte(strings.ToUpper(method))
	}
	nl := []byte{'\n'}
	for _, p := range [][]byte{[]byte(ver), nl, mBytes, nl, []byte(path), nl, []byte(third), nl, []byte(nonce), nl, bHex[:]} {
		_, _ = m.Write(p)
	}
	var sum [32]byte
	out := m.Sum(sum[:0])
	if err == nil {
		keys.authPool.Put(m)
	}
	return hex.EncodeToString(out)
}
func signAgentAuthProof(token, method, path string, body []byte, ts int64, nonce string) string {
	var b [24]byte
	return signAgentAuthProofCore(token, "v1", method, path, string(strconv.AppendInt(b[:0], ts, 10)), nonce, body)
}
func signAgentChallengeAuthProof(token, method, path string, body []byte, challenge, nonce string) string {
	return signAgentAuthProofCore(token, "v2", method, path, challenge, nonce, body)
}
func newAgentAuthNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
func newAgentAuthProof(token, method, path string, body []byte) (string, error) {
	nonce, err := newAgentAuthNonce()
	if err != nil {
		return "", err
	}
	ts := time.Now().UnixMilli()
	return fmt.Sprintf("v1.%s.%d.%s.%s", agentTokenFingerprint(token), ts, nonce, signAgentAuthProof(token, method, path, body, ts, nonce)), nil
}
func newAgentChallengeAuthProof(token, method, path string, body []byte, challenge string) (string, error) {
	nonce, err := newAgentAuthNonce()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("v2.%s.%s.%s.%s", agentTokenFingerprint(token), challenge, nonce, signAgentChallengeAuthProof(token, method, path, body, challenge, nonce)), nil
}
func wrapAgentRequestAttemptError(err error, auth agentRequestAuth, authResult string, respAuth bool) error {
	if err == nil {
		return nil
	}
	norm := strings.ToLower(strings.TrimSpace(authResult))
	return &agentRequestAttemptError{err, auth, norm, respAuth || norm == agentAuthResultAccepted}
}
func responseAdvertisesAgentAuthChallengeV2(hdr string) bool {
	return slices.ContainsFunc(strings.Split(hdr, ","), func(c string) bool { return strings.EqualFold(strings.TrimSpace(c), agentAuthChallengeCapability) })
}
func observeAgentAuthCapability(panelURL, hdr string) {
	if key := normalizePanelURL(panelURL); key != "" && responseAdvertisesAgentAuthChallengeV2(hdr) {
		withLock(&agentAuthChallengeCache.Mutex, func() {
			if agentAuthChallengeCache.panels[key] == nil {
				if len(agentAuthChallengeCache.panels) >= 64 {
					for k, st := range agentAuthChallengeCache.panels {
						if st == nil || st.fetchDone == nil {
							delete(agentAuthChallengeCache.panels, k)
						}
					}
				}
				agentAuthChallengeCache.panels[key] = &agentAuthChallengePanelState{}
			}
			agentAuthChallengeCache.panels[key].advertised = true
		})
	}
}
func agentAuthChallengeV2Known(panelURL string) (known bool) {
	if key := normalizePanelURL(panelURL); key != "" {
		withLock(&agentAuthChallengeCache.Mutex, func() {
			st := agentAuthChallengeCache.panels[key]
			known = st != nil && st.advertised
		})
	}
	return known
}
func invalidateAgentAuthChallenges(panelURL string, gen uint64) {
	if key := normalizePanelURL(panelURL); key != "" && gen != 0 {
		withLock(&agentAuthChallengeCache.Mutex, func() {
			if st := agentAuthChallengeCache.panels[key]; st != nil && st.generation == gen {
				st.challenges, st.expiresAt, st.retryAfter, st.refreshNeeded = nil, time.Time{}, time.Time{}, true
				st.generation++
			}
		})
	}
}
func fetchAgentAuthChallenges(ctx context.Context, client *http.Client, panelURL string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, agentAuthChallengeRequestTimeout)
	defer cancel()
	var nonce string
	var req *http.Request
	if err := runErr(
		func() error { return errIf(client == nil, "nil challenge client") },
		func() (e error) { nonce, e = newAgentAuthNonce(); return e },
		func() (e error) {
			req, e = http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/api/agent/auth-challenge?count=%d&nonce=%s", normalizePanelURL(panelURL), agentAuthChallengeBatchSize, nonce), nil)
			return e
		},
	); err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64*1024))
		_ = res.Body.Close()
	}()
	capAdv := responseAdvertisesAgentAuthChallengeV2(res.Header.Get(agentAuthCapabilityHeader))
	if res.StatusCode == http.StatusNotFound || res.StatusCode == http.StatusMethodNotAllowed || (res.StatusCode >= 200 && res.StatusCode < 300 && !capAdv) {
		if k := normalizePanelURL(panelURL); k != "" {
			withLock(&agentAuthChallengeCache.Mutex, func() {
				if st := agentAuthChallengeCache.panels[k]; st != nil {
					st.advertised, st.challenges, st.expiresAt, st.retryAfter, st.refreshNeeded = false, nil, time.Time{}, time.Time{}, false
					st.generation++
				}
			})
		}
	} else if capAdv {
		observeAgentAuthCapability(panelURL, res.Header.Get(agentAuthCapabilityHeader))
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 || !capAdv {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 2048))
		return nil, fmt.Errorf("agent auth challenge status: %s", res.Status)
	}
	var resp struct {
		V          int      `json:"v"`
		Challenges []string `json:"challenges"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 64*1024)).Decode(&resp); err != nil || resp.V != 2 || len(resp.Challenges) == 0 || len(resp.Challenges) > agentAuthChallengeBatchSize {
		return nil, errors.New("invalid challenge batch")
	}
	seen := make(map[string]struct{}, len(resp.Challenges))
	for _, c := range resp.Challenges {
		if dec, derr := base64.RawURLEncoding.DecodeString(c); len(c) < 80 || len(c) > 100 || derr != nil || len(dec) != 64 || base64.RawURLEncoding.EncodeToString(dec) != c {
			return nil, errors.New("invalid challenge")
		}
		if _, dup := seen[c]; dup {
			return nil, errors.New("duplicate challenge")
		}
		seen[c] = struct{}{}
	}
	return resp.Challenges, nil
}
func takeAgentAuthChallenge(ctx context.Context, client *http.Client, panelURL string) (string, uint64, bool) {
	if agentShuttingDown.Load() || agentSuperseded.Load() {
		return "", 0, false
	}
	key := normalizePanelURL(panelURL)
	if key == "" {
		return "", 0, false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, agentAuthChallengeWaitTimeout)
		defer cancel()
	}
	for {
		now := time.Now()
		agentAuthChallengeCache.Lock()
		st := agentAuthChallengeCache.panels[key]
		if st == nil || !st.advertised {
			agentAuthChallengeCache.Unlock()
			return "", 0, false
		}
		doIf(!st.expiresAt.IsZero() && !now.Before(st.expiresAt), func() { st.challenges, st.expiresAt = nil, time.Time{} })
		if n := len(st.challenges); n > 0 {
			c, gen := st.challenges[n-1], st.generation
			st.challenges[n-1] = ""
			st.challenges = st.challenges[:n-1]
			agentAuthChallengeCache.Unlock()
			return c, gen, true
		}
		if now.Before(st.retryAfter) {
			agentAuthChallengeCache.Unlock()
			return "", 0, false
		}
		if st.fetchDone != nil {
			done := st.fetchDone
			agentAuthChallengeCache.Unlock()
			select {
			case <-done:
				continue
			case <-ctx.Done():
				return "", 0, false
			}
		}
		done := make(chan struct{})
		st.fetchDone = done
		agentAuthChallengeCache.Unlock()
		chs, err := fetchAgentAuthChallenges(ctx, client, key)
		now = time.Now()
		withLock(&agentAuthChallengeCache.Mutex, func() {
			if st = agentAuthChallengeCache.panels[key]; st != nil && st.fetchDone == done {
				if err == nil {
					st.generation = max(st.generation+1, 1)
					st.challenges, st.expiresAt, st.retryAfter, st.refreshNeeded = append(st.challenges[:0], chs...), now.Add(8*time.Minute), time.Time{}, false
				} else {
					st.retryAfter = now.Add(5 * time.Second)
				}
				st.fetchDone = nil
			}
			close(done)
		})
		if err != nil {
			return "", 0, false
		}
	}
}
func newAgentRequestAuthWithBodies(ctx context.Context, client *http.Client, panelURL, token, method, path string, legacyBody, challengeBody []byte) (agentRequestAuth, error) {
	known := agentAuthChallengeV2Known(panelURL)
	if c, gen, ok := takeAgentAuthChallenge(ctx, client, panelURL); ok {
		proof, err := newAgentChallengeAuthProof(token, method, path, challengeBody, c)
		return agentRequestAuth{proof, "v2", gen, known}, err
	}
	proof, err := newAgentAuthProof(token, method, path, legacyBody)
	return agentRequestAuth{proof, "v1", 0, known}, err
}

// Panel HTTP Sync & SSE Event Stream.
func post(cfg Config, path string, payload, out any) error {
	return postWithClientToPanelURL(agentSyncHTTPClient, cfg, currentPanelURL(cfg), path, payload, out)
}
func postToPanelURL(cfg Config, panelURL, path string, payload, out any) error {
	return postWithClientToPanelURL(agentSyncHTTPClient, cfg, panelURL, path, payload, out)
}
func postHeartbeat(cfg Config, path string, payload, out any) error {
	finish, ok := heartbeatRequests.tryStart(heartbeatRequestLaneFull)
	if !ok {
		return errHeartbeatRequestInFlight
	}
	return postHeartbeatAfterStart(agentSyncHTTPClient, cfg, path, payload, out, finish)
}
func postHeartbeatWithClientTracked(client *http.Client, cfg Config, path string, payload, out any) (uint64, error) {
	finish, gen, ok := heartbeatRequests.tryStartTracked(heartbeatRequestLanePresence)
	if !ok {
		return gen, errHeartbeatRequestInFlight
	}
	return gen, postHeartbeatAfterStart(client, cfg, path, payload, out, finish)
}
func postHeartbeatWithClientIfGeneration(client *http.Client, cfg Config, path string, payload, out any, expectedGen uint64) error {
	finish, err := heartbeatRequests.tryStartIfGeneration(heartbeatRequestLanePresence, expectedGen)
	if err != nil {
		return err
	}
	return postHeartbeatAfterStart(client, cfg, path, payload, out, finish)
}
func postHeartbeatAfterStart(client *http.Client, cfg Config, path string, payload, out any, finish func(bool)) error {
	if f, ok := payload.(map[string]any); path == "/api/agent/heartbeat" && ok {
		f["portAccessLimitsSupported"], f["ipAccessLimitsSupported"], f["connectionLimitsSupported"] = true, true, true
	}
	err := postWithClientToPanelURL(client, cfg, currentPanelURL(cfg), path, payload, out)
	finish(err == nil)
	return err
}
func postWithClientToPanelURL(client *http.Client, cfg Config, panelURL, path string, payload, out any) error {
	if path != "/api/agent/register" {
		if err := ensureAgentInstallationRegistered(cfg); err != nil {
			return err
		}
	}
	if agentSuperseded.Load() {
		return quietSupersededAgentResponse(out)
	}
	negRetry, rejRetry, err := false, false, error(nil)
	for range 4 {
		if agentShuttingDown.Load() {
			return context.Canceled
		}
		if err = postOnceWithClientToPanelURL(client, cfg, panelURL, path, payload, out); err == nil {
			return nil
		}
		var att *agentRequestAttemptError
		has := errors.As(err, &att) && att != nil
		if has && att.responseAuthenticated {
			return err
		}
		if has && !att.responseAuthenticated && att.authResult == agentAuthResultRejected && att.auth.version == "v2" && !rejRetry {
			rejRetry = true
			continue
		}
		if isClockSyncCandidateError(err) && !(has && att.auth.version == "v2") && has && !att.auth.challengeKnownAtStart && agentAuthChallengeV2Known(panelURL) && !negRetry {
			negRetry = true
			continue
		}
		return err
	}
	return err
}

type agentSyncRequestEnvelope struct {
	Path           string `json:"path"`
	Payload        any    `json:"payload"`
	InstallationID string `json:"installationId"`
}

func postOnceWithClientToPanelURL(client *http.Client, cfg Config, panelURL, path string, payload, out any) error {
	if agentSuperseded.Load() {
		return quietSupersededAgentResponse(out)
	}
	var iv [aes.BlockSize]byte
	var plain, body []byte
	var req *http.Request
	var auth agentRequestAuth
	var bodyBufP *[]byte
	panelURL = strings.TrimRight(strings.TrimSpace(panelURL), "/")
	if err := runErr(
		func() error { return errIf(client == nil, "nil panel HTTP client") },
		func() error { return errIf(panelURL == "", "panel URL is empty") },
		func() (e error) {
			plain, e = json.Marshal(agentSyncRequestEnvelope{Path: path, Payload: payload, InstallationID: currentAgentInstallationID()})
			return e
		},
		func() (e error) { _, e = rand.Read(iv[:]); return e },
		func() (e error) {
			bodyBufP = getFrameBuf(len(plain)*2 + 160)
			body, e = encryptRawFrameWithIV(*bodyBufP, plain, iv[:], cfg.Token, time.Now().UnixMilli())
			*bodyBufP = body
			return e
		},
		func() (e error) {
			req, e = http.NewRequest("POST", panelURL+"/api/sync", bytes.NewReader(body))
			return e
		},
		func() (e error) {
			auth, e = newAgentRequestAuthWithBodies(req.Context(), client, panelURL, cfg.Token, req.Method, req.URL.Path, body, body)
			return e
		},
	); err != nil {
		doIf(bodyBufP != nil, func() { putFrameBuf(bodyBufP) })
		return err
	}
	defer putFrameBuf(bodyBufP)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+auth.proof)
	res, err := client.Do(req)
	if agentSuperseded.Load() {
		if res != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
			_ = res.Body.Close()
		}
		return quietSupersededAgentResponse(out)
	}
	if err != nil {
		logAgentCommError("post:"+path, err)
		return wrapAgentRequestAttemptError(err, auth, "", false)
	}
	defer res.Body.Close()
	observeAgentAuthCapability(panelURL, res.Header.Get(agentAuthCapabilityHeader))
	authResult := res.Header.Get(agentAuthResultHeader)
	respAuth := strings.EqualFold(strings.TrimSpace(authResult), agentAuthResultAccepted)
	const maxPanelResponseBytes = 32 << 20
	resBody, readErr := io.ReadAll(io.LimitReader(res.Body, maxPanelResponseBytes+1))
	if readErr != nil {
		return wrapAgentRequestAttemptError(readErr, auth, authResult, respAuth)
	}
	if len(resBody) > maxPanelResponseBytes {
		return wrapAgentRequestAttemptError(errors.New("panel response exceeds 32 MiB limit"), auth, authResult, respAuth)
	}
	decodedBody, decrypted, decryptErr := resBody, false, error(nil)
	var respEnv envelope
	if json.Unmarshal(resBody, &respEnv) == nil && respEnv.V == 1 {
		if p, derr := decryptForPanel(respEnv, cfg.Token, panelURL, res.Header.Get(encryptedResponseClockHeader)); derr == nil {
			decodedBody, decrypted, respAuth = p, true, true
		} else {
			decryptErr = derr
		}
	}
	doIf(auth.version == "v2" && !respAuth && strings.EqualFold(strings.TrimSpace(authResult), agentAuthResultRejected), func() { invalidateAgentAuthChallenges(panelURL, auth.challengeGeneration) })
	if res.StatusCode >= 300 {
		return wrapAgentRequestAttemptError(agentHTTPStatusError{res.StatusCode, res.Status, mapBool(decryptErr != nil, fmt.Sprint(decryptErr), formatPanelErrorBody(decodedBody))}, auth, authResult, respAuth)
	}
	if decryptErr != nil || !decrypted {
		return wrapAgentRequestAttemptError(mapBool(decryptErr != nil, decryptErr, errors.New("panel response was not encrypted")), auth, authResult, mapBool(decryptErr != nil, respAuth, false))
	}
	if err := json.Unmarshal(decodedBody, out); err != nil {
		return wrapAgentRequestAttemptError(err, auth, authResult, respAuth)
	}
	observeAgentOwnershipResponse(decodedBody, decrypted)
	return nil
}
func formatPanelErrorBody(body []byte) string {
	var pe panelErrorResp
	if len(body) > 0 && len(body) <= 64*1024 && json.Unmarshal(body, &pe) == nil {
		parts := appendIf(appendIf(appendIf(nil, pe.Error != "", pe.Error), pe.Message != "" && pe.Message != pe.Error, pe.Message), pe.Hint != "", "提示: "+pe.Hint)
		if len(parts) > 0 {
			out := strings.Join(parts, "；")
			if len(out) > maxPanelErrorBodyBytes {
				return out[:maxPanelErrorBodyBytes]
			}
			return out
		}
	}
	trimmed := strings.TrimSpace(string(body[:min(len(body), maxPanelErrorBodyBytes*2)]))
	if len(trimmed) > maxPanelErrorBodyBytes {
		return trimmed[:maxPanelErrorBodyBytes]
	}
	return trimmed
}
func logAgentCommError(scope string, err error) {
	if err == nil || agentSuperseded.Load() {
		return
	}
	scope = mapBool(strings.TrimSpace(scope) != "", strings.TrimSpace(scope), "unknown")
	if isTransientAgentCommError(err) {
		logRateLimited("agent-comm-transient:"+scope, 5*time.Minute, "agent communication temporary issue scope=%s: %v", scope, err)
	} else {
		logRateLimited("agent-comm-error:"+scope, agentReportLogInterval, "agent communication error scope=%s: %v", scope, err)
	}
}
func containsAnyMarker(msg string, markers []string) bool {
	return slices.ContainsFunc(markers, func(m string) bool { return strings.Contains(msg, m) })
}
func isTransientAgentCommError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(strings.TrimSpace(err.Error()))
	return msg != "" && !containsAnyMarker(msg, []string{"400 bad request", "401 unauthorized", "403 forbidden", "mac verification failed", "invalid encrypted request", "decryption failed"}) &&
		containsAnyMarker(msg, []string{"520", "502 bad gateway", "503 service unavailable", "504 gateway timeout", "internal_error", "stream error", "connection reset", "connection refused", "connection aborted", "unexpected eof", "eof", "timeout", "temporarily unavailable", "tls handshake timeout", "no such host"})
}
func isRetryableHeartbeatError(err error) bool {
	var ne net.Error
	var se agentHTTPStatusError
	return err != nil && (errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && (ne.Timeout() || ne.Temporary())) ||
		(errors.As(err, &se) && (se.StatusCode == http.StatusRequestTimeout || se.StatusCode == http.StatusTooEarly || se.StatusCode == http.StatusTooManyRequests || se.StatusCode >= http.StatusInternalServerError)) ||
		isTransientAgentCommError(err))
}
func isClockSyncCandidateError(err error) bool {
	var att *agentRequestAttemptError
	if err == nil || (errors.As(err, &att) && att != nil && att.responseAuthenticated) {
		return false
	}
	msg := strings.ToLower(err.Error())
	return !strings.Contains(msg, "mac verification failed") && containsAnyMarker(msg, []string{"timestamp", "replay protection", "400 bad request", "401 unauthorized", "event stream status: 400", "event stream status: 401", "invalid encrypted request", "decryption failed"})
}
func agentEventStream(cfg Config) {
	for delay := 3 * time.Second; !agentSuperseded.Load() && !agentShuttingDown.Load(); {
		startedAt := time.Now()
		if err := runAgentEventStream(cfg); err != nil {
			logAgentCommError("event-stream", err)
			var att *agentRequestAttemptError
			has := errors.As(err, &att) && att != nil
			chRetry := has && !att.responseAuthenticated && ((att.authResult == agentAuthResultRejected && att.auth.version == "v2") ||
				(isClockSyncCandidateError(err) && att.auth.version != "v2" && !att.auth.challengeKnownAtStart && agentAuthChallengeV2Known(currentPanelURL(cfg))))
			if chRetry {
				delay = 3 * time.Second
			}
			if !sleepInterruptibleOnShutdown(delay) {
				return
			}
			if !chRetry {
				if time.Since(startedAt) >= 5*time.Minute {
					delay = 3 * time.Second
				} else {
					delay = min(delay*2, 30*time.Second)
				}
			}
			continue
		}
		delay = 3 * time.Second
	}
}
func runAgentEventStream(cfg Config) error {
	if err := ensureAgentInstallationRegistered(cfg); err != nil || agentSuperseded.Load() {
		return err
	}
	env, err := encrypt(map[string]any{"agentVersion": Version, "installationId": currentAgentInstallationID()}, cfg.Token)
	if err != nil {
		return err
	}
	query, _ := json.Marshal(env)
	var gen uint64
	var panelURL string
	streamCtx, cancel := context.WithCancel(context.Background())
	shuttingDown := false
	withLock(&panelURLStream.Mutex, func() {
		if agentShuttingDown.Load() || agentSuperseded.Load() {
			shuttingDown = true
			return
		}
		if panelURLStream.cancel != nil {
			panelURLStream.cancel()
		}
		panelURLStream.generation++
		gen, panelURL = panelURLStream.generation, currentPanelURL(cfg)
		panelURLStream.url, panelURLStream.cancel = panelURL, cancel
	})
	if shuttingDown {
		cancel()
		return context.Canceled
	}
	defer func() {
		withLock(&panelURLStream.Mutex, func() {
			doIf(panelURLStream.generation == gen, func() { panelURLStream.cancel, panelURLStream.url = nil, "" })
		})
		cancel()
	}()
	req, err := http.NewRequestWithContext(streamCtx, "GET", panelURL+"/api/stream?e="+url.QueryEscape(string(query)), nil)
	if err != nil {
		return err
	}
	authCtx, authCancel := context.WithTimeout(req.Context(), agentAuthChallengeWaitTimeout)
	auth, err := newAgentRequestAuthWithBodies(authCtx, agentEventHTTPClient, panelURL, cfg.Token, req.Method, req.URL.Path, nil, query)
	authCancel()
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Authorization", "Bearer "+auth.proof)
	resp, err := agentEventHTTPClient.Do(req)
	if err != nil {
		return wrapAgentRequestAttemptError(err, auth, "", false)
	}
	defer resp.Body.Close()
	observeAgentAuthCapability(panelURL, resp.Header.Get(agentAuthCapabilityHeader))
	wallNow, monoNow := encryptedResponseWallNow(), encryptedResponseMonotonicNow()
	sOff, hasSOff := parseEncryptedResponseClockOffsetAt(resp.Header.Get(encryptedResponseClockHeader), wallNow)
	sAnchor := encryptedResponseClockAnchor{wallNow.Add(sOff).Round(0), monoNow}
	if resp.StatusCode != http.StatusOK {
		errTimer := time.AfterFunc(5*time.Second, func() { _ = resp.Body.Close() })
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		errTimer.Stop()
		ar := resp.Header.Get(agentAuthResultHeader)
		respAuth := strings.EqualFold(strings.TrimSpace(ar), agentAuthResultAccepted)
		doIf(auth.version == "v2" && !respAuth && strings.EqualFold(strings.TrimSpace(ar), agentAuthResultRejected), func() { invalidateAgentAuthChallenges(panelURL, auth.challengeGeneration) })
		return wrapAgentRequestAttemptError(fmt.Errorf("event stream status: %s: %s", resp.Status, strings.TrimSpace(string(body))), auth, ar, respAuth)
	}
	agentEventStreamConnected.Store(true)
	defer agentEventStreamConnected.Store(false)
	wakeHeartbeatFromSSE(true)
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64*1024), 8<<20)
	var inactive atomic.Bool
	timer := time.AfterFunc(75*time.Second, func() { inactive.Store(true); _ = resp.Body.Close() })
	defer timer.Stop()
	normPanelURL := normalizePanelURL(panelURL)
	dataPrefix := []byte("data:")
	lastReset := time.Now()
	const maxSSEEventBytes = 8 << 20
	var data bytes.Buffer
	for sc.Scan() {
		if now := time.Now(); now.Sub(lastReset) >= time.Second {
			timer.Reset(75 * time.Second)
			lastReset = now
		}
		line := sc.Bytes()
		if len(line) == 0 {
			if data.Len() > 0 {
				srvHdr := ""
				if hasSOff && normPanelURL != "" {
					encryptedResponseClockMu.RLock()
					_, hasClk := encryptedResponseClock[normPanelURL]
					encryptedResponseClockMu.RUnlock()
					if !hasClk {
						srvHdr = strconv.FormatInt(encryptedResponseAnchorPanelNow(sAnchor, encryptedResponseMonotonicNow()).UnixMilli(), 10)
					}
				}
				var ev envelope
				var msg agentEventMessage
				if json.Unmarshal(data.Bytes(), &ev) == nil && ev.V == 1 {
					if plain, derr := decryptForPanel(ev, cfg.Token, panelURL, srvHdr); derr == nil && json.Unmarshal(plain, &msg) == nil && dispatchAgentEvent(cfg, msg) {
						return nil
					}
				}
				if data.Cap() > 256*1024 {
					data = bytes.Buffer{}
				} else {
					data.Reset()
				}
			}
		} else if rest, ok := bytes.CutPrefix(line, dataPrefix); ok {
			trimmed := bytes.TrimSpace(rest)
			extra := len(trimmed)
			if data.Len() > 0 {
				extra++
			}
			if data.Len()+extra > maxSSEEventBytes {
				data = bytes.Buffer{}
				return errors.New("event stream message exceeds 8 MiB limit")
			}
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.Write(trimmed)
		}
	}
	return mapBool[error](inactive.Load(), errors.New("event stream inactive for 75s"), mapBool[error](sc.Err() != nil, sc.Err(), io.EOF))
}
func dispatchAgentEvent(cfg Config, msg agentEventMessage) bool {
	switch msg.Type {
	case "agent-upgrade":
		var up agentUpgrade
		doIf(json.Unmarshal(msg.Data, &up) == nil, func() { go selfUpgrade(cfg, &up) })
	case "agent-uninstall":
		var d agentUninstallDirective
		if json.Unmarshal(msg.Data, &d) == nil {
			d.Requested = true
			handleAgentUninstall(&d)
			return true
		}
	case "agent-superseded":
		markAgentSuperseded()
		return true
	case "agent-refresh":
		var r agentRefreshEvent
		_ = json.Unmarshal(msg.Data, &r)
		doIf(strings.Contains(strings.ToLower(r.Reason), "selftest"), func() { go triggerImmediateSelfTestPull(cfg) })
		wakeHeartbeatFromSSE(r.Urgent)
	case "agent-panel-url":
		var u agentPanelURLUpdate
		doIf(json.Unmarshal(msg.Data, &u) == nil, func() { go handlePanelURLUpdateDirective(cfg, u) })
	case "agent-desired-state":
		var push agentDesiredStatePush
		doIf(json.Unmarshal(msg.Data, &push) == nil, func() { agentDesiredStatePushes.schedule(cfg, push) })
	}
	return false
}
func handleAgentDesiredStatePush(cfg Config, push agentDesiredStatePush) {
	if agentSuperseded.Load() || (push.DesiredState == nil && push.GuardRules == nil && push.RunningRules == nil && push.RuleLatencyProbes == nil && len(push.StateSignatures) == 0) {
		return
	}
	if push.DesiredState != nil && desiredStateRevisionIsStale(push.DesiredState) {
		wakeHeartbeatForStaleDesiredState()
		return
	}
	remapDesiredPushInternalLoopbackPorts(&push)
	doIf(push.GuardRules != nil || push.RunningRules != nil || push.RuleLatencyProbes != nil || len(push.StateSignatures) > 0, func() {
		rememberDesiredRunningRules(applyHeartbeatState(heartbeatResp{RunningRules: push.RunningRules, RuleLatencyProbes: push.RuleLatencyProbes, GuardRules: push.GuardRules, StateSignatures: push.StateSignatures}).RunningRules)
	})
	doIf(push.GuardRules != nil, func() {
		stopObsoleteProtocolGuardsBeforeActions(push.GuardRules, desiredStateActions(push.DesiredState))
	})
	done := syncDesiredState(cfg, push.DesiredState)
	doIf(push.GuardRules != nil, func() { syncProtocolGuardsAfterActions(cfg, push.GuardRules, done) })
	requestLocalRuntimeStateUpload()
}
