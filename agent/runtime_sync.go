package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const realmRuntimeServiceName = "justforward-realm-runtime"

var (
	gostAPIDir, realmAPIDir, realmBinaryPath   = "/run/justforward-agent/gost-api", primaryRealmAPIDir, primaryRealmBinaryPath
	realmSupportsUnixAPIFn, runCmdT, cacheSvc  = realmBinarySupportsUnixAPI, commandCombinedOutputWithTimeout, cacheManagedServiceActivity
	realmCapCacheMu, realmRuntimeMu            sync.Mutex
	realmCapCache                              = map[string][3]int64{}
	realmDynamicEndpoints                      = map[string]PortForwardSpec{}
	realmDynamicSyncedGeneration               uint64
	realmRehydrateInFlight, realmRehydratePend atomic.Bool
	rustDataplane                              = &rustDataplaneClient{pending: map[uint64]chan rustDataplaneMessage{}, activeRules: map[string]guardRule{}}
	unixClientPoolMu                           sync.Mutex
	unixClientPool                             = map[unixClientPoolKey]pooledUnixClientEntry{}
)

type unixClientPoolKey struct {
	sock        string
	gost        bool
	modTimeNano int64
}

type pooledUnixClientEntry struct {
	api       unixAPIClient
	transport *http.Transport
	lastUsed  int64
}

func closeAllPooledUnixClients() {
	var toClose []*http.Transport
	unixClientPoolMu.Lock()
	for _, entry := range unixClientPool {
		toClose = append(toClose, entry.transport)
	}
	clear(unixClientPool)
	unixClientPoolMu.Unlock()
	for _, tr := range toClose {
		if tr != nil {
			tr.CloseIdleConnections()
		}
	}
}
func closePooledUnixClientsForSocket(sock string) {
	cleanSock := filepath.Clean(strings.TrimSpace(sock))
	if cleanSock == "" || cleanSock == "." {
		return
	}
	var toClose []*http.Transport
	unixClientPoolMu.Lock()
	for k, entry := range unixClientPool {
		if k.sock == cleanSock {
			toClose = append(toClose, entry.transport)
			delete(unixClientPool, k)
		}
	}
	unixClientPoolMu.Unlock()
	for _, tr := range toClose {
		if tr != nil {
			tr.CloseIdleConnections()
		}
	}
}

type unixAPIClient struct {
	client     *http.Client
	pfx, label string
	gost       bool
}
type unixAPIError struct {
	label        string
	status, code int
}
type gostOp struct {
	method, col, name string
	obj, prev         map[string]any
}
type realmEndpointSnapshot struct {
	ID, Listen, Remote string
	TCPListening       bool `json:"tcp_listening"`
	UDPListening       bool `json:"udp_listening"`
}
type realmEndpointsResp struct{ Endpoints []realmEndpointSnapshot }
type rustDataplaneGuardStat struct {
	RuleID   int    `json:"ruleId"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	TCPReady bool   `json:"tcpReady"`
	UDPReady bool   `json:"udpReady"`
	In       uint64 `json:"in"`
	Out      uint64 `json:"out"`
	Conns    uint64 `json:"conns"`
	Epoch    string `json:"epoch"`
}
type rustDataplaneMessage struct {
	Type         string                   `json:"type"`
	Error        string                   `json:"error,omitempty"`
	Protocol     string                   `json:"protocol,omitempty"`
	ID           uint64                   `json:"id,omitempty"`
	OK           bool                     `json:"ok,omitempty"`
	ActiveGuards []string                 `json:"activeGuards,omitempty"`
	Guards       []rustDataplaneGuardStat `json:"guards,omitempty"`
	RuleID       int                      `json:"ruleId,omitempty"`
	TunnelID     int                      `json:"tunnelId,omitempty"`
	ListenPort   int                      `json:"listenPort,omitempty"`
}
type rustDataplaneClient struct {
	syncMu, mu, rpcMu               sync.Mutex
	enabled, processAlive, stopping atomic.Bool
	binaryPath                      string
	rpcTimeout                      time.Duration
	cmd                             *exec.Cmd
	stdin                           io.WriteCloser
	exited                          chan struct{}
	nextID                          atomic.Uint64
	pending                         map[uint64]chan rustDataplaneMessage
	activeRules                     map[string]guardRule
	lastCfg                         Config
	lastDesired                     []guardRule
	consecutiveStartFails           int
	nextStartAllowedAt              time.Time
}

func when(c bool, fn func()) { doIf(c, fn) }
func eachMap[K comparable, V any](m map[K]V, fn func(K, V)) {
	for k, v := range m {
		fn(k, v)
	}
}
func withMu(mu sync.Locker, fn func())              { mu.Lock(); defer mu.Unlock(); fn() }
func unmarshalJSON(b []byte, dst any) bool          { return json.Unmarshal(b, dst) == nil }
func asMap(v any) map[string]any                    { m, _ := v.(map[string]any); return m }
func gostSvcs(m map[string]any) []any               { s, _ := m["services"].([]any); return s }
func noopTrue() bool                                { return true }
func gid(r, p int) string                           { return guardID(guardRule{RuleID: r, ListenPort: p}) }
func (e *unixAPIError) Error() string               { return fmt.Sprintf("%s %d/%d", e.label, e.status, e.code) }
func localGostAPI(s string) (unixAPIClient, func()) { return unixClient(s, true) }
func realmSock(s string) string                     { return filepath.Join(realmAPIDir, s+".sock") }
func realmTunnelExitSocketPath() string             { return realmSock(realmTunnelExitServiceName) }
func epID(p int, pr string) string {
	return fmt.Sprintf("jf-port-%d-%s", p, normalizeForwardProtocol(pr))
}
func stopRustDataplane()                           { rustDataplane.stop() }
func (c *rustDataplaneClient) isEnabled() bool     { return c != nil && c.enabled.Load() }
func (c *rustDataplaneClient) live() bool          { return c.isEnabled() && c.processAlive.Load() }
func (c *rustDataplaneClient) disableAndFallback() { c.stop(); c.stopping.Store(false) }
func hasHealthyAdoptedRealmSharedService() bool    { return adoptedRealm(false) }
func hasHealthyAdoptedRealmTunnelService() bool    { return adoptedRealm(true) }
func removeDynamicRealmEndpoint(p int, pr string)  { rmRealmLanes(p, pr, realmRemovalLanes(pr)) }
func isGostPath(s, p string) bool {
	return (s == runtimeServiceName && p == runtimeConfigPath) || (s == tunnelRuntimeServiceName && p == tunnelRuntimeConfigPath)
}
func (a unixAPIClient) delEP(c context.Context, id string) {
	_, _ = a.request(c, "DELETE", "/endpoints/"+url.PathEscape(id), nil)
}
func (a unixAPIClient) getJSON(c context.Context, p string, d any) bool {
	b, e := a.request(c, "GET", p, nil)
	return e == nil && unmarshalJSON(b, d)
}
func (c *rustDataplaneClient) syncGuards(cfg Config, r, d []guardRule) ([]guardRule, error) {
	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	return c.syncGuardsLocked(cfg, r, d)
}
func normalizedGostManagedServiceName(s, p string) string {
	s = strings.TrimSpace(s)
	return mapBool(s != "", s, mapBool(p == runtimeConfigPath, runtimeServiceName, mapBool(p == tunnelRuntimeConfigPath, tunnelRuntimeServiceName, "")))
}
func newUnixTransport(sock string) *http.Transport {
	d := &net.Dialer{Timeout: 3 * time.Second}
	return &http.Transport{
		DialContext:           func(c context.Context, _, _ string) (net.Conn, error) { return d.DialContext(c, "unix", sock) },
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       60 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
}
func unixClient(sock string, gost bool) (unixAPIClient, func()) {
	cleanSock := filepath.Clean(strings.TrimSpace(sock))
	if info, err := os.Stat(cleanSock); err == nil && info != nil && info.Mode()&os.ModeSocket != 0 {
		key := unixClientPoolKey{sock: cleanSock, gost: gost, modTimeNano: info.ModTime().UnixNano()}
		nowNano := monotonicNowNs()
		unixClientPoolMu.Lock()
		if entry, ok := unixClientPool[key]; ok {
			entry.lastUsed = nowNano
			unixClientPool[key] = entry
			unixClientPoolMu.Unlock()
			return entry.api, func() {}
		}
		var evicted []*http.Transport
		for k, entry := range unixClientPool {
			if k.sock == cleanSock && k.gost == gost {
				evicted = append(evicted, entry.transport)
				delete(unixClientPool, k)
			}
		}
		for len(unixClientPool) >= 8 {
			var oldestKey unixClientPoolKey
			var oldestTS int64
			first := true
			for k, entry := range unixClientPool {
				if first || entry.lastUsed < oldestTS {
					oldestKey, oldestTS, first = k, entry.lastUsed, false
				}
			}
			if !first {
				evicted = append(evicted, unixClientPool[oldestKey].transport)
				delete(unixClientPool, oldestKey)
			} else {
				break
			}
		}
		tr := newUnixTransport(cleanSock)
		api := unixAPIClient{
			client: &http.Client{
				Transport:     tr,
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			},
			pfx:   mapBool(gost, "/config", ""),
			label: mapBool(gost, "GOST", "Realm"),
			gost:  gost,
		}
		unixClientPool[key] = pooledUnixClientEntry{api: api, transport: tr, lastUsed: nowNano}
		unixClientPoolMu.Unlock()
		for _, oldTr := range evicted {
			if oldTr != nil {
				oldTr.CloseIdleConnections()
			}
		}
		return api, func() {}
	}
	tr := newUnixTransport(sock)
	return unixAPIClient{&http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, mapBool(gost, "/config", ""), mapBool(gost, "GOST", "Realm"), gost}, tr.CloseIdleConnections
}
func unixDo(sock string, gost bool, d time.Duration, fn func(context.Context, unixAPIClient) error) error {
	api, closeIdle := unixClient(sock, gost)
	defer closeIdle()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return fn(ctx, api)
}
func (api unixAPIClient) request(ctx context.Context, method, path string, obj any) ([]byte, error) {
	var body io.Reader
	if obj != nil {
		raw, err := json.Marshal(obj)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+api.pfx+path, body)
	if err != nil {
		return nil, err
	}
	if api.gost || obj != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := api.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s local API unavailable: %w", api.label, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 16<<20 {
		return nil, errors.New("API response too large")
	}
	var env struct{ Code int }
	if ok, sc := unmarshalJSON(data, &env), resp.StatusCode; sc < 200 || sc >= 300 || ((!api.gost || method != "GET") && (!ok || env.Code != 0)) {
		if sc >= 200 && sc < 300 && !ok {
			return nil, errors.New("invalid API ack")
		}
		return nil, &unixAPIError{api.label, sc, env.Code}
	}
	return data, nil
}
func (api unixAPIClient) pollGet(ctx context.Context, path string) ([]byte, error) {
	dl := time.Now().Add(2 * time.Second)
	for {
		data, err := api.request(ctx, "GET", path, nil)
		if err == nil || time.Now().After(dl) || ctx.Err() != nil || !(errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(err.Error(), "no such file") || strings.Contains(err.Error(), "connection refused")) {
			return data, err
		}
		t := time.NewTimer(50 * time.Millisecond)
		select {
		case <-t.C:
		case <-ctx.Done():
			stopProtocolGuardRateTimer(t)
			return nil, ctx.Err()
		}
	}
}
func probeUnixJSON(sock, path string, d time.Duration, gost bool, dst any) bool {
	info, err := os.Stat(strings.TrimSpace(sock))
	if err != nil || info.IsDir() {
		return false
	}
	attempts := pick(d >= 1500*time.Millisecond, 2, 1)
	for i := range attempts {
		if unixDo(sock, gost, d, func(c context.Context, a unixAPIClient) error {
			return pick[error](a.getJSON(c, path, dst), nil, os.ErrInvalid)
		}) == nil {
			return true
		}
		if i+1 < attempts {
			if !sleepInterruptibleOnShutdown(150 * time.Millisecond) {
				return false
			}
		}
	}
	return false
}

var errGostFullRestartRequired = errors.New("gost full restart required")

func isDeadUnixSocketError(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT)
}
func gostHasSock(c map[string]any, sock string, emptyPfx bool) bool {
	a := asMap(c["api"])
	return a["addr"] == "unix://"+sock && (!emptyPfx || strings.TrimRight(strings.TrimSpace(asStr(a["pathPrefix"])), "/") == "")
}
func normalizedGostValue(value any) any { return normalizedGostValueWithScope(value, false, false) }
func normalizedGostValueWithScope(value any, inForwarder, inForwarderNode bool) any {
	switch v := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, item := range v {
			if meta, ok := item.(map[string]any); k == "metadata" && ok {
				norm, col := make(map[string]any, len(meta)), false
				for nk, nv := range meta {
					prev, ex := norm[strings.ToLower(nk)]
					col, norm[strings.ToLower(nk)] = col || (ex && !reflect.DeepEqual(prev, nv)), nv
				}
				when(len(meta) > 0, func() { out[k] = pick[any](col, meta, norm) })
			} else if h, ok := item.(map[string]any); !(inForwarderNode && (k == "connector" || k == "dialer") && ok && len(h) == 1 && (h["type"] == "tcp" || h["type"] == "udp")) {
				dur := slices.Contains([]string{"failTimeout", "timeout", "reload", "ttl", "validity"}, k)
				if s, ok := item.(string); dur && ok {
					d, err := time.ParseDuration(s)
					when(err == nil, func() { item = float64(d) })
				}
				n := normalizedGostValueWithScope(item, k == "forwarder", inForwarder && k == "nodes")
				when(n != nil && !((dur || k == "maxFails") && item == float64(0)), func() { out[k] = n })
			}
		}
		return pick[any](len(out) == 0, nil, out)
	case []any:
		out := make([]any, len(v))
		for i, it := range v {
			out[i] = normalizedGostValueWithScope(it, false, inForwarderNode)
		}
		return pick[any](len(out) == 0, nil, out)
	case string:
		return pick[any](v == "", nil, v)
	}
	return value
}

// prepareGostAPIPayload converts Go struct time.Duration strings (e.g.
// selector.failTimeout = "15s") outside untyped "metadata" maps into integer
// nanoseconds before sending JSON to GOST's Unix HTTP API, because GOST's
// HTTP API uses encoding/json without Viper's string-duration decode hook.
func prepareGostAPIPayload(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			if k == "metadata" {
				out[k] = item
				continue
			}
			if s, ok := item.(string); ok && slices.Contains([]string{"failTimeout", "timeout", "reload", "ttl", "validity"}, k) {
				if d, err := time.ParseDuration(s); err == nil {
					out[k] = int64(d)
					continue
				}
			}
			out[k] = prepareGostAPIPayload(item)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, it := range v {
			out[i] = prepareGostAPIPayload(it)
		}
		return out
	}
	return value
}
func checkGostGlobalSyncEligible(live, desired map[string]any) string {
	for _, p := range [2][2]map[string]any{{live, desired}, {desired, live}} {
		for k, val := range p[0] {
			if !slices.Contains([]string{"services", "chains", "limiters", "api"}, k) && !reflect.DeepEqual(normalizedGostValue(val), normalizedGostValue(p[1][k])) {
				return "global-config-changed"
			}
		}
	}
	return ""
}
func planGostDelta(live, desired map[string]any) ([]gostOp, string, error) {
	if reason := checkGostGlobalSyncEligible(live, desired); reason != "" {
		return nil, reason, nil
	}
	unhealthySvcs := map[string]bool{}
	for _, it := range gostSvcs(live) {
		m := asMap(it)
		if name, _ := m["name"].(string); name != "" {
			if st := asMap(m["status"])["state"]; st == "closed" || st == "failed" {
				unhealthySvcs[name] = true
			}
		}
	}
	objs := func(cfg map[string]any, col string) (map[string]map[string]any, error) {
		res := map[string]map[string]any{}
		items, ok := cfg[col].([]any)
		if !ok {
			return res, pick[error](cfg[col] == nil, nil, fmt.Errorf("invalid GOST %s list", col))
		}
		for _, raw := range items {
			obj, ok := raw.(map[string]any)
			name, _ := obj["name"].(string)
			if !ok || len(name) == 0 || len(name) > 128 || name == "." || name == ".." || res[name] != nil || strings.Trim(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") != "" {
				return nil, fmt.Errorf("invalid or duplicate GOST %s object", col)
			}
			res[name] = maps.Clone(obj)
			when(col == "services", func() { delete(res[name], "status") })
		}
		return res, nil
	}
	var ops [9][]gostOp
	idx := [3][3]int{{1, 2, 8}, {3, 4, 7}, {6, 5, 0}}
	for ci, col := range [3]string{"limiters", "chains", "services"} {
		old, e1 := objs(live, col)
		next, e2 := objs(desired, col)
		if err := pick(e1 != nil, e1, e2); err != nil {
			return nil, "", err
		}
		add := func(s int, m, n string) {
			ops[idx[ci][s]] = append(ops[idx[ci][s]], gostOp{m, col, n, pick(m == "DELETE", old[n], next[n]), pick(m == "PUT", old[n], nil)})
		}
		each(slices.Sorted(maps.Keys(old)), func(n string) { when(next[n] == nil, func() { add(2, "DELETE", n) }) })
		for _, n := range slices.Sorted(maps.Keys(next)) {
			when(old[n] == nil, func() { add(0, "POST", n) })
			when(old[n] != nil && ((col == "services" && unhealthySvcs[n]) || !reflect.DeepEqual(normalizedGostValue(old[n]), normalizedGostValue(next[n]))), func() { add(1, "PUT", n) })
		}
	}
	return slices.Concat(ops[:]...), "", nil
}
func removeGostServicesForPortViaAPI(svc string, port int, proto string) bool {
	svc = sanitizeServiceName(svc)
	if svc == "" || !validActionPort(port) {
		return false
	}
	sock := gostAPIDir + "/" + svc + ".sock"
	info, err := os.Stat(sock)
	if err != nil || info.IsDir() {
		return false
	}
	removed := false
	err = unixDo(sock, true, 5*time.Second, func(ctx context.Context, api unixAPIClient) error {
		liveData, err := api.pollGet(ctx, "")
		var live map[string]any
		if err != nil || !unmarshalJSON(liveData, &live) {
			return pick(err != nil, err, errors.New("invalid live GOST config"))
		}
		for _, it := range gostSvcs(live) {
			m := asMap(it)
			name, _ := m["name"].(string)
			addr, _ := m["addr"].(string)
			lProto := asStr(asMap(m["listener"])["type"])
			if lProto == "" {
				lProto = asStr(asMap(m["handler"])["type"])
			}
			if name == "" || addrPort(addr) != port || !runtimeProtocolsOverlap(normalizeRuntimeProtocol(lProto), proto) {
				continue
			}
			if _, derr := api.request(ctx, "DELETE", "/services/"+url.PathEscape(name), nil); derr == nil {
				removed = true
			}
		}
		return nil
	})
	return err == nil && removed
}
func applyGostDelta(ctx context.Context, api unixAPIClient, ops []gostOp, setRestore func(func() bool)) error {
	var undo []gostOp
	isCode := func(err error, c int) bool { var e *unixAPIError; return errors.As(err, &e) && e.code == c }
	pathOf := func(o gostOp) string {
		return pick(o.method == "POST", "/"+o.col, "/"+o.col+"/"+url.PathEscape(o.name))
	}
	restoreFn := func() bool {
		rctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		ok := true
		for _, op := range slices.Backward(undo) {
			_, err := api.request(rctx, op.method, pathOf(op), pick[any](op.method == "DELETE", nil, prepareGostAPIPayload(op.obj)))
			ok = ok && (err == nil || (op.method == "DELETE" && isCode(err, 40004)) || (op.method == "POST" && isCode(err, 40002)))
		}
		api.client.CloseIdleConnections()
		return ok
	}
	when(setRestore != nil, func() { setRestore(restoreFn) })
	inv := map[string]string{"DELETE": "POST", "PUT": "PUT", "POST": "DELETE"}
	for _, op := range ops {
		if _, err := api.request(ctx, op.method, pathOf(op), pick[any](op.method == "DELETE", nil, prepareGostAPIPayload(op.obj))); !(op.method == "DELETE" && isCode(err, 40004)) {
			u := gostOp{inv[op.method], op.col, op.name, pick(op.method == "PUT", op.prev, pick[map[string]any](op.method == "DELETE", op.obj, nil)), nil}
			when(!(op.method == "POST" && isCode(err, 40002)), func() { undo = append(undo, u) })
			if err != nil {
				when(setRestore == nil, func() { restoreFn() })
				return fmt.Errorf("%s %s/%s: %w", strings.ToLower(op.method), op.col, op.name, err)
			}
		}
	}
	return nil
}
func protectGostRuntimeRollback(tx *managedConfigTransaction) {
	if tx != nil {
		for _, b := range tx.backups {
			svc := normalizedGostManagedServiceName(b.spec.ServiceName, b.spec.Path)
			var prev, des map[string]any
			if sock := gostAPIDir + "/" + svc + ".sock"; isGostPath(svc, b.spec.Path) && unmarshalJSON(b.previous, &prev) && unmarshalJSON(readBytes(b.spec.Path), &des) && gostHasSock(prev, sock, false) && gostHasSock(des, sock, false) && managedServiceActive(svc) && len(gostSvcs(des)) > 0 {
				tx.setRuntimeRestore(b.spec.Path, noopTrue)
			}
		}
	}
}
func syncGostRuntimeNative(tx *managedConfigTransaction, forceRestart bool, message *actionMessage) bool {
	if tx == nil || len(tx.backups) == 0 {
		for _, p := range [2][2]string{{runtimeServiceName, runtimeConfigPath}, {tunnelRuntimeServiceName, tunnelRuntimeConfigPath}} {
			hw, err := gostConfigHasActiveWork(readBytes(p[1]))
			when(err == nil && !hw, func() { stopManagedGostRuntime(p[0]) })
		}
		return true
	}
	fail := func(f string, a ...any) bool { message.set(f, a...); return false }
	for _, b := range tx.backups {
		path, svc := b.spec.Path, normalizedGostManagedServiceName(b.spec.ServiceName, b.spec.Path)
		if !isGostPath(svc, path) {
			continue
		}
		handled, data := false, readBytes(path)
		if !forceRestart {
			var des, prev, live map[string]any
			if len(data) == 0 || !unmarshalJSON(data, &des) {
				return fail("GOST incremental sync failed service=%s: invalid config", svc)
			}
			if len(gostSvcs(des)) == 0 {
				stopManagedGostRuntime(svc)
				tx.setRuntimeRestore(path, nil)
				_ = os.Remove(path + ".sha256")
				continue
			}
			if sock := gostAPIDir + "/" + svc + ".sock"; b.hadPrevious && unmarshalJSON(b.previous, &prev) && gostHasSock(des, sock, true) && gostHasSock(prev, sock, true) && managedServiceActive(svc) {
				tx.setRuntimeRestore(path, noopTrue)
				err := unixDo(sock, true, 30*time.Second, func(ctx context.Context, api unixAPIClient) error {
					liveData, err := api.pollGet(ctx, "")
					if err != nil || !unmarshalJSON(liveData, &live) {
						return pick(err != nil, err, errors.New("GOST local API unavailable: invalid live config"))
					}
					ops, reason, err := planGostDelta(live, des)
					if reason != "" {
						_ = os.Remove(path + ".sha256")
						return fmt.Errorf("%w: %s", errGostFullRestartRequired, reason)
					}
					setR := func(r func() bool) { tx.setRuntimeRestore(path, r) }
					when(err == nil && len(ops) > 0, func() { err = applyGostDelta(ctx, api, ops, setR) })
					return err
				})
				if handled = err == nil; err != nil {
					needRestart := errors.Is(err, errGostFullRestartRequired) || !managedServiceActive(svc) || isDeadUnixSocketError(err)
					if !needRestart {
						return fail("GOST incremental sync failed service=%s (live runtime preserved): %v", svc, err)
					}
				}
			}
		}
		if !handled {
			tx.setRuntimeRestore(path, nil)
			if err := startOrRestartManagedGostRuntime(svc, path, forceRestart || managedServiceActive(svc)); err != nil {
				return fail("GOST runtime start/restart failed service=%s: %v", svc, err)
			}
		}
		if hw, err := gostConfigHasActiveWork(data); err == nil && !hw {
			_ = os.Remove(path + ".sha256")
		} else if len(data) > 0 && writeManagedConfigAtomic(path+".sha256", []byte(fmt.Sprintf("sha256:%x", sha256.Sum256(data))), 0600) != nil && handled {
			return fail("GOST incremental sync failed service=%s: sha256 write failed", svc)
		}
	}
	return true
}
func parseRealmEPID(id string) (int, string, bool) {
	rest, ok := strings.CutPrefix(id, "jf-port-")
	i := strings.LastIndexByte(rest, '-')
	p, pr := atoi(rest[:max(i, 0)]), rest[min(max(i+1, 0), len(rest)):]
	return p, pr, ok && i > 0 && validActionPort(p) && (pr == "tcp" || pr == "udp" || pr == "both")
}
func realmBinarySupportsUnixAPI(binary string) bool {
	clean := filepath.Clean(strings.TrimSpace(binary))
	info, err := os.Stat(clean)
	if clean == "" || clean == "." || err != nil || info.IsDir() {
		return false
	}
	mtime, size := info.ModTime().UnixNano(), info.Size()
	realmCapCacheMu.Lock()
	c := realmCapCache[clean]
	realmCapCacheMu.Unlock()
	if c[2] != 0 && c[0] == mtime && c[1] == size {
		return c[2] == 2
	}
	out, runErr := runCmdT(2*time.Second, clean, "-h")
	supported := bytes.Contains(out, []byte("--api-unix"))
	if supported || runErr == nil || len(out) > 0 {
		val := int64(1)
		if supported {
			val = 2
		}
		realmCapCacheMu.Lock()
		if len(realmCapCache) >= 32 {
			clear(realmCapCache)
		}
		realmCapCache[clean] = [3]int64{mtime, size, val}
		realmCapCacheMu.Unlock()
	}
	return supported
}
func buildRealmAPIEndpointPayload(id string, s PortForwardSpec) map[string]any {
	lh := mapBool(s.BindIP == "", mapBool(hostSupportsIPv6Fn(), "[::0]", "0.0.0.0"), mapBool(isIPv6Host(s.BindIP), "["+s.BindIP+"]", s.BindIP))
	noT := s.ListenTransport == "" && s.RemoteTransport == ""
	netCfg := map[string]any{"no_tcp": s.Protocol == "udp" && noT, "use_udp": (s.Protocol == "udp" || s.Protocol == "both") && noT, "ipv6_only": false, "tcp_timeout": 10, "udp_timeout": 60, "tcp_keepalive": 30, "tcp_keepalive_probe": 5, "send_proxy": s.ProxyProtocolSend, "send_proxy_version": normalizeProxyProtocolVersion(s.ProxyProtocolVersion), "accept_proxy": s.ProxyProtocolReceive, "accept_proxy_timeout": 5}
	p := map[string]any{"id": id, "listen": fmt.Sprintf("%s:%d", lh, s.ListenPort), "remote": net.JoinHostPort(s.TargetHost, fmt.Sprintf("%d", s.TargetPort)), "network": netCfg}
	eachMap(map[string]string{"listen_interface": mapBool(!isLoopbackBindHost(s.BindIP), s.InterfaceName, ""), "listen_transport": s.ListenTransport, "remote_transport": s.RemoteTransport}, func(k, v string) { when(v != "", func() { p[k] = v }) })
	if len(s.ExtraRemotes) > 0 {
		p["extra_remotes"], p["balance"], p["failover"], netCfg["failover"] = slices.Clone(s.ExtraRemotes), mapBool(s.Balance != "", s.Balance, "roundrobin: 1"+strings.Repeat(", 1", len(s.ExtraRemotes))), true, true
	}
	return p
}
func adoptedRealm(tunnel bool) bool {
	kind, svc, n := mapBool(tunnel, "realm-tunnel", "realm-shared"), mapBool(tunnel, realmTunnelExitServiceName, realmRuntimeServiceName), 0
	each(scanOrphanedManagedProcesses(), func(p orphanedManagedProcess) { when(p.Kind == kind && p.ServiceName == svc, func() { n++ }) })
	var p struct{ Code int }
	return n == 1 && (!tunnel || bytes.Contains(readBytes(orphanRealmTunnelExitConfigPath), []byte("[[endpoints]]"))) && probeUnixJSON(filepath.Join(orphanRealmAPIDir, svc+".sock"), "/health", 2*time.Second, false, &p) && p.Code == 0
}
func cacheRealmEP(p int, pr string, a bool) {
	cacheSvc(realmProcessName(p, pr), a)
	when(runtimeProtocolsOverlap(pr, "tcp"), func() { cacheSvc(fmt.Sprintf("justforward-realm-%d", p), a) })
}
func clearLane(p int, l string) string {
	id := epID(p, l)
	delete(realmDynamicEndpoints, id)
	cacheSvc(realmProcessName(p, l), false)
	return id
}
func hasTrackedRealmOverlap(port int, proto string) bool {
	hit, m := false, protoMask(proto)
	eachMap(realmDynamicEndpoints, func(_ string, e PortForwardSpec) { hit = hit || (e.ListenPort == port && protoMask(e.Protocol)&m != 0) })
	return hit
}
func hasTrackedRealmCoverage(port int, proto string) bool {
	want := protoMask(proto)
	if want == 0 {
		return false
	}
	var covered uint8
	eachMap(realmDynamicEndpoints, func(_ string, e PortForwardSpec) {
		when(e.ListenPort == port, func() { covered |= protoMask(e.Protocol) })
	})
	return covered&want == want
}
func realmLiveEndpoints(d time.Duration) []realmEndpointSnapshot {
	var p realmEndpointsResp
	probeUnixJSON(realmSock(realmRuntimeServiceName), "/endpoints", d, false, &p)
	return p.Endpoints
}
func startRealmUnixService(svc, binary, sock string, args []string, forceRestart, startOrUpd bool) error {
	if err := os.MkdirAll(realmAPIDir, 0700); err != nil {
		return err
	}
	sig := fmt.Sprintf("%x", sha256.Sum256([]byte(binary+"\x00"+strings.Join(args, "\x00"))))
	err := pick(startOrUpd, func() error { return processSupervisor.startOrUpdate(svc, binary, args, sig) }, func() error { return startOrRestartSupervisedService(svc, binary, args, sig, forceRestart) })()
	poll := func(c context.Context, a unixAPIClient) error { _, e := a.pollGet(c, "/health"); return e }
	when(err == nil, func() { err = unixDo(sock, false, 5*time.Second, poll) })
	when(err == nil, func() { cacheSvc(svc, true) })
	return err
}
func syncRealmMissing(ctx context.Context, api unixAPIClient, updateCache bool, skip func(PortForwardSpec) bool) bool {
	if len(realmDynamicEndpoints) == 0 {
		return true
	}
	var resp realmEndpointsResp
	if !api.getJSON(ctx, "/endpoints", &resp) && !updateCache {
		return false
	}
	ok := true
	for _, k := range slices.Sorted(maps.Keys(realmDynamicEndpoints)) {
		tr, has := realmDynamicEndpoints[k], func(e realmEndpointSnapshot) bool { return e.ID == k }
		if (skip == nil || !skip(tr)) && !slices.ContainsFunc(resp.Endpoints, has) {
			_, err := api.request(ctx, "PUT", "/endpoints/"+url.PathEscape(k), buildRealmAPIEndpointPayload(k, tr))
			when(updateCache, func() { cacheRealmEP(tr.ListenPort, tr.Protocol, err == nil) })
			ok = ok && err == nil
		}
	}
	return ok
}
func triggerDynamicRealmRehydrate() {
	realmRehydratePend.Store(true)
	for realmRehydratePend.Load() && realmRehydrateInFlight.CompareAndSwap(false, true) {
		for i, retry := 0, true; i < 8 && (retry || realmRehydratePend.Load()); i++ {
			realmRehydratePend.Store(false)
			var invalidateCache bool
			realmRuntimeMu.Lock()
			gen, active := processSupervisor.generation(realmRuntimeServiceName)
			if retry = false; !active || gen == 0 || len(realmDynamicEndpoints) == 0 {
				realmDynamicSyncedGeneration = pick(active && gen > 0, gen, uint64(0))
			} else {
				synced := false
				err := unixDo(realmSock(realmRuntimeServiceName), false, 10*time.Second, func(ctx context.Context, api unixAPIClient) error {
					_, err := api.pollGet(ctx, "/health")
					when(err == nil, func() { synced = syncRealmMissing(ctx, api, true, nil) })
					return err
				})
				lg, la := processSupervisor.generation(realmRuntimeServiceName)
				when(synced && la && lg == gen, func() { realmDynamicSyncedGeneration = gen })
				invalidateCache = err == nil
				retry = la && lg > 0 && lg != gen
			}
			realmRuntimeMu.Unlock()
			if invalidateCache {
				invalidateLocalRuntimeReadinessCache()
			}
		}
		realmRehydrateInFlight.Store(false)
	}
}
func applyDynamicRealmEndpoint(binary string, spec PortForwardSpec) error {
	realmRuntimeMu.Lock()
	defer realmRuntimeMu.Unlock()
	processSupervisor.setOnRestart(realmRuntimeServiceName, triggerDynamicRealmRehydrate)
	sock, active := realmSock(realmRuntimeServiceName), processSupervisor.isActive(realmRuntimeServiceName)
	if adopted := !active && adoptedRealm(false); !adopted {
		if !active {
			reclaimOrphanedManagedServiceByName(realmRuntimeServiceName)
			closePooledUnixClientsForSocket(sock)
			_ = os.Remove(sock)
			realmDynamicSyncedGeneration = 0
		}
		if err := startRealmUnixService(realmRuntimeServiceName, binary, sock, []string{"--api-unix", sock}, false, true); err != nil {
			return err
		}
	}
	return unixDo(sock, false, 10*time.Second, func(ctx context.Context, api unixAPIClient) error {
		p, m := spec.ListenPort, protoMask(spec.Protocol)
		ov := func(t PortForwardSpec) bool { return t.ListenPort == p && protoMask(t.Protocol)&m != 0 }
		allSynced, targetID := syncRealmMissing(ctx, api, false, ov), epID(p, spec.Protocol)
		each(realmRemovalLanes(spec.Protocol), func(o string) { when(o != spec.Protocol, func() { api.delEP(ctx, clearLane(p, o)) }) })
		if _, err := api.request(ctx, "PUT", "/endpoints/"+url.PathEscape(targetID), buildRealmAPIEndpointPayload(targetID, spec)); err != nil {
			return err
		}
		realmDynamicEndpoints[targetID] = spec
		gen, act := processSupervisor.generation(realmRuntimeServiceName)
		when(act && gen > 0 && allSynced, func() { realmDynamicSyncedGeneration = gen })
		cacheRealmEP(p, spec.Protocol, true)
		return nil
	})
}
func rmRealmLanes(port int, proto string, lanes []string) {
	if !validActionPort(port) || len(lanes) == 0 {
		return
	}
	realmRuntimeMu.Lock()
	defer realmRuntimeMu.Unlock()
	each(lanes, func(l string) { clearLane(port, l) })
	when(runtimeProtocolsOverlap(proto, "tcp") && !hasTrackedRealmOverlap(port, "tcp"), func() { cacheSvc(fmt.Sprintf("justforward-realm-%d", port), false) })
	sock, stopShared := realmSock(realmRuntimeServiceName), false
	if info, err := os.Stat(sock); err == nil && !info.IsDir() {
		_ = unixDo(sock, false, 5*time.Second, func(ctx context.Context, api unixAPIClient) error {
			each(lanes, func(l string) { api.delEP(ctx, epID(port, l)) })
			var resp realmEndpointsResp
			stopShared = len(realmDynamicEndpoints) == 0 && api.getJSON(ctx, "/endpoints", &resp) && len(resp.Endpoints) == 0
			return nil
		})
	} else {
		stopShared = len(realmDynamicEndpoints) == 0 && (processSupervisor.isActive(realmRuntimeServiceName) || adoptedRealm(false))
	}
	if stopShared {
		processSupervisor.stop(realmRuntimeServiceName)
		reclaimOrphanedManagedServiceByName(realmRuntimeServiceName)
		closePooledUnixClientsForSocket(sock)
		_ = os.Remove(sock)
		realmDynamicSyncedGeneration = 0
		cacheSvc(realmRuntimeServiceName, false)
	}
}
func isDynamicRealmPortActive(port int, proto string) bool {
	supGen, supActive := processSupervisor.generation(realmRuntimeServiceName)
	if !validActionPort(port) || (!supActive && !adoptedRealm(false)) {
		return false
	}
	realmRuntimeMu.Lock()
	synced := supActive && supGen > 0 && realmDynamicSyncedGeneration == supGen
	hit, needRehydrate := synced && hasTrackedRealmCoverage(port, proto), !synced && supActive && supGen > 0 && len(realmDynamicEndpoints) > 0
	realmRuntimeMu.Unlock()
	when(!hit && needRehydrate, func() { go triggerDynamicRealmRehydrate() })
	if hit {
		return true
	}
	wantTCP, wantUDP := runtimeProtocolsOverlap("tcp", proto), runtimeProtocolsOverlap("udp", proto)
	hasTCP, hasUDP := false, false
	for _, ep := range realmLiveEndpoints(2 * time.Second) {
		if epPort, epProto, ok := parseRealmEPID(ep.ID); ok && epPort == port {
			hasTCP = hasTCP || runtimeProtocolsOverlap(epProto, "tcp")
			hasUDP = hasUDP || runtimeProtocolsOverlap(epProto, "udp")
		}
		if addrPort(ep.Listen) == port {
			hasTCP = hasTCP || ep.TCPListening
			hasUDP = hasUDP || ep.UDPListening
		}
	}
	return (!wantTCP || hasTCP) && (!wantUDP || hasUDP)
}
func pruneUndesiredDynamicRealmEndpoints(isDesired, isProt func(int, string) bool) {
	stale := map[string]PortForwardSpec{}
	add := func(p int, pr string) {
		when(validActionPort(p) && (isDesired == nil || !isDesired(p, pr)) && (isProt == nil || !isProt(p, pr)), func() { stale[epID(p, pr)] = PortForwardSpec{ListenPort: p, Protocol: pr} })
	}
	withMu(&realmRuntimeMu, func() {
		eachMap(realmDynamicEndpoints, func(_ string, e PortForwardSpec) { add(e.ListenPort, e.Protocol) })
	})
	each(realmLiveEndpoints(3*time.Second), func(ep realmEndpointSnapshot) { p, pr, ok := parseRealmEPID(ep.ID); when(ok, func() { add(p, pr) }) })
	eachMap(stale, func(_ string, s PortForwardSpec) {
		rmRealmLanes(s.ListenPort, s.Protocol, []string{normalizeRuntimeProtocol(s.Protocol)})
	})
}
func syncRealmTunnelExitRuntimeDynamic(binary, cfgPath string, forceRestart bool) error {
	sock, reload := realmTunnelExitSocketPath(), func(c context.Context, a unixAPIClient) error { _, e := a.request(c, "POST", "/reload", nil); return e }
	if !forceRestart && (processSupervisor.isActive(realmTunnelExitServiceName) || adoptedRealm(true)) {
		err := unixDo(sock, false, 20*time.Second, reload)
		if err == nil {
			cacheSvc(realmTunnelExitServiceName, true)
			return nil
		}
		// Never kill a live Realm tunnel exit daemon on a reload validation/conflict error
		// (e.g. HTTP 409) or transient control-socket timeout — keep existing tunnels alive
		// and report the reload error so rollback/retry can handle it cleanly.
		if (processSupervisor.isActive(realmTunnelExitServiceName) || adoptedRealm(true)) && !isDeadUnixSocketError(err) {
			return fmt.Errorf("realm tunnel exit live reload failed (daemon preserved): %w", err)
		}
		forceRestart = true
	}
	reclaimOrphanedManagedServiceByName(realmTunnelExitServiceName)
	closePooledUnixClientsForSocket(sock)
	_ = os.Remove(sock)
	return startRealmUnixService(realmTunnelExitServiceName, binary, sock, []string{"-c", cfgPath, "--api-unix", sock}, forceRestart, false)
}
func resolveRustDataplaneBinary() string {
	if raw := strings.TrimSpace(os.Getenv("JUSTFORWARD_DATAPLANE_BIN")); raw != "" {
		return mapBool(!slices.Contains([]string{"off", "0", "false", "disabled", "go"}, strings.ToLower(raw)) && isExecutableFile(raw), raw, "")
	}
	exe, err := os.Executable()
	cand := mapBool(err == nil && strings.TrimSpace(exe) != "", filepath.Join(filepath.Dir(exe), "justforward-dataplane"), "")
	if cand != "" && isExecutableFile(cand) {
		return cand
	}
	if dp := strings.TrimSpace(dataplaneBinaryPath); dp != "" && isExecutableFile(dp) {
		return dp
	}
	return mapBool(isExecutableFile(primaryDataplaneBinaryPath), primaryDataplaneBinaryPath, "")
}
func enableRustDataplaneIfAvailable() bool {
	bin, c := resolveRustDataplaneBinary(), rustDataplane
	if bin != "" {
		c.mu.Lock()
		c.binaryPath = bin
		c.consecutiveStartFails = 0
		c.nextStartAllowedAt = time.Time{}
		c.mu.Unlock()
		c.stopping.Store(false)
		c.enabled.Store(true)
	}
	return bin != ""
}
func (c *rustDataplaneClient) activeGuardRules() []guardRule {
	var out []guardRule
	when(c.live(), func() { withMu(&c.mu, func() { out = slices.Collect(maps.Values(c.activeRules)) }) })
	return out
}
func (c *rustDataplaneClient) readLoop(cmd *exec.Cmd, stdout io.Reader, exited chan struct{}) {
	defer close(exited)
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		var msg rustDataplaneMessage
		if !unmarshalJSON(sc.Bytes(), &msg) {
			continue
		}
		if msg.Type == "blocked" {
			c.mu.Lock()
			cfg, rule := c.lastCfg, c.activeRules[gid(msg.RuleID, msg.ListenPort)]
			c.mu.Unlock()
			enqueueProtocolBlockReport(cfg, pick(rule.RuleID != 0, rule, guardRule{RuleID: msg.RuleID, TunnelID: msg.TunnelID, ListenPort: msg.ListenPort}), msg.Protocol)
		} else if msg.Type == "ack" || msg.Type == "stats" {
			var ch chan rustDataplaneMessage
			withMu(&c.mu, func() { ch = c.pending[msg.ID]; delete(c.pending, msg.ID) })
			when(ch != nil, func() { ch <- msg })
		}
	}
	if sc.Err() != nil && cmd.Process != nil {
		_ = killProcessGroupOrProcess(cmd.Process)
	}
	_ = cmd.Wait()
	c.mu.Lock()
	fbCfg, fbRules := c.lastCfg, []guardRule(nil)
	var oldStdin io.WriteCloser
	if c.cmd == cmd {
		oldStdin = c.stdin
		if !c.stopping.Load() && !agentShuttingDown.Load() && !agentSuperseded.Load() && c.enabled.Load() {
			if len(c.activeRules) > 0 {
				fbRules = slices.Clone(c.lastDesired)
				c.enabled.Store(false)
			} else {
				c.consecutiveStartFails++
				backoff := min(time.Second<<min(c.consecutiveStartFails-1, 5), 30*time.Second)
				c.nextStartAllowedAt = time.Now().Add(backoff)
			}
		}
		c.cmd, c.stdin, c.exited, c.activeRules = nil, nil, nil, map[string]guardRule{}
		c.processAlive.Store(false)
		for _, ch := range c.pending {
			close(ch)
		}
		clear(c.pending)
	}
	c.mu.Unlock()
	if oldStdin != nil {
		_ = oldStdin.Close()
	}
	if fbRules != nil {
		go syncProtocolGuards(fbCfg, fbRules)
	}
}
func drainDataplaneStderr(r io.ReadCloser) {
	if r == nil {
		return
	}
	defer r.Close()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 64*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" {
			logRateLimited("dataplane-stderr", 5*time.Second, "rust dataplane stderr: %s", compactLogOutput(line))
		}
	}
}
func (c *rustDataplaneClient) call(op string, guards []guardRule, allowStart bool) (rustDataplaneMessage, *exec.Cmd, error) {
	id, ch := c.nextID.Add(1), make(chan rustDataplaneMessage, 1)
	payload, err := json.Marshal(pick[any](guards != nil, map[string]any{"op": op, "id": id, "guards": guards}, map[string]any{"op": op, "id": id}))
	c.rpcMu.Lock()
	c.mu.Lock()
	if err == nil && (c.stopping.Load() || !c.enabled.Load() || agentShuttingDown.Load() || agentSuperseded.Load()) {
		err = errors.New("rust dataplane disabled or shutting down")
	}
	if err == nil && (c.cmd == nil || c.stdin == nil || !c.processAlive.Load()) {
		if allowStart && c.binaryPath == "" {
			c.binaryPath = resolveRustDataplaneBinary()
		}
		if !allowStart || c.binaryPath == "" {
			err = errors.New(mapBool(!allowStart, "rust dataplane not running", "rust dataplane binary unavailable"))
		} else if !c.nextStartAllowedAt.IsZero() && time.Now().Before(c.nextStartAllowedAt) {
			err = errors.New("rust dataplane crash-loop backoff active")
		} else {
			cmd := exec.Command(c.binaryPath, "--stdio")
			configureSpeedProcess(cmd)
			in, e1 := cmd.StdinPipe()
			out, e2 := cmd.StdoutPipe()
			errPipe, e3 := cmd.StderrPipe()
			err = errors.Join(e1, e2, e3)
			if err == nil {
				err = cmd.Start()
			}
			if err != nil {
				c.consecutiveStartFails++
				backoff := min(time.Second<<min(c.consecutiveStartFails-1, 5), 30*time.Second)
				c.nextStartAllowedAt = time.Now().Add(backoff)
				if in != nil {
					_ = in.Close()
				}
				if out != nil {
					_ = out.Close()
				}
				if errPipe != nil {
					_ = errPipe.Close()
				}
			} else {
				c.cmd, c.stdin, c.exited = cmd, in, make(chan struct{})
				c.processAlive.Store(true)
				go drainDataplaneStderr(errPipe)
				go c.readLoop(cmd, out, c.exited)
			}
		}
	}
	usedCmd, stdin, exited, timeout := c.cmd, c.stdin, c.exited, c.rpcTimeout
	if err == nil {
		c.pending[id] = ch
	}
	c.mu.Unlock()
	if err != nil {
		c.rpcMu.Unlock()
		return rustDataplaneMessage{}, nil, err
	}
	_, err = stdin.Write(append(payload, '\n'))
	c.rpcMu.Unlock()
	defer withMu(&c.mu, func() { delete(c.pending, id) })
	if err != nil {
		return rustDataplaneMessage{}, usedCmd, err
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	timer := time.NewTimer(timeout)
	defer stopProtocolGuardRateTimer(timer)
	select {
	case msg, ok := <-ch:
		if !ok {
			return rustDataplaneMessage{}, usedCmd, errors.New("rust dataplane pipe closed")
		}
		c.mu.Lock()
		c.consecutiveStartFails = 0
		c.nextStartAllowedAt = time.Time{}
		c.mu.Unlock()
		return msg, usedCmd, nil
	case <-exited:
		select {
		case msg, ok := <-ch:
			if ok {
				return msg, usedCmd, nil
			}
		default:
		}
		return rustDataplaneMessage{}, usedCmd, errors.New("rust dataplane pipe closed")
	case <-timer.C:
		if usedCmd != nil && usedCmd.Process != nil {
			_ = killProcessGroupOrProcess(usedCmd.Process)
		}
		waitSignalOrTimeout(exited, 2*time.Second)
		return rustDataplaneMessage{}, usedCmd, fmt.Errorf("rust dataplane %s timed out", op)
	}
}
func (c *rustDataplaneClient) syncGuardsLocked(cfg Config, readyRules, allDesired []guardRule) ([]guardRule, error) {
	var closed bool
	withMu(&protocolGuardMu, func() { closed = protocolGuardsClosed })
	if !c.isEnabled() || closed || agentShuttingDown.Load() || agentSuperseded.Load() {
		return nil, errors.New("rust dataplane disabled or closed")
	}
	c.mu.Lock()
	c.lastCfg, c.lastDesired = cfg, slices.Clone(allDesired)
	prevSnap, emptyIdle := maps.Clone(c.activeRules), len(readyRules) == 0 && !c.processAlive.Load()
	when(emptyIdle, func() { c.activeRules = map[string]guardRule{} })
	c.mu.Unlock()
	if emptyIdle {
		return slices.Collect(maps.Values(prevSnap)), nil
	}
	enrichedRules := make([]guardRule, len(readyRules))
	for i, r := range readyRules {
		if strings.EqualFold(strings.TrimSpace(r.EngineMode), "justforward_sockmap") {
			if shPath, metaPath, ok := justforwardSockmapPaths(); ok {
				r.SockhashMapPath = shPath
				r.SockMetaMapPath = metaPath
			}
			if r.MarkValue == 0 && r.RuleID > 0 {
				r.MarkValue = justforwardRuleMark(uint32(r.RuleID))
			}
		}
		enrichedRules[i] = r
	}
	readyRules = enrichedRules

	stoppedGo := stopProtocolGuardsMatching(func(guardRule) bool { return true })
	match, seen := c.processAlive.Load() && len(stoppedGo) == 0 && len(readyRules) == len(prevSnap), map[string]bool{}
	for _, r := range readyRules {
		id := guardID(r)
		pr, ok := prevSnap[id]
		match = match && !seen[id] && ok && guardRoutingSignature(pr) == guardRoutingSignature(r) && normalizeProtocolGuardRateLimit(pr.LimitIn) == normalizeProtocolGuardRateLimit(r.LimitIn) && normalizeProtocolGuardRateLimit(pr.LimitOut) == normalizeProtocolGuardRateLimit(r.LimitOut) && normalizeProtocolGuardRateLimitScope(pr.RateLimitScope, pr.RuleID, pr.ListenPort) == normalizeProtocolGuardRateLimitScope(r.RateLimitScope, r.RuleID, r.ListenPort)
		seen[id] = true
		when(!ok || guardRoutingSignature(pr) != guardRoutingSignature(r), func() { prepareProtocolGuardPort(r) })
	}
	if match {
		return nil, nil
	}
	resp, usedCmd, err := c.call("apply", readyRules, true)
	if err != nil {
		return nil, err
	}
	nextActive, ag := make(map[string]guardRule, len(readyRules)), resp.ActiveGuards
	each(readyRules, func(r guardRule) { id := guardID(r); when(slices.Contains(ag, id), func() { nextActive[id] = r }) })
	c.mu.Lock()
	prevActive, valid := c.activeRules, !c.stopping.Load() && c.live() && c.cmd != nil && c.cmd == usedCmd
	when(valid, func() { c.activeRules = nextActive })
	c.mu.Unlock()
	if !valid {
		return nil, errors.New("rust dataplane stopped")
	}
	var stopped []guardRule
	eachMap(prevActive, func(id string, o guardRule) {
		n, ok := nextActive[id]
		when(!ok || o.BackendPort != n.BackendPort || !strings.EqualFold(strings.TrimSpace(o.BackendForwardType), strings.TrimSpace(n.BackendForwardType)), func() { stopped = append(stopped, o) })
	})
	return stopped, nil
}
func (c *rustDataplaneClient) stopGuardsMatching(match func(guardRule) bool) []guardRule {
	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	if !c.live() {
		return nil
	}
	c.mu.Lock()
	var kept []guardRule
	eachMap(c.activeRules, func(_ string, r guardRule) { when(!match(r), func() { kept = append(kept, r) }) })
	keptDes, cfg, same := slices.DeleteFunc(slices.Clone(c.lastDesired), match), c.lastCfg, len(kept) == len(c.activeRules)
	each(kept, func(r guardRule) {
		when(!same && !slices.ContainsFunc(keptDes, func(d guardRule) bool { return guardID(d) == guardID(r) }), func() { keptDes = append(keptDes, r) })
	})
	c.mu.Unlock()
	if same {
		return nil
	}
	res, _ := c.syncGuardsLocked(cfg, kept, keptDes)
	return res
}
func (c *rustDataplaneClient) isRuleReady(state localRuleState, readiness *localRuntimeReadiness) (bool, bool) {
	port := atoi(state.Port)
	if !c.live() || state.RuleID <= 0 || port <= 0 {
		return false, false
	}
	c.mu.Lock()
	rule, ok := c.activeRules[gid(state.RuleID, port)]
	c.mu.Unlock()
	return ok, ok && (!guardTCPEnabled(guardRule{Protocol: state.Protocol}) || guardTCPEnabled(rule)) && (!guardUDPEnabled(guardRule{Protocol: state.Protocol}) || guardUDPEnabled(rule)) && protocolGuardBackendReady(rule, readiness)
}
func (c *rustDataplaneClient) trafficSnapshot(states []localRuleState) map[string]nativeTrafficSample {
	isG := func(s localRuleState) bool {
		ft := strings.TrimSpace(s.ForwardType)
		return strings.EqualFold(ft, "guard") || strings.EqualFold(ft, "justforward")
	}
	if !c.live() || !slices.ContainsFunc(states, isG) {
		return nil
	}
	resp, _, err := c.call("snapshot", nil, false)
	if err != nil || len(resp.Guards) == 0 {
		return nil
	}
	byID, out := make(map[string]rustDataplaneGuardStat, len(resp.Guards)), make(map[string]nativeTrafficSample, len(resp.Guards))
	each(resp.Guards, func(g rustDataplaneGuardStat) { byID[gid(g.RuleID, g.Port)] = g })
	for _, st := range states {
		if g, ok := byID[gid(st.RuleID, parseStatePort(st.Port))]; isG(st) && ok && strings.TrimSpace(g.Epoch) != "" {
			isJF := strings.EqualFold(strings.TrimSpace(st.ForwardType), "justforward")
			if isJF || normalizeRuntimeProtocol(g.Protocol) == normalizeRuntimeProtocol(st.Protocol) {
				out[st.Port] = nativeTrafficSample{counters: trafficCounters{In: g.In, Out: g.Out, Connections: g.Conns}, epoch: fmt.Sprintf("%x", sha256.Sum256([]byte(strings.TrimSpace(g.Epoch)))), source: trafficSourceGuardNative}
			}
		}
	}
	return out
}
func (c *rustDataplaneClient) stop() {
	c.mu.Lock()
	c.stopping.Store(true)
	c.enabled.Store(false)
	cmd, stdin, exited := c.cmd, c.stdin, c.exited
	c.activeRules = map[string]guardRule{}
	c.consecutiveStartFails = 0
	c.nextStartAllowedAt = time.Time{}
	c.mu.Unlock()
	sd := "{\"op\":\"shutdown\",\"id\":0}\n"
	if cmd != nil && stdin != nil {
		if c.rpcMu.TryLock() {
			_, _ = stdin.Write([]byte(sd))
			_ = stdin.Close()
			c.rpcMu.Unlock()
		} else {
			_ = stdin.Close()
		}
	}
	if cmd != nil && exited != nil {
		waitSignalOrTimeout(exited, 500*time.Millisecond)
	}
	for i := 0; cmd != nil && exited == nil && stdin != nil && i < 20 && c.processAlive.Load(); i++ {
		time.Sleep(25 * time.Millisecond)
	}
	if cmd != nil && (exited == nil || !isChannelClosed(exited)) {
		if c.processAlive.Load() && cmd.Process != nil {
			_ = killProcessGroupOrProcess(cmd.Process)
		}
		waitSignalOrTimeout(exited, 2*time.Second)
	}
}
