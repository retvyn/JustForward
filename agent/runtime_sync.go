package main

import (
	"bufio"
	"bytes"
	"cmp"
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
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const realmRuntimeServiceName = "justforward-realm-runtime"

var (
	gostAPIDir, realmAPIDir, realmBinaryPath = "/run/justforward-agent/gost-api", primaryRealmAPIDir, primaryRealmBinaryPath
	realmRt                                  = struct {
		capMu, mu         sync.Mutex
		capCache          map[string][3]int64
		endpoints         map[string]PortForwardSpec
		syncedGen         uint64
		rehydrateInFlight atomic.Bool
		rehydratePend     atomic.Bool
	}{
		capCache:  map[string][3]int64{},
		endpoints: map[string]PortForwardSpec{},
	}
	rustDataplane = &rustDataplaneClient{pending: map[uint64]chan rustDataplaneMessage{}, activeRules: map[string]guardRule{}}
	unixPool      = struct {
		mu sync.Mutex
		m  map[string]struct {
			mtime int64
			api   unixAPIClient
			tr    *http.Transport
		}
	}{m: map[string]struct {
		mtime int64
		api   unixAPIClient
		tr    *http.Transport
	}{}}
	errGostFullRestartRequired = errors.New("gost full restart required")
)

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

type realmEndpointConfigNetworkSnapshot struct {
	AcceptProxy      *bool `json:"accept_proxy,omitempty"`
	SendProxy        *bool `json:"send_proxy,omitempty"`
	SendProxyVersion *int  `json:"send_proxy_version,omitempty"`
}

type realmEndpointConfigSnapshot struct {
	ListenTransport string                              `json:"listen_transport,omitempty"`
	RemoteTransport string                              `json:"remote_transport,omitempty"`
	ExtraRemotes    []string                            `json:"extra_remotes,omitempty"`
	Balance         string                              `json:"balance,omitempty"`
	Network         *realmEndpointConfigNetworkSnapshot `json:"network,omitempty"`
}

type realmEndpointSnapshot struct {
	ID, Listen, Remote string
	TCPListening       bool                         `json:"tcp_listening"`
	UDPListening       bool                         `json:"udp_listening"`
	Config             *realmEndpointConfigSnapshot `json:"config,omitempty"`
}

type realmEndpointsResp struct {
	Code      int
	Endpoints []realmEndpointSnapshot
}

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

func runCmdT(d time.Duration, b string, a ...string) ([]byte, error) {
	return commandCombinedOutputWithTimeout(d, b, a...)
}

func unmarshalJSON(b []byte, dst any) bool          { return json.Unmarshal(b, dst) == nil }
func asMap(v any) map[string]any                    { m, _ := v.(map[string]any); return m }
func gostSvcs(m map[string]any) []any               { s, _ := m["services"].([]any); return s }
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
	if s = strings.TrimSpace(s); s != "" {
		return s
	}
	if p == runtimeConfigPath {
		return runtimeServiceName
	}
	if p == tunnelRuntimeConfigPath {
		return tunnelRuntimeServiceName
	}
	return ""
}

func closePooledUnixClientsForSocket(sock string) {
	clean := filepath.Clean(strings.TrimSpace(sock))
	if clean == "" || clean == "." {
		return
	}
	var trs []*http.Transport
	unixPool.mu.Lock()
	for k, e := range unixPool.m {
		if strings.HasPrefix(k, clean+"\x00") {
			trs = append(trs, e.tr)
			delete(unixPool.m, k)
		}
	}
	unixPool.mu.Unlock()
	for _, tr := range trs {
		tr.CloseIdleConnections()
	}
}

func closeAllPooledUnixClients() {
	unixPool.mu.Lock()
	trs := make([]*http.Transport, 0, len(unixPool.m))
	for _, e := range unixPool.m {
		trs = append(trs, e.tr)
	}
	clear(unixPool.m)
	unixPool.mu.Unlock()
	for _, tr := range trs {
		tr.CloseIdleConnections()
	}
}

func unixClient(sock string, gost bool) (unixAPIClient, func()) {
	pfx, label, kind := "", "Realm", "r"
	if gost {
		pfx, label, kind = "/config", "GOST", "g"
	}
	makeClient := func(path string) (unixAPIClient, *http.Transport) {
		d := &net.Dialer{Timeout: 3 * time.Second}
		tr := &http.Transport{
			DialContext:           func(c context.Context, _, _ string) (net.Conn, error) { return d.DialContext(c, "unix", path) },
			MaxIdleConns:          4,
			MaxIdleConnsPerHost:   4,
			IdleConnTimeout:       60 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
		}
		return unixAPIClient{&http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, pfx, label, gost}, tr
	}
	clean := filepath.Clean(strings.TrimSpace(sock))
	if info, err := os.Stat(clean); err == nil && info.Mode()&os.ModeSocket != 0 {
		key, mtime := clean+"\x00"+kind, info.ModTime().UnixNano()
		unixPool.mu.Lock()
		if e, ok := unixPool.m[key]; ok && e.mtime == mtime {
			unixPool.mu.Unlock()
			return e.api, func() {}
		}
		var evict []*http.Transport
		if old, ok := unixPool.m[key]; ok {
			evict = append(evict, old.tr)
			delete(unixPool.m, key)
		}
		if len(unixPool.m) >= 8 {
			for k, e := range unixPool.m {
				evict = append(evict, e.tr)
				delete(unixPool.m, k)
				break
			}
		}
		api, tr := makeClient(clean)
		unixPool.m[key] = struct {
			mtime int64
			api   unixAPIClient
			tr    *http.Transport
		}{mtime, api, tr}
		unixPool.mu.Unlock()
		for _, oldTr := range evict {
			oldTr.CloseIdleConnections()
		}
		return api, func() {}
	}
	api, tr := makeClient(sock)
	return api, tr.CloseIdleConnections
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
		if err == nil || time.Now().After(dl) || ctx.Err() != nil || !(isDeadUnixSocketError(err) || strings.Contains(err.Error(), "no such file") || strings.Contains(err.Error(), "connection refused")) {
			return data, err
		}
		if !sleepCtx(ctx, 50*time.Millisecond) {
			return nil, ctx.Err()
		}
	}
}

func probeUnixJSON(sock, path string, d time.Duration, gost bool, dst any) bool {
	info, err := os.Stat(strings.TrimSpace(sock))
	if err != nil || info.IsDir() {
		return false
	}
	attempts := 1
	if d >= 1500*time.Millisecond {
		attempts = 2
	}
	for i := range attempts {
		if unixDo(sock, gost, d, func(c context.Context, a unixAPIClient) error {
			if a.getJSON(c, path, dst) {
				return nil
			}
			return os.ErrInvalid
		}) == nil {
			return true
		}
		if i+1 < attempts && !sleepInterruptibleOnShutdown(150*time.Millisecond) {
			return false
		}
	}
	return false
}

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
					lk := strings.ToLower(nk)
					if prev, ex := norm[lk]; ex && !reflect.DeepEqual(prev, nv) {
						col = true
					}
					norm[lk] = nv
				}
				if len(meta) > 0 {
					if col {
						out[k] = meta
					} else {
						out[k] = norm
					}
				}
			} else if h, ok := item.(map[string]any); !(inForwarderNode && (k == "connector" || k == "dialer") && ok && len(h) == 1 && (h["type"] == "tcp" || h["type"] == "udp")) {
				dur := slices.Contains([]string{"failTimeout", "timeout", "reload", "ttl", "validity"}, k)
				if s, ok := item.(string); dur && ok {
					if d, err := time.ParseDuration(s); err == nil {
						item = float64(d)
					}
				}
				if n := normalizedGostValueWithScope(item, k == "forwarder", inForwarder && k == "nodes"); n != nil && !((dur || k == "maxFails") && item == float64(0)) {
					out[k] = n
				}
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case []any:
		if len(v) == 0 {
			return nil
		}
		out := make([]any, len(v))
		for i, it := range v {
			out[i] = normalizedGostValueWithScope(it, false, inForwarderNode)
		}
		return out
	case string:
		if v == "" {
			return nil
		}
		return v
	}
	return value
}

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
	unhealthy := map[string]bool{}
	for _, it := range gostSvcs(live) {
		m := asMap(it)
		if name, _ := m["name"].(string); name != "" {
			if st := asMap(m["status"])["state"]; st == "closed" || st == "failed" {
				unhealthy[name] = true
			}
		}
	}
	objs := func(cfg map[string]any, col string) (map[string]map[string]any, error) {
		res := map[string]map[string]any{}
		if cfg[col] == nil {
			return res, nil
		}
		items, ok := cfg[col].([]any)
		if !ok {
			return res, fmt.Errorf("invalid GOST %s list", col)
		}
		for _, raw := range items {
			obj, ok := raw.(map[string]any)
			name, _ := obj["name"].(string)
			if !ok || len(name) == 0 || len(name) > 128 || name == "." || name == ".." || res[name] != nil || strings.Trim(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") != "" {
				return nil, fmt.Errorf("invalid or duplicate GOST %s object", col)
			}
			res[name] = maps.Clone(obj)
			if col == "services" {
				delete(res[name], "status")
			}
		}
		return res, nil
	}
	var ops [9][]gostOp
	idx := [3][3]int{{1, 2, 8}, {3, 4, 7}, {6, 5, 0}}
	for ci, col := range [3]string{"limiters", "chains", "services"} {
		old, err := objs(live, col)
		if err != nil {
			return nil, "", err
		}
		next, err := objs(desired, col)
		if err != nil {
			return nil, "", err
		}
		for _, n := range slices.Sorted(maps.Keys(old)) {
			if next[n] == nil {
				ops[idx[ci][2]] = append(ops[idx[ci][2]], gostOp{"DELETE", col, n, old[n], nil})
			}
		}
		for _, n := range slices.Sorted(maps.Keys(next)) {
			if old[n] == nil {
				ops[idx[ci][0]] = append(ops[idx[ci][0]], gostOp{"POST", col, n, next[n], nil})
			} else if (col == "services" && unhealthy[n]) || !reflect.DeepEqual(normalizedGostValue(old[n]), normalizedGostValue(next[n])) {
				ops[idx[ci][1]] = append(ops[idx[ci][1]], gostOp{"PUT", col, n, next[n], old[n]})
			}
		}
	}
	return slices.Concat(ops[:]...), "", nil
}

func removeGostServicesForPortViaAPI(svc string, port int, proto string) bool {
	if svc = sanitizeServiceName(svc); svc == "" || !validActionPort(port) {
		return false
	}
	sock := gostAPIDir + "/" + svc + ".sock"
	if info, err := os.Stat(sock); err != nil || info.IsDir() {
		return false
	}
	removed := false
	err := unixDo(sock, true, 5*time.Second, func(ctx context.Context, api unixAPIClient) error {
		liveData, err := api.pollGet(ctx, "")
		if err != nil {
			return err
		}
		var live map[string]any
		if !unmarshalJSON(liveData, &live) {
			return errors.New("invalid live GOST config")
		}
		for _, it := range gostSvcs(live) {
			m := asMap(it)
			name, addr := asStr(m["name"]), asStr(m["addr"])
			lProto := asStr(asMap(m["listener"])["type"])
			if lProto == "" {
				lProto = asStr(asMap(m["handler"])["type"])
			}
			if name != "" && addrPort(addr) == port && runtimeProtocolsOverlap(normalizeRuntimeProtocol(lProto), proto) {
				if _, derr := api.request(ctx, "DELETE", "/services/"+url.PathEscape(name), nil); derr == nil {
					removed = true
				}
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
		if o.method == "POST" {
			return "/" + o.col
		}
		return "/" + o.col + "/" + url.PathEscape(o.name)
	}
	payloadOf := func(o gostOp) any {
		if o.method == "DELETE" {
			return nil
		}
		return prepareGostAPIPayload(o.obj)
	}
	restoreFn := func() bool {
		rctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		ok := true
		for _, op := range slices.Backward(undo) {
			_, err := api.request(rctx, op.method, pathOf(op), payloadOf(op))
			ok = ok && (err == nil || (op.method == "DELETE" && isCode(err, 40004)) || (op.method == "POST" && isCode(err, 40002)))
		}
		api.client.CloseIdleConnections()
		return ok
	}
	if setRestore != nil {
		setRestore(restoreFn)
	}
	inv := map[string]string{"DELETE": "POST", "PUT": "PUT", "POST": "DELETE"}
	for _, op := range ops {
		_, err := api.request(ctx, op.method, pathOf(op), payloadOf(op))
		if op.method == "DELETE" && isCode(err, 40004) {
			continue
		}
		if !(op.method == "POST" && isCode(err, 40002)) {
			var uObj map[string]any
			if op.method == "PUT" {
				uObj = op.prev
			} else if op.method == "DELETE" {
				uObj = op.obj
			}
			undo = append(undo, gostOp{inv[op.method], op.col, op.name, uObj, nil})
		}
		if err != nil {
			if setRestore == nil {
				restoreFn()
			}
			return fmt.Errorf("%s %s/%s: %w", strings.ToLower(op.method), op.col, op.name, err)
		}
	}
	return nil
}

func protectGostRuntimeRollback(tx *managedConfigTransaction) {
	if tx == nil {
		return
	}
	for _, b := range tx.backups {
		svc := normalizedGostManagedServiceName(b.spec.ServiceName, b.spec.Path)
		var prev, des map[string]any
		if sock := gostAPIDir + "/" + svc + ".sock"; isGostPath(svc, b.spec.Path) && unmarshalJSON(b.previous, &prev) && unmarshalJSON(readBytes(b.spec.Path), &des) && gostHasSock(prev, sock, false) && gostHasSock(des, sock, false) && managedServiceActive(svc) && len(gostSvcs(des)) > 0 {
			tx.setRuntimeRestore(b.spec.Path, func() bool { return true })
		}
	}
}

func syncGostRuntimeNative(tx *managedConfigTransaction, forceRestart bool, message *actionMessage) bool {
	if tx == nil || len(tx.backups) == 0 {
		for _, p := range [2][2]string{{runtimeServiceName, runtimeConfigPath}, {tunnelRuntimeServiceName, tunnelRuntimeConfigPath}} {
			if hw, err := gostConfigHasActiveWork(readBytes(p[1])); err == nil && !hw {
				stopManagedGostRuntime(p[0])
			}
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
				tx.setRuntimeRestore(path, func() bool { return true })
				err := unixDo(sock, true, 30*time.Second, func(ctx context.Context, api unixAPIClient) error {
					liveData, err := api.pollGet(ctx, "")
					if err != nil {
						return err
					}
					if !unmarshalJSON(liveData, &live) {
						return errors.New("GOST local API unavailable: invalid live config")
					}
					ops, reason, err := planGostDelta(live, des)
					if reason != "" {
						_ = os.Remove(path + ".sha256")
						return fmt.Errorf("%w: %s", errGostFullRestartRequired, reason)
					}
					if err == nil && len(ops) > 0 {
						err = applyGostDelta(ctx, api, ops, func(r func() bool) { tx.setRuntimeRestore(path, r) })
					}
					return err
				})
				if handled = err == nil; err != nil && !errors.Is(err, errGostFullRestartRequired) && managedServiceActive(svc) && !isDeadUnixSocketError(err) {
					return fail("GOST incremental sync failed service=%s (live runtime preserved): %v", svc, err)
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
	realmRt.capMu.Lock()
	c := realmRt.capCache[clean]
	realmRt.capMu.Unlock()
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
		realmRt.capMu.Lock()
		if len(realmRt.capCache) >= 32 {
			clear(realmRt.capCache)
		}
		realmRt.capCache[clean] = [3]int64{mtime, size, val}
		realmRt.capMu.Unlock()
	}
	return supported
}

func buildRealmAPIEndpointPayload(id string, s PortForwardSpec) map[string]any {
	lh := s.BindIP
	if lh == "" {
		if hostSupportsIPv6Fn() {
			lh = "[::0]"
		} else {
			lh = "0.0.0.0"
		}
	} else if isIPv6Host(lh) {
		lh = "[" + lh + "]"
	}
	noT := s.ListenTransport == "" && s.RemoteTransport == ""
	tcpTimeout := 10
	if len(s.ExtraRemotes) > 0 {
		tcpTimeout = 3
	}
	netCfg := map[string]any{"no_tcp": s.Protocol == "udp" && noT, "use_udp": (s.Protocol == "udp" || s.Protocol == "both") && noT, "ipv6_only": false, "tcp_timeout": tcpTimeout, "udp_timeout": 60, "tcp_keepalive": 30, "tcp_keepalive_probe": 5, "send_proxy": s.ProxyProtocolSend, "send_proxy_version": normalizeProxyProtocolVersion(s.ProxyProtocolVersion), "accept_proxy": s.ProxyProtocolReceive, "accept_proxy_timeout": 5}
	p := map[string]any{"id": id, "listen": fmt.Sprintf("%s:%d", lh, s.ListenPort), "remote": net.JoinHostPort(s.TargetHost, itoa(s.TargetPort)), "network": netCfg}
	if !isLoopbackBindHost(s.BindIP) && s.InterfaceName != "" {
		p["listen_interface"] = s.InterfaceName
	}
	if s.ListenTransport != "" {
		p["listen_transport"] = s.ListenTransport
	}
	if s.RemoteTransport != "" {
		p["remote_transport"] = s.RemoteTransport
	}
	if len(s.ExtraRemotes) > 0 {
		bal := s.Balance
		if bal == "" {
			bal = "roundrobin: 1" + strings.Repeat(", 1", len(s.ExtraRemotes))
		}
		p["extra_remotes"], p["balance"], p["failover"], netCfg["failover"], netCfg["fail_timeout"] = slices.Clone(s.ExtraRemotes), bal, true, true, 30000
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(bal)), "ha:") {
			netCfg["max_fails"] = 1
		}
		if s.AutoFailback != nil && !*s.AutoFailback {
			netCfg["auto_failback"] = false
		}
	}
	return p
}

func releaseRealmTunnelEndpointsViaAPI(ids []string) {
	if len(ids) == 0 {
		return
	}
	sock := realmTunnelExitSocketPath()
	if info, err := os.Stat(sock); err != nil || info.IsDir() {
		return
	}
	_ = unixDo(sock, false, 5*time.Second, func(ctx context.Context, api unixAPIClient) error {
		for _, id := range ids {
			if id = strings.TrimSpace(id); id != "" {
				_, _ = api.request(ctx, "DELETE", "/endpoints/"+url.PathEscape(id), nil)
			}
		}
		return nil
	})
}

type realmDesiredEndpoint struct {
	ID, Remote       string
	Port             int
	WantTCP          bool
	WantUDP          bool
	ListenTransport  string
	ExtraRemotesKey  string
	Balance          string
	AcceptProxy      bool
	SendProxy        bool
	SendProxyVersion int
}

var realmTomlRemotePattern = regexp.MustCompile(`(?m)^\s*remote\s*=\s*"([^"]+)"`)
var realmTomlIDPattern = regexp.MustCompile(`(?m)^\s*id\s*=\s*"([^"]+)"`)
var realmTomlListenTransportPattern = regexp.MustCompile(`(?m)^\s*listen_transport\s*=\s*"([^"]*)"`)
var realmTomlBalancePattern = regexp.MustCompile(`(?m)^\s*balance\s*=\s*"([^"]*)"`)
var realmTomlExtraRemotesPattern = regexp.MustCompile(`(?m)^\s*extra_remotes\s*=\s*\[([^\]]*)\]`)
var realmTomlQuotedItemPattern = regexp.MustCompile(`"([^"]*)"`)
var realmTomlAcceptProxyPattern = regexp.MustCompile(`\baccept_proxy\s*=\s*(true|false)`)
var realmTomlSendProxyPattern = regexp.MustCompile(`\bsend_proxy\s*=\s*(true|false)`)
var realmTomlSendProxyVerPattern = regexp.MustCompile(`\bsend_proxy_version\s*=\s*(\d+)`)

func parseRealmTunnelExitDesiredEndpoints(data string) []realmDesiredEndpoint {
	secs := strings.Split(data, "[[endpoints]]")
	if len(secs) <= 1 {
		return nil
	}
	defU, defNT, _ := parseRealmTomlProtoFlags(secs[0], false, false)
	out := make([]realmDesiredEndpoint, 0, len(secs)-1)
	for _, sec := range secs[1:] {
		u, nt, _ := parseRealmTomlProtoFlags(sec, defU, defNT)
		if nt && !u {
			continue
		}
		lm := managedRuntimePatterns.realmTomlListen.FindStringSubmatch(sec)
		if len(lm) < 2 {
			continue
		}
		port := addrPort(lm[1])
		if !validActionPort(port) {
			continue
		}
		id := ""
		if im := realmTomlIDPattern.FindStringSubmatch(sec); len(im) >= 2 {
			id = strings.TrimSpace(im[1])
		}
		remote := realmTomlRemotePattern.FindStringSubmatch(sec)
		if len(remote) != 2 {
			continue
		}
		var listenTransport, balance, extraKey string
		if m := realmTomlListenTransportPattern.FindStringSubmatch(sec); len(m) >= 2 {
			listenTransport = strings.TrimSpace(m[1])
		}
		if m := realmTomlBalancePattern.FindStringSubmatch(sec); len(m) >= 2 {
			balance = strings.TrimSpace(m[1])
		}
		if m := realmTomlExtraRemotesPattern.FindStringSubmatch(sec); len(m) >= 2 {
			items := realmTomlQuotedItemPattern.FindAllStringSubmatch(m[1], -1)
			vals := make([]string, 0, len(items))
			for _, it := range items {
				if len(it) >= 2 && strings.TrimSpace(it[1]) != "" {
					vals = append(vals, strings.TrimSpace(it[1]))
				}
			}
			extraKey = strings.Join(vals, "\x00")
		}
		acceptProxy := false
		if m := realmTomlAcceptProxyPattern.FindStringSubmatch(sec); len(m) >= 2 {
			acceptProxy = m[1] == "true"
		}
		sendProxy, sendProxyVer := false, 0
		if m := realmTomlSendProxyPattern.FindStringSubmatch(sec); len(m) >= 2 {
			sendProxy = m[1] == "true"
		}
		if sendProxy {
			sendProxyVer = 1
			if m := realmTomlSendProxyVerPattern.FindStringSubmatch(sec); len(m) >= 2 {
				if v := atoi(m[1]); v == 1 || v == 2 {
					sendProxyVer = v
				}
			}
		}
		out = append(out, realmDesiredEndpoint{
			ID: id, Remote: remote[1], Port: port, WantTCP: !nt, WantUDP: u,
			ListenTransport: listenTransport, ExtraRemotesKey: extraKey, Balance: balance,
			AcceptProxy: acceptProxy, SendProxy: sendProxy, SendProxyVersion: sendProxyVer,
		})
	}
	return out
}

func (want realmDesiredEndpoint) matches(ep realmEndpointSnapshot) bool {
	if want.ID != ep.ID || addrPort(ep.Listen) != want.Port || ep.Remote != want.Remote ||
		ep.TCPListening != want.WantTCP || ep.UDPListening != want.WantUDP {
		return false
	}
	if ep.Config == nil {
		return want.ListenTransport == "" && want.ExtraRemotesKey == "" && want.Balance == "" && !want.AcceptProxy && !want.SendProxy
	}
	if strings.TrimSpace(ep.Config.ListenTransport) != want.ListenTransport {
		return false
	}
	if strings.Join(ep.Config.ExtraRemotes, "\x00") != want.ExtraRemotesKey {
		return false
	}
	if want.Balance != "" && strings.TrimSpace(ep.Config.Balance) != want.Balance {
		return false
	}
	epAccept := ep.Config.Network != nil && ep.Config.Network.AcceptProxy != nil && *ep.Config.Network.AcceptProxy
	epSend := ep.Config.Network != nil && ep.Config.Network.SendProxy != nil && *ep.Config.Network.SendProxy
	if epAccept != want.AcceptProxy || epSend != want.SendProxy {
		return false
	}
	if want.SendProxy {
		epVer := 1
		if ep.Config.Network != nil && ep.Config.Network.SendProxyVersion != nil && *ep.Config.Network.SendProxyVersion == 2 {
			epVer = 2
		}
		if epVer != want.SendProxyVersion {
			return false
		}
	}
	return true
}

func missingRealmTunnelExitEndpoints(desired []realmDesiredEndpoint, live []realmEndpointSnapshot) []string {
	var missing []string
	for _, want := range desired {
		if !slices.ContainsFunc(live, want.matches) {
			missing = append(missing, fmt.Sprintf("%s(:%d tcp=%t udp=%t)", cmp.Or(want.ID, "endpoint"), want.Port, want.WantTCP, want.WantUDP))
		}
	}
	return missing
}

func verifyRealmTunnelExitEndpoints(ctx context.Context, api unixAPIClient, desired []realmDesiredEndpoint) error {
	if len(desired) == 0 {
		return errors.New("realm tunnel exit config contains no valid endpoints")
	}
	var resp realmEndpointsResp
	if !api.getJSON(ctx, "/endpoints", &resp) {
		return errors.New("realm tunnel exit failed to query bound endpoints")
	}
	if missing := missingRealmTunnelExitEndpoints(desired, resp.Endpoints); len(missing) > 0 {
		return fmt.Errorf("realm tunnel exit endpoints not bound: %s", strings.Join(missing, ", "))
	}
	return nil
}

func realmTunnelExitListenersReady(desired []realmDesiredEndpoint) bool {
	if len(desired) == 0 {
		return false
	}
	snap := newRuntimeListenSnapshot()
	for _, want := range desired {
		proto := realmProtoFromFlags(want.WantUDP, !want.WantTCP)
		if proto == "" || !runtimeListenPortReady(snap, want.Port, proto, []string{"realm"}) {
			return false
		}
	}
	return true
}

func realmTunnelExitRuntimeReady(raw string) bool {
	desired := parseRealmTunnelExitDesiredEndpoints(raw)
	if len(desired) == 0 {
		return false
	}
	sock := realmTunnelExitSocketPath()
	if info, err := os.Stat(sock); err == nil && !info.IsDir() {
		var h struct{ Code int }
		if !probeUnixJSON(sock, "/health", 2*time.Second, false, &h) || h.Code != 0 {
			return false
		}
		var resp realmEndpointsResp
		if !probeUnixJSON(sock, "/endpoints", 2*time.Second, false, &resp) {
			return false
		}
		return len(missingRealmTunnelExitEndpoints(desired, resp.Endpoints)) == 0
	}
	return realmTunnelExitListenersReady(desired)
}

func realmTunnelExitControlAPILive(sock string) bool {
	var resp realmEndpointsResp
	return probeUnixJSON(sock, "/endpoints", 2*time.Second, false, &resp) && resp.Code == 0
}

func adoptedRealm(tunnel bool) bool {
	kind, svc, n, pid := "realm-shared", realmRuntimeServiceName, 0, 0
	if tunnel {
		kind, svc = "realm-tunnel", realmTunnelExitServiceName
	}
	for _, p := range scanOrphanedManagedProcesses() {
		if p.Kind == kind && p.ServiceName == svc {
			n++
			pid = p.PID
		}
	}
	if n != 1 {
		return false
	}
	if bin, err := resolveRealmBinary(); err == nil && !processMatchesBinaryOnDisk(pid, bin) {
		return false
	}
	if tunnel {
		// Check control-API liveness rather than comparing against the newly written config or
		// requiring /health=200: prepareRealmTunnelBeforeSync and syncRealmTunnelExitRuntimeDynamic
		// call adoptedRealm(true) after overwriting realmTunnelExitConfigPath (before POST /reload)
		// and after a 409 reload conflict (before tx.rollback() reloads the prior config).
		// Steady-state endpoint & /health readiness is verified by runtimeActionReady via realmTunnelExitRuntimeReady.
		return bytes.Contains(readBytes(realmTunnelExitConfigPath), []byte("[[endpoints]]")) && realmTunnelExitControlAPILive(realmSock(svc))
	}
	var p struct{ Code int }
	return probeUnixJSON(realmSock(svc), "/health", 2*time.Second, false, &p) && p.Code == 0
}

func hasTrackedRealmCoverage(port int, proto string) bool {
	want := protoMask(proto)
	if want == 0 {
		return false
	}
	var covered uint8
	for _, e := range realmRt.endpoints {
		if e.ListenPort == port {
			covered |= protoMask(e.Protocol)
		}
	}
	return covered&want == want
}

func realmLiveEndpoints(d time.Duration) []realmEndpointSnapshot {
	var p realmEndpointsResp
	probeUnixJSON(realmSock(realmRuntimeServiceName), "/endpoints", d, false, &p)
	return p.Endpoints
}

func startRealmUnixService(svc, binary, sock string, args []string, forceRestart bool) error {
	if err := os.MkdirAll(realmAPIDir, 0700); err != nil {
		return err
	}
	sig := sha256Hex([]byte(binary + "\x00" + strings.Join(args, "\x00")))
	err := processSupervisor.startProcess(svc, binary, args, sig, forceRestart)
	if err == nil {
		err = unixDo(sock, false, 5*time.Second, func(c context.Context, a unixAPIClient) error {
			_, e := a.pollGet(c, "/health")
			return e
		})
	}
	return err
}

func syncRealmMissing(ctx context.Context, api unixAPIClient, ignoreGetErr bool, skip func(PortForwardSpec) bool) bool {
	if len(realmRt.endpoints) == 0 {
		return true
	}
	var resp realmEndpointsResp
	if !api.getJSON(ctx, "/endpoints", &resp) && !ignoreGetErr {
		return false
	}
	ok := true
	for _, k := range slices.Sorted(maps.Keys(realmRt.endpoints)) {
		tr := realmRt.endpoints[k]
		if (skip == nil || !skip(tr)) && !slices.ContainsFunc(resp.Endpoints, func(e realmEndpointSnapshot) bool { return e.ID == k }) {
			_, err := api.request(ctx, "PUT", "/endpoints/"+url.PathEscape(k), buildRealmAPIEndpointPayload(k, tr))
			ok = ok && err == nil
		}
	}
	return ok
}

func triggerDynamicRealmRehydrate() {
	realmRt.rehydratePend.Store(true)
	for realmRt.rehydratePend.Load() && realmRt.rehydrateInFlight.CompareAndSwap(false, true) {
		for i, retry := 0, true; i < 8 && (retry || realmRt.rehydratePend.Load()); i++ {
			realmRt.rehydratePend.Store(false)
			var invalidateCache bool
			realmRt.mu.Lock()
			gen, active := processSupervisor.generation(realmRuntimeServiceName)
			retry = false
			if !active || gen == 0 || len(realmRt.endpoints) == 0 {
				if active && gen > 0 {
					realmRt.syncedGen = gen
				} else {
					realmRt.syncedGen = 0
				}
			} else {
				synced := false
				err := unixDo(realmSock(realmRuntimeServiceName), false, 10*time.Second, func(ctx context.Context, api unixAPIClient) error {
					_, err := api.pollGet(ctx, "/health")
					if err == nil {
						synced = syncRealmMissing(ctx, api, true, nil)
					}
					return err
				})
				lg, la := processSupervisor.generation(realmRuntimeServiceName)
				if synced && la && lg == gen {
					realmRt.syncedGen = gen
				}
				invalidateCache, retry = err == nil, la && lg > 0 && lg != gen
			}
			realmRt.mu.Unlock()
			if invalidateCache {
				invalidateLocalRuntimeReadinessCache()
			}
		}
		realmRt.rehydrateInFlight.Store(false)
	}
}

func supervisedServiceMatchesBinary(svc, binary string) bool {
	pid := processSupervisor.pidOf(svc)
	return pid > 1 && processMatchesBinaryOnDisk(pid, binary)
}

func applyDynamicRealmEndpoint(binary string, spec PortForwardSpec) error {
	realmRt.mu.Lock()
	defer realmRt.mu.Unlock()
	processSupervisor.setOnRestart(realmRuntimeServiceName, triggerDynamicRealmRehydrate)
	sock := realmSock(realmRuntimeServiceName)
	supActive := processSupervisor.isActive(realmRuntimeServiceName)
	supMatch := supActive && supervisedServiceMatchesBinary(realmRuntimeServiceName, binary)
	if !supMatch && !adoptedRealm(false) {
		reclaimOrphanedManagedServiceByName(realmRuntimeServiceName)
		_ = os.Remove(sock)
		realmRt.syncedGen = 0
		if err := startRealmUnixService(realmRuntimeServiceName, binary, sock, []string{"--api-unix", sock}, supActive); err != nil {
			return err
		}
	}
	return unixDo(sock, false, 10*time.Second, func(ctx context.Context, api unixAPIClient) error {
		p, m := spec.ListenPort, protoMask(spec.Protocol)
		allSynced := syncRealmMissing(ctx, api, false, func(t PortForwardSpec) bool { return t.ListenPort == p && protoMask(t.Protocol)&m != 0 })
		targetID := epID(p, spec.Protocol)
		for _, o := range realmRemovalLanes(spec.Protocol) {
			if o != spec.Protocol {
				id := epID(p, o)
				delete(realmRt.endpoints, id)
				api.delEP(ctx, id)
			}
		}
		if _, err := api.request(ctx, "PUT", "/endpoints/"+url.PathEscape(targetID), buildRealmAPIEndpointPayload(targetID, spec)); err != nil {
			return err
		}
		realmRt.endpoints[targetID] = spec
		if gen, act := processSupervisor.generation(realmRuntimeServiceName); act && gen > 0 && allSynced {
			realmRt.syncedGen = gen
		}
		return nil
	})
}

func rmRealmLanes(port int, proto string, lanes []string) {
	if !validActionPort(port) || len(lanes) == 0 {
		return
	}
	realmRt.mu.Lock()
	defer realmRt.mu.Unlock()
	for _, l := range lanes {
		delete(realmRt.endpoints, epID(port, l))
	}
	sock, stopShared := realmSock(realmRuntimeServiceName), false
	if info, err := os.Stat(sock); err == nil && !info.IsDir() {
		_ = unixDo(sock, false, 5*time.Second, func(ctx context.Context, api unixAPIClient) error {
			for _, l := range lanes {
				api.delEP(ctx, epID(port, l))
			}
			var resp realmEndpointsResp
			stopShared = len(realmRt.endpoints) == 0 && api.getJSON(ctx, "/endpoints", &resp) && len(resp.Endpoints) == 0
			return nil
		})
	} else {
		stopShared = len(realmRt.endpoints) == 0 && (processSupervisor.isActive(realmRuntimeServiceName) || adoptedRealm(false))
	}
	if stopShared {
		stopSupervisedService(realmRuntimeServiceName, sock)
		realmRt.syncedGen = 0
	}
}

func isDynamicRealmPortActive(port int, proto string) bool {
	supGen, supActive := processSupervisor.generation(realmRuntimeServiceName)
	if supActive {
		if bin, err := resolveRealmBinary(); err == nil && !supervisedServiceMatchesBinary(realmRuntimeServiceName, bin) {
			return false
		}
	}
	if !validActionPort(port) || (!supActive && !adoptedRealm(false)) {
		return false
	}
	realmRt.mu.Lock()
	synced := supActive && supGen > 0 && realmRt.syncedGen == supGen
	hit, needRehydrate := synced && hasTrackedRealmCoverage(port, proto), !synced && supActive && supGen > 0 && len(realmRt.endpoints) > 0
	realmRt.mu.Unlock()
	if !hit && needRehydrate {
		go triggerDynamicRealmRehydrate()
	}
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
		if validActionPort(p) && (isDesired == nil || !isDesired(p, pr)) && (isProt == nil || !isProt(p, pr)) {
			stale[epID(p, pr)] = PortForwardSpec{ListenPort: p, Protocol: pr}
		}
	}
	realmRt.mu.Lock()
	for _, e := range realmRt.endpoints {
		add(e.ListenPort, e.Protocol)
	}
	realmRt.mu.Unlock()
	for _, ep := range realmLiveEndpoints(3 * time.Second) {
		if p, pr, ok := parseRealmEPID(ep.ID); ok {
			add(p, pr)
		}
	}
	for _, s := range stale {
		rmRealmLanes(s.ListenPort, s.Protocol, []string{normalizeRuntimeProtocol(s.Protocol)})
	}
}

func syncRealmTunnelExitRuntimeDynamic(binary, cfgPath string, forceRestart bool) error {
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		return err
	}
	desired := parseRealmTunnelExitDesiredEndpoints(string(rawCfg))
	if len(desired) == 0 {
		return errors.New("realm tunnel exit config contains no valid endpoints")
	}
	sock := realmTunnelExitSocketPath()
	supActive := processSupervisor.isActive(realmTunnelExitServiceName)
	supMatch := supActive && supervisedServiceMatchesBinary(realmTunnelExitServiceName, binary)
	if supActive && !supMatch {
		forceRestart = true
	}
	if !forceRestart && (supMatch || adoptedRealm(true)) {
		err := unixDo(sock, false, 20*time.Second, func(c context.Context, a unixAPIClient) error {
			if _, e := a.request(c, "POST", "/reload", nil); e != nil {
				return e
			}
			return verifyRealmTunnelExitEndpoints(c, a, desired)
		})
		if err == nil {
			return nil
		}
		if (supMatch || adoptedRealm(true)) && !isDeadUnixSocketError(err) {
			return fmt.Errorf("realm tunnel exit live reload failed (daemon preserved): %w", err)
		}
		forceRestart = true
	}
	reclaimOrphanedManagedServiceByName(realmTunnelExitServiceName)
	_ = os.Remove(sock)
	if err := startRealmUnixService(realmTunnelExitServiceName, binary, sock, []string{"-c", cfgPath, "--api-unix", sock}, forceRestart); err != nil {
		return err
	}
	return unixDo(sock, false, 5*time.Second, func(c context.Context, a unixAPIClient) error {
		return verifyRealmTunnelExitEndpoints(c, a, desired)
	})
}

func resolveRustDataplaneBinary() string {
	if raw := strings.TrimSpace(os.Getenv("JUSTFORWARD_DATAPLANE_BIN")); raw != "" {
		if !slices.Contains([]string{"off", "0", "false", "disabled", "go"}, strings.ToLower(raw)) && isExecutableFile(raw) {
			return raw
		}
		return ""
	}
	var cands []string
	if exe, err := os.Executable(); err == nil && strings.TrimSpace(exe) != "" {
		cands = append(cands, filepath.Join(filepath.Dir(exe), "justforward-dataplane"))
	}
	cands = append(cands, strings.TrimSpace(dataplaneBinaryPath), primaryDataplaneBinaryPath)
	if i := slices.IndexFunc(cands, func(p string) bool { return p != "" && isExecutableFile(p) }); i >= 0 {
		return cands[i]
	}
	return ""
}

func enableRustDataplaneIfAvailable() bool {
	bin := resolveRustDataplaneBinary()
	if bin != "" {
		rustDataplane.mu.Lock()
		rustDataplane.binaryPath, rustDataplane.consecutiveStartFails, rustDataplane.nextStartAllowedAt = bin, 0, time.Time{}
		rustDataplane.mu.Unlock()
		rustDataplane.stopping.Store(false)
		rustDataplane.enabled.Store(true)
	}
	return bin != ""
}

func (c *rustDataplaneClient) activeGuardRules() []guardRule {
	if !c.live() {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Collect(maps.Values(c.activeRules))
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
			if rule.RuleID == 0 {
				rule = guardRule{RuleID: msg.RuleID, TunnelID: msg.TunnelID, ListenPort: msg.ListenPort}
			}
			enqueueProtocolBlockReport(cfg, rule, msg.Protocol)
		} else if msg.Type == "ack" || msg.Type == "stats" {
			c.mu.Lock()
			ch := c.pending[msg.ID]
			delete(c.pending, msg.ID)
			c.mu.Unlock()
			if ch != nil {
				ch <- msg
			}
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
				c.nextStartAllowedAt = time.Now().Add(min(time.Second<<min(c.consecutiveStartFails-1, 5), 30*time.Second))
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
		if line := strings.TrimSpace(sc.Text()); line != "" {
			logRateLimited("dataplane-stderr", 5*time.Second, "rust dataplane stderr: %s", compactLogOutput(line))
		}
	}
}

func (c *rustDataplaneClient) call(op string, guards []guardRule, allowStart bool) (rustDataplaneMessage, *exec.Cmd, error) {
	id, ch := c.nextID.Add(1), make(chan rustDataplaneMessage, 1)
	reqBody := map[string]any{"op": op, "id": id}
	if guards != nil {
		reqBody["guards"] = guards
	}
	payload, err := json.Marshal(reqBody)
	c.rpcMu.Lock()
	c.mu.Lock()
	if err == nil && (c.stopping.Load() || !c.enabled.Load() || agentShuttingDown.Load() || agentSuperseded.Load()) {
		err = errors.New("rust dataplane disabled or shutting down")
	}
	if err == nil && (c.cmd == nil || c.stdin == nil || !c.processAlive.Load()) {
		if allowStart && c.binaryPath == "" {
			c.binaryPath = resolveRustDataplaneBinary()
		}
		switch {
		case !allowStart:
			err = errors.New("rust dataplane not running")
		case c.binaryPath == "":
			err = errors.New("rust dataplane binary unavailable")
		case !c.nextStartAllowedAt.IsZero() && time.Now().Before(c.nextStartAllowedAt):
			err = errors.New("rust dataplane crash-loop backoff active")
		default:
			cmd := exec.Command(c.binaryPath, "--stdio")
			configureSpeedProcess(cmd)
			in, e1 := cmd.StdinPipe()
			out, e2 := cmd.StdoutPipe()
			errPipe, e3 := cmd.StderrPipe()
			if err = errors.Join(e1, e2, e3); err == nil {
				err = cmd.Start()
			}
			if err != nil {
				c.consecutiveStartFails++
				c.nextStartAllowedAt = time.Now().Add(min(time.Second<<min(c.consecutiveStartFails-1, 5), 30*time.Second))
				for _, cl := range []io.Closer{in, out, errPipe} {
					if cl != nil {
						_ = cl.Close()
					}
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
	defer func() {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}()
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
		c.consecutiveStartFails, c.nextStartAllowedAt = 0, time.Time{}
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
	protocolGuardMu.Lock()
	closed := protocolGuardsClosed
	protocolGuardMu.Unlock()
	if !c.isEnabled() || closed || agentShuttingDown.Load() || agentSuperseded.Load() {
		return nil, errors.New("rust dataplane disabled or closed")
	}
	c.mu.Lock()
	c.lastCfg, c.lastDesired = cfg, slices.Clone(allDesired)
	prevSnap, emptyIdle := maps.Clone(c.activeRules), len(readyRules) == 0 && !c.processAlive.Load()
	if emptyIdle {
		c.activeRules = map[string]guardRule{}
	}
	c.mu.Unlock()
	if emptyIdle {
		return slices.Collect(maps.Values(prevSnap)), nil
	}
	enriched := make([]guardRule, len(readyRules))
	shPath, metaPath, hasPaths := resolveSockmapPathsForRules(readyRules)
	for i, r := range readyRules {
		enriched[i] = enrichGuardRuleForJustForwardSockmapWithPaths(r, shPath, metaPath, hasPaths)
	}
	readyRules = enriched
	stoppedGo := stopProtocolGuardsMatching(func(guardRule) bool { return true })
	match, seen := c.processAlive.Load() && len(stoppedGo) == 0 && len(readyRules) == len(prevSnap), map[string]bool{}
	for _, r := range readyRules {
		id := guardID(r)
		pr, ok := prevSnap[id]
		sameSig := ok && guardRoutingSignature(pr) == guardRoutingSignature(r)
		sameListener := ok && c.processAlive.Load() &&
			pr.ListenPort == r.ListenPort &&
			iptablesAgentAddress(pr.BindAddress) == iptablesAgentAddress(r.BindAddress) &&
			normalizeRuntimeProtocol(pr.Protocol) == normalizeRuntimeProtocol(r.Protocol) &&
			strings.EqualFold(strings.TrimSpace(pr.EngineMode), strings.TrimSpace(r.EngineMode)) &&
			pr.BackendPort == r.BackendPort &&
			strings.EqualFold(strings.TrimSpace(pr.BackendForwardType), strings.TrimSpace(r.BackendForwardType))
		match = match && !seen[id] && sameSig && max(pr.LimitIn, 0) == max(r.LimitIn, 0) && max(pr.LimitOut, 0) == max(r.LimitOut, 0) && normalizeProtocolGuardRateLimitScope(pr.RateLimitScope, pr.RuleID, pr.ListenPort) == normalizeProtocolGuardRateLimitScope(r.RateLimitScope, r.RuleID, r.ListenPort)
		seen[id] = true
		if !sameListener {
			prepareProtocolGuardPort(r)
		}
	}
	if match {
		return nil, nil
	}
	resp, usedCmd, err := c.call("apply", readyRules, true)
	if err != nil {
		return nil, err
	}
	nextActive := make(map[string]guardRule, len(readyRules))
	var failedRules []guardRule
	for _, r := range readyRules {
		if id := guardID(r); slices.Contains(resp.ActiveGuards, id) {
			nextActive[id] = r
		} else {
			failedRules = append(failedRules, r)
		}
	}
	c.mu.Lock()
	prevActive, valid := c.activeRules, !c.stopping.Load() && c.live() && c.cmd != nil && c.cmd == usedCmd
	if valid {
		c.activeRules = nextActive
	}
	c.mu.Unlock()
	if !valid {
		return nil, errors.New("rust dataplane stopped")
	}
	for _, fr := range failedRules {
		msg := cmp.Or(strings.TrimSpace(resp.Error), fmt.Sprintf("rust dataplane failed to start guard listener rule=%d port=%d", fr.RuleID, fr.ListenPort))
		logf("%s", msg)
		reportProtocolGuardFailure(cfg, fr, msg)
	}
	var stopped []guardRule
	for id, o := range prevActive {
		if n, ok := nextActive[id]; !ok || o.BackendPort != n.BackendPort || !strings.EqualFold(strings.TrimSpace(o.BackendForwardType), strings.TrimSpace(n.BackendForwardType)) {
			stopped = append(stopped, o)
		}
	}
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
	for _, r := range c.activeRules {
		if !match(r) {
			kept = append(kept, r)
		}
	}
	keptDes, cfg, same := slices.DeleteFunc(slices.Clone(c.lastDesired), match), c.lastCfg, len(kept) == len(c.activeRules)
	if !same {
		for _, r := range kept {
			if !slices.ContainsFunc(keptDes, func(d guardRule) bool { return guardID(d) == guardID(r) }) {
				keptDes = append(keptDes, r)
			}
		}
	}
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
	for _, g := range resp.Guards {
		byID[gid(g.RuleID, g.Port)] = g
	}
	for _, st := range states {
		if g, ok := byID[gid(st.RuleID, atoi(st.Port))]; isG(st) && ok && strings.TrimSpace(g.Epoch) != "" {
			if strings.EqualFold(strings.TrimSpace(st.ForwardType), "justforward") || normalizeRuntimeProtocol(g.Protocol) == normalizeRuntimeProtocol(st.Protocol) {
				out[st.Port] = nativeTrafficSample{counters: trafficCounters{In: g.In, Out: g.Out, Connections: g.Conns}, epoch: sha256Hex([]byte(strings.TrimSpace(g.Epoch))), source: trafficSourceGuardNative}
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
	c.consecutiveStartFails, c.nextStartAllowedAt = 0, time.Time{}
	c.mu.Unlock()
	if cmd != nil && stdin != nil {
		if c.rpcMu.TryLock() {
			_, _ = stdin.Write([]byte("{\"op\":\"shutdown\",\"id\":0}\n"))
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
