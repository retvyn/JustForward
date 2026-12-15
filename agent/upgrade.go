package main

import (
	"bufio"
	"bytes"
	"context"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const defaultAgentReleaseRepoURL = "https://github.com/retvyn/JustForward"

type agentServiceManagerKind string

const (
	serviceManagerOpenRC  agentServiceManagerKind = "openrc"
	serviceManagerSystemd agentServiceManagerKind = "systemd"
	serviceManagerSysV    agentServiceManagerKind = "sysv"
	serviceManagerNone    agentServiceManagerKind = "none"
)

type agentUninstallDirective struct {
	Requested bool   `json:"requested"`
	Reason    string `json:"reason,omitempty"`
}
type swappedExecutable struct {
	dest, backup string
	hadExisting  bool
}

var (
	agentBinaryPath               = "/usr/local/bin/justforward-agent"
	runtimeBinaryPath             = "/usr/local/bin/justforward-runtime"
	dataplaneBinaryPath           = primaryDataplaneBinaryPath
	agentServiceName              = "justforward-agent"
	safeReleaseVersionPattern     = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	uninstallLegacyServicePattern = regexp.MustCompile(`^justforward-(runtime|tunnel-runtime|gost|tunnels|(?:socat|realm|gost)-[A-Za-z0-9_.-]+)$`)
	upgradeStateMu                sync.Mutex
	uninstallStarted              int32
	upgradeReleaseRepoURL         = defaultAgentReleaseRepoURL
	upgradeBinaryDestPath         = agentBinaryPath
	upgradeRuntimeDestPath        = runtimeBinaryPath
	upgradeDataplaneDestPath      = dataplaneBinaryPath
	upgradeRealmDestPath          = primaryRealmBinaryPath
	upgradeServiceRestart         = restartAgentServiceNative
	upgradeFetchSumsTimeout       = 20 * time.Second
	upgradeDirectSumsTimeout      = 6 * time.Second
	upgradeReadStallTimeout       = 20 * time.Second
	upgradeRetryBaseDelay         = 15 * time.Second
	upgradeRetryTarget            = ""
	upgradeRetryCount             = 0
	upgradeRetryTimer             *time.Timer
	uninstallRootDir              = "/"
	upgradeForegroundMu           sync.Mutex
	upgradeForegroundReexec       func(string) error
	foregroundReexecTriggered     bool
	pendingForegroundRollback     []swappedExecutable
	uninstallAgentUnitFiles       = []string{"/etc/systemd/system/justforward-agent.service", "/lib/systemd/system/justforward-agent.service", "/etc/init.d/justforward-agent", "/etc/conf.d/justforward-agent"}
	uninstallManagedFiles         = []string{agentBinaryPath, agentBinaryPath + ".bak", runtimeBinaryPath, runtimeBinaryPath + ".bak", dataplaneBinaryPath, dataplaneBinaryPath + ".bak", "/run/justforward-agent.pid"}
	uninstallManagedDirectories   = []string{"/etc/justforward", "/etc/justforward-agent", "/etc/justforward-runtime", "/etc/justforward-tunnel-runtime", "/etc/justforward-gost", "/etc/justforward-tunnels", "/var/lib/justforward-agent", "/var/log/justforward-agent", "/run/justforward-agent"}
)

func setForegroundReexecHandler(fn func(string) error) {
	withLock(&upgradeForegroundMu, func() { upgradeForegroundReexec = fn })
}
func resolvedSelfExecutablePath() (string, bool) {
	p, err := os.Executable()
	if err != nil || strings.TrimSpace(p) == "" {
		return "", false
	}
	if r, err := filepath.EvalSymlinks(p); err == nil && strings.TrimSpace(r) != "" {
		p = r
	}
	return filepath.Clean(p), true
}
func resolveAgentUpgradeDestPath() string {
	ov := strings.TrimSpace(upgradeBinaryDestPath)
	if ov != "" && ov != agentBinaryPath {
		return ov
	}
	if kind, _ := detectAgentInitSystem(); kind == serviceManagerNone {
		if exe, ok := resolvedSelfExecutablePath(); ok && !(isNamedAgentInstance() && exe == filepath.Clean(primaryAgentBinaryPath)) {
			return exe
		}
	}
	return mapBool(ov != "", ov, agentBinaryPath)
}

var cleanupStaleUpgradeBackupsGate sync.Once

func cleanupStaleUpgradeBackupsOnce() {
	cleanupStaleUpgradeBackupsGate.Do(cleanupStaleUpgradeBackups)
}
func cleanupStaleUpgradeBackups() {
	for _, base := range []string{resolveAgentUpgradeDestPath(), agentBinaryPath, runtimeBinaryPath, upgradeRuntimeDestPath, dataplaneBinaryPath, upgradeDataplaneDestPath, realmBinaryPath, upgradeRealmDestPath} {
		if base = strings.TrimSpace(base); base != "" {
			_ = os.Remove(base + ".bak")
		}
	}
}
func rollbackSwappedSlice(swapped []swappedExecutable) {
	for _, s := range slices.Backward(swapped) {
		if s.dest == "" {
			continue
		}
		ok := false
		if s.hadExisting {
			if s.backup != "" && os.Rename(s.backup, s.dest) == nil {
				ok = true
			} else if data, err := os.ReadFile(s.backup); err == nil && writeTempFileAtomic(s.dest, ".justforward-agent-upgrade-*", data, 0755, 0755, true) == nil {
				ok = true
			}
		} else if err := os.Remove(s.dest); err == nil || os.IsNotExist(err) {
			ok = true
		}
		if ok && s.backup != "" {
			_ = os.Remove(s.backup)
		}
	}
}
func rollbackPendingForegroundUpgrade() {
	var rb []swappedExecutable
	withLock(&upgradeForegroundMu, func() {
		rb, pendingForegroundRollback, foregroundReexecTriggered = pendingForegroundRollback, nil, false
	})
	rollbackSwappedSlice(rb)
}
func checkReleaseUpgradeRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 || len(via) == 0 || via[0] == nil || via[0].URL == nil || req == nil || req.URL == nil {
		return errors.New("invalid or excessive redirects")
	}
	if !strings.EqualFold(req.URL.Scheme, "http") && !strings.EqualFold(req.URL.Scheme, "https") {
		return fmt.Errorf("refusing redirect to unsupported scheme %q", req.URL.Scheme)
	}
	prev := via[len(via)-1].URL
	if (strings.EqualFold(via[0].URL.Scheme, "https") || (prev != nil && strings.EqualFold(prev.Scheme, "https"))) && !strings.EqualFold(req.URL.Scheme, "https") {
		return fmt.Errorf("refusing redirect downgrade from https to %q", req.URL.Scheme)
	}
	if req.Header != nil {
		req.Header.Del("Authorization")
	}
	return nil
}
func releaseSelfUpgradeLock() {
	withLock(&upgradeStateMu, func() { atomic.StoreInt32(&upgradeStarted, 0); atomic.StoreInt64(&upgradeStartedAt, 0) })
}
func clearSelfUpgradeRetryTimer() {
	withLock(&upgradeStateMu, func() {
		if upgradeRetryTimer != nil {
			upgradeRetryTimer.Stop()
			upgradeRetryTimer = nil
		}
		upgradeRetryTarget, upgradeRetryCount = "", 0
	})
}
func scheduleSelfUpgradeRetry(target string) {
	if agentShuttingDown.Load() || agentSuperseded.Load() {
		return
	}
	var delay time.Duration
	var attempt int
	withLock(&upgradeStateMu, func() {
		if upgradeRetryTimer != nil {
			upgradeRetryTimer.Stop()
			upgradeRetryTimer = nil
		}
		if target != upgradeRetryTarget {
			upgradeRetryTarget, upgradeRetryCount = target, 0
		}
		if upgradeRetryCount >= 5 {
			return
		}
		upgradeRetryCount++
		attempt = upgradeRetryCount
		mults := [...]int{1, 2, 4, 8, 12}
		base := mapBool(upgradeRetryBaseDelay > 0, upgradeRetryBaseDelay, 15*time.Second)
		delay = min(base*time.Duration(mults[attempt-1]), 3*time.Minute)
		upgradeRetryTimer = time.AfterFunc(delay, func() {
			withLock(&upgradeStateMu, func() { upgradeRetryTimer = nil })
			if !agentShuttingDown.Load() && !agentSuperseded.Load() {
				wakeHeartbeat()
			}
		})
	})
	if delay > 0 {
		logf("self-upgrade scheduling heartbeat retry target=%s attempt=%d delay=%s", target, attempt, delay.Round(time.Millisecond))
	}
}
func selfUpgrade(cfg Config, up *agentUpgrade) {
	if up == nil {
		return
	}
	acquired := false
	withLock(&upgradeStateMu, func() {
		now := time.Now()
		if atomic.LoadInt32(&upgradeStarted) != 0 {
			if st := atomic.LoadInt64(&upgradeStartedAt); st <= 0 || now.Sub(time.Unix(st, 0)) < selfUpgradeLockTimeout {
				return
			}
		}
		atomic.StoreInt32(&upgradeStarted, 1)
		atomic.StoreInt64(&upgradeStartedAt, now.Unix())
		acquired = true
	})
	if !acquired {
		return
	}
	go func() {
		if err := performSelfUpgrade(cfg, up); err != nil {
			ver, verr := resolveUpgradeAssetVersion(up)
			target := mapBool(ver != "", ver, strings.TrimSpace(up.TargetVersion))
			logf("self-upgrade failed target=%s err=%v", target, err)
			releaseSelfUpgradeLock()
			if verr == nil {
				scheduleSelfUpgradeRetry(ver)
			}
			return
		}
		clearSelfUpgradeRetryTimer()
	}()
}
func resolveUpgradeAssetVersion(up *agentUpgrade) (string, error) {
	if up == nil {
		return "", errors.New("missing upgrade directive")
	}
	v := mapBool(strings.TrimSpace(up.ReleaseVersion) != "", strings.TrimSpace(up.ReleaseVersion), strings.TrimSpace(up.TargetVersion))
	if v == "" || !safeReleaseVersionPattern.MatchString(v) || strings.Contains(v, "..") {
		return "", fmt.Errorf("unsafe upgrade version %q", v)
	}
	return v, nil
}
func normalizeUpgradeGithubAccelerator(raw string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n\"'`\\<>") {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return ""
	}
	if !strings.EqualFold(parsed.Scheme, "http") && !strings.EqualFold(parsed.Scheme, "https") {
		return ""
	}
	if parsed.Host == "" || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return ""
	}
	return trimmed
}
func applyUpgradeGithubAccelerator(targetURL, accel string) string {
	target := strings.TrimSpace(targetURL)
	normalizedAccel := normalizeUpgradeGithubAccelerator(accel)
	if normalizedAccel == "" || target == "" {
		return target
	}
	if target == normalizedAccel || strings.HasPrefix(target, normalizedAccel+"/") {
		return target
	}
	repoBase := strings.TrimRight(strings.TrimSpace(upgradeReleaseRepoURL), "/")
	matchesRepo := repoBase != "" && strings.HasPrefix(target, repoBase+"/")
	matchesGithubHost := false
	if !matchesRepo {
		if parsed, err := url.Parse(target); err == nil && (strings.EqualFold(parsed.Scheme, "http") || strings.EqualFold(parsed.Scheme, "https")) {
			host := strings.ToLower(parsed.Hostname())
			matchesGithubHost = host == "github.com" || strings.HasSuffix(host, ".github.com") || host == "githubusercontent.com" || strings.HasSuffix(host, ".githubusercontent.com")
		}
	}
	if matchesRepo || matchesGithubHost {
		return normalizedAccel + "/" + target
	}
	return target
}
func buildReleaseDownloadCandidates(directURL, accel string) []string {
	if accel != "" {
		accelURL := applyUpgradeGithubAccelerator(directURL, accel)
		if accelURL != "" && accelURL != directURL {
			return []string{accelURL, directURL}
		}
	}
	return []string{directURL}
}
func performSelfUpgrade(cfg Config, up *agentUpgrade) error {
	_ = cfg
	ver, err := resolveUpgradeAssetVersion(up)
	if err != nil {
		return err
	}
	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		return fmt.Errorf("unsupported agent architecture %q", arch)
	}
	esc, agentAsset, rtAsset, realmAsset, dpAsset := url.PathEscape("v"+strings.TrimPrefix(ver, "v")), "justforward-agent-linux-"+arch, "gost-"+arch, "realm-"+arch, "justforward-dataplane-linux-"+arch
	repo := strings.TrimRight(strings.TrimSpace(upgradeReleaseRepoURL), "/")
	if repo == "" {
		repo = defaultAgentReleaseRepoURL
	}
	directBase := repo + "/releases/download/" + esc
	accel := normalizeUpgradeGithubAccelerator(up.GithubAccelerator)
	logf("self-upgrade starting version=%s asset=%s repo=%s accelerator=%t", ver, agentAsset, repo, accel != "")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	defer agentUpgradeHTTPTransport.CloseIdleConnections()

	fetchSums := func(fctx context.Context, targetURL string) (map[string]string, error) {
		raw, err := downloadReleaseAsset(fctx, targetURL, 1<<20)
		if err != nil {
			return nil, fmt.Errorf("download SHA256SUMS: %w", err)
		}
		m := map[string]string{}
		for _, spec := range []struct {
			name string
			req  bool
		}{{agentAsset, true}, {rtAsset, false}, {realmAsset, false}, {dpAsset, false}} {
			h, perr := parseSHA256SumsEntryWithRequired(raw, spec.name, spec.req)
			if perr != nil {
				return nil, perr
			}
			m[spec.name] = h
		}
		return m, nil
	}
	sumsTimeout := upgradeFetchSumsTimeout
	if sumsTimeout <= 0 {
		sumsTimeout = 20 * time.Second
	}
	directSumsURL := directBase + "/SHA256SUMS"
	var sums map[string]string
	if accel == "" {
		sctx, scancel := context.WithTimeout(ctx, sumsTimeout)
		sums, err = fetchSums(sctx, directSumsURL)
		scancel()
		if err != nil {
			return err
		}
	} else {
		directTimeout := upgradeDirectSumsTimeout
		if directTimeout <= 0 || directTimeout > sumsTimeout {
			directTimeout = sumsTimeout
		}
		dctx, dcancel := context.WithTimeout(ctx, directTimeout)
		sums, err = fetchSums(dctx, directSumsURL)
		dcancel()
		if err != nil {
			accelSumsURL := applyUpgradeGithubAccelerator(directSumsURL, accel)
			if accelSumsURL == directSumsURL {
				return err
			}
			logf("self-upgrade direct SHA256SUMS failed (%v); falling back to github accelerator", err)
			actx, acancel := context.WithTimeout(ctx, sumsTimeout)
			accelSums, aerr := fetchSums(actx, accelSumsURL)
			acancel()
			if aerr != nil {
				return fmt.Errorf("direct SHA256SUMS failed (%v); accelerator fallback failed: %w", err, aerr)
			}
			sums = accelSums
		}
	}

	accelFailed := false
	dlVerify := func(asset string) ([]byte, string, error) {
		h := sums[asset]
		if h == "" {
			return nil, "", fmt.Errorf("checksum entry for %s not found in SHA256SUMS", asset)
		}
		directURL := directBase + "/" + url.PathEscape(asset)
		activeAccel := accel
		if accelFailed {
			activeAccel = ""
		}
		candidates := buildReleaseDownloadCandidates(directURL, activeAccel)
		var lastErr error
		for i, candidateURL := range candidates {
			data, derr := downloadReleaseAsset(ctx, candidateURL, 128<<20)
			if derr == nil && !strings.EqualFold(sha256Hex(data), h) {
				derr = fmt.Errorf("SHA-256 mismatch for %s", asset)
			}
			if derr == nil {
				derr = verifyLinuxELFBinary(data, arch)
			}
			if derr == nil {
				if i > 0 && activeAccel != "" {
					accelFailed = true
					logf("self-upgrade switched subsequent downloads to direct GitHub after accelerator fallback")
				}
				return data, h, nil
			}
			lastErr = derr
			if i+1 < len(candidates) {
				logf("self-upgrade download failed via accelerator asset=%s err=%v; falling back to direct GitHub", asset, derr)
			}
		}
		return nil, "", lastErr
	}
	dlOptional := func(dest, asset, verFlag, needle string, lowerHelp bool, flags ...string) ([]byte, error) {
		if dest == "" {
			return nil, nil
		}
		h := sums[asset]
		if h == "" {
			return nil, nil
		}
		if cur, rerr := os.ReadFile(dest); rerr == nil && strings.EqualFold(sha256Hex(cur), h) {
			return nil, nil
		}
		data, _, err := dlVerify(asset)
		if err != nil || runtime.GOOS != "linux" {
			return data, err
		}
		tmp, err := writeTempFile(filepath.Dir(dest), ".justforward-runtime-verify-*", data, 0755, 0755, false)
		if err != nil {
			return nil, err
		}
		defer os.Remove(tmp)
		if err := verifyStagedBin(tmp, verFlag, needle, lowerHelp, flags...); err != nil {
			return nil, fmt.Errorf("self-check failed for %s: %w", asset, err)
		}
		return data, nil
	}
	var binBytes, rtBytes, realmBytes, dpBytes []byte
	var binHash string
	rtDest, realmDest, dpDest := strings.TrimSpace(upgradeRuntimeDestPath), strings.TrimSpace(upgradeRealmDestPath), strings.TrimSpace(upgradeDataplaneDestPath)
	destPath := resolveAgentUpgradeDestPath()
	if err := runErr(
		func() (e error) {
			binBytes, binHash, e = dlVerify(agentAsset)
			if e == nil && runtime.GOOS == "linux" && len(binBytes) >= 65536 {
				tmp, te := writeTempFile(filepath.Dir(destPath), ".justforward-agent-verify-*", binBytes, 0755, 0755, false)
				if te != nil {
					return te
				}
				defer os.Remove(tmp)
				if ve := verifyStagedAgentBin(tmp); ve != nil {
					return fmt.Errorf("self-check failed for %s: %w", agentAsset, ve)
				}
			}
			return e
		},
		func() (e error) {
			rtBytes, e = dlOptional(rtDest, rtAsset, "-V", "justforward-runtime ", true, "-l", "-f")
			return e
		},
		func() (e error) {
			realmBytes, e = dlOptional(realmDest, realmAsset, "-v", "justforward-realm ", false, "-c", "--api-unix")
			return e
		},
		func() (e error) {
			dpBytes, e = dlOptional(dpDest, dpAsset, "--version", "justforward-dataplane ", false, "--stdio")
			return e
		},
	); err != nil {
		return err
	}
	var swapped []swappedExecutable
	for _, it := range []struct {
		dest, label string
		data        []byte
	}{{rtDest, "runtime", rtBytes}, {realmDest, "realm", realmBytes}, {dpDest, "dataplane", dpBytes}, {destPath, "binary", binBytes}} {
		if len(it.data) == 0 {
			continue
		}
		bak, had := it.dest+".bak", false
		if info, serr := os.Stat(it.dest); serr == nil {
			if !info.Mode().IsRegular() {
				rollbackSwappedSlice(swapped)
				return fmt.Errorf("%s is not a regular file", it.dest)
			}
			if existing, rerr := os.ReadFile(it.dest); rerr != nil || writeTempFileAtomic(bak, ".justforward-agent-upgrade-*", existing, 0755, 0755, true) != nil {
				rollbackSwappedSlice(swapped)
				return fmt.Errorf("backup %s failed", it.dest)
			}
			had = true
		} else if !os.IsNotExist(serr) {
			rollbackSwappedSlice(swapped)
			return serr
		}
		if err := writeTempFileAtomic(it.dest, ".justforward-agent-upgrade-*", it.data, 0755, 0755, true); err != nil {
			_ = os.Remove(bak)
			rollbackSwappedSlice(swapped)
			return fmt.Errorf("swap %s %s: %w", it.label, it.dest, err)
		}
		swapped = append(swapped, swappedExecutable{it.dest, bak, had})
	}
	withLock(&upgradeForegroundMu, func() { foregroundReexecTriggered, pendingForegroundRollback = false, swapped })
	logf("self-upgrade verified & swapped binary=%s sha256=%s; restarting service", destPath, binHash[:16])
	if err := upgradeServiceRestart(); err != nil {
		rollbackPendingForegroundUpgrade()
		return fmt.Errorf("restart %s: %w", agentServiceName, err)
	}
	reexec := false
	withLock(&upgradeForegroundMu, func() {
		reexec = foregroundReexecTriggered
		doIf(!reexec, func() { pendingForegroundRollback = nil })
	})
	// Keep .bak files intact across async service restart; the newly booted agent removes them
	// in cleanupStaleUpgradeBackups() only after startup succeeds.
	return nil
}
func verifyStagedAgentBin(binPath string) error {
	out, err := commandCombinedOutputWithTimeout(5*time.Second, binPath, "-version")
	if err != nil || strings.TrimSpace(string(out)) == "" {
		return fmt.Errorf("unexpected agent -version output (err=%v): %s", err, compactLogOutput(string(out)))
	}
	return nil
}
func verifyStagedBin(binPath, verFlag, needle string, lowerHelp bool, helpNeedles ...string) error {
	if out, err := commandCombinedOutputWithTimeout(5*time.Second, binPath, verFlag); err != nil || !strings.Contains(string(out), needle) {
		if out2, err2 := commandCombinedOutputWithTimeout(5*time.Second, binPath, "--version"); err2 != nil || !strings.Contains(string(out2), needle) {
			return fmt.Errorf("unexpected version output: %s", compactLogOutput(string(out)))
		}
	}
	hout, _ := commandCombinedOutputWithTimeout(5*time.Second, binPath, "-h")
	hs := mapBool(lowerHelp, strings.ToLower(string(hout)), string(hout))
	for _, n := range helpNeedles {
		if !strings.Contains(hs, n) {
			return fmt.Errorf("binary help missing required flag %s", n)
		}
	}
	return nil
}
func writeTempFile(dir, pattern string, data []byte, dirMode, fileMode os.FileMode, syncFile bool) (string, error) {
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	tp := tmp.Name()
	if err = tmp.Chmod(fileMode); err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil && syncFile {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tp)
		return "", err
	}
	return tp, nil
}
func writeTempFileAtomic(destPath, pattern string, data []byte, dirMode, fileMode os.FileMode, syncFile bool) error {
	tp, err := writeTempFile(filepath.Dir(destPath), pattern, data, dirMode, fileMode, syncFile)
	if err != nil {
		return err
	}
	if err := os.Rename(tp, destPath); err != nil {
		_ = os.Remove(tp)
		return err
	}
	return nil
}
func downloadReleaseAsset(ctx context.Context, targetURL string, maxBytes int64) ([]byte, error) {
	reqCtx, reqCancel := context.WithCancel(ctx)
	defer reqCancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "JustForward-Agent/"+Version)
	resp, err := (&http.Client{Transport: agentUpgradeHTTPTransport, CheckRedirect: checkReleaseUpgradeRedirect}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, targetURL)
	}
	stallTimeout := mapBool(upgradeReadStallTimeout > 0, upgradeReadStallTimeout, 20*time.Second)
	var stalled atomic.Bool
	stallTimer := time.AfterFunc(stallTimeout, func() {
		stalled.Store(true)
		reqCancel()
	})
	defer stallTimer.Stop()
	lr := io.LimitReader(resp.Body, maxBytes+1)
	var out bytes.Buffer
	buf := make([]byte, 32<<10)
	for {
		n, rerr := lr.Read(buf)
		if n > 0 {
			stallTimer.Reset(stallTimeout)
			_, _ = out.Write(buf[:n])
			if int64(out.Len()) > maxBytes {
				return nil, fmt.Errorf("invalid asset size %d", out.Len())
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			if stalled.Load() {
				return nil, fmt.Errorf("download stalled after %s from %s", stallTimeout, targetURL)
			}
			return nil, rerr
		}
	}
	if out.Len() == 0 {
		return nil, errors.New("invalid asset size 0")
	}
	return out.Bytes(), nil
}
func parseSHA256SumsEntry(data []byte, assetName string) (string, error) {
	return parseSHA256SumsEntryWithRequired(data, assetName, true)
}
func parseSHA256SumsEntryWithRequired(data []byte, assetName string, required bool) (string, error) {
	sc, found := bufio.NewScanner(bytes.NewReader(data)), ""
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || filepath.Base(strings.TrimPrefix(strings.TrimSpace(fields[1]), "*")) != assetName {
			continue
		}
		d := strings.ToLower(strings.TrimSpace(fields[0]))
		if _, err := hex.DecodeString(d); len(d) != 64 || err != nil {
			return "", fmt.Errorf("invalid sha256 for %s", assetName)
		}
		if found != "" && found != d {
			return "", fmt.Errorf("conflicting duplicate checksum entries for %s", assetName)
		}
		found = d
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	if found == "" && required {
		return "", fmt.Errorf("checksum entry for %s not found in SHA256SUMS", assetName)
	}
	return found, nil
}
func verifyLinuxELFBinary(data []byte, expectedArch string) error {
	if len(data) < 64 || !bytes.Equal(data[:4], []byte{0x7f, 'E', 'L', 'F'}) {
		return errors.New("not a valid ELF binary")
	}
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("parse ELF header: %w", err)
	}
	defer f.Close()
	want := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[expectedArch]
	if (f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN) || want == 0 || f.Machine != want {
		return fmt.Errorf("ELF mismatch type=%v machine=%v want=%v", f.Type, f.Machine, want)
	}
	return nil
}
func findExecutableSysVScript(serviceName string) string {
	if p := filepath.Join("/etc/init.d", strings.TrimSpace(serviceName)); strings.TrimSpace(serviceName) != "" && isExecutableFile(p) {
		return p
	}
	return ""
}
func detectInitSystemWithSysV(alpine, systemd bool, initScript string, lookPath func(string) (string, error)) (agentServiceManagerKind, string) {
	return detectInitSystemCore(alpine, true, systemd, initScript, lookPath)
}
func detectAgentInitSystem() (agentServiceManagerKind, string) {
	_, aErr := os.Stat("/etc/alpine-release")
	rcInfo, rcErr := os.Stat("/run/openrc")
	sdInfo, sdErr := os.Stat("/run/systemd/system")
	hasUnit := slices.ContainsFunc([]string{"/etc/systemd/system", "/lib/systemd/system"}, func(d string) bool {
		fi, err := os.Stat(filepath.Join(d, agentServiceName+".service"))
		return err == nil && !fi.IsDir()
	})
	initScript := findExecutableSysVScript(agentServiceName)
	rcAvail := rcErr == nil && rcInfo.IsDir() && initScript != ""
	return detectInitSystemCore(aErr == nil && rcAvail, rcAvail, sdErr == nil && sdInfo.IsDir() && hasUnit, initScript, exec.LookPath)
}
func detectInitSystemCore(preferRC, allowRC, allowSD bool, initScript string, lookPath func(string) (string, error)) (agentServiceManagerKind, string) {
	for _, c := range []struct {
		ok   bool
		bin  string
		kind agentServiceManagerKind
	}{{preferRC, "rc-service", serviceManagerOpenRC}, {allowSD, "systemctl", serviceManagerSystemd}, {allowRC, "rc-service", serviceManagerOpenRC}} {
		if c.ok {
			if p, err := lookPath(c.bin); err == nil && p != "" {
				return c.kind, p
			}
		}
	}
	return mapBool(initScript != "", serviceManagerSysV, serviceManagerNone), initScript
}
func startDetachedServiceCommand(bin string, args ...string) error {
	cmd := exec.Command(bin, args...)
	configureDetachedServiceCommand(cmd)
	if dn, err := os.OpenFile(os.DevNull, os.O_RDWR, 0); err == nil {
		cmd.Stdin, cmd.Stdout, cmd.Stderr = dn, dn, dn
		defer dn.Close()
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = cmd.Process.Release()
	return nil
}
func restartAgentServiceNative() error {
	kind, bin := detectAgentInitSystem()
	switch kind {
	case serviceManagerOpenRC:
		return startDetachedServiceCommand(bin, agentServiceName, "restart")
	case serviceManagerSystemd:
		if out, err := commandCombinedOutputWithTimeout(30*time.Second, bin, "restart", "--no-block", agentServiceName); err != nil {
			return fmt.Errorf("systemctl restart failed: %w (%s)", err, compactLogOutput(string(out)))
		}
		return nil
	case serviceManagerSysV:
		return startDetachedServiceCommand(bin, "restart")
	default:
		var fn func(string) error
		withLock(&upgradeForegroundMu, func() { fn = upgradeForegroundReexec })
		if fn != nil {
			if err := fn(resolveAgentUpgradeDestPath()); err != nil {
				return err
			}
			withLock(&upgradeForegroundMu, func() { foregroundReexecTriggered = true })
			return nil
		}
		return errors.New("no supported init system found")
	}
}
func resolveUninstallPath(absPath string) string {
	clean, root := filepath.Clean(strings.TrimSpace(absPath)), filepath.Clean(strings.TrimSpace(uninstallRootDir))
	if clean == "" || clean == "." {
		return ""
	}
	if root == "" || root == "." || root == "/" || clean == root || strings.HasPrefix(clean, root+string(filepath.Separator)) {
		return clean
	}
	return filepath.Join(root, strings.TrimPrefix(clean, "/"))
}
func handleAgentUninstall(directive *agentUninstallDirective) {
	if directive != nil && directive.Requested && atomic.CompareAndSwapInt32(&uninstallStarted, 0, 1) {
		logf("agent uninstall requested reason=%q", strings.TrimSpace(directive.Reason))
		go performAgentUninstall()
	}
}
func performAgentUninstall() {
	agentShuttingDown.Store(true)
	clearSelfUpgradeRetryTimer()
	markAgentSuperseded()
	teardownAllManagedForwarding()
	kind, bin := detectAgentInitSystem()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	disableAuto := func(svc string) {
		switch kind {
		case serviceManagerOpenRC:
			if p, err := exec.LookPath("rc-update"); err == nil && p != "" {
				_, _ = runDirectCommand(ctx, p, "del", svc, "default")
			}
		case serviceManagerSystemd:
			_, _ = runDirectCommand(ctx, bin, "disable", svc)
		case serviceManagerSysV:
			for _, c := range []struct {
				bin  string
				args []string
			}{{"update-rc.d", []string{"-f", svc, "remove"}}, {"chkconfig", []string{svc, "off"}}} {
				if p, err := exec.LookPath(c.bin); err == nil && p != "" {
					_, _ = runDirectCommand(ctx, p, c.args...)
				}
			}
		}
	}
	if !isNamedAgentInstance() && !hostHasOtherAgentInstances() {
		seen := map[string]bool{}
		for _, item := range [][2]string{{"/etc/systemd/system", ".service"}, {"/lib/systemd/system", ".service"}, {"/etc/init.d", ""}} {
			entries, _ := os.ReadDir(resolveUninstallPath(item[0]))
			for _, e := range entries {
				if !e.IsDir() && (item[1] == "" || strings.HasSuffix(e.Name(), item[1])) {
					if name := strings.TrimSuffix(e.Name(), item[1]); uninstallLegacyServicePattern.MatchString(name) {
						seen[name] = true
					}
				}
			}
		}
		for _, svc := range slices.Sorted(maps.Keys(seen)) {
			switch kind {
			case serviceManagerOpenRC:
				_, _ = runDirectCommand(ctx, bin, svc, "stop")
			case serviceManagerSystemd:
				_, _ = runDirectCommand(ctx, bin, "stop", svc)
			case serviceManagerSysV:
				if p := filepath.Join(resolveUninstallPath("/etc/init.d"), svc); isExecutableFile(p) {
					_, _ = runDirectCommand(ctx, p, "stop")
				}
			}
			disableAuto(svc)
			for _, p := range []string{"/etc/systemd/system/" + svc + ".service", "/lib/systemd/system/" + svc + ".service", "/etc/init.d/" + svc, "/etc/conf.d/" + svc} {
				_ = os.Remove(resolveUninstallPath(p))
			}
		}
	}
	disableAuto(agentServiceName)
	doIf(kind == serviceManagerOpenRC, func() { _, _ = runDirectCommand(ctx, bin, agentServiceName, "zap") })
	each(append(slices.Clone(uninstallAgentUnitFiles), uninstallManagedFiles...), func(p string) {
		doIf(resolveUninstallPath(p) != "", func() { _ = os.Remove(resolveUninstallPath(p)) })
	})
	doIf(kind == serviceManagerSystemd, func() {
		_, _ = runDirectCommand(ctx, bin, "daemon-reload")
		_, _ = runDirectCommand(ctx, bin, "reset-failed", agentServiceName)
	})
	if pKey := currentInstancePanelKey(); pKey != "" {
		ln := "panel-" + pKey + ".lock"
		if d := strings.TrimSpace(os.Getenv("JUSTFORWARD_AGENT_LOCK_DIR")); d != "" {
			_ = os.Remove(filepath.Join(filepath.Clean(d), ln))
		}
		_ = os.Remove(resolveUninstallPath(filepath.Join(defaultPanelRunLockRootDir, ln)))
		_ = os.Remove(resolveUninstallPath(filepath.Join(defaultPanelTmpLockRootDir, ln)))
	}
	each([]string{strings.TrimSpace(upgradeBinaryDestPath), strings.TrimSpace(upgradeRuntimeDestPath), strings.TrimSpace(upgradeDataplaneDestPath)}, func(p string) {
		doIf(p != "" && p != agentBinaryPath && p != runtimeBinaryPath && p != dataplaneBinaryPath, func() { _ = os.Remove(p); _ = os.Remove(p + ".bak") })
	})
	if kind == serviceManagerNone {
		if exe, ok := resolvedSelfExecutablePath(); ok && filepath.Base(exe) == "justforward-agent" && !(isNamedAgentInstance() && (exe == filepath.Clean(primaryAgentBinaryPath) || exe == filepath.Clean(resolveUninstallPath(primaryAgentBinaryPath)))) {
			_, _ = os.Remove(exe), os.Remove(exe+".bak")
		}
	}
	preserveSiblings, etcRoot := !isNamedAgentInstance() && hostHasOtherAgentInstances(), filepath.Clean(currentEtcRootDir())
	for _, dp := range uninstallManagedDirectories {
		cd := filepath.Clean(strings.TrimSpace(dp))
		if !isNamedAgentInstance() && cd == etcRoot {
			each([]string{"agent", "runtime", "realm"}, func(sub string) { removeManagedUninstallDir(resolveUninstallPath(filepath.Join(etcRoot, sub))) })
		} else if !preserveSiblings || !slices.Contains([]string{"/etc/justforward-runtime", "/etc/justforward-tunnel-runtime", "/etc/justforward-gost", "/etc/justforward-tunnels"}, cd) {
			removeManagedUninstallDir(resolveUninstallPath(dp))
		}
	}
	doIf(isNamedAgentInstance(), func() {
		if d := filepath.Dir(resolveUninstallPath(agentBinaryPath)); d != "" && d != "." {
			_, _ = os.Remove(d), os.Remove(filepath.Dir(d))
		}
	})
	if r := resolveUninstallPath(etcRoot); r != "" {
		_, _ = os.Remove(filepath.Join(r, "instances")), os.Remove(r)
	}
	doIf(kind == serviceManagerSystemd, func() { _, _ = runDirectCommand(ctx, bin, "stop", "--no-block", agentServiceName) })
	time.Sleep(200 * time.Millisecond)
	os.Exit(0)
}
