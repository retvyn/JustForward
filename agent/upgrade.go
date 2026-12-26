package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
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

const (
	defaultAgentReleaseRepoURL       = "https://github.com/retvyn/JustForward"
	upgradeFetchSumsTimeout          = 30 * time.Second
	upgradeDirectSumsTimeout         = 6 * time.Second
	upgradeDirectProbeTimeout        = 4 * time.Second
	upgradeDirectProbeMaxTotal       = 3 * time.Second
	upgradeDirectProbeBytes    int64 = 256 << 10
	upgradeDirectProbeMinBPS   int64 = 512 << 10
	upgradeFallbackLowSpeed    int64 = 64 << 10
	upgradeFallbackSpeedWin          = 10 * time.Second
	upgradeReadStallTimeout          = 30 * time.Second
	upgradeAssetMaxTimeout           = 15 * time.Minute
	upgradeRetryBaseDelay            = 15 * time.Second
)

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
	upgradeRt                     struct {
		mu               sync.Mutex
		uninstallStarted int32
		retryTarget      string
		retryCount       int
		retryTimer       *time.Timer
		startedMono      time.Time
		cleanupBakOnce   sync.Once
	}
	upgradeReleaseRepoURL           = defaultAgentReleaseRepoURL
	upgradeBinaryDestPath           = agentBinaryPath
	upgradeRuntimeDestPath          = runtimeBinaryPath
	upgradeDataplaneDestPath        = dataplaneBinaryPath
	upgradeRealmDestPath            = primaryRealmBinaryPath
	upgradeServiceRestart           = restartAgentServiceNative
	upgradeForegroundMu             sync.Mutex
	upgradeForegroundReexec         func(string) error
	foregroundReexecTriggered       bool
	pendingForegroundDestPath       string
	pendingForegroundRollback       []swappedExecutable
	pendingForegroundReclaimRuntime bool
	pendingForegroundReclaimRealm   bool
	uninstallAgentUnitFiles         = []string{"/etc/systemd/system/justforward-agent.service", "/lib/systemd/system/justforward-agent.service", "/etc/init.d/justforward-agent", "/etc/conf.d/justforward-agent"}
	uninstallManagedFiles           = []string{agentBinaryPath, agentBinaryPath + ".bak", runtimeBinaryPath, runtimeBinaryPath + ".bak", dataplaneBinaryPath, dataplaneBinaryPath + ".bak", "/run/justforward-agent.pid"}
	uninstallManagedDirectories     = []string{"/etc/justforward", "/etc/justforward-agent", "/etc/justforward-runtime", "/etc/justforward-tunnel-runtime", "/etc/justforward-gost", "/etc/justforward-tunnels", "/var/lib/justforward-agent", "/var/log/justforward-agent", "/run/justforward-agent"}
)

func setForegroundReexecHandler(fn func(string) error) {
	upgradeForegroundMu.Lock()
	upgradeForegroundReexec = fn
	upgradeForegroundMu.Unlock()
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
	return cmp.Or(ov, agentBinaryPath)
}

func cleanupStaleUpgradeBackupsOnce() { upgradeRt.cleanupBakOnce.Do(cleanupStaleUpgradeBackups) }

func cleanupStaleUpgradeBackups() {
	seenDirs := map[string]bool{}
	for _, base := range []string{resolveAgentUpgradeDestPath(), agentBinaryPath, runtimeBinaryPath, upgradeRuntimeDestPath, dataplaneBinaryPath, upgradeDataplaneDestPath, realmBinaryPath, upgradeRealmDestPath} {
		if base = strings.TrimSpace(base); base != "" {
			_ = os.Remove(base + ".bak")
			if dir := filepath.Clean(filepath.Dir(base)); dir != "" && dir != "." && dir != "/" {
				seenDirs[dir] = true
			}
		}
	}
	if atomic.LoadInt32(&upgradeStarted) != 0 {
		return
	}
	for dir := range seenDirs {
		for _, e := range readDir(dir) {
			if !e.IsDir() && (strings.HasPrefix(e.Name(), ".justforward-upgrade-stage-") || strings.HasPrefix(e.Name(), ".justforward-agent-copy-")) {
				_ = os.Remove(filepath.Join(dir, e.Name()))
			}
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
			ok = s.backup != "" && (replaceTrafficStateFileNoSync(s.backup, s.dest) == nil || copyRegularFileAtomic(s.backup, s.dest, 0755) == nil)
		} else if err := os.Remove(s.dest); err == nil || os.IsNotExist(err) {
			ok = true
		}
		if ok && s.backup != "" {
			_ = os.Remove(s.backup)
		}
	}
}

func rollbackPendingForegroundUpgrade() {
	upgradeForegroundMu.Lock()
	rb := pendingForegroundRollback
	pendingForegroundRollback, pendingForegroundDestPath, foregroundReexecTriggered, pendingForegroundReclaimRuntime, pendingForegroundReclaimRealm = nil, "", false, false, false
	upgradeForegroundMu.Unlock()
	rollbackSwappedSlice(rb)
}

func consumePendingForegroundRuntimeReclaim() (bool, bool) {
	upgradeForegroundMu.Lock()
	rt, rlm := pendingForegroundReclaimRuntime, pendingForegroundReclaimRealm
	pendingForegroundReclaimRuntime, pendingForegroundReclaimRealm = false, false
	upgradeForegroundMu.Unlock()
	return rt, rlm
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
	for _, h := range []string{"Authorization", "Cookie", "Proxy-Authorization"} {
		req.Header.Del(h)
	}
	return nil
}

func releaseSelfUpgradeLock() {
	upgradeRt.mu.Lock()
	atomic.StoreInt32(&upgradeStarted, 0)
	atomic.StoreInt64(&upgradeStartedAt, 0)
	upgradeRt.startedMono = time.Time{}
	upgradeRt.mu.Unlock()
}

func clearSelfUpgradeRetryTimer() {
	upgradeRt.mu.Lock()
	if upgradeRt.retryTimer != nil {
		upgradeRt.retryTimer.Stop()
		upgradeRt.retryTimer = nil
	}
	upgradeRt.retryTarget, upgradeRt.retryCount = "", 0
	upgradeRt.mu.Unlock()
}

func scheduleSelfUpgradeRetry(target string) {
	if agentShuttingDown.Load() || agentSuperseded.Load() {
		return
	}
	var delay time.Duration
	var attempt int
	upgradeRt.mu.Lock()
	if upgradeRt.retryTimer != nil {
		upgradeRt.retryTimer.Stop()
		upgradeRt.retryTimer = nil
	}
	if target != upgradeRt.retryTarget {
		upgradeRt.retryTarget, upgradeRt.retryCount = target, 0
	}
	if upgradeRt.retryCount < 5 {
		upgradeRt.retryCount++
		attempt = upgradeRt.retryCount
		delay = min(upgradeRetryBaseDelay*time.Duration([5]int{1, 2, 4, 8, 12}[attempt-1]), 3*time.Minute)
		upgradeRt.retryTimer = time.AfterFunc(delay, func() {
			upgradeRt.mu.Lock()
			upgradeRt.retryTimer = nil
			upgradeRt.mu.Unlock()
			if !agentShuttingDown.Load() && !agentSuperseded.Load() {
				wakeHeartbeat()
			}
		})
	}
	upgradeRt.mu.Unlock()
	if delay > 0 {
		logf("self-upgrade scheduling heartbeat retry target=%s attempt=%d delay=%s", target, attempt, delay.Round(time.Millisecond))
	}
}

func selfUpgrade(cfg Config, up *agentUpgrade) {
	if up == nil || agentShuttingDown.Load() || agentSuperseded.Load() || atomic.LoadInt32(&upgradeRt.uninstallStarted) != 0 {
		return
	}
	acquired := false
	upgradeRt.mu.Lock()
	now := time.Now()
	if atomic.LoadInt32(&upgradeStarted) == 0 ||
		(!upgradeRt.startedMono.IsZero() && time.Since(upgradeRt.startedMono) >= selfUpgradeLockTimeout) ||
		(upgradeRt.startedMono.IsZero() && atomic.LoadInt64(&upgradeStartedAt) > 0 && now.Sub(time.Unix(atomic.LoadInt64(&upgradeStartedAt), 0)) >= selfUpgradeLockTimeout) {
		atomic.StoreInt32(&upgradeStarted, 1)
		atomic.StoreInt64(&upgradeStartedAt, now.Unix())
		upgradeRt.startedMono, acquired = now, true
	}
	upgradeRt.mu.Unlock()
	if !acquired {
		return
	}
	go func() {
		if err := performSelfUpgrade(cfg, up); err != nil {
			ver, verr := resolveUpgradeAssetVersion(up)
			logf("self-upgrade failed target=%s err=%v", cmp.Or(ver, strings.TrimSpace(up.TargetVersion)), err)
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
	v := cmp.Or(strings.TrimSpace(up.ReleaseVersion), strings.TrimSpace(up.TargetVersion))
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
	p, err := url.Parse(trimmed)
	if err != nil || (!strings.EqualFold(p.Scheme, "http") && !strings.EqualFold(p.Scheme, "https")) || p.Host == "" || p.Hostname() == "" || p.User != nil || p.RawQuery != "" || p.Fragment != "" {
		return ""
	}
	lp := strings.ToLower(p.Path)
	if strings.Contains(lp, "/http://") || strings.Contains(lp, "/https://") || strings.Contains(lp, "/http:/") || strings.Contains(lp, "/https:/") {
		return ""
	}
	return trimmed
}

func applyUpgradeGithubAccelerator(targetURL, accel string) string {
	target, norm := strings.TrimSpace(targetURL), normalizeUpgradeGithubAccelerator(accel)
	if norm == "" || target == "" || target == norm || strings.HasPrefix(target, norm+"/") {
		return target
	}
	repoBase := strings.TrimRight(strings.TrimSpace(upgradeReleaseRepoURL), "/")
	match := repoBase != "" && strings.HasPrefix(target, repoBase+"/")
	if !match {
		if p, err := url.Parse(target); err == nil && (strings.EqualFold(p.Scheme, "http") || strings.EqualFold(p.Scheme, "https")) {
			h := strings.ToLower(p.Hostname())
			match = h == "github.com" || strings.HasSuffix(h, ".github.com") || h == "githubusercontent.com" || strings.HasSuffix(h, ".githubusercontent.com")
		}
	}
	if match {
		return norm + "/" + target
	}
	return target
}

func probeDirectGithubFast(ctx context.Context, targetURL string) (bool, string) {
	pctx, cancel := context.WithTimeout(ctx, upgradeDirectProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return false, err.Error()
	}
	req.Header.Set("User-Agent", "JustForward-Agent/"+Version)
	req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", upgradeDirectProbeBytes-1))
	start := time.Now()
	resp, err := (&http.Client{Transport: agentUpgradeHTTPTransport, CheckRedirect: checkReleaseUpgradeRedirect}).Do(req)
	if err != nil {
		return false, err.Error()
	}
	defer resp.Body.Close()
	if (resp.StatusCode != http.StatusPartialContent && resp.StatusCode != http.StatusOK) || strings.HasPrefix(strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type"))), "text/html") {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return false, fmt.Sprintf("HTTP %d / invalid content-type", resp.StatusCode)
	}
	bodyStart := time.Now()
	var head bytes.Buffer
	n, rerr := io.Copy(&head, io.LimitReader(resp.Body, upgradeDirectProbeBytes))
	totalTime, bodyTime := time.Since(start), time.Since(bodyStart)
	if rerr != nil {
		return false, rerr.Error()
	}
	if n < 4 || !bytes.Equal(head.Bytes()[:4], []byte{0x7f, 'E', 'L', 'F'}) {
		return false, "non-ELF probe payload"
	}
	bps := upgradeDirectProbeMinBPS
	if bodyTime > 0 {
		bps = int64(float64(n) / bodyTime.Seconds())
	}
	if totalTime > upgradeDirectProbeMaxTotal || ((n >= 64<<10 || bodyTime >= 50*time.Millisecond) && bps < upgradeDirectProbeMinBPS) {
		return false, fmt.Sprintf("slow total=%s speed=%dKiB/s", totalTime.Round(time.Millisecond), bps>>10)
	}
	return true, fmt.Sprintf("bytes=%d total=%s speed=%dKiB/s", n, totalTime.Round(time.Millisecond), bps>>10)
}

func performSelfUpgrade(_ Config, up *agentUpgrade) error {
	if agentShuttingDown.Load() || agentSuperseded.Load() || atomic.LoadInt32(&upgradeRt.uninstallStarted) != 0 {
		return errors.New("agent is shutting down")
	}
	ver, err := resolveUpgradeAssetVersion(up)
	if err != nil {
		return err
	}
	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		return fmt.Errorf("unsupported agent architecture %q", arch)
	}
	esc, agentAsset, rtAsset, realmAsset, dpAsset := url.PathEscape("v"+strings.TrimPrefix(ver, "v")), "justforward-agent-linux-"+arch, "gost-"+arch, "realm-"+arch, "justforward-dataplane-linux-"+arch
	repo := cmp.Or(strings.TrimRight(strings.TrimSpace(upgradeReleaseRepoURL), "/"), defaultAgentReleaseRepoURL)
	directBase, accel, destPath := repo+"/releases/download/"+esc, normalizeUpgradeGithubAccelerator(up.GithubAccelerator), resolveAgentUpgradeDestPath()
	logf("self-upgrade starting version=%s asset=%s repo=%s accelerator=%t", ver, agentAsset, repo, accel != "")
	defer agentUpgradeHTTPTransport.CloseIdleConnections()

	fetchSums := func(timeout time.Duration, targetURL string) (map[string]string, error) {
		fctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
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
	directSumsURL := directBase + "/SHA256SUMS"
	var sums map[string]string
	preferDirect := accel == ""
	if accel == "" {
		if sums, err = fetchSums(upgradeFetchSumsTimeout, directSumsURL); err != nil {
			return err
		}
	} else if sums, err = fetchSums(upgradeDirectSumsTimeout, directSumsURL); err != nil {
		accelSumsURL := applyUpgradeGithubAccelerator(directSumsURL, accel)
		if accelSumsURL == directSumsURL {
			return err
		}
		logf("self-upgrade direct SHA256SUMS failed (%v); falling back to github accelerator", err)
		if sums, err = fetchSums(upgradeFetchSumsTimeout, accelSumsURL); err != nil {
			return fmt.Errorf("SHA256SUMS fallback failed: %w", err)
		}
	} else {
		curHash, rerr := fileSHA256Hex(destPath)
		directAgentURL := directBase + "/" + url.PathEscape(agentAsset)
		if (rerr != nil || !strings.EqualFold(curHash, sums[agentAsset])) && applyUpgradeGithubAccelerator(directAgentURL, accel) != directAgentURL {
			fast, summary := probeDirectGithubFast(context.Background(), directAgentURL)
			preferDirect = fast
			logf("self-upgrade direct GitHub probe fast=%t (%s)", fast, summary)
		} else {
			preferDirect = true
		}
	}

	var stagedToClean []string
	defer func() {
		for _, p := range stagedToClean {
			if p != "" {
				_ = os.Remove(p)
			}
		}
	}()

	accelFailed, directFailed := false, false
	dlVerifyToFile := func(dest, asset string) (string, string, error) {
		h := sums[asset]
		if h == "" {
			return "", "", fmt.Errorf("checksum entry for %s not found in SHA256SUMS", asset)
		}
		directURL, activeAccel, preferDirectNow := directBase+"/"+url.PathEscape(asset), accel, preferDirect && !directFailed
		if accelFailed {
			activeAccel = ""
		}
		candidates := []string{directURL}
		if accelURL := applyUpgradeGithubAccelerator(directURL, activeAccel); accelURL != "" && accelURL != directURL {
			if preferDirectNow {
				candidates = []string{directURL, accelURL}
			} else {
				candidates = []string{accelURL, directURL}
			}
		}
		var lastErr error
		for i, candURL := range candidates {
			hasFallback := i+1 < len(candidates)
			attempts, lowBPS, lowWin := 2, int64(0), time.Duration(0)
			if hasFallback {
				attempts, lowBPS, lowWin = 1, upgradeFallbackLowSpeed, upgradeFallbackSpeedWin
			}
			var tmpPath, gotHash string
			var derr error
			for attempt := range attempts {
				if attempt > 0 {
					time.Sleep(500 * time.Millisecond)
				}
				actx, cancel := context.WithTimeout(context.Background(), upgradeAssetMaxTimeout)
				tmpPath, gotHash, derr = downloadReleaseAssetToFileWithSpeedFloor(actx, candURL, filepath.Dir(dest), ".justforward-upgrade-stage-*", 128<<20, lowBPS, lowWin)
				cancel()
				if derr == nil && !strings.EqualFold(gotHash, h) {
					derr = fmt.Errorf("SHA-256 mismatch for %s", asset)
				}
				if derr == nil {
					derr = verifyLinuxELFFile(tmpPath, arch)
				}
				if derr == nil {
					break
				}
				if tmpPath != "" {
					_ = os.Remove(tmpPath)
					tmpPath = ""
				}
			}
			if derr == nil {
				if i > 0 && activeAccel != "" {
					directFailed, accelFailed, preferDirect = preferDirectNow, !preferDirectNow, !preferDirectNow
				}
				stagedToClean = append(stagedToClean, tmpPath)
				return tmpPath, h, nil
			}
			lastErr = derr
			if hasFallback {
				logf("self-upgrade download failed asset=%s preferDirect=%t err=%v; trying fallback", asset, preferDirectNow, derr)
			}
		}
		return "", "", lastErr
	}
	dlOptional := func(dest, asset, verFlag, needle string, lowerHelp bool, flags ...string) (string, error) {
		if dest == "" || sums[asset] == "" {
			return "", nil
		}
		if curHash, rerr := fileSHA256Hex(dest); rerr == nil && strings.EqualFold(curHash, sums[asset]) {
			return "", nil
		}
		tmpPath, _, err := dlVerifyToFile(dest, asset)
		if err != nil || runtime.GOOS != "linux" {
			return tmpPath, err
		}
		if err := verifyStagedBin(tmpPath, verFlag, needle, lowerHelp, flags...); err != nil {
			return "", fmt.Errorf("self-check failed for %s: %w", asset, err)
		}
		return tmpPath, nil
	}

	// C-06: Skip redundant download/restart if binary SHA-256 and version already match.
	var binStaged, binHash string
	curAgentHash, curErr := fileSHA256Hex(destPath)
	agentHashMatches := curErr == nil && sums[agentAsset] != "" && strings.EqualFold(curAgentHash, sums[agentAsset])
	if agentHashMatches {
		binHash = curAgentHash
	} else {
		if binStaged, binHash, err = dlVerifyToFile(destPath, agentAsset); err != nil {
			return err
		}
		if runtime.GOOS == "linux" {
			if fi, serr := os.Stat(binStaged); serr == nil && fi.Size() >= 65536 {
				if out, ve := commandCombinedOutputWithTimeout(5*time.Second, binStaged, "-version"); ve != nil || strings.TrimSpace(string(out)) == "" {
					return fmt.Errorf("self-check failed for %s: %v (%s)", agentAsset, ve, compactLogOutput(string(out)))
				}
			}
		}
	}
	rtDest, realmDest, dpDest := strings.TrimSpace(upgradeRuntimeDestPath), strings.TrimSpace(upgradeRealmDestPath), strings.TrimSpace(upgradeDataplaneDestPath)
	rtStaged, err := dlOptional(rtDest, rtAsset, "-V", "justforward-runtime ", true, "-l", "-f")
	if err != nil {
		return err
	}
	realmStaged, err := dlOptional(realmDest, realmAsset, "-v", "justforward-realm ", false, "-c", "--api-unix")
	if err != nil {
		return err
	}
	dpStaged, err := dlOptional(dpDest, dpAsset, "--version", "justforward-dataplane ", false, "--stdio")
	if err != nil {
		return err
	}
	if agentHashMatches && rtStaged == "" && realmStaged == "" && dpStaged == "" && strings.TrimPrefix(strings.TrimSpace(Version), "v") == strings.TrimPrefix(strings.TrimSpace(ver), "v") && strings.TrimSpace(Version) != "" {
		logf("self-upgrade already satisfied version=%s sha256=%s; skipping", ver, binHash[:min(len(binHash), 16)])
		releaseSelfUpgradeLock()
		return nil
	}
	if agentShuttingDown.Load() || agentSuperseded.Load() || atomic.LoadInt32(&upgradeRt.uninstallStarted) != 0 {
		return errors.New("agent is shutting down")
	}
	var swapped []swappedExecutable
	for _, it := range []struct{ dest, label, staged string }{
		{rtDest, "runtime", rtStaged}, {realmDest, "realm", realmStaged}, {dpDest, "dataplane", dpStaged}, {destPath, "binary", binStaged},
	} {
		if it.staged == "" {
			continue
		}
		bak, had := it.dest+".bak", false
		if info, serr := os.Stat(it.dest); serr == nil {
			if !info.Mode().IsRegular() {
				rollbackSwappedSlice(swapped)
				return fmt.Errorf("%s is not a regular file", it.dest)
			}
			if berr := copyRegularFileAtomic(it.dest, bak, 0755); berr != nil {
				rollbackSwappedSlice(swapped)
				return fmt.Errorf("backup %s failed: %w", it.dest, berr)
			}
			had = true
		} else if os.IsNotExist(serr) {
			_ = os.Remove(bak)
		} else {
			rollbackSwappedSlice(swapped)
			return serr
		}
		if err := replaceTrafficStateFileNoSync(it.staged, it.dest); err != nil {
			if cerr := copyRegularFileAtomic(it.staged, it.dest, 0755); cerr != nil {
				_ = os.Remove(bak)
				rollbackSwappedSlice(swapped)
				return fmt.Errorf("swap %s %s: %w", it.label, it.dest, err)
			}
			_ = os.Remove(it.staged)
		}
		for idx := range stagedToClean {
			if stagedToClean[idx] == it.staged {
				stagedToClean[idx] = ""
			}
		}
		swapped = append(swapped, swappedExecutable{it.dest, bak, had})
	}
	upgradeForegroundMu.Lock()
	foregroundReexecTriggered, pendingForegroundDestPath, pendingForegroundRollback = false, destPath, swapped
	pendingForegroundReclaimRuntime, pendingForegroundReclaimRealm = rtStaged != "", realmStaged != ""
	upgradeForegroundMu.Unlock()
	logf("self-upgrade verified & swapped binary=%s sha256=%s; restarting service", destPath, binHash[:min(len(binHash), 16)])
	if err := upgradeServiceRestart(); err != nil {
		rollbackPendingForegroundUpgrade()
		return fmt.Errorf("restart %s: %w", agentServiceName, err)
	}
	upgradeForegroundMu.Lock()
	if !foregroundReexecTriggered {
		pendingForegroundRollback, pendingForegroundDestPath, pendingForegroundReclaimRuntime, pendingForegroundReclaimRealm = nil, "", false, false
	}
	upgradeForegroundMu.Unlock()
	return nil
}

func verifyStagedBin(binPath, verFlag, needle string, lowerHelp bool, helpNeedles ...string) error {
	if out, err := commandCombinedOutputWithTimeout(5*time.Second, binPath, verFlag); err != nil || !strings.Contains(string(out), needle) {
		if out2, err2 := commandCombinedOutputWithTimeout(5*time.Second, binPath, "--version"); err2 != nil || !strings.Contains(string(out2), needle) {
			return fmt.Errorf("unexpected version output: %s", compactLogOutput(string(out)))
		}
	}
	hout, _ := commandCombinedOutputWithTimeout(5*time.Second, binPath, "-h")
	hs := string(hout)
	if lowerHelp {
		hs = strings.ToLower(hs)
	}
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
	if err := replaceTrafficStateFileNoSync(tp, destPath); err != nil {
		_ = os.Remove(tp)
		return err
	}
	return nil
}

func fileSHA256Hex(filePath string) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyRegularFileAtomic(srcPath, destPath string, mode os.FileMode) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()
	if err := os.MkdirAll(filepath.Dir(destPath), 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(destPath), ".justforward-agent-copy-*")
	if err != nil {
		return err
	}
	tp := tmp.Name()
	if err = tmp.Chmod(mode); err == nil {
		_, err = io.CopyBuffer(tmp, src, make([]byte, 32<<10))
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = replaceTrafficStateFileNoSync(tp, destPath)
	}
	if err != nil {
		_ = os.Remove(tp)
	}
	return err
}

func downloadReleaseStream(ctx context.Context, targetURL string, maxBytes int64, dst io.Writer, lowSpeedMinBPS int64, lowSpeedWindow time.Duration) error {
	if maxBytes <= 0 {
		return fmt.Errorf("invalid max asset size %d", maxBytes)
	}
	reqCtx, reqCancel := context.WithCancel(ctx)
	defer reqCancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "JustForward-Agent/"+Version)
	resp, err := (&http.Client{Transport: agentUpgradeHTTPTransport, CheckRedirect: checkReleaseUpgradeRedirect}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, targetURL)
	}
	if resp.ContentLength > maxBytes {
		return fmt.Errorf("invalid asset size %d", resp.ContentLength)
	}
	var stalled atomic.Bool
	stallTimer := time.AfterFunc(upgradeReadStallTimeout, func() { stalled.Store(true); reqCancel() })
	defer stallTimer.Stop()
	lr, buf, dlStart := io.LimitReader(resp.Body, maxBytes+1), make([]byte, 32<<10), time.Now()
	var written int64
	for {
		n, rerr := lr.Read(buf)
		if n > 0 {
			stallTimer.Reset(upgradeReadStallTimeout)
			written += int64(n)
			if written > maxBytes {
				return fmt.Errorf("invalid asset size %d", written)
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return werr
			}
			if lowSpeedMinBPS > 0 && lowSpeedWindow > 0 {
				if elapsed := time.Since(dlStart); elapsed >= lowSpeedWindow {
					if avg := int64(float64(written) / elapsed.Seconds()); avg < lowSpeedMinBPS {
						return fmt.Errorf("download too slow (%d B/s over %s) from %s", avg, elapsed.Round(time.Millisecond), targetURL)
					}
				}
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			if stalled.Load() {
				return fmt.Errorf("download stalled after %s from %s", upgradeReadStallTimeout, targetURL)
			}
			return rerr
		}
	}
	if written == 0 {
		return errors.New("invalid asset size 0")
	}
	return nil
}

func downloadReleaseAsset(ctx context.Context, targetURL string, maxBytes int64) ([]byte, error) {
	var out bytes.Buffer
	if err := downloadReleaseStream(ctx, targetURL, maxBytes, &out, 0, 0); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func downloadReleaseAssetToFile(ctx context.Context, targetURL, destDir, pattern string, maxBytes int64) (string, string, error) {
	return downloadReleaseAssetToFileWithSpeedFloor(ctx, targetURL, destDir, pattern, maxBytes, 0, 0)
}

func downloadReleaseAssetToFileWithSpeedFloor(ctx context.Context, targetURL, destDir, pattern string, maxBytes int64, lowSpeedMinBPS int64, lowSpeedWindow time.Duration) (string, string, error) {
	if err := os.MkdirAll(destDir, 0755); err != nil {
		return "", "", err
	}
	tmp, err := os.CreateTemp(destDir, pattern)
	if err != nil {
		return "", "", err
	}
	tp, hasher := tmp.Name(), sha256.New()
	if err = tmp.Chmod(0755); err == nil {
		err = downloadReleaseStream(ctx, targetURL, maxBytes, io.MultiWriter(tmp, hasher), lowSpeedMinBPS, lowSpeedWindow)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tp)
		return "", "", err
	}
	return tp, hex.EncodeToString(hasher.Sum(nil)), nil
}

func verifyLinuxELFReader(r io.ReaderAt, expectedArch string) error {
	var magic [4]byte
	if _, err := r.ReadAt(magic[:], 0); err != nil || !bytes.Equal(magic[:], []byte{0x7f, 'E', 'L', 'F'}) {
		return errors.New("not a valid ELF binary")
	}
	ef, err := elf.NewFile(r)
	if err != nil {
		return fmt.Errorf("parse ELF header: %w", err)
	}
	want := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[expectedArch]
	if (ef.Type != elf.ET_EXEC && ef.Type != elf.ET_DYN) || want == 0 || ef.Machine != want {
		return fmt.Errorf("ELF mismatch type=%v machine=%v want=%v", ef.Type, ef.Machine, want)
	}
	return nil
}

func verifyLinuxELFFile(filePath, expectedArch string) error {
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()
	return verifyLinuxELFReader(f, expectedArch)
}

func verifyLinuxELFBinary(data []byte, expectedArch string) error {
	if len(data) < 64 {
		return errors.New("not a valid ELF binary")
	}
	return verifyLinuxELFReader(bytes.NewReader(data), expectedArch)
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
	if initScript != "" {
		return serviceManagerSysV, initScript
	}
	return serviceManagerNone, ""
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

func tryTriggerForegroundReexec() (bool, error) {
	upgradeForegroundMu.Lock()
	fn, targetPath := upgradeForegroundReexec, pendingForegroundDestPath
	if fn != nil {
		foregroundReexecTriggered = true
	}
	upgradeForegroundMu.Unlock()
	if fn == nil {
		return false, nil
	}
	if err := fn(cmp.Or(targetPath, resolveAgentUpgradeDestPath())); err != nil {
		upgradeForegroundMu.Lock()
		foregroundReexecTriggered = false
		upgradeForegroundMu.Unlock()
		return true, err
	}
	return true, nil
}

func restartAgentServiceNative() error {
	kind, bin := detectAgentInitSystem()
	return restartAgentServiceWith(kind, bin)
}

func restartAgentServiceWith(kind agentServiceManagerKind, bin string) error {
	switch kind {
	case serviceManagerOpenRC:
		return startDetachedServiceCommand(bin, agentServiceName, "restart")
	case serviceManagerSystemd:
		if handled, err := tryTriggerForegroundReexec(); handled {
			return err
		}
		if out, err := commandCombinedOutputWithTimeout(30*time.Second, bin, "restart", "--no-block", agentServiceName); err != nil {
			if !errors.Is(err, context.DeadlineExceeded) && (agentShuttingDown.Load() || isProcessTerminatedBySIGTERM(err)) {
				return nil
			}
			return fmt.Errorf("systemctl restart failed: %w (%s)", err, compactLogOutput(string(out)))
		}
		return nil
	case serviceManagerSysV:
		return startDetachedServiceCommand(bin, "restart")
	default:
		if handled, err := tryTriggerForegroundReexec(); handled {
			return err
		}
		return errors.New("no supported init system found")
	}
}

func resolveUninstallPath(absPath string) string {
	raw := strings.TrimSpace(absPath)
	if raw == "" || strings.ContainsRune(raw, 0) {
		return ""
	}
	clean := filepath.Clean(raw)
	if clean == "" || clean == "." || clean == "/" || !filepath.IsAbs(clean) {
		return ""
	}
	return clean
}

func handleAgentUninstall(directive *agentUninstallDirective) {
	if directive != nil && directive.Requested && atomic.CompareAndSwapInt32(&upgradeRt.uninstallStarted, 0, 1) {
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
			if _, derr := runDirectCommand(ctx, bin, "disable", "--no-reload", svc); derr != nil {
				_, _ = runDirectCommand(ctx, bin, "disable", svc)
			}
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
			for _, e := range readDir(item[0]) {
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
				if p := filepath.Join("/etc/init.d", svc); isExecutableFile(p) {
					_, _ = runDirectCommand(ctx, p, "stop")
				}
			}
			disableAuto(svc)
			for _, p := range []string{"/etc/systemd/system/" + svc + ".service", "/lib/systemd/system/" + svc + ".service", "/etc/init.d/" + svc, "/etc/conf.d/" + svc} {
				_ = os.Remove(p)
			}
		}
	}
	disableAuto(agentServiceName)
	if kind == serviceManagerOpenRC {
		_, _ = runDirectCommand(ctx, bin, agentServiceName, "zap")
	}
	for _, p := range append(slices.Clone(uninstallAgentUnitFiles), uninstallManagedFiles...) {
		if rp := resolveUninstallPath(p); rp != "" {
			_ = os.Remove(rp)
		}
	}
	if kind == serviceManagerSystemd {
		_, _ = runDirectCommand(ctx, bin, "daemon-reload")
		_, _ = runDirectCommand(ctx, bin, "reset-failed", agentServiceName)
	}
	if pKey := currentInstancePanelKey(); pKey != "" {
		ln := "panel-" + pKey + ".lock"
		for _, d := range []string{strings.TrimSpace(os.Getenv("JUSTFORWARD_AGENT_LOCK_DIR")), defaultPanelRunLockRootDir, defaultPanelTmpLockRootDir} {
			if d != "" {
				_ = os.Remove(filepath.Join(filepath.Clean(d), ln))
			}
		}
	}
	for _, p := range []string{upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeDataplaneDestPath, upgradeRealmDestPath} {
		if rp := resolveUninstallPath(p); rp != "" {
			_, _ = os.Remove(rp), os.Remove(rp+".bak")
		}
	}
	if kind == serviceManagerNone {
		if exe, ok := resolvedSelfExecutablePath(); ok && filepath.Base(exe) == "justforward-agent" && !(isNamedAgentInstance() && exe == filepath.Clean(primaryAgentBinaryPath)) {
			_, _ = os.Remove(exe), os.Remove(exe+".bak")
		}
	}
	preserveSiblings, etcRoot := !isNamedAgentInstance() && hostHasOtherAgentInstances(), filepath.Clean(currentEtcRootDir())
	for _, dp := range uninstallManagedDirectories {
		cd := filepath.Clean(strings.TrimSpace(dp))
		if !isNamedAgentInstance() && cd == etcRoot {
			for _, sub := range []string{"agent", "runtime", "realm"} {
				removeManagedUninstallDir(filepath.Join(etcRoot, sub))
			}
		} else if !preserveSiblings || !slices.Contains([]string{"/etc/justforward-runtime", "/etc/justforward-tunnel-runtime", "/etc/justforward-gost", "/etc/justforward-tunnels"}, cd) {
			removeManagedUninstallDir(resolveUninstallPath(dp))
		}
	}
	if isNamedAgentInstance() {
		if d := filepath.Dir(resolveUninstallPath(agentBinaryPath)); d != "" && d != "." {
			_, _ = os.Remove(d), os.Remove(filepath.Dir(d))
		}
	}
	if r := resolveUninstallPath(etcRoot); r != "" {
		_, _ = os.Remove(filepath.Join(r, "instances")), os.Remove(r)
	}
	if kind == serviceManagerSystemd {
		_, _ = runDirectCommand(ctx, bin, "stop", "--no-block", agentServiceName)
	}
	time.Sleep(200 * time.Millisecond)
	os.Exit(0)
}
