package main

import (
	"bufio"
	"bytes"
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
	agentBinaryPath                 = "/usr/local/bin/justforward-agent"
	runtimeBinaryPath               = "/usr/local/bin/justforward-runtime"
	dataplaneBinaryPath             = primaryDataplaneBinaryPath
	agentServiceName                = "justforward-agent"
	safeReleaseVersionPattern       = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	uninstallLegacyServicePattern   = regexp.MustCompile(`^justforward-(runtime|tunnel-runtime|gost|tunnels|(?:socat|realm|gost)-[A-Za-z0-9_.-]+)$`)
	upgradeStateMu                  sync.Mutex
	uninstallStarted                int32
	upgradeReleaseRepoURL                 = defaultAgentReleaseRepoURL
	upgradeBinaryDestPath                 = agentBinaryPath
	upgradeRuntimeDestPath                = runtimeBinaryPath
	upgradeDataplaneDestPath              = dataplaneBinaryPath
	upgradeRealmDestPath                  = primaryRealmBinaryPath
	upgradeServiceRestart                 = restartAgentServiceNative
	upgradeFetchSumsTimeout               = 30 * time.Second
	upgradeDirectSumsTimeout              = 6 * time.Second
	upgradeDirectProbeTimeout             = 4 * time.Second
	upgradeDirectProbeMaxTotal            = 3 * time.Second
	upgradeDirectProbeBytes         int64 = 256 << 10
	upgradeDirectProbeMinBPS        int64 = 512 << 10
	upgradeFallbackLowSpeed         int64 = 64 << 10
	upgradeFallbackSpeedWin               = 10 * time.Second
	upgradeReadStallTimeout               = 30 * time.Second
	upgradeAssetMaxTimeout                = 15 * time.Minute
	upgradeRetryBaseDelay                 = 15 * time.Second
	upgradeRetryTarget                    = ""
	upgradeRetryCount                     = 0
	upgradeRetryTimer               *time.Timer
	upgradeStartedMono              time.Time
	uninstallRootDir                = "/"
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
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if strings.HasPrefix(name, ".justforward-upgrade-stage-") || strings.HasPrefix(name, ".justforward-agent-copy-") {
				_ = os.Remove(filepath.Join(dir, name))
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
			if s.backup != "" && replaceTrafficStateFileNoSync(s.backup, s.dest) == nil {
				ok = true
			} else if s.backup != "" && copyRegularFileAtomic(s.backup, s.dest, 0755) == nil {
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
		rb = pendingForegroundRollback
		pendingForegroundRollback = nil
		pendingForegroundDestPath = ""
		foregroundReexecTriggered = false
		pendingForegroundReclaimRuntime = false
		pendingForegroundReclaimRealm = false
	})
	rollbackSwappedSlice(rb)
}
func consumePendingForegroundRuntimeReclaim() (bool, bool) {
	upgradeForegroundMu.Lock()
	rt, rlm := pendingForegroundReclaimRuntime, pendingForegroundReclaimRealm
	pendingForegroundReclaimRuntime = false
	pendingForegroundReclaimRealm = false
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
	if req.Header != nil {
		req.Header.Del("Authorization")
		req.Header.Del("Cookie")
		req.Header.Del("Proxy-Authorization")
	}
	return nil
}
func releaseSelfUpgradeLock() {
	withLock(&upgradeStateMu, func() {
		atomic.StoreInt32(&upgradeStarted, 0)
		atomic.StoreInt64(&upgradeStartedAt, 0)
		upgradeStartedMono = time.Time{}
	})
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
	if up == nil || agentShuttingDown.Load() || agentSuperseded.Load() || atomic.LoadInt32(&uninstallStarted) != 0 {
		return
	}
	acquired := false
	withLock(&upgradeStateMu, func() {
		now := time.Now()
		if atomic.LoadInt32(&upgradeStarted) != 0 {
			if !upgradeStartedMono.IsZero() {
				if time.Since(upgradeStartedMono) < selfUpgradeLockTimeout {
					return
				}
			} else if st := atomic.LoadInt64(&upgradeStartedAt); st <= 0 || now.Sub(time.Unix(st, 0)) < selfUpgradeLockTimeout {
				return
			}
		}
		atomic.StoreInt32(&upgradeStarted, 1)
		atomic.StoreInt64(&upgradeStartedAt, now.Unix())
		upgradeStartedMono = now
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
	lowerPath := strings.ToLower(parsed.Path)
	if strings.Contains(lowerPath, "/http://") || strings.Contains(lowerPath, "/https://") || strings.Contains(lowerPath, "/http:/") || strings.Contains(lowerPath, "/https:/") {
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

type githubDirectProbeResult struct {
	fast      bool
	bytesRead int64
	totalTime time.Duration
	bodyTime  time.Duration
	bodyBPS   int64
	reason    string
}

func probeDirectGithubFast(ctx context.Context, targetURL string) githubDirectProbeResult {
	probeTimeout := upgradeDirectProbeTimeout
	if probeTimeout <= 0 {
		probeTimeout = 4 * time.Second
	}
	maxTotal := upgradeDirectProbeMaxTotal
	if maxTotal <= 0 || maxTotal > probeTimeout {
		maxTotal = probeTimeout
	}
	probeBytes := upgradeDirectProbeBytes
	if probeBytes <= 0 {
		probeBytes = 256 << 10
	}
	minBPS := upgradeDirectProbeMinBPS
	if minBPS <= 0 {
		minBPS = 512 << 10
	}

	pctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(pctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return githubDirectProbeResult{reason: err.Error()}
	}
	req.Header.Set("User-Agent", "JustForward-Agent/"+Version)
	req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", probeBytes-1))

	start := time.Now()
	resp, err := (&http.Client{Transport: agentUpgradeHTTPTransport, CheckRedirect: checkReleaseUpgradeRedirect}).Do(req)
	if err != nil {
		return githubDirectProbeResult{totalTime: time.Since(start), reason: err.Error()}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusPartialContent && resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return githubDirectProbeResult{totalTime: time.Since(start), reason: fmt.Sprintf("HTTP %d", resp.StatusCode)}
	}
	if ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type"))); strings.HasPrefix(ct, "text/html") {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return githubDirectProbeResult{totalTime: time.Since(start), reason: "unexpected text/html response"}
	}

	bodyStart := time.Now()
	lr := io.LimitReader(resp.Body, probeBytes)
	buf := make([]byte, 32<<10)
	var magic [4]byte
	magicLen := 0
	var n int64
	var rerr error
	for {
		nr, err := lr.Read(buf)
		if nr > 0 {
			if magicLen < len(magic) {
				copied := copy(magic[magicLen:], buf[:nr])
				magicLen += copied
			}
			n += int64(nr)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			rerr = err
			break
		}
	}
	now := time.Now()
	totalTime := now.Sub(start)
	bodyTime := now.Sub(bodyStart)
	if rerr != nil {
		return githubDirectProbeResult{bytesRead: n, totalTime: totalTime, bodyTime: bodyTime, reason: rerr.Error()}
	}
	if n <= 0 {
		return githubDirectProbeResult{totalTime: totalTime, bodyTime: bodyTime, reason: "empty response"}
	}
	if magicLen < len(magic) || !bytes.Equal(magic[:], []byte{0x7f, 'E', 'L', 'F'}) {
		return githubDirectProbeResult{bytesRead: n, totalTime: totalTime, bodyTime: bodyTime, reason: "non-ELF probe payload"}
	}

	var bodyBPS int64
	if bodyTime > 0 {
		bodyBPS = int64(float64(n) / bodyTime.Seconds())
	} else {
		bodyBPS = minBPS
	}
	res := githubDirectProbeResult{
		bytesRead: n,
		totalTime: totalTime,
		bodyTime:  bodyTime,
		bodyBPS:   bodyBPS,
	}
	if totalTime > maxTotal {
		res.reason = fmt.Sprintf("slow total=%s > %s", totalTime.Round(time.Millisecond), maxTotal)
		return res
	}
	if (n >= 64<<10 || bodyTime >= 50*time.Millisecond) && bodyBPS < minBPS {
		res.reason = fmt.Sprintf("slow throughput=%dKiB/s < %dKiB/s", bodyBPS>>10, minBPS>>10)
		return res
	}
	res.fast = true
	return res
}

func buildReleaseDownloadCandidatesWithPreference(directURL, accel string, preferDirect bool) []string {
	if accel != "" {
		accelURL := applyUpgradeGithubAccelerator(directURL, accel)
		if accelURL != "" && accelURL != directURL {
			if preferDirect {
				return []string{directURL, accelURL}
			}
			return []string{accelURL, directURL}
		}
	}
	return []string{directURL}
}
func buildReleaseDownloadCandidates(directURL, accel string) []string {
	return buildReleaseDownloadCandidatesWithPreference(directURL, accel, false)
}
func performSelfUpgrade(cfg Config, up *agentUpgrade) error {
	_ = cfg
	if agentShuttingDown.Load() || agentSuperseded.Load() || atomic.LoadInt32(&uninstallStarted) != 0 {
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
	repo := strings.TrimRight(strings.TrimSpace(upgradeReleaseRepoURL), "/")
	if repo == "" {
		repo = defaultAgentReleaseRepoURL
	}
	directBase := repo + "/releases/download/" + esc
	accel := normalizeUpgradeGithubAccelerator(up.GithubAccelerator)
	logf("self-upgrade starting version=%s asset=%s repo=%s accelerator=%t", ver, agentAsset, repo, accel != "")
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
		sumsTimeout = 30 * time.Second
	}
	assetTimeout := upgradeAssetMaxTimeout
	if assetTimeout <= 0 {
		assetTimeout = 15 * time.Minute
	}
	directSumsURL := directBase + "/SHA256SUMS"
	var sums map[string]string
	preferDirect := accel == ""
	if accel == "" {
		sctx, scancel := context.WithTimeout(context.Background(), sumsTimeout)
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
		dctx, dcancel := context.WithTimeout(context.Background(), directTimeout)
		sums, err = fetchSums(dctx, directSumsURL)
		dcancel()
		if err != nil {
			accelSumsURL := applyUpgradeGithubAccelerator(directSumsURL, accel)
			if accelSumsURL == directSumsURL {
				return err
			}
			logf("self-upgrade direct SHA256SUMS failed (%v); falling back to github accelerator", err)
			actx, acancel := context.WithTimeout(context.Background(), sumsTimeout)
			accelSums, aerr := fetchSums(actx, accelSumsURL)
			acancel()
			if aerr != nil {
				return fmt.Errorf("direct SHA256SUMS failed (%v); accelerator fallback failed: %w", err, aerr)
			}
			sums = accelSums
		} else {
			directAgentURL := directBase + "/" + url.PathEscape(agentAsset)
			if applyUpgradeGithubAccelerator(directAgentURL, accel) != directAgentURL {
				probe := probeDirectGithubFast(context.Background(), directAgentURL)
				if probe.fast {
					preferDirect = true
					logf("self-upgrade direct GitHub probe fast (bytes=%d total=%s speed=%dKiB/s); preferring direct GitHub over accelerator", probe.bytesRead, probe.totalTime.Round(time.Millisecond), probe.bodyBPS>>10)
				} else {
					logf("self-upgrade direct GitHub probe slow/unavailable (%s); preferring github accelerator", probe.reason)
				}
			} else {
				preferDirect = true
			}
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

	accelFailed := false
	directFailed := false
	dlVerifyToFile := func(dest, asset string) (string, string, error) {
		h := sums[asset]
		if h == "" {
			return "", "", fmt.Errorf("checksum entry for %s not found in SHA256SUMS", asset)
		}
		directURL := directBase + "/" + url.PathEscape(asset)
		activeAccel := accel
		if accelFailed {
			activeAccel = ""
		}
		preferDirectNow := preferDirect && !directFailed
		candidates := buildReleaseDownloadCandidatesWithPreference(directURL, activeAccel, preferDirectNow)
		var lastErr error
		for i, candidateURL := range candidates {
			hasFallback := i+1 < len(candidates)
			attempts := 1
			if !hasFallback && upgradeReadStallTimeout >= time.Second {
				attempts = 2
			}
			var lowSpeedMin int64
			var lowSpeedWin time.Duration
			if hasFallback {
				lowSpeedMin, lowSpeedWin = upgradeFallbackLowSpeed, upgradeFallbackSpeedWin
			}
			var tmpPath, gotHash string
			var derr error
			for attempt := 0; attempt < attempts; attempt++ {
				if attempt > 0 {
					time.Sleep(500 * time.Millisecond)
				}
				actx, acancel := context.WithTimeout(context.Background(), assetTimeout)
				tmpPath, gotHash, derr = downloadReleaseAssetToFileWithSpeedFloor(actx, candidateURL, filepath.Dir(dest), ".justforward-upgrade-stage-*", 128<<20, lowSpeedMin, lowSpeedWin)
				acancel()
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
					if preferDirectNow {
						directFailed = true
						preferDirect = false
						logf("self-upgrade switched subsequent downloads to github accelerator after direct fallback")
					} else {
						accelFailed = true
						preferDirect = true
						logf("self-upgrade switched subsequent downloads to direct GitHub after accelerator fallback")
					}
				}
				stagedToClean = append(stagedToClean, tmpPath)
				return tmpPath, h, nil
			}
			lastErr = derr
			if hasFallback {
				if preferDirectNow {
					logf("self-upgrade download failed via direct GitHub asset=%s err=%v; falling back to github accelerator", asset, derr)
				} else {
					logf("self-upgrade download failed via accelerator asset=%s err=%v; falling back to direct GitHub", asset, derr)
				}
			}
		}
		return "", "", lastErr
	}
	dlOptional := func(dest, asset, verFlag, needle string, lowerHelp bool, flags ...string) (string, error) {
		if dest == "" {
			return "", nil
		}
		h := sums[asset]
		if h == "" {
			return "", nil
		}
		if curHash, rerr := fileSHA256Hex(dest); rerr == nil && strings.EqualFold(curHash, h) {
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
	var binStaged, rtStaged, realmStaged, dpStaged string
	var binHash string
	rtDest, realmDest, dpDest := strings.TrimSpace(upgradeRuntimeDestPath), strings.TrimSpace(upgradeRealmDestPath), strings.TrimSpace(upgradeDataplaneDestPath)
	destPath := resolveAgentUpgradeDestPath()
	if err := runErr(
		func() (e error) {
			binStaged, binHash, e = dlVerifyToFile(destPath, agentAsset)
			if e == nil && runtime.GOOS == "linux" {
				if fi, serr := os.Stat(binStaged); serr == nil && fi.Size() >= 65536 {
					if ve := verifyStagedAgentBin(binStaged); ve != nil {
						return fmt.Errorf("self-check failed for %s: %w", agentAsset, ve)
					}
				}
			}
			return e
		},
		func() (e error) {
			rtStaged, e = dlOptional(rtDest, rtAsset, "-V", "justforward-runtime ", true, "-l", "-f")
			return e
		},
		func() (e error) {
			realmStaged, e = dlOptional(realmDest, realmAsset, "-v", "justforward-realm ", false, "-c", "--api-unix")
			return e
		},
		func() (e error) {
			dpStaged, e = dlOptional(dpDest, dpAsset, "--version", "justforward-dataplane ", false, "--stdio")
			return e
		},
	); err != nil {
		return err
	}
	if agentShuttingDown.Load() || agentSuperseded.Load() || atomic.LoadInt32(&uninstallStarted) != 0 {
		return errors.New("agent is shutting down")
	}
	var swapped []swappedExecutable
	for _, it := range []struct {
		dest, label, staged string
	}{{rtDest, "runtime", rtStaged}, {realmDest, "realm", realmStaged}, {dpDest, "dataplane", dpStaged}, {destPath, "binary", binStaged}} {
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
	withLock(&upgradeForegroundMu, func() {
		foregroundReexecTriggered = false
		pendingForegroundDestPath = destPath
		pendingForegroundRollback = swapped
		pendingForegroundReclaimRuntime = rtStaged != ""
		pendingForegroundReclaimRealm = realmStaged != ""
	})
	logf("self-upgrade verified & swapped binary=%s sha256=%s; restarting service", destPath, binHash[:16])
	if err := upgradeServiceRestart(); err != nil {
		rollbackPendingForegroundUpgrade()
		return fmt.Errorf("restart %s: %w", agentServiceName, err)
	}
	reexec := false
	withLock(&upgradeForegroundMu, func() {
		reexec = foregroundReexecTriggered
		if !reexec {
			pendingForegroundRollback = nil
			pendingForegroundDestPath = ""
			pendingForegroundReclaimRuntime = false
			pendingForegroundReclaimRealm = false
		}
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
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".justforward-agent-copy-*")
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
	if err != nil {
		_ = os.Remove(tp)
		return err
	}
	if err := replaceTrafficStateFileNoSync(tp, destPath); err != nil {
		_ = os.Remove(tp)
		return err
	}
	return nil
}
func downloadReleaseAssetToFile(ctx context.Context, targetURL, destDir, pattern string, maxBytes int64) (string, string, error) {
	return downloadReleaseAssetToFileWithSpeedFloor(ctx, targetURL, destDir, pattern, maxBytes, 0, 0)
}
func downloadReleaseAssetToFileWithSpeedFloor(ctx context.Context, targetURL, destDir, pattern string, maxBytes int64, lowSpeedMinBPS int64, lowSpeedWindow time.Duration) (string, string, error) {
	if maxBytes <= 0 {
		return "", "", fmt.Errorf("invalid max asset size %d", maxBytes)
	}
	if err := os.MkdirAll(destDir, 0755); err != nil {
		return "", "", err
	}
	reqCtx, reqCancel := context.WithCancel(ctx)
	defer reqCancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", "JustForward-Agent/"+Version)
	resp, err := (&http.Client{Transport: agentUpgradeHTTPTransport, CheckRedirect: checkReleaseUpgradeRedirect}).Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return "", "", fmt.Errorf("HTTP %d from %s", resp.StatusCode, targetURL)
	}
	if resp.ContentLength > maxBytes {
		return "", "", fmt.Errorf("invalid asset size %d", resp.ContentLength)
	}
	tmp, err := os.CreateTemp(destDir, pattern)
	if err != nil {
		return "", "", err
	}
	tp := tmp.Name()
	cleanupTmp := func() {
		_ = tmp.Close()
		_ = os.Remove(tp)
	}
	if err := tmp.Chmod(0755); err != nil {
		cleanupTmp()
		return "", "", err
	}
	stallTimeout := mapBool(upgradeReadStallTimeout > 0, upgradeReadStallTimeout, 30*time.Second)
	var stalled atomic.Bool
	stallTimer := time.AfterFunc(stallTimeout, func() {
		stalled.Store(true)
		reqCancel()
	})
	defer stallTimer.Stop()
	lr := io.LimitReader(resp.Body, maxBytes+1)
	hasher := sha256.New()
	buf := make([]byte, 32<<10)
	var written int64
	dlStart := time.Now()
	for {
		n, rerr := lr.Read(buf)
		if n > 0 {
			stallTimer.Reset(stallTimeout)
			written += int64(n)
			if written > maxBytes {
				cleanupTmp()
				return "", "", fmt.Errorf("invalid asset size %d", written)
			}
			if _, werr := tmp.Write(buf[:n]); werr != nil {
				cleanupTmp()
				return "", "", werr
			}
			_, _ = hasher.Write(buf[:n])
			if lowSpeedMinBPS > 0 && lowSpeedWindow > 0 {
				if elapsed := time.Since(dlStart); elapsed >= lowSpeedWindow {
					avgBPS := int64(float64(written) / elapsed.Seconds())
					if avgBPS < lowSpeedMinBPS {
						cleanupTmp()
						return "", "", fmt.Errorf("download too slow (%d B/s over %s) from %s", avgBPS, elapsed.Round(time.Millisecond), targetURL)
					}
				}
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			cleanupTmp()
			if stalled.Load() {
				return "", "", fmt.Errorf("download stalled after %s from %s", stallTimeout, targetURL)
			}
			return "", "", rerr
		}
	}
	if written == 0 {
		cleanupTmp()
		return "", "", errors.New("invalid asset size 0")
	}
	if err := tmp.Sync(); err != nil {
		cleanupTmp()
		return "", "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tp)
		return "", "", err
	}
	return tp, hex.EncodeToString(hasher.Sum(nil)), nil
}
func verifyLinuxELFFile(filePath, expectedArch string) error {
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil || !bytes.Equal(magic[:], []byte{0x7f, 'E', 'L', 'F'}) {
		return errors.New("not a valid ELF binary")
	}
	ef, err := elf.NewFile(f)
	if err != nil {
		return fmt.Errorf("parse ELF header: %w", err)
	}
	want := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[expectedArch]
	if (ef.Type != elf.ET_EXEC && ef.Type != elf.ET_DYN) || want == 0 || ef.Machine != want {
		return fmt.Errorf("ELF mismatch type=%v machine=%v want=%v", ef.Type, ef.Machine, want)
	}
	return nil
}
func downloadReleaseAsset(ctx context.Context, targetURL string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, fmt.Errorf("invalid max asset size %d", maxBytes)
	}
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
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, targetURL)
	}
	if resp.ContentLength > maxBytes {
		return nil, fmt.Errorf("invalid asset size %d", resp.ContentLength)
	}
	stallTimeout := mapBool(upgradeReadStallTimeout > 0, upgradeReadStallTimeout, 30*time.Second)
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
func tryTriggerForegroundReexec() (bool, error) {
	var fn func(string) error
	var targetPath string
	upgradeForegroundMu.Lock()
	fn = upgradeForegroundReexec
	targetPath = pendingForegroundDestPath
	if fn != nil {
		foregroundReexecTriggered = true
	}
	upgradeForegroundMu.Unlock()
	if fn == nil {
		return false, nil
	}
	if targetPath == "" {
		targetPath = resolveAgentUpgradeDestPath()
	}
	if err := fn(targetPath); err != nil {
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
		// Prefer in-place syscall.Exec under Type=simple systemd units so self-upgrade
		// replaces the running agent under the same MainPID without invoking systemctl,
		// re-evaluating Wants=network-online.target on older units, or racing cgroup SIGTERM.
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
	root := filepath.Clean(strings.TrimSpace(uninstallRootDir))
	if root == "" || root == "." || root == "/" {
		return clean
	}
	if clean == root {
		return ""
	}
	if strings.HasPrefix(clean, root+string(filepath.Separator)) {
		return clean
	}
	joined := filepath.Join(root, strings.TrimPrefix(clean, string(filepath.Separator)))
	if joined == root || !strings.HasPrefix(joined, root+string(filepath.Separator)) {
		return ""
	}
	return joined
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
	for _, p := range []string{strings.TrimSpace(upgradeBinaryDestPath), strings.TrimSpace(upgradeRuntimeDestPath), strings.TrimSpace(upgradeDataplaneDestPath), strings.TrimSpace(upgradeRealmDestPath)} {
		if p != "" && p != agentBinaryPath && p != runtimeBinaryPath && p != dataplaneBinaryPath && p != realmBinaryPath {
			if rp := resolveUninstallPath(p); rp != "" {
				_ = os.Remove(rp)
				_ = os.Remove(rp + ".bak")
			}
		}
	}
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
