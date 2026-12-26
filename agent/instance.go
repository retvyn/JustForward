package main

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	primaryManagedRuntimeConfigDir = "/etc/justforward/runtime"
	primaryManagedRealmConfigDir   = "/etc/justforward/realm"
	primaryAgentRunDir             = "/run/justforward-agent"
	primaryRealmAPIDir             = "/run/justforward-agent/realm-api"
	primaryAgentStateDir           = "/var/lib/justforward-agent"
	primaryAgentLogDir             = "/var/log/justforward-agent"
	primaryAgentBinaryPath         = "/usr/local/bin/justforward-agent"
	primaryRuntimeBinaryPath       = "/usr/local/bin/justforward-runtime"
	primaryDataplaneBinaryPath     = "/usr/local/bin/justforward-dataplane"
	primaryRealmBinaryPath         = "/usr/local/bin/realm"
	primaryAgentServiceName        = "justforward-agent"
	primaryAgentPidFilePath        = "/run/justforward-agent.pid"
	primaryEtcJustForwardRoot      = "/etc/justforward"
	primaryLibBinRoot              = "/usr/local/lib/justforward"
	defaultPanelRunLockRootDir     = "/run/justforward-agent-locks"
	defaultPanelTmpLockRootDir     = "/tmp/justforward-agent-locks"
)

type agentInstanceLayout struct {
	SlotID, SlotKey, PanelKey, CanonicalPanelURL      string
	IsNamedSlot                                       bool
	EtcRootDir, InstancesRootDir, ConfigPath          string
	ManagedRuntimeConfigDir, ManagedRealmConfigDir    string
	StateDir, LogDir, RunDir, GostAPIDir, RealmAPIDir string
	PidFilePath, AgentBinaryPath, RuntimeBinaryPath   string
	DataplaneBinaryPath, RealmBinaryPath, ServiceName string
}

type agentInstallationState struct {
	ID         string `json:"id"`
	TokenHash  string `json:"tokenHash"`
	Superseded bool   `json:"superseded,omitempty"`
}

type agentInstanceLock struct {
	mu   sync.Mutex
	path string
	file *os.File
}

var (
	jfRuleCommentPrefix, jfStatCommentPrefix        = "jf-rule-", "jf-stat-"
	jfHostFwCommentPrefix, jfHostFwInputChain       = "jf-hostfw-", "JF_INPUT"
	portLimitDispatchPrefix, portLimitCounterPrefix = "JF_PD_", "JF_PC_"
	ipLimitDispatchPrefix, ipLimitCounterPrefix     = "JF_ID_", "JF_IU_"
	ipLimitSetV4Prefix, ipLimitSetV6Prefix          = "JF_IA_", "JF_IB_"
	limitChainHashHexLen                            = 20
	otherNamedInstanceIptablesCommentPattern        = regexp.MustCompile(`jf-[0-9a-f]{6}-(?:rule|stat|hostfw)-`)
	agentSuperseded, agentInstallationRegistered    atomic.Bool
	errAgentInstanceLocked                          = errors.New("agent instance already running")
	instanceRt                                      = struct {
		ctxMu, socatMu, regexMu sync.RWMutex
		slotKey, panelKey       string
		etcRootDir, runDir      string
		ownedSocatPorts         map[int]bool
		commentRegexes          map[string]*regexp.Regexp
		installMu, regMu        sync.Mutex
		installation            agentInstallationState
		installationPath        string
		lockMu                  sync.Mutex
		activeLock              *agentInstanceLock
	}{
		etcRootDir:      primaryEtcJustForwardRoot,
		runDir:          primaryAgentRunDir,
		ownedSocatPorts: map[int]bool{},
		commentRegexes:  map[string]*regexp.Regexp{},
	}
	forwardToolInventoryCache struct {
		sync.Mutex
		tools     map[string]bool
		reasons   map[string]string
		checkedAt time.Time
	}
)

func cachedPrefixRegex(prefix, suffix string) *regexp.Regexp {
	key := prefix + "\x00" + suffix
	instanceRt.regexMu.RLock()
	re := instanceRt.commentRegexes[key]
	instanceRt.regexMu.RUnlock()
	if re != nil {
		return re
	}
	re = regexp.MustCompile(regexp.QuoteMeta(prefix) + suffix)
	instanceRt.regexMu.Lock()
	if len(instanceRt.commentRegexes) > 64 {
		instanceRt.commentRegexes = map[string]*regexp.Regexp{}
	}
	instanceRt.commentRegexes[key] = re
	instanceRt.regexMu.Unlock()
	return re
}

func jfRuleComment(ruleID int) string          { return jfRuleCommentPrefix + strconv.Itoa(ruleID) }
func jfStatComment(port, suffix string) string { return jfStatCommentPrefix + port + ":" + suffix }
func jfStatPrefixForPort(port int) string      { return jfStatCommentPrefix + strconv.Itoa(port) + ":" }
func jfStatDirectionRegex() *regexp.Regexp {
	return cachedPrefixRegex(jfStatCommentPrefix, `([0-9]+):(in|out|conn)`)
}
func jfRuleDirectionRegex() *regexp.Regexp {
	return cachedPrefixRegex(jfRuleCommentPrefix, `([0-9]+)(?::|-)(in|out)`)
}
func jfRuleIDRegex() *regexp.Regexp { return cachedPrefixRegex(jfRuleCommentPrefix, `([0-9]+)`) }

func canonicalPanelURL(raw string) string {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok || scheme == "" {
		return strings.ToLower(s)
	}
	scheme = strings.ToLower(scheme)
	pathPart := ""
	if sl := strings.IndexByte(rest, '/'); sl >= 0 {
		rest, pathPart = rest[:sl], strings.TrimRight(rest[sl:], "/")
	}
	host, port := strings.ToLower(rest), ""
	if strings.HasPrefix(rest, "[") {
		if rb := strings.IndexByte(rest, ']'); rb > 0 {
			host = strings.ToLower(rest[:rb+1])
			port = strings.TrimPrefix(rest[rb+1:], ":")
			if ip := net.ParseIP(host[1 : len(host)-1]); ip != nil && ip.To4() == nil {
				host = "[" + strings.ToLower(ip.String()) + "]"
			}
		}
	} else if col := strings.IndexByte(rest, ':'); col >= 0 && strings.IndexByte(rest[col+1:], ':') < 0 {
		host, port = strings.ToLower(rest[:col]), rest[col+1:]
	}
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		return scheme + "://" + host + ":" + port + pathPart
	}
	return scheme + "://" + host + pathPart
}

func panelURLKey(raw string) string {
	if c := canonicalPanelURL(raw); c != "" {
		return sha256Hex([]byte(c))[:12]
	}
	return ""
}

func sanitizeSlotKeyHex(raw string) string {
	t := strings.ToLower(strings.TrimSpace(raw))
	if len(t) < 6 || strings.Trim(t, "0123456789abcdef") != "" {
		return ""
	}
	return t[:min(len(t), 12)]
}

func deriveAgentInstanceLayout(configPath, panelURL string) agentInstanceLayout {
	cleanCfg, canonPanel := filepath.Clean(strings.TrimSpace(configPath)), canonicalPanelURL(panelURL)
	slotKey, etcRoot, hostPrefix := sanitizeSlotKeyHex(os.Getenv("JUSTFORWARD_INSTANCE_KEY")), primaryEtcJustForwardRoot, ""
	if cfgDir := filepath.Dir(cleanCfg); filepath.Base(cfgDir) == "agent" {
		slotDir := filepath.Dir(cfgDir)
		if instDir := filepath.Dir(slotDir); filepath.Base(instDir) == "instances" {
			if k := sanitizeSlotKeyHex(filepath.Base(slotDir)); k != "" {
				slotKey, etcRoot = k, filepath.Dir(instDir)
			}
		} else if filepath.Base(slotDir) == "justforward" {
			etcRoot = slotDir
		}
	}
	if sl := filepath.ToSlash(etcRoot); strings.HasSuffix(sl, "/etc/justforward") {
		if p := strings.TrimSuffix(sl, "/etc/justforward"); p != "" && p != "/" {
			hostPrefix = filepath.FromSlash(p)
		}
	}
	if envEtc := strings.TrimSpace(os.Getenv("JUSTFORWARD_ETC_ROOT")); envEtc != "" {
		etcRoot = filepath.Clean(envEtc)
	}
	pref := func(std string) string {
		if hostPrefix == "" {
			return std
		}
		return filepath.Join(hostPrefix, strings.TrimPrefix(std, "/"))
	}
	l := agentInstanceLayout{SlotID: "primary", PanelKey: panelURLKey(canonPanel), CanonicalPanelURL: canonPanel, EtcRootDir: etcRoot, InstancesRootDir: filepath.Join(etcRoot, "instances"), ConfigPath: cleanCfg, RealmBinaryPath: pref(primaryRealmBinaryPath)}
	if slotKey != "" {
		l.SlotID, l.SlotKey, l.IsNamedSlot, l.PanelKey = slotKey, slotKey, true, cmp.Or(l.PanelKey, slotKey)
		instDir, libRoot := filepath.Join(etcRoot, "instances", slotKey), pref(primaryLibBinRoot)
		if e := strings.TrimSpace(os.Getenv("JUSTFORWARD_LIB_BIN_ROOT")); e != "" {
			libRoot = filepath.Clean(e)
		}
		l.ManagedRuntimeConfigDir, l.ManagedRealmConfigDir = filepath.Join(instDir, "runtime"), filepath.Join(instDir, "realm")
		l.StateDir, l.LogDir = pref("/var/lib/justforward-agent-"+slotKey), pref("/var/log/justforward-agent-"+slotKey)
		l.RunDir, l.PidFilePath = pref("/run/justforward-agent-"+slotKey), pref("/run/justforward-agent-"+slotKey+".pid")
		l.AgentBinaryPath, l.RuntimeBinaryPath, l.DataplaneBinaryPath, l.ServiceName = filepath.Join(libRoot, slotKey, "justforward-agent"), filepath.Join(libRoot, slotKey, "justforward-runtime"), filepath.Join(libRoot, slotKey, "justforward-dataplane"), "justforward-agent-"+slotKey
	} else {
		l.ManagedRuntimeConfigDir, l.ManagedRealmConfigDir = filepath.Join(etcRoot, "runtime"), filepath.Join(etcRoot, "realm")
		l.StateDir, l.LogDir, l.RunDir, l.PidFilePath = pref(primaryAgentStateDir), pref(primaryAgentLogDir), pref(primaryAgentRunDir), pref(primaryAgentPidFilePath)
		l.AgentBinaryPath, l.RuntimeBinaryPath, l.DataplaneBinaryPath, l.ServiceName = pref(primaryAgentBinaryPath), pref(primaryRuntimeBinaryPath), pref(primaryDataplaneBinaryPath), primaryAgentServiceName
	}
	for _, ov := range []struct {
		env   string
		dst   *string
		clean bool
	}{
		{"JUSTFORWARD_RUNTIME_CONFIG_DIR", &l.ManagedRuntimeConfigDir, true}, {"JUSTFORWARD_REALM_CONFIG_DIR", &l.ManagedRealmConfigDir, true},
		{"JUSTFORWARD_STATE_DIR", &l.StateDir, true}, {"JUSTFORWARD_LOG_DIR", &l.LogDir, true}, {"JUSTFORWARD_RUN_DIR", &l.RunDir, true},
		{"JUSTFORWARD_AGENT_BIN", &l.AgentBinaryPath, true}, {"JUSTFORWARD_RUNTIME_BIN", &l.RuntimeBinaryPath, true},
		{"JUSTFORWARD_REALM_BIN", &l.RealmBinaryPath, true}, {"JUSTFORWARD_SERVICE_NAME", &l.ServiceName, false},
	} {
		if v := strings.TrimSpace(os.Getenv(ov.env)); v != "" {
			if ov.clean {
				*ov.dst = filepath.Clean(v)
			} else {
				*ov.dst = v
			}
		}
	}
	if dpEnv := strings.TrimSpace(os.Getenv("JUSTFORWARD_DATAPLANE_BIN")); dpEnv != "" && !slices.Contains([]string{"off", "0", "false", "disabled", "go"}, strings.ToLower(dpEnv)) {
		l.DataplaneBinaryPath = filepath.Clean(dpEnv)
	}
	l.GostAPIDir, l.RealmAPIDir = filepath.Join(l.RunDir, "gost-api"), filepath.Join(l.RunDir, "realm-api")
	return l
}

func configureAgentInstanceContext(configPath, panelURL string) agentInstanceLayout {
	l := deriveAgentInstanceLayout(configPath, panelURL)
	applyAgentInstanceLayout(l)
	return l
}

func applyAgentInstanceLayout(l agentInstanceLayout) {
	instanceRt.ctxMu.Lock()
	instanceRt.slotKey, instanceRt.panelKey = l.SlotKey, l.PanelKey
	instanceRt.etcRootDir, instanceRt.runDir = l.EtcRootDir, l.RunDir
	instanceRt.ctxMu.Unlock()
	managedRuntimeConfigDir, managedRealmConfigDir = l.ManagedRuntimeConfigDir, l.ManagedRealmConfigDir
	managedConfigAllowedRoots = []string{managedRuntimeConfigDir, managedRealmConfigDir}
	runtimeConfigPath, tunnelRuntimeConfigPath, realmTunnelExitConfigPath = filepath.Join(managedRuntimeConfigDir, "gost.json"), filepath.Join(managedRuntimeConfigDir, "tunnel-gost.json"), filepath.Join(managedRealmConfigDir, "tunnel-exit.toml")
	gostAPIDir, realmAPIDir = l.GostAPIDir, l.RealmAPIDir
	agentStateDir, trafficStateDir = l.StateDir, l.StateDir
	persistentFailoverDir, desiredStateRecordPath, desiredStateVersionPath = filepath.Join(l.StateDir, "failover"), filepath.Join(l.StateDir, "desired_state_records.json"), filepath.Join(l.StateDir, "desired_state_agent_version")
	agentLogDir, agentLogPath = l.LogDir, filepath.Join(l.LogDir, "agent-go.log")
	agentBinaryPath, runtimeBinaryPath, dataplaneBinaryPath, realmBinaryPath = l.AgentBinaryPath, l.RuntimeBinaryPath, l.DataplaneBinaryPath, l.RealmBinaryPath
	upgradeBinaryDestPath, upgradeRuntimeDestPath, upgradeDataplaneDestPath, upgradeRealmDestPath = l.AgentBinaryPath, l.RuntimeBinaryPath, l.DataplaneBinaryPath, ""
	if !l.IsNamedSlot || strings.TrimSpace(os.Getenv("JUSTFORWARD_REALM_BIN")) != "" {
		upgradeRealmDestPath = l.RealmBinaryPath
	}
	agentServiceName = l.ServiceName
	teardownManagedDirs = []string{managedRuntimeConfigDir, managedRealmConfigDir, l.RunDir}
	uninstallAgentUnitFiles = []string{"/etc/systemd/system/" + agentServiceName + ".service", "/lib/systemd/system/" + agentServiceName + ".service", "/etc/init.d/" + agentServiceName, "/etc/conf.d/" + agentServiceName}
	uninstallManagedFiles = []string{agentBinaryPath, agentBinaryPath + ".bak", runtimeBinaryPath, runtimeBinaryPath + ".bak", dataplaneBinaryPath, dataplaneBinaryPath + ".bak", l.PidFilePath}
	if l.IsNamedSlot {
		uninstallManagedDirectories = []string{filepath.Join(l.EtcRootDir, "instances", l.SlotKey), l.StateDir, l.LogDir, l.RunDir}
	} else {
		uninstallManagedDirectories = []string{l.EtcRootDir, "/etc/justforward-agent", "/etc/justforward-runtime", "/etc/justforward-tunnel-runtime", "/etc/justforward-gost", "/etc/justforward-tunnels", l.StateDir, l.LogDir, l.RunDir}
	}
	if l.IsNamedSlot && len(l.SlotKey) >= 6 {
		k8 := strings.ToLower(l.SlotKey[:min(len(l.SlotKey), 8)])
		k6, uk6 := k8[:6], strings.ToUpper(k8[:6])
		nftForwardTableName, nftProcessTrafficTableName, connectionLimitTable = "justforward_"+k8, "justforward_traffic_"+k8, "jf_connlimit_"+k8
		jfRuleCommentPrefix, jfStatCommentPrefix, jfHostFwCommentPrefix, jfHostFwInputChain = "jf-"+k6+"-rule-", "jf-"+k6+"-stat-", "jf-"+k6+"-hostfw-", "JF_"+uk6+"_IN"
		portLimitDispatchPrefix, portLimitCounterPrefix, ipLimitDispatchPrefix, ipLimitCounterPrefix, ipLimitSetV4Prefix, ipLimitSetV6Prefix, limitChainHashHexLen = "JF"+uk6+"PD_", "JF"+uk6+"PC_", "JF"+uk6+"ID_", "JF"+uk6+"IU_", "JF"+uk6+"IA_", "JF"+uk6+"IB_", 16
	} else {
		nftForwardTableName, nftProcessTrafficTableName, connectionLimitTable = "justforward", "justforward_traffic", "justforward_connection_limits"
		jfRuleCommentPrefix, jfStatCommentPrefix, jfHostFwCommentPrefix, jfHostFwInputChain = "jf-rule-", "jf-stat-", "jf-hostfw-", "JF_INPUT"
		portLimitDispatchPrefix, portLimitCounterPrefix, ipLimitDispatchPrefix, ipLimitCounterPrefix, ipLimitSetV4Prefix, ipLimitSetV6Prefix, limitChainHashHexLen = "JF_PD_", "JF_PC_", "JF_ID_", "JF_IU_", "JF_IA_", "JF_IB_", 20
	}
}

func currentInstancePanelKey() string {
	instanceRt.ctxMu.RLock()
	defer instanceRt.ctxMu.RUnlock()
	return instanceRt.panelKey
}

func isNamedAgentInstance() bool { return currentInstanceSlotKey() != "" }

func currentInstanceSlotKey() string {
	instanceRt.ctxMu.RLock()
	defer instanceRt.ctxMu.RUnlock()
	return instanceRt.slotKey
}

func currentEtcRootDir() string {
	instanceRt.ctxMu.RLock()
	defer instanceRt.ctxMu.RUnlock()
	return cmp.Or(instanceRt.etcRootDir, primaryEtcJustForwardRoot)
}

func currentAgentRunDir() string {
	instanceRt.ctxMu.RLock()
	defer instanceRt.ctxMu.RUnlock()
	return cmp.Or(instanceRt.runDir, primaryAgentRunDir)
}

func remapManagedConfigSpec(spec managedConfigSpec) managedConfigSpec {
	rp := spec.Path
	if t := strings.TrimSpace(spec.Path); t != "" && !strings.ContainsRune(t, 0) && !slices.Contains(strings.Split(filepath.ToSlash(t), "/"), "..") {
		sl := filepath.ToSlash(filepath.Clean(t))
		for _, m := range [][2]string{{primaryManagedRuntimeConfigDir, managedRuntimeConfigDir}, {primaryManagedRealmConfigDir, managedRealmConfigDir}} {
			if rel, ok := strings.CutPrefix(sl, m[0]+"/"); ok && rel != "" && !strings.Contains(rel, "/") && filepath.Clean(m[1]) != filepath.Clean(m[0]) {
				rp = filepath.Join(m[1], rel)
				break
			}
		}
	}
	runDir, rtDir, rlmDir := filepath.ToSlash(filepath.Clean(currentAgentRunDir())), filepath.ToSlash(filepath.Clean(managedRuntimeConfigDir)), filepath.ToSlash(filepath.Clean(managedRealmConfigDir))
	need := runDir != primaryAgentRunDir || rtDir != primaryManagedRuntimeConfigDir || rlmDir != primaryManagedRealmConfigDir
	if rp == spec.Path && !need {
		return spec
	}
	spec.Path = rp
	if dec, err := base64.StdEncoding.DecodeString(spec.ContentBase64); need && err == nil && len(dec) > 0 {
		out := dec
		for _, pair := range [][2]string{{"unix://" + primaryAgentRunDir + "/", "unix://" + runDir + "/"}, {primaryAgentRunDir + "/", runDir + "/"}, {primaryManagedRuntimeConfigDir + "/", rtDir + "/"}, {primaryManagedRealmConfigDir + "/", rlmDir + "/"}} {
			if pair[0] != pair[1] {
				out = bytes.ReplaceAll(out, []byte(pair[0]), []byte(pair[1]))
			}
		}
		if !bytes.Equal(out, dec) {
			spec.ContentBase64 = base64.StdEncoding.EncodeToString(out)
		}
	}
	return spec
}

func lineBelongsToCurrentInstanceIptables(line string) bool {
	if isNamedAgentInstance() {
		return strings.Contains(line, jfRuleCommentPrefix) || strings.Contains(line, jfStatCommentPrefix)
	}
	return !otherNamedInstanceIptablesCommentPattern.MatchString(line) && (strings.Contains(line, jfRuleCommentPrefix) || strings.Contains(line, jfStatCommentPrefix) || !hostHasOtherAgentInstances())
}

func hostHasOtherAgentInstances() bool {
	etcRoot, slotKey := resolveUninstallPath(currentEtcRootDir()), currentInstanceSlotKey()
	hasFile := func(p string) bool { fi, err := os.Stat(p); return err == nil && !fi.IsDir() }
	if slotKey == "" {
		if slices.ContainsFunc(readDir(filepath.Join(etcRoot, "instances")), func(e os.DirEntry) bool { return e.IsDir() }) {
			return true
		}
	} else if hasFile(filepath.Join(etcRoot, "agent", "config.json")) || slices.ContainsFunc(readDir(filepath.Join(etcRoot, "instances")), func(e os.DirEntry) bool {
		return e.IsDir() && e.Name() != slotKey && hasFile(filepath.Join(etcRoot, "instances", e.Name(), "agent", "config.json"))
	}) {
		return true
	}
	if myKey := currentInstancePanelKey(); myKey != "" {
		own, dirs := "panel-"+myKey+".lock", []string{resolveUninstallPath(defaultPanelRunLockRootDir)}
		if envDir := strings.TrimSpace(os.Getenv("JUSTFORWARD_AGENT_LOCK_DIR")); envDir != "" {
			dirs = append(dirs, filepath.Clean(envDir))
		}
		return slices.ContainsFunc(dirs, func(dir string) bool {
			return slices.ContainsFunc(readDir(dir), func(e os.DirEntry) bool {
				_, ok := cutAffix(e.Name(), "panel-", ".lock")
				return !e.IsDir() && ok && e.Name() != own
			})
		})
	}
	return false
}

func setSocatPortOwned(port int, owned bool) {
	if !validActionPort(port) {
		return
	}
	instanceRt.socatMu.Lock()
	defer instanceRt.socatMu.Unlock()
	if owned {
		instanceRt.ownedSocatPorts[port] = true
	} else {
		delete(instanceRt.ownedSocatPorts, port)
	}
	if strings.TrimSpace(agentStateDir) != "" {
		p := filepath.Join(agentStateDir, fmt.Sprintf("socat_%d.owned", port))
		if owned {
			_ = writeStateFileAtomic(p, ".socat-owned-*", []byte("1\n"), 0644)
		} else {
			_ = os.Remove(p)
		}
	}
}

func markSocatPortOwned(port int)   { setSocatPortOwned(port, true) }
func unmarkSocatPortOwned(port int) { setSocatPortOwned(port, false) }

func isPortTrackedByThisInstance(port int) bool {
	if !validActionPort(port) {
		return false
	}
	instanceRt.socatMu.RLock()
	inMem := instanceRt.ownedSocatPorts[port]
	instanceRt.socatMu.RUnlock()
	if inMem {
		return true
	}
	p := strconv.Itoa(port)
	for _, dir := range []string{agentStateDir, trafficStateDir} {
		if dir = strings.TrimSpace(dir); dir != "" {
			for _, name := range []string{"port_" + p + ".rule", "socat_" + p + ".owned", "tunnel_" + p + ".id"} {
				if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
					return true
				}
			}
		}
	}
	_, ok := desiredRunningRuleForStatePort(0, port)
	return ok || hasDesiredRunningRuleOnPort(port)
}

func initializeAgentInstallation(configPath, token string) error {
	instanceRt.installMu.Lock()
	defer instanceRt.installMu.Unlock()
	path, th := filepath.Join(filepath.Dir(configPath), "installation.json"), sha256Hex([]byte(token))
	var st agentInstallationState
	if raw, err := os.ReadFile(path); err == nil {
		if err = json.Unmarshal(raw, &st); err != nil {
			return fmt.Errorf("read Agent installation identity: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if _, err := hex.DecodeString(st.ID); st.TokenHash != th || len(st.ID) != 64 || err != nil || strings.ToLower(st.ID) != st.ID {
		nonce := make([]byte, 32)
		if _, err := rand.Read(nonce); err != nil {
			return err
		}
		st = agentInstallationState{ID: hex.EncodeToString(nonce), TokenHash: th}
		raw, _ := json.Marshal(st)
		if err := writeConfigFileAtomic(path, raw); err != nil {
			return err
		}
	}
	instanceRt.installation, instanceRt.installationPath = st, path
	_, retErr := os.Stat(filepath.Join(filepath.Dir(path), "retired-installations", st.ID))
	agentSuperseded.Store(st.Superseded || retErr == nil)
	agentInstallationRegistered.Store(false)
	return nil
}

func currentAgentInstallationID() string {
	instanceRt.installMu.Lock()
	defer instanceRt.installMu.Unlock()
	return instanceRt.installation.ID
}

func markAgentSuperseded() {
	if agentSuperseded.Swap(true) {
		return
	}
	instanceRt.installMu.Lock()
	instanceRt.installation.Superseded = true
	if instanceRt.installationPath != "" && instanceRt.installation.ID != "" {
		_ = writeConfigFileAtomic(filepath.Join(filepath.Dir(instanceRt.installationPath), "retired-installations", instanceRt.installation.ID), []byte("retired\n"))
	}
	instanceRt.installMu.Unlock()
	stopAgentPanelSyncLoops()
	logf("Agent installation superseded; panel sync stopped, forwarding preserved")
}

func ensureAgentInstallationRegistered(cfg Config) error {
	if currentAgentInstallationID() == "" || agentSuperseded.Load() || agentInstallationRegistered.Load() {
		return nil
	}
	instanceRt.regMu.Lock()
	defer instanceRt.regMu.Unlock()
	if agentSuperseded.Load() || agentInstallationRegistered.Load() {
		return nil
	}
	if err := register(cfg); err != nil {
		return err
	}
	cleanupStaleUpgradeBackupsOnce()
	return nil
}

func quietSupersededAgentResponse(out any) error {
	if out == nil {
		return nil
	}
	return json.Unmarshal([]byte(`{"success":true,"agentSuperseded":true,"heartbeatInterval":300}`), out)
}

func observeAgentOwnershipResponse(raw []byte, auth bool) {
	var d struct {
		Superseded bool `json:"agentSuperseded"`
	}
	if auth && json.Unmarshal(raw, &d) == nil && d.Superseded {
		markAgentSuperseded()
	}
}

func dedupCleanPaths(raw []string) []string {
	seen, out := make(map[string]bool, len(raw)), make([]string, 0, len(raw))
	for _, p := range raw {
		if c := filepath.Clean(strings.TrimSpace(p)); c != "" && c != "." && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

func defaultAgentInstanceLockCandidatesForPanelKey(configPath, panelKey string) []string {
	if panelKey = strings.TrimSpace(panelKey); panelKey == "" {
		return nil
	}
	ln, d, t := "panel-"+panelKey+".lock", strings.TrimSpace(os.Getenv("JUSTFORWARD_AGENT_LOCK_DIR")), strings.TrimSpace(configPath)
	raw := []string{filepath.Join(defaultPanelRunLockRootDir, ln), filepath.Join(defaultPanelTmpLockRootDir, ln)}
	if d != "" {
		raw = append([]string{filepath.Join(d, ln)}, raw...)
	}
	if t != "" {
		raw = append(raw, filepath.Join(filepath.Dir(t), ln))
	}
	return dedupCleanPaths(raw)
}

func defaultAgentInstanceLockCandidates(configPath string) []string {
	pk, t := currentInstancePanelKey(), strings.TrimSpace(configPath)
	if cfg, err := loadConfig(t); t != "" && err == nil {
		pk = cmp.Or(panelURLKey(cfg.PanelURL), pk)
	}
	if pk != "" {
		return defaultAgentInstanceLockCandidatesForPanelKey(configPath, pk)
	}
	raw := []string{"/run/justforward-agent/agent.lock", "/var/lib/justforward-agent/agent.lock"}
	if t != "" {
		raw = append(raw, filepath.Join(filepath.Dir(t), "agent.lock"))
	}
	return dedupCleanPaths(raw)
}

func writeAgentLockPID(file *os.File, pid int) error {
	if err := file.Truncate(0); err != nil {
		return err
	}
	if _, err := file.Seek(0, 0); err != nil {
		return err
	}
	if _, err := file.WriteString(strconv.Itoa(pid) + "\n"); err != nil {
		return err
	}
	return file.Sync()
}

func acquireAgentInstanceLockFromCandidates(candidates []string) (*agentInstanceLock, bool, error) {
	if len(candidates) == 0 {
		return nil, false, errors.New("no lock candidate paths")
	}
	var lastErr error
	for _, c := range candidates {
		if c = strings.TrimSpace(c); c == "" {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(c), 0755); err != nil {
			lastErr = err
			continue
		}
		f, contended, err := openAndLockAgentInstanceFile(c)
		if err != nil {
			if contended {
				owner := ""
				if rf, rerr := os.Open(c); rerr == nil {
					raw, _ := io.ReadAll(io.LimitReader(rf, 256))
					_ = rf.Close()
					if fields := strings.Fields(string(raw)); len(fields) > 0 {
						owner = "pid " + fields[0] + ", "
					}
				}
				return nil, true, fmt.Errorf("another Agent instance is already running (%slock %s): %w", owner, c, err)
			}
			lastErr = err
			continue
		}
		lk := &agentInstanceLock{path: c, file: f}
		if err := writeAgentLockPID(f, os.Getpid()); err != nil {
			_ = lk.Close()
			return nil, false, err
		}
		runtime.KeepAlive(f)
		return lk, false, nil
	}
	return nil, false, fmt.Errorf("unable to acquire instance lock (%s): %w", strings.Join(candidates, ", "), lastErr)
}

func acquireAgentInstanceLockForPanelKey(configPath, panelKey string) (*agentInstanceLock, bool, error) {
	return acquireAgentInstanceLockFromCandidates(defaultAgentInstanceLockCandidatesForPanelKey(configPath, panelKey))
}

func acquireAgentInstanceLock(configPath string) (*agentInstanceLock, error) {
	lk, _, err := acquireAgentInstanceLockFromCandidates(defaultAgentInstanceLockCandidates(configPath))
	return lk, err
}

func setActiveAgentInstanceLock(lock *agentInstanceLock) {
	instanceRt.lockMu.Lock()
	instanceRt.activeLock = lock
	instanceRt.lockMu.Unlock()
}

func swapActiveAgentInstanceLock(newLock *agentInstanceLock) {
	instanceRt.lockMu.Lock()
	old := instanceRt.activeLock
	instanceRt.activeLock = newLock
	instanceRt.lockMu.Unlock()
	if old != nil && old != newLock {
		_ = old.Close()
	}
}

func closeActiveAgentInstanceLock() error {
	instanceRt.lockMu.Lock()
	lk := instanceRt.activeLock
	instanceRt.activeLock = nil
	instanceRt.lockMu.Unlock()
	return lk.Close()
}

func (l *agentInstanceLock) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

func (l *agentInstanceLock) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	f := l.file
	l.file = nil
	l.mu.Unlock()
	if f == nil {
		return nil
	}
	uErr, cErr := unlockAgentInstanceFile(f), f.Close()
	runtime.KeepAlive(f)
	return cmp.Or(uErr, cErr)
}

func isExecutableFile(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	fi, err := os.Stat(path)
	return err == nil && !fi.IsDir() && fi.Mode()&0111 != 0
}

func resolveExecutableWithFallback(lookup func(string) (string, error), execFn func(string) bool, name string, fallbacks ...string) (string, bool) {
	if lookup != nil {
		if p, err := lookup(name); err == nil && p != "" && (execFn == nil || execFn(p)) {
			return p, true
		}
	}
	for _, p := range fallbacks {
		if execFn != nil && execFn(p) {
			return p, true
		}
	}
	return "", false
}

func resolveNftExecutable() (string, bool) {
	return resolveExecutableWithFallback(exec.LookPath, isExecutableFile, "nft", "/usr/sbin/nft", "/sbin/nft")
}

func resolveIPSetExecutable() (string, bool) {
	return resolveExecutableWithFallback(exec.LookPath, isExecutableFile, "ipset", "/usr/sbin/ipset", "/sbin/ipset")
}

func resolveSysctlExecutable() (string, bool) {
	return resolveExecutableWithFallback(exec.LookPath, isExecutableFile, "sysctl", "/usr/sbin/sysctl", "/sbin/sysctl")
}

func resolveIptablesExecutable(ipv6 bool) (string, bool) {
	n := "iptables"
	if ipv6 {
		n = "ip6tables"
	}
	return resolveExecutableWithFallback(exec.LookPath, isExecutableFile, n, "/usr/sbin/"+n, "/sbin/"+n)
}

func forwardToolInventoryWithReasons() (map[string]bool, map[string]string, int64) {
	forwardToolInventoryCache.Lock()
	defer forwardToolInventoryCache.Unlock()
	if forwardToolInventoryCache.tools == nil || time.Since(forwardToolInventoryCache.checkedAt) >= 30*time.Second {
		_, hasIpt := resolveIptablesExecutable(false)
		_, hasNft := resolveNftExecutable()
		_, hasSocat := resolveExecutableWithFallback(exec.LookPath, isExecutableFile, "socat", "/usr/bin/socat")
		_, hasGostCmd := resolveExecutableWithFallback(exec.LookPath, isExecutableFile, "gost")
		lx, jfCap := runtime.GOOS == "linux", probeJustForwardCapability()
		tools := map[string]bool{
			"iptables":    lx && hasIpt,
			"nftables":    lx && hasNft,
			"realm":       lx && (isExecutableFile(realmBinaryPath) || isExecutableFile("/usr/local/bin/realm")),
			"socat":       lx && hasSocat,
			"gost":        lx && (isExecutableFile(runtimeBinaryPath) || isExecutableFile("/usr/local/bin/justforward-runtime") || isExecutableFile("/usr/local/bin/gost") || hasGostCmd),
			"justforward": lx && jfCap.Supported,
		}
		reasons := map[string]string{}
		if !tools["justforward"] && strings.TrimSpace(jfCap.Reason) != "" {
			reasons["justforward"] = strings.TrimSpace(jfCap.Reason)
		}
		if !maps.Equal(tools, forwardToolInventoryCache.tools) || !maps.Equal(reasons, forwardToolInventoryCache.reasons) {
			var av, ms []string
			for k, v := range tools {
				if v {
					av = append(av, k)
				} else {
					ms = append(ms, k)
				}
			}
			slices.Sort(av)
			slices.Sort(ms)
			logf("forward tool inventory available=%s missing=%s platform=%s justforwardReason=%q", strings.Join(av, ","), strings.Join(ms, ","), runtime.GOOS, reasons["justforward"])
		}
		forwardToolInventoryCache.tools, forwardToolInventoryCache.reasons, forwardToolInventoryCache.checkedAt = tools, reasons, time.Now()
	}
	return maps.Clone(forwardToolInventoryCache.tools), maps.Clone(forwardToolInventoryCache.reasons), forwardToolInventoryCache.checkedAt.UnixMilli()
}

func publicIPv4Literal(value string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return ""
	}
	a = a.Unmap()
	if !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() {
		return ""
	}
	b := a.As4()
	if b[0] == 0 || b[0] >= 224 || (b[0] == 100 && b[1] >= 64 && b[1] <= 127) || (b[0] == 198 && (b[1] == 18 || b[1] == 19)) {
		return ""
	}
	return a.String()
}

func canonicalPublicAddresses(values []string, ipv6 bool) []string {
	seen := map[string]bool{}
	for _, v := range values {
		var ip string
		if ipv6 {
			ip = publicIPv6Literal(v)
		} else {
			ip = publicIPv4Literal(v)
		}
		if ip != "" {
			seen[ip] = true
		}
	}
	out := slices.Sorted(maps.Keys(seen))
	return out[:min(len(out), 128)]
}

func publicAddressInventory() ([]string, []string) {
	publicIPRt.mu.Lock()
	defer publicIPRt.mu.Unlock()
	return slices.Clone(publicIPRt.v4Addrs), slices.Clone(publicIPRt.v6Addrs)
}

func localPublicAddresses() ([]string, []string, error) {
	if data, err := commandOutputWithTimeout(3*time.Second, "ip", "-j", "address", "show"); err == nil {
		var parsed []struct {
			Flags     []string `json:"flags"`
			Addresses []struct {
				Family, Local, Scope             string
				Flags                            []string
				Tentative, DADFailed, Deprecated bool
				Temporary                        bool `json:"temporary"`
			} `json:"addr_info"`
		}
		if json.Unmarshal(data, &parsed) == nil {
			var v4, v6 []string
			for _, iface := range parsed {
				if !slices.Contains(iface.Flags, "UP") || slices.Contains(iface.Flags, "LOOPBACK") {
					continue
				}
				for _, a := range iface.Addresses {
					af := strings.ToLower(strings.Join(a.Flags, ","))
					if a.Scope != "global" || a.Tentative || a.DADFailed || a.Deprecated || a.Temporary || strings.Contains(af, "tentative") || strings.Contains(af, "dadfailed") || strings.Contains(af, "deprecated") || strings.Contains(af, "temporary") {
						continue
					}
					if a.Family == "inet" {
						v4 = append(v4, a.Local)
					} else if a.Family == "inet6" {
						v6 = append(v6, a.Local)
					}
				}
			}
			return canonicalPublicAddresses(v4, false), canonicalPublicAddresses(v6, true), nil
		}
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil, err
	}
	var vals []string
	for _, iface := range ifaces {
		if addrs, err := iface.Addrs(); iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback == 0 && err == nil {
			for _, a := range addrs {
				if ip, _, err := net.ParseCIDR(a.String()); err == nil {
					vals = append(vals, ip.String())
				}
			}
		}
	}
	return canonicalPublicAddresses(vals, false), canonicalPublicAddresses(vals, true), nil
}
