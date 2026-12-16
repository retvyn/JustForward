package main

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Zero-allocation []byte cursor scanner for /proc/net/*, /proc/stat, /proc/meminfo, and conntrack.
type procLineScanner struct {
	data []byte
	pos  int
}

func (s *procLineScanner) nextLine() ([]byte, bool) {
	if s.pos >= len(s.data) {
		return nil, false
	}
	start := s.pos
	if nl := bytes.IndexByte(s.data[start:], '\n'); nl >= 0 {
		s.pos = start + nl + 1
		line := s.data[start : start+nl]
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		return line, true
	}
	s.pos = len(s.data)
	return s.data[start:], true
}
func nextTokenBytes(b []byte, pos int) (tok []byte, next int) {
	n := len(b)
	for pos < n && (b[pos] == ' ' || b[pos] == '\t') {
		pos++
	}
	start := pos
	for pos < n && b[pos] != ' ' && b[pos] != '\t' {
		pos++
	}
	return b[start:pos], pos
}
func parseUint64Bytes(b []byte) (uint64, bool) {
	if len(b) == 0 {
		return 0, false
	}
	var v uint64
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		v = v*10 + uint64(c-'0')
	}
	return v, true
}
func parseHexUint64Bytes(b []byte) (uint64, bool) {
	if len(b) == 0 || len(b) > 16 {
		return 0, false
	}
	var v uint64
	for _, c := range b {
		switch {
		case c >= '0' && c <= '9':
			v = (v << 4) | uint64(c-'0')
		case c >= 'a' && c <= 'f':
			v = (v << 4) | uint64(c-'a'+10)
		case c >= 'A' && c <= 'F':
			v = (v << 4) | uint64(c-'A'+10)
		default:
			return 0, false
		}
	}
	return v, true
}
func parseHexPortBytes(addr []byte) (uint16, bool) {
	colon := bytes.LastIndexByte(addr, ':')
	if colon < 0 || colon+1 >= len(addr) {
		return 0, false
	}
	v, ok := parseHexUint64Bytes(addr[colon+1:])
	return uint16(v), ok && v <= 65535
}
func scanProcNetListenBytes(raw []byte, isUDP bool, emit func(port uint16)) int {
	sc, count := procLineScanner{data: raw}, 0
	if _, ok := sc.nextLine(); !ok {
		return 0
	}
	for line, more := sc.nextLine(); more; line, more = sc.nextLine() {
		_, pos := nextTokenBytes(line, 0)
		localTok, pos := nextTokenBytes(line, pos)
		remTok, pos := nextTokenBytes(line, pos)
		stTok, _ := nextTokenBytes(line, pos)
		if len(stTok) == 0 {
			continue
		}
		if !isUDP {
			if len(stTok) != 2 || stTok[0] != '0' || (stTok[1] != 'A' && stTok[1] != 'a') {
				continue
			}
		} else if remPort, ok := parseHexPortBytes(remTok); !ok || remPort != 0 {
			continue
		}
		if port, ok := parseHexPortBytes(localTok); ok && port != 0 {
			count++
			if emit != nil {
				emit(port)
			}
		}
	}
	return count
}
func scanProcNetDevInOutBytes(raw []byte) (rx, tx uint64) {
	for sc := (procLineScanner{data: raw}); ; {
		line, more := sc.nextLine()
		if !more {
			return rx, tx
		}
		colon := bytes.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		if iface := bytes.TrimSpace(line[:colon]); len(iface) == 2 && iface[0] == 'l' && iface[1] == 'o' {
			continue
		}
		rest, pos := line[colon+1:], 0
		for f := 0; f <= 8; f++ {
			tok, np := nextTokenBytes(rest, pos)
			if len(tok) == 0 {
				break
			}
			pos = np
			if f == 0 {
				if v, ok := parseUint64Bytes(tok); ok {
					rx += v
				}
			} else if f == 8 {
				if v, ok := parseUint64Bytes(tok); ok {
					tx += v
				}
			}
		}
	}
}
func scanProcNetDevBytes(raw []byte, idx int) uint64 {
	rx, tx := scanProcNetDevInOutBytes(raw)
	if idx == 0 {
		return rx
	}
	return tx
}

type cpuTimes struct{ Idle, Total uint64 }

func scanProcStatCPUBytes(raw []byte) (cpuTimes, bool) {
	for sc := (procLineScanner{data: raw}); ; {
		line, more := sc.nextLine()
		if !more {
			return cpuTimes{}, false
		}
		tok, pos := nextTokenBytes(line, 0)
		if len(tok) != 3 || tok[0] != 'c' || tok[1] != 'p' || tok[2] != 'u' {
			continue
		}
		var total, idle uint64
		n := 0
		for {
			t, next := nextTokenBytes(line, pos)
			if len(t) == 0 {
				break
			}
			pos = next
			v, _ := parseUint64Bytes(t)
			total += v
			if n == 3 || n == 4 {
				idle += v
			}
			n++
		}
		if n >= 4 && total > 0 {
			return cpuTimes{idle, total}, true
		}
	}
}
func scanProcMeminfoBytes(raw []byte) (memTotalBytes, memAvailBytes uint64) {
	for sc := (procLineScanner{data: raw}); ; {
		line, more := sc.nextLine()
		if !more {
			return
		}
		key, pos := nextTokenBytes(line, 0)
		if len(key) < 8 || key[0] != 'M' {
			continue
		}
		if valTok, _ := nextTokenBytes(line, pos); len(valTok) > 0 {
			if v, ok := parseUint64Bytes(valTok); ok {
				if bytes.Equal(key, []byte("MemTotal:")) {
					memTotalBytes = v * 1024
				} else if bytes.Equal(key, []byte("MemAvailable:")) {
					memAvailBytes = v * 1024
				}
				if memTotalBytes > 0 && memAvailBytes > 0 {
					return
				}
			}
		}
	}
}

type parsedConntrackFlow struct {
	proto                              uint8
	src, dst                           netip.Addr
	sport, dport                       uint16
	inBytes, outBytes                  uint64
	accounting, established, unreplied bool
}

func parseAddrBytes(b []byte) (netip.Addr, bool) {
	if bytes.IndexByte(b, ':') < 0 {
		var oct [4]byte
		idx, val, digits := 0, uint32(0), 0
		for _, c := range b {
			if c == '.' {
				if digits == 0 || val > 255 || idx >= 3 {
					return netip.Addr{}, false
				}
				oct[idx], val, digits = byte(val), 0, 0
				idx++
				continue
			}
			if c < '0' || c > '9' {
				return netip.Addr{}, false
			}
			if val = val*10 + uint32(c-'0'); val > 255 {
				return netip.Addr{}, false
			}
			digits++
		}
		if idx != 3 || digits == 0 {
			return netip.Addr{}, false
		}
		oct[3] = byte(val)
		return netip.AddrFrom4(oct), true
	}
	addr, err := netip.ParseAddr(string(b))
	return addr.Unmap(), err == nil
}
func scanConntrackLineBytes(line []byte) (parsedConntrackFlow, bool) {
	var f parsedConntrackFlow
	var bc uint8
	var haveTuple bool
	n := len(line)
	for pos := 0; pos < n; {
		for pos < n && (line[pos] == ' ' || line[pos] == '\t') {
			pos++
		}
		if pos >= n {
			break
		}
		start := pos
		for pos < n && line[pos] != ' ' && line[pos] != '\t' {
			pos++
		}
		tok := line[start:pos]
		switch tok[0] {
		case 't':
			if f.proto == 0 && len(tok) == 3 && tok[1] == 'c' && tok[2] == 'p' {
				f.proto = 6
			}
		case 'u':
			if f.proto == 0 && len(tok) == 3 && tok[1] == 'd' && tok[2] == 'p' {
				f.proto = 17
			}
		case 'E':
			if len(tok) == 11 && string(tok) == "ESTABLISHED" {
				f.established = true
			}
		case '[':
			if len(tok) == 11 && string(tok) == "[UNREPLIED]" {
				f.unreplied = true
			}
		case 's':
			if !haveTuple {
				if !f.src.IsValid() && len(tok) > 4 && string(tok[:4]) == "src=" {
					f.src, _ = parseAddrBytes(tok[4:])
				} else if f.dst.IsValid() && f.sport == 0 && len(tok) > 6 && string(tok[:6]) == "sport=" {
					if v, ok := parseUint64Bytes(tok[6:]); ok && v <= 65535 {
						f.sport = uint16(v)
					}
				}
			}
		case 'd':
			if !haveTuple {
				if f.src.IsValid() && !f.dst.IsValid() && len(tok) > 4 && string(tok[:4]) == "dst=" {
					f.dst, _ = parseAddrBytes(tok[4:])
				} else if f.sport != 0 && f.dport == 0 && len(tok) > 6 && string(tok[:6]) == "dport=" {
					if v, ok := parseUint64Bytes(tok[6:]); ok && v <= 65535 {
						f.dport, haveTuple = uint16(v), true
					}
				}
			}
		case 'b':
			if len(tok) > 6 && string(tok[:6]) == "bytes=" {
				if v, ok := parseUint64Bytes(tok[6:]); ok {
					if bc == 0 {
						f.inBytes = v
					} else if bc == 1 {
						f.outBytes = v
					}
					bc++
				}
			}
		}
	}
	f.accounting = bc == 2
	return f, f.proto != 0 && haveTuple && f.src.IsValid() && f.dst.IsValid() && f.dport > 0
}

// Host Info, Public IPs & Log Maintenance.
func signalChan(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}
func logRateLimited(key string, interval time.Duration, format string, args ...any) {
	if shouldLogAgentReport(key, interval) {
		logf(format, args...)
	}
}
func filterListenPortLines(text, portText string) string {
	var matched []string
	for _, l := range strings.Split(text, "\n") {
		for off, needle := 0, ":"+portText; ; {
			idx := strings.Index(l[off:], needle)
			if idx < 0 {
				break
			}
			end := off + idx + len(needle)
			if end >= len(l) || l[end] < '0' || l[end] > '9' {
				matched = append(matched, strings.TrimSpace(l))
				break
			}
			off = end
		}
	}
	return strings.Join(matched, "\n")
}
func listenPortOwnerSummary(port int) string {
	if port <= 0 {
		return ""
	}
	pt := strconv.Itoa(port)
	for _, p := range []struct {
		name   string
		args   []string
		filter bool
	}{{"ss", []string{"-ltnup"}, true}, {"lsof", []string{"-nP", "-iTCP:" + pt, "-sTCP:LISTEN"}, false}, {"lsof", []string{"-nP", "-iUDP:" + pt}, false}, {"fuser", []string{"-v", "-n", "tcp", pt}, false}, {"fuser", []string{"-v", "-n", "udp", pt}, false}} {
		if _, err := exec.LookPath(p.name); err != nil {
			continue
		}
		out, _ := commandCombinedOutputWithTimeout(3*time.Second, p.name, p.args...)
		text := strings.TrimSpace(string(out))
		if p.filter && text != "" {
			text = filterListenPortLines(text, pt)
		}
		if text != "" {
			return compactLogOutput(p.name + " " + strings.Join(p.args, " ") + ": " + text)
		}
	}
	return ""
}
func compactLogOutput(text string) string {
	var parts []string
	for _, line := range strings.Split(strings.ReplaceAll(strings.TrimSpace(text), "\r\n", "\n"), "\n") {
		if line = strings.Join(strings.Fields(line), " "); line != "" {
			parts = append(parts, line)
		}
	}
	c := strings.Join(parts, " | ")
	return mapBool(len(c) > 900, c[:min(len(c), 900)]+"...", c)
}
func compactLogField(value string, limit int) string {
	c := strings.Join(strings.Fields(strings.TrimSpace(strings.Map(func(r rune) rune { return mapBool(r < 0x20 || r == 0x7f, ' ', r) }, value))), " ")
	if c == "" {
		return "-"
	}
	return mapBool(limit > 0 && len(c) > limit, c[:min(len(c), max(limit, 0))]+"...", c)
}

const osInfoCacheTTL = 10 * time.Minute

var osInfoCache struct {
	mu        sync.Mutex
	value     string
	expiresAt time.Time
}

func osInfoWith(now time.Time, readFile func(string) ([]byte, error)) string {
	osInfoCache.mu.Lock()
	if osInfoCache.value != "" && now.Before(osInfoCache.expiresAt) {
		val := osInfoCache.value
		osInfoCache.mu.Unlock()
		return val
	}
	osInfoCache.mu.Unlock()

	val := runtime.GOOS + "/" + runtime.GOARCH
	if b, err := readFile("/etc/os-release"); err == nil {
		for sc := (procLineScanner{data: b}); ; {
			line, more := sc.nextLine()
			if !more {
				break
			}
			if bytes.HasPrefix(line, []byte("PRETTY_NAME=")) {
				val = strings.Trim(string(line[len("PRETTY_NAME="):]), `"`)
				break
			}
		}
	}
	osInfoCache.mu.Lock()
	osInfoCache.value = val
	osInfoCache.expiresAt = now.Add(osInfoCacheTTL)
	osInfoCache.mu.Unlock()
	return val
}

func osInfo() string {
	return osInfoWith(time.Now(), os.ReadFile)
}
func publicIPs() (string, string) {
	publicIPMu.Lock()
	ipv4, ipv6 := publicIPv4Cache, publicIPv6Cache
	if !agentShuttingDown.Load() && !agentSuperseded.Load() && (publicIPCheckedAt.IsZero() || time.Since(publicIPCheckedAt) >= time.Minute) && !publicIPRefreshRunning {
		publicIPRefreshRunning = true
		go func() {
			localV4, localV6, localErr := localPublicAddresses()
			v4Ch, v6Ch := make(chan string, 1), make(chan string, 1)
			go func() {
				v4Ch <- fetchPublicIP([]string{"https://api.ipify.org", "https://ipv4.icanhazip.com", "https://v4.ident.me"}, false)
			}()
			go func() {
				if len(localV6) > 0 && localV6[0] != "" {
					v6Ch <- localV6[0]
				} else {
					v6Ch <- fetchPublicIP([]string{"https://api6.ipify.org", "https://ipv6.icanhazip.com", "https://v6.ident.me"}, true)
				}
			}()
			v4, v6, changed := <-v4Ch, <-v6Ch, false
			withLock(&publicIPMu, func() {
				prevV4, prevV6, prevV4A, prevV6A := publicIPv4Cache, publicIPv6Cache, publicIPv4AddressesCache, publicIPv6AddressesCache
				doIf(v4 != "", func() { publicIPv4Cache = v4 })
				doIf(v6 != "", func() { publicIPv6Cache = v6 })
				publicIPCheckedAt = time.Now()
				nV4 := canonicalPublicAddresses(append(slices.Clone(mapBool(localErr == nil, localV4, prevV4A)), publicIPv4Cache), false)
				nV6 := canonicalPublicAddresses(append(slices.Clone(mapBool(localErr == nil, localV6, prevV6A)), publicIPv6Cache), true)
				publicIPv4AddressesCache, publicIPv6AddressesCache, publicIPRefreshRunning = nV4, nV6, false
				changed = publicIPv4Cache != prevV4 || publicIPv6Cache != prevV6 || !slices.Equal(prevV4A, nV4) || !slices.Equal(prevV6A, nV6)
			})
			doIf(changed, func() { logf("[HostAddress] public IP change detected; requesting refresh"); wakeHeartbeat() })
		}()
	}
	publicIPMu.Unlock()
	return ipv4, ipv6
}
func fetchPublicIP(urls []string, expectIPv6 bool) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	results := make(chan string, len(urls))
	for _, u := range urls {
		go func(target string) {
			ip := ""
			if req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil); err == nil {
				if res, err := agentPublicHTTPClient.Do(req); err == nil {
					body, _ := io.ReadAll(io.LimitReader(res.Body, 128))
					_ = res.Body.Close()
					if p := net.ParseIP(strings.TrimSpace(string(body))); res.StatusCode < 300 && p != nil && (p.To4() == nil) == expectIPv6 {
						ip = mapBool(expectIPv6, p, p.To4()).String()
					}
				}
			}
			results <- ip
		}(u)
	}
	for range urls {
		select {
		case ip := <-results:
			if ip != "" {
				cancel()
				return ip
			}
		case <-ctx.Done():
			return ""
		}
	}
	return ""
}
func publicIPv6Literal(value string) string {
	ip := net.ParseIP(strings.Trim(strings.TrimSpace(value), "[]"))
	if ip == nil || ip.To4() != nil || !ip.IsGlobalUnicast() || (ip.To16() != nil && ip.To16()[0]&0xfe == 0xfc) {
		return ""
	}
	return ip.String()
}
func readMemTotalAvail() (total, avail uint64) {
	b, _ := os.ReadFile("/proc/meminfo")
	return scanProcMeminfoBytes(b)
}
func readMeminfo() map[string]uint64 {
	total, avail := readMemTotalAvail()
	return map[string]uint64{"MemTotal": total, "MemAvailable": avail}
}
func memTotalFrom(m map[string]uint64) uint64 { return m["MemTotal"] }
func memTotal() uint64 {
	total, _ := readMemTotalAvail()
	return total
}
func memUsedFrom(m map[string]uint64) uint64 {
	return mapBool(m["MemTotal"] > m["MemAvailable"], m["MemTotal"]-m["MemAvailable"], uint64(0))
}
func usagePercent(used, total uint64) int { return mapBool(total == 0, 0, int(used*100/max(total, 1))) }
func uptime() int64 {
	b, _ := os.ReadFile("/proc/uptime")
	tok, _ := nextTokenBytes(b, 0)
	if dot := bytes.IndexByte(tok, '.'); dot >= 0 {
		tok = tok[:dot]
	}
	v, _ := parseUint64Bytes(tok)
	return int64(v)
}
func readAgentBootID() string {
	raw, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(raw))
}
func cpuInfo() string {
	model, cores := "", runtime.NumCPU()
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for sc := (procLineScanner{data: b}); ; {
			line, more := sc.nextLine()
			if !more {
				break
			}
			if bytes.HasPrefix(line, []byte("model name")) {
				if idx := bytes.IndexByte(line, ':'); idx >= 0 {
					model = strings.TrimSpace(string(line[idx+1:]))
				}
				break
			}
		}
	}
	if model == "" {
		model = "Unknown CPU"
	}
	return mapBool(cores <= 0, model, fmt.Sprintf("%s %d Virtual %s", model, cores, mapBool(cores == 1, "Core", "Cores")))
}
func cpuUsage() int {
	read := func() (cpuTimes, bool) {
		b, err := os.ReadFile("/proc/stat")
		if err != nil {
			return cpuTimes{}, false
		}
		return scanProcStatCPUBytes(b)
	}
	cur, ok := read()
	if !ok {
		b, _ := os.ReadFile("/proc/loadavg")
		tok, _ := nextTokenBytes(b, 0)
		v, _ := strconv.ParseFloat(string(tok), 64)
		return min(max(int((v/float64(max(runtime.NumCPU(), 1)))*100+0.5), 0), 100)
	}
	ready, prev := false, cpuTimes{}
	withLock(&cpuUsageMu, func() {
		ready = previousCPUReady
		doIf(!ready, func() { previousCPUTimes, previousCPUReady = cur, true })
	})
	if !ready {
		time.Sleep(200 * time.Millisecond)
		if next, ok := read(); ok {
			cur = next
		}
	}
	withLock(&cpuUsageMu, func() { prev, previousCPUTimes, previousCPUReady = previousCPUTimes, cur, true })
	if cur.Total <= prev.Total {
		return 0
	}
	totD, idleD := cur.Total-prev.Total, mapBool(cur.Idle > prev.Idle, cur.Idle-prev.Idle, uint64(0))
	return mapBool(idleD >= totD, 0, min(max(int(((totD-idleD)*100+totD/2)/totD), 0), 100))
}
func netInOutBytes() (uint64, uint64) {
	b, _ := os.ReadFile("/proc/net/dev")
	return scanProcNetDevInOutBytes(b)
}
func netBytes(idx int) uint64 {
	rx, tx := netInOutBytes()
	if idx == 0 {
		return rx
	}
	return tx
}
func shouldLogAgentReport(key string, interval time.Duration) bool {
	now := time.Now()
	agentReportLogMu.Lock()
	defer agentReportLogMu.Unlock()
	pruneTimeMapLocked(agentReportLogAt, now, 24*time.Hour, 2048)
	if last := agentReportLogAt[key]; !last.IsZero() && now.Sub(last) < interval {
		return false
	}
	agentReportLogAt[key] = now
	return true
}
func isEnvTruthy(v string) bool {
	return slices.Contains([]string{"1", "true", "yes", "on"}, strings.ToLower(strings.TrimSpace(v)))
}
func logVerbosef(format string, args ...any) {
	doIf(agentVerboseLogs, func() { logf(format, args...) })
}
func agentLogDayStart(now time.Time) time.Time {
	return time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
}
func runAgentLogMaintenanceLoop() {
	tk := time.NewTicker(10 * time.Second)
	defer tk.Stop()
	for !agentShuttingDown.Load() && !agentSuperseded.Load() {
		<-tk.C
		if agentShuttingDown.Load() || agentSuperseded.Load() {
			return
		}
		pruneAgentLocalLogs()
	}
}
func startAgentLogMaintenance() {
	agentLogMaintenanceOnce.Do(func() {
		pruneAgentLocalLogs()
		go runAgentLogMaintenanceLoop()
	})
}
func pruneAgentRuntimeData()           { pruneAgentLocalLogs(); pruneAgentMemoryCaches() }
func pruneAgentLocalLogs()             { withLock(&agentLogMu, pruneAgentLocalLogsLocked) }
func fatal(format string, args ...any) { logf(format, args...); os.Exit(1) }
func rotateAgentLogFile(primary string, now time.Time) error {
	fi, err := os.Stat(primary)
	if err != nil || !fi.Mode().IsRegular() || !agentLogDayStart(fi.ModTime().In(now.Location())).Before(agentLogDayStart(now)) {
		return mapBool(os.IsNotExist(err), error(nil), err)
	}
	ext := filepath.Ext(primary)
	arc := strings.TrimSuffix(primary, ext) + "." + fi.ModTime().In(now.Location()).Format("2006-01-02") + ext
	if _, err := os.Stat(arc); os.IsNotExist(err) {
		return os.Rename(primary, arc)
	}
	in, err := os.Open(primary)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(arc, os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		_ = in.Close()
		return err
	}
	_, copyErr := io.CopyBuffer(out, in, make([]byte, 32<<10))
	closeOutErr := out.Close()
	_ = in.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeOutErr != nil {
		return closeOutErr
	}
	return os.Remove(primary)
}
func logf(format string, args ...any) {
	now := time.Now()
	line := now.Format(time.RFC3339) + " " + fmt.Sprintf(format, args...) + "\n"
	_, _ = os.Stdout.WriteString(line)
	if agentShuttingDown.Load() || atomic.LoadInt32(&uninstallStarted) != 0 {
		return
	}
	withLock(&agentLogMu, func() {
		if os.MkdirAll(filepath.Dir(agentLogPath), 0755) == nil && rotateAgentLogFile(agentLogPath, now) == nil {
			if f, err := os.OpenFile(agentLogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644); err == nil {
				_, _ = f.WriteString(line)
				fi, _ := f.Stat()
				_ = f.Close()
				doIf(fi != nil && fi.Size() > 8<<20, func() { trimLogFileTail(agentLogPath, 4<<20) })
			}
		}
		pruneAgentLocalLogsLocked()
	})
}
func pruneAgentLocalLogsLocked() {
	now := time.Now()
	chkSz, chkRet := agentLogSizePrunedAt.IsZero() || now.Sub(agentLogSizePrunedAt) >= 10*time.Second, agentLogRetentionPrunedAt.IsZero() || now.Sub(agentLogRetentionPrunedAt) >= time.Hour
	if !chkSz && !chkRet {
		return
	}
	_ = rotateAgentLogFile(agentLogPath, now)
	doIf(chkSz, func() { agentLogSizePrunedAt = now })
	doIf(chkRet, func() { agentLogRetentionPrunedAt = now })
	paths, _ := filepath.Glob(filepath.Join(agentLogDir, "*.log"))
	doIf(len(paths) == 0, func() { paths = []string{agentLogPath} })
	retStart, cutoff72, cleanPrimary, ext := agentLogDayStart(now).AddDate(0, 0, -2), now.Add(-72*time.Hour), filepath.Clean(agentLogPath), filepath.Ext(agentLogPath)
	pfx := strings.TrimSuffix(filepath.Base(agentLogPath), ext) + "."
	type uf struct {
		path string
		size int64
	}
	var files []uf
	var total int64
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if dStr, ok := cutAffix(filepath.Base(p), pfx, ext); ok {
			if t, err := time.ParseInLocation("2006-01-02", dStr, now.Location()); err == nil && t.Before(retStart) {
				_ = os.Remove(p)
				continue
			}
		}
		modified := false
		if fi.Size() > 8<<20 {
			trimLogFileTail(p, 4<<20)
			modified = true
		}
		if chkRet && fi.ModTime().Before(cutoff72) {
			_ = os.Truncate(p, 0)
			modified = true
		}
		if modified {
			fi, err = os.Stat(p)
			if err != nil || !fi.Mode().IsRegular() {
				continue
			}
		}
		files, total = append(files, uf{p, fi.Size()}), total+fi.Size()
	}
	if total <= 64<<20 {
		return
	}
	slices.SortFunc(files, func(a, b uf) int {
		ap, bp := filepath.Clean(a.path) == cleanPrimary, filepath.Clean(b.path) == cleanPrimary
		return mapBool(ap != bp, mapBool(!ap, -1, 1), cmp.Compare(b.size, a.size))
	})
	for _, f := range files {
		if total <= 48<<20 {
			return
		}
		if filepath.Clean(f.path) == cleanPrimary {
			trimLogFileTail(f.path, 256<<10)
		} else {
			_ = os.Truncate(f.path, 0)
		}
		if fi, err := os.Stat(f.path); err == nil {
			total -= f.size - fi.Size()
		}
	}
}
func trimLogFileTail(path string, keepBytes int64) {
	if keepBytes <= 0 {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	var data []byte
	if fi, err := f.Stat(); err == nil && !fi.IsDir() && fi.Size() > keepBytes {
		buf := make([]byte, int(keepBytes))
		if n, err := f.ReadAt(buf, fi.Size()-keepBytes); err == nil || err == io.EOF {
			data = buf[:n]
			if idx := bytes.IndexByte(data, '\n'); idx >= 0 && idx+1 < len(data) {
				data = data[idx+1:]
			}
		}
	}
	_ = f.Close()
	if data != nil {
		// Preserve inode in-place so redirected stderr FDs (2>>...-stderr.log) keep writing to the visible file.
		_ = os.WriteFile(path, data, 0644)
	}
}
func pruneAgentMemoryCaches() {
	now := time.Now()
	nowNano := now.UnixNano()
	last := agentMemoryPrunedAt.Load()
	if last > 0 && nowNano-last < int64(time.Hour) {
		return
	}
	if !agentMemoryPrunedAt.CompareAndSwap(last, nowNano) {
		return
	}
	withLock(&agentReportLogMu, func() { pruneTimeMapLocked(agentReportLogAt, now, 24*time.Hour, 2048) })
	withLock(&actionEpochMu, func() {
		maps.DeleteFunc(latestActionIssuedAt, func(k string, v int64) bool {
			at := mapBool(v > 1_000_000_000_000, time.UnixMilli(v), mapBool(v > 0, time.Unix(v, 0), time.Time{}))
			old := at.IsZero() || now.Sub(at) > 24*time.Hour
			doIf(old, func() { delete(latestActionConfigRevision, k) })
			return old
		})
	})
	withLock(&runtimeActionMu, func() {
		maps.DeleteFunc(runtimeActionCache, func(_ string, st runtimeActionState) bool {
			return st.CheckedAt.IsZero() || now.Sub(st.CheckedAt) > 24*time.Hour
		})
	})
	withLock(&actionStatusReportsMu, func() {
		maps.DeleteFunc(actionStatusLatestIssued, func(k string, v int64) bool {
			if actionStatusReports[k].key != "" {
				return false
			}
			at := mapBool(v > 1_000_000_000_000, time.UnixMilli(v), mapBool(v > 0, time.Unix(v, 0), time.Time{}))
			return at.IsZero() || now.Sub(at) > 24*time.Hour
		})
	})
}
func pruneTimeMapLocked(values map[string]time.Time, now time.Time, maxAge time.Duration, maxKeys int) {
	maps.DeleteFunc(values, func(_ string, at time.Time) bool { return at.IsZero() || now.Sub(at) > maxAge })
	if maxKeys <= 0 || len(values) <= maxKeys {
		return
	}
	keys := slices.Collect(maps.Keys(values))
	slices.SortFunc(keys, func(a, b string) int { return values[a].Compare(values[b]) })
	each(keys[:len(keys)-maxKeys], func(k string) { delete(values, k) })
}
