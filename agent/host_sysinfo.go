package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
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

func nextTokenBytes(b []byte, pos int) ([]byte, int) {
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
		if colon < 0 || string(bytes.TrimSpace(line[:colon])) == "lo" {
			continue
		}
		for rest, pos, f := line[colon+1:], 0, 0; f <= 8; f++ {
			tok, np := nextTokenBytes(rest, pos)
			if len(tok) == 0 {
				break
			}
			pos = np
			if f == 0 {
				v, _ := parseUint64Bytes(tok)
				rx += v
			} else if f == 8 {
				v, _ := parseUint64Bytes(tok)
				tx += v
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
		if tok, pos := nextTokenBytes(line, 0); string(tok) == "cpu" {
			var total, idle uint64
			n := 0
			for t, next := nextTokenBytes(line, pos); len(t) > 0; t, next = nextTokenBytes(line, next) {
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
				if string(key) == "MemTotal:" {
					memTotalBytes = v * 1024
				} else if string(key) == "MemAvailable:" {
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
			} else if c < '0' || c > '9' {
				return netip.Addr{}, false
			} else if val = val*10 + uint32(c-'0'); val > 255 {
				return netip.Addr{}, false
			} else {
				digits++
			}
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
	return scanConntrackLineFiltered(line, nil, true)
}

func scanConntrackLineFiltered(line []byte, portMask *[65536]uint8, needBytes bool) (parsedConntrackFlow, bool) {
	var f parsedConntrackFlow
	var bc uint8
	var haveTuple bool
	var srcTok, dstTok []byte
	for pos, n := 0, len(line); pos < n; {
		tok, next := nextTokenBytes(line, pos)
		if len(tok) == 0 {
			break
		}
		pos = next
		switch tok[0] {
		case 't':
			if f.proto == 0 && string(tok) == "tcp" {
				f.proto = 6
			}
		case 'u':
			if f.proto == 0 && string(tok) == "udp" {
				f.proto = 17
			}
		case 'E':
			if string(tok) == "ESTABLISHED" {
				f.established = true
			}
		case '[':
			if string(tok) == "[UNREPLIED]" {
				f.unreplied = true
			}
		case 's':
			if !haveTuple {
				if len(srcTok) == 0 && len(tok) > 4 && string(tok[:4]) == "src=" {
					srcTok = tok[4:]
				} else if len(dstTok) > 0 && f.sport == 0 && len(tok) > 6 && string(tok[:6]) == "sport=" {
					if v, ok := parseUint64Bytes(tok[6:]); ok && v <= 65535 {
						f.sport = uint16(v)
					}
				}
			}
		case 'd':
			if !haveTuple {
				if len(srcTok) > 0 && len(dstTok) == 0 && len(tok) > 4 && string(tok[:4]) == "dst=" {
					dstTok = tok[4:]
				} else if f.sport != 0 && f.dport == 0 && len(tok) > 6 && string(tok[:6]) == "dport=" {
					if v, ok := parseUint64Bytes(tok[6:]); ok && v <= 65535 {
						f.dport, haveTuple = uint16(v), true
						if f.proto == 0 || f.dport == 0 {
							return parsedConntrackFlow{}, false
						}
						if portMask != nil {
							var pbit uint8 = 1
							if f.proto == 17 {
								pbit = 2
							}
							if portMask[f.dport]&pbit == 0 {
								return parsedConntrackFlow{}, false
							}
						}
						if !needBytes {
							pos = n
						}
					}
				}
			}
		case 'b':
			if needBytes && len(tok) > 6 && string(tok[:6]) == "bytes=" {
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
	if f.proto == 0 || !haveTuple || f.dport == 0 || len(srcTok) == 0 || len(dstTok) == 0 {
		return parsedConntrackFlow{}, false
	}
	var ok1, ok2 bool
	if f.src, ok1 = parseAddrBytes(srcTok); !ok1 {
		return parsedConntrackFlow{}, false
	}
	if f.dst, ok2 = parseAddrBytes(dstTok); !ok2 {
		return parsedConntrackFlow{}, false
	}
	f.accounting = bc == 2
	return f, true
}

// Host Info, Public IPs & Bounded Log Maintenance.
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
	needle := ":" + portText
	for l := range strings.SplitSeq(text, "\n") {
		for off := 0; ; {
			idx := strings.Index(l[off:], needle)
			if idx < 0 {
				break
			}
			if end := off + idx + len(needle); end >= len(l) || l[end] < '0' || l[end] > '9' {
				matched = append(matched, strings.TrimSpace(l))
				break
			} else {
				off = end
			}
		}
	}
	return strings.Join(matched, "\n")
}

func compactLogOutput(text string) string {
	var parts []string
	for line := range strings.SplitSeq(strings.ReplaceAll(strings.TrimSpace(text), "\r\n", "\n"), "\n") {
		if line = strings.Join(strings.Fields(line), " "); line != "" {
			parts = append(parts, line)
		}
	}
	c := strings.Join(parts, " | ")
	if len(c) > 900 {
		return c[:900] + "..."
	}
	return c
}

func compactLogField(value string, limit int) string {
	c := strings.Join(strings.Fields(strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, value))), " ")
	if c == "" {
		return "-"
	}
	if limit > 0 && len(c) > limit {
		return c[:limit] + "..."
	}
	return c
}

func osInfo() string {
	for sc := (procLineScanner{data: readBytes("/etc/os-release")}); ; {
		line, more := sc.nextLine()
		if !more {
			return runtime.GOOS + "/" + runtime.GOARCH
		}
		if v, ok := bytes.CutPrefix(line, []byte("PRETTY_NAME=")); ok {
			return strings.Trim(string(v), `"`)
		}
	}
}

func publicIPs() (string, string) {
	publicIPRt.mu.Lock()
	ipv4, ipv6 := publicIPRt.v4, publicIPRt.v6
	if !agentShuttingDown.Load() && !agentSuperseded.Load() && (publicIPRt.checkedAt.IsZero() || time.Since(publicIPRt.checkedAt) >= time.Minute) && !publicIPRt.refreshRunning {
		publicIPRt.refreshRunning = true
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
			v4, v6 := <-v4Ch, <-v6Ch
			publicIPRt.mu.Lock()
			prevV4, prevV6, prevV4A, prevV6A := publicIPRt.v4, publicIPRt.v6, publicIPRt.v4Addrs, publicIPRt.v6Addrs
			if v4 != "" {
				publicIPRt.v4 = v4
			}
			if v6 != "" {
				publicIPRt.v6 = v6
			}
			publicIPRt.checkedAt = time.Now()
			baseV4, baseV6 := prevV4A, prevV6A
			if localErr == nil {
				baseV4, baseV6 = localV4, localV6
			}
			nV4 := canonicalPublicAddresses(append(slices.Clone(baseV4), publicIPRt.v4), false)
			nV6 := canonicalPublicAddresses(append(slices.Clone(baseV6), publicIPRt.v6), true)
			publicIPRt.v4Addrs, publicIPRt.v6Addrs, publicIPRt.refreshRunning = nV4, nV6, false
			changed := publicIPRt.v4 != prevV4 || publicIPRt.v6 != prevV6 || !slices.Equal(prevV4A, nV4) || !slices.Equal(prevV6A, nV6)
			publicIPRt.mu.Unlock()
			if changed {
				logf("[HostAddress] public IP change detected; requesting refresh")
				wakeHeartbeat()
			}
		}()
	}
	publicIPRt.mu.Unlock()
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
				if res, err := agentHTTP.public.Do(req); err == nil {
					body, _ := io.ReadAll(io.LimitReader(res.Body, 128))
					_ = res.Body.Close()
					if p := net.ParseIP(strings.TrimSpace(string(body))); res.StatusCode < 300 && p != nil && (p.To4() == nil) == expectIPv6 {
						ip = p.String()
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

func readMemTotalAvail() (uint64, uint64) { return scanProcMeminfoBytes(readBytes("/proc/meminfo")) }
func memTotal() uint64                    { t, _ := readMemTotalAvail(); return t }
func netInOutBytes() (uint64, uint64)     { return scanProcNetDevInOutBytes(readBytes("/proc/net/dev")) }
func readAgentBootID() string {
	return strings.TrimSpace(string(readBytes("/proc/sys/kernel/random/boot_id")))
}
func usagePercent(used, total uint64) int {
	if total == 0 {
		return 0
	}
	return int(used * 100 / total)
}

func uptime() int64 {
	tok, _ := nextTokenBytes(readBytes("/proc/uptime"), 0)
	if dot := bytes.IndexByte(tok, '.'); dot >= 0 {
		tok = tok[:dot]
	}
	v, _ := parseUint64Bytes(tok)
	return int64(v)
}

func cpuInfo() string {
	model, cores := "Unknown CPU", runtime.NumCPU()
	for sc := (procLineScanner{data: readBytes("/proc/cpuinfo")}); ; {
		line, more := sc.nextLine()
		if !more {
			break
		}
		if bytes.HasPrefix(line, []byte("model name")) {
			if _, after, ok := bytes.Cut(line, []byte(":")); ok && len(bytes.TrimSpace(after)) > 0 {
				model = string(bytes.TrimSpace(after))
			}
			break
		}
	}
	if cores <= 0 {
		return model
	}
	unit := "Cores"
	if cores == 1 {
		unit = "Core"
	}
	return fmt.Sprintf("%s %d Virtual %s", model, cores, unit)
}

func cpuUsage() int {
	cur, ok := scanProcStatCPUBytes(readBytes("/proc/stat"))
	if !ok {
		tok, _ := nextTokenBytes(readBytes("/proc/loadavg"), 0)
		v, _ := strconv.ParseFloat(string(tok), 64)
		return min(max(int((v/float64(max(runtime.NumCPU(), 1)))*100+0.5), 0), 100)
	}
	cpuUsageRt.mu.Lock()
	ready := cpuUsageRt.ready
	if !ready {
		cpuUsageRt.previous, cpuUsageRt.ready = cur, true
	}
	cpuUsageRt.mu.Unlock()
	if !ready {
		time.Sleep(200 * time.Millisecond)
		if next, ok := scanProcStatCPUBytes(readBytes("/proc/stat")); ok {
			cur = next
		}
	}
	cpuUsageRt.mu.Lock()
	prev := cpuUsageRt.previous
	cpuUsageRt.previous, cpuUsageRt.ready = cur, true
	cpuUsageRt.mu.Unlock()
	if cur.Total <= prev.Total || cur.Idle-prev.Idle >= cur.Total-prev.Total {
		return 0
	}
	totD := cur.Total - prev.Total
	var idleD uint64
	if cur.Idle > prev.Idle {
		idleD = cur.Idle - prev.Idle
	}
	return min(max(int(((totD-idleD)*100+totD/2)/totD), 0), 100)
}

func shouldLogAgentReport(key string, interval time.Duration) bool {
	now := time.Now()
	agentReportLogRt.mu.Lock()
	defer agentReportLogRt.mu.Unlock()
	pruneTimeMapLocked(agentReportLogRt.at, now, 24*time.Hour, 2048)
	if last := agentReportLogRt.at[key]; !last.IsZero() && now.Sub(last) < interval {
		return false
	}
	agentReportLogRt.at[key] = now
	return true
}

func fatal(f string, a ...any) {
	logf(f, a...)
	os.Exit(1)
}

func logf(format string, args ...any) {
	line := time.Now().Format(time.RFC3339) + " " + fmt.Sprintf(format, args...) + "\n"
	_, _ = os.Stdout.WriteString(line)
	if agentShuttingDown.Load() || atomic.LoadInt32(&upgradeRt.uninstallStarted) != 0 {
		return
	}
	agentLogMu.Lock()
	defer agentLogMu.Unlock()
	if os.MkdirAll(filepath.Dir(agentLogPath), 0755) != nil {
		return
	}
	if f, err := os.OpenFile(agentLogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644); err == nil {
		_, _ = f.WriteString(line)
		fi, _ := f.Stat()
		_ = f.Close()
		if fi != nil && fi.Size() > 8<<20 {
			if rf, err := os.Open(agentLogPath); err == nil {
				buf := make([]byte, 4<<20)
				n, rerr := rf.ReadAt(buf, fi.Size()-4<<20)
				_ = rf.Close()
				if rerr == nil || rerr == io.EOF {
					data := buf[:n]
					if idx := bytes.IndexByte(data, '\n'); idx >= 0 && idx+1 < len(data) {
						data = data[idx+1:]
					}
					_ = os.WriteFile(agentLogPath, data, 0644)
				}
			}
		}
	}
}

func unixEpochTime(v int64) time.Time {
	if v > 1_000_000_000_000 {
		return time.UnixMilli(v)
	}
	if v > 0 {
		return time.Unix(v, 0)
	}
	return time.Time{}
}

func pruneAgentMemoryCaches() {
	now := time.Now()
	nowNano := now.UnixNano()
	if last := agentMemoryPrunedAt.Load(); (last > 0 && nowNano-last < int64(time.Hour)) || !agentMemoryPrunedAt.CompareAndSwap(last, nowNano) {
		return
	}
	agentReportLogRt.mu.Lock()
	pruneTimeMapLocked(agentReportLogRt.at, now, 24*time.Hour, 2048)
	agentReportLogRt.mu.Unlock()
	actionEpochMu.Lock()
	maps.DeleteFunc(latestActionIssuedAt, func(k string, v int64) bool {
		at := unixEpochTime(v)
		old := at.IsZero() || now.Sub(at) > 24*time.Hour
		if old {
			delete(latestActionConfigRevision, k)
		}
		return old
	})
	actionEpochMu.Unlock()
	runtimeActionRt.mu.Lock()
	maps.DeleteFunc(runtimeActionRt.cache, func(_ string, st runtimeActionState) bool {
		return st.CheckedAt.IsZero() || now.Sub(st.CheckedAt) > 24*time.Hour
	})
	runtimeActionRt.mu.Unlock()
	hbRt.statusMu.Lock()
	maps.DeleteFunc(hbRt.statusLatest, func(k string, v int64) bool {
		at := unixEpochTime(v)
		return hbRt.statusReports[k].key == "" && (at.IsZero() || now.Sub(at) > 24*time.Hour)
	})
	hbRt.statusMu.Unlock()
}

func evictOldestMapEntries[K comparable, V any](m map[K]V, maxKeys, dropCount int, order func(a, b V) int) {
	if len(m) < maxKeys || dropCount <= 0 {
		return
	}
	keys := slices.Collect(maps.Keys(m))
	slices.SortFunc(keys, func(a, b K) int { return order(m[a], m[b]) })
	for _, k := range keys[:min(dropCount, len(keys))] {
		delete(m, k)
	}
}

func pruneTimeMapLocked(values map[string]time.Time, now time.Time, maxAge time.Duration, maxKeys int) {
	maps.DeleteFunc(values, func(_ string, at time.Time) bool { return at.IsZero() || now.Sub(at) > maxAge })
	if maxKeys > 0 && len(values) > maxKeys {
		evictOldestMapEntries(values, maxKeys, len(values)-maxKeys, time.Time.Compare)
	}
}
