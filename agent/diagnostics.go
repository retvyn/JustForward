package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	speedSampleInterval  = 100 * time.Millisecond
	speedTCPIdleTimeout  = 20 * time.Second
	speedUDPHeader       = 49
	speedUDPSize         = 1200
	maxLinkSpeedSeenKeys = 1024
	maxLinkSpeedSessions = 64
)

type lookingGlassTask struct {
	TaskID            string   `json:"taskId"`
	Method            string   `json:"method"`
	Target            string   `json:"target"`
	ResolvedAddress   string   `json:"resolvedAddress"`
	ResolvedAddresses []string `json:"resolvedAddresses"`
	Family            int      `json:"family"`
	Port              int      `json:"port"`
	CreatedAt         string   `json:"createdAt"`
}
type lookingGlassResult struct {
	TaskID            string   `json:"taskId"`
	Method            string   `json:"method"`
	Target            string   `json:"target"`
	Port              int      `json:"port,omitempty"`
	ResolvedAddress   string   `json:"resolvedAddress"`
	ResolvedAddresses []string `json:"resolvedAddresses"`
	Output            string   `json:"output"`
	ExitCode          *int     `json:"exitCode"`
	TimedOut          bool     `json:"timedOut"`
	DurationMs        int      `json:"durationMs"`
	StartedAt         string   `json:"startedAt"`
	FinishedAt        string   `json:"finishedAt"`
	Error             string   `json:"error,omitempty"`
}
type iperf3Task struct {
	TaskID    string `json:"taskId"`
	Op        string `json:"op"`
	Port      int    `json:"port"`
	CreatedAt string `json:"createdAt"`
}
type iperf3Result struct {
	TaskID    string `json:"taskId"`
	Op        string `json:"op"`
	Port      int    `json:"port"`
	Status    string `json:"status"`
	Output    string `json:"output"`
	PID       int    `json:"pid,omitempty"`
	StartedAt string `json:"startedAt,omitempty"`
	UpdatedAt string `json:"updatedAt,omitempty"`
	Error     string `json:"error,omitempty"`
}
type iperf3Process struct {
	taskID               string
	port                 int
	cfg                  Config
	cmd                  *exec.Cmd
	startedAt            time.Time
	out                  cappedOutputBuf
	done, exited         chan struct{}
	doneOnce, exitedOnce sync.Once
	lastActivity         atomic.Int64
}
type selfTestJob struct {
	cfg  Config
	test selfTest
}
type linkSpeedComponent struct {
	Kind       string          `json:"kind"`
	Port       int             `json:"port"`
	ListenHost string          `json:"listenHost"`
	Target     string          `json:"target"`
	TLSClient  bool            `json:"tlsClient"`
	ServerName string          `json:"serverName"`
	CertPEM    string          `json:"certPem"`
	KeyPEM     string          `json:"keyPem"`
	Config     json.RawMessage `json:"config"`
}
type linkSpeedTask struct {
	TaskID     string               `json:"taskId"`
	JobID      string               `json:"jobId"`
	Op         string               `json:"op"`
	Token      string               `json:"token"`
	Protocol   string               `json:"protocol"`
	Duration   int                  `json:"duration"`
	RateMbps   float64              `json:"rateMbps"`
	ExpiresAt  int64                `json:"expiresAt"`
	Target     string               `json:"target"`
	Components []linkSpeedComponent `json:"components"`
}
type linkSpeedSession struct {
	ctx             context.Context
	cancel          context.CancelFunc
	mu              sync.Mutex
	closed, running bool
	ports           []int
	fwPorts         []hostFirewallPortSpec
	cleanup         []func()
	evictTimer      *time.Timer
}
type speedSample struct {
	Direction string  `json:"direction"`
	ElapsedMs int64   `json:"elapsedMs"`
	Bytes     uint64  `json:"bytes"`
	Mbps      float64 `json:"mbps"`
}
type speedMeasurement struct {
	Bytes       uint64  `json:"bytes"`
	DurationMs  int64   `json:"durationMs"`
	Mbps        float64 `json:"mbps"`
	PeakMbps    float64 `json:"peakMbps"`
	Packets     uint64  `json:"packets,omitempty"`
	SentPackets uint64  `json:"sentPackets,omitempty"`
	LostPackets uint64  `json:"lostPackets,omitempty"`
	LossPercent float64 `json:"lossPercent,omitempty"`
	JitterMs    float64 `json:"jitterMs,omitempty"`
}
type speedTCPUpdate struct {
	Sample *speedSample      `json:"sample,omitempty"`
	Result *speedMeasurement `json:"result,omitempty"`
}
type speedUDPReply struct {
	Result speedMeasurement `json:"result"`
	Done   bool             `json:"done"`
}
type speedMeter struct {
	start, last      time.Time
	bytes, lastBytes uint64
	peak             float64
	started          bool
	direction        string
	emit             func(speedSample)
}
type speedUDPStats struct {
	mu                                 sync.Mutex
	first, last, lastArrival, sampleAt time.Time
	bytes, packets, sent, sampleBytes  uint64
	seen                               []uint64
	lastSender                         int64
	jitter, peak                       float64
	peer                               string
	started, done                      bool
}
type cappedOutputBuf struct {
	mu          sync.Mutex
	limit, keep int
	text        string
}

func (b *cappedOutputBuf) appendLine(line string) {
	if line = strings.TrimSpace(line); line == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	lim := b.limit
	if lim <= 0 {
		lim = 32000
	}
	if b.keep <= 0 {
		if len(b.text) >= lim {
			return
		}
		if b.text == "" {
			b.text = line
		} else {
			b.text += "\n" + line
		}
		if len(b.text) > lim {
			b.text = b.text[:lim] + "\n... 输出已截断"
		}
		return
	}
	keep := min(b.keep, lim)
	if len(line) > keep {
		line = line[len(line)-keep:]
	}
	if b.text == "" {
		b.text = line
	} else {
		b.text += "\n" + line
	}
	if len(b.text) > lim {
		b.text = "... 输出已截断\n" + b.text[len(b.text)-keep:]
	}
}
func (b *cappedOutputBuf) Write(p []byte) (int, error) {
	withLock(&b.mu, func() {
		if rem := mapBool(b.limit > 0, b.limit, 2000) - len(b.text); rem > 0 {
			b.text += string(p[:min(rem, len(p))])
		}
	})
	return len(p), nil
}
func (b *cappedOutputBuf) string() (s string) {
	withLock(&b.mu, func() { s = strings.TrimSpace(b.text) })
	return s
}

var (
	selfTestQueue                 = make(chan selfTestJob, 256)
	selfTestWorkersOnce           sync.Once
	selfTestInFlightMu            sync.Mutex
	selfTestInFlight              = map[int]bool{}
	selfTestImmediatePullInFlight int32
	linkSpeedSessionsMu           sync.Mutex
	linkSpeedSessions             = map[string]*linkSpeedSession{}
	linkSpeedSeen                 = map[string]time.Time{}
	linkSpeedClosed               bool
)

func postDiagnosticReport(cfg Config, path, errKey string, result any) {
	if err := post(cfg, path, map[string]any{"result": result}, &map[string]any{}); err != nil {
		doIf(isTransientAgentCommError(err), func() { logAgentCommError(errKey, err) })
		doIf(!isTransientAgentCommError(err), func() { logf("%s report failed: %v", errKey, err) })
	}
}
func handleLookingGlassTask(cfg Config, task lookingGlassTask) {
	postDiagnosticReport(cfg, "/api/agent/looking-glass-result", "looking-glass-result", runLookingGlassTask(cfg, task))
}
func handleIperf3Task(cfg Config, task iperf3Task) {
	postDiagnosticReport(cfg, "/api/agent/iperf3-result", "iperf3-result", runIperf3Task(cfg, task))
}
func missingNetworkToolMessage(tool string) string {
	return fmt.Sprintf("Agent 主机缺少 %s 工具，无法执行该网络测试。请安装 %s 后重试。", tool, tool)
}
func scanCmdPipes(cmd *exec.Cmd, onLine func(string), onErr func(error)) (*sync.WaitGroup, error) {
	outP, e1 := cmd.StdoutPipe()
	errP, e2 := cmd.StderrPipe()
	if e1 != nil || e2 != nil {
		if outP != nil {
			_ = outP.Close()
		}
		if errP != nil {
			_ = errP.Close()
		}
		return nil, fmt.Errorf("pipe failed: %v %v", e1, e2)
	}
	if err := cmd.Start(); err != nil {
		_ = outP.Close()
		_ = errP.Close()
		return nil, err
	}
	var wg sync.WaitGroup
	wg.Add(2)
	scan := func(r io.Reader) {
		defer wg.Done()
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 4096), 1024*1024)
		for sc.Scan() {
			onLine(sc.Text())
		}
		doIf(sc.Err() != nil && onErr != nil, func() { onErr(sc.Err()) })
	}
	go scan(outP)
	go scan(errP)
	return &wg, nil
}

// iperf3 & Looking Glass.
func runIperf3Task(cfg Config, task iperf3Task) iperf3Result {
	nowStr := func() string { return time.Now().Format(time.RFC3339Nano) }
	errRes := func(port int, msg string) iperf3Result {
		return iperf3Result{TaskID: task.TaskID, Op: task.Op, Port: port, Status: "error", Output: msg, Error: msg, UpdatedAt: nowStr()}
	}
	port := task.Port
	if port < 0 || port > 65535 {
		return errRes(port, "iperf3 端口必须在 1-65535 之间")
	}
	if task.Op == "stop" {
		var old *iperf3Process
		out := "iperf3 服务端未在运行"
		withLock(&iperf3Mu, func() {
			old, iperf3Server = iperf3Server, nil
			doIf(old != nil, func() { out = old.stopLocked("用户从面板停止 iperf3 服务端") })
		})
		doIf(old != nil, func() { waitSignalOrTimeout(old.exited, 3*time.Second) })
		return iperf3Result{TaskID: task.TaskID, Op: task.Op, Port: port, Status: "stopped", Output: out, UpdatedAt: nowStr()}
	}
	if port == 0 {
		ln, err := net.Listen("tcp", ":0")
		if err != nil {
			return errRes(0, fmt.Sprintf("Agent 无法自动分配 iperf3 监听端口：%v", err))
		}
		port, _ = ln.Addr().(*net.TCPAddr).Port, ln.Close()
	}
	if _, err := exec.LookPath("iperf3"); err != nil {
		return errRes(port, missingNetworkToolMessage("iperf3"))
	}
	iperf3Mu.Lock()
	for iperf3Server != nil && !iperf3Closed && !agentShuttingDown.Load() {
		old := iperf3Server
		iperf3Server = nil
		old.stopLocked("启动新的 iperf3 服务端，已停止旧实例")
		iperf3Mu.Unlock()
		waitSignalOrTimeout(old.exited, 3*time.Second)
		iperf3Mu.Lock()
	}
	if iperf3Closed || agentShuttingDown.Load() {
		iperf3Mu.Unlock()
		return errRes(port, "iperf3 服务端启动失败：agent is shutting down")
	}
	if ln, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(port))); err != nil {
		iperf3Mu.Unlock()
		return errRes(port, fmt.Sprintf("iperf3 监听端口 %d 不可用：%v", port, err))
	} else {
		_ = ln.Close()
	}
	now, cmd := time.Now(), exec.Command("iperf3", "-s", "-p", strconv.Itoa(port))
	configureSpeedProcess(cmd)
	p := &iperf3Process{taskID: task.TaskID, port: port, cfg: cfg, cmd: cmd, startedAt: now, out: cappedOutputBuf{limit: 32000, keep: 24000, text: "iperf3 服务端已启动，等待客户端连接..."}, done: make(chan struct{}), exited: make(chan struct{})}
	p.lastActivity.Store(monotonicNowNs())
	wg, err := scanCmdPipes(cmd, p.appendLine, func(err error) {
		doIf(!strings.Contains(strings.ToLower(err.Error()), "closed"), func() { p.appendLine(fmt.Sprintf("读取 iperf3 输出失败：%v", err)) })
	})
	if err != nil {
		iperf3Mu.Unlock()
		return errRes(port, mapBool(errors.Is(err, exec.ErrNotFound), missingNetworkToolMessage("iperf3"), fmt.Sprintf("iperf3 服务端启动失败：%v", err)))
	}
	iperf3Server = p
	iperf3Mu.Unlock()
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if time.Duration(monotonicNowNs()-p.lastActivity.Load()) >= iperf3IdleTimeout {
					p.detachAndReport("stopped", "", "3 分钟无客户端测试，已自动停止 iperf3 服务端")
					return
				}
			case <-p.done:
				return
			}
		}
	}()
	go func() {
		defer p.exitedOnce.Do(func() { close(p.exited) })
		wg.Wait()
		status, errText := "stopped", ""
		if werr := cmd.Wait(); werr != nil && !strings.Contains(werr.Error(), "killed") {
			status, errText = "error", fmt.Sprintf("iperf3 服务端异常退出：%v", werr)
			p.appendLine(errText)
		} else {
			p.appendLine("iperf3 服务端已停止")
		}
		p.doneOnce.Do(func() { close(p.done) })
		p.detachAndReport(status, errText, "")
	}()
	return iperf3Result{TaskID: task.TaskID, Op: "start", Port: port, Status: "running", Output: p.out.string(), PID: cmd.Process.Pid, StartedAt: now.Format(time.RFC3339Nano), UpdatedAt: nowStr()}
}
func shutdownIperf3Server(reason string) {
	var srv *iperf3Process
	withLock(&iperf3Mu, func() { iperf3Closed, srv, iperf3Server = true, iperf3Server, nil })
	doIf(srv != nil, func() { srv.stopLocked(reason); waitSignalOrTimeout(srv.exited, 3*time.Second) })
}
func (p *iperf3Process) appendLine(line string) {
	if strings.TrimSpace(line) != "" {
		p.lastActivity.Store(monotonicNowNs())
		p.out.appendLine(line)
	}
}
func (p *iperf3Process) stopLocked(reason string) string {
	p.appendLine(reason)
	if p.cmd != nil && p.cmd.Process != nil {
		_ = killProcessGroupOrProcess(p.cmd.Process)
	}
	p.doneOnce.Do(func() { close(p.done) })
	return p.out.string()
}
func (p *iperf3Process) detachAndReport(status, errText, stopReason string) {
	var res *iperf3Result
	withLock(&iperf3Mu, func() {
		if iperf3Server == p {
			doIf(stopReason != "", func() { p.stopLocked(stopReason) })
			iperf3Server = nil
			res = &iperf3Result{TaskID: p.taskID, Op: "stop", Port: p.port, Status: status, Output: p.out.string(), StartedAt: p.startedAt.Format(time.RFC3339Nano), UpdatedAt: time.Now().Format(time.RFC3339Nano), Error: errText}
		}
	})
	doIf(res != nil, func() { postDiagnosticReport(p.cfg, "/api/agent/iperf3-result", "iperf3-status", *res) })
}

func runLookingGlassTask(cfg Config, task lookingGlassTask) lookingGlassResult {
	started := time.Now()
	res := lookingGlassResult{TaskID: task.TaskID, Method: task.Method, Target: task.Target, ResolvedAddress: strings.TrimSpace(task.ResolvedAddress), ResolvedAddresses: task.ResolvedAddresses, StartedAt: started.Format(time.RFC3339Nano)}
	fail := func(msg string) lookingGlassResult {
		c := 1
		res.ExitCode, res.Error, res.Output, res.DurationMs, res.FinishedAt = &c, msg, msg, int(time.Since(started).Milliseconds()), time.Now().Format(time.RFC3339Nano)
		return res
	}
	ip := net.ParseIP(res.ResolvedAddress)
	if ip == nil {
		return fail("非法的网络测试目标 IP 地址")
	}
	if task.Method == "tcp" {
		if task.Port > 65535 {
			return fail("TCP 测试端口必须在 1-65535 之间")
		}
		res.Port = mapBool(task.Port <= 0, 443, task.Port)
		addr := net.JoinHostPort(res.ResolvedAddress, strconv.Itoa(res.Port))
		res.Output = fmt.Sprintf("正在测试 TCP %s ...", addr)
		postDiagnosticReport(cfg, "/api/agent/looking-glass-progress", "looking-glass-progress", res)
		es := time.Now()
		lat, ok := tcpLatency(res.ResolvedAddress, res.Port, 10*time.Second)
		res.DurationMs, res.FinishedAt = int(time.Since(es).Milliseconds()), time.Now().Format(time.RFC3339Nano)
		c := mapBool(ok, 0, 1)
		res.Output, res.ExitCode = mapBool(ok, fmt.Sprintf("TCP %s 连接成功\n连接延迟: %d ms", addr, lat), fmt.Sprintf("TCP %s 连接失败或超时\n耗时: %d ms", addr, res.DurationMs)), &c
		return res
	}
	ipv6 := strings.HasSuffix(task.Method, "6")
	if ipv6 != (ip.To4() == nil) {
		return fail(mapBool(ipv6, "IPv6 测试需要合法的 IPv6 地址", "IPv4 测试需要合法的 IPv4 地址"))
	}
	fam := mapBool(ipv6, "-6", "-4")
	cmds := map[string][]string{
		"ping": {"ping", fam, "-c", "4", "-W", "3", "--", ip.String()}, "ping6": {"ping", fam, "-c", "4", "-W", "3", "--", ip.String()},
		"traceroute": {"traceroute", fam, "-n", "-m", "20", "-w", "2", "--", ip.String()}, "traceroute6": {"traceroute", fam, "-n", "-m", "20", "-w", "2", "--", ip.String()},
		"mtr": {"mtr", fam, "--report", "--report-cycles", "10", "--no-dns", "--", ip.String()}, "mtr6": {"mtr", fam, "--report", "--report-cycles", "10", "--no-dns", "--", ip.String()},
	}
	spec := cmds[task.Method]
	if len(spec) == 0 {
		return fail(fmt.Sprintf("不支持的网络测试方法: %s", task.Method))
	}
	cmdName, args := spec[0], spec[1:]
	res.Output = fmt.Sprintf("Agent 已开始执行 %s 测试\n目标: %s", task.Method, res.ResolvedAddress)
	postDiagnosticReport(cfg, "/api/agent/looking-glass-progress", "looking-glass-progress", res)
	if _, err := exec.LookPath(cmdName); err != nil {
		return fail(missingNetworkToolMessage(cmdName))
	}
	if agentShuttingDown.Load() || agentSuperseded.Load() {
		return fail("agent is shutting down")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	es, base := time.Now(), res
	var rmu sync.Mutex
	outBuf := cappedOutputBuf{limit: 32000}
	report := func(fb string) {
		withLock(&rmu, func() {
			snap, txt := base, outBuf.string()
			snap.Output, snap.DurationMs = mapBool(txt == "", fb, txt), int(time.Since(es).Milliseconds())
			postDiagnosticReport(cfg, "/api/agent/looking-glass-progress", "looking-glass-progress", snap)
		})
	}
	cmd := exec.CommandContext(ctx, cmdName, args...)
	configureKillableCommand(cmd)
	wg, err := scanCmdPipes(cmd, func(line string) { outBuf.appendLine(line); report("命令正在执行，等待输出...") }, nil)
	if err != nil {
		return fail(mapBool(errors.Is(err, exec.ErrNotFound), missingNetworkToolMessage(cmdName), fmt.Sprintf("网络测试工具 %s 启动失败：%v", cmdName, err)))
	}
	readDone := make(chan struct{})
	go func() { wg.Wait(); close(readDone) }()
	tk := time.NewTicker(time.Second)
	defer tk.Stop()
	for done := false; !done; {
		if agentShuttingDown.Load() || agentSuperseded.Load() {
			cancel()
		}
		select {
		case <-tk.C:
			if agentShuttingDown.Load() || agentSuperseded.Load() {
				cancel()
				continue
			}
			report(fmt.Sprintf("命令正在执行，已运行 %ds...", int(time.Since(es).Seconds())))
		case <-readDone:
			done = true
		case <-ctx.Done():
			if cmd.Process != nil {
				_ = killProcessGroupOrProcess(cmd.Process)
			}
			waitSignalOrTimeout(readDone, 2*time.Second)
			done = true
		}
	}
	werr := cmd.Wait()
	txt, timedOut, code := outBuf.string(), ctx.Err() == context.DeadlineExceeded, 0
	if werr != nil {
		code = 1
		if ee, ok := werr.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
		doIf(txt == "", func() { txt = werr.Error() })
	}
	doIf(timedOut && !strings.Contains(txt, "超时"), func() { txt = strings.TrimSpace(txt + "\n命令执行超时") })
	report(txt)
	res.Output, res.ExitCode, res.TimedOut, res.DurationMs, res.FinishedAt = mapBool(strings.TrimSpace(txt) == "", "命令没有返回输出", strings.TrimSpace(txt)), &code, timedOut, int(time.Since(es).Milliseconds()), time.Now().Format(time.RFC3339Nano)
	return res
}

// Self-Test Poller & Workers.
func pullSelfTestsOnce(cfg Config, errKey string) int {
	var resp selfTestResp
	if err := post(cfg, "/api/agent/selftest-pull", map[string]any{}, &resp); err != nil {
		logAgentCommError(errKey, err)
		return 0
	}
	each(resp.SelfTests, func(t selfTest) { enqueueSelfTest(cfg, t) })
	return len(resp.SelfTests)
}
func triggerImmediateSelfTestPull(cfg Config) {
	if !agentShuttingDown.Load() && !agentSuperseded.Load() && atomic.CompareAndSwapInt32(&selfTestImmediatePullInFlight, 0, 1) {
		defer atomic.StoreInt32(&selfTestImmediatePullInFlight, 0)
		pullSelfTestsOnce(cfg, "selftest-pull-sse")
	}
}
func sleepInterruptibleOnShutdown(d time.Duration) bool {
	if agentShuttingDown.Load() || agentSuperseded.Load() {
		return false
	}
	if d <= 0 {
		return true
	}
	tm := time.NewTimer(d)
	defer stopProtocolGuardRateTimer(tm)
	for {
		sig := managedRuntimeListenReadySignal()
		if agentShuttingDown.Load() || agentSuperseded.Load() {
			return false
		}
		select {
		case <-tm.C:
			return !agentShuttingDown.Load() && !agentSuperseded.Load()
		case <-sig:
			if agentShuttingDown.Load() || agentSuperseded.Load() {
				return false
			}
		}
	}
}
func selfTestPoller(cfg Config) {
	for activeUntil := (time.Time{}); !agentShuttingDown.Load() && !agentSuperseded.Load(); {
		if !agentEventStreamConnected.Load() && pullSelfTestsOnce(cfg, "selftest-pull") > 0 {
			activeUntil = time.Now().Add(selfTestActiveWindow)
		}
		sleepDur := selfTestIdlePollInterval
		if !agentEventStreamConnected.Load() && time.Now().Before(activeUntil) {
			sleepDur = selfTestActivePollInterval
		}
		if !sleepInterruptibleOnShutdown(sleepDur) {
			return
		}
	}
}
func enqueueSelfTest(cfg Config, t selfTest) {
	if t.TestID <= 0 || agentShuttingDown.Load() || agentSuperseded.Load() {
		return
	}
	dup := false
	withLock(&selfTestInFlightMu, func() {
		dup = selfTestInFlight[t.TestID]
		doIf(!dup, func() { selfTestInFlight[t.TestID] = true })
	})
	if dup {
		return
	}
	selfTestWorkersOnce.Do(func() {
		for range 16 {
			go func() {
				for job := range selfTestQueue {
					handleSelfTest(job.cfg, job.test)
					withLock(&selfTestInFlightMu, func() { delete(selfTestInFlight, job.test.TestID) })
				}
			}()
		}
	})
	select {
	case selfTestQueue <- selfTestJob{cfg, t}:
	default:
		withLock(&selfTestInFlightMu, func() { delete(selfTestInFlight, t.TestID) })
	}
}
func enqueueSelfTestsAfterActions(cfg Config, tests []selfTest, actionDone []<-chan struct{}) {
	if len(tests) == 0 || agentShuttingDown.Load() || agentSuperseded.Load() {
		return
	}
	cp, done := slices.Clone(tests), slices.Clone(actionDone)
	run := func() {
		ok := len(done) == 0 || waitForActionBatch(done, 4*time.Second)
		if agentShuttingDown.Load() || agentSuperseded.Load() {
			return
		}
		for _, t := range cp {
			t.runtimeActionsWaited = len(done) > 0 && ok
			enqueueSelfTest(cfg, t)
		}
	}
	if len(done) == 0 {
		run()
	} else {
		go run()
	}
}
func selfTestDependsOnRuntime(t selfTest) bool {
	return slices.Contains([]string{"tunnel", "tunnel-hop", "forward-via-tunnel", "forward-via-tunnel-entry", "forward-chain"}, strings.ToLower(strings.TrimSpace(t.Kind)))
}
func handleSelfTest(cfg Config, t selfTest) {
	rm, rp, method := strings.ToLower(strings.TrimSpace(t.Method)), strings.ToLower(strings.TrimSpace(t.Protocol)), "tcp"
	if rm == "ping_tcp" || rm == "icmp_tcp" || (rm == "" && (rp == "ping_tcp" || rp == "icmp_tcp")) {
		method = "ping_tcp"
	} else if rm == "ping" || (rm == "" && rp == "ping") {
		method = "ping"
	} else if normalizeRuntimeProtocol(t.Protocol) == "udp" || rm == "connect" || rm == "udp" || (rm == "" && rp == "connect") {
		method = "connect"
	}
	var lat int
	var ok bool
	var resolved, msg string
	if method == "ping" {
		var detail string
		lat, ok, detail = pingLatency(t.TargetIP, 1500*time.Millisecond)
		if net.ParseIP(detail) != nil {
			resolved = detail
		}
		msg = mapBool(ok, fmt.Sprintf("目标 %s ICMP Ping可达，延迟 %dms", t.TargetIP, lat),
			fmt.Sprintf("目标 %s ICMP Ping未收到响应或无法执行：%s%s", t.TargetIP, detail, mapBool(normalizeRuntimeProtocol(t.Protocol) == "udp", "；不代表 UDP 端口不通", "")))
	} else if method == "ping_tcp" {
		var detail string
		lat, ok, detail = pingLatency(t.TargetIP, 1500*time.Millisecond)
		if net.ParseIP(detail) != nil {
			resolved = detail
		}
		if ok && lat > 0 {
			msg = fmt.Sprintf("目标 %s ICMP Ping可达，延迟 %dms", t.TargetIP, lat)
		} else {
			minAtt, win, st := mapBool(selfTestDependsOnRuntime(t), 4, 1), mapBool(selfTestDependsOnRuntime(t), mapBool(t.runtimeActionsWaited, 5*time.Second, 20*time.Second), time.Duration(0)), time.Now()
			for att := 0; ; att++ {
				if att > 0 {
					d := min(time.Duration(att)*250*time.Millisecond, 750*time.Millisecond)
					if win > 0 {
						if rem := win - time.Since(st); rem <= 0 {
							break
						} else {
							d = min(d, rem)
						}
					}
					if !sleepInterruptibleOnShutdown(d) {
						return
					}
				}
				if agentShuttingDown.Load() || agentSuperseded.Load() {
					return
				}
				to := 1500 * time.Millisecond
				if win > 0 {
					if rem := win - time.Since(st); rem <= 0 {
						break
					} else {
						to = min(to, rem)
					}
				}
				lat, ok, resolved = connectTCPFallbackResolved(t.TargetIP, t.TargetPort, to)
				if ok || (att+1 >= minAtt && (win <= 0 || time.Since(st) >= win)) {
					break
				}
			}
			lbl := mapBool(t.TargetPort > 0, net.JoinHostPort(t.TargetIP, strconv.Itoa(t.TargetPort)), t.TargetIP)
			lat = mapBool(ok, lat, 0)
			if ok {
				msg = fmt.Sprintf("目标 %s ICMP不可达，已回退 TCP/Connect 可达，延迟 %dms%s", lbl, lat, mapBool(resolved != "" && resolved != normalizeNetworkTargetHost(t.TargetIP), "，解析到 "+resolved, ""))
			} else {
				msg = fmt.Sprintf("目标 %s ICMP 及 TCP/Connect 均不可达或超时", lbl)
			}
		}
	} else {
		minAtt, win, st := mapBool(selfTestDependsOnRuntime(t), 4, 1), mapBool(selfTestDependsOnRuntime(t), mapBool(t.runtimeActionsWaited, 5*time.Second, 20*time.Second), time.Duration(0)), time.Now()
		for att := 0; ; att++ {
			if att > 0 {
				d := min(time.Duration(att)*250*time.Millisecond, 750*time.Millisecond)
				if win > 0 {
					if rem := win - time.Since(st); rem <= 0 {
						break
					} else {
						d = min(d, rem)
					}
				}
				if !sleepInterruptibleOnShutdown(d) {
					return
				}
			}
			if agentShuttingDown.Load() || agentSuperseded.Load() {
				return
			}
			to := 1500 * time.Millisecond
			if win > 0 {
				if rem := win - time.Since(st); rem <= 0 {
					break
				} else {
					to = min(to, rem)
				}
			}
			lat, ok, resolved = pick(method == "connect", connectLatencyResolved, tcpLatencyResolved)(t.TargetIP, t.TargetPort, to)
			if ok || (att+1 >= minAtt && (win <= 0 || time.Since(st) >= win)) {
				break
			}
		}
		lbl, kindLbl := mapBool(t.TargetPort > 0, net.JoinHostPort(t.TargetIP, strconv.Itoa(t.TargetPort)), t.TargetIP), mapBool(method == "connect", "连接", "TCP")
		lat, msg = mapBool(ok, lat, 0), mapBool(ok, fmt.Sprintf("目标 %s %s可达，延迟 %dms%s", lbl, kindLbl, lat, mapBool(resolved != "" && resolved != normalizeNetworkTargetHost(t.TargetIP), "，解析到 "+resolved, "")), fmt.Sprintf("目标 %s %s不可达或超时", lbl, kindLbl))
	}
	pl := map[string]any{"testId": t.TestID, "targetReachable": ok, "latencyMs": lat, "message": msg}
	doIf(resolved != "", func() { pl["resolvedTargetIp"] = resolved })
	if err := post(cfg, "/api/agent/selftest-result", pl, &map[string]any{}); err != nil {
		doIf(isTransientAgentCommError(err), func() { logAgentCommError("selftest-result", err) })
		doIf(!isTransientAgentCommError(err), func() {
			logRateLimited("selftest-report-failed", agentReportLogInterval, "selftest report failed test=%d: %v", t.TestID, err)
		})
	}
}

// Link Speed Tests (TCP & UDP).
func stopAllLinkSpeedSessions() {
	var ss []*linkSpeedSession
	withLock(&linkSpeedSessionsMu, func() {
		linkSpeedClosed, ss = true, slices.Collect(maps.Values(linkSpeedSessions))
		for _, s := range ss {
			if s != nil && s.evictTimer != nil {
				s.evictTimer.Stop()
				s.evictTimer = nil
			}
		}
		clear(linkSpeedSessions)
		clear(linkSpeedSeen)
	})
	each(ss, func(s *linkSpeedSession) { doIf(s != nil, func() { s.close() }) })
}
func (s *linkSpeedSession) addCleanup(fn func()) {
	if fn == nil {
		return
	}
	var runNow bool
	withLock(&s.mu, func() {
		if s.closed {
			runNow = true
		} else {
			s.cleanup = append(s.cleanup, fn)
		}
	})
	if runNow {
		fn()
	}
}
func (s *linkSpeedSession) close() {
	s.cancel()
	var cl []func()
	withLock(&s.mu, func() {
		doIf(!s.closed, func() { s.closed, cl, s.cleanup = true, s.cleanup, nil })
	})
	for i := len(cl) - 1; i >= 0; i-- {
		cl[i]()
	}
}
func speedReport(cfg Config, task linkSpeedTask, res map[string]any, retries int) error {
	res["taskId"], res["jobId"] = task.TaskID, task.JobID
	var err error
	for range max(retries, 1) {
		if err = post(cfg, "/api/agent/link-speed-result", map[string]any{"result": res}, &map[string]any{}); err == nil {
			return nil
		}
	}
	return err
}
func handleLinkSpeedTask(cfg Config, task linkSpeedTask) {
	if len(task.JobID) != 36 || len(task.TaskID) != 36 || len(task.Token) != 64 || (task.Protocol != "tcp" && task.Protocol != "udp") ||
		task.Duration < 3 || task.Duration > 30 || task.RateMbps < 0 || task.RateMbps > 1_000_000 || len(task.Components) > 80 ||
		(task.Protocol == "udp" && (task.RateMbps < 1 || task.RateMbps > 1000)) ||
		task.ExpiresAt <= time.Now().UnixMilli() || task.ExpiresAt > time.Now().Add(3*time.Minute).UnixMilli() ||
		(task.Op != "prepare" && task.Op != "run" && task.Op != "stop") {
		_ = speedReport(cfg, task, map[string]any{"state": "error", "error": "invalid speed test task"}, 3)
		return
	}
	var claim struct {
		Allowed bool `json:"allowed"`
	}
	if err := post(cfg, "/api/agent/link-speed-claim", map[string]any{"jobId": task.JobID, "taskId": task.TaskID}, &claim); err != nil || !claim.Allowed {
		return
	}
	evictLocked := func(jobID string, sess *linkSpeedSession) {
		if linkSpeedClosed || linkSpeedSessions[jobID] != sess {
			return
		}
		if sess.evictTimer != nil {
			sess.evictTimer.Stop()
		}
		sess.evictTimer = time.AfterFunc(3*time.Minute, func() {
			withLock(&linkSpeedSessionsMu, func() {
				if linkSpeedSessions[jobID] == sess {
					delete(linkSpeedSessions, jobID)
				}
			})
		})
	}
	evict := func(jobID string, sess *linkSpeedSession) {
		withLock(&linkSpeedSessionsMu, func() { evictLocked(jobID, sess) })
	}
	linkSpeedSessionsMu.Lock()
	if linkSpeedClosed || agentShuttingDown.Load() {
		linkSpeedSessionsMu.Unlock()
		return
	}
	maps.DeleteFunc(linkSpeedSeen, func(_ string, at time.Time) bool { return time.Since(at) > 4*time.Minute })
	if _, seen := linkSpeedSeen[task.TaskID]; seen {
		linkSpeedSessionsMu.Unlock()
		return
	}
	if len(linkSpeedSeen) >= maxLinkSpeedSeenKeys {
		allKeys := slices.Collect(maps.Keys(linkSpeedSeen))
		slices.SortFunc(allKeys, func(x, y string) int {
			return linkSpeedSeen[x].Compare(linkSpeedSeen[y])
		})
		drop := max(len(allKeys)/4, 1)
		for _, k := range allKeys[:min(drop, len(allKeys))] {
			delete(linkSpeedSeen, k)
		}
	}
	linkSpeedSeen[task.TaskID] = time.Now()
	sess := linkSpeedSessions[task.JobID]
	if task.Op == "stop" {
		if sess == nil {
			ctx, cancel := context.WithCancel(context.Background())
			sess = &linkSpeedSession{ctx: ctx, cancel: cancel}
			if len(linkSpeedSessions) < maxLinkSpeedSessions {
				linkSpeedSessions[task.JobID] = sess
				evictLocked(task.JobID, sess)
			}
		}
		linkSpeedSessionsMu.Unlock()
		sess.close()
		_ = speedReport(cfg, task, map[string]any{"state": "stopped"}, 3)
		return
	}
	if task.Op == "prepare" {
		if sess != nil {
			linkSpeedSessionsMu.Unlock()
			return
		}
		if len(linkSpeedSessions) >= maxLinkSpeedSessions {
			linkSpeedSessionsMu.Unlock()
			_ = speedReport(cfg, task, map[string]any{"state": "error", "error": "测速会话数量已达上限"}, 3)
			return
		}
		ctx, cancel := context.WithDeadline(context.Background(), time.UnixMilli(task.ExpiresAt))
		var ports []int
		each(task.Components, func(c linkSpeedComponent) { ports = appendIf(ports, validActionPort(c.Port), c.Port) })
		fwPorts := linkSpeedComponentFirewallSpecs(task.Protocol, task.Components)
		sess = &linkSpeedSession{ctx: ctx, cancel: cancel, ports: ports, fwPorts: fwPorts}
		if len(fwPorts) > 0 {
			sess.addCleanup(func() {
				if !agentShuttingDown.Load() {
					reconcileHostFirewallPortsIfChanged()
				}
			})
		}
		linkSpeedSessions[task.JobID] = sess
		go func() { <-ctx.Done(); sess.close(); evict(task.JobID, sess) }()
	}
	linkSpeedSessionsMu.Unlock()
	if sess == nil {
		_ = speedReport(cfg, task, map[string]any{"state": "error", "error": "测速端点尚未准备完成"}, 3)
		return
	}
	fail := func(err error) {
		sess.close()
		_ = speedReport(cfg, task, map[string]any{"state": "error", "error": err.Error()}, 3)
	}
	if task.Op == "prepare" {
		for _, c := range task.Components {
			if err := prepareLinkSpeedComponent(sess, task, c); err != nil {
				fail(err)
				return
			}
		}
		if len(sess.fwPorts) > 0 && sess.ctx.Err() == nil {
			reconcileHostFirewallPortsIfChanged()
		}
		doIf(sess.ctx.Err() == nil, func() { _ = speedReport(cfg, task, map[string]any{"state": "ready"}, 3) })
		return
	}
	started := false
	withLock(&sess.mu, func() {
		doIf(!sess.closed && !sess.running, func() { sess.running, started = true, true })
	})
	if !started {
		return
	}
	updates, reportsDone, uClosed := make(chan speedSample, 640), make(chan struct{}), false
	var umu sync.Mutex
	go func() {
		defer close(reportsDone)
		tk, batch := time.NewTicker(500*time.Millisecond), make([]speedSample, 0, 64)
		defer tk.Stop()
		flush := func() {
			doIf(len(batch) > 0, func() { _ = speedReport(cfg, task, map[string]any{"samples": batch}, 1); batch = batch[:0] })
		}
		for {
			select {
			case s, ok := <-updates:
				if !ok {
					flush()
					return
				}
				batch = append(batch, s)
				doIf(len(batch) == 64, flush)
			case <-tk.C:
				flush()
			}
		}
	}()
	emit := func(s speedSample) {
		withLock(&umu, func() {
			doIf(!uClosed, func() {
				select {
				case updates <- s:
				default:
				}
			})
		})
	}
	results, runErr := map[string]speedMeasurement{}, error(nil)
	for _, dir := range []string{"upload", "download"} {
		if runErr = sess.ctx.Err(); runErr != nil {
			break
		}
		emit(speedSample{Direction: dir})
		r, err := pick(task.Protocol == "udp", runSpeedUDP, runSpeedTCP)(sess.ctx, task, dir, emit)
		if runErr = err; runErr != nil {
			break
		}
		results[dir] = r
		_ = speedReport(cfg, task, map[string]any{dir: r}, 1)
	}
	withLock(&umu, func() { uClosed = true; close(updates) })
	waitSignalOrTimeout(reportsDone, 3*time.Second)
	if runErr != nil {
		fail(runErr)
		return
	}
	_ = speedReport(cfg, task, map[string]any{"state": "completed", "upload": results["upload"], "download": results["download"]}, 3)
}
func linkSpeedGostListenProtocol(raw json.RawMessage, fallback string) string {
	if len(raw) > 0 {
		var cfg struct {
			Services []struct {
				Listener struct {
					Type string `json:"type"`
				} `json:"listener"`
			} `json:"services"`
		}
		if json.Unmarshal(raw, &cfg) == nil && len(cfg.Services) > 0 {
			switch strings.ToLower(strings.TrimSpace(cfg.Services[0].Listener.Type)) {
			case "udp", "quic", "kcp", "dtls":
				return "udp"
			case "":
			default:
				return "tcp"
			}
		}
	}
	if normalizeRuntimeProtocol(fallback) == "udp" {
		return "udp"
	}
	return "tcp"
}
func linkSpeedComponentFirewallSpecs(taskProtocol string, comps []linkSpeedComponent) []hostFirewallPortSpec {
	var specs []hostFirewallPortSpec
	for _, c := range comps {
		if !validActionPort(c.Port) || isLoopbackBindHost(c.ListenHost) {
			continue
		}
		proto := "tcp"
		if c.Kind == "gost" {
			proto = linkSpeedGostListenProtocol(c.Config, taskProtocol)
		} else if normalizeRuntimeProtocol(taskProtocol) == "udp" {
			proto = "udp"
		}
		specs = append(specs, hostFirewallPortSpec{Proto: proto, Port: c.Port})
	}
	return specs
}
func activeLinkSpeedFirewallPorts() []hostFirewallPortSpec {
	linkSpeedSessionsMu.Lock()
	defer linkSpeedSessionsMu.Unlock()
	if linkSpeedClosed || len(linkSpeedSessions) == 0 {
		return nil
	}
	var out []hostFirewallPortSpec
	for _, s := range linkSpeedSessions {
		if s == nil || len(s.fwPorts) == 0 || (s.ctx != nil && s.ctx.Err() != nil) {
			continue
		}
		out = append(out, s.fwPorts...)
	}
	return out
}
func linkSpeedPortReady(port int, listenHost, proto string) bool {
	if !validActionPort(port) {
		return false
	}
	normProto := "tcp"
	if normalizeRuntimeProtocol(proto) == "udp" {
		normProto = "udp"
	}
	if snap := newProcNetListenSnapshot(); snap != nil && snap.usable {
		if normProto == "udp" {
			return len(snap.udpPorts[port]) > 0
		}
		return len(snap.tcpPorts[port]) > 0
	}
	if !canBindAddr(normProto, listenHost, port) {
		return true
	}
	if normProto == "tcp" {
		dialHost := strings.TrimSpace(listenHost)
		if dialHost == "" {
			dialHost = "127.0.0.1"
		}
		c, err := net.DialTimeout("tcp", net.JoinHostPort(dialHost, strconv.Itoa(port)), 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return true
		}
	}
	return false
}
func waitLinkSpeedPortReady(ctx context.Context, port int, listenHost, proto string, done <-chan error, out *cappedOutputBuf, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	deadline := time.NewTimer(timeout)
	defer stopProtocolGuardRateTimer(deadline)
	poll := time.NewTicker(25 * time.Millisecond)
	defer poll.Stop()
	for {
		select {
		case err := <-done:
			msg := ""
			if out != nil {
				msg = out.string()
			}
			return fmt.Errorf("测速转发组件退出: %v %s", err, msg)
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if linkSpeedPortReady(port, listenHost, proto) {
			select {
			case err := <-done:
				msg := ""
				if out != nil {
					msg = out.string()
				}
				return fmt.Errorf("测速转发组件退出: %v %s", err, msg)
			default:
				return nil
			}
		}
		select {
		case err := <-done:
			msg := ""
			if out != nil {
				msg = out.string()
			}
			return fmt.Errorf("测速转发组件退出: %v %s", err, msg)
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return fmt.Errorf("测速转发组件监听端口 %d/%s 启动超时", port, proto)
		case <-poll.C:
		}
	}
}
func closeWriteConn(c net.Conn) {
	if hc, ok := c.(interface{ CloseWrite() error }); ok {
		_ = hc.CloseWrite()
	}
}
func listenSpeedUDP(address string, bufBytes int) (*net.UDPConn, error) {
	la, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp", la)
	doIf(err == nil && bufBytes > 0, func() { _ = c.SetReadBuffer(bufBytes); _ = c.SetWriteBuffer(bufBytes) })
	return c, err
}
func prepareLinkSpeedComponent(s *linkSpeedSession, task linkSpeedTask, c linkSpeedComponent) error {
	if c.Port < 1 || c.Port > 65535 || (c.ListenHost != "" && c.ListenHost != "127.0.0.1") {
		return errors.New("invalid test listener")
	}
	if s.ctx.Err() != nil || agentShuttingDown.Load() {
		return context.Canceled
	}
	addr := net.JoinHostPort(c.ListenHost, strconv.Itoa(c.Port))
	acceptTCP := func(ln net.Listener, fn func(net.Conn)) {
		slots := make(chan struct{}, 8)
		var backoff time.Duration
		for {
			conn, err := ln.Accept()
			if err != nil {
				if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				backoff = min(max(backoff*2, 5*time.Millisecond), 500*time.Millisecond)
				t := time.NewTimer(backoff)
				select {
				case <-s.ctx.Done():
					stopProtocolGuardRateTimer(t)
					return
				case <-t.C:
				}
				continue
			}
			backoff = 0
			select {
			case slots <- struct{}{}:
				go func() { defer func() { <-slots }(); fn(conn) }()
			default:
				_ = conn.Close()
			}
		}
	}
	switch c.Kind {
	case "receiver":
		if task.Protocol == "udp" {
			return startSpeedUDPReceiver(s, task, addr)
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		s.addCleanup(func() { _ = ln.Close() })
		go acceptTCP(ln, func(conn net.Conn) { serveSpeedTCP(s.ctx, task, conn) })
		return nil
	case "proxy":
		if !speedAddressValid(c.Target) {
			return errors.New("invalid speed proxy target")
		}
		if task.Protocol == "udp" {
			return startSpeedUDPProxy(s, addr, c.Target)
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		if c.CertPEM != "" {
			pair, err := tls.X509KeyPair([]byte(c.CertPEM), []byte(c.KeyPEM))
			if err != nil {
				_ = ln.Close()
				return err
			}
			ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12})
		}
		s.addCleanup(func() { _ = ln.Close() })
		go acceptTCP(ln, func(cl net.Conn) {
			defer cl.Close()
			defer context.AfterFunc(s.ctx, func() { _ = cl.Close() })()
			dl := time.Now().Add(time.Duration(min(max(task.Duration, 3)+60, 180)) * time.Second)
			_ = cl.SetDeadline(dl)
			nd := &net.Dialer{Timeout: 5 * time.Second}
			up, err := pick(c.TLSClient, (&tls.Dialer{NetDialer: nd, Config: &tls.Config{InsecureSkipVerify: true, ServerName: c.ServerName, MinVersion: tls.VersionTLS12}}).DialContext, nd.DialContext)(s.ctx, "tcp", c.Target)
			if err != nil {
				return
			}
			defer up.Close()
			defer context.AfterFunc(s.ctx, func() { _ = up.Close() })()
			_ = up.SetDeadline(dl)
			done := make(chan struct{})
			go func() {
				_, _ = io.Copy(up, cl)
				closeWriteConn(up)
				close(done)
			}()
			_, _ = io.Copy(cl, up)
			closeWriteConn(cl)
			drainTimer := time.NewTimer(5 * time.Second)
			select {
			case <-done:
				stopProtocolGuardRateTimer(drainTimer)
			case <-drainTimer.C:
				_, _ = cl.Close(), up.Close()
				<-done
			case <-s.ctx.Done():
				stopProtocolGuardRateTimer(drainTimer)
				_, _ = cl.Close(), up.Close()
				<-done
			}
		})
		return nil
	case "gost":
		if len(c.Config) > 2<<20 {
			return errors.New("speed test gost config exceeds 2 MiB limit")
		}
		dir, err := os.MkdirTemp("", "justforward-speed-")
		if err != nil {
			return err
		}
		s.addCleanup(func() { _ = os.RemoveAll(dir) })
		bin, _ := resolveGostRuntimeBinary()
		cp := filepath.Join(dir, "config.json")
		if err := runErr(func() error {
			return errIf(strings.TrimSpace(bin) == "", "justforward-runtime (gost) binary not found")
		}, func() error { return os.WriteFile(cp, []byte(c.Config), 0600) }); err != nil {
			return err
		}
		cmd, out := exec.CommandContext(s.ctx, strings.TrimSpace(bin), "-C", cp), cappedOutputBuf{limit: 2000}
		cmd.Env, cmd.Stdout, cmd.Stderr = append(envWithoutProxyVars(os.Environ()), "GODEBUG=disablethp=1"), &out, &out
		configureKillableCommand(cmd)
		configureSpeedProcess(cmd)
		if err := cmd.Start(); err != nil {
			return err
		}
		done, exited := make(chan error, 1), make(chan struct{})
		go func() { done <- cmd.Wait(); close(exited) }()
		s.addCleanup(func() {
			if cmd.Process != nil {
				_ = killProcessGroupOrProcess(cmd.Process)
			}
			waitSignalOrTimeout(exited, 2*time.Second)
		})
		return waitLinkSpeedPortReady(s.ctx, c.Port, c.ListenHost, linkSpeedGostListenProtocol(c.Config, task.Protocol), done, &out, 5*time.Second)
	default:
		return errors.New("unsupported speed test component")
	}
}
func startSpeedUDPProxy(s *linkSpeedSession, address, target string) error {
	conn, err := listenSpeedUDP(address, 4<<20)
	if err != nil {
		return err
	}
	ta, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		_ = conn.Close()
		return err
	}
	s.addCleanup(func() { _ = conn.Close() })
	go func() {
		ss, buf := map[string]*net.UDPConn{}, make([]byte, 65535)
		var wg sync.WaitGroup
		defer func() {
			for _, c := range ss {
				_ = c.Close()
			}
			wg.Wait()
		}()
		for {
			n, peer, err := conn.ReadFromUDP(buf)
			if err != nil || s.ctx.Err() != nil {
				return
			}
			out := ss[peer.String()]
			if out == nil {
				if len(ss) >= 4 {
					continue
				}
				if out, err = net.DialUDP("udp", nil, ta); err != nil {
					continue
				}
				_ = out.SetReadBuffer(4 << 20)
				_ = out.SetWriteBuffer(4 << 20)
				ss[peer.String()] = out
				s.addCleanup(func() { _ = out.Close() })
				wg.Add(1)
				go func(o *net.UDPConn, p *net.UDPAddr) {
					defer wg.Done()
					for b := make([]byte, 65535); ; {
						if rn, rerr := o.Read(b); rerr != nil {
							return
						} else {
							_, _ = conn.WriteToUDP(b[:rn], p)
						}
					}
				}(out, peer)
			}
			_, _ = out.Write(buf[:n])
		}
	}()
	return nil
}
func (m *speedMeter) add(n int) {
	now := time.Now()
	if n > 0 && !m.started {
		m.start, m.last, m.started = now, now, true
	}
	m.bytes += uint64(n)
	if !m.started {
		return
	}
	if now.Sub(m.last) >= speedSampleInterval {
		if el := now.Sub(m.last).Seconds(); el > 0 {
			mbps := float64(m.bytes-m.lastBytes) * 8 / el / 1e6
			m.peak = max(m.peak, mbps)
			if m.emit != nil {
				m.emit(speedSample{m.direction, now.Sub(m.start).Milliseconds(), m.bytes, mbps})
			}
			m.last, m.lastBytes = now, m.bytes
		}
	}
}
func (m *speedMeter) result() speedMeasurement {
	m.add(0)
	if m.start.IsZero() {
		m.start = time.Now()
	}
	dur := max(time.Since(m.start).Milliseconds(), int64(1))
	mbps := float64(m.bytes) * 8 / float64(dur) / 1000
	return speedMeasurement{Bytes: m.bytes, DurationMs: dur, Mbps: mbps, PeakMbps: mapBool(m.peak == 0, mbps, m.peak)}
}
func readSpeedFrames(c net.Conn, m *speedMeter) error {
	buf := make([]byte, 64*1024)
	var hdr [4]byte
	for {
		_ = c.SetReadDeadline(time.Now().Add(speedTCPIdleTimeout))
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return err
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if n == 0 {
			return nil
		}
		if n > uint32(len(buf)) {
			return errors.New("invalid speed frame")
		}
		_ = c.SetReadDeadline(time.Now().Add(speedTCPIdleTimeout))
		rd, err := io.ReadFull(c, buf[:n])
		if rd > 0 {
			m.add(rd)
		}
		if err != nil {
			return err
		}
	}
}
func sendSpeedFrames(ctx context.Context, c net.Conn, dur time.Duration, rateMbps float64) error {
	stopCancel := context.AfterFunc(ctx, func() {
		_ = c.SetWriteDeadline(time.Now())
	})
	defer stopCancel()
	writeF := func(d []byte) error {
		var h [4]byte
		binary.BigEndian.PutUint32(h[:], uint32(len(d)))
		_ = c.SetWriteDeadline(time.Now().Add(speedTCPIdleTimeout))
		_, err := (&net.Buffers{h[:], d}).WriteTo(c)
		return err
	}
	data := make([]byte, mapBool(rateMbps > 0, min(max(int(rateMbps*1e6/8/20), 1024), 64*1024), 64*1024))
	_, _ = rand.Read(data)
	var paceTimer *time.Timer
	defer func() {
		if paceTimer != nil {
			stopProtocolGuardRateTimer(paceTimer)
		}
	}()
	for st, tot := time.Now(), uint64(0); time.Since(st) < dur; {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := writeF(data); err != nil {
			return err
		}
		tot += uint64(len(data))
		if rateMbps > 0 {
			if d := time.Until(st.Add(time.Duration(float64(tot) * 8 / rateMbps / 1e6 * float64(time.Second)))); d > 0 {
				if paceTimer == nil {
					paceTimer = time.NewTimer(d)
				} else {
					stopProtocolGuardRateTimer(paceTimer)
					paceTimer.Reset(d)
				}
				select {
				case <-paceTimer.C:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		}
	}
	return writeF(nil)
}
func serveSpeedTCP(ctx context.Context, task linkSpeedTask, conn net.Conn) {
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	_ = conn.SetDeadline(time.Now().Add(speedTCPIdleTimeout))
	var hdr [65]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || subtle.ConstantTimeCompare(hdr[:64], []byte(task.Token)) != 1 {
		return
	}
	if _, err := conn.Write([]byte{1}); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if hdr[64] == 'U' {
		sampleCh := make(chan speedSample, 1)
		writerDone := make(chan struct{})
		var writeFailed atomic.Bool
		go func() {
			defer close(writerDone)
			for s := range sampleCh {
				if writeFailed.Load() {
					continue
				}
				payload, err := json.Marshal(speedTCPUpdate{Sample: &s})
				if err != nil {
					continue
				}
				payload = append(payload, '\n')
				_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if _, err := conn.Write(payload); err != nil {
					writeFailed.Store(true)
				}
			}
		}()
		now := time.Now()
		m := &speedMeter{start: now, last: now, direction: "upload", emit: func(s speedSample) {
			select {
			case sampleCh <- s:
			default:
				select {
				case <-sampleCh:
				default:
				}
				select {
				case sampleCh <- s:
				default:
				}
			}
		}}
		rerr := readSpeedFrames(conn, m)
		close(sampleCh)
		<-writerDone
		if rerr == nil && !writeFailed.Load() {
			r := m.result()
			if payload, err := json.Marshal(speedTCPUpdate{Result: &r}); err == nil {
				payload = append(payload, '\n')
				_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				_, _ = conn.Write(payload)
			}
			closeWriteConn(conn)
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, _ = io.Copy(io.Discard, io.LimitReader(conn, 1024))
		}
	} else if hdr[64] == 'D' {
		if sendSpeedFrames(ctx, conn, time.Duration(task.Duration)*time.Second, task.RateMbps) == nil {
			closeWriteConn(conn)
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, _ = io.Copy(io.Discard, io.LimitReader(conn, 1024))
		}
	}
}
func speedAddressValid(target string) bool {
	h, p, err := net.SplitHostPort(target)
	n, _ := strconv.Atoi(p)
	return err == nil && strings.TrimSpace(h) != "" && validActionPort(n)
}
func runSpeedTCP(ctx context.Context, task linkSpeedTask, dir string, emit func(speedSample)) (speedMeasurement, error) {
	var zero speedMeasurement
	if !speedAddressValid(task.Target) {
		return zero, errors.New("invalid test target")
	}
	var conn net.Conn
	var err error
	for attempt := range 5 {
		if conn, err = (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", task.Target); err == nil {
			break
		}
		if attempt == 4 {
			break
		}
		retryTimer := time.NewTimer(300 * time.Millisecond)
		select {
		case <-retryTimer.C:
		case <-ctx.Done():
			stopProtocolGuardRateTimer(retryTimer)
			return zero, ctx.Err()
		}
	}
	if err != nil {
		return zero, err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	_ = conn.SetDeadline(time.Now().Add(speedTCPIdleTimeout))
	if _, err = io.WriteString(conn, task.Token+mapBool(dir == "download", "D", "U")); err != nil {
		return zero, err
	}
	var ack [1]byte
	if _, err = io.ReadFull(conn, ack[:]); err != nil || ack[0] != 1 {
		return zero, fmt.Errorf("链路接收端无响应: %v", err)
	}
	_ = conn.SetDeadline(time.Time{})
	if dir == "download" {
		now := time.Now()
		m := &speedMeter{start: now, last: now, direction: dir, emit: emit}
		if err := readSpeedFrames(conn, m); err != nil {
			return zero, err
		}
		closeWriteConn(conn)
		return m.result(), nil
	}
	type res struct {
		r   speedMeasurement
		err error
	}
	sendCtx, cancelSend := context.WithCancel(ctx)
	defer cancelSend()
	done := make(chan res, 1)
	waitDone := true
	go func() {
		br := bufio.NewReader(io.LimitReader(conn, 4<<20))
		for {
			_ = conn.SetReadDeadline(time.Now().Add(speedTCPIdleTimeout))
			line, rerr := br.ReadBytes('\n')
			if len(line) > 0 {
				var u speedTCPUpdate
				if uerr := json.Unmarshal(line, &u); uerr == nil {
					if u.Sample != nil && emit != nil {
						emit(*u.Sample)
					}
					if u.Result != nil {
						done <- res{*u.Result, nil}
						return
					}
				} else if rerr == nil {
					cancelSend()
					done <- res{zero, uerr}
					return
				}
			}
			if rerr != nil {
				cancelSend()
				done <- res{zero, rerr}
				return
			}
		}
	}()
	defer func() {
		cancelSend()
		_ = conn.Close()
		if waitDone {
			<-done
		}
	}()
	if err := sendSpeedFrames(sendCtx, conn, time.Duration(task.Duration)*time.Second, task.RateMbps); err != nil {
		select {
		case r := <-done:
			waitDone = false
			if r.err == nil {
				return r.r, nil
			}
			return zero, r.err
		default:
			return zero, err
		}
	}
	closeWriteConn(conn)
	select {
	case r := <-done:
		waitDone = false
		return r.r, r.err
	case <-ctx.Done():
		return zero, ctx.Err()
	}
}
func (s *speedUDPStats) record(seq uint64, sender int64, n int, peer string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if seq == 0 || seq/64 >= uint64(len(s.seen)) || (s.peer != "" && s.peer != peer) {
		return false
	}
	idx, mask := seq/64, uint64(1)<<(seq%64)
	if s.seen[idx]&mask != 0 {
		return false
	}
	s.seen[idx] |= mask
	now := time.Now()
	doIf(s.first.IsZero(), func() { s.first, s.sampleAt, s.peer = now, now, peer })
	doIf(!s.lastArrival.IsZero(), func() {
		s.jitter += (math.Abs(float64(now.Sub(s.lastArrival).Nanoseconds()-(sender-s.lastSender))/1e6) - s.jitter) / 16
	})
	s.lastArrival, s.lastSender, s.last, s.bytes, s.packets = now, sender, now, s.bytes+uint64(n), s.packets+1
	if el := now.Sub(s.sampleAt).Seconds(); el >= speedSampleInterval.Seconds() {
		s.peak, s.sampleAt, s.sampleBytes = max(s.peak, float64(s.bytes-s.sampleBytes)*8/el/1e6), now, s.bytes
	}
	return true
}
func (s *speedUDPStats) result(sent uint64, durMs int64) speedMeasurement {
	s.mu.Lock()
	defer s.mu.Unlock()
	durMs = mapBool(durMs >= 1, durMs, max(s.last.Sub(s.first).Milliseconds(), int64(1)))
	lost := mapBool(sent > s.packets, sent-s.packets, uint64(0))
	mbps := float64(s.bytes) * 8 / float64(durMs) / 1000
	return speedMeasurement{s.bytes, durMs, mbps, mapBool(s.peak == 0, mbps, s.peak), s.packets, sent, lost, mapBool(sent > 0, float64(lost)*100/float64(max(sent, 1)), 0.0), s.jitter}
}
func speedUDPPacket(tok []byte, op byte, seq uint64, ts int64, payload []byte) []byte {
	pkt := make([]byte, speedUDPHeader+len(payload))
	copy(pkt, tok)
	pkt[32] = op
	binary.BigEndian.PutUint64(pkt[33:41], seq)
	binary.BigEndian.PutUint64(pkt[41:49], uint64(ts))
	copy(pkt[speedUDPHeader:], payload)
	return pkt
}
func validSpeedUDP(pkt, tok []byte) bool {
	return len(pkt) >= speedUDPHeader && len(tok) == 32 && subtle.ConstantTimeCompare(pkt[:32], tok) == 1
}
func sendSpeedUDP(ctx context.Context, dur int, rate float64, write func([]byte) error, tok []byte, op byte) (uint64, time.Duration, error) {
	if dur <= 0 {
		return 0, 0, nil
	}
	if rate <= 0 || math.IsNaN(rate) || math.IsInf(rate, 0) {
		return 0, 0, errors.New("invalid UDP speed rate")
	}
	st, tk, sent, pl := time.Now(), time.NewTicker(time.Millisecond), uint64(0), make([]byte, speedUDPSize-speedUDPHeader)
	defer tk.Stop()
	_, _ = rand.Read(pl)
	for {
		select {
		case <-ctx.Done():
			return sent, time.Since(st), ctx.Err()
		case now := <-tk.C:
			el := now.Sub(st)
			if el >= time.Duration(dur)*time.Second {
				return sent, time.Since(st), nil
			}
			for exp := min(uint64(el.Seconds()*rate*1e6/8/speedUDPSize), sent+256); sent < exp; {
				sent++
				if err := write(speedUDPPacket(tok, op, sent, time.Since(st).Nanoseconds(), pl)); err != nil {
					return sent, time.Since(st), err
				}
			}
		}
	}
}
func newSpeedUDPStats(t linkSpeedTask) *speedUDPStats {
	rate := t.RateMbps
	if math.IsNaN(rate) || math.IsInf(rate, 0) || rate < 0 {
		rate = 0
	} else if rate > 1000 {
		rate = 1000
	}
	dur := t.Duration
	if dur < 0 {
		dur = 0
	} else if dur > 30 {
		dur = 30
	}
	words := (int(rate*1e6/8/speedUDPSize*float64(dur+2)) + 1087) / 64
	if words < 16 {
		words = 16
	} else if words > 65536 {
		words = 65536
	}
	return &speedUDPStats{seen: make([]uint64, words)}
}
func startSpeedUDPReceiver(s *linkSpeedSession, task linkSpeedTask, address string) error {
	tok, err := hex.DecodeString(task.Token)
	if err != nil {
		return err
	}
	conn, err := listenSpeedUDP(address, 4<<20)
	if err != nil {
		return err
	}
	s.addCleanup(func() { _ = conn.Close() })
	up, dn := newSpeedUDPStats(task), newSpeedUDPStats(task)
	reply := func(p *net.UDPAddr, r speedMeasurement, done bool) {
		b, _ := json.Marshal(speedUDPReply{r, done})
		_, _ = conn.WriteToUDP(speedUDPPacket(tok, 'R', 0, 0, b), p)
	}
	go func() {
		var wg sync.WaitGroup
		defer wg.Wait()
		for buf := make([]byte, 65535); ; {
			n, peer, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			pkt := buf[:n]
			if !validSpeedUDP(pkt, tok) {
				continue
			}
			seq, ts := binary.BigEndian.Uint64(pkt[33:41]), int64(binary.BigEndian.Uint64(pkt[41:49]))
			switch pkt[32] {
			case 'P':
				reply(peer, speedMeasurement{}, false)
			case 'U':
				up.record(seq, ts, n, peer.String())
			case 'S', 'F':
				ok := false
				withLock(&up.mu, func() { ok = up.peer == "" || up.peer == peer.String() })
				doIf(ok, func() { reply(peer, up.result(seq, mapBool(pkt[32] == 'F', ts, int64(0))), pkt[32] == 'F') })
			case 'D':
				start := false
				if s.ctx.Err() == nil {
					withLock(&dn.mu, func() {
						if !dn.started {
							dn.started, dn.peer, start = true, peer.String(), true
						}
					})
				}
				if start {
					wg.Add(1)
					go func(p *net.UDPAddr) {
						defer wg.Done()
						sent, el, _ := sendSpeedUDP(s.ctx, task.Duration, task.RateMbps, func(b []byte) error { _, e := conn.WriteToUDP(b, p); return e }, tok, 'd')
						withLock(&dn.mu, func() { dn.sent, dn.done, dn.first, dn.last = sent, true, time.Now().Add(-el), time.Now() })
					}(peer)
				}
			case 'Q':
				var ok, done bool
				var sent uint64
				var dur int64
				withLock(&dn.mu, func() {
					ok, done, sent, dur = dn.peer == peer.String(), dn.done, dn.sent, dn.last.Sub(dn.first).Milliseconds()
				})
				doIf(ok, func() { reply(peer, speedMeasurement{SentPackets: sent, DurationMs: dur}, done) })
			}
		}
	}()
	return nil
}
func runSpeedUDP(ctx context.Context, task linkSpeedTask, dir string, emit func(speedSample)) (speedMeasurement, error) {
	var zero speedMeasurement
	tok, err := hex.DecodeString(task.Token)
	if err != nil || !speedAddressValid(task.Target) {
		return zero, errors.New("invalid UDP speed target")
	}
	ra, err := net.ResolveUDPAddr("udp", task.Target)
	if err != nil {
		return zero, err
	}
	conn, err := net.DialUDP("udp", nil, ra)
	if err != nil {
		return zero, err
	}
	defer conn.Close()
	_ = conn.SetReadBuffer(4 << 20)
	_ = conn.SetWriteBuffer(4 << 20)
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	sendCtl := func(op byte, seq uint64, ts int64) { _, _ = conn.Write(speedUDPPacket(tok, op, seq, ts, nil)) }
	buf, connected := make([]byte, 65535), false
	for range 8 {
		sendCtl('P', 0, 0)
		_ = conn.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		if n, rerr := conn.Read(buf); rerr == nil && validSpeedUDP(buf[:n], tok) && buf[32] == 'R' {
			connected = true
			break
		}
		if ctx.Err() != nil {
			return zero, ctx.Err()
		}
	}
	if !connected {
		return zero, errors.New("UDP 链路接收端无响应")
	}
	st, lastS, lastB := time.Now(), time.Now(), uint64(0)
	emitDelta := func(total uint64, minInterval time.Duration) {
		if el := time.Since(lastS); emit != nil && el >= minInterval && total >= lastB {
			emit(speedSample{dir, min(time.Since(st).Milliseconds(), int64(task.Duration*1000)), total, float64(total-lastB) * 8 / el.Seconds() / 1e6})
			lastB, lastS = total, time.Now()
		}
	}
	if dir == "upload" {
		type sr struct {
			p   uint64
			el  time.Duration
			err error
		}
		sctx, scancel := context.WithCancel(ctx)
		done := make(chan sr, 1)
		waitSender := true
		go func() {
			n, el, e := sendSpeedUDP(sctx, task.Duration, task.RateMbps, func(b []byte) error { _, e := conn.Write(b); return e }, tok, 'U')
			done <- sr{n, el, e}
		}()
		defer func() {
			scancel()
			_ = conn.Close()
			if waitSender {
				<-done
			}
		}()
		dl, lastQ, sent, finAt, res := st.Add(time.Duration(task.Duration+12)*time.Second), time.Time{}, (*sr)(nil), time.Time{}, speedMeasurement{}
		for time.Now().Before(dl) {
			select {
			case cur := <-done:
				waitSender = false
				if cur.err != nil {
					return zero, cur.err
				}
				sent, finAt = &cur, time.Now().Add(time.Second)
				sendCtl('F', cur.p, cur.el.Milliseconds())
				lastQ = time.Now()
			case <-ctx.Done():
				return zero, ctx.Err()
			default:
			}
			queryInterval := speedSampleInterval
			if sent != nil {
				queryInterval = 150 * time.Millisecond
			}
			if time.Since(lastQ) >= queryInterval {
				if sent != nil {
					sendCtl('F', sent.p, sent.el.Milliseconds())
				} else {
					sendCtl('S', 0, 0)
				}
				lastQ = time.Now()
			}
			_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			if n, rerr := conn.Read(buf); rerr == nil && validSpeedUDP(buf[:n], tok) && buf[32] == 'R' {
				var rep speedUDPReply
				if json.Unmarshal(buf[speedUDPHeader:n], &rep) == nil {
					if rep.Done {
						res = rep.Result
					}
					emitDelta(rep.Result.Bytes, speedSampleInterval*9/10)
				}
			}
			if sent != nil && !finAt.IsZero() && time.Now().After(finAt) && res.DurationMs > 0 {
				return res, nil
			}
		}
		return zero, errors.New("UDP 上传接收结果超时")
	}
	stats, lastQ, dl, rem, drain := newSpeedUDPStats(task), time.Time{}, st.Add(time.Duration(task.Duration+10)*time.Second), speedUDPReply{}, time.Time{}
	for time.Now().Before(dl) {
		if ctx.Err() != nil {
			return zero, ctx.Err()
		}
		doIf(time.Since(lastQ) >= 300*time.Millisecond, func() {
			hd := false
			withLock(&stats.mu, func() { hd = stats.packets > 0 })
			doIf(!hd, func() { sendCtl('D', 0, 0) })
			sendCtl('Q', 0, 0)
			lastQ = time.Now()
		})
		_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if n, rerr := conn.Read(buf); rerr == nil && validSpeedUDP(buf[:n], tok) {
			if buf[32] == 'd' {
				stats.record(binary.BigEndian.Uint64(buf[33:41]), int64(binary.BigEndian.Uint64(buf[41:49])), n, "download")
			} else if buf[32] == 'R' {
				var rep speedUDPReply
				if json.Unmarshal(buf[speedUDPHeader:n], &rep) == nil && rep.Done {
					rem = rep
					doIf(drain.IsZero(), func() { drain = time.Now().Add(400 * time.Millisecond) })
				}
			}
		}
		emitDelta(stats.result(0, 0).Bytes, speedSampleInterval)
		if !drain.IsZero() && time.Now().After(drain) {
			r := stats.result(rem.Result.SentPackets, rem.Result.DurationMs)
			return r, mapBool(r.Packets == 0, errors.New("UDP 下载未收到数据"), error(nil))
		}
	}
	return zero, errors.New("UDP 下载结果超时")
}
