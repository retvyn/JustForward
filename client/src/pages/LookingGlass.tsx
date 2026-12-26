import { useEffect, useMemo, useRef, useState, type ElementType } from "react";
import { BroadcastIcon, CheckCircleIcon, CheckIcon, ClockIcon, CopyIcon, GaugeIcon, PathIcon, PulseIcon, SpinnerGapIcon, StopIcon, TerminalWindowIcon, WarningIcon, WifiHighIcon } from "@phosphor-icons/react";
import { getFormatLocale, t, useLanguage } from "@/i18n";
import { getLatencyRating, LatencyRating } from "@/components/LatencyRating";
import { Badge, Button, Card, CardContent, CardHeader, CardTitle, IconMorph, IconSwitch, Input, Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui";
import { usePageVisible } from "@/hooks/usePageVisible";
import { toast } from "@/lib/localizedToast";
import { Field, PageHeader, SpinButton, useCopyState, WithTip } from "@/lib/pagePrimitives";
import { getHostPortPolicyView, isPortInHostPolicy } from "@/lib/portRange";
import { adaptivePollingInterval } from "@/lib/queryPolicy";
import { trpc } from "@/lib/trpc";
import { cn } from "@/lib/utils";
import { buildIdMap } from "@/lib/viewModelIndex";
import { getNetworkTestHeadlineLatencyMs, networkTestSummary } from "@shared/diagnostics";

type Method = "ping" | "ping6" | "traceroute" | "traceroute6" | "mtr" | "mtr6" | "tcp" | "iperf3";
type NetworkMethod = Exclude<Method, "iperf3">;
type RunState = "idle" | "queued" | "running" | "success" | "warning" | "error";
type Iperf3State = "idle" | "queued" | "starting" | "running" | "stopping" | "stopped" | "error";
type LookingGlassResult = { taskId: string; status?: "queued" | "running" | "success" | "error" | "timeout"; method: NetworkMethod; target: string; port?: number; sourceHostId?: number; sourceHostName?: string; resolvedAddress: string; resolvedAddresses: string[]; output: string; exitCode: number | null; timedOut: boolean; durationMs: number; startedAt: string | Date; finishedAt: string | Date; clientIp?: string; error?: string };
type Iperf3Status = { taskId?: string; state: Iperf3State; port: number; output: string; pid?: number | null; startedAt?: string; updatedAt: string; error?: string; hostId: number; hostName: string; hostAddress: string; commands: { upload: string; download: string } };

const getMethods = (): Array<{ value: Method; label: string; icon: ElementType }> => [
  { value: "ping", label: "Ping IPv4", icon: WifiHighIcon }, { value: "ping6", label: "Ping IPv6", icon: WifiHighIcon },
  { value: "traceroute", label: "Traceroute IPv4", icon: PathIcon }, { value: "traceroute6", label: "Traceroute IPv6", icon: PathIcon },
  { value: "mtr", label: "MTR IPv4", icon: PulseIcon }, { value: "mtr6", label: "MTR IPv6", icon: PulseIcon },
  { value: "tcp", label: "TCPing", icon: BroadcastIcon }, { value: "iperf3", label: t("iperf3 服务端"), icon: GaugeIcon },
];
const EXAMPLES = ["1.1.1.1", "8.8.8.8", "github.com", "cloudflare.com"];
const IPERF3_LABELS: Record<Iperf3State, string> = { idle: "等待", queued: "排队中", starting: "启动中", running: "运行中", stopping: "停止中", stopped: "已停止", error: "异常" };
const methodMeta = (m: Method) => { const list = getMethods(); return list.find((i) => i.value === m) || list[0]; };
const methodIconKey = (m: Method) => (m.startsWith("ping") ? "ping" : m.startsWith("traceroute") ? "traceroute" : m.startsWith("mtr") ? "mtr" : m);
const fmtTime = (v?: string | Date) => { if (!v) return "-"; const d = new Date(v); return Number.isNaN(d.getTime()) ? "-" : d.toLocaleString(getFormatLocale(), { hour12: false }); };
const resultOk = (r?: LookingGlassResult | null) => !!r && !r.timedOut && r.exitCode === 0;
export const formatExecutionDuration = (ms: number): string => (!Number.isFinite(ms) || ms <= 0 ? "1 ms" : ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.max(1, Math.round(ms))} ms`);
const fmtPrimaryMs = (ms: number, m: NetworkMethod) => (m === "tcp" ? (Number.isInteger(ms) ? String(ms) : ms.toFixed(1)) : ms.toFixed(2));
const buildPendingOutput = (method: NetworkMethod, hostName: string, target: string, port?: string) => [
  `[${new Date().toLocaleTimeString(getFormatLocale(), { hour12: false })}] ${t("已创建网络测试任务")}`, t("测试主机: {0}", [hostName || "-"]), t("测试类型: {0}", [methodMeta(method).label]), t("目标地址: {0}", [target || "-"]), ...(method === "tcp" ? [t("目标端口: {0}", [port || "443"])] : []), t("等待 Agent 拉取任务并执行..."),
].join("\n");
const CopyBtn = ({ active, disabled, label, onClick, className }: { active: boolean; disabled?: boolean; label: string; onClick: () => void; className?: string }) => (
  <Button variant="outline" size="sm" className={cn("h-8 gap-2 text-xs", className)} disabled={disabled} onClick={onClick}><IconSwitch className="h-4 w-4" active={active} activeIcon={<CheckIcon className="h-4 w-4 text-[var(--ink-terminal)]" />} inactiveIcon={<CopyIcon className="h-4 w-4" />} />{label}</Button>
);

function ResultOutput({ result, liveOutput, state }: { result: LookingGlassResult | null; liveOutput: string; state: RunState }) {
  const { copiedKey, copy } = useCopyState(), isRunning = state === "queued" || state === "running", ok = resultOk(result);
  const summary = !isRunning && result ? networkTestSummary(result.method, result.output) : null;
  const output = result?.output || liveOutput || t("选择主机、测试类型和目标后开始执行。");
  const statusLabel = t(isRunning ? "执行中" : result ? (ok ? "完成" : result.timedOut ? "超时" : "异常") : "等待");
  return (
    <Card className="flex h-[480px] min-w-0 flex-col overflow-hidden sm:h-[520px] xl:h-[560px]">
      <CardHeader className="shrink-0 border-b border-border bg-secondary/45 px-4 py-3">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <CardTitle className="flex min-w-0 flex-wrap items-center gap-2 font-mono text-xs font-normal">
            <IconMorph activeKey={isRunning ? "running" : result ? (ok ? "ok" : "error") : "idle"} className="h-4 w-4" items={[{ key: "idle", icon: <span className="text-foreground">▲</span> }, { key: "running", icon: <SpinnerGapIcon className="justforward-icon-spin h-4 w-4 text-foreground" /> }, { key: "ok", icon: <CheckCircleIcon className="h-4 w-4 text-[var(--ink-terminal)]" /> }, { key: "error", icon: <WarningIcon className="h-4 w-4 text-destructive" /> }]} />
            <span className="truncate font-sans text-sm font-[450] text-foreground">{result ? methodMeta(result.method).label : t("网络测试结果")}</span>
            <Badge variant={ok && !isRunning ? "success" : "outline"} className="shrink-0">{statusLabel}</Badge>
            {summary?.avgMs !== undefined && ok && !isRunning && result && <Badge variant="outline" className={cn("shrink-0 border-current/25 bg-current/5 font-mono tabular-nums", getLatencyRating(summary.avgMs).className)}>{t(result.method === "tcp" ? "延迟 {0} ms" : "平均 {0} ms", [fmtPrimaryMs(summary.avgMs, result.method)])}</Badge>}
          </CardTitle>
          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] tabular-nums text-muted-foreground">
            {result && <><WithTip tip={t("测试命令总运行耗时（非网络延迟）")}><span className="inline-flex cursor-help items-center gap-1 tabular-nums text-muted-foreground"><ClockIcon className="h-4 w-4 shrink-0" />{t("耗时 {0}", [formatExecutionDuration(result.durationMs)])}</span></WithTip><span className="max-w-32 truncate">{result.sourceHostName || t("Agent 主机")}</span><span className="max-w-40 truncate">{result.resolvedAddress}</span></>}
            <CopyBtn active={copiedKey === "out"} disabled={!output.trim()} label={t("复制")} onClick={() => void copy("out", output, { success: t("输出已复制") })} />
          </div>
        </div>
      </CardHeader>
      {summary && (summary.lossPercent !== undefined || summary.avgMs !== undefined || summary.hops.length > 0) && (
        <div className="max-h-40 shrink-0 overflow-auto border-b border-border bg-secondary/25 px-4 py-2 text-xs">
          <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11px] tabular-nums">
            {summary.lossPercent !== undefined && <span>{t("丢包率")} {summary.lossPercent}%</span>}
            {summary.avgMs !== undefined && <span>{t("平均延迟")} {summary.avgMs.toFixed(2)} ms</span>}
            {summary.maxMs !== undefined && <span>{t("最大延迟")} {summary.maxMs.toFixed(2)} ms</span>}
            {summary.jitterMs !== undefined && <span>{t("延迟标准差")} {summary.jitterMs.toFixed(2)} ms</span>}
          </div>
          {summary.hops.length > 0 && <ol className="mt-2 flex flex-wrap gap-2">{summary.hops.map((h) => <li key={h.hop} className="rounded-[4px] border border-border bg-card bg-clip-padding px-2 py-1 font-mono text-[11px] tabular-nums"><span className="text-muted-foreground">#{h.hop}</span> <span>{h.address}</span> · {h.timedOut ? t("超时") : h.avgMs !== undefined ? `${h.avgMs.toFixed(1)} ms` : "—"}{h.lossPercent !== undefined && ` · ${h.lossPercent}%`}</li>)}</ol>}
        </div>
      )}
      <CardContent className="min-h-0 flex-1 p-0"><pre className="pearl-console h-full min-h-0 overflow-auto px-4 py-4 font-mono text-xs leading-6 tabular-nums">{output}</pre></CardContent>
    </Card>
  );
}

function Iperf3Output({ status, loading }: { status?: Iperf3Status; loading: boolean }) {
  const { copiedKey, copy } = useCopyState(), state = status?.state || "idle", busy = state === "queued" || state === "starting" || state === "stopping", running = state === "running";
  const output = status?.output || t("选择测试主机后点击开始测试，Agent 会启动 iperf3 服务端。");
  return (
    <Card className="flex h-[560px] min-w-0 flex-col overflow-hidden sm:h-[600px] xl:h-[640px]">
      <CardHeader className="shrink-0 border-b border-border bg-secondary/45 px-4 py-3">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <CardTitle className="flex min-w-0 items-center gap-2 text-sm font-[450]">
            <IconMorph activeKey={loading || busy ? "busy" : running ? "running" : state === "error" ? "error" : "idle"} className="h-4 w-4" items={[{ key: "idle", icon: <GaugeIcon className="h-4 w-4 text-foreground" /> }, { key: "busy", icon: <SpinnerGapIcon className="justforward-icon-spin h-4 w-4 text-foreground" /> }, { key: "running", icon: <CheckCircleIcon className="h-4 w-4 text-[var(--ink-terminal)]" /> }, { key: "error", icon: <WarningIcon className="h-4 w-4 text-destructive" /> }]} />
            <span className="truncate">{t("iperf3 服务端")}</span><Badge variant={running ? "success" : "outline"}>{t(IPERF3_LABELS[state])}</Badge>
          </CardTitle>
          <CopyBtn active={copiedKey === "status"} disabled={!output.trim()} label={t("复制状态")} onClick={() => void copy("status", output)} />
        </div>
      </CardHeader>
      <CardContent className="flex min-h-0 flex-1 flex-col gap-4 overflow-hidden p-4">
        <div className="grid shrink-0 gap-3 md:grid-cols-3">{([[t("测试主机"), status?.hostName || "-", "truncate font-[450]"], [t("监听地址"), status?.hostAddress || "-", "break-all font-mono tabular-nums"], [t("监听端口"), status?.port ? status.port : t("启动后自动分配"), "font-mono tabular-nums"]] as const).map(([l, v, c]) => <div key={l} className="rounded-[4px] border border-border bg-secondary/45 bg-clip-padding p-3"><p className="geist-eyebrow">{l}</p><p className={cn("mt-1 text-sm text-foreground", c)}>{v}</p></div>)}</div>
        <div className="shrink-0 overflow-hidden rounded-[4px] border border-border bg-secondary/45 bg-clip-padding">
          <div className="border-b border-border px-3 py-2"><p className="text-[13px] font-[450] text-foreground">{t("客户端运行指令")}</p></div>
          <div className="divide-y divide-border bg-card">
            {([["upload", status?.commands?.upload, t("启动后显示上传测试命令")], ["download", status?.commands?.download, t("启动后显示下载测试命令")]] as const).map(([key, cmd, fb]) => (
              <div key={key} className="flex flex-col gap-2 px-3 py-3 sm:flex-row sm:items-center sm:justify-between"><code className="break-all font-mono text-xs tabular-nums">{cmd ? `▲ ${cmd}` : fb}</code><CopyBtn className="shrink-0" active={copiedKey === key} disabled={!cmd} label={t("复制")} onClick={() => cmd && void copy(key, cmd)} /></div>
            ))}
          </div>
        </div>
        {status?.error && <p className="shrink-0 text-xs text-pretty text-destructive">{status.error}</p>}
        <pre className="pearl-console min-h-0 flex-1 overflow-auto rounded-[4px] border border-border bg-clip-padding px-4 py-3 font-mono text-xs leading-6 tabular-nums">{output}</pre>
      </CardContent>
    </Card>
  );
}

function NetworkDiagnostics({ hostId }: { hostId: number }) {
  const report = trpc.lookingGlass.diagnose.useQuery({ hostId }, { enabled: false, retry: false }), { copiedKey, copy } = useCopyState();
  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between gap-2">
        <CardTitle className="flex items-center gap-2 font-heading text-[15px] font-[450] tracking-[-0.02em]"><PulseIcon className="size-4 text-foreground" />{t("网络配置体检")}</CardTitle>
        <SpinButton variant="outline" size="sm" pending={report.isFetching} icon={<PulseIcon className="size-3.5" />} iconClassName="size-3.5" disabled={!hostId || report.isFetching} onClick={() => void report.refetch()}>{t(report.isFetching ? "检查中" : "开始检查")}</SpinButton>
      </CardHeader>
      {(report.error || report.data) && <CardContent className="space-y-3">
        {report.error && <p role="alert" className="text-sm text-destructive">{report.error.message}</p>}
        {report.data && <>
          <div className="grid gap-2 sm:grid-cols-2">{report.data.checks.map((item) => <div key={item.name} className="rounded-[4px] border border-border bg-secondary/45 bg-clip-padding p-3"><p className="flex items-center gap-2 text-[13px] font-[450]"><span className={`size-2 shrink-0 rounded-full ${item.status === "ok" ? "bg-[#297a3a] dark:bg-[#3dd68c]" : item.status === "error" ? "bg-destructive" : item.status === "warning" ? "bg-foreground/60" : "bg-muted-foreground/45"}`} />{t(item.name)}</p><p className="mt-1 text-xs text-muted-foreground">{t(item.messageTemplate || item.message, item.messageArgs)}</p></div>)}</div>
          <div className="flex flex-wrap items-center justify-between gap-2"><span className="font-mono text-[11px] tabular-nums text-muted-foreground">{report.data.resourceName} · {new Date(report.data.sampledAt).toLocaleString(getFormatLocale())}</span><CopyBtn active={copiedKey === "rep"} label={t("复制排查报告")} onClick={() => void copy("rep", JSON.stringify(report.data, null, 2))} /></div>
        </>}
      </CardContent>}
    </Card>
  );
}

export default function LookingGlass() {
  const language = useLanguage(), utils = trpc.useUtils(), pageVisible = usePageVisible();
  const [method, setMethod] = useState<Method>("ping"), [target, setTarget] = useState(""), [port, setPort] = useState("443"), [iperf3Port, setIperf3Port] = useState(""), [hostId, setHostId] = useState("");
  const [activeTaskId, setActiveTaskId] = useState(""), [activeTaskHostId, setActiveTaskHostId] = useState(0), [runStartedAt, setRunStartedAt] = useState<number | null>(null), [runTick, setRunTick] = useState(0);
  const [latestResult, setLatestResult] = useState<LookingGlassResult | null>(null), [history, setHistory] = useState<LookingGlassResult[]>([]), [runState, setRunState] = useState<RunState>("idle"), [liveOutput, setLiveOutput] = useState("");
  const doneIdsRef = useRef<Set<string>>(new Set());
  const { data: hosts } = trpc.lookingGlass.hosts.useQuery(undefined, { staleTime: 60_000, refetchOnWindowFocus: false });
  const availableHosts = useMemo(() => hosts || [], [hosts]), hostById = useMemo(() => buildIdMap(availableHosts as any[]), [availableHosts]), selectedHost = hostById.get(Number(hostId)) as any;
  const portPolicy = useMemo(() => getHostPortPolicyView(selectedHost), [selectedHost?.portAllowlist, selectedHost?.portRangeEnd, selectedHost?.portRangeStart]);
  const clientInfo = trpc.lookingGlass.clientInfo.useQuery(undefined, { staleTime: 60_000, refetchOnWindowFocus: false });
  const iperf3StatusQ = trpc.lookingGlass.iperf3Status.useQuery({ hostId: Number(hostId) }, { enabled: Number(hostId) > 0, refetchOnWindowFocus: false, refetchIntervalInBackground: false, retry: false, refetchInterval: (q) => { const s = (q.state.data as Iperf3Status | undefined)?.state; return adaptivePollingInterval(s === "queued" || s === "starting" || s === "stopping" ? 1000 : s === "running" ? 5000 : false)(q); } });
  const taskHostId = activeTaskHostId || Number(hostId);
  const taskStatusQ = trpc.lookingGlass.status.useQuery({ hostId: taskHostId, taskId: activeTaskId }, { enabled: taskHostId > 0 && !!activeTaskId, refetchOnWindowFocus: false, refetchIntervalInBackground: false, retry: false, refetchInterval: (q) => adaptivePollingInterval((q.state.data as any)?.status === "queued" || (q.state.data as any)?.status === "running" ? 1000 : false)(q) });
  const curIperf3 = iperf3StatusQ.data as Iperf3Status | undefined, ipState = curIperf3?.state || "idle";
  const netBusy = runState === "queued" || runState === "running" || !!activeTaskId, ipBusy = ipState === "queued" || ipState === "starting" || ipState === "stopping", ipRunning = ipState === "running", isIp = method === "iperf3";
  const offline = selectedHost?.isOnline === false, canSubmit = Number(hostId) > 0 && !offline && (isIp || target.trim().length > 0), resolvedAddrs = latestResult?.resolvedAddresses || [];
  const runningOutput = useMemo(() => ((runState !== "queued" && runState !== "running") || !runStartedAt) ? liveOutput : `${liveOutput}\n${t("运行时间: {0}s", [Math.max(0, Math.floor((Date.now() - runStartedAt) / 1000))])}`, [language, liveOutput, runStartedAt, runState, runTick]);
  const startMut = trpc.lookingGlass.start.useMutation({
    onMutate: () => { setRunState("queued"); setLatestResult(null); setActiveTaskId(""); },
    onSuccess: (r) => { const next = r as LookingGlassResult; setActiveTaskId(next.taskId); setLiveOutput(next.output || t("任务已创建，等待 Agent 拉取执行...")); setRunState(next.status === "running" ? "running" : "queued"); },
    onError: (e) => { setRunState("error"); setRunStartedAt(null); setActiveTaskHostId(0); setLiveOutput((v) => `${v}\n${t("执行失败: {0}", [e.message || t("测试失败")])}`); toast.error(e.message || t("测试失败")); },
  });
  const ipMutOpts = (ok: string, err: string) => ({ onSuccess: (r: unknown, v: { hostId: number }) => { utils.lookingGlass.iperf3Status.setData({ hostId: v.hostId }, r as Iperf3Status); utils.lookingGlass.iperf3Status.invalidate({ hostId: v.hostId }); toast.success(t(ok)); }, onError: (e: { message?: string }) => toast.error(e.message || t(err)) });
  const ipStart = trpc.lookingGlass.iperf3Start.useMutation(ipMutOpts("iperf3 服务端启动任务已下发", "iperf3 服务端启动失败"));
  const ipStop = trpc.lookingGlass.iperf3Stop.useMutation(ipMutOpts("iperf3 服务端停止任务已下发", "iperf3 服务端停止失败"));
  useEffect(() => {
    const s = taskStatusQ.data as LookingGlassResult | undefined; if (!activeTaskId || !s || s.taskId !== activeTaskId) return;
    setLiveOutput(s.output || "");
    if (s.status === "queued" || s.status === "running") { setRunState(s.status); return; }
    const done = { ...s, clientIp: clientInfo.data?.ip || s.clientIp };
    setLatestResult(done);
    if (!doneIdsRef.current.has(s.taskId)) {
      doneIdsRef.current.add(s.taskId);
      if (doneIdsRef.current.size > 100) { const oldest = doneIdsRef.current.values().next().value; if (oldest !== undefined) doneIdsRef.current.delete(oldest); }
      setHistory((p) => [done, ...p].slice(0, 4));
      if (s.status === "success") toast.success(t("网络测试完成")); else if (s.status === "timeout") toast.warning(t("网络测试超时")); else toast.warning(s.error || t("测试返回异常状态"));
    }
    setRunState(resultOk(s) ? "success" : "warning"); setRunStartedAt(null); setActiveTaskId(""); setActiveTaskHostId(0);
  }, [activeTaskId, clientInfo.data?.ip, taskStatusQ.data]);
  useEffect(() => { if (!taskStatusQ.error || !activeTaskId) return; setRunState("error"); setRunStartedAt(null); setLiveOutput((v) => `${v}\n${t("状态查询失败: {0}", [taskStatusQ.error.message])}`); toast.error(taskStatusQ.error.message || t("状态查询失败")); setActiveTaskId(""); setActiveTaskHostId(0); }, [activeTaskId, taskStatusQ.error]);
  useEffect(() => { if (!hostId && availableHosts.length > 0) setHostId(String((availableHosts[0] as any).id)); }, [availableHosts, hostId]);
  useEffect(() => { if (!pageVisible || (runState !== "queued" && runState !== "running")) return; setRunTick((v) => v + 1); const tm = window.setInterval(() => setRunTick((v) => v + 1), 1000); return () => window.clearInterval(tm); }, [pageVisible, runState]);
  const runTest = () => {
    if (!Number(hostId)) return void toast.error(t("请选择测试主机"));
    if (offline) return void toast.warning(t("所选主机当前离线，无法执行网络测试"));
    if (netBusy) return void toast.warning(t("当前已有网络测试正在执行"));
    if (isIp) {
      if (ipBusy || ipStart.isPending || ipStop.isPending) return void toast.warning(t("iperf3 服务端任务正在处理中"));
      if (ipRunning) return void ipStop.mutate({ hostId: Number(hostId) });
      const raw = iperf3Port.trim(), np = raw ? Number(raw) : undefined;
      if (np !== undefined && (!Number.isInteger(np) || np < 1 || np > 65535)) return void toast.error(t("请输入 1-65535 的监听端口，或留空自动分配"));
      if (np !== undefined && !isPortInHostPolicy(np, portPolicy)) return void toast.error(t("监听端口必须在允许范围内：{0}", [portPolicy.rangeText!]));
      return void ipStart.mutate({ hostId: Number(hostId), ...(np ? { port: np } : {}) });
    }
    if (ipRunning || ipBusy) return void toast.warning(t("请先等待或停止当前 iperf3 服务端测试"));
    if (!target.trim()) return void toast.error(t("请输入目标地址"));
    const np = Number(port);
    if (method === "tcp" && (!Number.isInteger(np) || np < 1 || np > 65535)) return void toast.error(t("请输入 1-65535 的端口"));
    const nm = method as NetworkMethod;
    setRunState("queued"); setRunStartedAt(Date.now()); setLatestResult(null); setActiveTaskId(""); setActiveTaskHostId(Number(hostId));
    setLiveOutput(buildPendingOutput(nm, selectedHost?.name || "", target.trim(), port));
    startMut.mutate({ method: nm, target: target.trim(), hostId: Number(hostId), ...(nm === "tcp" ? { port: np } : {}) });
  };
  const submitBusy = startMut.isPending || netBusy || ipStart.isPending || ipStop.isPending || ipBusy;
  const submitLabel = t(isIp ? (ipRunning ? "停止 iperf3 服务端" : ipBusy || ipStart.isPending ? "iperf3 处理中..." : "启动 iperf3 服务端") : (startMut.isPending || netBusy ? "测试中..." : "开始测试"));
  const chipCls = "relative inline-flex min-h-8 items-center rounded-[4px] border bg-clip-padding px-2 font-mono text-xs tabular-nums touch-manipulation [text-box:trim-both_cap_alphabetic] transition-[transform,background-color,color,box-shadow] duration-150 ease-[cubic-bezier(0.2,0,0,1)] active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30 [@media(pointer:coarse)]:min-h-11";
  return (
    <div className="space-y-5">
      <PageHeader title={t("网络测试")} />
      <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,420px)_1fr]">
        <Card>
          <CardHeader className="pb-3"><CardTitle className="flex items-center gap-2 font-heading text-[15px] font-[450] tracking-[-0.02em]"><IconMorph activeKey={methodIconKey(method)} className="h-4 w-4 text-foreground" items={[{ key: "ping", icon: <WifiHighIcon className="h-4 w-4" /> }, { key: "traceroute", icon: <PathIcon className="h-4 w-4" /> }, { key: "mtr", icon: <PulseIcon className="h-4 w-4" /> }, { key: "tcp", icon: <BroadcastIcon className="h-4 w-4" /> }, { key: "iperf3", icon: <GaugeIcon className="h-4 w-4" /> }]} />{t("测试配置")}</CardTitle></CardHeader>
          <CardContent className="space-y-4">
            <Field htmlFor="looking-glass-host" label={t("测试主机")}>
              <Select value={hostId} onValueChange={setHostId}><SelectTrigger id="looking-glass-host"><SelectValue placeholder={t("选择 Agent 主机")} /></SelectTrigger><SelectContent>{availableHosts.map((h: any) => <SelectItem key={h.id} value={String(h.id)} showIndicator={false}><span className="inline-flex min-w-0 items-center gap-1.5"><span aria-hidden="true" className={cn("size-2 shrink-0 rounded-full", h.isOnline ? "bg-[#297a3a] dark:bg-[#3dd68c]" : "bg-destructive")} /><span className="min-w-0 truncate">{h.name}{h.isOnline === false ? t(" / 离线") : ""}</span></span></SelectItem>)}</SelectContent></Select>
              {!availableHosts.length && <p className="text-xs text-pretty text-muted-foreground">{t("暂无可用主机，请先添加并连接 Agent。")}</p>}
              {offline && <div role="alert" className="flex items-start gap-2 rounded-[4px] border border-border bg-secondary/70 bg-clip-padding px-3 py-2 text-xs text-foreground"><WarningIcon className="mt-0 h-4 w-4 shrink-0 text-foreground" /><span className="text-pretty">{t("所选主机当前离线，无法执行网络测试，请等待 Agent 恢复上线或切换在线主机。")}</span></div>}
            </Field>
            <Field htmlFor="looking-glass-method" label={t("测试类型")}><Select value={method} onValueChange={(v) => setMethod(v as Method)}><SelectTrigger id="looking-glass-method"><SelectValue /></SelectTrigger><SelectContent>{getMethods().map((item) => { const I = item.icon; return <SelectItem key={item.value} value={item.value} showIndicator={false}><span className="flex items-center gap-2"><I className="h-4 w-4 shrink-0 text-foreground" />{item.label}</span></SelectItem>; })}</SelectContent></Select></Field>
            {!isIp && <Field htmlFor="looking-glass-target" label={t("目标地址")}><Input id="looking-glass-target" value={target} onChange={(e) => setTarget(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") runTest(); }} placeholder={t("example.com 或 1.1.1.1")} spellCheck={false} className="font-mono tabular-nums" /><div className="flex flex-wrap gap-1" data-hit-gap-row="sm">{EXAMPLES.map((ex) => <button key={ex} type="button" onClick={() => setTarget(ex)} className={cn(chipCls, "border-border bg-secondary/50 text-muted-foreground hover:bg-secondary hover:text-foreground")}>{ex}</button>)}</div></Field>}
            {method === "tcp" && <Field htmlFor="looking-glass-port" label={t("目标端口")}><Input id="looking-glass-port" value={port} onChange={(e) => setPort(e.target.value.replace(/\D/g, "").slice(0, 5))} onKeyDown={(e) => { if (e.key === "Enter") runTest(); }} inputMode="numeric" placeholder="443" className="h-9 font-mono tabular-nums" /><div className="flex flex-wrap gap-1" data-hit-gap-row="sm">{[["443", "443 HTTPS"], ["80", "80 HTTP"], ["22", "22 SSH"], ["53", "53 DNS"], ["8443", "8443"]].map(([v, l]) => <button key={v} type="button" onClick={() => setPort(v)} className={cn(chipCls, port === v ? "border-transparent bg-primary text-primary-foreground [box-shadow:var(--geist-shadow-subtle-2)]" : "border-border bg-secondary/50 text-muted-foreground hover:text-foreground")}>{l}</button>)}</div></Field>}
            {isIp && <Field htmlFor="looking-glass-iperf3-port" label={t("监听端口")} extra={portPolicy.rangeText && <span className="font-mono text-xs tabular-nums text-muted-foreground">{t("允许端口范围: {0}", [portPolicy.rangeText])}</span>}><Input id="looking-glass-iperf3-port" className="font-mono tabular-nums" value={iperf3Port} onChange={(e) => setIperf3Port(e.target.value.replace(/\D/g, "").slice(0, 5))} onKeyDown={(e) => { if (e.key === "Enter") runTest(); }} inputMode="numeric" placeholder={portPolicy.rangeText ? t("留空自动分配（{0}）", [portPolicy.rangeText]) : t("留空自动分配")} /></Field>}
            <Button className="w-full gap-2" onClick={runTest} disabled={!canSubmit || submitBusy || (!isIp && ipRunning)}>
              <IconMorph activeKey={submitBusy ? "busy" : isIp ? (ipRunning ? "stop" : "iperf3") : "net"} className="h-4 w-4" items={[{ key: "busy", icon: <SpinnerGapIcon className="justforward-icon-spin h-4 w-4" /> }, { key: "stop", icon: <StopIcon className="h-4 w-4" /> }, { key: "iperf3", icon: <GaugeIcon className="h-4 w-4" /> }, { key: "net", icon: <TerminalWindowIcon className="h-4 w-4" /> }]} />
              {submitLabel}
            </Button>
            {!isIp && ipRunning && <p className="text-xs text-pretty text-muted-foreground">{t("当前 iperf3 服务端正在运行，请先切换到 iperf3 服务端并停止后再执行其他测试。")}</p>}
            <div className="rounded-[4px] border border-border bg-secondary/45 bg-clip-padding p-3"><p className="geist-eyebrow">{t("当前访问 IP")}</p><p className="mt-1 break-all font-mono text-sm tabular-nums text-foreground">{clientInfo.data?.ip || t("正在获取...")}</p></div>
            {latestResult && !isIp && <div className="rounded-[4px] border border-border bg-secondary/45 bg-clip-padding p-3"><p className="geist-eyebrow">{t("最近解析")}</p><p className="mt-1 font-mono text-sm tabular-nums text-foreground">{latestResult.resolvedAddress}</p>{resolvedAddrs.length > 1 && <p className="mt-1 break-all font-mono text-[11px] tabular-nums text-muted-foreground">{resolvedAddrs.join(", ")}</p>}</div>}
          </CardContent>
        </Card>
        {isIp ? <Iperf3Output status={curIperf3} loading={iperf3StatusQ.isFetching || ipStart.isPending || ipStop.isPending} /> : <ResultOutput result={latestResult} liveOutput={runningOutput} state={runState} />}
      </div>
      {history.length > 0 && (
        <Card>
          <CardHeader className="pb-2"><CardTitle className="font-heading text-[15px] font-[450] tracking-[-0.02em]">{t("最近测试")}</CardTitle></CardHeader>
          <CardContent className="stagger-children grid gap-3 md:grid-cols-2 xl:grid-cols-4">
            {history.map((item, idx) => {
              const I = methodMeta(item.method).icon, ok = resultOk(item), s = networkTestSummary(item.method, item.output), ms = getNetworkTestHeadlineLatencyMs(item.method, item.output);
              return (
                <button key={`${item.startedAt}-${idx}`} type="button" disabled={netBusy || startMut.isPending} onClick={() => { if (!netBusy && !startMut.isPending) { setLatestResult(item); setMethod(item.method); setRunState(ok ? "success" : "warning"); } }} className="rounded-[4px] border border-border bg-secondary/45 bg-clip-padding p-3 text-left touch-manipulation transition-[transform,background-color,opacity] duration-150 ease-[cubic-bezier(0.2,0,0,1)] hover:bg-secondary active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30 disabled:pointer-events-none disabled:opacity-50">
                  <div className="flex items-center justify-between gap-2"><span className="flex min-w-0 items-center gap-2 text-[13px] font-[450]"><I className="h-4 w-4 shrink-0 text-foreground" /><span className="truncate tabular-nums">{item.target}{item.port ? `:${item.port}` : ""}</span></span>{ms !== null && ok ? <LatencyRating latencyMs={Math.round(ms * 10) / 10} icon="none" className="shrink-0" /> : !ok ? <Badge variant="outline" className="shrink-0">{t(item.timedOut ? "超时" : "异常")}</Badge> : s.hops.length > 0 ? <Badge variant="secondary" className="shrink-0 tabular-nums">{t("{0} 跳", [s.hops.length])}</Badge> : <Badge variant="secondary" className="shrink-0">{t("完成")}</Badge>}</div>
                  <p className="mt-2 truncate font-mono text-xs tabular-nums text-muted-foreground">{item.resolvedAddress}</p>
                  <p className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs tabular-nums text-muted-foreground"><span className="truncate">{item.sourceHostName || t("Agent 主机")}</span><span aria-hidden="true">/</span><span>{fmtTime(item.startedAt)}</span><span aria-hidden="true">·</span><WithTip tip={t("测试命令总运行耗时（非网络延迟）")}><span className="tabular-nums">{t("耗时 {0}", [formatExecutionDuration(item.durationMs)])}</span></WithTip></p>
                  <p className="mt-1 break-all font-mono text-[11px] tabular-nums text-muted-foreground">{t("访问 IP: ")}{item.clientIp || clientInfo.data?.ip || "-"}</p>
                </button>
              );
            })}
          </CardContent>
        </Card>
      )}
      <NetworkDiagnostics hostId={Number(hostId)} />
    </div>
  );
}
