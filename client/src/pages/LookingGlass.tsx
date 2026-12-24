import { getFormatLocale, t as translateText, useLanguage } from "@/i18n";
import DashboardLayout from "@/components/DashboardLayout";
import HostStatusLabel from "@/components/HostStatusLabel";
import { getLatencyRating, LatencyRating } from "@/components/LatencyRating";
import NetworkDiagnostics from "@/components/NetworkDiagnostics";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { IconMorph, IconSwitch } from "@/components/ui/icon-switch";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { copyTextToClipboard } from "@/lib/clipboard";
import { toast } from "@/lib/localizedToast";
import { getHostPortPolicyView, isPortInHostPolicy } from "@/lib/portRange";
import { adaptivePollingInterval } from "@/lib/queryPolicy";
import { usePageVisible } from "@/hooks/usePageVisible";
import { trpc } from "@/lib/trpc";
import { cn } from "@/lib/utils";
import { buildIdMap } from "@/lib/viewModelIndex";
import { getNetworkTestHeadlineLatencyMs, networkTestSummary } from "@shared/networkTestSummary";
import { BroadcastIcon, CheckCircleIcon, CheckIcon, ClockIcon, CopyIcon, GaugeIcon, PathIcon, PulseIcon, SpinnerGapIcon, StopIcon, TerminalWindowIcon, WarningIcon, WifiHighIcon } from "@phosphor-icons/react";
import { useEffect, useMemo, useRef, useState, type ElementType } from "react";

type Method = "ping" | "ping6" | "traceroute" | "traceroute6" | "mtr" | "mtr6" | "tcp" | "iperf3";
type NetworkMethod = Exclude<Method, "iperf3">;
type RunState = "idle" | "queued" | "running" | "success" | "warning" | "error";
type Iperf3State = "idle" | "queued" | "starting" | "running" | "stopping" | "stopped" | "error";
type LookingGlassResult = { taskId: string; status?: "queued" | "running" | "success" | "error" | "timeout"; method: NetworkMethod; target: string; port?: number; sourceHostId?: number; sourceHostName?: string; resolvedAddress: string; resolvedAddresses: string[]; output: string; exitCode: number | null; timedOut: boolean; durationMs: number; startedAt: string | Date; finishedAt: string | Date; clientIp?: string; error?: string };
type Iperf3Status = { taskId?: string; state: Iperf3State; port: number; output: string; pid?: number | null; startedAt?: string; updatedAt: string; error?: string; hostId: number; hostName: string; hostAddress: string; commands: { upload: string; download: string } };

const getMethods = (): Array<{ value: Method; label: string; icon: ElementType }> => [
  { value: "ping", label: "Ping IPv4", icon: WifiHighIcon },
  { value: "ping6", label: "Ping IPv6", icon: WifiHighIcon },
  { value: "traceroute", label: "Traceroute IPv4", icon: PathIcon },
  { value: "traceroute6", label: "Traceroute IPv6", icon: PathIcon },
  { value: "mtr", label: "MTR IPv4", icon: PulseIcon },
  { value: "mtr6", label: "MTR IPv6", icon: PulseIcon },
  { value: "tcp", label: "TCPing", icon: BroadcastIcon },
  { value: "iperf3", label: translateText("iperf3 服务端"), icon: GaugeIcon },
];
const EXAMPLES = ["1.1.1.1", "8.8.8.8", "github.com", "cloudflare.com"];
const IPERF3_LABELS: Record<Iperf3State, string> = { idle: "等待", queued: "排队中", starting: "启动中", running: "运行中", stopping: "停止中", stopped: "已停止", error: "异常" };
const methodMeta = (m: Method) => { const list = getMethods(); return list.find((i) => i.value === m) || list[0]; };
const methodIconKey = (m: Method) => m === "ping" || m === "ping6" ? "ping" : m === "traceroute" || m === "traceroute6" ? "traceroute" : m === "mtr" || m === "mtr6" ? "mtr" : m;
const fmtTime = (v?: string | Date) => { if (!v) return "-"; const d = new Date(v); return Number.isNaN(d.getTime()) ? "-" : d.toLocaleString(getFormatLocale(), { hour12: false }); };
const resultOk = (r?: LookingGlassResult | null) => !!r && !r.timedOut && r.exitCode === 0;
export const formatExecutionDuration = (ms: number): string => !Number.isFinite(ms) || ms <= 0 ? "1 ms" : ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.max(1, Math.round(ms))} ms`;
const fmtPrimaryMs = (ms: number, m: NetworkMethod) => m === "tcp" ? (Number.isInteger(ms) ? String(ms) : ms.toFixed(1)) : ms.toFixed(2);

export function buildPendingOutput(method: NetworkMethod, hostName: string, target: string, port?: string) {
  const lines = [`[${new Date().toLocaleTimeString(getFormatLocale(), { hour12: false })}] ${translateText("已创建网络测试任务")}`, translateText("测试主机: {0}", [hostName || "-"]), translateText("测试类型: {0}", [methodMeta(method).label]), translateText("目标地址: {0}", [target || "-"])];
  if (method === "tcp") lines.push(translateText("目标端口: {0}", [port || "443"]));
  lines.push(translateText("等待 Agent 拉取任务并执行..."));
  return lines.join("\n");
}

export function ResultOutput({ result, liveOutput, state }: { result: LookingGlassResult | null; liveOutput: string; state: RunState }) {
  const [copied, setCopied] = useState(false), copyTimerRef = useRef<number | null>(null);
  useEffect(() => () => { if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current); }, []);
  const isRunning = state === "queued" || state === "running", ok = resultOk(result);
  const summary = !isRunning && result ? networkTestSummary(result.method, result.output) : null;
  const output = result?.output || liveOutput || translateText("选择主机、测试类型和目标后开始执行。");
  const statusLabel = isRunning ? translateText("执行中") : result ? (ok ? translateText("完成") : result.timedOut ? translateText("超时") : translateText("异常")) : translateText("等待");
  const statusKey = isRunning ? "running" : result ? (ok ? "ok" : "error") : "idle";
  return (
    <Card className="flex h-[480px] min-w-0 flex-col overflow-hidden sm:h-[520px] xl:h-[560px]">
      <CardHeader className="shrink-0 border-b border-border bg-secondary/45 px-4 py-3">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <CardTitle className="flex min-w-0 flex-wrap items-center gap-2 font-mono text-xs font-normal">
            <IconMorph
              activeKey={statusKey}
              className="h-4 w-4"
              items={[
                { key: "idle", icon: <span className="text-foreground">▲</span> },
                { key: "running", icon: <SpinnerGapIcon className="justforward-icon-spin h-4 w-4 text-foreground" /> },
                { key: "ok", icon: <CheckCircleIcon className="h-4 w-4 text-[var(--ink-terminal)]" /> },
                { key: "error", icon: <WarningIcon className="h-4 w-4 text-destructive" /> },
              ]}
            />
            <span className="truncate font-sans text-sm font-[450] text-foreground">{result ? methodMeta(result.method).label : translateText("网络测试结果")}</span>
            <Badge variant={ok && !isRunning ? "success" : "outline"} className="shrink-0">{statusLabel}</Badge>
            {summary?.avgMs !== undefined && ok && !isRunning && result && <Badge variant="outline" className={cn("shrink-0 border-current/25 bg-current/5 font-mono tabular-nums", getLatencyRating(summary.avgMs).className)}>{result.method === "tcp" ? translateText("延迟 {0} ms", [fmtPrimaryMs(summary.avgMs, result.method)]) : translateText("平均 {0} ms", [fmtPrimaryMs(summary.avgMs, result.method)])}</Badge>}
          </CardTitle>
          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] tabular-nums text-muted-foreground">
            {result && (
              <>
                <Tooltip>
                  <TooltipTrigger asChild>
                    <span className="inline-flex cursor-help items-center gap-1 tabular-nums text-muted-foreground"><ClockIcon className="h-4 w-4 shrink-0" />{translateText("耗时 {0}", [formatExecutionDuration(result.durationMs)])}</span>
                  </TooltipTrigger>
                  <TooltipContent side="top">{translateText("测试命令总运行耗时（非网络延迟）")}</TooltipContent>
                </Tooltip>
                <span className="max-w-32 truncate">{result.sourceHostName || translateText("Agent 主机")}</span>
                <span className="max-w-40 truncate">{result.resolvedAddress}</span>
              </>
            )}
            <Button
              variant="outline"
              size="sm"
              className="h-8 gap-2 text-xs"
              disabled={!output.trim()}
              onClick={async () => {
                if (await copyTextToClipboard(output)) {
                  setCopied(true);
                  toast.success(translateText("输出已复制"));
                  if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
                  copyTimerRef.current = window.setTimeout(() => { copyTimerRef.current = null; setCopied(false); }, 1800);
                } else toast.error(translateText("复制失败"));
              }}
            >
              <IconSwitch className="h-4 w-4" active={copied} activeIcon={<CheckIcon className="h-4 w-4 text-[var(--ink-terminal)]" />} inactiveIcon={<CopyIcon className="h-4 w-4" />} />
              {translateText("复制")}
            </Button>
          </div>
        </div>
      </CardHeader>
      {summary && (summary.lossPercent !== undefined || summary.avgMs !== undefined || summary.hops.length > 0) && (
        <div className="max-h-40 shrink-0 overflow-auto border-b border-border bg-secondary/25 px-4 py-2 text-xs">
          <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11px] tabular-nums">
            {summary.lossPercent !== undefined && <span>{translateText("丢包率")} {summary.lossPercent}%</span>}
            {summary.avgMs !== undefined && <span>{translateText("平均延迟")} {summary.avgMs.toFixed(2)} ms</span>}
            {summary.maxMs !== undefined && <span>{translateText("最大延迟")} {summary.maxMs.toFixed(2)} ms</span>}
            {summary.jitterMs !== undefined && <span>{translateText("延迟标准差")} {summary.jitterMs.toFixed(2)} ms</span>}
          </div>
          {summary.hops.length > 0 && (
            <ol className="mt-2 flex flex-wrap gap-2">{summary.hops.map((h) => <li key={h.hop} className="rounded-[4px] border border-border bg-card bg-clip-padding px-2 py-1 font-mono text-[11px] tabular-nums"><span className="text-muted-foreground">#{h.hop}</span> <span>{h.address}</span> · {h.timedOut ? translateText("超时") : h.avgMs !== undefined ? `${h.avgMs.toFixed(1)} ms` : "—"}{h.lossPercent !== undefined && ` · ${h.lossPercent}%`}</li>)}</ol>
          )}
        </div>
      )}
      <CardContent className="min-h-0 flex-1 p-0"><pre className="pearl-console h-full min-h-0 overflow-auto px-4 py-4 font-mono text-xs leading-6 tabular-nums">{output}</pre></CardContent>
    </Card>
  );
}

export function Iperf3Output({ status, loading, onCopy }: { status?: Iperf3Status; loading: boolean; onCopy: (text: string) => void }) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null), copyTimerRef = useRef<number | null>(null);
  useEffect(() => () => { if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current); }, []);
  const handleCopy = (key: string, text: string) => {
    onCopy(text);
    setCopiedKey(key);
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => { copyTimerRef.current = null; setCopiedKey((c) => (c === key ? null : c)); }, 1800);
  };
  const state = status?.state || "idle", busy = state === "queued" || state === "starting" || state === "stopping", running = state === "running";
  const output = status?.output || translateText("选择测试主机后点击开始测试，Agent 会启动 iperf3 服务端。");
  const iconKey = loading || busy ? "busy" : running ? "running" : state === "error" ? "error" : "idle";
  return (
    <Card className="flex h-[560px] min-w-0 flex-col overflow-hidden sm:h-[600px] xl:h-[640px]">
      <CardHeader className="shrink-0 border-b border-border bg-secondary/45 px-4 py-3">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <CardTitle className="flex min-w-0 items-center gap-2 text-sm font-[450]">
            <IconMorph
              activeKey={iconKey}
              className="h-4 w-4"
              items={[
                { key: "idle", icon: <GaugeIcon className="h-4 w-4 text-foreground" /> },
                { key: "busy", icon: <SpinnerGapIcon className="justforward-icon-spin h-4 w-4 text-foreground" /> },
                { key: "running", icon: <CheckCircleIcon className="h-4 w-4 text-[var(--ink-terminal)]" /> },
                { key: "error", icon: <WarningIcon className="h-4 w-4 text-destructive" /> },
              ]}
            />
            <span className="truncate">{translateText("iperf3 服务端")}</span>
            <Badge variant={running ? "success" : "outline"}>{translateText(IPERF3_LABELS[state])}</Badge>
          </CardTitle>
          <Button variant="outline" size="sm" className="h-8 gap-2 text-xs" disabled={!output.trim()} onClick={() => handleCopy("status", output)}>
            <IconSwitch className="h-4 w-4" active={copiedKey === "status"} activeIcon={<CheckIcon className="h-4 w-4 text-[var(--ink-terminal)]" />} inactiveIcon={<CopyIcon className="h-4 w-4" />} />
            {translateText("复制状态")}
          </Button>
        </div>
      </CardHeader>
      <CardContent className="flex min-h-0 flex-1 flex-col gap-4 overflow-hidden p-4">
        <div className="grid shrink-0 gap-3 md:grid-cols-3">
          {([[translateText("测试主机"), status?.hostName || "-", "truncate font-[450]"], [translateText("监听地址"), status?.hostAddress || "-", "break-all font-mono tabular-nums"], [translateText("监听端口"), status?.port ? status.port : translateText("启动后自动分配"), "font-mono tabular-nums"]] as const).map(([l, v, c]) => (
            <div key={l} className="rounded-[4px] border border-border bg-secondary/45 bg-clip-padding p-3"><p className="geist-eyebrow">{l}</p><p className={cn("mt-1 text-sm text-foreground", c)}>{v}</p></div>
          ))}
        </div>
        <div className="shrink-0 overflow-hidden rounded-[4px] border border-border bg-secondary/45 bg-clip-padding">
          <div className="border-b border-border px-3 py-2">
            <p className="text-[13px] font-[450] text-foreground">{translateText("客户端运行指令")}</p>
          </div>
          <div className="divide-y divide-border bg-card">
            {([["upload", status?.commands?.upload, translateText("启动后显示上传测试命令")], ["download", status?.commands?.download, translateText("启动后显示下载测试命令")]] as const).map(([key, cmd, fb]) => (
              <div key={key} className="flex flex-col gap-2 px-3 py-3 sm:flex-row sm:items-center sm:justify-between">
                <code className="break-all font-mono text-xs tabular-nums">{cmd ? `▲ ${cmd}` : fb}</code>
                <Button size="sm" variant="outline" className="h-8 shrink-0 gap-2 text-xs" disabled={!cmd} onClick={() => cmd && handleCopy(key, cmd)}>
                  <IconSwitch className="h-4 w-4" active={copiedKey === key} activeIcon={<CheckIcon className="h-4 w-4 text-[var(--ink-terminal)]" />} inactiveIcon={<CopyIcon className="h-4 w-4" />} />
                  {translateText("复制")}
                </Button>
              </div>
            ))}
          </div>
        </div>
        {status?.error && <p className="shrink-0 text-xs text-pretty text-destructive">{status.error}</p>}
        <pre className="pearl-console min-h-0 flex-1 overflow-auto rounded-[4px] border border-border bg-clip-padding px-4 py-3 font-mono text-xs leading-6 tabular-nums">{output}</pre>
      </CardContent>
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
  const availableHosts = useMemo(() => hosts || [], [hosts]);
  const hostById = useMemo(() => buildIdMap(availableHosts as any[]), [availableHosts]);
  const selectedHost = hostById.get(Number(hostId)) as any;
  const portPolicy = useMemo(() => getHostPortPolicyView(selectedHost), [selectedHost?.portAllowlist, selectedHost?.portRangeEnd, selectedHost?.portRangeStart]);
  const clientInfo = trpc.lookingGlass.clientInfo.useQuery(undefined, { staleTime: 60_000, refetchOnWindowFocus: false });
  const iperf3StatusQ = trpc.lookingGlass.iperf3Status.useQuery({ hostId: Number(hostId) }, { enabled: Number(hostId) > 0, refetchOnWindowFocus: false, refetchIntervalInBackground: false, retry: false, refetchInterval: (q) => { const s = (q.state.data as Iperf3Status | undefined)?.state; return adaptivePollingInterval(s === "queued" || s === "starting" || s === "stopping" ? 1000 : s === "running" ? 5000 : false)(q); } });
  const taskHostId = activeTaskHostId || Number(hostId);
  const taskStatusQ = trpc.lookingGlass.status.useQuery({ hostId: taskHostId, taskId: activeTaskId }, { enabled: taskHostId > 0 && !!activeTaskId, refetchOnWindowFocus: false, refetchIntervalInBackground: false, retry: false, refetchInterval: (q) => adaptivePollingInterval((q.state.data as any)?.status === "queued" || (q.state.data as any)?.status === "running" ? 1000 : false)(q) });

  const curIperf3 = iperf3StatusQ.data as Iperf3Status | undefined, ipState = curIperf3?.state || "idle";
  const netBusy = runState === "queued" || runState === "running" || !!activeTaskId, ipBusy = ipState === "queued" || ipState === "starting" || ipState === "stopping", ipRunning = ipState === "running", isIp = method === "iperf3";
  const offline = selectedHost?.isOnline === false, canSubmit = Number(hostId) > 0 && !offline && (isIp || target.trim().length > 0);
  const resolvedAddrs = latestResult?.resolvedAddresses || [];
  const runningOutput = useMemo(() => ((runState !== "queued" && runState !== "running") || !runStartedAt) ? liveOutput : `${liveOutput}\n${translateText("运行时间: {0}s", [Math.max(0, Math.floor((Date.now() - runStartedAt) / 1000))])}`, [language, liveOutput, runStartedAt, runState, runTick]);

  const startMut = trpc.lookingGlass.start.useMutation({
    onMutate: () => { setRunState("queued"); setLatestResult(null); setActiveTaskId(""); },
    onSuccess: (r) => { const next = r as LookingGlassResult; setActiveTaskId(next.taskId); setLiveOutput(next.output || translateText("任务已创建，等待 Agent 拉取执行...")); setRunState(next.status === "running" ? "running" : "queued"); },
    onError: (e) => { setRunState("error"); setRunStartedAt(null); setActiveTaskHostId(0); setLiveOutput((v) => `${v}\n${translateText("执行失败: {0}", [e.message || translateText("测试失败")])}`); toast.error(e.message || translateText("测试失败")); },
  });
  const ipMutOpts = (ok: string, err: string) => ({ onSuccess: (r: unknown, v: { hostId: number }) => { utils.lookingGlass.iperf3Status.setData({ hostId: v.hostId }, r as Iperf3Status); utils.lookingGlass.iperf3Status.invalidate({ hostId: v.hostId }); toast.success(translateText(ok)); }, onError: (e: { message?: string }) => toast.error(e.message || translateText(err)) });
  const ipStart = trpc.lookingGlass.iperf3Start.useMutation(ipMutOpts("iperf3 服务端启动任务已下发", "iperf3 服务端启动失败"));
  const ipStop = trpc.lookingGlass.iperf3Stop.useMutation(ipMutOpts("iperf3 服务端停止任务已下发", "iperf3 服务端停止失败"));

  useEffect(() => {
    const s = taskStatusQ.data as LookingGlassResult | undefined; if (!activeTaskId || !s || s.taskId !== activeTaskId) return;
    setLiveOutput(s.output || "");
    if (s.status === "queued" || s.status === "running") { setRunState(s.status); return; }
    const done = { ...s, clientIp: clientInfo.data?.ip || s.clientIp }, seen = doneIdsRef.current.has(s.taskId);
    setLatestResult(done);
    if (!seen) { doneIdsRef.current.add(s.taskId); if (doneIdsRef.current.size > 100) { const oldest = doneIdsRef.current.values().next().value; if (oldest !== undefined) doneIdsRef.current.delete(oldest); } setHistory((p) => [done, ...p].slice(0, 4)); if (s.status === "success") toast.success(translateText("网络测试完成")); else if (s.status === "timeout") toast.warning(translateText("网络测试超时")); else toast.warning(s.error || translateText("测试返回异常状态")); }
    setRunState(resultOk(s) ? "success" : "warning"); setRunStartedAt(null); setActiveTaskId(""); setActiveTaskHostId(0);
  }, [activeTaskId, clientInfo.data?.ip, taskStatusQ.data]);
  useEffect(() => { if (!taskStatusQ.error || !activeTaskId) return; setRunState("error"); setRunStartedAt(null); setLiveOutput((v) => `${v}\n${translateText("状态查询失败: {0}", [taskStatusQ.error.message])}`); toast.error(taskStatusQ.error.message || translateText("状态查询失败")); setActiveTaskId(""); setActiveTaskHostId(0); }, [activeTaskId, taskStatusQ.error]);
  useEffect(() => { if (!hostId && availableHosts.length > 0) setHostId(String((availableHosts[0] as any).id)); }, [availableHosts, hostId]);
  useEffect(() => { if (!pageVisible || (runState !== "queued" && runState !== "running")) return; setRunTick((v) => v + 1); const t = window.setInterval(() => setRunTick((v) => v + 1), 1000); return () => window.clearInterval(t); }, [pageVisible, runState]);

  const copyText = async (text: string) => { if (await copyTextToClipboard(text)) toast.success(translateText("已复制")); else toast.error(translateText("复制失败")); };
  const runTest = () => {
    if (!Number(hostId)) { toast.error(translateText("请选择测试主机")); return; }
    if (offline) { toast.warning(translateText("所选主机当前离线，无法执行网络测试")); return; }
    if (netBusy) { toast.warning(translateText("当前已有网络测试正在执行")); return; }
    if (isIp) {
      if (ipBusy || ipStart.isPending || ipStop.isPending) { toast.warning(translateText("iperf3 服务端任务正在处理中")); return; }
      if (ipRunning) { ipStop.mutate({ hostId: Number(hostId) }); return; }
      const t = iperf3Port.trim(), np = t ? Number(t) : undefined;
      if (np !== undefined && (!Number.isInteger(np) || np < 1 || np > 65535)) { toast.error(translateText("请输入 1-65535 的监听端口，或留空自动分配")); return; }
      if (np !== undefined && !isPortInHostPolicy(np, portPolicy)) { toast.error(translateText("监听端口必须在允许范围内：{0}", [portPolicy.rangeText!])); return; }
      ipStart.mutate({ hostId: Number(hostId), ...(np ? { port: np } : {}) }); return;
    }
    if (ipRunning || ipBusy) { toast.warning(translateText("请先等待或停止当前 iperf3 服务端测试")); return; }
    if (!target.trim()) { toast.error(translateText("请输入目标地址")); return; }
    const np = Number(port);
    if (method === "tcp" && (!Number.isInteger(np) || np < 1 || np > 65535)) { toast.error(translateText("请输入 1-65535 的端口")); return; }
    const nm = method as NetworkMethod;
    setRunState("queued"); setRunStartedAt(Date.now()); setLatestResult(null); setActiveTaskId(""); setActiveTaskHostId(Number(hostId));
    setLiveOutput(buildPendingOutput(nm, selectedHost?.name || "", target.trim(), port));
    startMut.mutate({ method: nm, target: target.trim(), hostId: Number(hostId), ...(nm === "tcp" ? { port: np } : {}) });
  };
  const submitBusy = startMut.isPending || netBusy || ipStart.isPending || ipStop.isPending || ipBusy;
  const submitDisabled = !canSubmit || submitBusy || (!isIp && ipRunning);
  const submitLabel = isIp ? (ipRunning ? translateText("停止 iperf3 服务端") : ipBusy || ipStart.isPending ? translateText("iperf3 处理中...") : translateText("启动 iperf3 服务端")) : (startMut.isPending || netBusy ? translateText("测试中...") : translateText("开始测试"));
  const submitIconKey = submitBusy ? "busy" : isIp ? (ipRunning ? "stop" : "iperf3") : "net";

  return (
    <DashboardLayout>
      <div className="space-y-5">
        <div className="pearl-page-header flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between"><h1 className="min-w-0 text-balance font-heading text-[22px] font-[450] tracking-[-0.03em] text-foreground sm:text-2xl">{translateText("网络测试")}</h1></div>
        <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,420px)_1fr]">
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="flex items-center gap-2 font-heading text-[15px] font-[450] tracking-[-0.02em]">
                <IconMorph
                  activeKey={methodIconKey(method)}
                  className="h-4 w-4 text-foreground"
                  items={[
                    { key: "ping", icon: <WifiHighIcon className="h-4 w-4" /> },
                    { key: "traceroute", icon: <PathIcon className="h-4 w-4" /> },
                    { key: "mtr", icon: <PulseIcon className="h-4 w-4" /> },
                    { key: "tcp", icon: <BroadcastIcon className="h-4 w-4" /> },
                    { key: "iperf3", icon: <GaugeIcon className="h-4 w-4" /> },
                  ]}
                />
                {translateText("测试配置")}
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="looking-glass-host">{translateText("测试主机")}</Label>
                <Select value={hostId} onValueChange={setHostId}><SelectTrigger id="looking-glass-host"><SelectValue placeholder={translateText("选择 Agent 主机")} /></SelectTrigger><SelectContent>{availableHosts.map((h: any) => <SelectItem key={h.id} value={String(h.id)} showIndicator={false}><HostStatusLabel host={h} label={<>{h.name}{h.isOnline === false ? translateText(" / 离线") : ""}</>} /></SelectItem>)}</SelectContent></Select>
                {!availableHosts.length && <p className="text-xs text-pretty text-muted-foreground">{translateText("暂无可用主机，请先添加并连接 Agent。")}</p>}
                {offline && <div role="alert" className="flex items-start gap-2 rounded-[4px] border border-border bg-secondary/70 bg-clip-padding px-3 py-2 text-xs text-foreground"><WarningIcon className="mt-0 h-4 w-4 shrink-0 text-foreground" /><span className="text-pretty">{translateText("所选主机当前离线，无法执行网络测试，请等待 Agent 恢复上线或切换在线主机。")}</span></div>}
              </div>
              <div className="space-y-2">
                <Label htmlFor="looking-glass-method">{translateText("测试类型")}</Label>
                <Select value={method} onValueChange={(v) => setMethod(v as Method)}><SelectTrigger id="looking-glass-method"><SelectValue /></SelectTrigger><SelectContent>{getMethods().map((item) => { const I = item.icon; return <SelectItem key={item.value} value={item.value} showIndicator={false}><span className="flex items-center gap-2"><I className="h-4 w-4 shrink-0 text-foreground" />{item.label}</span></SelectItem>; })}</SelectContent></Select>
              </div>
              {!isIp && (
                <div className="space-y-2">
                  <Label htmlFor="looking-glass-target">{translateText("目标地址")}</Label>
                  <Input id="looking-glass-target" value={target} onChange={(e) => setTarget(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") runTest(); }} placeholder={translateText("example.com 或 1.1.1.1")} spellCheck={false} className="font-mono tabular-nums" />
                  <div className="flex flex-wrap gap-1" data-hit-gap-row="sm">
                    {EXAMPLES.map((ex) => (
                      <button key={ex} type="button" onClick={() => setTarget(ex)} className="relative inline-flex min-h-8 items-center rounded-[4px] border border-border bg-secondary/50 bg-clip-padding px-2 font-mono text-xs tabular-nums text-muted-foreground touch-manipulation [text-box:trim-both_cap_alphabetic] transition-[transform,background-color,color] duration-150 ease-[cubic-bezier(0.2,0,0,1)] hover:bg-secondary hover:text-foreground active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30 [@media(pointer:coarse)]:min-h-11">{ex}</button>
                    ))}
                  </div>
                </div>
              )}
              {method === "tcp" && (
                <div className="space-y-2">
                  <Label htmlFor="looking-glass-port">{translateText("目标端口")}</Label>
                  <Input id="looking-glass-port" value={port} onChange={(e) => setPort(e.target.value.replace(/\D/g, "").slice(0, 5))} onKeyDown={(e) => { if (e.key === "Enter") runTest(); }} inputMode="numeric" placeholder="443" className="h-9 font-mono tabular-nums" />
                  <div className="flex flex-wrap gap-1" data-hit-gap-row="sm">
                    {[["443", "443 HTTPS"], ["80", "80 HTTP"], ["22", "22 SSH"], ["53", "53 DNS"], ["8443", "8443"]].map(([v, l]) => (
                      <button key={v} type="button" onClick={() => setPort(v)} className={cn("relative inline-flex min-h-8 items-center rounded-[4px] border bg-clip-padding px-2 font-mono text-xs tabular-nums touch-manipulation [text-box:trim-both_cap_alphabetic] transition-[transform,background-color,color,box-shadow] duration-150 ease-[cubic-bezier(0.2,0,0,1)] active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30 [@media(pointer:coarse)]:min-h-11", port === v ? "border-transparent bg-primary text-primary-foreground [box-shadow:var(--geist-shadow-subtle-2)]" : "border-border bg-secondary/50 text-muted-foreground hover:text-foreground")}>{l}</button>
                    ))}
                  </div>
                </div>
              )}
              {isIp && (
                <div className="space-y-2">
                  <div className="flex min-h-5 items-center justify-between gap-2"><Label htmlFor="looking-glass-iperf3-port">{translateText("监听端口")}</Label>{portPolicy.rangeText && <span className="font-mono text-xs tabular-nums text-muted-foreground">{translateText("允许端口范围: {0}", [portPolicy.rangeText])}</span>}</div>
                  <Input id="looking-glass-iperf3-port" className="font-mono tabular-nums" value={iperf3Port} onChange={(e) => setIperf3Port(e.target.value.replace(/\D/g, "").slice(0, 5))} onKeyDown={(e) => { if (e.key === "Enter") runTest(); }} inputMode="numeric" placeholder={portPolicy.rangeText ? translateText("留空自动分配（{0}）", [portPolicy.rangeText]) : translateText("留空自动分配")} />
                </div>
              )}
              <Button className="w-full gap-2" onClick={runTest} disabled={submitDisabled}>
                <IconMorph
                  activeKey={submitIconKey}
                  className="h-4 w-4"
                  items={[
                    { key: "busy", icon: <SpinnerGapIcon className="justforward-icon-spin h-4 w-4" /> },
                    { key: "stop", icon: <StopIcon className="h-4 w-4" /> },
                    { key: "iperf3", icon: <GaugeIcon className="h-4 w-4" /> },
                    { key: "net", icon: <TerminalWindowIcon className="h-4 w-4" /> },
                  ]}
                />
                {submitLabel}
              </Button>
              {!isIp && ipRunning && <p className="text-xs text-pretty text-muted-foreground">{translateText("当前 iperf3 服务端正在运行，请先切换到 iperf3 服务端并停止后再执行其他测试。")}</p>}
              <div className="rounded-[4px] border border-border bg-secondary/45 bg-clip-padding p-3"><p className="geist-eyebrow">{translateText("当前访问 IP")}</p><p className="mt-1 break-all font-mono text-sm tabular-nums text-foreground">{clientInfo.data?.ip || translateText("正在获取...")}</p></div>
              {latestResult && !isIp && <div className="rounded-[4px] border border-border bg-secondary/45 bg-clip-padding p-3"><p className="geist-eyebrow">{translateText("最近解析")}</p><p className="mt-1 font-mono text-sm tabular-nums text-foreground">{latestResult.resolvedAddress}</p>{resolvedAddrs.length > 1 && <p className="mt-1 break-all font-mono text-[11px] tabular-nums text-muted-foreground">{resolvedAddrs.join(", ")}</p>}</div>}
            </CardContent>
          </Card>
          {isIp ? <Iperf3Output status={curIperf3} loading={iperf3StatusQ.isFetching || ipStart.isPending || ipStop.isPending} onCopy={copyText} /> : <ResultOutput result={latestResult} liveOutput={runningOutput} state={runState} />}
        </div>
        {history.length > 0 && (
          <Card>
            <CardHeader className="pb-2"><CardTitle className="font-heading text-[15px] font-[450] tracking-[-0.02em]">{translateText("最近测试")}</CardTitle></CardHeader>
            <CardContent className="stagger-children grid gap-3 md:grid-cols-2 xl:grid-cols-4">
              {history.map((item, idx) => {
                const I = methodMeta(item.method).icon, ok = resultOk(item), s = networkTestSummary(item.method, item.output), ms = getNetworkTestHeadlineLatencyMs(item.method, item.output);
                return (
                  <button key={`${item.startedAt}-${idx}`} type="button" disabled={netBusy || startMut.isPending} onClick={() => { if (!netBusy && !startMut.isPending) { setLatestResult(item); setMethod(item.method); setRunState(ok ? "success" : "warning"); } }} className="rounded-[4px] border border-border bg-secondary/45 bg-clip-padding p-3 text-left touch-manipulation transition-[transform,background-color,opacity] duration-150 ease-[cubic-bezier(0.2,0,0,1)] hover:bg-secondary active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30 disabled:pointer-events-none disabled:opacity-50">
                    <div className="flex items-center justify-between gap-2">
                      <span className="flex min-w-0 items-center gap-2 text-[13px] font-[450]"><I className="h-4 w-4 shrink-0 text-foreground" /><span className="truncate tabular-nums">{item.target}{item.port ? `:${item.port}` : ""}</span></span>
                      {ms !== null && ok ? <LatencyRating latencyMs={Math.round(ms * 10) / 10} icon="none" className="shrink-0" /> : !ok ? <Badge variant="outline" className="shrink-0">{item.timedOut ? translateText("超时") : translateText("异常")}</Badge> : s.hops.length > 0 ? <Badge variant="secondary" className="shrink-0 tabular-nums">{translateText("{0} 跳", [s.hops.length])}</Badge> : <Badge variant="secondary" className="shrink-0">{translateText("完成")}</Badge>}
                    </div>
                    <p className="mt-2 truncate font-mono text-xs tabular-nums text-muted-foreground">{item.resolvedAddress}</p>
                    <p className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs tabular-nums text-muted-foreground"><span className="truncate">{item.sourceHostName || translateText("Agent 主机")}</span><span aria-hidden="true">/</span><span>{fmtTime(item.startedAt)}</span><span aria-hidden="true">·</span><Tooltip><TooltipTrigger asChild><span className="tabular-nums">{translateText("耗时 {0}", [formatExecutionDuration(item.durationMs)])}</span></TooltipTrigger><TooltipContent side="top">{translateText("测试命令总运行耗时（非网络延迟）")}</TooltipContent></Tooltip></p>
                    <p className="mt-1 break-all font-mono text-[11px] tabular-nums text-muted-foreground">{translateText("访问 IP: ")}{item.clientIp || clientInfo.data?.ip || "-"}</p>
                  </button>
                );
              })}
            </CardContent>
          </Card>
        )}
        <NetworkDiagnostics hostId={Number(hostId)} />
      </div>
    </DashboardLayout>
  );
}
