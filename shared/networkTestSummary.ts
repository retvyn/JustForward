export type NetworkTestSummary = {
  sent?: number; received?: number; lossPercent?: number;
  minMs?: number; avgMs?: number; maxMs?: number; jitterMs?: number;
  hops: { hop: number; address: string; lossPercent?: number; avgMs?: number; timedOut: boolean }[];
};

export function networkTestSummary(method: string, output: string): NetworkTestSummary {
  const text = output.slice(0, 256000), result: NetworkTestSummary = { hops: [] };
  if (/^ping6?$/.test(method)) {
    const p = text.match(/(\d+) packets transmitted,\s*(\d+) (?:packets )?received.*?([\d.]+)% packet loss/);
    if (p) Object.assign(result, { sent: Number(p[1]), received: Number(p[2]), lossPercent: Number(p[3]) });
    const t = text.match(/(?:rtt|round-trip).*?=\s*([\d.]+)\/([\d.]+)\/([\d.]+)(?:\/([\d.]+))?\s*ms/);
    if (t) Object.assign(result, { minMs: Number(t[1]), avgMs: Number(t[2]), maxMs: Number(t[3]), ...(t[4] ? { jitterMs: Number(t[4]) } : {}) });
  } else if (/^mtr6?$/.test(method)) {
    for (const line of text.split(/\r?\n/)) {
      const m = line.match(/^\s*(\d+)\.\|--\s+(\S+)\s+([\d.]+)%?\s+(\d+)\s+([\d.]+)\s+([\d.]+)/);
      if (m) result.hops.push({ hop: Number(m[1]), address: m[2], lossPercent: Number(m[3]), avgMs: Number(m[6]), timedOut: m[2] === "???" });
    }
  } else if (/^traceroute6?$/.test(method)) {
    for (const line of text.split(/\r?\n/)) {
      const m = line.match(/^\s*(\d+)\s+(.+)/);
      if (!m || Number(m[1]) > 64) continue;
      const address = m[2].match(/^(\S+)/)?.[1] || "*", times = [...m[2].matchAll(/([\d.]+)\s*ms/g)].map((i) => Number(i[1]));
      result.hops.push({ hop: Number(m[1]), address, timedOut: !times.length, ...(times.length ? { avgMs: times.reduce((a, b) => a + b, 0) / times.length } : {}) });
    }
  } else if (method === "tcp") {
    if (/(?:失败|超时|failed|timeout)/i.test(text)) Object.assign(result, { sent: 1, received: 0, lossPercent: 100 });
    else {
      const m = text.match(/(?:连接延迟|延迟|耗时|latency|time)\s*[:=：]\s*([\d.]+)\s*ms/i);
      const val = m ? Number(m[1]) : NaN;
      if (Number.isFinite(val)) Object.assign(result, { sent: 1, received: 1, lossPercent: 0, minMs: val, avgMs: val, maxMs: val });
    }
  }
  result.hops = result.hops.slice(0, 64);
  return result;
}

export function getNetworkTestHeadlineLatencyMs(method: string, output: string): number | null {
  const s = networkTestSummary(method, output);
  if (/^(?:ping6?|tcp)$/.test(method)) return s.avgMs !== undefined && Number.isFinite(s.avgMs) ? s.avgMs : null;
  if (/^(?:mtr6?|traceroute6?)$/.test(method)) {
    const last = s.hops.at(-1);
    return last && !last.timedOut && last.avgMs !== undefined && Number.isFinite(last.avgMs) ? last.avgMs : null;
  }
  return null;
}
