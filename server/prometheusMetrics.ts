import crypto from "node:crypto";
import type { Express, Request, Response } from "express";
import { databaseHealth } from "./databaseHealthState";
import { getHeartbeatFastPathStats } from "./agentHeartbeatRoute";
import { getTrafficIngestPipelineStats } from "./trafficIngestPipeline";
import { ENV } from "./env";

function isDirectLoopback(req: Request): boolean {
  if (req.headers["x-forwarded-for"] || req.headers["forwarded"] || req.headers["x-real-ip"]) return false;
  const addr = String(req.socket?.remoteAddress || "").trim();
  return addr === "127.0.0.1" || addr === "::1" || addr === "::ffff:127.0.0.1";
}

function isAuthorizedMetricsRequest(req: Request): boolean {
  if (ENV.metricsToken) {
    const expected = Buffer.from(`Bearer ${ENV.metricsToken}`, "utf8");
    const actual = Buffer.from(String(req.headers.authorization || "").trim(), "utf8");
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  }
  return isDirectLoopback(req);
}

export function renderPrometheusMetrics(): string {
  const mem = process.memoryUsage();
  const dbSnap = databaseHealth.snapshot();
  const dbHealthy = dbSnap.state === "healthy" ? 1 : 0;
  const hb = getHeartbeatFastPathStats();
  const ingest = getTrafficIngestPipelineStats();

  return [
    "# HELP justforward_process_rss_bytes Resident set size in bytes.",
    "# TYPE justforward_process_rss_bytes gauge",
    `justforward_process_rss_bytes ${mem.rss}`,
    "# HELP justforward_process_heap_used_bytes V8 heap used in bytes.",
    "# TYPE justforward_process_heap_used_bytes gauge",
    `justforward_process_heap_used_bytes ${mem.heapUsed}`,
    "# HELP justforward_process_uptime_seconds Process uptime in seconds.",
    "# TYPE justforward_process_uptime_seconds gauge",
    `justforward_process_uptime_seconds ${Math.floor(process.uptime())}`,
    "# HELP justforward_database_healthy 1 when database is healthy, 0 otherwise.",
    "# TYPE justforward_database_healthy gauge",
    `justforward_database_healthy ${dbHealthy}`,
    "# HELP justforward_heartbeat_fastpath_hits_total Steady-state heartbeat fast-path cache hits.",
    "# TYPE justforward_heartbeat_fastpath_hits_total counter",
    `justforward_heartbeat_fastpath_hits_total ${hb.hits}`,
    "# HELP justforward_heartbeat_fastpath_misses_total Steady-state heartbeat fast-path cache misses.",
    "# TYPE justforward_heartbeat_fastpath_misses_total counter",
    `justforward_heartbeat_fastpath_misses_total ${hb.misses}`,
    "# HELP justforward_traffic_ingest_batches_total Total committed traffic ingest batches.",
    "# TYPE justforward_traffic_ingest_batches_total counter",
    `justforward_traffic_ingest_batches_total ${ingest.batchesCommitted}`,
    "# HELP justforward_traffic_ingest_coalesced_total Total coalesced traffic ingest requests.",
    "# TYPE justforward_traffic_ingest_coalesced_total counter",
    `justforward_traffic_ingest_coalesced_total ${ingest.coalescedRequests}`,
    "",
  ].join("\n");
}

export function registerPrometheusMetricsRoute(app: Express) {
  app.get("/metrics", (req: Request, res: Response) => {
    if (!ENV.metricsEnabled) {
      res.status(404).end();
      return;
    }
    if (!isAuthorizedMetricsRequest(req)) {
      res.status(403).json({ error: "Forbidden" });
      return;
    }
    res.setHeader("Content-Type", "text/plain; version=0.0.4; charset=utf-8");
    res.setHeader("Cache-Control", "no-store");
    res.send(renderPrometheusMetrics());
  });
}
