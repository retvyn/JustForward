import type { Pool } from "mysql2/promise";
import type pg from "pg";
import { getDatabaseKind, getPool, getPostgresPool, getSqlite, type SqliteDatabase } from "./dbRuntime";

export type ColumnType = "id" | "text" | "longtext" | "varchar" | "int" | "bigint" | "real" | "bool" | "epoch";
export type ColumnDef = { name: string; type: ColumnType; notNull?: boolean; primaryKey?: boolean; default?: string | number | boolean | null | "now"; length?: number };
export type TableDef = { name: string; columns: ColumnDef[]; unique?: string[][]; indexes?: string[][] };
export const MIGRATION_TABLES = [
  "users", "hosts", "agent_installations", "tunnels", "tunnel_exit_nodes", "tunnel_hops",
  "forward_rule_tunnel_exits", "forward_rules", "forward_groups", "forward_group_members", "forward_group_events",
  "host_metrics", "host_traffic_counters", "user_traffic_counters", "forward_rule_traffic_counters",
  "resource_traffic_baselines", "traffic_stats", "traffic_stat_buckets",
  "operations_traffic_daily", "operations_source_daily", "operations_source_status", "operations_ip_geo",
  "agent_traffic_reports", "tunnel_latency_stats", "forward_group_latency_stats", "ip_geo_cache",
  "tcping_stats", "probe_counter_snapshots", "forward_tests",
  "user_host_permissions", "user_tunnel_permissions", "user_forward_group_permissions",
  "system_settings", "config_audit_events",
] as const;
const TYPE_MAP: Record<string, ColumnType> = { I: "id", t: "text", L: "longtext", v: "varchar", i: "int", b: "bigint", r: "real", B: "bool", e: "epoch" };
function tbl(name: string, spec: string, unique?: string[][], indexes?: string[][]): TableDef {
  const columns: ColumnDef[] = spec.split(",").map((tok) => {
    if (tok === "id") return { name: "id", type: "id" };
    const m = /^([^:]+):([ItLvibrBe])(\d+)?(!)?(\*)?(?:=(.*))?$/.exec(tok)!;
    const def: ColumnDef = { name: m[1], type: TYPE_MAP[m[2]] };
    if (m[3]) def.length = Number(m[3]);
    if (m[4]) def.notNull = true;
    if (m[5]) def.primaryKey = true;
    if (m[6] !== undefined) {
      const v = m[6];
      def.default = v === "@" ? "now" : v === "T" ? true : v === "F" ? false : v.startsWith("\"") ? JSON.parse(v) : Number(v);
    }
    return def;
  });
  return { name, columns, ...(unique ? { unique } : {}), ...(indexes ? { indexes } : {}) };
}
const tables: TableDef[] = [
  tbl("resource_traffic_baselines", "id,groupId:i!,ruleId:i!,hostId:i!,bytesIn:b!=0,bytesOut:b!=0,dailyIn:b!=0,dailyOut:b!=0,resetDay:e!,resetAt:e!", [["groupId","ruleId","hostId"]], [["ruleId"]]),
  tbl("operations_traffic_daily", "id,dayStart:e!,ruleId:i!,hostId:i!,userId:i!,logicalRuleId:i!,resourceKey:v64!,ruleName:v255!,hostName:v255!,resourceName:v255!,bytesIn:b!=0,bytesOut:b!=0,connections:b!=0", [["dayStart","ruleId","hostId","userId","resourceKey"]], [["dayStart","userId"],["logicalRuleId","dayStart"],["hostId","dayStart"],["resourceKey","dayStart"]]),
  tbl("operations_source_daily", "id,dayStart:e!,ruleId:i!,hostId:i!,ip:v64!,userId:i!,logicalRuleId:i!,bytesIn:b!=0,bytesOut:b!=0,unknownSamples:b!=0,knownSamples:b!=0,lastSeen:e!", [["dayStart","ruleId","hostId","ip"]], [["dayStart","ip"],["userId","dayStart"],["hostId","dayStart"]]),
  tbl("operations_source_status", "id,hostId:i!,status:v32!,lastSeen:e!", [["hostId"]], [["lastSeen"]]),
  tbl("operations_ip_geo", "id,address:v64!,countryCode:v8!,countryName:v128,region:v128,city:v128,isp:v128,datasetVersion:v64!,expiresAt:e!", [["address"]], [["expiresAt"]]),
  tbl("agent_installations", "id,hostId:i!,installationId:v64!,createdAt:e!=@", [["hostId","installationId"]]),
  tbl("probe_counter_snapshots", "id,kind:v16!,refId:i!,hostId:i!,probeKey:v64!,epoch:v64!,totalCount:i!,totalSuccesses:i!,batchCount:i!,batchSuccesses:i!,recordedAt:e!=@", [["hostId","kind","refId","probeKey","epoch","totalCount"]], [["kind","refId","recordedAt"],["recordedAt"]]),
  tbl("users", "id,username:t!,password:t!,googleSubject:v255,googleEmail:v254,googleLinkedAt:e,name:t,email:t,emailVerified:B!=F,emailVerifiedAt:e,displayRemark:t,avatar:t,avatarChangeDay:v16,avatarChangeCount:i!=0,role:v32!=\"user\",accountEnabled:B!=T,mustChangePassword:B!=F,canAddRules:B!=F,forwardAccessPauseReason:v64,maxRules:i!=0,maxPorts:i!=0,allowedForwardTypes:t,allowJustForwardTunnel:B!=F,gostRateLimitIn:i!=0,gostRateLimitOut:i!=0,maxConnections:i!=0,maxIPs:i!=0,balanceCents:b!=0,manualCanAddRules:B!=F,manualMaxRules:i!=0,manualMaxPorts:i!=0,manualMaxConnections:i!=0,manualMaxIPs:i!=0,manualAllowJustForwardTunnel:B!=F,manualGostRateLimitIn:i!=0,manualGostRateLimitOut:i!=0,manualTrafficLimit:b!=0,manualExpiresAt:e,trafficLimit:b!=0,trafficUsed:b!=0,trafficBillingResetBytes:b!=0,expiresAt:e,trafficAutoReset:B!=F,trafficResetDay:i!=1,lastTrafficReset:e,lastAutoTrafficReset:e,telegramId:t,telegramUsername:t,telegramFirstName:t,telegramLastName:t,discordId:v32,discordUsername:t,discordLinkedAt:e,discordLastSeenAt:e,discordAnnouncementSubscribed:B!=F,ruleTableLayout:t,hostTableLayout:t,discordBindCode:v64,discordBindCodeExpiresAt:e,discordLoginCode:v64,discordLoginCodeExpiresAt:e,telegramLinkedAt:e,telegramLastSeenAt:e,telegramAnnouncementSubscribed:B!=F,telegramBindCode:t,telegramBindCodeExpiresAt:e,telegramLoginCode:t,telegramLoginCodeExpiresAt:e,browserSessionToken:t,mobileSessionToken:t,telegramSessionToken:t,createdAt:e!=@,updatedAt:e!=@,lastSignedIn:e!=@", [["username"],["googleSubject"],["telegramId"],["telegramBindCode"],["telegramLoginCode"],["discordId"],["discordBindCode"],["discordLoginCode"]]),
  tbl("auth_sessions", "id,sid:v80!,userId:i!,kind:v32!=\"browser\",expiresAt:e!,revokedAt:e,revokeReason:v64,createdAt:e!=@,lastSeenAt:e!=@", [["sid"]], [["userId"],["userId","kind"],["expiresAt"],["revokedAt"]]),
  tbl("api_idempotency_keys", "id,key:v128!,scope:v64!,userId:i!,requestHash:v64!,responseJson:L,createdAt:e!=@,expiresAt:e!", [["scope","key"]], [["expiresAt"],["userId","scope"]]),
  tbl("hosts", "id,name:t!,ip:t!,ipv4:t,ipv6:t,hostType:v32!=\"slave\",ipv4Addresses:t,ipv6Addresses:t,preferredIpv4:t,preferredIpv6:t,agentToken:t,agentInstallationId:v64,entryIp:t,tunnelEntryIp:t,osInfo:t,cpuInfo:t,agentPanelUrlEnabled:B!=F,agentPanelUrl:t,memoryTotal:b,agentVersion:t,mimicAvailable:B,mimicVersion:t,mimicStatus:v64,mimicMessage:t,mimicCheckedAt:e,mimicRuntimeStatus:v32,mimicRuntimeMessage:t,mimicRuntimeCheckedAt:e,agentBootId:v128,agentBootedAt:e,agentProcessId:i,agentProcessStartedAt:e,agentLastReceivedRevision:b!=0,agentLastAppliedRevision:b!=0,agentLastReceivedHash:v64,agentLastAppliedHash:v64,agentRecoveryStartedAt:e,agentRecoveryCompletedAt:e,agentRecoveryExpected:i!=0,agentRecoveryReady:i!=0,agentUpgradeRequested:B!=F,agentUpgradeTargetVersion:t,agentUpgradeReleaseVersion:t,agentUpgradeRequestedAt:e,purchasedAt:e,stoppedAt:e,renewalCostCents:b,renewalCurrency:v3,billingCycleMonths:i!=1,billingMonth:i!=1,billingDay:i!=1,expiryHandling:v24!=\"none\",trafficLimit:b!=0,trafficMeasureMode:v16!=\"both\",trafficFailoverEnabled:B!=F,trafficFailoverThresholdPercent:i!=100,trafficFailoverExcluded:B!=F,trafficShutdownEnabled:B!=F,trafficShutdownThresholdPercent:i!=100,trafficShutdownTriggered:B!=F,hostStatusNotifyEnabled:B!=T,resourceAlertConfig:t,telegramTrafficAlertEnabled:B!=F,trafficAlertThresholdPercent:i!=20,telegramRenewalReminderEnabled:B!=F,renewalReminderDays:i!=3,trafficAutoReset:B!=F,trafficResetDay:i!=1,lastTrafficReset:e,ddnsEnabled:B!=F,ddnsDomain:t,ddnsRecordType:v8!=\"A\",ddnsIpVersion:v8!=\"ipv4\",ddnsAddressMode:v16!=\"primary\",lastDdnsValue:t,lastDdnsAt:e,lastDdnsError:t,networkInterface:t,sortOrder:i!=0,geoCountryCodeOverride:v2,geoCountryCode:v8,geoCountryName:t,geoRegion:t,geoEmoji:v16,geoLatitudeMicro:i,geoLongitudeMicro:i,geoUpdatedAt:e,portRangeStart:i,portRangeEnd:i,portAllowlist:t,blockHttp:B!=F,blockSocks:B!=F,blockTls:B!=F,isOnline:B!=F,lastHeartbeat:e,userId:i!,createdAt:e!=@,updatedAt:e!=@", undefined, [["userId"],["userId","sortOrder"],["userId","createdAt"],["agentToken"],["isOnline","lastHeartbeat"],["trafficFailoverExcluded"]]),
  tbl("forward_rules", "id,hostId:i!,name:t!,forwardType:v32!=\"iptables\",justforwardTcpMode:v16!=\"sockmap\",protocol:v16!=\"both\",gostMode:v32!=\"direct\",gostRelayHost:t,gostRelayPort:i,tunnelId:i,tunnelExitPort:i,forwardGroupId:i,forwardGroupRuleId:i,forwardGroupMemberId:i,isForwardGroupTemplate:B!=F,sourcePort:i!,targetIp:t!,targetPort:i!,rateLimitMbps:i!=0,trafficLimit:b!=0,trafficMode:v16!=\"both\",expiresAt:e,ruleLimitReason:v32,adminManaged:B!=F,quotaUsedIn:b,quotaUsedOut:b,telegramErrorNotifyEnabled:B!=F,blockHttp:B!=F,blockSocks:B!=F,blockTls:B!=F,proxyProtocolReceive:B!=F,proxyProtocolSend:B!=F,proxyProtocolExitReceive:B!=F,proxyProtocolExitSend:B!=F,proxyProtocolVersion:i!=1,tcpFastOpen:B!=F,zeroCopy:B!=F,udpOverTcp:B!=F,udpOverTcpPort:i,protocolBlockReason:t,isEnabled:B!=T,failoverEnabled:B!=F,failoverTargets:t,failoverStrategy:v32!=\"fallback\",failoverSeconds:i!=60,recoverSeconds:i!=120,autoFailback:B!=T,udpExpectReply:B!=F,disabledByTunnel:B!=F,disabledByGroup:B!=F,disabledByUser:B!=F,isRunning:B!=F,pendingDelete:B!=F,runtimeDiagnostic:t,sortOrder:i!=0,userId:i!,createdAt:e!=@,updatedAt:e!=@", undefined, [["hostId"],["hostId","createdAt"],["hostId","sourcePort","pendingDelete","isEnabled"],["userId"],["userId","sortOrder"],["userId","createdAt"],["userId","pendingDelete","createdAt"],["tunnelId"],["forwardGroupId"],["forwardGroupId","isForwardGroupTemplate","pendingDelete"],["forwardGroupRuleId"],["forwardGroupRuleId","pendingDelete"],["forwardGroupMemberId"],["forwardGroupMemberId","pendingDelete"]]),
  tbl("forward_groups", "id,name:t!,remark:t,groupType:v32!=\"host\",groupMode:v32!=\"failover\",exitStrategy:v32!=\"round_robin\",entryGroupId:i,forwardType:v32!=\"iptables\",justforwardTcpMode:v16!=\"sockmap\",failoverRuntimeInheritanceEnabled:B!=F,domain:t,recordType:v16!=\"A\",sourcePort:i!=1,protocol:v16!=\"both\",targetIp:t!,targetPort:i!=1,rateLimitMbps:i!=0,trafficMultiplier:i!=100,portRangeStart:i,portRangeEnd:i,proxyProtocolReceive:B!=F,proxyProtocolSend:B!=F,proxyProtocolExitReceive:B!=F,proxyProtocolExitSend:B!=F,proxyProtocolVersion:i!=1,tcpFastOpen:B!=F,zeroCopy:B!=F,udpOverTcp:B!=F,udpOverTcpPort:i,failoverEnabled:B!=F,failoverTargets:t,failoverStrategy:v32!=\"fallback\",failoverSeconds:i!=60,recoverSeconds:i!=120,chinaHealthCheckEnabled:B!=F,chinaHealthCheckTarget:t,telegramSwitchNotifyEnabled:B!=F,ddnsAutoResolveEnabled:B!=T,autoFailback:B!=T,udpExpectReply:B!=F,isEnabled:B!=T,activeMemberId:i,lastDdnsValue:t,lastDdnsAt:e,lastFailoverAt:e,lastStatus:v32!=\"unknown\",lastMessage:t,sortOrder:i!=0,userId:i!,createdAt:e!=@,updatedAt:e!=@", undefined, [["userId"],["userId","sortOrder"],["userId","createdAt"],["isEnabled"],["activeMemberId"],["entryGroupId"]]),
  tbl("forward_group_members", "id,groupId:i!,memberType:v32!,hostId:i,tunnelId:i,connectHost:t,priority:i!=0,ruleId:i,syncDiagnostic:t,isEnabled:B!=T,healthStatus:v32!=\"unknown\",lastLatencyMs:i,chinaHealthStatus:v32!=\"unknown\",chinaHealthLatencyMs:i,chinaHealthCheckedAt:e,failureSince:e,healthySince:e,lastCheckedAt:e,createdAt:e!=@,updatedAt:e!=@", undefined, [["groupId","priority"],["ruleId"],["hostId"],["tunnelId"]]),
  tbl("forward_group_events", "id,groupId:i!,memberId:i,type:v32!,message:t,createdAt:e!=@", undefined, [["groupId","createdAt"],["createdAt","groupId"],["memberId"]]),
  tbl("tunnels", "id,name:t!,entryGroupId:i,exitGroupId:i,entryHostId:i!,exitHostId:i!,mode:v32!=\"tls\",relayMode:v16!=\"chain\",protocolVersion:v8!=\"v1\",certDomain:t,connectionDirection:v8!=\"forward\",reverseConnectHost:t,reverseListenPort:i!=0,reverseCertPem:t,reverseKeyPem:t,v3Transport:v8,v3Host:t,v3Path:t,v3UserAgent:t,v3ServerName:t,v3Multiplex:B,certPem:t,certKeyPem:t,secret:t,listenPort:i!,mimicPort:i!=0,rateLimitMbps:i!=0,trafficMultiplier:i!=100,trafficPaddingEnabled:B!=F,trafficPaddingRatio:i!=0,trafficPaddingMaxMbps:i!=0,portRangeStart:i,portRangeEnd:i,networkType:v32!=\"public\",connectHost:t,proxyProtocolReceive:B!=F,proxyProtocolSend:B!=F,proxyProtocolExitReceive:B!=F,proxyProtocolExitSend:B!=F,proxyProtocolVersion:i!=1,tcpFastOpen:B!=F,udpOverTcp:B!=F,blockHttp:B!=F,blockSocks:B!=F,blockTls:B!=F,loadBalanceEnabled:B!=F,loadBalanceStrategy:v32!=\"round_robin\",udpExpectReply:B!=F,isEnabled:B!=T,disabledByGroup:B!=F,isRunning:B!=F,lastLatencyMs:i,lastTestStatus:t,lastTestMessage:L,lastTestAt:e,sortOrder:i!=0,userId:i!,createdAt:e!=@,updatedAt:e!=@", undefined, [["entryGroupId"],["exitGroupId"],["entryHostId"],["exitHostId"],["userId"],["userId","sortOrder"],["userId","createdAt"]]),
  tbl("tunnel_exit_nodes", "id,tunnelId:i!,seq:i!,hostId:i!,listenPort:i!,mimicPort:i!=0,connectHost:t,isEnabled:B!=T,createdAt:e!=@,updatedAt:e!=@", [["tunnelId","seq"]], [["tunnelId"],["hostId"],["hostId","listenPort"]]),
  tbl("tunnel_hops", "id,tunnelId:i!,seq:i!,hostId:i!,listenPort:i!=0,mimicPort:i!=0,connectHost:t", [["tunnelId","seq"]], [["tunnelId"],["hostId"]]),
  tbl("forward_rule_tunnel_exits", "id,ruleId:i!,tunnelId:i!,exitNodeId:i!,exitSeq:i!,exitHostId:i!,tunnelExitPort:i!,createdAt:e!=@,updatedAt:e!=@", [["ruleId","exitNodeId"],["ruleId","exitSeq"]], [["ruleId"],["tunnelId"],["exitHostId"],["exitHostId","tunnelExitPort"]]),
  tbl("host_metrics", "id,hostId:i!,cpuUsage:i,load1:r,load5:r,load15:r,memoryUsage:i,memoryUsed:b,swapUsage:i,swapUsed:b,swapTotal:b,networkIn:b,networkOut:b,diskUsage:i,diskUsed:b,diskTotal:b,uptime:b,recordedAt:e!=@", undefined, [["hostId","recordedAt"],["recordedAt","hostId"]]),
  tbl("host_traffic_counters", "id,hostId:i!,bytesIn:b!=0,bytesOut:b!=0,lastSystemIn:b,lastSystemOut:b,lastDeltaIn:b!=0,lastDeltaOut:b!=0,lastAgentBootId:v128,lastReportedAt:e,resetAt:e,createdAt:e!=@,updatedAt:e!=@", [["hostId"]], [["updatedAt"],["lastReportedAt"]]),
  tbl("user_traffic_counters", "id,userId:i!,bytesIn:b!=0,bytesOut:b!=0,connections:i!=0,createdAt:e!=@,updatedAt:e!=@", [["userId"]], [["updatedAt"]]),
  tbl("forward_rule_traffic_counters", "id,ruleId:i!,hostId:i!,userId:i!,bytesIn:b!=0,bytesOut:b!=0,connections:i!=0,createdAt:e!=@,updatedAt:e!=@", [["ruleId","hostId"]], [["userId"],["ruleId"],["hostId"],["updatedAt"]]),
  tbl("traffic_stats", "id,ruleId:i!,hostId:i!,bytesIn:b!=0,bytesOut:b!=0,connections:i!=0,recordedAt:e!=@", undefined, [["ruleId","recordedAt"],["hostId","recordedAt"],["recordedAt","ruleId"],["recordedAt","hostId"]]),
  tbl("traffic_stat_buckets", "id,bucketStart:e!,bucketMinutes:i!=30,userId:i!,ruleId:i!,hostId:i!,bytesIn:b!=0,bytesOut:b!=0,connections:i!=0,updatedAt:e!=@", [["bucketStart","bucketMinutes","ruleId","hostId"]], [["userId","bucketStart"],["bucketStart","userId"],["bucketMinutes","bucketStart"],["bucketMinutes","userId","bucketStart"],["bucketMinutes","ruleId","bucketStart"],["bucketMinutes","hostId","bucketStart"],["ruleId","bucketStart"],["hostId","bucketStart"]]),
  tbl("agent_traffic_reports", "id,hostId:i!,producerId:v128,reportId:v128!,receivedAt:e!=@", [["hostId","reportId"]], [["receivedAt"],["hostId","producerId"]]),
  tbl("tunnel_latency_stats", "id,tunnelId:i!,seriesKey:v64,seriesLabel:t,latencyMs:i,isTimeout:B!=F,probeCount:i!=1,probeSuccesses:i!=0,recordedAt:e!=@", undefined, [["tunnelId","recordedAt"],["tunnelId","seriesKey","recordedAt"],["recordedAt","tunnelId"]]),
  tbl("forward_group_latency_stats", "id,groupId:i!,latencyMs:i,isTimeout:B!=F,probeCount:i!=1,probeSuccesses:i!=0,recordedAt:e!=@", undefined, [["groupId","recordedAt"],["recordedAt","groupId"]]),
  tbl("ip_geo_cache", "id,address:v253!,resolvedAddress:v64!,geoCountryCode:v8!,geoCountryName:t,geoRegion:t,geoEmoji:v16,geoLatitudeMicro:i,geoLongitudeMicro:i,provider:v32!=\"ipapi.co\",fetchedAt:e!=@,expiresAt:e!", [["address"]], [["resolvedAddress"],["expiresAt"]]),
  tbl("tcping_stats", "id,ruleId:i!,hostId:i!,latencyMs:i,isTimeout:B!=F,probeCount:i!=1,probeSuccesses:i!=0,healthStatus:v16,healthPending:B!=F,recordedAt:e!=@", undefined, [["ruleId","recordedAt"],["hostId","recordedAt"],["recordedAt","ruleId"],["recordedAt","hostId"]]),
  tbl("forward_tests", "id,ruleId:i!,hostId:i!,userId:i!,status:v32!=\"pending\",listenOk:B!=F,targetReachable:B!=F,forwardOk:B!=F,latencyMs:i,message:L,requestMessage:t,batchId:v96,batchSettled:B!=F,firstDispatchedAt:e,createdAt:e!=@,updatedAt:e!=@", undefined, [["ruleId","createdAt"],["hostId","status"],["batchId"],["batchSettled","batchId"],["status","createdAt"],["status","updatedAt"],["updatedAt"]]),
  tbl("user_host_permissions", "id,userId:i!,hostId:i!,createdAt:e!=@", [["userId","hostId"]], [["hostId"]]),
  tbl("user_tunnel_permissions", "id,userId:i!,tunnelId:i!,createdAt:e!=@", [["userId","tunnelId"]], [["tunnelId"]]),
  tbl("user_forward_group_permissions", "id,userId:i!,forwardGroupId:i!,createdAt:e!=@", [["userId","forwardGroupId"]], [["forwardGroupId"]]),
  tbl("system_settings", "key:v191!*,value:L,updatedAt:e!=@"),
  tbl("config_audit_events", "id,resourceType:v32!,resourceId:i!,hostId:i,action:v32!,source:v64!=\"system\",actorUserId:i,actorName:t,requestId:v64,requestPath:t,beforeJson:t,afterJson:t,diffJson:t,configHash:v64!,createdAt:e!=@", undefined, [["resourceType","resourceId","id"],["hostId","id"],["actorUserId","id"]]),
];
const SEED_SETTINGS = [["authCaptchaEnabled", "true"], ["authCaptchaProvider", "random"], ["allowPrivateRuleTargets", "false"], ["sequentialPortAllocation", "true"]] as const;
const BACKFILL_MARKER = "last-auto-traffic-reset-backfill-v1";
export const getDatabaseTableDefs = (): readonly TableDef[] => tables;
type SchemaKind = "mysql" | "sqlite" | "postgresql";
const q = (k: SchemaKind, id: string) => (k === "mysql" ? `\`${id.replace(/`/g, "``")}\`` : `"${id.replace(/"/g, "\"\"")}"`);
const idxName = (pre: string, t: string, cols: string[]) => `${pre}_${t}_${cols.join("_")}`.slice(0, 60);
const isLegacyHostProducerCols = (cols: string[]) => cols.length === 2 && cols.includes("hostId") && cols.includes("producerId");

function dropLegacyAgentTrafficProducerUniqueSqlite(sqlite: SqliteDatabase, tableDef: TableDef) {
  const idxList = sqlite.prepare(`PRAGMA index_list(${q("sqlite", "agent_traffic_reports")})`).all() as Array<{ name?: string; unique?: number; origin?: string }>;
  const dropNames: string[] = [];
  let needsRebuild = false;
  for (const idx of idxList) {
    if (Number(idx.unique) !== 1 || !idx.name) continue;
    const cols = (sqlite.prepare(`PRAGMA index_info(${q("sqlite", idx.name)})`).all() as Array<{ name?: string }>).map((c) => String(c.name || ""));
    if (!isLegacyHostProducerCols(cols)) continue;
    if (idx.origin === "c") dropNames.push(idx.name);
    else needsRebuild = true;
  }
  for (const name of dropNames) sqlite.exec(`DROP INDEX IF EXISTS ${q("sqlite", name)}`);
  if (!needsRebuild) return;
  const tmp = "agent_traffic_reports__jf_rebuild", colList = tableDef.columns.map((c) => q("sqlite", c.name)).join(", ");
  sqlite.transaction(() => {
    sqlite.exec(`DROP TABLE IF EXISTS ${q("sqlite", tmp)}`);
    sqlite.exec(`CREATE TABLE ${q("sqlite", tmp)} (${tableDef.columns.map((c) => colSql("sqlite", c)).filter(Boolean).join(", ")})`);
    sqlite.exec(`INSERT OR IGNORE INTO ${q("sqlite", tmp)} (${colList}) SELECT ${colList} FROM ${q("sqlite", "agent_traffic_reports")}`);
    sqlite.exec(`DROP TABLE ${q("sqlite", "agent_traffic_reports")}`);
    sqlite.exec(`ALTER TABLE ${q("sqlite", tmp)} RENAME TO ${q("sqlite", "agent_traffic_reports")}`);
  })();
  console.info("[DatabaseSchema] SQLite rebuilt agent_traffic_reports to drop legacy inline UNIQUE(hostId, producerId) constraint");
}

function defSql(k: SchemaKind, v: ColumnDef["default"], t?: ColumnType) {
  if (v === undefined || v === null || (k === "mysql" && (t === "text" || t === "longtext"))) return "";
  if (v === "now") return k === "mysql" ? " DEFAULT (UNIX_TIMESTAMP())" : k === "postgresql" ? " DEFAULT (EXTRACT(EPOCH FROM NOW())::INT)" : " DEFAULT (unixepoch())";
  if (typeof v === "boolean") return k === "postgresql" ? ` DEFAULT ${v ? "TRUE" : "FALSE"}` : ` DEFAULT ${v ? 1 : 0}`;
  return typeof v === "number" ? ` DEFAULT ${v}` : ` DEFAULT '${String(v).replace(/'/g, "''")}'`;
}

function colSql(k: SchemaKind, col: ColumnDef, forAlter = false) {
  const n = q(k, col.name);
  if (col.type === "id") return forAlter ? "" : k === "mysql" ? `${n} BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY` : k === "postgresql" ? `${n} BIGSERIAL PRIMARY KEY` : `${n} INTEGER PRIMARY KEY AUTOINCREMENT`;
  const vc = `VARCHAR(${col.length || 191})`;
  const t = k === "sqlite" ? (col.type === "varchar" || col.type === "text" || col.type === "longtext" ? "TEXT" : col.type === "real" ? "REAL" : "INTEGER")
    : k === "postgresql" ? ({ text: "TEXT", longtext: "TEXT", varchar: vc, int: "INTEGER", bigint: "BIGINT", real: "DOUBLE PRECISION", bool: "BOOLEAN", epoch: "INTEGER" } as Record<ColumnType, string>)[col.type]
    : ({ text: "TEXT", longtext: "LONGTEXT", varchar: vc, int: "INT", bigint: "BIGINT", real: "DOUBLE", bool: "BOOLEAN", epoch: "INT" } as Record<ColumnType, string>)[col.type];
  return `${n} ${t}${col.notNull ? " NOT NULL" : ""}${defSql(k, col.default, col.type)}${!forAlter && col.primaryKey ? " PRIMARY KEY" : ""}`;
}

function mysqlKey(table: string, pre: string, cols: string[]) {
  const rawName = idxName(pre, table, cols);
  const expr = cols.map((c) => { const d = tables.find((t) => t.name === table)?.columns.find((x) => x.name === c); const qi = q("mysql", c); return d?.type === "text" || d?.type === "longtext" ? `${qi}(191)` : qi; }).join(", ");
  return { name: q("mysql", rawName), expr, rawName };
}

async function myQ(pool: Pool, sql: string, ctx: string, dupCode?: string) {
  try { return await pool.query(sql); } catch (e: any) {
    const code = String(e?.code || ""), errno = Number(e?.errno);
    if (dupCode && (code === dupCode || errno === (dupCode === "ER_DUP_FIELDNAME" ? 1060 : 1061))) return;
    console.error(`[DatabaseSchema] MySQL migration failed ${ctx} code=${/^[A-Z0-9_]+$/.test(code) ? code : "UNKNOWN"}`);
    throw e;
  }
}

async function ensureMysqlSchema(pool: Pool) {
  let addCol = 0, addIdx = 0, wide = 0;
  for (const t of tables) {
    const cols = t.columns.map((c) => colSql("mysql", c)).filter(Boolean);
    const uniq = (t.unique || []).map((cs) => { const k = mysqlKey(t.name, "uniq", cs); return `UNIQUE KEY ${k.name} (${k.expr})`; });
    const idxs = (t.indexes || []).map((cs) => { const k = mysqlKey(t.name, "idx", cs); return `KEY ${k.name} (${k.expr})`; });
    await myQ(pool, `CREATE TABLE IF NOT EXISTS ${q("mysql", t.name)} (${[...cols, ...uniq, ...idxs].join(", ")}) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`, `create ${t.name}`);
    const exCols = new Map(((await myQ(pool, `SHOW COLUMNS FROM ${q("mysql", t.name)}`, `cols ${t.name}`))![0] as Array<{ Field: string; Type: string }>).map((r) => [r.Field, r.Type]));
    const idxRows = (await myQ(pool, `SHOW INDEX FROM ${q("mysql", t.name)}`, `idxs ${t.name}`))![0] as Array<{ Key_name: string; Column_name?: string; Non_unique?: number }>;
    const exIdxs = new Set(idxRows.map((r) => r.Key_name));
    if (t.name === "agent_traffic_reports") {
      const uniqCols = new Map<string, string[]>();
      for (const r of idxRows) {
        if (Number(r.Non_unique) !== 0 || !r.Key_name || r.Key_name === "PRIMARY" || !r.Column_name) continue;
        const list = uniqCols.get(r.Key_name) || [];
        list.push(r.Column_name);
        uniqCols.set(r.Key_name, list);
      }
      for (const [keyName, cols] of uniqCols) {
        if (!isLegacyHostProducerCols(cols)) continue;
        await pool.query(`ALTER TABLE ${q("mysql", "agent_traffic_reports")} DROP INDEX ${q("mysql", keyName)}`).catch(() => undefined);
        exIdxs.delete(keyName);
      }
    }
    for (const c of t.columns) {
      if (c.type === "id") continue;
      if (!exCols.has(c.name)) { await myQ(pool, `ALTER TABLE ${q("mysql", t.name)} ADD COLUMN ${colSql("mysql", c, true)}`, `add ${t.name}.${c.name}`, "ER_DUP_FIELDNAME"); addCol++; }
      else if (c.type === "longtext" && exCols.get(c.name)?.toLowerCase() !== "longtext") { await myQ(pool, `ALTER TABLE ${q("mysql", t.name)} MODIFY COLUMN ${colSql("mysql", c, true)}${c.notNull ? "" : " NULL"}`, `widen ${t.name}.${c.name}`); wide++; }
    }
    for (const [pre, groups] of [["idx", t.indexes || []], ["uniq", t.unique || []]] as const) {
      for (const cs of groups) {
        const k = mysqlKey(t.name, pre, cs); if (exIdxs.has(k.rawName)) continue;
        await myQ(pool, `ALTER TABLE ${q("mysql", t.name)} ADD ${pre === "uniq" ? "UNIQUE " : ""}INDEX ${k.name} (${k.expr})`, `idx ${t.name}.${k.rawName}`, "ER_DUP_KEYNAME");
        addIdx++; exIdxs.add(k.rawName);
      }
    }
  }
  if (addCol || addIdx || wide) console.info(`[DatabaseSchema] MySQL schema updated columns=${addCol} indexes=${addIdx} widened=${wide}`);
  for (const [k, v] of SEED_SETTINGS) await pool.execute("INSERT INTO system_settings (`key`, value, updatedAt) VALUES (?, ?, UNIX_TIMESTAMP()) ON DUPLICATE KEY UPDATE `key` = `key`", [k, v]);
  const [rows] = await pool.query<any[]>("SELECT `key` FROM `system_settings` WHERE `key` = ? LIMIT 1", [BACKFILL_MARKER]);
  if (!rows.length) {
    await pool.query("UPDATE `users` SET `lastAutoTrafficReset` = `lastTrafficReset` WHERE `lastAutoTrafficReset` IS NULL AND `lastTrafficReset` IS NOT NULL");
    await pool.execute("INSERT INTO system_settings (`key`, value, updatedAt) VALUES (?, '1', UNIX_TIMESTAMP()) ON DUPLICATE KEY UPDATE `key` = `key`", [BACKFILL_MARKER]);
  }
}

async function ensurePostgresqlSchema(pool: pg.Pool) {
  const names = tables.map((t) => t.name);
  const readCols = async (ns: string[]) => (await pool.query<{ table_name: string; column_name: string }>(`SELECT t.table_name, a.attname AS column_name FROM unnest($1::text[]) AS t(table_name) JOIN pg_catalog.pg_attribute a ON a.attrelid = pg_catalog.to_regclass(pg_catalog.quote_ident(t.table_name)) WHERE a.attnum > 0 AND NOT a.attisdropped`, [ns])).rows;
  const grp = <T extends { table_name: string }>(rows: T[], pick: (r: T) => string) => { const m = new Map<string, Set<string>>(); for (const r of rows) { let s = m.get(r.table_name); if (!s) { s = new Set(); m.set(r.table_name, s); } s.add(pick(r)); } return m; };
  const exCols = grp(await readCols(names), (r) => r.column_name);
  const exIdxs = grp((await pool.query<{ table_name: string; index_name: string }>(`SELECT t.table_name, c.relname AS index_name FROM unnest($1::text[]) AS t(table_name) JOIN pg_catalog.pg_index i ON i.indrelid = pg_catalog.to_regclass(pg_catalog.quote_ident(t.table_name)) JOIN pg_catalog.pg_class c ON c.oid = i.indexrelid`, [names])).rows, (r) => r.index_name);
  let addT = 0, addC = 0, addI = 0;
  for (const t of tables) {
    if (!exCols.has(t.name)) { await pool.query(`CREATE TABLE IF NOT EXISTS ${q("postgresql", t.name)} (${t.columns.map((c) => colSql("postgresql", c)).filter(Boolean).join(", ")})`); exCols.set(t.name, new Set((await readCols([t.name])).map((r) => r.column_name))); addT++; }
    for (const c of t.columns) { if (c.type === "id" || exCols.get(t.name)!.has(c.name)) continue; await pool.query(`ALTER TABLE ${q("postgresql", t.name)} ADD COLUMN IF NOT EXISTS ${colSql("postgresql", c, true)}`); exCols.get(t.name)!.add(c.name); addC++; }
    if (t.name === "agent_traffic_reports") {
      const pgUniq = (await pool.query<{ index_name: string; constraint_name: string | null; column_name: string }>(
        `SELECT c.relname AS index_name, con.conname AS constraint_name, a.attname AS column_name FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid = i.indexrelid LEFT JOIN pg_catalog.pg_constraint con ON con.conindid = i.indexrelid JOIN pg_catalog.pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey) WHERE i.indrelid = pg_catalog.to_regclass('agent_traffic_reports') AND i.indisunique AND NOT i.indisprimary`
      )).rows;
      const byIdx = new Map<string, { constraint: string | null; cols: string[] }>();
      for (const r of pgUniq) {
        const e = byIdx.get(r.index_name) || { constraint: r.constraint_name, cols: [] };
        e.cols.push(r.column_name);
        byIdx.set(r.index_name, e);
      }
      for (const [iname, info] of byIdx) {
        if (!isLegacyHostProducerCols(info.cols)) continue;
        if (info.constraint) await pool.query(`ALTER TABLE ${q("postgresql", "agent_traffic_reports")} DROP CONSTRAINT IF EXISTS ${q("postgresql", info.constraint)}`).catch(() => undefined);
        else await pool.query(`DROP INDEX IF EXISTS ${q("postgresql", iname)}`).catch(() => undefined);
        exIdxs.get(t.name)?.delete(iname);
      }
    }
    for (const [pre, groups] of [["idx", t.indexes || []], ["uniq", t.unique || []]] as const) {
      for (const cs of groups) {
        const n = idxName(pre, t.name, cs); if (exIdxs.get(t.name)?.has(n)) continue;
        await pool.query(`CREATE ${pre === "uniq" ? "UNIQUE " : ""}INDEX IF NOT EXISTS ${q("postgresql", n)} ON ${q("postgresql", t.name)} (${cs.map((c) => q("postgresql", c)).join(", ")})`); addI++;
      }
    }
  }
  if (addT || addC || addI) console.info(`[DatabaseSchema] PostgreSQL schema updated tables=${addT} columns=${addC} indexes=${addI}`);
  await pool.query(`INSERT INTO system_settings ("key", value, "updatedAt") VALUES ${SEED_SETTINGS.map((_, i) => `($${i * 2 + 1}, $${i * 2 + 2}, EXTRACT(EPOCH FROM NOW())::INT)`).join(", ")} ON CONFLICT ("key") DO NOTHING`, SEED_SETTINGS.flatMap(([k, v]) => [k, v]));
  await pool.query(`WITH claimed AS (INSERT INTO "system_settings" ("key", value, "updatedAt") VALUES ($1, '1', EXTRACT(EPOCH FROM NOW())::INT) ON CONFLICT ("key") DO NOTHING RETURNING "key") UPDATE "users" SET "lastAutoTrafficReset" = "lastTrafficReset" WHERE "lastAutoTrafficReset" IS NULL AND "lastTrafficReset" IS NOT NULL AND EXISTS (SELECT 1 FROM claimed)`, [BACKFILL_MARKER]);
}

function ensureSqliteSchema(sqlite: SqliteDatabase) {
  for (const t of tables) {
    sqlite.exec(`CREATE TABLE IF NOT EXISTS ${q("sqlite", t.name)} (${t.columns.map((c) => colSql("sqlite", c)).filter(Boolean).join(", ")})`);
    const ex = new Set((sqlite.prepare(`PRAGMA table_info(${q("sqlite", t.name)})`).all() as Array<{ name?: string }>).map((r) => String(r?.name || "")));
    for (const c of t.columns) { if (c.type === "id" || ex.has(c.name)) continue; sqlite.exec(`ALTER TABLE ${q("sqlite", t.name)} ADD COLUMN ${colSql("sqlite", c, true)}`); ex.add(c.name); }
    if (t.name === "agent_traffic_reports") dropLegacyAgentTrafficProducerUniqueSqlite(sqlite, t);
    for (const [pre, groups] of [["idx", t.indexes || []], ["uniq", t.unique || []]] as const) {
      for (const cs of groups) sqlite.exec(`CREATE ${pre === "uniq" ? "UNIQUE " : ""}INDEX IF NOT EXISTS ${q("sqlite", idxName(pre, t.name, cs))} ON ${q("sqlite", t.name)} (${cs.map((c) => q("sqlite", c)).join(", ")})`);
    }
  }
  const ins = sqlite.prepare("INSERT OR IGNORE INTO system_settings (key, value, updatedAt) VALUES (?, ?, unixepoch())");
  for (const [k, v] of SEED_SETTINGS) ins.run(k, v);
  sqlite.transaction(() => {
    if (sqlite.prepare("INSERT OR IGNORE INTO system_settings (key, value, updatedAt) VALUES (?, '1', unixepoch())").run(BACKFILL_MARKER).changes === 0) return;
    sqlite.exec('UPDATE "users" SET "lastAutoTrafficReset" = "lastTrafficReset" WHERE "lastAutoTrafficReset" IS NULL AND "lastTrafficReset" IS NOT NULL');
  })();
}

export async function ensureDatabaseSchema(target?: Pool | pg.Pool | SqliteDatabase) {
  if (target) {
    if ("prepare" in target) ensureSqliteSchema(target as SqliteDatabase);
    else if ("getConnection" in target) await ensureMysqlSchema(target as unknown as Pool);
    else await ensurePostgresqlSchema(target as pg.Pool);
    return;
  }
  const kind = getDatabaseKind();
  if (kind === "sqlite") { const s = getSqlite(); if (!s) throw new Error("SQLite database is not connected"); ensureSqliteSchema(s); }
  else if (kind === "postgresql") { const p = getPostgresPool(); if (!p) throw new Error("PostgreSQL database is not connected"); await ensurePostgresqlSchema(p); }
  else { const p = getPool(); if (!p) throw new Error("MySQL database is not connected"); await ensureMysqlSchema(p); }
}
