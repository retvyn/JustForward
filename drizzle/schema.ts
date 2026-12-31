import fs from "node:fs";
import path from "node:path";
import { sql } from "drizzle-orm";
import { bigint as mysqlBigint, boolean as mysqlBoolean, customType, double as mysqlDouble, int as mysqlInt, longtext as mysqlLongText, mysqlTable, serial as mysqlSerial, text as mysqlText, varchar as mysqlVarchar } from "drizzle-orm/mysql-core";
import { integer as sqliteInteger, real as sqliteReal, sqliteTable, text as sqliteText, type SQLiteBooleanBuilderInitial, type SQLiteIntegerBuilderInitial, type SQLiteRealBuilderInitial, type SQLiteTextBuilderInitial, type SQLiteTimestampBuilderInitial } from "drizzle-orm/sqlite-core";
import { bigint as pgBigint, bigserial as pgBigSerial, boolean as pgBoolean, customType as pgCustomType, doublePrecision as pgDouble, integer as pgInteger, pgTable, text as pgText, varchar as pgVarchar } from "drizzle-orm/pg-core";

export type DatabaseDialect = "mysql" | "sqlite" | "postgresql";
const trimEnv = (v: unknown) => String(v ?? "").trim();
const defaultDataFile = (name: string) => (process.platform !== "win32" && fs.existsSync("/data") ? `/data/${name}` : path.resolve(process.cwd(), "data", name));
const normDialect = (v: unknown): DatabaseDialect | "" => { const t = trimEnv(v).toLowerCase(); return t === "postgresql" || t === "postgres" || t === "pg" ? "postgresql" : t === "mysql" || t === "sqlite" ? t : ""; };
const hasServerCfg = (c: unknown) => Boolean(c && typeof c === "object" && trimEnv((c as Record<string, unknown>).host) && trimEnv((c as Record<string, unknown>).user) && trimEnv((c as Record<string, unknown>).database));

function readConfiguredDialect(): DatabaseDialect {
  const env = process.env, explicit = normDialect(env.DATABASE_TYPE || env.DB_TYPE);
  const hasMy = Boolean(trimEnv(env.MYSQL_URL) || (trimEnv(env.MYSQL_HOST) && trimEnv(env.MYSQL_USER) && trimEnv(env.MYSQL_DATABASE)));
  const hasPg = Boolean(trimEnv(env.POSTGRES_URL || env.POSTGRESQL_URL || env.PG_URL) || (trimEnv(env.POSTGRES_HOST || env.POSTGRESQL_HOST || env.PGHOST) && trimEnv(env.POSTGRES_USER || env.POSTGRESQL_USER || env.PGUSER) && trimEnv(env.POSTGRES_DATABASE || env.POSTGRESQL_DATABASE || env.PGDATABASE)));
  if (explicit === "sqlite" || (explicit === "mysql" && hasMy) || (explicit === "postgresql" && hasPg)) return explicit;
  if (hasPg) return "postgresql";
  if (hasMy) return "mysql";
  const cfgPath = trimEnv(env.DATABASE_CONFIG_PATH) || trimEnv(env.DB_CONFIG_PATH) || defaultDataFile("database.json");
  if (fs.existsSync(cfgPath)) {
    try {
      const p = JSON.parse(fs.readFileSync(cfgPath, "utf8")) as Record<string, unknown>, t = normDialect(p?.type);
      if (t === "sqlite") return "sqlite";
      if (t === "mysql" && hasServerCfg(p.mysql || p)) return "mysql";
      if (t === "postgresql" && hasServerCfg(p.postgresql || p.postgres || p.pg || p)) return "postgresql";
    } catch {}
  }
  const legacyPath = trimEnv(env.MYSQL_CONFIG_PATH) || defaultDataFile("mysql.json");
  if (fs.existsSync(legacyPath)) {
    try { if (hasServerCfg(JSON.parse(fs.readFileSync(legacyPath, "utf8")))) return "mysql"; } catch {}
  }
  return explicit === "mysql" || explicit === "postgresql" ? explicit : "sqlite";
}

export const SCHEMA_DIALECT: DatabaseDialect = readConfiguredDialect();
const isSqlite = SCHEMA_DIALECT === "sqlite", isPg = SCHEMA_DIALECT === "postgresql";

const epochCustom = {
  dataType: () => "int",
  fromDriver: (v: number | string | null) => { if (v == null || v === "") return null as unknown as Date; const n = Number(v); return Number.isFinite(n) && n > 0 ? new Date(n * 1000) : null as unknown as Date; },
  toDriver: (v: Date) => (v ? Math.floor(v.getTime() / 1000) : null),
};
const mysqlEpoch = customType<{ data: Date; driverData: number | string | null }>(epochCustom);
const pgEpoch = pgCustomType<{ data: Date; driverData: number | string | null }>(epochCustom);

const table = ((n: string, cols: Record<string, unknown>) =>
  isSqlite ? sqliteTable(n, cols as never) : isPg ? pgTable(n, cols as never) : mysqlTable(n, cols as never)
) as unknown as typeof sqliteTable;
const id = ((n = "id") => isSqlite ? sqliteInteger(n).primaryKey({ autoIncrement: true }) : isPg ? pgBigSerial(n, { mode: "number" }).primaryKey() : mysqlSerial(n)) as unknown as <T extends string = "id">(n?: T) => ReturnType<SQLiteIntegerBuilderInitial<T>["primaryKey"]>;
const txt = ((n: string) => isSqlite ? sqliteText(n) : isPg ? pgText(n) : mysqlText(n)) as unknown as <T extends string>(n: T) => SQLiteTextBuilderInitial<T, [string, ...string[]], undefined>;
const ltxt = ((n: string) => isSqlite ? sqliteText(n) : isPg ? pgText(n) : mysqlLongText(n)) as unknown as <T extends string>(n: T) => SQLiteTextBuilderInitial<T, [string, ...string[]], undefined>;
const vch = ((n: string, length: number) => isSqlite ? sqliteText(n) : isPg ? pgVarchar(n, { length }) : mysqlVarchar(n, { length })) as unknown as <T extends string>(n: T, length: number) => SQLiteTextBuilderInitial<T, [string, ...string[]], undefined>;
const num = ((n: string) => isSqlite ? sqliteInteger(n) : isPg ? pgInteger(n) : mysqlInt(n)) as unknown as <T extends string>(n: T) => SQLiteIntegerBuilderInitial<T>;
const flt = ((n: string) => isSqlite ? sqliteReal(n) : isPg ? pgDouble(n) : mysqlDouble(n)) as unknown as <T extends string>(n: T) => SQLiteRealBuilderInitial<T>;
const bool = ((n: string) => isSqlite ? sqliteInteger(n, { mode: "boolean" }) : isPg ? pgBoolean(n) : mysqlBoolean(n)) as unknown as <T extends string>(n: T) => SQLiteBooleanBuilderInitial<T>;
const big = ((n: string) => isSqlite ? sqliteInteger(n) : isPg ? pgBigint(n, { mode: "number" }) : mysqlBigint(n, { mode: "number" })) as unknown as <T extends string>(n: T) => SQLiteIntegerBuilderInitial<T>;
const ep = ((n: string) => isSqlite ? sqliteInteger(n, { mode: "timestamp" }) : isPg ? pgEpoch(n) : mysqlEpoch(n)) as unknown as <T extends string>(n: T) => SQLiteTimestampBuilderInitial<T>;
const nowSql = () => (isSqlite ? sql`(unixepoch())` : isPg ? sql`(EXTRACT(EPOCH FROM NOW())::INT)` : sql`(UNIX_TIMESTAMP())`);

const i0 = <T extends string>(n: T) => num(n).notNull().default(0);
const b0 = <T extends string>(n: T) => big(n).notNull().default(0);
const bf = <T extends string>(n: T) => bool(n).notNull().default(false);
const bt = <T extends string>(n: T) => bool(n).notNull().default(true);
const epNow = <T extends string>(n: T) => ep(n).notNull().default(nowSql());
const timestamps = () => ({ createdAt: epNow("createdAt"), updatedAt: epNow("updatedAt") });
const proxyProtocolCols = () => ({ proxyProtocolReceive: bf("proxyProtocolReceive"), proxyProtocolSend: bf("proxyProtocolSend"), proxyProtocolExitReceive: bf("proxyProtocolExitReceive"), proxyProtocolExitSend: bf("proxyProtocolExitSend"), proxyProtocolVersion: num("proxyProtocolVersion").notNull().default(1) });
const protoBlockCols = () => ({ blockHttp: bf("blockHttp"), blockSocks: bf("blockSocks"), blockTls: bf("blockTls") });
const latencyProbeCols = () => ({ latencyMs: num("latencyMs"), isTimeout: bf("isTimeout"), probeCount: num("probeCount").notNull().default(1), probeSuccesses: i0("probeSuccesses"), recordedAt: epNow("recordedAt") });
const permissionTable = <TCol extends string>(tableName: string, targetCol: TCol) =>
  table(tableName, { id: id(), userId: num("userId").notNull(), [targetCol]: num(targetCol).notNull(), createdAt: epNow("createdAt") } as { id: ReturnType<typeof id>; userId: ReturnType<SQLiteIntegerBuilderInitial<"userId">["notNull"]>; createdAt: ReturnType<typeof epNow<"createdAt">> } & Record<TCol, ReturnType<SQLiteIntegerBuilderInitial<TCol>["notNull"]>>);

export const users = table("users", {
  id: id(), username: txt("username").notNull().unique(), password: txt("password").notNull(),
  googleSubject: vch("googleSubject", 255).unique(), googleEmail: vch("googleEmail", 254), googleLinkedAt: ep("googleLinkedAt"),
  name: txt("name"), email: txt("email"), emailVerified: bf("emailVerified"), emailVerifiedAt: ep("emailVerifiedAt"),
  displayRemark: txt("displayRemark"), avatar: txt("avatar"), avatarChangeDay: vch("avatarChangeDay", 16), avatarChangeCount: i0("avatarChangeCount"),
  role: vch("role", 32).notNull().default("user"), accountEnabled: bt("accountEnabled"), mustChangePassword: bf("mustChangePassword"),
  canAddRules: bf("canAddRules"), forwardAccessPauseReason: vch("forwardAccessPauseReason", 64), maxRules: i0("maxRules"), maxPorts: i0("maxPorts"),
  allowedForwardTypes: txt("allowedForwardTypes"), allowJustForwardTunnel: bf("allowJustForwardTunnel"),
  gostRateLimitIn: i0("gostRateLimitIn"), gostRateLimitOut: i0("gostRateLimitOut"), maxConnections: i0("maxConnections"), maxIPs: i0("maxIPs"),
  manualCanAddRules: bf("manualCanAddRules"), manualMaxRules: i0("manualMaxRules"), manualMaxPorts: i0("manualMaxPorts"),
  manualMaxConnections: i0("manualMaxConnections"), manualMaxIPs: i0("manualMaxIPs"), manualAllowJustForwardTunnel: bf("manualAllowJustForwardTunnel"),
  manualGostRateLimitIn: i0("manualGostRateLimitIn"), manualGostRateLimitOut: i0("manualGostRateLimitOut"),
  manualTrafficLimit: b0("manualTrafficLimit"), manualExpiresAt: ep("manualExpiresAt"), balanceCents: b0("balanceCents"),
  trafficLimit: b0("trafficLimit"), trafficUsed: b0("trafficUsed"), trafficBillingResetBytes: b0("trafficBillingResetBytes"),
  expiresAt: ep("expiresAt"), trafficAutoReset: bf("trafficAutoReset"), trafficResetDay: num("trafficResetDay").notNull().default(1),
  lastTrafficReset: ep("lastTrafficReset"), lastAutoTrafficReset: ep("lastAutoTrafficReset"),
  telegramId: txt("telegramId").unique(), ruleTableLayout: txt("ruleTableLayout"), hostTableLayout: txt("hostTableLayout"),
  discordId: vch("discordId", 32).unique(), discordUsername: txt("discordUsername"), discordLinkedAt: ep("discordLinkedAt"), discordLastSeenAt: ep("discordLastSeenAt"),
  discordAnnouncementSubscribed: bf("discordAnnouncementSubscribed"), discordBindCode: vch("discordBindCode", 64).unique(), discordBindCodeExpiresAt: ep("discordBindCodeExpiresAt"),
  discordLoginCode: vch("discordLoginCode", 64).unique(), discordLoginCodeExpiresAt: ep("discordLoginCodeExpiresAt"),
  telegramUsername: txt("telegramUsername"), telegramFirstName: txt("telegramFirstName"), telegramLastName: txt("telegramLastName"),
  telegramLinkedAt: ep("telegramLinkedAt"), telegramLastSeenAt: ep("telegramLastSeenAt"), telegramAnnouncementSubscribed: bf("telegramAnnouncementSubscribed"),
  telegramBindCode: txt("telegramBindCode").unique(), telegramBindCodeExpiresAt: ep("telegramBindCodeExpiresAt"),
  telegramLoginCode: txt("telegramLoginCode").unique(), telegramLoginCodeExpiresAt: ep("telegramLoginCodeExpiresAt"),
  browserSessionToken: txt("browserSessionToken"), mobileSessionToken: txt("mobileSessionToken"), telegramSessionToken: txt("telegramSessionToken"),
  ...timestamps(), lastSignedIn: epNow("lastSignedIn"),
});

export const authSessions = table("auth_sessions", {
  id: id(), sid: vch("sid", 80).notNull().unique(), userId: num("userId").notNull(), kind: vch("kind", 32).notNull().default("browser"),
  expiresAt: ep("expiresAt").notNull(), revokedAt: ep("revokedAt"), revokeReason: vch("revokeReason", 64),
  createdAt: epNow("createdAt"), lastSeenAt: epNow("lastSeenAt"),
});

export const apiIdempotencyKeys = table("api_idempotency_keys", {
  id: id(), key: vch("key", 128).notNull(), scope: vch("scope", 64).notNull(), userId: num("userId").notNull(),
  requestHash: vch("requestHash", 64).notNull(), responseJson: ltxt("responseJson"),
  createdAt: epNow("createdAt"), expiresAt: ep("expiresAt").notNull(),
});

export const hosts = table("hosts", {
  id: id(), name: txt("name").notNull(), ip: txt("ip").notNull(), ipv4: txt("ipv4"), ipv6: txt("ipv6"),
  ipv4Addresses: txt("ipv4Addresses"), ipv6Addresses: txt("ipv6Addresses"), preferredIpv4: txt("preferredIpv4"), preferredIpv6: txt("preferredIpv6"),
  hostType: vch("hostType", 32).notNull().default("slave"), agentToken: txt("agentToken"),
  agentPanelUrlEnabled: bf("agentPanelUrlEnabled"), agentPanelUrl: txt("agentPanelUrl"), agentInstallationId: vch("agentInstallationId", 64),
  entryIp: txt("entryIp"), tunnelEntryIp: txt("tunnelEntryIp"), osInfo: txt("osInfo"), cpuInfo: txt("cpuInfo"), memoryTotal: big("memoryTotal"), agentVersion: txt("agentVersion"),
  mimicAvailable: bool("mimicAvailable"), mimicVersion: txt("mimicVersion"), mimicStatus: vch("mimicStatus", 64), mimicMessage: txt("mimicMessage"), mimicCheckedAt: ep("mimicCheckedAt"),
  mimicRuntimeStatus: vch("mimicRuntimeStatus", 32), mimicRuntimeMessage: txt("mimicRuntimeMessage"), mimicRuntimeCheckedAt: ep("mimicRuntimeCheckedAt"),
  agentBootId: vch("agentBootId", 128), agentBootedAt: ep("agentBootedAt"), agentProcessId: num("agentProcessId"), agentProcessStartedAt: ep("agentProcessStartedAt"),
  agentLastReceivedRevision: b0("agentLastReceivedRevision"), agentLastAppliedRevision: b0("agentLastAppliedRevision"),
  agentLastReceivedHash: vch("agentLastReceivedHash", 64), agentLastAppliedHash: vch("agentLastAppliedHash", 64),
  agentRecoveryStartedAt: ep("agentRecoveryStartedAt"), agentRecoveryCompletedAt: ep("agentRecoveryCompletedAt"),
  agentRecoveryExpected: i0("agentRecoveryExpected"), agentRecoveryReady: i0("agentRecoveryReady"),
  agentUpgradeRequested: bf("agentUpgradeRequested"), agentUpgradeTargetVersion: txt("agentUpgradeTargetVersion"),
  agentUpgradeReleaseVersion: txt("agentUpgradeReleaseVersion"), agentUpgradeRequestedAt: ep("agentUpgradeRequestedAt"),
  purchasedAt: ep("purchasedAt"), stoppedAt: ep("stoppedAt"), renewalCostCents: big("renewalCostCents"), renewalCurrency: vch("renewalCurrency", 3),
  billingCycleMonths: num("billingCycleMonths").notNull().default(1), billingMonth: num("billingMonth").notNull().default(1), billingDay: num("billingDay").notNull().default(1),
  expiryHandling: vch("expiryHandling", 24).notNull().default("none"), trafficLimit: b0("trafficLimit"), trafficMeasureMode: vch("trafficMeasureMode", 16).notNull().default("both"),
  trafficFailoverEnabled: bf("trafficFailoverEnabled"), trafficFailoverThresholdPercent: num("trafficFailoverThresholdPercent").notNull().default(100), trafficFailoverExcluded: bf("trafficFailoverExcluded"),
  trafficShutdownEnabled: bf("trafficShutdownEnabled"), trafficShutdownThresholdPercent: num("trafficShutdownThresholdPercent").notNull().default(100), trafficShutdownTriggered: bf("trafficShutdownTriggered"),
  hostStatusNotifyEnabled: bt("hostStatusNotifyEnabled"), resourceAlertConfig: txt("resourceAlertConfig"),
  telegramTrafficAlertEnabled: bf("telegramTrafficAlertEnabled"), trafficAlertThresholdPercent: num("trafficAlertThresholdPercent").notNull().default(20),
  telegramRenewalReminderEnabled: bf("telegramRenewalReminderEnabled"), renewalReminderDays: num("renewalReminderDays").notNull().default(3),
  trafficAutoReset: bf("trafficAutoReset"), trafficResetDay: num("trafficResetDay").notNull().default(1), lastTrafficReset: ep("lastTrafficReset"),
  ddnsEnabled: bf("ddnsEnabled"), ddnsDomain: txt("ddnsDomain"), ddnsRecordType: vch("ddnsRecordType", 8).notNull().default("A"),
  ddnsIpVersion: vch("ddnsIpVersion", 8).notNull().default("ipv4"), ddnsAddressMode: vch("ddnsAddressMode", 16).notNull().default("primary"),
  lastDdnsValue: txt("lastDdnsValue"), lastDdnsAt: ep("lastDdnsAt"), lastDdnsError: txt("lastDdnsError"), networkInterface: txt("networkInterface"),
  sortOrder: i0("sortOrder"), geoCountryCodeOverride: vch("geoCountryCodeOverride", 2), geoCountryCode: vch("geoCountryCode", 8),
  geoCountryName: txt("geoCountryName"), geoRegion: txt("geoRegion"), geoEmoji: vch("geoEmoji", 16),
  geoLatitudeMicro: num("geoLatitudeMicro"), geoLongitudeMicro: num("geoLongitudeMicro"), geoUpdatedAt: ep("geoUpdatedAt"),
  portRangeStart: num("portRangeStart"), portRangeEnd: num("portRangeEnd"), portAllowlist: txt("portAllowlist"),
  ...protoBlockCols(), isOnline: bf("isOnline"), lastHeartbeat: ep("lastHeartbeat"), userId: num("userId").notNull(), ...timestamps(),
});

export const forwardRules = table("forward_rules", {
  id: id(), hostId: num("hostId").notNull(), name: txt("name").notNull(),
  forwardType: vch("forwardType", 32).notNull().default("iptables"), justforwardTcpMode: vch("justforwardTcpMode", 16).notNull().default("sockmap"),
  protocol: vch("protocol", 16).notNull().default("both"), gostMode: vch("gostMode", 32).notNull().default("direct"),
  gostRelayHost: txt("gostRelayHost"), gostRelayPort: num("gostRelayPort"), tunnelId: num("tunnelId"), tunnelExitPort: num("tunnelExitPort"),
  forwardGroupId: num("forwardGroupId"), forwardGroupRuleId: num("forwardGroupRuleId"), forwardGroupMemberId: num("forwardGroupMemberId"),
  isForwardGroupTemplate: bf("isForwardGroupTemplate"), sourcePort: num("sourcePort").notNull(), targetIp: txt("targetIp").notNull(), targetPort: num("targetPort").notNull(),
  rateLimitMbps: i0("rateLimitMbps"), trafficLimit: b0("trafficLimit"), trafficMode: vch("trafficMode", 16).notNull().default("both"),
  expiresAt: ep("expiresAt"), ruleLimitReason: vch("ruleLimitReason", 32), adminManaged: bf("adminManaged"), quotaUsedIn: big("quotaUsedIn"), quotaUsedOut: big("quotaUsedOut"),
  telegramErrorNotifyEnabled: bf("telegramErrorNotifyEnabled"), ...protoBlockCols(), ...proxyProtocolCols(),
  tcpFastOpen: bf("tcpFastOpen"), zeroCopy: bf("zeroCopy"), udpOverTcp: bf("udpOverTcp"), udpOverTcpPort: num("udpOverTcpPort"),
  protocolBlockReason: txt("protocolBlockReason"), isEnabled: bt("isEnabled"),
  failoverEnabled: bf("failoverEnabled"), failoverStrategy: vch("failoverStrategy", 32).notNull().default("fallback"), failoverTargets: txt("failoverTargets"),
  failoverSeconds: num("failoverSeconds").notNull().default(60), recoverSeconds: num("recoverSeconds").notNull().default(120), autoFailback: bt("autoFailback"), udpExpectReply: bf("udpExpectReply"),
  disabledByTunnel: bf("disabledByTunnel"), disabledByGroup: bf("disabledByGroup"), disabledByUser: bf("disabledByUser"),
  isRunning: bf("isRunning"), pendingDelete: bf("pendingDelete"), runtimeDiagnostic: txt("runtimeDiagnostic"),
  sortOrder: i0("sortOrder"), userId: num("userId").notNull(), ...timestamps(),
});

export const forwardGroups = table("forward_groups", {
  id: id(), name: txt("name").notNull(), remark: txt("remark"), groupType: vch("groupType", 32).notNull().default("host"),
  groupMode: vch("groupMode", 32).notNull().default("failover"), exitStrategy: vch("exitStrategy", 32).notNull().default("round_robin"),
  entryGroupId: num("entryGroupId"), forwardType: vch("forwardType", 32).notNull().default("iptables"),
  justforwardTcpMode: vch("justforwardTcpMode", 16).notNull().default("sockmap"), failoverRuntimeInheritanceEnabled: bf("failoverRuntimeInheritanceEnabled"),
  domain: txt("domain"), recordType: vch("recordType", 16).notNull().default("A"), sourcePort: num("sourcePort").notNull().default(1),
  protocol: vch("protocol", 16).notNull().default("both"), targetIp: txt("targetIp").notNull(), targetPort: num("targetPort").notNull().default(1),
  rateLimitMbps: i0("rateLimitMbps"), trafficMultiplier: num("trafficMultiplier").notNull().default(100), portRangeStart: num("portRangeStart"), portRangeEnd: num("portRangeEnd"),
  ...proxyProtocolCols(), tcpFastOpen: bf("tcpFastOpen"), zeroCopy: bf("zeroCopy"), udpOverTcp: bf("udpOverTcp"), udpOverTcpPort: num("udpOverTcpPort"),
  failoverEnabled: bf("failoverEnabled"), failoverStrategy: vch("failoverStrategy", 32).notNull().default("fallback"), failoverTargets: txt("failoverTargets"),
  failoverSeconds: num("failoverSeconds").notNull().default(60), recoverSeconds: num("recoverSeconds").notNull().default(120),
  chinaHealthCheckEnabled: bf("chinaHealthCheckEnabled"), chinaHealthCheckTarget: txt("chinaHealthCheckTarget"),
  telegramSwitchNotifyEnabled: bf("telegramSwitchNotifyEnabled"), ddnsAutoResolveEnabled: bt("ddnsAutoResolveEnabled"), autoFailback: bt("autoFailback"), udpExpectReply: bf("udpExpectReply"),
  isEnabled: bt("isEnabled"), activeMemberId: num("activeMemberId"), lastDdnsValue: txt("lastDdnsValue"), lastDdnsAt: ep("lastDdnsAt"),
  lastFailoverAt: ep("lastFailoverAt"), lastStatus: vch("lastStatus", 32).notNull().default("unknown"), lastMessage: txt("lastMessage"),
  sortOrder: i0("sortOrder"), userId: num("userId").notNull(), ...timestamps(),
});

export const forwardGroupMembers = table("forward_group_members", {
  id: id(), groupId: num("groupId").notNull(), memberType: vch("memberType", 32).notNull(), hostId: num("hostId"), tunnelId: num("tunnelId"),
  connectHost: txt("connectHost"), priority: i0("priority"), ruleId: num("ruleId"), syncDiagnostic: txt("syncDiagnostic"), isEnabled: bt("isEnabled"),
  healthStatus: vch("healthStatus", 32).notNull().default("unknown"), lastLatencyMs: num("lastLatencyMs"),
  chinaHealthStatus: vch("chinaHealthStatus", 32).notNull().default("unknown"), chinaHealthLatencyMs: num("chinaHealthLatencyMs"),
  chinaHealthCheckedAt: ep("chinaHealthCheckedAt"), failureSince: ep("failureSince"), healthySince: ep("healthySince"), lastCheckedAt: ep("lastCheckedAt"),
  ...timestamps(),
});

export const forwardGroupEvents = table("forward_group_events", {
  id: id(), groupId: num("groupId").notNull(), memberId: num("memberId"), type: vch("type", 32).notNull(), message: txt("message"), createdAt: epNow("createdAt"),
});

export const tunnels = table("tunnels", {
  id: id(), name: txt("name").notNull(), entryGroupId: num("entryGroupId"), exitGroupId: num("exitGroupId"),
  entryHostId: num("entryHostId").notNull(), exitHostId: num("exitHostId").notNull(),
  mode: vch("mode", 32).notNull().default("tls"), relayMode: vch("relayMode", 16).notNull().default("chain"), protocolVersion: vch("protocolVersion", 8).notNull().default("v1"),
  connectionDirection: vch("connectionDirection", 8).notNull().default("forward"), reverseConnectHost: txt("reverseConnectHost"), reverseListenPort: i0("reverseListenPort"),
  reverseCertPem: txt("reverseCertPem"), reverseKeyPem: txt("reverseKeyPem"),
  v3Transport: vch("v3Transport", 8), v3Host: txt("v3Host"), v3Path: txt("v3Path"), v3UserAgent: txt("v3UserAgent"), v3ServerName: txt("v3ServerName"), v3Multiplex: bool("v3Multiplex"),
  certDomain: txt("certDomain"), certPem: txt("certPem"), certKeyPem: txt("certKeyPem"), secret: txt("secret"),
  listenPort: num("listenPort").notNull(), mimicPort: i0("mimicPort"), rateLimitMbps: i0("rateLimitMbps"), trafficMultiplier: num("trafficMultiplier").notNull().default(100),
  trafficPaddingEnabled: bf("trafficPaddingEnabled"), trafficPaddingRatio: i0("trafficPaddingRatio"), trafficPaddingMaxMbps: i0("trafficPaddingMaxMbps"),
  portRangeStart: num("portRangeStart"), portRangeEnd: num("portRangeEnd"), networkType: vch("networkType", 32).notNull().default("public"), connectHost: txt("connectHost"),
  ...proxyProtocolCols(), tcpFastOpen: bf("tcpFastOpen"), udpOverTcp: bf("udpOverTcp"), ...protoBlockCols(),
  loadBalanceEnabled: bf("loadBalanceEnabled"), loadBalanceStrategy: vch("loadBalanceStrategy", 32).notNull().default("round_robin"), udpExpectReply: bf("udpExpectReply"),
  isEnabled: bt("isEnabled"), disabledByGroup: bf("disabledByGroup"), isRunning: bf("isRunning"),
  lastLatencyMs: num("lastLatencyMs"), lastTestStatus: txt("lastTestStatus"), lastTestMessage: ltxt("lastTestMessage"), lastTestAt: ep("lastTestAt"),
  sortOrder: i0("sortOrder"), userId: num("userId").notNull(), ...timestamps(),
});

export const tunnelExitNodes = table("tunnel_exit_nodes", {
  id: id(), tunnelId: num("tunnelId").notNull(), seq: num("seq").notNull(), hostId: num("hostId").notNull(),
  listenPort: num("listenPort").notNull(), mimicPort: i0("mimicPort"), connectHost: txt("connectHost"), isEnabled: bt("isEnabled"), ...timestamps(),
});
export const agentInstallations = table("agent_installations", { id: id(), hostId: num("hostId").notNull(), installationId: vch("installationId", 64).notNull(), createdAt: epNow("createdAt") });
export const tunnelHops = table("tunnel_hops", { id: id(), tunnelId: num("tunnelId").notNull(), seq: num("seq").notNull(), hostId: num("hostId").notNull(), listenPort: i0("listenPort"), mimicPort: i0("mimicPort"), connectHost: txt("connectHost") });
export const forwardRuleTunnelExits = table("forward_rule_tunnel_exits", {
  id: id(), ruleId: num("ruleId").notNull(), tunnelId: num("tunnelId").notNull(), exitNodeId: num("exitNodeId").notNull(),
  exitSeq: num("exitSeq").notNull(), exitHostId: num("exitHostId").notNull(), tunnelExitPort: num("tunnelExitPort").notNull(), ...timestamps(),
});
export const hostMetrics = table("host_metrics", {
  id: id(), hostId: num("hostId").notNull(), cpuUsage: num("cpuUsage"), load1: flt("load1"), load5: flt("load5"), load15: flt("load15"),
  memoryUsage: num("memoryUsage"), memoryUsed: big("memoryUsed"), swapUsage: num("swapUsage"), swapUsed: big("swapUsed"), swapTotal: big("swapTotal"),
  networkIn: big("networkIn"), networkOut: big("networkOut"), diskUsage: num("diskUsage"), diskUsed: big("diskUsed"), diskTotal: big("diskTotal"), uptime: big("uptime"),
  recordedAt: epNow("recordedAt"),
});
export const hostTrafficCounters = table("host_traffic_counters", {
  id: id(), hostId: num("hostId").notNull().unique(), bytesIn: b0("bytesIn"), bytesOut: b0("bytesOut"),
  lastSystemIn: big("lastSystemIn"), lastSystemOut: big("lastSystemOut"), lastDeltaIn: b0("lastDeltaIn"), lastDeltaOut: b0("lastDeltaOut"),
  lastAgentBootId: vch("lastAgentBootId", 128), lastReportedAt: ep("lastReportedAt"), resetAt: ep("resetAt"), ...timestamps(),
});
export const userTrafficCounters = table("user_traffic_counters", { id: id(), userId: num("userId").notNull().unique(), bytesIn: b0("bytesIn"), bytesOut: b0("bytesOut"), connections: i0("connections"), ...timestamps() });
export const forwardRuleTrafficCounters = table("forward_rule_traffic_counters", { id: id(), ruleId: num("ruleId").notNull(), hostId: num("hostId").notNull(), userId: num("userId").notNull(), bytesIn: b0("bytesIn"), bytesOut: b0("bytesOut"), connections: i0("connections"), ...timestamps() });
export const resourceTrafficBaselines = table("resource_traffic_baselines", { id: id(), groupId: num("groupId").notNull(), ruleId: num("ruleId").notNull(), hostId: num("hostId").notNull(), bytesIn: b0("bytesIn"), bytesOut: b0("bytesOut"), dailyIn: b0("dailyIn"), dailyOut: b0("dailyOut"), resetDay: ep("resetDay").notNull(), resetAt: ep("resetAt").notNull() });
export const trafficStats = table("traffic_stats", { id: id(), ruleId: num("ruleId").notNull(), hostId: num("hostId").notNull(), bytesIn: b0("bytesIn"), bytesOut: b0("bytesOut"), connections: i0("connections"), recordedAt: epNow("recordedAt") });
export const trafficStatBuckets = table("traffic_stat_buckets", { id: id(), bucketStart: ep("bucketStart").notNull(), bucketMinutes: num("bucketMinutes").notNull().default(30), userId: num("userId").notNull(), ruleId: num("ruleId").notNull(), hostId: num("hostId").notNull(), bytesIn: b0("bytesIn"), bytesOut: b0("bytesOut"), connections: i0("connections"), updatedAt: epNow("updatedAt") });
export const agentTrafficReports = table("agent_traffic_reports", { id: id(), hostId: num("hostId").notNull(), producerId: vch("producerId", 128), reportId: vch("reportId", 128).notNull(), receivedAt: epNow("receivedAt") });
export const operationsTrafficDaily = table("operations_traffic_daily", { id: id(), dayStart: ep("dayStart").notNull(), ruleId: num("ruleId").notNull(), hostId: num("hostId").notNull(), userId: num("userId").notNull(), logicalRuleId: num("logicalRuleId").notNull(), resourceKey: vch("resourceKey", 64).notNull(), ruleName: vch("ruleName", 255).notNull(), hostName: vch("hostName", 255).notNull(), resourceName: vch("resourceName", 255).notNull(), bytesIn: b0("bytesIn"), bytesOut: b0("bytesOut"), connections: b0("connections") });
export const operationsSourceDaily = table("operations_source_daily", { id: id(), dayStart: ep("dayStart").notNull(), ruleId: num("ruleId").notNull(), hostId: num("hostId").notNull(), ip: vch("ip", 64).notNull(), userId: num("userId").notNull(), logicalRuleId: num("logicalRuleId").notNull(), bytesIn: b0("bytesIn"), bytesOut: b0("bytesOut"), unknownSamples: b0("unknownSamples"), knownSamples: b0("knownSamples"), lastSeen: ep("lastSeen").notNull() });
export const operationsSourceStatus = table("operations_source_status", { id: id(), hostId: num("hostId").notNull(), status: vch("status", 32).notNull(), lastSeen: ep("lastSeen").notNull() });
export const operationsIpGeo = table("operations_ip_geo", { id: id(), address: vch("address", 64).notNull(), countryCode: vch("countryCode", 8).notNull(), countryName: vch("countryName", 128), region: vch("region", 128), city: vch("city", 128), isp: vch("isp", 128), datasetVersion: vch("datasetVersion", 64).notNull(), expiresAt: ep("expiresAt").notNull() });
export const probeCounterSnapshots = table("probe_counter_snapshots", { id: id(), kind: vch("kind", 16).notNull(), refId: num("refId").notNull(), hostId: num("hostId").notNull(), probeKey: vch("probeKey", 64).notNull(), epoch: vch("epoch", 64).notNull(), totalCount: num("totalCount").notNull(), totalSuccesses: num("totalSuccesses").notNull(), batchCount: num("batchCount").notNull(), batchSuccesses: num("batchSuccesses").notNull(), recordedAt: epNow("recordedAt") });
export const tunnelLatencyStats = table("tunnel_latency_stats", { id: id(), tunnelId: num("tunnelId").notNull(), seriesKey: vch("seriesKey", 64), seriesLabel: txt("seriesLabel"), ...latencyProbeCols() });
export const forwardGroupLatencyStats = table("forward_group_latency_stats", { id: id(), groupId: num("groupId").notNull(), ...latencyProbeCols() });
export const ipGeoCache = table("ip_geo_cache", { id: id(), address: vch("address", 253).notNull().unique(), resolvedAddress: vch("resolvedAddress", 64).notNull(), geoCountryCode: vch("geoCountryCode", 8).notNull(), geoCountryName: txt("geoCountryName"), geoRegion: txt("geoRegion"), geoEmoji: vch("geoEmoji", 16), geoLatitudeMicro: num("geoLatitudeMicro"), geoLongitudeMicro: num("geoLongitudeMicro"), provider: vch("provider", 32).notNull().default("ipapi.co"), fetchedAt: epNow("fetchedAt"), expiresAt: ep("expiresAt").notNull() });
export const forwardTests = table("forward_tests", { id: id(), ruleId: num("ruleId").notNull(), hostId: num("hostId").notNull(), userId: num("userId").notNull(), status: vch("status", 32).notNull().default("pending"), listenOk: bf("listenOk"), targetReachable: bf("targetReachable"), forwardOk: bf("forwardOk"), latencyMs: num("latencyMs"), message: ltxt("message"), requestMessage: txt("requestMessage"), batchId: vch("batchId", 96), batchSettled: bf("batchSettled"), firstDispatchedAt: ep("firstDispatchedAt"), ...timestamps() });
export const tcpingStats = table("tcping_stats", { id: id(), ruleId: num("ruleId").notNull(), hostId: num("hostId").notNull(), ...latencyProbeCols(), healthStatus: vch("healthStatus", 16), healthPending: bf("healthPending") });
export const systemSettings = table("system_settings", { key: vch("key", 191).notNull().primaryKey(), value: ltxt("value"), updatedAt: epNow("updatedAt") });
export const configAuditEvents = table("config_audit_events", { id: id(), resourceType: vch("resourceType", 32).notNull(), resourceId: num("resourceId").notNull(), hostId: num("hostId"), action: vch("action", 32).notNull(), source: vch("source", 64).notNull().default("system"), actorUserId: num("actorUserId"), actorName: txt("actorName"), requestId: vch("requestId", 64), requestPath: txt("requestPath"), beforeJson: txt("beforeJson"), afterJson: txt("afterJson"), diffJson: txt("diffJson"), configHash: vch("configHash", 64).notNull(), createdAt: epNow("createdAt") });
export const userHostPermissions = permissionTable("user_host_permissions", "hostId");
export const userTunnelPermissions = permissionTable("user_tunnel_permissions", "tunnelId");
export const userForwardGroupPermissions = permissionTable("user_forward_group_permissions", "forwardGroupId");

export type User = typeof users.$inferSelect;
export type AuthSession = typeof authSessions.$inferSelect;
export type Host = typeof hosts.$inferSelect;
export type InsertHost = typeof hosts.$inferInsert;
export type ForwardRule = typeof forwardRules.$inferSelect;
export type InsertForwardRule = typeof forwardRules.$inferInsert;
export type ForwardGroup = typeof forwardGroups.$inferSelect;
export type InsertForwardGroup = typeof forwardGroups.$inferInsert;
export type InsertForwardGroupMember = typeof forwardGroupMembers.$inferInsert;
export type Tunnel = typeof tunnels.$inferSelect;
export type InsertTunnel = typeof tunnels.$inferInsert;
export type InsertTunnelExitNode = typeof tunnelExitNodes.$inferInsert;
export type InsertForwardRuleTunnelExit = typeof forwardRuleTunnelExits.$inferInsert;
export type InsertHostMetric = typeof hostMetrics.$inferInsert;
export type InsertTrafficStat = typeof trafficStats.$inferInsert;
export type InsertTunnelLatencyStat = typeof tunnelLatencyStats.$inferInsert;
export type InsertForwardGroupLatencyStat = typeof forwardGroupLatencyStats.$inferInsert;
export type InsertForwardTest = typeof forwardTests.$inferInsert;
export type InsertTcpingStat = typeof tcpingStats.$inferInsert;
