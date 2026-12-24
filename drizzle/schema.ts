import fs from "node:fs";
import path from "node:path";
import { sql } from "drizzle-orm";
import {
  bigint as mysqlBigint,
  boolean as mysqlBoolean,
  customType,
  int as mysqlInt,
  double as mysqlDouble,
  longtext as mysqlLongText,
  mysqlTable,
  serial as mysqlSerial,
  text as mysqlText,
  varchar as mysqlVarchar,
} from "drizzle-orm/mysql-core";
import {
  integer as sqliteInteger,
  real as sqliteReal,
  sqliteTable,
  text as sqliteText,
  type SQLiteBooleanBuilderInitial,
  type SQLiteIntegerBuilderInitial,
  type SQLiteRealBuilderInitial,
  type SQLiteTextBuilderInitial,
  type SQLiteTimestampBuilderInitial,
} from "drizzle-orm/sqlite-core";
import {
  bigint as pgBigint,
  bigserial as pgBigSerial,
  boolean as pgBoolean,
  customType as pgCustomType,
  integer as pgInteger,
  doublePrecision as pgDouble,
  pgTable,
  text as pgText,
  varchar as pgVarchar,
} from "drizzle-orm/pg-core";

/**
 * MySQL schema for JustForward.
 *
 * Notes:
 * - Time fields are stored as Unix epoch seconds to keep compatibility with the
 *   existing API shape. Drizzle maps them to JS Date values for application code.
 * - Booleans are mapped by mysql-core boolean() so app code stays clean.
 * - All `id` fields are auto-incrementing primary keys.
 */

export type DatabaseDialect = "mysql" | "sqlite" | "postgresql";

function trimEnv(value: unknown): string {
  return String(value ?? "").trim();
}

function defaultSchemaDataFilePath(filename: string): string {
  if (process.platform !== "win32" && fs.existsSync("/data")) return `/data/${filename}`;
  return path.resolve(process.cwd(), "data", filename);
}

function normalizeDialectName(value: unknown): DatabaseDialect | "" {
  const type = trimEnv(value).toLowerCase();
  if (type === "postgresql" || type === "postgres" || type === "pg") return "postgresql";
  if (type === "mysql" || type === "sqlite") return type;
  return "";
}

function hasServerConfigFields(input: unknown): boolean {
  if (!input || typeof input !== "object") return false;
  const cfg = input as Record<string, unknown>;
  return Boolean(trimEnv(cfg.host) && trimEnv(cfg.user) && trimEnv(cfg.database));
}

function readConfiguredDialect(): DatabaseDialect {
  const explicit = normalizeDialectName(process.env.DATABASE_TYPE || process.env.DB_TYPE);
  const hasMysqlEnv = Boolean(
    trimEnv(process.env.MYSQL_URL)
    || (trimEnv(process.env.MYSQL_HOST) && trimEnv(process.env.MYSQL_USER) && trimEnv(process.env.MYSQL_DATABASE)),
  );
  const hasPostgresEnv = Boolean(
    trimEnv(process.env.POSTGRES_URL || process.env.POSTGRESQL_URL || process.env.PG_URL)
    || (
      trimEnv(process.env.POSTGRES_HOST || process.env.POSTGRESQL_HOST || process.env.PGHOST)
      && trimEnv(process.env.POSTGRES_USER || process.env.POSTGRESQL_USER || process.env.PGUSER)
      && trimEnv(process.env.POSTGRES_DATABASE || process.env.POSTGRESQL_DATABASE || process.env.PGDATABASE)
    ),
  );

  if (explicit === "sqlite") return "sqlite";
  if (explicit === "mysql" && hasMysqlEnv) return "mysql";
  if (explicit === "postgresql" && hasPostgresEnv) return "postgresql";
  if (hasPostgresEnv) return "postgresql";
  if (hasMysqlEnv) return "mysql";

  const configPath = trimEnv(process.env.DATABASE_CONFIG_PATH)
    || trimEnv(process.env.DB_CONFIG_PATH)
    || defaultSchemaDataFilePath("database.json");
  if (fs.existsSync(configPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(configPath, "utf8"));
      const parsedType = normalizeDialectName(parsed?.type);
      if (parsedType === "sqlite") return "sqlite";
      if (parsedType === "mysql" && hasServerConfigFields(parsed?.mysql || parsed)) return "mysql";
      if (parsedType === "postgresql" && hasServerConfigFields(parsed?.postgresql || parsed?.postgres || parsed?.pg || parsed)) {
        return "postgresql";
      }
    } catch {
      // dbRuntime reports malformed config with a useful setup error.
    }
  }

  const legacyMysqlPath = trimEnv(process.env.MYSQL_CONFIG_PATH) || defaultSchemaDataFilePath("mysql.json");
  if (fs.existsSync(legacyMysqlPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(legacyMysqlPath, "utf8"));
      if (hasServerConfigFields(parsed)) return "mysql";
    } catch {
      // Ignore malformed legacy config here.
    }
  }

  if (explicit === "mysql" || explicit === "postgresql") return explicit;
  return "sqlite";
}

export const SCHEMA_DIALECT: DatabaseDialect = readConfiguredDialect();
const isSqliteDialect = SCHEMA_DIALECT === "sqlite";
const isPostgresqlDialect = SCHEMA_DIALECT === "postgresql";

const table = ((name: string, columns: Record<string, unknown>) =>
  isSqliteDialect ? sqliteTable(name, columns as never) : isPostgresqlDialect ? pgTable(name, columns as never) : mysqlTable(name, columns as never)
) as unknown as typeof sqliteTable;
const serial = ((name: string) =>
  isSqliteDialect
    ? sqliteInteger(name).primaryKey({ autoIncrement: true })
    : isPostgresqlDialect
      ? pgBigSerial(name, { mode: "number" }).primaryKey()
      : mysqlSerial(name)
) as unknown as <TName extends string>(name: TName) => ReturnType<SQLiteIntegerBuilderInitial<TName>["primaryKey"]>;
const text = ((name: string) => (isSqliteDialect ? sqliteText(name) : isPostgresqlDialect ? pgText(name) : mysqlText(name))) as unknown as <TName extends string>(name: TName) => SQLiteTextBuilderInitial<TName, [string, ...string[]], undefined>;
const longtext = ((name: string) => (isSqliteDialect ? sqliteText(name) : isPostgresqlDialect ? pgText(name) : mysqlLongText(name))) as unknown as <TName extends string>(name: TName) => SQLiteTextBuilderInitial<TName, [string, ...string[]], undefined>;
const varchar = ((name: string, config: { length: number }) =>
  isSqliteDialect ? sqliteText(name) : isPostgresqlDialect ? pgVarchar(name, config) : mysqlVarchar(name, config)
) as unknown as <TName extends string>(name: TName, config: { length: number }) => SQLiteTextBuilderInitial<TName, [string, ...string[]], undefined>;
const int = ((name: string) => (isSqliteDialect ? sqliteInteger(name) : isPostgresqlDialect ? pgInteger(name) : mysqlInt(name))) as unknown as <TName extends string>(name: TName) => SQLiteIntegerBuilderInitial<TName>;
const real = ((name: string) => (isSqliteDialect ? sqliteReal(name) : isPostgresqlDialect ? pgDouble(name) : mysqlDouble(name))) as unknown as <TName extends string>(name: TName) => SQLiteRealBuilderInitial<TName>;
const boolean = ((name: string) =>
  isSqliteDialect ? sqliteInteger(name, { mode: "boolean" }) : isPostgresqlDialect ? pgBoolean(name) : mysqlBoolean(name)
) as unknown as <TName extends string>(name: TName) => SQLiteBooleanBuilderInitial<TName>;
const bigint = ((name: string, config?: { mode?: "number" }) =>
  isSqliteDialect ? sqliteInteger(name) : isPostgresqlDialect ? pgBigint(name, config as never) : mysqlBigint(name, config as never)
) as unknown as <TName extends string>(name: TName, config?: { mode?: "number" }) => SQLiteIntegerBuilderInitial<TName>;
const nowDefault = () => (isSqliteDialect ? sql`(unixepoch())` : isPostgresqlDialect ? sql`(EXTRACT(EPOCH FROM NOW())::INT)` : sql`(UNIX_TIMESTAMP())`);

const mysqlEpoch = customType<{ data: Date; driverData: number | string | null }>({
  dataType() {
    return "int";
  },
  fromDriver(value) {
    if (value === null || value === undefined || value === "") return null as unknown as Date;
    const n = Number(value);
    if (!Number.isFinite(n) || n <= 0) return null as unknown as Date;
    return new Date(n * 1000);
  },
  toDriver(value) {
    if (!value) return null;
    return Math.floor(value.getTime() / 1000);
  },
});

const postgresEpoch = pgCustomType<{ data: Date; driverData: number | string | null }>({
  dataType() {
    return "int";
  },
  fromDriver(value) {
    if (value === null || value === undefined || value === "") return null as unknown as Date;
    const n = Number(value);
    if (!Number.isFinite(n) || n <= 0) return null as unknown as Date;
    return new Date(n * 1000);
  },
  toDriver(value) {
    if (!value) return null;
    return Math.floor(value.getTime() / 1000);
  },
});

const epoch = ((name: string) =>
  isSqliteDialect
    ? sqliteInteger(name, { mode: "timestamp" })
    : isPostgresqlDialect
      ? postgresEpoch(name)
      : mysqlEpoch(name)
) as unknown as <TName extends string>(name: TName) => SQLiteTimestampBuilderInitial<TName>;

export const users = table("users", {
  id: serial("id"),
  username: text("username").notNull().unique(),
  password: text("password").notNull(),
  googleSubject: varchar("googleSubject", { length: 255 }).unique(),
  googleEmail: varchar("googleEmail", { length: 254 }),
  googleLinkedAt: epoch("googleLinkedAt"),
  name: text("name"),
  email: text("email"),
  emailVerified: boolean("emailVerified").notNull().default(false),
  emailVerifiedAt: epoch("emailVerifiedAt"),
  displayRemark: text("displayRemark"),
  avatar: text("avatar"),
  avatarChangeDay: varchar("avatarChangeDay", { length: 16 }),
  avatarChangeCount: int("avatarChangeCount").notNull().default(0),
  role: varchar("role", { length: 32 }).notNull().default("user"), // 'user' | 'admin'
  accountEnabled: boolean("accountEnabled").notNull().default(true),
  mustChangePassword: boolean("mustChangePassword").notNull().default(false),
  // ===== 权限控制 =====
  canAddRules: boolean("canAddRules").notNull().default(false), // 是否允许添加转发规则
  forwardAccessPauseReason: varchar("forwardAccessPauseReason", { length: 64 }),
  maxRules: int("maxRules").notNull().default(0),       // 最大规则条数，0 = 不限制
  maxPorts: int("maxPorts").notNull().default(0),       // 最大端口数，0 = 不限制（与 maxRules 相同概念，但可独立控制）
  // 允许使用的转发方式，逗号分隔，如 "iptables,realm,socat"；null 或空串 = 全部允许
  allowedForwardTypes: text("allowedForwardTypes"),
  allowJustForwardTunnel: boolean("allowJustForwardTunnel").notNull().default(false),
  gostRateLimitIn: int("gostRateLimitIn").notNull().default(0),
  gostRateLimitOut: int("gostRateLimitOut").notNull().default(0),
  maxConnections: int("maxConnections").notNull().default(0),
  maxIPs: int("maxIPs").notNull().default(0),
  manualCanAddRules: boolean("manualCanAddRules").notNull().default(false),
  manualMaxRules: int("manualMaxRules").notNull().default(0),
  manualMaxPorts: int("manualMaxPorts").notNull().default(0),
  manualMaxConnections: int("manualMaxConnections").notNull().default(0),
  manualMaxIPs: int("manualMaxIPs").notNull().default(0),
  manualAllowJustForwardTunnel: boolean("manualAllowJustForwardTunnel").notNull().default(false),
  manualGostRateLimitIn: int("manualGostRateLimitIn").notNull().default(0),
  manualGostRateLimitOut: int("manualGostRateLimitOut").notNull().default(0),
  manualTrafficLimit: bigint("manualTrafficLimit", { mode: "number" }).notNull().default(0),
  manualExpiresAt: epoch("manualExpiresAt"),
  balanceCents: bigint("balanceCents", { mode: "number" }).notNull().default(0),
  // ===== 流量管理字段 =====
  trafficLimit: bigint("trafficLimit", { mode: "number" }).notNull().default(0),           // 流量额度（字节），0 = 不限制
  trafficUsed: bigint("trafficUsed", { mode: "number" }).notNull().default(0),             // 已用流量（字节）
  // 按量计费统计的显示基线；不修改按量计费累计/结算表。
  trafficBillingResetBytes: bigint("trafficBillingResetBytes", { mode: "number" }).notNull().default(0),
  expiresAt: epoch("expiresAt"),               // 到期时间，null = 永不过期
  trafficAutoReset: boolean("trafficAutoReset").notNull().default(false), // 月度自动重置开关
  trafficResetDay: int("trafficResetDay").notNull().default(1),     // 每月重置日（1-28）
  lastTrafficReset: epoch("lastTrafficReset"), // 上次重置时间
  // Automatic billing cycles use an independent marker so a manual reset
  // cannot suppress the scheduled reset for the same month.
  lastAutoTrafficReset: epoch("lastAutoTrafficReset"),
  telegramId: text("telegramId").unique(),
  ruleTableLayout: text("ruleTableLayout"),
  hostTableLayout: text("hostTableLayout"),
  discordId: varchar("discordId", { length: 32 }).unique(),
  discordUsername: text("discordUsername"),
  discordLinkedAt: epoch("discordLinkedAt"),
  discordLastSeenAt: epoch("discordLastSeenAt"),
  discordAnnouncementSubscribed: boolean("discordAnnouncementSubscribed").notNull().default(false),
  discordBindCode: varchar("discordBindCode", { length: 64 }).unique(),
  discordBindCodeExpiresAt: epoch("discordBindCodeExpiresAt"),
  discordLoginCode: varchar("discordLoginCode", { length: 64 }).unique(),
  discordLoginCodeExpiresAt: epoch("discordLoginCodeExpiresAt"),
  telegramUsername: text("telegramUsername"),
  telegramFirstName: text("telegramFirstName"),
  telegramLastName: text("telegramLastName"),
  telegramLinkedAt: epoch("telegramLinkedAt"),
  telegramLastSeenAt: epoch("telegramLastSeenAt"),
  telegramAnnouncementSubscribed: boolean("telegramAnnouncementSubscribed").notNull().default(false),
  telegramBindCode: text("telegramBindCode").unique(),
  telegramBindCodeExpiresAt: epoch("telegramBindCodeExpiresAt"),
  telegramLoginCode: text("telegramLoginCode").unique(),
  telegramLoginCodeExpiresAt: epoch("telegramLoginCodeExpiresAt"),
  browserSessionToken: text("browserSessionToken"),
  mobileSessionToken: text("mobileSessionToken"),
  telegramSessionToken: text("telegramSessionToken"),
  createdAt: epoch("createdAt").notNull().default(nowDefault()),
  updatedAt: epoch("updatedAt").notNull().default(nowDefault()),
  lastSignedIn: epoch("lastSignedIn").notNull().default(nowDefault()),
});
export type User = typeof users.$inferSelect;
export type InsertUser = typeof users.$inferInsert;

export const authSessions = table("auth_sessions", {
  id: serial("id"),
  sid: varchar("sid", { length: 80 }).notNull().unique(),
  userId: int("userId").notNull(),
  kind: varchar("kind", { length: 32 }).notNull().default("browser"),
  expiresAt: epoch("expiresAt").notNull(),
  revokedAt: epoch("revokedAt"),
  revokeReason: varchar("revokeReason", { length: 64 }),
  createdAt: epoch("createdAt").notNull().default(nowDefault()),
  lastSeenAt: epoch("lastSeenAt").notNull().default(nowDefault()),
});
export type AuthSession = typeof authSessions.$inferSelect;
export type InsertAuthSession = typeof authSessions.$inferInsert;

export const hosts = table("hosts", {
  id: serial("id"),
  name: text("name").notNull(),
  ip: text("ip").notNull(),
  ipv4: text("ipv4"),
  ipv6: text("ipv6"),
  ipv4Addresses: text("ipv4Addresses"),
  ipv6Addresses: text("ipv6Addresses"),
  preferredIpv4: text("preferredIpv4"),
  preferredIpv6: text("preferredIpv6"),
  hostType: varchar("hostType", { length: 32 }).notNull().default("slave"), // 'master' | 'slave'
  agentToken: text("agentToken"),
  agentPanelUrlEnabled: boolean("agentPanelUrlEnabled").notNull().default(false),
  agentPanelUrl: text("agentPanelUrl"),
  agentInstallationId: varchar("agentInstallationId", { length: 64 }),
  // 用户自定义的入口 IP/域名，为空时回退使用 ip
  entryIp: text("entryIp"),
  // 隧道链路使用的内网/专用入口地址（可选）
  tunnelEntryIp: text("tunnelEntryIp"),
  osInfo: text("osInfo"),
  cpuInfo: text("cpuInfo"),
  memoryTotal: bigint("memoryTotal", { mode: "number" }),
  agentVersion: text("agentVersion"),
  mimicAvailable: boolean("mimicAvailable"),
  mimicVersion: text("mimicVersion"),
  mimicStatus: varchar("mimicStatus", { length: 64 }),
  mimicMessage: text("mimicMessage"),
  mimicCheckedAt: epoch("mimicCheckedAt"),
  mimicRuntimeStatus: varchar("mimicRuntimeStatus", { length: 32 }),
  mimicRuntimeMessage: text("mimicRuntimeMessage"),
  mimicRuntimeCheckedAt: epoch("mimicRuntimeCheckedAt"),
  agentBootId: varchar("agentBootId", { length: 128 }),
  agentBootedAt: epoch("agentBootedAt"),
  agentProcessId: int("agentProcessId"),
  agentProcessStartedAt: epoch("agentProcessStartedAt"),
  agentLastReceivedRevision: bigint("agentLastReceivedRevision", { mode: "number" }).notNull().default(0),
  agentLastAppliedRevision: bigint("agentLastAppliedRevision", { mode: "number" }).notNull().default(0),
  agentLastReceivedHash: varchar("agentLastReceivedHash", { length: 64 }),
  agentLastAppliedHash: varchar("agentLastAppliedHash", { length: 64 }),
  agentRecoveryStartedAt: epoch("agentRecoveryStartedAt"),
  agentRecoveryCompletedAt: epoch("agentRecoveryCompletedAt"),
  agentRecoveryExpected: int("agentRecoveryExpected").notNull().default(0),
  agentRecoveryReady: int("agentRecoveryReady").notNull().default(0),
  agentUpgradeRequested: boolean("agentUpgradeRequested").notNull().default(false),
  agentUpgradeTargetVersion: text("agentUpgradeTargetVersion"),
  agentUpgradeReleaseVersion: text("agentUpgradeReleaseVersion"),
  agentUpgradeRequestedAt: epoch("agentUpgradeRequestedAt"),
  purchasedAt: epoch("purchasedAt"),
  stoppedAt: epoch("stoppedAt"),
  renewalCostCents: bigint("renewalCostCents", { mode: "number" }),
  renewalCurrency: varchar("renewalCurrency", { length: 3 }),
  // Host billing calendar. The legacy stoppedAt value remains the source of
  // truth; these fields only control optional automatic cycle extension.
  billingCycleMonths: int("billingCycleMonths").notNull().default(1),
  billingMonth: int("billingMonth").notNull().default(1),
  billingDay: int("billingDay").notNull().default(1),
  expiryHandling: varchar("expiryHandling", { length: 24 }).notNull().default("none"),
  trafficLimit: bigint("trafficLimit", { mode: "number" }).notNull().default(0),
  trafficMeasureMode: varchar("trafficMeasureMode", { length: 16 }).notNull().default("both"),
  trafficFailoverEnabled: boolean("trafficFailoverEnabled").notNull().default(false),
  trafficFailoverThresholdPercent: int("trafficFailoverThresholdPercent").notNull().default(100),
  // Derived from host_traffic_counters; never changes the configured membership.
  trafficFailoverExcluded: boolean("trafficFailoverExcluded").notNull().default(false),
  trafficShutdownEnabled: boolean("trafficShutdownEnabled").notNull().default(false),
  trafficShutdownThresholdPercent: int("trafficShutdownThresholdPercent").notNull().default(100),
  trafficShutdownTriggered: boolean("trafficShutdownTriggered").notNull().default(false),
  hostStatusNotifyEnabled: boolean("hostStatusNotifyEnabled").notNull().default(true),
  resourceAlertConfig: text("resourceAlertConfig"),
  telegramTrafficAlertEnabled: boolean("telegramTrafficAlertEnabled").notNull().default(false),
  trafficAlertThresholdPercent: int("trafficAlertThresholdPercent").notNull().default(20),
  telegramRenewalReminderEnabled: boolean("telegramRenewalReminderEnabled").notNull().default(false),
  renewalReminderDays: int("renewalReminderDays").notNull().default(3),
  trafficAutoReset: boolean("trafficAutoReset").notNull().default(false),
  trafficResetDay: int("trafficResetDay").notNull().default(1),
  lastTrafficReset: epoch("lastTrafficReset"),
  ddnsEnabled: boolean("ddnsEnabled").notNull().default(false),
  ddnsDomain: text("ddnsDomain"),
  ddnsRecordType: varchar("ddnsRecordType", { length: 8 }).notNull().default("A"),
  ddnsIpVersion: varchar("ddnsIpVersion", { length: 8 }).notNull().default("ipv4"),
  ddnsAddressMode: varchar("ddnsAddressMode", { length: 16 }).notNull().default("primary"),
  lastDdnsValue: text("lastDdnsValue"),
  lastDdnsAt: epoch("lastDdnsAt"),
  lastDdnsError: text("lastDdnsError"),
  networkInterface: text("networkInterface"),
  sortOrder: int("sortOrder").notNull().default(0),
  geoCountryCodeOverride: varchar("geoCountryCodeOverride", { length: 2 }),
  geoCountryCode: varchar("geoCountryCode", { length: 8 }),
  geoCountryName: text("geoCountryName"),
  geoRegion: text("geoRegion"),
  geoEmoji: varchar("geoEmoji", { length: 16 }),
  geoLatitudeMicro: int("geoLatitudeMicro"),
  geoLongitudeMicro: int("geoLongitudeMicro"),
  geoUpdatedAt: epoch("geoUpdatedAt"),
  // ===== 端口区间限制 =====
  portRangeStart: int("portRangeStart"),  // 允许转发的起始端口，null = 不限制
  portRangeEnd: int("portRangeEnd"),      // 允许转发的结束端口，null = 不限制
  portAllowlist: text("portAllowlist"),    // 逗号分隔的额外允许端口
  blockHttp: boolean("blockHttp").notNull().default(false),
  blockSocks: boolean("blockSocks").notNull().default(false),
  blockTls: boolean("blockTls").notNull().default(false),
  isOnline: boolean("isOnline").notNull().default(false),
  lastHeartbeat: epoch("lastHeartbeat"),
  userId: int("userId").notNull(),
  createdAt: epoch("createdAt").notNull().default(nowDefault()),
  updatedAt: epoch("updatedAt").notNull().default(nowDefault()),
});
export type Host = typeof hosts.$inferSelect;
export type InsertHost = typeof hosts.$inferInsert;

export const forwardRules = table("forward_rules", {
  id: serial("id"),
  hostId: int("hostId").notNull(),
  name: text("name").notNull(),
  forwardType: varchar("forwardType", { length: 32 }).notNull().default("iptables"), // 'iptables' | 'nftables' | 'realm' | 'socat' | 'gost' | 'justforward'
  justforwardTcpMode: varchar("justforwardTcpMode", { length: 16 }).notNull().default("sockmap"), // 'sockmap' | 'tc_l4'
  protocol: varchar("protocol", { length: 16 }).notNull().default("both"), // 'tcp' | 'udp' | 'both'
  gostMode: varchar("gostMode", { length: 32 }).notNull().default("direct"), // 'direct' | 'reverse'
  gostRelayHost: text("gostRelayHost"),
  gostRelayPort: int("gostRelayPort"),
  tunnelId: int("tunnelId"),
  tunnelExitPort: int("tunnelExitPort"),
  forwardGroupId: int("forwardGroupId"),
  forwardGroupRuleId: int("forwardGroupRuleId"),
  forwardGroupMemberId: int("forwardGroupMemberId"),
  isForwardGroupTemplate: boolean("isForwardGroupTemplate").notNull().default(false),
  sourcePort: int("sourcePort").notNull(),
  targetIp: text("targetIp").notNull(),
  targetPort: int("targetPort").notNull(),
  rateLimitMbps: int("rateLimitMbps").notNull().default(0),
  trafficLimit: bigint("trafficLimit", { mode: "number" }).notNull().default(0),
  trafficMode: varchar("trafficMode", { length: 16 }).notNull().default("both"),
  expiresAt: epoch("expiresAt"),
  ruleLimitReason: varchar("ruleLimitReason", { length: 32 }),
  adminManaged: boolean("adminManaged").notNull().default(false),
  // Null until a quota is first configured. Logical-rule counters survive
  // managed-child replacement and are separate from graph/history resets.
  quotaUsedIn: bigint("quotaUsedIn", { mode: "number" }),
  quotaUsedOut: bigint("quotaUsedOut", { mode: "number" }),
  telegramErrorNotifyEnabled: boolean("telegramErrorNotifyEnabled").notNull().default(false),
  blockHttp: boolean("blockHttp").notNull().default(false),
  blockSocks: boolean("blockSocks").notNull().default(false),
  blockTls: boolean("blockTls").notNull().default(false),
  proxyProtocolReceive: boolean("proxyProtocolReceive").notNull().default(false),
  proxyProtocolSend: boolean("proxyProtocolSend").notNull().default(false),
  proxyProtocolExitReceive: boolean("proxyProtocolExitReceive").notNull().default(false),
  proxyProtocolExitSend: boolean("proxyProtocolExitSend").notNull().default(false),
  proxyProtocolVersion: int("proxyProtocolVersion").notNull().default(1),
  tcpFastOpen: boolean("tcpFastOpen").notNull().default(false),
  zeroCopy: boolean("zeroCopy").notNull().default(false),
  udpOverTcp: boolean("udpOverTcp").notNull().default(false),
  udpOverTcpPort: int("udpOverTcpPort"),
  protocolBlockReason: text("protocolBlockReason"),
  isEnabled: boolean("isEnabled").notNull().default(true),
  failoverEnabled: boolean("failoverEnabled").notNull().default(false),
  failoverStrategy: varchar("failoverStrategy", { length: 32 }).notNull().default("fallback"),
  failoverTargets: text("failoverTargets"),
  failoverSeconds: int("failoverSeconds").notNull().default(60),
  recoverSeconds: int("recoverSeconds").notNull().default(120),
  autoFailback: boolean("autoFailback").notNull().default(true),
  disabledByTunnel: boolean("disabledByTunnel").notNull().default(false),
  disabledByGroup: boolean("disabledByGroup").notNull().default(false),
  disabledByUser: boolean("disabledByUser").notNull().default(false),
  isRunning: boolean("isRunning").notNull().default(false),
  pendingDelete: boolean("pendingDelete").notNull().default(false),
  runtimeDiagnostic: text("runtimeDiagnostic"),
  sortOrder: int("sortOrder").notNull().default(0),
  userId: int("userId").notNull(),
  createdAt: epoch("createdAt").notNull().default(nowDefault()),
  updatedAt: epoch("updatedAt").notNull().default(nowDefault()),
});
export type ForwardRule = typeof forwardRules.$inferSelect;
export type InsertForwardRule = typeof forwardRules.$inferInsert;

export const forwardGroups = table("forward_groups", {
  id: serial("id"),
  name: text("name").notNull(),
  remark: text("remark"),
  groupType: varchar("groupType", { length: 32 }).notNull().default("host"),
  groupMode: varchar("groupMode", { length: 32 }).notNull().default("failover"),
  exitStrategy: varchar("exitStrategy", { length: 32 }).notNull().default("round_robin"),
  entryGroupId: int("entryGroupId"),
  forwardType: varchar("forwardType", { length: 32 }).notNull().default("iptables"),
  justforwardTcpMode: varchar("justforwardTcpMode", { length: 16 }).notNull().default("sockmap"),
  // Failover groups created before group-level runtime inheritance was
  // introduced keep their legacy template-driven child semantics until an
  // administrator explicitly saves the group.
  failoverRuntimeInheritanceEnabled: boolean("failoverRuntimeInheritanceEnabled").notNull().default(false),
  domain: text("domain"),
  recordType: varchar("recordType", { length: 16 }).notNull().default("A"),
  sourcePort: int("sourcePort").notNull().default(1),
  protocol: varchar("protocol", { length: 16 }).notNull().default("both"),
  targetIp: text("targetIp").notNull(),
  targetPort: int("targetPort").notNull().default(1),
  rateLimitMbps: int("rateLimitMbps").notNull().default(0),
  trafficMultiplier: int("trafficMultiplier").notNull().default(100), // 0.01x = 1, 1x = 100, 50x = 5000
  portRangeStart: int("portRangeStart"),
  portRangeEnd: int("portRangeEnd"),
  proxyProtocolReceive: boolean("proxyProtocolReceive").notNull().default(false),
  proxyProtocolSend: boolean("proxyProtocolSend").notNull().default(false),
  proxyProtocolExitReceive: boolean("proxyProtocolExitReceive").notNull().default(false),
  proxyProtocolExitSend: boolean("proxyProtocolExitSend").notNull().default(false),
  proxyProtocolVersion: int("proxyProtocolVersion").notNull().default(1),
  tcpFastOpen: boolean("tcpFastOpen").notNull().default(false),
  zeroCopy: boolean("zeroCopy").notNull().default(false),
  udpOverTcp: boolean("udpOverTcp").notNull().default(false),
  udpOverTcpPort: int("udpOverTcpPort"),
  failoverEnabled: boolean("failoverEnabled").notNull().default(false),
  failoverStrategy: varchar("failoverStrategy", { length: 32 }).notNull().default("fallback"),
  failoverTargets: text("failoverTargets"),
  failoverSeconds: int("failoverSeconds").notNull().default(60),
  recoverSeconds: int("recoverSeconds").notNull().default(120),
  chinaHealthCheckEnabled: boolean("chinaHealthCheckEnabled").notNull().default(false),
  chinaHealthCheckTarget: text("chinaHealthCheckTarget"),
  telegramSwitchNotifyEnabled: boolean("telegramSwitchNotifyEnabled").notNull().default(false),
  ddnsAutoResolveEnabled: boolean("ddnsAutoResolveEnabled").notNull().default(true),
  autoFailback: boolean("autoFailback").notNull().default(true),
  isEnabled: boolean("isEnabled").notNull().default(true),
  activeMemberId: int("activeMemberId"),
  lastDdnsValue: text("lastDdnsValue"),
  lastDdnsAt: epoch("lastDdnsAt"),
  lastFailoverAt: epoch("lastFailoverAt"),
  lastStatus: varchar("lastStatus", { length: 32 }).notNull().default("unknown"),
  lastMessage: text("lastMessage"),
  sortOrder: int("sortOrder").notNull().default(0),
  userId: int("userId").notNull(),
  createdAt: epoch("createdAt").notNull().default(nowDefault()),
  updatedAt: epoch("updatedAt").notNull().default(nowDefault()),
});
export type ForwardGroup = typeof forwardGroups.$inferSelect;
export type InsertForwardGroup = typeof forwardGroups.$inferInsert;

export const forwardGroupMembers = table("forward_group_members", {
  id: serial("id"),
  groupId: int("groupId").notNull(),
  memberType: varchar("memberType", { length: 32 }).notNull(),
  hostId: int("hostId"),
  tunnelId: int("tunnelId"),
  connectHost: text("connectHost"),
  priority: int("priority").notNull().default(0),
  ruleId: int("ruleId"),
  syncDiagnostic: text("syncDiagnostic"),
  isEnabled: boolean("isEnabled").notNull().default(true),
  healthStatus: varchar("healthStatus", { length: 32 }).notNull().default("unknown"),
  lastLatencyMs: int("lastLatencyMs"),
  chinaHealthStatus: varchar("chinaHealthStatus", { length: 32 }).notNull().default("unknown"),
  chinaHealthLatencyMs: int("chinaHealthLatencyMs"),
  chinaHealthCheckedAt: epoch("chinaHealthCheckedAt"),
  failureSince: epoch("failureSince"),
  healthySince: epoch("healthySince"),
  lastCheckedAt: epoch("lastCheckedAt"),
  createdAt: epoch("createdAt").notNull().default(nowDefault()),
  updatedAt: epoch("updatedAt").notNull().default(nowDefault()),
});
export type ForwardGroupMember = typeof forwardGroupMembers.$inferSelect;
export type InsertForwardGroupMember = typeof forwardGroupMembers.$inferInsert;

export const forwardGroupEvents = table("forward_group_events", {
  id: serial("id"),
  groupId: int("groupId").notNull(),
  memberId: int("memberId"),
  type: varchar("type", { length: 32 }).notNull(),
  message: text("message"),
  createdAt: epoch("createdAt").notNull().default(nowDefault()),
});
export type ForwardGroupEvent = typeof forwardGroupEvents.$inferSelect;
export type InsertForwardGroupEvent = typeof forwardGroupEvents.$inferInsert;

// ===== gost 隧道配置（两台公网 Agent 组建链路） =====
export const tunnels = table("tunnels", {
  id: serial("id"),
  name: text("name").notNull(),
  entryGroupId: int("entryGroupId"),
  exitGroupId: int("exitGroupId"),
  entryHostId: int("entryHostId").notNull(),
  exitHostId: int("exitHostId").notNull(),
  mode: varchar("mode", { length: 32 }).notNull().default("tls"), // justforward | tls | wss | tcp | mtls | mwss | mtcp | nginx_stream
  relayMode: varchar("relayMode", { length: 16 }).notNull().default("chain"), // chain | failover
  protocolVersion: varchar("protocolVersion", { length: 8 }).notNull().default("v1"),
  connectionDirection: varchar("connectionDirection", { length: 8 }).notNull().default("forward"),
  reverseConnectHost: text("reverseConnectHost"),
  reverseListenPort: int("reverseListenPort").notNull().default(0),
  reverseCertPem: text("reverseCertPem"),
  reverseKeyPem: text("reverseKeyPem"),
  // V3 outer-transport options (null for v1/v2 tunnels).
  v3Transport: varchar("v3Transport", { length: 8 }),
  v3Host: text("v3Host"),
  v3Path: text("v3Path"),
  v3UserAgent: text("v3UserAgent"),
  v3ServerName: text("v3ServerName"),
  v3Multiplex: boolean("v3Multiplex"),
  certDomain: text("certDomain"),
  certPem: text("certPem"),
  certKeyPem: text("certKeyPem"),
  secret: text("secret"),
  listenPort: int("listenPort").notNull(),
  mimicPort: int("mimicPort").notNull().default(0),
  rateLimitMbps: int("rateLimitMbps").notNull().default(0),
  trafficMultiplier: int("trafficMultiplier").notNull().default(100), // 0.01x = 1, 1x = 100, 50x = 5000
  // Legacy columns retained for migration compatibility; runtime ignores them.
  trafficPaddingEnabled: boolean("trafficPaddingEnabled").notNull().default(false),
  trafficPaddingRatio: int("trafficPaddingRatio").notNull().default(0),
  trafficPaddingMaxMbps: int("trafficPaddingMaxMbps").notNull().default(0),
  portRangeStart: int("portRangeStart"),
  portRangeEnd: int("portRangeEnd"),
  networkType: varchar("networkType", { length: 32 }).notNull().default("public"),
  connectHost: text("connectHost"),
  proxyProtocolReceive: boolean("proxyProtocolReceive").notNull().default(false),
  proxyProtocolSend: boolean("proxyProtocolSend").notNull().default(false),
  proxyProtocolExitReceive: boolean("proxyProtocolExitReceive").notNull().default(false),
  proxyProtocolExitSend: boolean("proxyProtocolExitSend").notNull().default(false),
  proxyProtocolVersion: int("proxyProtocolVersion").notNull().default(1),
  tcpFastOpen: boolean("tcpFastOpen").notNull().default(false),
  udpOverTcp: boolean("udpOverTcp").notNull().default(false),
  blockHttp: boolean("blockHttp").notNull().default(false),
  blockSocks: boolean("blockSocks").notNull().default(false),
  blockTls: boolean("blockTls").notNull().default(false),
  loadBalanceEnabled: boolean("loadBalanceEnabled").notNull().default(false),
  loadBalanceStrategy: varchar("loadBalanceStrategy", { length: 32 }).notNull().default("round_robin"),
  isEnabled: boolean("isEnabled").notNull().default(true),
  disabledByGroup: boolean("disabledByGroup").notNull().default(false),
  isRunning: boolean("isRunning").notNull().default(false),
  lastLatencyMs: int("lastLatencyMs"),
  lastTestStatus: text("lastTestStatus"),
  lastTestMessage: longtext("lastTestMessage"),
  lastTestAt: epoch("lastTestAt"),
  sortOrder: int("sortOrder").notNull().default(0),
  userId: int("userId").notNull(),
  createdAt: epoch("createdAt").notNull().default(nowDefault()),
  updatedAt: epoch("updatedAt").notNull().default(nowDefault()),
});
export type Tunnel = typeof tunnels.$inferSelect;
export type InsertTunnel = typeof tunnels.$inferInsert;

export const tunnelExitNodes = table("tunnel_exit_nodes", {
  id: serial("id"),
  tunnelId: int("tunnelId").notNull(),
  seq: int("seq").notNull(),
  hostId: int("hostId").notNull(),
  listenPort: int("listenPort").notNull(),
  mimicPort: int("mimicPort").notNull().default(0),
  connectHost: text("connectHost"),
  isEnabled: boolean("isEnabled").notNull().default(true),
  createdAt: epoch("createdAt").notNull().default(nowDefault()),
  updatedAt: epoch("updatedAt").notNull().default(nowDefault()),
});
export type TunnelExitNode = typeof tunnelExitNodes.$inferSelect;
export type InsertTunnelExitNode = typeof tunnelExitNodes.$inferInsert;

// Retain superseded identities so an old machine cannot reclaim a Token on restart.
export const agentInstallations = table("agent_installations", {
  id: serial("id"),
  hostId: int("hostId").notNull(),
  installationId: varchar("installationId", { length: 64 }).notNull(),
  createdAt: epoch("createdAt").notNull().default(nowDefault()),
});

export const tunnelHops = table("tunnel_hops", {
  id: serial("id"),
  tunnelId: int("tunnelId").notNull(),
  seq: int("seq").notNull(),
  hostId: int("hostId").notNull(),
  listenPort: int("listenPort").notNull().default(0),
  mimicPort: int("mimicPort").notNull().default(0),
  connectHost: text("connectHost"),
});
export type TunnelHop = typeof tunnelHops.$inferSelect;
export type InsertTunnelHop = typeof tunnelHops.$inferInsert;

export const forwardRuleTunnelExits = table("forward_rule_tunnel_exits", {
  id: serial("id"),
  ruleId: int("ruleId").notNull(),
  tunnelId: int("tunnelId").notNull(),
  exitNodeId: int("exitNodeId").notNull(),
  exitSeq: int("exitSeq").notNull(),
  exitHostId: int("exitHostId").notNull(),
  tunnelExitPort: int("tunnelExitPort").notNull(),
  createdAt: epoch("createdAt").notNull().default(nowDefault()),
  updatedAt: epoch("updatedAt").notNull().default(nowDefault()),
});
export type ForwardRuleTunnelExit = typeof forwardRuleTunnelExits.$inferSelect;
export type InsertForwardRuleTunnelExit = typeof forwardRuleTunnelExits.$inferInsert;

export const hostMetrics = table("host_metrics", {
  id: serial("id"),
  hostId: int("hostId").notNull(),
  cpuUsage: int("cpuUsage"),
  load1: real("load1"),
  load5: real("load5"),
  load15: real("load15"),
  memoryUsage: int("memoryUsage"),
  memoryUsed: bigint("memoryUsed", { mode: "number" }),
  swapUsage: int("swapUsage"),
  swapUsed: bigint("swapUsed", { mode: "number" }),
  swapTotal: bigint("swapTotal", { mode: "number" }),
  networkIn: bigint("networkIn", { mode: "number" }),
  networkOut: bigint("networkOut", { mode: "number" }),
  diskUsage: int("diskUsage"),
  diskUsed: bigint("diskUsed", { mode: "number" }),
  diskTotal: bigint("diskTotal", { mode: "number" }),
  uptime: bigint("uptime", { mode: "number" }),
  recordedAt: epoch("recordedAt").notNull().default(nowDefault()),
});
export type HostMetric = typeof hostMetrics.$inferSelect;
export type InsertHostMetric = typeof hostMetrics.$inferInsert;

export const hostTrafficCounters = table("host_traffic_counters", {
  id: serial("id"),
  hostId: int("hostId").notNull().unique(),
  bytesIn: bigint("bytesIn", { mode: "number" }).notNull().default(0),
  bytesOut: bigint("bytesOut", { mode: "number" }).notNull().default(0),
  lastSystemIn: bigint("lastSystemIn", { mode: "number" }),
  lastSystemOut: bigint("lastSystemOut", { mode: "number" }),
  lastDeltaIn: bigint("lastDeltaIn", { mode: "number" }).notNull().default(0),
  lastDeltaOut: bigint("lastDeltaOut", { mode: "number" }).notNull().default(0),
  lastReportedAt: epoch("lastReportedAt"),
  resetAt: epoch("resetAt"),
  createdAt: epoch("createdAt").notNull().default(nowDefault()),
  updatedAt: epoch("updatedAt").notNull().default(nowDefault()),
});
export type HostTrafficCounter = typeof hostTrafficCounters.$inferSelect;
export type InsertHostTrafficCounter = typeof hostTrafficCounters.$inferInsert;

export const userTrafficCounters = table("user_traffic_counters", {
  id: serial("id"),
  userId: int("userId").notNull().unique(),
  bytesIn: bigint("bytesIn", { mode: "number" }).notNull().default(0),
  bytesOut: bigint("bytesOut", { mode: "number" }).notNull().default(0),
  connections: int("connections").notNull().default(0),
  createdAt: epoch("createdAt").notNull().default(nowDefault()),
  updatedAt: epoch("updatedAt").notNull().default(nowDefault()),
});
export type UserTrafficCounter = typeof userTrafficCounters.$inferSelect;
export type InsertUserTrafficCounter = typeof userTrafficCounters.$inferInsert;

export const forwardRuleTrafficCounters = table("forward_rule_traffic_counters", {
  id: serial("id"),
  ruleId: int("ruleId").notNull(),
  hostId: int("hostId").notNull(),
  userId: int("userId").notNull(),
  bytesIn: bigint("bytesIn", { mode: "number" }).notNull().default(0),
  bytesOut: bigint("bytesOut", { mode: "number" }).notNull().default(0),
  connections: int("connections").notNull().default(0),
  createdAt: epoch("createdAt").notNull().default(nowDefault()),
  updatedAt: epoch("updatedAt").notNull().default(nowDefault()),
});
export type ForwardRuleTrafficCounter = typeof forwardRuleTrafficCounters.$inferSelect;
export type InsertForwardRuleTrafficCounter = typeof forwardRuleTrafficCounters.$inferInsert;

export const resourceTrafficBaselines = table("resource_traffic_baselines", {
  id: serial("id"),
  groupId: int("groupId").notNull(),
  ruleId: int("ruleId").notNull(),
  hostId: int("hostId").notNull(),
  bytesIn: bigint("bytesIn", { mode: "number" }).notNull().default(0),
  bytesOut: bigint("bytesOut", { mode: "number" }).notNull().default(0),
  dailyIn: bigint("dailyIn", { mode: "number" }).notNull().default(0),
  dailyOut: bigint("dailyOut", { mode: "number" }).notNull().default(0),
  resetDay: epoch("resetDay").notNull(),
  resetAt: epoch("resetAt").notNull(),
});

export const trafficStats = table("traffic_stats", {
  id: serial("id"),
  ruleId: int("ruleId").notNull(),
  hostId: int("hostId").notNull(),
  bytesIn: bigint("bytesIn", { mode: "number" }).notNull().default(0),
  bytesOut: bigint("bytesOut", { mode: "number" }).notNull().default(0),
  connections: int("connections").notNull().default(0),
  recordedAt: epoch("recordedAt").notNull().default(nowDefault()),
});
export type TrafficStat = typeof trafficStats.$inferSelect;
export type InsertTrafficStat = typeof trafficStats.$inferInsert;

export const trafficStatBuckets = table("traffic_stat_buckets", {
  id: serial("id"),
  bucketStart: epoch("bucketStart").notNull(),
  bucketMinutes: int("bucketMinutes").notNull().default(30),
  userId: int("userId").notNull(),
  ruleId: int("ruleId").notNull(),
  hostId: int("hostId").notNull(),
  bytesIn: bigint("bytesIn", { mode: "number" }).notNull().default(0),
  bytesOut: bigint("bytesOut", { mode: "number" }).notNull().default(0),
  connections: int("connections").notNull().default(0),
  updatedAt: epoch("updatedAt").notNull().default(nowDefault()),
});
export type TrafficStatBucket = typeof trafficStatBuckets.$inferSelect;
export type InsertTrafficStatBucket = typeof trafficStatBuckets.$inferInsert;

export const agentTrafficReports = table("agent_traffic_reports", {
  id: serial("id"),
  hostId: int("hostId").notNull(),
  producerId: varchar("producerId", { length: 128 }),
  reportId: varchar("reportId", { length: 128 }).notNull(),
  receivedAt: epoch("receivedAt").notNull().default(nowDefault()),
});
export const operationsTrafficDaily = table("operations_traffic_daily", {
  id: serial("id"), dayStart: epoch("dayStart").notNull(), ruleId: int("ruleId").notNull(), hostId: int("hostId").notNull(), userId: int("userId").notNull(), logicalRuleId: int("logicalRuleId").notNull(),
  resourceKey: varchar("resourceKey", { length: 64 }).notNull(), ruleName: varchar("ruleName", { length: 255 }).notNull(), hostName: varchar("hostName", { length: 255 }).notNull(), resourceName: varchar("resourceName", { length: 255 }).notNull(),
  bytesIn: bigint("bytesIn", { mode: "number" }).notNull().default(0), bytesOut: bigint("bytesOut", { mode: "number" }).notNull().default(0), connections: bigint("connections", { mode: "number" }).notNull().default(0),
});
export const operationsSourceDaily = table("operations_source_daily", {
  knownSamples: bigint("knownSamples", { mode: "number" }).notNull().default(0),
  id: serial("id"), dayStart: epoch("dayStart").notNull(), ruleId: int("ruleId").notNull(), hostId: int("hostId").notNull(), ip: varchar("ip", { length: 64 }).notNull(), userId: int("userId").notNull(), logicalRuleId: int("logicalRuleId").notNull(),
  bytesIn: bigint("bytesIn", { mode: "number" }).notNull().default(0), bytesOut: bigint("bytesOut", { mode: "number" }).notNull().default(0), unknownSamples: bigint("unknownSamples", { mode: "number" }).notNull().default(0), lastSeen: epoch("lastSeen").notNull(),
});
export const operationsSourceStatus = table("operations_source_status", {
  id: serial("id"), hostId: int("hostId").notNull(), status: varchar("status", { length: 32 }).notNull(), lastSeen: epoch("lastSeen").notNull(),
});
export const operationsIpGeo = table("operations_ip_geo", {
  id: serial("id"), address: varchar("address", { length: 64 }).notNull(), countryCode: varchar("countryCode", { length: 8 }).notNull(),
  countryName: varchar("countryName", { length: 128 }), region: varchar("region", { length: 128 }), city: varchar("city", { length: 128 }), isp: varchar("isp", { length: 128 }),
  datasetVersion: varchar("datasetVersion", { length: 64 }).notNull(), expiresAt: epoch("expiresAt").notNull(),
});
export type AgentTrafficReport = typeof agentTrafficReports.$inferSelect;
export type InsertAgentTrafficReport = typeof agentTrafficReports.$inferInsert;

// Counter snapshots are deliberately separate from cached path-health rows.
export const probeCounterSnapshots = table("probe_counter_snapshots", {
  id: serial("id"),
  kind: varchar("kind", { length: 16 }).notNull(),
  refId: int("refId").notNull(),
  hostId: int("hostId").notNull(),
  probeKey: varchar("probeKey", { length: 64 }).notNull(),
  epoch: varchar("epoch", { length: 64 }).notNull(),
  totalCount: int("totalCount").notNull(),
  totalSuccesses: int("totalSuccesses").notNull(),
  batchCount: int("batchCount").notNull(),
  batchSuccesses: int("batchSuccesses").notNull(),
  recordedAt: epoch("recordedAt").notNull().default(nowDefault()),
});

export const tunnelLatencyStats = table("tunnel_latency_stats", {
  id: serial("id"),
  tunnelId: int("tunnelId").notNull(),
  seriesKey: varchar("seriesKey", { length: 64 }),
  seriesLabel: text("seriesLabel"),
  latencyMs: int("latencyMs"),
  isTimeout: boolean("isTimeout").notNull().default(false),
  // A latency row may represent several probes (for example, a 5-packet ping).
  // Keep the successful count so partial packet loss is not collapsed into a
  // binary timeout/success value.
  probeCount: int("probeCount").notNull().default(1),
  probeSuccesses: int("probeSuccesses").notNull().default(0),
  recordedAt: epoch("recordedAt").notNull().default(nowDefault()),
});
export type TunnelLatencyStat = typeof tunnelLatencyStats.$inferSelect;
export type InsertTunnelLatencyStat = typeof tunnelLatencyStats.$inferInsert;

export const forwardGroupLatencyStats = table("forward_group_latency_stats", {
  id: serial("id"),
  groupId: int("groupId").notNull(),
  latencyMs: int("latencyMs"),
  isTimeout: boolean("isTimeout").notNull().default(false),
  probeCount: int("probeCount").notNull().default(1),
  probeSuccesses: int("probeSuccesses").notNull().default(0),
  recordedAt: epoch("recordedAt").notNull().default(nowDefault()),
});
export type ForwardGroupLatencyStat = typeof forwardGroupLatencyStats.$inferSelect;
export type InsertForwardGroupLatencyStat = typeof forwardGroupLatencyStats.$inferInsert;

export const ipGeoCache = table("ip_geo_cache", {
  id: serial("id"),
  address: varchar("address", { length: 253 }).notNull().unique(),
  resolvedAddress: varchar("resolvedAddress", { length: 64 }).notNull(),
  geoCountryCode: varchar("geoCountryCode", { length: 8 }).notNull(),
  geoCountryName: text("geoCountryName"),
  geoRegion: text("geoRegion"),
  geoEmoji: varchar("geoEmoji", { length: 16 }),
  geoLatitudeMicro: int("geoLatitudeMicro"),
  geoLongitudeMicro: int("geoLongitudeMicro"),
  provider: varchar("provider", { length: 32 }).notNull().default("ipapi.co"),
  fetchedAt: epoch("fetchedAt").notNull().default(nowDefault()),
  expiresAt: epoch("expiresAt").notNull(),
});
export type IpGeoCache = typeof ipGeoCache.$inferSelect;
export type InsertIpGeoCache = typeof ipGeoCache.$inferInsert;

export const forwardTests = table("forward_tests", {
  id: serial("id"),
  ruleId: int("ruleId").notNull(),
  hostId: int("hostId").notNull(),
  userId: int("userId").notNull(),
  status: varchar("status", { length: 32 }).notNull().default("pending"), // pending | running | success | failed | timeout
  listenOk: boolean("listenOk").notNull().default(false),
  targetReachable: boolean("targetReachable").notNull().default(false),
  forwardOk: boolean("forwardOk").notNull().default(false),
  latencyMs: int("latencyMs"),
  message: longtext("message"),
  requestMessage: text("requestMessage"),
  batchId: varchar("batchId", { length: 96 }),
  batchSettled: boolean("batchSettled").notNull().default(false),
  firstDispatchedAt: epoch("firstDispatchedAt"),
  createdAt: epoch("createdAt").notNull().default(nowDefault()),
  updatedAt: epoch("updatedAt").notNull().default(nowDefault()),
});
export type ForwardTest = typeof forwardTests.$inferSelect;
export type InsertForwardTest = typeof forwardTests.$inferInsert;

// ===== TCPing 延迟统计表 =====
export const tcpingStats = table("tcping_stats", {
  id: serial("id"),
  ruleId: int("ruleId").notNull(),
  hostId: int("hostId").notNull(),
  latencyMs: int("latencyMs"),           // 延迟毫秒数，null 表示超时/不可达
  isTimeout: boolean("isTimeout").notNull().default(false),
  probeCount: int("probeCount").notNull().default(1),
  probeSuccesses: int("probeSuccesses").notNull().default(0),
  healthStatus: varchar("healthStatus", { length: 16 }),
  healthPending: boolean("healthPending").notNull().default(false),
  recordedAt: epoch("recordedAt").notNull().default(nowDefault()),
});
export type TcpingStat = typeof tcpingStats.$inferSelect;
export type InsertTcpingStat = typeof tcpingStats.$inferInsert;

// ===== 系统设置表（键值存储） =====
export const systemSettings = table("system_settings", {
  key: varchar("key", { length: 191 }).primaryKey(),
  value: longtext("value"),
  updatedAt: epoch("updatedAt").notNull().default(nowDefault()),
});
export type SystemSetting = typeof systemSettings.$inferSelect;
export type InsertSystemSetting = typeof systemSettings.$inferInsert;

export const configAuditEvents = table("config_audit_events", {
  id: serial("id"),
  resourceType: varchar("resourceType", { length: 32 }).notNull(),
  resourceId: int("resourceId").notNull(),
  hostId: int("hostId"),
  action: varchar("action", { length: 32 }).notNull(),
  source: varchar("source", { length: 64 }).notNull().default("system"),
  actorUserId: int("actorUserId"),
  actorName: text("actorName"),
  requestId: varchar("requestId", { length: 64 }),
  requestPath: text("requestPath"),
  beforeJson: text("beforeJson"),
  afterJson: text("afterJson"),
  diffJson: text("diffJson"),
  configHash: varchar("configHash", { length: 64 }).notNull(),
  createdAt: epoch("createdAt").notNull().default(nowDefault()),
});
export type ConfigAuditEvent = typeof configAuditEvents.$inferSelect;
export type InsertConfigAuditEvent = typeof configAuditEvents.$inferInsert;

// ===== 用户-主机权限表（管理员指定用户可使用哪些 Agent/主机） =====
export const userHostPermissions = table("user_host_permissions", {
  id: serial("id"),
  userId: int("userId").notNull(),
  hostId: int("hostId").notNull(),
  createdAt: epoch("createdAt").notNull().default(nowDefault()),
});
export type UserHostPermission = typeof userHostPermissions.$inferSelect;
export type InsertUserHostPermission = typeof userHostPermissions.$inferInsert;

export const userTunnelPermissions = table("user_tunnel_permissions", {
  id: serial("id"),
  userId: int("userId").notNull(),
  tunnelId: int("tunnelId").notNull(),
  createdAt: epoch("createdAt").notNull().default(nowDefault()),
});
export type UserTunnelPermission = typeof userTunnelPermissions.$inferSelect;
export type InsertUserTunnelPermission = typeof userTunnelPermissions.$inferInsert;
export const userForwardGroupPermissions = table("user_forward_group_permissions", {
  id: serial("id"),
  userId: int("userId").notNull(),
  forwardGroupId: int("forwardGroupId").notNull(),
  createdAt: epoch("createdAt").notNull().default(nowDefault()),
});
export type UserForwardGroupPermission = typeof userForwardGroupPermissions.$inferSelect;
export type InsertUserForwardGroupPermission = typeof userForwardGroupPermissions.$inferInsert;
