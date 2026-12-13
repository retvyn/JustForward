import fs from "fs";
import path from "path";
import { loadMysqlDriver, loadPostgresqlDriver, loadSqliteDriver } from "./databaseDrivers";
import { MYSQL_COMPATIBILITY_FLAGS } from "./mysqlCompatibility";
import { applyLegacyCompatibilityMigration, inspectLegacyCompatibility, type LegacyMigrationDatabase, type LegacyMigrationDatabaseKind, type LegacyMigrationReport } from "./legacyMigration";

type ServerConfig = { host: string; port: number; user: string; password: string; database: string; ssl: boolean };
type DatabaseConfig = { type: "sqlite"; path: string } | { type: "mysql"; config: ServerConfig } | { type: "postgresql"; config: ServerConfig };
type CliOptions = { apply: boolean; json: boolean; help: boolean; configPath: string | null; sqlitePath: string | null };

const USAGE = [
  "JustForward legacy compatibility migration", "", "Usage:",
  "  node dist/migrate-legacy.js [--json]", "  node dist/migrate-legacy.js --apply [--json]", "", "Options:",
  "  --apply            Apply the migration. Without this flag the command is read-only.",
  "  --config PATH      Override DATABASE_CONFIG_PATH.", "  --sqlite PATH      Override SQLITE_PATH and use SQLite.",
  "  --json             Print the report as JSON.", "  --help             Show this help.", "",
  "Stop the panel and back up the database before using --apply.",
  "No migration is executed automatically by the panel or installer.",
].join("\n");

const envValue = (...names: string[]) => names.map((n) => String(process.env[n] ?? "").trim()).find(Boolean) ?? "";
const rawEnv = (...names: string[]) => names.map((n) => process.env[n]).find((v) => v !== undefined);
const boolValue = (v: unknown) => String(v ?? "").trim().toLowerCase() === "true";
const takeValue = (argv: string[], i: number, opt: string) => { const v = argv[i + 1]; if (!v || v.startsWith("--")) throw new Error(`${opt} requires a value`); return v; };

function parseArgs(argv: string[]): CliOptions {
  const o: CliOptions = { apply: false, json: false, help: false, configPath: null, sqlitePath: null };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--apply") o.apply = true;
    else if (a === "--json") o.json = true;
    else if (a === "--help" || a === "-h") o.help = true;
    else if (a === "--config") o.configPath = takeValue(argv, i++, a);
    else if (a.startsWith("--config=")) o.configPath = a.slice(9);
    else if (a === "--sqlite") o.sqlitePath = takeValue(argv, i++, a);
    else if (a.startsWith("--sqlite=")) o.sqlitePath = a.slice(9);
    else throw new Error(`Unknown option: ${a}`);
  }
  return o;
}

function normalizeDatabaseKind(v: unknown): LegacyMigrationDatabaseKind | "" {
  const n = String(v ?? "").trim().toLowerCase();
  return n === "postgres" || n === "pg" || n === "postgresql" ? "postgresql" : n === "mysql" || n === "sqlite" ? n : "";
}

function serverConfigFromEnv(defaultPort: number, k: Record<"url" | "host" | "port" | "user" | "password" | "database" | "ssl", string[]>): ServerConfig | null {
  const rawUrl = envValue(...k.url);
  if (rawUrl) {
    const u = new URL(rawUrl);
    return { host: u.hostname, port: Number(u.port || defaultPort), user: decodeURIComponent(u.username), password: decodeURIComponent(u.password), database: u.pathname.replace(/^\/+/, ""), ssl: u.searchParams.get("ssl") === "true" || u.searchParams.get("sslmode") === "require" };
  }
  const host = envValue(...k.host), user = envValue(...k.user), database = envValue(...k.database);
  return host && user && database ? { host, port: Number(envValue(...k.port) || defaultPort), user, password: rawEnv(...k.password) ?? "", database, ssl: boolValue(rawEnv(...k.ssl)) } : null;
}

function readJsonFile(filePath: string) {
  if (!fs.existsSync(filePath)) return null;
  try { return JSON.parse(fs.readFileSync(filePath, "utf8")) as Record<string, any>; }
  catch (e) { throw new Error(`Cannot parse database config ${filePath}: ${e instanceof Error ? e.message : String(e)}`); }
}

const normalizeServerConfig = (i: Record<string, any>, defaultPort: number): ServerConfig | null =>
  i?.host && i?.user && i?.database ? { host: String(i.host).trim(), port: Number(i.port || defaultPort), user: String(i.user).trim(), password: String(i.password ?? ""), database: String(i.database).trim(), ssl: boolValue(i.ssl) } : null;

function isCliDockerRuntime() {
  if (envValue("JUSTFORWARD_PORT_MANAGEMENT").toLowerCase() === "docker" || fs.existsSync("/.dockerenv")) return true;
  try { return /docker|containerd|kubepods|libpod/i.test(fs.readFileSync("/proc/1/cgroup", "utf8")); } catch { return false; }
}

function resolveCliSqlitePath(rawPath: string) {
  const fallback = envValue("SQLITE_PATH") || "/data/justforward.db", trimmed = String(rawPath || "").trim() || fallback;
  if (trimmed === ":memory:") return ":memory:";
  if (isCliDockerRuntime() && !path.isAbsolute(trimmed)) {
    const dataDir = path.dirname(path.resolve(fallback)), rel = trimmed.replace(/\\/g, "/").replace(/^(?:\.\/)+/, "");
    if (!rel || rel === ".") return path.resolve(fallback);
    if (path.basename(dataDir) === "data" && (rel === "data" || rel.startsWith("data/"))) { const sub = rel.slice(4).replace(/^\/+/, ""); return sub ? path.resolve(dataDir, sub) : path.resolve(fallback); }
    return path.resolve(dataDir, rel);
  }
  return path.resolve(trimmed);
}

function resolveDatabaseConfig(options: CliOptions): DatabaseConfig {
  const defaultSqlite = () => resolveCliSqlitePath(envValue("SQLITE_PATH") || "/data/justforward.db");
  if (options.sqlitePath) return { type: "sqlite", path: resolveCliSqlitePath(options.sqlitePath) };
  const explicitType = normalizeDatabaseKind(envValue("DATABASE_TYPE", "DB_TYPE"));
  const mysqlEnv = serverConfigFromEnv(3306, { url: ["MYSQL_URL"], host: ["MYSQL_HOST"], port: ["MYSQL_PORT"], user: ["MYSQL_USER"], password: ["MYSQL_PASSWORD"], database: ["MYSQL_DATABASE"], ssl: ["MYSQL_SSL"] });
  const pgEnv = serverConfigFromEnv(5432, { url: ["POSTGRES_URL", "POSTGRESQL_URL", "PG_URL"], host: ["POSTGRES_HOST", "POSTGRESQL_HOST", "PGHOST"], port: ["POSTGRES_PORT", "POSTGRESQL_PORT", "PGPORT"], user: ["POSTGRES_USER", "POSTGRESQL_USER", "PGUSER"], password: ["POSTGRES_PASSWORD", "POSTGRESQL_PASSWORD", "PGPASSWORD"], database: ["POSTGRES_DATABASE", "POSTGRESQL_DATABASE", "PGDATABASE"], ssl: ["POSTGRES_SSL", "POSTGRESQL_SSL", "PGSSL"] });
  if (explicitType === "sqlite") return { type: "sqlite", path: defaultSqlite() };
  if (explicitType === "mysql" && mysqlEnv) return { type: "mysql", config: mysqlEnv };
  if (explicitType === "postgresql" && pgEnv) return { type: "postgresql", config: pgEnv };
  if (pgEnv) return { type: "postgresql", config: pgEnv };
  if (mysqlEnv) return { type: "mysql", config: mysqlEnv };

  const configPath = path.resolve(options.configPath || envValue("DATABASE_CONFIG_PATH", "DB_CONFIG_PATH") || "/data/database.json");
  const fileConfig = readJsonFile(configPath);
  if (fileConfig) {
    const type = normalizeDatabaseKind(fileConfig.type);
    if (type === "sqlite") return { type, path: resolveCliSqlitePath(String(fileConfig.sqlite?.path || fileConfig.path || envValue("SQLITE_PATH") || "/data/justforward.db")) };
    const cfg = type === "mysql" ? normalizeServerConfig(fileConfig.mysql || fileConfig, 3306) : type === "postgresql" ? normalizeServerConfig(fileConfig.postgresql || fileConfig.postgres || fileConfig.pg || fileConfig, 5432) : null;
    if (type && cfg) return { type, config: cfg };
    throw new Error(`Database config ${configPath} is incomplete`);
  }
  const legacyMysql = readJsonFile(path.resolve(envValue("MYSQL_CONFIG_PATH") || "/data/mysql.json"));
  const legacyCfg = legacyMysql ? normalizeServerConfig(legacyMysql, 3306) : null;
  if (legacyCfg) return { type: "mysql", config: legacyCfg };
  const sqlitePath = defaultSqlite();
  if (fs.existsSync(sqlitePath)) return { type: "sqlite", path: sqlitePath };
  throw new Error(`Database is not configured. Checked ${configPath} and ${sqlitePath}`);
}

const postgresSql = (sql: string) => { let i = 0; return sql.replace(/\?/g, () => `$${++i}`); };
async function runTx<T>(begin: () => unknown, commit: () => unknown, rollback: () => unknown, work: () => Promise<T>) {
  await begin();
  try { const r = await work(); await commit(); return r; } catch (e) { await rollback(); throw e; }
}

async function openDatabase(config: DatabaseConfig): Promise<{ db: LegacyMigrationDatabase; close: () => Promise<void> }> {
  if (config.type === "sqlite") {
    if (!fs.existsSync(config.path)) throw new Error(`SQLite database does not exist: ${config.path}`);
    const Database = await loadSqliteDriver(), sqlite = new Database(config.path);
    sqlite.pragma("busy_timeout = 10000"); sqlite.pragma("foreign_keys = ON");
    return {
      db: { kind: "sqlite", async query<T extends Record<string, unknown>>(s: string, p: unknown[] = []) { return sqlite.prepare(s).all(...p) as T[]; }, async execute(s: string, p: unknown[] = []) { return sqlite.prepare(s).run(...p).changes; }, transaction: (w) => runTx(() => sqlite.exec("BEGIN IMMEDIATE"), () => sqlite.exec("COMMIT"), () => sqlite.exec("ROLLBACK"), w) },
      close: async () => { sqlite.close(); },
    };
  }
  if (config.type === "mysql") {
    const mysql = await loadMysqlDriver();
    const conn = await mysql.createConnection({ ...config.config, ssl: config.config.ssl ? {} : undefined, connectTimeout: 10_000, supportBigNumbers: true, bigNumberStrings: true, flags: MYSQL_COMPATIBILITY_FLAGS });
    return {
      db: { kind: "mysql", async query<T extends Record<string, unknown>>(s: string, p: unknown[] = []) { return (await conn.query(s, p as any[]))[0] as T[]; }, async execute(s: string, p: unknown[] = []) { return Number(((await conn.execute(s, p as any[])) as any)[0]?.affectedRows || 0); }, transaction: (w) => runTx(() => conn.beginTransaction(), () => conn.commit(), () => conn.rollback(), w) },
      close: async () => conn.end(),
    };
  }
  const pg = await loadPostgresqlDriver(), client = new pg.Client({ ...config.config, connectionTimeoutMillis: 10_000, ssl: config.config.ssl ? true : undefined });
  await client.connect();
  return {
    db: { kind: "postgresql", async query<T extends Record<string, unknown>>(s: string, p: unknown[] = []) { return (await client.query(postgresSql(s), p)).rows as T[]; }, async execute(s: string, p: unknown[] = []) { return Number((await client.query(postgresSql(s), p)).rowCount || 0); }, transaction: (w) => runTx(() => client.query("BEGIN"), () => client.query("COMMIT"), () => client.query("ROLLBACK"), w) },
    close: async () => client.end(),
  };
}

function printReport(r: LegacyMigrationReport) {
  const fp = r.forwardProtocols.state !== "pending" ? r.forwardProtocols.state : r.forwardProtocols.hasCurrentKey ? "pending (nginx_stream kept, nginx_tls removed)" : "pending (nginx_tls renamed to nginx_stream)";
  for (const line of [
    `Migration: ${r.migrationId}`, `Database: ${r.databaseKind}`, `Completion marker: ${r.markerPresent ? "present" : "absent"}`,
    `Legacy tunnel modes: ${r.legacyTunnelModes}`, `Forward protocol settings: ${fp}`,
    `Legacy session values: ${r.legacySessionValues} across ${r.legacySessionUsers} users`,
    `Current session values preserved: ${r.currentSessionValues}`, `Pending changes: ${r.pendingChanges}`,
  ]) console.log(line);
  for (const w of r.warnings) console.warn(`Warning: ${w}`);
}

export async function runLegacyMigrationCli(argv = process.argv.slice(2)) {
  const options = parseArgs(argv);
  if (options.help) { console.log(USAGE); return; }
  const conn = await openDatabase(resolveDatabaseConfig(options));
  try {
    if (!options.apply) {
      const report = await inspectLegacyCompatibility(conn.db);
      if (options.json) console.log(JSON.stringify({ mode: "check", report }, null, 2));
      else { printReport(report); console.log("Check only: no data was changed. Re-run with --apply after stopping the panel and creating a backup."); }
      return;
    }
    const result = await applyLegacyCompatibilityMigration(conn.db);
    if (options.json) console.log(JSON.stringify({ mode: "apply", result }, null, 2));
    else {
      printReport(result.before);
      console.log(`Applied: tunnel modes=${result.applied.tunnelModes}, forward settings=${result.applied.forwardProtocols}, session values=${result.applied.sessionValues}`);
      console.log(`Remaining legacy changes: ${result.after.pendingChanges}`);
      console.log("Migration complete. Restart the panel and upgrade Agents to the matching JustForward release.");
    }
  } finally { await conn.close(); }
}

if (Boolean(process.argv[1]) && /(?:^|[\\/])(?:migrate-legacy\.m?js|legacyMigrationCli\.ts)$/.test(process.argv[1])) {
  runLegacyMigrationCli().catch((e) => { console.error(`Migration failed: ${e instanceof Error ? e.message : String(e)}`); process.exitCode = 1; });
}
