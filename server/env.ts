import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const usableSecret = (v: string) => v.length >= 32 && !/^change[-_ ]?me/i.test(v) && !/^(.)\1+$/.test(v);
export function resolveCookieSecret(secret: string, candidates: string[], warn = console.warn): string {
  secret = secret.trim(); if (usableSecret(secret)) return secret;
  if (secret) warn("[Security] Stored cookie secret is weak or a placeholder; replacing it with a persistent random secret. Existing sessions must sign in again.");
  for (const filePath of candidates) try {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    const existing = fs.existsSync(filePath) ? fs.readFileSync(filePath, "utf8").trim() : ""; if (usableSecret(existing)) return existing; const generated = crypto.randomBytes(32).toString("hex");
    try { fs.writeFileSync(filePath, `${generated}\n`, { encoding: "utf8", mode: 0o600, flag: "wx" }); try { fs.chmodSync(filePath, 0o600); } catch {} }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      const cur = fs.readFileSync(filePath, "utf8").trim(); if (usableSecret(cur)) return cur; const tmp = `${filePath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
      try { fs.writeFileSync(tmp, `${generated}\n`, { encoding: "utf8", mode: 0o600 }); try { fs.chmodSync(tmp, 0o600); } catch {} fs.renameSync(tmp, filePath); } catch (e) { try { fs.rmSync(tmp, { force: true }); } catch {} throw e; }
    }
    warn("[Security] Using a generated persistent cookie secret."); return generated;
  } catch {}
  warn("[Security] No writable secret path was found; using an in-memory cookie secret.");
  return crypto.randomBytes(32).toString("hex");
}
const defaultDataFile = (name: string) => (process.platform !== "win32" && fs.existsSync("/data") ? `/data/${name}` : path.resolve(process.cwd(), "data", name));
export function parseEnvInt(names: readonly string[], fallback: number, min: number, max: number, envMap: Record<string, string | undefined> = process.env): number {
  for (const name of names) {
    const raw = envMap[name]; if (raw === undefined || raw.trim() === "") continue; const t = raw.trim(), n = /^-?\d+$/.test(t) ? Number(t) : NaN;
    if (Number.isSafeInteger(n) && n >= min && n <= max) return n;
    console.warn(`[Env] Invalid integer env ${name}=${JSON.stringify(raw)} (expected ${min}..${max}); falling back to ${fallback}`);
    return fallback;
  }
  return fallback;
}
const e = process.env;
export const ENV = {
  cookieSecret: resolveCookieSecret("", [String(e.JUSTFORWARD_JWT_SECRET_PATH || "").trim(), path.join(path.dirname(String(e.SQLITE_PATH || defaultDataFile("justforward.db"))), "jwt.secret"), path.resolve(process.cwd(), "data", "jwt.secret")].filter(Boolean)),
  mysqlUrl: e.MYSQL_URL ?? "", mysqlHost: e.MYSQL_HOST ?? "", mysqlPort: parseEnvInt(["MYSQL_PORT"], 3306, 1, 65535), mysqlUser: e.MYSQL_USER ?? "", mysqlPassword: e.MYSQL_PASSWORD ?? "", mysqlDatabase: e.MYSQL_DATABASE ?? "", mysqlSsl: e.MYSQL_SSL === "true", mysqlConfigPath: e.MYSQL_CONFIG_PATH ?? defaultDataFile("mysql.json"),
  postgresUrl: e.POSTGRES_URL ?? e.POSTGRESQL_URL ?? e.PG_URL ?? "", postgresHost: e.POSTGRES_HOST ?? e.POSTGRESQL_HOST ?? e.PGHOST ?? "", postgresPort: parseEnvInt(["POSTGRES_PORT", "POSTGRESQL_PORT", "PGPORT"], 5432, 1, 65535), postgresUser: e.POSTGRES_USER ?? e.POSTGRESQL_USER ?? e.PGUSER ?? "", postgresPassword: e.POSTGRES_PASSWORD ?? e.POSTGRESQL_PASSWORD ?? e.PGPASSWORD ?? "", postgresDatabase: e.POSTGRES_DATABASE ?? e.POSTGRESQL_DATABASE ?? e.PGDATABASE ?? "", postgresSsl: e.POSTGRES_SSL === "true" || e.POSTGRESQL_SSL === "true" || e.PGSSL === "true",
  databaseType: e.DATABASE_TYPE ?? e.DB_TYPE ?? "", databaseConfigPath: e.DATABASE_CONFIG_PATH ?? e.DB_CONFIG_PATH ?? defaultDataFile("database.json"), sqlitePath: e.SQLITE_PATH ?? defaultDataFile("justforward.db"),
  port: parseEnvInt(["PORT"], 54321, 1, 65535), publicPort: parseEnvInt(["JUSTFORWARD_PUBLIC_PORT", "JUSTFORWARD_EXTERNAL_PORT"], 0, 1, 65535), backendPort: parseEnvInt(["BACKEND_PORT", "AGENT_PORT", "JUSTFORWARD_BACKEND_PORT"], 54322, 0, 65535), publicBackendPort: parseEnvInt(["JUSTFORWARD_PUBLIC_BACKEND_PORT"], 0, 0, 65535),
  portConfigPath: e.JUSTFORWARD_PORT_CONFIG_PATH ?? "", portManagement: e.JUSTFORWARD_PORT_MANAGEMENT ?? "", upgradeCommand: e.JUSTFORWARD_UPGRADE_COMMAND ?? "", metricsEnabled: e.JUSTFORWARD_METRICS_ENABLED === "true", metricsToken: (e.JUSTFORWARD_METRICS_TOKEN ?? "").trim(), isProduction: e.NODE_ENV === "production",
};
export const portManagementMode = () => String(ENV.portManagement || process.env.JUSTFORWARD_PORT_MANAGEMENT || "").trim().toLowerCase();
export function isDockerRuntime(): boolean { if (portManagementMode() === "docker" || fs.existsSync("/.dockerenv")) return true; try { return /docker|containerd|kubepods|libpod/i.test(fs.readFileSync("/proc/1/cgroup", "utf8")); } catch { return false; } }
export const DEV_ADMIN_USERNAME = "dev.admin@justforward.local", DEV_ADMIN_PASSWORD = "justforward-dev", DEV_PANEL_LOGGED_OUT_COOKIE = "justforward_dev_logged_out";
export const isDevPanelMode = () => process.env.NODE_ENV !== "production" && (process.env.JUSTFORWARD_DEV_PANEL === "1" || process.env.JUSTFORWARD_DEV_PANEL === "true");
export const isDevPanelLoggedOut = (req?: { cookies?: Record<string, unknown> }) => req?.cookies?.[DEV_PANEL_LOGGED_OUT_COOKIE] === "1";
export const getDevPanelLogoutCookieOptions = (req?: { secure?: boolean; protocol?: string }) => ({ httpOnly: true, secure: req?.secure === true || req?.protocol === "https", sameSite: "lax" as const, path: "/" });
