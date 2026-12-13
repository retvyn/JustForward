import fs from "node:fs";
import path from "node:path";
import { z } from "zod";
import { resolveCookieSecret } from "./cookieSecret";

const defaultDataFile = (name: string) => (process.platform !== "win32" && fs.existsSync("/data") ? `/data/${name}` : path.resolve(process.cwd(), "data", name));

export function parseEnvInt(
  names: readonly string[],
  fallback: number,
  min: number,
  max: number,
  envMap: Record<string, string | undefined> = process.env,
): number {
  const schema = z.string().trim().regex(/^-?\d+$/).transform(Number).pipe(z.number().int().min(min).max(max));
  for (const name of names) {
    const raw = envMap[name];
    if (raw === undefined || raw.trim() === "") continue;
    const parsed = schema.safeParse(raw);
    if (parsed.success) return parsed.data;
    console.warn(`[Env] Invalid integer env ${name}=${JSON.stringify(raw)} (expected ${min}..${max}); falling back to ${fallback}`);
    return fallback;
  }
  return fallback;
}

export const ENV = {
  cookieSecret: resolveCookieSecret("", [String(process.env.JUSTFORWARD_JWT_SECRET_PATH || "").trim(), path.join(path.dirname(String(process.env.SQLITE_PATH || defaultDataFile("justforward.db"))), "jwt.secret"), path.resolve(process.cwd(), "data", "jwt.secret")].filter(Boolean)),
  mysqlUrl: process.env.MYSQL_URL ?? "", mysqlHost: process.env.MYSQL_HOST ?? "", mysqlPort: parseEnvInt(["MYSQL_PORT"], 3306, 1, 65535),
  mysqlUser: process.env.MYSQL_USER ?? "", mysqlPassword: process.env.MYSQL_PASSWORD ?? "", mysqlDatabase: process.env.MYSQL_DATABASE ?? "",
  mysqlSsl: process.env.MYSQL_SSL === "true", mysqlConfigPath: process.env.MYSQL_CONFIG_PATH ?? defaultDataFile("mysql.json"),
  postgresUrl: process.env.POSTGRES_URL ?? process.env.POSTGRESQL_URL ?? process.env.PG_URL ?? "",
  postgresHost: process.env.POSTGRES_HOST ?? process.env.POSTGRESQL_HOST ?? process.env.PGHOST ?? "",
  postgresPort: parseEnvInt(["POSTGRES_PORT", "POSTGRESQL_PORT", "PGPORT"], 5432, 1, 65535),
  postgresUser: process.env.POSTGRES_USER ?? process.env.POSTGRESQL_USER ?? process.env.PGUSER ?? "",
  postgresPassword: process.env.POSTGRES_PASSWORD ?? process.env.POSTGRESQL_PASSWORD ?? process.env.PGPASSWORD ?? "",
  postgresDatabase: process.env.POSTGRES_DATABASE ?? process.env.POSTGRESQL_DATABASE ?? process.env.PGDATABASE ?? "",
  postgresSsl: process.env.POSTGRES_SSL === "true" || process.env.POSTGRESQL_SSL === "true" || process.env.PGSSL === "true",
  databaseType: process.env.DATABASE_TYPE ?? process.env.DB_TYPE ?? "",
  databaseConfigPath: process.env.DATABASE_CONFIG_PATH ?? process.env.DB_CONFIG_PATH ?? defaultDataFile("database.json"),
  sqlitePath: process.env.SQLITE_PATH ?? defaultDataFile("justforward.db"),
  port: parseEnvInt(["PORT"], 54321, 1, 65535),
  publicPort: parseEnvInt(["JUSTFORWARD_PUBLIC_PORT", "JUSTFORWARD_EXTERNAL_PORT"], 0, 1, 65535),
  backendPort: parseEnvInt(["BACKEND_PORT", "AGENT_PORT", "JUSTFORWARD_BACKEND_PORT"], 54322, 0, 65535),
  publicBackendPort: parseEnvInt(["JUSTFORWARD_PUBLIC_BACKEND_PORT"], 0, 0, 65535),
  portConfigPath: process.env.JUSTFORWARD_PORT_CONFIG_PATH ?? "",
  portManagement: process.env.JUSTFORWARD_PORT_MANAGEMENT ?? "",
  upgradeCommand: process.env.JUSTFORWARD_UPGRADE_COMMAND ?? "",
  metricsEnabled: process.env.JUSTFORWARD_METRICS_ENABLED === "true",
  metricsToken: (process.env.JUSTFORWARD_METRICS_TOKEN ?? "").trim(),
  isProduction: process.env.NODE_ENV === "production",
};
