import { eq } from "drizzle-orm";
import { users } from "../drizzle/schema";
import { MIGRATION_TABLES } from "./dbSchema";
import { executeRaw, getDb, insertAndGetId, nowDate, quoteDbIdentifier, withDatabaseTransaction } from "./dbRuntime";
import { getSetting, setSetting, setSettings } from "./repositories/settingsRepository";
import { getUserByUsername } from "./repositories/userRepository";
import { hashPassword } from "./password";
import { builtinAvatarForSeed } from "../shared/avatar";
import { AGENT_VERSION } from "../shared/versions";

export const DEV_PANEL_FLAG = "JUSTFORWARD_DEV_PANEL";
export const DEV_ADMIN_USERNAME = "dev.admin@justforward.local";
export const DEV_ADMIN_PASSWORD = "justforward-dev";
export const DEV_PANEL_LOGGED_OUT_COOKIE = "justforward_dev_logged_out";
const DEV_SEED_VERSION_KEY = "devPanelSeedVersion", DEV_SEED_VERSION = "justforward-v1";

export const isDevPanelMode = () => process.env.NODE_ENV !== "production" && (process.env[DEV_PANEL_FLAG] === "1" || process.env[DEV_PANEL_FLAG] === "true");
export const isDevPanelLoggedOut = (req?: { cookies?: Record<string, unknown> }) => req?.cookies?.[DEV_PANEL_LOGGED_OUT_COOKIE] === "1";
export const getDevPanelLogoutCookieOptions = (req?: { secure?: boolean; protocol?: string }) => ({
  httpOnly: true,
  secure: req?.secure === true || req?.protocol === "https",
  sameSite: "lax" as const,
  path: "/",
});

export async function seedDevPanelData() {
  if (!isDevPanelMode() || (await getSetting(DEV_SEED_VERSION_KEY)) === DEV_SEED_VERSION) return;
  await withDatabaseTransaction(async () => {
    const preserved = new Set(["users", "system_settings"]);
    for (const t of [...MIGRATION_TABLES].reverse()) if (!preserved.has(t)) await executeRaw(`DELETE FROM ${quoteDbIdentifier(t)}`);
    await executeRaw(`DELETE FROM ${quoteDbIdentifier("users")} WHERE ${quoteDbIdentifier("username")} <> ?`, [DEV_ADMIN_USERNAME]);
    const db = await getDb();
    if (!db) throw new Error("Database not available");
    const now = nowDate(), exp = new Date(Date.now() + 30 * 86_400_000);
    const adminPatch = {
      username: DEV_ADMIN_USERNAME, password: hashPassword(DEV_ADMIN_PASSWORD), name: "Local Dev Admin", email: DEV_ADMIN_USERNAME, role: "admin",
      accountEnabled: true, canAddRules: true, manualCanAddRules: true, maxRules: 0, maxPorts: 0, maxConnections: 0, maxIPs: 0,
      manualMaxRules: 0, manualMaxPorts: 0, manualMaxConnections: 0, manualMaxIPs: 0, trafficLimit: 0, manualTrafficLimit: 0, updatedAt: now,
    };
    const existing = await getUserByUsername(DEV_ADMIN_USERNAME);
    const adminId = existing
      ? (await db.update(users).set(adminPatch).where(eq(users.id, existing.id)), existing.id)
      : await insertAndGetId("users", { ...adminPatch, avatar: builtinAvatarForSeed("justforward-dev-admin"), createdAt: now, lastSignedIn: now });
    const userId = await insertAndGetId("users", {
      username: "edge.user@justforward.local", password: hashPassword("justforward-edge"), name: "Edge User", email: "edge.user@justforward.local",
      role: "user", accountEnabled: true, canAddRules: true, manualCanAddRules: true, maxRules: 12, maxPorts: 24, maxConnections: 4000, maxIPs: 24,
      manualMaxRules: 12, manualMaxPorts: 24, manualMaxConnections: 4000, manualMaxIPs: 24, trafficLimit: Math.round(420 * 1024 ** 3),
      trafficUsed: Math.round(64 * 1024 ** 3), manualTrafficLimit: Math.round(420 * 1024 ** 3), expiresAt: exp, manualExpiresAt: exp,
      trafficAutoReset: true, trafficResetDay: 1, avatar: builtinAvatarForSeed("dev-user-edge"), createdAt: now, updatedAt: now, lastSignedIn: now,
    });
    const hostBase = { agentVersion: AGENT_VERSION, isOnline: true, lastHeartbeat: now, portRangeStart: 10000, portRangeEnd: 29999, networkInterface: "eth0", userId: adminId, createdAt: now, updatedAt: now };
    const entryHostId = await insertAndGetId("hosts", { ...hostBase, name: "HK Entry 01", hostType: "master", ip: "192.0.2.21", ipv4: "192.0.2.21", entryIp: "hk-entry.dev.justforward.local", agentToken: "dev-token-hk-entry-01", osInfo: "Ubuntu 24.04 LTS", cpuInfo: "Intel Xeon Gold", memoryTotal: 8 * 1024 ** 3, sortOrder: 1 });
    const exitHostId = await insertAndGetId("hosts", { ...hostBase, name: "JP Exit 02", hostType: "slave", ip: "198.51.100.22", ipv4: "198.51.100.22", entryIp: "jp-exit.dev.justforward.local", agentToken: "dev-token-jp-exit-02", osInfo: "Debian 12", cpuInfo: "AMD EPYC", memoryTotal: 16 * 1024 ** 3, sortOrder: 2 });
    const tunnelId = await insertAndGetId("tunnels", {
      userId: adminId, name: "HK -> JP TLS Tunnel", entryHostId, exitHostId, mode: "tls", secret: "dev-secret", listenPort: 24001, rateLimitMbps: 300,
      portRangeStart: 24000, portRangeEnd: 24999, networkType: "public", connectHost: "jp-exit.dev.justforward.local", isEnabled: true, isRunning: true,
      lastLatencyMs: 42, lastTestStatus: "success", lastTestMessage: "Healthy", lastTestAt: now, sortOrder: 0, createdAt: now, updatedAt: now,
    });
    await insertAndGetId("user_host_permissions", { userId, hostId: entryHostId, createdAt: now });
    await insertAndGetId("user_tunnel_permissions", { userId, tunnelId, createdAt: now });
    await setSettings({ siteTitle: "JustForward", authCaptchaEnabled: "true", authCaptchaProvider: "random", allowPrivateRuleTargets: "false", sequentialPortAllocation: "true" });
    await setSetting(DEV_SEED_VERSION_KEY, DEV_SEED_VERSION);
  });
}
