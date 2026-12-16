import { and, desc, eq } from "drizzle-orm";
import { hosts, users } from "../../drizzle/schema";
import { getDb } from "../dbRuntime";

export const AGENT_AUTH_TOKEN_CACHE_TTL_MS = 60_000;
type AgentAuthHostIdentity = { id: number; name: string; agentInstallationId: string };
type Snapshot = {
  tokens: string[];
  tokenSet: Set<string>;
  hostIdentityByToken: Map<string, AgentAuthHostIdentity>;
  hostIdentityByTokenInstall: Map<string, AgentAuthHostIdentity>;
};

const TRUSTED = () => and(eq(users.role, "admin"), eq(users.accountEnabled, true));
const HOST_SEL = { id: hosts.id, name: hosts.name, token: hosts.agentToken, agentInstallationId: hosts.agentInstallationId };
const toIdentity = (r: any): AgentAuthHostIdentity => ({ id: Number(r.id), name: String(r.name || ""), agentInstallationId: String(r.agentInstallationId || "") });

let cache: (Snapshot & { expiresAt: number; loadedAt: number }) | null = null;
let pendingLoad: Promise<Snapshot> | null = null;
let generation = 0;

export function invalidateAgentAuthTokenCandidates() {
  generation += 1;
  cache = null;
  pendingLoad = null;
}

async function loadCandidates(): Promise<Snapshot> {
  const db = await getDb();
  const hostIdentityByToken = new Map<string, AgentAuthHostIdentity>();
  const hostIdentityByTokenInstall = new Map<string, AgentAuthHostIdentity>();
  if (!db) return { tokens: [], tokenSet: new Set(), hostIdentityByToken, hostIdentityByTokenInstall };
  const rows = await db.select(HOST_SEL).from(hosts).innerJoin(users, eq(hosts.userId, users.id)).where(TRUSTED()).orderBy(desc(hosts.id));
  const tokenSet = new Set<string>();
  for (const row of rows as any[]) {
    const token = String(row?.token || "").trim(), id = Number(row?.id || 0);
    if (!token) continue;
    tokenSet.add(token);
    if (Number.isInteger(id) && id > 0) {
      const identity = toIdentity(row);
      if (!hostIdentityByToken.has(token)) hostIdentityByToken.set(token, identity);
      if (identity.agentInstallationId) {
        const k = `${token}\0${identity.agentInstallationId}`;
        if (!hostIdentityByTokenInstall.has(k)) hostIdentityByTokenInstall.set(k, identity);
      }
    }
  }
  return { tokens: Array.from(tokenSet), tokenSet, hostIdentityByToken, hostIdentityByTokenInstall };
}

async function getSnapshot(options: { force?: boolean } = {}) {
  const now = Date.now();
  if (cache && cache.expiresAt > now && (!options.force || now - cache.loadedAt < 1000)) return cache;
  if (pendingLoad) return pendingLoad;
  const gen = generation;
  const load = loadCandidates().then((snap) => {
    if (gen === generation) cache = { loadedAt: Date.now(), expiresAt: Date.now() + AGENT_AUTH_TOKEN_CACHE_TTL_MS, ...snap };
    return snap;
  });
  pendingLoad = load;
  try { return await load; } finally { if (pendingLoad === load) pendingLoad = null; }
}

export const getAgentAuthTokenCandidates = async (options: { force?: boolean } = {}) => (await getSnapshot(options)).tokens;
export const isKnownAgentAuthToken = async (token: string, options: { force?: boolean } = {}) => (await getSnapshot(options)).tokenSet.has(token);

export async function getAgentAuthHostIdentity(tokenValue: unknown, options: { force?: boolean; installationId?: string } = {}) {
  const token = String(tokenValue || "").trim();
  if (!token) return undefined;
  const snap = await getSnapshot(options);
  if (options.installationId) {
    const matched = snap.hostIdentityByTokenInstall.get(`${token}\0${options.installationId}`);
    if (matched) return matched;
  }
  return snap.hostIdentityByToken.get(token);
}
