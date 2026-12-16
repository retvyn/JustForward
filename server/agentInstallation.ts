import { executeRaw, getDatabaseKind, insertAndGetId, queryRaw, withDatabaseTransaction } from "./dbRuntime";
import { quoteIdentifier as q } from "./dbCompat";
import { invalidateAgentAuthTokenCandidates } from "./repositories/tokenRepository";
import { bumpTopologyEpoch } from "./topologyEpoch";

export const normalizeAgentInstallationId = (v: unknown) => (typeof v === "string" && /^[a-f0-9]{64}$/.test(v) ? v : "");
export const agentSupersededResponse = {
  success: true, agentSuperseded: true, message: "此 Token 已由新的 Agent 安装实例接管；保留本机转发，停止面板同步。",
  actions: [], heartbeatInterval: 300, nextInterval: 300, presence: true, presenceSupported: true, nextPresenceInterval: 300,
};

export class AgentInstallationGate {
  private states = new Map<string, { active: number; exclusive: boolean; queue: Array<{ exclusive: boolean; resolve: (release: () => void) => void }> }>();
  acquire(key: string, exclusive = false): Promise<() => void> {
    let cur = this.states.get(key);
    if (!cur) { cur = { active: 0, exclusive: false, queue: [] }; this.states.set(key, cur); }
    const drain = () => {
      if (cur!.exclusive) return;
      while (cur!.queue.length) {
        if (cur!.queue[0].exclusive && cur!.active > 0) return;
        const next = cur!.queue.shift()!;
        cur!.active += 1; cur!.exclusive = next.exclusive;
        let released = false;
        next.resolve(() => {
          if (released) return; released = true; cur!.active -= 1;
          if (next.exclusive) cur!.exclusive = false;
          drain();
          if (!cur!.active && !cur!.queue.length && this.states.get(key) === cur) this.states.delete(key);
        });
        if (next.exclusive) return;
      }
    };
    return new Promise((resolve) => { cur!.queue.push({ exclusive, resolve }); drain(); });
  }
}

export const agentInstallationGate = new AgentInstallationGate();

export async function claimAgentInstallation(hostId: number, installationId: string) {
  const result = await withDatabaseTransaction(async () => {
    const host = (await queryRaw(`SELECT ${q("agentInstallationId")} FROM ${q("hosts")} WHERE ${q("id")} = ?${getDatabaseKind() === "sqlite" ? "" : " FOR UPDATE"}`, [hostId]))[0];
    if (!host) throw new Error("Agent host not found");
    const prev = String(host.agentInstallationId || "");
    if (!installationId) return { accepted: !prev, changed: false, replaced: false };
    if (installationId === prev) return { accepted: true, changed: false, replaced: false };
    const seen = await queryRaw(`SELECT ${q("id")} FROM ${q("agent_installations")} WHERE ${q("hostId")} = ? AND ${q("installationId")} = ?`, [hostId, installationId]);
    if (seen.length) return { accepted: false, changed: false, replaced: false };
    if (prev && !(await queryRaw(`SELECT ${q("id")} FROM ${q("agent_installations")} WHERE ${q("hostId")} = ? AND ${q("installationId")} = ?`, [hostId, prev])).length) {
      await insertAndGetId("agent_installations", { hostId, installationId: prev, createdAt: new Date() });
    }
    await insertAndGetId("agent_installations", { hostId, installationId, createdAt: new Date() });
    await executeRaw(`UPDATE ${q("hosts")} SET ${q("agentInstallationId")} = ? WHERE ${q("id")} = ?`, [installationId, hostId]);
    return { accepted: true, changed: true, replaced: !!prev };
  });
  if (result.changed) {
    invalidateAgentAuthTokenCandidates();
    bumpTopologyEpoch(hostId);
  }
  return result;
}
