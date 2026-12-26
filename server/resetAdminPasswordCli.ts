import dotenv from "dotenv";
dotenv.config({ quiet: true });
import fs from "node:fs";
import { createInterface } from "node:readline";
import { and, eq } from "drizzle-orm";
import { users } from "../drizzle/schema";
import { closeDatabase, connectDatabase, getDatabaseKind, getDb, nowDate, queryRaw, quoteDbIdentifier as q, withDatabaseTransaction } from "./dbRuntime";
import { ensureDatabaseSchema } from "./dbSchema";
import { hashPassword } from "./repositories/userRepository";
import { revokeUserAuthSessions } from "./repositories/sessionRepository";
import { rowBool } from "./repositories/repositoryUtils";

export type ResetAdminPasswordOptions = { selector?: string | null; newPassword: string; enableAccount?: boolean };
export type ResetAdminPasswordResult = { id: number; username: string; accountEnabled: boolean };
const USAGE = `JustForward administrator password reset\n\nUsage:\n  node dist/reset-admin-password.js\n  node dist/reset-admin-password.js --stdin [--username USERNAME_OR_EMAIL]\n\nOptions:\n  --stdin              Read selector, password, and confirmation from stdin.\n  --username VALUE     Select an administrator by username or email.\n  --enable-account     Enable the selected account after resetting its password.\n  --help               Show this help.`;
export function parseResetAdminPasswordArgs(argv: string[]) {
  const o = { help: false, stdin: false, selector: null as string | null, enableAccount: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--help" || a === "-h") o.help = true; else if (a === "--stdin") o.stdin = true; else if (a === "--enable-account") o.enableAccount = true;
    else if (a === "--username") { const v = argv[++i]; if (!v || v.startsWith("--")) throw new Error(`${a} requires a value`); o.selector = v; }
    else if (a.startsWith("--username=")) { const v = a.slice(11).trim(); if (!v) throw new Error("--username requires a value"); o.selector = v; }
    else throw new Error(`Unknown option: ${a}`);
  }
  return o;
}
export function validateResetAdminPassword(v: string) {
  if (v.length < 8) throw new Error("Password must be at least 8 characters");
  if (v.length > 128) throw new Error("Password must be at most 128 characters");
  if (!v.trim()) throw new Error("Password cannot be blank");
}
const normSel = (v: unknown) => String(v ?? "").trim().toLowerCase(), isBusy = (e: unknown) => /^(SQLITE_BUSY|SQLITE_LOCKED)$/i.test(String((e as any)?.code || "")) || /database (?:is|table is) locked/i.test(e instanceof Error ? e.message : String(e));
export async function resetAdminPassword(input: ResetAdminPasswordOptions): Promise<ResetAdminPasswordResult> {
  validateResetAdminPassword(input.newPassword);
  for (let i = 0; ; i++) {
    try {
      return await withDatabaseTransaction(async () => {
        const db = await getDb(); if (!db) throw new Error("Database is not configured");
        const selector = normSel(input.selector), admins = await db.select({ id: users.id, username: users.username, email: users.email, accountEnabled: users.accountEnabled }).from(users).where(eq(users.role, "admin")).orderBy(users.id);
        const matches = selector ? admins.filter((a) => normSel(a.username) === selector || normSel(a.email) === selector) : admins;
        if (!matches.length) throw new Error(selector ? `No administrator matched '${input.selector}'` : "No administrator account exists");
        if (matches.length > 1) throw new Error(`Administrator selection is ambiguous. Specify --username; candidates: ${matches.map((a) => a.username).join(", ")}`);
        const target = matches[0], locked = await queryRaw<{ id: number; username: string; accountEnabled: any }>(`SELECT ${q("id")} AS ${q("id")}, ${q("username")} AS ${q("username")}, ${q("accountEnabled")} AS ${q("accountEnabled")} FROM ${q("users")} WHERE ${q("id")} = ? AND ${q("role")} = ?${getDatabaseKind() === "sqlite" ? "" : " FOR UPDATE"}`, [target.id, "admin"]);
        if (locked.length !== 1) throw new Error("The selected administrator no longer exists");
        await revokeUserAuthSessions(target.id, { reason: "password_reset_cli" });
        await db.update(users).set({ password: hashPassword(input.newPassword), mustChangePassword: false, updatedAt: nowDate(), ...(input.enableAccount ? { accountEnabled: true } : {}) } as any).where(and(eq(users.id, target.id), eq(users.role, "admin")));
        return { id: target.id, username: String(locked[0].username || target.username), accountEnabled: input.enableAccount || rowBool(locked[0].accountEnabled) };
      });
    } catch (e) { if (!isBusy(e) || i === 4) throw e; await new Promise((r) => setTimeout(r, 500 * (i + 1))); }
  }
}
async function readLine(prompt: string) { const rl = createInterface({ input: process.stdin, output: process.stderr }); try { return await new Promise<string>((r) => rl.question(prompt, r)); } finally { rl.close(); } }
async function readHidden(prompt: string) {
  if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== "function") return readLine(prompt);
  process.stderr.write(prompt); process.stdin.resume(); process.stdin.setRawMode(true);
  return new Promise<string>((resolve, reject) => {
    let v = ""; const done = () => { process.stdin.off("data", onData); process.stdin.setRawMode?.(false); };
    const onData = (chunk: Buffer | string) => { for (const ch of String(chunk)) { if (ch === "\u0003") { done(); reject(new Error("Input cancelled")); return; } if (ch === "\r" || ch === "\n") { done(); process.stderr.write("\n"); resolve(v); return; } v = ch === "\u007f" || ch === "\b" ? v.slice(0, -1) : v + ch; } };
    process.stdin.on("data", onData);
  });
}
export async function runResetAdminPasswordCli(argv = process.argv.slice(2)) {
  const opts = parseResetAdminPasswordArgs(argv); if (opts.help) { console.log(USAGE); return; }
  let input: { selector: string | null; password: string; confirmation: string };
  if (opts.stdin) { const l = fs.readFileSync(0, "utf8").replace(/\r\n/g, "\n").split("\n"); input = opts.selector ? { selector: opts.selector, password: l[0] ?? "", confirmation: l[1] ?? "" } : { selector: l[0]?.trim() || null, password: l[1] ?? "", confirmation: l[2] ?? "" }; }
  else { if (!process.stdin.isTTY) throw new Error("Use --stdin when input is not an interactive terminal"); input = { selector: opts.selector || (await readLine("Administrator username or email (blank if only one): ")).trim() || null, password: await readHidden("New password: "), confirmation: await readHidden("Confirm new password: ") }; }
  if (input.password !== input.confirmation) throw new Error("Password confirmation does not match");
  validateResetAdminPassword(input.password);
  try {
    if (!await connectDatabase() || !getDatabaseKind()) throw new Error("Database is not configured");
    await ensureDatabaseSchema();
    const res = await resetAdminPassword({ selector: input.selector, newPassword: input.password, enableAccount: opts.enableAccount });
    console.log(`[DONE] Administrator password reset: ${res.username}\n[INFO] All existing sessions were revoked.`);
    if (!res.accountEnabled) console.warn("[WARN] This administrator account remains disabled. Re-run with --enable-account only if that is intentional.");
  } finally { await closeDatabase(); }
}
if (Boolean(process.argv[1]) && /(?:^|[\\/])(?:reset-admin-password\.m?js|resetAdminPasswordCli\.ts)$/.test(process.argv[1])) runResetAdminPasswordCli().catch((e) => { console.error(`[ERROR] ${e instanceof Error ? e.message : String(e)}`); process.exitCode = 1; });
