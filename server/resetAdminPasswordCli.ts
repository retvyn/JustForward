import dotenv from "dotenv";
dotenv.config({ quiet: true });
import fs from "fs";
import { createInterface } from "readline";
import { and, eq } from "drizzle-orm";
import { users } from "../drizzle/schema";
import { closeDatabase, connectDatabase, getDatabaseKind, getDb, nowDate, queryRaw, quoteDbIdentifier, withDatabaseTransaction } from "./dbRuntime";
import { ensureDatabaseSchema } from "./dbSchema";
import { hashPassword } from "./password";
import { revokeUserAuthSessions } from "./repositories/sessionRepository";

const MIN_PASSWORD_LENGTH = 8, MAX_PASSWORD_LENGTH = 128, BUSY_RETRY_COUNT = 5, BUSY_RETRY_DELAY_MS = 500;
export type ResetAdminPasswordOptions = { selector?: string | null; newPassword: string; enableAccount?: boolean };
export type ResetAdminPasswordResult = { id: number; username: string; accountEnabled: boolean };
type CliOptions = { help: boolean; stdin: boolean; selector: string | null; enableAccount: boolean };

const USAGE = [
  "JustForward administrator password reset", "", "Usage:",
  "  node dist/reset-admin-password.js",
  "  node dist/reset-admin-password.js --stdin [--username USERNAME_OR_EMAIL]", "", "Options:",
  "  --stdin              Read selector, password, and confirmation from stdin.",
  "  --username VALUE     Select an administrator by username or email.",
  "  --enable-account     Enable the selected account after resetting its password.",
  "  --help               Show this help.", "",
  "The password is never accepted as a command-line argument.",
  "Back up the database before resetting a password.",
].join("\n");

export function parseResetAdminPasswordArgs(argv: string[]): CliOptions {
  const o: CliOptions = { help: false, stdin: false, selector: null, enableAccount: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--help" || a === "-h") o.help = true;
    else if (a === "--stdin") o.stdin = true;
    else if (a === "--enable-account") o.enableAccount = true;
    else if (a === "--username") { const v = argv[++i]; if (!v || v.startsWith("--")) throw new Error(`${a} requires a value`); o.selector = v; }
    else if (a.startsWith("--username=")) { const v = a.slice(11).trim(); if (!v) throw new Error("--username requires a value"); o.selector = v; }
    else throw new Error(`Unknown option: ${a}`);
  }
  return o;
}

export function validateResetAdminPassword(v: string) {
  if (v.length < MIN_PASSWORD_LENGTH) throw new Error(`Password must be at least ${MIN_PASSWORD_LENGTH} characters`);
  if (v.length > MAX_PASSWORD_LENGTH) throw new Error(`Password must be at most ${MAX_PASSWORD_LENGTH} characters`);
  if (!v.trim()) throw new Error("Password cannot be blank");
}

const normSel = (v: unknown) => String(v ?? "").trim().toLowerCase();
const isEnabled = (v: unknown) => v === true || v === 1 || ["true", "1"].includes(String(v ?? "").trim().toLowerCase());
const isBusy = (e: unknown) => { const c = String((e as any)?.code || "").toUpperCase(); return c === "SQLITE_BUSY" || c === "SQLITE_LOCKED" || /database is locked|database table is locked/i.test(e instanceof Error ? e.message : String(e)); };

async function resetAdminPasswordInTransaction(input: ResetAdminPasswordOptions): Promise<ResetAdminPasswordResult> {
  validateResetAdminPassword(input.newPassword);
  const db = await getDb();
  if (!db) throw new Error("Database is not configured");
  const selector = normSel(input.selector);
  const admins: Array<{ id: number; username: string; email: string | null; accountEnabled: any }> = await db.select({ id: users.id, username: users.username, email: users.email, accountEnabled: users.accountEnabled }).from(users).where(eq(users.role, "admin")).orderBy(users.id);
  const matches = selector ? admins.filter((a) => normSel(a.username) === selector || normSel(a.email) === selector) : admins;
  if (!matches.length) throw new Error(selector ? `No administrator matched '${input.selector}'` : "No administrator account exists");
  if (matches.length > 1) throw new Error(`Administrator selection is ambiguous. Specify --username; candidates: ${matches.map((a) => a.username).join(", ")}`);
  const target = matches[0], q = quoteDbIdentifier;
  const locked = await queryRaw<{ id: number; username: string; accountEnabled: any }>(`SELECT ${q("id")} AS ${q("id")}, ${q("username")} AS ${q("username")}, ${q("accountEnabled")} AS ${q("accountEnabled")} FROM ${q("users")} WHERE ${q("id")} = ? AND ${q("role")} = ?${getDatabaseKind() === "sqlite" ? "" : " FOR UPDATE"}`, [target.id, "admin"]);
  if (locked.length !== 1) throw new Error("The selected administrator no longer exists");
  await revokeUserAuthSessions(target.id, { reason: "password_reset_cli" });
  const patch: Record<string, unknown> = { password: hashPassword(input.newPassword), mustChangePassword: false, updatedAt: nowDate() };
  if (input.enableAccount) patch.accountEnabled = true;
  await db.update(users).set(patch as any).where(and(eq(users.id, target.id), eq(users.role, "admin")));
  return { id: target.id, username: String(locked[0].username || target.username), accountEnabled: input.enableAccount || isEnabled(locked[0].accountEnabled) };
}

export async function resetAdminPassword(input: ResetAdminPasswordOptions) {
  validateResetAdminPassword(input.newPassword);
  let lastErr: unknown;
  for (let i = 0; i < BUSY_RETRY_COUNT; i += 1) {
    try { return await withDatabaseTransaction(() => resetAdminPasswordInTransaction(input)); }
    catch (e) { lastErr = e; if (!isBusy(e) || i === BUSY_RETRY_COUNT - 1) throw e; await new Promise<void>((r) => setTimeout(r, BUSY_RETRY_DELAY_MS * (i + 1))); }
  }
  throw lastErr instanceof Error ? lastErr : new Error(String(lastErr));
}

async function readLine(prompt: string) {
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  try { return await new Promise<string>((r) => rl.question(prompt, r)); } finally { rl.close(); }
}

async function readHidden(prompt: string) {
  if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== "function") return readLine(prompt);
  process.stderr.write(prompt); process.stdin.resume(); process.stdin.setRawMode(true);
  return new Promise<string>((resolve, reject) => {
    let v = "";
    const done = () => { process.stdin.off("data", onData); process.stdin.setRawMode?.(false); };
    const onData = (chunk: Buffer | string) => {
      for (const ch of String(chunk)) {
        if (ch === "\u0003") { done(); reject(new Error("Input cancelled")); return; }
        if (ch === "\r" || ch === "\n") { done(); process.stderr.write("\n"); resolve(v); return; }
        v = ch === "\u007f" || ch === "\b" ? v.slice(0, -1) : v + ch;
      }
    };
    process.stdin.on("data", onData);
  });
}

async function collectInput(opts: CliOptions) {
  if (opts.stdin) {
    const lines = fs.readFileSync(0, "utf8").replace(/\r\n/g, "\n").split("\n");
    return opts.selector ? { selector: opts.selector, password: lines[0] ?? "", confirmation: lines[1] ?? "" } : { selector: lines[0]?.trim() || null, password: lines[1] ?? "", confirmation: lines[2] ?? "" };
  }
  if (!process.stdin.isTTY) throw new Error("Use --stdin when input is not an interactive terminal");
  return { selector: opts.selector || (await readLine("Administrator username or email (blank if only one): ")).trim() || null, password: await readHidden("New password: "), confirmation: await readHidden("Confirm new password: ") };
}

export async function runResetAdminPasswordCli(argv = process.argv.slice(2)) {
  const opts = parseResetAdminPasswordArgs(argv);
  if (opts.help) { console.log(USAGE); return; }
  const input = await collectInput(opts);
  if (input.password !== input.confirmation) throw new Error("Password confirmation does not match");
  validateResetAdminPassword(input.password);
  try {
    if (!await connectDatabase() || !getDatabaseKind()) throw new Error("Database is not configured");
    await ensureDatabaseSchema();
    const res = await resetAdminPassword({ selector: input.selector, newPassword: input.password, enableAccount: opts.enableAccount });
    console.log(`[DONE] Administrator password reset: ${res.username}`);
    console.log("[INFO] All existing sessions were revoked.");
    if (!res.accountEnabled) console.warn("[WARN] This administrator account remains disabled. Re-run with --enable-account only if that is intentional.");
  } finally { await closeDatabase(); }
}

if (Boolean(process.argv[1]) && /(?:^|[\\/])(?:reset-admin-password\.m?js|resetAdminPasswordCli\.ts)$/.test(process.argv[1])) {
  runResetAdminPasswordCli().catch((e) => { console.error(`[ERROR] ${e instanceof Error ? e.message : String(e)}`); process.exitCode = 1; });
}
