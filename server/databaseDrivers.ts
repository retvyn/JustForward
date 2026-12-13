import fs from "node:fs";

export interface SqliteOpenOptions { readonly?: boolean; fileMustExist?: boolean; timeout?: number; }
export interface SqlitePragmaOptions { simple?: boolean; }
export interface SqliteBackupProgressInfo { totalPages: number; remainingPages: number; }
export interface SqliteBackupOptions { rate?: number; progress?: (info: SqliteBackupProgressInfo) => number | void; }
export type SqliteBackupMetadata = SqliteBackupProgressInfo;
export interface SqliteRunResult { changes: number; lastInsertRowid: number | bigint; }
export interface SqliteColumnMetadata { column: string | null; database: string | null; name: string; table: string | null; type: string | null; }

export interface SqliteStatement<BindParameters extends unknown[] = any[], Result = any> {
  readonly source: string;
  readonly reader: boolean;
  run(...params: BindParameters): SqliteRunResult;
  get(...params: BindParameters): Result | undefined;
  all(...params: BindParameters): Result[];
  iterate(...params: BindParameters): IterableIterator<Result>;
  raw(toggle?: boolean): this;
  pluck(toggle?: boolean): this;
  safeIntegers(toggle?: boolean): this;
  columns(): SqliteColumnMetadata[];
}

export interface SqliteTransaction<F extends (...args: any[]) => any> {
  (...args: Parameters<F>): ReturnType<F>;
  deferred: (...args: Parameters<F>) => ReturnType<F>;
  immediate: (...args: Parameters<F>) => ReturnType<F>;
  exclusive: (...args: Parameters<F>) => ReturnType<F>;
  default: (...args: Parameters<F>) => ReturnType<F>;
}

export interface SqliteFunctionOptions {
  varargs?: boolean; deterministic?: boolean; directOnly?: boolean; safeIntegers?: boolean; useBigIntArguments?: boolean;
}

export interface SqliteDatabase {
  readonly name: string; readonly readonly: boolean; readonly open: boolean; readonly inTransaction: boolean;
  prepare<BindParameters extends unknown[] = any[], Result = any>(sql: string): SqliteStatement<BindParameters, Result>;
  exec(sql: string): this;
  pragma(source: string, options?: SqlitePragmaOptions): any;
  function(name: string, fn: (...args: any[]) => any): this;
  function(name: string, options: SqliteFunctionOptions, fn: (...args: any[]) => any): this;
  transaction<F extends (...args: any[]) => any>(fn: F): SqliteTransaction<F>;
  backup(destinationFile: string, options?: SqliteBackupOptions): Promise<SqliteBackupMetadata>;
  close(): this;
}

export type SqliteDatabaseConstructor = new (filename: string, options?: SqliteOpenOptions) => SqliteDatabase;

function wrapMissingDriverError(error: unknown, packageName: string, label: string): never {
  const code = String((error as any)?.code || ""), message = error instanceof Error ? error.message : String(error);
  if (code === "ERR_MODULE_NOT_FOUND" || /Cannot find (?:package|module)/i.test(message)) {
    throw new Error(`当前环境仅安装了已选数据库驱动，未安装 ${label} 驱动（${packageName}）。如需切换数据库类型，请先在面板目录执行 pnpm install --prod --frozen-lockfile 补齐驱动后重试。`);
  }
  throw error;
}

export async function loadMysqlDriver() {
  try { return (await import("mysql2/promise")).default; } catch (error) { wrapMissingDriverError(error, "mysql2", "MySQL"); }
}
export async function loadPostgresqlDriver() {
  try { return (await import("pg")).default; } catch (error) { wrapMissingDriverError(error, "pg", "PostgreSQL"); }
}

type NodeSqliteModule = typeof import("node:sqlite");
let cachedSqliteConstructorPromise: Promise<SqliteDatabaseConstructor> | null = null;

async function importNodeSqlite(): Promise<NodeSqliteModule> {
  const orig = process.emitWarning;
  process.emitWarning = ((warning: unknown, ...args: any[]) => {
    const type = typeof args[0] === "string" ? args[0] : (args[0] && typeof args[0] === "object" ? (args[0] as any).type : undefined);
    const name = warning instanceof Error ? warning.name : type;
    const msg = warning instanceof Error ? warning.message : String(warning ?? "");
    if ((name === "ExperimentalWarning" || /ExperimentalWarning/i.test(String(type || ""))) && /SQLite is an experimental feature/i.test(msg)) return;
    return Reflect.apply(orig, process, [warning, ...args]);
  }) as typeof process.emitWarning;
  try { return await import("node:sqlite"); } finally { process.emitWarning = orig; }
}

const normVal = (v: unknown): any => (v === undefined ? null : typeof v === "boolean" ? (v ? 1 : 0) : v);
const isNamedObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v) && !ArrayBuffer.isView(v) && !(v instanceof ArrayBuffer) && !(v instanceof Date);

function normalizeBindArgs(args: unknown[]): any[] {
  const len = args.length;
  if (len === 0) return args;
  let fast = true;
  for (let i = 0; i < len; i += 1) {
    const a = args[i];
    if (a === undefined || typeof a === "boolean" || Array.isArray(a) || isNamedObj(a)) { fast = false; break; }
  }
  if (fast) return args;
  const bound: any[] = [];
  const pushOne = (v: unknown) => {
    if (!isNamedObj(v)) { bound.push(normVal(v)); return; }
    const named: Record<string, any> = {};
    for (const [k, val] of Object.entries(v)) named[k] = normVal(val);
    bound.push(named);
  };
  for (let i = 0; i < len; i += 1) {
    const arg = args[i];
    if (Array.isArray(arg)) { for (let j = 0; j < arg.length; j += 1) pushOne(arg[j]); } else pushOne(arg);
  }
  return bound;
}

const toPlainRow = (row: unknown): any => (!row || typeof row !== "object" || Array.isArray(row) ? row : { ...(row as any) });

function createSqliteConstructor({ DatabaseSync, backup }: NodeSqliteModule): SqliteDatabaseConstructor {
  const STMT_CACHE_MAX = 512;
  const TX_RE = /^\s*(?:BEGIN|COMMIT|ROLLBACK|SAVEPOINT|RELEASE)\b/i;
  const DDL_RE = /^\s*(?:CREATE|ALTER|DROP|REINDEX|VACUUM|ATTACH|DETACH)\b/i;
  const PRAGMA_RE = /^\s*PRAGMA\b/i;
  type Entry = { stmt: import("node:sqlite").StatementSync; inUse: boolean; arr: boolean; big: boolean };

  const cfgStmt = (stmt: import("node:sqlite").StatementSync) => {
    stmt.setAllowBareNamedParameters?.(true);
    stmt.setAllowUnknownNamedParameters?.(true);
    return stmt;
  };
  const syncFlags = (e: Entry, arr: boolean, big: boolean) => {
    if (e.arr !== arr) { e.stmt.setReturnArrays(arr); e.arr = arr; }
    if (e.big !== big) { e.stmt.setReadBigInts(big); e.big = big; }
  };

  class NodeSqliteStatement<B extends unknown[] = any[], R = any> implements SqliteStatement<B, R> {
    #raw = false; #pluck = false; #big = false;
    constructor(
      private readonly db: import("node:sqlite").DatabaseSync, private readonly sql: string,
      private readonly entry: Entry | null, private readonly owned: import("node:sqlite").StatementSync | null,
      private readonly onDdl: (() => void) | null = null,
    ) {}
    #use<T>(bigOverride: boolean | null, fn: (s: import("node:sqlite").StatementSync) => T): T {
      const wantArr = this.#raw || this.#pluck, wantBig = bigOverride ?? this.#big;
      const e = this.entry;
      if (e && !e.inUse) {
        e.inUse = true;
        try { syncFlags(e, wantArr, wantBig); return fn(e.stmt); } finally { e.inUse = false; }
      }
      const s = this.owned ?? cfgStmt(this.db.prepare(this.sql));
      s.setReturnArrays(wantArr); s.setReadBigInts(wantBig);
      return fn(s);
    }
    #fmt(row: unknown): R { return (this.#pluck ? (row as unknown[])[0] : this.#raw ? row : toPlainRow(row)) as R; }
    get source() { return this.#use(null, (s) => s.sourceSQL); }
    get reader() { return this.#use(null, (s) => s.columns().length > 0); }
    raw(t = true) { this.#raw = Boolean(t); if (this.#raw) this.#pluck = false; return this; }
    pluck(t = true) { this.#pluck = Boolean(t); if (this.#pluck) this.#raw = false; return this; }
    safeIntegers(t = true) { this.#big = Boolean(t); return this; }
    columns(): SqliteColumnMetadata[] { return this.#use(null, (s) => s.columns()); }
    run(...params: B): SqliteRunResult {
      const bind = normalizeBindArgs(params);
      const res = this.#use(true, (s) => s.run(...bind));
      this.onDdl?.();
      const id = res.lastInsertRowid;
      return { changes: Number(res.changes), lastInsertRowid: !this.#big && typeof id === "bigint" && id >= Number.MIN_SAFE_INTEGER && id <= Number.MAX_SAFE_INTEGER ? Number(id) : id };
    }
    get(...params: B): R | undefined {
      const row = this.#use(null, (s) => s.get(...normalizeBindArgs(params)));
      return row === undefined ? undefined : this.#fmt(row);
    }
    all(...params: B): R[] {
      const rows = this.#use(null, (s) => s.all(...normalizeBindArgs(params))) as unknown[];
      if (this.#raw && !this.#pluck) return rows as R[];
      for (let i = 0; i < rows.length; i += 1) rows[i] = this.#fmt(rows[i]);
      return rows as R[];
    }
    *iterate(...params: B): IterableIterator<R> {
      const s = cfgStmt(this.db.prepare(this.sql));
      s.setReturnArrays(this.#raw || this.#pluck); s.setReadBigInts(this.#big);
      for (const row of s.iterate(...normalizeBindArgs(params))) yield this.#fmt(row);
    }
  }

  return class NodeSqliteDatabase implements SqliteDatabase {
    readonly #db: import("node:sqlite").DatabaseSync;
    readonly #filename: string; readonly #readonly: boolean;
    readonly #cache = new Map<string, Entry>();
    #txDepth = 0; #spSeq = 0;

    constructor(filename: string, options: SqliteOpenOptions = {}) {
      this.#filename = String(filename); this.#readonly = Boolean(options.readonly);
      if (options.fileMustExist && !this.#readonly && this.#filename !== ":memory:" && !fs.existsSync(this.#filename)) {
        throw new Error(`SQLite database file does not exist: ${this.#filename}`);
      }
      const timeout = options.timeout === undefined ? 5000 : (typeof options.timeout === "number" && Number.isFinite(options.timeout) && options.timeout >= 0 ? Math.floor(options.timeout) : undefined);
      this.#db = new DatabaseSync(this.#filename, { readOnly: this.#readonly, enableForeignKeyConstraints: false, ...(timeout !== undefined ? { timeout } : {}) });
      if (timeout !== undefined && timeout > 0) this.#db.exec(`PRAGMA busy_timeout = ${timeout}`);
    }
    get name() { return this.#filename; }
    get readonly() { return this.#readonly; }
    get open() { return this.#db.isOpen; }
    get inTransaction() { const n = (this.#db as any).isTransaction; return typeof n === "boolean" ? n : this.#txDepth > 0; }
    prepare<B extends unknown[] = any[], R = any>(sql: string): SqliteStatement<B, R> {
      const c0 = sql.charCodeAt(0);
      if ((c0 === 67 || c0 === 99 || c0 === 65 || c0 === 97 || c0 === 68 || c0 === 100 || c0 === 82 || c0 === 114 || c0 === 86 || c0 === 118 || c0 <= 32) && DDL_RE.test(sql)) {
        this.#cache.clear();
        return new NodeSqliteStatement<B, R>(this.#db, sql, null, cfgStmt(this.#db.prepare(sql)), () => this.#cache.clear());
      }
      if ((c0 === 80 || c0 === 112 || c0 <= 32) && PRAGMA_RE.test(sql)) {
        return new NodeSqliteStatement<B, R>(this.#db, sql, null, cfgStmt(this.#db.prepare(sql)));
      }
      let entry = this.#cache.get(sql);
      if (!entry) {
        entry = { stmt: cfgStmt(this.#db.prepare(sql)), inUse: false, arr: false, big: false };
        if (this.#cache.size >= STMT_CACHE_MAX) {
          for (const [k, v] of this.#cache) if (!v.inUse) { this.#cache.delete(k); break; }
        }
        this.#cache.set(sql, entry);
      }
      return new NodeSqliteStatement<B, R>(this.#db, sql, entry, null);
    }
    exec(sql: string) { if (!TX_RE.test(sql)) this.#cache.clear(); this.#db.exec(sql); return this; }
    pragma(source: string, options?: SqlitePragmaOptions) {
      const trimmed = String(source || "").trim();
      const sql = PRAGMA_RE.test(trimmed) ? trimmed : `PRAGMA ${trimmed}`;
      const rows = new NodeSqliteStatement(this.#db, sql, null, cfgStmt(this.#db.prepare(sql))).all();
      if (!options?.simple) return rows;
      const first = rows[0] as Record<string, unknown> | undefined;
      const k = first ? Object.keys(first)[0] : undefined;
      return k === undefined ? undefined : first![k];
    }
    function(name: string, optionsOrFn: SqliteFunctionOptions | ((...args: any[]) => any), maybeFn?: (...args: any[]) => any) {
      if (typeof optionsOrFn === "function") this.#db.function(name, optionsOrFn);
      else if (maybeFn) this.#db.function(name, { varargs: optionsOrFn.varargs, deterministic: optionsOrFn.deterministic, directOnly: optionsOrFn.directOnly, useBigIntArguments: optionsOrFn.useBigIntArguments ?? optionsOrFn.safeIntegers }, maybeFn);
      return this;
    }
    transaction<F extends (...args: any[]) => any>(fn: F): SqliteTransaction<F> {
      const runMode = (mode: string, args: Parameters<F>): ReturnType<F> => {
        const nested = this.inTransaction, sp = nested ? `__jf_sp_${++this.#spSeq}` : "";
        this.#db.exec(nested ? `SAVEPOINT ${sp}` : (mode ? `BEGIN ${mode}` : "BEGIN"));
        this.#txDepth += 1;
        try {
          const result = fn(...args);
          if (result && typeof (result as any).then === "function") throw new TypeError("Transaction function cannot return a promise");
          this.#db.exec(nested ? `RELEASE ${sp}` : "COMMIT");
          return result;
        } catch (err) {
          try { if (nested) { this.#db.exec(`ROLLBACK TO ${sp}`); this.#db.exec(`RELEASE ${sp}`); } else this.#db.exec("ROLLBACK"); } catch {}
          throw err;
        } finally { this.#txDepth = Math.max(0, this.#txDepth - 1); }
      };
      const w = ((...args: Parameters<F>) => runMode("", args)) as SqliteTransaction<F>;
      w.default = (...a) => runMode("", a); w.deferred = (...a) => runMode("DEFERRED", a);
      w.immediate = (...a) => runMode("IMMEDIATE", a); w.exclusive = (...a) => runMode("EXCLUSIVE", a);
      return w;
    }
    async backup(destinationFile: string, options?: SqliteBackupOptions): Promise<SqliteBackupMetadata> {
      const st: SqliteBackupMetadata = { totalPages: 0, remainingPages: 0 };
      const xfer = await backup(this.#db, destinationFile, { rate: options?.rate ?? 100, progress: (info) => { st.totalPages = info.totalPages; st.remainingPages = info.remainingPages; options?.progress?.(info); } });
      return { totalPages: typeof xfer === "number" ? xfer : st.totalPages, remainingPages: 0 };
    }
    close() { this.#cache.clear(); if (this.#db.isOpen) this.#db.close(); return this; }
  };
}

export async function loadSqliteDriver(): Promise<SqliteDatabaseConstructor> {
  if (!cachedSqliteConstructorPromise) {
    cachedSqliteConstructorPromise = importNodeSqlite().then(createSqliteConstructor).catch((err) => { cachedSqliteConstructorPromise = null; throw err; });
  }
  return cachedSqliteConstructorPromise;
}
