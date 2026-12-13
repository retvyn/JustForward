type Cell = number | string;
type CounterBatch = { table: string; columns: string[]; keys: string[]; rows: Cell[][]; add: string[]; replace: string[] };
type CounterDatabase = { query: (sql: string, params: Cell[]) => Promise<Array<Record<string, Cell>>>; execute: (sql: string, params: Cell[]) => Promise<unknown> };

export async function writeMysqlTrafficCounters(batch: CounterBatch, database: CounterDatabase) {
  const q = (n: string) => `\`${n}\``, idx = (n: string) => batch.columns.indexOf(n), keyIdx = batch.keys.map(idx);
  const keyOf = (r: Cell[]) => JSON.stringify(keyIdx.map((i) => String(r[i])));
  const sorted = [...batch.rows].sort((a, b) => {
    for (const i of keyIdx) if (a[i] !== b[i]) return typeof a[i] === "number" && typeof b[i] === "number" ? Number(a[i]) - Number(b[i]) : String(a[i]) < String(b[i]) ? -1 : 1;
    return 0;
  });
  for (let off = 0; off < sorted.length; off += 64) {
    const rows = sorted.slice(off, off + 64);
    const existing = await database.query(`SELECT ${["id", ...batch.keys].map(q).join(",")} FROM ${q(batch.table)} WHERE (${batch.keys.map(q).join(",")}) IN (${rows.map(() => `(${batch.keys.map(() => "?").join(",")})`).join(",")})`, rows.flatMap((r) => keyIdx.map((i) => r[i])));
    const ids = new Map(existing.map((r) => [JSON.stringify(batch.keys.map((k) => String(r[k]))), Number(r.id)]));
    const updates = rows.filter((r) => ids.has(keyOf(r))).sort((a, b) => ids.get(keyOf(a))! - ids.get(keyOf(b))!);
    if (updates.length) {
      const params: Cell[] = [];
      const sets = [...batch.add, ...batch.replace].map((col) => {
        const cases = updates.map((r) => { params.push(ids.get(keyOf(r))!, r[idx(col)]); return "WHEN ? THEN ?"; }).join(" ");
        return `${q(col)} = ${batch.add.includes(col) ? `${q(col)} + ` : ""}CASE ${q("id")} ${cases} ELSE ${batch.add.includes(col) ? "0" : q(col)} END`;
      });
      params.push(...updates.map((r) => ids.get(keyOf(r))!));
      await database.execute(`UPDATE ${q(batch.table)} SET ${sets.join(",")} WHERE ${q("id")} IN (${updates.map(() => "?").join(",")})`, params);
    }
    const inserts = rows.filter((r) => !ids.has(keyOf(r)));
    if (inserts.length) {
      const suffix = [...batch.add, ...batch.replace].map((c) => `${q(c)} = ${batch.add.includes(c) ? `${q(c)} + ` : ""}VALUES(${q(c)})`).join(",");
      await database.execute(`INSERT INTO ${q(batch.table)} (${batch.columns.map(q).join(",")}) VALUES ${inserts.map(() => `(${batch.columns.map(() => "?").join(",")})`).join(",")} ON DUPLICATE KEY UPDATE ${suffix}`, inserts.flat());
    }
  }
}
