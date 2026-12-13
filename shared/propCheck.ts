export interface Rng { nextU32(): number; nextU53(): number; int(min: number, max: number): number; }
export interface ShrinkTree<T> { value: T; children(): Iterable<ShrinkTree<T>>; }
export interface Arbitrary<T> { generate(rng: Rng, size: number): ShrinkTree<T>; }
export interface Command<M, R> { readonly name: string; check?(model: M): boolean; run(model: M, real: R): void; }
export interface PropertyOptions { runs?: number; seed?: number; maxShrinks?: number; }

export function createRng(seed = 0x5f3759df): Rng {
  let z = seed >>> 0;
  const sm = () => {
    z = (z + 0x9e3779b9) >>> 0;
    let t = Math.imul(z ^ (z >>> 16), 0x21f0aaad);
    t = Math.imul(t ^ (t >>> 15), 0x735a2d97);
    return (t ^ (t >>> 15)) >>> 0;
  };
  let [s0, s1, s2, s3] = [sm(), sm(), sm(), sm()];
  if ((s0 | s1 | s2 | s3) === 0) s0 = 1;
  const nextU32 = () => {
    const m = Math.imul(s1, 5), r = Math.imul((m << 7) | (m >>> 25), 9) >>> 0, t = s1 << 9;
    s2 ^= s0; s3 ^= s1; s1 ^= s2; s0 ^= s3; s2 ^= t; s3 = (s3 << 11) | (s3 >>> 21);
    return r;
  };
  const nextU53 = () => (nextU32() & 0x1fffff) * 4294967296 + nextU32();
  const int = (min: number, max: number) => {
    if (min >= max) return min;
    const span = max - min + 1;
    if (span <= 0x100000000) return min + (nextU32() % span);
    if (span <= 0x20000000000000) return min + (nextU53() % span);
    return Math.min(max, Math.floor(min + (nextU53() / 0x20000000000000) * span));
  };
  return { nextU32, nextU53, int };
}

const leaf = <T>(value: T): ShrinkTree<T> => ({ value, children: () => [] });
const mapTree = <A, B>(t: ShrinkTree<A>, fn: (a: A) => B): ShrinkTree<B> => ({ value: fn(t.value), *children() { for (const c of t.children()) yield mapTree(c, fn); } });
function intTree(v: number, min: number, max: number): ShrinkTree<number> {
  const target = min <= 0 && max >= 0 ? 0 : min > 0 ? min : max;
  return {
    value: v, *children() {
      if (v === target) return;
      yield intTree(target, min, max);
      for (let d = Math.trunc((v - target) / 2); d !== 0; d = Math.trunc(d / 2)) if (v - d !== target) yield intTree(v - d, min, max);
    },
  };
}
function listTree<T>(trees: ShrinkTree<T>[], min: number, shrinkLen: boolean): ShrinkTree<T[]> {
  return {
    value: trees.map((t) => t.value), *children() {
      const n = trees.length;
      if (shrinkLen && n > min) {
        if (min === 0) yield listTree([], 0, true);
        for (let step = n >> 1; step >= 1; step >>= 1)
          for (let i = 0; i + step <= n; i += step) if (n - step >= min) yield listTree([...trees.slice(0, i), ...trees.slice(i + step)], min, true);
      }
      for (let i = 0; i < n; i++) for (const c of trees[i].children()) { const cp = trees.slice(); cp[i] = c; yield listTree(cp, min, shrinkLen); }
    },
  };
}

const isArb = <T>(x: Arbitrary<T> | T): x is Arbitrary<T> => typeof x === "object" && x !== null && typeof (x as Arbitrary<T>).generate === "function";
const withEdges = <T>(base: Arbitrary<T>, edges: readonly T[]): Arbitrary<T> => ({
  generate: (r, s) => (r.nextU32() % 5 === 0 ? leaf(edges[r.int(0, edges.length - 1)]) : base.generate(r, s)),
});
export const constant = <T>(v: T): Arbitrary<T> => ({ generate: () => leaf(v) });
export const map = <A, B>(a: Arbitrary<A>, fn: (v: A) => B): Arbitrary<B> => ({ generate: (r, s) => mapTree(a.generate(r, s), fn) });
export const filter = <T>(a: Arbitrary<T>, pred: (v: T) => boolean, maxTries = 64): Arbitrary<T> => ({
  generate(r, s) {
    const prune = (t: ShrinkTree<T>): ShrinkTree<T> => ({ value: t.value, *children() { for (const c of t.children()) if (pred(c.value)) yield prune(c); } });
    for (let i = 0; i < maxTries; i++) { const t = a.generate(r, s); if (pred(t.value)) return prune(t); }
    throw new Error("propCheck: filter exhausted retries");
  },
});
export const int = (min = -1000, max = 1000): Arbitrary<number> => ({
  generate(r) {
    const e = [min, max, ...(min <= 0 && max >= 0 ? [0] : []), ...(min < max ? [min + 1, max - 1] : [])];
    return intTree(r.nextU32() % 10 === 0 ? e[r.int(0, e.length - 1)] : r.int(min, max), min, max);
  },
});
export const nat = (max = 1000): Arbitrary<number> => int(0, max);
export const safeUint = (max = Number.MAX_SAFE_INTEGER): Arbitrary<number> => ({
  generate(r) {
    const hi = Math.min(max, Number.MAX_SAFE_INTEGER), roll = r.nextU32() % 10;
    const v = roll === 0 ? 0 : roll === 1 ? hi : roll < 5 ? r.int(0, Math.min(hi, 1 << r.int(1, 30))) : r.int(0, Math.min(hi, Math.floor(2 ** r.int(1, 53)) - 1));
    return intTree(Math.min(hi, v), 0, hi);
  },
});
export const bool = (): Arbitrary<boolean> => ({ generate: (r) => (r.nextU32() & 1 ? { value: true, children: () => [leaf(false)] } : leaf(false)) });
const ASCII = Array.from({ length: 95 }, (_, i) => String.fromCharCode(32 + i)).join("");
const strArb = (chars: string, min: number, max: number): Arbitrary<string> => {
  const cp = [...chars];
  return map(array(int(0, cp.length - 1), min, max), (idxs) => idxs.map((i) => cp[i]).join(""));
};
export const string = (min = 0, max = 24, alphabet = `${ASCII}\t\n中网✓`) => strArb(alphabet, min, max);
export const ascii = (min = 0, max = 24) => strArb(ASCII, min, max);
export const hex = (min = 0, max = 32) => strArb("0123456789abcdef", min, max);
export const oneOf = <T>(...items: Array<Arbitrary<T> | T>): Arbitrary<T> => ({
  generate: (r, s) => { const p = items[r.int(0, items.length - 1)]; return isArb(p) ? p.generate(r, s) : leaf(p); },
});
export const array = <T>(elem: Arbitrary<T>, min = 0, max = 16): Arbitrary<T[]> => ({
  generate: (r, s) => listTree(Array.from({ length: r.int(min, Math.min(max, Math.max(min, min + s))) }, () => elem.generate(r, s)), min, true),
});
export const tuple = <T extends unknown[]>(...arbs: { [K in keyof T]: Arbitrary<T[K]> }): Arbitrary<T> => ({
  generate: (r, s) => listTree(arbs.map((a) => a.generate(r, s)), arbs.length, false) as ShrinkTree<T>,
});
export const record = <T extends Record<string, unknown>>(spec: { [K in keyof T]: Arbitrary<T[K]> }): Arbitrary<T> => {
  const keys = Object.keys(spec) as Array<keyof T>;
  return map(tuple(...(keys.map((k) => spec[k]) as Arbitrary<unknown>[])), (vals) => Object.fromEntries(keys.map((k, i) => [k, vals[i]])) as T);
};
export const port = (): Arbitrary<number> => withEdges(int(1, 65535), [1, 22, 80, 443, 8080, 54321, 54322, 65535]);
export const ip4 = (): Arbitrary<string> => withEdges(map(array(int(0, 255), 4, 4), (o) => o.join(".")), ["0.0.0.0", "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "255.255.255.255"]);
export const ip6 = (): Arbitrary<string> => withEdges(map(array(int(0, 0xffff), 8, 8), (g) => g.map((n) => n.toString(16)).join(":")), ["::", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "2001:db8::1"]);
export const cidr = (): Arbitrary<string> => oneOf(map(tuple(ip4(), int(0, 32)), ([a, p]) => `${a}/${p}`), map(tuple(ip6(), int(0, 128)), ([a, p]) => `${a}/${p}`));
export const commands = <M, R>(cmdArbs: readonly Arbitrary<Command<M, R>>[], min = 1, max = 30) => array(oneOf(...cmdArbs), min, max);
export const runCommands = <M, R>(setup: () => { model: M; real: R }, cmds: readonly Command<M, R>[]) => {
  const { model, real } = setup();
  for (const c of cmds) if (!c.check || c.check(model)) c.run(model, real);
};
export const arb = { constant, map, filter, int, nat, safeUint, bool, string, ascii, hex, port, ip4, ip6, cidr, oneOf, array, tuple, record, commands };
const fmt = (v: unknown) => JSON.stringify(v, (_, x) => (typeof x === "bigint" ? `${x}n` : x));
const failErr = (n: string, r: number, s: number, sh: number, f: string, v: unknown) =>
  new Error(`[propCheck] "${n}" failed on run #${r} (seed=${s}, shrinks=${sh}): ${f}\nCounterexample: ${fmt(v)}`);
const runPred = <T>(p: (v: T) => boolean | void, v: T) => { try { return p(v) === false ? "predicate returned false" : null; } catch (e) { return e instanceof Error ? e.message : String(e); } };
export function assertProperty<T>(name: string, gen: Arbitrary<T>, predicate: (value: T) => boolean | void, opts: PropertyOptions = {}): void {
  const envSeedRaw = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.JUSTFORWARD_PROP_SEED;
  const envSeed = envSeedRaw ? Number.parseInt(envSeedRaw, 0) : NaN;
  const defaultSeed = Number.isFinite(envSeed) ? (envSeed >>> 0) : 0x5f3759df;
  const { runs = 250, seed = defaultSeed, maxShrinks = 400 } = opts, rng = createRng(seed);
  for (let i = 0; i < runs; i++) {
    let cur = gen.generate(rng, Math.min(32, i + 4)), fail = runPred(predicate, cur.value), shrinks = 0;
    if (fail === null) continue;
    for (let s = true; s && shrinks < maxShrinks; ) {
      s = false;
      for (const next of cur.children()) { const nf = runPred(predicate, next.value); if (nf !== null) { cur = next; fail = nf; shrinks++; s = true; break; } }
    }
    throw failErr(name, i + 1, seed, shrinks, fail, cur.value);
  }
}
