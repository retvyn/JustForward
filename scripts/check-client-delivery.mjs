import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { gunzipSync, brotliDecompressSync } from "node:zlib";
import { clientRoutes } from "../shared/clientRoutes.ts";

const dir = new URL("../client/dist/assets/", import.meta.url);
const html = readFileSync(new URL("../client/dist/index.html", import.meta.url), "utf8");
assert.match(html, /rel="modulepreload"[^>]+href="\/assets\/App-[^"]+\.js"/, "App must download eagerly, in parallel with startup");
assert.ok(html.includes("<!--justforward-locale-->"), "HTML must retain the safe deployment-language injection point");
assert.match(html, /data-justforward-route-preload/, "Current route must download in parallel without evaluating before locale initialization");

const manifest = JSON.parse(readFileSync(new URL("../client/dist/.vite/manifest.json", import.meta.url), "utf8"));
const shell = new Set(), visit = (k) => { if (!shell.has(k)) { shell.add(k); (manifest[k]?.imports || []).forEach(visit); } };
const appKey = Object.keys(manifest).find((k) => manifest[k].name === "App");
assert.ok(appKey, "App shell must exist"); visit(appKey);

const routePages = [...new Set(clientRoutes.map((r) => r.page))];
assert.ok(routePages.length > 0, "Expected route pages from shared/clientRoutes.ts");
for (const name of routePages) {
  const key = Object.keys(manifest).find((k) => manifest[k].name === name);
  assert.ok(key, `Missing page chunk: ${name}`);
  assert.ok(!shell.has(key), `${name} must not be part of every page's startup shell`);
}

let checked = 0;
for (const name of readdirSync(dir).filter((n) => /\.(js|css)$/.test(n))) {
  const orig = readFileSync(new URL(name, dir));
  if (orig.length < 1024) continue;
  for (const [ext, dec] of [[".gz", gunzipSync], [".br", brotliDecompressSync]]) {
    assert.ok(orig.equals(dec(readFileSync(new URL(name + ext, dir)))), `Compressed bytes differ from final build: ${name}${ext}`);
    checked++;
  }
}
console.log(`Client delivery verified: eager App preload, ${routePages.length} lazy route pages, and ${checked} compressed assets match final build.`);
