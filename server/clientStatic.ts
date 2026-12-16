import express, { type Express } from "express";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { requestLocaleHint } from "./localeHint";
import { normalizeRoutePath } from "./routePath";

export function inlineLocaleHint(html: string, hint: { country: string | null }) {
  const json = JSON.stringify(hint).replace(/</g, "\\u003c").replace(/>/g, "\\u003e").replace(/&/g, "\\u0026");
  return html.replace("<!--justforward-locale-->", `<script id="justforward-locale" type="application/json">${json}</script>`);
}

export function serveClient(app: Express, clientDist: string) {
  const rootDir = path.resolve(clientDist);
  const indexFile = path.join(rootDir, "index.html"), html = existsSync(indexFile) ? readFileSync(indexFile, "utf8") : null;
  const assets = path.join(rootDir, "assets"), compressed = new Set(existsSync(assets) ? readdirSync(assets).filter((f) => /\.(br|gz)$/.test(f)) : []);
  app.use("/assets", (req, res, next) => {
    if (req.method !== "GET" && req.method !== "HEAD") return next();
    let decoded: string;
    try { decoded = decodeURIComponent(req.path); } catch { res.sendStatus(400); return; }
    if (decoded.includes("\\") || decoded.split("/").includes("..")) { res.sendStatus(404); return; }
    const name = req.path.slice(1);
    if (!/^(?!\.)[\w.-]+-[\w-]+\.(js|css)$/.test(name)) return next();
    res.vary("Accept-Encoding");
    const enc = req.acceptsEncodings("br", "gzip", "identity"), ext = enc === "br" ? ".br" : enc === "gzip" ? ".gz" : "";
    if (!ext || !compressed.has(name + ext) || !enc) return next();
    res.type(name.endsWith(".css") ? "text/css" : "application/javascript");
    res.setHeader("Content-Encoding", enc); res.setHeader("Cache-Control", "public, max-age=31536000, immutable");
    // Pass { root: assets } so Express/send checks dotfiles relative to assets/
    // rather than rejecting dot-prefixed ancestor directories such as /data/.panel-runtime.
    res.sendFile(name + ext, { root: assets });
  });
  app.use(express.static(rootDir, {
    index: false,
    setHeaders(res, file) {
      if (path.dirname(file) === assets && /-[\w-]+\.(js|css)$/.test(file)) { res.vary("Accept-Encoding"); res.setHeader("Cache-Control", "public, max-age=31536000, immutable"); }
      else res.setHeader("Cache-Control", "no-cache");
    },
  }));
  app.use((req, res, next) => {
    if (req.method !== "GET" && req.method !== "HEAD") { next(); return; }
    const normPath = normalizeRoutePath(req.path);
    if (normPath === "/api" || normPath.startsWith("/api/") || normPath === "/assets" || normPath.startsWith("/assets/")) { res.sendStatus(404); return; }
    if (!html) { res.status(503).send("Client build unavailable"); return; }
    res.setHeader("Cache-Control", "private, no-store");
    res.type("html").send(inlineLocaleHint(html, requestLocaleHint(req)));
  });
}
