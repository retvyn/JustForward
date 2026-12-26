#!/bin/sh
set -eu

APP_USER="${JUSTFORWARD_RUN_USER:-justforward}"
APP_GROUP="${JUSTFORWARD_RUN_GROUP:-justforward}"

ensure_writable_dir() {
  [ -n "${1:-}" ] || return 0
  case "$1" in .|/|/app|/bin|/boot|/dev|/etc|/home|/lib|/lib64|/media|/mnt|/opt|/proc|/root|/run|/sbin|/srv|/sys|/tmp|/usr|/usr/*|/var) return 0 ;; esac
  mkdir -p -- "$1" 2>/dev/null || true
  [ "$(id -u)" = "0" ] && [ -d "$1" ] && chown -R -- "${APP_USER}:${APP_GROUP}" "$1" || true
}

[ "$#" -eq 0 ] && set -- node dist/index.js
ensure_writable_dir "/data"
if [ -d "/app/data" ] && [ "${SQLITE_PATH:-/data/justforward.db}" = "/data/justforward.db" ]; then
  echo "[JustForward] Warning: /app/data detected inside container, but persistent volume is /data. Ensure docker-compose.yml mounts ./data:/data." >&2
fi
for _f in "${DATABASE_CONFIG_PATH:-}" "${DB_CONFIG_PATH:-}" "${MYSQL_CONFIG_PATH:-}" "${JUSTFORWARD_JWT_SECRET_PATH:-}" "${JUSTFORWARD_PORT_CONFIG_PATH:-}" "${JUSTFORWARD_SETUP_COMPLETE_MARKER:-}"; do
  [ -n "$_f" ] && ensure_writable_dir "$(dirname -- "$_f")"
done
[ -n "${SQLITE_PATH:-}" ] && [ "$SQLITE_PATH" != ":memory:" ] && ensure_writable_dir "$(dirname -- "$SQLITE_PATH")"
[ -n "${JUSTFORWARD_LOG_DIR:-}" ] && ensure_writable_dir "$JUSTFORWARD_LOG_DIR"

PANEL_RUNTIME_DIR="${JUSTFORWARD_PANEL_RUNTIME_DIR:-/data/.panel-runtime}"
[ -d "$PANEL_RUNTIME_DIR" ] && ensure_writable_dir "$PANEL_RUNTIME_DIR"

if [ "$#" -eq 2 ] && [ "$1" = "node" ] && [ "$2" = "dist/index.js" ] && [ -f "$PANEL_RUNTIME_DIR/current.json" ]; then
  OVERLAY_RESOLUTION="$(
    PANEL_RUNTIME_DIR="$PANEL_RUNTIME_DIR" JUSTFORWARD_IMAGE_VERSION="${JUSTFORWARD_IMAGE_VERSION:-}" node -e '
      const fs = require("node:fs"), path = require("node:path");
      const rtDir = path.resolve(process.env.PANEL_RUNTIME_DIR), ptr = path.join(rtDir, "current.json"), guardFile = path.join(rtDir, "boot-guard.json");
      const norm = (v) => String(v || "").trim().replace(/^v/i, "");
      const isSemver = (v) => /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(v) && !v.includes("..") && v !== "0.0.0-dev";
      const splitVer = (r) => { const n = norm(r), i = n.indexOf("-"); return { c: (i >= 0 ? n.slice(0, i) : n).split(".").map((x) => parseInt(x, 10) || 0), p: i >= 0 ? n.slice(i + 1) : "" }; };
      const cmp = (a, b) => { const va = splitVer(a), vb = splitVer(b); for (let i = 0; i < Math.max(va.c.length, vb.c.length); i++) { const d = (va.c[i] || 0) - (vb.c[i] || 0); if (d) return d > 0 ? 1 : -1; } return !va.p && !vb.p ? 0 : !va.p ? 1 : !vb.p ? -1 : va.p.localeCompare(vb.p, undefined, { numeric: true }); };
      const resolveRel = (rawDir, realRt) => {
        if (!rawDir) return null;
        const abs = path.resolve(String(rawDir));
        if (!abs.startsWith(rtDir + path.sep) && !abs.startsWith(realRt + path.sep)) return null;
        const ent = path.join(abs, "dist", "index.js"), cli = path.join(abs, "client", "dist", "index.html");
        if (!fs.existsSync(ent) || !fs.existsSync(cli)) return null;
        const rRel = fs.realpathSync(abs), rEnt = fs.realpathSync(ent), rCli = fs.realpathSync(cli);
        return rRel.startsWith(realRt + path.sep) && rEnt.startsWith(rRel + path.sep) && rCli.startsWith(rRel + path.sep) && !/[\t\r\n]/.test(rEnt) ? { dir: rRel, entry: rEnt } : null;
      };
      try {
        const st = JSON.parse(fs.readFileSync(ptr, "utf8")), ver = norm(st.version), img = norm(process.env.JUSTFORWARD_IMAGE_VERSION);
        const agentVer = isSemver(norm(st.agentVersion)) ? norm(st.agentVersion) : ver;
        if (!isSemver(ver)) process.exit(0);
        if (isSemver(img) && cmp(img, ver) >= 0) { fs.rmSync(rtDir, { recursive: true, force: true }); process.exit(0); }
        const realRt = fs.realpathSync(rtDir), cur = resolveRel(st.releaseDir, realRt);
        if (!cur) process.exit(0);
        const now = Date.now(); let g = { version: "", attempts: 0, lastAt: 0 };
        try { g = JSON.parse(fs.readFileSync(guardFile, "utf8")); } catch {}
        const dt = now - Number(g.lastAt || 0), attempts = g.version === ver && dt >= 0 && dt < 120_000 ? Number(g.attempts || 0) + 1 : 1;
        if (attempts > 2) {
          const pVer = norm(st.previousVersion), pAgent = isSemver(norm(st.previousAgentVersion)) ? norm(st.previousAgentVersion) : pVer;
          let prev = null; try { prev = isSemver(pVer) ? resolveRel(st.previousReleaseDir, realRt) : null; } catch {}
          if (prev) {
            const tmp = `${ptr}.tmp.${process.pid}.${now}`;
            try { fs.writeFileSync(tmp, JSON.stringify({ version: pVer, agentVersion: pAgent, releaseDir: prev.dir, rolledBackFrom: ver, installedAt: new Date(now).toISOString() }, null, 2) + "\n"); fs.renameSync(tmp, ptr); } catch (e) { try { fs.rmSync(tmp, { force: true }); } catch {} throw e; }
            try { fs.rmSync(guardFile, { force: true }); } catch {}
            process.stderr.write(`[JustForward] Overlay v${ver} crash-loop detected; rolled back to v${pVer}\n`);
            process.stdout.write(`ACTIVATE\t${pVer}\t${pAgent}\t${prev.entry}`); process.exit(0);
          }
          try { fs.rmSync(ptr, { force: true }); fs.rmSync(guardFile, { force: true }); } catch {}
          process.stderr.write(`[JustForward] Overlay v${ver} crash-loop detected; falling back to container base image\n`); process.exit(0);
        }
        try { fs.writeFileSync(guardFile, JSON.stringify({ version: ver, attempts, lastAt: now }) + "\n"); } catch {}
        process.stdout.write(`ACTIVATE\t${ver}\t${agentVer}\t${cur.entry}`);
      } catch {}
    ' || true
  )"
  case "$OVERLAY_RESOLUTION" in
    ACTIVATE*)
      IFS="$(printf '\t')" read -r _act _ver _agent _entry _extra <<EOF
$OVERLAY_RESOLUTION
EOF
      if [ "${_act:-}" = "ACTIVATE" ] && [ -z "${_extra:-}" ] && [ -n "${_ver:-}" ] && [ -n "${_entry:-}" ] && [ -f "$_entry" ]; then
        if node --check "$_entry" >/dev/null 2>&1; then export JUSTFORWARD_VERSION="$_ver" JUSTFORWARD_IMAGE_VERSION="$_ver" JUSTFORWARD_AGENT_VERSION="${_agent:-$_ver}"; set -- node "$_entry"
        else echo "[JustForward] Overlay v${_ver} failed syntax check; clearing broken current.json and falling back to base image" >&2; rm -f -- "$PANEL_RUNTIME_DIR/current.json" "$PANEL_RUNTIME_DIR/boot-guard.json" 2>/dev/null || true; fi
      fi ;;
  esac
  [ -d "$PANEL_RUNTIME_DIR" ] && ensure_writable_dir "$PANEL_RUNTIME_DIR"
fi

if [ "$(id -u)" = "0" ]; then
  if [ -z "${HOME:-}" ] || [ "$HOME" = "/root" ] || [ "$HOME" = "/" ]; then export HOME="/app"; fi
  exec setpriv --reuid="$APP_USER" --regid="$APP_GROUP" --init-groups -- "$@"
fi
if [ -z "${HOME:-}" ] || [ "$HOME" = "/" ]; then export HOME="/tmp"; fi
exec "$@"
