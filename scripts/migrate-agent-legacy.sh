#!/bin/sh
set -eu
if [ -n "${BASH_VERSION:-}" ]; then set -o pipefail; fi

APPLY=false
CONFIG_DIR="${JUSTFORWARD_AGENT_CONFIG_DIR:-/etc/justforward/agent}"
LEGACY_CONFIG_DIR="${JUSTFORWARD_AGENT_LEGACY_CONFIG_DIR:-/etc/justforward-agent}"
EXPLICIT_STATE_DIR="${JUSTFORWARD_AGENT_STATE_DIR:-}"
STATE_ROOT="${EXPLICIT_STATE_DIR:-/var/lib/justforward-agent}"
MIGRATION_ID="legacy-config-v1"

usage() {
  cat <<'EOF'
JustForward Agent legacy configuration migration
Usage:
  sh migrate-agent-legacy.sh [--legacy-dir DIR] [--config-dir DIR] [--apply]
Default mode is read-only. --apply atomically copies /etc/justforward-agent/config.json
into /etc/justforward/agent/config.json when the target does not exist yet.
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --apply) APPLY=true; shift ;;
    --config-dir) [ "$#" -ge 2 ] && [ -n "${2:-}" ] || { echo "[ERROR] --config-dir requires a directory" >&2; exit 1; }; CONFIG_DIR="$2"; shift 2 ;;
    --config-dir=*) CONFIG_DIR="${1#--config-dir=}"; [ -n "$CONFIG_DIR" ] || { echo "[ERROR] --config-dir requires a directory" >&2; exit 1; }; shift ;;
    --legacy-dir) [ "$#" -ge 2 ] && [ -n "${2:-}" ] || { echo "[ERROR] --legacy-dir requires a directory" >&2; exit 1; }; LEGACY_CONFIG_DIR="$2"; shift 2 ;;
    --legacy-dir=*) LEGACY_CONFIG_DIR="${1#--legacy-dir=}"; [ -n "$LEGACY_CONFIG_DIR" ] || { echo "[ERROR] --legacy-dir requires a directory" >&2; exit 1; }; shift ;;
    --help|-h) usage; exit 0 ;;
    *) echo "[ERROR] Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
done

is_json_object_file() {
  _ijof_file="$1"; [ -f "$_ijof_file" ] || return 1
  if command -v jq >/dev/null 2>&1; then jq -e 'type == "object"' "$_ijof_file" >/dev/null 2>&1; return $?; fi
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import json,sys; d=json.load(open(sys.argv[1],"r",encoding="utf-8")); sys.exit(0 if isinstance(d,dict) else 1)' "$_ijof_file" >/dev/null 2>&1; return $?
  fi
  LC_ALL=C awk '
    function skip_ws() { while (pos <= slen && index(" \t\r\n", substr(src, pos, 1)) > 0) pos++ }
    function parse_str(ch, i) {
      if (substr(src, pos, 1) != "\"") return 0; pos++
      while (pos <= slen) {
        ch = substr(src, pos, 1); if (ch == "\"") { pos++; return 1 }
        if (ch == "\\") {
          pos++; if (pos > slen) return 0; ch = substr(src, pos, 1)
          if (index("\"\\/bfnrt", ch) > 0) pos++
          else if (ch == "u") { pos++; for (i=0; i<4; i++) { if (pos > slen || index("0123456789abcdefABCDEF", substr(src, pos, 1)) == 0) return 0; pos++ } }
          else return 0
          continue
        }
        if (ch == "\n" || ch == "\r" || ch == "\t") return 0; pos++
      }
      return 0
    }
    function parse_num(start, d) {
      start = pos; if (substr(src, pos, 1) == "-") pos++; if (pos > slen) return 0
      if (substr(src, pos, 1) == "0") pos++
      else if (substr(src, pos, 1) ~ /^[1-9]$/) { while (pos <= slen && substr(src, pos, 1) ~ /^[0-9]$/) pos++ }
      else return 0
      if (pos <= slen && substr(src, pos, 1) == ".") { pos++; d = 0; while (pos <= slen && substr(src, pos, 1) ~ /^[0-9]$/) { pos++; d++ }; if (d == 0) return 0 }
      if (pos <= slen && (substr(src, pos, 1) == "e" || substr(src, pos, 1) == "E")) {
        pos++; if (pos <= slen && (substr(src, pos, 1) == "+" || substr(src, pos, 1) == "-")) pos++
        d = 0; while (pos <= slen && substr(src, pos, 1) ~ /^[0-9]$/) { pos++; d++ }; if (d == 0) return 0
      }
      return pos > start
    }
    function parse_arr() {
      if (substr(src, pos, 1) != "[") return 0; pos++; skip_ws(); if (pos <= slen && substr(src, pos, 1) == "]") { pos++; return 1 }
      while (1) { if (!parse_val()) return 0; skip_ws(); if (pos > slen) return 0; if (substr(src, pos, 1) == "]") { pos++; return 1 }; if (substr(src, pos, 1) != ",") return 0; pos++ }
    }
    function parse_obj() {
      if (substr(src, pos, 1) != "{") return 0; pos++; skip_ws(); if (pos <= slen && substr(src, pos, 1) == "}") { pos++; return 1 }
      while (1) { skip_ws(); if (!parse_str()) return 0; skip_ws(); if (pos > slen || substr(src, pos, 1) != ":") return 0; pos++; if (!parse_val()) return 0; skip_ws(); if (pos > slen) return 0; if (substr(src, pos, 1) == "}") { pos++; return 1 }; if (substr(src, pos, 1) != ",") return 0; pos++ }
    }
    function parse_val(ch) {
      skip_ws(); if (pos > slen) return 0; ch = substr(src, pos, 1)
      if (ch == "{") return parse_obj(); if (ch == "[") return parse_arr(); if (ch == "\"") return parse_str()
      if (substr(src, pos, 4) == "true") { pos += 4; return 1 }
      if (substr(src, pos, 5) == "false") { pos += 5; return 1 }
      if (substr(src, pos, 4) == "null") { pos += 4; return 1 }
      return parse_num()
    }
    { src = (NR > 1 ? src "\n" : "") $0 }
    END { slen = length(src); pos = 1; skip_ws(); if (pos > slen || !parse_obj()) exit 1; skip_ws(); exit (pos <= slen ? 1 : 0) }
  ' "$_ijof_file" 2>/dev/null
}

json_escape() {
  printf '%s' "$1" | awk '
    BEGIN { ORS=""; first=1 }
    { if (!first) printf "\\n"; first=0; out=""; for (i=1; i<=length($0); i++) { c=substr($0,i,1); out=out (c=="\\"?"\\\\":c=="\""?"\\\"":c=="\t"?"\\t":c=="\r"?"\\r":c=="\b"?"\\b":c=="\f"?"\\f":c) }; printf "%s", out }
  '
}

read_panel_url_canonical() {
  _rpuc_file="$1"; [ -f "$_rpuc_file" ] || return 0; _rpuc_raw=""
  if command -v jq >/dev/null 2>&1; then _rpuc_raw="$(jq -r 'if type == "object" and (.panelUrl | type) == "string" then .panelUrl else "" end' "$_rpuc_file" 2>/dev/null || true)"
  elif command -v python3 >/dev/null 2>&1; then _rpuc_raw="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1],"r",encoding="utf-8")); v=d.get("panelUrl","") if isinstance(d,dict) else ""; print(v if isinstance(v,str) else "")' "$_rpuc_file" 2>/dev/null || true)"
  else _rpuc_raw="$(awk 'match($0, /"panelUrl"[[:space:]]*:[[:space:]]*"([^"]*)"/) { s=substr($0, RSTART, RLENGTH); sub(/^"panelUrl"[[:space:]]*:[[:space:]]*"/, "", s); sub(/"$/, "", s); print s; exit }' "$_rpuc_file" 2>/dev/null || true)"; fi
  [ -n "$_rpuc_raw" ] || return 0
  printf '%s' "$_rpuc_raw" | awk '
    function norm_ipv6(raw, ip, dbl, left, right, nl, nr, lparts, rparts, total, g, i, bestS, bestL, curS, curL, out) {
      if (substr(raw, 1, 1) != "[" || substr(raw, length(raw), 1) != "]") return raw
      ip = tolower(substr(raw, 2, length(raw) - 2)); if (ip == "" || index(ip, ":::") > 0) return raw
      dbl = index(ip, "::"); total = 0
      if (dbl > 0) {
        left = substr(ip, 1, dbl - 1); right = substr(ip, dbl + 2); if (index(right, "::") > 0) return raw
        nl = (left == "" ? 0 : split(left, lparts, ":")); nr = (right == "" ? 0 : split(right, rparts, ":"))
        if (nl + nr > 7) return raw
        for (i=1; i<=nl; i++) g[++total] = lparts[i]; for (i=1; i<=8-nl-nr; i++) g[++total] = "0"; for (i=1; i<=nr; i++) g[++total] = rparts[i]
      } else { if (split(ip, g, ":") != 8) return raw }
      for (i=1; i<=8; i++) { if (g[i] !~ /^[0-9a-f][0-9a-f]?[0-9a-f]?[0-9a-f]?$/) return raw; sub(/^0+/, "", g[i]); if (g[i] == "") g[i] = "0" }
      if (g[1]=="0" && g[2]=="0" && g[3]=="0" && g[4]=="0" && g[5]=="0" && g[6]=="ffff") return raw
      bestS = 0; bestL = 1; curS = 0; curL = 0
      for (i=1; i<=8; i++) { if (g[i] == "0") { if (curL == 0) curS = i; curL++; if (curL > bestL) { bestL = curL; bestS = curS } } else curL = 0 }
      if (bestS == 0) { out = g[1]; for (i=2; i<=8; i++) out = out ":" g[i]; return "[" out "]" }
      out = ""; for (i=1; i<bestS; i++) out = (out == "" ? g[i] : out ":" g[i]); out = out "::"
      for (i=bestS+bestL; i<=8; i++) out = out (i == bestS+bestL ? "" : ":") g[i]
      return "[" out "]"
    }
    {
      s = $0; gsub(/^[[:space:]]+|[[:space:]]+$/, "", s); if (s == "") exit
      if (s !~ /^[A-Za-z][A-Za-z0-9+.-]*:\/\//) s = "http://" s
      idx = index(s, "://"); scheme = tolower(substr(s, 1, idx - 1)); rest = substr(s, idx + 3); slash = index(rest, "/")
      if (slash > 0) { hostport = substr(rest, 1, slash - 1); path = substr(rest, slash) } else { hostport = rest; path = "" }
      sub(/\/+$/, "", path); host = ""; port = ""
      if (substr(hostport, 1, 1) == "[") {
        rb = index(hostport, "]")
        if (rb > 0) { host = norm_ipv6(tolower(substr(hostport, 1, rb))); after = substr(hostport, rb + 1); if (substr(after, 1, 1) == ":") port = substr(after, 2) }
        else host = tolower(hostport)
      } else {
        colon = index(hostport, ":")
        if (colon > 0 && index(substr(hostport, colon + 1), ":") == 0) { host = tolower(substr(hostport, 1, colon - 1)); port = substr(hostport, colon + 1) }
        else host = tolower(hostport)
      }
      if ((scheme == "http" && port == "80") || (scheme == "https" && port == "443")) port = ""
      if (port != "") printf "%s://%s:%s%s", scheme, host, port, path; else printf "%s://%s%s", scheme, host, path
    }
  '
}

_mal_strip_slashes() {
  _mss_val="$1"
  while [ "${_mss_val%/}" != "$_mss_val" ] && [ "$_mss_val" != "/" ]; do _mss_val="${_mss_val%/}"; done
  printf '%s' "$_mss_val"
}

if [ -z "$EXPLICIT_STATE_DIR" ]; then
  _mal_clean_cfg="$(_mal_strip_slashes "$CONFIG_DIR")"
  case "$_mal_clean_cfg" in
    */instances/*/agent)
      _mal_slot_key="${_mal_clean_cfg%/agent}"; _mal_slot_key="${_mal_slot_key##*/}"
      case "$_mal_slot_key" in ''|*[!A-Za-z0-9_-]*) ;; *) STATE_ROOT="/var/lib/justforward-agent-${_mal_slot_key}" ;; esac ;;
  esac
fi

LEGACY_CFG="$LEGACY_CONFIG_DIR/config.json"
TARGET_CFG="$CONFIG_DIR/config.json"

if [ -f "$TARGET_CFG" ]; then
  if is_json_object_file "$TARGET_CFG"; then echo "[INFO] Current Agent configuration already exists: $TARGET_CFG"; echo "[DONE] No legacy Agent configuration migration required."; exit 0; fi
  echo "[WARN] Existing configuration at $TARGET_CFG is not valid JSON." >&2; exit 2
fi
if [ ! -f "$LEGACY_CFG" ]; then echo "[INFO] Legacy configuration does not exist: $LEGACY_CFG"; echo "[DONE] No legacy Agent configuration migration required."; exit 0; fi
if ! is_json_object_file "$LEGACY_CFG"; then echo "[WARN] Legacy configuration at $LEGACY_CFG is not valid JSON." >&2; exit 2; fi

_mal_legacy_panel="$(read_panel_url_canonical "$LEGACY_CFG")"
if [ -n "$_mal_legacy_panel" ]; then
  _mal_cfg_trimmed="$(_mal_strip_slashes "$CONFIG_DIR")"; _mal_target_norm="${_mal_cfg_trimmed}/config.json"
  case "$_mal_cfg_trimmed" in */instances/*/agent) _mal_etc_root="${_mal_cfg_trimmed%/instances/*/agent}" ;; *) _mal_etc_root="$(dirname "$_mal_cfg_trimmed")" ;; esac
  _mal_instances_dir="${JUSTFORWARD_AGENT_INSTANCES_DIR:-${_mal_etc_root}/instances}"
  _mal_primary_cfg="${_mal_etc_root}/agent/config.json"
  if [ -f "$_mal_primary_cfg" ] && [ "$_mal_primary_cfg" != "$_mal_target_norm" ]; then
    _mal_primary_panel="$(read_panel_url_canonical "$_mal_primary_cfg")"
    if [ -n "$_mal_primary_panel" ] && [ "$_mal_primary_panel" = "$_mal_legacy_panel" ]; then
      echo "[INFO] Panel ${_mal_legacy_panel} is already managed by primary slot: ${_mal_primary_cfg}"
      echo "[DONE] Skipping legacy migration to avoid duplicate Agent instance lock."; exit 0
    fi
  fi
  if [ -d "$_mal_instances_dir" ]; then
    for _mal_slot_cfg in "$_mal_instances_dir"/*/agent/config.json; do
      [ -f "$_mal_slot_cfg" ] && [ "$_mal_slot_cfg" != "$_mal_target_norm" ] || continue
      _mal_slot_panel="$(read_panel_url_canonical "$_mal_slot_cfg")"
      if [ -n "$_mal_slot_panel" ] && [ "$_mal_slot_panel" = "$_mal_legacy_panel" ]; then
        echo "[INFO] Panel ${_mal_legacy_panel} is already managed by named slot: ${_mal_slot_cfg}"
        echo "[DONE] Skipping legacy migration to avoid duplicate Agent instance lock."; exit 0
      fi
    done
  fi
fi

echo "[PENDING] Migrate legacy Agent config: $LEGACY_CFG -> $TARGET_CFG"
if [ "$APPLY" != "true" ]; then echo "[INFO] Check only: no files were changed. Re-run with --apply to migrate."; exit 0; fi

mkdir -p "$CONFIG_DIR" "$STATE_ROOT"; chmod 700 "$CONFIG_DIR"
tmp=""; marker_tmp=""
_mal_cleanup_tmp() { [ -n "${tmp:-}" ] && rm -f "$tmp" 2>/dev/null || true; [ -n "${marker_tmp:-}" ] && rm -f "$marker_tmp" 2>/dev/null || true; }
trap _mal_cleanup_tmp EXIT
trap '_mal_cleanup_tmp; exit 130' INT
trap '_mal_cleanup_tmp; exit 143' TERM HUP

tmp="$(mktemp "$CONFIG_DIR/.config.json.tmp.XXXXXX")"
if command -v jq >/dev/null 2>&1; then
  jq '.' "$LEGACY_CFG" > "$tmp" || { rm -f "$tmp"; echo "[ERROR] Failed to stage migrated configuration." >&2; exit 1; }
else
  cp "$LEGACY_CFG" "$tmp" || { rm -f "$tmp"; echo "[ERROR] Failed to stage migrated configuration." >&2; exit 1; }
fi
chmod 600 "$tmp"; mv -f -- "$tmp" "$TARGET_CFG"; tmp=""

marker="${STATE_ROOT}/${MIGRATION_ID}.json"; marker_tmp="$(mktemp "${marker}.tmp.XXXXXX")"
completed_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
if command -v jq >/dev/null 2>&1; then
  jq -n --arg migrationId "$MIGRATION_ID" --arg completedAt "$completed_at" --arg source "$LEGACY_CFG" --arg target "$TARGET_CFG" \
    '{migrationId: $migrationId, completedAt: $completedAt, source: $source, target: $target}' > "$marker_tmp"
else
  printf '{"migrationId":"%s","completedAt":"%s","source":"%s","target":"%s"}\n' \
    "$(json_escape "$MIGRATION_ID")" "$(json_escape "$completed_at")" "$(json_escape "$LEGACY_CFG")" "$(json_escape "$TARGET_CFG")" > "$marker_tmp"
fi
chmod 644 "$marker_tmp"; mv -f -- "$marker_tmp" "$marker"; marker_tmp=""
if command -v restorecon >/dev/null 2>&1; then restorecon -RF "$CONFIG_DIR" "$STATE_ROOT" 2>/dev/null || true; fi
echo "[DONE] Legacy Agent configuration migrated to $TARGET_CFG."
