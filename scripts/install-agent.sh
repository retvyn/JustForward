#!/bin/sh
# JustForward Agent standalone installer (POSIX /bin/sh; optional GitHub accelerator with direct fallback)

if [ -f /etc/alpine-release ] && command -v apk >/dev/null 2>&1; then
  _jf_sk=0; for _jf_a in "$@"; do case "$_jf_a" in -h|--help|help) _jf_sk=1; break ;; esac; done
  if [ "$_jf_sk" = 0 ] && { ! command -v curl >/dev/null 2>&1 || ! command -v jq >/dev/null 2>&1; }; then
    _jf_su=""; [ "$(id -u)" -ne 0 ] && { command -v sudo >/dev/null 2>&1 && _jf_su=sudo || { command -v doas >/dev/null 2>&1 && _jf_su=doas; }; }
    if [ "$(id -u)" -eq 0 ] || [ -n "$_jf_su" ]; then $_jf_su apk add --no-cache bash curl ca-certificates jq >/dev/null 2>&1 || true; fi
  fi
fi

set -eu
if [ -n "${BASH_VERSION:-}" ]; then set -o pipefail; fi

# --- BEGIN JUSTFORWARD PANEL DEFAULTS ---
PANEL_URL_DEFAULT="${PANEL_URL_DEFAULT:-}"
TOKEN_DEFAULT="${TOKEN_DEFAULT:-}"
RELEASE_VERSION="${JUSTFORWARD_AGENT_RELEASE_VERSION:-}"
FALLBACK_RELEASE_VERSION="${FALLBACK_RELEASE_VERSION:-}"
GITHUB_ACCELERATOR_DEFAULT_ENABLED="${GITHUB_ACCELERATOR_DEFAULT_ENABLED:-false}"
GITHUB_ACCELERATOR_DEFAULT_URL="${GITHUB_ACCELERATOR_DEFAULT_URL:-}"
RUNTIME_VERSION="${JUSTFORWARD_RUNTIME_VERSION:-3.3.3-justforward.7}"
REALM_VERSION="${JUSTFORWARD_REALM_VERSION:-2.9.6-justforward.4}"
# --- END JUSTFORWARD PANEL DEFAULTS ---

PANEL_URL_ENV_EXPLICIT="false"; [ "${PANEL_URL+x}" = "x" ] && [ -n "${PANEL_URL:-}" ] && PANEL_URL_ENV_EXPLICIT="true"
PROXY_ENV_EXPLICIT="false"; [ "${JUSTFORWARD_AGENT_PROXY+x}" = "x" ] && PROXY_ENV_EXPLICIT="true"
PANEL_URL="${PANEL_URL:-${PANEL_URL_DEFAULT:-}}"; AGENT_TOKEN="${AGENT_TOKEN:-${TOKEN_DEFAULT:-}}"
DEFAULT_GITHUB_REPO="https://github.com/retvyn/JustForward"; GITHUB_REPO="${JUSTFORWARD_GITHUB_REPO:-$DEFAULT_GITHUB_REPO}"
GITHUB_ACCELERATOR_ENABLED="${GITHUB_ACCELERATOR_ENABLED:-${GITHUB_ACCELERATOR_DEFAULT_ENABLED:-false}}"
GITHUB_ACCELERATOR_URL="${GITHUB_ACCELERATOR_URL:-${GITHUB_ACCELERATOR_DEFAULT_URL:-}}"
JUSTFORWARD_REALM_VERSION="${JUSTFORWARD_REALM_VERSION:-${REALM_VERSION:-2.9.6-justforward.4}}"; JUSTFORWARD_REALM_SHA256="${JUSTFORWARD_REALM_SHA256:-}"
JUSTFORWARD_AGENT_PROXY="${JUSTFORWARD_AGENT_PROXY:-}"
PRIMARY_SERVICE_NAME="${SERVICE_NAME:-justforward-agent}"; PRIMARY_GO_AGENT_BIN="${GO_AGENT_BIN:-/usr/local/bin/justforward-agent}"
PRIMARY_RUNTIME_BIN="${RUNTIME_BIN:-/usr/local/bin/justforward-runtime}"; PRIMARY_DATAPLANE_BIN="${DATAPLANE_BIN:-/usr/local/bin/justforward-dataplane}"
PRIMARY_CONFIG_DIR="${CONFIG_DIR:-/etc/justforward/agent}"; PRIMARY_LEGACY_CONFIG_DIR="${LEGACY_CONFIG_DIR:-/etc/justforward-agent}"
PRIMARY_RUNTIME_CONFIG_DIR="${RUNTIME_CONFIG_DIR:-/etc/justforward/runtime}"; PRIMARY_REALM_CONFIG_DIR="${REALM_CONFIG_DIR:-/etc/justforward/realm}"
PRIMARY_AGENT_RUN_DIR="${AGENT_RUN_DIR:-/run/justforward-agent}"; PRIMARY_LOG_DIR="${LOG_DIR:-/var/log/justforward-agent}"
PRIMARY_STATE_DIR="${STATE_DIR:-/var/lib/justforward-agent}"; PRIMARY_PID_FILE="${PID_FILE:-/run/justforward-agent.pid}"
JF_ETC_ROOT="${JUSTFORWARD_ETC_ROOT:-$(dirname "$PRIMARY_CONFIG_DIR")}"; JF_INSTANCES_DIR="${JUSTFORWARD_INSTANCES_DIR:-${JF_ETC_ROOT}/instances}"
JF_LIB_BIN_ROOT="${JUSTFORWARD_LIB_BIN_ROOT:-/usr/local/lib/justforward}"; JF_VAR_LIB_ROOT="${JUSTFORWARD_VAR_LIB_ROOT:-$(dirname "$PRIMARY_STATE_DIR")}"
JF_VAR_LOG_ROOT="${JUSTFORWARD_VAR_LOG_ROOT:-$(dirname "$PRIMARY_LOG_DIR")}"; JF_RUN_ROOT="${JUSTFORWARD_RUN_ROOT:-$(dirname "$PRIMARY_AGENT_RUN_DIR")}"
ACTIVE_SLOT_ID="primary"; ACTIVE_SLOT_KEY=""; TARGET_SLOT_ID=""; ALL_INSTANCES="false"; INSTALLER_LOCK_DIR="${JUSTFORWARD_INSTALLER_LOCK_DIR:-}"; INSTALLER_LOCK_HELD="false"
INITIAL_ARGC="$#"; TTY_IN="${JUSTFORWARD_TTY_IN:-/dev/tty}"; TTY_OUT="${JUSTFORWARD_TTY_OUT:-/dev/tty}"; TTY_FDS_OPEN="false"; MENU_EOF="false"; ACTION=""; TOOL_TARGET=""
PANEL_URL_EXPLICIT="${PANEL_URL_ENV_EXPLICIT:-false}"; TOKEN_EXPLICIT="false"; PROXY_EXPLICIT="${PROXY_ENV_EXPLICIT:-false}"; NO_SERVICE="false"; SHA256_CACHE_DIR=""; GITHUB_DIRECT_PREFERENCE=""

activate_slot() {
  _as_s="${1:-primary}"
  if [ "$_as_s" = "primary" ] || [ -z "$_as_s" ]; then
    ACTIVE_SLOT_ID="primary"; ACTIVE_SLOT_KEY=""; SERVICE_NAME="$PRIMARY_SERVICE_NAME"; GO_AGENT_BIN="$PRIMARY_GO_AGENT_BIN"; RUNTIME_BIN="$PRIMARY_RUNTIME_BIN"; DATAPLANE_BIN="$PRIMARY_DATAPLANE_BIN"
    CONFIG_DIR="$PRIMARY_CONFIG_DIR"; LEGACY_CONFIG_DIR="$PRIMARY_LEGACY_CONFIG_DIR"; RUNTIME_CONFIG_DIR="$PRIMARY_RUNTIME_CONFIG_DIR"; REALM_CONFIG_DIR="$PRIMARY_REALM_CONFIG_DIR"
    AGENT_RUN_DIR="$PRIMARY_AGENT_RUN_DIR"; LOG_DIR="$PRIMARY_LOG_DIR"; STATE_DIR="$PRIMARY_STATE_DIR"; PID_FILE="$PRIMARY_PID_FILE"
  else
    ACTIVE_SLOT_ID="$_as_s"; ACTIVE_SLOT_KEY="$_as_s"; SERVICE_NAME="justforward-agent-${_as_s}"; GO_AGENT_BIN="${JF_LIB_BIN_ROOT}/${_as_s}/justforward-agent"
    RUNTIME_BIN="${JF_LIB_BIN_ROOT}/${_as_s}/justforward-runtime"; DATAPLANE_BIN="${JF_LIB_BIN_ROOT}/${_as_s}/justforward-dataplane"
    CONFIG_DIR="${JF_INSTANCES_DIR}/${_as_s}/agent"; LEGACY_CONFIG_DIR="${JF_INSTANCES_DIR}/${_as_s}/legacy-unused"; RUNTIME_CONFIG_DIR="${JF_INSTANCES_DIR}/${_as_s}/runtime"; REALM_CONFIG_DIR="${JF_INSTANCES_DIR}/${_as_s}/realm"
    AGENT_RUN_DIR="${JF_RUN_ROOT}/justforward-agent-${_as_s}"; LOG_DIR="${JF_VAR_LOG_ROOT}/justforward-agent-${_as_s}"; STATE_DIR="${JF_VAR_LIB_ROOT}/justforward-agent-${_as_s}"; PID_FILE="${JF_RUN_ROOT}/justforward-agent-${_as_s}.pid"
  fi
}
activate_slot primary

cleanup_tmp() {
  [ -n "${SHA256_CACHE_DIR:-}" ] && rm -rf "$SHA256_CACHE_DIR" 2>/dev/null || true
  if [ "${INSTALLER_LOCK_HELD:-false}" = "true" ] && [ -n "${INSTALLER_LOCK_DIR:-}" ]; then
    _ct_o="$(tr -d '[:space:]' < "$INSTALLER_LOCK_DIR/pid" 2>/dev/null || true)"; [ -z "$_ct_o" ] || [ "$_ct_o" = "$$" ] && rm -rf "$INSTALLER_LOCK_DIR" 2>/dev/null || true; INSTALLER_LOCK_HELD="false"
  fi
}
trap cleanup_tmp EXIT; trap 'cleanup_tmp; exit 130' INT; trap 'cleanup_tmp; exit 143' TERM HUP

is_enabled_value() { case "${1:-}" in 1|true|TRUE|yes|YES|y|Y|on|ON) return 0 ;; *) return 1 ;; esac; }
trim_slashes() { _ts_v="${1:-}"; while [ "${_ts_v%/}" != "$_ts_v" ]; do _ts_v="${_ts_v%/}"; done; printf '%s' "$_ts_v"; }
am_trim() { _at_v="${1:-}"; while :; do case "$_at_v" in [[:space:]]*) _at_v="${_at_v#?}" ;; *) break ;; esac; done; while :; do case "$_at_v" in *[[:space:]]) _at_v="${_at_v%?}" ;; *) break ;; esac; done; printf '%s' "$_at_v"; }
clamp_pos_int() { case "${1:-}" in ''|*[!0-9]*) printf '%s' "$2" ;; *) [ "$1" -ge "${3:-1}" ] && printf '%s' "$1" || printf '%s' "$2" ;; esac; }
is_valid_port() { case "${1:-}" in ''|*[!0-9]*) return 1 ;; esac; [ "${#1}" -le 5 ] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }
find_sbin_cmd() { command -v "$1" 2>/dev/null || { [ -x "/sbin/$1" ] && printf '/sbin/%s' "$1"; } || { [ -x "/usr/sbin/$1" ] && printf '/usr/sbin/%s' "$1"; } || true; }
require_root() { [ "${JUSTFORWARD_ASSUME_ROOT:-}" = "1" ] || [ "$(id -u)" = "0" ] || { echo "[错误] 请使用 root 权限运行" >&2; exit 1; }; }
detect_arch() { case "$(uname -m 2>/dev/null || true)" in x86_64|amd64) printf 'amd64' ;; aarch64|arm64) printf 'arm64' ;; *) return 1 ;; esac; }
release_asset_url() { printf '%s/releases/download/%s/%s' "$(trim_slashes "${GITHUB_REPO:-$DEFAULT_GITHUB_REPO}")" "$1" "$2"; }
is_valid_release_version() { _iv_v="${1#[vV]}"; [ -n "$_iv_v" ] && [ "$_iv_v" != "0.0.0-dev" ] && printf '%s' "$_iv_v" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' >/dev/null && case "$_iv_v" in *..*) return 1 ;; *) return 0 ;; esac; }
is_valid_sha256_hex() { case "${1:-}" in *[!0-9a-fA-F]*|'') return 1 ;; esac; [ "${#1}" -eq 64 ]; }
github_url() {
  if is_enabled_value "${GITHUB_ACCELERATOR_ENABLED:-false}" && [ -n "${GITHUB_ACCELERATOR_URL:-}" ]; then
    _gu_a="$(trim_slashes "$GITHUB_ACCELERATOR_URL")"; _gu_rp="$(trim_slashes "${GITHUB_REPO:-$DEFAULT_GITHUB_REPO}")"
    case "$1" in "${_gu_a}"|"${_gu_a}"/*) printf '%s' "$1" ;; "${_gu_rp}"/*|http://github.com/*|https://github.com/*|http://*.github.com/*|https://*.github.com/*|http://githubusercontent.com/*|https://githubusercontent.com/*|http://*.githubusercontent.com/*|https://*.githubusercontent.com/*) printf '%s/%s' "$_gu_a" "$1" ;; *) printf '%s' "$1" ;; esac
  else printf '%s' "$1"; fi
}
am_is_valid_http_url() {
  case "${1:-}" in http://*|https://*) ;; *) return 1 ;; esac; _vu_r="${1#*://}"; [ -n "$_vu_r" ] || return 1
  case "$_vu_r" in /*|*[[:space:]]*|*"?"*|*"#"*|*"\""*|*"'"*|*"\`"*|*"\$"*|*"\\"*) return 1 ;; esac; _vu_a="${_vu_r%%/*}"; [ -n "$_vu_a" ] || return 1
  case "$_vu_a" in
    *@*) return 1 ;;
    \[*\]|\[*\]:*) _vu_h="${_vu_a%%\]*}"; [ -n "${_vu_h#\[}" ] || return 1; _vu_t="${_vu_a#*\]}"; [ -z "$_vu_t" ] || { case "$_vu_t" in :*) is_valid_port "${_vu_t#:}" || return 1 ;; *) return 1 ;; esac; } ;;
    \[*) return 1 ;;
    *:*) _vu_h="${_vu_a%:*}"; [ -n "$_vu_h" ] || return 1; case "$_vu_h" in *:*) return 1 ;; esac; is_valid_port "${_vu_a##*:}" || return 1 ;;
  esac
}
is_valid_accel_url() { am_is_valid_http_url "${1:-}" && case "$(printf '%s' "${1#*://}" | tr '[:upper:]' '[:lower:]')" in */http://*|*/https://*|*/http:/*|*/https:/*) return 1 ;; *) return 0 ;; esac; }
validate_proxy_url() {
  _vp_v="${1:-}"; [ -n "$_vp_v" ] || { printf ''; return 0; }
  _vp_nl="$(printf '\n_')"; _vp_nl="${_vp_nl%_}"; _vp_cr="$(printf '\r')"; _vp_tb="$(printf '\t')"
  case "$_vp_v" in http://*|https://*|socks5://*|socks5h://*) ;; *) echo '[ERROR] Unsupported proxy scheme.' >&2; return 1 ;; esac
  case "$_vp_v" in *"$_vp_nl"*|*"$_vp_cr"*|*"$_vp_tb"*|*' '*|*'?'*|*'#'*) echo '[ERROR] Invalid proxy URL.' >&2; return 1 ;; esac
  _vp_a="${_vp_v#*://}"; _vp_ep="${_vp_a##*@}"; _vp_p="${_vp_ep##*:}"; case "$_vp_a" in */*|'') return 1 ;; esac
  is_valid_port "$_vp_p" && [ "$_vp_ep" != "$_vp_p" ] && [ -n "${_vp_ep%:*}" ] || return 1
  case "$_vp_v" in socks5://*) _vp_v="socks5h://${_vp_v#socks5://}" ;; esac; printf '%s' "$_vp_v"
}
export_proxy_env() {
  JUSTFORWARD_AGENT_PROXY="$1"; unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY no_proxy NO_PROXY
  case "$JUSTFORWARD_AGENT_PROXY" in
    socks5://*|socks5h://*) export JUSTFORWARD_AGENT_PROXY all_proxy="$JUSTFORWARD_AGENT_PROXY" ALL_PROXY="$JUSTFORWARD_AGENT_PROXY" no_proxy="" NO_PROXY="" ;;
    *) export JUSTFORWARD_AGENT_PROXY http_proxy="$JUSTFORWARD_AGENT_PROXY" https_proxy="$JUSTFORWARD_AGENT_PROXY" all_proxy="$JUSTFORWARD_AGENT_PROXY" HTTP_PROXY="$JUSTFORWARD_AGENT_PROXY" HTTPS_PROXY="$JUSTFORWARD_AGENT_PROXY" ALL_PROXY="$JUSTFORWARD_AGENT_PROXY" no_proxy="" NO_PROXY="" ;;
  esac
}

http_req() {
  _hr_op="$1"; _hr_u="$2"; _hr_ct="$(clamp_pos_int "${JUSTFORWARD_CURL_CONNECT_TIMEOUT:-15}" 15)"
  _hr_wg() { case "${JUSTFORWARD_AGENT_PROXY:-}" in socks*) ( unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY; wget "$@" ) ;; *) wget "$@" ;; esac; }
  case "$_hr_op" in
    get)
      _hr_ac="${3:-}"; _hr_m="$(clamp_pos_int "${4:-${JUSTFORWARD_CURL_META_MAX_TIME:-20}}" 20)"; [ "$_hr_ct" -gt "$_hr_m" ] && _hr_ct="$_hr_m"
      if command -v curl >/dev/null 2>&1; then _hr_rt=2; [ "$_hr_m" -le 6 ] && _hr_rt=0; if [ -n "$_hr_ac" ]; then curl -fsSL --retry "$_hr_rt" --connect-timeout "$_hr_ct" --max-time "$_hr_m" -H "Accept: $_hr_ac" "$_hr_u" 2>/dev/null; else curl -fsSL --retry "$_hr_rt" --connect-timeout "$_hr_ct" --max-time "$_hr_m" "$_hr_u" 2>/dev/null; fi
      elif command -v wget >/dev/null 2>&1; then { [ -n "$_hr_ac" ] && _hr_wg -q -T "$_hr_ct" --header="Accept: $_hr_ac" -O - "$_hr_u" 2>/dev/null; } || _hr_wg -q -T "$_hr_ct" -O - "$_hr_u" 2>/dev/null; else return 1; fi ;;
    url)
      _hr_m="$(clamp_pos_int "${3:-${JUSTFORWARD_CURL_META_MAX_TIME:-20}}" 20)"; [ "$_hr_ct" -gt "$_hr_m" ] && _hr_ct="$_hr_m"
      if command -v curl >/dev/null 2>&1; then curl -fsSLI --connect-timeout "$_hr_ct" --max-time "$_hr_m" -o /dev/null -w '%{url_effective}' "$_hr_u" 2>/dev/null || true
      elif command -v wget >/dev/null 2>&1; then _hr_h="$(_hr_wg -S --spider -T "$_hr_ct" "$_hr_u" 2>&1 || true)"; case "$_hr_h" in *[Ll]ocation:*) ;; *) _hr_h="$(_hr_wg -q -S -T "$_hr_ct" -O /dev/null "$_hr_u" 2>&1 || true)" ;; esac; printf '%s\n' "$_hr_h" | sed -nE 's/^[[:space:]]*[Ll]ocation:[[:space:]]*([^[:space:]]+).*/\1/p' | tail -n 1 || true; else return 1; fi ;;
    dl)
      _hr_d="$3"; _hr_sl="${4:-${JUSTFORWARD_CURL_LOW_SPEED_LIMIT:-1024}}"; _hr_st="${5:-${JUSTFORWARD_CURL_LOW_SPEED_TIME:-${JUSTFORWARD_CURL_ASSET_LOW_SPEED_TIME:-20}}}"; _hr_m="${6:-}"
      [ -n "$_hr_m" ] && { _hr_m="$(clamp_pos_int "$_hr_m" "")"; [ -n "$_hr_m" ] && [ "$_hr_ct" -gt "$_hr_m" ] && _hr_ct="$_hr_m"; }
      if command -v curl >/dev/null 2>&1; then if [ -n "$_hr_m" ]; then curl -fsSL --connect-timeout "$_hr_ct" --max-time "$_hr_m" --speed-limit "$_hr_sl" --speed-time "$_hr_st" "$_hr_u" -o "$_hr_d" 2>/dev/null; else curl -fsSL --connect-timeout "$_hr_ct" --speed-limit "$_hr_sl" --speed-time "$_hr_st" "$_hr_u" -o "$_hr_d" 2>/dev/null; fi
      elif command -v wget >/dev/null 2>&1; then case "${JUSTFORWARD_AGENT_PROXY:-}" in socks*) echo "[警告] wget 不支持 SOCKS 代理，正在尝试直连或请先安装 curl" >&2 ;; esac; _hr_wg -q -T "$_hr_ct" -O "$_hr_d" "$_hr_u" 2>/dev/null; else return 1; fi ;;
  esac
}

ensure_release_version() {
  if [ -n "$RELEASE_VERSION" ]; then is_valid_release_version "$RELEASE_VERSION" || { echo "[错误] 无效的 Release 版本号: ${RELEASE_VERSION}" >&2; return 1; }; RELEASE_VERSION="${RELEASE_VERSION#[vV]}"; return 0; fi
  _pt() {
    if [ "$1" = api ]; then
      http_req get "$2" "application/vnd.github+json" "${3:-}" | {
        if command -v jq >/dev/null 2>&1; then jq -r 'if type=="array" then .[]|select(type=="object" and .draft!=true)|.tag_name//empty elif type=="object" and .draft!=true then .tag_name//empty else empty end' 2>/dev/null || true
        elif command -v python3 >/dev/null 2>&1; then python3 -c 'import json,sys; d=json.load(sys.stdin); [print(x["tag_name"]) for x in (d if isinstance(d,list) else [d] if isinstance(d,dict) else []) if isinstance(x,dict) and x.get("draft") is not True and isinstance(x.get("tag_name"),str)]' 2>/dev/null || true
        else grep -oE '"tag_name"[[:space:]]*:[[:space:]]*"[^"]+"' 2>/dev/null | sed -E 's/.*"([^"]+)"$/\1/' || true; fi
      } | while IFS= read -r _c; do is_valid_release_version "$_c" && { printf '%s' "${_c#[vV]}"; break; }; done || true
    else
      _e="$(http_req url "$2" "${3:-}" || true)"; case "$_e" in */releases/tag/*) _t="$(printf '%s' "${_e##*/releases/tag/}" | sed -E 's/[?#\/].*$//')"; is_valid_release_version "$_t" && { printf '%s' "${_t#[vV]}"; return 0; } ;; esac
      _h="$(http_req get "$2" "text/html,application/xhtml+xml" "${3:-}" || true)"; [ -n "$_h" ] && { _t="$(printf '%s\n' "$_h" | sed -nE 's/.*\/releases\/tag\/(v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?).*/\1/p' | head -n 1 || true)"; is_valid_release_version "$_t" && printf '%s' "${_t#[vV]}"; }
    fi
  }
  _rl_rp="$(trim_slashes "$GITHUB_REPO")"; _rl_sl="${_rl_rp%.git}"
  case "$_rl_sl" in https://github.com/*) _rl_sl="${_rl_sl#https://github.com/}" ;; http://github.com/*) _rl_sl="${_rl_sl#http://github.com/}" ;; */*) ;; *) _rl_sl="retvyn/JustForward" ;; esac
  _rl_api="${JUSTFORWARD_GITHUB_API_URL:-https://api.github.com/repos/${_rl_sl}/releases/latest}"; _rl_lat="${JUSTFORWARD_GITHUB_LATEST_URL:-${_rl_rp}/releases/latest}"
  _rl_s1=""; if [ -z "${JUSTFORWARD_GITHUB_API_URL:-}" ] || [ -n "${JUSTFORWARD_GITHUB_LATEST_URL:-}" ]; then _rl_s1="redir|1|${_rl_lat}"; fi
  _rl_s3=""; case "$_rl_api" in */releases/latest) _rl_s3="api|0|${_rl_api%/latest}?per_page=15" ;; *) [ -z "${JUSTFORWARD_GITHUB_API_URL:-}" ] && _rl_s3="api|0|https://api.github.com/repos/${_rl_sl}/releases?per_page=15" ;; esac
  _rl_w=0; _rl_dm="${JUSTFORWARD_CURL_DIRECT_META_MAX_TIME:-5}"; _rl_pa=0; if is_enabled_value "${JUSTFORWARD_FORCE_GITHUB_ACCELERATOR:-false}" || [ "${GITHUB_DIRECT_PREFERENCE:-}" = "accel" ]; then _rl_pa=1; fi
  for _rl_sp in "$_rl_s1" "api|1|${_rl_api}" "$_rl_s3"; do
    [ -n "$_rl_sp" ] || continue; _rl_k="${_rl_sp%%|*}"; _rl_r="${_rl_sp#*|}"; _rl_wf="${_rl_r%%|*}"; _rl_u="${_rl_r#*|}"; _rl_au="$(github_url "$_rl_u")"
    if [ "$_rl_au" != "$_rl_u" ] && [ "$_rl_pa" = 0 ]; then _rl_t="$(_pt "$_rl_k" "$_rl_u" "$_rl_dm")"; is_valid_release_version "$_rl_t" && { RELEASE_VERSION="${_rl_t#[vV]}"; return 0; }; _rl_pa=1; fi
    if [ "$_rl_au" != "$_rl_u" ]; then _rl_t="$(_pt "$_rl_k" "$_rl_au")"; is_valid_release_version "$_rl_t" && { RELEASE_VERSION="${_rl_t#[vV]}"; return 0; }; [ "$_rl_wf" = 1 ] && [ "$_rl_w" = 0 ] && { echo "[警告] GitHub 加速通道获取最新版本失败，回退到直连 GitHub" >&2; _rl_w=1; }; fi
    _rl_t="$(_pt "$_rl_k" "$_rl_u")"; is_valid_release_version "$_rl_t" && { RELEASE_VERSION="${_rl_t#[vV]}"; return 0; }
  done
  echo "[错误] 无法从 GitHub Releases 自动解析最新版本，请使用 --version 指定版本、配置 --github-accelerator 或检查网络" >&2; return 1
}

read_json_string_field() {
  [ -f "$1" ] || return 1
  if command -v jq >/dev/null 2>&1; then jq -er "if type==\"object\" and (.$2==null or (.$2|type==\"string\")) then (.$2//\"\") else error(\"invalid\") end" "$1" 2>/dev/null
  elif command -v python3 >/dev/null 2>&1; then python3 -c 'import json,sys; d=json.load(open(sys.argv[1],encoding="utf-8")); v="" if isinstance(d,dict) and d.get(sys.argv[2]) is None else (d.get(sys.argv[2]) if isinstance(d,dict) else None); sys.exit(1) if not isinstance(d,dict) or not isinstance(v,str) else sys.stdout.write(v)' "$1" "$2" 2>/dev/null
  else LC_ALL=C awk -v k="$2" '{b=b$0"\n"}END{if(b!~/^[[:space:]]*\{.*\}[[:space:]]*$/)exit 1;if(match(b,"\""k"\"[[:space:]]*:[[:space:]]*null"))exit 0;if(!match(b,"\""k"\"[[:space:]]*:[[:space:]]*\"([^\"]|\\\\.)*\""))exit 0;s=substr(b,RSTART,RLENGTH);sub("^[^\"]*\"[^\"]*\"[[:space:]]*:[[:space:]]*\"","",s);sub("\"$","",s);gsub(/\\"/,"\"",s);gsub(/\\\\/,"\\",s);printf"%s",s}' "$1" 2>/dev/null; fi
}
write_agent_config_json() {
  mkdir -p "$(dirname "$1")"; _wc_t="$(umask 077; mktemp "$(dirname "$1")/.config.json.tmp.XXXXXX")" || return 1
  if command -v jq >/dev/null 2>&1; then (umask 077; jq -n --arg panelUrl "$2" --arg token "$3" --arg proxy "$4" '{panelUrl:$panelUrl,token:$token,interval:30,proxyUrl:$proxy}' > "$_wc_t") || { rm -f "$_wc_t"; return 1; }
  else _wc_e() { printf '%s' "$1" | awk 'BEGIN{ORS="";f=1}{if(!f)printf"\\n";f=0;o="";for(i=1;i<=length($0);i++){c=substr($0,i,1);o=o (c=="\\"?"\\\\":c=="\""?"\\\"":c=="\t"?"\\t":c=="\r"?"\\r":c=="\b"?"\\b":c=="\f"?"\\f":c)};printf"%s",o}'; }; (umask 077; printf '{"panelUrl":"%s","token":"%s","interval":30,"proxyUrl":"%s"}\n' "$(_wc_e "$2")" "$(_wc_e "$3")" "$(_wc_e "$4")" > "$_wc_t") || { rm -f "$_wc_t"; return 1; }; fi
  chmod 600 "$_wc_t" 2>/dev/null || true; mv -f "$_wc_t" "$1" || { rm -f "$_wc_t"; return 1; }
}
read_existing_config() {
  EXISTING_PANEL_URL=""; EXISTING_TOKEN=""; _rc_f=""; [ -f "$CONFIG_DIR/config.json" ] && _rc_f="$CONFIG_DIR/config.json" || { [ -f "$LEGACY_CONFIG_DIR/config.json" ] && _rc_f="$LEGACY_CONFIG_DIR/config.json"; }
  [ -n "$_rc_f" ] || return 0
  EXISTING_PANEL_URL="$(read_json_string_field "$_rc_f" "panelUrl")" || { echo "[ERROR] Invalid Agent configuration: $_rc_f" >&2; return 1; }
  EXISTING_TOKEN="$(read_json_string_field "$_rc_f" "token")" || { echo "[ERROR] Invalid Agent configuration: $_rc_f" >&2; return 1; }
}
configure_proxy_env() {
  case "${ACTION:-}" in menu|uninstall|remove|delete|help) return 0 ;; esac
  if [ "$PROXY_EXPLICIT" = "false" ]; then
    JUSTFORWARD_AGENT_PROXY=""
    if [ "${1:-}" != "--startup" ]; then for _cp_f in "$CONFIG_DIR/config.json" "$LEGACY_CONFIG_DIR/config.json"; do [ -f "$_cp_f" ] && { JUSTFORWARD_AGENT_PROXY="$(read_json_string_field "$_cp_f" "proxyUrl")" || { echo '[ERROR] Invalid Agent proxy configuration.' >&2; return 1; }; break; }; done; fi
  fi
  JUSTFORWARD_AGENT_PROXY="$(validate_proxy_url "${JUSTFORWARD_AGENT_PROXY:-}")" || return 1; export_proxy_env "$JUSTFORWARD_AGENT_PROXY"
}
tty_available() {
  [ "${JUSTFORWARD_NON_INTERACTIVE:-false}" != "true" ] || return 1; _ta_i="${TTY_IN:-${JUSTFORWARD_TTY_IN:-/dev/tty}}"; _ta_o="${TTY_OUT:-${JUSTFORWARD_TTY_OUT:-/dev/tty}}"
  [ "${JUSTFORWARD_FORCE_TTY:-false}" = "true" ] && [ -r "$_ta_i" ] && return 0; [ -r "$_ta_i" ] && [ -w "$_ta_o" ] || return 1
  if [ "$_ta_i" = "/dev/tty" ] || [ "$_ta_o" = "/dev/tty" ]; then ( : < "$_ta_i" && : >> "$_ta_o" ) 2>/dev/null || return 1; fi
}

configure_options_and_proxy() {
  _co_argc="${INITIAL_ARGC:-$#}"; _co_px="${JUSTFORWARD_AGENT_PROXY:-}"; [ "${PROXY_ENV_EXPLICIT:-false}" = "true" ] && PROXY_EXPLICIT="true"
  ACTION=""; AGENT_TOKEN="${AGENT_TOKEN:-${TOKEN_DEFAULT:-}}"; TOOL_TARGET=""; ALL_INSTANCES="false"
  while [ "$#" -gt 0 ]; do
    case "$1" in
      install|upgrade|update|uninstall|remove|delete|install-tool) [ -z "$ACTION" ] || return 1; ACTION="$1"; shift ;;
      menu|interactive|--menu|-i) [ -z "$ACTION" ] || return 1; ACTION="menu"; shift ;;
      --uninstall|-u) [ -z "$ACTION" ] || return 1; ACTION="uninstall"; shift ;;
      --upgrade) [ -z "$ACTION" ] || return 1; ACTION="upgrade"; shift ;;
      --all) ALL_INSTANCES="true"; shift ;;
      --install-tool) [ -z "$ACTION" ] && [ "$#" -ge 2 ] && [ -n "$2" ] || return 1; ACTION="install-tool"; TOOL_TARGET="$2"; shift 2 ;;
      --panel|-p|--panel-url|--panel=*|--panel-url=*) case "$1" in *=*) PANEL_URL="${1#*=}"; shift ;; *) [ "$#" -ge 2 ] || return 1; PANEL_URL="$2"; shift 2 ;; esac; [ -n "$PANEL_URL" ] || return 1; PANEL_URL_EXPLICIT="true" ;;
      --token|-t|--token=*) case "$1" in *=*) AGENT_TOKEN="${1#*=}"; shift ;; *) [ "$#" -ge 2 ] && [ -n "$2" ] || return 1; AGENT_TOKEN="$2"; shift 2 ;; esac; TOKEN_EXPLICIT="true" ;;
      --version|--version=*) case "$1" in *=*) RELEASE_VERSION="${1#*=}"; shift ;; *) [ "$#" -ge 2 ] || return 1; RELEASE_VERSION="$2"; shift 2 ;; esac; [ -n "$RELEASE_VERSION" ] || return 1 ;;
      --github-accelerator|--github-accelerator=*) case "$1" in *=*) GITHUB_ACCELERATOR_URL="${1#*=}"; shift ;; *) [ "$#" -ge 2 ] && [ -n "$2" ] || return 1; GITHUB_ACCELERATOR_URL="$2"; shift 2 ;; esac; GITHUB_ACCELERATOR_ENABLED="true" ;;
      --no-github-accelerator) GITHUB_ACCELERATOR_URL=""; GITHUB_ACCELERATOR_ENABLED="false"; shift ;;
      --proxy|--proxy=*) case "$1" in *=*) _co_px="${1#*=}"; shift ;; *) [ "$#" -ge 2 ] && [ -n "$2" ] || return 1; _co_px="$2"; shift 2 ;; esac; PROXY_EXPLICIT="true" ;;
      --no-proxy) _co_px=""; PROXY_EXPLICIT="true"; shift ;;
      --no-service) NO_SERVICE="true"; shift ;;
      -h|--help|help) ACTION="help"; shift ;;
      --*) echo "[ERROR] Unknown option: $1" >&2; return 1 ;;
      *) if [ "$ACTION" = "install-tool" ] && [ -z "$TOOL_TARGET" ]; then TOOL_TARGET="$1"; elif [ "$TOKEN_EXPLICIT" != "true" ] && { [ -z "$ACTION" ] || [ "$ACTION" = "install" ]; } && { [ -z "$AGENT_TOKEN" ] || [ "$AGENT_TOKEN" = "${TOKEN_DEFAULT:-}" ]; }; then AGENT_TOKEN="$1"; TOKEN_EXPLICIT="true"; else return 1; fi; shift ;;
    esac
  done
  PANEL_URL="$(trim_slashes "${PANEL_URL:-}")"; GITHUB_REPO="$(trim_slashes "${GITHUB_REPO:-}")"; GITHUB_ACCELERATOR_URL="$(trim_slashes "${GITHUB_ACCELERATOR_URL:-}")"
  if is_enabled_value "${GITHUB_ACCELERATOR_ENABLED:-false}" && [ -n "$GITHUB_ACCELERATOR_URL" ]; then is_valid_accel_url "$GITHUB_ACCELERATOR_URL" || { echo "[ERROR] Invalid GitHub accelerator URL: $GITHUB_ACCELERATOR_URL" >&2; return 1; }; fi
  [ -n "$ACTION" ] || { [ -n "$AGENT_TOKEN" ] && ACTION="install" || { [ "$_co_argc" -eq 0 ] && tty_available && ACTION="menu" || ACTION="help"; }; }
  if [ "$ALL_INSTANCES" = "true" ]; then
    case "$ACTION" in upgrade|update|uninstall|remove|delete) ;; *) echo "[ERROR] --all is only supported with --upgrade or --uninstall." >&2; return 1 ;; esac
    [ "$PANEL_URL_EXPLICIT" != "true" ] && [ "$TOKEN_EXPLICIT" != "true" ] || { echo "[ERROR] --all cannot be combined with --panel or --token." >&2; return 1; }
  fi
  [ "$PROXY_EXPLICIT" = "true" ] && JUSTFORWARD_AGENT_PROXY="$_co_px"; configure_proxy_env --startup
}
show_help() { printf '%s\n' 'JustForward Agent 安装与管理工具' '用法: curl -fsSL "https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh" | sh' '  sh ./install-agent.sh --panel "https://panel.example.com" --token "TOKEN" | --upgrade | --uninstall [--panel URL | --all]' '参数: menu/--menu/-i | --panel URL | --token TOKEN | --version VER | --github-accelerator URL | --no-github-accelerator | --proxy URL | --no-proxy | --no-service | --upgrade | --uninstall | --install-tool NAME'; }

pm_install() {
  _pm_mode="$1"; shift; _pm_m=""
  if [ -f /etc/alpine-release ] && command -v apk >/dev/null 2>&1; then _pm_m=apk
  elif command -v apt-get >/dev/null 2>&1; then _pm_m=apt; elif command -v dnf >/dev/null 2>&1; then _pm_m=dnf; elif command -v yum >/dev/null 2>&1; then _pm_m=yum; elif command -v zypper >/dev/null 2>&1; then _pm_m=zypper; elif command -v pacman >/dev/null 2>&1; then _pm_m=pacman; fi
  _pm_r() { case "$_pm_m" in apk) apk add --no-cache "$@" ;; apt) DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" ;; dnf|yum) "$_pm_m" install -y -q "$@" ;; zypper) zypper --non-interactive install -y "$@" ;; pacman) pacman -S --noconfirm --needed "$@" ;; esac; }
  if [ "$_pm_mode" = "strict" ]; then
    [ -n "$_pm_m" ] || { echo "[错误] 无法自动安装 $*" >&2; return 1; }
    [ "$_pm_m" = apk ] && case "${JUSTFORWARD_AGENT_PROXY:-}" in socks*) echo "[错误] Alpine apk 不支持 SOCKS 代理，请改用 HTTP 代理或手动安装 $*" >&2; return 1 ;; esac
    [ "$_pm_m" = apt ] && { DEBIAN_FRONTEND=noninteractive apt-get update -qq || return 1; }
    [ "$_pm_m" = pacman ] && { pacman -Sy --noconfirm --needed "$@"; return $?; }; _pm_r "$@"; return $?
  fi
  [ -n "$_pm_m" ] || return 0; [ "$_pm_m" = apt ] && { DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true; }; [ "$_pm_m" = yum ] && { command -v jq >/dev/null 2>&1 || yum install -y -q epel-release >/dev/null 2>&1 || true; }
  if [ "$_pm_m" = pacman ]; then _pm_ms=""; for _pm_p in "$@"; do pacman -T "$_pm_p" >/dev/null 2>&1 || _pm_ms="${_pm_ms:+$_pm_ms }$_pm_p"; done; [ -n "$_pm_ms" ] && { pacman -Sy --noconfirm --needed $_pm_ms >/dev/null 2>&1 || for _pm_p in $_pm_ms; do _pm_r "$_pm_p" >/dev/null 2>&1 || true; done; }
  else _pm_r "$@" >/dev/null 2>&1 || for _pm_p in "$@"; do _pm_r "$_pm_p" >/dev/null 2>&1 || true; done; fi
}
install_deps() {
  _id_cmn="ca-certificates jq socat iptables nftables ipset coreutils openssl"; _id_c=""; command -v curl >/dev/null 2>&1 || _id_c=curl; _id_u=""; command -v sha256sum >/dev/null 2>&1 || _id_u=coreutils
  if [ -f /etc/alpine-release ] && command -v apk >/dev/null 2>&1; then pm_install best bash curl ip6tables conntrack-tools iproute2 $_id_cmn
  elif command -v apt-get >/dev/null 2>&1; then pm_install best curl conntrack iproute2 $_id_cmn
  elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then pm_install best $_id_c conntrack-tools iproute ca-certificates jq socat iptables nftables ipset $_id_u openssl
  else pm_install best curl conntrack-tools iproute2 $_id_cmn; fi
}

read_elf_hex_bytes() { if command -v hexdump >/dev/null 2>&1; then dd if="$1" bs=1 skip="$2" count="$3" 2>/dev/null | hexdump -ve '1/1 "%02x"' 2>/dev/null || true; elif command -v od >/dev/null 2>&1; then dd if="$1" bs=1 skip="$2" count="$3" 2>/dev/null | od -An -tx1 2>/dev/null | tr -d '[:space:]' || true; else return 1; fi; }
elf_binary_healthy() {
  [ -f "$1" ] && [ -s "$1" ] || return 1
  if command -v hexdump >/dev/null 2>&1 || command -v od >/dev/null 2>&1; then
    _eb_m="$(read_elf_hex_bytes "$1" 0 4)"; [ -z "$_eb_m" ] || [ "$_eb_m" = "7f454c46" ] || return 1
    _eb_e=""; case "$(uname -m 2>/dev/null || true)" in x86_64|amd64) _eb_e="3e00" ;; aarch64|arm64) _eb_e="b700" ;; esac
    [ -z "$_eb_e" ] || { _eb_mc="$(read_elf_hex_bytes "$1" 18 2)"; [ -z "$_eb_mc" ] || [ "$_eb_mc" = "$_eb_e" ]; } || return 1
  fi
}
sha256_stream() { if command -v sha256sum >/dev/null 2>&1; then sha256sum 2>/dev/null | awk '{print tolower($1)}'; elif command -v shasum >/dev/null 2>&1; then shasum -a 256 2>/dev/null | awk '{print tolower($1)}'; elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 2>/dev/null | awk '{print tolower($NF)}'; else return 1; fi; }
verify_binary_sha256() {
  _vb_e="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"; is_valid_sha256_hex "$_vb_e" || { echo "[错误] 缺少有效的 $3 SHA-256 校验值（fail-closed）" >&2; return 1; }
  _vb_a="$(sha256_stream < "$1" | tr '[:upper:]' '[:lower:]' || true)"; [ -n "$_vb_a" ] && [ "$_vb_a" = "$_vb_e" ] || { echo "[错误] $3 SHA-256 校验失败: expected=${_vb_e} actual=${_vb_a:-空}" >&2; return 1; }
  echo "[信息] $3 SHA-256 校验通过: ${_vb_a}"
}
restore_selinux_context() { command -v restorecon >/dev/null 2>&1 || return 0; for _rs_p in "$GO_AGENT_BIN" "$RUNTIME_BIN" "$DATAPLANE_BIN" "${REALM_BIN:-/usr/local/bin/realm}" "$CONFIG_DIR" "$LEGACY_CONFIG_DIR" "$LOG_DIR" "$STATE_DIR" "$JF_INSTANCES_DIR" "$JF_LIB_BIN_ROOT" "$JF_ETC_ROOT"; do [ -e "$_rs_p" ] && restorecon -RF "$_rs_p" 2>/dev/null || true; done; }

fetch_expected_sha256() {
  _fe_tag="$1"; _fe_a="$2"; [ -n "${3:-}" ] && { printf '%s' "$3" | tr '[:upper:]' '[:lower:]'; return 0; }
  _fe_own=0; [ -z "${SHA256_CACHE_DIR:-}" ] && { SHA256_CACHE_DIR="$(mktemp -d /tmp/justforward-sha.XXXXXX 2>/dev/null || mktemp -d)"; _fe_own=1; }
  _fe_st="$(printf '%s' "$_fe_tag" | tr -c 'A-Za-z0-9._-' '_')"; _fe_ds="$(release_asset_url "$_fe_tag" "SHA256SUMS")"; _fe_as="$(github_url "$_fe_ds")"
  _fe_d1="$(release_asset_url "$_fe_tag" "${_fe_a}.sha256")"; _fe_a1="$(github_url "$_fe_d1")"; _fe_modes="direct"; _fe_out=""; _fe_rc=1
  if [ "$_fe_as" != "$_fe_ds" ]; then if is_enabled_value "${JUSTFORWARD_FORCE_GITHUB_ACCELERATOR:-false}" || [ "${GITHUB_DIRECT_PREFERENCE:-}" = "accel" ]; then _fe_modes="accel direct"; else _fe_modes="direct accel"; fi; fi
  for _fe_m in $_fe_modes; do
    _fe_sf="$SHA256_CACHE_DIR/SHA256SUMS-${_fe_m}-${_fe_st}"; _fe_su="$_fe_ds"; _fe_u1="$_fe_d1"; _fe_rm=""
    if [ "$_fe_m" = "accel" ]; then _fe_su="$_fe_as"; _fe_u1="$_fe_a1"; elif [ "$_fe_as" != "$_fe_ds" ] && [ "$_fe_modes" = "direct accel" ]; then _fe_rm="${JUSTFORWARD_CURL_DIRECT_META_MAX_TIME:-5}"; fi
    [ -s "$_fe_sf" ] || { http_req dl "$_fe_su" "$_fe_sf" "${JUSTFORWARD_CURL_LOW_SPEED_LIMIT:-1024}" "${JUSTFORWARD_CURL_LOW_SPEED_TIME:-20}" "$_fe_rm" && [ -s "$_fe_sf" ] || rm -f "$_fe_sf"; }
    if [ -s "$_fe_sf" ]; then
      if ! _fe_exp="$(tr -d '\r' < "$_fe_sf" | awk -v t="$_fe_a" '$2==t||$2==("*" t){h=tolower($1);if(length(h)!=64||h!~/^[0-9a-f]+$/)next;if(f!=""&&f!=h){c=1;exit 2};f=h}END{if(c)exit 2;if(f!="")print f}')"; then echo "[错误] SHA256SUMS 中存在冲突的 ${_fe_a} 校验项（fail-closed）" >&2; break; fi
      is_valid_sha256_hex "$_fe_exp" && { _fe_out="$_fe_exp"; _fe_rc=0; break; }
    fi
    _fe_exp="$(http_req get "$_fe_u1" "" "$_fe_rm" | tr -d '\r' | awk '{print tolower($1); exit}' || true)"; is_valid_sha256_hex "$_fe_exp" && { _fe_out="$_fe_exp"; _fe_rc=0; break; }
    if [ "$_fe_as" != "$_fe_ds" ]; then [ "$_fe_m" = "accel" ] && [ "$_fe_modes" = "accel direct" ] && echo "[警告] GitHub 加速通道获取 ${_fe_tag}/${_fe_a} 校验值失败，回退到直连 GitHub" >&2; [ "$_fe_m" = "direct" ] && [ "$_fe_modes" = "direct accel" ] && echo "[警告] 直连 GitHub 获取 ${_fe_tag}/${_fe_a} 校验值失败，回退到 GitHub 加速通道" >&2; fi
  done
  [ "$_fe_own" = 1 ] && rm -rf "$SHA256_CACHE_DIR" 2>/dev/null || true; [ "$_fe_rc" = 0 ] && printf '%s' "$_fe_out"; return "$_fe_rc"
}

probe_direct_github_asset_fast() {
  [ -n "${GITHUB_DIRECT_PREFERENCE:-}" ] && return 0
  if is_enabled_value "${JUSTFORWARD_FORCE_GITHUB_ACCELERATOR:-false}" || ! command -v curl >/dev/null 2>&1; then GITHUB_DIRECT_PREFERENCE="accel"; return 0; fi
  _pd_b="$(clamp_pos_int "${JUSTFORWARD_DIRECT_PROBE_BYTES:-262144}" 262144 4)"; _pd_to="$(clamp_pos_int "${JUSTFORWARD_DIRECT_PROBE_TIMEOUT:-4}" 4 1)"; _pd_ct="$(clamp_pos_int "${JUSTFORWARD_CURL_CONNECT_TIMEOUT:-15}" 15)"; [ "$_pd_ct" -gt "$_pd_to" ] && _pd_ct="$_pd_to"
  _pd_tmp="$(mktemp /tmp/justforward-probe.XXXXXX 2>/dev/null || mktemp)" || { GITHUB_DIRECT_PREFERENCE="accel"; return 0; }
  _pd_meta="$(LC_ALL=C curl -fsSL --connect-timeout "$_pd_ct" --max-time "$_pd_to" -r "0-$((_pd_b - 1))" -o "$_pd_tmp" -w '%{http_code} %{size_download} %{time_total} %{time_starttransfer} %{content_type}' "$1" 2>/dev/null || true)"
  _pd_code=""; _pd_sz=0; _pd_tot=0; _pd_st=0; _pd_cty=""; _pd_fast=0; _pd_why="probe failed"
  [ -n "$_pd_meta" ] && { set -- $_pd_meta; _pd_code="${1:-}"; _pd_sz="${2:-0}"; _pd_tot="${3:-0}"; _pd_st="${4:-0}"; _pd_cty="${5:-}"; }
  if [ "$_pd_code" = "200" ] || [ "$_pd_code" = "206" ]; then
    case "$(printf '%s' "$_pd_cty" | tr '[:upper:]' '[:lower:]')" in
      text/html*) _pd_why="unexpected text/html" ;;
      *) _pd_mg=""; { command -v hexdump >/dev/null 2>&1 || command -v od >/dev/null 2>&1; } && _pd_mg="$(read_elf_hex_bytes "$_pd_tmp" 0 4)"
        if [ -n "$_pd_mg" ] && [ "$_pd_mg" != "7f454c46" ]; then _pd_why="non-ELF probe payload"
        else _pd_ev="$(LC_ALL=C awk -v sz="$_pd_sz" -v tot="$_pd_tot" -v st="$_pd_st" -v mm="${JUSTFORWARD_DIRECT_PROBE_MAX_TIME_MS:-3000}" -v mb="${JUSTFORWARD_DIRECT_PROBE_MIN_BPS:-524288}" 'BEGIN{s=sz+0;t=tot+0;t0=st+0;if(s<=0){print"slow empty response";exit};tm=int(t*1000+0.5);if(tm>mm+0){printf"slow total=%dms > %dms\n",tm,mm+0;exit};bt=t-t0;if(bt<0)bt=0;bps=(bt>0.0005)?int(s/bt):(mb+0);if((s>=65536||bt>=0.05)&&bps<mb+0){printf"slow speed=%dKiB/s < %dKiB/s\n",int(bps/1024),int((mb+0)/1024);exit};printf"fast %dB %dms %dKiB/s\n",s,tm,int(bps/1024)}' 2>/dev/null || true)"; case "$_pd_ev" in fast\ *) _pd_fast=1; _pd_why="${_pd_ev#fast }" ;; slow\ *) _pd_why="${_pd_ev#slow }" ;; esac; fi ;;
    esac
  elif [ -n "$_pd_code" ] && [ "$_pd_code" != "000" ]; then _pd_why="HTTP ${_pd_code}"; fi
  rm -f "$_pd_tmp" 2>/dev/null || true
  if [ "$_pd_fast" = 1 ]; then GITHUB_DIRECT_PREFERENCE="direct"; echo "[信息] 检测到直连 GitHub 畅通且速度较快 (${_pd_why})，将优先使用 GitHub 直连下载" >&2
  else GITHUB_DIRECT_PREFERENCE="accel"; echo "[信息] 检测到直连 GitHub 不可达或较慢 (${_pd_why})，将优先使用 GitHub 加速通道" >&2; fi
}

download_url_binary() {
  mkdir -p "$(dirname "$2")"; _du_t="$(mktemp "${2}.tmp.XXXXXX")" || return 1; echo "[信息] 正在下载 ${3}: ${1}"; _du_rc=0
  http_req dl "$1" "$_du_t" "${5:-${JUSTFORWARD_CURL_LOW_SPEED_LIMIT:-1024}}" "${6:-${JUSTFORWARD_CURL_LOW_SPEED_TIME:-20}}" || _du_rc=$?
  [ "$_du_rc" = 0 ] && [ -s "$_du_t" ] || { rm -f "$_du_t"; echo "[警告] ${3} 下载失败 (rc=${_du_rc})" >&2; return 1; }
  verify_binary_sha256 "$_du_t" "$4" "$3" && { elf_binary_healthy "$_du_t" || { echo "[警告] ${3} 下载内容不是当前主机可执行的 ELF 二进制" >&2; false; }; } && chmod 0755 "$_du_t" && mv -f "$_du_t" "$2" || { rm -f "$_du_t"; return 1; }
  restore_selinux_context; echo "[信息] ${3} 安装完成: ${2}"
}

download_release_binary() {
  _dr_a="$1"; _dr_d="$2"; _dr_l="$3"; _dr_eh="${4:-}"; _dr_pt="${RELEASE_VERSION:+v${RELEASE_VERSION#[vV]}}"; _dr_ft="${FALLBACK_RELEASE_VERSION:+v${FALLBACK_RELEASE_VERSION#[vV]}}"
  [ -z "$_dr_eh" ] && [ -z "${SHA256_CACHE_DIR:-}" ] && SHA256_CACHE_DIR="$(mktemp -d /tmp/justforward-sha.XXXXXX 2>/dev/null || mktemp -d)"
  for _dr_tag in "$_dr_pt" "$_dr_ft"; do
    [ -n "$_dr_tag" ] || continue; _dr_exp="$(fetch_expected_sha256 "$_dr_tag" "$_dr_a" "$_dr_eh" || true)"
    [ -n "$_dr_exp" ] || { echo "[警告] 未获取到 ${_dr_tag}/${_dr_a} 的 SHA-256 校验值（fail-closed）" >&2; continue; }
    _dr_du="$(release_asset_url "$_dr_tag" "$_dr_a")"; _dr_au="$(github_url "$_dr_du")"
    if [ "$_dr_au" != "$_dr_du" ]; then
      if [ -z "${GITHUB_DIRECT_PREFERENCE:-}" ]; then _dr_st="$(printf '%s' "$_dr_tag" | tr -c 'A-Za-z0-9._-' '_')"; if [ -n "${SHA256_CACHE_DIR:-}" ] && [ ! -s "$SHA256_CACHE_DIR/SHA256SUMS-direct-${_dr_st}" ] && [ -s "$SHA256_CACHE_DIR/SHA256SUMS-accel-${_dr_st}" ]; then GITHUB_DIRECT_PREFERENCE="accel"; else probe_direct_github_asset_fast "$_dr_du"; fi; fi
      if [ "${GITHUB_DIRECT_PREFERENCE:-}" = "direct" ]; then _dr_u1="$_dr_du"; _dr_u2="$_dr_au"; _dr_nx="accel"; _dr_msg="直连 GitHub 下载 ${_dr_l} 失败或过慢，回退到 GitHub 加速通道"; else _dr_u1="$_dr_au"; _dr_u2="$_dr_du"; _dr_nx="direct"; _dr_msg="GitHub 加速通道下载 ${_dr_l} 失败或过慢，回退到直连 GitHub"; fi
      download_url_binary "$_dr_u1" "$_dr_d" "$_dr_l" "$_dr_exp" "${JUSTFORWARD_FALLBACK_LOW_SPEED_LIMIT:-65536}" "${JUSTFORWARD_FALLBACK_LOW_SPEED_TIME:-10}" && return 0
      echo "[警告] ${_dr_msg}" >&2; GITHUB_DIRECT_PREFERENCE="$_dr_nx"; download_url_binary "$_dr_u2" "$_dr_d" "$_dr_l" "$_dr_exp" && return 0
    else download_url_binary "$_dr_du" "$_dr_d" "$_dr_l" "$_dr_exp" && return 0; fi
  done; return 1
}

bin_self_check() { [ -x "$1" ] || return 1; _bc_o="$("$1" "$2" 2>&1 || "$1" --version 2>&1 || true)"; _bc_h="$("$1" -h 2>&1 || true)"; printf '%s\n' "$_bc_h" | grep -Fi -- "$3" >/dev/null && { [ -z "${4:-}" ] || printf '%s\n' "$_bc_h" | grep -Fi -- "$4" >/dev/null; } && printf '%s\n' "$_bc_o" | grep -F "$5" >/dev/null; }
runtime_self_check() { bin_self_check "$1" -V "-l" "-f" "justforward-runtime ${RUNTIME_VERSION:-3.3.3-justforward.7} ("; }
realm_self_check() { bin_self_check "$1" -v "-c" "--api-unix" "justforward-realm ${REALM_VERSION:-2.9.6-justforward.4} "; }
dataplane_self_check() { bin_self_check "$1" --version "--stdio" "" "justforward-dataplane "; }
install_verified_binary() {
  _iv_px="$1"; _iv_d="$2"; _iv_l="$3"; _iv_c="$4"; _iv_h64="$5"; _iv_ha="$6"; _iv_pr="$7"; _iv_m="$8"; _iv_arch="$(detect_arch)" || { echo "[错误] 不支持的 CPU 架构: $(uname -m 2>/dev/null || true)" >&2; return 1; }
  _iv_cp() { [ -n "$_iv_pr" ] && [ "$_iv_d" != "$_iv_pr" ] && [ -x "$_iv_pr" ] && "$_iv_c" "$_iv_pr" || return 1; _iv_ct="$(mktemp "${_iv_d}.copy.XXXXXX")" || return 1; cp -f "$_iv_pr" "$_iv_ct" && chmod 0755 "$_iv_ct" && "$_iv_c" "$_iv_ct" && mv -f "$_iv_ct" "$_iv_d" && { restore_selinux_context; echo "[信息] ${_iv_l} 已复制到隔离实例目录: ${_iv_d}"; return 0; }; rm -f "$_iv_ct"; return 1; }
  [ "$_iv_m" = "skip_ready" ] && [ -x "$_iv_d" ] && "$_iv_c" "$_iv_d" && { echo "[信息] ${_iv_l} 已就绪: ${_iv_d}"; return 0; }
  mkdir -p "$(dirname "$_iv_d")"; [ "$_iv_m" = "skip_ready" ] && _iv_cp && return 0
  ensure_release_version; _iv_eh="$_iv_ha"; [ "$_iv_arch" = "amd64" ] && _iv_eh="$_iv_h64"; _iv_st="$(mktemp "${_iv_d}.candidate.XXXXXX")" || return 1
  if download_release_binary "${_iv_px}${_iv_arch}" "$_iv_st" "$_iv_l" "$_iv_eh" && "$_iv_c" "$_iv_st" && mv -f "$_iv_st" "$_iv_d"; then chmod 0755 "$_iv_d" 2>/dev/null || true; restore_selinux_context; echo "[信息] ${_iv_l} 安装完成: ${_iv_d}"; return 0; fi
  rm -f "$_iv_st"
  echo "[错误] ${_iv_l} 安装或自检失败" >&2
  if [ -x "$_iv_d" ]; then
    echo "[保留] $_iv_d" >&2
    case "$_iv_c" in realm_self_check) "$_iv_d" -v >&2 || true ;; runtime_self_check) "$_iv_d" -V >&2 || true ;; dataplane_self_check) "$_iv_d" --version >&2 || true ;; esac
  fi
  return 1
}
install_go_agent() { ensure_release_version; _ig_a="$(detect_arch)" || { echo "[错误] 不支持的 CPU 架构: $(uname -m)" >&2; return 1; }; echo "[信息] 目标 Agent Release 版本: v${RELEASE_VERSION}"; _ig_h="${JUSTFORWARD_AGENT_ARM64_SHA256:-}"; [ "$_ig_a" = "amd64" ] && _ig_h="${JUSTFORWARD_AGENT_AMD64_SHA256:-}"; download_release_binary "justforward-agent-linux-${_ig_a}" "$GO_AGENT_BIN" "JustForward Agent" "$_ig_h"; }
install_runtime() { install_verified_binary "gost-" "$RUNTIME_BIN" "GOST runtime" runtime_self_check "${JUSTFORWARD_GOST_AMD64_SHA256:-}" "${JUSTFORWARD_GOST_ARM64_SHA256:-}" "${PRIMARY_RUNTIME_BIN:-}" "skip_ready"; }
install_realm() { install_verified_binary "realm-" "${REALM_BIN:-/usr/local/bin/realm}" "Realm runtime" realm_self_check "${JUSTFORWARD_REALM_AMD64_SHA256:-${JUSTFORWARD_REALM_SHA256:-}}" "${JUSTFORWARD_REALM_ARM64_SHA256:-${JUSTFORWARD_REALM_SHA256:-}}" "" "skip_ready"; }
install_dataplane() { install_verified_binary "justforward-dataplane-linux-" "$DATAPLANE_BIN" "Rust dataplane" dataplane_self_check "${JUSTFORWARD_DATAPLANE_AMD64_SHA256:-}" "${JUSTFORWARD_DATAPLANE_ARM64_SHA256:-}" "" "replace"; }

current_service_manager() {
  [ "$NO_SERVICE" = "true" ] && { printf 'none'; return 0; }
  _sm_id="${JUSTFORWARD_INITD_PREFIX:-/etc/init.d/}"; _sm_sd="${JUSTFORWARD_SYSTEMD_RUN_DIR:-/run/systemd/system}"; _sm_orc=0
  [ -d /run/openrc ] && command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1 && _sm_orc=1
  if [ -f /etc/alpine-release ] && [ "$_sm_orc" = 1 ]; then printf 'openrc'
  elif [ -d /run/openrc ] && [ -x "${_sm_id}${SERVICE_NAME}" ] && head -n 1 "${_sm_id}${SERVICE_NAME}" 2>/dev/null | grep "openrc-run" >/dev/null; then printf 'openrc'
  elif command -v systemctl >/dev/null 2>&1 && [ -d "$_sm_sd" ]; then printf 'systemd'; elif [ "$_sm_orc" = 1 ]; then printf 'openrc'; elif [ -d "$_sm_id" ]; then printf 'sysv'; else printf 'none'; fi
}

write_agent_service() {
  _ws_mgr="$(current_service_manager)"; _ws_sd="${JUSTFORWARD_SYSTEMD_UNIT_PREFIX:-/etc/systemd/system/}"; _ws_id="${JUSTFORWARD_INITD_PREFIX:-/etc/init.d/}"; mkdir -p "$LOG_DIR" "$STATE_DIR"
  case "$_ws_mgr" in
    systemd)
      mkdir -p "$_ws_sd"; _ws_u="${_ws_sd}${SERVICE_NAME}.service"; _ws_t="$(mktemp "${_ws_u}.tmp.XXXXXX")" || return 1
      cat > "$_ws_t" <<EOF
[Unit]
Description=JustForward Agent${ACTIVE_SLOT_KEY:+ (${ACTIVE_SLOT_KEY})}
After=network-online.target network.target

[Service]
Type=simple
ExecStart=${GO_AGENT_BIN} -config ${CONFIG_DIR}/config.json
Environment=GODEBUG=disablethp=1
Restart=always
RestartSec=5
LimitNOFILE=1048576
LimitCORE=0
StandardOutput=null
LogRateLimitBurst=200

[Install]
WantedBy=multi-user.target
EOF
      if [ ! -f "$_ws_u" ] || ! cmp -s "$_ws_t" "$_ws_u"; then chmod 644 "$_ws_t" 2>/dev/null || true; mv -f "$_ws_t" "$_ws_u" || { rm -f "$_ws_t"; return 1; }; systemctl daemon-reload; else rm -f "$_ws_t"; fi
      systemctl is-enabled --quiet "$SERVICE_NAME" 2>/dev/null || systemctl enable --no-reload "$SERVICE_NAME" >/dev/null 2>&1 || systemctl enable "$SERVICE_NAME" >/dev/null 2>&1 || true ;;
    openrc)
      mkdir -p "$_ws_id"
      printf '#!/sbin/openrc-run\nname="%s"\ndescription="JustForward Agent%s"\ncommand="%s"\ncommand_args="-config %s/config.json"\ncommand_background=true\npidfile="/run/${RC_SVCNAME}.pid"\noutput_log="/dev/null"\nerror_log="%s/%s-stderr.log"\nstart_pre() { mkdir -p "%s"; ulimit -n 1048576 2>/dev/null || ulimit -n 65536 2>/dev/null || true; ulimit -c 0 2>/dev/null || true; export GODEBUG=disablethp=1; }\ndepend() { need net; after justforward-runtime justforward-tunnel-runtime; }\n' \
        "$SERVICE_NAME" "${ACTIVE_SLOT_KEY:+ (${ACTIVE_SLOT_KEY})}" "$GO_AGENT_BIN" "$CONFIG_DIR" "$LOG_DIR" "$SERVICE_NAME" "$LOG_DIR" > "${_ws_id}${SERVICE_NAME}"
      chmod 755 "${_ws_id}${SERVICE_NAME}"; rc-update add "$SERVICE_NAME" default >/dev/null 2>&1 || true ;;
    sysv)
      mkdir -p "$_ws_id"
      cat > "${_ws_id}${SERVICE_NAME}" <<EOF
#!/bin/sh
### BEGIN INIT INFO
# Provides: ${SERVICE_NAME}
# Required-Start: \$network
# Required-Stop: \$network
# Default-Start: 2 3 4 5
# Default-Stop: 0 1 6
### END INIT INFO
PIDFILE=${PID_FILE}; ERRLOG=${LOG_DIR}/${SERVICE_NAME}-stderr.log; AGENT_BIN=${GO_AGENT_BIN}
is_running() { _p="\$1"; case "\$_p" in ''|*[!0-9]*) return 1 ;; esac; [ "\$_p" -gt 1 ] && kill -0 "\$_p" 2>/dev/null || return 1; [ ! -d "/proc/\$_p" ] && return 0; _e="\$(readlink "/proc/\$_p/exe" 2>/dev/null || true)"; _c="\$(tr '\000' ' ' < "/proc/\$_p/cmdline" 2>/dev/null || true)"; case "\${_e% (deleted)}|\$_c" in "\$AGENT_BIN"|*/justforward-agent|*"\$AGENT_BIN"*|*justforward-agent*) return 0 ;; *) return 1 ;; esac; }
start() { mkdir -p "\$(dirname "\$PIDFILE")" "${LOG_DIR}"; [ -s "\$PIDFILE" ] && is_running "\$(tr -d '[:space:]' < "\$PIDFILE" 2>/dev/null || true)" && return 0; nohup sh -c 'ulimit -n 1048576 2>/dev/null || ulimit -n 65536 2>/dev/null || true; ulimit -c 0 2>/dev/null || true; export GODEBUG=disablethp=1; exec "\$1" -config "\$2"' sh "${GO_AGENT_BIN}" "${CONFIG_DIR}/config.json" >/dev/null 2>>"\$ERRLOG" & echo \$! > "\$PIDFILE"; }
stop() { [ -s "\$PIDFILE" ] || return 0; _p="\$(tr -d '[:space:]' < "\$PIDFILE" 2>/dev/null || true)"; if is_running "\$_p"; then kill "\$_p" 2>/dev/null || true; _w=0; while [ "\$_w" -lt 10 ] && is_running "\$_p"; do sleep 1; _w=\$((_w + 1)); done; is_running "\$_p" && { kill -9 "\$_p" 2>/dev/null || true; sleep 1; }; fi; rm -f "\$PIDFILE"; }
case "\$1" in start) start ;; stop) stop ;; restart) stop; start ;; status) [ -s "\$PIDFILE" ] && is_running "\$(tr -d '[:space:]' < "\$PIDFILE" 2>/dev/null || true)" ;; *) echo "Usage: \$0 {start|stop|restart|status}"; exit 1 ;; esac
EOF
      chmod 755 "${_ws_id}${SERVICE_NAME}"; command -v update-rc.d >/dev/null 2>&1 && update-rc.d "$SERVICE_NAME" defaults >/dev/null 2>&1 || true; command -v chkconfig >/dev/null 2>&1 && chkconfig "$SERVICE_NAME" on >/dev/null 2>&1 || true ;;
    none) [ "$NO_SERVICE" = "true" ] && echo "[信息] 已跳过系统服务创建（--no-service）。" || echo "[警告] 未检测到运行中的 systemd / OpenRC / SysV init，将以无服务模式继续。" >&2 ;;
  esac
}

start_background_nohup() {
  mkdir -p "$(dirname "$PID_FILE")" "$LOG_DIR"
  if [ -s "$PID_FILE" ]; then _sb_o="$(tr -d '[:space:]' < "$PID_FILE" 2>/dev/null || true)"; [ -n "$_sb_o" ] && pid_matches_agent_slot "$_sb_o" && is_pid_running "$_sb_o" && terminate_pids_gracefully "$_sb_o"; rm -f "$PID_FILE"; fi
  nohup sh -c 'ulimit -n 1048576 2>/dev/null || ulimit -n 65536 2>/dev/null || true; ulimit -c 0 2>/dev/null || true; export GODEBUG=disablethp=1; exec "$1" -config "$2"' sh "$GO_AGENT_BIN" "$CONFIG_DIR/config.json" >/dev/null 2>>"${LOG_DIR}/${SERVICE_NAME}-stderr.log" &
  _sb_p="$!"; echo "$_sb_p" > "$PID_FILE"; sleep 1; kill -0 "$_sb_p" 2>/dev/null || { echo "[错误] JustForward Agent 后台启动失败，请查看 ${LOG_DIR}/${SERVICE_NAME}-stderr.log" >&2; return 1; }
  echo "[警告] 容器/无 init 环境：已使用后台进程启动 (PID ${_sb_p})。如需前台运行请执行: ${GO_AGENT_BIN} -config ${CONFIG_DIR}/config.json" >&2
}
ctl_agent_service() {
  _ca_act="$1"; _ca_id="${JUSTFORWARD_INITD_PREFIX:-/etc/init.d/}"
  case "$(current_service_manager)" in
    systemd) systemctl "$_ca_act" "$SERVICE_NAME" ;;
    openrc) [ "$_ca_act" = "restart" ] && { rc-service "$SERVICE_NAME" restart || rc-service "$SERVICE_NAME" start; } || rc-service "$SERVICE_NAME" "$_ca_act" ;;
    sysv) [ -x "${_ca_id}${SERVICE_NAME}" ] && "${_ca_id}${SERVICE_NAME}" "$_ca_act" || { stop_all_agent_processes; [ "$_ca_act" != "stop" ] && start_background_nohup; } ;;
    none) if [ "$_ca_act" = "stop" ]; then stop_all_agent_processes; elif [ "$_ca_act" = "start" ] && slot_is_running; then echo "[信息] ${SERVICE_NAME} 已在运行中。"; else [ "$_ca_act" = "restart" ] && stop_all_agent_processes; [ "$NO_SERVICE" = "true" ] && echo "[信息] --no-service 模式已就绪，请在前台运行: ${GO_AGENT_BIN} -config ${CONFIG_DIR}/config.json" || start_background_nohup; fi ;;
  esac
}
stop_service_unit() { _su_id="${JUSTFORWARD_INITD_PREFIX:-/etc/init.d/}"; command -v rc-service >/dev/null 2>&1 && rc-service "$1" stop 2>/dev/null || true; command -v systemctl >/dev/null 2>&1 && [ -d "${JUSTFORWARD_SYSTEMD_RUN_DIR:-/run/systemd/system}" ] && systemctl stop "$1" 2>/dev/null || true; [ -x "${_su_id}$1" ] && "${_su_id}$1" stop 2>/dev/null || true; }
remove_service_by_name() {
  _rs_n="$1"; _rs_sd="${JUSTFORWARD_SYSTEMD_UNIT_PREFIX:-/etc/systemd/system/}"; _rs_lsd="${JUSTFORWARD_LIB_SYSTEMD_UNIT_PREFIX:-/lib/systemd/system/}"; _rs_id="${JUSTFORWARD_INITD_PREFIX:-/etc/init.d/}"; _rs_cd="${JUSTFORWARD_CONFD_PREFIX:-/etc/conf.d/}"
  stop_service_unit "$_rs_n"; command -v rc-update >/dev/null 2>&1 && rc-update del "$_rs_n" default 2>/dev/null || true
  if command -v systemctl >/dev/null 2>&1 && [ -d "${JUSTFORWARD_SYSTEMD_RUN_DIR:-/run/systemd/system}" ]; then systemctl disable --no-reload "$_rs_n" 2>/dev/null || systemctl disable "$_rs_n" 2>/dev/null || true; fi
  rm -f "${_rs_sd}${_rs_n}.service"; { [ -z "${JUSTFORWARD_SYSTEMD_UNIT_PREFIX:-}" ] || [ -n "${JUSTFORWARD_LIB_SYSTEMD_UNIT_PREFIX:-}" ]; } && rm -f "${_rs_lsd}${_rs_n}.service"
  command -v systemctl >/dev/null 2>&1 && [ -d "${JUSTFORWARD_SYSTEMD_RUN_DIR:-/run/systemd/system}" ] && systemctl daemon-reload 2>/dev/null || true
  command -v update-rc.d >/dev/null 2>&1 && update-rc.d -f "$_rs_n" remove 2>/dev/null || true; command -v chkconfig >/dev/null 2>&1 && chkconfig "$_rs_n" off 2>/dev/null || true; rm -f "${_rs_id}$_rs_n" "${_rs_cd}$_rs_n"
  if [ "$_rs_n" = "${SERVICE_NAME:-}" ] && [ -n "${PID_FILE:-}" ] && [ -s "$PID_FILE" ]; then _rs_p="$(tr -d '[:space:]' < "$PID_FILE" 2>/dev/null || true)"; [ -n "$_rs_p" ] && pid_matches_agent_slot "$_rs_p" && kill "$_rs_p" 2>/dev/null || true; rm -f "$PID_FILE"; fi
}

enable_ip_forwarding_sysctl() {
  _ei_sc="$(find_sbin_cmd sysctl)"
  if ! { [ -w /proc/sys/net/ipv4/ip_forward ] && (printf '1\n' > /proc/sys/net/ipv4/ip_forward) 2>/dev/null; } && [ -n "$_ei_sc" ]; then "$_ei_sc" -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true; fi
  _ei_v6="${JUSTFORWARD_PROC_NET_IPV6_CONF:-/proc/sys/net/ipv6/conf}"; _ei_use=0; [ "$_ei_v6" = "/proc/sys/net/ipv6/conf" ] && [ -n "$_ei_sc" ] && _ei_use=1
  [ -r "${_ei_v6}/all/forwarding" ] && [ "$(tr -d '[:space:]' < "${_ei_v6}/all/forwarding" 2>/dev/null || true)" != "1" ] || return 0
  _ei_ok=1
  for _ei_d in "${_ei_v6}"/*; do
    [ -d "$_ei_d" ] || continue; _ei_if="${_ei_d##*/}"; [ "$_ei_if" = "lo" ] || [ ! -r "${_ei_d}/accept_ra" ] && continue
    [ "$(tr -d '[:space:]' < "${_ei_d}/accept_ra" 2>/dev/null || true)" = "1" ] || continue
    if ! { [ -w "${_ei_d}/accept_ra" ] && (printf '2\n' > "${_ei_d}/accept_ra") 2>/dev/null; }; then [ "$_ei_use" = 1 ] && "$_ei_sc" -w "net.ipv6.conf.$(printf '%s' "$_ei_if" | tr '.' '/').accept_ra=2" >/dev/null 2>&1 || _ei_ok=0; fi
    [ "$(tr -d '[:space:]' < "${_ei_d}/accept_ra" 2>/dev/null || true)" = "2" ] || _ei_ok=0
  done
  if [ "$_ei_ok" = 1 ] && ! { [ -w "${_ei_v6}/all/forwarding" ] && (printf '1\n' > "${_ei_v6}/all/forwarding") 2>/dev/null; } && [ "$_ei_use" = 1 ]; then "$_ei_sc" -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1 || true; fi
}

enable_justforward_fq_qdisc() {
  _fq_sc="$(find_sbin_cmd sysctl)"; _fq_mp="$(find_sbin_cmd modprobe)"; _fq_tc="$(find_sbin_cmd tc)"; _fq_sd="${JUSTFORWARD_SYSCTL_D_DIR:-/etc/sysctl.d}"; _fq_cc="${JUSTFORWARD_PROC_TCP_AVAIL_CC:-/proc/sys/net/ipv4/tcp_available_congestion_control}"; _fq_sn="${JUSTFORWARD_SYS_CLASS_NET:-/sys/class/net}"
  [ -n "$_fq_mp" ] && { "$_fq_mp" tcp_bbr >/dev/null 2>&1 || true; }; [ -n "$_fq_sc" ] && { "$_fq_sc" -w net.core.default_qdisc=fq >/dev/null 2>&1 || true; }
  _fq_bbr=0; [ -r "$_fq_cc" ] && case " $(tr '\r\n\t' '   ' < "$_fq_cc" 2>/dev/null || true) " in *" bbr "*) _fq_bbr=1 ;; esac
  if [ -n "$_fq_sc" ]; then if [ "$_fq_bbr" = 1 ]; then "$_fq_sc" -w net.ipv4.tcp_congestion_control=bbr >/dev/null 2>&1 || true; elif "$_fq_sc" -w net.ipv4.tcp_congestion_control=bbr >/dev/null 2>&1; then _fq_bbr=1; fi; fi
  if [ -d "$_fq_sd" ] && [ -w "$_fq_sd" ]; then
    ( { printf '%s\n' "# Managed by JustForward Agent installer for native engine EDT pacing and high-BDP TCP tuning" "net.core.default_qdisc = fq"
        [ "$_fq_bbr" = 1 ] && printf '%s\n' "net.ipv4.tcp_congestion_control = bbr"
        printf '%s\n' "net.core.rmem_max = 33554432" "net.core.wmem_max = 33554432" "net.ipv4.tcp_rmem = 4096 131072 33554432" "net.ipv4.tcp_wmem = 4096 131072 33554432" "net.ipv4.tcp_slow_start_after_idle = 0" "net.ipv4.tcp_mtu_probing = 1"
      } > "${_fq_sd}/99-justforward-engine.conf" ) 2>/dev/null || true
  fi
  if [ -n "$_fq_sc" ]; then for _fq_kv in "net.core.rmem_max=33554432" "net.core.wmem_max=33554432" "net.ipv4.tcp_rmem=4096 131072 33554432" "net.ipv4.tcp_wmem=4096 131072 33554432" "net.ipv4.tcp_slow_start_after_idle=0" "net.ipv4.tcp_mtu_probing=1"; do "$_fq_sc" -w "$_fq_kv" >/dev/null 2>&1 || true; done; fi
  if [ -n "$_fq_tc" ] && [ -d "$_fq_sn" ]; then
    for _fq_p in "$_fq_sn"/*; do
      [ -d "$_fq_p" ] || continue; _fq_if="${_fq_p##*/}"; case "$_fq_if" in lo|docker*|veth*|br-*|virbr*|cni*|kube-*|flannel*|cali*|podman*|lxc*|incus*) continue ;; esac
      _fq_st=""; [ -r "${_fq_p}/operstate" ] && _fq_st="$(tr -d '[:space:]' < "${_fq_p}/operstate" 2>/dev/null || true)"; [ "$_fq_st" = "up" ] || [ "$_fq_st" = "unknown" ] || continue
      _fq_txq=0; if [ -d "${_fq_p}/queues" ]; then for _fq_q in "${_fq_p}"/queues/tx-*; do [ -d "$_fq_q" ] && _fq_txq=$((_fq_txq + 1)); done; fi
      if [ "$_fq_txq" -gt 1 ]; then "$_fq_tc" qdisc replace dev "$_fq_if" root mq >/dev/null 2>&1 || "$_fq_tc" qdisc replace dev "$_fq_if" root fq >/dev/null 2>&1 || true; else "$_fq_tc" qdisc replace dev "$_fq_if" root fq >/dev/null 2>&1 || true; fi
    done
  fi; return 0
}

is_pid_running() { case "${1:-}" in ''|*[!0-9]*) return 1 ;; esac; [ "$1" -gt 0 ] && kill -0 "$1" 2>/dev/null || return 1; if [ -r "/proc/$1/stat" ]; then case "$(cat "/proc/$1/stat" 2>/dev/null || true)" in *") Z "*) return 1 ;; esac; elif command -v ps >/dev/null 2>&1; then case "$(ps -o stat= -p "$1" 2>/dev/null | tr -d '[:space:]' || true)" in Z*|z*) return 1 ;; esac; fi; }
resolve_lock_dir() { [ -n "${INSTALLER_LOCK_DIR:-}" ] && printf '%s' "$INSTALLER_LOCK_DIR" || { [ -d /run ] && [ -w /run ] && printf '/run/justforward-agent-installer.lock' || printf '/tmp/justforward-agent-installer.lock'; }; }
acquire_installer_lock() {
  [ "${INSTALLER_LOCK_HELD:-false}" = "true" ] && return 0; INSTALLER_LOCK_DIR="$(resolve_lock_dir)"; mkdir -p "$(dirname "$INSTALLER_LOCK_DIR")" 2>/dev/null || true
  if mkdir "$INSTALLER_LOCK_DIR" 2>/dev/null; then printf '%s\n' "$$" > "$INSTALLER_LOCK_DIR/pid" 2>/dev/null || true; INSTALLER_LOCK_HELD="true"; return 0; fi
  _al_p="$(tr -d '[:space:]' < "$INSTALLER_LOCK_DIR/pid" 2>/dev/null || true)"; [ -z "$_al_p" ] && [ -d "$INSTALLER_LOCK_DIR" ] && { sleep 0.2 2>/dev/null || sleep 1; _al_p="$(tr -d '[:space:]' < "$INSTALLER_LOCK_DIR/pid" 2>/dev/null || true)"; }
  [ -n "$_al_p" ] && [ "$_al_p" != "$$" ] && is_pid_running "$_al_p" && { echo "[错误] 检测到另一个 JustForward Agent 安装/维护进程正在运行 (PID: ${_al_p}, lock: ${INSTALLER_LOCK_DIR})，已拒绝并发执行" >&2; return 1; }
  [ -d "$INSTALLER_LOCK_DIR" ] && { echo "[警告] 清理残留的安装锁 (PID: ${_al_p:-unknown}): ${INSTALLER_LOCK_DIR}" >&2; rm -rf "$INSTALLER_LOCK_DIR" 2>/dev/null || true; }
  mkdir "$INSTALLER_LOCK_DIR" 2>/dev/null && { printf '%s\n' "$$" > "$INSTALLER_LOCK_DIR/pid" 2>/dev/null || true; INSTALLER_LOCK_HELD="true"; return 0; }
  echo "[错误] 无法获取安装锁: ${INSTALLER_LOCK_DIR}" >&2; return 1
}

canonical_panel_url() {
  printf '%s' "${1:-}" | awk '
    function v6(raw,ip,d,l,r,nl,nr,lp,rp,t,g,i,bs,bl,cs,cl,o){
      if(substr(raw,1,1)!="["||substr(raw,length(raw),1)!="]")return raw; ip=tolower(substr(raw,2,length(raw)-2)); if(ip==""||index(ip,":::")>0)return raw; d=index(ip,"::"); t=0
      if(d>0){l=substr(ip,1,d-1);r=substr(ip,d+2);if(index(r,"::")>0)return raw;nl=(l==""?0:split(l,lp,":"));nr=(r==""?0:split(r,rp,":"));if(nl+nr>7)return raw;for(i=1;i<=nl;i++)g[++t]=lp[i];for(i=1;i<=8-nl-nr;i++)g[++t]="0";for(i=1;i<=nr;i++)g[++t]=rp[i]}else if(split(ip,g,":")!=8)return raw
      for(i=1;i<=8;i++){if(g[i]!~/^[0-9a-f][0-9a-f]?[0-9a-f]?[0-9a-f]?$/)return raw;sub(/^0+/,"",g[i]);if(g[i]=="")g[i]="0"}
      if(g[1]=="0"&&g[2]=="0"&&g[3]=="0"&&g[4]=="0"&&g[5]=="0"&&g[6]=="ffff")return raw; bs=0;bl=1;cs=cl=0;for(i=1;i<=8;i++){if(g[i]=="0"){if(!cl)cs=i;if(++cl>bl){bl=cl;bs=cs}}else cl=0}
      if(!bs){o=g[1];for(i=2;i<=8;i++)o=o":"g[i];return"["o"]"}; o="";for(i=1;i<bs;i++)o=(o==""?g[i]:o":"g[i]);o=o"::";for(i=bs+bl;i<=8;i++)o=o (i==bs+bl?"":":") g[i];return"["o"]"
    }
    {b=(NR==1?$0:b"\n"$0)}END{
      s=b;sub(/^[[:space:]]+/,"",s);sub(/[[:space:]]+$/,"",s);while(sub(/\/+$/,"",s)){};if(s=="")exit; idx=index(s,"://");if(idx<=0){printf"%s",tolower(s);exit}
      sc=tolower(substr(s,1,idx-1));r=substr(s,idx+3);sl=index(r,"/"); if(sl>0){hp=substr(r,1,sl-1);pa=substr(r,sl);while(sub(/\/+$/,"",pa)){}}else{hp=r;pa=""}; h=p=""
      if(substr(hp,1,1)=="["){rb=index(hp,"]");if(rb>0){h=v6(tolower(substr(hp,1,rb)));af=substr(hp,rb+1);if(substr(af,1,1)==":")p=substr(af,2)}else h=tolower(hp)}
      else{co=index(hp,":");if(co>0&&index(substr(hp,co+1),":")==0){h=tolower(substr(hp,1,co-1));p=substr(hp,co+1)}else h=tolower(hp)}
      if((sc=="http"&&p=="80")||(sc=="https"&&p=="443"))p=""; if(p!="")printf"%s://%s:%s%s",sc,h,p,pa; else printf"%s://%s%s",sc,h,pa
    }'
}
panel_url_key() { _pk_c="$(canonical_panel_url "${1:-}")"; [ -n "$_pk_c" ] && _pk_h="$(printf '%s' "$_pk_c" | sha256_stream)" && [ "${#_pk_h}" -ge 12 ] && printf '%s' "$_pk_h" | cut -c1-12; }
list_installed_slots() {
  _ls_pc=""; [ -f "$PRIMARY_CONFIG_DIR/config.json" ] && _ls_pc="$PRIMARY_CONFIG_DIR/config.json" || { [ -f "$PRIMARY_LEGACY_CONFIG_DIR/config.json" ] && _ls_pc="$PRIMARY_LEGACY_CONFIG_DIR/config.json"; }
  [ -n "$_ls_pc" ] && { _ls_r="$(read_json_string_field "$_ls_pc" "panelUrl" 2>/dev/null || true)"; printf 'primary\t%s\t%s\t%s\n' "$(canonical_panel_url "$_ls_r")" "$_ls_r" "$_ls_pc"; }
  [ -d "$JF_INSTANCES_DIR" ] || return 0
  for _ls_d in "$JF_INSTANCES_DIR"/*; do
    [ -d "$_ls_d" ] || continue; _ls_k="$(basename "$_ls_d")"; case "$_ls_k" in ''|'*'|*[!0-9a-fA-F_-]*) continue ;; esac
    _ls_c="$_ls_d/agent/config.json"; [ -f "$_ls_c" ] || continue; _ls_r="$(read_json_string_field "$_ls_c" "panelUrl" 2>/dev/null || true)"; printf '%s\t%s\t%s\t%s\n' "$_ls_k" "$(canonical_panel_url "$_ls_r")" "$_ls_r" "$_ls_c"
  done
}
primary_slot_has_service_unit() { [ -f "${JUSTFORWARD_SYSTEMD_UNIT_PREFIX:-/etc/systemd/system/}${PRIMARY_SERVICE_NAME}.service" ] || [ -f "${JUSTFORWARD_INITD_PREFIX:-/etc/init.d/}${PRIMARY_SERVICE_NAME}" ]; }
count_other_installed_slots() { _co_c="$(list_installed_slots | awk -F '\t' -v cur="${ACTIVE_SLOT_ID:-primary}" 'NF>0&&$1!=cur{c++}END{print c+0}')"; [ "${ACTIVE_SLOT_ID:-primary}" != "primary" ] && [ "$_co_c" = "0" ] && primary_slot_has_service_unit && _co_c=1; printf '%s' "$_co_c"; }
print_installed_slots_stderr() { echo "[信息] 当前主机已安装的 Agent 实例:" >&2; list_installed_slots | while IFS="$(printf '\t')" read -r _pi_s _pi_cn _pi_rw _pi_cf; do [ -n "$_pi_s" ] || continue; _pi_sv="justforward-agent-${_pi_s}"; [ "$_pi_s" = "primary" ] && _pi_sv="$PRIMARY_SERVICE_NAME"; echo "  - 面板: ${_pi_cn:-${_pi_rw:-unknown}} (服务: ${_pi_sv}, 配置: ${_pi_cf})" >&2; done; }

find_slot_pids() {
  _fp_kind="$1"; _fp_oc=0; _fp_op=","; _fp_sb="$(command -v socat 2>/dev/null || printf '/usr/bin/socat')"
  if [ "$_fp_kind" = "fwd" ]; then _fp_oc="$(count_other_installed_slots)"; [ -d "$STATE_DIR" ] && for _fp_f in "$STATE_DIR"/port_*.rule "$STATE_DIR"/socat_*.owned; do [ -f "$_fp_f" ] || continue; _fp_v="$(basename "$_fp_f")"; _fp_v="${_fp_v#port_}"; _fp_v="${_fp_v#socat_}"; _fp_v="${_fp_v%.rule}"; _fp_v="${_fp_v%.owned}"; case "$_fp_v" in ''|*[!0-9]*) ;; *) _fp_op="${_fp_op}${_fp_v}," ;; esac; done; fi
  { if [ -d /proc ]; then for _lp_e in /proc/[0-9]*; do [ -d "$_lp_e" ] || continue; _lp_p="${_lp_e#/proc/}"; case "$_lp_p" in ''|*[!0-9]*) continue ;; esac; _lp_x=""; _lp_c=""; [ -L "$_lp_e/exe" ] && { _lp_x="$(readlink "$_lp_e/exe" 2>/dev/null || ls -l "$_lp_e/exe" 2>/dev/null | sed -n 's/.* -> //p' || true)"; _lp_x="${_lp_x% (deleted)}"; }; [ -r "$_lp_e/cmdline" ] && { _lp_c="$(tr '\000\r\n\t' '    ' < "$_lp_e/cmdline" 2>/dev/null || true)"; while [ "${_lp_c% }" != "$_lp_c" ]; do _lp_c="${_lp_c% }"; done; }; [ -n "$_lp_x" ] || [ -n "$_lp_c" ] && printf '%s\t%s\t%s\n' "$_lp_p" "$_lp_x" "$_lp_c"; done
    elif command -v ps >/dev/null 2>&1; then _lp_ps="$(ps -ax -o pid=,command= 2>/dev/null || true)"; if [ -n "$_lp_ps" ]; then printf '%s\n' "$_lp_ps" | awk '{p=$1;sub(/^[[:space:]]*[0-9]+[[:space:]]*/,"");if(p~/^[0-9]+$/&&$0!="")printf"%s\t\t%s\n",p,$0}' || true; else ps -ef 2>/dev/null | awk 'NR>1&&$2~/^[0-9]+$/{c="";for(i=8;i<=NF;i++)c=(c==""?$i:c" "$i);if(c!="")printf"%s\t\t%s\n",$2,c}' || true; fi; fi
  } | awk -F '\t' -v knd="$_fp_kind" -v sp="$$" -v pp="${PPID:-0}" -v sid="${ACTIVE_SLOT_ID:-primary}" -v ab="$GO_AGENT_BIN" -v cd="$CONFIG_DIR" -v lcd="$LEGACY_CONFIG_DIR" -v rb="$RUNTIME_BIN" -v db="$DATAPLANE_BIN" -v rcd="$RUNTIME_CONFIG_DIR" -v ard="$AGENT_RUN_DIR" -v rlb="${REALM_BIN:-/usr/local/bin/realm}" -v rlcd="$REALM_CONFIG_DIR" -v sb="$_fp_sb" -v idir="$JF_INSTANCES_DIR" -v lbr="$JF_LIB_BIN_ROOT" -v oc="$_fp_oc" -v op="$_fp_op" '
    function is_sh(t){return t~/(^|\/)(sh|bash|dash|ash|zsh)$/}
    function m_socat(c,req,n,a,o,rem,li,di,ls){n=split(c,a," ");o=(n>=2&&is_sh(a[1]))?2:1;rem=n-o+1;if(rem==3){li=o+1;di=o+2}else if(rem==5&&a[o+1]=="-T"&&a[o+2]~/^[0-9]+$/){li=o+3;di=o+4}else return 0;if(a[li]!~/^(TCP4|TCP6|TCP|UDP4|UDP6|UDP)-LISTEN:[0-9]+,.*fork,reuseaddr/||a[di]!~/^(TCP|TCP6|UDP|UDP6):.+:[0-9]+$/)return 0;if(!req)return 1;ls=a[li];sub(/^[A-Z0-9]+-LISTEN:/,"",ls);sub(/,.*$/,"",ls);return(ls~/^[0-9]+$/&&index(op,","ls",")>0)}
    $1~/^[0-9]+$/{
      p=$1+0;if(p<=1||p==sp+0||p==pp+0||seen[p])next;e=$2;c=$3;sub(/^[[:space:]]+/,"",c);sub(/[[:space:]]+$/,"",c);if(c~/install-agent\.sh/)next;n=split(c,ta," ");b=(n<1?"":(is_sh(ta[1])&&n>=2?ta[2]:ta[1]));m=0
      in_n=((lbr!=""&&(index(e,lbr"/")==1||index(c,lbr"/")>0))||(idir!=""&&index(c,idir"/")>0)||c~/justforward-agent-[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]+/)
      if(knd=="agent"){if(!(e==ab||e=="justforward-agent"||e~/\/justforward-agent$/||b==ab||b=="justforward-agent"||b~/\/justforward-agent$/))next;if(sid=="primary"){if(in_n)next;if(e==ab||b==ab||index(c,cd"/")>0||(lcd!=""&&index(c,lcd"/")>0)||(b=="justforward-agent"&&c!~/(^|[[:space:]])-config([[:space:]]|=)/))m=1}else if(e==ab||b==ab||index(c,cd"/")>0)m=1}
      else{rt=(e==rb||e~/\/justforward-runtime$/||b==rb||b=="justforward-runtime"||b~/\/justforward-runtime$/);dp=(e==db||e~/\/justforward-dataplane$/||b==db||b=="justforward-dataplane"||b~/\/justforward-dataplane$/);gs=(e~/\/gost$/||b=="gost"||b~/\/gost$/);rl=(e==rlb||e~/\/realm$/||b==rlb||b=="realm"||b~/\/realm$/);sc=(e==sb||b==sb||b=="socat"||b=="/usr/bin/socat"||b=="/bin/socat"||b=="/usr/local/bin/socat")
        if(sid=="primary"){if(!in_n){if(rt)m=(e==rb||b==rb||index(c,rcd"/")>0||index(c,ard"/")>0||(rcd=="/etc/justforward/runtime"&&(index(c,"/etc/justforward-runtime")>0||index(c,"/etc/justforward-tunnel-runtime")>0)));else if(dp)m=(e==db||b==db||oc+0==0);else if(gs)m=(index(c,rcd"/")>0||(rcd=="/etc/justforward/runtime"&&(index(c,"/etc/justforward-runtime")>0||index(c,"/etc/justforward-gost")>0||index(c,"/etc/justforward-tunnels")>0)));else if(rl)m=(index(c,rlcd"/")>0||index(c,ard"/realm-api/")>0||(oc+0==0&&c~/(^|[[:space:]])-l([[:space:]]|$)/));else if(sc)m=m_socat(c,oc+0!=0)}}
        else{if(rt||gs)m=(e==rb||b==rb||index(c,rcd"/")>0||index(c,ard"/")>0);else if(dp)m=(e==db||b==db);else if(rl)m=(index(c,rlcd"/")>0||index(c,ard"/realm-api/")>0);else if(sc)m=m_socat(c,1)}}
      if(m){seen[p]=1;print p}
    }'
}
pid_matches_agent_slot() { case "${1:-}" in ''|*[!0-9]*) return 1 ;; esac; [ "$1" -gt 1 ] || return 1; [ ! -d /proc ] && ! command -v ps >/dev/null 2>&1 && return 0; find_slot_pids agent | awk -v t="$1" '$1==t{f=1;exit 0}END{exit(f?0:1)}'; }
terminate_pids_gracefully() {
  _tp_lv=""; for _tp_p in "$@"; do case "$_tp_p" in ''|*[!0-9]*) continue ;; esac; [ "$_tp_p" -le 1 ] || [ "$_tp_p" = "$$" ] || [ "$_tp_p" = "${PPID:-0}" ] && continue; is_pid_running "$_tp_p" && { kill -TERM "$_tp_p" 2>/dev/null || kill "$_tp_p" 2>/dev/null || true; _tp_lv="${_tp_lv:+$_tp_lv }$_tp_p"; }; done
  [ -n "$_tp_lv" ] || return 0; sleep 0.05 2>/dev/null || true; _tp_st=0
  while [ "$_tp_st" -lt 15 ]; do _tp_rm=""; for _tp_p in $_tp_lv; do is_pid_running "$_tp_p" && _tp_rm="${_tp_rm:+$_tp_rm }$_tp_p"; done; [ -n "$_tp_rm" ] || return 0; _tp_lv="$_tp_rm"; if sleep 0.2 2>/dev/null; then _tp_st=$((_tp_st + 1)); else sleep 1; _tp_st=$((_tp_st + 5)); fi; done
  for _tp_p in $_tp_lv; do is_pid_running "$_tp_p" && { kill -KILL "$_tp_p" 2>/dev/null || kill -9 "$_tp_p" 2>/dev/null || true; }; done; sleep 0.1 2>/dev/null || sleep 1; return 0
}
stop_all_agent_processes() { stop_service_unit "$SERVICE_NAME"; _sa_pids=""; if [ -s "$PID_FILE" ]; then _sa_pv="$(tr -d '[:space:]' < "$PID_FILE" 2>/dev/null || true)"; [ -n "$_sa_pv" ] && pid_matches_agent_slot "$_sa_pv" && _sa_pids="$_sa_pv"; rm -f "$PID_FILE"; fi; _sa_f="$(find_slot_pids agent | tr '\n' ' ')"; [ -n "$_sa_f" ] && _sa_pids="${_sa_pids:+$_sa_pids }$_sa_f"; [ -n "$_sa_pids" ] && terminate_pids_gracefully $_sa_pids; rm -f "$PID_FILE"; }

cleanup_previous_host_forwarding_state() {
  _cp_oth="$(count_other_installed_slots)"; _cp_sd="${JUSTFORWARD_SYSTEMD_UNIT_PREFIX:-/etc/systemd/system/}"; _cp_id="${JUSTFORWARD_INITD_PREFIX:-/etc/init.d/}"; _cp_isp=0; [ "${ACTIVE_SLOT_ID:-primary}" = "primary" ] && _cp_isp=1
  if [ "$_cp_isp" = 1 ] && [ "$_cp_oth" = "0" ]; then
    for _cp_s in "${_cp_sd}"justforward-socat-*.service "${_cp_sd}"justforward-realm-*.service "${_cp_sd}"justforward-gost-*.service "${_cp_sd}justforward-runtime.service" "${_cp_sd}justforward-tunnel-runtime.service" "${_cp_sd}justforward-gost.service" "${_cp_sd}justforward-tunnels.service"; do [ -f "$_cp_s" ] && remove_service_by_name "$(basename "$_cp_s" .service)"; done
    for _cp_s in "${_cp_id}"justforward-socat-* "${_cp_id}"justforward-realm-* "${_cp_id}"justforward-gost-* "${_cp_id}justforward-runtime" "${_cp_id}justforward-tunnel-runtime" "${_cp_id}justforward-gost" "${_cp_id}justforward-tunnels"; do [ -f "$_cp_s" ] && remove_service_by_name "$(basename "$_cp_s")"; done
  fi
  _cp_fwd="$(find_slot_pids fwd | tr '\n' ' ')"; [ -n "$_cp_fwd" ] && terminate_pids_gracefully $_cp_fwd
  if [ "$_cp_isp" = 1 ]; then
    _cp_jr='-j JF_(ID|PD)_[0-9a-f]{20}$'; _cp_cr='s/^-N (JF_(I[DU]|P[DC])_[0-9a-f]{20})$/\1/p'; _cp_mr='^-A .*(jf-rule-|jf-stat-|jf-hostfw-)'; _cp_hf='JF_INPUT'; _cp_ir='^JF_I[AB]_[0-9a-f]{20}(_T)?$'; _cp_np='jf-'; _cp_nt="justforward justforward_traffic justforward_process_traffic justforward_connection_limits"
  else
    _cp_k8="$(printf '%s' "$ACTIVE_SLOT_KEY" | tr '[:upper:]' '[:lower:]' | cut -c1-8)"; _cp_k6="$(printf '%s' "$ACTIVE_SLOT_KEY" | tr '[:upper:]' '[:lower:]' | cut -c1-6)"; _cp_K6="$(printf '%s' "$_cp_k6" | tr '[:lower:]' '[:upper:]')"
    _cp_jr="-j JF${_cp_K6}(ID|PD)_[0-9a-f]{16}\$"; _cp_cr="s/^-N (JF${_cp_K6}(I[DU]|P[DC])_[0-9a-f]{16})\$/\\1/p"; _cp_mr="^-A .*(jf-${_cp_k6}-rule-|jf-${_cp_k6}-stat-|jf-${_cp_k6}-hostfw-)"; _cp_hf="JF_${_cp_K6}_IN"; _cp_ir="^JF${_cp_K6}I[AB]_[0-9a-f]{16}(_T)?\$"; _cp_np="jf-${_cp_k6}-"; _cp_nt="justforward_${_cp_k8} justforward_traffic_${_cp_k8} jf_connlimit_${_cp_k8} justforward_process_traffic_${_cp_k8} justforward_connection_limits_${_cp_k8}"
  fi
  if command -v nft >/dev/null 2>&1; then
    for _cp_t in $_cp_nt; do nft delete table inet "$_cp_t" 2>/dev/null || true; done
    nft -a list ruleset 2>/dev/null | awk -v pfx="$_cp_np" -v isp="$_cp_isp" '/^table[[:space:]]+(inet|ip|ip6)[[:space:]]+/{f=$2;t=$3;sub(/\{.*/,"",t);c="";next}/^[[:space:]]*chain[[:space:]]+/{c=$2;sub(/\{.*/,"",c);next}f!=""&&t!=""&&c!=""{if(t=="justforward"||t~/^justforward_/||t~/^jf_connlimit_/)next;if(index($0,"comment \""pfx"hostfw-")==0&&index($0,"comment \""pfx"rule-")==0)next;if(isp=="1"&&$0~/comment "jf-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-(hostfw|rule)-/)next;pos=index($0,"# handle ");if(pos>0){h=substr($0,pos+9);gsub(/[^0-9].*$/,"",h);if(h!="")print f,t,c,h}}' | while read -r _cp_f _cp_t _cp_c _cp_h; do nft delete rule "$_cp_f" "$_cp_t" "$_cp_c" handle "$_cp_h" 2>/dev/null || true; done || true
  fi
  _cp_id_del() { { [ -n "${4:-}" ] && "$1" -t "$2" -S "$4" 2>/dev/null || "$1" -t "$2" -S 2>/dev/null; } | grep -E -- "$3" | sed -e 's/^-A/-D/' -e 's/"//g' | while read -r _r; do "$1" -w 5 -t "$2" $_r 2>/dev/null || true; done || true; }
  for _cp_b in iptables ip6tables; do
    command -v "$_cp_b" >/dev/null 2>&1 || continue
    for _cp_bs in PREROUTING OUTPUT; do _cp_id_del "$_cp_b" mangle "$_cp_jr" "$_cp_bs"; done
    _cp_cs="$("$_cp_b" -t mangle -S 2>/dev/null | sed -nE "$_cp_cr" || true)"
    for _cp_c in $_cp_cs; do "$_cp_b" -w 5 -t mangle -F "$_cp_c" 2>/dev/null || true; done; for _cp_c in $_cp_cs; do "$_cp_b" -w 5 -t mangle -X "$_cp_c" 2>/dev/null || true; done
    for _cp_tb in nat filter mangle; do _cp_id_del "$_cp_b" "$_cp_tb" "$_cp_mr"; done
    "$_cp_b" -t filter -S "$_cp_hf" >/dev/null 2>&1 && { "$_cp_b" -w 5 -t filter -F "$_cp_hf" 2>/dev/null || true; "$_cp_b" -w 5 -t filter -X "$_cp_hf" 2>/dev/null || true; }
  done
  if command -v ipset >/dev/null 2>&1; then _cp_sets="$(ipset list -name 2>/dev/null | grep -E "$_cp_ir" || true)"; for _cp_s in $_cp_sets; do ipset destroy "$_cp_s" 2>/dev/null || true; done; fi
  rm -rf "$RUNTIME_CONFIG_DIR" "$REALM_CONFIG_DIR" "$STATE_DIR" "$AGENT_RUN_DIR" "$CONFIG_DIR/installation.json" "$CONFIG_DIR/retired-installations"
  [ "$_cp_isp" = 1 ] && { rm -rf "$LEGACY_CONFIG_DIR"; [ "$_cp_oth" = "0" ] && rm -rf /etc/justforward-runtime /etc/justforward-tunnel-runtime /etc/justforward-gost /etc/justforward-tunnels; } || true
}
uninstall_active_slot() {
  _ua_pc=""; [ -f "$CONFIG_DIR/config.json" ] && _ua_pc="$(canonical_panel_url "$(read_json_string_field "$CONFIG_DIR/config.json" "panelUrl" 2>/dev/null || true)")" || { [ -f "$LEGACY_CONFIG_DIR/config.json" ] && _ua_pc="$(canonical_panel_url "$(read_json_string_field "$LEGACY_CONFIG_DIR/config.json" "panelUrl" 2>/dev/null || true)")"; }
  _ua_lk="${ACTIVE_SLOT_KEY:-}"; [ -z "$_ua_lk" ] && [ -n "$_ua_pc" ] && _ua_lk="$(panel_url_key "$_ua_pc" 2>/dev/null || true)"
  remove_service_by_name "$SERVICE_NAME"; stop_all_agent_processes; cleanup_previous_host_forwarding_state
  rm -f "$GO_AGENT_BIN" "${GO_AGENT_BIN}.bak" "$RUNTIME_BIN" "${RUNTIME_BIN}.bak" "$DATAPLANE_BIN" "${DATAPLANE_BIN}.bak" "$PID_FILE"
  [ -n "$_ua_lk" ] && rm -f "${JF_RUN_ROOT}/justforward-agent-locks/panel-${_ua_lk}.lock" "/tmp/justforward-agent-locks/panel-${_ua_lk}.lock" 2>/dev/null || true
  if [ "${ACTIVE_SLOT_ID:-primary}" = "primary" ]; then rm -rf "$CONFIG_DIR" "$LEGACY_CONFIG_DIR" "$LOG_DIR" "$STATE_DIR" "$RUNTIME_CONFIG_DIR" "$REALM_CONFIG_DIR" "$AGENT_RUN_DIR"; [ "$(count_other_installed_slots)" = "0" ] && rm -rf /etc/justforward-runtime /etc/justforward-tunnel-runtime /etc/justforward-gost /etc/justforward-tunnels
  else rm -rf "${JF_INSTANCES_DIR:?}/${ACTIVE_SLOT_KEY:?}" "$LOG_DIR" "$STATE_DIR" "$AGENT_RUN_DIR"; rmdir "${JF_LIB_BIN_ROOT:?}/${ACTIVE_SLOT_KEY:?}" "$JF_LIB_BIN_ROOT" 2>/dev/null || true; fi
  rmdir "$JF_INSTANCES_DIR" "$JF_ETC_ROOT" 2>/dev/null || true
}

slots_match() { printf '%s\n' "$1" | awk -F '\t' -v p="$2" 'NF>=2&&$2==p{print $1}'; }
slots_count() { printf '%s\n' "$1" | awk 'NF>0{c++}END{print c+0}'; }

do_install() {
  require_root; _di_tok="${1:-${AGENT_TOKEN:-}}"; [ -n "${PANEL_URL:-}" ] || { echo "[错误] 请指定 --panel 面板地址" >&2; exit 1; }; [ -n "$_di_tok" ] || { echo "[错误] 请指定 --token Agent Token" >&2; exit 1; }
  _di_cn="$(canonical_panel_url "$PANEL_URL")"; [ -n "$_di_cn" ] || { echo "[错误] 无效的面板地址: $PANEL_URL" >&2; exit 1; }
  PANEL_URL="$_di_cn"; acquire_installer_lock; _di_sn="$(list_installed_slots)"; _di_tgt=""; _di_dups=""; _di_ms="$(slots_match "$_di_sn" "$_di_cn")"
  for _di_s in $_di_ms; do [ -z "$_di_tgt" ] && _di_tgt="$_di_s" || _di_dups="${_di_dups:+$_di_dups }$_di_s"; done
  if [ -z "$_di_tgt" ]; then if printf '%s\n' "$_di_sn" | awk -F '\t' '$1=="primary"{f=1}END{exit(f?0:1)}' || primary_slot_has_service_unit; then _di_tgt="$(panel_url_key "$_di_cn")" || { echo "[错误] 无法计算面板实例标识 (缺少 sha256 工具)" >&2; exit 1; }; else _di_tgt="primary"; fi; fi
  for _di_d in $_di_dups; do echo "[信息] 检测到同一面板地址 (${_di_cn}) 存在重复实例槽位 ${_di_d}，正在合并清理..."; activate_slot "$_di_d"; uninstall_active_slot; done
  activate_slot "$_di_tgt"; [ "$PROXY_EXPLICIT" = "true" ] || configure_proxy_env || exit 1; install_deps; enable_ip_forwarding_sysctl; enable_justforward_fq_qdisc; read_existing_config
  _di_pp="$(canonical_panel_url "${EXISTING_PANEL_URL:-}")"; _di_pt="${EXISTING_TOKEN:-}"; _di_chg=0
  if [ -n "$_di_pt" ] || [ -n "$_di_pp" ]; then [ "$_di_pt" != "$_di_tok" ] || [ "$_di_pp" != "$PANEL_URL" ] && _di_chg=1; elif [ -d "$RUNTIME_CONFIG_DIR" ] || [ -d "$REALM_CONFIG_DIR" ] || [ -d "$STATE_DIR" ] || [ -d "$AGENT_RUN_DIR" ]; then _di_chg=1; fi
  install_go_agent || return 1; install_dataplane || return 1; install_realm || return 1; install_runtime || return 1; stop_all_agent_processes
  if [ "$_di_chg" = 1 ]; then [ -n "$_di_pt" ] || [ -n "$_di_pp" ] && echo "[信息] 检测到面板地址或 Agent Token 变更 (${SERVICE_NAME})，正在清理当前实例的转发进程、规则与本地状态..."; cleanup_previous_host_forwarding_state; fi
  mkdir -p "$CONFIG_DIR" "$RUNTIME_CONFIG_DIR" "$REALM_CONFIG_DIR" "$STATE_DIR"; [ "$_di_chg" = 1 ] && rm -rf "$CONFIG_DIR/installation.json" "$CONFIG_DIR/retired-installations"
  write_agent_config_json "$CONFIG_DIR/config.json" "$PANEL_URL" "$_di_tok" "${JUSTFORWARD_AGENT_PROXY:-}"; chmod 600 "$CONFIG_DIR/config.json" 2>/dev/null || true; restore_selinux_context; write_agent_service
  "$GO_AGENT_BIN" -config "$CONFIG_DIR/config.json" -register; ctl_agent_service restart; echo "[完成] JustForward Agent (${SERVICE_NAME}) 安装并启动成功!"
}

do_upgrade() {
  require_root; _du_tok="${1:-${AGENT_TOKEN:-}}"; acquire_installer_lock; _du_sn="$(list_installed_slots)"; _du_tot="$(slots_count "$_du_sn")"; [ "$_du_tot" -gt 0 ] || { echo "[错误] 未找到现有 Agent 配置" >&2; exit 1; }
  if [ -n "${TARGET_SLOT_ID:-}" ]; then _du_tgts="$TARGET_SLOT_ID"
  elif [ "$PANEL_URL_EXPLICIT" = "true" ]; then _du_tgts="$(slots_match "$_du_sn" "$(canonical_panel_url "${PANEL_URL:-}")")"; [ -n "$_du_tgts" ] || { echo "[错误] 未找到匹配面板地址 (${PANEL_URL:-}) 的现有 Agent 实例" >&2; print_installed_slots_stderr; exit 1; }
  else [ "$_du_tot" -gt 1 ] && [ "$TOKEN_EXPLICIT" = "true" ] && { echo "[错误] 当前主机存在多个 Agent 实例，指定 --token 升级时必须同时通过 --panel <URL> 指定目标面板" >&2; print_installed_slots_stderr; exit 1; }; _du_tgts="$(printf '%s\n' "$_du_sn" | awk -F '\t' 'NF>0{print $1}')"; fi
  if [ -n "${TARGET_SLOT_ID:-}" ] || [ "$PANEL_URL_EXPLICIT" = "true" ] || [ "$_du_tot" -eq 1 ]; then for _du_f in $_du_tgts; do activate_slot "$_du_f"; [ "$PROXY_EXPLICIT" = "true" ] || configure_proxy_env || exit 1; break; done; fi
  install_deps
  for _du_s in $_du_tgts; do
    activate_slot "$_du_s"; [ "$PROXY_EXPLICIT" = "true" ] || configure_proxy_env || exit 1; read_existing_config
    _ug_pn="$(canonical_panel_url "${EXISTING_PANEL_URL:-}")"; [ "$PANEL_URL_EXPLICIT" = "true" ] && [ -n "${PANEL_URL:-}" ] && _ug_pn="$(canonical_panel_url "$PANEL_URL")"
    _ug_tk="${EXISTING_TOKEN:-}"; [ "$TOKEN_EXPLICIT" = "true" ] && [ -n "$_du_tok" ] && _ug_tk="$_du_tok"; [ -n "$_ug_pn" ] && [ -n "$_ug_tk" ] || { echo "[错误] 未找到现有 Agent 配置 (${CONFIG_DIR}/config.json)" >&2; exit 1; }
    install_go_agent || return 1; install_dataplane || return 1; install_realm || return 1; install_runtime || return 1; _ug_cfg="$CONFIG_DIR/config.json"
    if [ ! -f "$_ug_cfg" ] && [ -f "$LEGACY_CONFIG_DIR/config.json" ]; then mkdir -p "$CONFIG_DIR"; _ug_mt="$(umask 077; mktemp "$CONFIG_DIR/.legacy-config.XXXXXX")"; cp "$LEGACY_CONFIG_DIR/config.json" "$_ug_mt" && chmod 600 "$_ug_mt" && mv -f "$_ug_mt" "$_ug_cfg" || { rm -f "$_ug_mt"; echo "[错误] 迁移旧版配置文件失败: $_ug_cfg" >&2; exit 1; }; fi
    if { [ "$PROXY_EXPLICIT" = "true" ] || [ "$PANEL_URL_EXPLICIT" = "true" ] || [ "$TOKEN_EXPLICIT" = "true" ]; } && [ -f "$_ug_cfg" ]; then
      _ug_ut="$(mktemp "$CONFIG_DIR/.upgrade-config.XXXXXX")"
      if command -v jq >/dev/null 2>&1; then jq --arg proxy "${JUSTFORWARD_AGENT_PROXY:-}" --arg panel "$_ug_pn" --arg token "$_ug_tk" --arg sp "$PROXY_EXPLICIT" --arg su "$PANEL_URL_EXPLICIT" --arg st "$TOKEN_EXPLICIT" 'if type=="object" then (if $sp=="true" then .proxyUrl=$proxy else . end)|(if $su=="true" then .panelUrl=$panel else . end)|(if $st=="true" then .token=$token else . end) else error("invalid") end' "$_ug_cfg" > "$_ug_ut" && chmod 600 "$_ug_ut" && mv -f "$_ug_ut" "$_ug_cfg" || { rm -f "$_ug_ut"; echo "[错误] 更新 Agent 配置文件失败: $_ug_cfg" >&2; exit 1; }
      else _ug_px="${JUSTFORWARD_AGENT_PROXY:-}"; [ "$PROXY_EXPLICIT" != "true" ] && { _ug_px="$(read_json_string_field "$_ug_cfg" "proxyUrl")" || { rm -f "$_ug_ut"; echo "[错误] 读取 Agent 代理配置失败: $_ug_cfg" >&2; exit 1; }; }; write_agent_config_json "$_ug_ut" "$_ug_pn" "$_ug_tk" "$_ug_px" && chmod 600 "$_ug_ut" && mv -f "$_ug_ut" "$_ug_cfg" || { rm -f "$_ug_ut"; echo "[错误] 更新 Agent 配置文件失败: $_ug_cfg" >&2; exit 1; }; fi
    fi
    restore_selinux_context; write_agent_service; stop_all_agent_processes; ctl_agent_service restart; echo "[完成] JustForward Agent (${SERVICE_NAME}) 升级完成!"
  done
}

do_install_tool() {
  require_root; acquire_installer_lock; _dt_sl="primary"; _dt_m=""; _dt_sn="$(list_installed_slots)"; _dt_tot="$(slots_count "$_dt_sn")"
  if [ -n "${TARGET_SLOT_ID:-}" ]; then _dt_sl="$TARGET_SLOT_ID"
  elif [ -n "${PANEL_URL:-}" ]; then _dt_cn="$(canonical_panel_url "$PANEL_URL")"; _dt_m="$(slots_match "$_dt_sn" "$_dt_cn" | head -n 1)"; if [ -n "$_dt_m" ]; then _dt_sl="$_dt_m"; elif [ "$PANEL_URL_EXPLICIT" = "true" ] && [ "$_dt_tot" -gt 0 ]; then echo "[错误] 未找到面板 ${_dt_cn} 对应的已安装 Agent 实例" >&2; exit 1; elif [ "$_dt_tot" = 1 ]; then _dt_o="$(printf '%s\n' "$_dt_sn" | awk -F '\t' 'NF>0{print $1;exit}')"; [ -n "$_dt_o" ] && _dt_sl="$_dt_o"; fi
  elif [ "$_dt_tot" = 1 ]; then _dt_o="$(printf '%s\n' "$_dt_sn" | awk -F '\t' 'NF>0{print $1;exit}')"; [ -n "$_dt_o" ] && _dt_sl="$_dt_o"; fi
  activate_slot "$_dt_sl"; if [ "$PROXY_EXPLICIT" = "false" ] && { [ -n "${TARGET_SLOT_ID:-}" ] || [ -n "$_dt_m" ] || [ "$_dt_tot" -le 1 ]; }; then configure_proxy_env || exit 1; fi
  case "$1" in realm) install_realm ;; gost) install_runtime ;; dataplane) install_dataplane ;; iptables|nftables|socat) pm_install strict "$1" ;; *) echo "[错误] 不支持的转发组件: $1（仅支持 iptables/nftables/realm/socat/gost/dataplane）" >&2; return 1 ;; esac
}

do_uninstall() {
  require_root; acquire_installer_lock; printf '======================================\n  JustForward Agent 卸载程序\n======================================\n'
  _un_sn="$(list_installed_slots)"; _un_tot="$(slots_count "$_un_sn")"
  if [ "$ALL_INSTANCES" = "true" ]; then _un_non="$(printf '%s\n' "$_un_sn" | awk -F '\t' 'NF>0&&$1!="primary"{print $1}')"; for _un_s in $_un_non; do activate_slot "$_un_s"; uninstall_active_slot; echo "[完成] Agent 实例 (${SERVICE_NAME}) 已卸载"; done; activate_slot "primary"; uninstall_active_slot; echo "[完成] 全部 JustForward Agent 实例已卸载"; return 0
  elif [ -n "${TARGET_SLOT_ID:-}" ]; then activate_slot "$TARGET_SLOT_ID"; uninstall_active_slot; echo "[完成] Agent 实例 (${SERVICE_NAME}) 已卸载"; return 0
  elif [ "$PANEL_URL_EXPLICIT" = "true" ]; then _un_m="$(slots_match "$_un_sn" "$(canonical_panel_url "${PANEL_URL:-}")")"; [ -n "$_un_m" ] || { echo "[错误] 未找到匹配面板地址 (${PANEL_URL:-}) 的已安装 Agent 实例" >&2; [ "$_un_tot" -gt 0 ] && print_installed_slots_stderr; exit 1; }; for _un_s in $_un_m; do activate_slot "$_un_s"; uninstall_active_slot; echo "[完成] Agent 实例 (${SERVICE_NAME}) 已卸载"; done; return 0; fi
  [ "$_un_tot" -gt 1 ] && { echo "[错误] 检测到当前主机安装了多个 JustForward Agent 实例，请通过 --panel <URL> 指定要卸载的面板，或使用 --all 卸载全部实例。" >&2; print_installed_slots_stderr; exit 1; }
  _un_s="primary"; [ "$_un_tot" -eq 1 ] && _un_s="$(printf '%s\n' "$_un_sn" | awk -F '\t' 'NF>0{print $1;exit}')"; activate_slot "$_un_s"; uninstall_active_slot; echo "[完成] Agent (${SERVICE_NAME}) 已卸载"
}

# --- Interactive Management Menu ---
slot_is_running() { _sr_id="${JUSTFORWARD_INITD_PREFIX:-/etc/init.d/}"; case "$(current_service_manager)" in systemd) systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null && return 0 ;; openrc) rc-service "$SERVICE_NAME" status >/dev/null 2>&1 && return 0 ;; sysv) [ -x "${_sr_id}${SERVICE_NAME}" ] && "${_sr_id}${SERVICE_NAME}" status >/dev/null 2>&1 && return 0 ;; esac; if [ -s "$PID_FILE" ]; then _sr_p="$(tr -d '[:space:]' < "$PID_FILE" 2>/dev/null || true)"; [ -n "$_sr_p" ] && pid_matches_agent_slot "$_sr_p" && is_pid_running "$_sr_p" && return 0; fi; find_slot_pids agent | awk 'NR==1{f=1}END{exit(f?0:1)}'; }
am_tty_read() { AM_REPLY=""; [ -n "${1:-}" ] && printf '%s' "$1" >&4; if ! IFS= read -r AM_REPLY <&3; then [ -n "$AM_REPLY" ] && { AM_REPLY="$(printf '%s' "$AM_REPLY" | tr -d '\r')"; return 0; }; MENU_EOF="true"; return 1; fi; AM_REPLY="$(printf '%s' "$AM_REPLY" | tr -d '\r')"; }
am_run_subshell() { _ar_rc=0; set +e; ( set -eu; trap cleanup_tmp EXIT; trap 'cleanup_tmp; exit 130' INT; trap 'cleanup_tmp; exit 143' TERM HUP; "$@" ) 3<&- 4>&-; _ar_rc=$?; set -e; _ar_ld="${INSTALLER_LOCK_DIR:-$(resolve_lock_dir)}"; [ -n "$_ar_ld" ] && [ -d "$_ar_ld" ] && { _ar_ow="$(tr -d '[:space:]' < "$_ar_ld/pid" 2>/dev/null || true)"; [ "$_ar_ow" = "$$" ] || { [ "${INSTALLER_LOCK_HELD:-false}" = "true" ] && [ -z "$_ar_ow" ]; } && rm -rf "$_ar_ld" 2>/dev/null || true; }; INSTALLER_LOCK_HELD="false"; [ "$_ar_rc" -ne 0 ] && printf '[警告] 操作未完成 (退出码: %s)。\n' "$_ar_rc" >&4; return 0; }
am_print_slots() { _ap_i=1; while [ "$_ap_i" -le "$2" ]; do _ap_ln="$(printf '%s\n' "$1" | awk -v i="$_ap_i" 'NF>0{if(++n==i){print;exit}}')"; _ap_s="$(printf '%s' "$_ap_ln" | cut -f1)"; _ap_cn="$(printf '%s' "$_ap_ln" | cut -f2)"; _ap_rw="$(printf '%s' "$_ap_ln" | cut -f3)"; activate_slot "$_ap_s"; printf '  %s) %s -> %s [%s]\n' "$_ap_i" "$SERVICE_NAME" "${_ap_cn:-${_ap_rw:-unknown}}" "$(slot_is_running && printf '运行中 (active)' || printf '已停止 (stopped)')" >&4; _ap_i=$((_ap_i + 1)); done; activate_slot "primary"; }
am_select_slot() {
  _as_ttl="$1"; _as_mode="$2"; _as_albl="${3:-}"; AM_PICK_RESULT=""; AM_PICK_SLOT=""; AM_PICK_PANEL=""; AM_PICK_SERVICE=""; AM_PICK_SNAP="$(list_installed_slots)"; AM_PICK_COUNT="$(slots_count "$AM_PICK_SNAP")"
  _as_pick() { _as_ln="$(printf '%s\n' "$AM_PICK_SNAP" | awk -v i="$1" 'NF>0{if(++n==i){print;exit}}')"; AM_PICK_SLOT="$(printf '%s' "$_as_ln" | cut -f1)"; _as_c="$(printf '%s' "$_as_ln" | cut -f2)"; _as_r="$(printf '%s' "$_as_ln" | cut -f3)"; AM_PICK_PANEL="${_as_c:-$_as_r}"; activate_slot "$AM_PICK_SLOT"; AM_PICK_SERVICE="$SERVICE_NAME"; activate_slot "primary"; AM_PICK_RESULT="single"; }
  [ "$AM_PICK_COUNT" -eq 0 ] && { AM_PICK_RESULT="empty"; return 0; }; [ "$AM_PICK_COUNT" -eq 1 ] && { _as_pick 1; return 0; }
  printf '%s\n' "$_as_ttl" >&4; am_print_slots "$AM_PICK_SNAP" "$AM_PICK_COUNT"; case "$_as_mode" in all_default|all_explicit) printf '  a) %s\n' "$_as_albl" >&4 ;; esac; printf '  0) 返回主菜单\n' >&4
  case "$_as_mode" in all_default) _as_pr="请选择实例 [1-${AM_PICK_COUNT} / a 全部 (默认) / 0 返回]: " ;; all_explicit) _as_pr="请选择实例 [1-${AM_PICK_COUNT} / a 全部 / 0 返回]: " ;; *) _as_pr="请选择实例 [1-${AM_PICK_COUNT} / 0 返回]: " ;; esac
  while :; do am_tty_read "$_as_pr" || { AM_PICK_RESULT="eof"; return 0; }; _as_a="$(am_trim "$AM_REPLY")"; [ "$_as_mode" = "all_default" ] && [ -z "$_as_a" ] && { AM_PICK_RESULT="all"; return 0; }; case "$_as_a" in 0|q|Q) AM_PICK_RESULT="cancel"; return 0 ;; a|A|all|ALL) case "$_as_mode" in all_default|all_explicit) AM_PICK_RESULT="all"; return 0 ;; esac ;; ''|*[!0-9]*) ;; *) [ "${#_as_a}" -le 6 ] && [ "$_as_a" -ge 1 ] && [ "$_as_a" -le "$AM_PICK_COUNT" ] && { _as_pick "$_as_a"; return 0; } ;; esac; printf '[错误] 无效选择: %s，请重新输入。\n' "${_as_a:-空}" >&4; done
}
am_prompt_dl_opts() {
  AM_ACCEL_URL="${_AM_DEF_ACCEL_URL:-}"; AM_ACCEL_ENABLED="${_AM_DEF_ACCEL_EN:-false}"; AM_VER_REL="${_AM_DEF_REL:-}"; AM_VER_FB="${_AM_DEF_FB:-}"
  while :; do if is_enabled_value "$AM_ACCEL_ENABLED" && [ -n "$AM_ACCEL_URL" ]; then _ad_p="GitHub 加速地址 [当前: ${AM_ACCEL_URL}，回车保持，off 直连，或 q 返回]: "; else _ad_p="GitHub 加速地址 [回车默认/直连，off 直连，http(s)://...，或 q 返回]: "; fi; am_tty_read "$_ad_p" || return 1; _ad_in="$(am_trim "$AM_REPLY")"; case "$_ad_in" in q|Q) printf '[信息] 已返回主菜单。\n' >&4; return 1 ;; off|OFF|none|NONE|direct|DIRECT|clear|CLEAR) AM_ACCEL_URL=""; AM_ACCEL_ENABLED="false"; break ;; '') break ;; esac; is_valid_accel_url "$_ad_in" && { AM_ACCEL_URL="$(trim_slashes "$_ad_in")"; AM_ACCEL_ENABLED="true"; break; }; printf '[错误] GitHub 加速地址格式无效。\n' >&4; done
  while :; do if [ -n "${_AM_DEF_REL:-}" ]; then _ad_p="指定${1}版本 [默认: v${_AM_DEF_REL#[vV]}，回车保持，latest 最新，或 q 返回]: "; else _ad_p="指定${1}版本 [回车${1}最新正式版，版本号如 v1.0.0，或 q 返回]: "; fi; am_tty_read "$_ad_p" || return 1; _ad_in="$(am_trim "$AM_REPLY")"; case "$_ad_in" in q|Q) printf '[信息] 已返回主菜单。\n' >&4; return 1 ;; latest|LATEST) AM_VER_REL=""; AM_VER_FB=""; return 0 ;; '') return 0 ;; esac; is_valid_release_version "$_ad_in" && { AM_VER_REL="${_ad_in#[vV]}"; AM_VER_FB=""; return 0; }; printf '[错误] 无效的 Release 版本号: %s。\n' "$_ad_in" >&4; done
}
am_exec_action() {
  _ae_op="$1"; shift; _ae_px() { PROXY_EXPLICIT="${_AM_INIT_PX_EXP:-false}"; JUSTFORWARD_AGENT_PROXY="${_AM_INIT_PX:-}"; if [ "$PROXY_EXPLICIT" = "true" ]; then JUSTFORWARD_AGENT_PROXY="$(validate_proxy_url "$JUSTFORWARD_AGENT_PROXY")" || exit 1; export_proxy_env "$JUSTFORWARD_AGENT_PROXY"; else export_proxy_env ""; fi; }
  case "$_ae_op" in
    install) PANEL_URL="$1"; PANEL_URL_EXPLICIT="true"; AGENT_TOKEN="$2"; TOKEN_EXPLICIT="true"; ALL_INSTANCES="false"; JUSTFORWARD_AGENT_PROXY="$3"; PROXY_EXPLICIT="true"; export_proxy_env "$3"; GITHUB_ACCELERATOR_URL="$4"; GITHUB_ACCELERATOR_ENABLED="$5"; GITHUB_DIRECT_PREFERENCE=""; RELEASE_VERSION="$6"; FALLBACK_RELEASE_VERSION="$7"; ACTION="install"; do_install "$2" ;;
    upgrade) ALL_INSTANCES="$1"; TARGET_SLOT_ID="$2"; PANEL_URL="$3"; PANEL_URL_EXPLICIT="false"; GITHUB_ACCELERATOR_URL="$4"; GITHUB_ACCELERATOR_ENABLED="$5"; GITHUB_DIRECT_PREFERENCE=""; RELEASE_VERSION="$6"; FALLBACK_RELEASE_VERSION="$7"; AGENT_TOKEN=""; TOKEN_EXPLICIT="false"; _ae_px; ACTION="upgrade"; do_upgrade "" ;;
    tool) TARGET_SLOT_ID="$1"; PANEL_URL="$2"; PANEL_URL_EXPLICIT="$3"; ALL_INSTANCES="false"; GITHUB_ACCELERATOR_URL="${_AM_DEF_ACCEL_URL:-}"; GITHUB_ACCELERATOR_ENABLED="${_AM_DEF_ACCEL_EN:-false}"; GITHUB_DIRECT_PREFERENCE=""; RELEASE_VERSION="${_AM_DEF_REL:-}"; FALLBACK_RELEASE_VERSION="${_AM_DEF_FB:-}"; _ae_px; ACTION="install-tool"; do_install_tool "$4" ;;
    svc) require_root; if [ "$AM_PICK_RESULT" = "all" ]; then _ae_i=1; while [ "$_ae_i" -le "$AM_PICK_COUNT" ]; do activate_slot "$(printf '%s\n' "$AM_PICK_SNAP" | awk -F '\t' -v i="$_ae_i" 'NF>0{if(++n==i){print $1;exit}}')"; ctl_agent_service "$1"; echo "[完成] JustForward Agent (${SERVICE_NAME}) 已执行 $1"; _ae_i=$((_ae_i + 1)); done; else activate_slot "$AM_PICK_SLOT"; ctl_agent_service "$1"; echo "[完成] JustForward Agent (${SERVICE_NAME}) 已执行 $1"; fi ;;
    uninstall) ALL_INSTANCES="$1"; TARGET_SLOT_ID="$2"; PANEL_URL="$3"; PANEL_URL_EXPLICIT="$4"; ACTION="uninstall"; do_uninstall ;;
  esac
}
run_agent_interactive_menu() {
  tty_available || { echo "[错误] 当前终端不支持交互模式，请使用非交互 CLI 参数（--help 查看用法）。" >&2; exit 1; }
  _rm_i="${TTY_IN:-${JUSTFORWARD_TTY_IN:-/dev/tty}}"; _rm_o="${TTY_OUT:-${JUSTFORWARD_TTY_OUT:-/dev/tty}}"
  if [ "$_rm_i" = "/dev/stdin" ] || [ "$_rm_i" = "-" ]; then exec 3<&0; elif ! ( : < "$_rm_i" ) 2>/dev/null; then echo "[错误] 无法打开交互终端 ($_rm_i)。" >&2; exit 1; else exec 3< "$_rm_i"; fi
  if [ "$_rm_o" = "/dev/stdout" ] || [ "$_rm_o" = "-" ]; then exec 4>&1; elif [ "$_rm_o" = "/dev/stderr" ]; then exec 4>&2; elif ( : >> "$_rm_o" ) 2>/dev/null; then exec 4>> "$_rm_o"; else exec 4>&1; fi
  TTY_FDS_OPEN="true"; _AM_DEF_PANEL="${PANEL_URL:-${PANEL_URL_DEFAULT:-}}"; _AM_DEF_REL="${RELEASE_VERSION:-}"; _AM_DEF_FB="${FALLBACK_RELEASE_VERSION:-}"; _AM_DEF_ACCEL_URL="${GITHUB_ACCELERATOR_URL:-}"; _AM_DEF_ACCEL_EN="${GITHUB_ACCELERATOR_ENABLED:-false}"; _AM_INIT_PX="${JUSTFORWARD_AGENT_PROXY:-}"; _AM_INIT_PX_EXP="${PROXY_EXPLICIT:-false}"; MENU_EOF="false"
  while :; do
    _rm_sn="$(list_installed_slots)"; _rm_cnt="$(slots_count "$_rm_sn")"
    printf '======================================\n  JustForward Agent 交互式管理菜单\n======================================\n' >&4
    if [ "$_rm_cnt" -eq 0 ]; then printf '当前主机未安装任何 JustForward Agent 实例\n' >&4; else printf '当前主机已安装的 Agent 实例 (%s):\n' "$_rm_cnt" >&4; am_print_slots "$_rm_sn" "$_rm_cnt"; fi
    printf '%s\n' '--------------------------------------' '  1) 安装 / 接入面板节点  2) 升级已安装的 Agent' '  3) 安装 / 补装转发组件  4) 启停 / 重启 Agent 服务' '  5) 查看状态与最近日志    6) 卸载 Agent    0) 退出' '--------------------------------------' >&4
    am_tty_read "请选择操作 [0-6]: " || { printf '\n' >&4; break; }
    case "$(am_trim "$AM_REPLY")" in
      1) _m1_pr="请输入面板地址 (例如 https://panel.example.com，输入 q 返回): "; [ -n "$_AM_DEF_PANEL" ] && _m1_pr="请输入面板地址 [默认: ${_AM_DEF_PANEL}] (输入 q 返回): "; _m1_ok=1
        while :; do am_tty_read "$_m1_pr" || { _m1_ok=0; break; }; _m1_p="$(am_trim "$AM_REPLY")"; case "$_m1_p" in q|Q) _m1_ok=0; break ;; esac; [ -z "$_m1_p" ] && _m1_p="$_AM_DEF_PANEL"; am_is_valid_http_url "$_m1_p" && break; printf '[错误] 面板地址格式无效。\n' >&4; done
        [ "$_m1_ok" = 1 ] && while :; do am_tty_read "请输入节点 Token (必填): " || { _m1_ok=0; break; }; _m1_t="$(am_trim "$AM_REPLY")"; [ -n "$_m1_t" ] && break; printf '[错误] 节点 Token 不能为空。\n' >&4; done
        _m1_px=""; [ "$_m1_ok" = 1 ] && while :; do am_tty_read "请输入代理地址 [回车直连，http(s)/socks5(h)://host:port，或 q 返回]: " || { _m1_ok=0; break; }; _m1_in="$(am_trim "$AM_REPLY")"; case "$_m1_in" in q|Q) _m1_ok=0; break ;; '') break ;; esac; _m1_px="$(validate_proxy_url "$_m1_in" 2>/dev/null)" && break; printf '[错误] 代理地址无效。\n' >&4; done
        [ "$_m1_ok" = 1 ] && am_prompt_dl_opts "安装" && am_run_subshell am_exec_action install "$_m1_p" "$_m1_t" "$_m1_px" "$AM_ACCEL_URL" "$AM_ACCEL_ENABLED" "$AM_VER_REL" "$AM_VER_FB" ;;
      2) am_select_slot "请选择要升级的 Agent 实例:" "all_default" "升级全部实例 [默认]"
        if [ "$AM_PICK_RESULT" = "empty" ]; then printf '[提示] 当前主机未安装任何 JustForward Agent 实例。\n' >&4; elif { [ "$AM_PICK_RESULT" = "all" ] || [ "$AM_PICK_RESULT" = "single" ]; } && am_prompt_dl_opts "升级"; then _m2_a="false"; [ "$AM_PICK_RESULT" = "all" ] && _m2_a="true"; am_run_subshell am_exec_action upgrade "$_m2_a" "$AM_PICK_SLOT" "$AM_PICK_PANEL" "$AM_ACCEL_URL" "$AM_ACCEL_ENABLED" "$AM_VER_REL" "$AM_VER_FB"; fi ;;
      3) printf '请选择要安装 / 补装的转发组件:\n  1) gost  2) realm  3) dataplane  4) nftables  5) iptables  6) socat  0) 返回\n' >&4; _m3_tl=""
        while :; do am_tty_read "请选择转发组件 [1-6 / 0 返回]: " || break; case "$(am_trim "$AM_REPLY")" in 1) _m3_tl=gost; break ;; 2) _m3_tl=realm; break ;; 3) _m3_tl=dataplane; break ;; 4) _m3_tl=nftables; break ;; 5) _m3_tl=iptables; break ;; 6) _m3_tl=socat; break ;; 0|q|Q) break ;; *) printf '[错误] 无效选择。\n' >&4 ;; esac; done
        if [ -n "$_m3_tl" ]; then _m3_sl=""; _m3_pn=""; _m3_pe="false"; _m3_go=1; if [ "$_m3_tl" = "gost" ] || [ "$_m3_tl" = "dataplane" ]; then am_select_slot "请选择目标 Agent 实例:" "single_only" ""; case "$AM_PICK_RESULT" in cancel|eof) _m3_go=0 ;; single) _m3_sl="$AM_PICK_SLOT"; [ -n "$AM_PICK_PANEL" ] && { _m3_pn="$AM_PICK_PANEL"; _m3_pe="true"; } ;; esac; fi; [ "$_m3_go" = 1 ] && am_run_subshell am_exec_action tool "$_m3_sl" "$_m3_pn" "$_m3_pe" "$_m3_tl"; fi ;;
      4) am_select_slot "请选择要控制的 Agent 实例:" "all_explicit" "全部已安装实例"
        if [ "$AM_PICK_RESULT" = "empty" ]; then printf '[提示] 当前主机未安装任何 JustForward Agent 实例。\n' >&4; elif [ "$AM_PICK_RESULT" = "all" ] || [ "$AM_PICK_RESULT" = "single" ]; then _m4_a=""; while :; do am_tty_read "请选择操作 [1 重启 (默认) / 2 启动 / 3 停止 / 0 返回]: " || break; case "$(am_trim "$AM_REPLY")" in ''|1) _m4_a=restart; break ;; 2) _m4_a=start; break ;; 3) _m4_a=stop; break ;; 0|q|Q) break ;; *) printf '[错误] 无效选择。\n' >&4 ;; esac; done; [ -n "$_m4_a" ] && am_run_subshell am_exec_action svc "$_m4_a"; fi ;;
      5) am_select_slot "请选择要查看状态与日志的 Agent 实例:" "single_only" ""
        if [ "$AM_PICK_RESULT" = "empty" ]; then printf '[提示] 当前主机未安装任何 JustForward Agent 实例。\n' >&4; elif [ "$AM_PICK_RESULT" = "single" ]; then
          _m5_rc=0; set +e
          ( set -eu; activate_slot "$AM_PICK_SLOT"; _mgr="$(current_service_manager)"; _pids="$(find_slot_pids agent | tr '\n' ' ' | sed 's/[[:space:]]*$//')"
            printf '========== Agent 状态 (%s) ==========\n  面板: %s\n  配置: %s/config.json\n  程序: %s\n  服务: %s (%s)\n' "$SERVICE_NAME" "${AM_PICK_PANEL:-unknown}" "$CONFIG_DIR" "$GO_AGENT_BIN" "$_mgr" "$(slot_is_running && printf '运行中' || printf '已停止')" >&4
            [ -n "$_pids" ] && printf '  PID: %s\n' "$_pids" >&4; [ "$_mgr" = "systemd" ] && { systemctl status "$SERVICE_NAME" --no-pager 2>&1 | head -n 20 >&4 || true; }; [ "$_mgr" = "openrc" ] && { rc-service "$SERVICE_NAME" status >&4 2>&1 || true; }
            printf '%s\n' "---------- 最近 50 行日志 ----------" >&4; _lg=0; if [ "$_mgr" = "systemd" ] && command -v journalctl >/dev/null 2>&1; then _j="$(journalctl -u "$SERVICE_NAME" -n 50 --no-pager 2>/dev/null || true)"; [ -n "$_j" ] && { printf '%s\n' "$_j" >&4; _lg=1; }; fi
            for _f in "$LOG_DIR"/*.log; do [ -f "$_f" ] && { tail -n 50 "$LOG_DIR"/*.log 2>/dev/null >&4 || true; _lg=1; break; }; done; [ "$_lg" = 1 ] || printf '[提示] 暂无可查看的日志（目录: %s）。\n' "$LOG_DIR" >&4
          ) 3<&-; _m5_rc=$?; set -e; [ "$_m5_rc" -eq 0 ] || printf '[警告] 操作未完成 (退出码: %s)。\n' "$_m5_rc" >&4; fi ;;
      6) am_select_slot "请选择要卸载的 Agent 实例:" "all_explicit" "卸载全部实例"; _m6_a="false"; _m6_pe="false"
        case "$AM_PICK_RESULT" in cancel|eof) _m6_d="" ;; empty) _m6_d="默认 Agent 槽位 (${PRIMARY_SERVICE_NAME}) 及残留文件" ;; all) _m6_d="全部 ${AM_PICK_COUNT} 个 JustForward Agent 实例"; _m6_a="true" ;; single) _m6_d="Agent 实例 ${AM_PICK_SERVICE} (${AM_PICK_PANEL:-unknown})"; [ -n "$AM_PICK_PANEL" ] && _m6_pe="true" ;; esac
        if [ -n "$_m6_d" ] && am_tty_read "确认卸载 ${_m6_d}？此操作将停止服务并删除配置与转发规则 [y/N]: "; then case "$(am_trim "$AM_REPLY")" in y|Y|yes|YES) am_run_subshell am_exec_action uninstall "$_m6_a" "$AM_PICK_SLOT" "$AM_PICK_PANEL" "$_m6_pe" ;; *) printf '[信息] 已取消卸载。\n' >&4 ;; esac; fi ;;
      0|q|Q) printf '已退出 JustForward Agent 管理菜单。\n' >&4; break ;;
      '') printf '[提示] 请输入操作编号 0-6。\n' >&4 ;; *) printf '[错误] 无效选项，请输入 0-6。\n' >&4 ;;
    esac
    [ "${MENU_EOF:-false}" = "true" ] && { printf '\n' >&4; break; }; printf '\n' >&4
  done
  [ "${TTY_FDS_OPEN:-false}" = "true" ] && { exec 3<&- 4>&- 2>/dev/null || true; TTY_FDS_OPEN="false"; }; exit 0
}

if [ "${JUSTFORWARD_INSTALLER_LIB_ONLY:-0}" != "1" ]; then
  configure_options_and_proxy "$@" || { echo '[ERROR] Invalid installation options or proxy configuration; cancelled.' >&2; exit 1; }
  case "$ACTION" in
    help) show_help; exit 0 ;; menu) run_agent_interactive_menu ;; install) do_install "$AGENT_TOKEN" ;;
    upgrade|update) do_upgrade "$AGENT_TOKEN" ;; install-tool) do_install_tool "$TOOL_TARGET" ;;
    uninstall|remove|delete) do_uninstall ;; *) show_help; echo ""; echo "[信息] 未知操作: $ACTION"; exit 1 ;;
  esac; exit 0
fi
