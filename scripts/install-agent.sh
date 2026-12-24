#!/bin/sh
# JustForward Agent standalone installer (POSIX /bin/sh; supports optional GitHub accelerator with direct fallback)

# Alpine minimal bootstrap: install bash/curl/ca-certificates/jq when available before continuing.
if [ -f /etc/alpine-release ] && command -v apk >/dev/null 2>&1; then
  _jf_skip="false"
  for _jf_arg in "$@"; do case "$_jf_arg" in -h|--help|help) _jf_skip="true"; break ;; esac; done
  if [ "$_jf_skip" != "true" ] && { ! command -v curl >/dev/null 2>&1 || ! command -v jq >/dev/null 2>&1; }; then
    if [ "$(id -u)" -eq 0 ]; then apk add --no-cache bash curl ca-certificates jq >/dev/null 2>&1 || true
    elif command -v sudo >/dev/null 2>&1; then sudo apk add --no-cache bash curl ca-certificates jq >/dev/null 2>&1 || true
    elif command -v doas >/dev/null 2>&1; then doas apk add --no-cache bash curl ca-certificates jq >/dev/null 2>&1 || true; fi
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
REALM_VERSION="${JUSTFORWARD_REALM_VERSION:-2.9.6-justforward.3}"
# --- END JUSTFORWARD PANEL DEFAULTS ---

PANEL_URL_ENV_EXPLICIT="false"; [ "${PANEL_URL+x}" = "x" ] && [ -n "${PANEL_URL:-}" ] && PANEL_URL_ENV_EXPLICIT="true"
PROXY_ENV_EXPLICIT="false"; [ "${JUSTFORWARD_AGENT_PROXY+x}" = "x" ] && PROXY_ENV_EXPLICIT="true"
PANEL_URL="${PANEL_URL:-${PANEL_URL_DEFAULT:-}}"; AGENT_TOKEN="${AGENT_TOKEN:-${TOKEN_DEFAULT:-}}"
DEFAULT_GITHUB_REPO="https://github.com/retvyn/JustForward"
GITHUB_REPO="${JUSTFORWARD_GITHUB_REPO:-$DEFAULT_GITHUB_REPO}"
GITHUB_ACCELERATOR_ENABLED="${GITHUB_ACCELERATOR_ENABLED:-${GITHUB_ACCELERATOR_DEFAULT_ENABLED:-false}}"
GITHUB_ACCELERATOR_URL="${GITHUB_ACCELERATOR_URL:-${GITHUB_ACCELERATOR_DEFAULT_URL:-}}"
JUSTFORWARD_REALM_VERSION="${JUSTFORWARD_REALM_VERSION:-${REALM_VERSION:-2.9.6-justforward.3}}"; JUSTFORWARD_REALM_SHA256="${JUSTFORWARD_REALM_SHA256:-}"
JUSTFORWARD_AGENT_PROXY="${JUSTFORWARD_AGENT_PROXY:-}"; JUSTFORWARD_CURL_CONNECT_TIMEOUT="${JUSTFORWARD_CURL_CONNECT_TIMEOUT:-15}"
JUSTFORWARD_CURL_LOW_SPEED_LIMIT="${JUSTFORWARD_CURL_LOW_SPEED_LIMIT:-1024}"
JUSTFORWARD_CURL_LOW_SPEED_TIME="${JUSTFORWARD_CURL_LOW_SPEED_TIME:-${JUSTFORWARD_CURL_ASSET_LOW_SPEED_TIME:-20}}"
JUSTFORWARD_CURL_ASSET_LOW_SPEED_TIME="${JUSTFORWARD_CURL_ASSET_LOW_SPEED_TIME:-$JUSTFORWARD_CURL_LOW_SPEED_TIME}"
JUSTFORWARD_CURL_DIRECT_META_MAX_TIME="${JUSTFORWARD_CURL_DIRECT_META_MAX_TIME:-5}"
JUSTFORWARD_DIRECT_PROBE_TIMEOUT="${JUSTFORWARD_DIRECT_PROBE_TIMEOUT:-4}"
JUSTFORWARD_DIRECT_PROBE_MAX_TIME_MS="${JUSTFORWARD_DIRECT_PROBE_MAX_TIME_MS:-3000}"
JUSTFORWARD_DIRECT_PROBE_BYTES="${JUSTFORWARD_DIRECT_PROBE_BYTES:-262144}"
JUSTFORWARD_DIRECT_PROBE_MIN_BPS="${JUSTFORWARD_DIRECT_PROBE_MIN_BPS:-524288}"
JUSTFORWARD_FALLBACK_LOW_SPEED_LIMIT="${JUSTFORWARD_FALLBACK_LOW_SPEED_LIMIT:-65536}"
JUSTFORWARD_FALLBACK_LOW_SPEED_TIME="${JUSTFORWARD_FALLBACK_LOW_SPEED_TIME:-10}"
JUSTFORWARD_FORCE_GITHUB_ACCELERATOR="${JUSTFORWARD_FORCE_GITHUB_ACCELERATOR:-false}"

SERVICE_NAME="${SERVICE_NAME:-justforward-agent}"; GO_AGENT_BIN="${GO_AGENT_BIN:-/usr/local/bin/justforward-agent}"
RUNTIME_BIN="${RUNTIME_BIN:-/usr/local/bin/justforward-runtime}"; DATAPLANE_BIN="${DATAPLANE_BIN:-/usr/local/bin/justforward-dataplane}"
CONFIG_DIR="${CONFIG_DIR:-/etc/justforward/agent}"
LEGACY_CONFIG_DIR="${LEGACY_CONFIG_DIR:-/etc/justforward-agent}"; RUNTIME_CONFIG_DIR="${RUNTIME_CONFIG_DIR:-/etc/justforward/runtime}"
REALM_CONFIG_DIR="${REALM_CONFIG_DIR:-/etc/justforward/realm}"; AGENT_RUN_DIR="${AGENT_RUN_DIR:-/run/justforward-agent}"
LOG_DIR="${LOG_DIR:-/var/log/justforward-agent}"; STATE_DIR="${STATE_DIR:-/var/lib/justforward-agent}"
PID_FILE="${PID_FILE:-/run/justforward-agent.pid}"
PRIMARY_SERVICE_NAME="$SERVICE_NAME"; PRIMARY_GO_AGENT_BIN="$GO_AGENT_BIN"; PRIMARY_RUNTIME_BIN="$RUNTIME_BIN"; PRIMARY_DATAPLANE_BIN="$DATAPLANE_BIN"
PRIMARY_CONFIG_DIR="$CONFIG_DIR"; PRIMARY_LEGACY_CONFIG_DIR="$LEGACY_CONFIG_DIR"; PRIMARY_RUNTIME_CONFIG_DIR="$RUNTIME_CONFIG_DIR"
PRIMARY_REALM_CONFIG_DIR="$REALM_CONFIG_DIR"; PRIMARY_AGENT_RUN_DIR="$AGENT_RUN_DIR"; PRIMARY_LOG_DIR="$LOG_DIR"
PRIMARY_STATE_DIR="$STATE_DIR"; PRIMARY_PID_FILE="$PID_FILE"
JF_ETC_ROOT="${JUSTFORWARD_ETC_ROOT:-$(dirname "$PRIMARY_CONFIG_DIR")}"
JF_INSTANCES_DIR="${JUSTFORWARD_INSTANCES_DIR:-${JF_ETC_ROOT}/instances}"
JF_LIB_BIN_ROOT="${JUSTFORWARD_LIB_BIN_ROOT:-/usr/local/lib/justforward}"
JF_VAR_LIB_ROOT="${JUSTFORWARD_VAR_LIB_ROOT:-$(dirname "$PRIMARY_STATE_DIR")}"
JF_VAR_LOG_ROOT="${JUSTFORWARD_VAR_LOG_ROOT:-$(dirname "$PRIMARY_LOG_DIR")}"
JF_RUN_ROOT="${JUSTFORWARD_RUN_ROOT:-$(dirname "$PRIMARY_AGENT_RUN_DIR")}"
ACTIVE_SLOT_ID="primary"; ACTIVE_SLOT_KEY=""; TARGET_SLOT_ID=""; ALL_INSTANCES="false"
INSTALLER_LOCK_DIR="${JUSTFORWARD_INSTALLER_LOCK_DIR:-}"; INSTALLER_LOCK_HELD="false"
INITIAL_ARGC="$#"; TTY_IN="${JUSTFORWARD_TTY_IN:-/dev/tty}"; TTY_OUT="${JUSTFORWARD_TTY_OUT:-/dev/tty}"
TTY_FDS_OPEN="false"; MENU_EOF="false"; ACTION=""; TOOL_TARGET=""
PANEL_URL_EXPLICIT="${PANEL_URL_ENV_EXPLICIT:-false}"; TOKEN_EXPLICIT="false"
PROXY_EXPLICIT="${PROXY_ENV_EXPLICIT:-false}"; NO_SERVICE="false"; SHA256_CACHE_DIR=""; GITHUB_DIRECT_PREFERENCE=""

cleanup_tmp() {
  [ -n "${SHA256_CACHE_DIR:-}" ] && rm -rf "$SHA256_CACHE_DIR" 2>/dev/null || true
  if [ "${INSTALLER_LOCK_HELD:-false}" = "true" ] && [ -n "${INSTALLER_LOCK_DIR:-}" ]; then
    _ct_owner="$(tr -d '[:space:]' < "$INSTALLER_LOCK_DIR/pid" 2>/dev/null || true)"
    if [ -z "$_ct_owner" ] || [ "$_ct_owner" = "$$" ]; then rm -rf "$INSTALLER_LOCK_DIR" 2>/dev/null || true; fi
    INSTALLER_LOCK_HELD="false"
  fi
}
trap cleanup_tmp EXIT
trap 'cleanup_tmp; exit 130' INT
trap 'cleanup_tmp; exit 143' TERM HUP

is_enabled_value() {
  case "${1:-}" in 1|true|TRUE|yes|YES|y|Y|on|ON) return 0 ;; *) return 1 ;; esac
}

trim_trailing_slashes() {
  _tts_val="${1:-}"
  while [ "${_tts_val%/}" != "$_tts_val" ]; do _tts_val="${_tts_val%/}"; done
  printf '%s' "$_tts_val"
}

github_url() {
  _gu_raw="$1"
  if is_enabled_value "${GITHUB_ACCELERATOR_ENABLED:-false}" && [ -n "${GITHUB_ACCELERATOR_URL:-}" ]; then
    _gu_accel="$(trim_trailing_slashes "$GITHUB_ACCELERATOR_URL")"
    _gu_repo="$(trim_trailing_slashes "${GITHUB_REPO:-$DEFAULT_GITHUB_REPO}")"
    case "$_gu_raw" in
      "${_gu_accel}"|"${_gu_accel}"/*) printf '%s' "$_gu_raw" ;;
      "${_gu_repo}"/*|http://github.com/*|https://github.com/*|http://*.github.com/*|https://*.github.com/*|http://githubusercontent.com/*|https://githubusercontent.com/*|http://*.githubusercontent.com/*|https://*.githubusercontent.com/*)
        printf '%s/%s' "$_gu_accel" "$_gu_raw" ;;
      *) printf '%s' "$_gu_raw" ;;
    esac
  else
    printf '%s' "$_gu_raw"
  fi
}

release_asset_url() {
  printf '%s/releases/download/%s/%s' "$(trim_trailing_slashes "${GITHUB_REPO:-$DEFAULT_GITHUB_REPO}")" "$1" "$2"
}

github_repo_slug() {
  _grs_raw="$(trim_trailing_slashes "$GITHUB_REPO")"; _grs_raw="${_grs_raw%.git}"
  case "$_grs_raw" in
    https://github.com/*) printf '%s' "${_grs_raw#https://github.com/}" ;;
    http://github.com/*) printf '%s' "${_grs_raw#http://github.com/}" ;;
    */*) printf '%s' "$_grs_raw" ;;
    *) printf 'retvyn/JustForward' ;;
  esac
}

is_valid_release_version() {
  _ivrv_ver="${1#[vV]}"; [ -n "$_ivrv_ver" ] || return 1
  printf '%s' "$_ivrv_ver" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' || return 1
  case "$_ivrv_ver" in *..*) return 1 ;; esac
  [ "$_ivrv_ver" != "0.0.0-dev" ]
}

run_wget() {
  case "${JUSTFORWARD_AGENT_PROXY:-}" in
    socks*) ( unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY; wget "$@" ) ;;
    *) wget "$@" ;;
  esac
}

http_get_stdout() {
  _hgs_url="$1"; _hgs_accept="${2:-}"; _hgs_max="${3:-${JUSTFORWARD_CURL_META_MAX_TIME:-20}}"
  _hgs_ct="$JUSTFORWARD_CURL_CONNECT_TIMEOUT"
  case "$_hgs_max" in ''|*[!0-9]*) _hgs_max=20 ;; esac
  case "$_hgs_ct" in ''|*[!0-9]*) _hgs_ct=15 ;; esac
  [ "$_hgs_ct" -gt "$_hgs_max" ] && _hgs_ct="$_hgs_max"
  if command -v curl >/dev/null 2>&1; then
    _hgs_retry=2; [ "$_hgs_max" -le 6 ] && _hgs_retry=0
    if [ -n "$_hgs_accept" ]; then curl -fsSL --retry "$_hgs_retry" --connect-timeout "$_hgs_ct" --max-time "$_hgs_max" -H "Accept: $_hgs_accept" "$_hgs_url" 2>/dev/null
    else curl -fsSL --retry "$_hgs_retry" --connect-timeout "$_hgs_ct" --max-time "$_hgs_max" "$_hgs_url" 2>/dev/null; fi
    return $?
  fi
  if command -v wget >/dev/null 2>&1; then
    if [ -n "$_hgs_accept" ]; then run_wget -q -T "$_hgs_ct" --header="Accept: $_hgs_accept" -O - "$_hgs_url" 2>/dev/null || run_wget -q -T "$_hgs_ct" -O - "$_hgs_url" 2>/dev/null
    else run_wget -q -T "$_hgs_ct" -O - "$_hgs_url" 2>/dev/null; fi
    return $?
  fi
  return 1
}

http_get_effective_url() {
  _hge_url="$1"; _hge_max="${2:-${JUSTFORWARD_CURL_META_MAX_TIME:-20}}"
  _hge_ct="$JUSTFORWARD_CURL_CONNECT_TIMEOUT"
  case "$_hge_max" in ''|*[!0-9]*) _hge_max=20 ;; esac
  case "$_hge_ct" in ''|*[!0-9]*) _hge_ct=15 ;; esac
  [ "$_hge_ct" -gt "$_hge_max" ] && _hge_ct="$_hge_max"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSLI --connect-timeout "$_hge_ct" --max-time "$_hge_max" -o /dev/null -w '%{url_effective}' "$_hge_url" 2>/dev/null || true
    return 0
  fi
  if command -v wget >/dev/null 2>&1; then
    _hge_headers=""
    if ! _hge_headers="$(run_wget -S --spider -T "$_hge_ct" "$_hge_url" 2>&1)"; then
      case "$_hge_headers" in *[Ll]ocation:*) ;; *) _hge_headers="$(run_wget -q -S -T "$_hge_ct" -O /dev/null "$_hge_url" 2>&1 || true)" ;; esac
    fi
    printf '%s\n' "$_hge_headers" | sed -nE 's/^[[:space:]]*[Ll]ocation:[[:space:]]*([^[:space:]]+).*/\1/p' | tail -n 1 || true
    return 0
  fi
  return 1
}

http_download_file() {
  _hdf_url="$1"; _hdf_dest="$2"
  _hdf_speed_limit="${3:-$JUSTFORWARD_CURL_LOW_SPEED_LIMIT}"
  _hdf_speed_time="${4:-$JUSTFORWARD_CURL_LOW_SPEED_TIME}"
  _hdf_max_time="${5:-}"
  _hdf_ct="$JUSTFORWARD_CURL_CONNECT_TIMEOUT"
  case "$_hdf_ct" in ''|*[!0-9]*) _hdf_ct=15 ;; esac
  if [ -n "$_hdf_max_time" ]; then
    case "$_hdf_max_time" in ''|*[!0-9]*) _hdf_max_time="" ;; esac
    if [ -n "$_hdf_max_time" ] && [ "$_hdf_ct" -gt "$_hdf_max_time" ]; then _hdf_ct="$_hdf_max_time"; fi
  fi
  if command -v curl >/dev/null 2>&1; then
    if [ -n "$_hdf_max_time" ]; then
      curl -fsSL --connect-timeout "$_hdf_ct" --max-time "$_hdf_max_time" --speed-limit "$_hdf_speed_limit" --speed-time "$_hdf_speed_time" "$_hdf_url" -o "$_hdf_dest" 2>/dev/null
    else
      curl -fsSL --connect-timeout "$_hdf_ct" --speed-limit "$_hdf_speed_limit" --speed-time "$_hdf_speed_time" "$_hdf_url" -o "$_hdf_dest" 2>/dev/null
    fi
    return $?
  fi
  if command -v wget >/dev/null 2>&1; then
    case "${JUSTFORWARD_AGENT_PROXY:-}" in socks*) echo "[警告] wget 不支持 SOCKS 代理，正在尝试直连或请先安装 curl" >&2 ;; esac
    run_wget -q -T "$_hdf_ct" -O "$_hdf_dest" "$_hdf_url" 2>/dev/null
    return $?
  fi
  return 1
}

extract_release_tags_from_json() {
  if command -v jq >/dev/null 2>&1; then
    jq -r 'if type == "array" then .[] | select(type == "object" and .draft != true) | .tag_name // empty elif type == "object" and .draft != true then .tag_name // empty else empty end' 2>/dev/null || true
    return 0
  fi
  awk '
    BEGIN { in_str=0; esc=0; depth=0; arr=0; root_set=0; top_arr=0; want_val=0; cur_key=""; bare=""; tok=""; tag=""; draft=""; keep=0 }
    {
      line = $0 "\n"; n = length(line)
      for (i = 1; i <= n; i++) {
        c = substr(line, i, 1)
        if (in_str) {
          if (esc) { if (keep) tok = tok c; esc = 0 }
          else if (c == "\\") esc = 1
          else if (c == "\"") {
            in_str = 0
            if (depth == 1 && arr == top_arr) { if (want_val) { if (cur_key == "tag_name") tag = tok; want_val = 0; cur_key = "" } else cur_key = tok }
            tok = ""; keep = 0
          } else if (keep) tok = tok c
          continue
        }
        if (c == " " || c == "\t" || c == "\r" || c == "\n") continue
        if (!root_set) { root_set = 1; top_arr = (c == "[") ? 1 : 0 }
        if (c == "\"") { in_str = 1; tok = ""; keep = (depth == 1 && arr == top_arr && (!want_val || cur_key == "tag_name")) ? 1 : 0; continue }
        if (c == "{") { depth++; if (depth == 1 && arr == top_arr) { tag=""; draft=""; want_val=0; cur_key=""; bare="" }; continue }
        if (c == "}") {
          if (depth == 1 && arr == top_arr) { if (want_val && cur_key == "draft") draft = bare; if (tag != "" && draft != "true") print tag; tag=""; draft=""; want_val=0; cur_key=""; bare="" }
          if (depth > 0) depth--; continue
        }
        if (c == "[") { arr++; continue }
        if (c == "]") { if (arr > 0) arr--; continue }
        if (depth == 1 && arr == top_arr) {
          if (c == ":") { want_val = 1; bare = "" }
          else if (c == ",") { if (want_val && cur_key == "draft") draft = bare; want_val = 0; cur_key = ""; bare = "" }
          else if (want_val) bare = bare c
        }
      }
    }
  ' 2>/dev/null || true
}

release_tag_from_api_url() {
  http_get_stdout "$1" "application/vnd.github+json" "${2:-}" | extract_release_tags_from_json | while IFS= read -r _rtfa_cand; do
    if is_valid_release_version "$_rtfa_cand"; then printf '%s' "${_rtfa_cand#[vV]}"; break; fi
  done || true
}

release_tag_from_redirect_url() {
  _rtfr_max="${2:-}"
  _rtfr_eff="$(http_get_effective_url "$1" "$_rtfr_max" || true)"
  case "$_rtfr_eff" in
    */releases/tag/*)
      _rtfr_tag="$(printf '%s' "${_rtfr_eff##*/releases/tag/}" | sed -E 's/[?#\/].*$//')"
      if is_valid_release_version "$_rtfr_tag"; then printf '%s' "${_rtfr_tag#[vV]}"; return 0; fi ;;
  esac
  # Fallback for proxy mirrors that reject HEAD or follow 302 redirects server-side without exposing /releases/tag/ in url_effective.
  _rtfr_html="$(http_get_stdout "$1" "text/html,application/xhtml+xml" "$_rtfr_max" || true)"
  if [ -n "$_rtfr_html" ]; then
    _rtfr_tag="$(printf '%s\n' "$_rtfr_html" | sed -nE 's/.*\/releases\/tag\/(v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?).*/\1/p' | head -n 1 || true)"
    if is_valid_release_version "$_rtfr_tag"; then printf '%s' "${_rtfr_tag#[vV]}"; return 0; fi
  fi
  return 0
}

resolve_latest_release_version() {
  _rlrv_slug="$(github_repo_slug)"; _rlrv_repo="$(trim_trailing_slashes "$GITHUB_REPO")"
  _rlrv_api="${JUSTFORWARD_GITHUB_API_URL:-https://api.github.com/repos/${_rlrv_slug}/releases/latest}"
  _rlrv_latest="${JUSTFORWARD_GITHUB_LATEST_URL:-${_rlrv_repo}/releases/latest}"
  _rlrv_warned="false"; _rlrv_tag=""; _rlrv_direct_max="${JUSTFORWARD_CURL_DIRECT_META_MAX_TIME:-5}"
  _rlrv_prefer_accel="false"
  if is_enabled_value "${JUSTFORWARD_FORCE_GITHUB_ACCELERATOR:-false}" || [ "${GITHUB_DIRECT_PREFERENCE:-}" = "accel" ]; then
    _rlrv_prefer_accel="true"
  fi
  if [ -z "${JUSTFORWARD_GITHUB_API_URL:-}" ] || [ -n "${JUSTFORWARD_GITHUB_LATEST_URL:-}" ]; then
    _rlrv_accel_latest="$(github_url "$_rlrv_latest")"
    if [ "$_rlrv_accel_latest" != "$_rlrv_latest" ] && [ "$_rlrv_prefer_accel" != "true" ]; then
      _rlrv_tag="$(release_tag_from_redirect_url "$_rlrv_latest" "$_rlrv_direct_max")"
      if is_valid_release_version "$_rlrv_tag"; then printf '%s' "${_rlrv_tag#[vV]}"; return 0; fi
      _rlrv_prefer_accel="true"
    fi
    if [ "$_rlrv_accel_latest" != "$_rlrv_latest" ]; then
      _rlrv_tag="$(release_tag_from_redirect_url "$_rlrv_accel_latest")"
      if is_valid_release_version "$_rlrv_tag"; then printf '%s' "${_rlrv_tag#[vV]}"; return 0; fi
      echo "[警告] GitHub 加速通道获取最新版本失败，回退到直连 GitHub" >&2
      _rlrv_warned="true"
    fi
    _rlrv_tag="$(release_tag_from_redirect_url "$_rlrv_latest")"
    if is_valid_release_version "$_rlrv_tag"; then printf '%s' "${_rlrv_tag#[vV]}"; return 0; fi
  fi
  _rlrv_accel_api="$(github_url "$_rlrv_api")"
  if [ "$_rlrv_accel_api" != "$_rlrv_api" ] && [ "$_rlrv_prefer_accel" != "true" ]; then
    _rlrv_tag="$(release_tag_from_api_url "$_rlrv_api" "$_rlrv_direct_max")"
    if is_valid_release_version "$_rlrv_tag"; then printf '%s' "${_rlrv_tag#[vV]}"; return 0; fi
    _rlrv_prefer_accel="true"
  fi
  if [ "$_rlrv_accel_api" != "$_rlrv_api" ]; then
    _rlrv_tag="$(release_tag_from_api_url "$_rlrv_accel_api")"
    if is_valid_release_version "$_rlrv_tag"; then printf '%s' "${_rlrv_tag#[vV]}"; return 0; fi
    if [ "$_rlrv_warned" != "true" ]; then
      echo "[警告] GitHub 加速通道获取最新版本失败，回退到直连 GitHub" >&2
      _rlrv_warned="true"
    fi
  fi
  _rlrv_tag="$(release_tag_from_api_url "$_rlrv_api")"
  if is_valid_release_version "$_rlrv_tag"; then printf '%s' "${_rlrv_tag#[vV]}"; return 0; fi
  _rlrv_releases=""
  case "$_rlrv_api" in
    */releases/latest) _rlrv_releases="${_rlrv_api%/latest}?per_page=15" ;;
    *) if [ -z "${JUSTFORWARD_GITHUB_API_URL:-}" ]; then _rlrv_releases="https://api.github.com/repos/${_rlrv_slug}/releases?per_page=15"; fi ;;
  esac
  if [ -n "$_rlrv_releases" ]; then
    _rlrv_accel_releases="$(github_url "$_rlrv_releases")"
    if [ "$_rlrv_accel_releases" != "$_rlrv_releases" ] && [ "$_rlrv_prefer_accel" != "true" ]; then
      _rlrv_tag="$(release_tag_from_api_url "$_rlrv_releases" "$_rlrv_direct_max")"
      if is_valid_release_version "$_rlrv_tag"; then printf '%s' "${_rlrv_tag#[vV]}"; return 0; fi
    fi
    if [ "$_rlrv_accel_releases" != "$_rlrv_releases" ]; then
      _rlrv_tag="$(release_tag_from_api_url "$_rlrv_accel_releases")"
      if is_valid_release_version "$_rlrv_tag"; then printf '%s' "${_rlrv_tag#[vV]}"; return 0; fi
    fi
    _rlrv_tag="$(release_tag_from_api_url "$_rlrv_releases")"
    if is_valid_release_version "$_rlrv_tag"; then printf '%s' "${_rlrv_tag#[vV]}"; return 0; fi
  fi
  echo "[错误] 无法从 GitHub Releases 自动解析最新版本，请使用 --version 指定版本、配置 --github-accelerator 或检查网络" >&2
  return 1
}

ensure_release_version() {
  if [ -n "$RELEASE_VERSION" ]; then
    is_valid_release_version "$RELEASE_VERSION" || { echo "[错误] 无效的 Release 版本号: ${RELEASE_VERSION}" >&2; return 1; }
    RELEASE_VERSION="${RELEASE_VERSION#[vV]}"; return 0
  fi
  RELEASE_VERSION="$(resolve_latest_release_version)"
}

read_json_string_field() {
  _rjsf_file="$1"; _rjsf_key="$2"; [ -f "$_rjsf_file" ] || return 1
  if command -v jq >/dev/null 2>&1; then
    jq -er "if type == \"object\" and (.${_rjsf_key} == null or (.${_rjsf_key} | type == \"string\")) then (.${_rjsf_key} // \"\") else error(\"invalid config\") end" "$_rjsf_file" 2>/dev/null
    return $?
  fi
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import json,sys; d=json.load(open(sys.argv[1],encoding="utf-8")); v=d.get(sys.argv[2],"") if isinstance(d,dict) else None; v="" if v is None and isinstance(d,dict) else v; sys.exit(1) if not isinstance(d,dict) or not isinstance(v,str) else sys.stdout.write(v)' "$_rjsf_file" "$_rjsf_key" 2>/dev/null
    return $?
  fi
  LC_ALL=C awk -v target="$_rjsf_key" '
    function hexval(ch, idx) { idx = index("0123456789abcdef", tolower(ch)); return idx > 0 ? idx - 1 : -1 }
    function decode_u4(s, d0, d1, d2, d3, cp) {
      if (length(s) != 4) return ""
      d0=hexval(substr(s,1,1)); d1=hexval(substr(s,2,1)); d2=hexval(substr(s,3,1)); d3=hexval(substr(s,4,1))
      if (d0<0 || d1<0 || d2<0 || d3<0) return ""
      cp = ((d0*16 + d1)*16 + d2)*16 + d3; if (cp == 0) return ""
      if (cp < 128) return sprintf("%c", cp)
      if (cp < 2048) return sprintf("%c%c", 192+int(cp/64), 128+(cp%64))
      return sprintf("%c%c%c", 224+int(cp/4096), 128+(int(cp/64)%64), 128+(cp%64))
    }
    BEGIN { in_str=0; esc=0; u_rem=0; u_buf=""; depth=0; arr=0; seen_obj=0; want_val=0; cur_key=""; tok=""; keep=0; found=0; res=""; valid=1; val_kind=""; bare="" }
    {
      line = $0 "\n"; n = length(line)
      for (i = 1; i <= n; i++) {
        c = substr(line, i, 1)
        if (in_str) {
          if (u_rem > 0) {
            u_buf = u_buf c; u_rem--
            if (u_rem == 0) { if (keep) { dec = decode_u4(u_buf); if (dec == "") { valid = 0; exit 1 }; tok = tok dec }; u_buf = "" }
          } else if (esc) {
            if (c == "u") { u_rem = 4; u_buf = "" }
            else {
              if (keep) {
                if (c == "n") tok = tok "\n"; else if (c == "r") tok = tok "\r"; else if (c == "t") tok = tok "\t"
                else if (c == "b") tok = tok "\b"; else if (c == "f") tok = tok "\f"
                else if (c == "\"" || c == "\\" || c == "/") tok = tok c; else { valid = 0; exit 1 }
              }
              esc = 0; continue
            }
            esc = 0
          } else if (c == "\\") esc = 1
          else if (c == "\"") {
            in_str = 0
            if (depth == 1 && arr == 0) { if (want_val) { val_kind = "str"; if (cur_key == target) { res = tok; found = 1 } } else cur_key = tok }
            tok = ""; keep = 0
          } else if (keep) tok = tok c
          continue
        }
        if (c == " " || c == "\t" || c == "\r" || c == "\n") continue
        if (!seen_obj) { if (c != "{") { valid = 0; exit 1 }; seen_obj = 1 } else if (depth == 0) { valid = 0; exit 1 }
        if (c == "\"") { if (depth == 1 && arr == 0 && want_val && val_kind != "") { valid = 0; exit 1 }; in_str = 1; tok = ""; keep = (depth == 1 && arr == 0 && (!want_val || cur_key == target)) ? 1 : 0; continue }
        if (c == "{") { if (depth == 1 && arr == 0 && want_val) { if (cur_key == target) { valid = 0; exit 1 }; val_kind = "obj" }; depth++; continue }
        if (c == "}") {
          if (depth == 1 && arr == 0 && want_val && cur_key == target && val_kind == "") { if (bare != "null") { valid = 0; exit 1 }; res = ""; found = 1 }
          if (depth > 0) depth--; if (depth == 1 && arr == 0) { want_val = 0; cur_key = ""; bare = ""; val_kind = "" }; continue
        }
        if (c == "[") { if (depth == 1 && arr == 0 && want_val) { if (cur_key == target) { valid = 0; exit 1 }; val_kind = "arr" }; arr++; continue }
        if (c == "]") { if (arr > 0) arr--; continue }
        if (depth == 1 && arr == 0) {
          if (c == ":") { if (want_val) { valid = 0; exit 1 }; want_val = 1; bare = ""; val_kind = "" }
          else if (c == ",") { if (want_val && cur_key == target && val_kind == "") { if (bare != "null") { valid = 0; exit 1 }; res = ""; found = 1 }; want_val = 0; cur_key = ""; bare = ""; val_kind = "" }
          else if (want_val) { if (val_kind != "") { valid = 0; exit 1 }; bare = bare c }
        }
      }
    }
    END { if (in_str || esc || u_rem > 0 || !valid || !seen_obj || depth != 0 || arr != 0) exit 1; if (found) printf "%s", res }
  ' "$_rjsf_file" 2>/dev/null
}

validate_proxy_url() {
  _vpu_val="$1"; [ -n "$_vpu_val" ] || { printf ''; return 0; }
  _vpu_nl="$(printf '\n_')"; _vpu_nl="${_vpu_nl%_}"; _vpu_cr="$(printf '\r')"; _vpu_tab="$(printf '\t')"
  case "$_vpu_val" in http://*|https://*|socks5://*|socks5h://*) ;; *) echo '[ERROR] Unsupported proxy scheme.' >&2; return 1 ;; esac
  case "$_vpu_val" in *"$_vpu_nl"*|*"$_vpu_cr"*|*"$_vpu_tab"*|*' '*|*'?'*|*'#'*) echo '[ERROR] Invalid proxy URL.' >&2; return 1 ;; esac
  _vpu_auth="${_vpu_val#*://}"; _vpu_ep="${_vpu_auth##*@}"; _vpu_port="${_vpu_ep##*:}"
  case "$_vpu_auth" in */*|'') return 1 ;; esac
  case "$_vpu_port" in ''|*[!0-9]*) return 1 ;; esac
  [ "${#_vpu_port}" -le 5 ] && [ "$_vpu_port" -ge 1 ] && [ "$_vpu_port" -le 65535 ] && [ "$_vpu_ep" != "$_vpu_port" ] && [ -n "${_vpu_ep%:*}" ] || return 1
  case "$_vpu_val" in socks5://*) _vpu_val="socks5h://${_vpu_val#socks5://}" ;; esac
  printf '%s' "$_vpu_val"
}

export_proxy_env() {
  JUSTFORWARD_AGENT_PROXY="$1"
  unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY no_proxy NO_PROXY
  case "$JUSTFORWARD_AGENT_PROXY" in
    socks5://*|socks5h://*) export JUSTFORWARD_AGENT_PROXY all_proxy="$JUSTFORWARD_AGENT_PROXY" ALL_PROXY="$JUSTFORWARD_AGENT_PROXY" no_proxy="" NO_PROXY="" ;;
    *) export JUSTFORWARD_AGENT_PROXY http_proxy="$JUSTFORWARD_AGENT_PROXY" https_proxy="$JUSTFORWARD_AGENT_PROXY" all_proxy="$JUSTFORWARD_AGENT_PROXY" HTTP_PROXY="$JUSTFORWARD_AGENT_PROXY" HTTPS_PROXY="$JUSTFORWARD_AGENT_PROXY" ALL_PROXY="$JUSTFORWARD_AGENT_PROXY" no_proxy="" NO_PROXY="" ;;
  esac
}

configure_proxy_env() {
  case "${ACTION:-}" in menu|uninstall|remove|delete|help) return 0 ;; esac
  if [ "$PROXY_EXPLICIT" = "false" ]; then
    JUSTFORWARD_AGENT_PROXY=""
    if [ "${1:-}" != "--startup" ]; then
      for _cpe_file in "$CONFIG_DIR/config.json" "$LEGACY_CONFIG_DIR/config.json"; do
        if [ -f "$_cpe_file" ]; then
          JUSTFORWARD_AGENT_PROXY="$(read_json_string_field "$_cpe_file" "proxyUrl")" || { echo '[ERROR] Invalid Agent proxy configuration.' >&2; return 1; }
          break
        fi
      done
    fi
  fi
  JUSTFORWARD_AGENT_PROXY="$(validate_proxy_url "${JUSTFORWARD_AGENT_PROXY:-}")" || return 1
  export_proxy_env "$JUSTFORWARD_AGENT_PROXY"
}

configure_options_and_proxy() {
  _cop_argc="${INITIAL_ARGC:-$#}"; _cop_val="${JUSTFORWARD_AGENT_PROXY:-}"
  [ "${PROXY_ENV_EXPLICIT:-false}" = "true" ] && PROXY_EXPLICIT="true"
  ACTION=""; AGENT_TOKEN="${AGENT_TOKEN:-${TOKEN_DEFAULT:-}}"; TOOL_TARGET=""; ALL_INSTANCES="false"
  while [ "$#" -gt 0 ]; do
    case "$1" in
      install|upgrade|update|uninstall|remove|delete|install-tool) [ -z "$ACTION" ] || return 1; ACTION="$1"; shift ;;
      menu|interactive|--menu|-i) [ -z "$ACTION" ] || return 1; ACTION="menu"; shift ;;
      --uninstall|-u) [ -z "$ACTION" ] || return 1; ACTION="uninstall"; shift ;;
      --upgrade) [ -z "$ACTION" ] || return 1; ACTION="upgrade"; shift ;;
      --all) ALL_INSTANCES="true"; shift ;;
      --install-tool) [ -z "$ACTION" ] && [ "$#" -ge 2 ] && [ -n "$2" ] || return 1; ACTION="install-tool"; TOOL_TARGET="$2"; shift 2 ;;
      --panel|-p|--panel-url) [ "$#" -ge 2 ] && [ -n "$2" ] || return 1; PANEL_URL="$2"; PANEL_URL_EXPLICIT="true"; shift 2 ;;
      --panel=*|--panel-url=*) PANEL_URL="${1#*=}"; [ -n "$PANEL_URL" ] || return 1; PANEL_URL_EXPLICIT="true"; shift ;;
      --token|-t) [ "$#" -ge 2 ] && [ -n "$2" ] || return 1; AGENT_TOKEN="$2"; TOKEN_EXPLICIT="true"; shift 2 ;;
      --token=*) AGENT_TOKEN="${1#*=}"; TOKEN_EXPLICIT="true"; shift ;;
      --version) [ "$#" -ge 2 ] && [ -n "$2" ] || return 1; RELEASE_VERSION="$2"; shift 2 ;;
      --version=*) RELEASE_VERSION="${1#*=}"; [ -n "$RELEASE_VERSION" ] || return 1; shift ;;
      --github-accelerator) [ "$#" -ge 2 ] && [ -n "$2" ] || return 1; GITHUB_ACCELERATOR_URL="$2"; GITHUB_ACCELERATOR_ENABLED="true"; shift 2 ;;
      --github-accelerator=*) GITHUB_ACCELERATOR_URL="${1#*=}"; GITHUB_ACCELERATOR_ENABLED="true"; shift ;;
      --no-github-accelerator) GITHUB_ACCELERATOR_URL=""; GITHUB_ACCELERATOR_ENABLED="false"; shift ;;
      --proxy) [ "$#" -ge 2 ] && [ -n "$2" ] || return 1; _cop_val="$2"; PROXY_EXPLICIT="true"; shift 2 ;;
      --proxy=*) _cop_val="${1#*=}"; PROXY_EXPLICIT="true"; shift ;;
      --no-proxy) _cop_val=""; PROXY_EXPLICIT="true"; shift ;;
      --no-service) NO_SERVICE="true"; shift ;;
      -h|--help|help) ACTION="help"; shift ;;
      --*) echo "[ERROR] Unknown option: $1" >&2; return 1 ;;
      *)
        if [ "$ACTION" = "install-tool" ] && [ -z "$TOOL_TARGET" ]; then TOOL_TARGET="$1"
        elif [ "$TOKEN_EXPLICIT" != "true" ] && { [ -z "$ACTION" ] || [ "$ACTION" = "install" ]; } && { [ -z "$AGENT_TOKEN" ] || [ "$AGENT_TOKEN" = "${TOKEN_DEFAULT:-}" ]; }; then
          AGENT_TOKEN="$1"; TOKEN_EXPLICIT="true"
        else return 1; fi
        shift ;;
    esac
  done
  PANEL_URL="$(trim_trailing_slashes "${PANEL_URL:-}")"; GITHUB_REPO="$(trim_trailing_slashes "${GITHUB_REPO:-}")"
  if is_enabled_value "${GITHUB_ACCELERATOR_ENABLED:-false}" && [ -n "${GITHUB_ACCELERATOR_URL:-}" ]; then
    GITHUB_ACCELERATOR_URL="$(trim_trailing_slashes "$GITHUB_ACCELERATOR_URL")"
    if ! is_valid_accel_url "$GITHUB_ACCELERATOR_URL"; then echo "[ERROR] Invalid GitHub accelerator URL: $GITHUB_ACCELERATOR_URL" >&2; return 1; fi
  else
    GITHUB_ACCELERATOR_URL="$(trim_trailing_slashes "${GITHUB_ACCELERATOR_URL:-}")"
  fi
  if [ -z "$ACTION" ]; then
    if [ -n "$AGENT_TOKEN" ]; then ACTION="install"
    elif [ "$_cop_argc" -eq 0 ] && tty_available; then ACTION="menu"
    else ACTION="help"; fi
  fi
  if [ "$ALL_INSTANCES" = "true" ]; then
    case "$ACTION" in upgrade|update|uninstall|remove|delete) ;; *) echo "[ERROR] --all is only supported with --upgrade or --uninstall." >&2; return 1 ;; esac
    if [ "$PANEL_URL_EXPLICIT" = "true" ] || [ "$TOKEN_EXPLICIT" = "true" ]; then echo "[ERROR] --all cannot be combined with --panel or --token." >&2; return 1; fi
  fi
  [ "$PROXY_EXPLICIT" = "true" ] && JUSTFORWARD_AGENT_PROXY="$_cop_val"
  configure_proxy_env --startup || return 1
}

tty_available() {
  [ "${JUSTFORWARD_NON_INTERACTIVE:-false}" != "true" ] || return 1
  _am_tty_in="${TTY_IN:-${JUSTFORWARD_TTY_IN:-/dev/tty}}"; _am_tty_out="${TTY_OUT:-${JUSTFORWARD_TTY_OUT:-/dev/tty}}"
  [ "${JUSTFORWARD_FORCE_TTY:-false}" = "true" ] && [ -r "$_am_tty_in" ] && return 0
  [ -r "$_am_tty_in" ] && [ -w "$_am_tty_out" ] || return 1
  if [ "$_am_tty_in" = "/dev/tty" ] || [ "$_am_tty_out" = "/dev/tty" ]; then ( : < "$_am_tty_in" && : >> "$_am_tty_out" ) 2>/dev/null || return 1; fi
  return 0
}

show_help() {
  cat <<'EOF'
======================================
  JustForward Agent 安装与管理工具
======================================

用法:
  交互式管理菜单（零参数自动进入，支持多实例管理）:
    curl -fsSL "https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh" | sh

  安装 Agent:
    curl -fsSL "https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh" | \
      sh -s -- --panel "https://panel.example.com" --token "YOUR_TOKEN"

  卸载 / 升级 Agent:
    sh ./install-agent.sh --uninstall [--panel "https://panel.example.com" | --all]
    sh ./install-agent.sh --upgrade [--panel "https://panel.example.com" | --all]

参数:
  menu / --menu / -i        显式进入交互式管理菜单
  --panel URL               面板地址（同机多面板按规范化地址自动隔离实例）
  --token TOKEN             节点 Agent Token
  --version VERSION         指定 Release 版本（默认自动解析最新 GitHub Release）
  --github-accelerator URL  GitHub 下载加速地址（直连正常且较快时优先直连，否则走加速并双向回退）
  --no-github-accelerator   禁用 GitHub 加速地址，强制直连 GitHub
  --proxy URL / --no-proxy  配置代理或强制直连（升级默认保留现有 proxyUrl）
  --no-service              仅写入配置并注册，不创建或启动系统服务
  --upgrade                 升级现有 Agent 与运行时（多实例默认升级全部，可配合 --panel）
  --install-tool NAME       仅安装转发组件（realm/gost/iptables/nftables/socat）
  --uninstall               卸载 Agent 及服务（多实例需配合 --panel URL 或 --all）
  --all                     对全部已安装 Agent 实例执行 --upgrade 或 --uninstall
EOF
}

require_root() {
  [ "${JUSTFORWARD_ASSUME_ROOT:-}" = "1" ] && return 0
  [ "$(id -u)" = "0" ] || { echo "[错误] 请使用 root 权限运行" >&2; exit 1; }
}

detect_arch() {
  case "$(uname -m 2>/dev/null || true)" in x86_64|amd64) printf 'amd64' ;; aarch64|arm64) printf 'arm64' ;; *) return 1 ;; esac
}

install_pkg_with_fallback() {
  _ipwf_mgr="$1"; shift
  case "$_ipwf_mgr" in
    apk) apk add --no-cache "$@" >/dev/null 2>&1 || for _ipwf_pkg in "$@"; do apk add --no-cache "$_ipwf_pkg" >/dev/null 2>&1 || true; done ;;
    apt) DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" >/dev/null 2>&1 || for _ipwf_pkg in "$@"; do DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$_ipwf_pkg" >/dev/null 2>&1 || true; done ;;
    dnf|yum) "$_ipwf_mgr" install -y -q "$@" >/dev/null 2>&1 || for _ipwf_pkg in "$@"; do "$_ipwf_mgr" install -y -q "$_ipwf_pkg" >/dev/null 2>&1 || true; done ;;
    zypper) zypper --non-interactive install -y "$@" >/dev/null 2>&1 || for _ipwf_pkg in "$@"; do zypper --non-interactive install -y "$_ipwf_pkg" >/dev/null 2>&1 || true; done ;;
    pacman)
      # Only install missing packages on Arch to avoid partial upgrades (-Sy on already-installed openssl/coreutils)
      # and iptables vs iptables-nft conflicts when iptables-nft already satisfies `iptables`.
      _ipwf_missing=""
      for _ipwf_pkg in "$@"; do
        pacman -T "$_ipwf_pkg" >/dev/null 2>&1 || _ipwf_missing="${_ipwf_missing:+$_ipwf_missing }$_ipwf_pkg"
      done
      if [ -n "$_ipwf_missing" ]; then
        pacman -Sy --noconfirm --needed $_ipwf_missing >/dev/null 2>&1 || for _ipwf_pkg in $_ipwf_missing; do pacman -S --noconfirm --needed "$_ipwf_pkg" >/dev/null 2>&1 || true; done
      fi ;;
  esac
}

install_deps() {
  # Avoid dnf/yum curl vs curl-minimal and coreutils vs coreutils-single conflicts when already installed.
  _id_curl_pkg=""; command -v curl >/dev/null 2>&1 || _id_curl_pkg="curl"
  _id_coreutils_pkg=""; command -v sha256sum >/dev/null 2>&1 || _id_coreutils_pkg="coreutils"
  _id_common="ca-certificates jq socat iptables nftables ipset coreutils openssl"
  _id_rpm_common="ca-certificates jq socat iptables nftables ipset ${_id_coreutils_pkg:+$_id_coreutils_pkg }openssl"
  if [ -f /etc/alpine-release ] && command -v apk >/dev/null 2>&1; then install_pkg_with_fallback apk bash curl ip6tables conntrack-tools iproute2 $_id_common
  elif command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true; install_pkg_with_fallback apt curl conntrack iproute2 $_id_common
  elif command -v dnf >/dev/null 2>&1; then install_pkg_with_fallback dnf ${_id_curl_pkg:+$_id_curl_pkg} conntrack-tools iproute $_id_rpm_common
  elif command -v yum >/dev/null 2>&1; then command -v jq >/dev/null 2>&1 || yum install -y -q epel-release >/dev/null 2>&1 || true; install_pkg_with_fallback yum ${_id_curl_pkg:+$_id_curl_pkg} conntrack-tools iproute $_id_rpm_common
  elif command -v zypper >/dev/null 2>&1; then install_pkg_with_fallback zypper curl conntrack-tools iproute2 $_id_common
  elif command -v pacman >/dev/null 2>&1; then install_pkg_with_fallback pacman curl conntrack-tools iproute2 $_id_common; fi
}

read_elf_hex_bytes() {
  if command -v hexdump >/dev/null 2>&1; then dd if="$1" bs=1 skip="$2" count="$3" 2>/dev/null | hexdump -ve '1/1 "%02x"' 2>/dev/null || true; return 0; fi
  if command -v od >/dev/null 2>&1; then dd if="$1" bs=1 skip="$2" count="$3" 2>/dev/null | od -An -tx1 2>/dev/null | tr -d '[:space:]' || true; return 0; fi
  return 1
}

elf_binary_healthy() {
  _ebh_bin="$1"; _ebh_expected=""
  [ -f "$_ebh_bin" ] && [ -s "$_ebh_bin" ] || return 1
  if command -v hexdump >/dev/null 2>&1 || command -v od >/dev/null 2>&1; then
    _ebh_magic="$(read_elf_hex_bytes "$_ebh_bin" 0 4)"
    if [ -n "$_ebh_magic" ]; then
      [ "$_ebh_magic" = "7f454c46" ] || return 1
      case "$(uname -m 2>/dev/null || true)" in x86_64|amd64) _ebh_expected="3e00" ;; aarch64|arm64) _ebh_expected="b700" ;; esac
      if [ -n "$_ebh_expected" ]; then _ebh_machine="$(read_elf_hex_bytes "$_ebh_bin" 18 2)"; [ -z "$_ebh_machine" ] || [ "$_ebh_machine" = "$_ebh_expected" ] || return 1; fi
    fi
  fi
  return 0
}

compute_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" 2>/dev/null | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" 2>/dev/null | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 "$1" 2>/dev/null | awk '{print tolower($NF)}'
  else return 1; fi
}

verify_binary_sha256() {
  _vbs_file="$1"; _vbs_expected="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"; _vbs_label="$3"
  case "$_vbs_expected" in *[!0-9a-f]*|'') echo "[错误] 缺少有效的 ${_vbs_label} SHA-256 校验值（fail-closed）" >&2; return 1 ;; esac
  [ "${#_vbs_expected}" -eq 64 ] || { echo "[错误] ${_vbs_label} SHA-256 校验值长度异常" >&2; return 1; }
  _vbs_actual="$(compute_sha256 "$_vbs_file" | tr '[:upper:]' '[:lower:]' || true)"
  if [ -z "$_vbs_actual" ] || [ "$_vbs_actual" != "$_vbs_expected" ]; then
    echo "[错误] ${_vbs_label} SHA-256 校验失败: expected=${_vbs_expected} actual=${_vbs_actual:-空}" >&2; return 1
  fi
  echo "[信息] ${_vbs_label} SHA-256 校验通过: ${_vbs_actual}"
}

is_valid_sha256_hex() {
  case "${1:-}" in *[!0-9a-fA-F]*|'') return 1 ;; esac
  [ "${#1}" -eq 64 ]
}

parse_sha256sums_file() {
  _psf_file="$1"; _psf_asset="$2"
  tr -d '\r' < "$_psf_file" | awk -v target="$_psf_asset" '
    $2 == target || $2 == ("*" target) { h = tolower($1); if (length(h) != 64 || h !~ /^[0-9a-f]+$/) next; if (found != "" && found != h) { conflict = 1; exit 2 }; found = h }
    END { if (conflict) exit 2; if (found != "") print found }
  '
}

fetch_expected_sha256() {
  _fes_tag="$1"; _fes_asset="$2"; _fes_env_hash="${3:-}"
  if [ -n "$_fes_env_hash" ]; then printf '%s' "$_fes_env_hash" | tr '[:upper:]' '[:lower:]'; return 0; fi
  _fes_own_cache="false"
  if [ -z "${SHA256_CACHE_DIR:-}" ]; then SHA256_CACHE_DIR="$(mktemp -d /tmp/justforward-sha.XXXXXX 2>/dev/null || mktemp -d)"; _fes_own_cache="true"; fi
  _fes_safe_tag="$(printf '%s' "$_fes_tag" | tr -c 'A-Za-z0-9._-' '_')"
  _fes_direct_sums="$(release_asset_url "$_fes_tag" "SHA256SUMS")"
  _fes_accel_sums="$(github_url "$_fes_direct_sums")"
  _fes_direct_single="$(release_asset_url "$_fes_tag" "${_fes_asset}.sha256")"
  _fes_accel_single="$(github_url "$_fes_direct_single")"
  _fes_modes="direct"
  if [ "$_fes_accel_sums" != "$_fes_direct_sums" ]; then
    if is_enabled_value "${JUSTFORWARD_FORCE_GITHUB_ACCELERATOR:-false}" || [ "${GITHUB_DIRECT_PREFERENCE:-}" = "accel" ]; then
      _fes_modes="accel direct"
    else
      _fes_modes="direct accel"
    fi
  fi
  _fes_direct_max="${JUSTFORWARD_CURL_DIRECT_META_MAX_TIME:-5}"
  for _fes_mode in $_fes_modes; do
    _fes_sums_file="$SHA256_CACHE_DIR/SHA256SUMS-${_fes_mode}-${_fes_safe_tag}"
    _fes_sums_url="$_fes_direct_sums"; _fes_single_url="$_fes_direct_single"; _fes_req_max=""
    if [ "$_fes_mode" = "accel" ]; then
      _fes_sums_url="$_fes_accel_sums"; _fes_single_url="$_fes_accel_single"
    elif [ "$_fes_accel_sums" != "$_fes_direct_sums" ] && [ "$_fes_modes" = "direct accel" ]; then
      _fes_req_max="$_fes_direct_max"
    fi
    if [ ! -s "$_fes_sums_file" ]; then
      http_download_file "$_fes_sums_url" "$_fes_sums_file" "$JUSTFORWARD_CURL_LOW_SPEED_LIMIT" "$JUSTFORWARD_CURL_LOW_SPEED_TIME" "$_fes_req_max" && [ -s "$_fes_sums_file" ] || rm -f "$_fes_sums_file"
    fi
    if [ -s "$_fes_sums_file" ]; then
      _fes_expected="$(parse_sha256sums_file "$_fes_sums_file" "$_fes_asset")" || {
        echo "[错误] SHA256SUMS 中存在冲突的 ${_fes_asset} 校验项（fail-closed）" >&2
        [ "$_fes_own_cache" = "true" ] && rm -rf "$SHA256_CACHE_DIR" 2>/dev/null || true; return 1
      }
      if is_valid_sha256_hex "$_fes_expected"; then printf '%s' "$_fes_expected"; [ "$_fes_own_cache" = "true" ] && rm -rf "$SHA256_CACHE_DIR" 2>/dev/null || true; return 0; fi
    fi
    _fes_expected="$(http_get_stdout "$_fes_single_url" "" "$_fes_req_max" | tr -d '\r' | awk '{print tolower($1); exit}' || true)"
    if is_valid_sha256_hex "$_fes_expected"; then printf '%s' "$_fes_expected"; [ "$_fes_own_cache" = "true" ] && rm -rf "$SHA256_CACHE_DIR" 2>/dev/null || true; return 0; fi
    if [ "$_fes_accel_sums" != "$_fes_direct_sums" ]; then
      if [ "$_fes_mode" = "accel" ] && [ "$_fes_modes" = "accel direct" ]; then
        echo "[警告] GitHub 加速通道获取 ${_fes_tag}/${_fes_asset} 校验值失败，回退到直连 GitHub" >&2
      elif [ "$_fes_mode" = "direct" ] && [ "$_fes_modes" = "direct accel" ]; then
        echo "[警告] 直连 GitHub 获取 ${_fes_tag}/${_fes_asset} 校验值失败，回退到 GitHub 加速通道" >&2
      fi
    fi
  done
  [ "$_fes_own_cache" = "true" ] && rm -rf "$SHA256_CACHE_DIR" 2>/dev/null || true
  return 1
}

restore_selinux_context() {
  if command -v restorecon >/dev/null 2>&1; then
    for _rsc_path in "$GO_AGENT_BIN" "$RUNTIME_BIN" "$DATAPLANE_BIN" "${REALM_BIN:-/usr/local/bin/realm}" "$CONFIG_DIR" "$LEGACY_CONFIG_DIR" "$LOG_DIR" "$STATE_DIR" "${JF_INSTANCES_DIR:-/etc/justforward/instances}" "${JF_LIB_BIN_ROOT:-/usr/local/lib/justforward}" "${JF_ETC_ROOT:-/etc/justforward}"; do
      [ -e "$_rsc_path" ] && restorecon -RF "$_rsc_path" 2>/dev/null || true
    done
  fi
}

probe_direct_github_asset_fast() {
  _pdg_url="$1"
  [ -n "${GITHUB_DIRECT_PREFERENCE:-}" ] && return 0
  if is_enabled_value "${JUSTFORWARD_FORCE_GITHUB_ACCELERATOR:-false}"; then
    GITHUB_DIRECT_PREFERENCE="accel"
    return 0
  fi
  if ! command -v curl >/dev/null 2>&1; then
    GITHUB_DIRECT_PREFERENCE="accel"
    return 0
  fi
  _pdg_bytes="${JUSTFORWARD_DIRECT_PROBE_BYTES:-262144}"
  _pdg_timeout="${JUSTFORWARD_DIRECT_PROBE_TIMEOUT:-4}"
  _pdg_max_ms="${JUSTFORWARD_DIRECT_PROBE_MAX_TIME_MS:-3000}"
  _pdg_min_bps="${JUSTFORWARD_DIRECT_PROBE_MIN_BPS:-524288}"
  case "$_pdg_bytes" in ''|*[!0-9]*) _pdg_bytes=262144 ;; esac
  [ "$_pdg_bytes" -ge 4 ] || _pdg_bytes=262144
  case "$_pdg_timeout" in ''|*[!0-9]*) _pdg_timeout=4 ;; esac
  [ "$_pdg_timeout" -ge 1 ] || _pdg_timeout=4
  _pdg_end=$((_pdg_bytes - 1))
  _pdg_ct="$JUSTFORWARD_CURL_CONNECT_TIMEOUT"
  case "$_pdg_ct" in ''|*[!0-9]*) _pdg_ct=15 ;; esac
  [ "$_pdg_ct" -gt "$_pdg_timeout" ] && _pdg_ct="$_pdg_timeout"
  _pdg_tmp="$(mktemp /tmp/justforward-probe.XXXXXX 2>/dev/null || mktemp)" || { GITHUB_DIRECT_PREFERENCE="accel"; return 0; }
  _pdg_meta="$(LC_ALL=C curl -fsSL --connect-timeout "$_pdg_ct" --max-time "$_pdg_timeout" -r "0-${_pdg_end}" -o "$_pdg_tmp" -w '%{http_code} %{size_download} %{time_total} %{time_starttransfer} %{content_type}' "$_pdg_url" 2>/dev/null || true)"
  _pdg_code=""; _pdg_size="0"; _pdg_total="0"; _pdg_start="0"; _pdg_ctype=""
  if [ -n "$_pdg_meta" ]; then
    set -- $_pdg_meta
    _pdg_code="${1:-}"; _pdg_size="${2:-0}"; _pdg_total="${3:-0}"; _pdg_start="${4:-0}"; _pdg_ctype="${5:-}"
  fi
  _pdg_fast="false"; _pdg_reason="probe failed"
  if [ "$_pdg_code" = "200" ] || [ "$_pdg_code" = "206" ]; then
    case "$(printf '%s' "$_pdg_ctype" | tr '[:upper:]' '[:lower:]')" in
      text/html*) _pdg_reason="unexpected text/html" ;;
      *)
        _pdg_magic=""
        if command -v hexdump >/dev/null 2>&1 || command -v od >/dev/null 2>&1; then
          _pdg_magic="$(read_elf_hex_bytes "$_pdg_tmp" 0 4)"
        fi
        if [ -n "$_pdg_magic" ] && [ "$_pdg_magic" != "7f454c46" ]; then
          _pdg_reason="non-ELF probe payload"
        else
          _pdg_eval="$(LC_ALL=C awk -v sz="$_pdg_size" -v tot="$_pdg_total" -v st="$_pdg_start" -v max_ms="$_pdg_max_ms" -v min_bps="$_pdg_min_bps" '
            BEGIN {
              s = sz + 0; t = tot + 0; t0 = st + 0;
              if (s <= 0) { print "slow empty response"; exit 0 }
              tot_ms = int(t * 1000 + 0.5);
              if (tot_ms > max_ms + 0) { printf "slow total=%dms > %dms\n", tot_ms, max_ms + 0; exit 0 }
              bt = t - t0; if (bt < 0) bt = 0;
              bps = (bt > 0.0005) ? int(s / bt) : (min_bps + 0);
              if ((s >= 65536 || bt >= 0.05) && bps < min_bps + 0) {
                printf "slow speed=%dKiB/s < %dKiB/s\n", int(bps / 1024), int((min_bps + 0) / 1024); exit 0
              }
              printf "fast %dB %dms %dKiB/s\n", s, tot_ms, int(bps / 1024)
            }' 2>/dev/null || true)"
          case "$_pdg_eval" in
            fast\ *) _pdg_fast="true"; _pdg_reason="${_pdg_eval#fast }" ;;
            slow\ *) _pdg_reason="${_pdg_eval#slow }" ;;
          esac
        fi ;;
    esac
  elif [ -n "$_pdg_code" ] && [ "$_pdg_code" != "000" ]; then
    _pdg_reason="HTTP ${_pdg_code}"
  fi
  rm -f "$_pdg_tmp" 2>/dev/null || true
  if [ "$_pdg_fast" = "true" ]; then
    GITHUB_DIRECT_PREFERENCE="direct"
    echo "[信息] 检测到直连 GitHub 畅通且速度较快 (${_pdg_reason})，将优先使用 GitHub 直连下载" >&2
  else
    GITHUB_DIRECT_PREFERENCE="accel"
    echo "[信息] 检测到直连 GitHub 不可达或较慢 (${_pdg_reason})，将优先使用 GitHub 加速通道" >&2
  fi
}

download_url_binary() {
  _dub_url="$1"; _dub_dest="$2"; _dub_label="$3"; _dub_expected="$4"
  _dub_speed_limit="${5:-$JUSTFORWARD_CURL_LOW_SPEED_LIMIT}"; _dub_speed_time="${6:-$JUSTFORWARD_CURL_LOW_SPEED_TIME}"
  mkdir -p "$(dirname "$_dub_dest")"
  _dub_tmp_file="$(mktemp "${_dub_dest}.tmp.XXXXXX")" || return 1
  echo "[信息] 正在下载 ${_dub_label}: ${_dub_url}"
  _dub_rc=0; http_download_file "$_dub_url" "$_dub_tmp_file" "$_dub_speed_limit" "$_dub_speed_time" || _dub_rc=$?
  if [ "$_dub_rc" != "0" ] || [ ! -s "$_dub_tmp_file" ]; then rm -f "$_dub_tmp_file"; echo "[警告] ${_dub_label} 下载失败 (rc=${_dub_rc})" >&2; return 1; fi
  verify_binary_sha256 "$_dub_tmp_file" "$_dub_expected" "$_dub_label" || { rm -f "$_dub_tmp_file"; return 1; }
  elf_binary_healthy "$_dub_tmp_file" || { rm -f "$_dub_tmp_file"; echo "[警告] ${_dub_label} 下载内容不是当前主机可执行的 ELF 二进制" >&2; return 1; }
  if ! chmod 0755 "$_dub_tmp_file" || ! mv -f "$_dub_tmp_file" "$_dub_dest"; then rm -f "$_dub_tmp_file"; echo "[警告] ${_dub_label} 原子替换失败: ${_dub_dest}" >&2; return 1; fi
  command -v restore_selinux_context >/dev/null 2>&1 && restore_selinux_context
  echo "[信息] ${_dub_label} 安装完成: ${_dub_dest}"
}

download_release_binary() {
  _drb_asset="$1"; _drb_dest="$2"; _drb_label="$3"; _drb_env_hash="${4:-}"
  _drb_primary_tag="${RELEASE_VERSION:+v${RELEASE_VERSION#[vV]}}"; _drb_fallback_tag="${FALLBACK_RELEASE_VERSION:+v${FALLBACK_RELEASE_VERSION#[vV]}}"
  [ -z "${_drb_env_hash:-}" ] && [ -z "${SHA256_CACHE_DIR:-}" ] && SHA256_CACHE_DIR="$(mktemp -d /tmp/justforward-sha.XXXXXX 2>/dev/null || mktemp -d)"
  for _drb_tag in "$_drb_primary_tag" "$_drb_fallback_tag"; do
    [ -n "$_drb_tag" ] || continue
    _drb_expected="$(fetch_expected_sha256 "$_drb_tag" "$_drb_asset" "$_drb_env_hash" || true)"
    if [ -z "$_drb_expected" ]; then
      echo "[警告] 未获取到 ${_drb_tag}/${_drb_asset} 的 SHA-256 校验值（fail-closed）" >&2
      continue
    fi
    _drb_direct_url="$(release_asset_url "$_drb_tag" "$_drb_asset")"
    _drb_accel_url="$(github_url "$_drb_direct_url")"
    if [ "$_drb_accel_url" != "$_drb_direct_url" ]; then
      if [ -z "${GITHUB_DIRECT_PREFERENCE:-}" ]; then
        _drb_safe_tag="$(printf '%s' "$_drb_tag" | tr -c 'A-Za-z0-9._-' '_')"
        if [ -n "${SHA256_CACHE_DIR:-}" ] && [ ! -s "$SHA256_CACHE_DIR/SHA256SUMS-direct-${_drb_safe_tag}" ] && [ -s "$SHA256_CACHE_DIR/SHA256SUMS-accel-${_drb_safe_tag}" ]; then
          GITHUB_DIRECT_PREFERENCE="accel"
        else
          probe_direct_github_asset_fast "$_drb_direct_url"
        fi
      fi
      if [ "${GITHUB_DIRECT_PREFERENCE:-}" = "direct" ]; then
        if download_url_binary "$_drb_direct_url" "$_drb_dest" "$_drb_label" "$_drb_expected" "$JUSTFORWARD_FALLBACK_LOW_SPEED_LIMIT" "$JUSTFORWARD_FALLBACK_LOW_SPEED_TIME"; then return 0; fi
        echo "[警告] 直连 GitHub 下载 ${_drb_label} 失败或过慢，回退到 GitHub 加速通道" >&2
        GITHUB_DIRECT_PREFERENCE="accel"
        if download_url_binary "$_drb_accel_url" "$_drb_dest" "$_drb_label" "$_drb_expected"; then return 0; fi
      else
        if download_url_binary "$_drb_accel_url" "$_drb_dest" "$_drb_label" "$_drb_expected" "$JUSTFORWARD_FALLBACK_LOW_SPEED_LIMIT" "$JUSTFORWARD_FALLBACK_LOW_SPEED_TIME"; then return 0; fi
        echo "[警告] GitHub 加速通道下载 ${_drb_label} 失败或过慢，回退到直连 GitHub" >&2
        GITHUB_DIRECT_PREFERENCE="direct"
        if download_url_binary "$_drb_direct_url" "$_drb_dest" "$_drb_label" "$_drb_expected"; then return 0; fi
      fi
    else
      if download_url_binary "$_drb_direct_url" "$_drb_dest" "$_drb_label" "$_drb_expected"; then return 0; fi
    fi
  done
  return 1
}

runtime_self_check() {
  _rsc_bin="$1"; [ -x "$_rsc_bin" ] || return 1
  _rsc_out="$("$_rsc_bin" -V 2>&1 || "$_rsc_bin" --version 2>&1 || true)"
  _rsc_help="$("$_rsc_bin" -h 2>&1 || true)"
  printf '%s\n' "$_rsc_help" | grep -qi -- "-l" && printf '%s\n' "$_rsc_help" | grep -qi -- "-f" || return 1
  printf '%s\n' "$_rsc_out" | grep -Fq "justforward-runtime ${RUNTIME_VERSION:-3.3.3-justforward.7} ("
}

realm_self_check() {
  _rlsc_bin="$1"; [ -x "$_rlsc_bin" ] || return 1
  _rlsc_out="$("$_rlsc_bin" -v 2>&1 || "$_rlsc_bin" --version 2>&1 || true)"
  _rlsc_help="$("$_rlsc_bin" -h 2>&1 || true)"
  printf '%s\n' "$_rlsc_help" | grep -Fq -- "-c" && printf '%s\n' "$_rlsc_help" | grep -Fq -- "--api-unix" || return 1
  printf '%s\n' "$_rlsc_out" | grep -Fq "justforward-realm ${REALM_VERSION:-2.9.6-justforward.3} "
}

dataplane_self_check() {
  _dpsc_bin="$1"; [ -x "$_dpsc_bin" ] || return 1
  _dpsc_out="$("$_dpsc_bin" --version 2>&1 || "$_dpsc_bin" -v 2>&1 || true)"
  _dpsc_help="$("$_dpsc_bin" -h 2>&1 || true)"
  printf '%s\n' "$_dpsc_help" | grep -Fq -- "--stdio" || return 1
  printf '%s\n' "$_dpsc_out" | grep -Fq "justforward-dataplane "
}

install_go_agent() {
  ensure_release_version
  _iga_arch="$(detect_arch)" || { echo "[错误] 不支持的 CPU 架构: $(uname -m)" >&2; return 1; }
  echo "[信息] 目标 Agent Release 版本: v${RELEASE_VERSION}"
  if [ "$_iga_arch" = "amd64" ]; then _iga_env_hash="${JUSTFORWARD_AGENT_AMD64_SHA256:-}"; else _iga_env_hash="${JUSTFORWARD_AGENT_ARM64_SHA256:-}"; fi
  download_release_binary "justforward-agent-linux-${_iga_arch}" "$GO_AGENT_BIN" "JustForward Agent" "$_iga_env_hash"
}

install_runtime() {
  _ir_arch="$(detect_arch)" || { echo "[错误] 不支持的 CPU 架构: $(uname -m)" >&2; return 1; }
  if [ -x "$RUNTIME_BIN" ] && runtime_self_check "$RUNTIME_BIN"; then echo "[信息] GOST runtime 已就绪: ${RUNTIME_BIN}"; return 0; fi
  mkdir -p "$(dirname "$RUNTIME_BIN")"
  if [ -n "${PRIMARY_RUNTIME_BIN:-}" ] && [ "$RUNTIME_BIN" != "$PRIMARY_RUNTIME_BIN" ] && [ -x "$PRIMARY_RUNTIME_BIN" ] && runtime_self_check "$PRIMARY_RUNTIME_BIN"; then
    _ir_copy_tmp="$(mktemp "${RUNTIME_BIN}.copy.XXXXXX")" || return 1
    if cp -f "$PRIMARY_RUNTIME_BIN" "$_ir_copy_tmp" && chmod 0755 "$_ir_copy_tmp" && runtime_self_check "$_ir_copy_tmp" && mv -f "$_ir_copy_tmp" "$RUNTIME_BIN"; then
      command -v restore_selinux_context >/dev/null 2>&1 && restore_selinux_context
      echo "[信息] GOST runtime 已复制到隔离实例目录: ${RUNTIME_BIN}"; return 0
    fi
    rm -f "$_ir_copy_tmp"
  fi
  ensure_release_version
  if [ "$_ir_arch" = "amd64" ]; then _ir_env_hash="${JUSTFORWARD_GOST_AMD64_SHA256:-}"; else _ir_env_hash="${JUSTFORWARD_GOST_ARM64_SHA256:-}"; fi
  _ir_staged="$(mktemp "${RUNTIME_BIN}.candidate.XXXXXX")" || return 1
  if download_release_binary "gost-${_ir_arch}" "$_ir_staged" "GOST runtime" "$_ir_env_hash" && runtime_self_check "$_ir_staged" && mv -f "$_ir_staged" "$RUNTIME_BIN"; then
    chmod 0755 "$RUNTIME_BIN" 2>/dev/null || true
    command -v restore_selinux_context >/dev/null 2>&1 && restore_selinux_context; return 0
  fi
  rm -f "$_ir_staged"; echo "[错误] GOST runtime 安装或自检失败" >&2; return 1
}

install_realm() {
  _irl_arch="$(detect_arch)" || { echo "[错误] 当前架构 $(uname -m 2>/dev/null || true) 不支持预编译 Realm 二进制" >&2; return 1; }
  _irl_dest="${REALM_BIN:-/usr/local/bin/realm}"
  if [ -x "$_irl_dest" ] && realm_self_check "$_irl_dest"; then echo "[信息] Realm 运行时已就绪: ${_irl_dest}"; return 0; fi
  mkdir -p "$(dirname "$_irl_dest")"; ensure_release_version
  if [ "$_irl_arch" = "amd64" ]; then _irl_env_hash="${JUSTFORWARD_REALM_AMD64_SHA256:-${JUSTFORWARD_REALM_SHA256:-}}"; else _irl_env_hash="${JUSTFORWARD_REALM_ARM64_SHA256:-${JUSTFORWARD_REALM_SHA256:-}}"; fi
  _irl_staged="$(mktemp "${_irl_dest}.candidate.XXXXXX")" || return 1
  if download_release_binary "realm-${_irl_arch}" "$_irl_staged" "Realm runtime" "$_irl_env_hash" && realm_self_check "$_irl_staged" && mv -f "$_irl_staged" "$_irl_dest"; then
    chmod 0755 "$_irl_dest" 2>/dev/null || true
    command -v restore_selinux_context >/dev/null 2>&1 && restore_selinux_context
    echo "[信息] Realm 运行时安装完成: ${_irl_dest}"; return 0
  fi
  rm -f "$_irl_staged"; echo "[错误] Realm 运行时安装或自检失败" >&2; return 1
}

install_dataplane() {
  _idp_arch="$(detect_arch)" || { echo "[警告] 当前架构 $(uname -m 2>/dev/null || true) 不支持预编译 Rust Dataplane 二进制" >&2; return 1; }
  mkdir -p "$(dirname "$DATAPLANE_BIN")"
  ensure_release_version
  if [ "$_idp_arch" = "amd64" ]; then _idp_env_hash="${JUSTFORWARD_DATAPLANE_AMD64_SHA256:-}"; else _idp_env_hash="${JUSTFORWARD_DATAPLANE_ARM64_SHA256:-}"; fi
  _idp_staged="$(mktemp "${DATAPLANE_BIN}.candidate.XXXXXX")" || return 1
  if download_release_binary "justforward-dataplane-linux-${_idp_arch}" "$_idp_staged" "Rust dataplane" "$_idp_env_hash" && dataplane_self_check "$_idp_staged" && mv -f "$_idp_staged" "$DATAPLANE_BIN"; then
    chmod 0755 "$DATAPLANE_BIN" 2>/dev/null || true
    command -v restore_selinux_context >/dev/null 2>&1 && restore_selinux_context
    echo "[信息] Rust dataplane 安装完成: ${DATAPLANE_BIN}"; return 0
  fi
  rm -f "$_idp_staged"
  if [ -n "${PRIMARY_DATAPLANE_BIN:-}" ] && [ "$DATAPLANE_BIN" != "$PRIMARY_DATAPLANE_BIN" ] && [ -x "$PRIMARY_DATAPLANE_BIN" ] && dataplane_self_check "$PRIMARY_DATAPLANE_BIN"; then
    _idp_copy_tmp="$(mktemp "${DATAPLANE_BIN}.copy.XXXXXX")" || return 1
    if cp -f "$PRIMARY_DATAPLANE_BIN" "$_idp_copy_tmp" && chmod 0755 "$_idp_copy_tmp" && dataplane_self_check "$_idp_copy_tmp" && mv -f "$_idp_copy_tmp" "$DATAPLANE_BIN"; then
      command -v restore_selinux_context >/dev/null 2>&1 && restore_selinux_context
      echo "[信息] Rust dataplane 已复制到隔离实例目录: ${DATAPLANE_BIN}"; return 0
    fi
    rm -f "$_idp_copy_tmp"
  fi
  echo "[警告] Rust dataplane 安装失败（将回退 Go 协议守卫）" >&2; return 1
}

is_alpine_host() { [ -f /etc/alpine-release ]; }

is_openrc_host() {
  _ioh_initd="${JUSTFORWARD_INITD_PREFIX:-/etc/init.d/}"
  is_alpine_host && command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1 && [ -d /run/openrc ] && return 0
  [ -d /run/openrc ] && [ -x "${_ioh_initd}${SERVICE_NAME}" ] && head -n 1 "${_ioh_initd}${SERVICE_NAME}" 2>/dev/null | grep -q "openrc-run" && return 0
  ! (command -v systemctl >/dev/null 2>&1 && [ -d "${JUSTFORWARD_SYSTEMD_RUN_DIR:-/run/systemd/system}" ]) && command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1 && [ -d /run/openrc ]
}

is_systemd_host() {
  is_alpine_host && command -v rc-service >/dev/null 2>&1 && [ -d /run/openrc ] && return 1
  command -v systemctl >/dev/null 2>&1 && [ -d "${JUSTFORWARD_SYSTEMD_RUN_DIR:-/run/systemd/system}" ]
}

current_service_manager() {
  if [ "$NO_SERVICE" = "true" ]; then printf 'none'
  elif is_openrc_host; then printf 'openrc'
  elif is_systemd_host; then printf 'systemd'
  elif [ -d "${JUSTFORWARD_INITD_PREFIX:-/etc/init.d/}" ]; then printf 'sysv'
  else printf 'none'; fi
}

write_agent_openrc_service() {
  _wao_initd="${JUSTFORWARD_INITD_PREFIX:-/etc/init.d/}"; _wao_desc="JustForward Agent${ACTIVE_SLOT_KEY:+ (${ACTIVE_SLOT_KEY})}"
  mkdir -p "$_wao_initd"
  cat > "${_wao_initd}${SERVICE_NAME}" <<EOF
#!/sbin/openrc-run
name="${SERVICE_NAME}"
description="${_wao_desc}"
command="${GO_AGENT_BIN}"
command_args="-config ${CONFIG_DIR}/config.json"
command_background=true
pidfile="/run/\${RC_SVCNAME}.pid"
output_log="/dev/null"
error_log="${LOG_DIR}/${SERVICE_NAME}-stderr.log"
start_pre() {
  mkdir -p "${LOG_DIR}"
  ulimit -n 1048576 2>/dev/null || ulimit -n 65536 2>/dev/null || true
  ulimit -c 0 2>/dev/null || true
  export GODEBUG=disablethp=1
}
depend() { need net; after justforward-runtime justforward-tunnel-runtime; }
EOF
  chmod 755 "${_wao_initd}${SERVICE_NAME}"
}

write_agent_sysv_service() {
  _wasv_initd="${JUSTFORWARD_INITD_PREFIX:-/etc/init.d/}"; _wasv_desc="JustForward Agent${ACTIVE_SLOT_KEY:+ (${ACTIVE_SLOT_KEY})}"
  mkdir -p "$_wasv_initd"
  cat > "${_wasv_initd}${SERVICE_NAME}" <<EOF
#!/bin/sh
### BEGIN INIT INFO
# Provides:          ${SERVICE_NAME}
# Required-Start:    \$network
# Required-Stop:     \$network
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: ${_wasv_desc}
### END INIT INFO
PIDFILE=${PID_FILE}
ERRLOG=${LOG_DIR}/${SERVICE_NAME}-stderr.log
AGENT_BIN=${GO_AGENT_BIN}
is_running() {
  _pid="\$1"
  case "\$_pid" in ''|*[!0-9]*) return 1 ;; esac
  [ "\$_pid" -gt 1 ] && kill -0 "\$_pid" 2>/dev/null || return 1
  if [ -d "/proc/\$_pid" ]; then
    _exe="\$(readlink "/proc/\$_pid/exe" 2>/dev/null || true)"; _exe="\${_exe% (deleted)}"
    _cmd="\$(tr '\000' ' ' < "/proc/\$_pid/cmdline" 2>/dev/null || true)"
    case "\$_exe" in "\$AGENT_BIN"|*/justforward-agent) return 0 ;; esac
    case "\$_cmd" in *"\$AGENT_BIN"*|*justforward-agent*) return 0 ;; esac
    return 1
  fi
  return 0
}
start() {
  mkdir -p "\$(dirname "\$PIDFILE")" "${LOG_DIR}"
  if [ -s "\$PIDFILE" ] && is_running "\$(tr -d '[:space:]' < "\$PIDFILE" 2>/dev/null || true)"; then return 0; fi
  nohup sh -c 'ulimit -n 1048576 2>/dev/null || ulimit -n 65536 2>/dev/null || true; ulimit -c 0 2>/dev/null || true; export GODEBUG=disablethp=1; exec "\$1" -config "\$2"' sh "${GO_AGENT_BIN}" "${CONFIG_DIR}/config.json" >/dev/null 2>>"\$ERRLOG" &
  echo \$! > "\$PIDFILE"
}
stop() {
  if [ -s "\$PIDFILE" ]; then
    _pid="\$(tr -d '[:space:]' < "\$PIDFILE" 2>/dev/null || true)"
    if is_running "\$_pid"; then
      kill "\$_pid" 2>/dev/null || true; _wait=0
      while [ "\$_wait" -lt 10 ]; do is_running "\$_pid" || break; sleep 1; _wait=\$((_wait + 1)); done
      if is_running "\$_pid"; then kill -9 "\$_pid" 2>/dev/null || true; sleep 1; fi
    fi
    rm -f "\$PIDFILE"
  fi
}
case "\$1" in
  start) start ;; stop) stop ;; restart) stop; start ;;
  status) [ -s "\$PIDFILE" ] && is_running "\$(tr -d '[:space:]' < "\$PIDFILE" 2>/dev/null || true)" ;;
  *) echo "Usage: \$0 {start|stop|restart|status}"; exit 1 ;;
esac
EOF
  chmod 755 "${_wasv_initd}${SERVICE_NAME}"
  command -v update-rc.d >/dev/null 2>&1 && update-rc.d "$SERVICE_NAME" defaults >/dev/null 2>&1 || true
  command -v chkconfig >/dev/null 2>&1 && chkconfig "$SERVICE_NAME" on >/dev/null 2>&1 || true
}

write_agent_service() {
  _was_mgr="$(current_service_manager)"; _was_systemd="${JUSTFORWARD_SYSTEMD_UNIT_PREFIX:-/etc/systemd/system/}"
  _was_desc="JustForward Agent${ACTIVE_SLOT_KEY:+ (${ACTIVE_SLOT_KEY})}"
  mkdir -p "$LOG_DIR" "$STATE_DIR"
  case "$_was_mgr" in
    systemd)
      mkdir -p "$_was_systemd"
      _was_unit="${_was_systemd}${SERVICE_NAME}.service"
      _was_tmp="$(mktemp "${_was_unit}.tmp.XXXXXX")" || return 1
      cat > "$_was_tmp" <<EOF
[Unit]
Description=${_was_desc}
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
      _was_changed="false"
      if [ ! -f "$_was_unit" ] || ! cmp -s "$_was_tmp" "$_was_unit"; then
        chmod 644 "$_was_tmp" 2>/dev/null || true
        mv -f "$_was_tmp" "$_was_unit" || { rm -f "$_was_tmp"; return 1; }
        _was_changed="true"
      else
        rm -f "$_was_tmp"
      fi
      if [ "$_was_changed" = "true" ]; then systemctl daemon-reload; fi
      if ! systemctl is-enabled --quiet "$SERVICE_NAME" 2>/dev/null; then
        systemctl enable --no-reload "$SERVICE_NAME" >/dev/null 2>&1 || systemctl enable "$SERVICE_NAME" >/dev/null 2>&1 || true
      fi ;;
    openrc) write_agent_openrc_service; rc-update add "$SERVICE_NAME" default >/dev/null 2>&1 || true ;;
    sysv) write_agent_sysv_service ;;
    none)
      if [ "$NO_SERVICE" = "true" ]; then echo "[信息] 已跳过系统服务创建（--no-service）。"
      else echo "[警告] 未检测到运行中的 systemd / OpenRC / SysV init，将以无服务模式继续。" >&2; fi ;;
  esac
}

start_background_nohup() {
  mkdir -p "$(dirname "$PID_FILE")" "$LOG_DIR"
  if [ -s "$PID_FILE" ]; then
    _sbn_old="$(tr -d '[:space:]' < "$PID_FILE" 2>/dev/null || true)"
    if [ -n "$_sbn_old" ] && pid_matches_agent_slot "$_sbn_old" && is_pid_running "$_sbn_old"; then
      terminate_pids_gracefully "$_sbn_old"
    fi
    rm -f "$PID_FILE"
  fi
  nohup sh -c 'ulimit -n 1048576 2>/dev/null || ulimit -n 65536 2>/dev/null || true; ulimit -c 0 2>/dev/null || true; export GODEBUG=disablethp=1; exec "$1" -config "$2"' sh "$GO_AGENT_BIN" "$CONFIG_DIR/config.json" >/dev/null 2>>"${LOG_DIR}/${SERVICE_NAME}-stderr.log" &
  _sbn_pid="$!"; echo "$_sbn_pid" > "$PID_FILE"; sleep 1
  if ! kill -0 "$_sbn_pid" 2>/dev/null; then echo "[错误] JustForward Agent 后台启动失败，请查看 ${LOG_DIR}/${SERVICE_NAME}-stderr.log" >&2; return 1; fi
  echo "[警告] 容器/无 init 环境：已使用后台进程启动 (PID ${_sbn_pid})。如需前台运行请执行: ${GO_AGENT_BIN} -config ${CONFIG_DIR}/config.json" >&2
}

start_agent_service() {
  _sas_mgr="$(current_service_manager)"; _sas_initd="${JUSTFORWARD_INITD_PREFIX:-/etc/init.d/}"
  case "$_sas_mgr" in
    systemd) systemctl restart "$SERVICE_NAME" ;;
    openrc) rc-service "$SERVICE_NAME" restart || rc-service "$SERVICE_NAME" start ;;
    sysv) "${_sas_initd}${SERVICE_NAME}" restart ;;
    none)
      if [ "$NO_SERVICE" = "true" ]; then echo "[信息] --no-service 模式已就绪，请在前台运行: ${GO_AGENT_BIN} -config ${CONFIG_DIR}/config.json"; return 0; fi
      start_background_nohup ;;
  esac
}

remove_service_by_name() {
  _rsbn_name="$1"
  _rsbn_sd="${JUSTFORWARD_SYSTEMD_UNIT_PREFIX:-/etc/systemd/system/}"; _rsbn_lsd="${JUSTFORWARD_LIB_SYSTEMD_UNIT_PREFIX:-/lib/systemd/system/}"
  _rsbn_initd="${JUSTFORWARD_INITD_PREFIX:-/etc/init.d/}"; _rsbn_confd="${JUSTFORWARD_CONFD_PREFIX:-/etc/conf.d/}"
  command -v rc-service >/dev/null 2>&1 && rc-service "$_rsbn_name" stop 2>/dev/null || true
  command -v rc-update >/dev/null 2>&1 && rc-update del "$_rsbn_name" default 2>/dev/null || true
  if command -v systemctl >/dev/null 2>&1 && [ -d "${JUSTFORWARD_SYSTEMD_RUN_DIR:-/run/systemd/system}" ]; then
    systemctl stop "$_rsbn_name" 2>/dev/null || true
    systemctl disable --no-reload "$_rsbn_name" 2>/dev/null || systemctl disable "$_rsbn_name" 2>/dev/null || true
  fi
  rm -f "${_rsbn_sd}${_rsbn_name}.service"
  if [ -z "${JUSTFORWARD_SYSTEMD_UNIT_PREFIX:-}" ] || [ -n "${JUSTFORWARD_LIB_SYSTEMD_UNIT_PREFIX:-}" ]; then rm -f "${_rsbn_lsd}${_rsbn_name}.service"; fi
  command -v systemctl >/dev/null 2>&1 && [ -d "${JUSTFORWARD_SYSTEMD_RUN_DIR:-/run/systemd/system}" ] && systemctl daemon-reload 2>/dev/null || true
  [ -x "${_rsbn_initd}$_rsbn_name" ] && "${_rsbn_initd}$_rsbn_name" stop 2>/dev/null || true
  command -v update-rc.d >/dev/null 2>&1 && update-rc.d -f "$_rsbn_name" remove 2>/dev/null || true
  command -v chkconfig >/dev/null 2>&1 && chkconfig "$_rsbn_name" off 2>/dev/null || true
  rm -f "${_rsbn_initd}$_rsbn_name" "${_rsbn_confd}$_rsbn_name"
  if [ "$_rsbn_name" = "${SERVICE_NAME:-}" ] && [ -n "${PID_FILE:-}" ] && [ -s "$PID_FILE" ]; then
    _rsbn_pid="$(tr -d '[:space:]' < "$PID_FILE" 2>/dev/null || true)"
    if [ -n "$_rsbn_pid" ] && pid_matches_agent_slot "$_rsbn_pid"; then kill "$_rsbn_pid" 2>/dev/null || true; fi
    rm -f "$PID_FILE"
  fi
}

json_escape() {
  printf '%s' "$1" | awk '
    BEGIN { ORS=""; first=1 }
    {
      if (!first) printf "\\n"; first=0; out=""
      for (i = 1; i <= length($0); i++) {
        c = substr($0, i, 1)
        out = out (c == "\\" ? "\\\\" : c == "\"" ? "\\\"" : c == "\t" ? "\\t" : c == "\r" ? "\\r" : c == "\b" ? "\\b" : c == "\f" ? "\\f" : c)
      }
      printf "%s", out
    }
  '
}

write_agent_config_json() {
  _wacj_dest="$1"; _wacj_dir="$(dirname "$_wacj_dest")"
  mkdir -p "$_wacj_dir"
  _wacj_tmp="$(umask 077; mktemp "${_wacj_dir}/.config.json.tmp.XXXXXX")" || return 1
  if command -v jq >/dev/null 2>&1; then
    (umask 077; jq -n --arg panelUrl "$2" --arg token "$3" --arg proxy "$4" '{panelUrl:$panelUrl, token:$token, interval:30, proxyUrl:$proxy}' > "$_wacj_tmp") || { rm -f "$_wacj_tmp"; return 1; }
  else
    (umask 077; printf '{"panelUrl":"%s","token":"%s","interval":30,"proxyUrl":"%s"}\n' "$(json_escape "$2")" "$(json_escape "$3")" "$(json_escape "$4")" > "$_wacj_tmp") || { rm -f "$_wacj_tmp"; return 1; }
  fi
  chmod 600 "$_wacj_tmp" 2>/dev/null || true
  mv -f "$_wacj_tmp" "$_wacj_dest" || { rm -f "$_wacj_tmp"; return 1; }
}

read_existing_config() {
  EXISTING_PANEL_URL=""; EXISTING_TOKEN=""; _rec_cfg=""
  if [ -f "$CONFIG_DIR/config.json" ]; then _rec_cfg="$CONFIG_DIR/config.json"
  elif [ -f "$LEGACY_CONFIG_DIR/config.json" ]; then _rec_cfg="$LEGACY_CONFIG_DIR/config.json"; fi
  if [ -n "$_rec_cfg" ]; then
    EXISTING_PANEL_URL="$(read_json_string_field "$_rec_cfg" "panelUrl")" || { echo "[ERROR] Invalid Agent configuration: $_rec_cfg" >&2; return 1; }
    EXISTING_TOKEN="$(read_json_string_field "$_rec_cfg" "token")" || { echo "[ERROR] Invalid Agent configuration: $_rec_cfg" >&2; return 1; }
  fi
}

enable_ip_forwarding_sysctl() {
  _eifs_bin="$(command -v sysctl 2>/dev/null || true)"
  if [ -z "$_eifs_bin" ]; then
    if [ -x /sbin/sysctl ]; then _eifs_bin="/sbin/sysctl"
    elif [ -x /usr/sbin/sysctl ]; then _eifs_bin="/usr/sbin/sysctl"; fi
  fi
  if ! { [ -w /proc/sys/net/ipv4/ip_forward ] && (printf '1\n' > /proc/sys/net/ipv4/ip_forward) 2>/dev/null; } && [ -n "$_eifs_bin" ]; then
    "$_eifs_bin" -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
  fi
  _eifs_v6_conf="${JUSTFORWARD_PROC_NET_IPV6_CONF:-/proc/sys/net/ipv6/conf}"
  _eifs_use_sysctl="false"
  [ "$_eifs_v6_conf" = "/proc/sys/net/ipv6/conf" ] && [ -n "$_eifs_bin" ] && _eifs_use_sysctl="true"
  if [ -r "${_eifs_v6_conf}/all/forwarding" ]; then
    _eifs_v6_fwd="$(tr -d '[:space:]' < "${_eifs_v6_conf}/all/forwarding" 2>/dev/null || true)"
    if [ "$_eifs_v6_fwd" != "1" ]; then
      _eifs_ra_ok="true"
      for _eifs_ifdir in "${_eifs_v6_conf}"/*; do
        [ -d "$_eifs_ifdir" ] || continue
        _eifs_if="${_eifs_ifdir##*/}"
        [ "$_eifs_if" = "lo" ] && continue
        [ -r "${_eifs_ifdir}/accept_ra" ] || continue
        _eifs_ra="$(tr -d '[:space:]' < "${_eifs_ifdir}/accept_ra" 2>/dev/null || true)"
        if [ "$_eifs_ra" = "1" ]; then
          if ! { [ -w "${_eifs_ifdir}/accept_ra" ] && (printf '2\n' > "${_eifs_ifdir}/accept_ra") 2>/dev/null; }; then
            _eifs_key="net.ipv6.conf.$(printf '%s' "$_eifs_if" | tr '.' '/').accept_ra"
            if [ "$_eifs_use_sysctl" != "true" ] || ! "$_eifs_bin" -w "${_eifs_key}=2" >/dev/null 2>&1; then
              _eifs_ra_ok="false"
            fi
          fi
          _eifs_ra_after="$(tr -d '[:space:]' < "${_eifs_ifdir}/accept_ra" 2>/dev/null || true)"
          [ "$_eifs_ra_after" = "2" ] || _eifs_ra_ok="false"
        fi
      done
      if [ "$_eifs_ra_ok" = "true" ]; then
        if ! { [ -w "${_eifs_v6_conf}/all/forwarding" ] && (printf '1\n' > "${_eifs_v6_conf}/all/forwarding") 2>/dev/null; } && [ "$_eifs_use_sysctl" = "true" ]; then
          "$_eifs_bin" -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1 || true
        fi
      fi
    fi
  fi
}

enable_justforward_fq_qdisc() {
  # Best-effort fq qdisc, multi-queue mq preservation, and high-BDP TCP sysctl tuning
  # for JustForward native engine EDT pacing and cross-border links.
  # Failure never blocks installation on ordinary/exit/container hosts; the Agent runtime probe
  # reports true capability so unsupported hosts simply have JustForward disabled in the panel.
  _ejfq_sysctl="$(command -v sysctl 2>/dev/null || true)"
  if [ -z "$_ejfq_sysctl" ]; then
    if [ -x /sbin/sysctl ]; then _ejfq_sysctl="/sbin/sysctl"
    elif [ -x /usr/sbin/sysctl ]; then _ejfq_sysctl="/usr/sbin/sysctl"; fi
  fi
  _ejfq_modprobe="$(command -v modprobe 2>/dev/null || true)"
  if [ -z "$_ejfq_modprobe" ]; then
    if [ -x /sbin/modprobe ]; then _ejfq_modprobe="/sbin/modprobe"
    elif [ -x /usr/sbin/modprobe ]; then _ejfq_modprobe="/usr/sbin/modprobe"; fi
  fi
  _ejfq_sysctl_dir="${JUSTFORWARD_SYSCTL_D_DIR:-/etc/sysctl.d}"
  _ejfq_avail_cc_path="${JUSTFORWARD_PROC_TCP_AVAIL_CC:-/proc/sys/net/ipv4/tcp_available_congestion_control}"
  _ejfq_sys_net="${JUSTFORWARD_SYS_CLASS_NET:-/sys/class/net}"

  # Load tcp_bbr kernel module when available (best-effort; ignored if built-in or unsupported).
  if [ -n "$_ejfq_modprobe" ]; then
    "$_ejfq_modprobe" tcp_bbr >/dev/null 2>&1 || true
  fi

  # Apply default_qdisc=fq FIRST so newly attached mq TX queues and BBR sockets inherit fq pacing.
  if [ -n "$_ejfq_sysctl" ]; then
    "$_ejfq_sysctl" -w net.core.default_qdisc=fq >/dev/null 2>&1 || true
  fi

  # Verify BBR support before persisting net.ipv4.tcp_congestion_control = bbr.
  _ejfq_bbr_ok="false"
  if [ -r "$_ejfq_avail_cc_path" ]; then
    _ejfq_avail_cc="$(tr '\r\n\t' '   ' < "$_ejfq_avail_cc_path" 2>/dev/null || true)"
    case " ${_ejfq_avail_cc} " in
      *" bbr "*) _ejfq_bbr_ok="true" ;;
    esac
  fi
  if [ -n "$_ejfq_sysctl" ]; then
    if [ "$_ejfq_bbr_ok" = "true" ]; then
      "$_ejfq_sysctl" -w net.ipv4.tcp_congestion_control=bbr >/dev/null 2>&1 || true
    elif "$_ejfq_sysctl" -w net.ipv4.tcp_congestion_control=bbr >/dev/null 2>&1; then
      _ejfq_bbr_ok="true"
    fi
  fi

  # Persist kernel tuning before touching interface qdiscs (only include bbr when supported).
  if [ -d "$_ejfq_sysctl_dir" ] && [ -w "$_ejfq_sysctl_dir" ]; then
    (
      {
        printf '%s\n' \
          "# Managed by JustForward Agent installer for native engine EDT pacing and high-BDP TCP tuning" \
          "net.core.default_qdisc = fq"
        if [ "$_ejfq_bbr_ok" = "true" ]; then
          printf '%s\n' "net.ipv4.tcp_congestion_control = bbr"
        fi
        printf '%s\n' \
          "net.core.rmem_max = 33554432" \
          "net.core.wmem_max = 33554432" \
          "net.ipv4.tcp_rmem = 4096 131072 33554432" \
          "net.ipv4.tcp_wmem = 4096 131072 33554432" \
          "net.ipv4.tcp_slow_start_after_idle = 0" \
          "net.ipv4.tcp_mtu_probing = 1"
      } > "${_ejfq_sysctl_dir}/99-justforward-engine.conf"
    ) 2>/dev/null || true
  fi

  # Apply high-BDP TCP sysctl tuning live (best-effort per key so partial support still applies).
  if [ -n "$_ejfq_sysctl" ]; then
    "$_ejfq_sysctl" -w net.core.rmem_max=33554432 >/dev/null 2>&1 || true
    "$_ejfq_sysctl" -w net.core.wmem_max=33554432 >/dev/null 2>&1 || true
    "$_ejfq_sysctl" -w "net.ipv4.tcp_rmem=4096 131072 33554432" >/dev/null 2>&1 || true
    "$_ejfq_sysctl" -w "net.ipv4.tcp_wmem=4096 131072 33554432" >/dev/null 2>&1 || true
    "$_ejfq_sysctl" -w net.ipv4.tcp_slow_start_after_idle=0 >/dev/null 2>&1 || true
    "$_ejfq_sysctl" -w net.ipv4.tcp_mtu_probing=1 >/dev/null 2>&1 || true
  fi

  _ejfq_tc="$(command -v tc 2>/dev/null || true)"
  if [ -z "$_ejfq_tc" ]; then
    if [ -x /sbin/tc ]; then _ejfq_tc="/sbin/tc"
    elif [ -x /usr/sbin/tc ]; then _ejfq_tc="/usr/sbin/tc"; fi
  fi
  if [ -n "$_ejfq_tc" ] && [ -d "$_ejfq_sys_net" ]; then
    for _ejfq_path in "$_ejfq_sys_net"/*; do
      [ -d "$_ejfq_path" ] || continue
      _ejfq_if="${_ejfq_path##*/}"
      case "$_ejfq_if" in
        lo|docker*|veth*|br-*|virbr*|cni*|kube-*|flannel*|cali*|podman*|lxc*|incus*) continue ;;
      esac
      _ejfq_state=""
      [ -r "${_ejfq_path}/operstate" ] && _ejfq_state="$(tr -d '[:space:]' < "${_ejfq_path}/operstate" 2>/dev/null || true)"
      if [ "$_ejfq_state" = "up" ] || [ "$_ejfq_state" = "unknown" ]; then
        _ejfq_txq_count=0
        if [ -d "${_ejfq_path}/queues" ]; then
          for _ejfq_txq in "${_ejfq_path}"/queues/tx-*; do
            [ -d "$_ejfq_txq" ] || continue
            _ejfq_txq_count=$((_ejfq_txq_count + 1))
          done
        fi
        if [ "$_ejfq_txq_count" -gt 1 ]; then
          if ! "$_ejfq_tc" qdisc replace dev "$_ejfq_if" root mq >/dev/null 2>&1; then
            "$_ejfq_tc" qdisc replace dev "$_ejfq_if" root fq >/dev/null 2>&1 || true
          fi
        else
          "$_ejfq_tc" qdisc replace dev "$_ejfq_if" root fq >/dev/null 2>&1 || true
        fi
      fi
    done
  fi
  return 0
}

is_pid_running() {
  _ipr_pid="${1:-}"
  case "$_ipr_pid" in ''|*[!0-9]*) return 1 ;; esac
  [ "$_ipr_pid" -gt 0 ] && kill -0 "$_ipr_pid" 2>/dev/null || return 1
  if [ -r "/proc/$_ipr_pid/stat" ]; then case "$(cat "/proc/$_ipr_pid/stat" 2>/dev/null || true)" in *") Z "*) return 1 ;; esac
  elif command -v ps >/dev/null 2>&1; then case "$(ps -o stat= -p "$_ipr_pid" 2>/dev/null | tr -d '[:space:]' || true)" in Z*|z*) return 1 ;; esac; fi
  return 0
}

resolve_installer_lock_dir() {
  if [ -n "${INSTALLER_LOCK_DIR:-}" ]; then printf '%s' "$INSTALLER_LOCK_DIR"
  elif [ -d /run ] && [ -w /run ]; then printf '/run/justforward-agent-installer.lock'
  else printf '/tmp/justforward-agent-installer.lock'; fi
}

acquire_installer_lock() {
  [ "${INSTALLER_LOCK_HELD:-false}" = "true" ] && return 0
  INSTALLER_LOCK_DIR="$(resolve_installer_lock_dir)"; mkdir -p "$(dirname "$INSTALLER_LOCK_DIR")" 2>/dev/null || true
  if mkdir "$INSTALLER_LOCK_DIR" 2>/dev/null; then printf '%s\n' "$$" > "$INSTALLER_LOCK_DIR/pid" 2>/dev/null || true; INSTALLER_LOCK_HELD="true"; return 0; fi
  _ail_pid="$(tr -d '[:space:]' < "$INSTALLER_LOCK_DIR/pid" 2>/dev/null || true)"
  if [ -z "$_ail_pid" ] && [ -d "$INSTALLER_LOCK_DIR" ]; then sleep 0.2 2>/dev/null || sleep 1; _ail_pid="$(tr -d '[:space:]' < "$INSTALLER_LOCK_DIR/pid" 2>/dev/null || true)"; fi
  if [ -n "$_ail_pid" ] && [ "$_ail_pid" != "$$" ] && is_pid_running "$_ail_pid"; then
    echo "[错误] 检测到另一个 JustForward Agent 安装/维护进程正在运行 (PID: ${_ail_pid}, lock: ${INSTALLER_LOCK_DIR})，已拒绝并发执行" >&2; return 1
  fi
  if [ -d "$INSTALLER_LOCK_DIR" ]; then echo "[警告] 清理残留的安装锁 (PID: ${_ail_pid:-unknown}): ${INSTALLER_LOCK_DIR}" >&2; rm -rf "$INSTALLER_LOCK_DIR" 2>/dev/null || true; fi
  if mkdir "$INSTALLER_LOCK_DIR" 2>/dev/null; then printf '%s\n' "$$" > "$INSTALLER_LOCK_DIR/pid" 2>/dev/null || true; INSTALLER_LOCK_HELD="true"; return 0; fi
  echo "[错误] 无法获取安装锁: ${INSTALLER_LOCK_DIR}" >&2; return 1
}

list_process_commands() {
  if [ -d /proc ]; then
    for _lpc_entry in /proc/[0-9]*; do
      [ -d "$_lpc_entry" ] || continue; _lpc_pid="${_lpc_entry#/proc/}"
      case "$_lpc_pid" in ''|*[!0-9]*) continue ;; esac
      _lpc_exe=""; _lpc_cmd=""
      if [ -L "$_lpc_entry/exe" ]; then
        if command -v readlink >/dev/null 2>&1; then _lpc_exe="$(readlink "$_lpc_entry/exe" 2>/dev/null || true)"
        else _lpc_exe="$(ls -l "$_lpc_entry/exe" 2>/dev/null | sed -n 's/.* -> //p' || true)"; fi
        _lpc_exe="${_lpc_exe% (deleted)}"
      fi
      if [ -r "$_lpc_entry/cmdline" ]; then
        _lpc_cmd="$(tr '\000\r\n\t' '    ' < "$_lpc_entry/cmdline" 2>/dev/null || true)"
        while [ "${_lpc_cmd% }" != "$_lpc_cmd" ]; do _lpc_cmd="${_lpc_cmd% }"; done
      fi
      [ -n "$_lpc_exe" ] || [ -n "$_lpc_cmd" ] || continue
      printf '%s\t%s\t%s\n' "$_lpc_pid" "$_lpc_exe" "$_lpc_cmd"
    done
    return 0
  fi
  if command -v ps >/dev/null 2>&1; then
    _lpc_ps="$(ps -ax -o pid=,command= 2>/dev/null || true)"
    if [ -n "$_lpc_ps" ]; then
      printf '%s\n' "$_lpc_ps" | awk '{ pid=$1; sub(/^[[:space:]]*[0-9]+[[:space:]]*/, "", $0); if (pid ~ /^[0-9]+$/ && $0 != "") printf "%s\t\t%s\n", pid, $0 }' || true
    else
      ps -ef 2>/dev/null | awk 'NR > 1 && $2 ~ /^[0-9]+$/ { cmd=""; for (i=8; i<=NF; i++) cmd=(cmd=="" ? $i : cmd " " $i); if (cmd != "") printf "%s\t\t%s\n", $2, cmd }' || true
    fi
  fi
}

canonical_panel_url() {
  printf '%s' "${1:-}" | awk '
    function norm_ipv6(raw, ip, dbl, left, right, nl, nr, lparts, rparts, total, g, i, bestS, bestL, curS, curL, out) {
      if (substr(raw, 1, 1) != "[" || substr(raw, length(raw), 1) != "]") return raw
      ip = tolower(substr(raw, 2, length(raw) - 2)); if (ip == "" || index(ip, ":::") > 0) return raw
      dbl = index(ip, "::"); total = 0
      if (dbl > 0) {
        left = substr(ip, 1, dbl - 1); right = substr(ip, dbl + 2); if (index(right, "::") > 0) return raw
        nl = (left == "" ? 0 : split(left, lparts, ":")); nr = (right == "" ? 0 : split(right, rparts, ":"))
        if (nl + nr > 7) return raw
        for (i = 1; i <= nl; i++) g[++total] = lparts[i]
        for (i = 1; i <= 8 - nl - nr; i++) g[++total] = "0"
        for (i = 1; i <= nr; i++) g[++total] = rparts[i]
      } else { if (split(ip, g, ":") != 8) return raw; total = 8 }
      for (i = 1; i <= 8; i++) { if (g[i] !~ /^[0-9a-f][0-9a-f]?[0-9a-f]?[0-9a-f]?$/) return raw; sub(/^0+/, "", g[i]); if (g[i] == "") g[i] = "0" }
      if (g[1]=="0" && g[2]=="0" && g[3]=="0" && g[4]=="0" && g[5]=="0" && g[6]=="ffff") return raw
      bestS = 0; bestL = 1; curS = 0; curL = 0
      for (i = 1; i <= 8; i++) { if (g[i] == "0") { if (curL == 0) curS = i; curL++; if (curL > bestL) { bestL = curL; bestS = curS } } else curL = 0 }
      if (bestS == 0) { out = g[1]; for (i = 2; i <= 8; i++) out = out ":" g[i]; return "[" out "]" }
      out = ""; for (i = 1; i < bestS; i++) out = (out == "" ? g[i] : out ":" g[i]); out = out "::"
      for (i = bestS + bestL; i <= 8; i++) out = out (i == bestS + bestL ? "" : ":") g[i]
      return "[" out "]"
    }
    { buf = (NR == 1 ? $0 : buf "\n" $0) }
    END {
      s = buf; sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s); while (sub(/\/+$/, "", s)) {}
      if (s == "") exit 0
      idx = index(s, "://"); if (idx <= 0) { printf "%s", tolower(s); exit 0 }
      scheme = tolower(substr(s, 1, idx - 1)); rest = substr(s, idx + 3); slash = index(rest, "/")
      if (slash > 0) { hostport = substr(rest, 1, slash - 1); path = substr(rest, slash); while (sub(/\/+$/, "", path)) {} } else { hostport = rest; path = "" }
      host = ""; port = ""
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

compute_sha256_string() {
  if command -v sha256sum >/dev/null 2>&1; then printf '%s' "${1:-}" | sha256sum 2>/dev/null | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then printf '%s' "${1:-}" | shasum -a 256 2>/dev/null | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then printf '%s' "${1:-}" | openssl dgst -sha256 2>/dev/null | awk '{print tolower($NF)}'
  else return 1; fi
}

panel_url_key() {
  _puk_canon="$(canonical_panel_url "${1:-}")"; [ -n "$_puk_canon" ] || return 1
  _puk_hash="$(compute_sha256_string "$_puk_canon")" || return 1
  [ "${#_puk_hash}" -ge 12 ] || return 1; printf '%s' "$_puk_hash" | cut -c1-12
}

activate_slot() {
  _as_slot="${1:-primary}"
  if [ "$_as_slot" = "primary" ] || [ -z "$_as_slot" ]; then
    ACTIVE_SLOT_ID="primary"; ACTIVE_SLOT_KEY=""; SERVICE_NAME="$PRIMARY_SERVICE_NAME"
    GO_AGENT_BIN="$PRIMARY_GO_AGENT_BIN"; RUNTIME_BIN="$PRIMARY_RUNTIME_BIN"; DATAPLANE_BIN="$PRIMARY_DATAPLANE_BIN"; CONFIG_DIR="$PRIMARY_CONFIG_DIR"
    LEGACY_CONFIG_DIR="$PRIMARY_LEGACY_CONFIG_DIR"; RUNTIME_CONFIG_DIR="$PRIMARY_RUNTIME_CONFIG_DIR"
    REALM_CONFIG_DIR="$PRIMARY_REALM_CONFIG_DIR"; AGENT_RUN_DIR="$PRIMARY_AGENT_RUN_DIR"
    LOG_DIR="$PRIMARY_LOG_DIR"; STATE_DIR="$PRIMARY_STATE_DIR"; PID_FILE="$PRIMARY_PID_FILE"
  else
    ACTIVE_SLOT_ID="$_as_slot"; ACTIVE_SLOT_KEY="$_as_slot"; SERVICE_NAME="justforward-agent-${_as_slot}"
    GO_AGENT_BIN="${JF_LIB_BIN_ROOT}/${_as_slot}/justforward-agent"; RUNTIME_BIN="${JF_LIB_BIN_ROOT}/${_as_slot}/justforward-runtime"
    DATAPLANE_BIN="${JF_LIB_BIN_ROOT}/${_as_slot}/justforward-dataplane"
    CONFIG_DIR="${JF_INSTANCES_DIR}/${_as_slot}/agent"; LEGACY_CONFIG_DIR="${JF_INSTANCES_DIR}/${_as_slot}/legacy-unused"
    RUNTIME_CONFIG_DIR="${JF_INSTANCES_DIR}/${_as_slot}/runtime"; REALM_CONFIG_DIR="${JF_INSTANCES_DIR}/${_as_slot}/realm"
    AGENT_RUN_DIR="${JF_RUN_ROOT}/justforward-agent-${_as_slot}"; LOG_DIR="${JF_VAR_LOG_ROOT}/justforward-agent-${_as_slot}"
    STATE_DIR="${JF_VAR_LIB_ROOT}/justforward-agent-${_as_slot}"; PID_FILE="${JF_RUN_ROOT}/justforward-agent-${_as_slot}.pid"
  fi
}

refresh_slot_proxy_env() { [ "$PROXY_EXPLICIT" = "true" ] && return 0; configure_proxy_env || return 1; }

primary_slot_has_service_unit() {
  [ -f "${JUSTFORWARD_SYSTEMD_UNIT_PREFIX:-/etc/systemd/system/}${PRIMARY_SERVICE_NAME}.service" ] || [ -f "${JUSTFORWARD_INITD_PREFIX:-/etc/init.d/}${PRIMARY_SERVICE_NAME}" ]
}

list_installed_slots() {
  _lis_primary_cfg=""
  if [ -f "$PRIMARY_CONFIG_DIR/config.json" ]; then _lis_primary_cfg="$PRIMARY_CONFIG_DIR/config.json"
  elif [ -f "$PRIMARY_LEGACY_CONFIG_DIR/config.json" ]; then _lis_primary_cfg="$PRIMARY_LEGACY_CONFIG_DIR/config.json"; fi
  if [ -n "$_lis_primary_cfg" ]; then
    _lis_raw="$(read_json_string_field "$_lis_primary_cfg" "panelUrl" 2>/dev/null || true)"
    printf 'primary\t%s\t%s\t%s\n' "$(canonical_panel_url "$_lis_raw")" "$_lis_raw" "$_lis_primary_cfg"
  fi
  if [ -d "$JF_INSTANCES_DIR" ]; then
    for _lis_dir in "$JF_INSTANCES_DIR"/*; do
      [ -d "$_lis_dir" ] || continue; _lis_key="$(basename "$_lis_dir")"
      case "$_lis_key" in ''|'*'|*[!0-9a-fA-F_-]*) continue ;; esac
      _lis_cfg="$_lis_dir/agent/config.json"; [ -f "$_lis_cfg" ] || continue
      _lis_raw="$(read_json_string_field "$_lis_cfg" "panelUrl" 2>/dev/null || true)"
      printf '%s\t%s\t%s\t%s\n' "$_lis_key" "$(canonical_panel_url "$_lis_raw")" "$_lis_raw" "$_lis_cfg"
    done
  fi
}

count_installed_slots() { list_installed_slots | awk 'NF > 0 { c++ } END { print c + 0 }'; }

count_other_installed_slots() {
  _cois_count="$(list_installed_slots | awk -F '\t' -v cur="${ACTIVE_SLOT_ID:-primary}" 'NF > 0 && $1 != cur { c++ } END { print c + 0 }')"
  [ "${ACTIVE_SLOT_ID:-primary}" != "primary" ] && [ "$_cois_count" = "0" ] && primary_slot_has_service_unit && _cois_count=1
  printf '%s' "$_cois_count"
}

print_installed_slots_stderr() {
  echo "[信息] 当前主机已安装的 Agent 实例:" >&2
  list_installed_slots | while IFS="$(printf '\t')" read -r _pis_slot _pis_canon _pis_raw _pis_cfg; do
    [ -n "$_pis_slot" ] || continue
    if [ "$_pis_slot" = "primary" ]; then _pis_svc="$PRIMARY_SERVICE_NAME"; else _pis_svc="justforward-agent-${_pis_slot}"; fi
    echo "  - 面板: ${_pis_canon:-${_pis_raw:-unknown}} (服务: ${_pis_svc}, 配置: ${_pis_cfg})" >&2
  done
}

collect_slot_owned_ports() {
  _csop_ports=","
  if [ -d "$STATE_DIR" ]; then
    for _csop_f in "$STATE_DIR"/port_*.rule "$STATE_DIR"/socat_*.owned; do
      [ -f "$_csop_f" ] || continue
      _csop_p="$(basename "$_csop_f")"; _csop_p="${_csop_p#port_}"; _csop_p="${_csop_p#socat_}"; _csop_p="${_csop_p%.rule}"; _csop_p="${_csop_p%.owned}"
      case "$_csop_p" in ''|*[!0-9]*) ;; *) _csop_ports="${_csop_ports}${_csop_p}," ;; esac
    done
  fi
  printf '%s' "$_csop_ports"
}

find_agent_pids() {
  list_process_commands | awk -F '\t' -v self_pid="$$" -v parent_pid="${PPID:-0}" -v slot_id="${ACTIVE_SLOT_ID:-primary}" \
    -v agent_bin="$GO_AGENT_BIN" -v cfg_dir="$CONFIG_DIR" -v legacy_cfg_dir="$LEGACY_CONFIG_DIR" \
    -v instances_dir="$JF_INSTANCES_DIR" -v lib_bin_root="$JF_LIB_BIN_ROOT" '
    function is_shell(tok) { return tok ~ /(^|\/)(sh|bash|dash|ash|zsh)$/ }
    function is_any_agent_tok(tok) { return tok == agent_bin || tok == "justforward-agent" || tok ~ /\/justforward-agent$/ }
    $1 ~ /^[0-9]+$/ {
      pid = $1 + 0; if (pid <= 1 || pid == self_pid + 0 || pid == parent_pid + 0 || seen[pid]) next
      exe = $2; cmd = $3; sub(/^[[:space:]]+/, "", cmd); sub(/[[:space:]]+$/, "", cmd); if (cmd ~ /install-agent\.sh/) next
      n = split(cmd, parts, " "); exec_tok = (n < 1 ? "" : (is_shell(parts[1]) && n >= 2 ? parts[2] : parts[1]))
      if (!is_any_agent_tok(exe) && !is_any_agent_tok(exec_tok)) next
      matched = 0
      if (slot_id == "primary") {
        if (lib_bin_root != "" && (index(exe, lib_bin_root "/") == 1 || index(cmd, lib_bin_root "/") > 0)) next
        if (instances_dir != "" && index(cmd, instances_dir "/") > 0) next
        if (exe == agent_bin || exec_tok == agent_bin || index(cmd, cfg_dir "/") > 0 || (legacy_cfg_dir != "" && index(cmd, legacy_cfg_dir "/") > 0) || (exec_tok == "justforward-agent" && cmd !~ /(^|[[:space:]])-config([[:space:]]|=)/)) matched = 1
      } else if (exe == agent_bin || exec_tok == agent_bin || index(cmd, cfg_dir "/") > 0) matched = 1
      if (matched) { seen[pid] = 1; print pid }
    }
  '
}

pid_matches_agent_slot() {
  _pmas_pid="${1:-}"
  case "$_pmas_pid" in ''|*[!0-9]*) return 1 ;; esac
  [ "$_pmas_pid" -gt 1 ] || return 1
  if [ ! -d /proc ] && ! command -v ps >/dev/null 2>&1; then return 0; fi
  find_agent_pids | awk -v target="$_pmas_pid" '$1 == target { found=1; exit 0 } END { exit(found ? 0 : 1) }'
}

find_forwarding_pids() {
  _ffp_other_count="$(count_other_installed_slots)"; _ffp_owned_ports="$(collect_slot_owned_ports)"
  _ffp_socat_bin="$(command -v socat 2>/dev/null || printf '/usr/bin/socat')"
  list_process_commands | awk -F '\t' -v self_pid="$$" -v parent_pid="${PPID:-0}" -v slot_id="${ACTIVE_SLOT_ID:-primary}" \
    -v runtime_bin="$RUNTIME_BIN" -v dataplane_bin="$DATAPLANE_BIN" -v runtime_cfg_dir="$RUNTIME_CONFIG_DIR" -v agent_run_dir="$AGENT_RUN_DIR" \
    -v realm_bin="${REALM_BIN:-/usr/local/bin/realm}" -v realm_cfg_dir="$REALM_CONFIG_DIR" -v socat_bin="$_ffp_socat_bin" \
    -v instances_dir="$JF_INSTANCES_DIR" -v lib_bin_root="$JF_LIB_BIN_ROOT" -v other_count="$_ffp_other_count" -v owned_ports="$_ffp_owned_ports" '
    function is_shell(tok) { return tok ~ /(^|\/)(sh|bash|dash|ash|zsh)$/ }
    function first_exec_tok(cmd, n, parts) { n = split(cmd, parts, " "); return n < 1 ? "" : (is_shell(parts[1]) && n >= 2 ? parts[2] : parts[1]) }
    function match_socat(cmd, require_owned, n_tok, s_parts, s_off, rem, l_idx, d_idx, lspec) {
      n_tok = split(cmd, s_parts, " "); s_off = (n_tok >= 2 && is_shell(s_parts[1])) ? 2 : 1
      rem = n_tok - s_off + 1
      if (rem == 3) {
        l_idx = s_off + 1; d_idx = s_off + 2
      } else if (rem == 5 && s_parts[s_off + 1] == "-T" && s_parts[s_off + 2] ~ /^[0-9]+$/) {
        l_idx = s_off + 3; d_idx = s_off + 4
      } else {
        return 0
      }
      if (s_parts[l_idx] !~ /^(TCP4|TCP6|TCP|UDP4|UDP6|UDP)-LISTEN:[0-9]+,.*fork,reuseaddr/ || s_parts[d_idx] !~ /^(TCP|TCP6|UDP|UDP6):.+:[0-9]+$/) return 0
      if (!require_owned) return 1
      lspec = s_parts[l_idx]; sub(/^[A-Z0-9]+-LISTEN:/, "", lspec); sub(/,.*$/, "", lspec)
      return (lspec ~ /^[0-9]+$/ && index(owned_ports, "," lspec ",") > 0) ? 1 : 0
    }
    $1 ~ /^[0-9]+$/ {
      pid = $1 + 0; if (pid <= 1 || pid == self_pid + 0 || pid == parent_pid + 0 || seen[pid]) next
      exe = $2; cmd = $3; sub(/^[[:space:]]+/, "", cmd); sub(/[[:space:]]+$/, "", cmd); if (cmd ~ /install-agent\.sh/) next
      bin = first_exec_tok(cmd); matched = 0
      is_rt = (exe == runtime_bin || exe ~ /\/justforward-runtime$/ || bin == runtime_bin || bin == "justforward-runtime" || bin ~ /\/justforward-runtime$/)
      is_dp = (exe == dataplane_bin || exe ~ /\/justforward-dataplane$/ || bin == dataplane_bin || bin == "justforward-dataplane" || bin ~ /\/justforward-dataplane$/)
      is_gost = (exe ~ /\/gost$/ || bin == "gost" || bin ~ /\/gost$/)
      is_realm = (exe == realm_bin || exe ~ /\/realm$/ || bin == realm_bin || bin == "realm" || bin ~ /\/realm$/)
      is_socat = (exe == socat_bin || bin == socat_bin || bin == "socat" || bin == "/usr/bin/socat" || bin == "/bin/socat" || bin == "/usr/local/bin/socat")
      if (slot_id == "primary") {
        in_named = ((lib_bin_root != "" && (index(exe, lib_bin_root "/") == 1 || index(cmd, lib_bin_root "/") > 0)) || (instances_dir != "" && index(cmd, instances_dir "/") > 0) || cmd ~ /justforward-agent-[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]+/)
        if (!in_named) {
          if (is_rt) matched = (exe == runtime_bin || bin == runtime_bin || index(cmd, runtime_cfg_dir "/") > 0 || index(cmd, agent_run_dir "/") > 0 || (runtime_cfg_dir == "/etc/justforward/runtime" && (index(cmd, "/etc/justforward-runtime") > 0 || index(cmd, "/etc/justforward-tunnel-runtime") > 0)))
          else if (is_dp) matched = (exe == dataplane_bin || bin == dataplane_bin || other_count + 0 == 0)
          else if (is_gost) matched = (index(cmd, runtime_cfg_dir "/") > 0 || (runtime_cfg_dir == "/etc/justforward/runtime" && (index(cmd, "/etc/justforward-runtime") > 0 || index(cmd, "/etc/justforward-gost") > 0 || index(cmd, "/etc/justforward-tunnels") > 0)))
          else if (is_realm) matched = (index(cmd, realm_cfg_dir "/") > 0 || index(cmd, agent_run_dir "/realm-api/") > 0 || (other_count + 0 == 0 && cmd ~ /(^|[[:space:]])-l([[:space:]]|$)/))
          else if (is_socat) matched = match_socat(cmd, other_count + 0 != 0)
        }
      } else {
        if (is_rt || is_gost) matched = (exe == runtime_bin || bin == runtime_bin || index(cmd, runtime_cfg_dir "/") > 0 || index(cmd, agent_run_dir "/") > 0)
        else if (is_dp) matched = (exe == dataplane_bin || bin == dataplane_bin)
        else if (is_realm) matched = (index(cmd, realm_cfg_dir "/") > 0 || index(cmd, agent_run_dir "/realm-api/") > 0)
        else if (is_socat) matched = match_socat(cmd, 1)
      }
      if (matched) { seen[pid] = 1; print pid }
    }
  '
}

terminate_pids_gracefully() {
  _tpg_pids="$*"; [ -n "$_tpg_pids" ] || return 0; _tpg_live=""
  for _tpg_pid in $_tpg_pids; do
    case "$_tpg_pid" in ''|*[!0-9]*) continue ;; esac
    [ "$_tpg_pid" -le 1 ] || [ "$_tpg_pid" = "$$" ] || [ "$_tpg_pid" = "${PPID:-0}" ] && continue
    if is_pid_running "$_tpg_pid"; then kill -TERM "$_tpg_pid" 2>/dev/null || kill "$_tpg_pid" 2>/dev/null || true; _tpg_live="${_tpg_live:+$_tpg_live }$_tpg_pid"; fi
  done
  [ -n "$_tpg_live" ] || return 0; sleep 0.05 2>/dev/null || true; _tpg_step=0
  while [ "$_tpg_step" -lt 15 ]; do
    _tpg_still=""
    for _tpg_pid in $_tpg_live; do is_pid_running "$_tpg_pid" && _tpg_still="${_tpg_still:+$_tpg_still }$_tpg_pid"; done
    [ -n "$_tpg_still" ] || return 0; _tpg_live="$_tpg_still"
    if sleep 0.2 2>/dev/null; then _tpg_step=$((_tpg_step + 1)); else sleep 1; _tpg_step=$((_tpg_step + 5)); fi
  done
  for _tpg_pid in $_tpg_live; do is_pid_running "$_tpg_pid" && { kill -KILL "$_tpg_pid" 2>/dev/null || kill -9 "$_tpg_pid" 2>/dev/null || true; }; done
  sleep 0.1 2>/dev/null || sleep 1; return 0
}

stop_all_agent_processes() {
  _saap_initd="${JUSTFORWARD_INITD_PREFIX:-/etc/init.d/}"
  command -v rc-service >/dev/null 2>&1 && rc-service "$SERVICE_NAME" stop 2>/dev/null || true
  command -v systemctl >/dev/null 2>&1 && [ -d "${JUSTFORWARD_SYSTEMD_RUN_DIR:-/run/systemd/system}" ] && systemctl stop "$SERVICE_NAME" 2>/dev/null || true
  [ -x "${_saap_initd}$SERVICE_NAME" ] && "${_saap_initd}$SERVICE_NAME" stop 2>/dev/null || true
  _saap_pids=""
  if [ -s "$PID_FILE" ]; then
    _saap_pv="$(tr -d '[:space:]' < "$PID_FILE" 2>/dev/null || true)"
    if [ -n "$_saap_pv" ] && pid_matches_agent_slot "$_saap_pv"; then _saap_pids="$_saap_pv"; fi
    rm -f "$PID_FILE"
  fi
  _saap_found="$(find_agent_pids | tr '\n' ' ')"
  [ -n "$_saap_found" ] && _saap_pids="${_saap_pids:+$_saap_pids }$_saap_found"
  [ -n "$_saap_pids" ] && terminate_pids_gracefully $_saap_pids
  rm -f "$PID_FILE"
}

cleanup_previous_host_forwarding_state() {
  _cph_other="$(count_other_installed_slots)"
  _cph_sd="${JUSTFORWARD_SYSTEMD_UNIT_PREFIX:-/etc/systemd/system/}"; _cph_initd="${JUSTFORWARD_INITD_PREFIX:-/etc/init.d/}"
  if [ "${ACTIVE_SLOT_ID:-primary}" = "primary" ] && [ "$_cph_other" = "0" ]; then
    for _cph_svc in "${_cph_sd}"justforward-socat-*.service "${_cph_sd}"justforward-realm-*.service "${_cph_sd}"justforward-gost-*.service "${_cph_sd}justforward-runtime.service" "${_cph_sd}justforward-tunnel-runtime.service" "${_cph_sd}justforward-gost.service" "${_cph_sd}justforward-tunnels.service"; do
      if [ -f "$_cph_svc" ]; then remove_service_by_name "$(basename "$_cph_svc" .service)"; fi
    done
    for _cph_svc in "${_cph_initd}"justforward-socat-* "${_cph_initd}"justforward-realm-* "${_cph_initd}"justforward-gost-* "${_cph_initd}justforward-runtime" "${_cph_initd}justforward-tunnel-runtime" "${_cph_initd}justforward-gost" "${_cph_initd}justforward-tunnels"; do
      if [ -f "$_cph_svc" ]; then remove_service_by_name "$(basename "$_cph_svc")"; fi
    done
  fi
  _cph_fwd="$(find_forwarding_pids | tr '\n' ' ')"; [ -n "$_cph_fwd" ] && terminate_pids_gracefully $_cph_fwd
  if [ "${ACTIVE_SLOT_ID:-primary}" = "primary" ]; then
    _cph_jump_re='-j JF_(ID|PD)_[0-9a-f]{20}$'; _cph_chain_re='s/^-N (JF_(I[DU]|P[DC])_[0-9a-f]{20})$/\1/p'
    _cph_comment_re='^-A .*(jf-rule-|jf-stat-|jf-hostfw-)'; _cph_hostfw_chain='JF_INPUT'
    _cph_ipset_re='^JF_I[AB]_[0-9a-f]{20}(_T)?$'; _cph_nft_pfx='jf-'
    if command -v nft >/dev/null 2>&1; then
      for _cph_t in justforward justforward_traffic justforward_process_traffic justforward_connection_limits; do nft delete table inet "$_cph_t" 2>/dev/null || true; done
    fi
  else
    _cph_k8="$(printf '%s' "$ACTIVE_SLOT_KEY" | tr '[:upper:]' '[:lower:]' | cut -c1-8)"
    _cph_k6="$(printf '%s' "$ACTIVE_SLOT_KEY" | tr '[:upper:]' '[:lower:]' | cut -c1-6)"
    _cph_K6="$(printf '%s' "$_cph_k6" | tr '[:lower:]' '[:upper:]')"
    _cph_jump_re="-j JF${_cph_K6}(ID|PD)_[0-9a-f]{16}\$"; _cph_chain_re="s/^-N (JF${_cph_K6}(I[DU]|P[DC])_[0-9a-f]{16})\$/\\1/p"
    _cph_comment_re="^-A .*(jf-${_cph_k6}-rule-|jf-${_cph_k6}-stat-|jf-${_cph_k6}-hostfw-)"; _cph_hostfw_chain="JF_${_cph_K6}_IN"
    _cph_ipset_re="^JF${_cph_K6}I[AB]_[0-9a-f]{16}(_T)?\$"; _cph_nft_pfx="jf-${_cph_k6}-"
    if command -v nft >/dev/null 2>&1; then
      for _cph_t in "justforward_${_cph_k8}" "justforward_traffic_${_cph_k8}" "jf_connlimit_${_cph_k8}" "justforward_process_traffic_${_cph_k8}" "justforward_connection_limits_${_cph_k8}"; do nft delete table inet "$_cph_t" 2>/dev/null || true; done
    fi
  fi
  if command -v nft >/dev/null 2>&1; then
    nft -a list ruleset 2>/dev/null | awk -v pfx="$_cph_nft_pfx" -v is_p="$( [ "${ACTIVE_SLOT_ID:-primary}" = "primary" ] && printf '1' || printf '0' )" '
      /^table[[:space:]]+(inet|ip|ip6)[[:space:]]+/ { fam=$2; tbl=$3; sub(/\{.*/,"",tbl); chn=""; next }
      /^[[:space:]]*chain[[:space:]]+/ { chn=$2; sub(/\{.*/,"",chn); next }
      fam != "" && tbl != "" && chn != "" {
        if (tbl == "justforward" || tbl ~ /^justforward_/ || tbl ~ /^jf_connlimit_/) next
        if (index($0, "comment \"" pfx "hostfw-") == 0 && index($0, "comment \"" pfx "rule-") == 0) next
        if (is_p == "1" && $0 ~ /comment "jf-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-(hostfw|rule)-/) next
        pos = index($0, "# handle "); if (pos > 0) { hdl = substr($0, pos + 9); gsub(/[^0-9].*$/, "", hdl); if (hdl != "") print fam, tbl, chn, hdl }
      }
    ' | while read -r _cph_fam _cph_tbl _cph_chn _cph_hdl; do nft delete rule "$_cph_fam" "$_cph_tbl" "$_cph_chn" handle "$_cph_hdl" 2>/dev/null || true; done || true
  fi
  for _cph_bin in iptables ip6tables; do
    command -v "$_cph_bin" >/dev/null 2>&1 || continue
    for _cph_base in PREROUTING OUTPUT; do
      "$_cph_bin" -t mangle -S "$_cph_base" 2>/dev/null | grep -E -- "$_cph_jump_re" | sed -e 's/^-A/-D/' -e 's/"//g' | while read -r _cph_r; do "$_cph_bin" -w 5 -t mangle $_cph_r 2>/dev/null || true; done || true
    done
    _cph_chains="$("$_cph_bin" -t mangle -S 2>/dev/null | sed -nE "$_cph_chain_re")" || true
    for _cph_c in $_cph_chains; do "$_cph_bin" -w 5 -t mangle -F "$_cph_c" 2>/dev/null || true; done
    for _cph_c in $_cph_chains; do "$_cph_bin" -w 5 -t mangle -X "$_cph_c" 2>/dev/null || true; done
    for _cph_table in nat filter mangle; do
      "$_cph_bin" -t "$_cph_table" -S 2>/dev/null | grep -E "$_cph_comment_re" | sed -e 's/^-A/-D/' -e 's/"//g' | while read -r _cph_r; do "$_cph_bin" -w 5 -t "$_cph_table" $_cph_r 2>/dev/null || true; done || true
    done
    if "$_cph_bin" -t filter -S "$_cph_hostfw_chain" >/dev/null 2>&1; then
      "$_cph_bin" -w 5 -t filter -F "$_cph_hostfw_chain" 2>/dev/null || true; "$_cph_bin" -w 5 -t filter -X "$_cph_hostfw_chain" 2>/dev/null || true
    fi
  done
  if command -v ipset >/dev/null 2>&1; then
    for _cph_set in $(ipset list -name 2>/dev/null | grep -E "$_cph_ipset_re" || true); do ipset destroy "$_cph_set" 2>/dev/null || true; done
  fi
  rm -rf "$RUNTIME_CONFIG_DIR" "$REALM_CONFIG_DIR" "$STATE_DIR" "$AGENT_RUN_DIR" "$CONFIG_DIR/installation.json" "$CONFIG_DIR/retired-installations"
  if [ "${ACTIVE_SLOT_ID:-primary}" = "primary" ]; then
    rm -rf "$LEGACY_CONFIG_DIR"
    if [ "$_cph_other" = "0" ]; then rm -rf /etc/justforward-runtime /etc/justforward-tunnel-runtime /etc/justforward-gost /etc/justforward-tunnels; fi
  fi
}

uninstall_active_slot() {
  _uas_pc=""
  if [ -f "$CONFIG_DIR/config.json" ]; then _uas_pc="$(canonical_panel_url "$(read_json_string_field "$CONFIG_DIR/config.json" "panelUrl" 2>/dev/null || true)")"
  elif [ -f "$LEGACY_CONFIG_DIR/config.json" ]; then _uas_pc="$(canonical_panel_url "$(read_json_string_field "$LEGACY_CONFIG_DIR/config.json" "panelUrl" 2>/dev/null || true)")"; fi
  _uas_lk=""; if [ -n "${ACTIVE_SLOT_KEY:-}" ]; then _uas_lk="$ACTIVE_SLOT_KEY"; elif [ -n "$_uas_pc" ]; then _uas_lk="$(panel_url_key "$_uas_pc" 2>/dev/null || true)"; fi
  remove_service_by_name "$SERVICE_NAME"; stop_all_agent_processes; cleanup_previous_host_forwarding_state
  rm -f "$GO_AGENT_BIN" "${GO_AGENT_BIN}.bak" "$RUNTIME_BIN" "${RUNTIME_BIN}.bak" "$DATAPLANE_BIN" "${DATAPLANE_BIN}.bak" "$PID_FILE"
  [ -n "$_uas_lk" ] && rm -f "${JF_RUN_ROOT}/justforward-agent-locks/panel-${_uas_lk}.lock" "/tmp/justforward-agent-locks/panel-${_uas_lk}.lock" 2>/dev/null || true
  if [ "${ACTIVE_SLOT_ID:-primary}" = "primary" ]; then
    rm -rf "$CONFIG_DIR" "$LEGACY_CONFIG_DIR" "$LOG_DIR" "$STATE_DIR" "$RUNTIME_CONFIG_DIR" "$REALM_CONFIG_DIR" "$AGENT_RUN_DIR"
    if [ "$(count_other_installed_slots)" = "0" ]; then rm -rf /etc/justforward-runtime /etc/justforward-tunnel-runtime /etc/justforward-gost /etc/justforward-tunnels; fi
  else
    rm -rf "${JF_INSTANCES_DIR}/${ACTIVE_SLOT_KEY}" "$LOG_DIR" "$STATE_DIR" "$AGENT_RUN_DIR"
    rmdir "${JF_LIB_BIN_ROOT}/${ACTIVE_SLOT_KEY}" 2>/dev/null || true; rmdir "$JF_LIB_BIN_ROOT" 2>/dev/null || true
  fi
  rmdir "$JF_INSTANCES_DIR" 2>/dev/null || true; rmdir "$JF_ETC_ROOT" 2>/dev/null || true
}

find_slots_for_panel() {
  printf '%s\n' "$1" | awk -F '\t' -v p="$2" 'NF >= 2 && $2 == p { out = (out == "" ? $1 : out " " $1) } END { printf "%s", out }'
}

do_install() {
  require_root; _di_token="${1:-${AGENT_TOKEN:-}}"
  [ -n "${PANEL_URL:-}" ] || { echo "[错误] 请指定 --panel 面板地址" >&2; exit 1; }
  [ -n "$_di_token" ] || { echo "[错误] 请指定 --token Agent Token" >&2; exit 1; }
  _di_canon="$(canonical_panel_url "$PANEL_URL")"; [ -n "$_di_canon" ] || { echo "[错误] 无效的面板地址: $PANEL_URL" >&2; exit 1; }
  PANEL_URL="$_di_canon"; acquire_installer_lock
  _di_snap="$(list_installed_slots)"; _di_matched="$(find_slots_for_panel "$_di_snap" "$_di_canon")"
  _di_target=""; _di_dups=""
  for _di_s in $_di_matched; do if [ -z "$_di_target" ]; then _di_target="$_di_s"; else _di_dups="${_di_dups:+$_di_dups }$_di_s"; fi; done
  _di_pocc="false"
  if printf '%s\n' "$_di_snap" | awk -F '\t' '$1 == "primary" { f = 1 } END { exit(f ? 0 : 1) }' || primary_slot_has_service_unit; then _di_pocc="true"; fi
  if [ -z "$_di_target" ]; then
    if [ "$_di_pocc" != "true" ]; then _di_target="primary"
    else _di_target="$(panel_url_key "$_di_canon")" || { echo "[错误] 无法计算面板实例标识 (缺少 sha256 工具)" >&2; exit 1; }; fi
  fi
  for _di_dup in $_di_dups; do
    echo "[信息] 检测到同一面板地址 (${_di_canon}) 存在重复实例槽位 ${_di_dup}，正在合并清理..."
    activate_slot "$_di_dup"; uninstall_active_slot
  done
  activate_slot "$_di_target"; refresh_slot_proxy_env || exit 1; install_deps; enable_ip_forwarding_sysctl; enable_justforward_fq_qdisc; read_existing_config
  _di_pp="$(canonical_panel_url "${EXISTING_PANEL_URL:-}")"; _di_pt="${EXISTING_TOKEN:-}"; _di_changed="false"
  if [ -n "$_di_pt" ] || [ -n "$_di_pp" ]; then
    [ "$_di_pt" != "$_di_token" ] || [ "$_di_pp" != "$PANEL_URL" ] && _di_changed="true"
  elif [ -d "$RUNTIME_CONFIG_DIR" ] || [ -d "$REALM_CONFIG_DIR" ] || [ -d "$STATE_DIR" ] || [ -d "$AGENT_RUN_DIR" ]; then _di_changed="true"; fi
  install_go_agent; install_dataplane || true; install_realm || true; install_runtime
  stop_all_agent_processes
  if [ "$_di_changed" = "true" ]; then
    if [ -n "$_di_pt" ] || [ -n "$_di_pp" ]; then echo "[信息] 检测到面板地址或 Agent Token 变更 (${SERVICE_NAME})，正在清理当前实例的转发进程、规则与本地状态..."; fi
    cleanup_previous_host_forwarding_state
  fi
  mkdir -p "$CONFIG_DIR" "$RUNTIME_CONFIG_DIR" "$REALM_CONFIG_DIR" "$STATE_DIR"
  [ "$_di_changed" = "true" ] && rm -rf "$CONFIG_DIR/installation.json" "$CONFIG_DIR/retired-installations"
  write_agent_config_json "$CONFIG_DIR/config.json" "$PANEL_URL" "$_di_token" "${JUSTFORWARD_AGENT_PROXY:-}"
  chmod 600 "$CONFIG_DIR/config.json" 2>/dev/null || true; restore_selinux_context; write_agent_service
  "$GO_AGENT_BIN" -config "$CONFIG_DIR/config.json" -register; start_agent_service
  echo "[完成] JustForward Agent (${SERVICE_NAME}) 安装并启动成功!"
}

upgrade_active_slot() {
  _uas_cli_token="${1:-${AGENT_TOKEN:-}}"; refresh_slot_proxy_env || exit 1; read_existing_config
  if [ "$PANEL_URL_EXPLICIT" = "true" ] && [ -n "${PANEL_URL:-}" ]; then _uas_panel="$(canonical_panel_url "$PANEL_URL")"; else _uas_panel="$(canonical_panel_url "${EXISTING_PANEL_URL:-}")"; fi
  if [ "$TOKEN_EXPLICIT" = "true" ] && [ -n "$_uas_cli_token" ]; then _uas_token="$_uas_cli_token"; else _uas_token="${EXISTING_TOKEN:-}"; fi
  [ -n "$_uas_panel" ] && [ -n "$_uas_token" ] || { echo "[错误] 未找到现有 Agent 配置 (${CONFIG_DIR}/config.json)" >&2; exit 1; }
  install_go_agent; install_dataplane || true; install_realm || true; install_runtime
  _du_cfg="$CONFIG_DIR/config.json"
  if [ ! -f "$_du_cfg" ] && [ -f "$LEGACY_CONFIG_DIR/config.json" ]; then
    mkdir -p "$CONFIG_DIR"
    _du_mig_tmp="$(umask 077; mktemp "$CONFIG_DIR/.legacy-config.XXXXXX")"
    if cp "$LEGACY_CONFIG_DIR/config.json" "$_du_mig_tmp" && chmod 600 "$_du_mig_tmp" && mv -f "$_du_mig_tmp" "$_du_cfg"; then :
    else rm -f "$_du_mig_tmp"; echo "[错误] 迁移旧版配置文件失败: $_du_cfg" >&2; exit 1; fi
  fi
  if { [ "$PROXY_EXPLICIT" = "true" ] || [ "$PANEL_URL_EXPLICIT" = "true" ] || [ "$TOKEN_EXPLICIT" = "true" ]; } && [ -f "$_du_cfg" ]; then
    _du_tmp="$(mktemp "$CONFIG_DIR/.upgrade-config.XXXXXX")"
    if command -v jq >/dev/null 2>&1; then
      jq --arg proxy "${JUSTFORWARD_AGENT_PROXY:-}" --arg panel "$_uas_panel" --arg token "$_uas_token" \
        --arg setProxy "$PROXY_EXPLICIT" --arg setPanel "$PANEL_URL_EXPLICIT" --arg setToken "$TOKEN_EXPLICIT" \
        'if type == "object" then (if $setProxy == "true" then .proxyUrl = $proxy else . end) | (if $setPanel == "true" then .panelUrl = $panel else . end) | (if $setToken == "true" then .token = $token else . end) else error("invalid config") end' \
        "$_du_cfg" > "$_du_tmp" && chmod 600 "$_du_tmp" && mv -f "$_du_tmp" "$_du_cfg" || { rm -f "$_du_tmp"; echo "[错误] 更新 Agent 配置文件失败: $_du_cfg" >&2; exit 1; }
    else
      _du_proxy="${JUSTFORWARD_AGENT_PROXY:-}"
      [ "$PROXY_EXPLICIT" != "true" ] && { _du_proxy="$(read_json_string_field "$_du_cfg" "proxyUrl")" || { rm -f "$_du_tmp"; echo "[错误] 读取 Agent 代理配置失败: $_du_cfg" >&2; exit 1; }; }
      write_agent_config_json "$_du_tmp" "$_uas_panel" "$_uas_token" "$_du_proxy" && chmod 600 "$_du_tmp" && mv -f "$_du_tmp" "$_du_cfg" || { rm -f "$_du_tmp"; echo "[错误] 更新 Agent 配置文件失败: $_du_cfg" >&2; exit 1; }
    fi
  fi
  restore_selinux_context; write_agent_service; stop_all_agent_processes; start_agent_service
  echo "[完成] JustForward Agent (${SERVICE_NAME}) 升级完成!"
}

do_upgrade() {
  require_root; _du_tok="${1:-${AGENT_TOKEN:-}}"; acquire_installer_lock
  _du_snap="$(list_installed_slots)"; _du_total="$(count_installed_slots)"
  [ "$_du_total" -gt 0 ] || { echo "[错误] 未找到现有 Agent 配置" >&2; exit 1; }
  if [ -n "${TARGET_SLOT_ID:-}" ]; then _du_targets="$TARGET_SLOT_ID"
  elif [ "$PANEL_URL_EXPLICIT" = "true" ]; then
    _du_targets="$(find_slots_for_panel "$_du_snap" "$(canonical_panel_url "${PANEL_URL:-}")")"
    [ -n "$_du_targets" ] || { echo "[错误] 未找到匹配面板地址 (${PANEL_URL:-}) 的现有 Agent 实例" >&2; print_installed_slots_stderr; exit 1; }
  else
    if [ "$_du_total" -gt 1 ] && [ "$TOKEN_EXPLICIT" = "true" ]; then
      echo "[错误] 当前主机存在多个 Agent 实例，指定 --token 升级时必须同时通过 --panel <URL> 指定目标面板" >&2; print_installed_slots_stderr; exit 1
    fi
    _du_targets="$(printf '%s\n' "$_du_snap" | awk -F '\t' 'NF > 0 {print $1}')"
  fi
  if [ -n "${TARGET_SLOT_ID:-}" ] || [ "$PANEL_URL_EXPLICIT" = "true" ] || [ "$_du_total" -eq 1 ]; then
    for _du_first in $_du_targets; do activate_slot "$_du_first"; refresh_slot_proxy_env || exit 1; break; done
  fi
  install_deps
  for _du_s in $_du_targets; do activate_slot "$_du_s"; upgrade_active_slot "$_du_tok"; done
}

do_install_tool() {
  require_root; acquire_installer_lock
  _dit_slot="primary"; _dit_matched=""; _dit_snap="$(list_installed_slots)"; _dit_total="$(count_installed_slots)"
  if [ -n "${TARGET_SLOT_ID:-}" ]; then _dit_slot="$TARGET_SLOT_ID"
  elif [ -n "${PANEL_URL:-}" ]; then
    _dit_canon="$(canonical_panel_url "$PANEL_URL")"
    _dit_matched="$(printf '%s\n' "$_dit_snap" | awk -F '\t' -v p="$_dit_canon" 'NF >= 2 && $2 == p { print $1; exit }')"
    if [ -n "$_dit_matched" ]; then _dit_slot="$_dit_matched"
    elif [ "${PANEL_URL_EXPLICIT:-false}" = "true" ] && [ "$_dit_total" -gt 0 ]; then echo "[错误] 未找到面板 ${_dit_canon} 对应的已安装 Agent 实例" >&2; exit 1
    elif [ "$_dit_total" = "1" ]; then _dit_only="$(printf '%s\n' "$_dit_snap" | awk -F '\t' 'NF > 0 { print $1; exit }')"; if [ -n "$_dit_only" ]; then _dit_slot="$_dit_only"; fi; fi
  elif [ "$_dit_total" = "1" ]; then
    _dit_only="$(printf '%s\n' "$_dit_snap" | awk -F '\t' 'NF > 0 { print $1; exit }')"; if [ -n "$_dit_only" ]; then _dit_slot="$_dit_only"; fi
  fi
  activate_slot "$_dit_slot"
  if [ "$PROXY_EXPLICIT" = "false" ] && { [ -n "${TARGET_SLOT_ID:-}" ] || [ -n "${_dit_matched:-}" ] || [ "$_dit_total" -le 1 ]; }; then refresh_slot_proxy_env || exit 1; fi
  _dit_tool="$1"
  case "$_dit_tool" in
    realm) install_realm ;;
    gost) install_runtime ;;
    dataplane) install_dataplane ;;
    iptables|nftables|socat)
      if [ -f /etc/alpine-release ] && command -v apk >/dev/null 2>&1; then
        case "${JUSTFORWARD_AGENT_PROXY:-}" in socks*) echo "[错误] Alpine apk 不支持 SOCKS 代理，请改用 HTTP 代理或手动安装 $_dit_tool" >&2; return 1 ;; esac
        apk add --no-cache "$_dit_tool"
      elif command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$_dit_tool"
      elif command -v dnf >/dev/null 2>&1; then dnf install -y -q "$_dit_tool"
      elif command -v yum >/dev/null 2>&1; then yum install -y -q "$_dit_tool"
      elif command -v zypper >/dev/null 2>&1; then zypper --non-interactive install -y "$_dit_tool"
      elif command -v pacman >/dev/null 2>&1; then pacman -Sy --noconfirm --needed "$_dit_tool"
      else echo "[错误] 无法自动安装 $_dit_tool" >&2; return 1; fi ;;
    *) echo "[错误] 不支持的转发组件: ${_dit_tool}（仅支持 iptables/nftables/realm/socat/gost/dataplane）" >&2; return 1 ;;
  esac
}

do_uninstall() {
  require_root; acquire_installer_lock
  printf '======================================\n  JustForward Agent 卸载程序\n======================================\n'
  _dun_snap="$(list_installed_slots)"; _dun_total="$(count_installed_slots)"
  if [ "$ALL_INSTANCES" = "true" ]; then
    for _dun_s in $(printf '%s\n' "$_dun_snap" | awk -F '\t' 'NF > 0 && $1 != "primary" {print $1}'); do
      activate_slot "$_dun_s"; uninstall_active_slot; echo "[完成] Agent 实例 (${SERVICE_NAME}) 已卸载"
    done
    activate_slot "primary"; uninstall_active_slot; echo "[完成] 全部 JustForward Agent 实例已卸载"; return 0
  fi
  if [ -n "${TARGET_SLOT_ID:-}" ]; then activate_slot "$TARGET_SLOT_ID"; uninstall_active_slot; echo "[完成] Agent 实例 (${SERVICE_NAME}) 已卸载"; return 0; fi
  if [ "$PANEL_URL_EXPLICIT" = "true" ]; then
    _dun_matched="$(find_slots_for_panel "$_dun_snap" "$(canonical_panel_url "${PANEL_URL:-}")")"
    if [ -z "$_dun_matched" ]; then
      echo "[错误] 未找到匹配面板地址 (${PANEL_URL:-}) 的已安装 Agent 实例" >&2; [ "$_dun_total" -gt 0 ] && print_installed_slots_stderr; exit 1
    fi
    for _dun_s in $_dun_matched; do activate_slot "$_dun_s"; uninstall_active_slot; echo "[完成] Agent 实例 (${SERVICE_NAME}) 已卸载"; done; return 0
  fi
  if [ "$_dun_total" -gt 1 ]; then
    echo "[错误] 检测到当前主机安装了多个 JustForward Agent 实例，请通过 --panel <URL> 指定要卸载的面板，或使用 --all 卸载全部实例。" >&2; print_installed_slots_stderr; exit 1
  fi
  if [ "$_dun_total" -eq 1 ]; then
    activate_slot "$(printf '%s\n' "$_dun_snap" | awk -F '\t' 'NF > 0 {print $1; exit}')"; uninstall_active_slot; echo "[完成] Agent (${SERVICE_NAME}) 已卸载"; return 0
  fi
  activate_slot "primary"; uninstall_active_slot; echo "[完成] Agent 已卸载"
}

am_trim() {
  _am_s="${1:-}"
  while :; do case "$_am_s" in [[:space:]]*) _am_s="${_am_s#?}" ;; *) break ;; esac; done
  while :; do case "$_am_s" in *[[:space:]]) _am_s="${_am_s%?}" ;; *) break ;; esac; done
  printf '%s' "$_am_s"
}

is_valid_accel_url() {
  am_is_valid_http_url "${1:-}" || return 1
  _iva_rest="$(printf '%s' "${1#*://}" | tr '[:upper:]' '[:lower:]')"
  case "$_iva_rest" in
    */http://*|*/https://*|*/http:/*|*/https:/*) return 1 ;;
  esac
  return 0
}

am_is_valid_http_url() {
  _am_u="${1:-}"
  case "$_am_u" in http://*|https://*) ;; *) return 1 ;; esac
  _am_rest="${_am_u#*://}"; [ -n "$_am_rest" ] || return 1
  case "$_am_rest" in /*|*[[:space:]]*|*"?"*|*"#"*|*"\""*|*"'"*|*"\`"*|*"\$"*|*"\\"*) return 1 ;; esac
  _am_auth="${_am_rest%%/*}"; [ -n "$_am_auth" ] || return 1
  case "$_am_auth" in
    *@*) return 1 ;;
    \[*)
      case "$_am_auth" in
        \[*\]|\[*\]:*)
          _am_host="${_am_auth%%\]*}"; _am_host="${_am_host#\[}"; [ -n "$_am_host" ] || return 1
          _am_after="${_am_auth#*\]}"
          if [ -n "$_am_after" ]; then
            case "$_am_after" in :*) _am_port="${_am_after#:}"; case "$_am_port" in ''|*[!0-9]*) return 1 ;; esac; [ "${#_am_port}" -le 5 ] && [ "$_am_port" -ge 1 ] && [ "$_am_port" -le 65535 ] || return 1 ;; *) return 1 ;; esac
          fi ;;
        *) return 1 ;;
      esac ;;
    *:*)
      _am_host="${_am_auth%:*}"; _am_port="${_am_auth##*:}"; [ -n "$_am_host" ] || return 1
      case "$_am_host" in *:*) return 1 ;; esac
      case "$_am_port" in ''|*[!0-9]*) return 1 ;; esac
      [ "${#_am_port}" -le 5 ] && [ "$_am_port" -ge 1 ] && [ "$_am_port" -le 65535 ] || return 1 ;;
  esac
  return 0
}

am_release_installer_lock() {
  _am_lock_dir="${INSTALLER_LOCK_DIR:-$(resolve_installer_lock_dir)}"
  if [ -n "$_am_lock_dir" ] && [ -d "$_am_lock_dir" ]; then
    _am_owner="$(tr -d '[:space:]' < "$_am_lock_dir/pid" 2>/dev/null || true)"
    if [ "$_am_owner" = "$$" ] || { [ "${INSTALLER_LOCK_HELD:-false}" = "true" ] && [ -z "$_am_owner" ]; }; then rm -rf "$_am_lock_dir" 2>/dev/null || true; fi
  fi
  INSTALLER_LOCK_HELD="false"
}

am_tty_open_fds() {
  _am_in="${TTY_IN:-${JUSTFORWARD_TTY_IN:-/dev/tty}}"; _am_out="${TTY_OUT:-${JUSTFORWARD_TTY_OUT:-/dev/tty}}"
  if [ "$_am_in" = "/dev/stdin" ] || [ "$_am_in" = "-" ]; then exec 3<&0
  elif ! ( : < "$_am_in" ) 2>/dev/null; then return 1
  else exec 3< "$_am_in"; fi
  if [ "$_am_out" = "/dev/stdout" ] || [ "$_am_out" = "-" ]; then exec 4>&1
  elif [ "$_am_out" = "/dev/stderr" ]; then exec 4>&2
  elif ( : >> "$_am_out" ) 2>/dev/null; then exec 4>> "$_am_out"
  else exec 4>&1; fi
  TTY_FDS_OPEN="true"
}

am_tty_close_fds() { if [ "${TTY_FDS_OPEN:-false}" = "true" ]; then exec 3<&- 4>&- 2>/dev/null || true; TTY_FDS_OPEN="false"; fi; }

am_run_menu_action() {
  _am_ra_rc=0; set +e
  (
    set -eu
    trap cleanup_tmp EXIT
    trap 'cleanup_tmp; exit 130' INT
    trap 'cleanup_tmp; exit 143' TERM HUP
    "$@"
  ) 3<&- 4>&-
  _am_ra_rc=$?; set -e; am_release_installer_lock
  [ "$_am_ra_rc" -ne 0 ] && am_tty_println "[警告] 操作未完成 (退出码: ${_am_ra_rc})。"
  return 0
}

am_tty_println() { printf '%s\n' "${1:-}" >&4; }
am_tty_prompt() { printf '%s' "$1" >&4; }

am_tty_read_line() {
  AM_REPLY=""; [ -n "${1:-}" ] && am_tty_prompt "$1"
  if ! IFS= read -r AM_REPLY <&3; then
    if [ -n "$AM_REPLY" ]; then AM_REPLY="$(printf '%s' "$AM_REPLY" | tr -d '\r')"; return 0; fi
    MENU_EOF="true"; return 1
  fi
  AM_REPLY="$(printf '%s' "$AM_REPLY" | tr -d '\r')"
}

am_slot_field_by_index() {
  printf '%s\n' "$1" | awk -F '\t' -v idx="$2" -v col="$3" 'NF > 0 { n++; if (n == idx + 0) { print $col; exit 0 } }'
}

am_active_slot_is_running() {
  _am_initd="${JUSTFORWARD_INITD_PREFIX:-/etc/init.d/}"
  if [ -f /etc/alpine-release ] && command -v rc-service >/dev/null 2>&1 && [ -d /run/openrc ]; then rc-service "$SERVICE_NAME" status >/dev/null 2>&1 && return 0
  elif command -v systemctl >/dev/null 2>&1 && [ -d "${JUSTFORWARD_SYSTEMD_RUN_DIR:-/run/systemd/system}" ]; then systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null && return 0
  elif command -v rc-service >/dev/null 2>&1 && [ -d /run/openrc ]; then rc-service "$SERVICE_NAME" status >/dev/null 2>&1 && return 0
  elif [ -x "${_am_initd}${SERVICE_NAME}" ]; then "${_am_initd}${SERVICE_NAME}" status >/dev/null 2>&1 && return 0; fi
  if [ -s "$PID_FILE" ]; then _am_pid="$(tr -d '[:space:]' < "$PID_FILE" 2>/dev/null || true)"; [ -n "$_am_pid" ] && pid_matches_agent_slot "$_am_pid" && is_pid_running "$_am_pid" && return 0; fi
  find_agent_pids | awk 'NR == 1 { found=1 } END { exit(found ? 0 : 1) }'
}

am_active_slot_status_text() { am_active_slot_is_running && printf '运行中 (active)' || printf '已停止 (stopped)'; }

am_print_slots_numbered() {
  _am_ps_snap="$1"; _am_ps_count="$2"; _am_ps_i=1
  while [ "$_am_ps_i" -le "$_am_ps_count" ]; do
    _am_ps_slot="$(am_slot_field_by_index "$_am_ps_snap" "$_am_ps_i" 1)"
    _am_ps_canon="$(am_slot_field_by_index "$_am_ps_snap" "$_am_ps_i" 2)"
    _am_ps_raw="$(am_slot_field_by_index "$_am_ps_snap" "$_am_ps_i" 3)"
    activate_slot "$_am_ps_slot"
    am_tty_println "  ${_am_ps_i}) ${SERVICE_NAME} -> ${_am_ps_canon:-${_am_ps_raw:-unknown}} [$(am_active_slot_status_text)]"
    _am_ps_i=$((_am_ps_i + 1))
  done
  activate_slot "primary"
}

am_print_main_menu() {
  _am_mm_snap="$(list_installed_slots)"; _am_mm_count="$(printf '%s\n' "$_am_mm_snap" | awk 'NF > 0 { c++ } END { print c + 0 }')"
  printf '======================================\n  JustForward Agent 交互式管理菜单\n======================================\n' >&4
  if [ "$_am_mm_count" -eq 0 ]; then am_tty_println "当前主机未安装任何 JustForward Agent 实例"
  else am_tty_println "当前主机已安装的 Agent 实例 (${_am_mm_count}):"; am_print_slots_numbered "$_am_mm_snap" "$_am_mm_count"; fi
  cat >&4 <<'EOF'
--------------------------------------
  1) 安装 / 接入面板节点
  2) 升级已安装的 Agent
  3) 安装 / 补装转发组件
  4) 启动 / 停止 / 重启 Agent 服务
  5) 查看 Agent 状态与最近日志
  6) 卸载 Agent
  0) 退出
--------------------------------------
EOF
}

am_set_picked_slot() {
  AM_PICK_SLOT="$(am_slot_field_by_index "$AM_PICK_SNAP" "$1" 1)"
  _am_ss_c="$(am_slot_field_by_index "$AM_PICK_SNAP" "$1" 2)"; _am_ss_r="$(am_slot_field_by_index "$AM_PICK_SNAP" "$1" 3)"
  AM_PICK_PANEL="${_am_ss_c:-$_am_ss_r}"
  activate_slot "$AM_PICK_SLOT"; AM_PICK_SERVICE="$SERVICE_NAME"; activate_slot "primary"; AM_PICK_RESULT="single"
}

am_print_no_slots_hint() { am_tty_println "[提示] 当前主机未安装任何 JustForward Agent 实例，请先选择 1) 安装 / 接入面板节点。"; }
am_print_auto_single_notice() { if [ "$AM_PICK_COUNT" -eq 1 ]; then am_tty_println "[信息] 已自动选择唯一已安装实例: ${AM_PICK_SERVICE} -> ${AM_PICK_PANEL:-unknown}"; fi; }

am_apply_init_proxy() {
  PROXY_EXPLICIT="${_AM_INIT_PROXY_EXPLICIT:-false}"; JUSTFORWARD_AGENT_PROXY="${_AM_INIT_PROXY:-}"
  if [ "$PROXY_EXPLICIT" = "true" ]; then
    JUSTFORWARD_AGENT_PROXY="$(validate_proxy_url "$JUSTFORWARD_AGENT_PROXY")" || exit 1; export_proxy_env "$JUSTFORWARD_AGENT_PROXY"
  else export_proxy_env ""; fi
}

am_prompt_release_version() {
  _am_pv_verb="$1"; _am_pv_latest="$2"
  AM_VER_REL="${_AM_DEFAULT_RELEASE_VERSION:-}"; AM_VER_FB="${_AM_DEFAULT_FALLBACK_VERSION:-}"
  while :; do
    if [ -n "${_AM_DEFAULT_RELEASE_VERSION:-}" ]; then _am_pv_p="指定${_am_pv_verb}版本 [当前默认: v${_AM_DEFAULT_RELEASE_VERSION#[vV]}，直接回车保持，输入 latest ${_am_pv_latest}最新正式版，输入版本号如 v1.0.0，或 q 返回]: "
    else _am_pv_p="指定${_am_pv_verb}版本 [直接回车${_am_pv_latest}最新正式版，输入版本号如 v1.0.0，或 q 返回]: "; fi
    am_tty_read_line "$_am_pv_p" || return 1; _am_pv_in="$(am_trim "$AM_REPLY")"
    case "$_am_pv_in" in
      q|Q) am_tty_println "[信息] 已返回主菜单。"; return 1 ;;
      latest|LATEST) AM_VER_REL=""; AM_VER_FB=""; return 0 ;;
      '') AM_VER_REL="${_AM_DEFAULT_RELEASE_VERSION:-}"; AM_VER_FB="${_AM_DEFAULT_FALLBACK_VERSION:-}"; return 0 ;;
    esac
    if is_valid_release_version "$_am_pv_in"; then AM_VER_REL="${_am_pv_in#[vV]}"; AM_VER_FB=""; return 0; fi
    am_tty_println "[错误] 无效的 Release 版本号: ${_am_pv_in}，请重新输入、输入 latest、直接回车或输入 q 返回。"
  done
}

am_select_slot_interactive() {
  _am_ss_title="$1"; _am_ss_mode="$2"; _am_ss_all_label="${3:-}"
  AM_PICK_RESULT=""; AM_PICK_SLOT=""; AM_PICK_PANEL=""; AM_PICK_SERVICE=""
  AM_PICK_SNAP="$(list_installed_slots)"; AM_PICK_COUNT="$(printf '%s\n' "$AM_PICK_SNAP" | awk 'NF > 0 { c++ } END { print c + 0 }')"
  if [ "$AM_PICK_COUNT" -eq 0 ]; then AM_PICK_RESULT="empty"; return 0; fi
  if [ "$AM_PICK_COUNT" -eq 1 ]; then am_set_picked_slot 1; return 0; fi
  am_tty_println "$_am_ss_title"; am_print_slots_numbered "$AM_PICK_SNAP" "$AM_PICK_COUNT"
  case "$_am_ss_mode" in all_default|all_explicit) am_tty_println "  a) ${_am_ss_all_label}" ;; esac
  am_tty_println "  0) 返回主菜单"
  case "$_am_ss_mode" in
    all_default) _am_ss_prompt="请选择实例 [1-${AM_PICK_COUNT} / a 全部 (默认) / 0 返回]: " ;;
    all_explicit) _am_ss_prompt="请选择实例 [1-${AM_PICK_COUNT} / a 全部 / 0 返回]: " ;;
    *) _am_ss_prompt="请选择实例 [1-${AM_PICK_COUNT} / 0 返回]: " ;;
  esac
  while :; do
    am_tty_read_line "$_am_ss_prompt" || { AM_PICK_RESULT="eof"; return 0; }
    _am_ss_ans="$(am_trim "$AM_REPLY")"
    [ "$_am_ss_mode" = "all_default" ] && [ -z "$_am_ss_ans" ] && { AM_PICK_RESULT="all"; return 0; }
    case "$_am_ss_ans" in
      0|q|Q) AM_PICK_RESULT="cancel"; return 0 ;;
      a|A|all|ALL) case "$_am_ss_mode" in all_default|all_explicit) AM_PICK_RESULT="all"; return 0 ;; esac ;;
      ''|*[!0-9]*) ;;
      *) [ "${#_am_ss_ans}" -le 6 ] && [ "$_am_ss_ans" -ge 1 ] && [ "$_am_ss_ans" -le "$AM_PICK_COUNT" ] && { am_set_picked_slot "$_am_ss_ans"; return 0; } ;;
    esac
    am_tty_println "[错误] 无效选择: ${_am_ss_ans:-空}，请重新输入。"
  done
}

am_prompt_github_accelerator() {
  AM_ACCEL_URL="${_AM_DEFAULT_ACCEL_URL:-}"; AM_ACCEL_ENABLED="${_AM_DEFAULT_ACCEL_ENABLED:-false}"
  while :; do
    if is_enabled_value "$AM_ACCEL_ENABLED" && [ -n "$AM_ACCEL_URL" ]; then
      _am_pa_p="GitHub 下载加速地址 [当前: ${AM_ACCEL_URL}，直接回车保持，输入 off 直连，输入 http(s)://...，或 q 返回]: "
    else
      _am_pa_p="GitHub 下载加速地址 [直接回车默认/直连，输入 off 直连，输入 http(s)://...，或 q 返回]: "
    fi
    am_tty_read_line "$_am_pa_p" || return 1; _am_pa_in="$(am_trim "$AM_REPLY")"
    case "$_am_pa_in" in
      q|Q) am_tty_println "[信息] 已返回主菜单。"; return 1 ;;
      off|OFF|none|NONE|direct|DIRECT|clear|CLEAR) AM_ACCEL_URL=""; AM_ACCEL_ENABLED="false"; return 0 ;;
      '') AM_ACCEL_URL="${_AM_DEFAULT_ACCEL_URL:-}"; AM_ACCEL_ENABLED="${_AM_DEFAULT_ACCEL_ENABLED:-false}"; return 0 ;;
    esac
    if is_valid_accel_url "$_am_pa_in"; then AM_ACCEL_URL="$(trim_trailing_slashes "$_am_pa_in")"; AM_ACCEL_ENABLED="true"; return 0; fi
    am_tty_println "[错误] GitHub 加速地址必须以 http:// 或 https:// 开头且格式有效，请重新输入、直接回车、输入 off 或输入 q 返回。"
  done
}

am_exec_menu_install() {
  PANEL_URL="$_am_mi_panel"; PANEL_URL_EXPLICIT="true"; AGENT_TOKEN="$_am_mi_token"; TOKEN_EXPLICIT="true"; ALL_INSTANCES="false"
  JUSTFORWARD_AGENT_PROXY="$_am_mi_proxy"; PROXY_EXPLICIT="true"; export_proxy_env "$JUSTFORWARD_AGENT_PROXY"
  GITHUB_ACCELERATOR_URL="$_am_mi_accel_url"; GITHUB_ACCELERATOR_ENABLED="$_am_mi_accel_enabled"; GITHUB_DIRECT_PREFERENCE=""
  RELEASE_VERSION="$_am_mi_rel_ver"; FALLBACK_RELEASE_VERSION="$_am_mi_fb_ver"; ACTION="install"; do_install "$AGENT_TOKEN"
}

am_menu_install() {
  _am_mi_panel=""; _am_mi_prompt="请输入面板地址 (例如 https://panel.example.com，输入 q 返回): "
  [ -n "${_AM_DEFAULT_PANEL_URL:-}" ] && _am_mi_prompt="请输入面板地址 [默认: ${_AM_DEFAULT_PANEL_URL}] (输入 q 返回): "
  while :; do
    am_tty_read_line "$_am_mi_prompt" || return 0; _am_mi_in="$(am_trim "$AM_REPLY")"
    case "$_am_mi_in" in q|Q) am_tty_println "[信息] 已返回主菜单。"; return 0 ;; esac
    [ -z "$_am_mi_in" ] && [ -n "${_AM_DEFAULT_PANEL_URL:-}" ] && _am_mi_in="$_AM_DEFAULT_PANEL_URL"
    if am_is_valid_http_url "$_am_mi_in"; then _am_mi_panel="$_am_mi_in"; break; fi
    am_tty_println "[错误] 面板地址必须以 http:// 或 https:// 开头且格式有效，请重新输入。"
  done
  _am_mi_token=""
  while :; do
    am_tty_read_line "请输入节点 Token (必填): " || return 0; _am_mi_tok_in="$(am_trim "$AM_REPLY")"
    if [ -n "$_am_mi_tok_in" ]; then _am_mi_token="$_am_mi_tok_in"; break; fi
    am_tty_println "[错误] 节点 Token 不能为空，请重新输入。"
  done
  _am_mi_proxy=""
  while :; do
    am_tty_read_line "请输入代理地址 [直接回车直连，输入 http(s)/socks5(h)://host:port，或 q 返回]: " || return 0
    _am_mi_proxy_in="$(am_trim "$AM_REPLY")"
    case "$_am_mi_proxy_in" in q|Q) am_tty_println "[信息] 已返回主菜单。"; return 0 ;; '') _am_mi_proxy=""; break ;; esac
    if _am_mi_pv="$(validate_proxy_url "$_am_mi_proxy_in" 2>/dev/null)"; then _am_mi_proxy="$_am_mi_pv"; break; fi
    am_tty_println "[错误] 代理地址无效，请输入 http(s):// 或 socks5(h)://host:port，直接回车直连，或输入 q 返回。"
  done
  am_prompt_github_accelerator || return 0
  _am_mi_accel_url="$AM_ACCEL_URL"; _am_mi_accel_enabled="$AM_ACCEL_ENABLED"
  am_prompt_release_version "安装" "安装" || return 0
  _am_mi_rel_ver="$AM_VER_REL"; _am_mi_fb_ver="$AM_VER_FB"; am_run_menu_action am_exec_menu_install
}

am_exec_menu_upgrade() {
  ALL_INSTANCES="$_am_mu_all"; TARGET_SLOT_ID="$_am_mu_slot"; PANEL_URL="$_am_mu_panel"; PANEL_URL_EXPLICIT="$_am_mu_panel_explicit"
  GITHUB_ACCELERATOR_URL="$_am_mu_accel_url"; GITHUB_ACCELERATOR_ENABLED="$_am_mu_accel_enabled"; GITHUB_DIRECT_PREFERENCE=""
  RELEASE_VERSION="$_am_mu_rel_ver"; FALLBACK_RELEASE_VERSION="$_am_mu_fb_ver"; AGENT_TOKEN=""; TOKEN_EXPLICIT="false"
  am_apply_init_proxy; ACTION="upgrade"; do_upgrade ""
}

am_menu_upgrade() {
  am_select_slot_interactive "请选择要升级的 Agent 实例:" "all_default" "升级全部实例 [默认]"
  _am_mu_all="false"; _am_mu_slot=""; _am_mu_panel=""; _am_mu_panel_explicit="false"
  case "$AM_PICK_RESULT" in
    empty) am_print_no_slots_hint; return 0 ;; cancel|eof) return 0 ;; all) _am_mu_all="true" ;;
    single) am_print_auto_single_notice; _am_mu_slot="$AM_PICK_SLOT"; _am_mu_panel="$AM_PICK_PANEL" ;;
  esac
  am_prompt_release_version "升级" "升级至" || return 0
  _am_mu_rel_ver="$AM_VER_REL"; _am_mu_fb_ver="$AM_VER_FB"
  am_prompt_github_accelerator || return 0
  _am_mu_accel_url="$AM_ACCEL_URL"; _am_mu_accel_enabled="$AM_ACCEL_ENABLED"
  am_run_menu_action am_exec_menu_upgrade
}

am_exec_menu_install_tool() {
  TARGET_SLOT_ID="$_am_mit_slot"; PANEL_URL="$_am_mit_panel"; PANEL_URL_EXPLICIT="$_am_mit_panel_explicit"; ALL_INSTANCES="false"
  GITHUB_ACCELERATOR_URL="${_AM_DEFAULT_ACCEL_URL:-}"; GITHUB_ACCELERATOR_ENABLED="${_AM_DEFAULT_ACCEL_ENABLED:-false}"; GITHUB_DIRECT_PREFERENCE=""
  RELEASE_VERSION="${_AM_DEFAULT_RELEASE_VERSION:-}"; FALLBACK_RELEASE_VERSION="${_AM_DEFAULT_FALLBACK_VERSION:-}"
  am_apply_init_proxy; ACTION="install-tool"; do_install_tool "$_am_mit_tool"
}

am_menu_install_tool() {
  printf '请选择要安装 / 补装的转发组件:\n  1) gost (justforward-runtime)\n  2) realm\n  3) nftables\n  4) iptables\n  5) socat\n  0) 返回主菜单\n' >&4
  _am_mit_tool=""
  while :; do
    am_tty_read_line "请选择转发组件 [1-5 / 0 返回]: " || return 0; _am_mit_ans="$(am_trim "$AM_REPLY")"
    case "$_am_mit_ans" in
      1) _am_mit_tool="gost"; break ;; 2) _am_mit_tool="realm"; break ;; 3) _am_mit_tool="nftables"; break ;;
      4) _am_mit_tool="iptables"; break ;; 5) _am_mit_tool="socat"; break ;; 0|q|Q) return 0 ;;
      *) am_tty_println "[错误] 无效选择: ${_am_mit_ans:-空}，请输入 1-5 或 0 返回。" ;;
    esac
  done
  _am_mit_slot=""; _am_mit_panel=""; _am_mit_panel_explicit="false"
  if [ "$_am_mit_tool" = "gost" ]; then
    am_select_slot_interactive "请选择要安装 GOST runtime 的 Agent 实例:" "single_only" ""
    case "$AM_PICK_RESULT" in
      cancel|eof) return 0 ;;
      single) am_print_auto_single_notice; _am_mit_slot="$AM_PICK_SLOT"; if [ -n "$AM_PICK_PANEL" ]; then _am_mit_panel="$AM_PICK_PANEL"; _am_mit_panel_explicit="true"; fi ;;
      empty) ;;
    esac
  fi
  am_run_menu_action am_exec_menu_install_tool
}

am_control_active_slot_service() {
  _am_cs_act="$1"; _am_cs_mgr="$(current_service_manager)"; _am_cs_initd="${JUSTFORWARD_INITD_PREFIX:-/etc/init.d/}"
  case "$_am_cs_mgr" in
    systemd) systemctl "$_am_cs_act" "$SERVICE_NAME" ;;
    openrc) if [ "$_am_cs_act" = "restart" ]; then rc-service "$SERVICE_NAME" restart || rc-service "$SERVICE_NAME" start; else rc-service "$SERVICE_NAME" "$_am_cs_act"; fi ;;
    sysv) if [ -x "${_am_cs_initd}${SERVICE_NAME}" ]; then "${_am_cs_initd}${SERVICE_NAME}" "$_am_cs_act"; else stop_all_agent_processes; if [ "$_am_cs_act" != "stop" ]; then start_background_nohup; fi; fi ;;
    none)
      case "$_am_cs_act" in
        stop) stop_all_agent_processes ;;
        start|restart)
          if [ "$_am_cs_act" = "start" ] && am_active_slot_is_running; then echo "[信息] ${SERVICE_NAME} 已在运行中。"
          else
            [ "$_am_cs_act" = "restart" ] && stop_all_agent_processes
            if [ "$NO_SERVICE" = "true" ]; then echo "[信息] --no-service 模式，请在前台运行: ${GO_AGENT_BIN} -config ${CONFIG_DIR}/config.json"; else start_background_nohup; fi
          fi ;;
      esac ;;
  esac
  echo "[完成] JustForward Agent (${SERVICE_NAME}) 已执行 ${_am_cs_act}"
}

am_exec_menu_service_control() {
  require_root
  if [ "$AM_PICK_RESULT" = "all" ]; then
    _am_msc_i=1
    while [ "$_am_msc_i" -le "$AM_PICK_COUNT" ]; do
      activate_slot "$(am_slot_field_by_index "$AM_PICK_SNAP" "$_am_msc_i" 1)"; am_control_active_slot_service "$_am_msc_act"; _am_msc_i=$((_am_msc_i + 1))
    done
  else activate_slot "$AM_PICK_SLOT"; am_control_active_slot_service "$_am_msc_act"; fi
}

am_menu_service_control() {
  am_select_slot_interactive "请选择要控制的 Agent 实例:" "all_explicit" "全部已安装实例"
  case "$AM_PICK_RESULT" in empty) am_print_no_slots_hint; return 0 ;; cancel|eof) return 0 ;; single) am_print_auto_single_notice ;; esac
  printf '请选择服务操作:\n  1) 重启 (restart) [默认]\n  2) 启动 (start)\n  3) 停止 (stop)\n  0) 返回主菜单\n' >&4
  _am_msc_act=""
  while :; do
    am_tty_read_line "请选择操作 [1 重启 (默认) / 2 启动 / 3 停止 / 0 返回]: " || return 0; _am_msc_ans="$(am_trim "$AM_REPLY")"
    case "$_am_msc_ans" in
      ''|1) _am_msc_act="restart"; break ;; 2) _am_msc_act="start"; break ;; 3) _am_msc_act="stop"; break ;; 0|q|Q) return 0 ;;
      *) am_tty_println "[错误] 无效选择: ${_am_msc_ans}，请输入 1-3 或 0 返回。" ;;
    esac
  done
  am_run_menu_action am_exec_menu_service_control
}

am_menu_status_logs() {
  am_select_slot_interactive "请选择要查看状态与日志的 Agent 实例:" "single_only" ""
  case "$AM_PICK_RESULT" in empty) am_print_no_slots_hint; return 0 ;; cancel|eof) return 0 ;; esac
  _am_msl_rc=0; set +e
  (
    set -eu; activate_slot "$AM_PICK_SLOT"
    _am_msl_st="$(am_active_slot_status_text)"; _am_msl_mgr="$(current_service_manager)"; _am_msl_pids="$(find_agent_pids | tr '\n' ' ' | sed 's/[[:space:]]*$//')"
    printf '========== Agent 状态 (%s) ==========\n  面板地址: %s\n  配置文件: %s/config.json\n  程序路径: %s\n  服务管理: %s\n  运行状态: %s\n' \
      "$SERVICE_NAME" "${AM_PICK_PANEL:-unknown}" "$CONFIG_DIR" "$GO_AGENT_BIN" "$_am_msl_mgr" "$_am_msl_st" >&4
    [ -n "$_am_msl_pids" ] && am_tty_println "  进程 PID: ${_am_msl_pids}"
    if [ "$_am_msl_mgr" = "systemd" ]; then systemctl status "$SERVICE_NAME" --no-pager 2>&1 | head -n 20 >&4 || true
    elif [ "$_am_msl_mgr" = "openrc" ]; then rc-service "$SERVICE_NAME" status >&4 2>&1 || true
    elif [ "$_am_msl_mgr" = "sysv" ] && [ -x "${JUSTFORWARD_INITD_PREFIX:-/etc/init.d/}${SERVICE_NAME}" ]; then
      "${JUSTFORWARD_INITD_PREFIX:-/etc/init.d/}${SERVICE_NAME}" status >/dev/null 2>&1 && am_tty_println "  SysV 服务: 运行中" || am_tty_println "  SysV 服务: 未运行"
    fi
    am_tty_println "---------- 最近 50 行日志 ----------"; _am_msl_logged="false"
    if [ "$_am_msl_mgr" = "systemd" ] && command -v journalctl >/dev/null 2>&1; then
      _am_msl_j="$(journalctl -u "$SERVICE_NAME" -n 50 --no-pager 2>/dev/null || true)"; [ -n "$_am_msl_j" ] && { printf '%s\n' "$_am_msl_j" >&4; _am_msl_logged="true"; }
    fi
    for _am_msl_f in "$LOG_DIR"/*.log; do [ -f "$_am_msl_f" ] && { tail -n 50 "$LOG_DIR"/*.log 2>/dev/null >&4 || true; _am_msl_logged="true"; break; }; done
    [ "$_am_msl_logged" = "true" ] || am_tty_println "[提示] 暂无可查看的日志（日志目录: ${LOG_DIR}）。"
  ) 3<&-
  _am_msl_rc=$?; set -e; [ "$_am_msl_rc" -eq 0 ] || am_tty_println "[警告] 操作未完成 (退出码: ${_am_msl_rc})。"
}

am_exec_menu_uninstall() {
  ALL_INSTANCES="$_am_mun_all"; TARGET_SLOT_ID="$_am_mun_slot"; PANEL_URL="$_am_mun_panel"; PANEL_URL_EXPLICIT="$_am_mun_panel_explicit"
  ACTION="uninstall"; do_uninstall
}

am_menu_uninstall() {
  am_select_slot_interactive "请选择要卸载的 Agent 实例:" "all_explicit" "卸载全部实例"
  _am_mun_all="false"; _am_mun_slot=""; _am_mun_panel=""; _am_mun_panel_explicit="false"
  case "$AM_PICK_RESULT" in
    cancel|eof) return 0 ;;
    empty) _am_mun_desc="默认 Agent 槽位 (${PRIMARY_SERVICE_NAME}) 及残留文件" ;;
    all) _am_mun_desc="全部 ${AM_PICK_COUNT} 个 JustForward Agent 实例"; _am_mun_all="true" ;;
    single) _am_mun_desc="Agent 实例 ${AM_PICK_SERVICE} (${AM_PICK_PANEL:-unknown})"; _am_mun_slot="$AM_PICK_SLOT"; _am_mun_panel="$AM_PICK_PANEL"; if [ -n "$AM_PICK_PANEL" ]; then _am_mun_panel_explicit="true"; fi ;;
  esac
  am_tty_read_line "确认卸载 ${_am_mun_desc}？此操作将停止服务并删除配置与转发规则 [y/N]: " || return 0
  case "$(am_trim "$AM_REPLY")" in y|Y|yes|YES) am_run_menu_action am_exec_menu_uninstall ;; *) am_tty_println "[信息] 已取消卸载。" ;; esac
}

run_agent_interactive_menu() {
  tty_available || { echo "[错误] 当前终端不支持交互模式，请使用非交互 CLI 参数（--help 查看用法）。" >&2; exit 1; }
  am_tty_open_fds || { echo "[错误] 无法打开交互终端 (${TTY_IN:-/dev/tty})。" >&2; exit 1; }
  _AM_DEFAULT_PANEL_URL="${PANEL_URL:-${PANEL_URL_DEFAULT:-}}"; _AM_DEFAULT_RELEASE_VERSION="${RELEASE_VERSION:-}"
  _AM_DEFAULT_FALLBACK_VERSION="${FALLBACK_RELEASE_VERSION:-}"; _AM_DEFAULT_ACCEL_URL="${GITHUB_ACCELERATOR_URL:-}"
  _AM_DEFAULT_ACCEL_ENABLED="${GITHUB_ACCELERATOR_ENABLED:-false}"; _AM_INIT_PROXY="${JUSTFORWARD_AGENT_PROXY:-}"
  _AM_INIT_PROXY_EXPLICIT="${PROXY_EXPLICIT:-false}"; MENU_EOF="false"
  while :; do
    am_print_main_menu
    am_tty_read_line "请选择操作 [0-6]: " || { am_tty_println ""; break; }
    _am_choice="$(am_trim "$AM_REPLY")"
    case "$_am_choice" in
      1) am_menu_install ;; 2) am_menu_upgrade ;; 3) am_menu_install_tool ;; 4) am_menu_service_control ;;
      5) am_menu_status_logs ;; 6) am_menu_uninstall ;;
      0|q|Q) am_tty_println "已退出 JustForward Agent 管理菜单。"; break ;;
      '') am_tty_println "[提示] 请输入操作编号 0-6。" ;;
      *) am_tty_println "[错误] 无效选项: ${_am_choice}，请输入 0-6。" ;;
    esac
    [ "${MENU_EOF:-false}" = "true" ] && { am_tty_println ""; break; }
    am_tty_println ""
  done
  am_tty_close_fds; exit 0
}

configure_options_and_proxy "$@" || { echo '[ERROR] Invalid installation options or proxy configuration; cancelled.' >&2; exit 1; }
case "$ACTION" in
  help) show_help; exit 0 ;;
  menu) run_agent_interactive_menu ;;
  install) do_install "$AGENT_TOKEN" ;;
  upgrade|update) do_upgrade "$AGENT_TOKEN" ;;
  install-tool) do_install_tool "$TOOL_TARGET" ;;
  uninstall|remove|delete) do_uninstall ;;
  *) show_help; echo ""; echo "[信息] 未知操作: $ACTION"; exit 1 ;;
esac
exit 0
