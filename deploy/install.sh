#!/usr/bin/env bash
# Recommended: fetch from a pinned release tag, inspect this script, then run with --version <tag>.
set -euo pipefail

APP_USER="m-ui"
APP_GROUP="m-ui"
INSTALL_BIN="/usr/local/bin/m-ui"
MIHOMO_INSTALL_BIN="/var/lib/m-ui/bin/mihomo"
SERVICE_PATH="/etc/systemd/system/m-ui.service"
DATA_DIR="/var/lib/m-ui"
SOCKET_DIR="/run/m-ui"
SCRIPT_SOURCE="${BASH_SOURCE[0]:-}"
SCRIPT_DIR=""
if [[ -n "${SCRIPT_SOURCE}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${SCRIPT_SOURCE}")" && pwd)"
fi

MUI_REPO="666OS/m-ui"
MIHOMO_REPO="MetaCubeX/mihomo"
DEFAULT_MIHOMO_VERSION="v1.19.35"
DEFAULT_LISTEN_ADDR="127.0.0.1:26660"
# Verified SHA256 digests for MetaCubeX/mihomo v1.19.35 release archives.
PINNED_SHA256_AMD64="798912cbd19709af3851cfa774870c60750f6475d78dbf3379b56c68cd81ed6f"
PINNED_SHA256_ARM64="c905e5b269be631c0b0335ea23e26693d168f01ffc6bedcd818f6e7fa86fcf94"

SRC_BIN=""
MUI_VERSION=""
MUI_RESOLVED_TAG=""
MUI_SHA256_SHORT=""
MIHOMO_SHA256_SHORT=""
LAST_VERIFIED_SHA256=""
USER_MIHOMO_BIN=""
MIHOMO_VERSION="${DEFAULT_MIHOMO_VERSION}"
USER_MIHOMO_VERSION_SET=0
LISTEN_ADDR=""
USER_LISTEN_SET=0
INSTALL_MIHOMO=0
UNINSTALL=0
PURGE=0
TMP_DIR=""
CLEANUP_PATHS=()
MIHOMO_ROLLBACK_STATE=""
HAD_OLD_BIN=0
HAD_OLD_UNIT=0
BACKUP_UNIT=""

USE_COLOR=0
if [[ -t 1 && -z "${NO_COLOR:-}" && "${TERM:-}" != "dumb" ]]; then
  USE_COLOR=1
fi
USE_STDERR_COLOR=0
if [[ -t 2 && -z "${NO_COLOR:-}" && "${TERM:-}" != "dumb" ]]; then
  USE_STDERR_COLOR=1
fi

ANSI_RESET=$'\033[0m'
ANSI_BOLD=$'\033[1m'
ANSI_DIM=$'\033[2m'
ANSI_RED=$'\033[31m'
ANSI_INDIGO=$'\033[38;5;69m'
UI_RULE="  ────────────────────────────────"

paint() {
  local code="$1"
  local text="$2"
  if [[ "${USE_COLOR}" -eq 1 ]]; then
    printf '%s%s%s' "${code}" "${text}" "${ANSI_RESET}"
  else
    printf '%s' "${text}"
  fi
}

log_err() {
  local msg="$1"
  if [[ "${USE_STDERR_COLOR}" -eq 1 ]]; then
    printf '%serror:%s %s\n' "${ANSI_RED}" "${ANSI_RESET}" "${msg}" >&2
  else
    printf 'error: %s\n' "${msg}" >&2
  fi
}

log_hint() {
  local msg="$1"
  if [[ "${USE_STDERR_COLOR}" -eq 1 ]]; then
    printf '%shint:%s %s\n' "${ANSI_DIM}" "${ANSI_RESET}" "${msg}" >&2
  else
    printf 'hint: %s\n' "${msg}" >&2
  fi
}

print_banner() {
  local mode="$1"
  local arch="$2"
  local banner
  banner="$(cat <<'WORDMARK'
  ███╗   ███╗      ██╗   ██╗██╗
  ████╗ ████║      ██║   ██║██║
  ██╔████╔██║█████╗██║   ██║██║
  ██║╚██╔╝██║╚════╝██║   ██║██║
  ██║ ╚═╝ ██║      ╚██████╔╝██║
  ╚═╝     ╚═╝       ╚═════╝ ╚═╝
WORDMARK
)"
  printf '\n'
  printf '%s\n' "$(paint "${ANSI_INDIGO}" "${banner}")"
  printf '%s\n' "$(paint "${ANSI_DIM}" "  Mihomo Control Panel · ${mode} (linux/${arch})")"
  printf '%s\n\n' "$(paint "${ANSI_DIM}" "${UI_RULE}")"
}

print_step() {
  local idx="$1"
  local title="$2"
  printf '  %s %s\n' "$(paint "${ANSI_INDIGO}" "[${idx}]")" "$(paint "${ANSI_BOLD}" "${title}")"
}

print_detail() {
  printf '        %s\n' "$(paint "${ANSI_DIM}" "$1")"
}

print_kv() {
  local key="$1"
  local val="$2"
  local padded
  printf -v padded '%-8s' "${key}"
  printf '  %s  %s\n' "$(paint "${ANSI_DIM}" "${padded}")" "${val}"
}

print_initial_password_summary() {
  local pw_file="$1"
  if [[ ! -f "${pw_file}" ]]; then
    return 0
  fi
  if [[ -t 1 ]]; then
    local pw=""
    if [[ -r "${pw_file}" ]]; then
      IFS= read -r pw < "${pw_file}" || true
      pw="${pw%$'\r'}"
    fi
    if [[ -n "${pw}" ]]; then
      printf '\n'
      printf '%s\n' "$(paint "${ANSI_DIM}" "${UI_RULE}")"
      printf '  %s  %s\n' "$(paint "${ANSI_BOLD}" "Initial Admin Password")" "$(paint "${ANSI_DIM}" "(change required on first sign-in)")"
      printf '\n'
      printf '    %s\n' "$(paint "${ANSI_BOLD}${ANSI_INDIGO}" "${pw}")"
      printf '\n'
      printf '  %s\n' "$(paint "${ANSI_DIM}" "Saved (mode 0600): sudo cat ${pw_file}")"
      printf '%s\n' "$(paint "${ANSI_DIM}" "${UI_RULE}")"
      return 0
    fi
  fi
  print_kv "Password" "sudo cat ${pw_file}  (first run only, mode 0600)"
}

format_mui_version() {
  local raw="$1"
  raw="$(printf '%s' "${raw}" | tr -d '\r' | awk '{$1=$1; print}')"
  if [[ -z "${raw}" || "${raw}" == "dev" ]]; then
    echo "dev"
    return 0
  fi
  if [[ "${raw}" == v* || "${raw}" == V* ]]; then
    while [[ "${raw}" == v* || "${raw}" == V* ]]; do
      raw="${raw:1}"
    done
    echo "v${raw}"
    return 0
  fi
  echo "v${raw}"
}

detect_mui_version() {
  local bin="$1"
  local json_out=""
  if [[ -x "${bin}" ]]; then
    json_out="$("${bin}" --json 2>/dev/null || true)"
  fi
  local ver=""
  if [[ -n "${json_out}" ]]; then
    if command -v python3 >/dev/null 2>&1; then
      ver="$(printf '%s' "${json_out}" | python3 -c '
import json, sys
try:
    print(json.load(sys.stdin).get("version", ""))
except Exception:
    pass
' 2>/dev/null || true)"
    elif command -v jq >/dev/null 2>&1; then
      ver="$(printf '%s' "${json_out}" | jq -r '.version // empty' 2>/dev/null || true)"
    else
      ver="$(printf '%s' "${json_out}" | awk -F'"' '/"version"[[:space:]]*:/ { print $4; exit }')"
    fi
  fi
  if [[ -z "${ver}" && -n "${MUI_RESOLVED_TAG}" ]]; then
    ver="${MUI_RESOLVED_TAG}"
  fi
  if [[ -z "${ver}" ]]; then
    echo "unknown"
    return 0
  fi
  format_mui_version "${ver}"
}

detect_mihomo_version() {
  local bin="$1"
  local out=""
  if [[ -x "${bin}" ]]; then
    out="$("${bin}" -v 2>/dev/null | head -n 1 || true)"
  fi
  local ver=""
  if [[ -n "${out}" ]]; then
    ver="$(printf '%s' "${out}" | awk '{for (i=1; i<=NF; i++) if ($i ~ /^v?[0-9]+\.[0-9]+/) { print $i; exit }}')"
  fi
  if [[ -z "${ver}" ]]; then
    echo "unknown"
    return 0
  fi
  format_mui_version "${ver}"
}

ensure_tmp_dir() {
  if [[ -z "${TMP_DIR}" || ! -d "${TMP_DIR}" ]]; then
    TMP_DIR="$(mktemp -d)"
  fi
}

track_temp_path() {
  CLEANUP_PATHS+=("$1")
}

cleanup() {
  local path
  for path in "${CLEANUP_PATHS[@]:-}"; do
    if [[ -n "${path}" ]]; then
      rm -f "${path}" 2>/dev/null || true
    fi
  done
  if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
    rm -rf "${TMP_DIR}"
  fi
}

usage() {
  cat <<EOF
Usage: curl -fsSL https://raw.githubusercontent.com/${MUI_REPO}/main/deploy/install.sh | sudo bash -s -- [options]
   or: sudo bash deploy/install.sh [options]

Options:
  --bin <path>             Path to prebuilt m-ui Linux binary (skips remote download)
  --version <tag|latest>   Download m-ui release from ${MUI_REPO} (default: local if present, else latest)
  --mihomo-bin <path>      Path to local Mihomo binary (offline install; skips download)
  --mihomo-version <tag>   Mihomo release tag to install (default: ${DEFAULT_MIHOMO_VERSION}; supports "latest")
  --listen <addr:port>     Panel HTTP listen address (default: ${DEFAULT_LISTEN_ADDR}, preserved on upgrade)
  --install-mihomo         Force download/upgrade Mihomo even if already installed
  --uninstall              Stop, disable, and remove m-ui binary, systemd unit, drop-ins, .bak files, and /run/m-ui (preserves data by default)
  --purge                  With --uninstall, also remove ${DATA_DIR} and the ${APP_USER} user/group
  -h, --help               Show this help message
EOF
}

normalize_arch() {
  case "$1" in
    x86_64|amd64)
      echo "amd64"
      ;;
    aarch64|arm64)
      echo "arm64"
      ;;
    *)
      return 1
      ;;
  esac
}

normalize_semver_tag() {
  local raw="$1" label="$2"
  if [[ "${raw}" == "latest" ]]; then
    echo "latest"
    return 0
  fi
  if [[ "${raw}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z._-]+)?$ ]]; then
    raw="v${raw}"
  fi
  if [[ ! "${raw}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z._-]+)?$ ]]; then
    log_err "invalid ${label} '${raw}' (expected tag like v1.19.35 or 'latest')"
    return 1
  fi
  echo "${raw}"
}

validate_mui_binary() {
  local bin="$1"
  if [[ ! -f "${bin}" ]]; then
    log_err "m-ui binary '${bin}' not found"
    return 1
  fi
  if [[ ! -x "${bin}" ]]; then
    log_err "m-ui binary '${bin}' is not executable; use a linux/amd64 or linux/arm64 build and chmod +x"
    return 1
  fi
  local json_out=""
  if ! json_out="$("${bin}" --json 2>/dev/null)"; then
    log_err "m-ui binary '${bin}' failed self-check ('--json'); it may be built for a different architecture or corrupted"
    return 1
  fi
  if [[ "${json_out}" != *'"ok":true'* && "${json_out}" != *'"ok": true'* ]]; then
    log_err "m-ui binary '${bin}' returned unexpected self-check output (expected JSON with \"ok\": true)"
    return 1
  fi
}

is_forbidden_mihomo_dir() {
  local path="$1"
  case "${path}" in
    /home|/home/*|/root|/root/*|/tmp|/tmp/*|/var/tmp|/var/tmp/*) return 0 ;;
    *) return 1 ;;
  esac
}

validate_mihomo_bin_path() {
  local raw="$1"
  if [[ -z "${raw}" ]]; then
    log_err "mihomo binary path is empty"
    return 1
  fi
  if [[ "${raw}" != /* ]]; then
    log_err "mihomo binary path must be absolute: '${raw}'"
    return 1
  fi
  if [[ ! "${raw}" =~ ^/[A-Za-z0-9._/@:+-]+$ ]]; then
    log_err "refusing unsafe mihomo binary path '${raw}'"
    return 1
  fi
  local resolved=""
  if command -v realpath >/dev/null 2>&1; then
    resolved="$(realpath -- "${raw}" 2>/dev/null || true)"
  elif command -v readlink >/dev/null 2>&1; then
    resolved="$(readlink -f -- "${raw}" 2>/dev/null || true)"
  fi
  if [[ -z "${resolved}" ]] && command -v python3 >/dev/null 2>&1; then
    resolved="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "${raw}" 2>/dev/null || true)"
  fi
  [[ -n "${resolved}" ]] || resolved="${raw}"
  if is_forbidden_mihomo_dir "${raw}" || is_forbidden_mihomo_dir "${resolved}"; then
    log_err "mihomo binary '${raw}' (resolved: '${resolved}') is under /home, /root, /tmp, or /var/tmp, which m-ui.service hides; place it under /var/lib/m-ui/bin or /usr/local/bin"
    return 1
  fi
  if [[ ! -f "${raw}" || ! -x "${raw}" ]]; then
    log_err "mihomo binary '${raw}' does not exist or is not executable"
    return 1
  fi
  if ! "${raw}" -v >/dev/null 2>&1; then
    log_err "mihomo binary '${raw}' failed self-check ('-v')"
    return 1
  fi
  return 0
}

check_mihomo_bin_for_app_user() {
  local path="$1"
  if command -v sudo >/dev/null 2>&1; then
    if ! sudo -u "${APP_USER}" test -r "${path}" 2>/dev/null || ! sudo -u "${APP_USER}" test -x "${path}" 2>/dev/null; then
      log_err "mihomo binary '${path}' is not readable and executable by user ${APP_USER}"
      return 1
    fi
    return 0
  fi
  if command -v su >/dev/null 2>&1; then
    if ! su -s /bin/sh -c "test -r '${path}' && test -x '${path}'" "${APP_USER}" >/dev/null 2>&1; then
      log_err "mihomo binary '${path}' is not readable and executable by user ${APP_USER}"
      return 1
    fi
    return 0
  fi
  log_err "cannot verify ${APP_USER} can read/execute '${path}' (neither sudo nor su is available)"
  return 1
}

mihomo_asset_name() {
  local arch="$1"
  local tag="$2"
  case "${arch}" in
    amd64)
      echo "mihomo-linux-amd64-compatible-${tag}.gz"
      ;;
    arm64)
      echo "mihomo-linux-arm64-${tag}.gz"
      ;;
    *)
      log_err "unsupported arch '${arch}' for mihomo asset"
      return 1
      ;;
  esac
}

pinned_mihomo_sha256() {
  local arch="$1"
  local tag="$2"
  if [[ "${tag}" != "${DEFAULT_MIHOMO_VERSION}" ]]; then
    return 1
  fi
  case "${arch}" in
    amd64) echo "${PINNED_SHA256_AMD64}" ;;
    arm64) echo "${PINNED_SHA256_ARM64}" ;;
    *) return 1 ;;
  esac
}

calc_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${file}" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${file}" | awk '{print tolower($1)}'
  else
    log_err "neither sha256sum nor shasum is available for checksum verification"
    return 1
  fi
}

verify_sha256() {
  local file="$1"
  local expected
  expected="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"
  expected="${expected#sha256:}"

  if [[ ! "${expected}" =~ ^[0-9a-f]{64}$ ]]; then
    log_err "invalid expected SHA256 digest '${expected}'"
    return 1
  fi

  local actual
  actual="$(calc_sha256 "${file}")"
  if [[ "${actual}" != "${expected}" ]]; then
    log_err "SHA256 mismatch for $(basename "${file}"): expected ${expected}, got ${actual}"
    return 1
  fi
  LAST_VERIFIED_SHA256="${actual}"
}

extract_release_tag() {
  local json_file="$1"
  if command -v python3 >/dev/null 2>&1; then
    python3 -c '
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        print(json.load(f).get("tag_name", ""))
except Exception:
    raise SystemExit(1)
' "${json_file}"
  elif command -v jq >/dev/null 2>&1; then
    jq -r '.tag_name // empty' "${json_file}" 2>/dev/null
  else
    awk '
      {
        if (match($0, /"tag_name"[[:space:]]*:[[:space:]]*"[^"]*"/)) {
          s = substr($0, RSTART, RLENGTH)
          sub(/^"tag_name"[[:space:]]*:[[:space:]]*"/, "", s)
          sub(/"$/, "", s)
          print s
          exit
        }
      }
    ' "${json_file}"
  fi
}

extract_release_digest() {
  local json_file="$1"
  local asset_name="$2"
  if command -v python3 >/dev/null 2>&1; then
    python3 -c '
import json, sys
target = sys.argv[2]
try:
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        data = json.load(f)
except Exception:
    raise SystemExit(1)
for asset in data.get("assets", []):
    if asset.get("name") == target:
        digest = asset.get("digest") or ""
        if digest:
            print(digest)
            sys.exit(0)
' "${json_file}" "${asset_name}"
  elif command -v jq >/dev/null 2>&1; then
    jq -r --arg name "${asset_name}" '.assets[]? | select(.name == $name) | (.digest // empty)' "${json_file}" 2>/dev/null | head -n 1
  else
    awk -v target="${asset_name}" '
      function regex_escape(s,   out, i, c) {
        out = ""
        for (i = 1; i <= length(s); i++) {
          c = substr(s, i, 1)
          if (index("\\.^$*+?()[]{}|", c) > 0) out = out "\\"
          out = out c
        }
        return out
      }
      { buf = buf $0 "\n" }
      END {
        pat = "\"name\"[[:space:]]*:[[:space:]]*\"" regex_escape(target) "\""
        if (!match(buf, pat)) exit 0
        rest = substr(buf, RSTART + RLENGTH)
        if (match(rest, /"name"[[:space:]]*:/)) {
          rest = substr(rest, 1, RSTART - 1)
        }
        if (match(rest, /"digest"[[:space:]]*:[[:space:]]*"[^"]*"/)) {
          s = substr(rest, RSTART, RLENGTH)
          sub(/^"digest"[[:space:]]*:[[:space:]]*"/, "", s)
          sub(/"$/, "", s)
          print s
        }
      }
    ' "${json_file}"
  fi
}

extract_checksum_asset_url() {
  local json_file="$1"
  if command -v python3 >/dev/null 2>&1; then
    python3 -c '
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
for asset in data.get("assets", []):
    name = (asset.get("name") or "").lower()
    if "sha256" in name or "checksum" in name:
        url = asset.get("browser_download_url") or ""
        if url.startswith("https://"):
            print(url)
            sys.exit(0)
' "${json_file}"
  elif command -v jq >/dev/null 2>&1; then
    jq -r '.assets[]? | select((.name // "" | ascii_downcase) | (contains("sha256") or contains("checksum"))) | .browser_download_url // empty' "${json_file}" 2>/dev/null | grep '^https://' | head -n 1 || true
  else
    awk '
      { buf = buf $0 "\n" }
      END {
        while (match(buf, /"name"[[:space:]]*:[[:space:]]*"[^"]*"/)) {
          name = substr(buf, RSTART, RLENGTH)
          rest = substr(buf, RSTART + RLENGTH)
          next_pos = match(rest, /"name"[[:space:]]*:[[:space:]]*"/)
          seg = next_pos ? substr(rest, 1, next_pos - 1) : rest
          if (tolower(name) ~ /sha256|checksum/ &&
              match(seg, /"browser_download_url"[[:space:]]*:[[:space:]]*"https:\/\/[^"]+"/)) {
            u = substr(seg, RSTART, RLENGTH)
            sub(/^"browser_download_url"[[:space:]]*:[[:space:]]*"/, "", u)
            sub(/"$/, "", u)
            print u
            exit
          }
          if (!next_pos) break
          buf = substr(rest, next_pos)
        }
      }
    ' "${json_file}"
  fi
}

parse_sha256_file() {
  local checksum_file="$1"
  local asset_name="$2"
  awk -v target="${asset_name}" '
    {
      h = tolower($1)
      f = $2
      sub(/^\*/, "", f)
      if (f == target && h ~ /^[0-9a-f]{64}$/) {
        print h
        exit
      }
    }
  ' "${checksum_file}"
}

is_allowed_github_url() {
  local url="$1"
  if [[ ! "${url}" =~ ^https://(api\.github\.com|github\.com|objects\.githubusercontent\.com|release-assets\.githubusercontent\.com)(/|$) ]]; then
    return 1
  fi
  return 0
}

download_https() {
  local url="$1"
  local out="$2"
  local max_bytes="${3:-268435456}" # 256 MiB default
  if ! is_allowed_github_url "${url}"; then
    log_err "refusing download URL outside allowed GitHub HTTPS hosts: ${url}"
    return 1
  fi
  curl -fsSL --max-redirs 5 --proto '=https' --proto-redir '=https' --tlsv1.2 --max-filesize "${max_bytes}" --retry 3 --connect-timeout 15 --max-time 180 -o "${out}" "${url}"
}

install_mihomo_core() {
  local arch="$1"
  local requested_version="$2"

  for cmd in curl gzip; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
      log_err "required command '${cmd}' not found; install it or pass --mihomo-bin <path>"
      return 1
    fi
  done

  ensure_tmp_dir
  local release_json="${TMP_DIR}/mihomo-release.json"
  local tag="${requested_version}"

  if [[ "${tag}" == "latest" ]]; then
    print_detail "Resolving latest ${MIHOMO_REPO} release..."
    if ! download_https "https://api.github.com/repos/${MIHOMO_REPO}/releases/latest" "${release_json}"; then
      log_err "failed to fetch latest Mihomo release metadata from GitHub API; check network/proxy access and retry (or pass --mihomo-bin <path>)"
      return 1
    fi
    tag="$(extract_release_tag "${release_json}" || true)"
    if [[ -z "${tag}" ]]; then
      log_err "failed to parse Mihomo release tag from GitHub API response; retry or pass --mihomo-bin <path>"
      return 1
    fi
    if ! tag="$(normalize_semver_tag "${tag}" "Mihomo release tag")"; then
      return 1
    fi
  else
    if ! download_https "https://api.github.com/repos/${MIHOMO_REPO}/releases/tags/${tag}" "${release_json}"; then
      log_err "failed to fetch Mihomo ${tag} release metadata from GitHub API; check network/proxy access and retry (or pass --mihomo-bin <path>)"
      return 1
    fi
  fi

  local asset_name
  asset_name="$(mihomo_asset_name "${arch}" "${tag}")"

  local expected_sha=""
  if [[ -s "${release_json}" ]]; then
    expected_sha="$(extract_release_digest "${release_json}" "${asset_name}" || true)"
    if [[ -z "${expected_sha}" ]]; then
      local checksum_url
      checksum_url="$(extract_checksum_asset_url "${release_json}" || true)"
      if [[ -n "${checksum_url}" ]]; then
        local checksum_file="${TMP_DIR}/checksums.txt"
        download_https "${checksum_url}" "${checksum_file}" 1048576
        expected_sha="$(parse_sha256_file "${checksum_file}" "${asset_name}" || true)"
      fi
    fi
  fi

  if [[ -z "${expected_sha}" ]]; then
    expected_sha="$(pinned_mihomo_sha256 "${arch}" "${tag}" || true)"
  fi

  if [[ -z "${expected_sha}" ]]; then
    log_err "could not obtain SHA256 digest for ${asset_name}; refusing to install unverified binary"
    return 1
  fi

  local download_url="https://github.com/${MIHOMO_REPO}/releases/download/${tag}/${asset_name}"
  local archive_path="${TMP_DIR}/${asset_name}"
  local candidate_bin="${TMP_DIR}/mihomo"

  print_detail "Downloading Mihomo ${tag} (${asset_name})..."
  download_https "${download_url}" "${archive_path}"

  verify_sha256 "${archive_path}" "${expected_sha}"
  MIHOMO_SHA256_SHORT="${LAST_VERIFIED_SHA256:0:12}"
  print_detail "Mihomo SHA256 ${MIHOMO_SHA256_SHORT}... ok"

  gzip -dc "${archive_path}" > "${candidate_bin}"
  chmod 0755 "${candidate_bin}"
  if ! "${candidate_bin}" -v >/dev/null 2>&1; then
    log_err "downloaded mihomo binary failed self-check ('mihomo -v')"
    return 1
  fi

  local backup_bin="${MIHOMO_INSTALL_BIN}.bak"
  local had_existing=0
  if [[ -f "${MIHOMO_INSTALL_BIN}" ]]; then
    cp -pf "${MIHOMO_INSTALL_BIN}" "${backup_bin}"
    had_existing=1
  fi

  install -d -m 0755 -o root -g root "$(dirname "${MIHOMO_INSTALL_BIN}")"
  local staged_bin="${MIHOMO_INSTALL_BIN}.new.$$"
  track_temp_path "${staged_bin}"
  install -m 0755 -o root -g root "${candidate_bin}" "${staged_bin}"
  mv -f "${staged_bin}" "${MIHOMO_INSTALL_BIN}"

  if ! "${MIHOMO_INSTALL_BIN}" -v >/dev/null 2>&1; then
    log_err "installed ${MIHOMO_INSTALL_BIN} failed self-check; rolling back"
    if [[ "${had_existing}" -eq 1 && -f "${backup_bin}" ]]; then
      mv -f "${backup_bin}" "${MIHOMO_INSTALL_BIN}"
    else
      rm -f "${MIHOMO_INSTALL_BIN}"
    fi
    MIHOMO_ROLLBACK_STATE=""
    return 1
  fi
  if [[ "${had_existing}" -eq 1 ]]; then
    MIHOMO_ROLLBACK_STATE="replaced"
  else
    MIHOMO_ROLLBACK_STATE="created"
  fi
}

pick_mui_asset_name() {
  local json_file="$1"
  local arch="$2"
  local tag="$3"
  local candidates=(
    "m-ui-linux-${arch}"
    "m-ui-linux-${arch}.gz"
    "m-ui-linux-${arch}-${tag}"
    "m-ui-linux-${arch}-${tag}.gz"
  )
  if command -v python3 >/dev/null 2>&1; then
    python3 -c '
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        names = {a.get("name") for a in json.load(f).get("assets", [])}
except Exception:
    raise SystemExit(1)
for cand in sys.argv[2:]:
    if cand in names:
        print(cand)
        sys.exit(0)
' "${json_file}" "${candidates[@]}"
  elif command -v jq >/dev/null 2>&1; then
    for cand in "${candidates[@]}"; do
      if jq -e --arg n "${cand}" '.assets[]? | select(.name == $n)' "${json_file}" >/dev/null 2>&1; then
        echo "${cand}"
        return 0
      fi
    done
  else
    for cand in "${candidates[@]}"; do
      if awk -v cand="${cand}" '
        function regex_escape(s,   out, i, c) {
          out = ""
          for (i = 1; i <= length(s); i++) {
            c = substr(s, i, 1)
            if (index("\\.^$*+?()[]{}|", c) > 0) out = out "\\"
            out = out c
          }
          return out
        }
        BEGIN { pat = "\"name\"[[:space:]]*:[[:space:]]*\"" regex_escape(cand) "\"" }
        $0 ~ pat { found = 1 }
        END { exit(found ? 0 : 1) }
      ' "${json_file}"; then
        echo "${cand}"
        return 0
      fi
    done
  fi
}

download_mui_binary() {
  local arch="$1"
  local requested_version="$2"

  if ! command -v curl >/dev/null 2>&1; then
    log_err "required command 'curl' not found; install curl or pass --bin <path>"
    return 1
  fi

  ensure_tmp_dir
  local release_json="${TMP_DIR}/mui-release.json"
  local api_url=""
  if [[ "${requested_version}" == "latest" ]]; then
    print_detail "Resolving latest ${MUI_REPO} release..."
    api_url="https://api.github.com/repos/${MUI_REPO}/releases/latest"
  else
    api_url="https://api.github.com/repos/${MUI_REPO}/releases/tags/${requested_version}"
  fi
  if ! download_https "${api_url}" "${release_json}"; then
    log_err "failed to fetch ${MUI_REPO} release metadata; check network/proxy access and retry"
    return 1
  fi

  local tag
  tag="$(extract_release_tag "${release_json}" || true)"
  if [[ -z "${tag}" ]]; then
    log_err "failed to parse release tag from ${MUI_REPO} GitHub API response; retry"
    return 1
  fi
  if ! tag="$(normalize_semver_tag "${tag}" "m-ui release tag")"; then
    return 1
  fi
  MUI_RESOLVED_TAG="${tag}"

  local asset_name
  asset_name="$(pick_mui_asset_name "${release_json}" "${arch}" "${tag}" || true)"
  if [[ -z "${asset_name}" ]]; then
    log_err "no Linux ${arch} binary found in ${MUI_REPO}@${tag}"
    return 1
  fi

  local expected_sha=""
  expected_sha="$(extract_release_digest "${release_json}" "${asset_name}" || true)"
  if [[ -z "${expected_sha}" ]]; then
    local checksum_url
    checksum_url="$(extract_checksum_asset_url "${release_json}" || true)"
    if [[ -n "${checksum_url}" ]]; then
      local checksum_file="${TMP_DIR}/mui-SHA256SUMS"
      download_https "${checksum_url}" "${checksum_file}" 1048576
      expected_sha="$(parse_sha256_file "${checksum_file}" "${asset_name}" || true)"
    fi
  fi
  if [[ -z "${expected_sha}" ]]; then
    log_err "could not obtain SHA256 digest for ${asset_name}; refusing to install unverified binary"
    return 1
  fi

  local download_url="https://github.com/${MUI_REPO}/releases/download/${tag}/${asset_name}"
  local dl_path="${TMP_DIR}/${asset_name}"
  local candidate_bin="${TMP_DIR}/m-ui"

  print_detail "Downloading m-ui ${tag} (${asset_name})..."
  download_https "${download_url}" "${dl_path}"

  verify_sha256 "${dl_path}" "${expected_sha}"
  MUI_SHA256_SHORT="${LAST_VERIFIED_SHA256:0:12}"
  print_detail "m-ui SHA256 ${MUI_SHA256_SHORT}... ok"

  if [[ "${asset_name}" == *.gz ]]; then
    if ! command -v gzip >/dev/null 2>&1; then
      log_err "required command 'gzip' not found to extract ${asset_name}"
      return 1
    fi
    gzip -dc "${dl_path}" > "${candidate_bin}"
    local bin_size
    bin_size="$(wc -c < "${candidate_bin}" | tr -d '[:space:]')"
    if [[ "${bin_size}" -gt 268435456 ]]; then
      log_err "decompressed m-ui binary exceeds 256 MiB limit (${bin_size} bytes)"
      rm -f "${candidate_bin}"
      return 1
    fi
  else
    cp -f "${dl_path}" "${candidate_bin}"
  fi
  chmod 0755 "${candidate_bin}"
  if ! validate_mui_binary "${candidate_bin}"; then
    return 1
  fi
  SRC_BIN="${candidate_bin}"
}

write_embedded_unit() {
  local dest="$1"
  cat > "${dest}" <<'UNITFILE'
[Unit]
Description=m-ui Mihomo Server Control Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=m-ui
Group=m-ui
ExecStart=/usr/local/bin/m-ui serve --data-dir /var/lib/m-ui --socket-dir /run/m-ui --listen 127.0.0.1:26660 --mihomo-bin /var/lib/m-ui/bin/mihomo
Restart=on-failure
RestartSec=3s
KillSignal=SIGTERM
TimeoutStopSec=15s

# High file descriptor limit for proxy workloads
LimitNOFILE=1000000

# Least-privilege binding to ports < 1024 (e.g. 443) and filesystem hardening
UMask=0077
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
LockPersonality=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictSUIDSGID=true

# StateDirectory/RuntimeDirectory stay writable under ProtectSystem=strict
# (data dir holds SQLite, backups, certs, config, and logs)
StateDirectory=m-ui
StateDirectoryMode=0700
RuntimeDirectory=m-ui
RuntimeDirectoryMode=0700

[Install]
WantedBy=multi-user.target
UNITFILE
}

validate_listen_addr() {
  local raw="$1"
  case "${raw}" in
    ""|*[!A-Za-z0-9._:\[\]-]*) return 1 ;;
  esac
  local host="" port=""
  if [[ "${raw}" =~ ^\[([0-9A-Fa-f:.]+)\]:([0-9]{1,5})$ ]]; then
    host="${BASH_REMATCH[1]}"
    port="${BASH_REMATCH[2]}"
    if command -v python3 >/dev/null 2>&1; then
      if ! python3 -c 'import ipaddress, sys; ip = ipaddress.ip_address(sys.argv[1]); raise SystemExit(0 if ip.version == 6 else 1)' "${host}" 2>/dev/null; then
        return 1
      fi
    fi
  elif [[ "${raw}" =~ ^([A-Za-z0-9.-]+):([0-9]{1,5})$ ]]; then
    host="${BASH_REMATCH[1]}"
    port="${BASH_REMATCH[2]}"
    if [[ -z "${host}" || "${host}" == .* || "${host}" == *. ]]; then
      return 1
    fi
  else
    return 1
  fi
  local port_num=$((10#${port}))
  if [[ "${port_num}" -lt 1 || "${port_num}" -gt 65535 ]]; then
    return 1
  fi
  return 0
}

extract_listen_host() {
  local addr="$1"
  if [[ "${addr}" =~ ^\[([^]]+)\]:[0-9]+$ ]]; then
    echo "${BASH_REMATCH[1]}"
  else
    echo "${addr%:*}"
  fi
}

extract_listen_port() {
  local addr="$1"
  echo "${addr##*:}"
}

is_loopback_host() {
  local host
  host="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  case "${host}" in
    localhost|::1|127.*) return 0 ;;
    *) return 1 ;;
  esac
}

is_wildcard_host() {
  local host
  host="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  case "${host}" in
    ""|0.0.0.0|::) return 0 ;;
    *) return 1 ;;
  esac
}

format_listen_summary() {
  local addr="$1"
  local host
  host="$(extract_listen_host "${addr}")"
  if is_loopback_host "${host}"; then
    echo "${addr} (loopback only)"
  elif is_wildcard_host "${host}"; then
    echo "${addr} (all interfaces)"
  else
    echo "${addr}"
  fi
}

format_panel_url() {
  local addr="$1" web_path="$2"
  local host port display_host
  host="$(extract_listen_host "${addr}")"
  port="$(extract_listen_port "${addr}")"
  if is_wildcard_host "${host}"; then
    display_host="<server-ip>"
  elif [[ "${host}" == *:* ]]; then
    display_host="[${host}]"
  else
    display_host="${host}"
  fi
  web_path="${web_path%/}"
  if [[ -z "${web_path}" ]]; then
    web_path="/"
  fi
  echo "http://${display_host}:${port}${web_path}"
}

extract_json_data_field() {
  local json="$1" field="$2"
  if command -v python3 >/dev/null 2>&1; then
    printf '%s' "${json}" | python3 -c '
import json, sys
field = sys.argv[1]
try:
    data = json.load(sys.stdin).get("data") or {}
except Exception:
    raise SystemExit(0)
print(data.get(field, ""))
' "${field}"
  elif command -v jq >/dev/null 2>&1; then
    printf '%s' "${json}" | jq -r --arg field "${field}" '.data[$field] // empty' 2>/dev/null || true
  else
    printf '%s' "${json}" | awk -F'"' -v field="${field}" 'index($0, "\"" field "\"") { print $4; exit }'
  fi
}

read_panel_url() {
  local data_dir="$1" listen_addr="$2"
  local json_out="" url="" web_path=""
  if command -v sudo >/dev/null 2>&1; then
    json_out="$(sudo -u "${APP_USER}" "${INSTALL_BIN}" paths --data-dir "${data_dir}" --listen "${listen_addr}" --json 2>/dev/null || true)"
  else
    json_out="$("${INSTALL_BIN}" paths --data-dir "${data_dir}" --listen "${listen_addr}" --json 2>/dev/null || true)"
  fi
  [[ -n "${json_out}" ]] || return 0
  url="$(extract_json_data_field "${json_out}" "panel_url")"
  if [[ -z "${url}" ]]; then
    web_path="$(extract_json_data_field "${json_out}" "web_path")"
    if [[ -n "${web_path}" ]]; then
      url="$(format_panel_url "${listen_addr}" "${web_path}")"
    fi
  fi
  echo "${url}"
}

format_ssh_tunnel_cmd() {
  local addr="$1"
  local host port ssh_host
  host="$(extract_listen_host "${addr}")"
  port="$(extract_listen_port "${addr}")"
  ssh_host="${host}"
  if [[ "${host}" == *:* ]]; then
    ssh_host="[${host}]"
  fi
  echo "ssh -L ${port}:${ssh_host}:${port} <user>@<server>"
}

print_install_summary() {
  local mui_ver="$1"
  local arch="$2"
  local mihomo_ver="$3"
  local mihomo_bin="$4"
  local listen_addr="$5"
  local panel_url="$6"
  local listen_host step=1
  listen_host="$(extract_listen_host "${listen_addr}")"

  print_step "5/5" "Summary"
  printf '%s\n' "$(paint "${ANSI_DIM}" "${UI_RULE}")"
  print_kv "m-ui" "${mui_ver} (linux/${arch})"
  print_kv "mihomo" "${mihomo_ver} (${mihomo_bin})"
  print_kv "Service" "active (enabled)"
  print_kv "Listen" "$(format_listen_summary "${listen_addr}")"
  if [[ -n "${panel_url}" ]]; then
    print_kv "Panel" "${panel_url}"
  fi
  print_initial_password_summary "${DATA_DIR}/.initial-admin-password"
  printf '\n'
  printf '  %s\n' "$(paint "${ANSI_BOLD}" "Next")"
  if is_loopback_host "${listen_host}"; then
    print_detail "${step}. Run on your local machine (new terminal):"
    printf '           %s\n' "$(format_ssh_tunnel_cmd "${listen_addr}")"
    step=$((step + 1))
  fi
  print_detail "${step}. Open in your browser:"
  if [[ -n "${panel_url}" ]]; then
    printf '           %s\n' "${panel_url}"
  else
    printf '           %s\n' "run 'sudo -u ${APP_USER} m-ui paths --data-dir ${DATA_DIR}' to view the panel URL"
  fi
  if is_wildcard_host "${listen_host}"; then
    print_detail "   Replace <server-ip> with this server's public IP or domain."
  fi
  step=$((step + 1))
  if [[ -f "${DATA_DIR}/.initial-admin-password" ]]; then
    print_detail "${step}. Sign in with the initial admin password above (first sign-in requires a password change)."
  else
    print_detail "${step}. Sign in with your existing admin password."
  fi
  printf '\n'
  printf '  %s\n' "$(paint "${ANSI_BOLD}" "Manage")"
  print_kv "Menu" "sudo m-ui menu"
  print_kv "Logs" "journalctl -u m-ui -n 50 --no-pager"
  print_kv "Paths" "sudo -u ${APP_USER} m-ui paths --data-dir ${DATA_DIR}"
  printf '\n'
}

extract_existing_listen_addr() {
  local unit_file="$1"
  [[ -f "${unit_file}" ]] || return 0
  awk '
    /^[[:space:]]*ExecStart=/ {
      line = $0
      sub(/^[[:space:]]*ExecStart=/, "", line)
      n = split(line, toks, /[[:space:]]+/)
      for (i = 1; i <= n; i++) {
        if (toks[i] == "--listen" && i + 1 <= n) {
          print toks[i + 1]
          exit
        }
        if (index(toks[i], "--listen=") == 1) {
          print substr(toks[i], 10)
          exit
        }
      }
    }
  ' "${unit_file}"
}

extract_existing_mihomo_bin() {
  local unit_file="$1"
  [[ -f "${unit_file}" ]] || return 0
  awk '
    /^[[:space:]]*ExecStart=/ {
      line = $0
      sub(/^[[:space:]]*ExecStart=/, "", line)
      n = split(line, toks, /[[:space:]]+/)
      for (i = 1; i <= n; i++) {
        if (toks[i] == "--mihomo-bin" && i + 1 <= n) {
          print toks[i + 1]
          exit
        }
        if (index(toks[i], "--mihomo-bin=") == 1) {
          print substr(toks[i], 14)
          exit
        }
      }
    }
  ' "${unit_file}"
}

rollback_failed_install() {
  local reason="$1"
  log_err "${reason}"
  log_hint "rolling back to the previous installation"

  if [[ "${HAD_OLD_BIN}" -eq 1 && -f "${INSTALL_BIN}.bak" ]]; then
    install -m 0755 -o root -g root "${INSTALL_BIN}.bak" "${INSTALL_BIN}" 2>/dev/null || cp -pf "${INSTALL_BIN}.bak" "${INSTALL_BIN}" || true
  elif [[ "${HAD_OLD_BIN}" -eq 0 ]]; then
    rm -f "${INSTALL_BIN}" || true
  fi

  if [[ "${HAD_OLD_UNIT}" -eq 1 && -n "${BACKUP_UNIT}" && -f "${BACKUP_UNIT}" ]]; then
    cp -pf "${BACKUP_UNIT}" "${SERVICE_PATH}" || true
  elif [[ "${HAD_OLD_UNIT}" -eq 0 ]]; then
    rm -f "${SERVICE_PATH}" || true
  fi

  case "${MIHOMO_ROLLBACK_STATE}" in
    replaced)
      if [[ -f "${MIHOMO_INSTALL_BIN}.bak" ]]; then
        install -m 0755 -o root -g root "${MIHOMO_INSTALL_BIN}.bak" "${MIHOMO_INSTALL_BIN}" 2>/dev/null || cp -pf "${MIHOMO_INSTALL_BIN}.bak" "${MIHOMO_INSTALL_BIN}" || true
      fi
      ;;
    created)
      rm -f "${MIHOMO_INSTALL_BIN}" || true
      ;;
  esac
  MIHOMO_ROLLBACK_STATE=""

  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload 2>/dev/null || true
    if [[ "${HAD_OLD_BIN}" -eq 1 || "${HAD_OLD_UNIT}" -eq 1 ]]; then
      systemctl restart m-ui.service 2>/dev/null || true
      log_hint "previous m-ui.service restored; check 'journalctl -u m-ui -n 50 --no-pager' if it does not come back"
    else
      systemctl disable m-ui.service 2>/dev/null || true
      systemctl stop m-ui.service 2>/dev/null || true
    fi
  fi
}

run_uninstall() {
  local arch="$1"
  print_banner "Uninstall" "${arch}"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop m-ui.service 2>/dev/null || true
    systemctl disable m-ui.service 2>/dev/null || true
  fi
  rm -f "${SERVICE_PATH}" "${INSTALL_BIN}" "${INSTALL_BIN}.bak"
  rm -rf /etc/systemd/system/m-ui.service.d "${SOCKET_DIR}"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload 2>/dev/null || true
  fi

  if [[ "${PURGE}" -eq 1 ]]; then
    if [[ -d "${DATA_DIR}" ]]; then
      rm -rf "${DATA_DIR}"
      print_detail "Removed ${DATA_DIR}"
    fi
    if command -v userdel >/dev/null 2>&1 && id -u "${APP_USER}" >/dev/null 2>&1; then
      userdel "${APP_USER}" 2>/dev/null || true
      print_detail "Removed user ${APP_USER}"
    fi
    if command -v groupdel >/dev/null 2>&1 && getent group "${APP_GROUP}" >/dev/null 2>&1; then
      groupdel "${APP_GROUP}" 2>/dev/null || true
      print_detail "Removed group ${APP_GROUP}"
    fi
  elif [[ -d "${DATA_DIR}" ]]; then
    if [[ -t 0 ]]; then
      local answer=""
      read -r -p "  Keep existing data in ${DATA_DIR}? [Y/n] " answer
      case "${answer}" in
        n|N|no|NO)
          rm -rf "${DATA_DIR}"
          print_detail "Removed ${DATA_DIR}"
          ;;
        *)
          print_detail "Preserved ${DATA_DIR}"
          ;;
      esac
    else
      print_detail "Preserved ${DATA_DIR} (pass --purge to remove data directory)"
    fi
  fi

  printf '\n  %s\n\n' "$(paint "${ANSI_BOLD}" "m-ui uninstalled.")"
}

resolve_listen_addr() {
  local existing="$1"
  if [[ "${USER_LISTEN_SET}" -eq 1 ]]; then
    if ! validate_listen_addr "${LISTEN_ADDR}"; then
      log_err "invalid --listen '${LISTEN_ADDR}' (expected host:port or [ipv6]:port with port 1-65535)"
      return 1
    fi
    return 0
  fi
  if [[ -n "${existing}" ]] && validate_listen_addr "${existing}"; then
    LISTEN_ADDR="${existing}"
    return 0
  fi
  LISTEN_ADDR="${DEFAULT_LISTEN_ADDR}"
}

check_listen_port_free() {
  local addr="$1"
  local host port
  host="$(extract_listen_host "${addr}")"
  port="$(extract_listen_port "${addr}")"

  if command -v python3 >/dev/null 2>&1; then
    local rc=0
    python3 -c '
import errno, socket, sys
host = sys.argv[1]
port = int(sys.argv[2])
if host == "localhost":
    family = socket.AF_UNSPEC
elif ":" in host:
    family = socket.AF_INET6
else:
    family = socket.AF_INET
try:
    infos = socket.getaddrinfo(host, port, family, socket.SOCK_STREAM)
except socket.gaierror:
    raise SystemExit(0)
for af, socktype, proto, _, sa in infos:
    s = socket.socket(af, socktype, proto)
    try:
        s.bind(sa)
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:
            raise SystemExit(42)
    finally:
        s.close()
' "${host}" "${port}" || rc=$?
    if [[ "${rc}" -eq 42 ]]; then
      log_err "listen address ${addr} is already in use; pass --listen 127.0.0.1:<port> to choose another port"
      return 1
    fi
    return 0
  fi

  if command -v ss >/dev/null 2>&1; then
    local hit
    local wildcard=0
    if is_wildcard_host "${host}"; then
      wildcard=1
    fi
    hit="$(ss -ltnH 2>/dev/null | awk -v addr="${addr}" -v port="${port}" -v wildcard="${wildcard}" '
      {
        local_addr = $4
        if (local_addr == addr) {
          print local_addr
          exit
        }
        if (wildcard == 1) {
          n = split(local_addr, parts, ":")
          if (n >= 2 && parts[n] == port) {
            print local_addr
            exit
          }
        } else if (local_addr == "0.0.0.0:" port || local_addr == "[::]:" port || local_addr == "*:" port) {
          print local_addr
          exit
        }
      }
    ')"
    if [[ -n "${hit}" ]]; then
      log_err "listen address ${addr} is already in use; pass --listen 127.0.0.1:<port> to choose another port"
      return 1
    fi
  fi
  return 0
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --bin)
        [[ $# -ge 2 ]] || { log_err "--bin requires a path"; exit 1; }
        SRC_BIN="$2"
        shift 2
        ;;
      --version)
        [[ $# -ge 2 ]] || { log_err "--version requires a tag or 'latest'"; exit 1; }
        MUI_VERSION="$2"
        shift 2
        ;;
      --mihomo-bin)
        [[ $# -ge 2 ]] || { log_err "--mihomo-bin requires a path"; exit 1; }
        USER_MIHOMO_BIN="$2"
        shift 2
        ;;
      --mihomo-version)
        [[ $# -ge 2 ]] || { log_err "--mihomo-version requires a tag or 'latest'"; exit 1; }
        MIHOMO_VERSION="$2"
        USER_MIHOMO_VERSION_SET=1
        shift 2
        ;;
      --listen)
        [[ $# -ge 2 ]] || { log_err "--listen requires host:port"; exit 1; }
        LISTEN_ADDR="$2"
        USER_LISTEN_SET=1
        shift 2
        ;;
      --install-mihomo)
        INSTALL_MIHOMO=1
        shift
        ;;
      --uninstall)
        UNINSTALL=1
        shift
        ;;
      --purge)
        PURGE=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        log_err "unknown option: $1"
        usage >&2
        exit 1
        ;;
    esac
  done

  if [[ -n "${SRC_BIN}" && -n "${MUI_VERSION}" ]]; then
    log_err "--bin and --version cannot be used together"
    exit 1
  fi
  if [[ -n "${USER_MIHOMO_BIN}" && "${INSTALL_MIHOMO}" -eq 1 ]]; then
    log_err "--mihomo-bin and --install-mihomo cannot be used together"
    exit 1
  fi
  if [[ "${PURGE}" -eq 1 && "${UNINSTALL}" -ne 1 ]]; then
    log_err "--purge can only be used together with --uninstall"
    exit 1
  fi

  if [[ -n "${MUI_VERSION}" ]]; then
    if ! MUI_VERSION="$(normalize_semver_tag "${MUI_VERSION}" "--version")"; then
      exit 1
    fi
  fi
  if ! MIHOMO_VERSION="$(normalize_semver_tag "${MIHOMO_VERSION}" "--mihomo-version")"; then
    exit 1
  fi
  if [[ "${USER_LISTEN_SET}" -eq 1 ]]; then
    if ! validate_listen_addr "${LISTEN_ADDR}"; then
      log_err "invalid --listen '${LISTEN_ADDR}' (expected host:port or [ipv6]:port with port 1-65535)"
      exit 1
    fi
  fi
}

main() {
  trap cleanup EXIT
  parse_args "$@"

  if command -v flock >/dev/null 2>&1 && [[ -w /run ]]; then
    exec 9>/run/m-ui-install.lock
    if ! flock -n 9; then
      log_err "another deploy/install.sh instance is already running"
      exit 1
    fi
  fi

  if [[ "$(uname -s)" != "Linux" ]]; then
    log_err "deploy/install.sh only supports Linux systemd hosts"
    exit 1
  fi

  if [[ "${EUID}" -ne 0 ]]; then
    log_err "run this script as root (e.g. sudo bash deploy/install.sh)"
    exit 1
  fi

  local raw_arch
  raw_arch="$(uname -m)"
  local arch
  if ! arch="$(normalize_arch "${raw_arch}")"; then
    log_err "unsupported CPU architecture: ${raw_arch} (supported: amd64, arm64)"
    exit 1
  fi

  if [[ "${UNINSTALL}" -eq 1 ]]; then
    run_uninstall "${arch}"
    exit 0
  fi

  for cmd in getent groupadd useradd install awk; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
      log_err "required command '${cmd}' not found; install it before running deploy/install.sh"
      exit 1
    fi
  done

  if ! command -v systemctl >/dev/null 2>&1 || [[ ! -d /run/systemd/system ]]; then
    log_err "deploy/install.sh requires a running systemd init (Alpine/OpenRC and non-systemd containers are not supported)"
    exit 1
  fi

  local mode="Install"
  if [[ -f "${INSTALL_BIN}" || -x "${INSTALL_BIN}" ]]; then
    mode="Upgrade"
  fi

  local existing_listen=""
  existing_listen="$(extract_existing_listen_addr "${SERVICE_PATH}")"
  if ! resolve_listen_addr "${existing_listen}"; then
    exit 1
  fi

  local service_active=0
  if systemctl is-active --quiet m-ui.service 2>/dev/null; then
    service_active=1
  fi
  if [[ -z "${existing_listen}" || "${service_active}" -ne 1 || "${LISTEN_ADDR}" != "${existing_listen}" ]]; then
    if ! check_listen_port_free "${LISTEN_ADDR}"; then
      exit 1
    fi
  fi

  print_banner "${mode}" "${arch}"

  print_step "1/5" "Preparing binaries"
  # Locate m-ui binary: explicit --bin > explicit --version > trusted SCRIPT_DIR repo > remote latest.
  # Never probe cwd (./m-ui) to avoid executing untrusted binaries from shared directories.
  if [[ -n "${SRC_BIN}" ]]; then
    if [[ ! -f "${SRC_BIN}" ]]; then
      log_err "--bin '${SRC_BIN}' not found"
      exit 1
    fi
  elif [[ -n "${MUI_VERSION}" ]]; then
    download_mui_binary "${arch}" "${MUI_VERSION}"
  else
    if [[ -n "${SCRIPT_DIR}" && "${SCRIPT_DIR}" != /tmp && "${SCRIPT_DIR}" != /tmp/* && "${SCRIPT_DIR}" != /var/tmp && "${SCRIPT_DIR}" != /var/tmp/* ]]; then
      local candidates=(
        "${SCRIPT_DIR}/../dist/m-ui-linux-${arch}"
        "${SCRIPT_DIR}/../m-ui-linux-${arch}"
        "${SCRIPT_DIR}/../m-ui"
      )
      for candidate in "${candidates[@]}"; do
        if [[ -f "${candidate}" ]]; then
          SRC_BIN="${candidate}"
          break
        fi
      done
    fi
    if [[ -z "${SRC_BIN}" ]]; then
      download_mui_binary "${arch}" "latest"
    fi
  fi

  if [[ -z "${SRC_BIN}" || ! -f "${SRC_BIN}" ]]; then
    log_err "m-ui binary for linux/${arch} not found; pass --bin /path/to/m-ui or --version <tag>"
    exit 1
  fi
  if ! validate_mui_binary "${SRC_BIN}"; then
    exit 1
  fi

  local mui_ver
  mui_ver="$(detect_mui_version "${SRC_BIN}")"
  if [[ -n "${MUI_SHA256_SHORT}" ]]; then
    print_detail "m-ui ${mui_ver} (verified)"
  else
    print_detail "m-ui ${mui_ver} (${SRC_BIN})"
  fi

  # Resolve or install mihomo binary (required at runtime).
  local existing_mihomo=""
  existing_mihomo="$(extract_existing_mihomo_bin "${SERVICE_PATH}")"

  local mihomo_bin=""
  if [[ -n "${USER_MIHOMO_BIN}" ]]; then
    mihomo_bin="${USER_MIHOMO_BIN}"
  elif [[ "${INSTALL_MIHOMO}" -eq 1 ]]; then
    install_mihomo_core "${arch}" "${MIHOMO_VERSION}"
    mihomo_bin="${MIHOMO_INSTALL_BIN}"
  elif [[ "${USER_MIHOMO_VERSION_SET}" -eq 0 && -n "${existing_mihomo}" && -x "${existing_mihomo}" ]]; then
    if validate_mihomo_bin_path "${existing_mihomo}" 2>/dev/null; then
      mihomo_bin="${existing_mihomo}"
      print_detail "Preserving existing Mihomo binary (${mihomo_bin})"
    else
      print_detail "Existing Mihomo path ${existing_mihomo} failed validation; using the default install path"
    fi
  fi

  if [[ -z "${mihomo_bin}" ]]; then
    if [[ -x "${MIHOMO_INSTALL_BIN}" ]]; then
      mihomo_bin="${MIHOMO_INSTALL_BIN}"
    elif command -v mihomo >/dev/null 2>&1; then
      mihomo_bin="$(command -v mihomo)"
    else
      install_mihomo_core "${arch}" "${MIHOMO_VERSION}"
      mihomo_bin="${MIHOMO_INSTALL_BIN}"
    fi
  fi

  if ! validate_mihomo_bin_path "${mihomo_bin}"; then
    exit 1
  fi

  local mihomo_ver
  mihomo_ver="$(detect_mihomo_version "${mihomo_bin}")"
  print_detail "mihomo ${mihomo_ver} (${mihomo_bin})"
  printf '\n'

  print_step "2/5" "Setting up least-privilege runtime"
  # Create dedicated system account idempotently.
  if ! getent group "${APP_GROUP}" >/dev/null 2>&1; then
    groupadd --system "${APP_GROUP}"
  fi
  if ! id -u "${APP_USER}" >/dev/null 2>&1; then
    useradd --system --gid "${APP_GROUP}" --no-create-home --home-dir "${DATA_DIR}" --shell /usr/sbin/nologin "${APP_USER}"
  fi

  # Ensure state directories exist with strict permissions without overwriting existing data.
  install -d -m 0700 -o "${APP_USER}" -g "${APP_GROUP}" "${DATA_DIR}" "${DATA_DIR}/mihomo" "${DATA_DIR}/certs" "${DATA_DIR}/backups"
  install -d -m 0755 -o root -g root "${DATA_DIR}/bin"
  if [[ -f "${MIHOMO_INSTALL_BIN}" ]]; then
    chown root:root "${MIHOMO_INSTALL_BIN}"
    chmod 0755 "${MIHOMO_INSTALL_BIN}"
  fi
  install -d -m 0700 -o "${APP_USER}" -g "${APP_GROUP}" "${SOCKET_DIR}"
  if ! check_mihomo_bin_for_app_user "${mihomo_bin}"; then
    exit 1
  fi
  print_detail "user=${APP_USER} (nologin) · mode=0700 · caps=CAP_NET_BIND_SERVICE"
  printf '\n'

  print_step "3/5" "Installing binary & systemd unit"
  # Keep previous artifacts so a failed health check can restore them.
  if [[ -f "${INSTALL_BIN}" ]]; then
    HAD_OLD_BIN=1
    cp -pf "${INSTALL_BIN}" "${INSTALL_BIN}.bak"
  fi
  if [[ -f "${SERVICE_PATH}" ]]; then
    HAD_OLD_UNIT=1
    ensure_tmp_dir
    BACKUP_UNIT="${TMP_DIR}/m-ui.service.bak"
    cp -pf "${SERVICE_PATH}" "${BACKUP_UNIT}"
  fi

  # Install or atomically upgrade binary.
  local tmp_bin="${INSTALL_BIN}.new.$$"
  track_temp_path "${tmp_bin}"
  install -m 0755 -o root -g root "${SRC_BIN}" "${tmp_bin}"
  mv -f "${tmp_bin}" "${INSTALL_BIN}"

  # Install systemd unit (use repo unit when available, else embedded copy for curl | bash).
  local unit_src=""
  if [[ -n "${SCRIPT_DIR}" && -f "${SCRIPT_DIR}/m-ui.service" ]]; then
    unit_src="${SCRIPT_DIR}/m-ui.service"
  else
    ensure_tmp_dir
    unit_src="${TMP_DIR}/m-ui.service"
    write_embedded_unit "${unit_src}"
  fi
  local tmp_unit="${SERVICE_PATH}.new.$$"
  track_temp_path "${tmp_unit}"
  MUI_MIHOMO_TARGET="--mihomo-bin /var/lib/m-ui/bin/mihomo" \
  MUI_MIHOMO_REPL="--mihomo-bin ${mihomo_bin}" \
  MUI_LISTEN_TARGET="--listen ${DEFAULT_LISTEN_ADDR}" \
  MUI_LISTEN_REPL="--listen ${LISTEN_ADDR}" \
  awk '
    function replace_all(str, target, repl, out, idx) {
      if (target == "") {
        return str
      }
      out = ""
      while ((idx = index(str, target)) > 0) {
        out = out substr(str, 1, idx - 1) repl
        str = substr(str, idx + length(target))
      }
      return out str
    }
    BEGIN {
      mihomo_target = ENVIRON["MUI_MIHOMO_TARGET"]
      mihomo_repl = ENVIRON["MUI_MIHOMO_REPL"]
      listen_target = ENVIRON["MUI_LISTEN_TARGET"]
      listen_repl = ENVIRON["MUI_LISTEN_REPL"]
    }
    {
      $0 = replace_all($0, mihomo_target, mihomo_repl)
      $0 = replace_all($0, listen_target, listen_repl)
      print
    }
  ' "${unit_src}" > "${tmp_unit}"
  chmod 0644 "${tmp_unit}"
  mv -f "${tmp_unit}" "${SERVICE_PATH}"
  print_detail "${INSTALL_BIN}"
  print_detail "${SERVICE_PATH}"
  printf '\n'

  print_step "4/5" "Starting m-ui.service"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
    systemctl enable --quiet m-ui.service
    if [[ -x "${mihomo_bin}" ]]; then
      if systemctl is-active --quiet m-ui.service; then
        systemctl restart m-ui.service
      else
        systemctl start m-ui.service
      fi
      local healthy=0
      local i
      for i in $(seq 1 15); do
        if systemctl is-active --quiet m-ui.service && [[ -S "${SOCKET_DIR}/m-ui.sock" ]]; then
          healthy=1
          break
        fi
        sleep 1
      done
      if [[ "${healthy}" -ne 1 ]]; then
        rollback_failed_install "m-ui.service did not become healthy within 15s (socket ${SOCKET_DIR}/m-ui.sock missing or service inactive)"
        log_hint "inspect logs with 'journalctl -u m-ui -n 50 --no-pager'"
        exit 1
      fi
      print_detail "Waiting for ${SOCKET_DIR}/m-ui.sock... ready"
      printf '\n'

      local panel_url=""
      panel_url="$(read_panel_url "${DATA_DIR}" "${LISTEN_ADDR}" || true)"
      print_install_summary "${mui_ver}" "${arch}" "${mihomo_ver}" "${mihomo_bin}" "${LISTEN_ADDR}" "${panel_url}"
    else
      print_detail "Installed and enabled, but not started because ${mihomo_bin} is missing."
      printf '\n'
    fi
  fi
}

if [[ -z "${BASH_SOURCE[0]:-}" || "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
