#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail

REPO="${ALFRED_REPO:-AlfredRttz/AlfredCore}"
PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
BIN_PATH="${PREFIX}/bin/alfredcore"
PT_DIR="${PREFIX}/bin/pt"
VER_FILE="${PREFIX}/etc/alfredcore.version"
API_BASE="https://api.github.com/repos/${REPO}"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
NC='\033[0m'

log_info() { printf "${CYAN}[*]${NC} %s\n" "$*"; }
log_ok()   { printf "${GREEN}[+]${NC} %s\n" "$*"; }
log_warn() { printf "${YELLOW}[!]${NC} %s\n" "$*"; }
log_err()  { printf "${RED}[-]${NC} %s\n" "$*" >&2; }

TMP_DIR=""
cleanup() {
  [ -n "${TMP_DIR}" ] && [ -d "${TMP_DIR}" ] && rm -rf "${TMP_DIR}"
}
trap cleanup EXIT INT TERM

check_env() {
  if [ ! -d "${PREFIX}" ]; then
    log_err "Termux PREFIX (${PREFIX}) not found."
    exit 1
  fi
  local missing=()
  for tool in curl tar grep sed sha256sum; do
    command -v "${tool}" >/dev/null 2>&1 || missing+=("${tool}")
  done
  if [ "${#missing[@]}" -gt 0 ]; then
    log_info "Installing Termux tools: ${missing[*]}"
    pkg update -y >/dev/null 2>&1 || true
    pkg install -y "${missing[@]}"
  fi
}

detect_arch() {
  case "$(uname -m)" in
    aarch64|arm64) echo "arm64" ;;
    armv7l|armv8l|arm) echo "armv7" ;;
    x86_64|amd64) echo "x86_64" ;;
    *) echo "unsupported" ;;
  esac
}

gh_curl() {
  if [ -n "${GITHUB_TOKEN:-}" ]; then
    curl -fsSL -H "Authorization: Bearer ${GITHUB_TOKEN}" -H "Accept: application/vnd.github+json" "$@"
  else
    curl -fsSL -H "Accept: application/vnd.github+json" "$@"
  fi
}

download_asset() {
  local api_url="$1"
  local browser_url="$2"
  local dest="$3"
  if [ -n "${GITHUB_TOKEN:-}" ] && [ -n "${api_url}" ]; then
    curl -fL --progress-bar \
      -H "Authorization: Bearer ${GITHUB_TOKEN}" \
      -H "Accept: application/octet-stream" \
      -o "${dest}" "${api_url}"
  else
    curl -fL --progress-bar -o "${dest}" "${browser_url}"
  fi
}

do_install() {
  local req_tag="${1:-latest}"
  check_env

  local arch
  arch="$(detect_arch)"
  if [ "${arch}" = "unsupported" ]; then
    log_err "Unsupported architecture: $(uname -m)"
    exit 1
  fi
  local archive="alfredcore-android-${arch}.tar.gz"
  log_info "Detected Termux arch=${arch} -> ${archive}"

  local url
  if [ "${req_tag}" = "latest" ]; then
    url="${API_BASE}/releases/latest"
  else
    url="${API_BASE}/releases/tags/${req_tag}"
  fi

  local meta
  if ! meta="$(gh_curl "${url}")"; then
    log_err "Could not fetch release metadata from ${url} (set GITHUB_TOKEN if repo is private)."
    exit 1
  fi

  local tag
  tag="$(printf '%s\n' "${meta}" | grep -m1 '"tag_name"' | sed -E 's/.*"tag_name":\s*"([^"]+)".*/\1/')"
  if [ -z "${tag}" ]; then
    log_err "Failed to parse release tag."
    exit 1
  fi

  # Extract asset browser URL and GitHub API URL (needed when repo is private)
  local browser_url api_asset_url sum_browser_url sum_api_url
  browser_url="$(printf '%s\n' "${meta}" | grep -o "\"browser_download_url\": *\"[^\"]*/${archive}\"" | sed -E 's/.*"(https[^"]+)"/\1/' | head -n1 || true)"
  sum_browser_url="$(printf '%s\n' "${meta}" | grep -o "\"browser_download_url\": *\"[^\"]*/${archive}.sha256\"" | sed -E 's/.*"(https[^"]+)"/\1/' | head -n1 || true)"
  api_asset_url="$(printf '%s\n' "${meta}" | awk -v name="\"name\": \"${archive}\"" '
    /"url": "https:\/\/api\.github\.com\/repos\/.*\/releases\/assets\// { last_url=$0 }
    index($0, name) { print last_url; exit }
  ' | sed -E 's/.*"(https[^"]+)"/\1/' || true)"
  sum_api_url="$(printf '%s\n' "${meta}" | awk -v name="\"name\": \"${archive}.sha256\"" '
    /"url": "https:\/\/api\.github\.com\/repos\/.*\/releases\/assets\// { last_url=$0 }
    index($0, name) { print last_url; exit }
  ' | sed -E 's/.*"(https[^"]+)"/\1/' || true)"

  if [ -z "${browser_url}" ] && [ -z "${api_asset_url}" ]; then
    log_err "Asset ${archive} not found in release ${tag}."
    exit 1
  fi

  TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/alfredcore-inst.XXXXXX")"
  local tarball="${TMP_DIR}/${archive}"

  log_info "Downloading ${archive} (${tag})..."
  download_asset "${api_asset_url}" "${browser_url}" "${tarball}"

  if [ -n "${sum_browser_url}" ] || [ -n "${sum_api_url}" ]; then
    log_info "Verifying SHA-256 checksum..."
    local sumfile="${TMP_DIR}/${archive}.sha256"
    download_asset "${sum_api_url}" "${sum_browser_url}" "${sumfile}" >/dev/null 2>&1 || true
    if [ -s "${sumfile}" ]; then
      local expected actual
      expected="$(awk '{print $1}' "${sumfile}")"
      actual="$(sha256sum "${tarball}" | awk '{print $1}')"
      if [ "${expected}" != "${actual}" ]; then
        log_err "SHA-256 mismatch! expected=${expected} actual=${actual}"
        exit 1
      fi
      log_ok "Checksum verified."
    fi
  fi

  log_info "Extracting bundle..."
  tar -xzf "${tarball}" -C "${TMP_DIR}"

  local bin_src="${TMP_DIR}/alfredcore"
  if [ ! -f "${bin_src}" ]; then
    bin_src="$(find "${TMP_DIR}" -maxdepth 2 -type f -name alfredcore | head -n1)"
  fi
  if [ -z "${bin_src}" ] || [ ! -f "${bin_src}" ]; then
    log_err "alfredcore binary missing in archive."
    exit 1
  fi

  mkdir -p "${PREFIX}/bin" "${PREFIX}/etc" "${HOME}/.alfredcore"
  chmod 755 "${bin_src}"
  cp -f "${bin_src}" "${BIN_PATH}"

  if [ -d "${TMP_DIR}/pt" ]; then
    rm -rf "${PT_DIR}"
    cp -R "${TMP_DIR}/pt" "${PT_DIR}"
    chmod 755 "${PT_DIR}"/* 2>/dev/null || true
    log_ok "Installed Psiphon transport in ${PT_DIR}"
  else
    log_warn "No pt/ directory in archive; Psiphon modes require psiphon-tunnel-core on PATH."
  fi

  printf '%s\n' "${tag}" > "${VER_FILE}"
  log_ok "AlfredCore ${tag} installed at ${BIN_PATH}"
  echo ""
  log_info "Quick start examples:"
  echo "  alfredcore --masque --stats                           # MASQUE H3 (BBR) -> auto H2 fallback"
  echo "  alfredcore --h2 --fragment                            # MASQUE H2 + TLS SNI fragmentation"
  echo "  alfredcore --gool --nat64 NL,GB                       # Fast non-Iran exit with full UDP"
  echo "  alfredcore --masque --psiphon --psiphon-region DE     # MASQUE + Psiphon Germany"
  echo "  alfredcore --wg --psiphon --psiphon-region NL         # WireGuard + Psiphon Netherlands"
}

do_status() {
  if [ -x "${BIN_PATH}" ]; then
    log_ok "Installed: ${BIN_PATH}"
    [ -f "${VER_FILE}" ] && log_info "Release: $(cat "${VER_FILE}")"
    "${BIN_PATH}" --version || true
    if [ -x "${PT_DIR}/psiphon-tunnel-core" ]; then
      log_ok "Psiphon transport: ${PT_DIR}/psiphon-tunnel-core"
    else
      log_warn "Psiphon transport not found in ${PT_DIR}"
    fi
  else
    log_warn "AlfredCore is not installed."
  fi
}

do_uninstall() {
  rm -f "${BIN_PATH}" "${VER_FILE}"
  rm -rf "${PT_DIR}"
  log_ok "AlfredCore uninstalled."
}

case "${1:-install}" in
  install)   do_install "${2:-latest}" ;;
  update)    do_install "latest" ;;
  status)    do_status ;;
  uninstall) do_uninstall ;;
  *)
    echo "Usage: $0 [install [tag]|update|status|uninstall]"
    exit 1
    ;;
esac
