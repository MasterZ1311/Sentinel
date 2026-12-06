#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
APPS_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}/applications"
ICONS_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}/icons/hicolor/512x512/apps"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --output-dir)
      [[ $# -ge 2 ]] || { echo "Missing value for --output-dir" >&2; exit 2; }
      APPS_DIR="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--output-dir DIR]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

mkdir -p "${APPS_DIR}" "${ICONS_DIR}"
if [[ -f "${REPO_ROOT}/desktop/resources/icon.png" ]]; then
  cp "${REPO_ROOT}/desktop/resources/icon.png" "${ICONS_DIR}/sentinel-pcc.png"
fi

EXEC_TARGET="${REPO_ROOT}/launchers/linux/sentinel-pcc.sh"
awk -v exec_path="\"${EXEC_TARGET}\"" '{
  if ($0 ~ /^Exec=/) { print "Exec=" exec_path } else { print }
}' "${SCRIPT_DIR}/sentinel-pcc.desktop" >"${APPS_DIR}/sentinel-pcc.desktop"
chmod +x "${EXEC_TARGET}" "${APPS_DIR}/sentinel-pcc.desktop"

echo "Installed Linux desktop entry at ${APPS_DIR}/sentinel-pcc.desktop"
