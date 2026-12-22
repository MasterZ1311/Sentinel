#!/usr/bin/env bash
# Sentinel-PCC Native macOS Launcher (double-clickable from Finder or terminal)
set -euo pipefail

# Finder / Spotlight launches do not inherit shell PATH; include Homebrew & user bins.
export PATH="/opt/homebrew/bin:/usr/local/bin:${HOME}/.local/bin:${PATH}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

PORT="${SENTINEL_PORT:-8000}"
SANDBOX_PORT="${SENTINEL_SANDBOX_PORT:-8010}"
HOST="${SENTINEL_HOST:-127.0.0.1}"
CLIENT_HOST="${HOST}"
if [[ "${HOST}" == "0.0.0.0" || "${HOST}" == "::" ]]; then
  CLIENT_HOST="127.0.0.1"
fi

LOG_DIR="${HOME}/Library/Logs/Sentinel-PCC"
STATE_DIR="${HOME}/Library/Application Support/Sentinel-PCC"
mkdir -p "${LOG_DIR}" "${STATE_DIR}"

CP_URL="http://${CLIENT_HOST}:${PORT}"
SB_URL="http://${CLIENT_HOST}:${SANDBOX_PORT}"

resolve_python() {
  if [[ -n "${PYTHON_EXE:-}" ]] && command -v "${PYTHON_EXE}" >/dev/null 2>&1; then
    echo "${PYTHON_EXE}"
    return 0
  fi
  if [[ -x "${REPO_ROOT}/.venv/bin/python" ]]; then
    echo "${REPO_ROOT}/.venv/bin/python"
    return 0
  fi
  for cand in python3 python; do
    if command -v "${cand}" >/dev/null 2>&1 && "${cand}" -c "import fastapi, uvicorn" >/dev/null 2>&1; then
      echo "${cand}"
      return 0
    fi
  done
  return 1
}

open_app_window() {
  local url="$1"
  local profile_dir="${STATE_DIR}/WebViewProfile"
  mkdir -p "${profile_dir}"
  if [[ -d "/Applications/Google Chrome.app" ]]; then
    open -na "Google Chrome" --args --app="${url}" --user-data-dir="${profile_dir}" --window-size=1400,900
  elif [[ -d "/Applications/Microsoft Edge.app" ]]; then
    open -na "Microsoft Edge" --args --app="${url}" --user-data-dir="${profile_dir}" --window-size=1400,900
  elif [[ -d "/Applications/Brave Browser.app" ]]; then
    open -na "Brave Browser" --args --app="${url}" --user-data-dir="${profile_dir}" --window-size=1400,900
  else
    open "${url}"
  fi
}

if curl -fsS "${CP_URL}/health" >/dev/null 2>&1; then
  echo "Sentinel-PCC already running at ${CP_URL}"
  open_app_window "${CP_URL}"
  exit 0
fi

PYTHON_BIN="$(resolve_python || true)"
if [[ -z "${PYTHON_BIN}" ]]; then
  echo "Python 3.11+ with fastapi and uvicorn is required. Run: pip install -e ." >&2
  exit 1
fi

export PYTHONPATH="${REPO_ROOT}"
export PYTHONUNBUFFERED=1
export SENTINEL_ENV="${SENTINEL_ENV:-sandbox}"
export SENTINEL_LEDGER_PATH="${SENTINEL_LEDGER_PATH:-${STATE_DIR}/poem_ledger.db}"
export SENTINEL_SANDBOX_TOKEN="${SENTINEL_SANDBOX_TOKEN:-dev-sandbox-token}"
export SENTINEL_LLM_PROVIDER="${SENTINEL_LLM_PROVIDER:-deterministic}"
export SENTINEL_SANDBOX_MODE="${SENTINEL_SANDBOX_MODE:-http}"
export SENTINEL_TARGET_BASE_URL="${SENTINEL_TARGET_BASE_URL:-${SB_URL}}"

if [[ ! -f "${REPO_ROOT}/dashboard/dist/index.html" ]] && command -v npm >/dev/null 2>&1 && [[ -d "${REPO_ROOT}/dashboard/node_modules" ]]; then
  echo "Building dashboard SPA bundle..."
  npm --prefix "${REPO_ROOT}/dashboard" run build
fi

SB_PID=""
CP_PID=""
cleanup() {
  if [[ -n "${CP_PID}" ]] && kill -0 "${CP_PID}" >/dev/null 2>&1; then
    kill "${CP_PID}" >/dev/null 2>&1 || true
  fi
  if [[ -n "${SB_PID}" ]] && kill -0 "${SB_PID}" >/dev/null 2>&1; then
    kill "${SB_PID}" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT INT TERM

if ! curl -fsS "${SB_URL}/health" >/dev/null 2>&1; then
  "${PYTHON_BIN}" -m uvicorn sandbox.target_app:app --host "${HOST}" --port "${SANDBOX_PORT}" --log-level warning \
    >"${LOG_DIR}/sandbox.log" 2>&1 &
  SB_PID=$!

  for _ in $(seq 1 40); do
    if ! kill -0 "${SB_PID}" >/dev/null 2>&1; then
      echo "Sandbox exited early. Check ${LOG_DIR}/sandbox.log" >&2
      exit 1
    fi
    if curl -fsS "${SB_URL}/health" >/dev/null 2>&1; then
      break
    fi
    sleep 0.2
  done
fi

"${PYTHON_BIN}" -m uvicorn sentinel_pcc.app:app --host "${HOST}" --port "${PORT}" --log-level info \
  >"${LOG_DIR}/controlplane.log" 2>&1 &
CP_PID=$!

CP_READY=0
for _ in $(seq 1 60); do
  if ! kill -0 "${CP_PID}" >/dev/null 2>&1; then
    echo "Control plane exited early. Check ${LOG_DIR}/controlplane.log" >&2
    exit 1
  fi
  if curl -fsS "${CP_URL}/health" >/dev/null 2>&1; then
    CP_READY=1
    break
  fi
  sleep 0.2
done

if [[ "${CP_READY}" -ne 1 ]]; then
  echo "Timed out waiting for Sentinel-PCC at ${CP_URL}. Check ${LOG_DIR}/controlplane.log" >&2
  exit 1
fi

echo "Sentinel-PCC live at ${CP_URL} (logs: ${LOG_DIR})"
open_app_window "${CP_URL}"
wait "${CP_PID}"
