#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

PORT="${SENTINEL_PORT:-8000}"
HOST="${SENTINEL_HOST:-127.0.0.1}"
CLIENT_HOST="${HOST}"
if [[ "${HOST}" == "0.0.0.0" || "${HOST}" == "::" ]]; then
  CLIENT_HOST="127.0.0.1"
fi
URL="http://${CLIENT_HOST}:${PORT}"
STATE_DIR="${XDG_STATE_HOME:-${HOME}/.local/state}/sentinel-pcc"
mkdir -p "${STATE_DIR}"

open_ui() {
  if command -v google-chrome >/dev/null 2>&1; then
    google-chrome --app="${URL}" --user-data-dir="${STATE_DIR}/profile" --class=Sentinel-PCC >/dev/null 2>&1 &
  elif command -v chromium >/dev/null 2>&1; then
    chromium --app="${URL}" --user-data-dir="${STATE_DIR}/profile" --class=Sentinel-PCC >/dev/null 2>&1 &
  elif command -v microsoft-edge >/dev/null 2>&1; then
    microsoft-edge --app="${URL}" --user-data-dir="${STATE_DIR}/profile" --class=Sentinel-PCC >/dev/null 2>&1 &
  elif command -v xdg-open >/dev/null 2>&1; then
    xdg-open "${URL}" >/dev/null 2>&1 &
  fi
}

if curl -fsS "${URL}/health" >/dev/null 2>&1; then
  open_ui
  exit 0
fi

PYTHON_BIN="${PYTHON_EXE:-}"
if [[ -z "${PYTHON_BIN}" ]]; then
  if [[ -x "${REPO_ROOT}/.venv/bin/python" ]]; then
    PYTHON_BIN="${REPO_ROOT}/.venv/bin/python"
  else
    PYTHON_BIN="$(command -v python3 || command -v python)"
  fi
fi

export PYTHONPATH="${REPO_ROOT}"
export SENTINEL_ENV="${SENTINEL_ENV:-sandbox}"
export SENTINEL_SANDBOX_MODE="${SENTINEL_SANDBOX_MODE:-memory}"
export SENTINEL_LLM_PROVIDER="${SENTINEL_LLM_PROVIDER:-deterministic}"
export SENTINEL_LEDGER_PATH="${SENTINEL_LEDGER_PATH:-${STATE_DIR}/poem_ledger.db}"

if [[ ! -f "${REPO_ROOT}/dashboard/dist/index.html" ]] && command -v npm >/dev/null 2>&1 && [[ -d "${REPO_ROOT}/dashboard/node_modules" ]]; then
  echo "Building dashboard SPA bundle..."
  npm --prefix "${REPO_ROOT}/dashboard" run build
fi

"${PYTHON_BIN}" -m uvicorn sentinel_pcc.app:app --host "${HOST}" --port "${PORT}" \
  >"${STATE_DIR}/controlplane.log" 2>&1 &
CP_PID=$!
trap 'kill "${CP_PID}" >/dev/null 2>&1 || true' EXIT INT TERM

CP_READY=0
for _ in $(seq 1 50); do
  if ! kill -0 "${CP_PID}" >/dev/null 2>&1; then
    echo "Control plane exited early. Check ${STATE_DIR}/controlplane.log" >&2
    exit 1
  fi
  if curl -fsS "${URL}/health" >/dev/null 2>&1; then
    CP_READY=1
    break
  fi
  sleep 0.2
done

if [[ "${CP_READY}" -ne 1 ]]; then
  echo "Timed out waiting for Sentinel-PCC at ${URL}. Check ${STATE_DIR}/controlplane.log" >&2
  exit 1
fi

open_ui
wait "${CP_PID}"
