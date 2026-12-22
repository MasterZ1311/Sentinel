#!/usr/bin/env bash
set -euo pipefail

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
URL="http://${CLIENT_HOST}:${PORT}"
SB_URL="http://${CLIENT_HOST}:${SANDBOX_PORT}"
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
export SENTINEL_SANDBOX_MODE="${SENTINEL_SANDBOX_MODE:-http}"
export SENTINEL_SANDBOX_TOKEN="${SENTINEL_SANDBOX_TOKEN:-dev-sandbox-token}"
export SENTINEL_TARGET_BASE_URL="${SENTINEL_TARGET_BASE_URL:-${SB_URL}}"
export SENTINEL_LLM_PROVIDER="${SENTINEL_LLM_PROVIDER:-deterministic}"
export SENTINEL_LEDGER_PATH="${SENTINEL_LEDGER_PATH:-${STATE_DIR}/poem_ledger.db}"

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

if [[ "${SENTINEL_SANDBOX_MODE}" == "http" ]] && ! curl -fsS "${SB_URL}/health" >/dev/null 2>&1; then
  "${PYTHON_BIN}" -m uvicorn sandbox.target_app:app --host "${HOST}" --port "${SANDBOX_PORT}" --log-level warning \
    >"${STATE_DIR}/sandbox.log" 2>&1 &
  SB_PID=$!
  for _ in $(seq 1 40); do
    if ! kill -0 "${SB_PID}" >/dev/null 2>&1; then
      echo "Target sandbox exited early. Check ${STATE_DIR}/sandbox.log" >&2
      exit 1
    fi
    if curl -fsS "${SB_URL}/health" >/dev/null 2>&1; then
      break
    fi
    sleep 0.2
  done
fi

"${PYTHON_BIN}" -m uvicorn sentinel_pcc.app:app --host "${HOST}" --port "${PORT}" \
  >"${STATE_DIR}/controlplane.log" 2>&1 &
CP_PID=$!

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
