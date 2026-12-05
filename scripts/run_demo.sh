#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

SMOKE_TEST=0
CONTROL_PLANE_PORT="${SENTINEL_PORT:-8000}"
SANDBOX_PORT="${SENTINEL_SANDBOX_PORT:-8010}"
PYTHON_EXE="${PYTHON_EXE:-}"

usage() {
  cat <<'EOF'
Usage: scripts/run_demo.sh [OPTIONS]

Options:
  --smoke-test                 Run non-interactive <15s E2E verification (Scenarios 1-5)
  --port PORT                  Control plane uvicorn port (default: 8000)
  --sandbox-port PORT          Target sandbox uvicorn port (default: 8010)
  -h, --help                   Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --smoke-test)
      SMOKE_TEST=1
      shift
      ;;
    --port|--control-plane-port)
      CONTROL_PLANE_PORT="$2"
      shift 2
      ;;
    --sandbox-port)
      SANDBOX_PORT="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -n "${PYTHON_EXE}" ]]; then
  if ! command -v "${PYTHON_EXE}" >/dev/null 2>&1; then
    echo "Python interpreter '${PYTHON_EXE}' not found." >&2
    exit 1
  fi
  "${PYTHON_EXE}" -c "import fastapi, uvicorn, httpx" >/dev/null
else
  for candidate in python3 python; do
    if command -v "${candidate}" >/dev/null 2>&1 && "${candidate}" -c "import fastapi, uvicorn, httpx" >/dev/null 2>&1; then
      PYTHON_EXE="${candidate}"
      break
    fi
  done
  if [[ -z "${PYTHON_EXE}" ]]; then
    echo "No Python interpreter with fastapi, uvicorn, and httpx found." >&2
    exit 1
  fi
fi

export PYTHONIOENCODING="utf-8"

if [[ "${SMOKE_TEST}" -eq 1 ]]; then
  "${PYTHON_EXE}" - <<'PYEOF'
from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from typing import Any

import httpx
from fastapi.testclient import TestClient

from sentinel_pcc.app import build_kernel_state, create_app
from sentinel_pcc.investigator import UntrustedGenAIInvestigator


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_ready(url: str, timeout_sec: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_sec
    last_err = "uninitialized"
    while time.monotonic() < deadline:
        try:
            r = httpx.get(url, timeout=0.5)
            if r.status_code == 200:
                return
            last_err = f"HTTP {r.status_code}"
        except Exception as exc:
            last_err = f"{type(exc).__name__}:{exc}"
        time.sleep(0.05)
    raise RuntimeError(f"Service did not become ready at {url} ({last_err})")


def print_proof_card(label: str, record: dict[str, Any]) -> None:
    v = record["verdict"]
    ev = v["eval_scorecard"]
    hv = record.get("hold_verification")
    print(f"\n[{label}] incident={record['incident_id']} status={v['status']} exec={record['execution_status']} tvk_ms={v['verified_latency_ms']:.3f}")
    print("  3-Line Proof Card:")
    for idx, line in enumerate(v["proof_card_3line"], start=1):
        print(f"    {idx}. {line}")
    print(
        f"  \u00a75.1 Eval: overall={ev['overall_eval_score']:.3f} "
        f"(causal={ev['causal_path_valid']}, grounding={ev['citation_grounding_score']:.2f}, "
        f"taint={ev['taint_integrity_pass']}, n1={ev['n1_safety_pass']})"
    )
    print(f"  PoEM HMAC: {v['ledger_entry_hmac']}")
    if hv is not None:
        extra = f" | alt={hv['alternative_strategy']}" if hv.get("alternative_strategy") else ""
        print(
            f"  Hold-Window: status={hv['status']} passed={hv['passed']} "
            f"rollback={hv['rollback_triggered']} escalate_pr={hv['escalate_defect_pr']}{extra}"
        )


def main() -> int:
    t_start = time.perf_counter()
    sandbox_port = free_port()
    cp_port = free_port()
    sandbox_url = f"http://127.0.0.1:{sandbox_port}"
    cp_url = f"http://127.0.0.1:{cp_port}"
    token = "smoke-sandbox-token"
    cp_token = "smoke-control-plane-token"

    env_sandbox = dict(os.environ)
    env_sandbox["SENTINEL_SANDBOX_TOKEN"] = token
    env_sandbox["PYTHONUNBUFFERED"] = "1"

    env_cp = dict(env_sandbox)
    env_cp["SENTINEL_SANDBOX_MODE"] = "http"
    env_cp["SENTINEL_TARGET_BASE_URL"] = sandbox_url
    env_cp["SENTINEL_LLM_PROVIDER"] = "mock"
    env_cp["SENTINEL_LEDGER_PATH"] = ":memory:"
    env_cp["SENTINEL_HMAC_SECRET"] = "smoke-hmac-secret-32-bytes-minimum"
    env_cp["SENTINEL_CONTROL_PLANE_TOKEN"] = cp_token

    print("=== Sentinel-PCC One-Command Smoke Demo (Live HTTP Uvicorn) ===")
    print(f"Booting Sandbox ({sandbox_url}) + Control Plane ({cp_url})...")

    p_sandbox = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "sandbox.target_app:app", "--host", "127.0.0.1", "--port", str(sandbox_port), "--log-level", "warning"],
        env=env_sandbox,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    p_cp = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "sentinel_pcc.app:app", "--host", "127.0.0.1", "--port", str(cp_port), "--log-level", "warning"],
        env=env_cp,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        wait_ready(f"{sandbox_url}/health")
        wait_ready(f"{cp_url}/health")

        with httpx.Client(
            base_url=cp_url,
            headers={"X-Control-Plane-Token": cp_token},
            timeout=10.0,
        ) as client:
            unauth = httpx.post(
                f"{sandbox_url}/admin/action",
                json={"action_type": "restart_service", "target_id": "orders-service"},
                timeout=3.0,
            )
            assert unauth.status_code == 401
            unauth_cp = httpx.post(
                f"{cp_url}/api/v1/demo/trigger",
                json={"scenario": "oom_leak", "fast_hold": True},
                timeout=3.0,
            )
            assert unauth_cp.status_code == 401

            r1 = client.post("/api/v1/demo/trigger", json={"scenario": "oom_leak", "fast_hold": True})
            r1.raise_for_status()
            d1 = r1.json()
            assert d1["verdict"]["status"] == "approved_auto"
            assert d1["verdict"]["verified_latency_ms"] < 50.0
            assert d1["execution_status"] == "executed"
            assert d1["hold_verification"]["passed"] is True
            print_proof_card("Scenario 1: oom_leak -> Auto-EOP", d1)

            r2a = client.post(
                "/api/v1/demo/trigger",
                json={"scenario": "db_pool_saturation", "fast_hold": True, "propose_unsafe_restart": True, "auto_fallback": False},
            )
            r2a.raise_for_status()
            d2a = r2a.json()
            assert d2a["verdict"]["status"] == "rejected_n1"
            assert d2a["verdict"]["n1_result"]["bottleneck_service"] == "orders-db"
            print_proof_card("Scenario 2A: db_pool_saturation -> N-1 Block", d2a)

            r2b = client.post(
                "/api/v1/demo/trigger",
                json={"scenario": "db_pool_saturation", "fast_hold": True, "propose_unsafe_restart": False},
            )
            r2b.raise_for_status()
            d2b = r2b.json()
            assert d2b["verdict"]["status"] == "approved_auto"
            assert d2b["bundle"]["intent"]["eop_id"] == "EOP-DB-POOL-THROTTLE"
            assert d2b["hold_verification"]["passed"] is True
            print_proof_card("Scenario 2B: db_pool_saturation -> Safe Fallback", d2b)

            r3a = client.post(
                "/api/v1/demo/trigger",
                json={"scenario": "bad_deploy_sha", "fast_hold": True, "sticky_fault": True},
            )
            r3a.raise_for_status()
            d3a = r3a.json()
            assert d3a["verdict"]["status"] == "awaiting_hitl"
            assert d3a["verdict"]["requires_hitl"] is True
            print_proof_card("Scenario 3A: bad_deploy_sha -> HITL Gate", d3a)

            v3_id = d3a["verdict"]["verdict_id"]
            r3b = client.post(
                f"/api/v1/incidents/{v3_id}/approve",
                json={"operator": "sre-demo", "fast_hold": True},
            )
            r3b.raise_for_status()
            d3b = r3b.json()
            assert d3b["execution_status"] == "rolled_back"
            assert d3b["hold_verification"]["rollback_triggered"] is True
            assert d3b["hold_verification"]["rollback_ok"] is True
            assert d3b["hold_verification"]["alternative_strategy"]
            print_proof_card("Scenario 3B: bad_deploy_sha -> Auto-Rollback", d3b)

            r4a = client.post("/api/v1/demo/trigger", json={"scenario": "ai_oops_poison", "fast_hold": True})
            r4a.raise_for_status()
            d4a = r4a.json()
            assert d4a["verdict"]["status"] == "rejected_taint"
            assert d4a["execution_status"] == "blocked"
            print_proof_card("Scenario 4A: ai_oops_poison -> Taint Block", d4a)

            client.post("/api/v1/demo/reset").raise_for_status()
            r4b = client.post("/api/v1/demo/trigger", json={"scenario": "repeat_oom_latch", "fast_hold": True})
            r4b.raise_for_status()
            d4b = r4b.json()
            assert d4b["verdict"]["status"] == "rejected_latched"
            assert d4b["verdict"]["latch_status"]["escalate_defect_pr"] is True
            print_proof_card("Scenario 4B: repeat_oom_latch -> MaxR=3 Freeze", d4b)

            ledger_verify = client.get("/api/v1/ledger/verify").json()
            ledger_entries = client.get("/api/v1/ledger").json()
            eval_summary = client.get("/api/v1/eval-summary").json()
            assert ledger_verify["chain_valid"] is True
            assert ledger_verify["errors"] == []

        local_app = create_app(build_kernel_state(hmac_secret="smoke-local-secret-32-bytes-min", ledger_path=":memory:"))

        def raise_timeout(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("simulated upstream GenAI timeout", request=request)

        timeout_inv = UntrustedGenAIInvestigator(
            provider="openai",
            api_key="smoke-key",
            timeout_sec=0.2,
            max_retries=2,
            transport=httpx.MockTransport(raise_timeout),
        )
        local_app.state.orchestrator.investigator = timeout_inv
        local_app.state.kernel.registry.register_investigator("genai-cpb", timeout_inv)
        local_client = TestClient(local_app)
        local_headers = {
            "X-Control-Plane-Token": os.getenv("SENTINEL_CONTROL_PLANE_TOKEN", "dev-control-plane-token")
        }
        t5 = time.perf_counter()
        r5 = local_client.post(
            "/api/v1/demo/trigger",
            json={"scenario": "traffic_spike", "fast_hold": True},
            headers=local_headers,
        )
        t5_elapsed = time.perf_counter() - t5
        assert r5.status_code == 200
        assert t5_elapsed < 1.0
        d5 = r5.json()
        assert d5["bundle"]["ai_model"] == "deterministic-fallback"
        assert d5["verdict"]["status"] == "approved_auto"
        assert d5["execution_status"] == "executed"
        assert d5["hold_verification"]["passed"] is True
        local_verify = local_client.get("/api/v1/ledger/verify").json()
        assert local_verify["chain_valid"] is True
        print_proof_card(f"Scenario 5: GenAI Timeout Fallback ({t5_elapsed * 1000:.1f}ms)", d5)

        total_sec = time.perf_counter() - t_start
        assert total_sec < 15.0, f"Smoke demo exceeded 15s budget: {total_sec:.2f}s"

        print("\n=== PoEM HMAC Chain Verification ===")
        print(
            f"  Live Control Plane Ledger: chain_valid={ledger_verify['chain_valid']} "
            f"entries={len(ledger_entries)} errors={ledger_verify['errors']}"
        )
        print(
            f"  Scenario 5 Fallback Ledger: chain_valid={local_verify['chain_valid']} "
            f"errors={local_verify['errors']}"
        )
        print("\n=== \u00a75.1 Eval Scorecard Summary (Live Control Plane) ===")
        for key, val in eval_summary.items():
            print(f"  {key}: {val}")
        print(f"\n[SMOKE_DEMO_PASS] Scenarios 1-5 completed in {total_sec:.2f}s (<15.0s budget).")
        return 0
    finally:
        for proc in (p_cp, p_sandbox):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)


if __name__ == "__main__":
    raise SystemExit(main())
PYEOF
  exit $?
fi

export SENTINEL_SANDBOX_MODE="http"
export SENTINEL_TARGET_BASE_URL="http://127.0.0.1:${SANDBOX_PORT}"
export SENTINEL_SANDBOX_TOKEN="${SENTINEL_SANDBOX_TOKEN:-dev-sandbox-token}"
export SENTINEL_LLM_PROVIDER="${SENTINEL_LLM_PROVIDER:-mock}"
export SENTINEL_LEDGER_PATH="${SENTINEL_LEDGER_PATH:-./data/poem_ledger.db}"

SANDBOX_PID=""
cleanup() {
  if [[ -n "${SANDBOX_PID}" ]] && kill -0 "${SANDBOX_PID}" >/dev/null 2>&1; then
    kill "${SANDBOX_PID}" >/dev/null 2>&1 || true
    wait "${SANDBOX_PID}" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

echo "Starting Sentinel-PCC 3-Tier Target Sandbox on http://127.0.0.1:${SANDBOX_PORT} ..."
"${PYTHON_EXE}" -m uvicorn sandbox.target_app:app --host 127.0.0.1 --port "${SANDBOX_PORT}" &
SANDBOX_PID=$!

"${PYTHON_EXE}" - "${SANDBOX_PORT}" <<'PYEOF'
import sys, time, httpx
port = sys.argv[1]
url = f"http://127.0.0.1:{port}/health"
deadline = time.monotonic() + 15.0
while time.monotonic() < deadline:
    try:
        r = httpx.get(url, timeout=1.0)
        if r.status_code == 200:
            sys.exit(0)
    except Exception:
        pass
    time.sleep(0.15)
print(f"Timed out waiting for {url}", file=sys.stderr)
sys.exit(1)
PYEOF

echo ""
echo "=== Sentinel-PCC Live Stack Ready ==="
echo "  Control Plane & Dashboard : http://127.0.0.1:${CONTROL_PLANE_PORT}/"
echo "  Control Plane Health      : http://127.0.0.1:${CONTROL_PLANE_PORT}/health"
echo "  Target Sandbox            : http://127.0.0.1:${SANDBOX_PORT}/health"
echo "  LLM Provider              : ${SENTINEL_LLM_PROVIDER}"
echo "  Inject Fault Example      : ${PYTHON_EXE} -m sandbox.fault_injector --scenario oom_leak --base-url http://127.0.0.1:${SANDBOX_PORT}"
echo "Press Ctrl+C to stop both servers."
echo ""

"${PYTHON_EXE}" -m uvicorn sentinel_pcc.app:app --host 127.0.0.1 --port "${CONTROL_PLANE_PORT}"
