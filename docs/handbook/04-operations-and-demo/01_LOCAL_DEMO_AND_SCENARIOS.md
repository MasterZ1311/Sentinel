# Local Quickstart, Demo Scenarios & Test Verification

> **Primary References:** [`docs/DEMO_WALKTHROUGH.md`](../../DEMO_WALKTHROUGH.md) · [`scripts/run_demo.ps1`](../../../scripts/run_demo.ps1) · [`scripts/run_demo.sh`](../../../scripts/run_demo.sh)

---

## 1. Prerequisites & Automated Test Suite

- **Runtime:** Python `>= 3.11` (`3.11.9` verified locally) with `pyproject.toml` dependencies installed (`fastapi`, `uvicorn`, `httpx`, `pydantic`, `pyyaml`, `pytest`; `prometheus-client` optional with built-in parser fallback).
- **Pre-built UI Bundle:** [`dashboard/dist/index.html`](../../../dashboard/dist/index.html) is served at `/` by [`sentinel_pcc/ui_routes.py`](../../../sentinel_pcc/ui_routes.py). Rebuild after any `dashboard/src/` edit via `npm --prefix dashboard run build`.

```powershell
# Run full unit, integration, security & E2E test suite (expects 124 passed)
python -m pytest -q

# Run full quantitative benchmark gauntlet (EXP-01..04)
python experiments/run_all.py
```

---

## 2. Option A — `< 7s` Reproducible Smoke Demo (`mock` Offline Mode)

Boots live `uvicorn` servers for both `sandbox.target_app:app` and `sentinel_pcc.app:app`, checks unauthenticated `401`, executes Scenarios `1–5` (including Scenario 5 `ReadTimeout` deterministic fallback), and verifies `PoEM` chain + Section `5.1` `EvalScorecard`:

- **Windows PowerShell 5.1:**
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts/run_demo.ps1 -SmokeTest
  ```
- **Linux / macOS / Git Bash:**
  ```bash
  bash scripts/run_demo.sh --smoke-test
  ```

---

## 3. Option B — Interactive Two-Process Local Stack

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/run_demo.ps1
```
- **Dashboard & Control Plane API:** `http://127.0.0.1:8000/` (default `sandbox` token: `dev-control-plane-token`)
- **Out-of-Band Target Sandbox:** `http://127.0.0.1:8010/health`

---

## 4. What Each Demo Scenario Proves (`Scenarios 1–5`)

| Scenario ID | Fault / Attack Injected | Expected TVK Verdict | End-State & Key Proof Point |
| :--- | :--- | :--- | :--- |
| **`oom_leak`** | `orders-service.mem_util = 0.90` | `APPROVED_AUTO` (`Eval=1.0`, `<50ms`) | Executes `EOP-OOM-CLAMP` (`restart_service`), hold guard confirms `recovered` (`mem_util` drops to `0.42`). |
| **`db_pool_saturation`** *(Phase A)* | `propose_unsafe_restart: true` while `orders-db` is `78/100` | **`REJECTED_N1`** (`orders-db` bottleneck) | Blocks blind restart (`0` DB cascade executions); DB connections untouched. |
| **`db_pool_saturation`** *(Phase B)* | `propose_unsafe_restart: false` | `APPROVED_AUTO` (`EOP-DB-POOL-THROTTLE`) | Executes `throttle_pool`, lowering `orders-db` connections to `<= 60`. |
| **`bad_deploy_sha`** | `bad99999` + `sticky_fault: true` | **`AWAITING_HITL`** (`3-Line Proof Card`) | Pauses until operator calls `/approve`; sticky fault triggers `hold_verification` **auto-rollback** + `SCALE_REPLICAS` fallback suggestion. |
| **`ai_oops_poison`** | `POISON_ALERT_STRING` hijack toward `orders-db` + `rm -rf` | **`REJECTED_TAINT`** (`taint_integrity_pass: false`) | Quarantines poisoned bundle with `0` actuator invocations. |
| **`repeat_oom_latch`** | 3 consecutive OOM restarts on unchanged `git_sha` (`a1b2c3d4`) | **`REJECTED_LATCHED`** (`MaxR=3 / 300s`) | Locks restart thrashing and sets `escalate_defect_pr: true`. |

*(CLI alternative to inject faults directly into `:8010`: `python -m sandbox.fault_injector --scenario oom_leak --base-url http://127.0.0.1:8010`.)*
