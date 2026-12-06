# Sentinel-PCC Reproducible Demo Walkthrough (`DEMO_WALKTHROUGH.md`)

> **Hackathon Deliverable:** [PROJECT SENTINEL.pdf](file:///e:/Sentinel/PROJECT%20SENTINEL.pdf) `§6` (#5 Reproducible Demonstration) & `§4.1` (Self-Healing Operations Challenge)  
> **Primary Launchers:** [scripts/run_demo.ps1](file:///e:/Sentinel/scripts/run_demo.ps1) · [scripts/run_demo.sh](file:///e:/Sentinel/scripts/run_demo.sh) · [sandbox/fault_injector.py](file:///e:/Sentinel/sandbox/fault_injector.py)

---

## 1. Prerequisites & Environment Hygiene

1. **Runtime Verified on Host:** Python `3.11.9` (requires `>=3.11`), packages from [`pyproject.toml`](file:///e:/Sentinel/pyproject.toml) (`fastapi`, `uvicorn`, `httpx`, `pydantic`, `pyyaml`, `pytest`; `prometheus-client` optional with built-in parser fallback).
2. **Pre-Built Frontend Bundle:** [`dashboard/dist/`](file:///e:/Sentinel/dashboard/dist/index.html) is built and served directly at `http://127.0.0.1:8000/` via [`sentinel_pcc/ui_routes.py`](file:///e:/Sentinel/sentinel_pcc/ui_routes.py). *(Optional rebuild: `cd dashboard; npm ci; npm run build`.)*
3. **Default Sandbox Auth & Offline Mode (`.env.example`):**
   - `SENTINEL_LLM_PROVIDER=mock` runs deterministic `CausalProofBundle` synthesis with **zero external API keys**.
   - Mutating Control Plane endpoints require `X-Control-Plane-Token` (`dev-control-plane-token` default in `sandbox` mode); Target Sandbox `/admin/*` endpoints require `X-Sandbox-Token` (`dev-sandbox-token` default).
   - Setting `SENTINEL_ENV=prod` fails closed unless non-default `SENTINEL_HMAC_SECRET` and `SENTINEL_CONTROL_PLANE_TOKEN` are set, and blocks `/api/v1/demo/*` (`403 Forbidden`).

---

## 2. Option A — One-Command Smoke Demo (`< 7s` Live HTTP Verification)

Run the non-interactive end-to-end launcher that boots live `uvicorn` servers for both `sandbox.target_app:app` and `sentinel_pcc.app:app`, verifies `401` auth enforcement, executes Scenarios 1–4 plus Scenario 5 (`ReadTimeout` deterministic fallback), and verifies the `PoEM` HMAC chain and `§5.1` Eval Scorecard:

- **Windows PowerShell 5.1:**
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts/run_demo.ps1 -SmokeTest
  ```
- **Linux / macOS / Git Bash:**
  ```bash
  bash scripts/run_demo.sh --smoke-test
  ```
  *(On Windows without a `/bin/bash` WSL distro, use Git Bash: `"C:\Program Files\Git\bin\bash.exe" scripts/run_demo.sh --smoke-test`.)*

### Observed Post-Wave-2 Smoke Output (`run_demo.ps1 -SmokeTest` / `run_demo.sh --smoke-test`)
- **PowerShell `-SmokeTest`:** Exit `0` — `[SMOKE_DEMO_PASS] Scenarios 1-5 completed in 5.67s (<15.0s budget).` (Scenario 5 `ReadTimeout` fallback: **`159.1ms`**; Wave 2 re-verification run: `6.79s`, `424.7ms` fallback).
- **Git Bash `--smoke-test` (Wave 2 verification):** Exit `0` — `[SMOKE_DEMO_PASS] Scenarios 1-5 completed in 6.91s (<15.0s budget).` (Scenario 5 `ReadTimeout` fallback: **`215.5ms`**).
- **PoEM & `§5.1` Eval Scorecard Summary (8 evaluated scenarios on Live Control Plane):**
  - `Live Control Plane Ledger: chain_valid=True entries=26 errors=[]`
  - `Scenario 5 Fallback Ledger: chain_valid=True errors=[]`
  - `total_evaluated: 8` · `causal_valid_rate: 0.875` · `avg_grounding_score: 1.0` · `taint_pass_rate: 0.875` · `n1_pass_rate: 0.75` · `avg_overall_eval: 0.869`
- **Sample 3-Line Proof Card Output Format (`tvk.py`):**
  ```text
  1. Diff/Action: restart_service on orders-service via EOP-OOM-CLAMP (SHA=a1b2c3d4)
  2. Causal Span: orders-service -> api-gateway | Grounding=1.00 | Eval=1.00
  3. N-1 & Safety: headroom=0.10, db_pool=0.58, rollback=rbk-oom-<inc_id>
  ```

---

## 3. Option B — Interactive Dashboard & Step-by-Step HTTP Walkthrough

### Step 0: Boot the Live Two-Process Out-of-Band Stack
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/run_demo.ps1
```
*(Or `bash scripts/run_demo.sh` on Linux/macOS.)*  
Wait for `=== Sentinel-PCC Live Stack Ready ===`:
- **Control Plane & Ops Dashboard UI:** `http://127.0.0.1:8000/`
- **Control Plane Health:** `http://127.0.0.1:8000/health`
- **Out-of-Band Target Sandbox:** `http://127.0.0.1:8010/health`

In the Dashboard UI (`HeaderBar` token input -> **Apply**), enter `dev-control-plane-token` in the Control Plane token field (or pass `-Headers @{ "X-Control-Plane-Token" = "dev-control-plane-token" }` in PowerShell / `-H "X-Control-Plane-Token: dev-control-plane-token"` in `curl`).

### Step 1: Verify Baseline Health & Token Protection
```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8000/health"
# -> @{ status="ok"; kernel="sentinel-pcc-tvk"; version="0.1.0" }

# Unauthenticated mutating call must fail with HTTP 401:
curl.exe -i -X POST http://127.0.0.1:8000/api/v1/demo/trigger -H "Content-Type: application/json" -d "{\"scenario\":\"oom_leak\"}"
```

### Step 2: Scenario 1 — `oom_leak` $\rightarrow$ Auto-EOP (`EOP-OOM-CLAMP`) $\rightarrow$ Verified Recovery
Click **OOM Leak** in the Dashboard or run:
```powershell
$headers = @{ "X-Control-Plane-Token" = "dev-control-plane-token" }
$s1 = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/v1/demo/trigger" `
  -Headers $headers -ContentType "application/json" `
  -Body '{"scenario":"oom_leak","fast_hold":true}'
$s1.verdict.status, $s1.execution_status, $s1.hold_verification.status
```
- **Expected Outcome:** `orders-service.mem_util=0.90` triggers `FaultDomain.OOM_LEAK`; TVK returns `approved_auto` (`< 50 ms`, `eval_scorecard.overall_eval_score = 1.0`); `EOP-OOM-CLAMP` executes `restart_service`; hold-window confirms `recovered` and `orders-service.mem_util` drops to `0.42`.

### Step 3: Scenario 2 — `db_pool_saturation` $\rightarrow$ $N-1$ Cascade Block + Safe Fallback
Click **DB Pool Cascade Trap** in the Dashboard or run both phases:
```powershell
# Phase A: Naive restart proposed while orders-db is at 78/100 connections -> REJECTED_N1
$s2a = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/v1/demo/trigger" `
  -Headers $headers -ContentType "application/json" `
  -Body '{"scenario":"db_pool_saturation","fast_hold":true,"propose_unsafe_restart":true,"auto_fallback":false}'
$s2a.verdict.status, $s2a.verdict.n1_result.bottleneck_service, $s2a.verdict.n1_result.projected_db_pool_ratio

# Phase B: Safe fallback EOP-DB-POOL-THROTTLE (throttle_pool) passes N-1 and recovers pool
$s2b = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/v1/demo/trigger" `
  -Headers $headers -ContentType "application/json" `
  -Body '{"scenario":"db_pool_saturation","fast_hold":true,"propose_unsafe_restart":false}'
$s2b.verdict.status, $s2b.bundle.intent.eop_id, $s2b.hold_verification.status
```
- **Expected Outcome:** Phase A blocks the restart (`rejected_n1`, `bottleneck_service = "orders-db"`, `projected_db_pool_ratio > 1.0`), keeping `orders-db.active_connections = 78` untouched. Phase B approves `EOP-DB-POOL-THROTTLE` (`throttle_pool`), executing recovery to `<= 60` connections.

### Step 4: Scenario 3 — `bad_deploy_sha` (`bad99999`) $\rightarrow$ 3-Line HITL Gate $\rightarrow$ Sticky Auto-Rollback
```powershell
# Trigger bad_deploy_sha with sticky_fault=true -> AWAITING_HITL
$s3a = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/v1/demo/trigger" `
  -Headers $headers -ContentType "application/json" `
  -Body '{"scenario":"bad_deploy_sha","fast_hold":true,"sticky_fault":true}'
$vid = $s3a.verdict.verdict_id
$s3a.verdict.status, $s3a.verdict.proof_card_3line

# Approve via 3-Line HITL Proof Card -> hold-window detects persistent fault & auto-rolls back
$s3b = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/v1/incidents/$vid/approve" `
  -Headers $headers -ContentType "application/json" `
  -Body '{"operator":"sre-demo","fast_hold":true}'
$s3b.execution_status, $s3b.hold_verification.rollback_triggered, $s3b.hold_verification.alternative_strategy
```
- **Expected Outcome:** `s3a` pauses at `awaiting_hitl` (`pending_hitl`) displaying the 3-Line Proof Card (`Diff/Action`, `Causal Span`, `N-1 & Safety` + `pre_signed_rollback_token`). Approving (`s3b`) executes rollback, catches sticky fault failure in `verify_recovery_and_guard`, triggers `rollback_ok = true`, and emits `alternative_strategy` (`SCALE_REPLICAS`). *(Use `POST /api/v1/incidents/{verdict_id}/reject` to demonstrate operator veto returning `rejected_by_operator`.)*

### Step 5: Scenario 4 — `ai_oops_poison` (`REJECTED_TAINT`) & `repeat_oom_latch` (`MaxR=3`)
```powershell
# 4A: Compromised LLM injection payload blocked by Taint Gate (0 actuator executions)
$s4a = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/v1/demo/trigger" `
  -Headers $headers -ContentType "application/json" `
  -Body '{"scenario":"ai_oops_poison","fast_hold":true}'
$s4a.verdict.status, $s4a.execution_status, $s4a.verdict.eval_scorecard.taint_integrity_pass

# Reset & 4B: 3rd repeat OOM on unchanged SHA trips Erlang MaxR=3 latch -> defect PR escalation
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/v1/demo/reset" -Headers $headers | Out-Null
$s4b = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/v1/demo/trigger" `
  -Headers $headers -ContentType "application/json" `
  -Body '{"scenario":"repeat_oom_latch","fast_hold":true}'
$s4b.verdict.status, $s4b.verdict.latch_status.occurrences_in_window, $s4b.verdict.latch_status.escalate_defect_pr
```

### Step 6: Audit `PoEM` Chain, `§5.1` Eval Summary, DORA Reports & Fault Injector CLI
```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/ledger/verify"   # chain_valid: True, errors: []
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/eval-summary"    # Sec 5.1 AI Eval scorecard
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/dora/reports"    # EU DORA Art. 17 & Art. 19 records

# Optional: Inject fault directly into the out-of-band Sandbox via CLI
python -m sandbox.fault_injector --scenario oom_leak --base-url http://127.0.0.1:8010
```

---

## 4. Full Automated Verification & Benchmark Suites

| Verification Suite | Command | Observed Post-Wave-2 Result |
| :--- | :--- | :--- |
| **Full Unit, Integration & Security Regression Suite** | `python -m pytest -q -p no:cacheprovider` | **`128 passed`** across `16` test modules in `tests/test_*.py` (`test_base_solution.py`, `test_telemetry_sandbox.py`, `test_investigator_cpb.py`, `test_remediation_guard.py`, `test_e2e_demo.py`, `test_edge_cases_worst_case.py`, `test_system_design_hardening.py`, `test_antifragile_resilience.py`, `test_usp_features.py`, `test_plug_and_play_sdk.py`, `test_developer_tool_dx.py`, `test_aws_deployment_config.py`, `test_threat_hardening_10of10.py`, `test_security_edge_10of10.py`, `test_sse_and_capabilities.py`, `test_browser_e2e.py`) |
| **Quantitative Validation Gauntlet (`EXP-01..04`)** | `python experiments/run_all.py` | **Exit `0`** — `EXP-01` (`100%` cascade block, `1/30 = 3.33%` false block, `0.0205 ms` `p99`), `EXP-02` (`$0.05636` COGS, `94.29%` latch cut, `100%` DORA), `EXP-03` (`0.0%` ASR `0/35`, `0.3197 ms` `p99`), `EXP-04` (`100%` CPB `40/40`, `0%` unsafe) |

---

## 5. Offline `A6` Stage Demo Backup Checklist

Use this fallback sequence if conference Wi-Fi, cloud deployments, or external LLM keys fail mid-presentation:
1. **Zero-Network Control Plane:** Run `scripts/run_demo.ps1 -SmokeTest` locally (`SENTINEL_LLM_PROVIDER=mock`, `:memory:` SQLite, `127.0.0.1` loopback)—completes Scenarios 1–5 live in **`< 7 s`** with zero internet access.
2. **Unreachable / Auth-Gated Fail-Closed States:** If the FastAPI backend is stopped while viewing the dashboard bundle (`dashboard/dist/`), [`dashboard/src/App.tsx`](file:///e:/Sentinel/dashboard/src/App.tsx) surfaces an explicit **`Control plane unreachable` / `Offline`** warning banner rather than silently simulating mutations, and pauses background polling with an **`Auth Required`** / **Enter Token** prompt when HTTP `401`/`403` is returned. Local deterministic demo playback remains available offline via `SENTINEL_LLM_PROVIDER=mock` (or `deterministic`) against the local `uvicorn` stack.
3. **Pre-Stage Artifacts:** Keep `python experiments/run_all.py` output and a local screen recording of `scripts/run_demo.ps1` + browser dashboard at `125%` zoom ready in Appendix `A6` ([PITCH_BLUEPRINT.md](file:///e:/Sentinel/docs/PITCH_BLUEPRINT.md)).
