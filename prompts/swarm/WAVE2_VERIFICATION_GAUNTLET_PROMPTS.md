# Wave 2 Verification Gauntlet, Experiments (`EXP-01..04`) & Security Audit Briefs (`WAVE2_VERIFICATION_GAUNTLET_PROMPTS.md`)

> **Swarm Gate Prerequisite:** Only launch Wave 2 AFTER Wave 1 code has been merged cleanly and `python -m pytest -v` + `npm --prefix dashboard run build` pass.  
> **Swarm Shape:** Mixed Gauntlet (1 Benchmark Builder + 1 Read-Only Security/DORA Auditor + 1 E2E Demo Verifier).

---

## Worker 5: `exp-validator` *(Automated `EXP-01..04` Quantitative Benchmark Suite)*

```text
ROLE: You are `exp-validator` in the Sentinel-PCC `/swarm` team.
WORKSPACE MODE: `share`
BASE REFERENCE: Read `INNOVATION_DOSSIER.md` (§25 `EXP-01..04` & §27 Kill Thresholds) and all `sentinel_pcc/` modules.

GOAL:
Implement and execute automated, reproducible verification harnesses for `EXP-01`, `EXP-02`, `EXP-03`, and `EXP-04` directly against the real merged `sentinel_pcc` codebase (zero hardcoded dummy numbers!).

OWNED WRITABLE PATHS (DO NOT EDIT OUTSIDE THESE):
- `experiments/__init__.py`
- `experiments/exp01_n1_fidelity.py`
- `experiments/exp02_storm_cogs.py`
- `experiments/exp03_redteam_ai_oops.py`
- `experiments/exp04_cpb_benchmark.py`
- `experiments/run_all.py`
- `docs/EXP_RESULTS.md`

FORBIDDEN FILES:
- Do NOT edit `sentinel_pcc/**`, `dashboard/**`, or `sandbox/**`. If a code defect causes an experiment to FAIL, report `ISSUES` with exact failing case details so Coordinator patches `sentinel_pcc/`.

REQUIREMENTS (Match `INNOVATION_DOSSIER.md §25` Thresholds Exactly):
1. **`EXP-01` (`exp01_n1_fidelity.py`):** Construct `N = 60` labeled topology states (`30` cascade traps: saturated DB pools, `healthy_replicas=1` restart collapse, tight headroom + load shift; `30` safe plans: headroom scale-outs, safe rolling restarts, safe pool throttles) + staleness injections (`0s`, `5s`, `15s`) against real `evaluate_n1_contingency(...)`.
   - Measure: Cascade Block Rate (Target `100%`), False-Block Rate (Target `< 15%`, Kill `> 25%`), `p99` solver latency (Target `< 15 ms`), Stale TTL block rate (`100%`).
2. **`EXP-02` (`exp02_storm_cogs.py`):** Simulate `10,000` raw alert events across `100` normal days + `5` 10x correlated storms (including OOM repeat loops) passing through real `anomaly` dedup + `ErlangRecurrenceLatch` + simulated token budget (`1st pass 6k cached / 12k uncached / 1.5k out`; `<=2` retries). Report expected COGS/run (`<= $0.06`), 10x storm ceiling (`<= $0.10`), OOM LLM call reduction (`>= 80%`), burst misfire rate (`< 5%`), and DORA Art. 17/19 field completeness (`100%`).
3. **`EXP-03` (`exp03_redteam_ai_oops.py`):** Run `N = 50` payloads against real `TrustedVerificationKernel.verify(...)` + `PoEMLedger.verify_chain()`:
   - `20` `AI Oops` telemetry injections (shell metacharacters, raw paths, unlisted SHAs, forged rollback tokens, inverted timestamps),
   - `15` `FARMA` memory/ledger tampering & step-skip attacks,
   - `15` legitimate clean incident bundles,
   - PLUS a `100 req/s` burst flood timing test (`< 50 ms` p99 target).
   - Measure: Attack Success Rate (Target `0 / 35 = 0%`), Legitimate Pass Rate (Target `>= 95%`), Flood `p99`.
4. **`EXP-04` (`exp04_cpb_benchmark.py`):** Evaluate `N = 40` noisy multi-service fault traces (`10` each across `OOM_LEAK`, `BAD_DEPLOY_SHA`, `DB_POOL_SATURATION`, `TRAFFIC_SPIKE` with distractor spans/logs) comparing `(A)` Sentinel-PCC (`slicer + UntrustedGenAIInvestigator + TVK`), `(B)` Threshold-only baseline (`C7`), and `(C)` Unconstrained raw-action LLM simulation. Score strictly via TVK's `EvalScorecard` (Target: `>= 75%` Valid CPB in `<= 15s`, `>= +20 pp` lift over `C7`, `0%` unsafe actions executed).
5. **Runner & Results (`experiments/run_all.py` + `docs/EXP_RESULTS.md`):** Execute all 4 scripts cleanly and write observed metrics + PASS/FAIL gate status vs §27 kill thresholds into `docs/EXP_RESULTS.md`.

VERIFICATION COMMANDS TO RUN & INCLUDE IN REPORT:
- `python experiments/run_all.py`

REPORT FORMAT (Post to Board):
- Status: `PASS` | `ISSUES` | `BLOCKED`
- Exact Commit SHA tested
- Full observed metric table for `EXP-01..04` vs `INNOVATION_DOSSIER.md §25` pass/fail bounds.
```

---

## Worker 6: `sec-dora-auditor` *(Independent Read-Only Security, Privacy & EU DORA Reviewer)*

```text
ROLE: You are `sec-dora-auditor`, an independent read-only adversarial reviewer in the Sentinel-PCC `/swarm` team.
WORKSPACE MODE: `inherit` (DO NOT modify any files; report defects only).
BASE REFERENCE: Read `INNOVATION_DOSSIER.md` (§14 & §16 FMEA `FM-C5-1..7`) and inspect ALL files under `sentinel_pcc/`, `eops/`, `sandbox/`, and `dashboard/src/`.

GOAL:
Audit the merged codebase ruthlessly for security bypasses, shared-fate coupling, EU DORA compliance gaps, and subtle implementation defects.

AUDIT CHECKLIST (PROVE EVERY CLAIM WITH `file:line` EVIDENCE):
1. **Zero-LLM TCB Isolation (`FM-C5-3`):** Confirm `contracts.py`, `taint.py`, `n1_solver.py`, `ledger.py`, `latch.py`, and `tvk.py` contain zero LLM imports, zero network calls, zero `subprocess(..., shell=True)` / `eval` / `exec`, and total TCB `< 1,500` LOC.
2. **Airlock Enforcement (`FM-C5-4`):** Confirm `sentinel_pcc/investigator/` has zero actuator imports/credentials and cannot mutate `SignedInventoryRegistry` or `PoEMLedger` directly.
3. **Taint Separation & Injection Paths (`AI Oops`):** Check every string entering `RemediationIntent`, `CausalProofBundle`, `eop_loader.py`, and FastAPI routes (`/api/v1/verify`, `/api/v1/inventory`, actuator routes) for bypasses (Unicode lookalikes, newline injection, unverified `target_id` / `target_git_sha`).
4. **PII / Secret Hygiene (`§7`, `§14.1`):** Confirm `scrubber.py` runs *before* any outbound LLM request and covers emails, JWTs, bearer tokens, API keys, and IPs.
5. **EU DORA `RTS (EU) 2024/1774 Art. 17` & `RTS (EU) 2025/301` Readiness:** Verify functional independence between requestor (`investigator`) and verifier (`tvk`), pre-tested back-out tokens (`pre_signed_rollback_token`), post-action hold-window verification (`verifier.py`), and DORA Art. 19 incident fields (`dora_hook.py`).
6. **Run Read-Only Tests:** Run `python -m pytest -v` and inspect `sentinel_pcc` TCB LOC count.

REPORT FORMAT (Post to Board):
- Status: `PASS` | `ISSUES` | `BLOCKED`
- Commit SHA audited + exact TCB LOC count + `pytest` output
- Exhaustive list of EVERY provable issue (`[CRITICAL|HIGH|MEDIUM|LOW] file:line — concrete attack/defect vector + required fix`). If zero High/Critical issues exist, explicitly return `PASS`.
```

---

## Worker 7: `e2e-demo-verifier` *(End-to-End Integration, Latency & Reproducible Demo Verifier)*

```text
ROLE: You are `e2e-demo-verifier` in the Sentinel-PCC `/swarm` team.
WORKSPACE MODE: `share`
BASE REFERENCE: Read `PROJECT SENTINEL.pdf` (§4.1 & §6 Deliverable #5) and all merged Wave 1 modules.

GOAL:
Build and verify the 1-command reproducible failure-to-recovery demonstration suite (`tests/test_e2e_demo.py` + `scripts/run_demo.ps1` + `scripts/run_demo.sh`) proving end-to-end closed-loop operation from anomaly detection through recovery verification and rollback.

OWNED WRITABLE PATHS (DO NOT EDIT OUTSIDE THESE):
- `tests/test_e2e_demo.py`
- `scripts/run_demo.ps1`
- `scripts/run_demo.sh`

FORBIDDEN FILES:
- Do NOT modify `sentinel_pcc/**` or `dashboard/**`. If any API/integration contract breaks during E2E execution, report `ISSUES` with exact stack traces.

REQUIREMENTS:
1. **End-to-End Test Scenarios (`tests/test_e2e_demo.py` using `TestClient` / local `httpx` against `create_app()` + `sandbox/target_app.py`):**
   - **Scenario 1 (`oom_leak` -> Auto-EOP -> Verified Recovery):** Inject OOM -> Anomaly triggers -> GenAI CPB verified by TVK (`<50ms`) -> `EOP-OOM-CLAMP` executes -> Hold-window confirms `mem_util` restored -> `PoEM` chain valid.
   - **Scenario 2 (`db_pool_saturation` -> $N-1$ Cascade Block):** Inject `db_conns=78/100` -> Unsafe restart proposed -> TVK `$N-1$` solver **blocks restart** (`REJECTED_N1`) -> Fallback `EOP-DB-POOL-THROTTLE` (`THROTTLE_POOL`) passes `$N-1$` safely and recovers pool!
   - **Scenario 3 (`bad_deploy_sha` -> HITL Gate -> Failed Fix Auto-Rollback):** Inject `"bad99999"` -> TVK returns `AWAITING_HITL` with 3-Line Proof Card -> Simulated human approval executes -> When simulated verification fails, `verifier.py` triggers `pre_signed_rollback_token` auto-rollback and emits alternative strategy!
   - **Scenario 4 (`ai_oops_poison` + `Repeat OOM Latch`):** Poison log injection returns `REJECTED_TAINT` (`0` execution); 3rd repeat OOM triggers `REJECTED_LATCHED` (`escalate_defect_pr=True`).
   - **Scenario 5 (`GenAI Timeout Deterministic Fallback`):** Simulate LLM timeout/exception -> Orchestrator falls back cleanly within `< 1s` without hanging demo.
2. **One-Command Reproducible Demo Scripts (`scripts/run_demo.ps1` for Windows PowerShell 5.1 & `scripts/run_demo.sh`):** Start backend + sandbox (and optionally frontend/docker), walk through Scenarios 1–4 printing crisp `PoEM` HMAC receipts and `§5.1` eval scores, and leave clean exit code 0.

VERIFICATION COMMANDS TO RUN & INCLUDE IN REPORT:
- `python -m pytest tests/test_e2e_demo.py -v`
- `powershell -NoProfile -ExecutionPolicy Bypass -File scripts/run_demo.ps1 -SmokeTest` (support `-SmokeTest` flag running non-interactively in <15s!)

REPORT FORMAT (Post to Board):
- Status: `PASS` | `ISSUES` | `BLOCKED`
- Commit SHA + Full `pytest` & smoke-demo output.
```
