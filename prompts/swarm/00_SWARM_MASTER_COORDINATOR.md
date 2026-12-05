# Master `/swarm` Coordinator Runbook & Launch Prompt (`00_SWARM_MASTER_COORDINATOR.md`)

**Target Repo:** `e:\Project Sentinel` (Layer 0 Base Solution verified in `sentinel_pcc/`)  
**Sources Grounded:** [PROJECT SENTINEL.pdf](file:///e:/Project%20Sentinel/PROJECT%20SENTINEL.pdf) · [INNOVATION_DOSSIER.md](file:///e:/Project%20Sentinel/INNOVATION_DOSSIER.md) · [BASE_SOLUTION.md](file:///e:/Project%20Sentinel/docs/BASE_SOLUTION.md) · [STACK.md](file:///e:/Project%20Sentinel/docs/STACK.md) · [STACK_ON_ROADMAP.md](file:///e:/Project%20Sentinel/docs/STACK_ON_ROADMAP.md)  

---

## Step 0: Pre-Flight Repository Setup *(Run Once Before Invoking `/swarm`)*

`workspace: "share"` and `workspace: "branch"` isolate workers using Git working copies. Run these commands in `e:\Project Sentinel` before launching `/swarm`:

```powershell
cd "e:\Project Sentinel"
python -m pytest tests/test_base_solution.py -v
git init
git add .
git commit -m "chore: freeze Sentinel-PCC Layer 0 Base Solution, Stack Docs, and Swarm Prompts"
git rev-parse HEAD
```

Record the output `HEAD` SHA (`<BASE_SHA>`) so every worker brief locks cleanly to a known verified baseline.

---

## Step 1: Copy-Paste Coordinator Prompt (Invoke `/swarm` With This Prompt)

> Paste the block below into a `/swarm` prompt in Antigravity (or any `swarm`-skill compatible orchestrator):

```text
/swarm Coordinate a multi-wave engineering swarm to build and verify the complete TRIVORA 2026: Project Sentinel platform ("Sentinel-PCC") stacked strictly onto the existing Layer 0 Base Solution in `e:\Project Sentinel`.

### Phase A: Frame
1. **Done Predicate:** All Layers 1-5 stacked cleanly onto `sentinel_pcc/` without breaking frozen `sentinel_pcc/contracts.py` or core TVK invariants (`contracts.py`, `taint.py`, `n1_solver.py`, `ledger.py`, `latch.py`, `tvk.py` remain zero-LLM and <1,500 total LOC); full `pytest` + frontend `npm run build` pass; `EXP-01..04` quantitative benchmarks executed with actual observed metrics; EU DORA & `AI Oops`/`FARMA` security audit returns PASS; 1-command reproducible demo (`DB pool spike`, `Bad SHA rollback`, `OOM loop`, `AI Oops poison injection`) and cloud deployment proof (`§5.2`) verified.
2. **Shape & Execution Waves:** Partitioned non-colliding slice coverage across 3 sequential waves (parallel fan-out inside each wave). Never spawn Wave 2 until Wave 1 lands and passes `pytest`; never spawn Wave 3 until Wave 2 passes without unresolved Critical/High defects.
3. **Swarm Setup:**
   - Call `swarm` `title`: `"TRIVORA 2026: Sentinel-PCC Build & Verification"`
   - Use `workspace: "share"` for all file-writing workers (`telemetry-sandbox`, `genai-cpb`, `eop-remediation`, `ops-dashboard`, `exp-validator`, `e2e-demo-verifier`, `cloud-deployer`, `submission-pack`).
   - Use `workspace: "inherit"` for read-only verifier (`sec-dora-auditor`).
   - Leave worker `model` unset unless explicitly overridden so workers inherit the parent model.
   - Read exact standalone worker briefs from:
     - Wave 1: `prompts/swarm/WAVE1_STACK_ON_BUILD_PROMPTS.md`
     - Wave 2: `prompts/swarm/WAVE2_VERIFICATION_GAUNTLET_PROMPTS.md`
     - Wave 3: `prompts/swarm/WAVE3_CLOUD_DOCS_PITCH_PROMPTS.md`

### Phase B: Fan Out & Land Order

#### Wave 1 — Parallel Stack-On Feature Build (4 Workers in Parallel)
Spawn simultaneously (`workspace: "share"`):
1. `telemetry-sandbox` (owns `sentinel_pcc/telemetry/**`, `sandbox/**`, `tests/test_telemetry_sandbox.py`)
2. `genai-cpb` (owns `sentinel_pcc/investigator/**`, `tests/test_investigator_cpb.py`)
3. `eop-remediation` (owns `sentinel_pcc/remediation/**`, `eops/**`, `tests/test_remediation_guard.py`)
4. `ops-dashboard` (owns `dashboard/**`, `sentinel_pcc/ui_routes.py`)

**Wave 1 Coordinator Landing & Integration Gate:**
- Inspect each worker's board report (`PASS | ISSUES | BLOCKED`) and diffs.
- Land each worker's owned files cleanly into the coordinator workspace (keep frozen Layer 0 contracts intact!).
- Add a single clean integration wiring module (`sentinel_pcc/wiring.py` + thin router hook in `sentinel_pcc/app.py`) registering Wave 1 plugins into `ExtensionRegistry` (`build_default_registry`) and mounting `ui_routes`.
- Verify: `python -m pytest -v` AND `npm --prefix dashboard run build` both exit 0. Kill finished Wave 1 workers ONLY after their edits are landed and verified.

#### Wave 2 — Experimental Benchmarks, Adversarial Security Audit & E2E Demo (3 Workers in Parallel)
Spawn simultaneously after Wave 1 gate passes:
1. `exp-validator` (`workspace: "share"`, owns `experiments/**`, `docs/EXP_RESULTS.md`) — Runs `EXP-01..04` directly against `sentinel_pcc/` and reports real observed pass/fail numbers.
2. `sec-dora-auditor` (`workspace: "inherit"`, read-only) — Audits taint separation, PoEM HMAC continuity, PII scrubbing, least-privilege actuator boundaries, and EU DORA RTS 2024/1774 Art. 17 & Art. 19 data readiness.
3. `e2e-demo-verifier` (`workspace: "share"`, owns `tests/test_e2e_demo.py`, `scripts/run_demo.ps1`, `scripts/run_demo.sh`) — Runs live end-to-end walkthrough of all 4 failure scenarios + TVK latency check.

**Wave 2 Gate Rule:**
- If `exp-validator` reports `EXP-01` cascade escape (`False Pass > 0%`) or `EXP-03` injection bypass (`ASR > 0%`), OR `sec-dora-auditor` reports `ISSUES` with severity High/Critical, DO NOT proceed to Wave 3—fix the defect and respawn the affected verifier once!
- Land `experiments/`, `docs/EXP_RESULTS.md`, `tests/test_e2e_demo.py`, and `scripts/` before Wave 3.

#### Wave 3 — Cloud Deployment, Submission Docs & Pitch Blueprint (2 Workers in Parallel)
Spawn simultaneously after Wave 2 gate passes:
1. `cloud-deployer` (`workspace: "share"`, owns `deploy/**`, `docs/CLOUD_DEPLOYMENT.md`) — Builds production `Dockerfile` / `docker-compose.prod.yml` + Cloud Run / Fly.io / AWS ECS IaC & verification scripts (`§5.2`).
2. `submission-pack` (`workspace: "share"`, owns `docs/DESIGN.md`, `docs/RESEARCH.md`, `docs/DEMO_WALKTHROUGH.md`, `docs/THIRD_PARTY_DISCLOSURES.md`, `docs/PITCH_BLUEPRINT.md`) — Generates all `PROJECT SENTINEL.pdf §6 & §7` documentation grounded strictly in observed test/experiment outputs and `INNOVATION_DOSSIER.md` (keeping `mz-ppt`'s mandatory palette pre-flight prompt intact in `PITCH_BLUEPRINT.md`).

### Phase C & D: Aggregate & Consolidated Final Report
1. Verify every worker recorded exact base/landed SHAs and concrete command outputs. Respawn at most once on missing verification evidence; record any unverified item as an explicit GAP (never mark a gap as PASS).
2. Run final full-repo verification: `python -m pytest -v`, `npm --prefix dashboard run build`, and TCB LOC check (`contracts.py + taint.py + n1_solver.py + ledger.py + latch.py + tvk.py < 1500 LOC`).
3. Output one consolidated report with:
   - Wave-by-wave Worker Status Table (`Worker | Slice | Verdict | Verified Command & Result`)
   - Measured `EXP-01..04` Benchmark Scorecard (exact numbers vs `INNOVATION_DOSSIER.md §25` thresholds)
   - Security & EU DORA Audit Findings
   - Gaps, Dropouts, or Manual Cloud Credentials Needed (`§5.2`)
   - Exact Commands to Boot Demo & Cloud Deploy
```

---

## Coordinator Guardrails (Do Not Skip)
1. **Never edit `sentinel_pcc/contracts.py` silently:** Any new field required by Wave 1+ must be added in a backwards-compatible extension module or explicitly agreed by the Coordinator before Wave 2.
2. **Never accept "looks good" or mocked results:** Every worker report MUST include real terminal output from `pytest`, `npm run build`, or Python benchmark runs.
3. **Never put LLM API keys into code or commits:** All Wave 1–3 tests must pass cleanly in `SENTINEL_LLM_PROVIDER=mock` offline mode, with optional live API provider mode configurable via `.env`.
