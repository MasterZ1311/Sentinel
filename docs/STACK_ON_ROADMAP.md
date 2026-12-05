# Sentinel-PCC Modular Stack-On Roadmap (`STACK_ON_ROADMAP.md`)

**Principle:** Build strictly bottom-up from the verified **Layer 0 Base Solution**. Every stacked wave must preserve Layer 0's frozen `contracts.py` schemas, `<50 ms` TVK verification budget, and passing `pytest` suite.

---

## 1. Wave-by-Wave Dependency DAG

```mermaid
flowchart TD
    L0["Layer 0: Frozen Base Solution (sentinel_pcc/ core + 7 base tests passing)"] --> W1A["Wave 1A: Telemetry & Fault Sandbox (sentinel_pcc/telemetry/, sandbox/)"]
    L0 --> W1B["Wave 1B: Untrusted GenAI CPB & Eval (sentinel_pcc/investigator/)"]
    L0 --> W1C["Wave 1C: Symptom EOPs, Dry-Run & Guard (sentinel_pcc/remediation/, eops/)"]
    L0 --> W1D["Wave 1D: React Ops Dashboard (dashboard/)"]

    W1A --> W2A["Wave 2A: EXP-01..04 Quantitative Harness (experiments/)"]
    W1B --> W2A
    W1C --> W2A

    L0 --> W2B["Wave 2B: Adversarial Security & EU DORA Audit (Read-Only Review)"]
    W1A & W1B & W1C & W1D --> W2C["Wave 2C: Full Docker E2E & Fault Walkthrough Verifier"]

    W2A & W2B & W2C --> W3["Wave 3: Cloud Deploy (§5.2), Submission Docs (§6) & Pitch Pack"]
```

---

## 2. Strict File Ownership Matrix *(Zero Merge Conflicts Under `/swarm`)*

| Wave & Worker Name | `workspace` Mode | Writable Files / Directories Owned | Forbidden From Modifying | Verification Command |
| :--- | :---: | :--- | :--- | :--- |
| **Pre-Flight (Base)** | *Main Repo* | `sentinel_pcc/*`, `tests/test_base_solution.py`, `docs/*`, `prompts/swarm/*` | — | `pytest tests/test_base_solution.py -v` |
| **W1: `telemetry-sandbox`** | `share` | `sentinel_pcc/telemetry/**`, `sandbox/**`, `tests/test_telemetry_sandbox.py` | `sentinel_pcc/tvk.py`, `contracts.py`, `taint.py`, `ledger.py` | `pytest tests/test_telemetry_sandbox.py -v` |
| **W1: `genai-cpb`** | `share` | `sentinel_pcc/investigator/**`, `tests/test_investigator_cpb.py` | `sentinel_pcc/tvk.py`, `remediation/**`, `contracts.py` | `pytest tests/test_investigator_cpb.py -v` |
| **W1: `eop-remediation`** | `share` | `sentinel_pcc/remediation/**`, `eops/**`, `tests/test_remediation_guard.py` | `sentinel_pcc/tvk.py`, `investigator/**`, `contracts.py` | `pytest tests/test_remediation_guard.py -v` |
| **W1: `ops-dashboard`** | `share` | `dashboard/**`, `sentinel_pcc/ui_routes.py` *(optional static mount)* | `sentinel_pcc/tvk.py`, `taint.py`, `n1_solver.py`, `ledger.py` | `npm --prefix dashboard run build` |
| **W2: `exp-validator`** | `share` | `experiments/**`, `docs/EXP_RESULTS.md` | `sentinel_pcc/**` (read-only against core) | `python experiments/run_all.py` |
| **W2: `sec-dora-auditor`** | `inherit` | *None (report-only auditor returning `PASS / ISSUES / BLOCKED`)* | All repo files | Audit read + `pytest` run |
| **W2: `e2e-demo-verifier`** | `share` | `tests/test_e2e_demo.py`, `scripts/run_demo.*` | Core business logic | `pytest tests/test_e2e_demo.py -v` |
| **W3: `cloud-submission`** | `share` | `deploy/**`, `docs/DESIGN.md`, `docs/RESEARCH.md`, `docs/DEMO_WALKTHROUGH.md`, `docs/PITCH_BLUEPRINT.md` | Core `sentinel_pcc/` Python logic | `docker compose config` + doc link check |

---

## 3. Stack-On Integration Rules (Coordinator Landing Gate)

1. **Never Bypass `ExtensionRegistry`:** Wave 1 workers wire new capabilities cleanly into `app.py` via a thin router registration or `sentinel_pcc/extensions.py` during Coordinator aggregation—never paste duplicate verification logic into `investigator/` or `remediation/`.
2. **Preserve Zero-LLM TCB Bounds:** Core files (`contracts.py`, `taint.py`, `n1_solver.py`, `ledger.py`, `latch.py`, `tvk.py`) remain pure deterministic Python (`902` non-blank / `1,080` raw LOC combined; strictly `< 1,500` LOC ceiling). Check LOC count after every merge.
3. **Gate Every Merge on `pytest`:** Every merged wave must keep `pytest -q` 100% green before spawning the next wave.
4. **Honest Benchmark Reporting:** `EXP-01..04` harnesses must report actual observed pass/fail numbers (no hardcoded dummy metrics). If any threshold fails (`EXP-01` cascade escape or `EXP-03` injection bypass), halt Wave 3 and fix the root defect first.
