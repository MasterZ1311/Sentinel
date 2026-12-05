# Sentinel-PCC — Proof-Carrying Autonomous Operations & $N-1$ Contingency Airlock

Base solution and modular stack-on workspace for **TRIVORA 2026: Project Sentinel** ([PROJECT SENTINEL.pdf](file:///e:/Project%20Sentinel/PROJECT%20SENTINEL.pdf)), grounded in [INNOVATION_DOSSIER.md](file:///e:/Project%20Sentinel/INNOVATION_DOSSIER.md).

## Architecture Overview (Layer 0 Base + Stackable Layers 1–5)
- **`sentinel_pcc/` (Layer 0 Base — Provided & Test-Verified):**
  - `contracts.py`: Frozen Pydantic v2 schemas (`CausalProofBundle`, `TelemetrySnapshot`, `SymptomEOP`, `VerificationVerdict`, `EvalScorecard`, `PoEMLedgerEntry`) and extension protocols.
  - `taint.py`: Zero-LLM taint-separated inventory/SHA binder (`AI Oops` defense) + BFS causal reachability, temporal precedence (`t_cause <= t_effect`), and citation grounding checks.
  - `n1_solver.py`: Power-Grid $N-1$ capacity & connection-pool contingency solver (`alpha=0.75` derating, `<=10s` telemetry TTL fail-closed).
  - `ledger.py`: Tamper-evident `PoEM`-style `HMAC-SHA256` SQLite WAL + JSONL chained ledger (`FARMA` defense).
  - `latch.py`: Erlang `MaxR`/`MaxT` signature-keyed Anti-Masking Recurrence Latch.
  - `extensions.py`: Stack-on registry for Symptom EOPs, Telemetry adapters, GenAI investigators, Recovery actuators, and Evaluation hooks.
  - `tvk.py` & `app.py`: Zero-LLM Trusted Verification Kernel (`902` non-blank / `1,080` raw LOC across the 6 core TCB modules; strictly `<1,500`-LOC ceiling) + FastAPI Control Plane with `Idempotency-Key` support.
- **`docs/`:** [BASE_SOLUTION.md](file:///e:/Project%20Sentinel/docs/BASE_SOLUTION.md), [STACK.md](file:///e:/Project%20Sentinel/docs/STACK.md), [STACK_ON_ROADMAP.md](file:///e:/Project%20Sentinel/docs/STACK_ON_ROADMAP.md).
- **`prompts/swarm/`:** Execution-ready `/swarm` coordinator & worker briefs to stack Layers 1–5 cleanly in parallel waves.

## Quickstart (Layer 0 Base)
```powershell
python -m pytest tests/test_base_solution.py -v
uvicorn sentinel_pcc.app:app --reload --port 8000
```

## Executing Parallel Stack-On via `/swarm`
See [00_SWARM_MASTER_COORDINATOR.md](file:///e:/Project%20Sentinel/prompts/swarm/00_SWARM_MASTER_COORDINATOR.md) for pre-flight `git init` and Wave 1–3 swarm launch briefs.
