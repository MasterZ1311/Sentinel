# AI Agent Onboarding & Non-Negotiable Codebase Invariants

> **Read This First if You Are an AI Agent Editing This Repo!** Breaking any invariant below violates the safety guarantees of Sentinel-PCC.

---

## 1. Hard Architectural Invariants (DO NOT BREAK)

1. **`sentinel_pcc/contracts.py` is FROZEN:**
   - Do not modify schema shapes or protocol signatures (`CausalProofBundle`, `TelemetrySnapshot`, `SymptomEOP`, `VerificationVerdict`, `EvalScorecard`, `PoEMLedgerEntry`, `TelemetrySource`, `AIInvestigator`, `RecoveryActuator`, `EvalHook`) without an explicit versioned migration across tests, wiring, and frontend types (`dashboard/src/types.ts`).
2. **6-File Zero-LLM Trusted Computing Base (`TCB`) Must Stay Compact & Airgapped:**
   - Core TCB files: `contracts.py`, `taint.py`, `n1_solver.py`, `ledger.py`, `latch.py`, `tvk.py` (`2,093` raw / `1,861` non-blank LOC total, with a `902`-non-blank-LOC Layer-0 core per [`docs/DESIGN.md`](../../DESIGN.md#L17)).
   - **NEVER** import LLM SDKs, `httpx`/`requests`, `subprocess` (`shell=True`), `remediation/`, or `investigator/` inside those 6 TCB files.
3. **Zero-Actuation Airlock in `sentinel_pcc/investigator/`:**
   - Files inside `sentinel_pcc/investigator/*` (`agent.py`, `slicer.py`, `scrubber.py`, `postmortem.py`) MUST maintain **0 imports** of `remediation`, `actuator`, `verifier`, `subprocess`, `n1_solver`, `tvk`, or `latch`.
   - Keep outbound LLM calls strictly capped at `<= 15.0 s` monotonic budget (`MAX_TIMEOUT_SECONDS`) and `<= 2` retries (`MAX_RETRIES_CAP`), preserving deterministic fallback (`_build_deterministic_bundle`).
4. **Fail-Closed Auth & Production Lockout (`app.py`, `wiring.py`):**
   - When `SENTINEL_ENV=prod`: default secrets (`dev-local-change-in-prod-32bytes`, `dev-control-plane-token`) MUST raise `RuntimeError` at boot (`app.py:29-35, 72-73`), and `POST /api/v1/demo/*` MUST return HTTP `403`.
   - `POST /api/v1/inventory`, `POST /api/v1/demo/*`, and `POST /api/v1/incidents/{verdict_id}/{approve,reject}` MUST validate `X-Control-Plane-Token` via `hmac.compare_digest`.
5. **Taint Sanitizer ASCII / Delimiter Discipline (`taint.py`):**
   - Keep `\A...\Z` anchors (not `$`) and explicit ASCII/newline/pipe checks (`taint.py:18-41`) so CRLF or Unicode homoglyph probes never slip past `validate_taint_and_inventory`.

---

## 2. "Where to Look" Codebase Map for AI Agents

| Task | Primary File(s) | Key Symbol / Entrypoint |
| :--- | :--- | :--- |
| Add/modify API routes or startup checks | [`sentinel_pcc/app.py`](../../../sentinel_pcc/app.py) · [`sentinel_pcc/wiring.py`](../../../sentinel_pcc/wiring.py) | `build_kernel_state`, `create_app`, `ControlPlaneOrchestrator` |
| Adjust TVK gates or verdict precedence | [`sentinel_pcc/tvk.py`](../../../sentinel_pcc/tvk.py) | `TrustedVerificationKernel.verify` (`L71-L258`) |
| Modify $N-1$ capacity math or TTL | [`sentinel_pcc/n1_solver.py`](../../../sentinel_pcc/n1_solver.py) | `evaluate_n1_contingency` (`L19-L90`) |
| Adjust taint rules / inventory signing / causal BFS | [`sentinel_pcc/taint.py`](../../../sentinel_pcc/taint.py) | `SignedInventoryRegistry`, `validate_taint_and_inventory`, `verify_causal_path` |
| Adjust repeat-OOM restart latch | [`sentinel_pcc/latch.py`](../../../sentinel_pcc/latch.py) | `ErlangRecurrenceLatch` (`MaxR=3`, `MaxT=300s`) |
| Modify tamper-evident `PoEM` ledger | [`sentinel_pcc/ledger.py`](../../../sentinel_pcc/ledger.py) | `PoEMLedger.append_step`, `bind_verdict`, `verify_chain` |
| Add/edit Symptom EOP playbooks | [`eops/starter_eops.yaml`](../../../eops/starter_eops.yaml) | `EOP-OOM-CLAMP`, `EOP-BAD-SHA-ROLLBACK`, `EOP-DB-POOL-THROTTLE`, `EOP-TRAFFIC-SCALE` |
| Change LLM providers / prompts / fallback | [`sentinel_pcc/investigator/agent.py`](../../../sentinel_pcc/investigator/agent.py) | `UntrustedGenAIInvestigator` (`mock`, `deterministic`, `openai`, `openai_compat`, `gemini`, `anthropic`) |
| Change PII/secret redaction regexes | [`sentinel_pcc/investigator/scrubber.py`](../../../sentinel_pcc/investigator/scrubber.py) | `scrub_text` (`L78-L90`) |
| Change hold-window thresholds / rollback | [`sentinel_pcc/remediation/verifier.py`](../../../sentinel_pcc/remediation/verifier.py) | `verify_recovery_and_guard`, `_ALTERNATIVE_STRATEGIES` |
| Edit sandbox fault scenarios or baseline topology | [`sandbox/target_app.py`](../../../sandbox/target_app.py) | `SCENARIO_NAMES`, `_baseline_nodes`, `DEFAULT_EDGES` |
| Edit React Operations Dashboard | [`dashboard/src/App.tsx`](../../../dashboard/src/App.tsx) · [`dashboard/src/api.ts`](../../../dashboard/src/api.ts) | `App`, `triggerDemoScenario`, `approveHitlIncident`, `rejectHitlIncident` |
| Edit production containers / Compose | [`deploy/docker-compose.prod.yml`](../../../deploy/docker-compose.prod.yml) · [`deploy/Caddyfile`](../../../deploy/Caddyfile) | `target-sandbox`, `controlplane`, `caddy`, `dashboard` (`split-ui` profile) |

---

## 3. Known Gotchas Before Editing

1. **`dashboard/dist/` Is Mounted Static Bundle:** [`sentinel_pcc/ui_routes.py`](../../../sentinel_pcc/ui_routes.py#L58-L65) serves built static assets from `dashboard/dist/` (`SENTINEL_DASHBOARD_DIST`). If you edit `dashboard/src/*`, you MUST run `npm --prefix dashboard run build` (which executes `tsc --noEmit && vite build`) for Python/uvicorn to serve updated UI assets!
2. **Windows MIME Registry Gotcha (`ui_routes.py`):** `_MIME_OVERRIDES` (`ui_routes.py:15-27`) forces `.js` $\rightarrow$ `application/javascript` because Windows registries sometimes map `.js` to `text/plain`. Never remove `_MIME_OVERRIDES`.
3. **Browser Demo Fetch Timeout vs. LLM Timeout (`api.ts:123`):** `triggerDemoScenario` uses `15000 ms` timeout when `fastHold=true` and `45000 ms` when `fastHold=false`, matching `MAX_TIMEOUT_SECONDS = 15.0` on the backend. If a live external LLM hangs right up to `15.0 s`, backend fallback still completes, though slow connections near `15 s` can hit browser fetch timeout before backend fallback returns.
4. **SQLite WAL Single-Writer Lock (`Recreate` Strategy):** [`deploy/k8s/controlplane.yaml:24`](../../../deploy/k8s/controlplane.yaml#L24) and Compose use single-replica `/data/poem_ledger.db` (`Recreate` rather than `RollingUpdate`) so two pods never fight over SQLite WAL locks.
5. **Verification After Any Edit:** Always run `python -m pytest -q` (expects `124 passed`), and if touching UI, desktop, or deployment files, also run `npm --prefix dashboard test`, `npm --prefix dashboard run build`, `node --test desktop/tests/desktop.test.cjs`, and (on hosts with Docker CLI) `docker compose --env-file deploy/.env.prod.example -f deploy/docker-compose.prod.yml config -q`.
