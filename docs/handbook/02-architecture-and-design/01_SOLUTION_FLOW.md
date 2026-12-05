# Sentinel-PCC Solution Architecture & Causal Flow

> **Core Principle:** **Proof-Carrying Control (`PCC`)** — Separate **Untrusted GenAI Hypothesis Generation** (`Layer 2`) from **Zero-LLM Deterministic Verification** (`Layer 0 TVK`), **Out-of-Band Execution** (`Layer 3`), and **Telemetry Sandbox/Target** (`Layer 1`).

---

## 1. Full Runtime Architecture Diagram (`Layers 0–4`)

```mermaid
flowchart LR
    SBX["Layer 1: Out-of-Band Target Sandbox (:8010)<br/>sandbox/target_app.py<br/>api-gateway -> orders-service -> orders-db & session-cache"]
    COL["Layer 1: Telemetry & Dedup<br/>telemetry/collector.py + anomaly.py<br/>Poll /metrics /topology /spans + EWMA/Z-score Collapse"]
    SLC["Layer 2: Scrubber & Slicer<br/>investigator/scrubber.py + slicer.py<br/>Redact JWT/Keys/PII + CausalSlice (max 12 spans)"]
    LLM["Layer 2: Untrusted GenAI Proposer<br/>investigator/agent.py<br/>CausalProofBundle (<=15s, <=2 retries, deterministic fallback)"]

    subgraph TCB["Layer 0: Zero-LLM Trusted Verification Kernel (tvk.py — <1,500 LOC)"]
        direction TB
        G1["1. Taint & Signed Inventory<br/>taint.py (SignedInventoryRegistry)"]
        G2["2. Causal BFS & Citation Grounding<br/>taint.py (verify_causal_path)"]
        G3["3. Power-Grid N-1 Capacity Solver<br/>n1_solver.py (alpha=0.75, <=10s TTL fail-closed)"]
        G4["4. Symptom EOP + Erlang Latch<br/>eops/starter_eops.yaml + latch.py (MaxR=3 / 300s)"]
        G5["5. Dry-Run + PoEM HMAC Ledger + Eval<br/>ledger.py + tvk.py (verdict_bindings + 3-Line Card)"]
        G1 --> G2 --> G3 --> G4 --> G5
    end

    ACT["Layer 3: Actuator, Hold Guard & DORA<br/>remediation/actuator.py + verifier.py + dora_hook.py<br/>Single-use binding + HITL HMAC + 30s Hold Rollback"]
    UI["Layer 4: Operator Cockpit (:8000 /)<br/>dashboard/src/App.tsx + ui_routes.py<br/>3-Line HITL Proof Card, PoEM Chain & Eval Gauges"]

    SBX -->|HTTP Poll| COL
    COL --> SLC --> LLM -->|Typed CPB JSON| G1
    COL -->|Fresh <=10s Snapshot| G3
    G5 -->|APPROVED_AUTO or Signed HITL| ACT
    ACT -->|PoEM Receipt| G5
    ACT -->|X-Sandbox-Token POST /admin/action| SBX
    G5 --> UI
    ACT --> UI
```

---

## 2. Step-by-Step Request & Remediation Flow (`file:line` Trace)

Every live incident or UI demo trigger passes through [`ControlPlaneOrchestrator._run_standard_cycle`](../../../sentinel_pcc/wiring.py#L237-L315):

1. **Snapshot Acquisition & Anomaly Collapse (`Layer 1`):**
   - `SandboxTelemetrySource.fetch_snapshot()` polls the out-of-band sandbox [`target_app.py`](../../../sandbox/target_app.py#L43-L89) (`api-gateway -> orders-service -> orders-db & session-cache`) for metrics, edges, and spans (`wiring.py:130-136`).
   - `detect_anomalies` collapses cascading caller symptoms into root-focused alerts.
2. **PII Scrubbing, Context Slicing & Untrusted Proposal (`Layer 2`):**
   - [`scrub_text`](../../../sentinel_pcc/investigator/scrubber.py#L78-L90) strips JWTs (`eyJ...`), Bearer tokens, `sk-`/`AIza`/`ghp_`/`AKIA`/Slack keys, emails, IPv4/IPv6, and credit card numbers while keeping opaque `service_id`, `span_id`, `metric_key`, and `git_sha` intact.
   - `slice_snapshot(..., max_spans=12)` bounds prompt context (`~0.30` span compression ratio in `EXP-04`).
   - [`UntrustedGenAIInvestigator.investigate_with_tvk_feedback`](../../../sentinel_pcc/wiring.py#L251-L257) enforces a strict `<= 15.0 s` monotonic budget (`MAX_TIMEOUT_SECONDS`) and `<= 2` retries (`MAX_RETRIES_CAP`) across `mock`, `openai`, `openai_compat`, `gemini`, and `anthropic` ([`agent.py:551-680`](../../../sentinel_pcc/investigator/agent.py#L551-L680)), falling back deterministically in `< 1 s` on HTTP timeout or malformed JSON.
3. **5-Gate Zero-LLM Verification (`Layer 0 TVK` — [`tvk.py:71-258`](../../../sentinel_pcc/tvk.py#L71-L258)):**
   - **Gate 1 — Taint & Signed Inventory ([`taint.py:17-90`](../../../sentinel_pcc/taint.py#L17-L90)):** Rejects non-ASCII/control characters, shell/prompt injection markers (`_INJECTION_PATTERNS`), and unregistered or unverified `asset_id` / `allowed_git_shas` $\rightarrow$ `REJECTED_TAINT` (`approved=False, hitl=False`).
   - **Gate 2 — Causal Topology & Grounding (`tvk.py:101-102`):** Validates directed BFS reachability, `t_cause <= t_effect`, and verbatim span/metric citation grounding (`grounding_score == 1.0`) $\rightarrow$ else `REJECTED_CAUSAL`.
   - **Gate 3 — Power-Grid $N-1$ Contingency ([`n1_solver.py:19-90`](../../../sentinel_pcc/n1_solver.py#L19-L90)):** Fails closed if snapshot age exceeds `10.0 s` or skew exceeds `2.0 s`; computes surviving capacity with `alpha = 0.75` derating and downstream DB/cache pool headroom $\rightarrow$ else `REJECTED_N1`.
   - **Gate 4 — Symptom EOP Policy & Erlang Recurrence Latch (`tvk.py:119-173`, [`latch.py:12-83`](../../../sentinel_pcc/latch.py#L12-L83)):** Checks [`starter_eops.yaml`](../../../eops/starter_eops.yaml#L4-L46) (`allowed_actions`, `fault_domain`, `max_blast_radius_pct`), and tracks mutating restarts keyed by `(service_id, git_sha, fault_sig)` over `MaxR=3 / MaxT=300s` $\rightarrow$ trips `REJECTED_LATCHED` and escalates defect PR instead of infinitely masking an OOM leak.
   - **Gate 5 — Dry-Run, `PoEM` Chain & `EvalScorecard` (`tvk.py:144-257`, [`ledger.py:18-60`](../../../sentinel_pcc/ledger.py#L18-L60)):** Runs pre-flight dry-run, computes deterministic Section 5.1 `EvalScorecard` (`0.30` causal + `0.20` grounding + `0.25` taint + `0.25` $N-1$), appends an `HMAC-SHA256` entry to SQLite WAL `poem_ledger`, records single-use `verdict_bindings` (`intent_sha256`), fires `EvalHook`s (including [`DoraComplianceHook`](../../../sentinel_pcc/remediation/dora_hook.py#L53-L60)), and generates a **3-Line HITL Proof Card** (`Diff/Action`, `Causal Span`, `N-1 & Safety`). High-blast actions like `EOP-BAD-SHA-ROLLBACK` (`requires_hitl: true`) halt cleanly at `AWAITING_HITL`.
4. **Authorized Execution, Hold-Window & Rollback (`Layer 3`):**
   - Only `APPROVED_AUTO` or HMAC-signed operator HITL approvals (`POST /api/v1/incidents/{verdict_id}/approve`) reach `SandboxRecoveryActuator.execute` (`wiring.py:260-273`).
   - [`verify_recovery_and_guard`](../../../sentinel_pcc/remediation/verifier.py#L25-L82) polls target metrics (`error_rate <= 0.03`, `p99 <= 250 ms`, `mem <= 0.80`, `cpu <= 0.85`) and downstream DB pools (`<= 0.75`); if degraded, it auto-triggers the pre-signed rollback + returns an alternative strategy.
5. **Operator Dashboard (`Layer 4`):** [`ui_routes.py`](../../../sentinel_pcc/ui_routes.py) serves the compiled React SPA (`dashboard/dist/`) on `/` with `App.tsx` polling same-origin `/api/v1/*` endpoints and authenticating mutating actions via `X-Control-Plane-Token` (`dashboard/src/api.ts`).
