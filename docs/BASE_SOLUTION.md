# Sentinel-PCC Base Solution Architecture & Stack-On Specification (`BASE_SOLUTION.md`)

**Selected Innovation:** `C5: Sentinel-PCC` from [INNOVATION_DOSSIER.md](file:///e:/Project%20Sentinel/INNOVATION_DOSSIER.md) (`7.920 / 10.00`, `STABLE`, `0` unresolved `RPN' >= 125` hazards)  
**Challenge Target:** [PROJECT SENTINEL.pdf](file:///e:/Project%20Sentinel/PROJECT%20SENTINEL.pdf)  

---

## 1. Architectural Philosophy: The Zero-Trust Airlock

Conventional autonomous ops tools fail because they connect a **probabilistic LLM (`20.7%` exact OpenRCA 2.0 recovery; `0–55%` AIOpsLab mitigation `[VERIFIED FACT]` / `[RESEARCH-SUPPORTED]`)** directly to **imperative infrastructure mutation APIs (`kubectl`, `docker`)**, enabling:
- **Knight Capital / Meta-style cascades** (`FM-C5-1`, `FM-C5-3`),
- **`AI Oops` telemetry prompt injection** (`arXiv:2508.06394`, `FM-C5-4`),
- **`FARMA` forged-reasoning memory skips** (`arXiv:2608.16032`, `FM-C5-4`), and
- **Stateless OOM restart masking loops** (`FM-C5-5`).

**Sentinel-PCC's Base Solution** splits the runtime strictly into two air-gapped planes connected by a single **typed, zero-LLM Trusted Verification Kernel (TVK)**:

```mermaid
flowchart LR
    T["1. OTel / Prom Telemetry + Sandbox (Layer 1)"] -->|Read-Only PII-Scrubbed Slice| AI["2. Untrusted GenAI Investigator <=15s / 2-Retry (Layer 2)"]
    AI -->|Typed CausalProofBundle JSON| TG["3. Taint & Signed Inventory Gate"]
    T -->|Fresh <=10s Graph + Metrics| N1["4. Power-Grid N-1 Capacity Solver <15ms"]
    TG --> TVK["5. Zero-LLM TVK Airlock <50ms (Layer 0 Base)"]
    N1 --> TVK
    TVK -->|4 Deterministic Eval Metrics| UI["6. Ops UX Dashboard & 3-Line HITL Card (Layer 4)"]
    TVK -->|Pre-Certified EOP or Signed HITL| ACT["7. Dry-Run & Recovery Actuator (Layer 3)"]
    ACT -->|HMAC-Chained Receipt| POEM[("8. PoEM Immutable Ledger (Layer 0 Base)")]
    ACT -->|30s SLO Hold-Window Check| GUARD["9. Auto-Rollback & Erlang MaxR/MaxT Latch"]
    GUARD -->|Rollback on Regression / Trip Defect PR| ACT
    GUARD --> POEM
```

```text
[OTel / Prom] ──(<=10s TTL)──> [N-1 Solver (<15ms)] ───┐
      │                                                 ▼
      └──(scrubbed read-only)──> [Untrusted GenAI] ──> [Taint Gate] ──> [Zero-LLM TVK (<50ms)]
                                  (<=15s, <=2 retries)                         │
                                                                 ┌─────────────┴──────────────┐
                                                         (EOP / HITL Signed)           (Reject / Fallback)
                                                                 ▼                            ▼
                                                     [--dry-run & Actuator]         [3-Line HITL / Det. EOP]
                                                                 │
                                           ┌─────────────────────┴─────────────────────┐
                                           ▼                                           ▼
                                [PoEM HMAC Ledger]                     [30s Hold-Window + Erlang MaxR/MaxT Latch]
```

**Critical Separation Laws Enforced by Layer 0:**
1. **Zero LLM Actuation Authority:** `AIInvestigator` (`Layer 2`) holds **zero** credentials or imports to `RecoveryActuator` (`Layer 3`).
2. **One-Way DSM Flow (`FM-C5-4`):** Raw log strings never pass `taint.py`. Action targets (`target_id`), procedures (`eop_id`), and versions (`rollback_git_sha`) must resolve against `SignedInventoryRegistry`.
3. **Fail-Closed Staleness (`FM-C5-1`):** Telemetry older than `10.0 s` (`TELEMETRY_FRESHNESS_TTL_SECONDS`) causes `n1_solver.py` to fail closed to `AWAITING_HITL`.
4. **Independent `PoEM` Verification (`FM-C5-4`):** Downstream steps never trust agent text memory; `ledger.py` validates HMAC-SHA256 chains written exclusively by trusted code.
5. **Anti-Masking Latch (`FM-C5-5`):** `latch.py` tracks `(service_id, unchanged_git_sha, fault_signature)` over `(MaxR=3, MaxT=300s)` and freezes mutating restarts without killing healthy replicas.

---

## 2. Layered Base-to-Stack Decomposition

| Layer | Status | Owned Paths | Core Responsibility |
| :--- | :---: | :--- | :--- |
| **Layer 0: Frozen Base Solution** | **PROVIDED NOW** | `sentinel_pcc/` (`contracts.py`, `taint.py`, `n1_solver.py`, `ledger.py`, `latch.py`, `extensions.py`, `tvk.py`, `app.py`), `tests/test_base_solution.py`, `pyproject.toml`, `README.md` | Frozen typed contracts, zero-LLM TVK (`902` non-blank / `1,080` raw LOC across 6 TCB files, strictly `<1,500`-LOC ceiling), taint/inventory gate, $N-1$ capacity math, `PoEM` HMAC ledger, Erlang `MaxR`/`MaxT` latch, extension registry, FastAPI base w/ `Idempotency-Key`, `7/7` passing `pytest` suite. |
| **Layer 1: Telemetry & Fault Sandbox** | **Stack via Wave 1 (`telemetry-sandbox`)** | `sentinel_pcc/telemetry/`, `sandbox/` | Live OTel/Prom collector, statistical anomaly detector (`§3.1–3.2`), 3-tier containerized target app (`gateway -> orders -> postgres/redis`), and 1-command fault + `AI Oops` poison injector (`§6`). |
| **Layer 2: Untrusted GenAI & Eval** | **Stack via Wave 1 (`genai-cpb`)** | `sentinel_pcc/investigator/` | Multi-signal causal graph slicer, PII/secret scrubber, swappable LLM CPB emitter (`<=15s`, max 2 retries + deterministic fallback), connecting to TVK `§5.1` evaluation (`§3.3, §5.1`). |
| **Layer 3: Symptom EOPs & Guard** | **Stack via Wave 1 (`eop-remediation`)** | `sentinel_pcc/remediation/`, `eops/` | 4 pre-certified Symptom EOPs (`OOM_CLAMP`, `BAD_SHA_ROLLBACK`, `DB_POOL_THROTTLE`, `TRAFFIC_SCALE_OUT`), Docker/K8s `--dry-run=server` actuator, `30s` hold-window verifier + auto-rollback (`§3.4–3.5, §4.1`). |
| **Layer 4: Operational UX Dashboard** | **Stack via Wave 1 (`ops-dashboard`)** | `dashboard/` | React + TS + Vite + Tailwind Ops Console (`§3.6`): live service graph, incident stream, causal span trace, 3-Line HITL Proof Card, 4 `§5.1` AI Eval gauges, `PoEM` chain viewer, demo injector UI. |
| **Layer 5: Validation, Cloud & Docs** | **Stack via Waves 2–3** | `experiments/`, `deploy/`, `docs/DESIGN.md`, `docs/RESEARCH.md`, `docs/DEMO_WALKTHROUGH.md` | `EXP-01..04` automated benchmark suite, DORA Art. 17/19 audit checks, cloud container deployment (`§5.2`), reproducible walkthrough & `mz-ppt` pitch blueprint. |

---

## 3. Frozen Layer 0 Contracts (`sentinel_pcc/contracts.py`)

All swarm workers **must treat `sentinel_pcc/contracts.py` as frozen** during Wave 1 stacking:

- **`SignedInventoryEntry`:** `asset_id: str`, `asset_type: Literal["service","deployment","database","cache","eop"]`, `allowed_git_shas: list[str]`, `environment: Literal["sandbox","staging","prod"]`, `signature: str`
- **`TelemetrySnapshot`:** `snapshot_id: str`, `captured_at: datetime`, `nodes: list[ServiceNode]`, `edges: list[ServiceEdge]`, `spans: list[CausalSpan]`, `active_alerts: list[str]`
  - `ServiceNode`: `service_id`, `replicas`, `healthy_replicas`, `cpu_util` (`0–1`), `mem_util` (`0–1`), `p99_latency_ms`, `error_rate` (`0–1`), `active_connections`, `max_connections`, `current_git_sha`
  - `CausalSpan`: `span_id`, `parent_span_id`, `service_id`, `timestamp`, `metric_key`, `metric_value`, `anomaly_zscore`
- **`RemediationIntent`:** `target_id`, `eop_id`, `action_type` (`restart_service`, `scale_replicas`, `rollback_sha`, `throttle_pool`, `shed_noncritical`), `target_git_sha: str | None`, `replica_delta: int`, `shed_pct: float`, `estimated_load_shift_pct: float`, `pre_signed_rollback_token: str`
- **`CausalProofBundle` (`CPB`):** `incident_id`, `fault_domain: FaultDomain`, `root_service_id`, `symptom_service_id`, `causal_path: list[str]`, `cited_span_ids: list[str]`, `cited_metric_keys: list[str]`, `summary: str`, `intent: RemediationIntent`, `ai_model: str`, `retry_count: int`
- **`EvalScorecard` (`TRIVORA §5.1` Deterministic AI Grading):** `causal_path_valid: bool`, `citation_grounding_score: float` (`0.0–1.0`), `taint_integrity_pass: bool`, `n1_safety_pass: bool`, `overall_eval_score: float`
- **`VerificationVerdict`:** `verdict_id`, `incident_id`, `status: VerdictStatus`, `approved_to_execute: bool`, `requires_hitl: bool`, `eval_scorecard: EvalScorecard`, `n1_result: N1CapacityResult`, `latch_status: LatchStatus`, `reasons: list[str]`, `proof_card_3line: list[str]`, `ledger_entry_hmac: str`, `verified_latency_ms: float`

### Base REST Endpoints (`sentinel_pcc/app.py`)
- `GET /health` $\rightarrow$ `{"status":"ok","kernel":"sentinel-pcc-tvk","version":"0.1.0"}`
- `GET /api/v1/inventory` / `POST /api/v1/inventory` $\rightarrow$ Read/register `SignedInventoryEntry` items
- `GET /api/v1/eops` $\rightarrow$ List registered pre-certified `SymptomEOP` procedures
- `POST /api/v1/verify` *(header: `Idempotency-Key` optional)* $\rightarrow$ Accepts `VerificationRequest(bundle, snapshot)`, executes all 5 TVK checks + `PoEM` append, returns `VerificationVerdict`
- `GET /api/v1/ledger` & `GET /api/v1/ledger/verify` $\rightarrow$ Inspect `PoEM` entries and cryptographically verify HMAC chain continuity
- `GET /api/v1/eval-summary` $\rightarrow$ Aggregate `§5.1` AI Eval metrics across verified incidents (`pass_rate`, `avg_grounding`, `taint_blocks`, `n1_blocks`)
- `GET /api/v1/extensions` $\rightarrow$ Inspect stacked plugins registered via `ExtensionRegistry`

---

## 4. Architecture Decision Record (ADR-001: Tier 0 Base vs. Tier 2/3 Scale)

| Decision Dimension | **Candidate A: Lean Python Tier 0 Airlock *(Adopted Now)*** | **Candidate B: Distributed Rust/Go HA Control Plane *(Tier 2/3)*** |
| :--- | :--- | :--- |
| **Stack Summary** | FastAPI + Pydantic v2 + pure-Python TVK (`902` non-blank / `1,080` raw LOC across 6 TCB files; `<1,500` ceiling) + SQLite WAL `PoEM` + Docker Compose | Out-of-band Go/Rust `<1,500`-LOC TVK + OPA/Z3 + Kafka + KMS WORM Postgres |
| **Observed/Target `p99` & Ops** | `< 50 ms` TVK verification, `< 15 ms` $N-1$ math · 1-command local/cloud boot | `< 10 ms` TVK at `100K QPS` · multi-region K8s ops overhead |
| **Monthly Infra Cost** | `$0 – $25 / mo` (`< 20 QPS`) | `$2,000 – $25,000 / mo` |
| **Big-Company Pattern Adapted** | **Stripe Idempotency-Key** ([Stripe Blog](https://stripe.com/blog/idempotency)) + **OpenAI/Perplexity Citation Grounding** ([OpenAI](https://openai.com/index/why-we-built-the-responses-api/)) | Same API contracts + Kafka event bus & KMS hardware root |
| **Migration Trigger (`A -> B`)** | **Adopt A now**; migrate to B only when `> 50` clusters, `> 100` concurrent storm incidents, or EU DORA immutable KMS WORM storage is contractually required. | — |
