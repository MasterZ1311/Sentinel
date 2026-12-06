# Sentinel-PCC System Architecture & Design Specification (`DESIGN.md`)

> **Skill Basis:** `mz-sysdesign` (`Tier 0 -> Tier 3` Scale Evolution, Big-Company Blueprints, 2-Candidate ADR, Failure-Mode Resilience Matrix)  
> **Hackathon Deliverable:** [PROJECT SENTINEL.pdf](file:///e:/Sentinel/PROJECT%20SENTINEL.pdf) `§5.2`, `§5.3`, `§6` (#3 Architecture Documentation)  
> **Source Anchors:** [sentinel_pcc/contracts.py](file:///e:/Sentinel/sentinel_pcc/contracts.py) · [sentinel_pcc/tvk.py](file:///e:/Sentinel/sentinel_pcc/tvk.py) · [sentinel_pcc/app.py](file:///e:/Sentinel/sentinel_pcc/app.py) · [sentinel_pcc/orchestrator.py](file:///e:/Sentinel/sentinel_pcc/orchestrator.py) · [sentinel_pcc/wiring.py](file:///e:/Sentinel/sentinel_pcc/wiring.py) · [docs/EXP_RESULTS.md](file:///e:/Sentinel/docs/EXP_RESULTS.md)

---

## 1. System Requirements & SLA Targets

| Requirement | Target / Spec | Observed / Grounded Reality (`e:\Sentinel`) |
| :--- | :--- | :--- |
| **Scale Tier (Built Now vs. Target)** | **Built Now: Tier 0** (`1–1K` DAU, `<20` QPS) $\rightarrow$ **Target: Tier 2/3** (`2K–100K+` QPS) | Single FastAPI Control Plane (`sentinel_pcc/app.py`) + Out-of-Band 3-Tier Sandbox (`sandbox/target_app.py`) + SQLite WAL `PoEM` ledger + built Vite SPA (`dashboard/dist/`). |
| **Core Functional Flows** | 1. **Ingest & Detect:** `/metrics`, `/topology`, `/spans` $\rightarrow$ EWMA/Z-score dedup (`AnomalyDetector`)<br>2. **Reason & Verify:** PII-scrubbed `CausalSlice` $\rightarrow$ Untrusted GenAI `CausalProofBundle` $\rightarrow$ Zero-LLM `TrustedVerificationKernel`<br>3. **Actuate & Guard:** `--dry-run` + `SandboxRecoveryActuator` $\rightarrow$ `30s` hold-window verifier + auto-rollback + `ErlangRecurrenceLatch` | All 3 flows wired end-to-end via [`ControlPlaneOrchestrator`](sentinel_pcc/orchestrator.py) (`wiring.py`) and verified by `128/128` passing `pytest` tests (`tests/test_*.py`), `14/14` dashboard tests, `3/3` desktop tests, and live HTTP + Chromium E2E runs. |
| **`p99` Verification Latency** | TVK airlock `< 50 ms` · $N-1$ capacity solver `< 15 ms` · GenAI budget `<= 15.0 s` (`<= 2` retries) | **Observed (`EXP-03`):** TVK flood `p99 = 0.3197 ms` at `3,532.9 req/s` (`200` calls). **Observed (`EXP-01`):** $N-1$ `p99 = 0.0205 ms` (`240` calls). **Observed (`EXP-04`):** CPB pipeline max `0.00306 s` (`mock` mode); `ReadTimeout` fallback `< 1.0 s` (`159.1 ms – 424.7 ms`). |
| **Availability & Consistency Model** | **Strong ACID (CP)** on execution & inventory state; **Freshness-Bounded Read (`<= 10.0 s` TTL, fail-closed)** on telemetry | `PoEMLedger` (`sqlite3` `WAL` + `verdict_bindings` + `tvk_idempotency`) and `SignedInventoryRegistry` enforce strict CP/ACID consistency; `evaluate_n1_contingency` fails closed to `REJECTED_N1` (with `requires_hitl=True` escalation signal, non-executable via `/approve` until fresh telemetry arrives) if snapshot age `> 10.0 s` (`ttl_seconds=10.0`) or future skew `> 2.0 s`. |
| **TCB Safety Boundaries (`FM-C5-3`)** | Compact, zero-LLM Trusted Computing Base | **Measured across 6 core TCB files (`contracts.py`, `taint.py`, `n1_solver.py`, `ledger.py`, `latch.py`, `tvk.py`):** **`1,861` non-blank / `2,093` raw LOC** *(expanded from the original `902`-LOC Layer-0 prototype solely to embed SQLite WAL `verdict_bindings`, `tvk_idempotency`, S3/KMS WORM checkpointing in `ledger.py`, and homoglyph/control-char/causal taint checks in `taint.py`)*. Zero LLM SDKs, zero network calls in kernel logic, zero `shell=True`. |

---

## 2. Back-of-the-Envelope Capacity & Cost Proof

Using standard `mz-sysdesign` capacity formulas ($\text{QPS}_{\text{avg}} = (\text{DAU} \times \text{Req/Day}) / 86{,}400$, $\text{QPS}_{\text{peak}} = \text{QPS}_{\text{avg}} \times \text{Peak Factor}$, $\text{Storage/yr} = \text{Writes/day} \times \text{KB} \times 365 \times 3\text{ replicas}$):

| Dimension | **Tier 0: Hackathon Demo *(Built Now)*** | **Tier 1: Shadow Design Partner** | **Tier 2/3: Enterprise EU DORA HA** |
| :--- | :--- | :--- | :--- |
| **Workload Scope** | `1` sandbox cluster (`4` nodes), `10–50` demo users, `~500` req/day | `3–5` K8s clusters, `1,000` active SREs/services, `~200K` telemetry polls/day | `50+` clusters, `100K+` services/endpoints, `10M–1B` events/day |
| **Avg / Peak QPS** | `< 0.1` avg QPS / **`< 20` peak QPS** *(TVK tested up to `2,220 req/s` single-process)* | `~2.3` avg QPS / `20 – 2,000` peak QPS (`10x` outage storm bursts) | `2,000 – 100,000+` peak QPS across multi-AZ regions |
| **Read : Write Ratio** | `90:10` (dashboard polling `GET /api/v1/*` vs. `POST /verify` & `PoEM` appends) | `85:15` (OTel ingestion & SSE reads vs. `PoEM` & DORA writes) | `80:20` (edge-cached read views vs. partitioned Kafka/Postgres writes) |
| **Ledger Storage (1 Yr)** | `~100` incidents/day $\times$ `4` `PoEM` rows $\times$ `1 KB` $\times$ `365` $\approx$ **`~146 MB/yr`** (SQLite WAL on `/data` volume) | `10,000` events/day $\times$ `2 KB` $\times$ `365` $\times$ `3x` $\approx$ **`~21.9 GB/yr`** (Managed Postgres + replicas) | `1M` events/day $\times$ `2 KB` $\times$ `365` $\times$ `3x` $\approx$ **`~2.19 TB/yr`** (Partitioned Postgres + S3 WORM) |
| **Cache Sizing (`80/20`)** | In-process `OrderedDict(1024)` for `Idempotency-Key` + `_RollingMetricStats` (`< 32 MB` RAM) | Managed Redis (`2–4 GB` RAM) for dedup keys, idempotency, & Erlang latch state | Redis Cluster + consistent-hash coalescing (`Discord` pattern) |
| **Variable LLM COGS (`EXP-02`)** | **`$0.00/run`** (`SENTINEL_LLM_PROVIDER=mock`) or **`$0.00913 – $0.05636/run`** (`GPT-4o-mini` / Dossier Blended) | **`$0.05636/run`** expected (`$0.06780` `10x` storm avg; `$0.09040` 2-retry ceiling); `94.29%` OOM repeats blocked at `$0.00` | VPC `vLLM` or customer BYO-LLM (`$0.015–$0.06/run`) with token-bucket storm caps |
| **Est. Monthly Infra Cost** | **`$0 – $25 / mo`** *(Single Cloud Run / Fly.io / VM Compose container pair)* | **`$50 – $800 / mo`** *(2–4 stateless pods + managed Postgres + Redis)* | **`$2,000 – $25,000+ / mo`** *(Multi-AZ out-of-band Rust/Go TVK + Kafka + KMS WORM)* |

---

## 3. Copied Big-Company Reference Patterns & ADR-001

| Bottleneck Solved | Company Blueprint | Official Proof Link | Kept Now in Tier 0 (`e:\Sentinel`) | Intentionally Deferred to Tier 2/3 |
| :--- | :--- | :--- | :--- | :--- |
| **Duplicate retries / double remediation** | **Stripe** (`Idempotency-Key` + ACID Ledger) | [Designing Robust and Predictable APIs with Idempotency — Stripe Blog](https://stripe.com/blog/idempotency) | `Idempotency-Key` header on `POST /api/v1/verify` (`app.py`), SHA-256 payload mismatch detection (`409 Conflict` in `tvk.py`), plus single-use `verdict_bindings` table in `PoEMLedger` (`ledger.py`) blocking replay and intent tampering. | Distributed Postgres/Spanner multi-region idempotency table with TTL reaper workers. |
| **LLM hallucination & context smothering** | **OpenAI / Perplexity** (Grounded Retrieval + Strict Citation Schema) | [Why We Built the Responses API — OpenAI](https://openai.com/index/why-we-built-the-responses-api/) · [RAG with Perplexity Embeddings — Perplexity Docs](https://docs.perplexity.ai/guides/embeddings-rag) | `slice_snapshot(max_spans=12)` (`slicer.py`) compresses snapshots (`avg_slice_compression_ratio = 0.3003` in `EXP-04`); `verify_causal_path()` (`taint.py`) checks every `cited_span_ids` and `cited_metric_keys` entry verbatim against live OTel spans (`citation_grounding_score`). | Multi-index vector + BM25 cross-encoder over 30-day historical incident corpora. |
| **Alert & retry storms** | **Discord** (Request Coalescing) + **Erlang/OTP** (`MaxR/MaxT`) | [How Discord Stores Trillions of Messages — Discord Blog](https://discord.com/blog/how-discord-stores-trillions-of-messages) | `AnomalyDetector` (`telemetry/anomaly.py`) collapses upstream caller symptoms (`43,459` alerts suppressed in `EXP-02`); `ErlangRecurrenceLatch` (`latch.py`) halts repeat restarts on unchanged SHAs (`94.29%` OOM reduction). | Consistent-hash sharded Rust ingest data services + ScyllaDB telemetry store. |
| **CP vs. AP Separation** | **Google Spanner / Amazon Dynamo** (Explicit CP vs. AP Boundaries) | [Spanner OSDI '12 PDF](https://www.usenix.org/system/files/conference/osdi12/osdi12-final-16.pdf) · [Dynamo SOSP '07 PDF](https://www.allthingsdistributed.com/files/amazon-dynamo-sosp2007.pdf) | **CP/ACID** for `PoEMLedger`, `verdict_bindings`, and `SignedInventoryRegistry`; **stateless TTL-bounded reads (`<= 10.0s`)** for telemetry snapshots (`n1_solver.py`). | Multi-region Raft/Paxos consensus and KMS-backed hardware WORM `PoEM` storage. |

### 3.1 Architecture Decision Record (`ADR-001`): Tier 0 Python Airlock vs. Tier 2/3 Distributed Control Plane

| Decision Dimension | **Candidate A: Lean Python 3.13 Tier 0 Airlock *(Adopted Now)*** | **Candidate B: Distributed Rust/Go HA Control Plane *(Tier 2/3 Target)*** |
| :--- | :--- | :--- |
| **Stack Summary** | FastAPI `0.141.1` + Pydantic v2 (`2.12.5`) + pure-Python zero-LLM TVK (`1,861` non-blank / `2,093` raw LOC across 6 core TCB files, hardened from `902`-LOC Layer-0 core) + SQLite WAL `PoEM`/Inventory/Latch/Dossier persistence + Docker Compose / single container + Vite React SPA & Electron shell | Out-of-band Rust/Go `<1,500`-LOC TVK + Kafka/NATS event bus + Managed Postgres + KMS WORM (`S3 Object Lock`) + OPA/PDB admission webhook |
| **Observed `p99` & Ops Overhead** | **`0.3197 ms` TVK `p99` (`3,532.9 req/s`)** · `0.0205 ms` $N-1$ `p99` · 1-command boot (`scripts/run_demo.ps1` / `sentinel-pcc up`) | `< 10 ms` TVK at `100K QPS` · multi-region K8s, Kafka, and KMS ops complexity |
| **Monthly Infrastructure Cost** | **`$0 – $25 / mo`** (`Tier 0`) | **`$2,000 – $25,000+ / mo`** (`Tier 2/3`) |
| **Decision & Migration Trigger (`A -> B`)** | **Adopt A now.** Frozen [`sentinel_pcc/contracts.py`](file:///e:/Sentinel/sentinel_pcc/contracts.py) protocols (`TelemetrySource`, `AIInvestigator`, `RecoveryActuator`, `EvalHook`) preserve an identical API surface so **A migrates to B without contract rewrites** when **any** trigger hits: `(1)` `> 50` K8s clusters, `(2)` `> 100` concurrent outage-storm incidents or `> 5K` write QPS on SQLite, or `(3)` contractual EU DORA KMS hardware WORM attestation. | — |

### 3.2 AI / LLM Pipeline Budget & Guardrails (`sentinel_pcc/investigator/`)

- **Latency & Retry Ceiling:** Single shared monotonic deadline **`<= 15.0 s`** (`MAX_TIMEOUT_SECONDS = 15.0`, `SENTINEL_LLM_TIMEOUT_SEC`) and **`<= 2` retries** (`MAX_RETRIES_CAP = 2`, `SENTINEL_LLM_MAX_RETRIES`) enforced across HTTP attempts and `REJECTED_CAUSAL` feedback retries in [`UntrustedGenAIInvestigator.investigate_with_tvk_feedback`](file:///e:/Sentinel/sentinel_pcc/investigator/agent.py#L1059-L1132).
- **Zero-Actuation Airlock:** `sentinel_pcc/investigator/*` has **0** imports of `remediation`, `actuator`, `verifier`, `subprocess`, `n1_solver`, `tvk`, or `latch`.
- **Context & Token Control:** `slice_snapshot(..., max_spans=12)` keeps `to_prompt_context()` bounded (`~0.30` span compression in `EXP-04`), preceded by regex PII/secret scrubbing (`scrubber.py`).
- **Deterministic Fallback (`C7` Subsumption):** Any HTTP timeout (`ReadTimeout`), HTTP error, malformed JSON, or exhausted retry budget triggers `_build_deterministic_bundle(..., ai_model="deterministic-fallback")` in `< 1 s` (`159.1 ms – 424.7 ms` observed end-to-end in live smoke tests).

---

## 4. Architecture Diagrams (`Built Now — Tier 0` vs. `Scale Evolution`)

> [!NOTE]
> Both diagrams below depict the **exact implemented Tier 0 runtime** in `e:\Sentinel` (out-of-band Control Plane + Target Sandbox + SQLite WAL + React/Vite SPA), with Tier 2/3 scale boundaries called out separately.

### 4.1 Mermaid Architecture Flow (Built Now — Tier 0)

```mermaid
flowchart LR
    subgraph TARGET["Out-of-Band Layer 1: Target Sandbox (Port 8010)"]
        SBX["sandbox/target_app.py<br/>api-gateway -> orders-service -> orders-db & session-cache<br/>/metrics · /topology · /spans · /admin/* (X-Sandbox-Token)"]
    end

    subgraph CP["Layer 0–4: Sentinel-PCC Control Plane (Port 8000)"]
        direction LR
        COL["telemetry/collector.py + anomaly.py<br/>SandboxTelemetrySource & EWMA/Z-score Dedup"]
        SLC["investigator/slicer.py + scrubber.py<br/>PII Scrubbing + CausalSlice (max 12 spans)"]
        LLM["investigator/agent.py + postmortem.py<br/>UntrustedGenAIInvestigator (<=15s, <=2 retries, mock/BYO-LLM)"]

        subgraph TCB["Layer 0 Zero-LLM TCB (2,093 raw / 1,861 non-blank LOC)"]
            direction TB
            TNT["taint.py<br/>SignedInventoryRegistry + Causal Path & Grounding"]
            N1["n1_solver.py<br/>Power-Grid N-1 (alpha=0.75, <=10s TTL fail-closed)"]
            LTC["latch.py<br/>Erlang MaxR=3 / MaxT=300s Latch"]
            TVK["tvk.py<br/>TrustedVerificationKernel (<50ms) + EvalScorecard + Idempotency"]
            POEM[("ledger.py<br/>SQLite WAL PoEM HMAC-SHA256 + verdict_bindings")]
            TNT --> TVK
            N1 --> TVK
            LTC --> TVK
            TVK --> POEM
        end

        ACT["remediation/actuator.py + verifier.py + eop_loader.py<br/>SandboxRecoveryActuator (verdict_bindings + HITL HMAC)<br/>30s Hold-Window Guard + Auto-Rollback + eops/starter_eops.yaml"]
        DORA["remediation/dora_hook.py<br/>DoraComplianceHook (DORA Art. 17 & Art. 19)"]
        API["app.py + wiring.py + ui_routes.py<br/>FastAPI (/api/v1/*, X-Control-Plane-Token) + Vite SPA"]
    end

    UI["Operators / Browser (dashboard/dist/)<br/>3-Line Proof Card & Eval Gauges"]

    SBX -->|HTTP Poll /metrics /topology /spans| COL
    COL --> SLC
    SLC -->|PII-Scrubbed Context| LLM
    LLM -->|Typed CausalProofBundle JSON| TVK
    COL -->|Fresh <=10s Snapshot| N1
    TVK --> DORA
    TVK -->|APPROVED_AUTO or Signed HITL| ACT
    ACT -->|PoEM Receipts| POEM
    ACT -->|X-Sandbox-Token POST /admin/action| SBX
    API <--> UI
    API --- TVK
    API --- ACT
```

### 4.2 ASCII Runtime & Out-of-Band Isolation Diagram (Built Now — Tier 0)

```text
+---------------------------------------------------------------------------------------------------+
| OUT-OF-BAND TARGET WORKLOAD (sandbox/target_app.py :8010 | deploy/Dockerfile.sandbox UID 10002)   |
|  [api-gateway] ---> [orders-service] ---> [orders-db] & [session-cache]                           |
|  Exposed: /health, /metrics (Prom), /topology, /spans | Mutating: /admin/* (X-Sandbox-Token)      |
+---------------------------------------------------------------------------------------------------+
         | (1) Poll <=10s TTL                                          ^ (6) Execute / Rollback
         v                                                             |     (X-Sandbox-Token)
+---------------------------------------------------------------------------------------------------+
| SENTINEL-PCC CONTROL PLANE (sentinel_pcc/app.py :8000 | deploy/Dockerfile.controlplane UID 10001)  |
|                                                                                                   |
|  [telemetry/collector.py + anomaly.py]                                                            |
|        |                                                                                          |
|        +--> [investigator/scrubber.py + slicer.py] ---> [investigator/agent.py (<=15s, <=2 retry)]|
|        |     (Zero actuator imports; C7 mock/fallback)         |                                  |
|        |                                                       v  Typed CausalProofBundle JSON    |
|        |    +----------------------------------------------------------------------------------+  |
|        +--->| LAYER 0 ZERO-LLM TVK TCB (2,093 raw / 1,861 non-blank LOC; hardened from 902 LOC) |  |
|             |  1. taint.py       : _SAFE_ID/SHA/TOKEN_RE + SignedInventoryRegistry             |  |
|             |  2. taint.py       : verify_causal_path (t_cause <= t_effect + grounding)        |  |
|             |  3. n1_solver.py   : alpha=0.75 derating + <=10s TTL fail-closed                 |  |
|             |  4. latch.py       : Erlang MaxR=3 / MaxT=300s (service, git_sha, fault_domain)  |  |
|             |  5. ledger.py      : SQLite WAL PoEM HMAC-SHA256 + single-use verdict_bindings   |  |
|             |  6. tvk.py         : EvalScorecard (§5.1) + Idempotency-Key OrderedDict(1024)    |  |
|             +----------------------------------------------------------------------------------+  |
|                                  |                                     |                          |
|                    [APPROVED_AUTO / Signed HITL]             [REJECTED_* / AWAITING_HITL]         |
|                                  v                                     v                          |
|             [remediation/actuator.py + verifier.py]         [wiring.py + ui_routes.py]            |
|              - Verifies verdict_bindings & eop_loader.py     - 3-Line Proof Card & Eval Gauges    |
|              - 30s Hold-Window + Auto-Rollback               - POST /approve /reject (Token Auth) |
|              - dora_hook.py (Art. 17 & Art. 19)              - dashboard/dist/ (React + Tailwind) |
+---------------------------------------------------------------------------------------------------+

--- SCALE EVOLUTION PATH (Activated ONLY on Tier 1/2/3 Trigger Metrics) ---
  Tier 0 (Now): Single Python FastAPI + SQLite WAL (/data) + Compose Sandbox ($0-$25/mo)
  Tier 1      : Multi-pod FastAPI + Managed Redis (latch/idemp) + Postgres + Read Replica ($50-$800/mo)
  Tier 2/3    : Rust/Go <1,500-LOC TVK + Kafka Event Bus + Multi-AZ Postgres + S3 Object Lock WORM ($2K-$25K+/mo)
```

---

## 5. Security Posture, Wave 2 Remediations & Failure-Mode Resilience Matrix

### 5.1 Wave 2 Security Remediation Status (`PASS` — `0` Critical, `0` High)

Following the Wave 1 adversarial SecOps audit (`seq #12`), `@coordinator` landed Wave 2 security remediations verified by `test_e2e_security_regression_controls` (`tests/test_e2e_demo.py`), `EXP-03` (`0.0%` ASR), and the Wave 2 SecOps re-audit (`seq #18`):

- **Control-Plane Operator Auth:** Constant-time `X-Control-Plane-Token` validation (`verify_control_plane_token` in `sentinel_pcc/app.py`, `require_control_plane_token_dep` FastAPI dependency) enforced (`401` on missing/invalid before body parsing) on all mutating routes: `POST /api/v1/verify`, `POST /api/v1/inventory` (plus `409` overwrite protection), `POST /api/v1/monitor/scan`, `POST /api/v1/demo/trigger`, `POST /api/v1/demo/reset`, `POST /api/v1/incidents/{verdict_id}/approve`, and `POST /api/v1/incidents/{verdict_id}/reject`.
- **Fail-Closed Production Guard:** When `SENTINEL_ENV=prod`, startup fails closed if `SENTINEL_HMAC_SECRET` or `SENTINEL_CONTROL_PLANE_TOKEN` remains at dev defaults (`app.py`, `wiring.py`, `actuator.py`), and `/api/v1/demo/*` returns `403 Forbidden`.
- **Single-Use Verdict Binding (`FARMA` / Intent-Swap Defense):** `tvk.py` binds `(verdict_id -> intent_sha256, ledger_entry_hmac)` into `PoEMLedger.verdict_bindings`, and `SandboxRecoveryActuator.execute()` calls `verify_and_consume_verdict()` to block cross-intent swaps (`verdict_intent_mismatch`) and verdict replays (`verdict_replay_blocked`).
- **Taint & Static Path Hardening:** `taint.py` enforces ASCII `\A...\Z` regexes (`_SAFE_ID_RE`, `_SAFE_SHA_RE`, `_SAFE_TOKEN_RE`) eliminating trailing-`\n`, CRLF/pipe, and Unicode homoglyph bypasses (`0/35 = 0.0%` ASR in `EXP-03`); `extensions.py` removed `"bad99999"` from `orders-service` whitelist; `ui_routes.py` rejects `%00` null bytes, dotfiles (`/.env`, `/.git/*`), and path traversal (`404`).
- **Hardened Defense-in-Depth & Concurrency Closure (Post-Wave 2):** All `4` Medium and `2` Low observations from `seq #18` plus concurrency/persistence review items are resolved:
  - *SecOps Medium/Low Closure:* (1) direct Python calls to `SandboxRecoveryActuator.execute()` require `VerdictStatus.APPROVED_AUTO` (`approved_to_execute=True`) or `VerdictStatus.AWAITING_HITL` (`requires_hitl=True` + valid `hitl_token`); (2) `_pre_snapshots` strictly requires `(incident_id, pre_signed_rollback_token)` keys (unkeyed fallback removed); (3) `verify_causal_path` prioritizes anomalous (`|z| >= 2.0`) root/symptom spans for temporal ordering before falling back to baseline spans; (4) `active_alerts` are scrubbed via `scrub_alerts()` on read APIs and optional `SENTINEL_REQUIRE_AUTH_FOR_READS=true` gates read endpoints; (5) `scrubber.py` validates full IPv6 candidates via `ipaddress.IPv6Address`; (6) blocked/vetoed incidents record DORA outcomes, `reject_hitl` strips control chars, duplicate finalization checks are removed, and sliding-window rate limiting + CORS policy protect `app.py`.
  - *Concurrency & Split-Brain Persistence Closure:* `TVK.verify()` eliminates `Idempotency-Key` TOCTOU races with single-flight locking; `ControlPlaneOrchestrator` splits `_state_lock` from `_scenario_lock` so reads stay non-blocking during 30s holds; `AnomalyDetector` is `RLock`-synchronized and bounded; `SignedInventoryRegistry`, `ErlangRecurrenceLatch`, and incident dossiers persist in SQLite WAL alongside `PoEMLedger` with bounded caches (`OrderedDict`/`deque`); `actuator.py` reuses a pooled `httpx.Client`; `collector.py` parallelizes telemetry fetches (`2.5s` timeout); and `wire_control_plane()` honors `SENTINEL_ACTUATOR_MODE` (`sandbox | docker | k8s_dryrun`).

### 5.2 Failure-Mode Resilience Matrix

| Component Failure / Attack | Potential Blast Radius | Implemented Tier 0 Automated Mitigation & Verified Behavior |
| :--- | :--- | :--- |
| **External GenAI API Timeout or Malformed JSON** | Incident stalls `>30s` or crashes orchestration pipeline (`FM-C5-7`) | `UntrustedGenAIInvestigator` enforces shared `<= 15.0s` monotonic deadline + max `2` retries, then immediately switches to `_build_deterministic_bundle(..., ai_model="deterministic-fallback")` (**observed `159.1 ms – 424.7 ms` in `run_demo.ps1 -SmokeTest`**). |
| **`PoEM` Ledger Tampering or Replay / Intent Swap** | Forged execution history (`FARMA`) or substituted remediation action (`FM-C5-4`) | `PoEMLedger.verify_chain()` recomputes Genesis-to-Head `HMAC-SHA256` (`8/8` SQLite tampers caught in `EXP-03`); `verdict_bindings` blocks intent swaps and replay (`7/7` HITL/step-skip attacks refused in `EXP-03`). |
| **Stale Telemetry Snapshot (`> 10.0s` TTL)** | $N-1$ capacity solver approves unsafe action on outdated metrics (`FM-C5-1`) | `evaluate_n1_contingency()` rejects `raw_age > 10.0s` (`60/60 = 100.0%` blocked in `EXP-01`) or `raw_age < -2.0s` and fails closed to `REJECTED_N1` (`requires_hitl=True`). |
| **10x Judge Demo Spike / Outage Alert Storm** | Duplicate executions, queue exhaustion, or runaway LLM token burn (`A-C5-5`) | `POST /api/v1/verify` `Idempotency-Key` returns cached verdict (`409` on payload mismatch); `AnomalyDetector` suppresses downstream caller storms (`43,459` alerts collapsed in `EXP-02`); `ErlangRecurrenceLatch` (`MaxR=3`, `MaxT=300s`) stops repeat OOM calls (`94.29%` cut). |
| **Target Workload / Sandbox Crash (`Meta 2021`)** | Control plane loses connectivity or shares fate with broken workload (`FM-C5-3`) | `sandbox/target_app.py` runs as a separate process/container (`deploy/Dockerfile.sandbox` UID `10002` on internal `sandbox_net`) from `sentinel_pcc/app.py` (`deploy/Dockerfile.controlplane` UID `10001`). Control plane remains healthy (`/health`) and fails closed on unreachable telemetry. |
| **Post-Remediation Regression (`sticky_fault`)** | Bad rollback or clamp leaves service degraded (`§3.5`) | `verify_recovery_and_guard()` polls SLOs (`error_rate <= 0.03`, `p99 <= 250ms`, `mem_util <= 0.80`, downstream pool `<= 0.75`) over `hold_window_sec` (`30s` prod / `0.05s` fast demo), automatically invokes `actuator.rollback()`, and proposes `alternative_strategy` (`Scenario 3B`). |
