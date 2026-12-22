# System Design, Capacity Math, Patterns & Scale Evolution

> **Primary References:** [`docs/DESIGN.md`](../../DESIGN.md) · [`sentinel_pcc/contracts.py`](../../../sentinel_pcc/contracts.py) · [`docs/EXP_RESULTS.md`](../../EXP_RESULTS.md)

---

## 1. Current Scale Tier (`Tier 0`) vs. Target Enterprise Tier (`Tier 2/3`)

| Dimension | **Tier 0: Built Now (`e:\Sentinel`)** | **Tier 1: Shadow Design Partner** | **Tier 2/3: Enterprise EU DORA HA** |
| :--- | :--- | :--- | :--- |
| **Workload** | `1` sandbox cluster (`4` nodes), `< 20` peak QPS *(TVK tested to `3,532.9 req/s`, `p99 = 0.3197 ms`)* | `3–5` K8s clusters, `20–2,000` peak QPS | `50+` clusters, `2K–100K+` peak QPS across multi-AZ regions |
| **Consistency Model** | **Strong ACID (CP)** on `PoEMLedger`, `verdict_bindings`, & `SignedInventoryRegistry`; **Stateless `<=10s` TTL fail-closed reads** on telemetry | Managed Postgres + Redis dedup/idempotency/latch | Multi-AZ Raft/Postgres + KMS WORM `PoEM` archive + Redis Cluster |
| **Ledger Storage / Yr** | `~146 MB/yr` (`SQLite WAL` on `/data`) | `~21.9 GB/yr` (Managed Postgres + replicas) | `~2.19 TB/yr` (Partitioned Postgres + S3 Object Lock WORM) |
| **LLM COGS (`EXP-02`)** | `\$0.00/run` (`mock`) or `\$0.00913–\$0.05636/run` blended (`94.29%` OOM cut at `\$0.00`) | `\$0.05636/run` expected (`\$0.09040` ceiling) | VPC `vLLM` / BYO-LLM with token-bucket storm caps |
| **Monthly Infra Cost** | **`\$0 – \$25 / mo`** (`EC2 + Docker Compose` / Cloud Run / Fly) | `\$50 – \$800 / mo` | `\$2,000 – \$25,000+ / mo` |

---

## 2. Production Blueprints Implemented in Tier 0

| Bottleneck Solved | Industry Pattern | Exact Implementation in Codebase | Deferred to Tier 2/3 |
| :--- | :--- | :--- | :--- |
| **Duplicate retries / double execution** | **Stripe** (`Idempotency-Key` + ACID Ledger) | `Idempotency-Key` + SHA-256 payload mismatch guard (`409` in `tvk.py:81-91`) + single-use `verdict_bindings` table (`ledger.py:52-60`). | Multi-region Postgres/Spanner idempotency store. |
| **LLM hallucination & context overflow** | **OpenAI / Perplexity** (Sliced retrieval + strict citation) | `slice_snapshot(max_spans=12)` (`0.3003` compression) + `verify_causal_path` verbatim span/metric check (`tvk.py:101-102`). | Multi-index vector + BM25 incident history RAG. |
| **Outage alert & retry storms** | **Discord** (Coalescing) + **Erlang/OTP** (`MaxR/MaxT`) | `AnomalyDetector` (`43,459` alerts collapsed in `EXP-02`) + `ErlangRecurrenceLatch` (`latch.py`, `94.29%` OOM cut). | Sharded Rust ingest workers + ScyllaDB telemetry store. |
| **Explicit CP vs. AP split** | **Spanner / Dynamo** | CP/ACID on ledger & inventory; AP/stateless fail-closed (`>10s` TTL or `>2s` skew) on telemetry (`n1_solver.py:38-53`). | Multi-region Raft consensus + hardware KMS signing. |

---

## 3. Architecture Decision Record (`ADR-001`)

- **Chosen Now (`Candidate A`):** Lean Python Airlock — FastAPI + Pydantic v2 + pure-Python zero-LLM 6-file TVK (`2,093` raw / `1,861` non-blank LOC, including `902`-LOC Layer-0 core) + SQLite WAL `PoEM`/Inventory/Latch/Dossier store + built Vite React SPA. Delivers **`0.3197 ms` TVK `p99`** and **`0.0205 ms` $N-1$ `p99`** with 1-command deploy at **`\$0–\$25/mo`**.
- **Deferred (`Candidate B`):** Distributed Rust/Go `<1,500`-LOC TVK + Kafka/NATS + Managed Postgres + KMS WORM (`\$2K–\$25K+/mo`).
- **Migration Triggers (`A -> B`) without Protocol Rewrites:** Because [`sentinel_pcc/contracts.py`](../../../sentinel_pcc/contracts.py) freezes `TelemetrySource`, `AIInvestigator`, `RecoveryActuator`, and `EvalHook`, migrate when hitting any of: `(1)` `> 50` K8s clusters, `(2)` `> 100` concurrent storm incidents / `> 5K` write QPS saturating single-writer SQLite (`Recreate` deploy strategy), or `(3)` contractual KMS hardware WORM attestation.

---

## 4. Intent-vs-Reality Check (`README.md` vs. Repo State)

> [!IMPORTANT]
> If an engineer or AI agent reads only the root [`README.md`](../../../README.md), it still introduces Sentinel-PCC as a *"Layer 0 Base Solution"* awaiting Layers `1–5`. In reality, commits `a885583` and `b1e4f69` already built, wired, hardened, and benchmarked **all Layers `1–5`**:
> - `sentinel_pcc/telemetry/` (Layer 1 collector & EWMA/Z-score detector)
> - `sentinel_pcc/investigator/` (Layer 2 scrubber, slicer, BYO-LLM agent, postmortem)
> - `sentinel_pcc/remediation/` (Layer 3 YAML EOP loader, actuator, 30s hold verifier, EU DORA hook)
> - `sentinel_pcc/{orchestrator,api_routes,runtime_caps,api_schemas,wiring,ui_routes}.py` (Modular Orchestrator, SSE Events, Runtime Capabilities & SPA mount)
> - `sandbox/`, `dashboard/`, `desktop/`, `launchers/`, `experiments/`, `deploy/`, `eops/`, and `docs/` (`128/128` pytest + `14/14` UI + `3/3` desktop tests green).
