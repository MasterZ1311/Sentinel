# Sentinel-PCC Technology Stack & Justification Manual (`STACK.md`)

**Project:** TRIVORA 2026: Project Sentinel — **Sentinel-PCC** (*Proof-Carrying Autonomous Operations & $N-1$ Contingency Airlock*)  
**Governing Specs:** [PROJECT SENTINEL.pdf](file:///e:/Project%20Sentinel/PROJECT%20SENTINEL.pdf) (`§5.1–§5.3`, `§7`) · [INNOVATION_DOSSIER.md](file:///e:/Project%20Sentinel/INNOVATION_DOSSIER.md) (`§11–§14`, `§26`)  

---

## 1. Local Toolchain Ground Truth *(Verified on Host Workspace)*

Before locking dependencies, the local host runtime environment at `e:\Project Sentinel` was probed directly:

| Tool / Runtime | Verified Status | Version / Path Observed | Stack Decision Impact |
| :--- | :---: | :--- | :--- |
| **Python** | Installed | `Python 3.13.7` (`C:\Python313\python.exe`) | Selected for Tier 0 TVK, Control Plane, GenAI Investigator, and `EXP-01..04` harnesses (`FastAPI 0.141.1`, `Pydantic 2.12.5`, `pytest 9.2.0` already available). |
| **uv** | Installed | `uv 0.13.8` | Primary fast Python env/package manager alongside `pip`. |
| **Node.js & npm** | Installed | `Node v22.19.0`, `npm 10.9.3` | Selected for Layer 4 Ops Dashboard (`React + TypeScript + Vite + Tailwind`). |
| **Docker** | Installed | `Docker 29.1.3` | Selected for local multi-service target sandbox + cloud container builds (`§5.2`). |
| **Git** | Installed | `Git 2.53.0` | Required for `/swarm` `workspace: "share"` / `"branch"` parallel isolation. |
| **Go / pnpm** | **NOT FOUND** | Not installed locally | **Deferred to Tier 2/3** (`docs/BASE_SOLUTION.md` ADR). Never block a hackathon sprint on un-installed compilers. |

---

## 2. Technology Stack Matrix & Wardley Justification (`PROJECT SENTINEL.pdf §5.3`)

Per `INNOVATION_DOSSIER.md §13.3` (*Wardley Mapping*), commodity infrastructure is **adopted/bought**, LLM inference is **swappable/rented**, and engineering effort concentrates exclusively on the **Genesis/Custom Verification Airlock**:

| Architectural Layer | Technology Choice | Wardley Stage | Justification (`§5.3`) | License / Disclosure (`§7`) |
| :--- | :--- | :---: | :--- | :--- |
| **Trusted Verification Kernel (TVK Core, Layer 0)** | **Python 3.11+ + Pure Stdlib (`collections`, `hmac`, `hashlib`, `sqlite3`, `ipaddress`) + Pydantic v2** | **Genesis / Custom** | Keeps Trusted Computing Base compact at **`1,229` non-blank / `1,423` raw LOC** across the 6 core TCB files (`contracts.py`, `taint.py`, `n1_solver.py`, `ledger.py`, `latch.py`, `tvk.py`; strictly `< 1,500`-LOC ceiling, `FM-C5-3`), zero external graph/crypto sprawl inside the critical gate, `< 50 ms` target p99 verification latency (`< 15 ms` $N-1$ math). | Python PSF / MIT (`Pydantic v2`) |
| **Control Plane API & Idempotency Layer (Layer 0)** | **FastAPI `0.141.1` + Uvicorn `0.40.0` + `Idempotency-Key` header** | **Commodity** | Typed OpenAPI schemas map cleanly to `CausalProofBundle` (`CPB`) & `SymptomEOP`; native async SSE/WebSocket support for live dashboard updates; adopts Stripe-style idempotent retries. | MIT (`FastAPI`), BSD (`Uvicorn`) |
| **`PoEM` Execution Ledger & State Store (Layer 0 -> Tier 2)** | **SQLite WAL (`sqlite3`) + Append-Only JSONL** *(Tier 0)* $\rightarrow$ **Postgres + KMS WORM** *(Tier 2)* | **Custom over Commodity** | Zero-ops local ACID file persistence for Tier 0 (`$0/mo`), cryptographically chained via `HMAC-SHA256` to defeat `FARMA` memory forgery (`arXiv:2608.16032`). | Python Stdlib / PostgreSQL License |
| **Telemetry & Fault Sandbox (Layer 1)** | **OpenTelemetry traces/spans + Prometheus (`prometheus_client 0.26.0`) + Docker Compose 3-tier demo (`Gateway -> Orders -> Postgres/Redis`)** | **Commodity** | Vendor-agnostic telemetry prevents Datadog ingestion lock-in; lightweight Docker microservices reproduce `DB Pool Saturation`, `Bad Deploy SHA`, `OOM Crash Loop`, and `AI Oops Poison Log` deterministically (`§6`). | Apache-2.0 (`OTel`, `Prom`, `prometheus_client`) |
| **Untrusted GenAI Investigator & `§5.1` Eval (Layer 2)** | **Provider-agnostic adapter (`OpenAI / Gemini / Anthropic / local vLLM` via `httpx 0.28.1` / `LangGraph 1.2.11`) + Offline Deterministic Mock Fallback** | **Product / Commodity** | Swappable adapter obeys **`<= 15 s` / max 2-retry** budget (`FM-C5-7`), scrubs PII before outbound calls, and **never self-grades**: evaluated deterministically by TVK (`Causal Path`, `Grounding`, `Taint`, `$N-1$`). Works offline with zero API keys via deterministic mode. | Apache-2.0 / MIT (`httpx`, `LangGraph`) |
| **Symptom EOP & Remediation Engine (Layer 3)** | **Declarative YAML/JSON EOP Catalog (`PyYAML 6.0.3`) + Docker/K8s `--dry-run=server` Adapter + `30s` Hold-Window Guard + Erlang `MaxR`/`MaxT` Latch** | **Custom** | Pre-certified symptom procedures (inspired by post-TMI nuclear EOPs) satisfy **EU DORA RTS `2024/1774` Art. 17**; hold-window auto-rollback (`§3.5`) & unchanged-SHA latch (`§4.1`) stop Loop R2 masking. | MIT (`PyYAML`) |
| **Operational UX Dashboard (Layer 4)** | **React + TypeScript + Vite + Tailwind CSS (`Node v22.19.0`, `npm`)** | **Commodity** | Renders service topology, live incident stream, CPB causal path trace, **3-Line HITL Proof Card** (`Diff + Span + N-1 Delta + Rollback Token`), 4 TVK Eval gauges (`§5.1`), `PoEM` chain inspector, and 1-click fault triggers (`§3.6`). | MIT (`React`, `Vite`, `Tailwind`) |
| **Testing, Property Fuzzing & Load Eval (Wave 2)** | **`pytest 9.2.0` + `pytest-asyncio` + `httpx.AsyncClient` + `hypothesis` (optional/stdlib property fuzz) + Python load driver** | **Commodity** | Automates TVK invariant fuzzing, `EXP-01..04` benchmark suites (`N=60` $N-1$, `10k` storm Monte Carlo, `N=50` `AI Oops`/`FARMA`, `N=40` noisy CPB), and `p99 < 50ms` assertions. | MIT (`pytest`) |
| **Cloud Deployment Target (Layer 5, `§5.2`)** | **Docker + Google Cloud Run / Fly.io / AWS ECS (or cloud VM w/ Docker Compose)** | **Commodity** | Deploys the Control Plane + Dashboard + Target Sandbox in `<$25/mo` Tier 0 budget (`MZ_SYSDESIGN`), keeping TVK out-of-band from simulated target containers (`FM-C5-3`). | Managed Cloud Runtime |

---

## 3. Scale Tier Evolution & Cost Profile (`mz-sysdesign` Grounded)

| Dimension | **Tier 0: TRIVORA Demo / Base** *(Built Now)* | **Tier 1: Shadow Design Partner** | **Tier 2/3: Enterprise EU DORA HA** |
| :--- | :--- | :--- | :--- |
| **Throughput & Scope** | `< 20 QPS`, 1 sandbox cluster, 4 Starter EOPs | `20–2,000 QPS`, 3–5 partner K8s clusters | `2K–100K+ QPS`, multi-region out-of-band HA |
| **TVK Runtime** | Single FastAPI (`uvicorn`) process, `1,229` non-blank / `1,423` raw TCB LOC (`< 1,500` ceiling) | 2–4 stateless pods + Redis dedup cache | Out-of-band Rust/Go `< 1,500`-LOC TVK + OPA/PDB fence |
| **Ledger Persistence** | Local SQLite WAL + JSONL HMAC chain | Managed Postgres + KMS HMAC signing | Multi-AZ Postgres + S3 Object Lock WORM `PoEM` |
| **GenAI Plane** | `httpx` BYO-LLM (`<= 15s` / 2 retries) + offline fallback | Async worker queue + PII NER scrubber | Customer-VPC `vLLM` / PrivateLink + token-bucket storm cap |
| **Est. Monthly Infra** | **`$0 – $25 / mo`** (`~$0.053/run` var LLM `[HYPOTHESIS]`) | `$50 – $800 / mo` | `$2,000 – $25,000 / mo` |
| **Upgrade Trigger** | Moving to real customer K8s clusters / multi-user RBAC | `> 50` clusters, DORA WORM audit mandate, or `> 100` concurrent storm runs | — |

---

## 4. Environment Configuration & Secret Hygiene

Create `.env` from `.env.example` (never commit secrets):

```bash
# Control Plane & Security (Layer 0)
SENTINEL_HMAC_SECRET=dev-local-change-in-prod-32bytes
SENTINEL_LEDGER_PATH=./data/poem_ledger.db
SENTINEL_N1_ALPHA=0.75
SENTINEL_TELEMETRY_TTL_SEC=10.0
SENTINEL_HOLD_WINDOW_SEC=30.0
SENTINEL_LATCH_MAX_R=3
SENTINEL_LATCH_WINDOW_SEC=300

# Untrusted GenAI Investigator (Layer 2 — Optional; Offline Deterministic Fallback works with NO key)
SENTINEL_LLM_PROVIDER=mock          # mock | openai | gemini | anthropic | openai_compat
SENTINEL_LLM_API_KEY=
SENTINEL_LLM_MODEL=
SENTINEL_LLM_TIMEOUT_SEC=15.0
SENTINEL_LLM_MAX_RETRIES=2

# Target Sandbox / Actuator Mode (Layer 1 & 3)
SENTINEL_ACTUATOR_MODE=sandbox      # sandbox | docker | k8s_dryrun (wired in wire_control_plane)
SENTINEL_TARGET_BASE_URL=http://localhost:8010

# CORS, Rate Limiting & Read Auth Hardening (optional overrides)
SENTINEL_CORS_ORIGINS=              # comma-separated origins in prod
SENTINEL_RATE_LIMIT_MAX=30          # mutating POSTs per window per client
SENTINEL_RATE_LIMIT_WINDOW_SEC=10.0
SENTINEL_REQUIRE_AUTH_FOR_READS=false
```

**Zero-Key Offline Guarantee:** Setting `SENTINEL_LLM_PROVIDER=mock` runs deterministic structured CPB synthesis + simulated failure/poisoning test modes so CI suites, `EXP-01..03`, and offline `A6` demo backups work with **zero external API dependency**.

---

## 5. Stack-On Plugin Architecture (`sentinel_pcc/extensions.py`)

Any new feature stacked onto Layer 0 registers cleanly through `ExtensionRegistry` without modifying core TVK invariants:

1. **Stack New Symptom EOP:** Add a signed `SymptomEOP` entry (`eop_id`, `trigger_domain`, `allowed_actions`, `max_blast_radius_pct`, `requires_hitl`, `rollback_template`) and register via `registry.register_eop(eop)`.
2. **Stack New Telemetry Adapter:** Implement `TelemetrySource.fetch_snapshot() -> TelemetrySnapshot` (e.g., Prometheus PromQL scraper, OTel OTLP span collector, or mock chaos emitter) and register via `registry.register_telemetry("prom", adapter)`.
3. **Stack New AI Investigator:** Implement `AIInvestigator.investigate(snapshot, registry) -> CausalProofBundle` (e.g., Gemini, OpenAI, LangGraph multi-agent, or local `vLLM`). Output *must* pass TVK's zero-LLM `verify()` airlock—no investigator ever receives actuator credentials.
4. **Stack New Recovery Actuator:** Implement `RecoveryActuator.dry_run(intent)` and `execute(intent)` (e.g., Docker Compose restart/scale, Kubernetes `--dry-run=server` + Argo Rollouts, feature-flag toggle) and register via `registry.register_actuator("docker", actuator)`.
5. **Stack New Eval / Export Hook:** Implement `EvalHook.on_verdict(verdict)` (e.g., EU DORA Art. 19 JSON/PDF incident reporter or Slack/PagerDuty 3-Line Proof Card notifier).
