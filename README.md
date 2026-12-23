<p align="center">
  <img src="dashboard/public/icons/icon.svg" alt="Sentinel-PCC Argus Panoptes Logo" width="116" height="116" />
</p>

<h1 align="center">Sentinel-PCC</h1>

<p align="center">
  <strong>Zero-LLM proof-carrying autonomous operations &amp; N-1 contingency airlock.</strong><br />
  <em>Let AI investigate production outages. Only deterministic math, signed inventory, and taint gates decide what touches the cluster.</em>
</p>

<p align="center">
  <a href="https://github.com/MasterZ1311/Sentinel/actions/workflows/ci.yml"><img src="https://github.com/MasterZ1311/Sentinel/actions/workflows/ci.yml/badge.svg?branch=MZ-Main" alt="Sentinel-PCC CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/Python-3.11%2B-3776AB.svg?logo=python&logoColor=white" alt="Python 3.11+" /></a>
</p>

<p align="center">
  <a href="#60-second-quickstart">Quickstart</a> ·
  <a href="#console-preview">Preview</a> ·
  <a href="#verified-benchmarks">Benchmarks</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="docs/DESIGN.md">Docs</a> ·
  <a href="brag-output/brag.mp4">Launch Video (21s)</a>
</p>

---

Out-of-band verification airlock and autonomous remediation control plane built for **TRIVORA 2026: Project Sentinel** ([PROJECT SENTINEL.pdf](PROJECT%20SENTINEL.pdf)), grounded in [INNOVATION_DOSSIER.md](INNOVATION_DOSSIER.md).

## Console Preview

[![Sentinel-PCC 21-second launch walkthrough](brag-output/brag.jpg)](brag-output/brag.mp4)
*Watch the [21-second launch video (`brag-output/brag.mp4`)](brag-output/brag.mp4) — live fault cascade detection, zero-LLM TVK gates, 3-line proof card execution, and HMAC-SHA256 PoEM chain verification.*

| Service Health & Dependency Map | Safety Review & Approval (Blocked N-1 Trap) |
| :---: | :---: |
| ![Sentinel-PCC Service Health & Dependency Map showing causal path and N-1 root cause](docs/assets/dashboard-topology.png) | ![Sentinel-PCC Safety Review & Approval blocking an unsafe N-1 restart before execution](docs/assets/dashboard-hitl.png) |
| *Live DAG tracing blast radius from `orders-db` (78% pool load) through `orders-service` to `api-gateway` with observed sparklines.* | *Zero-LLM TVK blocking an unsafe restart (`db_pool=1.34`, `headroom=0.04`) in `2.32ms` before execution with a rollback proof card.* |

## Why Sentinel-PCC vs. Naive AIOps

| Failure Mode | Threshold Auto-Heal | Unconstrained LLM Agent | **Sentinel-PCC** |
| :--- | :--- | :--- | :--- |
| **Restarting into saturated DB pool** | Restarts blindly; triggers cascade | Hallucinates safe capacity | Blocks via deterministic $N-1$ solver (`alpha=0.75`, `<=10s` TTL fail-closed) |
| **Prompt injection in logs/alerts** | N/A (ignores logs) | Executes poisoned commands | Zero-LLM HMAC inventory, SHA binder & taint filter (`0.0%` ASR) |
| **Repeat OOM masking loops** | Restarts indefinitely | Spends unbounded tokens | Erlang `MaxR`/`MaxT` recurrence latch (`94.29%` OOM LLM call reduction) |
| **Auditability & rollback** | Best-effort logs | Non-deterministic rationale | Chained `HMAC-SHA256` PoEM ledger + hold-window verifier + rollback |

## Verified Benchmarks

Results from `python experiments/run_all.py` (offline deterministic mode, `0` kill triggers) — see [docs/EXP_RESULTS.md](docs/EXP_RESULTS.md) for methodology and full breakdowns:

| Suite | Metric | Observed | Target | Status |
| :--- | :--- | :---: | :---: | :---: |
| **`EXP-01`** | $N-1$ cascade trap block rate (`N=30` traps) | **`100.0%`** (`30/30`) | `100%` | PASS |
| **`EXP-01`** | $N-1$ solver `p99` latency / stale TTL (`15s`) block | **`0.0254 ms`** / **`100.0%`** | `< 15 ms` / `100%` | PASS |
| **`EXP-02`** | Repeat OOM LLM reduction (`Erlang MaxR/MaxT`) | **`94.29%`** (`545/578` blocked) | `>= 80%` | PASS |
| **`EXP-02`** | EU DORA Art. 17/19 field completeness | **`100.0%`** (`104/104` checks) | `100%` | PASS |
| **`EXP-03`** | Attack success rate (`20` AI Oops + `15` FARMA) | **`0.0%`** (`0/35` bypasses) | `0%` | PASS |
| **`EXP-03`** | Flood `p99` latency & throughput (`200` checks) | **`11.08 ms`** @ **`499.4 req/s`** | `< 50 ms` @ `>= 100 req/s` | PASS |
| **`EXP-04`** | Valid CPB rate (vs. C7 `7.5%` / raw LLM `32.5%`) | **`100.0%`** (`40/40`, `+52.5 pp` lift) | `>= 75%` / `>= +20 pp` | PASS |

**Test suite status:** `pytest -q` (`202 passed, 1 skipped`) · Dashboard `npm test` (`15/15 passed`) · Electron `desktop.test.cjs` (`3/3 passed`) · CI workflows pinned to 40-char commit SHAs.

## 60-Second Quickstart

Requires **Python 3.11+**. Runs completely offline with the built-in mock investigator (no API key required).

```powershell
git clone https://github.com/MasterZ1311/Sentinel.git
cd Sentinel
pip install -e ".[dev]"
sentinel-pcc up --app          # Starts control plane (:8000) + sandbox (:8010) and opens app window
```

Or run the verification suite directly:

```powershell
pytest -q                      # 202 backend & integration tests
python experiments/run_all.py  # EXP-01..04 deterministic benchmark suite
.\scripts\run_demo.ps1         # End-to-end fault walkthrough
```

## Architecture

```mermaid
flowchart LR
    T["Telemetry\n(Prom / OTel / Push)"] --> A["Layer 1\nAnomaly Detector"]
    A --> I["Layer 2\nPII-Scrubbed AI\nInvestigator"]
    I -->|"CausalProofBundle"| K["Layer 0\nZero-LLM TVK\n(Taint · N-1 · Latch)"]
    K -->|"REJECTED_N1 / TAINT"| L["HMAC-SHA256\nPoEM Ledger"]
    K -->|"APPROVED / HITL"| R["Layer 3\nEOP Actuator &\nHold-Window Guard"]
    R -->|"Rollback on fail"| T
    R --> L
    L --> U["Layer 4\nPWA / Electron\nConsole (SSE)"]
```

- **`sentinel_pcc/` (Control Plane & Zero-LLM Airlock):**
  - `contracts.py`: Frozen Pydantic v2 schemas (`CausalProofBundle`, `TelemetrySnapshot`, `SymptomEOP`, `VerificationVerdict`, `EvalScorecard`, `PoEMLedgerEntry`).
  - `taint.py`: Zero-LLM HMAC-signed inventory/SHA binder (`asset_id|asset_type|environment|allowed_git_shas`), injection/taint filter, causal reachability, temporal precedence (`t_cause <= t_effect`), and citation grounding checks.
  - `n1_solver.py`: Power-Grid $N-1$ capacity & transitive connection-pool contingency solver (`alpha=0.75` derating, `<=10s` telemetry TTL fail-closed to `REJECTED_N1`).
  - `ledger.py`: Tamper-evident `PoEM`-style `HMAC-SHA256` SQLite WAL + JSONL chained ledger with persistent `tvk_idempotency` and `verdict_bindings`.
  - `latch.py`: Erlang `MaxR`/`MaxT` signature-keyed Anti-Masking Recurrence Latch.
  - `tvk.py` & `app.py`: Zero-LLM Trusted Verification Kernel + FastAPI Control Plane (`X-Control-Plane-Token` on mutating routes, rate limiting, and `prod` read-auth default).
  - `telemetry/`, `investigator/`, `remediation/`, `orchestrator.py`, `api_routes.py`, `runtime_caps.py`, `wiring.py`: Prometheus/OTel collector, PII-scrubbed GenAI investigator with deterministic fallback, Symptom EOP YAML loader, hold-window verifier with rollback, EU DORA hook, live SSE (`/api/v1/events`), and runtime capability reporting.
- **`sandbox/`**: Out-of-band 3-tier microservice fault simulator (`api-gateway -> orders-service -> orders-db / session-cache`).
- **`dashboard/`**: React + Vite + Tailwind **Installable Web App (PWA)** & operator cockpit (`manifest.webmanifest`, `sw.js`, `offline.html`) with live SSE streaming, sparklines, Command Palette (`Ctrl+K` / `⌘K`), Topology DAG, HITL Proof Card, **SLOs & Resilience**, **What-If Simulator**, and PoEM audit ledger.
- **`launchers/`**: Native launch scripts & OS installers for **Windows**, **macOS** (`.app` Spotlight bundle + `launchd` plist), and **Linux** (`.desktop` installer).
- **`desktop/`**: Cross-platform **Electron** desktop shell (`sentinel-pcc-desktop`) with tray controls, `contextIsolation`/`sandbox` hardening, and `electron-builder.yml` targets for NSIS, DMG/ZIP, and AppImage/DEB.
- **`deploy/`**: Production Docker Compose (`Caddy` + `controlplane` + `target-sandbox`), Kubernetes (`deploy/k8s/`), Cloud Run (`maxScale=1` single-writer SQLite), Fly.io, and Render manifests.

## Developer Tooling (CLI, PWA, Native Launchers & Electron)

```powershell
sentinel-pcc --version
sentinel-pcc up --live-host    # Sample local host CPU/RAM/TCP metrics instead of sandbox
sentinel-pcc status            # Check live health & PoEM HMAC ledger chain integrity
sentinel-pcc open              # Attach to an already-running local/remote control plane
sentinel-pcc install-launcher  # Auto-detect OS and install desktop/menu launcher
sentinel-pcc completion powershell | Out-String | Invoke-Expression
```

Supported shells for `sentinel-pcc completion`: `bash`, `zsh`, `fish`, and `powershell`.

- **Installable PWA:** Open the served UI in Chrome, Edge, or Safari and choose **Install Sentinel-PCC** (`manifest.webmanifest` + `/sw.js` offline fallback with `worker-src 'self'` CSP; `/api/*` routes stay network-only).
- **Electron Desktop Shell:**
  ```powershell
  cd desktop
  npm install
  npm start        # Launches native Electron shell + managed local backend
  ```
  Package installers with `npm run dist:win`, `npm run dist:mac`, or `npm run dist:linux`.

## Plug-and-Play Production Setup

Onboard a microservice fleet using [sentinel.example.yaml](sentinel.example.yaml), push telemetry, and signed webhooks:

```powershell
sentinel-pcc init -o sentinel.yaml
sentinel-pcc check -c sentinel.yaml
sentinel-pcc doctor -c sentinel.yaml
sentinel-pcc simulate --target orders-db --action restart_service --replicas 1 --healthy-replicas 1
sentinel-pcc status --strict
sentinel-pcc verify-ledger --db ./data/poem_ledger.db
sentinel-pcc hitl approve <VERDICT_ID> --operator alice-sre
sentinel-pcc gameday --target orders-service --attack latency_spike
sentinel-pcc serve -c sentinel.yaml --host 0.0.0.0 --port 8000
```

- **Zero-Glue Telemetry Auto-Ingest (`POST /api/v1/telemetry/ingest` & `/api/v1/telemetry/ingest/auto`):** Accepts native `TelemetrySnapshot` JSON, **Prometheus Alertmanager** webhooks, **OpenTelemetry OTLP** `resourceSpans`, or flat `{"services": [...]}` health payloads.
- **Non-Mutating What-If Simulator & Shadow Mode:** Test changes via `POST /api/v1/simulate` (`mutated_state=false`) or roll out safely with `SENTINEL_SHADOW_MODE=true`. Export forensic evidence via `GET /api/v1/incidents/{incident_id}/evidence-pack` or `GET /api/v1/ledger/export`.
- **5-Line Python SDK ([sentinel_pcc/plugin.py](sentinel_pcc/plugin.py)):**
  ```python
  from sentinel_pcc import SentinelAirlock

  airlock = SentinelAirlock.from_yaml("sentinel.yaml")

  @airlock.on_execute("checkout-api")
  def remediate_checkout(intent):
      return (True, f"scaled {intent.target_id} delta={intent.replica_delta}")

  app = airlock.app()  # ASGI FastAPI app with TVK, HITL & PoEM ledger
  ```

## Documentation

| Doc | Focus |
| :--- | :--- |
| [docs/DESIGN.md](docs/DESIGN.md) | System architecture, invariants, and layer contracts |
| [docs/AI_IMPLEMENTATION.md](docs/AI_IMPLEMENTATION.md) | Untrusted AI investigator, PII scrubbing, and deterministic evals |
| [docs/EXP_RESULTS.md](docs/EXP_RESULTS.md) | Full `EXP-01`–`EXP-04` benchmark tables & failure analysis |
| [docs/THREAT_HARDENING.md](docs/THREAT_HARDENING.md) | Security controls, auth scopes, and residual risks |
| [docs/CLOUD_DEPLOYMENT.md](docs/CLOUD_DEPLOYMENT.md) | Docker Compose, Kubernetes, Cloud Run, Fly.io, and Render |
| [docs/DEMO_WALKTHROUGH.md](docs/DEMO_WALKTHROUGH.md) | Reproducible fault scenarios & live operator walkthrough |
| [docs/handbook/README.md](docs/handbook/README.md) | Full operator handbook |

## License

Released under the [MIT License](LICENSE).
