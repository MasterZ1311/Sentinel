<p align="center">
  <img src="dashboard/public/icons/icon.svg" alt="Sentinel-PCC Argus Panoptes Logo" width="112" height="112" />
</p>

<h1 align="center">Sentinel-PCC — Proof-Carrying Autonomous Operations &amp; N-1 Contingency Airlock</h1>

<p align="center">
  <a href="https://github.com/MasterZ1311/Sentinel/actions/workflows/ci.yml"><img src="https://github.com/MasterZ1311/Sentinel/actions/workflows/ci.yml/badge.svg?branch=MZ-Main" alt="Sentinel-PCC CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/Python-3.11%2B-3776AB.svg?logo=python&logoColor=white" alt="Python 3.11+" /></a>
</p>

Out-of-band, zero-LLM verification airlock and autonomous remediation control plane for **TRIVORA 2026: Project Sentinel** ([PROJECT SENTINEL.pdf](PROJECT%20SENTINEL.pdf)), grounded in [INNOVATION_DOSSIER.md](INNOVATION_DOSSIER.md).

## Console Preview

![Sentinel-PCC Service Health & Dependency Map showing causal path and N-1 root cause](docs/assets/dashboard-topology.png)
*Live Service Health & Dependency Map tracing causal blast radius from `orders-db` (78% pool saturation) through `orders-service` to `api-gateway` with observed telemetry sparklines.*

![Sentinel-PCC Safety Review & Approval blocking an unsafe N-1 restart before execution](docs/assets/dashboard-hitl.png)
*Zero-LLM Trusted Verification Kernel blocking an unsafe restart (`db_pool=1.34`, `headroom=0.04`) in `1.52ms` before execution, with causal evidence and rollback proof card.*

## Architecture Overview (Layers 0–4)
- **`sentinel_pcc/` (Control Plane & Zero-LLM Verification Airlock):**
  - `contracts.py`: Frozen Pydantic v2 schemas (`CausalProofBundle`, `TelemetrySnapshot`, `SymptomEOP`, `VerificationVerdict`, `EvalScorecard`, `PoEMLedgerEntry`).
  - `taint.py`: Zero-LLM HMAC-signed inventory/SHA binder (signing `asset_id|asset_type|environment|allowed_git_shas`), injection/taint filter, consistent-direction causal reachability, temporal precedence (`t_cause <= t_effect`), and citation grounding checks.
  - `n1_solver.py`: Power-Grid $N-1$ capacity & transitive connection-pool contingency solver (`alpha=0.75` derating, `<=10s` telemetry TTL fail-closed to `REJECTED_N1`).
  - `ledger.py`: Tamper-evident `PoEM`-style `HMAC-SHA256` SQLite WAL + JSONL chained ledger with persistent `tvk_idempotency` and `verdict_bindings`.
  - `latch.py`: Erlang `MaxR`/`MaxT` signature-keyed Anti-Masking Recurrence Latch.
  - `tvk.py` & `app.py`: Zero-LLM Trusted Verification Kernel + FastAPI Control Plane (`X-Control-Plane-Token` on all mutating routes including `POST /api/v1/verify` and `POST /api/v1/incidents/{id}/approve`, plus rate limiting and `prod` read-auth default).
  - `telemetry/`, `investigator/`, `remediation/`, `orchestrator.py`, `api_routes.py`, `runtime_caps.py`, `wiring.py`: Prometheus/OTel collector (lazy-isolated from `sandbox/`), PII-scrubbed GenAI investigator with deterministic fallback, Symptom EOP YAML loader, hold-window verifier with guaranteed rollback, EU DORA compliance hook, live SSE state streaming (`/api/v1/events`), and truthful runtime capability reporting.
- **`sandbox/`**: Out-of-band 3-tier microservice fault simulator (`api-gateway -> orders-service -> orders-db / session-cache`).
- **`dashboard/`**: React + Vite + Tailwind **Installable Web App (PWA)** & operator cockpit (`manifest.webmanifest`, `sw.js`, `offline.html`) with live SSE event streaming (`/api/v1/events`) + adaptive polling, observed telemetry trend sparklines, Command Palette (`Ctrl+K` / `⌘K`), Topology DAG, HITL Proof Card, **SLOs & Resilience** diagnostics, **What-If Simulator**, and PoEM audit ledger.
- **`launchers/`**: Native desktop launch scripts & OS installers for **Windows** (`launchers/windows/Sentinel-PCC.cmd`, `Install-Windows-App.ps1`), **macOS** (`launchers/macos/Sentinel-PCC.command`, `build_macos_app.sh` `.app` Spotlight bundle + `launchd` plist), and **Linux** (`launchers/linux/sentinel-pcc.sh`, `.desktop` installer).
- **`desktop/`**: Cross-platform **Electron** desktop shell (`sentinel-pcc-desktop`) with tray controls, native menu shortcuts, `contextIsolation`/`sandbox` hardening, and `electron-builder.yml` packaging for Windows NSIS, macOS DMG/ZIP, and Linux AppImage/DEB.
- **`deploy/`**: Production Docker Compose (`Caddy` + `controlplane` + `target-sandbox`), Kubernetes (`deploy/k8s/`), Cloud Run (`maxScale=1` single-writer SQLite), Fly.io, and Render manifests.
- **`docs/`**: [DESIGN.md](docs/DESIGN.md), [AI_IMPLEMENTATION.md](docs/AI_IMPLEMENTATION.md), [CLOUD_DEPLOYMENT.md](docs/CLOUD_DEPLOYMENT.md), [DEMO_WALKTHROUGH.md](docs/DEMO_WALKTHROUGH.md), [EXP_RESULTS.md](docs/EXP_RESULTS.md), and [docs/handbook/](docs/handbook/README.md).

## Developer Tooling: Web App (PWA), Desktop & Native Launchers

Sentinel-PCC runs like Docker Desktop / GitHub CLI — use it from the terminal, install it as a browser PWA, double-click native Windows/macOS/Linux launchers, or package the Electron desktop app:

1. **One-Command Local Stack & Native Window (`sentinel-pcc up`):**
   ```powershell
   pip install -e .
   sentinel-pcc --version
   sentinel-pcc up --app          # Starts control plane (:8000) + sandbox (:8010) and opens native app window
   sentinel-pcc up --live-host    # Samples local host CPU/RAM/TCP metrics instead of sandbox
   sentinel-pcc status            # Checks live health & PoEM HMAC ledger chain integrity
   sentinel-pcc open              # Attaches to an already-running local/remote control plane
   sentinel-pcc completion powershell | Out-String | Invoke-Expression
   ```
   Supported shells for `sentinel-pcc completion`: `bash`, `zsh`, `fish`, and `powershell`.

2. **Native OS Launchers (`Windows` / `macOS` / `Linux`):**
   - **CLI Installer (auto-detects OS):** `sentinel-pcc install-launcher`
   - **Windows:** Double-click `launchers/windows/Sentinel-PCC.cmd` or run `powershell -ExecutionPolicy Bypass -File launchers/windows/Install-Windows-App.ps1` to install Start Menu + Desktop shortcuts (`Sentinel-PCC.lnk`, `Stop Sentinel-PCC.lnk`).
   - **macOS:** Double-click `launchers/macos/Sentinel-PCC.command` or build a Spotlight `.app` bundle via `bash launchers/macos/build_macos_app.sh --install`.
   - **Linux:** Run `bash launchers/linux/install-linux-app.sh` to install `sentinel-pcc.desktop` & launcher icon into XDG applications.

3. **Installable Web App (PWA) & Electron Desktop Shell (`desktop/`):**
   - **PWA:** Open the served UI in Chrome/Edge/Safari and choose **Install Sentinel-PCC** (`manifest.webmanifest` + `/sw.js` offline fallback with `worker-src 'self'` CSP; API routes stay network-only).
   - **Desktop Shell:**
     ```powershell
     cd desktop
     npm install
     npm start                  # Launches native Electron shell + managed local backend
     ```
     Package installers (`NSIS` / `DMG` / `AppImage` / `deb`) with `npm run dist:win`, `npm run dist:mac`, or `npm run dist:linux`.

4. **Dashboard Keyboard Shortcuts & Diagnostics:**
   - Press `Ctrl+K` (`⌘K` on macOS) anywhere in the console to open the **Command Palette** (switch views, trigger fault scenarios, run scans, open What-If Simulator, or configure remote endpoint URL & CLI setup).

## Plug-and-Play Production Quickstart
Onboard any production microservice fleet in minutes using `sentinel.yaml` + Push Telemetry + Signed Webhooks (or the Python SDK):

1. **CLI Drop-in & Doctor Audit (`sentinel.yaml` sidecar):**
   ```powershell
   pip install -e .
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
   See [sentinel.example.yaml](sentinel.example.yaml) for declarative service registration, custom EOP YAML loading, `telemetry.mode: push`, `guardrails.shadow_mode`, and `actuator.mode: webhook` (HMAC-SHA256 `X-Sentinel-Signature`).

2. **Zero-Glue Telemetry Auto-Ingest (`POST /api/v1/telemetry/ingest` & `/api/v1/telemetry/ingest/auto`):**
   Push native `TelemetrySnapshot` JSON, raw **Prometheus Alertmanager** webhooks, **OpenTelemetry OTLP** `resourceSpans`, or flat `{"services": [...]}` health payloads directly with `X-Control-Plane-Token`.

3. **Non-Mutating What-If Gate Simulator (`POST /api/v1/simulate`), Shadow Mode & Forensic Evidence Packs:**
   - Test any proposed change live against $N-1$ capacity math, Signed Inventory, EOP blast radius, and Erlang Latch with `POST /api/v1/simulate` or the **What-If Simulator** modal in the dashboard (`mutated_state=false`).
   - Roll out safely with `SENTINEL_SHADOW_MODE=true` (`execution_status="shadow_verified"`), and export complete forensic dossiers via `GET /api/v1/incidents/{incident_id}/evidence-pack` or `GET /api/v1/ledger/export`.

4. **5-Line Python SDK ([sentinel_pcc/plugin.py](sentinel_pcc/plugin.py)):**
   ```python
   from sentinel_pcc import SentinelAirlock

   airlock = SentinelAirlock.from_yaml("sentinel.yaml")

   @airlock.on_execute("checkout-api")
   def remediate_checkout(intent):
       return (True, f"scaled {intent.target_id} delta={intent.replica_delta}")

   app = airlock.app()  # ASGI FastAPI app with TVK, HITL & PoEM ledger
   ```

## Quickstart (Simulator & Tests)
```powershell
python -m pytest -q
.\scripts\run_demo.ps1
```

Or run components manually:
```powershell
uvicorn sandbox.target_app:app --port 8010
uvicorn sentinel_pcc.app:app --port 8000
```
