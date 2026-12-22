# Sentinel-PCC Server & USB Deployment Guide (Production Runbook)

This guide explains **exactly** how to copy Sentinel-PCC onto a USB pen drive, install it on a real company server (online or completely air-gapped/offline), configure `sentinel.yaml` and security secrets, connect your servers/databases/computers, and verify everything under load.

---

## 1. Is a YAML File the "Package" You Install? (Important Clarification)

**No — partially right, with one critical distinction:**

| Item | What It Actually Is | Role on the Server |
| :--- | :--- | :--- |
| **`sentinel_pcc/` + `pyproject.toml`** | **The software package** | Installed once into Python (`pip install -e .`). Runs the FastAPI control plane, TVK airlock, N-1 solver, PoEM ledger, and CLI (`sentinel-pcc`). |
| **`dashboard/dist/`** | **The pre-built web UI** | Static React/Vite bundle served at `/` by the control plane. Copy it directly — **Node.js is not required on the server** as long as `dashboard/dist/` is included. |
| **`eops/starter_eops.yaml`** | **Pre-certified EOP runbooks** | Defines symptom-based allowed actions (`EOP-OOM-CLAMP`, `EOP-BAD-SHA-ROLLBACK`, `EOP-DB-POOL-THROTTLE`, `EOP-TRAFFIC-SCALE`) and blast-radius caps. |
| **`sentinel.yaml`** | **The configuration file (NOT an installer)** | Tells Sentinel which **real company services, databases, Git SHAs, SLOs, telemetry mode (`push`), actuator mode (`webhook`/`memory`), and guardrails** to use. |
| **Environment Variables (`.env`)** | **Secrets & runtime flags** | Holds tokens (`SENTINEL_CONTROL_PLANE_TOKEN`, `SENTINEL_INGEST_TOKEN`, `SENTINEL_APPROVER_TOKEN`), `SENTINEL_HMAC_SECRET`, LLM keys, and SSRF allowlists. **Never commit secrets into `sentinel.yaml` or Git.** |

> **Summary:** Copy the project folder to your USB drive -> install the **Python package** (`pip install -e .`) -> edit **`sentinel.yaml`** -> set **production secrets** -> start **`sentinel-pcc serve -c sentinel.yaml`** (single worker!).

---

## 2. What to Copy onto Your USB Pen Drive

### Required Files (Minimum Production Bundle)
```text
Project Sentinel/
├── pyproject.toml
├── sentinel.yaml              # Edit with your real services & Git SHAs
├── sentinel_pcc/              # Core control plane & CLI Python code
├── eops/
│   └── starter_eops.yaml      # Pre-certified Symptom EOP catalog
├── dashboard/
│   └── dist/                  # Pre-built production web console (no Node.js needed on server)
├── deploy/                    # Optional: Docker/Caddy/K8s manifests
├── launchers/                 # Optional: OS launch helpers
└── wheels/                    # REQUIRED ONLY if the server has NO internet (see below)
```

> **Skip copying:** `dashboard/node_modules/`, `.venv/`, `.pytest_cache/`, `__pycache__/`, `data/*.db`, and `sandbox/` (only needed for demo simulation drills).

### If Your Server Has NO Internet (Air-Gapped USB Transfer)
Before unplugging the USB drive from a machine that *does* have internet and the **same OS/Python version** (Python 3.11+):
```powershell
# On Windows / Linux build machine with internet:
mkdir wheels
pip download -d wheels fastapi>=0.115.0 pydantic>=2.8.0 pydantic-settings>=2.4.0 uvicorn>=0.30.0 httpx>=0.27.0 prometheus-client>=0.20.0 pyyaml>=6.0.0
```
Copy the resulting `wheels/` directory onto the USB drive alongside the project folder.

---

## 3. Server Prerequisites

- **OS:** Linux (Ubuntu 22.04+, Debian 12+, RHEL 9+) or Windows Server 2022+ / Windows 11.
- **Python:** `3.11` or newer (`python3 --version` / `python --version`).
- **Disk & Memory:** `>= 512 MB` RAM (`1 GB+` recommended), `>= 500 MB` free disk for SQLite WAL ledger + DORA reports.
- **Network Ports:**
  - `8000/tcp` (or behind HTTPS reverse proxy on `443/tcp`) for the web dashboard, API, and telemetry ingest.
  - Outbound `443/tcp` *only* if using `actuator.mode: webhook` or an external LLM API.
- **No Node.js required** on the server if `dashboard/dist/` is already built.

---

## 4. Step-by-Step Installation on the Server

### Option A: Linux Server (Ubuntu / Debian / RHEL)
```bash
# 1. Copy from USB drive to /opt/sentinel-pcc
sudo mkdir -p /opt/sentinel-pcc /var/lib/sentinel-pcc/checkpoints
sudo cp -r /mnt/usb/"Project Sentinel"/* /opt/sentinel-pcc/
cd /opt/sentinel-pcc

# 2. Create isolated virtual environment & install package
python3 -m venv .venv
source .venv/bin/activate

# If server HAS internet:
pip install --upgrade pip
pip install -e .

# If server is AIR-GAPPED (no internet):
pip install --no-index --find-links ./wheels -e . --no-build-isolation

# 3. Verify CLI installation
sentinel-pcc --version
```

### Option B: Windows Server
```powershell
# 1. Copy from USB drive (e.g. E:\) to C:\Sentinel-PCC
New-Item -ItemType Directory -Force -Path "C:\Sentinel-PCC","C:\Sentinel-PCC\data\checkpoints" | Out-Null
Copy-Item -Recurse "E:\Project Sentinel\*" "C:\Sentinel-PCC\"
Set-Location "C:\Sentinel-PCC"

# 2. Create virtual environment & install package
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Online:
pip install -e .
# Offline / air-gapped:
# pip install --no-index --find-links .\wheels -e . --no-build-isolation

# 3. Verify CLI installation
sentinel-pcc --version
```

---

## 5. Configure `sentinel.yaml` (Zero Mock Data)

Edit `/opt/sentinel-pcc/sentinel.yaml` (or `C:\Sentinel-PCC\sentinel.yaml`) with **your actual company services, databases, caches, and CI-verified Git SHAs**:

```yaml
version: "1.0"
environment: prod                        # staging | prod
ledger_path: /var/lib/sentinel-pcc/poem_ledger.db
eops_file: eops/starter_eops.yaml

services:
  - asset_id: billing-api
    asset_type: service                  # service | deployment | database | cache | eop
    allowed_git_shas:
      - rel-2026-12-01
      - rel-2026-11-15
    environment: prod

  - asset_id: billing-postgres
    asset_type: database
    allowed_git_shas:
      - pg16-lts
    environment: prod

  - asset_id: session-redis
    asset_type: cache
    allowed_git_shas:
      - redis7-ha
    environment: prod

slos:
  - service_id: billing-api
    target_availability: 0.999
    max_p99_latency_ms: 250.0
    window_days: 30
    enforce_budget_freeze: true

telemetry:
  mode: push                             # Receives live metrics/OTLP/Alertmanager over HTTP

actuator:
  # Start with "memory" (observe + audit safely) or "webhook" (execute real cluster actions):
  mode: webhook                          # memory | webhook | docker | k8s_dryrun
  webhook_url: https://ops-runner.company.internal/sentinel/actuate
  webhook_timeout_sec: 15.0

guardrails:
  alpha: 0.75                            # Power-Grid N-1 safety limit (<= 75% capacity)
  ttl_seconds: 10.0                      # Reject stale telemetry > 10s
  hold_window_sec: 30.0                  # Post-fix monitoring before clearing fix
  latch_max_r: 3                         # Max repeats before defect-PR escalation
  latch_window_sec: 300
  shadow_mode: true                      # RECOMMENDED for first 48h observation!
```

> **Tip:** Leaving `shadow_mode: true` during your first 48 hours lets Sentinel verify real incidents, compute N-1 math, and record PoEM + DORA reports **with zero mutation** to your servers. Flip to `shadow_mode: false` once verified.

---

## 6. Configure Production Secrets (Environment Variables)

In `SENTINEL_ENV=prod`, Sentinel **fails closed** and refuses to start with empty, short, or default dev secrets. Generate strong secrets (`>= 32` chars):

```bash
# Generate cryptographically strong random secrets:
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

Create `/etc/sentinel-pcc.env` (`chmod 600`) on Linux (or set System Environment Variables / secret files on Windows):

```env
SENTINEL_ENV=prod
SENTINEL_CONFIG_PATH=/opt/sentinel-pcc/sentinel.yaml
SENTINEL_DASHBOARD_DIST=/opt/sentinel-pcc/dashboard/dist
SENTINEL_LEDGER_PATH=/var/lib/sentinel-pcc/poem_ledger.db

# Mandatory production secrets (>= 16 chars; use 32+ chars)
SENTINEL_HMAC_SECRET=<unique-32-char-random-secret>
SENTINEL_CONTROL_PLANE_TOKEN=<unique-32-char-operator-token>

# Recommended split least-privilege scopes
SENTINEL_INGEST_TOKEN=<unique-32-char-collector-only-token>
SENTINEL_APPROVER_TOKEN=<unique-32-char-hitl-approver-token>

# Enforce auth on all read routes + signed HITL + TOTP MFA
SENTINEL_REQUIRE_AUTH_FOR_READS=true
SENTINEL_REQUIRE_STRONG_SECRETS=true
SENTINEL_REQUIRE_SIGNED_HITL=true
SENTINEL_MFA_SECRET=<base32-totp-secret>

# WORM / Immutable audit checkpoints
SENTINEL_CHECKPOINT_DIR=/var/lib/sentinel-pcc/checkpoints

# Webhook SSRF protection (REQUIRED in prod when actuator.mode=webhook)
SENTINEL_WEBHOOK_ALLOWED_HOSTS=ops-runner.company.internal
SENTINEL_WEBHOOK_BLOCK_PRIVATE_IPS=true

# AI Investigator (no API key required when using rule_based!)
SENTINEL_LLM_PROVIDER=rule_based          # rule_based | openai | openai_compat | gemini | anthropic
# SENTINEL_LLM_BASE_URL=https://vllm.company.internal/v1
# SENTINEL_LLM_MODEL=llama-3.3-70b
# SENTINEL_LLM_API_KEY=<provider-key>
# SENTINEL_LLM_LOCAL_OR_VPC_ONLY=true

# Edge / Proxy settings (if behind Caddy/Nginx TLS)
SENTINEL_TRUST_PROXY_HEADERS=true
SENTINEL_AUTONOMOUS_MONITOR=true
SENTINEL_MONITOR_INTERVAL_SEC=15
```

> **Note:** All secret vars also support `*_FILE` variants (e.g., `SENTINEL_HMAC_SECRET_FILE=/run/secrets/hmac_secret`) for Docker/Kubernetes/systemd secret mounts.

---

## 7. Validate & Start the Server (Always Single Worker!)

> **Critical:** `PushTelemetryAdapter` and SQLite WAL PoEM ledger locking run in-process. Always run with **`--workers 1`** (single process).

```bash
# 1. Load env vars (Linux)
set -a && source /etc/sentinel-pcc.env && set +a

# 2. Validate YAML schema
sentinel-pcc check -c /opt/sentinel-pcc/sentinel.yaml

# 3. Audit production readiness score (aim for 100/100)
sentinel-pcc doctor -c /opt/sentinel-pcc/sentinel.yaml

# 4. Run Sentinel Control Plane + Web UI
sentinel-pcc serve -c /opt/sentinel-pcc/sentinel.yaml --host 0.0.0.0 --port 8000
# (or: uvicorn sentinel_pcc.app:app --host 0.0.0.0 --port 8000 --workers 1)
```

### Linux `systemd` Service (`/etc/systemd/system/sentinel-pcc.service`)
```ini
[Unit]
Description=Sentinel-PCC Zero-LLM Verification Airlock
After=network.target

[Service]
Type=simple
User=sentinel
WorkingDirectory=/opt/sentinel-pcc
EnvironmentFile=/etc/sentinel-pcc.env
ExecStart=/opt/sentinel-pcc/.venv/bin/uvicorn sentinel_pcc.app:app --host 127.0.0.1 --port 8000 --workers 1 --proxy-headers
Restart=always
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```
Enable and start:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-pcc
sudo systemctl status sentinel-pcc
```
Place **Caddy** or **Nginx** in front of `127.0.0.1:8000` for HTTPS/TLS (`443`).

---

## 8. Connect Your Company Servers, Databases & Computers

### A. Push Metrics from Any Company Server / Microservice
Use your collector-only `SENTINEL_INGEST_TOKEN` (cannot approve HITL or trigger `auto_heal=true`):
```bash
curl -sS -X POST "https://sentinel.company.internal/api/v1/telemetry/ingest/auto" \
  -H "Content-Type: application/json" \
  -H "X-Control-Plane-Token: $SENTINEL_INGEST_TOKEN" \
  -d '{
    "services": [
      {
        "service_id": "billing-api",
        "node_type": "service",
        "replicas": 3,
        "healthy_replicas": 3,
        "cpu_util": 0.41,
        "mem_util": 0.52,
        "p99_latency_ms": 48,
        "error_rate": 0.002,
        "current_git_sha": "rel-2026-12-01"
      },
      {
        "service_id": "billing-postgres",
        "node_type": "database",
        "replicas": 1,
        "healthy_replicas": 1,
        "cpu_util": 0.35,
        "mem_util": 0.48,
        "p99_latency_ms": 16,
        "error_rate": 0.0,
        "active_connections": 28,
        "max_connections": 100,
        "current_git_sha": "pg16-lts"
      }
    ],
    "edges": [{"source": "billing-api", "target": "billing-postgres"}]
  }'
```
The same endpoint (`/api/v1/telemetry/ingest/auto`) also auto-detects:
- **Prometheus Alertmanager** webhook payloads (`source_format=alertmanager`)
- **OpenTelemetry OTLP JSON** traces (`resourceSpans`, `source_format=otlp`)
- **Native Sentinel** `TelemetrySnapshot` (`POST /api/v1/telemetry/ingest`)

### B. Verify Outbound Webhook Signatures in Your Ops Runner
When `actuator.mode: webhook` fires (`dry_run`, `execute`, `rollback`), Sentinel sends:
- `X-Sentinel-Timestamp` (epoch seconds, replay window `<= 300s`)
- `X-Sentinel-Signature` (`sha256=<hmac>`)
- `X-Sentinel-Signature-V2` (`t=<timestamp>,v1=<hmac(timestamp + "." + body)>`)

Always verify the signature using HMAC-SHA256 with the derived signing key (`HMAC(SENTINEL_HMAC_SECRET, "sentinel-hitl-v1")`) and reject timestamps older than `300s`.

### C. Monitor Windows Workstations / Edge Computers
```powershell
$cpu = [math]::Round((Get-Counter '\Processor(_Total)\% Processor Time').CounterSamples[0].CookedValue / 100, 2)
$os = Get-CimInstance Win32_OperatingSystem
$mem = [math]::Round(($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize, 2)
$body = @{
  services = @(@{
    service_id = $env:COMPUTERNAME.ToLower()
    node_type = "service"
    replicas = 1
    healthy_replicas = 1
    cpu_util = $cpu
    mem_util = $mem
    p99_latency_ms = 12
    error_rate = 0
    current_git_sha = "host-v1"
  })
} | ConvertTo-Json -Depth 4
Invoke-RestMethod -Method Post -Uri "https://sentinel.company.internal/api/v1/telemetry/ingest/auto" `
  -Headers @{ "X-Control-Plane-Token" = $env:SENTINEL_INGEST_TOKEN } `
  -ContentType "application/json" -Body $body
```

### D. Connect the Installed PC App / Browser to the Server
Open the Sentinel-PCC Desktop/Web Console -> **Settings & Auth** (or the inline Plug & Play panel):
- **Control Plane URL:** `https://sentinel.company.internal`
- **Operator Token:** Your `SENTINEL_CONTROL_PLANE_TOKEN`

---

## 9. Post-Install Verification & Stress Checks

```bash
# 1. Health check (no auth required)
curl -sf http://127.0.0.1:8000/health

# 2. Confirm unauthenticated reads are blocked in prod (expects HTTP 401)
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8000/api/v1/state

# 3. Confirm demo endpoints are locked in prod (expects HTTP 403)
curl -s -o /dev/null -w "%{http_code}\n" -X POST \
  -H "X-Control-Plane-Token: $SENTINEL_CONTROL_PLANE_TOKEN" \
  -H "Content-Type: application/json" -d '{"scenario":"oom_leak"}' \
  http://127.0.0.1:8000/api/v1/demo/trigger

# 4. Verify PoEM cryptographic ledger chain integrity
sentinel-pcc verify-ledger --db /var/lib/sentinel-pcc/poem_ledger.db \
  --checkpoint-dir /var/lib/sentinel-pcc/checkpoints

# 5. CLI live status check
sentinel-pcc status --url http://127.0.0.1:8000 --token "$SENTINEL_CONTROL_PLANE_TOKEN"
```

---

## 10. Troubleshooting

| Symptom | Root Cause | Fix |
| :--- | :--- | :--- |
| Server exits on boot with `RuntimeError` | Missing/short/default secret with `SENTINEL_ENV=prod` | Set `>= 16`-char `SENTINEL_HMAC_SECRET` and `SENTINEL_CONTROL_PLANE_TOKEN` |
| `401 invalid or missing X-Control-Plane-Token` | Read auth enabled in `prod` or wrong token entered | Pass your `SENTINEL_CONTROL_PLANE_TOKEN` (or `SENTINEL_INGEST_TOKEN` for `/telemetry/ingest*`) |
| `403 insufficient_scope` | Used collector-only `SENTINEL_INGEST_TOKEN` for `auto_heal`, `/verify`, or `/approve` | Use `SENTINEL_CONTROL_PLANE_TOKEN` for mutations and `SENTINEL_APPROVER_TOKEN` for HITL sign-off |
| `403 Demo endpoints disabled in prod` | Attempted to run sandbox drill in `prod` | Expected safety lockout — push real telemetry via `/api/v1/telemetry/ingest/auto` |
| `400 webhook_ssrf_blocked` | Webhook URL missing from allowlist or using `http://`/private IP in `prod` | Use `https://` and add host to `SENTINEL_WEBHOOK_ALLOWED_HOSTS` (set `SENTINEL_WEBHOOK_BLOCK_PRIVATE_IPS=false` only for verified internal RFC1918 VPC runners) |
| `429 rate_limit_exceeded` | Burst limit hit (default `30 req / 10s` per client/route) | Respect `Retry-After` header or raise `SENTINEL_RATE_LIMIT_MAX` |
| `nodes: []` on dashboard | `push` mode is waiting for first telemetry push | Send a payload to `/api/v1/telemetry/ingest/auto` or use the in-app Plug & Play panel |
| SQLite lock errors | Running more than 1 uvicorn worker | Always use `--workers 1` |
