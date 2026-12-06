# Sentinel-PCC Cloud Deployment & Infrastructure Runbook (`CLOUD_DEPLOYMENT.md`)

**Governing Specs:** [PROJECT SENTINEL.pdf](file:///e:/Sentinel/PROJECT%20SENTINEL.pdf) (`§5.2` Cloud Computing & `§6` Deliverable #2) · [STACK.md](file:///e:/Sentinel/docs/STACK.md) · [BASE_SOLUTION.md](file:///e:/Sentinel/docs/BASE_SOLUTION.md)  
**Target Budget:** **Tier 0 (`$0 – $25 / mo`)** with clear migration paths to Tier 1 (`$50 – $800 / mo`) and Tier 2/3 (`$2,000 – $25,000 / mo`).

> [!NOTE]
> **Verification Status:** Containerfiles (`Dockerfile.controlplane`, `Dockerfile.sandbox`, `Dockerfile.dashboard`), `docker-compose.prod.yml`, `cloudrun.yaml`, `fly.toml`, `render.yaml`, and `deploy/k8s/` are syntax/security-verified by [`tests/test_aws_deployment_config.py`](file:///e:/Sentinel/tests/test_aws_deployment_config.py) and [`tests/test_developer_tool_dx.py`](file:///e:/Sentinel/tests/test_developer_tool_dx.py). No live public cloud deployment is claimed in this repository without operator cloud credentials and execution of [`deploy/verify_cloud.ps1`](file:///e:/Sentinel/deploy/verify_cloud.ps1) against your target URL.

---

## 1. Out-of-Band Airlock Topology (`FM-C5-3` Isolation)

In real production outages (such as Meta's 2021 backbone outage), placing the remediation control plane inside the failing target tier causes mutual fate-sharing. **Sentinel-PCC** packages the **Control Plane** and the **Target Microservice Sandbox** as separate non-root container images isolated across distinct network boundaries:

```mermaid
flowchart LR
    OP["SRE / Browser / API Client"] -->|HTTPS TLS 1.3| EDGE["Caddy Reverse Proxy / Ingress (:80, :443)"]
    EDGE -->|"edge_net (:8000)"| CP["sentinel-controlplane (UID 10001, read-only rootfs)\nFastAPI TVK + Mounted Vite SPA (dashboard/dist)"]
    CP -->|SQLite WAL| VOL[("/data/poem_ledger.db\nPersistent Volume")]
    CP -->|"sandbox_net (internal: true)\nX-Sandbox-Token"| SB["sentinel-target-sandbox (UID 10002, read-only rootfs)\n3-Tier App + Prometheus /metrics (:8010)"]
```

- **`deploy/Dockerfile.controlplane`:** Multi-stage build (`node:22-alpine` builds `dashboard/dist`; `python:3.13-slim` installs `pyproject.toml` dependencies into `/opt/venv`). Runs `uvicorn sentinel_pcc.app:app` as non-root `UID 10001` (`sentinel`), serves both the FastAPI TVK/orchestrator API and the built Vite SPA (`SENTINEL_DASHBOARD_DIST=/app/dashboard/dist` mounted via [`sentinel_pcc/ui_routes.py`](file:///e:/Sentinel/sentinel_pcc/ui_routes.py)), writes only to `/data` (`SENTINEL_LEDGER_PATH=/data/poem_ledger.db`) and `/tmp`, and embeds **zero** secrets.
- **`deploy/Dockerfile.sandbox`:** Minimal `python:3.13-slim` non-root container (`UID 10002`, `sandbox`) running [`sandbox/target_app.py`](file:///e:/Sentinel/sandbox/target_app.py) (`:8010`). Copies **only** `sandbox/`—containing zero `sentinel_pcc/` control-plane code, zero `eops/`, and zero control-plane secrets.
- **`deploy/Dockerfile.dashboard`:** Optional standalone `node:22-alpine` -> `nginx:1.27-alpine` non-root SPA image using [`deploy/nginx.dashboard.conf`](file:///e:/Sentinel/deploy/nginx.dashboard.conf) (`8080`) for split-UI/CDN deployments (enabled in Compose via `--profile split-ui`).

---

## 2. Fail-Closed Production Configuration & Security Hardening

[`sentinel_pcc/app.py`](file:///e:/Sentinel/sentinel_pcc/app.py), [`sentinel_pcc/wiring.py`](file:///e:/Sentinel/sentinel_pcc/wiring.py), and [`sentinel_pcc/remediation/actuator.py`](file:///e:/Sentinel/sentinel_pcc/remediation/actuator.py) enforce **fail-closed** startup and authorization when `SENTINEL_ENV=prod`:

| Environment Variable | Production (`SENTINEL_ENV=prod`) Behavior | Default / Template |
| :--- | :--- | :--- |
| `SENTINEL_ENV` | `prod` disables `POST /api/v1/demo/trigger` & `POST /api/v1/demo/reset` (`HTTP 403`) and forbids dev secret defaults. Use `staging` (with strong secrets) only for live interactive UI demos. | `prod` in Compose/Cloud manifests |
| `SENTINEL_HMAC_SECRET` | **Fail-closed (`RuntimeError`)** if omitted or equal to `dev-local-change-in-prod-32bytes`. Signs `SignedInventoryEntry`, `PoEMLedger`, and derived HITL tokens. | Required secret (`openssl rand -hex 32`) |
| `SENTINEL_CONTROL_PLANE_TOKEN` | **Fail-closed (`RuntimeError`)** if omitted or equal to `dev-control-plane-token`. Required via `X-Control-Plane-Token` header on `POST /api/v1/inventory`, `POST /api/v1/demo/*`, and `POST /api/v1/incidents/{verdict_id}/{approve,reject}`. | Required secret (`openssl rand -hex 32`) |
| `SENTINEL_SANDBOX_TOKEN` | Shared bearer token (`X-Sandbox-Token`) required on `target-sandbox` `/admin/*` endpoints. | Required secret (`openssl rand -hex 32`) |
| `SENTINEL_LLM_PROVIDER` | Swappable investigator backend (`mock` \| `openai` \| `gemini` \| `anthropic` \| `openai_compat`). Defaults cleanly to offline deterministic `mock` so deployments start without paid API keys. | `mock` |
| `SENTINEL_LEDGER_PATH` | SQLite WAL file path for `PoEMLedger` (`poem_ledger.db`, `-wal`, `-shm`). Mount persistent storage at `/data`. | `/data/poem_ledger.db` |
| `SENTINEL_SANDBOX_MODE` / `SENTINEL_TARGET_BASE_URL` | `http` + `http://target-sandbox:8010` (or scheme-less Render `host:port`, auto-normalized to `http://`) for multi-container out-of-band isolation; `memory` for single-container `$0/mo` serverless free tiers. | `http` (Compose/K8s/Render) / `memory` (Fly single-VM default) |

> [!IMPORTANT]
> **SecOps Defense-in-Depth Note for Public Internet Exposure:** In `SENTINEL_ENV=prod`, mutating endpoints require `X-Control-Plane-Token` and `/api/v1/demo/*` returns `403`. `GET /api/v1/telemetry/snapshot` and `GET /api/v1/incidents` scrub `snapshot.active_alerts` on read, and you can optionally set `SENTINEL_REQUIRE_AUTH_FOR_READS=true` (matching the dashboard `X-Control-Plane-Token` header) or enable edge `basic_auth` in [`deploy/Caddyfile`](file:///e:/Sentinel/deploy/Caddyfile) when exposing `prod` on the public internet.

### Container & AWS EC2 Host Security Controls Applied
- **Non-root UIDs:** Control Plane (`10001:10001`), Target Sandbox (`10002:10002`), Nginx Dashboard (`nginx` / `101`), Kubernetes PodSecurity `restricted`.
- **Read-only rootfs:** `read_only: true` in Compose and `readOnlyRootFilesystem: true` in Kubernetes (`tmpfs` / `emptyDir` mounted strictly at `/tmp` and persistent `/data` volume for SQLite WAL).
- **Least privilege & EC2 IMDSv2:** `cap_drop: [ALL]`, `no-new-privileges:true`, `automountServiceAccountToken: false` in K8s, and `sandbox_net` (`internal: true`) / K8s `NetworkPolicy` blocking direct internet access or outbound egress from `target-sandbox`. On AWS EC2 hosts, enforce **IMDSv2** (`HttpTokens=required`, `HttpPutResponseHopLimit=1`) and restrict Security Group ingress (`:80`/`:443`) to trusted CIDRs/VPN or your AWS ALB/CloudFront TLS frontend.
- **Scoped Auth, MFA, Webhook SSRF & WORM Checkpoints:** Configure `SENTINEL_INGEST_TOKEN` (collector-only ingest), `SENTINEL_APPROVER_TOKEN` + `SENTINEL_MFA_SECRET` + `SENTINEL_REQUIRE_SIGNED_HITL=true` (signed operator HITL + TOTP), `SENTINEL_WEBHOOK_ALLOWED_HOSTS` (prod SSRF allowlist + `https://` + `300s` replay timestamp), and `SENTINEL_CHECKPOINT_DIR` / `SENTINEL_KMS_KEY_ID` / `SENTINEL_CHECKPOINT_S3_BUCKET` (external asymmetric/WORM PoEM anchoring).
- **Edge Security Headers & CSP:** Caddy (`deploy/Caddyfile`), Nginx (`deploy/nginx.dashboard.conf`), and FastAPI (`sentinel_pcc/app.py`) emit strict `Content-Security-Policy` headers with zero external Google Font CDNs.

---

## 3. Deployment Options (`deploy/` Manifests)

### Option A — Single Cloud VM / Local Production Stack (`deploy/docker-compose.prod.yml` + Caddy TLS)
**Estimated Cost:** `$0/mo` (Oracle Cloud Always Free ARM VM / existing VM) or `$4–$6/mo` (Hetzner CX22 / DigitalOcean Droplet).

1. Generate strong non-default secrets in `deploy/.env.prod` (never commit `.env.prod`):
   ```bash
   cp deploy/.env.prod.example deploy/.env.prod
   # Replace SENTINEL_HMAC_SECRET, SENTINEL_CONTROL_PLANE_TOKEN, SENTINEL_SANDBOX_TOKEN
   # using `openssl rand -hex 32` for each.
   # For automatic HTTPS on a domain, set SENTINEL_SITE_ADDRESS=ops.yourdomain.com
   ```
2. Validate and launch:
   ```bash
   docker compose --env-file deploy/.env.prod -f deploy/docker-compose.prod.yml config
   docker compose --env-file deploy/.env.prod -f deploy/docker-compose.prod.yml up -d --build
   ```
3. Optional split-UI Nginx dashboard profile (`Dockerfile.dashboard` on port `8080`):
   ```bash
   docker compose --env-file deploy/.env.prod -f deploy/docker-compose.prod.yml --profile split-ui up -d --build
   ```

---

### Option B — Google Cloud Run (`deploy/cloudrun.yaml`, Scale-to-Zero `$0/mo` Free Tier)
Uses Cloud Run Gen2 multi-container revision (`controlplane` on `:8080` + `target-sandbox` sidecar on `127.0.0.1:8010`) with `minScale: "0"`, `maxScale: "1"` (single-writer SQLite safety), and `timeoutSeconds: 120` (headroom for real LLM calls + `30s` hold window). Note that `emptyDir` resets SQLite state on scale-to-zero; do **not** mount NFS/Filestore for SQLite WAL (file-locking over NFS is unsafe) — use a single-writer block volume or migrate to PostgreSQL for multi-instance durability.

1. Build and push both images to Artifact Registry:
   ```bash
   export PROJECT_ID="your-gcp-project" REGION="us-central1"
   gcloud artifacts repositories create sentinel-pcc --repository-format=docker --location="$REGION"
   docker build -f deploy/Dockerfile.controlplane -t "$REGION-docker.pkg.dev/$PROJECT_ID/sentinel-pcc/controlplane:0.1.0" .
   docker build -f deploy/Dockerfile.sandbox -t "$REGION-docker.pkg.dev/$PROJECT_ID/sentinel-pcc/sandbox:0.1.0" .
   docker push "$REGION-docker.pkg.dev/$PROJECT_ID/sentinel-pcc/controlplane:0.1.0"
   docker push "$REGION-docker.pkg.dev/$PROJECT_ID/sentinel-pcc/sandbox:0.1.0"
   ```
2. Create Secret Manager secrets (zero plaintext secrets in YAML):
   ```bash
   openssl rand -hex 32 | gcloud secrets create sentinel-hmac-secret --data-file=-
   openssl rand -hex 32 | gcloud secrets create sentinel-control-plane-token --data-file=-
   openssl rand -hex 32 | gcloud secrets create sentinel-sandbox-token --data-file=-
   ```
3. Replace `PROJECT_ID` / `REGION` placeholders in [`deploy/cloudrun.yaml`](file:///e:/Sentinel/deploy/cloudrun.yaml) and deploy:
   ```bash
   sed "s/PROJECT_ID/$PROJECT_ID/g; s/REGION/$REGION/g" deploy/cloudrun.yaml | gcloud run services replace - --region "$REGION"
   ```

---

### Option C — Fly.io (`deploy/fly.toml` + `deploy/fly.sandbox.toml`, `$0 – $5 / mo`)
Includes persistent `/data` Fly Volume for SQLite WAL `PoEM` ledger and automatic HTTPS with scale-to-stop when idle.

1. **Single-app Tier 0 deploy** (`SENTINEL_SANDBOX_MODE=memory`):
   ```bash
   fly apps create sentinel-pcc-controlplane
   fly volumes create sentinel_data --region iad --size 1 --app sentinel-pcc-controlplane
   fly secrets set -a sentinel-pcc-controlplane \
     SENTINEL_HMAC_SECRET="$(openssl rand -hex 32)" \
     SENTINEL_CONTROL_PLANE_TOKEN="$(openssl rand -hex 32)" \
     SENTINEL_SANDBOX_TOKEN="$(openssl rand -hex 32)"
   fly deploy -c deploy/fly.toml .
   ```
2. **Optional Out-of-Band Sandbox App over Fly 6PN Private Mesh:**
   ```bash
   fly apps create sentinel-pcc-sandbox
   fly secrets set -a sentinel-pcc-sandbox SENTINEL_SANDBOX_TOKEN="<same-sandbox-token>"
   fly deploy -c deploy/fly.sandbox.toml .
   fly scale count 1 -a sentinel-pcc-controlplane --env SENTINEL_SANDBOX_MODE=http
   ```

---

### Option D — Render Blueprint (`deploy/render.yaml`)
Deploys `sentinel-pcc-controlplane` (Docker web service with `/data` persistent disk) + `sentinel-pcc-sandbox` (private `pserv` reachable only internally; its `host:port` `fromService.hostport` value is auto-normalized to `http://host:port` by `collector.py` and `actuator.py`).
1. Push repository to GitHub and create a new **Render Blueprint** pointing at `deploy/render.yaml`.
2. Fill the prompted `sync: false` secrets (`SENTINEL_HMAC_SECRET`, `SENTINEL_CONTROL_PLANE_TOKEN`, `SENTINEL_SANDBOX_TOKEN`).
3. *`$0/mo` Free Tier adjustment:* Change `plan: starter` -> `plan: free`, remove `disk:` and `sentinel-pcc-sandbox`, and set `SENTINEL_SANDBOX_MODE=memory`, `SENTINEL_LEDGER_PATH=/tmp/poem_ledger.db`.

---

### Option E — Kubernetes Base (`deploy/k8s/`, PodSecurity `restricted`)
Includes [`namespace.yaml`](file:///e:/Sentinel/deploy/k8s/namespace.yaml), [`controlplane.yaml`](file:///e:/Sentinel/deploy/k8s/controlplane.yaml), [`sandbox.yaml`](file:///e:/Sentinel/deploy/k8s/sandbox.yaml), [`ingress.yaml`](file:///e:/Sentinel/deploy/k8s/ingress.yaml), [`secret.example.yaml`](file:///e:/Sentinel/deploy/k8s/secret.example.yaml), and [`kustomization.yaml`](file:///e:/Sentinel/deploy/k8s/kustomization.yaml).

```bash
kubectl create namespace sentinel-pcc
kubectl -n sentinel-pcc create secret generic sentinel-pcc-secrets \
  --from-literal=SENTINEL_HMAC_SECRET="$(openssl rand -hex 32)" \
  --from-literal=SENTINEL_CONTROL_PLANE_TOKEN="$(openssl rand -hex 32)" \
  --from-literal=SENTINEL_SANDBOX_TOKEN="$(openssl rand -hex 32)"
# Update image registries in deploy/k8s/{controlplane,sandbox}.yaml & host in ingress.yaml
kubectl apply -k deploy/k8s
```

---

## 4. Live Cloud Smoke Verification (`deploy/verify_cloud.ps1` & `curl`)

Run [`deploy/verify_cloud.ps1`](file:///e:/Sentinel/deploy/verify_cloud.ps1) against any deployed URL:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File deploy/verify_cloud.ps1 `
  -BaseUrl "https://your-deployed-controlplane-url" `
  -ControlPlaneToken $env:SENTINEL_CONTROL_PLANE_TOKEN `
  -EnvironmentMode prod
```

Equivalent `curl` checks against a live Control Plane:
```bash
# 1. Health & UI SPA
curl -fsS "$BASE_URL/health"
curl -fsSI "$BASE_URL/"

# 2. Verify prod blocks demo trigger (403) and unauthenticated inventory (401)
curl -s -o /dev/null -w "%{http_code}\n" -X POST "$BASE_URL/api/v1/inventory" -H "Content-Type: application/json" -d '{}'
curl -s -o /dev/null -w "%{http_code}\n" -X POST "$BASE_URL/api/v1/demo/trigger" \
  -H "X-Control-Plane-Token: $SENTINEL_CONTROL_PLANE_TOKEN" \
  -H "Content-Type: application/json" -d '{"scenario":"oom_leak"}'

# 3. Verify PoEM HMAC chain & Sec 5.1 Eval Summary (authenticated in prod)
curl -fsS -H "X-Control-Plane-Token: $SENTINEL_CONTROL_PLANE_TOKEN" "$BASE_URL/api/v1/ledger/verify"
curl -fsS -H "X-Control-Plane-Token: $SENTINEL_CONTROL_PLANE_TOKEN" "$BASE_URL/api/v1/eval-summary"
```

---

## 5. Tier 0 $\rightarrow$ Tier 2/3 Reliability, Scalability & Cost Trade-Offs (`§5.2`)

| Dimension | **Tier 0: Hackathon / Prototype** *(Local & Manifests Verified; Cloud Target Ready)* | **Tier 1: Shadow Design Partner** | **Tier 2 / 3: Enterprise EU DORA HA** |
| :--- | :--- | :--- | :--- |
| **Monthly Infra Cost** | **`$0 – $25 / mo`** (Cloud Run free tier / Fly 1x shared VM / single `$4–$6` Compose VM) | `$50 – $800 / mo` | `$2,000 – $25,000 / mo` |
| **Throughput & Latency** | `< 20 QPS` (verified local TVK flood `3,168.3 req/s` / `p99 = 0.6429 ms` in `EXP-03`); single Control Plane replica | `20 – 2,000 QPS`; `2–4` stateless TVK pods + Redis idempotency cache | `2K – 100K+ QPS`; multi-region active-active TVK + Kafka ingress |
| **Storage & `PoEM` Durability** | Single-node SQLite WAL (`/data/poem_ledger.db`) on attached disk (`Recreate` rollout strategy avoids multi-writer lock) | Managed PostgreSQL + KMS HMAC key rotation | Multi-AZ PostgreSQL + S3 Object Lock WORM `PoEM` archive |
| **GenAI Cost Control** | `SENTINEL_LLM_PROVIDER=mock` (`$0/mo` offline) or BYO-LLM (`$0.05636` blended expected/run in `EXP-02`, `94.29%` repeat OOM blocked by Erlang latch) | Async worker queue + Redis alert deduplication | VPC-private `vLLM` / PrivateLink + per-tenant token-bucket storm cap |
| **Failure & Disruption Handling** | Out-of-band container isolation (`sandbox_net` internal / K8s `NetworkPolicy`), stale `>10s` TTL fail-closed to HITL, `<=15s` / 2-retry LLM timeout fallback, `30s` hold-window auto-rollback | Multi-AZ standby + external Prometheus/OTLP collector + PagerDuty/Slack 3-line HITL card webhooks | Multi-region control plane separated from workload clusters (`FM-C5-3`), hardware KMS signing, automated DORA Art. 19 regulatory reporting |
| **Upgrade Trigger** | Moving beyond 1 cluster or single-writer SQLite (`Recreate` downtime during deploys) | `> 50` clusters, zero-downtime `RollingUpdate` SLA, or external WORM audit mandate | — |
