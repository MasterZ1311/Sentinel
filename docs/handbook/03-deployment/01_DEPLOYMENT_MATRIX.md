# Deployment Target Matrix & Security Model

> **Scope:** Overview of all supported deployment options in [`deploy/`](../../../deploy/) and [`scripts/`](../../../scripts/), plus security hardening controls enforced in production and staging. For full multi-cloud manifests (`Cloud Run`, `Fly.io`, `Render`, `K8s`), see [`docs/CLOUD_DEPLOYMENT.md`](../../CLOUD_DEPLOYMENT.md).

---

## 1. Choose Your Deployment Path

| Target Environment | Manifest / Command | Isolation Mode | Best For | Est. Monthly Cost |
| :--- | :--- | :--- | :--- | :---: |
| **Amazon EC2 + Docker Compose** *(Selected Guide)* | [`deploy/docker-compose.prod.yml`](../../../deploy/docker-compose.prod.yml) + Caddy (`:80` / `:443`) | **Full Out-of-Band:** Separate non-root containers (`controlplane` `UID 10001`, `target-sandbox` `UID 10002` on `internal: true` `sandbox_net`) | Predictable single-VM hackathon live demo or team staging/prod with EBS `/data` SQLite WAL persistence | `\$0` (Free Tier swap) – `\$15/mo` (`t3.small`) |
| **Local Workstation (No Docker)** | [`scripts/run_demo.ps1`](../../../scripts/run_demo.ps1) / [`scripts/run_demo.sh`](../../../scripts/run_demo.sh) | Two local OS `uvicorn` processes (`:8000` & `:8010`) | Instant `< 7s` smoke tests, offline judging, & rapid Python dev iteration | `\$0` |
| **Google Cloud Run** | [`deploy/cloudrun.yaml`](../../../deploy/cloudrun.yaml) | Multi-container Gen2 pod (`controlplane:8080` + `target-sandbox` sidecar `127.0.0.1:8010`) | Serverless scale-to-zero (`minScale: 0`) | `\$0/mo` (Free Tier) |
| **Fly.io** | [`deploy/fly.toml`](../../../deploy/fly.toml) (+ optional [`deploy/fly.sandbox.toml`](../../../deploy/fly.sandbox.toml)) | `memory` sandbox (single VM) or 6PN private mesh (`http` two-app) | Managed persistent `/data` Fly Volume + auto HTTPS | `\$0 – \$5/mo` |
| **Render Blueprint** | [`deploy/render.yaml`](../../../deploy/render.yaml) | Docker web service + internal private `pserv` (`target-sandbox`) | One-click Git-push PaaS deploy | `\$0` (`free` mem adjustment) – `\$14/mo` |
| **Kubernetes / Amazon EKS** | [`deploy/k8s/`](../../../deploy/k8s/kustomization.yaml) | PodSecurity `restricted`, non-root, read-only rootfs, `NetworkPolicy`, `Recreate` PVC | Cluster-native production workloads (`< 50` clusters Tier 0/1) | Cluster cost |
| **AWS ECS Fargate / App Runner** | Custom task def over [`Dockerfile.controlplane`](../../../deploy/Dockerfile.controlplane) & [`Dockerfile.sandbox`](../../../deploy/Dockerfile.sandbox) | ECS Service Connect (`http`) + EFS for `/data`, or App Runner single-container (`memory`) | Container PaaS without managing EC2 OS patching | `\$15 – \$45/mo` |

---

## 2. Fail-Closed Environment Variables (`SENTINEL_ENV`)

| Variable | `staging` *(Interactive UI Demo)* | `prod` *(Locked-Down Production)* | Notes |
| :--- | :--- | :--- | :--- |
| `SENTINEL_ENV` | Allows `POST /api/v1/demo/{trigger,reset}` | Returns `HTTP 403` on `/api/v1/demo/*`; crashes boot if dev secrets are present (`app.py:33,72`) | Always use unique 32-byte hex secrets in BOTH modes |
| `SENTINEL_HMAC_SECRET` | Signs inventory entries, `PoEMLedger`, & HITL tokens | Same (fail-closed if default) | Generate via `openssl rand -hex 32` |
| `SENTINEL_CONTROL_PLANE_TOKEN` | Required in `X-Control-Plane-Token` for mutating APIs | Same (fail-closed if default) | Enter into Dashboard `HeaderBar` to enable Trigger/HITL buttons |
| `SENTINEL_SANDBOX_TOKEN` | Shared bearer token (`X-Sandbox-Token`) for sandbox `/admin/*` | Same | Must match between `controlplane` & `target-sandbox` |
| `SENTINEL_LLM_PROVIDER` | `mock` \| `openai` \| `openai_compat` \| `gemini` \| `anthropic` | Same | Defaults safely to zero-key offline `mock` |
| `SENTINEL_LLM_BASE_URL` | Optional custom OpenAI-compatible base URL (e.g. Adaption AI `https://api.prod.adaptionlabs.ai/v1`) | Same | Wired through [`docker-compose.prod.yml`](../../../deploy/docker-compose.prod.yml#L84) |
| `SENTINEL_SANDBOX_MODE` | `http` (multi-container) or `memory` (single container) | `http` recommended | Set `SENTINEL_TARGET_BASE_URL=http://target-sandbox:8010` for `http` |

---

## 3. Container Security Controls Baked Into `deploy/`
- **Multi-Stage Zero-Secret Images:** [`Dockerfile.controlplane`](../../../deploy/Dockerfile.controlplane) compiles `dashboard/dist` in `node:22-alpine`, installs deps in `python:3.13-slim` venv, runs as `UID 10001` (`sentinel`). [`Dockerfile.sandbox`](../../../deploy/Dockerfile.sandbox) copies **only** `sandbox/` (`UID 10002`, zero `sentinel_pcc/` or secrets).
- **Immutable Runtime Filesystems:** `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, writable `tmpfs` strictly on `/tmp`, and persistent `/data` only on `controlplane`.
- **Edge Protection (`deploy/Caddyfile`):** Adds `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, optional `basic_auth @protected_reads` for public internet exposure, and reverse proxies `:80` / `:443` to `controlplane:8000`.
