# AWS EC2 + Docker Compose Deployment Runbook (`staging` + Adaption AI)

> **Tailored Target Architecture:** **Amazon EC2 (Ubuntu 24.04)** running [`deploy/docker-compose.prod.yml`](../../../deploy/docker-compose.prod.yml) (`controlplane` `UID 10001` + isolated `target-sandbox` `UID 10002` + `caddy` `:80` reverse proxy), with **`SENTINEL_ENV=staging`** (interactive UI demo buttons enabled), **Adaption AI** via `openai_compat` (`SENTINEL_LLM_BASE_URL`), and **EC2 Public IP `:80`** access.

> [!CAUTION]
> **Secret Hygiene Rule:** Never commit `deploy/.env.prod` or real API keys to Git. If an API key was ever pasted into chat/logs, rotate it in your Adaption AI dashboard and paste only the rotated key directly into `deploy/.env.prod` (`chmod 600`) on your EC2 host.

---

## Step 1 — Launch EC2 Instance & Configure Security Group

1. **AWS Console $\rightarrow$ EC2 $\rightarrow$ Launch instance:**
   - **AMI:** Ubuntu Server `24.04 LTS` (`x86_64` or `arm64` — both [`Dockerfile.controlplane`](../../../deploy/Dockerfile.controlplane) and [`Dockerfile.sandbox`](../../../deploy/Dockerfile.sandbox) build multi-arch via `node:22-alpine` & `python:3.13-slim`).
   - **Instance Type:** `t3.small` (`2` vCPU, `2 GiB` RAM — smooth headroom for building the React Vite dashboard and Python images). *(If on Free Tier `t2.micro`/`t3.micro`, add a `2G` swap file before `docker compose up --build`.)*
   - **Storage:** `20 GiB` `gp3` EBS volume (stores Docker layers + persistent `sentinel_ledger_data` SQLite WAL `/data` volume).
2. **Inbound Security Group Rules:**
   - `TCP 22` (`SSH`): Source = `My IP`
   - `TCP 80` (`HTTP`): Source = `My IP` *(or `0.0.0.0/0` only for a public demo, combined with Caddy Basic Auth in Step 4.4)*
   - **Do NOT open ports `8000` or `8010`:** Caddy proxies `:80` $\rightarrow$ `controlplane:8000` over `edge_net`, and `target-sandbox:8010` stays inside `sandbox_net` (`internal: true`).

---

## Step 2 — Install Docker Engine & Compose Plugin on EC2

SSH into EC2 (`ssh -i your-key.pem ubuntu@<EC2_PUBLIC_IP>`):

```bash
sudo apt-get update && sudo apt-get install -y ca-certificates curl git openssl apache2-utils

curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker "$USER"
newgrp docker

docker --version
docker compose version
```

---

## Step 3 — Clone Repository onto EC2

```bash
git clone <YOUR_GITHUB_REPO_URL> project-sentinel
cd project-sentinel
```

*(Ensure commits including the `SENTINEL_LLM_BASE_URL` passthrough in `deploy/docker-compose.prod.yml` and `deploy/.env.prod.example` are pushed to GitHub before cloning.)*

---

## Step 4 — Create `deploy/.env.prod` (`staging` + Adaption AI)

1. Copy the template and restrict permissions:
   ```bash
   cp deploy/.env.prod.example deploy/.env.prod
   chmod 600 deploy/.env.prod
   ```
2. Generate unique 32-byte hex control-plane/HMAC/sandbox secrets on EC2:
   ```bash
   HMAC_SECRET=$(openssl rand -hex 32)
   CP_TOKEN=$(openssl rand -hex 32)
   SBX_TOKEN=$(openssl rand -hex 32)
   echo "Save your Control Plane UI Token: $CP_TOKEN"
   ```
3. Populate `deploy/.env.prod`:
   ```bash
   cat > deploy/.env.prod <<EOF
   SENTINEL_ENV=staging

   SENTINEL_HMAC_SECRET=${HMAC_SECRET}
   SENTINEL_CONTROL_PLANE_TOKEN=${CP_TOKEN}
   SENTINEL_SANDBOX_TOKEN=${SBX_TOKEN}

   SENTINEL_LEDGER_PATH=/data/poem_ledger.db
   SENTINEL_N1_ALPHA=0.75
   SENTINEL_TELEMETRY_TTL_SEC=10.0
   SENTINEL_HOLD_WINDOW_SEC=30.0
   SENTINEL_LATCH_MAX_R=3
   SENTINEL_LATCH_WINDOW_SEC=300

   SENTINEL_LLM_PROVIDER=openai_compat
   SENTINEL_LLM_BASE_URL=https://api.prod.adaptionlabs.ai/v1
   SENTINEL_LLM_API_KEY=<YOUR_ROTATED_ADAPTION_API_KEY>
   SENTINEL_LLM_MODEL=<YOUR_ADAPTION_MODEL_ID>
   SENTINEL_LLM_TIMEOUT_SEC=15.0
   SENTINEL_LLM_MAX_RETRIES=2

   SENTINEL_SANDBOX_MODE=http
   SENTINEL_TARGET_BASE_URL=http://target-sandbox:8010
   SENTINEL_ACTUATOR_MODE=sandbox

   SENTINEL_SITE_ADDRESS=:80
   SENTINEL_ACME_EMAIL=ops@example.com
   EOF
   ```
   *(Verify `<YOUR_ADAPTION_MODEL_ID>` in your Adaption dashboard so `/v1/chat/completions` matches an enabled model for your account.)*

4. **Optional (Recommended if `:80` is public beyond your IP):** Gate read-only telemetry/incident/ledger endpoints in [`deploy/Caddyfile`](../../../deploy/Caddyfile#L21-L32):
   ```bash
   docker run --rm caddy:2.8.4-alpine caddy hash-password --plaintext 'ChooseAStrongOpsPassword'
   ```
   Uncomment `@protected_reads` and `basic_auth @protected_reads` in `deploy/Caddyfile` with that bcrypt hash.

---

## Step 5 — Validate, Build, and Boot Containers

Run from `~/project-sentinel`:

```bash
# 1. Fail-closed config syntax & required-variable check
docker compose --env-file deploy/.env.prod -f deploy/docker-compose.prod.yml config -q

# 2. Build Vite frontend + Control Plane + Sandbox and boot detached
docker compose --env-file deploy/.env.prod -f deploy/docker-compose.prod.yml up -d --build

# 3. Wait until all 3 services show (healthy)
docker compose --env-file deploy/.env.prod -f deploy/docker-compose.prod.yml ps
```

Tail logs if any service stays unhealthy:
```bash
docker compose --env-file deploy/.env.prod -f deploy/docker-compose.prod.yml logs -f controlplane target-sandbox caddy
```

---

## Step 6 — Verify Live Stack & Adaption AI Execution

1. **Quick EC2 local probe (`curl`):**
   ```bash
   CP_TOKEN=$(grep '^SENTINEL_CONTROL_PLANE_TOKEN=' deploy/.env.prod | cut -d= -f2)
   curl -fsS http://127.0.0.1/health
   curl -fsS -H "X-Control-Plane-Token: $CP_TOKEN" http://127.0.0.1/api/v1/ledger/verify

   curl -fsS -X POST "http://127.0.0.1/api/v1/demo/trigger" \
     -H "X-Control-Plane-Token: $CP_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"scenario":"oom_leak","fast_hold":true}' | python3 -m json.tool
   ```
   - Inspect `"ai_model"` in the JSON response: if Adaption AI returned valid CPB JSON, `"ai_model"` displays your Adaption model ID; if you see `"deterministic-fallback"`, check `docker compose ... logs controlplane` for HTTP status/auth details.
2. **Remote automated smoke test from your Windows workstation ([`deploy/verify_cloud.ps1`](../../../deploy/verify_cloud.ps1)):**
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File deploy/verify_cloud.ps1 `
     -BaseUrl "http://<EC2_PUBLIC_IP>" `
     -ControlPlaneToken "<YOUR_SAVED_CP_TOKEN>" `
     -EnvironmentMode staging
   ```
3. **Browser UI Walkthrough:**
   - Open `http://<EC2_PUBLIC_IP>/`
   - Paste `<YOUR_SAVED_CP_TOKEN>` into the `HeaderBar` Control Plane token field to trigger Scenarios `1–5` and approve/reject 3-Line HITL Proof Cards interactively.
