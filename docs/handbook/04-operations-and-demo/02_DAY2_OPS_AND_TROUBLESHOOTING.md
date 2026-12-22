# Day-2 Operations, Updates, Backups & Troubleshooting

> **Scope:** Operational procedures for running Sentinel-PCC long-term on **AWS EC2 + Docker Compose** (`deploy/docker-compose.prod.yml`) and triaging common deployment or AI-provider failures.

---

## 1. Day-2 Maintenance Commands (`~/project-sentinel`)

### Pull Updates & Zero-Drift Rebuild
```bash
git pull
docker compose --env-file deploy/.env.prod -f deploy/docker-compose.prod.yml up -d --build
```

### Lock Down Demo Endpoints (`staging` $\rightarrow$ `prod`)
Once hackathon judging or interactive staging is finished:
1. Edit `deploy/.env.prod` and change `SENTINEL_ENV=staging` to `SENTINEL_ENV=prod`.
2. Recreate only `controlplane`:
   ```bash
   docker compose --env-file deploy/.env.prod -f deploy/docker-compose.prod.yml up -d controlplane
   ```
3. Confirm `POST /api/v1/demo/trigger` now returns `HTTP 403`.

### Safe Online Backup of `PoEM` SQLite WAL Ledger
Never copy `poem_ledger.db` directly with `cp` while `controlplane` is writing (doing so can miss `-wal` frames). Use SQLite's online `.backup` API or pause writes first:
```bash
docker compose --env-file deploy/.env.prod -f deploy/docker-compose.prod.yml exec controlplane \
  python -c "import sqlite3; src=sqlite3.connect('/data/poem_ledger.db'); dst=sqlite3.connect('/tmp/poem_backup.db'); src.backup(dst); dst.close(); src.close()"
docker compose --env-file deploy/.env.prod -f deploy/docker-compose.prod.yml cp controlplane:/tmp/poem_backup.db ./poem_backup_$(date +%F).db
```

---

## 2. Troubleshooting Common Issues

| Symptom | Root Cause | Fix |
| :--- | :--- | :--- |
| **`controlplane` exits immediately with `RuntimeError` on boot** | `SENTINEL_ENV=prod` detected default dev `SENTINEL_HMAC_SECRET` or `SENTINEL_CONTROL_PLANE_TOKEN` (`app.py:33,72`). | Replace both in `deploy/.env.prod` using `openssl rand -hex 32`. |
| **`HTTP 401` when clicking UI Trigger / Approve / Reject** | Missing or mismatched `X-Control-Plane-Token` (`app.py`). | Copy `SENTINEL_CONTROL_PLANE_TOKEN` from `deploy/.env.prod`, paste it into the Dashboard `HeaderBar` token field (or click **Enter Token** on `Auth Required`), and click **Apply**. |
| **Incident completes with `bundle.ai_model == "deterministic-fallback"` when using Adaption AI** | Upstream Adaption `/v1/chat/completions` timed out (`>15s`), rejected the API key/model slug, or emitted invalid JSON schema. | Check `docker compose --env-file deploy/.env.prod -f deploy/docker-compose.prod.yml logs controlplane` for HTTP status; verify `SENTINEL_LLM_BASE_URL` and `SENTINEL_LLM_MODEL` in `deploy/.env.prod`. |
| **`npm` / Vite dashboard changes not showing at `http://<IP>/`** | Python [`ui_routes.py`](../../../sentinel_pcc/ui_routes.py) serves static `dashboard/dist/`. On Docker, images need rebuild; locally, Vite needs rebuild. | Run `npm --prefix dashboard run build` locally, or rebuild `controlplane` image with `--build` on EC2. |
| **Browser shows `"Control plane unreachable"` / `"Offline"` banner** | Backend `controlplane:8000` is stopped or unreachable from `/health`. | Check `docker compose ... ps` on EC2 and verify Security Group TCP `:80` ingress (the UI stays fail-closed rather than switching into simulated mutations). |
| **UI shows `REJECTED_N1` with `stale_telemetry_fail_closed`** | `TelemetrySnapshot.captured_at` is older than `SENTINEL_TELEMETRY_TTL_SEC` (`10.0s`) or system clock skew `> 2.0s` (`n1_solver.py:38-43`). | Check container health/network between `controlplane` and `target-sandbox` (`sandbox_net`), or host NTP sync (`chrony`/`systemd-timesyncd`). |
