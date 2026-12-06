# Sentinel-PCC Threat Model Hardening Reference (`THREAT_HARDENING.md`)

> Verified defense-in-depth controls protecting Sentinel-PCC across GenAI prompts, control-plane auth, webhook actuation, SQLite/PoEM ledger durability, and edge HTTP serving.

---

## 1. GenAI & AI-Safety Controls
- **Semantic Prompt Injection Guard ([taint.py](file:///e:/Sentinel/sentinel_pcc/taint.py), [slicer.py](file:///e:/Sentinel/sentinel_pcc/investigator/slicer.py)):**
  - NFKC Unicode normalization blocks homoglyph bypasses in identifiers.
  - `validate_taint_and_inventory()` rejects injection directives in `bundle.summary` and `bundle.cited_metric_keys`.
  - In `SENTINEL_ENV=prod` (or `SENTINEL_REQUIRE_ANOMALOUS_SPANS=true`), `verify_causal_path()` requires grounded anomalous root (`|z| >= 2.0`) and symptom (`|z| >= 1.5`) spans so poisoned prompts on healthy clusters cannot trigger mutations.
  - `CausalSlice.to_prompt_context()` wraps alerts inside `<untrusted_telemetry_alerts>` data-only delimiters.
- **PII, Secret & URL Leakage Prevention ([scrubber.py](file:///e:/Sentinel/sentinel_pcc/investigator/scrubber.py), [agent.py](file:///e:/Sentinel/sentinel_pcc/investigator/agent.py)):**
  - `scrub_text()` strips URL query strings (`?[REDACTED_QUERY]`) and applies a Shannon-entropy (`>= 3.8`) multi-class high-entropy token detector on custom vendor secrets while preserving Git SHAs and service/span identifiers.
  - Setting `SENTINEL_LLM_LOCAL_OR_VPC_ONLY=true` enforces `https://` or loopback endpoints for `openai_compat` deployments.
- **Outage-Storm Quota & Cooldown Resilience ([agent.py](file:///e:/Sentinel/sentinel_pcc/investigator/agent.py), [wiring.py](file:///e:/Sentinel/sentinel_pcc/wiring.py)):**
  - Process-wide thread-safe `GlobalLLMRateLimiter` (`SENTINEL_LLM_GLOBAL_RPM`, `SENTINEL_LLM_GLOBAL_BURST`) triggers deterministic fallback (`<1s`) if concurrent storms exhaust quota.
  - `monitor_cooldowns` persists in SQLite across container restarts.

## 2. Scoped Auth, Token Rotation, HITL & Webhook Security
- **Scoped Bearer Roles & Rotation ([app.py](file:///e:/Sentinel/sentinel_pcc/app.py), [wiring.py](file:///e:/Sentinel/sentinel_pcc/wiring.py)):**
  - `SENTINEL_INGEST_TOKEN` (collector scope) permits telemetry ingestion (`auto_heal=False`) and collector reads while rejecting mutations with `HTTP 403`.
  - `SENTINEL_APPROVER_TOKEN` isolates human approval rights on `/approve` and `/reject` (`HTTP 403` for operator/ingest tokens when configured).
  - Supports comma-separated active/previous tokens and `*_FILE` mounts (`SENTINEL_CONTROL_PLANE_TOKEN_FILE`, `SENTINEL_INGEST_TOKEN_FILE`, `SENTINEL_APPROVER_TOKEN_FILE`) for zero-downtime secret rotation.
  - Supports `SENTINEL_REQUIRE_SIGNED_HITL=true` (requires explicit operator-bound `hitl_token` matched against `req.operator`) and RFC 6238 TOTP MFA (`SENTINEL_MFA_SECRET` via `X-MFA-Code` or `req.mfa_code`).
- **Webhook SSRF & Replay Guard ([net_utils.py](file:///e:/Sentinel/sentinel_pcc/net_utils.py), [plugin.py](file:///e:/Sentinel/sentinel_pcc/plugin.py)):**
  - Rejects cloud IMDS/link-local CIDRs (`169.254.0.0/16`, `fe80::/10`), metadata hostnames, embedded `user@host`, private/loopback ranges (`prod`), non-HTTPS schemes (`prod`), unallowlisted domains (`SENTINEL_WEBHOOK_ALLOWED_HOSTS`), DNS rebinding, and HTTP `3xx` redirects (`follow_redirects=False`).
  - Signs timestamped payloads with `X-Sentinel-Timestamp`, `X-Sentinel-Signature`, and `X-Sentinel-Signature-V2` verified via `verify_webhook_signature(..., max_skew_sec=300)`.

## 3. Shared SQLite, WORM Checkpoints & Non-Blocking Holds
- **Shared WAL Coordinator ([db.py](file:///e:/Sentinel/sentinel_pcc/db.py)):** Coordinates a single ref-counted WAL connection and shared `RLock` (`PRAGMA busy_timeout=5000`) across Inventory, Ledger, Latch, and Orchestrator.
- **External WORM / KMS Checkpoints ([ledger.py](file:///e:/Sentinel/sentinel_pcc/ledger.py)):** Supports `SENTINEL_CHECKPOINT_DIR`, `SENTINEL_KMS_KEY_ID`, `SENTINEL_CHECKPOINT_S3_BUCKET` (Object Lock), or custom asymmetric signer/verifier callbacks; `verify_chain()` catches SQLite truncation or chain rewrites.
- **Non-Blocking `202 Accepted` Hold Worker ([wiring.py](file:///e:/Sentinel/sentinel_pcc/wiring.py)):** Returns `HTTP 202` (`verifying_hold`) immediately for async or `30s` hold windows, enforces per-service execution leases (`409` on overlapping actions), and updates the incident upon completion.

## 4. Edge Security Headers & CI Gates
- **Strict CSP & Self-Hosted Fonts ([Caddyfile](file:///e:/Sentinel/deploy/Caddyfile), [nginx.dashboard.conf](file:///e:/Sentinel/deploy/nginx.dashboard.conf), [dashboard/index.html](file:///e:/Sentinel/dashboard/index.html)):** Removed external Google Fonts CDN links and enabled `Content-Security-Policy` (`default-src 'self'; font-src 'self'; frame-ancestors 'none'`) at FastAPI, Caddy, and Nginx.
- **Release Tag CI Gate ([ci.yml](file:///e:/Sentinel/.github/workflows/ci.yml)):** Triggers `backend-tests`, `dashboard-checks` (`npm test` + `tsc --noEmit`), `playwright-smoke` against built `dashboard/dist/`, and `deploy-lint` on branches, PRs, and `v*` release tags.
