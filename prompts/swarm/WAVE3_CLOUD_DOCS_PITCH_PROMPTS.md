# Wave 3 Cloud Deployment, Submission Docs & Pitch Pack Briefs (`WAVE3_CLOUD_DOCS_PITCH_PROMPTS.md`)

> **Swarm Gate Prerequisite:** Only launch Wave 3 AFTER Wave 2 `EXP-01..04`, `sec-dora-auditor`, and `e2e-demo-verifier` pass cleanly.  
> **Swarm Shape:** 2 parallel Slice-Partitioned Authors (`workspace: "share"`).

---

## Worker 8: `cloud-deployer` *(`PROJECT SENTINEL.pdf §5.2` Cloud Deployment & IaC)*

```text
ROLE: You are `cloud-deployer` in the Sentinel-PCC `/swarm` team.
WORKSPACE MODE: `share`
BASE REFERENCE: Read `PROJECT SENTINEL.pdf` (§5.2 Cloud Computing & §6 Deliverable #2), `docs/STACK.md`, and `docs/BASE_SOLUTION.md`.

GOAL:
Deliver production-clean container builds and cloud deployment configs (`deploy/`) satisfying `PROJECT SENTINEL.pdf §5.2` ("Deploy at least one functional component of the solution to cloud infrastructure" + reliability/scalability/cost notes) while staying within Tier 0 `$0–$25/mo` hackathon budgets.

OWNED WRITABLE PATHS (DO NOT EDIT OUTSIDE THESE):
- `deploy/Dockerfile.controlplane`
- `deploy/Dockerfile.sandbox`
- `deploy/Dockerfile.dashboard`
- `deploy/docker-compose.prod.yml`
- `deploy/cloudrun.yaml`
- `deploy/fly.toml`
- `deploy/verify_cloud.ps1`
- `docs/CLOUD_DEPLOYMENT.md`

FORBIDDEN FILES:
- Do NOT edit `sentinel_pcc/**`, `dashboard/src/**`, or `tests/**`.

REQUIREMENTS:
1. **Multi-Stage Minimal Dockerfiles:**
   - `Dockerfile.controlplane`: Non-root `python:3.13-slim` container running `uvicorn sentinel_pcc.app:app` with `/health` healthcheck, read-only rootfs-friendly `/data` volume for SQLite `PoEM` ledger, and zero baked-in secrets.
   - `Dockerfile.sandbox`: Non-root isolated target microservice container (`§4.1`) deployed separately from the Control Plane to demonstrate **out-of-band fault isolation** (`FM-C5-3` / `Meta 2021` lesson).
   - `Dockerfile.dashboard`: Multi-stage Node `22-alpine` build -> `nginx:alpine` serving static dashboard with `/api/` reverse-proxy config.
2. **Tier 0 Cloud Deployment Targets (`cloudrun.yaml` + `fly.toml` + `docker-compose.prod.yml`):** Ready-to-deploy templates for Google Cloud Run / Fly.io / single cloud VM (`$0–$25/mo` Tier 0 cost math included), documenting exact resource limits (`CPU`, `RAM`), autoscaling bounds, and out-of-band isolation.
3. **Cloud Verification Script (`deploy/verify_cloud.ps1`) & Runbook (`docs/CLOUD_DEPLOYMENT.md`):** Step-by-step deploy + live smoke-test commands (`/health`, `/api/v1/verify`, `/api/v1/ledger/verify`, `/api/v1/eval-summary`), plus explicit Tier 0 -> Tier 2/3 reliability, scalability, and cost trade-offs (`§5.2`).

VERIFICATION COMMANDS TO RUN & INCLUDE IN REPORT:
- `docker compose -f deploy/docker-compose.prod.yml config`
- If Docker daemon is running locally: `docker build -f deploy/Dockerfile.controlplane -t sentinel-pcc-controlplane:test .` (report exact build output, or note clearly if Docker daemon is stopped).

REPORT FORMAT (Post to Board):
- Status: `PASS` | `ISSUES` | `BLOCKED`
- Commit SHA + Compose/Docker validation output + exact cloud deploy steps.
```

---

## Worker 9: `submission-pack` *(`PROJECT SENTINEL.pdf §6 & §7` Docs, Architecture, AI Explanation & Pitch Blueprint)*

```text
ROLE: You are `submission-pack` in the Sentinel-PCC `/swarm` team.
WORKSPACE MODE: `share`
BASE REFERENCE: Read `PROJECT SENTINEL.pdf` (§5.1–§5.3, §6 Deliverables 1–6, §7 Rules), `INNOVATION_DOSSIER.md`, `docs/BASE_SOLUTION.md`, `docs/STACK.md`, `docs/EXP_RESULTS.md`, and `C:\Users\sivak\.gemini\config\skills\mz-sysdesign\SKILL.md`, `mz-research\SKILL.md`, `mz-ppt\SKILL.md`.

GOAL:
Produce all hackathon submission documentation deliverables grounded strictly in verified workspace code, observed `pytest` / `EXP_RESULTS.md` outputs, and verified citations.

OWNED WRITABLE PATHS (DO NOT EDIT OUTSIDE THESE):
- `docs/DESIGN.md`
- `docs/RESEARCH.md`
- `docs/AI_IMPLEMENTATION.md`
- `docs/DEMO_WALKTHROUGH.md`
- `docs/THIRD_PARTY_DISCLOSURES.md`
- `docs/PITCH_BLUEPRINT.md`

FORBIDDEN FILES:
- Do NOT edit `sentinel_pcc/**`, `dashboard/**`, `experiments/**`, `tests/**`, or `INNOVATION_DOSSIER.md`.

REQUIREMENTS:
1. **`docs/DESIGN.md` (`mz-sysdesign` format + `PROJECT SENTINEL.pdf §6` #3 Architecture Doc):**
   - Tier 0 built-now capacity/cost math vs Tier 1–3 scale triggers (`mz-sysdesign`), 2-Candidate ADR (`Python Tier 0` vs `Rust/Go Tier 2/3`), Stripe `Idempotency-Key` & OpenAI/Perplexity citation blueprints with official links, **both Mermaid AND ASCII** architecture diagrams matching actual files in `sentinel_pcc/`, and Failure-Mode Resilience Matrix (AI timeout, ledger tamper, stale TTL, 10x judge demo spike).
2. **`docs/RESEARCH.md` (`mz-research` format):**
   - 3-sentence Problem Hook + Tier-A/B Pain Stats (`PagerDuty`, `Splunk`, `DORA 2025`, `OpenRCA 2.0`, `AIOpsLab`, `AI Oops`, `PoEM`, `EU DORA`) + Before/After Delta + `4x4` Competitor Battle Card + 5 Judge Q&A Pre-mortem answers + observed `EXP-01..04` benchmark numbers from `docs/EXP_RESULTS.md`. Mark any unexpanded redirect links or external market counts honestly (`[NEEDS CANONICAL URL]` / `[HYPOTHESIS]`).
3. **`docs/AI_IMPLEMENTATION.md` (`PROJECT SENTINEL.pdf §5.1 & §6` #4):**
   - Explains exact role of GenAI (investigation, CPB synthesis, postmortem narration — zero direct actuation), deterministic `§5.1` 4-metric AI evaluation (`EvalScorecard`), PII scrubbing, `<=15s`/2-retry timeout fallback, and `AI Oops` / `FARMA` safeguards citing exact file paths & symbol names verified in `sentinel_pcc/`.
4. **`docs/DEMO_WALKTHROUGH.md` (`PROJECT SENTINEL.pdf §6` #5 Reproducible Demo):**
   - Exact step-by-step reproducible walkthrough (`scripts/run_demo.ps1`, curl/HTTP requests, expected verdicts, 3-line Proof Card screenshots/outputs, and offline `A6` backup checklist).
5. **`docs/THIRD_PARTY_DISCLOSURES.md` (`PROJECT SENTINEL.pdf §7` Mandatory Disclosure):**
   - Lists every Python/Node library, OSS tool, cloud service, and AI model/API used in the repository with exact version & license (`MIT`, `Apache-2.0`, `BSD`, `PSF`).
6. **`docs/PITCH_BLUEPRINT.md` (`mz-ppt` Storyline Spec):**
   - Includes the **MANDATORY PRE-FLIGHT COLOR PALETTE PROMPT** at the very top (instructing the presenter/agent to ask the user for Light vs Dark mode & custom hex codes before rendering slides!), followed by a crisp `7-Slide 3-Min Sprint` + `A1–A6` Q&A Appendix outline (`<= 50` words/slide, `>= 14pt`, insight-driven titles, `A6` offline demo backup).

VERIFICATION COMMANDS TO RUN & INCLUDE IN REPORT:
- Run a Python script verifying that every `sentinel_pcc/...` file path and symbol name cited in `docs/*.md` actually exists in the repository, and no unverified numbers contradict `docs/EXP_RESULTS.md`.

REPORT FORMAT (Post to Board):
- Status: `PASS` | `ISSUES` | `BLOCKED`
- Commit SHA + File/Symbol Cross-Reference Verification output.
```
