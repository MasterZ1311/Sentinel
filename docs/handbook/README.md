# Sentinel-PCC Developer & AI Agent Handbook (`docs/handbook/`)

> **Purpose:** Complete, self-contained knowledge suite distilling the project problem statement, external research validation, codebase architecture, hard AI-agent invariants, and AWS/cloud deployment instructions into scannable subfolder guides.  
> **Target Audience:** New **Developers**, **SRE Operators**, and **AI Coding Agents** onboarding onto `e:\Project Sentinel`.

---

## Fast Navigation by Role

### If you are an AI Agent modifying or debugging this repo:
Read these **3 files first** before touching code:
1. [03_AI_AGENT_CONTEXT.md](./02-architecture-and-design/03_AI_AGENT_CONTEXT.md) — **Mandatory invariants** (frozen `contracts.py`, zero-LLM 6-file TCB `< 1,500` LOC ceiling, zero-actuation import airlock, Intent-vs-Reality delta).
2. [01_SOLUTION_FLOW.md](./02-architecture-and-design/01_SOLUTION_FLOW.md) — Exact Layer `0–4` request trace with `file:line` anchors.
3. [02_SYSTEM_DESIGN_AND_SCALE.md](./02-architecture-and-design/02_SYSTEM_DESIGN_AND_SCALE.md) — Scale Tier (`Tier 0 -> Tier 2/3`), Big-Company reference patterns, and `ADR-001`.

### If you are a Developer or Reviewer understanding the project:
1. [01_LAYMAN_PROBLEM_GUIDE.md](./01-problem-and-research/01_LAYMAN_PROBLEM_GUIDE.md) — Plain-English explanation of the problem and why Sentinel-PCC exists.
2. [02_PROBLEM_AND_THREATS.md](./01-problem-and-research/02_PROBLEM_AND_THREATS.md) — Technical gap analysis (`PROJECT SENTINEL.pdf`) and 5 failure modes breaking naive AIOps.
3. [03_RESEARCH_AND_USP.md](./01-problem-and-research/03_RESEARCH_AND_USP.md) — External benchmarks, real outages, regulatory drivers (`EU DORA`), competitor battle card, and `EXP-01..04` deltas.

### If you are Deploying or Running the Live Demo:
1. [01_DEPLOYMENT_MATRIX.md](./03-deployment/01_DEPLOYMENT_MATRIX.md) — Compare AWS, Docker Compose, Cloud Run, Fly.io, Render, Kubernetes, and Local modes + security model.
2. [02_AWS_EC2_DOCKER_RUNBOOK.md](./03-deployment/02_AWS_EC2_DOCKER_RUNBOOK.md) — Tailored step-by-step **AWS EC2 + Docker Compose + `staging` + Adaption AI (`openai_compat`) + Caddy `:80`** guide.
3. [01_LOCAL_DEMO_AND_SCENARIOS.md](./04-operations-and-demo/01_LOCAL_DEMO_AND_SCENARIOS.md) — Local `< 7s` smoke demo, interactive Scenarios `1–5`, and test suite verification.
4. [02_DAY2_OPS_AND_TROUBLESHOOTING.md](./04-operations-and-demo/02_DAY2_OPS_AND_TROUBLESHOOTING.md) — SQLite WAL backups, Adaption AI / fallback triage, `staging -> prod` lockout, and common pitfalls.

---

## Subfolder Directory Index

```text
docs/handbook/
├── README.md
├── 01-problem-and-research/
│   ├── 01_LAYMAN_PROBLEM_GUIDE.md
│   ├── 02_PROBLEM_AND_THREATS.md
│   └── 03_RESEARCH_AND_USP.md
├── 02-architecture-and-design/
│   ├── 01_SOLUTION_FLOW.md
│   ├── 02_SYSTEM_DESIGN_AND_SCALE.md
│   └── 03_AI_AGENT_CONTEXT.md
├── 03-deployment/
│   ├── 01_DEPLOYMENT_MATRIX.md
│   └── 02_AWS_EC2_DOCKER_RUNBOOK.md
└── 04-operations-and-demo/
    ├── 01_LOCAL_DEMO_AND_SCENARIOS.md
    └── 02_DAY2_OPS_AND_TROUBLESHOOTING.md
```

---

## Core Primary Documents in Repository Root & `docs/`
- Challenge Specification: [`PROJECT SENTINEL.pdf`](../../PROJECT%20SENTINEL.pdf)
- Deep Feasibility & Dossier: [`INNOVATION_DOSSIER.md`](../../INNOVATION_DOSSIER.md)
- Detailed System Design: [`docs/DESIGN.md`](../DESIGN.md)
- Quantitative Benchmarks: [`docs/EXP_RESULTS.md`](../EXP_RESULTS.md)
- Research & Expo Proof Pack: [`docs/RESEARCH.md`](../RESEARCH.md)
- Cloud Infrastructure Runbook: [`docs/CLOUD_DEPLOYMENT.md`](../CLOUD_DEPLOYMENT.md)
- Reproducible Demo Guide: [`docs/DEMO_WALKTHROUGH.md`](../DEMO_WALKTHROUGH.md)
