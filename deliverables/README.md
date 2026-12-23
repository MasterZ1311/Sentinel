# TRIVORA 2026: Project Sentinel — Submission Deliverables Hub

> **Team:** **Zeus** (`2 / 4` Participants — **Thenappan T** & **Viswanathan Ashok**)  
> **Project:** **Sentinel-PCC** (*Proof-Carrying Autonomous Operations & $N-1$ Contingency Airlock*)  
> **Live Cloud Control Plane:** [`https://13.127.149.224/`](https://13.127.149.224/) *(AWS EC2 Docker Compose + Caddy)*  
> **Challenge Brief & Compliance Matrix:** [`../PROJECT SENTINEL.pdf`](../PROJECT%20SENTINEL.pdf) · [`../PROJECT_SENTINEL_ACCOMPLISHED.pdf`](../PROJECT_SENTINEL_ACCOMPLISHED.pdf)

---

## Mandatory Deliverables Index (`PROJECT SENTINEL.pdf §6 #1–#6`)

| # | Challenge Deliverable | Primary Artifacts in Submission Package | Source / Runtime Anchors | Verification Proof |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **Working Prototype** | [`01_WORKING_PROTOTYPE.pdf`](./01_WORKING_PROTOTYPE.pdf) | [`sentinel_pcc/`](../sentinel_pcc/app.py), [`dashboard/`](../dashboard/src/App.tsx), [`sandbox/`](../sandbox/target_app.py), [`desktop/`](../desktop/src/main.cjs), [`sentinel.example.yaml`](../sentinel.example.yaml) | `115` pytest + `14` Dashboard + `3` Desktop = **`132/132` tests PASS** |
| **2** | **Cloud Deployment** | [`02_CLOUD_DEPLOYMENT.pdf`](./02_CLOUD_DEPLOYMENT.pdf) | Live: `https://13.127.149.224/` · [`deploy/docker-compose.prod.yml`](../deploy/docker-compose.prod.yml), [`deploy/verify_cloud.ps1`](../deploy/verify_cloud.ps1), [`docs/CLOUD_DEPLOYMENT.md`](../docs/CLOUD_DEPLOYMENT.md) | `docker compose config -q` OK · Out-of-band non-root containers (`UID 10001`/`10002`) |
| **3** | **Architecture Documentation** | [`03_ARCHITECTURE_DOCUMENTATION.pdf`](./03_ARCHITECTURE_DOCUMENTATION.pdf) | [`docs/DESIGN.md`](../docs/DESIGN.md), [`docs/STACK.md`](../docs/STACK.md), [`docs/THREAT_HARDENING.md`](../docs/THREAT_HARDENING.md), [`docs/handbook/`](../docs/handbook/README.md) | `BROKEN_DOC_LINKS=0` · `0` forbidden imports across `6` TCB files (`1,839` non-blank LOC) |
| **4** | **AI Implementation** | [`04_AI_IMPLEMENTATION.pdf`](./04_AI_IMPLEMENTATION.pdf) | [`docs/AI_IMPLEMENTATION.md`](../docs/AI_IMPLEMENTATION.md), [`agent.py`](../sentinel_pcc/investigator/agent.py), [`scrubber.py`](../sentinel_pcc/investigator/scrubber.py), [`slicer.py`](../sentinel_pcc/investigator/slicer.py), [`docs/EXP_RESULTS.md`](../docs/EXP_RESULTS.md) | `EXP-03` **`0.0%` ASR (`0/35`)** · `EXP-04` **`+52.5 pp`** safe lift (`0.0%` unsafe) |
| **5** | **Reproducible Demonstration** | [`05_REPRODUCIBLE_DEMONSTRATION.pdf`](./05_REPRODUCIBLE_DEMONSTRATION.pdf) | [`docs/DEMO_WALKTHROUGH.md`](../docs/DEMO_WALKTHROUGH.md), [`scripts/run_demo.ps1`](../scripts/run_demo.ps1), [`scripts/run_demo.sh`](../scripts/run_demo.sh), [`experiments/run_all.py`](../experiments/run_all.py) | `run_demo.ps1 -SmokeTest`: **`5.30s`** Scenarios `1–5` · `EXP-01..04` PASS (`0` kill triggers) |
| **6** | **Source Code & Setup** | [`../README.md`](../README.md) · [`../pyproject.toml`](../pyproject.toml) · [`docs/THIRD_PARTY_DISCLOSURES.md`](../docs/THIRD_PARTY_DISCLOSURES.md) | GitHub: `MasterZ1311/Sentinel` (`MZ-Main`) · [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) · [`docs/handbook/README.md`](../docs/handbook/README.md) | Clean editable install (`pip install -e ".[dev]"`), PWA, CLI (`sentinel-pcc`), & Electron shell |

---

## Stage Pitch & Judge Q&A Deck (Cybersecurity SOC Dark Theme)

- **Interactive Offline HTML Deck (10 Main Slides + Appendix `A1–A6`):** [`06_PITCH_DECK.html`](./06_PITCH_DECK.html)  
  *(Works 100% offline with zero CDNs. Keyboard controls: `←` / `→` / `Space` to advance, `N` to toggle speaker cues, `G` for slide overview grid, `S` to toggle 3-min Sprint Mode (`7` slides) vs full `16`-slide Expo+Q&A view.)*
- **Exported Widescreen 16:9 Slide PDF:** [`06_PITCH_DECK.pdf`](./06_PITCH_DECK.pdf)

---

## 30-Second Judge Verification Commands

```powershell
# 1. Automated Regression Suite (115 pytest) + Experiments (EXP-01..04)
python -m pytest -q
python experiments/run_all.py

# 2. One-Command Live Two-Process HTTP Smoke Demo (<7s)
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/run_demo.ps1 -SmokeTest

# 3. Verify Deployed AWS Cloud Control Plane (https://13.127.149.224/)
powershell -NoProfile -ExecutionPolicy Bypass -File deploy/verify_cloud.ps1 `
  -BaseUrl "https://13.127.149.224" `
  -ControlPlaneToken "<YOUR_CONTROL_PLANE_TOKEN>" `
  -EnvironmentMode staging
```
