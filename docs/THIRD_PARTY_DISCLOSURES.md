# Third-Party Libraries, Tools, APIs & Disclosures (`THIRD_PARTY_DISCLOSURES.md`)

> **Mandatory Disclosure Target:** [PROJECT SENTINEL.pdf](../PROJECT%20SENTINEL.pdf) `§7` (*"Existing components, libraries, APIs and third-party tools must be disclosed"*)  
> **Verification Sources:** [pyproject.toml](../pyproject.toml) · [dashboard/package.json](../dashboard/package.json) · [dashboard/package-lock.json](../dashboard/package-lock.json) · [sandbox/docker-compose.yml](../sandbox/docker-compose.yml) · [deploy/docker-compose.prod.yml](../deploy/docker-compose.prod.yml)

---

## 1. Python Runtime & Dependencies (`pyproject.toml` + Host `importlib.metadata`)

| Component | `pyproject.toml` Spec | Verified Installed Version | License | Role in Sentinel-PCC |
| :--- | :--- | :---: | :---: | :--- |
| **Python** | `>=3.11` | `3.11.9` | `PSF-2.0` | Core runtime + stdlib (`sqlite3`, `hmac`, `hashlib`, `re`, `collections`, `threading`) inside Layer 0 TCB |
| **FastAPI** | `>=0.115.0` | `0.141.1` | `MIT` | Control Plane REST API (`sentinel_pcc/app.py`, `wiring.py`, `ui_routes.py`) & Sandbox (`sandbox/target_app.py`) |
| **Pydantic** | `>=2.8.0` | `2.12.5` | `MIT` | Frozen typed contracts (`contracts.py`) and strict JSON validation (`CausalProofBundle`, `VerificationVerdict`) |
| **pydantic-settings** | `>=2.4.0` | `2.14.2` | `MIT` | Environment configuration schema support |
| **Uvicorn** | `>=0.30.0` | `0.40.0` | `BSD-3-Clause` | ASGI HTTP server for Control Plane (`:8000`) and Target Sandbox (`:8010`) |
| **HTTPX** | `>=0.27.0` | `0.28.1` | `BSD-3-Clause` | Swappable LLM client (`agent.py`), HTTP sandbox collector/actuator (`collector.py`, `actuator.py`), & tests |
| **prometheus-client** | `>=0.20.0` *(optional)* | *(pure-Python parser fallback active)* | `Apache-2.0 AND BSD-2-Clause` | Prometheus `/metrics` exposition (`target_app.py`) & text parser (`collector.py`) |
| **PyYAML** | `>=6.0.0` | `6.0.1` | `MIT` | Declarative Symptom EOP loader (`eop_loader.py`, `eops/starter_eops.yaml`) |
| **Starlette** | *(FastAPI dep)* | `1.9.0` | `BSD-3-Clause` | Underlying ASGI routing, headers, and static `FileResponse` |
| **AnyIO** | *(FastAPI/HTTPX dep)* | `4.15.1` | `MIT` | Async concurrency primitives |
| **pytest** *(dev)* | `>=8.0.0` | `9.2.0` | `MIT` | Automated unit, integration, security regression, and E2E test suite (`128` tests) |
| **pytest-asyncio** *(dev)* | `>=0.24.0` | `1.4.1` | `Apache-2.0` | Async pytest fixture loop execution |
| **pluggy** *(dev)* | *(pytest dep)* | `1.7.0` | `MIT` | Pytest plugin hook architecture |

---

## 2. Frontend / Node.js Dependencies (`dashboard/`)

| Package | `dashboard/package.json` | Exact `package-lock.json` Version | License | Role in Layer 4 Ops Dashboard |
| :--- | :--- | :---: | :---: | :--- |
| **React** | `^18.3.1` | `18.3.1` | `MIT` | Component UI rendering (`dashboard/src/App.tsx`, `components/*.tsx`) |
| **React DOM** | `^18.3.1` | `18.3.1` | `MIT` | Browser DOM mounting (`dashboard/src/main.tsx`) |
| **lucide-react** | `^0.475.0` | `0.475.0` | `ISC` | Operational iconography across topology, eval, HITL, and PoEM panels |
| **TypeScript** *(dev)* | `^5.7.3` | `5.9.3` | `Apache-2.0` | Strict static type checking (`tsc --noEmit`) |
| **Vite** *(dev)* | `^6.0.11` | `6.4.6` | `MIT` | Production SPA bundling (`dashboard/dist/`) and dev server |
| **@vitejs/plugin-react** *(dev)* | `^4.3.4` | `4.7.0` | `MIT` | Fast Refresh & JSX compilation |
| **Tailwind CSS** *(dev)* | `^3.4.17` | `3.4.19` | `MIT` | Utility CSS styling |
| **PostCSS** *(dev)* | `^8.4.49` | `8.5.34` | `MIT` | CSS processing pipeline |
| **Autoprefixer** *(dev)* | `^10.4.20` | `10.7.1` | `MIT` | Vendor CSS prefixing |
| **Electron** *(desktop dev)* | `^33.3.1` | `33.3.1` (`desktop/package.json`) | `MIT` | Optional cross-platform desktop shell (`desktop/src/main.cjs`) |
| **electron-builder** *(desktop dev)* | `^25.1.8` | `25.1.8` (`desktop/package.json`) | `MIT` | Desktop installer packaging (NSIS, DMG, AppImage/DEB) |
| **Playwright (Chromium)** *(CI)* | CI-installed | *(latest in CI)* | `Apache-2.0` | Headless browser smoke & CSP/PWA check (`.github/workflows/ci.yml`) |

---

## 3. Infrastructure, Container Images & Local Toolchain

| Tool / Container Image | Observed Version / Tag | License | Usage Context |
| :--- | :---: | :---: | :--- |
| **`python:3.13-slim`** | `3.13-slim` | `PSF-2.0` / Debian DFSG | Base runtime image in `sandbox/docker-compose.yml`, `deploy/Dockerfile.controlplane`, `deploy/Dockerfile.sandbox` |
| **`node:22-alpine`** | `22-alpine` | `MIT` / Alpine | Multi-stage frontend build image in `deploy/Dockerfile.dashboard` & `deploy/Dockerfile.controlplane` |
| **`nginx:1.27-alpine`** | `1.27-alpine` | `BSD-2-Clause` | Optional split-UI static server & `/api/` proxy (`deploy/Dockerfile.dashboard`, `deploy/nginx.dashboard.conf`) |
| **`caddy:2.8.4-alpine`** | `2.8.4-alpine` | `Apache-2.0` | Automatic TLS reverse proxy (`deploy/docker-compose.prod.yml`, `deploy/Caddyfile`) |
| **`prom/prometheus`** | `v2.55.1` | `Apache-2.0` | Optional monitoring profile scraper (`sandbox/docker-compose.yml`) |
| **Docker / uv / Git / Node** | Docker `29.1.3` · uv `0.13.8` · Git `2.53.0` · Node `v22.19.0` / npm `10.9.3` | `Apache-2.0` / `MIT` / `GPL-2.0` | Local developer toolchain |
| **`kubectl` / `docker compose`** *(optional CLI modes)* | Host-provided if enabled | `Apache-2.0` | Parameterized zero-shell `argv` templates in `build_cli_command()` (`mode="k8s_dryrun"` / `"docker"`; sandbox mode runs pure HTTP/memory without invoking external `kubectl`) |

---

## 4. Generative AI Models, External APIs & Development Tools

### 4.1 Runtime Inference Providers (`sentinel_pcc/investigator/agent.py`)
By default (`SENTINEL_LLM_PROVIDER=mock`), Sentinel-PCC executes **zero external LLM API calls** using the local analyzer (`deterministic` aliases the zero-network analyzer explicitly). Operators opting into live external inference may configure:

| Provider Key | Default Model Identifier | External API Endpoint | Governance & Data Controls |
| :--- | :--- | :--- | :--- |
| **`mock`** *(default)* | `mock-investigator-v1` | None (in-process) | Zero cost, zero external data egress |
| **`deterministic`** | `deterministic-investigator-v1` | None (in-process) | Offline deterministic analyzer, zero external data egress |
| **`openai`** / **`openai_compat`** | `gpt-4o-mini` | `https://api.openai.com/v1/chat/completions` *(or custom VPC `vLLM` base URL)* | Outbound PII/secret scrubbing (`scrubber.py`), `<=15.0s` timeout, `<=2` retries, zero actuation access |
| **`gemini`** | `gemini-2.5-flash` | `https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent` | Same scrubber, deadline, and zero-LLM TVK verification |
| **`anthropic`** | `claude-3-5-sonnet-latest` | `https://api.anthropic.com/v1/messages` | Same scrubber, deadline, and zero-LLM TVK verification |

### 4.2 AI Development Tools Disclosure (`PROJECT SENTINEL.pdf §7`)
Per [PROJECT SENTINEL.pdf §7](../PROJECT%20SENTINEL.pdf) (*"Use of AI development tools is permitted, subject to applicable event guidelines"*), AI coding and research assistants were used during ideation, scaffolding, multi-wave verification, and documentation synthesis. All code logic, cryptographic chains, security controls, tests (`128/128` pytest + `14/14` UI + `3/3` desktop), and quantitative benchmarks (`EXP-01..04`) were executed and verified directly in this workspace.

---

## 5. Regulatory Standards, Academic Primitives & Legal Disclaimer

- **Regulatory Frameworks Referenced:** [EU DORA Regulation (EU) 2022/2554](https://eur-lex.europa.eu/legal-content/en/TXT/?uri=CELEX:32022R2554), [Commission Delegated Regulation (EU) 2024/1774 Art. 17](https://eur-lex.europa.eu/legal-content/en/TXT/?uri=CELEX:32024R1774), [Commission Delegated Regulation (EU) 2025/301](https://eur-lex.europa.eu/legal-content/en/TXT/?uri=CELEX:32025R0301), and [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework).
- **Academic Prior-Art Attribution:** Informed by *OpenRCA 2.0 / PAVE* ([arXiv:2606.27154](https://arxiv.org/abs/2606.27154)), *AIOpsLab* ([github.com/microsoft/AIOpsLab](https://github.com/microsoft/AIOpsLab)), *AI Oops* ([arXiv:2508.06394](https://arxiv.org/abs/2508.06394)), *PoEM / FARMA* ([arXiv:2608.16032](https://arxiv.org/abs/2608.16032)), *PC2* ([arXiv:2610.28484](https://arxiv.org/abs/2610.28484)), *PCAA* ([arXiv:2606.04104](https://arxiv.org/abs/2606.04104)), post-Three Mile Island Symptom EOPs, Power-Grid $N-1$ contingency math, and Erlang/OTP `MaxR/MaxT` supervision.
- **Compliance & IP Notice:** Compliance mappings (`DORA`, `NIST AI RMF`) and the preliminary patent screen recorded in [`INNOVATION_DOSSIER.md §10`](../INNOVATION_DOSSIER.md#L276-L308) are engineering assessments, not formal legal certification or Freedom-to-Operate (FTO) clearance.
