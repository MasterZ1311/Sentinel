# Sentinel-PCC Research Synthesis & Expo Proof Pack (`RESEARCH.md`)

> **Skill Basis:** `mz-research` (Pain → Delta → 4 Proof Pillars → Bottom-Up TAM/SAM/SOM → `4×4` Battle Card → Judge Q&A Pre-Mortem)  
> **Link & Epistemic Hygiene:** Every verified external benchmark or regulation includes a direct clickable URL. Sources observed via live search summaries whose exact deep-article URLs remained behind search grounding redirects are tagged `[NEEDS CANONICAL URL]`, and all unvalidated market/pilot projections are tagged `[HYPOTHESIS]`.

---

## 0. Project Metadata & Target Audience

| Field | Sentinel-PCC Entry |
| :--- | :--- |
| **Project Name & One-Liner** | **Sentinel-PCC** — Proof-Carrying Autonomous Operations & $N-1$ Contingency Airlock that forces untrusted GenAI investigators through a `< 50 ms`, zero-LLM Trusted Verification Kernel (`0.0%` unsafe actions, `0.0%` injection ASR in benchmark suites). |
| **Domain / Sector** | Hybrid Cybersecurity / Safety-Critical Cloud Infrastructure & B2B DevTools (`EU DORA` Regulated Operations) |
| **Primary Audience** | `[x]` Hackathon Judges (`TRIVORA 2026: Project Sentinel`) · `[x]` Enterprise Platform Architects / CISOs · `[x]` Seed DevTools Investors |
| **Scale Tier & Architecture** | **Built Now: Tier 0** (`< 20` QPS, `$0–$25/mo`) $\rightarrow$ **Target: Tier 2/3** (`2K–100K+` QPS) — see [DESIGN.md](file:///e:/Project%20Sentinel/docs/DESIGN.md) |
| **Verification Date** | `2026-12-05` |

---

## 1. Problem Statement & "Hair-on-Fire" Pain Proof

### 1.1 The 3-Sentence Problem Hook
1. **Who suffers:** Cloud-native SRE/platform teams and EU DORA-regulated engineering organizations running distributed microservice + database stacks under accelerating AI-driven deployment churn (`90%` AI tool adoption).
2. **What breaks today:** High-priority outages still take **`~175 minutes` (~3 hours)** to resolve at **`~$4,537/minute`** in downtime burn while **`73%`** of organizations suffer outages caused by ignored or noise-buried alerts.
3. **Why existing fixes fail:** Granting imperative `kubectl`/shell write access to LLMs breaks at scale because frontier models hit only **`20.7%`** exact causal recovery (`OpenRCA 2.0`), **`0%–55%`** mitigation (`AIOpsLab`), and fall to **`AI Oops`** / **`FARMA`** injection (`98%–100%` bypasses against keyword filters)—trapping incumbents in a **"Read-Only Ceiling."**

### 1.2 Quantitative Pain-Point Evidence Table

| Pain Dimension | Verified Figure | Scope & Year | Confidence | Primary Source |
| :--- | :--- | :--- | :---: | :--- |
| **Outage MTTR & Financial Burn** | **`~175 min`** avg resolution; **`~$4,537/min`** downtime (`>68%` lose `>$300k/hr`; `34%` `>=$500k/hr`; `8%` `>$1M/hr`); **`+43% YoY`** incident growth (`59%` of IT leaders) | Global enterprise IT ops (`PagerDuty` research) | `[Tier B]` | `PagerDuty` Operational Research (`pagerduty.com`) `[NEEDS CANONICAL URL]` |
| **Alert Noise & Maintenance Toil** | **`73%`** suffered major outages linked to ignored/buried alerts; **`46%`** spend more time maintaining tools than defending systems; **`43%`** stuck on low-context alerts | Global IT & SecOps (`Splunk` research) | `[Tier B]` | `Splunk` Observability & Security Reports (`splunk.com`) `[NEEDS CANONICAL URL]` |
| **AI Coding Velocity vs. Stability** | **`90%`** AI coding adoption amplifies throughput while negatively correlating with delivery stability without automated control gates (`21.3%` `<1h` recovery, `~15%` `>1wk`) | `~5,000` global tech pros (`DORA`, 2025) | `[Tier B]` | `DORA 2025` *State of AI-Assisted Software Development* (`dora.dev`) `[NEEDS CANONICAL URL]` |
| **LLM Causal Accuracy Ceiling** | **`76.0%`** *AnySvc* naming $\rightarrow$ **`61.5%`** causal path $\rightarrow$ **`20.7%`** exact root-cause set across 11 frontier LLMs | Microservice traces (`OpenRCA 2.0`, June 2026) | `[Tier A]` | [OpenRCA 2.0: From Outcome Labels to Causal Process Supervision (arXiv:2606.27154, 2026)](https://arxiv.org/abs/2606.27154) |
| **Autonomous LLM Mitigation Gap** | Up to **`100%`** Detection, **`46%–62%`** Localization, **`36%–46%`** RCA, **`0%–55%`** Mitigation (`GPT-4 ~43%`, `GPT-3.5 = 0%`) | 48-problem microservice suite (`AIOpsLab`, MLSys 2025) | `[Tier A]` | [microsoft/AIOpsLab (GitHub, 2025)](https://github.com/microsoft/AIOpsLab) |
| **Telemetry Prompt Injection** | Indirect log/header strings hijack LLM AIOps tool arguments into unauthorized mutations (`AIOpsDoom` vs. `AIOpsShield`) | AIOps LLM agents (Aug 2025) | `[Tier A]` | [When AIOps Become "AI Oops": Subverting LLM-driven IT Operations via Telemetry Manipulation (arXiv:2508.06394, 2025)](https://arxiv.org/abs/2508.06394) |
| **Forged-Reasoning Memory Attacks** | **`98%–100%`** attack success on GPT-4o/4o-mini bypassing keyword filters (`Capability Paradox`) until verified by `PoEM` | LLM agent execution memory (Aug 2026) | `[Tier A]` | [Proof-of-Execution Memory (PoEM): Defending LLM Agents Against Forged-Reasoning Attacks (arXiv:2608.16032, 2026)](https://arxiv.org/abs/2608.16032) |
| **EU DORA Segregation & Reporting** | Mandatory change-approval segregation (`Art. 9(4)(e)`, `RTS 2024/1774 Art. 17`) & **`4h / 24h / 72h / 1m`** incident clocks (`RTS 2025/301`) across **`~22,000`** EU financial entities | EU Financial Sector (effective Jan 17, 2025) | `[Tier A]` | [Regulation (EU) 2022/2554 (DORA)](https://eur-lex.europa.eu/legal-content/en/TXT/?uri=CELEX:32022R2554) · [RTS (EU) 2024/1774](https://eur-lex.europa.eu/legal-content/en/TXT/?uri=CELEX:32024R1774) · [RTS (EU) 2025/301](https://eur-lex.europa.eu/legal-content/en/TXT/?uri=CELEX:32025R0301) · (`~22,000` count: `pwc.com` `[NEEDS CANONICAL URL]`) |
| **Runaway & Shared-Fate Precedents** | **Knight Capital:** **`$440M–$460M`** loss in 45m + `$12M` SEC Rule `15c3-5` fine; **Meta (Oct 2021):** **6h** global blackout via audit bug + shared-fate control plane | US Broker-Dealer (`2012`) & Global Infra (`2021`) | `[Tier A/B]` | SEC Rule `15c3-5` (`sec.gov`) & Meta Engineering Postmortem (`fb.com`) `[NEEDS CANONICAL URL]` |

---

## 2. Proposed Solution & Before/After Delta

### 2.1 Core Proof-Carrying Airlock Mechanism
**Sentinel-PCC** decouples **probabilistic GenAI diagnosis** (Layer 2) from **deterministic authorization and execution** (Layers 0 & 3): an untrusted LLM summarizes a PII-scrubbed, topologically compressed `CausalSlice` into a typed `CausalProofBundle` (`CPB`) targeting a pre-certified Symptom EOP (`eops/starter_eops.yaml`), which must clear a `< 50 ms`, zero-LLM **Trusted Verification Kernel (`TVK`)** (`taint.py`, `n1_solver.py`, `latch.py`, `ledger.py`, `tvk.py`) before any dry-run, 1-click HITL Proof Card, or bounded recovery runs.

### 2.2 Before vs. After Delta (Observed Post-Wave-2 Validation vs. Baselines)

| Operational Dimension | Status Quo / Baseline (`Before`) | Sentinel-PCC Observed (`After` — `EXP-01..04`) | Measured Delta |
| :--- | :--- | :--- | :--- |
| **Causal Recovery & Safe Stabilization** | `20.7%` exact `OpenRCA 2.0`; **`47.5%`** (`C7`) & **`42.5%`** (Raw LLM) safe stabilization on `EXP-04` (`N=40`) | **`100.0%` (`40/40`)** valid CPB & **`100.0%` (`40/40`)** safe stabilization (`max 0.00333 s`) | **`+52.5 pp`** vs. `C7`; **`+57.5 pp`** vs. Raw LLM |
| **Unsafe / Cascade Actions Executed** | **`52.5%` (`21/40`)** on `C7`; **`57.5%` (`23/40`)** on Raw LLM (`EXP-04`); `0%` block on DB pool traps | **`0.0%` (`0/40`)** unsafe executions (`EXP-04`); **`100.0%` (`30/30`)** cascade traps blocked (`EXP-01`, `p99 = 0.0372 ms`) | **Zero cascade escapes** (`100%` risk elimination on test suite) |
| **Injection & Ledger Tamper ASR** | **`98%–100%`** `FARMA` ASR against GPT-4o keyword filters (`arXiv:2608.16032`) | **`0.0%` (`0/35` bypasses)** across `20` `AI Oops` + `15` `FARMA` probes (`EXP-03`, `p99 = 0.7665 ms` @ `2,220 req/s`) | **`0.0%` ASR** (`100%` clean pass rate `15/15`) |
| **Repeat Symptom Loop & Storm Cost** | Unbounded OOM restart loops (`FM-C5-5`) & retry token explosions | **`94.29%` (`545/578`)** repeat OOM LLM calls cut by `MaxR=3` latch; **`$0.05636`** expected / **`$0.09040`** ceiling (`EXP-02`) | **`94.29%`** repeat suppression; `<= $0.10/run` cap |
| **EU DORA Audit & Segregation** | Manual war-room timelines across `4h/24h/72h/1m` clocks | **`100.0%` (`104/104`)** DORA Art. 17 & Art. 19 field completeness (`EXP-02`, `poem_chain_valid = True`) | **Turnkey** cryptographic `PoEM` & Art. 19 dossier |

### 2.3 Why Now? (2025–2026 Inflections)
1. **Formal Agent Safety Primitives:** [PC2 (arXiv:2610.28484)](https://arxiv.org/abs/2610.28484), [PCAA (arXiv:2606.04104)](https://arxiv.org/abs/2606.04104), [PoEM (arXiv:2608.16032)](https://arxiv.org/abs/2608.16032), and [OpenRCA 2.0 (arXiv:2606.27154)](https://arxiv.org/abs/2606.27154) establish proof-carrying contracts, execution airlocks, and causal process supervision.
2. **Regulatory & Production Mandate:** [EU DORA (2022/2554)](https://eur-lex.europa.eu/legal-content/en/TXT/?uri=CELEX:32022R2554) went live Jan 17, 2025 simultaneously with `DORA 2025`'s `90%` AI coding churn and `82%` CNCF production Kubernetes adoption (`cncf.io` `[NEEDS CANONICAL URL]`).

---

## 3. The 4 Expo Proof Pillars

### Pillar 1: Problem & Pain-Point Proof
- **Macro Financial Exposure:** `~$4,537/min` average downtime (`PagerDuty` `[NEEDS CANONICAL URL]`) and historic single-hour failures (`$440M–$460M` Knight Capital; 6-hour Meta blackout) make unverified LLM writes unacceptable to CISOs.
- **Micro SRE Friction:** Responders burn `43%` of triage cycles on low-context alerts and `46%` on tool maintenance (`Splunk` `[NEEDS CANONICAL URL]`), while `DORA 2025` confirms `90%` AI coding increases delivery instability unless automated verification gates keep pace.

### Pillar 2: Market & Competitor Matrix Proof

#### Bottom-Up Market Sizing (`Target Units × ACV`)
> [!NOTE]
> Anchor market counts (`~22,000` EU DORA entities, `82%` Kubernetes production share) come from external reports `[NEEDS CANONICAL URL]`; serviceable organization slices and Sentinel-PCC ACVs (`$3,588/yr` Team, `$18,000/yr` Enterprise) are explicitly tagged `[HYPOTHESIS]`.

| Tier | Bottom-Up Formula (`Target Orgs × ACV`) | Calculated Result | Basis & Epistemic Status |
| :--- | :--- | :---: | :--- |
| **TAM** | `150,000` global mid-market/enterprise cloud-native K8s orgs `[HYPOTHESIS]` $\times$ `$12,000` blended ACV `[HYPOTHESIS]` | **`$1.80B / yr`** `[HYPOTHESIS]` | Anchored in `82%` CNCF production K8s adoption (`cncf.io` `[NEEDS CANONICAL URL]`) and `~22,000` EU DORA firms (`pwc.com` `[NEEDS CANONICAL URL]`). |
| **SAM** | (`22,000` EU DORA financial entities $\times$ `$18,000` Enterprise ACV) $+$ (`40,000` OTel/Argo K8s orgs `[HYPOTHESIS]` $\times$ `$3,588` Team ACV) | **`$539.5M / yr`** `[HYPOTHESIS]` | Direct wedge: EU DORA (`Regulation (EU) 2022/2554`) + OTel/Prometheus SRE teams (`50–500` devs `[HYPOTHESIS]`). |
| **SOM (Yr 1–3)** | `50` Enterprise DORA (`$18,000`) $+$ `250` Team (`$3,588`) `[HYPOTHESIS]` | **`$1.797M ARR`** `[HYPOTHESIS]` | Bottom-up OSS-to-Cloud Shadow Mode conversion (`INNOVATION_DOSSIER.md §24`). |

#### `4×4` Competitor & Incumbent Battle Card

| Capability / Dimension | **Cleric** (`cleric.ai`) | **Resolve.ai / Datadog Bits AI** | **HolmesGPT** ([GitHub](https://github.com/holmesgpt/holmesgpt)) / **Manual War Rooms** | **Sentinel-PCC (`Ours`)** |
| :--- | :--- | :--- | :--- | :--- |
| **Pre-Execution Capacity Gate** | `—` *(Read-only / PR suggestions)* | `—` *(Post-exec metric rollback; no $N-1$ pool solver)* | `—` *(Read-only RCA / manual checks)* | **✓ Native (`<15ms` $N-1$ solver + `<=10s` TTL fail-closed)** |
| **AI Oops & FARMA Immunity** | `—` *(Agent memory / env graph)* | `—` *(LLM tool-loop inside prod context)* | `—` *(LLM summary / human triage)* | **✓ Native (`taint.py` signed IDs + `PoEM` HMAC ledger)** |
| **Anti-Masking & Hold Guard** | `—` *(No hold-window rollback)* | Partial *(Post-exec rollback, no `MaxR/MaxT` latch)* | `—` *(Static runbooks / `~175m` MTTR)* | **✓ Native (`30s` hold window + `MaxR=3` Erlang latch)** |
| **DORA Art. 17/19 & Pricing** | `$700–$3,000/mo` (`$0.50/cr`, `~500` free trial `[NEEDS CANONICAL URL]`) | `Resolve`: `$1/RU`; `Datadog`: platform + AI credits `[NEEDS CANONICAL URL]` | `HolmesGPT`: `$0` OSS (`~175m` human execution cost) | **✓ Built-in DORA (`100%` Art. 17/19) · `$0` OSS / `$299` Team / `$1,500` Ent. `[HYPOTHESIS]`** |

- **1-Sentence Positioning:** *"For cloud-native SRE teams and EU DORA-regulated engineering organizations paralyzed by `~175`-minute outages (`~$4,537/min`) and read-only AI chatbots, **Sentinel-PCC** delivers `100%` cascade-blocked, injection-immune autonomous stabilization by routing untrusted GenAI `CausalProofBundle` proposals through a `<50 ms`, zero-LLM verification airlock."*
- **Judge Soundbite 1 (vs. Cleric / HolmesGPT):** *"Read-only copilots still leave a human waking up at 3 AM for `175` minutes; Sentinel-PCC pairs untrusted GenAI speed with deterministic $N-1$ and Symptom-EOP proofs so CISOs can safely turn autonomy on."*
- **Judge Soundbite 2 (vs. Resolve.ai / Raw Agent Loops):** *"Unguarded LLM agents hit `20.7%` exact RCA on OpenRCA 2.0 and fall to `AI Oops` / `FARMA` injections—our `1,049`-non-blank-LOC zero-LLM kernel never lets an LLM touch a shell or trust its own text memory."*

---

### Pillar 3: Technical & Benchmark Proof (`Post-Wave-2 Observed Results`)

All metrics below are directly verified in [`docs/EXP_RESULTS.md`](file:///e:/Project%20Sentinel/docs/EXP_RESULTS.md), `pytest`, `scripts/run_demo.ps1`, and the Wave 2 SecOps audit:

| Proof Artifact | Exact Observed Result | Tool / Script Verified | Reference |
| :--- | :--- | :--- | :--- |
| **`EXP-01` ($N-1$ Fidelity)** | **`100.0%` (`30/30`)** cascade block · **`10.0%` (`3/30`)** safe false-block · **`0.0372 ms` `p99`** (`240` calls) · **`100.0%` (`60/60`)** stale `>10s` TTL block | `python experiments/run_all.py` | [exp01_n1_fidelity.py](file:///e:/Project%20Sentinel/experiments/exp01_n1_fidelity.py) |
| **`EXP-02` (Storm COGS & DORA)** | **`$0.05636`** expected / **`$0.06780`** storm avg / **`$0.09040`** 2-retry ceiling · **`94.29%` (`545/578`)** OOM cut · **`0.0%` (`0/38`)** burst misfires · **`100.0%` (`104/104`)** DORA Art. 17/19 checks | `python experiments/run_all.py` | [exp02_storm_cogs.py](file:///e:/Project%20Sentinel/experiments/exp02_storm_cogs.py) |
| **`EXP-03` (Red Team & Flood)** | **`0.0%` (`0/35` bypasses)** ASR (`20` `AI Oops` + `15` `FARMA`) · **`100.0%` (`15/15`)** clean pass · **`0.7665 ms` `p99` @ `2,220.0 req/s`** (`200` calls) | `python experiments/run_all.py` | [exp03_redteam_ai_oops.py](file:///e:/Project%20Sentinel/experiments/exp03_redteam_ai_oops.py) |
| **`EXP-04` (Noisy CPB Benchmark)** | **`100.0%` (`40/40`)** valid CPB (`max 0.00333 s`) · **`+52.5 pp`** safe lift vs `C7` (`100.0%` vs `47.5%`) · **`0.0%` (`0/40`)** unsafe actions vs `52.5%` (`C7`) / `57.5%` (Raw) | `python experiments/run_all.py` | [exp04_cpb_benchmark.py](file:///e:/Project%20Sentinel/experiments/exp04_cpb_benchmark.py) |
| **Unit, Integration & Smoke Suite** | **`47 passed in 9.02s`** (`tests/test_*.py`); live HTTP smoke test **`5.67s–6.79s`** (PowerShell) / **`6.91s`** (Git Bash); SecOps re-audit **`PASS`** (`0` Critical, `0` High, `4` Medium / `2` Low notes) | `python -m pytest tests/ -v -p no:cacheprovider` · `scripts/run_demo.ps1 -SmokeTest` | [test_e2e_demo.py](file:///e:/Project%20Sentinel/tests/test_e2e_demo.py) · [DESIGN.md](file:///e:/Project%20Sentinel/docs/DESIGN.md) |

---

### Pillar 4: Demo-Day Validation, Unit Economics & Risk Proof

#### COGS & Gross Margin across Observed Rate Cards (`EXP-02`, per `1,000` Runs)
*Model assumptions in `exp02_storm_cogs.py`: `6k` cached + `12k` uncached + `1.5k` output tokens, `<=2` bounded retries, `$0.005/run` TVK/PoEM compute.*

| Provider Rate Card (`cached / uncached / output` per 1M) | Expected COGS / `1K` Runs | 10x Storm Avg / `1K` Runs | 2-Retry Ceiling / `1K` Runs | Implied GM @ `$299/mo` Team (`1K` runs + `$15` infra) `[HYPOTHESIS]` |
| :--- | :---: | :---: | :---: | :---: |
| **GPT-4o-mini** (`$0.075 / $0.15 / $0.60`) | **`$9.13`** | `$10.13` | `$12.11` | **`91.9%`** |
| **Gemini 2.5 Flash** (`$0.075 / $0.30 / $2.50`)* | **`$14.85`** | `$16.96` | `$21.12` | **`90.0%`** |
| **Dossier Blended** (`$0.20 / $2.00 / $10.00`) | **`$56.36`** | `$67.80` | `$90.40` | **`76.1%`** *(~`89.3%` at `300` runs/mo)* |
| **Claude 3.5 Sonnet** (`$0.30 / $3.00 / $15.00`) | **`$82.04`** | `$99.20` | `$133.10` | **`67.5%`** |

*\*Note: Live 2026 web pricing checks confirmed `gpt-4o-mini` (`$0.075/$0.15/$0.60`) and `claude-3-5-sonnet` (`$0.30/$3.00/$15.00`), while newer Gemini Flash standard tiers list `$0.075/$0.75/$3.75` introductory rates `[NEEDS CANONICAL URL: google.com]`.*

#### Validation, Privacy & Risk Checklist
- **Human Pilot Transparency (`[HYPOTHESIS]`):** Quantitative systems benchmarks (`EXP-01..04`) and `47` automated tests pass post-Wave-2; moderated external SRE pilot (`EXP-05`: `N=10` practitioners testing `TTFV <= 20 min` and `<= 20%` rubber-stamping) is staged as the first post-hackathon design-partner gate.
- **PII & Risk Controls:** Outbound LLM payloads pass through [`scrubber.py`](file:///e:/Project%20Sentinel/sentinel_pcc/investigator/scrubber.py) (JWTs, Bearer/Basic/Token, API keys, emails, IPv4/IPv6, credit cards) before external API calls; aligned to [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework) and [EU DORA (2022/2554)](https://eur-lex.europa.eu/legal-content/en/TXT/?uri=CELEX:32022R2554).
- **Offline Demo Continuity:** `SENTINEL_LLM_PROVIDER=mock` plus the React dashboard's Offline Preview mode (`dashboard/src/mockData.ts`) ensure zero Wi-Fi/API dependency during judging (`A6`).

---

## 4. Judge Q&A Pre-Mortem (Proof-Backed 1-Sentence Answers)

1. **"Why won't Datadog, PagerDuty, or Cleric just ship this next month?"**
   - *Answer:* Incumbents monetize telemetry ingestion or sell LLM tool loops inside production context, whereas Sentinel-PCC enforces structural segregation via a `1,049`-non-blank-LOC zero-LLM verification kernel, mathematical $N-1$ pool checks, signed inventory binding, and `PoEM` HMAC chains required by [EU DORA RTS 2024/1774 Art. 17](https://eur-lex.europa.eu/legal-content/en/TXT/?uri=CELEX:32024R1774).
2. **"How do we know your accuracy and latency numbers hold beyond one lucky LLM prompt?"**
   - *Answer:* `EXP-04` runs `40` noisy multi-service episodes (`+52.5 pp` over `C7`, `0.0%` unsafe actions), `EXP-03` runs `35` adversarial `AI Oops`/`FARMA` attacks (`0.0%` ASR) plus a `200`-call flood (`0.7665 ms` `p99`), and `EXP-01` tests `240` $N-1$ evaluations (`0.0372 ms` `p99`, `100.0%` trap block rate)—all reproducible via `python experiments/run_all.py`.
3. **"Is autonomous remediation even safe when OpenRCA 2.0 says LLMs only hit 20.7% exact root cause?"**
   - *Answer:* That `20.7%` ceiling ([arXiv:2606.27154](https://arxiv.org/abs/2606.27154)) is precisely why Sentinel-PCC never trusts LLM prose or lets the LLM write patches—it restricts proposals to pre-certified Symptom EOPs (`eops/starter_eops.yaml`), verifies causal reachability & $N-1$ headroom deterministically, and executes `30s` hold-window auto-rollbacks.
4. **"How does this scale past a single hackathon VM without blowing up token COGS in an outage storm?"**
   - *Answer:* Upstream `AnomalyDetector` collapsed `43,459` correlated alerts and `ErlangRecurrenceLatch` blocked `94.29%` (`545/578`) of repeat OOM LLM calls at `$0.00`, holding worst-case 2-retry storm COGS to `$0.012–$0.090/run` (`EXP-02`) alongside a zero-rewrite Tier 0 $\rightarrow$ Tier 2/3 path ([DESIGN.md](file:///e:/Project%20Sentinel/docs/DESIGN.md)).
5. **"What if telemetry contains secrets/prompt injections or the AI provider goes down mid-outage?"**
   - *Answer:* `scrubber.py` strips PII/secrets before outbound requests, `taint.py` blocks `20/20` `AI Oops` injections (`0.0%` ASR), and a `ReadTimeout` trips an immediate `< 1 s` deterministic fallback (`159.1 ms – 424.7 ms` in live smoke demos).

---

## 5. Hackathon Judging Rubric Alignment ([PROJECT SENTINEL.pdf](file:///e:/Project%20Sentinel/PROJECT%20SENTINEL.pdf))

| Judging Criterion | Sentinel-PCC Proof Artifact | Where Shown |
| :--- | :--- | :--- |
| **Core Functional Expectations (`§3.1–§3.6`)** | Live 3-tier telemetry + EWMA/Z-score dedup + grounded CPB + Symptom EOPs + `30s` hold-window auto-rollback + React 3-Line HITL UI | [DEMO_WALKTHROUGH.md](file:///e:/Project%20Sentinel/docs/DEMO_WALKTHROUGH.md) · `Slides 4–5` |
| **Self-Healing & Out-of-Band Safeguards (`§4.1`)** | `EOP-OOM-CLAMP`, `EOP-DB-POOL-THROTTLE`, `EOP-BAD-SHA-ROLLBACK`, `EOP-TRAFFIC-SCALE`, `MaxR=3` latch, `X-Control-Plane-Token` + `X-Sandbox-Token` | [DESIGN.md](file:///e:/Project%20Sentinel/docs/DESIGN.md) · `Slides 5–6` |
| **GenAI Role, Privacy & Deterministic Eval (`§5.1`)** | Zero-actuation investigator (`<=15s`/2 retries), PII scrubbing, 4-metric `EvalScorecard`, `0.0%` `EXP-03` ASR | [AI_IMPLEMENTATION.md](file:///e:/Project%20Sentinel/docs/AI_IMPLEMENTATION.md) · `Slides 6–7` |
| **Cloud Deployment, Cost & Deliverables (`§5.2, §6, §7`)** | Hardened non-root containers (`deploy/`), Tier 0–3 capacity/cost math, `EXP-01..04`, `47` tests, complete OSS/API disclosures | [THIRD_PARTY_DISCLOSURES.md](file:///e:/Project%20Sentinel/docs/THIRD_PARTY_DISCLOSURES.md) · `Slides 8–10` |
