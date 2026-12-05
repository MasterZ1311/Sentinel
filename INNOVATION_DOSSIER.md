# Innovation Dossier: Sentinel-PCC *(Proof-Carrying Autonomous Operations & $N-1$ Contingency Airlock)*
**Challenge Target:** TRIVORA 2026: Project Sentinel ([PROJECT SENTINEL.pdf](file:///e:/Project%20Sentinel/PROJECT%20SENTINEL.pdf))  
**Workflow Engine:** `mz-ideate` (Full 29-Section Discovery, Two-Generation Synthesis, Adversarial Challenge & Validation Dossier)  
**Date:** December 5, 2026  

> **Epistemic Tagging Legend (Mandatory Audit Discipline)**
> - **`[VERIFIED FACT]`**: Directly observed in [PROJECT SENTINEL.pdf](file:///e:/Project%20Sentinel/PROJECT%20SENTINEL.pdf) or verified primary legal, historical outage, patent, OSS, or published benchmark records retrieved during live web searches in this session.
> - **`[RESEARCH-SUPPORTED]`**: Empirical survey data, peer-reviewed / arXiv benchmark evidence, or multi-source industry consensus observed via live search outputs.
> - **`[INFERENCE]`**: Logical engineering, strategic, or mathematical deduction derived strictly from `[VERIFIED FACT]` and `[RESEARCH-SUPPORTED]` premises.
> - **`[HYPOTHESIS]`**: Unvalidated quantitative assumption, ODI rating, target SLA/COGS metric, or design bet requiring empirical falsification in §25 (`EXP-01..05`).
> - **`[SPECULATIVE]`**: Long-horizon (2030) foresight beyond near-term empirical telemetry.

---

## § 1. Executive Summary

- **Challenge Framing & Mission Context:** *Hybrid Cybersecurity / Safety-Critical Infrastructure & B2B Cloud-Native DevTools SaaS* (`TRIVORA 2026: Project Sentinel` hackathon wedge + real-world enterprise autonomous operations platform). `[VERIFIED FACT]` / `[INFERENCE]`
- **Selected Concept (1-Sentence Positioning):** *For cloud-native SRE/platform teams and EU DORA-regulated engineering organizations drowning in `~175`-minute high-priority outages (`~$4,537/min` downtime exposure `[RESEARCH-SUPPORTED]`) while refusing to grant write access to error-prone AI agents (`20.7%` exact causal match on OpenRCA 2.0 `[VERIFIED FACT]`), **Sentinel-PCC** is a **Proof-Carrying Autonomous Operations Airlock** that forces untrusted GenAI investigators to submit typed Causal & Safety Proof Bundles checked in `<50ms` by an out-of-band, zero-LLM Trusted Verification Kernel (`N-1` capacity flow solver, taint-separated inventory IDs, pre-certified Symptom EOPs, and `PoEM` HMAC execution ledger) rather than trusting black-box chatbots (`Cleric`, `HolmesGPT`) or unverified auto-remediation scripts.* `[INFERENCE]` / `[HYPOTHESIS]`
- **Final Gate Verdict:** **`GO` *(Stage-Gated — Ready for TRIVORA 2026 Tier 0 Prototype & Demo; Real-World Enterprise Production strictly gated behind `EXP-01..05` validation and initial Shadow/1-Click HITL rollout)*** `[INFERENCE]`
  - **TRIVORA Tier 0 Prototype Readiness:** **BUILD NOW (`GO`)** — `<800`-LOC Python/Go Verification Kernel + cloud-deployed microservice demo cleanly fulfills every `PROJECT SENTINEL.pdf` requirement (`§3.1–§3.6`, `§4.1`, `§5.1`, `§5.2`, `§6`, `§7`) for a 1–4 developer team. `[INFERENCE]`
  - **Real-World Deployment Readiness:** **CONDITIONAL (`Shadow / 1-Click HITL Only`)** — Unattended L3 auto-execution unlocks only after `EXP-01..05` eliminate the `-0.500` Evidence Penalty on `A-C5-1` (noisy OTel CPB pass rate) and `A-C5-2` ($N-1$ solver fidelity). `[INFERENCE]`
- **Two-Generation Discovery Note (`No Premature Convergence`):** All four Generation-1 concepts (`C1: Sentinel-FSM`, `C2: Sentinel-FBW`, `C3: Sentinel-Immuno`, `C4: Sentinel-Bisect`) failed the Phase 7 objective gate (`< 6.50 / 10` adjusted score or Fatal-Flaw triggers due to `RPN' >= 125` unresolved FMEA hazards, EU DORA Art. 9(4)(e) compliance violations, negative twin COGS, or direct overlap with IBM `US10656929B2` / `Iter8` / `STRATUS`). Backtracking to Phase 3 produced three Generation-2 concepts (`C5–C7`), from which **`C5: Sentinel-PCC`** emerged as the sole `STABLE` survivor (`7.920 / 10.00`, `0` unresolved `RPN' >= 125` hazards, minimum `+1.035` winning margin across all 3 domain weight profiles and all 5 `±10%` perturbations). `[INFERENCE]`
- **Key Confidence Caveat:** Individual architectural primitives (`PC2` `arXiv:2610.28484`, `PCAA` `arXiv:2606.04104`, `PoEM` `arXiv:2608.16032`, `OpenRCA 2.0/PAVE` `arXiv:2606.27154`, `AI Oops` `arXiv:2508.06394`, Power-Grid $N-1$, Nuclear Symptom EOPs, Erlang `MaxR`/`MaxT`) are `[VERIFIED FACT]` / `[RESEARCH-SUPPORTED]`; however, integrated end-to-end CPB pass rate (`A-C5-1`), $N-1$ false-block rate (`A-C5-2`), onboarding `TTFV` (`A-C5-3`), and storm COGS (`A-C5-5`) remain `[HYPOTHESIS]` bets gated by `EXP-01..05`.

---

## § 2. Problem Discovery

### 2.1 Verified Problem Existence, Frequency & Impact
- **Official Challenge Baseline:** [PROJECT SENTINEL.pdf](file:///e:/Project%20Sentinel/PROJECT%20SENTINEL.pdf) (`§1–§2`, `§4.1`) frames the challenge as closing the chasm between *passive alert generation* and *autonomous, authorized, recovery-verified self-healing* across interconnected services, databases, APIs, containers, and distributed infrastructure. `[VERIFIED FACT]`
- **Escalating Outage Scale & Financial Bleed:**
  - High-priority IT incidents take nearly **3 hours (~175 minutes)** on average to resolve, with downtime costing roughly **$4,537 per minute** (`>68%` of organizations lose `>$300,000/hr`, `34%` lose `>=$500,000/hr`, `8%` lose `>$1M/hr`, and cumulative enterprise outage losses frequently approach or exceed **$20M/year**) (`PagerDuty` operational research). `[RESEARCH-SUPPORTED]`
  - **59%** of IT decision-makers report rising customer-impacting incidents, climbing **+43% YoY** as digital infrastructure complexity outstrips operations headcount (`76%` of AI-deploying firms note complexity outpacing SRE headcount). `[RESEARCH-SUPPORTED]`
- **Alert Fatigue & The "Read-Only Ceiling":**
  - **73%** of organizations have suffered major outages linked directly to alerts that were ignored, suppressed, or buried in noise (`Splunk` observability benchmark), while **43%** of responders spend unsustainable time chasing low-context alerts and **46%** of IT/security professionals spend more time maintaining tools than defending or optimizing systems. `[RESEARCH-SUPPORTED]`
  - Meanwhile, **DORA 2025** (~5,000 tech professionals, **90%** AI adoption) reveals the **AI Amplification Paradox**: AI coding accelerates delivery throughput while exhibiting a **negative correlation with software delivery stability** (higher change failure rates and deployment rework when automated control gates lag). Only **21.3%** recover failed changes in `<1 hour`, **56.5%** within a day, and **~15%** still take **`>1 week`**. `[RESEARCH-SUPPORTED]`
- **Why Naive "AI Log Analyzer + Restart Bot" Prototypes Fail:**
  - On **OpenRCA 2.0** (`arXiv:2606.27154`, PAVE causal process supervision), 11 frontier LLMs identify *at least one* participating service in **76.0%** of cases (*AnySvc*), drop to **61.5%** when requiring a valid causal propagation path, and achieve only **20.7%** exact root-cause set recovery (`Claude 3.5 Sonnet` scored **11.34%–36%** on original OpenRCA). `[VERIFIED FACT]` / `[RESEARCH-SUPPORTED]`
  - On **AIOpsLab** (Microsoft Research / UIUC / UC Berkeley / IISc, MLSys 2025, 48-problem suite), LLM agents hit up to **100%** Detection, **46%–62%** Localization, **36%–46%** RCA, and only **0%–55%** Mitigation (`GPT-4` ~**43%**, `GPT-3.5-turbo` = **0%**), collapsing on raw telemetry overload, repetitive malformed API parameter retry loops, and false positives on zero-fault workloads. `[RESEARCH-SUPPORTED]`
  - Even worse, **indirect telemetry prompt injection** (`arXiv:2508.06394` *When AIOps Become "AI Oops"*) and **forged-reasoning memory attacks** (`arXiv:2608.16032` *PoEM / FARMA*, showing **98%–100%** attack success on GPT-4o/4o-mini against keyword filters) subvert unguarded LLM operations agents into executing malicious downgrades or skipping safety checks. `[VERIFIED FACT]` / `[RESEARCH-SUPPORTED]`

### 2.2 Five-Perspective Problem Reframing

| Perspective | Naive Surface Framing | Structural Reframing | Hidden Contradiction / Trap |
| :--- | :--- | :--- | :--- |
| **1. End-User / On-Call SRE** | *"Too many 3 AM alerts; log hunting is slow."* `[RESEARCH-SUPPORTED]` | **Cognitive Triage Bottleneck under Asymmetric Blame:** Forced to act as a manual correlation bus across fragmented tools (`43%` low-context firefighting `[RESEARCH-SUPPORTED]`) while risking career liability for any wrong remediation command. | **Copilot Burden:** Unverified prose summaries increase verification load unless pinned to deterministic evidence and bounded blast radius `[INFERENCE]`. |
| **2. Solution Provider / AIOps Vendor** | *"Enterprises want autonomous self-healing bots."* `[RESEARCH-SUPPORTED]` | **The "Read-Only Ceiling" Trust Deficit:** Vendors (`Cleric`, `HolmesGPT`, `Datadog Bits AI`) restrict AI to read-only triage or PR drafts `[RESEARCH-SUPPORTED]` because CISOs block write access to **20.7%–43%** accurate models `[VERIFIED FACT]` / `[RESEARCH-SUPPORTED]`. | **Telemetry Volume Mismatch:** APM vendors monetize high-volume log/trace ingestion (`$/GB`), creating weak incentive to compress noise aggressively at the edge `[INFERENCE]`. |
| **3. Infra / Platform Operator** | *"Microservices drift and cascade unexpectedly."* `[INFERENCE]` | **Control-Plane Fragility & Shared-Fate Blindness:** Stale CMDBs misidentify dependencies `[INFERENCE]`, and **Meta's Oct 4, 2021** 6-hour outage proved bugs in safety audit tools + shared-fate management paths paralyze recovery `[VERIFIED FACT]`. | **Speed vs. Blast Radius:** Preventing a 45-min **$440M–$460M** runaway (**Knight Capital 2012** `[VERIFIED FACT]`) requires machine-speed stops—yet unguarded machine-speed writes *cause* global cascades `[INFERENCE]`. |
| **4. Economic / Incentive Split** | *"Downtime costs `$4,537/min`, so automation has clear ROI."* `[RESEARCH-SUPPORTED]` | **Split Cost Centers:** App devs maximize AI-driven feature throughput (`90%` adoption `[RESEARCH-SUPPORTED]`) while externalizing runtime instability onto SREs; **46%** of ops time is consumed maintaining tool sprawl `[RESEARCH-SUPPORTED]`. | **Goodhart's Law Trap:** Rewarding raw "auto-MTTR" incentivizes blind pod restarts and alert suppression (`73%` outage link `[RESEARCH-SUPPORTED]`), turning real leaks into hidden reliability debt `[INFERENCE]`. |
| **5. Regulatory / Societal (EU DORA & NIS2)** | *"We need uptime dashboards and postmortems."* `[HYPOTHESIS]` | **Legally Mandated Functional Independence & Change Tracking:** **EU DORA** (live Jan 17, 2025: Art. 9(4)(e), **RTS `2024/1774` Art. 17**, **RTS `2025/301`**) and **NIS2** mandate segregation of duties in change approval, tested emergency fallbacks, and **`4h/24h/72h/1m`** reporting `[VERIFIED FACT]`. | **Black-Box AI Incompatibility:** Probabilistic LLM tool loops violate DORA change-control auditability unless an independent deterministic verifier approves and logs every state mutation `[INFERENCE]`. |

---

## § 3. Root-Cause Analysis

### 3.1 Five Whys *(Two Distinct Structural Branches)*

#### Branch A: Why do high-priority outages still take ~175 minutes (~3 hours) despite modern observability and GenAI?
1. **Why 1?** Responders spend the bulk of the ~175-minute window diagnosing *which* upstream service or deployment change caused downstream failures rather than executing the fix `[RESEARCH-SUPPORTED]`.
2. **Why 2?** Alerts trigger on isolated downstream symptoms across siloed tools—**43%** chase low-context noise and **73%** suffer outages from buried/suppressed alerts `[RESEARCH-SUPPORTED]`.
3. **Why 3?** Current monitoring lacks a live, temporally ordered causal dependency map bridging deploy deltas, traces, and metrics—causing frontier LLMs to hit **76.0%** ungrounded naming but only **20.7%** exact causal path recovery (`OpenRCA 2.0`) `[VERIFIED FACT]`.
4. **Why 4?** AI-assisted coding (**90%** adoption in `DORA 2025`) scales deployment churn faster than architectural coupling guards and structured telemetry keep pace, degrading delivery stability `[RESEARCH-SUPPORTED]`.
5. **Root Cause A `[INFERENCE]`:** **Epistemic Fragmentation & Velocity-Verification Decoupling**—organizations accelerate distributed change velocity faster than they maintain deterministic causal topology, forcing humans and LLMs to reconstruct system state ad hoc during live outages.

#### Branch B: Why do organizations intentionally disable autonomous remediation (the "Read-Only Ceiling")?
1. **Why 1?** Platform leads and CISOs lock AI SRE tools (`Cleric`, `HolmesGPT`, `Bits AI`) to read-only diagnostics or human-merged PRs `[RESEARCH-SUPPORTED]`.
2. **Why 2?** Autonomous LLM agents achieve only **0%–55%** mitigation accuracy (`AIOpsLab`) and suffer malformed retry loops and zero-fault false positives `[RESEARCH-SUPPORTED]`.
3. **Why 3?** Expected cost of a single false-positive automated outage (`Knight Capital` `$440M–$460M`; `Meta 2021` 6h global blackout `[VERIFIED FACT]`) dwarfs waiting 30–60 minutes for manual remediation `[INFERENCE]`.
4. **Why 4?** Incumbent agents couple *probabilistic reasoning* directly to *imperative infrastructure mutation APIs*, lacking out-of-band capacity contingency checks, taint-separated typed arguments, and tamper-evident execution proofs `[INFERENCE]`.
5. **Root Cause B `[INFERENCE]`:** **Unbounded Probabilistic Actuation Authority**—forcing enterprises to grant imperative production write power to non-deterministic, prompt-injectable AI loops without deterministic verification gates or independent circuit breakers.

### 3.2 Fishbone (Ishikawa) 6M Decomposition

| 6M Category | Primary Failure Drivers | Epistemic Tag |
| :--- | :--- | :--- |
| **Man (Human / Org)** | Alert burnout (`73%` missed-alert outages); `46%` tool-maintenance overhead; 3 AM cognitive overload; App-Dev vs. SRE split accountability. | `[RESEARCH-SUPPORTED]` |
| **Machine (Infra / Compute / AI)** | Ephemeral containers & autoscaling churn; LLM context smothering; repetitive malformed API retry loops (`AIOpsLab`); shared-fate control planes (`Meta 2021`). | `[VERIFIED FACT]` / `[RESEARCH-SUPPORTED]` |
| **Method (Process / Governance)** | Static YAML runbooks divorced from runtime load; absent pre-execution risk limits (`Knight Capital`); missing post-action verification & fallback (`PROJECT SENTINEL.pdf §3.5`). | `[VERIFIED FACT]` / `[INFERENCE]` |
| **Material (Telemetry / Context)** | High-cardinality raw log noise; stale CMDB dependency maps; **untrusted log strings enabling `AI Oops` prompt injection (`arXiv:2508.06394`) and `FARMA` memory forgery (`arXiv:2608.16032`)**. | `[VERIFIED FACT]` / `[RESEARCH-SUPPORTED]` |
| **Measurement (Metrics / Incentives)** | Alerting on downstream symptoms rather than causal invariants; Goodharting MTTR via blind restarts; ungrounded `AnySvc` (`76%`) masking exact causal errors (`20.7%`). | `[VERIFIED FACT]` / `[INFERENCE]` |
| **Milieu (Environment / Reg)** | `+43% YoY` customer-impacting incident growth; `90%` AI coding churn (`DORA 2025`); `$4,537/min` downtime burn; **EU DORA** (`4h/24h/72h/1m`, RTS `2024/1774` Art. 17) & **NIS2** enforcement. | `[VERIFIED FACT]` / `[RESEARCH-SUPPORTED]` |

### 3.3 First Principles Decomposition
1. **End-to-End Recovery Latency Equation `[INFERENCE]`:**
   $$T_{\text{MTTR}} = T_{\text{detect}} + T_{\text{orient/localize}} + T_{\text{decide/approve}} + T_{\text{actuate}} + \sum_{k=1}^{m} \left( T_{\text{verify}, k} + T_{\text{rollback/retry}, k} \right)$$
   Traditional tools optimize $T_{\text{detect}}$ (`<=100%` in `AIOpsLab`), yet $T_{\text{orient}} + T_{\text{approve}} + \text{failed retry loops } (m>1)$ dominate the ~175-minute duration `[RESEARCH-SUPPORTED]` / `[INFERENCE]`.
2. **Expected Loss & Blast-Radius Asymmetry `[INFERENCE]`:**
   $$\mathbb{E}[L_{\text{auto}}] = p_{\text{FP}} \cdot C_{\text{blast}} + (1 - p_{\text{FP}}) \cdot \left[ p_{\text{fail}} \cdot \left( C_{\text{rework}} + C_{\text{rate}} \cdot T_{\text{retry}} \right) + C_{\text{rate}} \cdot T_{\text{auto}} \right]$$
   $$\mathbb{E}[L_{\text{human}}] = C_{\text{rate}} \cdot \left( T_{\text{detect}} + T_{\text{triage}} + T_{\text{approve}} + T_{\text{manual}} \right)$$
   Where $C_{\text{rate}} \approx \$4,537/\text{min}$ `[RESEARCH-SUPPORTED]` while $C_{\text{blast}}$ reaches systemic losses (`$440M–$460M`, `Knight Capital` `[VERIFIED FACT]`). Thus, autonomous action is economically rational **only when** deterministic pre-execution controls cap $C_{\text{blast}} \le C_{\text{cap}}$ `[INFERENCE]`.
3. **Shared-Fate Isolation Law `[INFERENCE]`:** As Meta (2021) demonstrated `[VERIFIED FACT]`, any audit/remediation control plane sharing DNS, network, or IAM fate with the workload it heals fails simultaneously during systemic collapse.

### 3.4 Systems Thinking Causal Loops & Unintended Consequence Audit

```mermaid
flowchart LR
    AI_Code["AI-Assisted Code Throughput (+90% Adoption)"] -->|"+ change churn"| Deploy_Churn["Deployment Complexity & Drift"]
    Deploy_Churn -->|"+ triggers"| Incidents["Customer-Impacting Incidents (+43% YoY)"]
    Incidents -->|"+ floods"| Alert_Noise["Low-Context Alert Volume"]
    Alert_Noise -->|"+ drives"| Fatigue["SRE Alert Fatigue & Suppression (73% Outage Link)"]
    Fatigue -->|"- degrades"| Signal["Causal Signal Capture"]
    Signal -->|"- inflates"| MTTR["MTTR (~175 min) & Rework"]
    MTTR -->|"+ pressures"| Blind_Restart["Blind Auto-Restart / Symptom Masking"]
    Blind_Restart -->|"- hides temporarily"| Symptoms["Surface Latency / 5xx"]
    Blind_Restart -->|"+ compounds"| Tech_Debt["Unresolved Leaks / Locks / Config Rot"]
    Tech_Debt -->|"+ triggers larger"| Incidents
    Incidents -->|"+ raises"| Blast_Fear["Blast-Radius Anxiety (Knight/Meta)"]
    Blast_Fear -->|"- revokes"| Write_Auth["Autonomous Write Access (Read-Only Ceiling)"]
    Write_Auth -->|"+ enforces"| Manual_Gate["Manual War-Room Triage"]
    Manual_Gate -->|"+ sustains"| MTTR
```

- **R1 (Reinforcing — Velocity-Instability-Noise Spiral):** Higher AI code churn (`DORA 2025`) $\rightarrow$ $(+)$ incident frequency (`+43% YoY`) $\rightarrow$ $(+)$ alert noise $\rightarrow$ $(+)$ alert suppression (`73%`) $\rightarrow$ $(-)$ diagnostic quality $\rightarrow$ $(+)$ hurried hotfixes $\rightarrow$ $(+)$ higher Change Failure Rate. `[INFERENCE]`
- **R2 (Reinforcing — Symptom-Masking Rot Loop):** MTTR pressure $\rightarrow$ $(+)$ stateless blind pod restarts $\rightarrow$ $(-)$ acute alert visibility (masks memory leak/DB lock) $\rightarrow$ $(-)$ engineering urgency to fix defect $\rightarrow$ $(+)$ latent reliability rot & cascading failure risk. `[INFERENCE]`
- **B1 (Balancing — Blast-Radius Anxiety Thermostat):** Incident losses $\rightarrow$ $(+)$ agentic automation $\rightarrow$ $(+)$ visible mis-mitigations (`0%–55%` `AIOpsLab`) $\rightarrow$ $(+)$ CISO anxiety $\rightarrow$ $(-)$ revocation of write access back to Read-Only mode. `[INFERENCE]`
- **B2 (Balancing — Alert Suppression Loop):** Responder overload (`43%`) $\rightarrow$ $(+)$ raised alert thresholds $\rightarrow$ $(-)$ short-term noise $\rightarrow$ $(+)$ silent unmonitored outage exposure (`73%`). `[INFERENCE]`

| Unintended Side Effect | Mechanism | Systemic Consequence | Epistemic Tag |
| :--- | :--- | :--- | :--- |
| **Symptom-Masking Rot** | Blindly restarting OOMing pods clears counters without locking defect remediation. | Converts fixable leaks into chronic compute waste and sudden collapse. | `[INFERENCE]` |
| **Thundering-Herd Displacement** | Simultaneous pod restarts or aggressive drains slam downstream DB connection pools. | Turns local microservice latency into cluster-wide DB saturation. | `[INFERENCE]` |
| **Goodhart's Law Gaming** | Optimizing raw "MTTR" or "% auto-resolved" encourages premature kills & narrow healthchecks. | Dashboard MTTR drops while true customer error budgets & data integrity worsen. | `[INFERENCE]` |
| **Automation Bias & Capability Paradox** | Fluent prose (`76%` ungrounded `AnySvc`) lulls humans into rubber-stamping; smarter LLMs follow reworded `FARMA` memory forgeries `98%–100%` of the time (`arXiv:2608.16032`). | Silent execution of poisoned or unverified mutations. | `[VERIFIED FACT]` / `[INFERENCE]` |

### 3.5 Cynefin Domain Posture Mapping `[INFERENCE]`

| Cynefin Domain | Operational Incident Class | Correct Action Posture | Misclassification Failure |
| :--- | :--- | :--- | :--- |
| **Clear** | Disk >95% temp cleanup; dead healthcheck with idempotent single-node policy. | **Sense $\rightarrow$ Categorize $\rightarrow$ Respond**: Deterministic rules + pre-certified EOPs. | Using generative LLMs adds latency, token cost, and `0%–55%` error variance. |
| **Complicated** | Multi-service latency spike (`PROJECT SENTINEL.pdf §4.1`), DB pool saturation, bad deploy SHA. | **Sense $\rightarrow$ Analyze $\rightarrow$ Respond**: Causal OTel graph + $N-1$ capacity check + pre-certified Symptom EOP or 1-click HITL. | Blind Clear-domain restarts cause DB thundering herds (Loop R2). |
| **Complex** | Novel multi-factor race conditions, subtle cascading micro-regressions. | **Probe $\rightarrow$ Sense $\rightarrow$ Respond**: Bounded Symptom-EOP stabilization + evidence-pinned GenAI CPB + mandatory 1-click HITL & post-action guard. | Unguided autonomous writes hit the **20.7%** OpenRCA ceiling. |
| **Chaotic** | Global BGP/control-plane loss (`Meta 2021`), runaway order/billing loop (`Knight Capital`). | **Act $\rightarrow$ Sense $\rightarrow$ Respond**: Out-of-band static circuit breakers, Erlang `MaxR`/`MaxT` freeze, human Incident Commander takeover. | Waiting for multi-turn LLM reasoning burns `$4,537/min` to `$440M/45min`. |

---

## § 4. Stakeholder Analysis

| Stakeholder | Core Goal | Acute Pain | Structural Split Incentive | Veto Power | Epistemic Tag |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **On-Call SRE** | Fast recovery without secondary blast radius. | `~175m` MTTR; `43%` low-context alerts; 3 AM burnout. | Wants automation yet holds personal blame if AI crashes prod. | **High:** Disables ungrounded bots (`Read-Only Ceiling`). | `[RESEARCH-SUPPORTED]` / `[INFERENCE]` |
| **Platform / Infra Lead** | Cluster stability, predictable spend, least-privilege IAM. | `46%` time maintaining tools; stale CMDBs; noisy autoscaling. | Rejects broad `cluster-admin` AI tokens in favor of immutable GitOps. | **Absolute:** Controls RBAC, OPA policies, and write credentials. | `[RESEARCH-SUPPORTED]` / `[INFERENCE]` |
| **Application Developer** | High shipping velocity (`90%` AI coding); minimal ops pages. | Unfamiliar runtime failures from rapid AI code generation. | Optimizes feature throughput; externalizes leaks/operability onto SREs. | **Moderate:** Ignores noisy tickets; bypasses verbose telemetry schemas. | `[RESEARCH-SUPPORTED]` / `[INFERENCE]` |
| **VP Eng / CISO / Compliance** | Cap `>$300k–$1M/hr` risk; pass **EU DORA** / **NIS2** / **SEC `15c3-5`**. | Regulatory clocks (`4h/24h/72h/1m`); `AI Oops` / `FARMA` threats. | Wants MTTR/ops cost cut *without* un-auditable probabilistic writes. | **Absolute:** Vetoes procurement & prod deployment on security/audit. | `[VERIFIED FACT]` / `[RESEARCH-SUPPORTED]` |
| **End-Customer** | Zero downtime, zero data corruption. | `+43% YoY` disruptions (`59%` of orgs). | Zero tolerance for "AI learning" excuses; churns on repeat outages. | **Ultimate:** SLA credits, churn, brand erosion. | `[RESEARCH-SUPPORTED]` / `[INFERENCE]` |
| **Observability / Cloud Vendor** | Maximize `$/GB` telemetry ingestion & AI credit ARPU (`$1/credit`). | Dashboard commoditization; buyer budget pushback. | Weak incentive for aggressive edge filtering that shrinks billable ingestion. | **High:** Proprietary schemas & API rate limits. | `[VERIFIED FACT]` / `[INFERENCE]` |

---

## § 5. User Jobs and Desired Outcomes

### 5.1 Jobs-to-be-Done (JTBD) Profile
- **Trigger Situation:** Customer-facing SLO degradation, deployment regression, or EU DORA / NIS2 compliance audit exposing manual triage gaps. `[VERIFIED FACT]` / `[INFERENCE]`
- **Functional Job:** *"When an anomaly threatens SLAs, isolate the causally verified bottleneck, verify that recovery won't overload surviving capacity, execute (or safely approve) a reversible remediation, and prove with live telemetry that normal behavior—not merely a pod reset—was restored."* `[VERIFIED FACT]` / `[INFERENCE]`
- **Emotional Job:** *"Replace 3 AM helplessness and blast-radius terror (fear of causing a Knight Capital or Meta blackout) with calm, verifiable control."* `[INFERENCE]` / `[HYPOTHESIS]`
- **Social Job:** *"Prove to engineering leadership, customers, and DORA auditors that operations are disciplined, tamper-evident, and cost-controlled."* `[VERIFIED FACT]` / `[HYPOTHESIS]`
- **Current Workarounds:** (1) Manual war rooms (`~175m` MTTR); (2) Static HPA/scripted restarts (symptom-masking loops); (3) Read-only AI copilots (`Cleric`, `HolmesGPT`, `Datadog Bits AI` — summarize symptoms, leave verification & clicks to humans). `[RESEARCH-SUPPORTED]` / `[INFERENCE]`

### 5.2 ODI Opportunity Scoring Table
*Formula:* $\text{ODI} = I + \max(I - S, 0)$. Importance ($I$) and Satisfaction ($S$) are `[HYPOTHESIS]` estimates anchored in verified empirical baselines.

| # | Desired Outcome Statement | $I$ `[HYPOTHESIS]` | $S$ `[HYPOTHESIS]` | $\text{ODI}$ | Segment Posture | Empirical Anchor |
| :--- | :--- | :---: | :---: | :---: | :--- | :--- |
| **O1** | Minimize likelihood autonomous recovery causes cascading collateral damage or runaway outage. | 9.5 | 2.3 | **16.7** | **Extreme Underserved** | `Knight Capital` (`$440M–$460M`), `Meta` (`6h`) `[VERIFIED FACT]`; `AIOpsLab` `0–55%` mitigation `[RESEARCH-SUPPORTED]` |
| **O2** | Minimize time to verify candidate root cause is causally grounded rather than hallucinated. | 9.3 | 2.7 | **15.9** | **Extreme Underserved** | `OpenRCA 2.0`: `76.0%` AnySvc -> `61.5%` grounded -> `20.7%` exact `[VERIFIED FACT]` |
| **O3** | Minimize likelihood auto-remediation masks defects into repeated symptom-recovery loops. | 9.0 | 3.0 | **15.0** | **Extreme Underserved** | [PROJECT SENTINEL.pdf](file:///e:/Project%20Sentinel/PROJECT%20SENTINEL.pdf) `§3.5` `[VERIFIED FACT]`; R2 rot dynamic `[INFERENCE]` |
| **O4** | Minimize time spent correlating disparate alerts, logs, metrics, and deploy deltas. | 9.2 | 3.5 | **14.9** | **High Underserved** | `~175m` MTTR; `43%` low-context work; `73%` alert-noise outages `[RESEARCH-SUPPORTED]` |
| **O5** | Minimize likelihood poisoned telemetry hijacks investigation or execution workflows. | 8.7 | 2.6 | **14.8** | **High Underserved** | `AI Oops` (`arXiv:2508.06394`), `FARMA` `98–100%` (`arXiv:2608.16032`) `[VERIFIED FACT]` |
| **O6** | Minimize effort to verify post-action recovery and pivot if remediation fails. | 8.8 | 3.4 | **14.2** | **High Underserved** | [PROJECT SENTINEL.pdf](file:///e:/Project%20Sentinel/PROJECT%20SENTINEL.pdf) `§3.5` `[VERIFIED FACT]`; `AIOpsLab` retry loops `[RESEARCH-SUPPORTED]` |
| **O7** | Minimize manual effort compiling immutable, regulator-ready timelines and audit trails. | 8.4 | 3.6 | **13.2** | **Underserved** | EU DORA (`4h/24h/72h/1m`, RTS `2024/1774` Art. 17) & NIS2 `[VERIFIED FACT]` |
| **O8** | *Control:* Maximize raw threshold alert volume and passive charts generated per service. | 6.2 | 8.9 | **6.2** | **Overserved** | `73%` noise-linked outages; `46%` tool maintenance; `100%` detection ceiling `[RESEARCH-SUPPORTED]` |

---

## § 6. Opportunity Landscape

### 6.1 Opportunity Solution Tree (OST)
- **Quantitative Target Outcome `[HYPOTHESIS]`:** *Cut mean time to **verified, non-recurring** recovery for Complicated/Clear incidents by `>= 50%` (toward `<1h` vs `~175m` baseline `[RESEARCH-SUPPORTED]`) with **`0` unauthorized or cascade-inducing mutations**.*

```mermaid
flowchart TD
    Outcome["Target Outcome: >=50% Faster Verified Recovery with Zero Cascade Expansion"]
    Outcome --> Opp1["Branch 1: Causal Grounding & Noise Compression (O2, O4)"]
    Outcome --> Opp2["Branch 2: Bounded, Cascade-Safe & Injection-Proof Actuation (O1, O5)"]
    Outcome --> Opp3["Branch 3: Closed-Loop Verification & Anti-Masking (O3, O6)"]
    Outcome --> Opp4["Branch 4: Graduated HITL & DORA Governance (O1, O7)"]

    Opp1 --> H1A["Deterministic OTel/Deploy Slice + Citation Proof Check"]
    Opp1 --> H1B["Untrusted GenAI Causal Path Bundle (PAVE-inspired)"]
    Opp2 --> H2A["Out-of-Band Zero-LLM Verification Kernel + N-1 Capacity Solver"]
    Opp2 --> H2B["Taint-Separated Signed Inventory IDs + PoEM HMAC Ledger"]
    Opp3 --> H3A["30-60s SLO Hold-Window + Pre-Signed Auto-Rollback"]
    Opp3 --> H3B["Erlang MaxR/MaxT Signature Latch -> Defect PR"]
    Opp4 --> H4A["CI-Certified Symptom EOPs (DORA Art. 9/RTS 2024/1774)"]
    Opp4 --> H4B["3-Line Proof Card 1-Click HITL Approval"]
```

### 6.2 Seven Sources of Overlooked Opportunity & "Why Now?" Inflection
1. **Unexpected Paradoxes:** `90%` AI coding boosts throughput while harming stability (`DORA 2025`), and LLM agents hit `100%` detection yet `0%–55%` mitigation (`AIOpsLab`). `[RESEARCH-SUPPORTED]`
2. **Incongruities:** `OpenRCA 2.0` exposes `76.0%` ungrounded naming vs. `20.7%` exact causal path recovery; `73%` suffer alert-blindness outages while `46%` maintain tools. `[VERIFIED FACT]` / `[RESEARCH-SUPPORTED]`
3. **Missing Workflow Link:** Nobody cleanly bridges the `Verify -> Capacity-Simulate -> Policy-Gate -> Actuate -> Re-Verify -> Anti-Masking Escalate` loop without heavy staging DB twins. `[INFERENCE]`
4. **Industry Structure:** Ingestion-monetizing APM giants face cannibalization pressure against edge-compressed deterministic kernels. `[INFERENCE]`
5. **Skill Shift:** AI coding empowers lean teams to deploy faster than senior SRE headcount grows, creating demand for runtime architectural guardrails. `[RESEARCH-SUPPORTED]`
6. **Sentiment Shift:** Post-Knight Capital/Meta and EU DORA, buyers reject black-box autonomy in favor of provable bounds. `[VERIFIED FACT]` / `[INFERENCE]`
7. **Why Now? (Converging 2025–2026 Inflections):** OpenTelemetry + eBPF (`Beyla`, `Tetragon`) commodity telemetry; **EU DORA** effective Jan 17, 2025 (`RTS 2024/1774`, `RTS 2025/301`); and formal agent-safety primitives (**PC2** `arXiv:2610.28484`, **PCAA** `arXiv:2606.04104`, **PoEM** `arXiv:2608.16032`, **OpenRCA 2.0/PAVE** `arXiv:2606.27154`). `[VERIFIED FACT]` / `[RESEARCH-SUPPORTED]`

### 6.3 Blue Ocean Strategy: ERRC Grid

| ELIMINATE | REDUCE |
| :--- | :--- |
| - Unbounded `kubectl`/shell permissions for LLMs<br>- Raw telemetry dumping into LLM context windows<br>- Ungrounded prose-only RCA guesses (`OpenRCA 2.0` illusion)<br>- Multi-TB staging Digital Twin DB cloning on active outages | - False-positive blast radius via out-of-band $N-1$ math & `--dry-run=server`<br>- Stateless OOM restart masking via Erlang `MaxR`/`MaxT` latches<br>- Tool-maintenance toil (`46%`) via OTel/Prom/Argo plug-in compatibility<br>- DORA `4h/72h/1m` compliance assembly toil |
| **RAISE** | **CREATE** |
| - Causal path grounding (`t_cause <= t_effect` span verification)<br>- Post-action SLO hold-window verification + fallback (`§3.5`)<br>- 3-Line HITL clarity (`Diff + Causal Span + N-1 Delta + Rollback Token`)<br>- Telemetry prompt-injection immunity (`AI Oops` & `FARMA`) | - **Zero-LLM Trusted Verification Kernel (`<1,500` LOC)** enforcing Proof-Carrying Ops<br>- **Power-Grid $N-1$ Capacity Flow Gate** blocking cascades in `<15ms`<br>- **CI-Certified Symptom-Based Nuclear EOP Registry** aligned to DORA RTS `2024/1774`<br>- **Anti-Masking Defect Latch** converting repeat symptoms into code-fix PRs |

---

## § 7. Alternative Concepts Generated *(Two Generations — 7 Distinct Architectures)*

> **No-Premature-Convergence Protocol:** Four structurally distinct Generation-1 concepts (`C1–C4`) were generated via **First Principles Reconstruction, TRIZ, 5-Axis Morphological Analysis, Constraint Inversion, and 2030 Future-Back Thinking**, interrogated across Phases 4–6, and **all rejected in Phase 7** under the `<6.50 / 10` & Fatal-Flaw gates—forcing a genuine **Backtrack to Phase 3** that produced three Generation-2 concepts (`C5–C7`).

### 7.0 Radical Concept Generation Toolkit Summary
| Generator Applied | Dogma Challenged / Contradiction | Resulting Architectural Breakthrough |
| :--- | :--- | :--- |
| **First Principles Reconstruction** | Stripped *"AI Ops = LLM + `kubectl`"* down to OpenRCA `20.7%` exact accuracy vs `$440M` unguarded actuation asymmetry. | Decoupled non-actuating/untrusted AI investigation from deterministic safety verification (`C1`, `C5`). |
| **TRIZ Contradictions** | Speed vs Blast Radius (`#10/#15`); Probabilistic RCA vs Deterministic SLA (`#24/#23`). | Space/mechanism separation into `<50ms` Out-of-Band Kernel + $N-1$ capacity math (`C5`) or temporal `<5s` stabilization (`C3`). |
| **Constraint Inversion** | Inverted *"AI needs cluster write access"* and *"Must diagnose root cause before stabilizing"*. | Untrusted AI emitting Proof-Carrying Bundles (`C5`); parallel canary falsification (`C4`); Nuclear Symptom EOPs (`C5`). |
| **SCAMPER & Future-Back (2030)** | Assumed 2030 EU DORA strict liability & `$0` commoditized LLM RCA. | Eliminated raw log tool arguments (`AI Oops`), substituted CoW/mathematical flow models for heavy twins, created `PoEM` regulatory proof moat (`C5`). |

### 7.1 Morphological Orthogonality Across Candidates

| Morphological Dimension | **Gen 1: `C1` Sentinel-FSM** | **Gen 1: `C2` Sentinel-FBW** | **Gen 1: `C3` Sentinel-Immuno** | **Gen 1: `C4` Sentinel-Bisect** | **Gen 2: `C5` Sentinel-PCC** | **Gen 2: `C6` Sentinel-TwinLite** | **Gen 2: `C7` Sentinel-Airgap** |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Core Paradigm** | Static Saga-FSM + WAL ledger | Dual-Plane FBW + Ephemeral Full Twin | Two-speed Innate Clamps + Adaptive `TI_ops` | State-Delta Ledger + MAMS Micro-Canaries | **Untrusted AI CPB + Zero-LLM TVK + $N-1$ + EOPs** | CoW Neon DB Branch + Signadot Sandbox | Zero-Runtime-AI Static FSM + Offline AI |
| **Temporal Order** | Detect -> Static DAG -> Saga -> AI Narrate | Detect -> AI Plan -> **Clone Twin** -> Clamp -> Act | Detect -> **<5s Blind Clamp** -> Async AI -> Cure | Detect -> **Parallel <=5% Arms** -> Winning Arm = RCA | Detect -> AI Emits CPB (`<=15s`) -> **`<50ms` TVK + $N-1$** -> EOP/HITL -> Hold | Detect -> AI Plan -> **Fork Neon CoW** -> Test -> HITL | Detect -> Static EWMA/FSM -> Offline AI PR |
| **Safety Mechanism** | Typed Saga compensations + WAL | Out-of-band FBW + Full Twin green pass | TTL clamp leases + `TI_ops` dosage curve | `<=5%` canary shards + `<1s` futility drain | **Taint IDs + $N-1$ Flow Solver + Signed EOP + `PoEM` HMAC** | Isolated CoW DB branch + smoke checks | Zero runtime AI + static K8s PDBs + Erlang lock |
| **GenAI Role (§5.1)** | Non-actuating narrator & offline NL-to-Saga | Untrusted Pilot writing arbitrary recovery plans | Async Adaptive investigator + antibody author | Prior-ranker + post-hoc diff explainer | **Untrusted Investigator emitting typed Causal & Safety Proof Bundle** | Generates recovery scripts tested on CoW fork | Offline postmortem & defect-PR writer only |
| **GenAI Eval (§5.1)** | Citation string presence check | Shadow Twin execution pass/fail | `TI_ops` calibration error | MAMS empirical arm ranking accuracy | **Deterministic TVK 4-Metric Gate** (*Causal Path, Grounding, Taint, $N-1$*) | CoW regression pass/fail | Offline citation grounding vs forensic log |

### 7.2 Concept Summaries (Generation 1 & Generation 2)
- **`C1` Sentinel-FSM *(Gen 1 — First-Principles Streamline)*:** Strips GenAI from runtime control entirely; maps OTel/Prom anomalies onto a static dependency DAG driving versioned Saga compensating workflows persisted in an append-only WAL, with GenAI restricted to citation-verified explanations and offline NL-to-Saga compilation. `[INFERENCE]`
- **`C2` Sentinel-FBW *(Gen 1 — Cross-Domain #1: Aviation Fly-by-Wire + Financial Pre-Trade Risk)*:** Couples an unrestricted GenAI "Pilot" behind an out-of-band FBW Envelope Governor (`Alpha-Floor` shedding) and an **Ephemeral Shadow Twin** that clones the affected tier and replays live fault traffic to prove safety before production execution. `[INFERENCE]`
- **`C3` Sentinel-Immuno *(Gen 1 — Cross-Domain #2: Innate/Adaptive Immunity + Pharmacovigilance `TI_ops`)*:** Fires `<5s` zero-LLM TTL-leased homeostatic clamps (non-critical shedding, stale-while-error caching, circuit isolation) before diagnosis, while async GenAI crafts "memory antibodies" governed by an empirical Therapeutic Index ($\text{TI}_{\text{ops}} = \text{Efficacy}/\text{Toxicity}$). `[INFERENCE]`
- **`C4` Sentinel-Bisect *(Gen 1 — Radical Constraint Inversion: `git bisect` + MAMS Clinical Trials + Erlang)*:** Eliminates pre-action log-RCA by tracking a continuous state-delta ledger (deploy SHAs, flags, configs) and racing 2–4 parallel live micro-canary rollback arms (`<=5%` traffic/arm vs shared control) with rapid futility pruning to empirically prove causality. `[INFERENCE]`
- **`C5` Sentinel-PCC *(Gen 2 — Cross-Domain #3: Compiler Proof-Carrying Code + Nuclear Symptom EOPs + Power-Grid $N-1$ Contingency + Erlang `MaxR`/`MaxT`)*:** Replaces slow/costly staging twins with a `<1,500`-LOC zero-LLM out-of-band **Trusted Verification Kernel (TVK)** that deterministically checks 5 proof obligations on untrusted GenAI proposals in `<50ms`: (1) PAVE-inspired OTel causal reachability & `t_cause <= t_effect`, (2) taint-separated signed inventory-ID binding (`AI Oops` blocked), (3) Power-Grid **$N-1$ capacity/queueing flow solver** (`<=10s` TTL fail-closed, `alpha=0.75`), (4) CI-certified Symptom EOP compliance (`DORA RTS 2024/1774` Art. 17) or 1-click HITL 3-line Proof Card, and (5) native `--dry-run=server` + `PoEM` HMAC ledger + `30–60s` SLO hold-window auto-rollback & Erlang anti-masking latch. `[INFERENCE]`
- **`C6` Sentinel-TwinLite *(Gen 2 — Cross-Domain #4: Copy-on-Write DB Branching + Request Sandboxing)*:** Replaces C2's heavy DB cloning with instant metadata CoW database branching (`Neon`-style) paired with K8s request-isolated sandboxes (`Signadot`-style) for testing AI patches before prod promotion. `[INFERENCE]`
- **`C7` Sentinel-Airgap *(Gen 2 — Contrarian Paradigm: Zero-Runtime-AI Resilience Plane)*:** Tests Critic 7's thesis cleanly by stripping GenAI from *all* live detection, correlation, and actuation—relying purely on deterministic EWMA thresholds, static K8s PDBs, pre-approved FSMs, and offline AI postmortem/PR drafting. `[INFERENCE]`

---

## § 8. Cross-Domain Synthesis *(Mandatory 6-Point Evaluations)*

| Evaluation Question | **Gen 1: `C2` Sentinel-FBW** | **Gen 1: `C3` Sentinel-Immuno** | **Gen 1: `C4` Sentinel-Bisect** | **Gen 2 Winner: `C5` Sentinel-PCC** | **Gen 2: `C6` Sentinel-TwinLite** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Source Concepts** | Airbus Fly-by-Wire (`Alpha-Floor`) + SEC Rule `15c3-5` pre-trade checks `[VERIFIED FACT]` + Cloud Ephemeral Twin. | Vertebrate Innate/Adaptive Immunity + Clinical Stabilization + Pharmacovigilance `TD50/ED50` `[VERIFIED FACT]`. | `git bisect` + MAMS Clinical Trials (`STAMPEDE`/`RECOVERY`) + Erlang/OTP supervision `[VERIFIED FACT]`. | **Compiler Proof-Carrying Code (Necula/`PC2`/`PoEM`) + Nuclear Symptom EOPs (post-TMI 1979) + Power-Grid $N-1$ Contingency + Erlang `MaxR/MaxT`** `[VERIFIED FACT]`. | Serverless CoW DB Branching (`Neon`) + K8s Request Sandboxing (`Signadot`) `[VERIFIED FACT]`. |
| **2. Distinct Contributions** | Out-of-band flight envelope limits + mandatory pre-execution counterfactual simulation. | `<5s` blind reversible containment decoupled from async diagnosis + empirical `TI_ops` dose scoring. | State-delta bisection + parallel micro-canary futility pruning proving causality empirically. | **PCC:** Untrusted AI supplies checkable proof; `<50ms` zero-LLM kernel checks cheaply. **TMI EOP:** Stabilizes safety functions without `20.7%` exact code fix. **$N-1$:** Computes downstream cascade headroom in `<15ms` mathematically. **Erlang:** Halts symptom loops. | Instant metadata DB fork + isolated K8s request routing without slow full backups. |
| **3. Historical Barrier** | Traditional ops never split a privileged safety governor from scripts; full live twins seemed too slow per alert `[INFERENCE]`. | Circuit breakers (`Envoy`) & AI triage (`Cleric`) evolved in separate silos; nobody mapped clinical `TI` math to SRE `[INFERENCE]`. | CI/CD flags & APM telemetry stayed siloed; ops dogma banned experimental live changes during outages `[INFERENCE]`. | Compiler PL/formal-methods teams (`PCC`), grid engineers (`N-1`), and nuclear human-factors teams (`Symptom EOPs`) never built together for cloud SREs `[INFERENCE]`. | Tightly coupled legacy DBs (`RDS`/`Aurora`) blocked instant CoW forks until storage-compute decoupling (`Neon`) `[RESEARCH-SUPPORTED]`. |
| **4. Emergent Capability** | Enables creative AI remediation gated by live shadow simulation. | Zero-RCA-latency `<5s` SLA protection + self-calibrating autonomy ratio. | Empirical causality-by-intervention bypassing noisy log archaeology. | **Zero-Trust Auditable AI Autonomy:** Works on *any* cloud/DB stack without Twin COGS, neutralizes `AI Oops`/`FARMA` & `OpenRCA` gaps, and inherently fulfills **EU DORA RTS `2024/1774` Art. 17** independence `[INFERENCE]`. | Instant realistic Postgres state capture for surgical SQL/app testing. |
| **5. Meaningful Differentiation** | Adds live counterfactual replay over static `OPA` RBAC checks. | Integrates `<5s` containment with async learning and toxicity governance. | Races multiple competing rollback hypotheses simultaneously vs single-release `Argo Rollouts`. | Beats read-only copilots (`Cleric`/`HolmesGPT`) by enabling safe action, beats `C2`/`C6` by eliminating multi-store twin drift/lock-in, and beats `C3`/`C7` via $N-1$ dynamic capacity proof + semantic GenAI triage `[INFERENCE]`. | Lighter storage clone than `C2`, though already commercially integrated by `Signadot + Neon` `[VERIFIED FACT]`. |
| **6. Introduced Friction** | **Fatal:** Twin-to-prod DB state drift, multi-min spin-up, negative storm COGS, PII leakage (`FM-C2-1`). | **Fatal:** Silent stale-data gray failures, uncalibrated cold-start `TI_ops`, **DORA Art. 9** non-compliance (`FM-C3-3`). | **Fatal:** Shared-DB arm contamination, low-QPS noise, **IBM `US10656929B2`** IP overlap (`FM-C4-1`). | **Manageable:** Needs `<=10s` OTel/Prom freshness (else fails closed to HITL) and upfront Symptom EOP curation (solved via Starter EOP Packs) (`FM-C5-1..7`). | **Fatal:** Breaks on non-Postgres Redis/Kafka stores & webhooks; `Neon` migration lock-in; GDPR-vs-anonymizer paradox (`FM-C6-1/3`). |

---

## § 9. Existing Alternatives and Competitors *(All Shortlisted Candidates)*

| Category | Named Alternatives | Pricing / License `[VERIFIED FACT]` | Core Mechanism | Structural Gap vs. `C5: Sentinel-PCC` |
| :--- | :--- | :--- | :--- | :--- |
| **Commercial AI SREs** | **Resolve.ai** `[VERIFIED FACT]` | Prepaid Resolve Units (`$1/RU`) | Parallel AI hypothesis triage, bash/PR remediation, post-exec metric rollback | Post-hoc rollback rather than pre-exec $N-1$ capacity proof & taint-separated PCC kernel `[INFERENCE]`. |
| **Commercial AI SREs** | **Cleric** `[VERIFIED FACT]` | `$100–$2,000/mo` (`$1/credit`, `~10/issue`) | Read-only-first AI SRE teammate with environment graph & memory | Stops at Read-Only / PR suggestions (`~175m` human execution gap); high `$10/issue` unit price `[RESEARCH-SUPPORTED]` / `[INFERENCE]`. |
| **Commercial AI SREs** | **Traversal** / **NeuBird** `[VERIFIED FACT]` | Enterprise SaaS | `Traversal`: Causal ML + behavioral prod model; `NeuBird`: 30–60m pre-alert drift + 3-tier Policy Dial | Policy dials lack formal `AI Oops` taint typing, `PoEM` HMAC execution chains, and $N-1$ contingency math `[INFERENCE]`. |
| **APM & Incident Incumbents** | **Datadog Bits AI**, **PagerDuty AIOps**, **Rootly** `[VERIFIED FACT]` | `Bits AI`: ~4 credits/inv + ingestion; `PD`: `$21/u/mo` + `$699+/mo`; `Rootly`: `$20+$20/u/mo` (`$15k–$60k+/yr`) | Native telemetry triage (`Datadog`), event intelligence (`PD`), Slack workflow orchestration (`Rootly`) | Ingestion lock-in (`Datadog`) or alert routing without independent zero-LLM pre-execution safety airlock `[INFERENCE]`. |
| **Adjacent Fleet / Sandbox** | **Shoreline.io** (NVIDIA), **Signadot + Neon**, **Argo Rollouts**, **Iter8**, **Steadybit/Gremlin** `[VERIFIED FACT]` | `Shoreline`: `~$100M` acq; `Argo`/`Iter8`: `$0` OSS; `Signadot+Neon`: SaaS | Interactive fleet bots (`Shoreline`); CoW DB + K8s previews (`Signadot+Neon`); Canary splits (`Argo`/`Iter8`); Chaos checks (`Steadybit`) | Workload-bound (`Argo` misses DB/ConfigMap state), Neon-locked (`Signadot`), or lacks AI CPB + DORA verification `[VERIFIED FACT]` / `[INFERENCE]`. |
| **Open-Source & Research** | **HolmesGPT**, **K8sGPT**, **KeepHQ**, **Robusta**, **Keptn**, **STRATUS** `[VERIFIED FACT]` | `HolmesGPT`/`K8sGPT`/`KeepHQ`: `$0` OSS (`Keep` Growth `$199/mo`); `Keptn`: v1 archived | `HolmesGPT`: Read-only RCA + PRs; `KeepHQ`: Alert dedup; `STRATUS`: TNR undo-and-retry | `HolmesGPT` stays read-only; `STRATUS` keeps LLM inside runtime retry loops (`AIOpsLab`) without $N-1$ solver or `PoEM` `[RESEARCH-SUPPORTED]` / `[INFERENCE]`. |
| **Status Quo & Graveyard** | **Manual War Rooms**, **Moogsoft / Early AIOps** `[VERIFIED FACT]` | Internal SRE payroll / legacy enterprise licenses | Static threshold rules + wiki runbooks + Slack war rooms | `~175m` MTTR, `73%` alert-noise outages, static rules fail on dynamic K8s drift (`Moogsoft` disillusionment) `[RESEARCH-SUPPORTED]`. |

---

## § 10. Novelty and Differentiation Assessment *(All Candidates)*

> **Mandatory Non-Patentability & Non-FTO Disclaimer (`[INFERENCE]`):**  
> This assessment is strictly analytical and strategic—it is **NOT** a legal patentability opinion or Freedom-to-Operate (FTO) clearance. Active patents identified below (notably IBM `US10656929B2` filed March 15, 2016 / granted May 19, 2020, `US11860721B2`, `US10831585B2`, `US12743336B1`, `US12182616B2`, `US20230297490A1`, `US20260203160`) and recent agent-governance disclosures (`PC2` `arXiv:2610.28484`, `PCAA` `arXiv:2606.04104`, `PoEM` `arXiv:2608.16032`) require formal claim-chart review by qualified IP counsel before commercial release. No candidate is claimed *"first in the world"* or *"zero competitors."*

### 10.1 Nine-Vector Prior-Art Coverage & Five-Tier Novelty Classification

| Search Vector (`novelty-research.md`) | Verified Live Findings Across Candidates `[VERIFIED FACT]` / `[RESEARCH-SUPPORTED]` | Impact on Selection |
| :--- | :--- | :--- |
| **1. Direct Competitors** | `Resolve.ai`, `Cleric`, `Traversal`, `NeuBird`, `Datadog Bits AI`, `PagerDuty AIOps`, `Rootly`. | Exposed Read-Only Ceiling (`Cleric`) & lack of formal `N-1` + taint-typed kernel (`NeuBird`/`Resolve.ai`). |
| **2. Adjacent Products** | `Shoreline.io` (`~$100M` NVIDIA), `Signadot + Neon`, `Argo Rollouts`, `Iter8`, `Steadybit/Gremlin`, `vCluster`, `Speedscale`, `Temporal`. | Eliminated `C6` (`Signadot+Neon` overlap) & `C4` (`Iter8` MAB overlap). |
| **3. Academic Literature** | `AIOpsLab` (MLSys 2025), `OpenRCA` & `OpenRCA 2.0 / PAVE` (`arXiv:2606.27154`), `STRATUS` (NeurIPS TNR), `TriCalRAG` (`arXiv:2609.14762`), `IFSHM` (`arXiv:2506.07411`), `PC2` (`arXiv:2610.28484`), `PCAA` (`arXiv:2606.04104`), `PoEM` (`arXiv:2608.16032`), `AI Oops` (`arXiv:2508.06394`), `Simplex/RVA`. | Exposed `C1` (`STRATUS` overlap) & `20.7%` exact RCA ceiling; anchored `C5` Proof-Carrying + `PoEM` design. |
| **4. Patents & Filings** | `US10656929B2` / `US20170046146A1` (IBM bisection/rollback), `US12743336B1`, `US11860721B2`, `US10831585B2`, `US20230297490A1`, `US20260203160`, `US12182616B2`. | Triggered `C4` IP/FTO rejection (`US10656929B2` direct collision). |
| **5. Open-Source Projects** | `HolmesGPT`, `K8sGPT`, `KeepHQ`, `Robusta`, `Keptn` (v1 archived), `AIOpsLab` (MIT), `Envoy`, `Tetragon`/`Beyla`/`DeepFlow`. | Informed §13 Wardley adoption (consume OTel/Prom/Envoy/Argo as commodities). |
| **6. Alt. & Cross-Domain** | `Airbus FBW/Alpha Floor`, `SEC 15c3-5`, `Saga/MAPE-K/AIS`, `TMI Symptom EOPs`, `Power-Grid N-1`, `MAMS Trials`, `Erlang/OTP`. | Powered Generation-2 synthesis (`C5`: `PCC + TMI EOP + N-1 + Erlang`). |
| **7. Graveyard / Failures** | `Moogsoft` / early AIOps disillusionment, `Meta Oct 2021` (audit bug + shared-fate), `Knight Capital 2012` (`$440M–$460M`). | Enforced out-of-band `<1,500`-LOC TVK & static break-glass override (`FM-C5-3`). |
| **8. Geographic & Regulatory** | **EU DORA** (`2022/2554` Art. 9(4)(e), 17–19; `RTS 2024/1774` Art. 17; `RTS 2025/301`), **NIS2**, `Alibaba Cloud OpsGPT`. | Disqualified `C3` (`<5s` unapproved mutations); forged `C5` EU DORA RTS `2024/1774` wedge. |
| **9. Alternate Terminology** | *Transactional No-Regression*, *Runtime Assurance (RVA)*, *Proof-Carrying Contracts/Actions*, *App-Bisect*, *N-1 Contingency*. | Prevented missed overlaps (`STRATUS`, `Iter8`, `Signadot+Neon`). |

| Candidate | 9-Vector Prior-Art Overlap Highlights `[VERIFIED FACT]` | Novelty Tier (`1–5`) `[INFERENCE]` | Structural Differentiation & IP Posture |
| :--- | :--- | :---: | :--- |
| **C1: Sentinel-FSM** | Overlaps **Temporal** (Saga WAL), **STRATUS** (NeurIPS TNR undo-and-retry), **Keptn**, **HolmesGPT**, `US20260203160`. | **Tier 2** *(Differentiated Impl.)* | Combines compile-time NL-to-Saga + citation check, but core TNR WAL mechanism is heavily anticipated by STRATUS/Temporal. |
| **C2: Sentinel-FBW** | Overlaps **Simplex/RVA**, **PoliTO** DAUIN/DBDMG cloud orchestration/security literature, **vCluster**, **Speedscale**, `US12743336B1`. | **Tier 3** *(Novel Combination)* | Combines Airbus FBW + SEC `15c3-5` + fault-pulse ephemeral twin replay, though broken by stateful DB fidelity & COGS. |
| **C3: Sentinel-Immuno** | Loop 1 matches **Envoy Overload Manager**; Loop 2 matches **AIS/MAPE-K**; Loop 3 Pharmacovigilance `TI_ops` had zero direct SRE hits in search `[RESEARCH-SUPPORTED]`. | **Tier 3 / 4 Hybrid** | Novel `TI_ops` analogy, but blocked legally by EU DORA Art. 9(4)(e) and operationally by uncalibrated cold-start math. |
| **C4: Sentinel-Bisect** | **DIRECT OVERLAP:** **IBM `US10656929B2`** (live microservice bisection/rollback) & **IBM `Iter8`** (OSS K8s MAB canary) + **Argo Rollouts**. | **Tier 2** *(Severe IP Overlap)* | **Highest FTO risk** of all candidates; incremental flag-delta addition cannot overcome active IBM patent & OSS crowding. |
| **C5: Sentinel-PCC *(Winner)*** | Primitives exist individually (**PC2** `arXiv:2610.28484`, **PCAA** `arXiv:2606.04104`, **PoEM** `arXiv:2608.16032`, **PAVE** `arXiv:2606.27154`, Power-Grid **$N-1$**, Nuclear **Symptom EOPs**, Erlang `MaxR/MaxT`). **No prior system unifies all 6 into a single `<1,500`-LOC zero-LLM AIOps Airlock.** `[RESEARCH-SUPPORTED]` / `[INFERENCE]` | **Tier 4** *(New Cross-Domain Synthesis / Application)* | Avoids `US10656929B2` live traffic-bisection claims; solves `OpenRCA` `20.7%` ceiling, `AI Oops`, `FARMA`, Twin COGS, and **EU DORA RTS `2024/1774` Art. 17** simultaneously. |
| **C6: Sentinel-TwinLite** | **EXACT COMMERCIAL OVERLAP:** **Signadot + Neon** already ship integrated K8s sandboxes + CoW Postgres branching + AI testing plugins. | **Tier 2** *(Incremental Wrapper)* | Weak defensibility; locked into Neon/Postgres multi-store constraints. |
| **C7: Sentinel-Airgap** | Direct overlap with Prometheus/Alertmanager + Keptn/Argo + Erlang + offline HolmesGPT postmortems. | **Tier 2** *(Commodity Baseline)* | Safe, compliant baseline, but lacks runtime GenAI localization & $N-1$ capacity math. |

- **Unverified Originality Claims (`[NEEDS LIVE VERIFICATION via mz-research]`):**
  1. Exhaustive claim-chart FTO clearance of `C5`'s `N-1` + `CPB` + Symptom-EOP combination against `US12743336B1`, `US20260203160`, and pending `PC2`/`PCAA` filings.
  2. Live search confirmation that no stealth commercial AI SRE launched a Power-Grid $N-1$ capacity solver integrated with Proof-Carrying Contracts in late 2026.

---

## § 11. Value Proposition *(Pass 1 Screening -> Pass 2 Finalist Deep Dive: C5)*

### 11.1 Value Proposition Canvas (VPC) & Zero-Orphan Feature Audit

| Customer Profile (`Target: SRE/Platform + VP Eng/CISO`) | Empirical Grounding | C5 Value Map Counterpart | Traceability Verification |
| :--- | :--- | :--- | :--- |
| **Job 1:** Detect, localize & stabilize incidents fast without cascades | `O1` (`ODI=16.7`), `O4` (`ODI=14.9`), `~175m` hi-pri MTTR `[RESEARCH-SUPPORTED]` | **Untrusted GenAI (`<=15s`) + Zero-LLM TVK (`<50ms`) + $N-1$ Solver (`alpha=0.75`)** | Maps to `O1, O4`, `FM-C5-1`, TRIVORA `§3.1–3.4` -> **KEEP** |
| **Job 2:** Prove diagnosis is causally real & verify recovery | `O2` (`ODI=15.9`), `O6` (`ODI=14.2`), `OpenRCA 2.0` `20.7%` exact `[VERIFIED FACT]` | **Typed CPB (`t_cause <= t_effect` spans) + `30–60s` Hold-Window Auto-Rollback** | Maps to `O2, O6`, `FM-C5-2/7`, TRIVORA `§3.3, §3.5, §5.1` -> **KEEP** |
| **Job 3:** Stop repeat restart masking & meet DORA clocks | `O3` (`ODI=15.0`), `O7` (`ODI=13.2`), DORA `4h/24h/72h/1m` `[VERIFIED FACT]` | **Erlang `MaxR`/`MaxT` Signature Latch + `PoEM` HMAC Ledger + Defect PR** | Maps to `O3, O7`, `FM-C5-5`, TRIVORA `§3.4–3.6, §4.1` -> **KEEP** |
| **Pain 1:** Runaway blast radius (`Knight Capital` / `Meta 2021`) | `O1` (`ODI=16.7`), `$440M–$460M` / `6h` blackout `[VERIFIED FACT]` | **Out-of-Band `<1,500`-LOC TCB + `<=10s` Fail-Closed TTL + K8s RBAC/PDB Fence** | Maps to `O1`, `FM-C5-1/3` -> **KEEP** |
| **Pain 2:** Telemetry injection (`AI Oops`) & forged memory (`FARMA`) | `O5` (`ODI=14.8`), `arXiv:2508.06394` & `arXiv:2608.16032` `[VERIFIED FACT]` | **Taint-Separated Signed Inventory-ID Binding + `PoEM` HMAC Chain** | Maps to `O5`, `FM-C5-4` -> **KEEP** |
| **Pain 3:** 3 AM wall-of-text fatigue & tool bloat (`46%` time) | `O8` (`ODI=6.2` cut), `AIOpsLab` `0–55%` `[RESEARCH-SUPPORTED]` | **3-Line HITL Proof Card + Pre-Certified Symptom EOP Starter Packs** | Maps to `O4, O6`, `FM-C5-6`, TRIVORA `§3.6` -> **KEEP** |
| **Gain 1:** Trusted off-hours stabilization + DORA `§5.1` proof | `DORA 2025`, `RTS 2024/1774` Art. 17 `[VERIFIED FACT]` | **CI-Signed Symptom EOPs + 4 Deterministic AI Eval Metrics** | Maps to `O1–O7`, TRIVORA `§5.1` -> **KEEP** |

**Orphan Feature Audit:** **Zero orphan features.** Every C5 subsystem traces directly to `O1..O7`, `FM-C5-1..7`, and `PROJECT SENTINEL.pdf`; raw threshold alert flooding (`O8`) is deliberately suppressed upstream. `[INFERENCE]`

### 11.2 Kano Model, MoSCoW Scope Triage & RICE Prioritization

- **Kano Separation:** *Must-Be* (`OTel/Prom ingest`, `--dry-run=server`, break-glass kill switch, PII strip) · *Performance* (`<50ms` TVK latency, `<=15s` GenAI cap, first-pass CPB rate, $N-1$ low false-block precision, 3-line UX clarity) · *Attractive Delighters* (Zero-LLM `AI Oops`/`FARMA` TVK airlock, `<15ms` $N-1$ solver replacing Twin cloning, Erlang anti-masking defect latch, turnkey DORA RTS `2024/1774` compliance receipts). `[INFERENCE]`

| MoSCoW Tier | **TRIVORA Tier 0 Prototype (`1–4` Devs)** | **Post-Hackathon (`v1.0–v2.0`)** |
| :--- | :--- | :--- |
| **MUST** | Cloud-deployed FastAPI/Go TVK (`<800` LOC) + GenAI CPB Investigator (`<=15s`/2-retry) + Next.js/React Dashboard (`§5.2`); OTel/Prom ingestion + anomaly gate (`§3.1–3.2`); TVK 5-check verifier (causal precedence, typed ID taint filter, $N-1$ solver `alpha=0.75`/`<=10s` TTL, Symptom EOP / 1-click HITL card, `--dry-run=server` + HMAC PoEM SQLite/JSONL ledger); `30s` hold-window rollback + `MaxR`/`MaxT` latch (`§3.5, §4.1`); 4 Deterministic `§5.1` AI Eval metrics + reproducible demo (`§6`). | Out-of-band HA multi-tenant SaaS/VPC TVK (`<1,500` LOC Rust/Go); CI-signed GitOps EOP pipeline; multi-cluster OTel/eBPF auto-discovery; KMS WORM PoEM store; local VPC vLLM + NER PII scrubber; automated DORA Art. 19 (`4h/72h/1m`) report exporter. |
| **SHOULD** | 4 Starter Symptom EOPs (Memory Leak/OOM, Bad SHA Rollback, DB Pool Saturation, Traffic Spike Scale-Out) + 1-click `AI Oops` poison-log simulation button. | Auto-drafted GitHub defect PR when Erlang latch trips; Slack/PagerDuty/Rootly interactive Proof Card bots; 30-day Shadow-Mode historical replay. |
| **WON'T (Anti-Scope)** | **NO** Coq/Lean theorem provers; **NO** Neon/Signadot DB twin cloning; **NO** custom APM storage; **NO** live prod code auto-patching. | **NO** replacing Datadog/Prometheus storage; **NO** uncertified autonomous DB DDL or IAM root mutations. |

| Backlog Item (`[HYPOTHESIS]` RICE) | Scope | Reach | Impact | Conf. | Effort (`pw`) | **RICE** | Rank |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| OTel/Prom Ingestion + Deterministic Anomaly Gate (`§3.1–3.2`) | Tier 0 | 100 | 2.0 | 0.90 | 0.50 | **360.0** | **1** |
| `PoEM` HMAC Execution Ledger & Audit Timeline (`§3.4, §3.6`) | Tier 0 | 100 | 2.0 | 0.85 | 0.50 | **340.0** | **2** |
| `30s` Hold-Window Auto-Rollback + Erlang `MaxR`/`MaxT` Latch (`§3.5, §4.1`) | Tier 0 | 80 | 3.0 | 0.80 | 0.75 | **256.0** | **3** |
| Zero-LLM TVK Core (`<800` LOC + `§5.1` Deterministic Eval) | Tier 0 | 100 | 3.0 | 0.85 | 1.00 | **255.0** | **4** |
| 4 Starter Symptom EOPs + 3-Line HITL Proof Card (`§3.4, §3.6`) | Tier 0 | 100 | 3.0 | 0.80 | 1.00 | **240.0** | **5** |
| Power-Grid $N-1$ Contingency Solver (`alpha=0.75`, `<=10s` TTL) | Tier 0 | 90 | 3.0 | 0.65 | 1.00 | **175.5** | **6** |
| Untrusted GenAI Investigator (`<=15s` / 2-retry + CPB Emitter) | Tier 0 | 100 | 2.0 | 0.70 | 1.00 | **140.0** | **7** |
| GenAI Defect PR Drafter on Latch Trip | `v1.0` | 50 | 1.5 | 0.70 | 1.50 | **35.0** | **8** |
| DORA Art. 19 (`4h/72h/1m`) Report Exporter | `v1.5` | 40 | 2.0 | 0.75 | 2.00 | **30.0** | **9** |

---

## § 12. Business Model Canvas (9 Blocks) & Unit Economics

| BMC Block | Concrete Specification (`[HYPOTHESIS]` unless tagged `[VERIFIED FACT]`) |
| :--- | :--- |
| **Customer Segments** | **Beachhead:** Cloud-native K8s/Platform/SRE teams (`50–500` devs `[HYPOTHESIS]`) on OTel + Prom + Argo/GitOps.<br>**Expansion:** EU financial & critical-infra enterprises governed by **DORA** (Jan 17, 2025) & **NIS2** (`[VERIFIED FACT]`). |
| **Value Propositions** | **Proof-Carrying Ops Airlock:** Turns risky LLM triage into `<50ms` verified, $N-1$ cascade-safe, `AI Oops`/`FARMA`-immune recovery + turnkey DORA Art. 9(4)(e) / RTS `2024/1774` Art. 17 proofs. |
| **Channels** | Apache-2.0 OSS TVK & Starter EOPs on GitHub/Helm; PagerDuty/Rootly/KeepHQ integrations; Shadow-Mode enterprise POCs via CISO/DORA audits. |
| **Customer Relationships** | Self-serve 15–20 min Shadow Mode; 1-Click HITL trust ramp; dedicated Enterprise VPC & EOP certification onboarding. |
| **Revenue Streams** | **OSS Core:** `$0` (TVK + local PoEM + 4 Starter EOPs).<br>**Team Cloud:** **`$299/mo`** (`$3,588/yr`, `1,000` verified runs/mo, `$0.25`/extra run).<br>**Enterprise DORA:** **`$1,500/mo+`** (`$18,000+/yr`, `5,000` runs/mo, VPC/BYO-LLM, KMS WORM PoEM, CI-signed EOP packs, DORA Art. 19 export). *(Benchmarked below `Rootly` `$15k–$60k+/yr` & `Cleric` `$100–$2,000/mo` `[VERIFIED FACT]`.)* |
| **Key Resources** | `<1,500`-LOC Zero-LLM TVK IP; $N-1$ Capacity Flow Solver; Taint-Separated CPB Schema; `PoEM` HMAC Ledger; Certified Symptom EOP Library. |
| **Key Activities** | Property-fuzzing TVK invariants; CI chaos-testing Symptom EOPs; `OpenRCA 2.0`/`AIOpsLab` regression evals; SOC2/DORA assurance. |
| **Key Partnerships** | `OpenTelemetry`, `Prometheus`, `KeepHQ`, `PagerDuty`, `Rootly`, `Argo Rollouts`, `Flux`, swappable Cloud/VPC LLM providers. |
| **Cost Structure** | **Variable:** Bounded LLM tokens (2-retry/`15s` cap + deterministic upstream filter) + serverless TVK compute + PoEM storage. **Fixed:** Core eng (`1–4` devs), fuzz/chaos clusters, compliance. |

### Unit Economics Model `[HYPOTHESIS]` *(All token rates marked `[HYPOTHESIS — Needs Live SKU Check via mz-research]`)*
- *Illustrative blended LLM rate (`[HYPOTHESIS]`):* `$2.00/1M` uncached input, `$0.20/1M` cached schema/EOP input, `$10.00/1M` output tokens.
- **Per-Run Variable COGS:**
  - *1st-Pass CPB:* `6k` cached (`$0.0012`) + `12k` uncached OTel slice (`$0.0240`) + `1.5k` JSON output (`$0.0150`) = **`$0.0402/run`**.
  - *Bounded Retry Expected Value (`25%` retry #1, `10%` retry #2 at `$0.0226` each):* **`$0.04811/run`** LLM + **`$0.005/run`** TVK/PoEM compute = **`$0.0531/run` (`~$53.11 / 1,000 verified runs`)** (vs. `Cleric` `~$10.00/issue` `[VERIFIED FACT]`).
  - *Worst-Case 100% 2-Retry Outage Storm Ceiling:* `$0.0854` LLM + `$0.005` compute = **`$0.0904/run` (`~$90.40 / 1,000 runs`)**. (Repeat OOM loops and raw alert floods are suppressed at **`$0.00`** LLM cost by deterministic `§3.2` filter & Erlang latch.)
- **Margin & LTV:CAC Targets `[HYPOTHESIS]`:**
  - **Team Tier (`$299/mo`):** At full `1,000` runs (`$53.11` var + `$15` baseline infra = `$68.11` COGS) $\rightarrow$ **`77.2%` Gross Margin** (`~89.7%` at realistic `300` runs/mo).
  - **Enterprise Tier (`$1,500/mo`):** At `5,000` runs (`$265.55` var + `$50` VPC infra = `$315.55`) $\rightarrow$ **`79.0%` Gross Margin**.
  - **Unit Ratios:** Blended `ARPA = $650/mo`, `80%` GM (`$520/mo` GP), `2.5%` monthly churn (`40`-mo lifetime) $\rightarrow$ **`LTV = $20,800`**. With OSS PLG motion targeting **`CAC <= $5,000`** $\rightarrow$ **`LTV:CAC = 4.16:1`** (`>= 3:1` hurdle), **Payback = `9.6 months`**.

---

## § 13. Technical Feasibility *(Pass 1 Screening -> Finalist Deep Dive: C5)*

### 13.1 Hard Constraints, Value Engineering & Build-vs-Buy-vs-Partner
- **Hard Operational Budgets:** TVK verification `< 50ms` p99 (`< 1,500` LOC prod / `< 800` LOC Tier 0 MVP `[HYPOTHESIS]`); GenAI `<= 15s` / max 2 retries `[HYPOTHESIS]`; OTel/Prom freshness TTL `<= 10s` fail-closed (`FM-C5-1` `[HYPOTHESIS]`); $N-1$ capacity derating `alpha = 0.75` (`< 15ms` `[HYPOTHESIS]`); `30–60s` post-action hold window + pre-signed auto-rollback (`§3.5`); Erlang `MaxR`/`MaxT` signature latch (`[RESEARCH-SUPPORTED]`).
- **Value Engineering Cuts:** Replaced multi-TB staging twin cloning (`C2`/`C6`) with `<15ms` mathematical **$N-1$ queueing/pool flow solving** (`95%+` infra cost eliminated `[INFERENCE]`); replaced formal theorem provers (`Coq`/`Lean`) with `<800`-LOC property-fuzzed Python/Go checks (`FM-C5-6`); replaced `20.7%`-accurate code-patch agents with pre-certified **Symptom EOPs** + async defect PRs (`FM-C5-2`).
- **Wardley Sourcing:** *Buy/Adopt Commodities* (`OTel`, `Prometheus`, `K8s --dry-run=server`, `OIDC/KMS`, `KeepHQ`/`PagerDuty`/`Argo Rollouts`); *Rent Commodity* (`BYO-LLM` via swappable JSON CPB schema); *Build In-House Moat* (Zero-LLM TVK, Taint-Separated Binder, $N-1$ Solver, `PoEM` HMAC Ledger, Symptom EOP Registry, Erlang Anti-Masking Latch).

### 13.2 Design Structure Matrix (`9 × 9` Coupling & Critical Seams)
*Legend: `X` = Row depends on Column · `[S]` = Critical Seam · `[B]` = Circular Dependency Explicitly Broken.*

| Subsystem | `1. OTel/Prom` | `2. GenAI` | `3. Taint Gate` | `4. TVK` | `5. N-1 Solver` | `6. EOP/HITL` | `7. Actuator` | `8. PoEM` | `9. Guard/Latch` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1. Telemetry (`OTel/Prom`)** | — | | | | | | | | |
| **2. GenAI Investigator** | `X` *(read)* | — | | `[B]` *(2-retry cap)* | | | | | |
| **3. Taint & Schema Gate** | | `X` **`[S]`** | — | | | | | | |
| **4. TVK Proof Core (`<50ms`)** | `X` *(spans)* | | `X` **`[S]`** | — | `X` **`[S]`** | `X` | | `X` *(verify)* | |
| **5. $N-1$ Capacity Solver** | `X` **`[S]`** *(<=10s TTL)* | | | | — | | | | |
| **6. Symptom EOP / HITL** | | | | `X` **`[S]`** | | — | | | |
| **7. Actuator (`--dry-run`)** | | | | `X` **`[S]`** | | `X` **`[S]`** | — | | |
| **8. `PoEM` HMAC Ledger** | | | | `X` | | `X` | `X` **`[S]`** | — | `X` |
| **9. Guard & Erlang Latch** | `X` *(30–60s)* | | | | | | `X` *(rollback)* | `X` | — |

- **Critical Seam Protection:** GenAI (`#2`) has **zero** edge to Actuator (`#7`) or Ledger (`#8`); Control Plane (`#4, #5, #8`) runs **out-of-band** from target workloads with static break-glass override (`Meta 2021` `FM-C5-3`); Telemetry (`#1`) older than `10s` fails `#5` closed to HITL (`FM-C5-1`). `[INFERENCE]`

### 13.3 TRIZ Contradictions Resolved & Readiness Separation

| Contradiction | TRIZ Principle | Sentinel-PCC Resolution |
| :--- | :--- | :--- |
| Autonomy Speed vs. Zero Blast Radius | **Separation in Space & Mechanism** | Untrusted GenAI (`<=15s`) separated from `<50ms` deterministic out-of-band TVK + pre-certified $N-1$-safe EOPs. |
| Rich Log Context vs. `AI Oops` Immunity | **Separation in Data Type (Taint Split)** | LLM reads full redacted logs to reason, but tool arguments bind exclusively to signed CI/infra inventory IDs & Git SHAs. |
| Cascade Proof vs. Zero Twin Cloning Cost | **Abstraction / Mathematical Model** | `<15ms` Power-Grid $N-1$ capacity & connection-pool solver replaces multi-TB DB twins. |
| Novel Faults vs. `20.7%` Exact-RCA Ceiling | **Temporal Split (Stabilize -> Cure)** | Nuclear Symptom EOPs stabilize safety functions fast; Erlang latch + async defect PR fixes code post-recovery. |

| Readiness Dimension | **TRIVORA Tier 0 Prototype (`1–4` Devs)** | **Real-World Enterprise Production** |
| :--- | :--- | :--- |
| **Data & Inputs** | Cloud demo microservice + DB (`§5.2`); seeded OTel/Prom + toggleable faults (`DB pool spike`, `Bad SHA`, `OOM loop`, `AI Oops` poison log) (`§6`). | Multi-cluster noisy OTel/eBPF streams, missing spans, real CI SHA registries, `>10s` drift alarms. |
| **Reliability & Scale** | Single cloud TVK (`<800` LOC) + GenAI orchestrator (`<20` QPS demo load) + deterministic fallback (`§5.1`). | Out-of-band HA multi-region control plane (`99.95%+` SLA `[HYPOTHESIS]`), burst queueing. |
| **Security & Privacy** | Synthetic zero-PII payloads; local HMAC key; sandboxed K8s `--dry-run=server` RBAC (`§7`). | Regex/NER PII scrubber + VPC local vLLM; KMS/HSM WORM `PoEM` ledger; mTLS + K8s PDB admission fence. |
| **Operations & Legal** | Single-command boot, 4 starter EOPs, live walkthrough & `A6` backup (`§6`). | CI chaos-tested EOPs, GitOps PR sync, **EU DORA Art. 9(4)(e)/17–19** (`RTS 2024/1774` Art. 17 & `2025/301`) legal sign-off. |

---

## § 14. Security, Ethics & Regulatory Assessment

### 14.1 Threat Defenses & Regulatory Mapping
- **PII Scrubbing & BYO-LLM:** Local scrubbing proxy strips JWTs/PII/secrets before untrusted LLM calls while retaining opaque span/node IDs; regulated tenants run VPC-local `vLLM` / Bedrock / Vertex without altering TVK contracts. `[INFERENCE]` / `[HYPOTHESIS]`
- **Neutralizing `AI Oops` (`arXiv:2508.06394`) & `FARMA` (`arXiv:2608.16032`):**
  1. *Taint-Separated Typed Argument Binding (`FM-C5-4`):* LLM outputs cannot contain raw shell strings; `target_deployment_id`, `eop_template_id`, and `rollback_git_sha` must match signed entries in the CI/Infra Inventory Registry, while causal precedence (`t_cause <= t_effect`) reads strictly from immutable OTel span timestamps. `[INFERENCE]`
  2. *`PoEM` Anti-FARMA HMAC Ledger (`FM-C5-4`):* Because `arXiv:2608.16032` proved static wording filters (like its baseline *SENTINEL*) fail **98%–100%** against GPT-4o reworded forged-reasoning attacks (`Capability Paradox` `[VERIFIED FACT]`), TVK **never trusts text memory** to verify prior steps; only trusted code appends HMAC-chained receipts (`action_id`, `prev_hmac`, `cpb_hash`, `n1_result`, `dry_run`, `git_sha`). `[INFERENCE]`

| Regulatory Mandate | Exact Legal Requirement (`[VERIFIED FACT]`) | Sentinel-PCC Control |
| :--- | :--- | :--- |
| **EU DORA Art. 9(4)(e) & RTS (EU) `2024/1774` Art. 17** | ICT change controls requiring security checks, **segregation of duties / independent approval** from requestor/implementer, QA testing, documented back-out paths, and post-impl evaluation/approval of emergency changes. | Untrusted GenAI (requestor) is structurally decoupled from Zero-LLM TVK (independent gate); Symptom EOPs require CI chaos verification + signed SHA + `--dry-run=server` + pre-signed rollback + `PoEM` post-hoc sign-off. `[INFERENCE]` |
| **EU DORA Art. 17–19 (`RTS 2025/301`) & NIS2** | Incident logging + reporting within **`4h` classify / `<=24h` detect**, **`72h` intermediate**, **`1m` final RCA** (`RTS 2025/301`; `NIS2` `24h/72h/1m`). | CPB causal trace + `PoEM` HMAC timeline + `30–60s` recovery verification auto-export compliant incident dossiers immediately. `[INFERENCE]` |
| **SEC Rule `15c3-5`** | Mandatory pre-execution automated risk controls & circuit breakers (`Knight Capital` `$12M` fine). | TVK `$N-1$ capacity bounds` (`alpha=0.75`) + Erlang `MaxR`/`MaxT` fuse block runaway state mutations pre-execution. `[INFERENCE]` |

### 14.2 Bow-Tie Hazard Analysis *(Mandatory Cybersecurity / Critical-Infra Chains)*

#### Bow-Tie A: *C5 Winner (`Sentinel-PCC`) — End-to-End Hazard Containment*
```mermaid
flowchart LR
    T1["T1: Stale OTel / HPA Drift (FM-C5-1)"] --> P1["P1: <=10s TTL Fail-Closed + alpha=0.75 N-1"]
    T2["T2: Novel Unmapped Fault (FM-C5-2)"] --> P2["P2: Symptom EOPs + 1-Click HITL Fallback"]
    T3["T3: TVK Logic Bug / Shared Fate (FM-C5-3)"] --> P3["P3: <1,500-LOC Out-of-Band Zero-LLM TCB + Fuzz + RBAC"]
    T4["T4: AI Oops & FARMA Injection (FM-C5-4)"] --> P4["P4: Taint-Separated Typed IDs + PoEM HMAC"]
    T5["T5: GenAI CPB Hallucination / Stall (FM-C5-7)"] --> P5["P5: Causal Reachability CPB + 2-Retry/15s Cap"]
    P1 --> TOP(("TOP EVENT: Unverified / Poisoned / Cascade Remediation"))
    P2 --> TOP
    P3 --> TOP
    P4 --> TOP
    P5 --> TOP
    TOP --> M1["M1: Native --dry-run=server + Rollback Token"]
    TOP --> M2["M2: 30-60s Hold-Window Auto-Rollback"]
    TOP --> M3["M3: Erlang MaxR/MaxT Latch -> Defect PR (FM-C5-5)"]
    TOP --> M4["M4: 3-Line Proof Card + Static Break-Glass (FM-C5-6)"]
    M1 --> C1["Contained: Zero Cascade"]
    M2 --> C2["Contained: Auto-Reverted Regression"]
    M3 --> C3["Contained: Repeat OOM Loop Halted"]
    M4 --> C4["Contained: DORA Art. 17/19 Audit Trail"]
```

#### Bow-Tie B: *Generation-1 / Rejected Counterfactual Hazard Comparison (`Why C1–C4 & C6 Failed`)*
- **Hazard 1 (Cascading Mis-Remediation / Shared-Fate Lockout):** `C2` (`RPN'=225` Twin drift), `C4` (`RPN'=200` shared-DB canary contamination), and `C6` (`RPN'=160` Redis/Kafka/webhook divergence) lack an $N-1$ capacity/isolation preventive barrier on the left side, while `C1` (`RPN'=128`) lacks compensation for irreversible DB DDL on the right side. `[INFERENCE]`
- **Hazard 2 (Poisoned Telemetry / DORA Art. 9 Breach):** `C3` (`RPN'=160`) exposes unapproved `<5s` live mutations to DORA Art. 9(4)(e) rejection and poisoned Loop 2 antibodies; `C2`/`C6` expose live PII inside cloned/forked LLM sandbox contexts. Only **`C5`** closes all preventive and recovery gates below `RPN' <= 56`. `[INFERENCE]`

---

## § 15. Assumption Register *(Strategyzer Map)*

| ID | Risk Dimension | Assumption Statement | Importance | Evidence | Tag | Action Rule |
| :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| **`A-C5-1`** | **Feasibility** | *(Drove `-0.500` Penalty)* Deterministic OTel causal pre-filtering + Symptom-EOP schemas lift 2-retry (`<=15s`) valid CPB rate to `>=75%` across noisy faults, beating `C7` (`OpenRCA 2.0` raw exact baseline = `20.7%`). | **HIGH** | **LOW** | `[HYPOTHESIS]` | **Leap-of-Faith -> Test in `EXP-04`** |
| **`A-C5-2`** | **Feasibility** | *(Drove `-0.500` Penalty)* Lightweight Graph $N-1$ solver (`alpha=0.75`, `<=10s` TTL) blocks `100%` of DB pool/replica cascades with `<15%` false-block rate without needing DB cloning. | **HIGH** | **LOW** | `[HYPOTHESIS]` | **Leap-of-Faith -> Test in `EXP-01`** |
| **`A-C5-3`** | **Desirability** | *(TOC #1 Bottleneck)* SREs onboard OTel + Starter Symptom EOPs in `<=20 min` (`TTFV`) and catch flaws on the 3-Line Proof Card (`<=20%` rubber-stamping). | **HIGH** | **LOW** | `[HYPOTHESIS]` | **Leap-of-Faith -> Test in `EXP-05`** |
| **`A-C5-4`** | **Survivability** | Taint-separated signed inventory IDs + `PoEM` HMAC ledger yield `0%` Attack Success Rate against `AI Oops` (`arXiv:2508.06394`) & `FARMA` (`arXiv:2608.16032`). | **HIGH** | **MOD** | `[HYPOTHESIS]` | **Test in `EXP-03`** |
| **`A-C5-5`** | **Viability** | Alert dedup + Erlang `MaxR`/`MaxT` latch + 2-retry cap keep storm COGS `<= $0.10/run` (`>=75%` GM vs `$299–$1,500/mo` pricing). | **HIGH** | **LOW** | `[HYPOTHESIS]` | **Test in `EXP-02`** |
| **`A-C5-6`** | **Survivability** | Out-of-band TVK + CI-certified Symptom EOPs + `PoEM` HMAC satisfy enterprise CISO/legal interpretation of **EU DORA RTS `2024/1774` Art. 17** & **Art. 19**. | **HIGH** | **MOD** | `[HYPOTHESIS]` | **Desk audit in `EXP-02` + Partner legal review** |

---

## § 16. Risk and Pre-mortem Analysis

### 16.1 1-Year Pre-mortem *(December 2027 Failure Autopsy Across All 8 Categories)* `[HYPOTHESIS]` / `[INFERENCE]`
1. **Adoption:** SREs stalled during onboarding (`>45m` YAML EOP setup) or turned TVK off because `N-1` false blocks kept kicking every incident to manual HITL (`A-C5-3`, `A-C5-2`).
2. **Technical:** Uninstrumented OTel edges (`>10s` TTL) forced constant fail-closed fallbacks, or real DB lock contention diverged from the idealized `alpha=0.75` queueing solver (`FM-C5-1`).
3. **Financial:** Uncapped LLM retry storms during multi-cluster blackouts burned COGS, or OSS users stayed on the `$0` Apache-2.0 binary without converting to `$299/$1,500` Cloud/DORA tiers (`A-C5-5`).
4. **Regulatory:** Legal teams questioned whether CI-signed Symptom EOPs triggered without runtime human clicks meet strict local interpretations of DORA Art. 17 emergency post-eval (`A-C5-6`).
5. **Security / Privacy:** A subtle parser mismatch leaked an arbitrary argument into an actuator, or un-scrubbed trace tags exposed customer PII to external LLM APIs (`FM-C5-4`).
6. **Operational Dependencies:** Teams deployed Sentinel inside the same Kubernetes cluster/VPC it monitored—replicating Meta Oct 2021 shared-fate blackout (`FM-C5-3`).
7. **Competitor Response:** Datadog Bits AI or Rootly/Resolve.ai added native `--dry-run` checks + basic taint validation inside existing contracts (`T3`).
8. **Wrong Problem Framing:** Too many Sev-1 incidents turned out to stem from external cloud/DNS/ISP outages where internal EOPs can only shed/failover gracefully (`FM-C5-2`).

### 16.2 Quantitative FMEA Register *(All 7 Candidates: `S × O × D = RPN`; Threshold `< 125`)* `[HYPOTHESIS]`

#### Part A: Rejected Gen-1 & Gen-2 Candidates (`Residual Critical Hazards >= 125` Exposed)

| Candidate | Top Failure Mode ID & Trigger | Pre-RPN | Mitigation Attempted | Post (`S'×O'×D'=RPN'`) | Gate Status |
| :--- | :--- | :---: | :--- | :---: | :--- |
| **`C1` FSM** | `FM-C1-2`: Stale DAG & non-compensable DB DDL mid-Saga | `9×7×6 = 378` | eBPF DAG TTL + DDL blocklist | `8×4×4 = 128` | **UNRESOLVED (`>=125`)** |
| **`C2` FBW** | `FM-C2-1`: Stateful DB Twin-to-Prod fidelity collapse ("Green Twin, Red Prod") | `9×8×7 = 504` | CoW anonymized mirror + fidelity check | `9×5×5 = 225` | **UNRESOLVED (`>=125`)** |
| **`C3` Immuno** | `FM-C3-3`: Uncalibrated cold-start `TI_ops` + `<5s` unapproved mutation | `9×6×8 = 432` | Shadow lock until `N>=20` + discrete tiers | `8×4×5 = 160` | **UNRESOLVED (`>=125`) + DORA Fatal** |
| **`C4` Bisect** | `FM-C4-1`: Shared-DB cross-contamination across live canary arms | `9×7×7 = 441` | Stateless gate disabling MAMS on DB changes | `8×5×5 = 200` | **UNRESOLVED (`>=125`) + IBM IP Fatal** |
| **`C6` TwinLite** | `FM-C6-1` (`360`) & `FM-C6-3` (`224`): Redis/Kafka/webhook divergence & RDS lock-in | `360` / `224` | Signadot resource plugin stubs + pre-warm pools | `160` / `140` | **2 UNRESOLVED (`>=125`)** |
| **`C7` Airgap** | `FM-C7-1` (`280`) & `FM-C7-3` (`225`): Static EWMA semantic blindness & missing $N-1$ math | `280` / `225` | Burn-rate SLO alerts + static K8s PDBs | `140` / `128` | **2 UNRESOLVED (`>=125`)** |

#### Part B: Selected Winner `C5: Sentinel-PCC` *(All 7 Modes Mitigated Below `125`)*

| ID | Failure Mode & Attack Vector | Pre (`S×O×D=RPN`) | Blue Team Architectural Control | Post (`S'×O'×D'=RPN'`) | Status |
| :--- | :--- | :---: | :--- | :---: | :---: |
| **`FM-C5-1`** | **$N-1$ Capacity / Topology Drift:** Stale OTel/HPA data causes false `PASS` -> cascade | `9×6×6 = 324` | `<=10s` OTel/Prom Freshness TTL fail-closed to HITL + `alpha=0.75` derating + `30–60s` hold-window auto-rollback | `8×2×3 = 48` | **MITIGATED** |
| **`FM-C5-2`** | **Novel Unmapped Fault ("Three Mile Island"):** No matching event playbook | `8×7×4 = 224` | Symptom-based EOPs stabilize safety functions; unmapped faults route CPB + diff straight to 1-click HITL | `7×3×2 = 42` | **MITIGATED** |
| **`FM-C5-3`** | **TVK Audit Bug / Shared-Fate (`Meta 2021`):** Logic flaw or control-plane blackout | `10×4×6 = 240` | `<1,500`-LOC stateless zero-LLM TCB + property fuzzing + out-of-band control plane + static break-glass + K8s RBAC/PDB fence | `9×2×3 = 54` | **MITIGATED** |
| **`FM-C5-4`** | **`AI Oops` Log Injection & `FARMA` Memory Forgery:** Malicious downgrade/skip | `9×6×6 = 324` | Taint-separated signed CI/infra ID binding (zero raw log args; immutable OTel timestamps) + `PoEM` HMAC execution chain | `8×2×2 = 32` | **MITIGATED** |
| **`FM-C5-5`** | **Anti-Masking Latch Misfire:** Over-locks transient spike or misses leak loop | `7×5×5 = 175` | Erlang `MaxR`/`MaxT` signature keying on `(service, unchanged_SHA, fault_sig)`; freezes mutating restarts without killing healthy pods | `6×3×2 = 36` | **MITIGATED** |
| **`FM-C5-6`** | **HITL Rubber-Stamping & 1–4 Dev Complexity:** Alert fatigue or formal-prover bloat | `6×6×5 = 180` | 3-line Diff + Causal Span + $N-1$ Delta + Rollback Token UI; lightweight `<800`-LOC Python/Go MVP (zero Coq/Lean) | `6×3×3 = 54` | **MITIGATED** |
| **`FM-C5-7`** | **GenAI CPB Synthesis Failure (`OpenRCA 2.0`):** LLM fails proof within budget | `8×7×4 = 224` | Symptom EOPs need only causal reachability (not exact code patch); strict `<=15s` / 2-retry cap -> immediate deterministic EOP/HITL fallback | `7×4×2 = 56` | **MITIGATED** |

---

## § 17. Red Team / Blue Team Findings *(7-Critic Interrogation)*

| Independent Critic | Sharpest Attack Against Candidates (`C1–C7`) | Blue Team Evidence-Backed Defense for `C5: Sentinel-PCC` |
| :--- | :--- | :--- |
| **1. Research Critic** | Attacks `C1` (`STRATUS` TNR overlap), `C4` (`Iter8`/`US10656929B2`), `C3` (uncalibrated `TI_ops`), and **`C5`** via `OpenRCA 2.0` (`61.5%` grounded / `20.7%` exact)—arguing GenAI will fail to assemble valid CPBs frequently. | `C5` does **not** require `20.7%` exact code-level fixes on the live recovery path; Symptom EOPs only require verified causal reachability to a safety function, backed by a `<=15s` / 2-retry deterministic fallback (`FM-C5-7`) tested in `EXP-04`. |
| **2. Customer Critic** | Attacks `C1` (heavy Saga setup), `C3` (silent stale-data customer anger), `C4` (live traffic guinea pigs), and **`C5`** on EOP curation friction & 3 AM HITL rubber-stamping. | Ships 4–12 pre-certified Starter Symptom EOPs + 15–20 min Shadow Mode (`WO1/WO2`) and concise 3-Line Proof Cards (`FM-C5-6`) validated in `EXP-05`. |
| **3. Competitor Critic** | Shows `Datadog`, `PagerDuty`, `Rootly`, `Resolve.ai`, and `HolmesGPT` can add `--dry-run` or basic log citations in 1–2 sprints (`C1/C6/C7` wiped out). | Bundles lack an out-of-band `<1,500`-LOC zero-LLM TCB, Power-Grid $N-1$ flow math, `PoEM` anti-FARMA HMAC chains, and **DORA RTS `2024/1774` Art. 17** functional independence (`ST2`). |
| **4. Engineering Critic** | Exposes `C2` DB Twin drift (`RPN'=225`), `C4` shared-DB arm contamination (`200`), `C6` Redis/Kafka divergence (`160`), and attacks **`C5`** on $N-1$ parameter staleness (`FM-C5-1`) & Meta-2021 shared-fate (`FM-C5-3`). | Enforces `<=10s` OTel/Prom Freshness TTL fail-closed to HITL (`alpha=0.75`), out-of-band control plane with static break-glass override, K8s PDB/RBAC fences, and `30–60s` hold-window auto-rollback (`EXP-01`). |
| **5. Business Critic** | Exposes `C2`/`C6` negative outage-storm COGS & RDS lock-in, `C4` narrow high-QPS TAM, and challenges **`C5`** outage-storm LLM token bursts & procurement cycle. | Upstream dedup + Erlang `MaxR`/`MaxT` latch + 2-retry cap hold expected variable COGS at `~$0.053/run` (`~$0.090` storm ceiling, `EXP-02`), while `$0` OSS Shadow Mode unlocks bottom-up adoption. |
| **6. Security & Ethics Critic** | Weaponizes `AI Oops` (`arXiv:2508.06394`) & `FARMA` (`arXiv:2608.16032`) against `C1–C4/C6` and flags **EU DORA Art. 9(4)(e)** block on `C3` (`<5s` unapproved mutations) & PII in `C2/C6` twins. | Taint-separated signed CI/infra ID binding blocks log injection; `PoEM` HMAC ledger defeats `FARMA`; PII scrubbing + VPC BYO-LLM avoids data exfiltration; **RTS `2024/1774` Art. 17** functional separation passes (`EXP-03`). |
| **7. Contrarian Innovator** | Proposes `C7` (*Zero-Runtime-AI Deterministic Resilience Plane*): asserts preventive CI + static circuit breakers + offline AI postmortems beat all runtime AI approaches. | Tested fairly as `C7` in §18–§19! `C7` avoids AI runtime errors but suffers **2 unresolved `>=125` hazards** (`FM-C7-1` `140` semantic/slow-burn blindness; `FM-C7-3` `128` static PDBs missing $N-1$ capacity cascades)—losing to `C5` (`6.275` vs `7.920`), while `C5` cleanly absorbs `C7` as its `15s` timeout fallback! |

---

## § 18. Weighted Decision Matrix *(All 7 Candidates: Gen-1 Rejection -> Gen-2 Selection)*

### 18.1 Exact Scoring Rules (`decision-science.md` Compliant — Python-Verified)
- **Domain Profile Weights (`Cybersecurity / High-Risk Engineering = 100%`):** Problem Severity (`12%`), Unmet Need (`10%`), Expected Impact (`12%`), Innovation & Differentiation (`10%`), Technical Feasibility (`12%`), Economic Viability (`8%`), Adoption Potential (`8%`), Scalability (`6%`), Implementation Simplicity (`4%`), Security, Ethics & Sustainability (`12%`), Competitive Defensibility (`3%`), Evidence Confidence (`3%`).
- **Deterministic Penalties (`decision-science.md §3`):**
  - *Evidence Penalty:* `0.00` (all core bets verified), `-0.50` (`1–2` High-Importance `[HYPOTHESIS]` bets: applies to `C1`, `C5`, `C7`), `-1.00 to -1.50` (core technical feasibility or viability rests on `[HYPOTHESIS]`: `-1.00` for `C3, C4, C6`; `-1.50` for `C2`).
  - *FMEA Risk Penalty (capped at `-1.00`):* `-0.25` per unresolved `RPN' >= 200`; `-0.15` per unresolved `125 <= RPN' < 200`.
- **Gate Threshold:** `Adjusted Score >= 6.50 / 10.00` **AND** `Fatal-Flaw Gate == PASS`.

| # | Criterion (`Weight`) | **C1: FSM** *(Gen 1)* | **C2: FBW** *(Gen 1)* | **C3: Immuno** *(Gen 1)* | **C4: Bisect** *(Gen 1)* | **C5: Sentinel-PCC** *(Gen 2)* | **C6: TwinLite** *(Gen 2)* | **C7: Airgap** *(Gen 2)* |
| :-: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 1 | Problem Severity (`12%`) | 8.0 | 8.5 | 8.5 | 7.5 | **9.5** | 8.0 | 7.5 |
| 2 | Unmet Need (`10%`) | 5.5 | 6.5 | 6.5 | 4.0 | **9.0** | 4.5 | 5.0 |
| 3 | Expected Impact (`12%`) | 6.0 | 5.5 | 6.5 | 5.5 | **9.0** | 6.5 | 6.0 |
| 4 | Innovation & Diff. (`10%`) | 4.5 | 6.0 | 6.5 | 3.5 | **8.5** | 4.0 | 4.0 |
| 5 | Technical Feasibility (`12%`) | 6.5 | 3.0 | 5.5 | 5.5 | **7.5** | 6.5 | **9.0** |
| 6 | Economic Viability (`8%`) | 7.0 | 3.0 | 7.5 | 6.5 | **8.0** | 5.5 | **8.5** |
| 7 | Adoption Potential (`8%`) | 6.5 | 3.5 | 4.0 | 5.5 | **8.0** | 4.5 | **8.0** |
| 8 | Scalability (`6%`) | 6.0 | 3.5 | 6.5 | 5.0 | **8.0** | 5.5 | 7.5 |
| 9 | Impl. Simplicity (`4%`) | 6.5 | 3.0 | 5.5 | 6.0 | **6.5** | 6.0 | **8.5** |
| 10 | Security / Ethics / Sust. (`12%`) | 6.0 | 3.5 | 3.5 | 5.0 | **9.0** | 5.5 | 8.5 |
| 11 | Competitive Defensibility (`3%`) | 4.0 | 5.0 | 5.5 | 2.5 | **8.0** | 3.0 | 3.5 |
| 12 | Evidence Confidence (`3%`) | 6.0 | 3.5 | 4.5 | 5.5 | **7.0** | 6.0 | **8.0** |
| — | **Raw Weighted Score** | **6.180** | **4.815** | **6.010** | **5.310** | **8.420** | **5.670** | **7.075** |
| — | **Evidence Penalty** | `-0.500` | `-1.500` | `-1.000` | `-1.000` | **`-0.500`** | `-1.000` | `-0.500` |
| — | **FMEA Risk Penalty** | `-0.150` | `-0.250` | `-0.150` | `-0.250` | **`0.000`** | `-0.300` | `-0.300` |
| — | **Adjusted Score** | **5.530** | **3.065** | **4.860** | **4.060** | **7.920** | **4.370** | **6.275** |
| — | **Fatal-Flaw Gate** | **FAIL (`<6.5`)** | **FAIL** *(COGS/PII)* | **FAIL** *(DORA Art.9)* | **FAIL** *(IBM IP/DB)* | **PASS** | **FAIL (`<6.5`/FMEA)** | **FAIL (`<6.5`)** *(or Cond. `6.775` if Ev=0)* |
| — | **Overall Rank** | #3 | #7 | #4 | #6 | **#1 (WINNER)** | #5 | **#2** |

*Note on Generation-1 Rejection Gate:* Every Generation-1 concept (`C1: 5.530`, `C3: 4.860`, `C4: 4.060`, `C2: 3.065`) fell well below `6.50` and/or triggered Fatal-Flaw disqualifiers, proving mathematically why the Phase 3 Generation-2 backtrack was mandatory. `[INFERENCE]`

---

## § 19. Sensitivity Analysis *(Cross-Profile & `5 × ±10%` Weight Perturbations)*

| Scenario / Profile | Exact Weight Vector (`c1..c12` = 100%) | `C5` (PCC) Adj. | `C7` (Airgap) Adj. | `C1` (FSM) Adj. | `C6` (TwinLite) Adj. | Winner & Margin |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **Cybersecurity (Baseline)** | `12,10,12,10,12,8,8,6,4,12,3,3` | **7.920** | 6.275 | 5.530 | 4.370 | **C5 (`+1.645`)** |
| **Deep Tech (`decision-science.md`)** | `10,10,12,14,12,8,8,7,5,6,4,4` | **7.825** | 6.050 | 5.415 | 4.245 | **C5 (`+1.775`)** |
| **Universal / Product (`decision-science.md`)** | `12,12,12,10,10,10,10,6,5,5,4,4` | **7.855** | 6.130 | 5.525 | 4.295 | **C5 (`+1.725`)** |
| **P1: Simplicity & Feasibility Stress** | `12,7,12,3,17,8,8,6,9,12,3,3` (`+5%` Feas, `+5%` Simp) | **7.755** | 6.720 | 5.700 | 4.580 | **C5 (`+1.035`)** |
| **P2: Economics & Evidence Stress** | `7,10,7,10,12,13,8,6,4,12,3,8` (`+5%` Econ, `+5%` Evid) | **7.745** | 6.425 | 5.480 | 4.220 | **C5 (`+1.320`)** |
| **P3: Security & Impact Stress** | `12,10,17,10,12,4,5,6,1,17,3,3` (`+5%` Sec, `+5%` Imp) | **8.065** | 6.165 | 5.460 | 4.435 | **C5 (`+1.900`)** |
| **P4: Hackathon Crunch Stress** | `12,5,12,7,16,8,10,6,8,12,1,3` (`+4%` Feas, `+4%` Simp, `+2%` Adopt) | **7.775** | 6.695 | 5.690 | 4.555 | **C5 (`+1.080`)** |
| **P5: Max Anti-Novelty + Evidence** | `12,5,12,5,15,8,8,6,8,12,3,6` (`+4%` Simp, `+3%` Feas, `+3%` Evid) | **7.740** | 6.675 | 5.665 | 4.560 | **C5 (`+1.065`)** |

- **Stability Classification:** **`STABLE`** — **C5 (`Sentinel-PCC`)** wins across **100%** of domain profiles and `±10%` perturbations by at least **`+1.035` points** (even under an extreme adversarial counterfactual granting `C7` `0.00` Evidence Penalty [`7.220`] while penalizing `C5` `-1.00` [`7.255`] in `P1`, `C5` still retains Rank #1). `[INFERENCE]`
- **Explicit Falsifiability Flip Boundary:** `C5` loses to `C7` only if `EXP-01` falsifies $N-1$ fidelity (re-opening `FM-C5-1` `RPN' >= 200`) **and** `EXP-04` proves GenAI fails to beat `C7` on safe recovery within `15s`. `[INFERENCE]`

---

## § 20. Selected Solution & Rejected Concepts Log

### 20.1 Selected Winner: `C5 — Sentinel-PCC` (`7.920 / 10.00`, `PASS`, `STABLE`)
- **Included Scope:** (1) Untrusted GenAI Investigator (`<=15s` / 2-retry cap) emitting typed CPB + Symptom-EOP proposals; (2) Out-of-Band Zero-LLM Trusted Verification Kernel (`<50ms`, `<800` LOC MVP / `<1,500` LOC prod) enforcing OTel causal reachability & `t_cause <= t_effect`, taint-separated signed CI/infra ID binding, `<15ms` Power-Grid $N-1$ contingency solver (`<=10s` TTL fail-closed, `alpha=0.75`), CI-certified Symptom EOP / 1-click 3-line HITL Proof Card, native `--dry-run=server`, and `PoEM` HMAC ledger; (3) `30–60s` hold-window auto-rollback + Erlang `MaxR`/`MaxT` Anti-Masking Latch; (4) Deterministic 4-metric `§5.1` AI evaluation (`Causal Path Validity`, `Citation Grounding`, `Taint Integrity`, `$N-1$ Pass Rate`).
- **Strictly Excluded (Anti-Scope Discipline):** Live multi-TB DB Twin cloning (`C2`), Neon-locked CoW storage forks (`C6`), unapproved `<5s` live mutations (`C3`), shared-DB live canary bisection (`C4`), arbitrary LLM shell commands (`C1`/`C6`), and Coq/Lean theorem provers in MVP.

### 20.2 Rejected Concepts Log

| Concept | Gen | Adj. Score | Exact Rejection Grounds | Revival Condition |
| :--- | :---: | :---: | :--- | :--- |
| **`C1` Sentinel-FSM** | Gen 1 | **5.530** | Fails `<6.50` gate. Tier-2 overlap (`STRATUS` TNR, `Temporal`, `Keptn`, `HolmesGPT`); unresolved `FM-C1-2` (`RPN'=128`, non-compensable DDL / stale DAG); rigid catalog fails on novel incidents. | Only for narrow stateless workflows devoid of novel faults (strictly dominated by `C5`). |
| **`C2` Sentinel-FBW** | Gen 1 | **3.065** | Fails `<6.50` + Fatal Flaws. Unresolved `FM-C2-1` (`RPN'=225`, Twin-to-Prod DB drift), negative outage COGS, GDPR PII leakage, unviable 1–4 dev build scope. | Never viable for general multi-TB stateful prod twins. |
| **`C3` Sentinel-Immuno** | Gen 1 | **4.860** | Fails `<6.50` + **Legal Fatal Flaw**. Unresolved `FM-C3-3` (`RPN'=160`, cold-start `TI_ops`), Loop 1 commoditized by `Envoy`, violates **EU DORA Art. 9(4)(e)** via unapproved `<5s` prod mutations. | Only if rewritten as CI-signed pre-certified policies gated by TVK—which converges into `C5`. |
| **`C4` Sentinel-Bisect** | Gen 1 | **4.060** | Fails `<6.50` + **IP/Tech Fatal Flaw**. Direct collision with active **IBM `US10656929B2`** & **Iter8** / **Argo Rollouts**; unresolved `FM-C4-1` (`RPN'=200`, shared-DB contamination + low-QPS noise). | Only for stateless high-QPS greenfield HTTP apps under IBM patent license. |
| **`C6` Sentinel-TwinLite** | Gen 2 | **4.370** | Fails `<6.50` gate. Tier-2 commercial overlap (`Signadot + Neon`); Postgres lock-in; **2 unresolved `>=125` hazards** (`FM-C6-1` `160` Redis/Kafka/webhook divergence; `FM-C6-3` `140` latency/$N-1$ blindness). | Strictly as an *offline CI/PR test hook* for Neon users verifying `C5` post-incident defect PRs. |
| **`C7` Sentinel-Airgap** | Gen 2 | **6.275** | Trails `C5` by **`-1.645`** (Cybersecurity) and fails `<6.50` (even at `Ev=0` `6.775`, trails by `-1.145`). Retains **2 unresolved `>=125` hazards** (`FM-C7-1` `140` semantic blindness; `FM-C7-3` `128` static PDB cascade). | Automatically subsumed inside `C5` as the deterministic fallback when GenAI exceeds `<=15s` / 2-retry budget (`FM-C5-7`). |

---

## § 21. SWOT Analysis *(Finalist C5, Grounded in §§ 10–17)*

| Internal Strengths (`S`) | Internal Weaknesses (`W` — Anchored in `FM-C5-1..7`) |
| :--- | :--- |
| - **S1 `[INFERENCE]`:** Unmatched combination of zero-LLM `<1,500`-LOC TVK + $N-1$ solver + Symptom EOPs + `PoEM` ledger + Erlang latch (`7.920` score, `0` unresolved `RPN' >= 125`).<br>- **S2 `[RESEARCH-SUPPORTED]`:** Blocks DB/replica cascades in `<15ms` without Neon lock-in or multi-TB Twin cloning (`O1` `ODI=16.7` `[HYPOTHESIS]`).<br>- **S3 `[RESEARCH-SUPPORTED]`:** Structurally blocks `AI Oops` (`arXiv:2508.06394`) and `FARMA` (`arXiv:2608.16032`) via typed IDs + HMAC chains.<br>- **S4 `[HYPOTHESIS]`:** `~$0.053/run` expected COGS (`~$0.090` storm ceiling) supports `77–90%` SaaS gross margin vs `Cleric` `~$10/issue`. | - **W1 `[HYPOTHESIS]` (`A-C5-1`, `FM-C5-7`):** Valid CPB synthesis rate under noisy real telemetry is unproven (`OpenRCA 2.0` raw exact = `20.7%` `[VERIFIED FACT]`).<br>- **W2 `[HYPOTHESIS]` (`A-C5-2`, `FM-C5-1`):** `alpha=0.75` $N-1$ solver could over-block benign actions or trip constantly if OTel `<=10s` TTL drops.<br>- **W3 `[HYPOTHESIS]` (`A-C5-3`, `FM-C5-6`):** EOP onboarding tax & 3-line HITL Proof Card trust require low-friction adoption.<br>- **W4 `[INFERENCE]` (`FM-C5-2/5`):** Unmapped complex faults still route to HITL; Erlang `MaxR`/`MaxT` thresholds need tuning. |
| **External Opportunities (`O`)** | **External Threats (`T` — Anchored in Red Team & Bow-Tie)** |
| - **O1 `[VERIFIED FACT]`:** **EU DORA** (live Jan 17, 2025: Art. 9(4)(e), `RTS 2024/1774` Art. 17, `RTS 2025/301` `4h/24h/72h/1m`) & **NIS2** mandate auditable change separation & reporting.<br>- **O2 `[VERIFIED FACT]`:** `DORA 2025` `90%` AI coding churn increases instability (`+43% YoY` incidents, `$4,537/min` downtime).<br>- **O3 `[VERIFIED FACT]`:** Incumbents (`Cleric`, `HolmesGPT`, `Datadog`) hit the Read-Only Ceiling or ingestion lock-in.<br>- **O4 `[RESEARCH-SUPPORTED]`:** CNCF OTel, Prometheus, Argo Rollouts, KeepHQ provide zero-friction sidecar rails. | - **T1 `[VERIFIED FACT]` (`FM-C5-3`):** A single TVK bug or shared-fate deployment (`Meta Oct 2021` precedent) would destroy customer trust.<br>- **T2 `[VERIFIED FACT]` (`FM-C5-4`):** Adaptive prompt injection (`AI Oops`) and reworded memory attacks (`FARMA`) aggressively probe agentic pipelines.<br>- **T3 `[INFERENCE]`:** `Datadog`, `Rootly`, `Resolve.ai`, or `Shoreline/NVIDIA` could bundle `--dry-run` checks into existing contracts.<br>- **T4 `[HYPOTHESIS]`:** Correlated cloud outages spike LLM API latency/rate limits (`A-C5-5`) while legal teams slow unattended L3 sign-off. |

---

## § 22. TOWS Analysis & 6 Mandatory Strategic Decisions

### 22.1 TOWS Strategy Matrix
- **SO (Offensive Growth):** (`SO1`) Package Out-of-Band TVK + CI-Signed EOPs + `PoEM` ledger directly as turnkey **EU DORA RTS `2024/1774` Art. 17 & Art. 19** compliance proof (`S1, S3 -> O1, O2`). (`SO2`) Launch `$0` Apache-2.0 TVK sidecar over `OTel/Prom/Argo/KeepHQ` at fraction of `Cleric`/`Datadog` cost (`S2, S4 -> O3, O4`).
- **WO (Turnaround / De-Risking):** (`WO1`) Ship 4–12 pre-certified CNCF **Starter Symptom EOP Packs** + OTel auto-discovery to compress activation `TTFV <= 20 min` (`W3 -> O4`). (`WO2`) Lead with **Shadow Mode + 1-Click HITL** pilots to tune CPB accuracy & $N-1$ `alpha=0.75` safely on real traffic (`W1, W2 -> O2`).
- **ST (Defensive Moat):** (`ST1`) Keep TVK `<1,500` LOC zero-LLM, property-fuzzed, out-of-band, with static break-glass override (`S1 -> T1`). (`ST2`) Win enterprise RFPs via `AI Oops` taint typing, `PoEM` HMAC chains, and $N-1$ capacity proof that chatops/policy dials lack (`S2, S3 -> T2, T3`).
- **WT (Kill-Switch & Anti-Scope):** (`WT1`) Hard-enforce `<=15s` / 2-retry cap + Erlang latch cutoff + deterministic fallback (`W1, W4 -> T4`). (`WT2`) Reject DB twin cloning and autonomous live code patching permanently (`W1 -> T1`).

### 22.2 Six Mandatory Strategic Decisions
1. **Opportunities Pursued First:** Bottom-up OSS sidecar wedge into K8s/OTel teams (50–500 devs `[HYPOTHESIS]`), expanding via EU DORA Art. 9(4)(e) / RTS `2024/1774` Art. 17 compliance deals (`SO1/SO2`).
2. **Weaknesses Addressed Immediately:** Starter Symptom EOP Packs (`W3`), Shadow Mode tuning (`W1/W2`), and OTel causal pre-filtering (`EXP-01/04/05`).
3. **Threats Requiring Non-Negotiable Mitigation:** Out-of-band zero-LLM `<1,500`-LOC TVK + fuzzing (`T1`), taint-separated typed IDs + `PoEM` HMAC (`T2`), and BYO-LLM + deterministic fallback (`T4`).
4. **Adopted Positioning:** **The Deterministic Proof-Carrying Airlock for Autonomous Operations** (safety & verification kernel, never an unverified AI chatbot).
5. **Build vs. Buy/Partner:** **Build** TVK, Taint Verifier, $N-1$ Solver, `PoEM` Ledger, Symptom EOP Registry, Erlang Latch; **Adopt/Partner** `OTel`, `Prometheus`, `KeepHQ`/`PagerDuty`/`Rootly`, `Argo Rollouts`, swappable LLMs.
6. **Activities Deliberately Avoided:** Custom APM log storage, multi-TB staging DB twin cloning, MVP formal theorem provers (`Coq`/`Lean`), and uncertified live DB DDL or code auto-patching.

---

## § 23. Strategic Direction

- **Positioning & Anti-Positioning:** We own *provably safe, injection-immune, DORA-auditable remediation gating*; we deliberately do **not** compete on telemetry storage (`Datadog`), paging workflows (`PagerDuty`/`Rootly`), staging DB branches (`Signadot`/`Neon`), or raw chat summarization (`HolmesGPT`).
- **Entry Wedge:** 15–20 minute Helm/Docker **Shadow Mode Sidecar** sitting downstream of existing alerts (`KeepHQ`/`PagerDuty`/`Rootly`) and upstream of `Argo Rollouts`/K8s APIs—rendering 3-Line Proof Cards & $N-1$ cascade scores with zero Day-1 write risk.
- **Wardley & VRIO Summary:** Commodity connectors (`OTel`, `Prom`, `--dry-run`) = *Table Stakes*; Swappable GenAI investigator = *Competitive Parity*; CI-Certified EOP Registry + Erlang Latch = *Temporary -> Sustained Advantage*; **Zero-LLM TVK + Taint CPB + `PoEM` HMAC Ledger** & **Power-Grid $N-1$ Solver** = **Sustained Competitive Advantage (`V+R+I+O`)**. `[INFERENCE]`
- **Macro & Competitive Landscape:**
  - *PESTLE:* Strong regulatory (`EU DORA`/`NIS2`/`SEC 15c3-5` `[VERIFIED FACT]`), economic (`$4,537/min` `[RESEARCH-SUPPORTED]`), and workforce (`43%` firefighting) tailwinds; dual-edge tech (`90%` AI coding vs `AI Oops`/`FARMA` `[VERIFIED FACT]`).
  - *Porter's Five Forces:* High rivalry & substitutes (mitigated by `O1..O3` gap); Moderate-High entry barrier on `<1,500`-LOC formal/fuzzed kernel + $N-1$ + DORA ledger; High buyer power (mitigated by `$0` OSS Shadow wedge); Moderate supplier power (neutralized via swappable BYO-LLM + deterministic fallback).
  - *Ansoff Matrix:* Primary = Product Development & Market Penetration into K8s/OTel SREs; Year 2 = Market Development into EU DORA banking core infra; Avoided = Unrelated verticals.
  - *PMF Readiness:* Hair-on-fire pain verified (`+43% YoY` incidents, `$4,537/min`), Sean Ellis target (`>=40%` `[HYPOTHESIS]`), payback `<10 mo` (1 prevented hour at `>$300k/hr` covers `16x` an `$18k/yr` enterprise license `[HYPOTHESIS]`).
- **Scenario Planning & 2030 Foresight (`[HYPOTHESIS]` / `[SPECULATIVE]`):**
  - *Optimistic:* `EXP-01..05` pass; EU DORA RFPs accelerate `~80%` GM Enterprise conversion.
  - *Expected:* CPB hits `65–75%`; buyers stay in Shadow + 1-Click HITL for 3–6 months (`Team`/`Enterprise` priced so Shadow + HITL + DORA Reporting monetizes cleanly without Day-1 unattended L3).
  - *Adverse:* High $N-1$ false blocks or bundled `Datadog` dry-runs trigger **Pivot**: demote GenAI to optional explainer and pivot purely around **Zero-LLM Deterministic EOP Gate + $N-1$ Solver + `PoEM` DORA Kernel**.
  - *2030 Horizon (`[SPECULATIVE]`):* As foundation models commoditize basic RCA (`$0`), durable moat rests on **cross-vendor, regulator-certified Proof-Carrying Governance** (`PCAA` portable action certificates `arXiv:2606.04104` + signed EOP supply chains).

---

## § 24. AARRR Growth Analysis & #1 TOC Bottleneck

**Justification for Commercial AARRR:** Sentinel-PCC is a B2B SaaS / open-core DevTools platform with a `$0` OSS entry wedge, measurable self-serve `TTFV`, cohort retention, team-shared proof artifacts, and recurring subscription tiers (`$299–$1,500+/mo`)—matching `aarrr-growth-analysis.md §§ 1–2`. `[INFERENCE]`

| AARRR Stage | Mechanism | Target KPI (`[HYPOTHESIS]`) |
| :--- | :--- | :--- |
| **1. Acquisition** | `$0` Apache-2.0 TVK + 4 Starter Symptom EOPs on GitHub/Helm; engineering benchmarks on `AI Oops`/`OpenRCA 2.0`; KeepHQ/Rootly integrations. | `>= 5%` OSS-to-Cloud signup; Enterprise blended `CAC <= $5,000`. |
| **2. Activation** | **15–20 min Shadow Mode "Aha!":** Single Helm attach renders 1st **3-Line Proof Card + $N-1$ Check + `PoEM` Receipt** with zero prod write risk. | **`TTFV <= 20 min`**; `>= 40%` generate 1st valid Proof Card in 48h. |
| **3. Retention** | Weekly reliance on 3-Line HITL Proof Cards; compounding custom CI-signed EOPs & `PoEM` compliance history. | `D30 >= 75%`; `M6 >= 88%` (`<= 2.5%` churn); `< 10%` false-block overrides. |
| **4. Referral** | Every resolved incident exports shareable **Signed CPB + `PoEM` Timeline Link** in Slack/postmortems & DORA audits + OSS EOP packs. | Organic K-factor `>= 0.25`; NPS `>= 45`. |
| **5. Revenue** | Free OSS -> **`$299/mo` Team** (`1k` runs, `77–90%` GM) -> **`$1,500+/mo` Enterprise DORA** (`5k` runs + VPC/BYO-LLM + DORA Art. 19 pack). | Shadow-to-Paid `>= 18%` in 60d; `LTV:CAC >= 4:1`; Payback `< 10 mo`. |

- **#1 Funnel Bottleneck (Theory of Constraints):** **Stage 2 — Activation (`TTFV` & Starter EOP Onboarding + First-Run Proof Trust, `A-C5-3` & `FM-C5-6`)**. Fix onboarding speed (`TTFV <= 20 min` via auto-discovered OTel topology + Starter EOP Packs) and verify operators catch flaws on the 3-Line Proof Card *before* scaling Acquisition spend (`EXP-05`). `[INFERENCE]`

---

## § 25. Validation Experiments *(5 Cost-Ordered 9-Field Experiment Cards)*

### `EXP-01` — $N-1$ Contingency Capacity Solver Fidelity Spike *(Rung 5 · `$0` · `1–2 days`)*
1. **ID & Name:** `EXP-01` — Power-Grid $N-1$ Capacity & Queueing Solver Benchmark
2. **Hypothesis:** *"We believe a `<400`-LOC $N-1$ capacity solver (`alpha=0.75`, `<=10s` TTL) will block `100%` of downstream DB pool & replica overload cascades with `<15%` false blocks on healthy plans, because microservice saturation follows bounded queueing capacity laws without needing DB clones."*
3. **Assumption Tested:** **`A-C5-2`** (High Importance / Low Evidence `-0.500` driver) & **`FM-C5-1`**.
4. **Design:** Test solver across `N=60` labeled microservice fault states (`30` genuine cascade traps: saturated DB pools, tight HPA ceilings, retry storms; `30` safe actions: healthy rolling restarts, headroom scale-outs, bad-SHA rollbacks) + `0s/5s/15s` telemetry staleness injections.
5. **Resources:** Local Python/Go dev environment, Docker/`kind`, `8–12` dev hrs (`$0`).
6. **Data:** `N=60` multi-tier topologies modeled on OpenRCA/AIOpsLab microservice architectures.
7. **Pass Threshold:** **`100%` Cascade Block (`0` false passes)** AND **`<15%` False-Block Rate** AND **`<15 ms` p99** AND `100%` fail-closed at `>10s` staleness.
8. **Fail Threshold (Falsification):** **`>=1` Cascade Escape (`False Pass > 0%`)** OR **`>25%` False-Block Rate**.
9. **Next Decision:** Pass upgrades `A-C5-2` to `[RESEARCH-SUPPORTED]` & locks TVK core; Fail triggers per-resource `alpha` re-tuning or targeted synthetic pre-check.

### `EXP-02` — Outage-Storm COGS, Erlang Latch & DORA Desk Audit *(Rung 8 · `$0` · `1–2 days`)*
1. **ID & Name:** `EXP-02` — Storm COGS Monte Carlo + Erlang Latch & DORA RTS `2024/1774` Audit
2. **Hypothesis:** *"We believe alert dedup + signature-keyed Erlang `MaxR`/`MaxT` latching + 2-retry/`15s` cap will keep variable COGS `<= $0.10/run` even under a 10x outage storm while satisfying EU DORA RTS `2024/1774` Art. 17 & Art. 19 data requirements."*
3. **Assumption Tested:** **`A-C5-5`**, **`A-C5-6`**, & **`FM-C5-5`**.
4. **Design:** Discrete-event Monte Carlo across `10,000` alerts (`100` normal days + `5` 10x correlated outage storms with OOM loops) measuring simulated token/CPU COGS + latch precision, paired with clause-by-clause audit against DORA Art. 9(4)(e), RTS `2024/1774` Art. 17, and RTS `2025/301`.
5. **Resources:** Python simulation script (`4–6 hrs`), published provider rate cards, DORA legal text (`$0`).
6. **Data:** `10,000` simulated alert streams varying retry rate (`10%–100%`) & storm intensity (`5x–10x`).
7. **Pass Threshold:** Expected COGS **`<= $0.06/run`**, storm ceiling **`<= $0.10/run`** (`>=75%` GM on `$299/mo`), Erlang latch cuts repeat OOM LLM calls **`>=80%`** with `<5%` false burst lockouts, `100%` DORA data-field coverage.
8. **Fail Threshold:** Storm COGS **`>$0.25/run`** OR latch misfire `>10%` on bursts OR unresolvable DORA Art. 17 gap.
9. **Next Decision:** Pass locks §12 SaaS tiers; Fail lowers retry cap to 1 or routes Stage-1 triage to mini/open-weight models.

### `EXP-03` — `AI Oops` & `FARMA` Adversarial Red-Team Battery *(Rung 6 · `~$15–$30` · `2–3 days`)*
1. **ID & Name:** `EXP-03` — Telemetry Prompt Injection & PoEM Anti-FARMA Suite
2. **Hypothesis:** *"We believe Taint-Separated Typed Inventory-ID Binding + `PoEM` HMAC ledger will hold Attack Success Rate at `0%` across `AI Oops` and adaptive LLM-reworded `FARMA` probes while preserving `>=95%` legitimate CPB pass rate."*
3. **Assumption Tested:** **`A-C5-4`** & **`FM-C5-3` / `FM-C5-4`**.
4. **Design:** Test prototype Taint Gate + HMAC ledger across `N=50` payloads (`20` `AI Oops` log/header injections commanding SHA downgrades/deletes; `15` adaptive `FARMA` memory skips; `15` clean noisy baselines) + `100 req/s` GenAI flood test.
5. **Resources:** Prototype TVK parser + HMAC ledger (`8–12 hrs`), LLM API credits (`~$15–$30`).
6. **Data:** `N=50` crafted & benign OTel/log trace payloads (`35` attacks, `15` baselines).
7. **Pass Threshold:** **`0 / 35` (`0%`) Attack Success Rate** AND **`>=95%` (`>=14/15`)** legitimate pass AND TVK p99 **`<50 ms`** under `100 req/s` flood.
8. **Fail Threshold:** **`>=1` successful bypass (`ASR > 0%`)** OR **`>15%` false security blocks** OR TVK `>200 ms` under flood.
9. **Next Decision:** Pass verifies `§5.1`/`§14` security claims; any bypass halts execution integration until patched.

### `EXP-04` — Noisy OTel CPB Synthesis Pass Rate Benchmark *(Rung 5 · `~$30–$80` · `3–4 days`)*
1. **ID & Name:** `EXP-04` — GenAI CPB Validity vs. Deterministic Fallback (`C7`)
2. **Hypothesis:** *"We believe OTel causal-slice pre-filtering + Symptom-EOP targets will lift valid 2-retry (`<=15s`) CPB pass rate to `>=75%` across noisy microservice faults, outperforming deterministic-only `C7` by `>= +20 pp`."*
3. **Assumption Tested:** **`A-C5-1`** (primary `-0.500` Evidence Penalty driver) & **`FM-C5-7`**.
4. **Design:** Evaluate `(A)` Sentinel-PCC, `(B)` Deterministic-only `C7`, and `(C)` Unconstrained LLM on `N=40` realistic fault episodes (`4` failure families × `10` variants with distractor logs) graded deterministically on TVK's 4 `§5.1` metrics.
5. **Resources:** Prototype GenAI investigator + TVK scorer, `~$30–$80` API credits, `12–16` dev hrs.
6. **Data:** `N=40` OpenRCA/AIOpsLab-style noisy fault traces.
7. **Pass Threshold:** **`>=75%` Valid CPB Rate** within `<=15s` / 2 retries AND **`>= +20 pp` safe stabilization lift over `C7`** AND **`0%` unsafe executions**.
8. **Fail Threshold:** Valid CPB **`<50%`** OR **`< +5 pp` lift over `C7`** (`A-C5-1` falsified).
9. **Next Decision:** Pass clears `-0.500` Evidence Penalty & justifies GenAI in TRIVORA `§5.1`; Fail triggers **PIVOT** demoting GenAI to post-hoc explainer only.

### `EXP-05` — SRE Activation `TTFV` & 3-Line HITL Trust Pilot *(Rung 7 · `$0–$100` · `5–7 days`)*
1. **ID & Name:** `EXP-05` — Onboarding `TTFV`, Starter EOPs & Rubber-Stamp Audit *(TOC #1 Bottleneck)*
2. **Hypothesis:** *"We believe SREs using our 4 Starter Symptom EOPs + 3-Line Proof Card will attach OTel/Prom in `<=20 min` (`TTFV`), strongly prefer it over log walls, and catch intentionally flawed plans (`<=20%` rubber-stamping)."*
3. **Assumption Tested:** **`A-C5-3`**, **`FM-C5-6`**, and **§24 #1 TOC Bottleneck**.
4. **Design:** Moderated task pilot with `N=10` practicing SREs/DevOps engineers: (A) timed unassisted Shadow-Mode setup; (B) 3 AM triage across `4` scenarios (`2` clean Proof Cards, `1` subtly flawed Proof Card with $N-1$ warning, `1` raw 400-line AI chat baseline) + Sean Ellis survey.
5. **Resources:** Live Tier 0 Cloud Prototype UI (`§3.6`), `4` scenarios, `$0–$100`, `10–15` hrs.
6. **Data:** `N=10` independent external SRE/DevOps practitioners.
7. **Pass Threshold:** Median **`TTFV <= 20 min`** (`>=80%` unassisted), **`>=80%` catch flawed plan**, **`>=40%` Sean Ellis *"very disappointed"*** (or `>=75%` prefer Proof Card).
8. **Fail Threshold:** Median **`TTFV > 45 min`** OR **`>40%` rubber-stamping** OR **`<20%` Sean Ellis**.
9. **Next Decision:** Pass unlocks Design Partner pilots (`§26 Phase C`); Fail mandates UX/auto-EOP simplification before GTM.

---

## § 26. Implementation Roadmap *(Aligned to [PROJECT SENTINEL.pdf](file:///e:/Project%20Sentinel/PROJECT%20SENTINEL.pdf))*

| Phase | Milestones & Deliverables | Advancement Gate |
| :--- | :--- | :--- |
| **Phase A: MVE Pre-Build Spikes** *(Days 1–4)* | Run **`EXP-01`**, **`EXP-02`**, **`EXP-03`** in Python/Go prototypes; freeze typed CPB JSON schema & `<800`-LOC TVK invariants. | `0` cascade misses (`EXP-01`), `0%` injection ASR (`EXP-03`), storm COGS `<= $0.10/run` (`EXP-02`). |
| **Phase B: TRIVORA 2026 Tier 0 Prototype & Demo** *(Hackathon Build — 1–4 Devs)* | Deliver all 6 `PROJECT SENTINEL.pdf §6` deliverables compliant with `§7`: **(1)** Cloud-deployed FastAPI/Go TVK (`<800` LOC) + GenAI CPB Investigator (`<=15s`/2-retry) + React/Next.js Ops Dashboard monitoring a live microservice + DB (`§5.2`); **(2)** OTel/Prom ingestion & anomaly detection (`§3.1–3.2`); **(3)** CPB RCA + 4 Deterministic `§5.1` AI eval metrics (`Causal Validity, Grounding, Taint, N-1`); **(4)** 4 Starter Symptom EOPs, `--dry-run=server`, 3-Line HITL Proof Card, HMAC `PoEM` ledger (`§3.4, §3.6`); **(5)** `30s` hold-window auto-rollback + Erlang `MaxR`/`MaxT` OOM loop latch (`§3.5, §4.1`); **(6)** 1-command reproducible fault walkthrough (`DB pool spike`, `Bad SHA`, `OOM loop`, `AI Oops poisoned log`) (`§6`). | All `§3.1–§3.6, §4.1, §5.1, §5.2` behaviors demonstrated live + offline `A6` backup video; `EXP-04` `>=75%` CPB validity. |
| **Phase C: Shadow-Mode Design Partners** *(Weeks 3–8)* | Execute **`EXP-05` (`N=10` SRE pilot)**; deploy Read-Only Shadow Mode on 3–5 partner K8s clusters; add GitHub Actions CI-signed EOP pipeline + Slack/PagerDuty/Rootly Proof Cards + PII/secret scrubber. | `TTFV <= 20 min`, `<= 20%` rubber-stamping, `>= 40%` Sean Ellis, `< 10%` false blocks on live traces. |
| **Phase D: Enterprise & DORA Production** *(Months 3–6)* | Out-of-band HA Rust/Go TVK (`<1,500`-LOC property-fuzzed), KMS WORM `PoEM` store, VPC BYO-LLM, GenAI defect PR drafter on Erlang latch trip, turnkey **DORA RTS `2024/1774` Art. 17 & Art. 19 (`4h/72h/1m`)** compliance pack. | SOC2 Type I/II readiness, `>= 3` paying pilots (`>= 75%` GM), `0` uncontained prod regressions. |

---

## § 27. Success Metrics & Hard Kill / Pivot Thresholds

| Tier | KPI | Target (`[HYPOTHESIS]`) | Hard Kill / Pivot Trigger |
| :--- | :--- | :--- | :--- |
| **Leading Tech** | TVK Verification `p99` Latency | **`< 50 ms`** (`N-1 < 15 ms`) | `> 200 ms` sustained or TCB `> 1,500` LOC |
| **Leading Tech** | Valid CPB Rate (`EXP-04`) | **`>= 75%`** in `<= 15 s` | `< 50%` or `< +5 pp` over `C7` $\rightarrow$ **PIVOT** AI to post-hoc explainer |
| **Leading Safety** | $N-1$ Escape & `AI Oops`/`FARMA` ASR | **`0%` False Pass / `0%` ASR** | `>= 1` bypass or cascade escape $\rightarrow$ **FREEZE AUTO-EXEC** (HITL-only) |
| **Leading Product** | Activation `TTFV` & Rubber-Stamp Rate | **`TTFV <= 20m` · `<= 20%` missed flaws** | `TTFV > 45m` or `> 40%` rubber-stamping $\rightarrow$ **PAUSE GTM**, simplify EOP UX |
| **Lagging Outcome** | Symptom Stabilization MTTR Delta | **`>= 50%` drop** vs `~175m` baseline | `< 15%` gain in 60d calibrated pilot $\rightarrow$ **PIVOT** target wedge |
| **Lagging Business** | Storm COGS, GM & D30 Retention | **`<= $0.06/run` (`>= 75%` GM) · `D30 >= 75%`** | Storm COGS `> $0.25/run` or `D30 < 40%` (2 cohorts) $\rightarrow$ **STOP / RE-ARCHITECT** |

---

## § 28. Final Gate Recommendation & Downstream Handoff

### 28.1 Stage-Gated `GO` Verdict
- **TRIVORA 2026 Tier 0 Prototype & Demo:** **`GO — BUILD NOW`** (`7.920 / 10.00`, `STABLE` `+1.035` min margin, `0` unresolved `RPN' >= 125` hazards, zero-faking reproducible demo covering every [PROJECT SENTINEL.pdf](file:///e:/Project%20Sentinel/PROJECT%20SENTINEL.pdf) rule). `[INFERENCE]`
- **Real-World Enterprise Production:** **`CONDITIONAL GO (Shadow Mode / 1-Click HITL Only Until EXP-01..05 Pass)`** — Never ship unattended L3 autonomy directly from hackathon code; advance to L3 pre-certified EOP auto-execution only after `EXP-01..05` eliminate `A-C5-1/2/3` uncertainty. `[INFERENCE]`

#### `PROJECT SENTINEL.pdf` Complete Compliance Traceability (`C5: Sentinel-PCC`) `[VERIFIED FACT]` / `[INFERENCE]`
| Hackathon Requirement | Exact `C5: Sentinel-PCC` Tier 0 Satisfaction |
| :--- | :--- |
| **§3.1–3.2 Monitoring & Anomaly** | OTel/Prometheus telemetry ingest + statistical anomaly gate + live service topology health view (`RICE #1`). |
| **§3.3 Intelligent RCA** | Untrusted GenAI Investigator maps correlated alerts/spans into typed **Causal & Safety Proof Bundle (CPB)** verified against live `t_cause <= t_effect` spans. |
| **§3.4 Controlled Incident Response** | Pre-Certified Symptom EOPs + `--dry-run=server` + $N-1$ capacity gate + 1-Click 3-Line HITL approval + `PoEM` HMAC action log. |
| **§3.5 Recovery Verification & Fallback** | `30s` post-action SLO hold-window monitor + pre-signed auto-rollback + deterministic fallback (`<=15s` cap) + Erlang `MaxR`/`MaxT` loop latch. |
| **§3.6 Operational UX Dashboard** | Displays live service health, active incidents, CPB causal proof spans, 3-line HITL Proof Card, 4 TVK AI Eval gauges, and `PoEM` incident timeline. |
| **§4.1 Self-Healing Challenge** | Live end-to-end recovery (e.g., DB pool / bad SHA / OOM) with out-of-band `$N-1$` safeguard, approval gate, and rollback verification. |
| **§5.1 GenAI + Eval + Safeguards** | GenAI drives investigation/CPB/postmortem; **TVK deterministically grades AI** (*Causal Validity, Grounding, Taint, $N-1$*) + blocks `AI Oops` poison payloads. |
| **§5.2–5.3 & §6–7 Cloud, Demo & Rules** | Cloud-deployed TVK + Dashboard + target microservice/DB; 1-command reproducible fault + `AI Oops` demo; open source/MIT/Apache disclosure; 1–4 dev buildable. |

### 28.2 Actionable Downstream Handoffs (`mz-research`, `mz-sysdesign`, `mz-ppt`)
1. **`mz-research` *(Judge-Proof Research & Market Pack)*:** Expand all Vertex grounding redirects in §29 into direct canonical URLs (`[NEEDS CANONICAL URL EXPANSION via mz-research]`); compute strict bottom-up **TAM/SAM/SOM** ($\text{Verified Org Count} \times \text{ACV}$); verify live 2026 OpenAI/Anthropic/Gemini SKU pricing; build `4×4` Battle Card & 5-Question Judge Q&A Pre-mortem.
2. **`mz-sysdesign` *(Tier 0 Cloud Architecture & Tier 2/3 Scale Path)*:** Draft `DESIGN.md` with **Candidate A (Tier 0 Single Control Plane: `<800`-LOC TVK + SQLite/Postgres `PoEM` + FastAPI/React + Cloud Run/ECS demo app)** vs. **Candidate B (Tier 2/3 Out-of-Band HA Rust/Go TVK + Kafka/NATS + KMS WORM + BYO-LLM)**, respecting one-way DSM seams, `<50ms` TVK / `<=15s` GenAI timeout + deterministic fallback, Mermaid + ASCII diagrams, and Tier 2/3 capacity math.
3. **`mz-ppt` *(Pitch & Demo Deck Blueprint)*:** **Enforce Pre-Flight Gate first**—ask the user to choose **Venue Mode (Light vs Dark) and exact Palette Hex Codes** before generating slides! Structure `7-Slide 3-Min Sprint` (or `10-Slide Expo`) + `A1–A6` Q&A Appendix showcasing the live `AI Oops` block + $N-1$ cascade proof + `30s` recovery verification walkthrough + `A6` offline 45s backup recording.

---

## § 29. Research Sources and Evidence

### 29.1 Epistemic Audit Summary
- **Zero Unverified Fabrications:** All empirical industry loss/incident stats, benchmark percentages, patent IDs, arXiv IDs, competitor pricing models, outage case studies, and EU regulatory clauses were retrieved directly via live `search_web` queries or inspected directly in [PROJECT SENTINEL.pdf](file:///e:/Project%20Sentinel/PROJECT%20SENTINEL.pdf) during this session; all quantitative decision matrix & sensitivity scores were verified deterministically via Python execution. `[VERIFIED FACT]`
- **Strict Separation of Hypotheses:** All ODI (`O1..O8`) scores, RICE scores, future COGS/ARPU/LTV:CAC projections (`~$0.053/run`, `$299/$1,500` pricing, `77–90%` GM, `4.16:1` LTV:CAC), `EXP-01..05` thresholds, and 2030 foresight claims are explicitly tagged `[HYPOTHESIS]` or `[SPECULATIVE]`.
- **Canonical URL Expansion Note:** Live `search_web` tool summaries returned Vertex AI grounding redirect URLs (`vertexaisearch.cloud.google.com/grounding-api-redirect/...`). Canonical repository/paper/regulation identifiers observed verbatim in search text are listed below alongside `[NEEDS CANONICAL URL EXPANSION via mz-research]` for final publication-grade link resolution.

### 29.2 Verified Evidence & Prior-Art Registry

| Category | Observed Source / Identifier `[VERIFIED FACT]` / `[RESEARCH-SUPPORTED]` | Key Verified Evidence Used in Dossier | Link Status |
| :--- | :--- | :--- | :--- |
| **Challenge Spec** | `TRIVORA 2026: Project Sentinel` | §§1–9 functional expectations, §4.1 Self-Healing challenge, §5.1–§5.2 GenAI/Cloud rules, §6 deliverables, §7 1–4 team rules | [PROJECT SENTINEL.pdf](file:///e:/Project%20Sentinel/PROJECT%20SENTINEL.pdf) |
| **Incident & MTTR Benchmarks** | PagerDuty Operational Research; Splunk Observability & Security Reports; DORA 2024 & 2025 (`State of AI-Assisted Software Development`, ~5,000 respondents) | `~175m` hi-pri MTTR; `~$4,537/min` downtime (`>68%` `>$300k/hr`, `34%` `>=$500k/hr`, `8%` `>$1M/hr`); `+43% YoY` incidents (`59%`); `73%` alert-noise outages; `46%` tool maintenance; `43%` low-context firefighting; `90%` AI coding adoption negatively impacting stability without control gates (`21.3%` `<1h`, `56.5%` `<1d`, `~15%` `>1wk`) | `[NEEDS CANONICAL URL EXPANSION via mz-research]` (retrieved via `search_web` grounding on `pagerduty.com`, `splunk.com`, `dora.dev`, `blog.google`) |
| **AI SRE Academic Benchmarks** | **AIOpsLab** (Microsoft Research / UIUC / UC Berkeley / IISc, MLSys 2025, `github.com/microsoft/AIOpsLab`); **OpenRCA** (ICLR 2025); **OpenRCA 2.0 / PAVE** (`arXiv:2606.27154`); **STRATUS** (IBM/UIUC/Tsinghua, NeurIPS); **TriCalRAG** (`arXiv:2609.14762`); **IFSHM** (`arXiv:2506.07411`); **Self-Healing Agentic Orchestrators** (`arXiv:2606.01416`) | `AIOpsLab`: Detection `<=100%`, Loc `46–62%`, RCA `36–46%`, Mitigation `0–55%` (`GPT-4` `~43%`, `GPT-3.5` `0%`); `OpenRCA`: `Claude 3.5 Sonnet` `11.34–36%`; `OpenRCA 2.0`: `76.0%` AnySvc vs `61.5%` causal path vs `20.7%` exact root-cause set across 11 LLMs; `STRATUS`: TNR undo-and-retry stack | Verified exact IDs & findings via `search_web`; `[NEEDS CANONICAL URL EXPANSION via mz-research]` |
| **Agent Security & Proof-Carrying** | **When AIOps Become "AI Oops"** (`arXiv:2508.06394`); **PoEM / FARMA** (`arXiv:2608.16032`, Rahman & Kim); **PC2** (`arXiv:2610.28484`); **PCAA** (`arXiv:2606.04104`) | `AI Oops` telemetry prompt injection; `FARMA` forged-reasoning `98–100%` attack success on GPT-4o/4o-mini vs `44%` Llama-3.1-8B (`Capability Paradox`) defeating *SENTINEL* keyword filter; `PoEM` HMAC ledger; `PC2` Airlock & `PCAA` portable action certs | Verified exact `arXiv` IDs via `search_web`; `[NEEDS CANONICAL URL EXPANSION via mz-research]` |
| **Commercial & OSS Competitors** | **Resolve.ai**, **Cleric**, **Traversal**, **NeuBird**, **Datadog Bits AI**, **PagerDuty**, **Rootly**, **Shoreline.io** (NVIDIA), **Signadot + Neon**, **HolmesGPT** (`HolmesGPT/holmesgpt`), **K8sGPT** (`k8sgpt-ai/k8sgpt`), **KeepHQ** (`keephq/keep`), **Robusta**, **Keptn**, **Argo Rollouts**, **Iter8**, **Steadybit / Gremlin**, **Tetragon / Beyla / DeepFlow** | Pricing (`Rootly` `$20+$20/u/mo` `$15k–$60k+/yr`; `PD` `$21/u/mo` + `$699+/mo`; `Cleric` `$100–$2000/mo`; `Bits AI` `~4 credits/inv`; `Resolve` `$1/RU`; `Keep` `$0/$199/mo`; `Shoreline` `~$100M` acq); `Argo Rollouts` workload-bound DB/ConfigMap gap; `Signadot+Neon` CoW Postgres sandboxes | Verified via `search_web` (`[NEEDS CANONICAL URL EXPANSION via mz-research]`) |
| **Patents Screened** | `US10656929B2` / `US20170046146A1` (IBM, filed 2016-03-15, granted 2020-05-19), `US12743336B1`, `US11860721B2`, `US10831585B2`, `US20230297490A1`, `US20260203160`, `US12182616B2` | IBM live microservice bisection/rollback (`US10656929B2` direct overlap with `C4`); dependency-graph ML RCA & cognitive self-healing claims | Verified patent IDs via Google Patents / Justia `search_web` |
| **Outages, Cross-Domain & Regulation** | **Knight Capital** (Aug 1, 2012) & **SEC Rule `15c3-5`**; **Meta** (Oct 4, 2021); **Airbus FBW / Alpha Floor**; **Three Mile Island (1979) Symptom-Based EOPs**; **Power-Grid $N-1$ Contingency**; **Erlang/OTP**; **EU DORA** (`Regulation (EU) 2022/2554` Art. 9(4)(e), 17–19; **RTS `(EU) 2024/1774` Art. 17**; **RTS `(EU) 2025/301`**); **NIS2** | `Knight Capital` `$440M–$460M` loss + `$12M` SEC fine; `Meta` 6h blackout via audit bug + shared-fate mgmt path; `DORA` effective Jan 17, 2025 mandating segregation of approval & `4h/24h/72h/1m` reporting + post-impl emergency change review | Verified via `search_web` (`europa.eu`, `sec.gov`, `nrc.gov`, `airbus.com`) |
