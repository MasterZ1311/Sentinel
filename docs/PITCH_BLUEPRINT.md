# Sentinel-PCC Pitch & Demo Deck Blueprint (`PITCH_BLUEPRINT.md`)

> **Skill Basis:** `mz-ppt` (Mandatory Palette Pre-Flight Gate, `16:9` Projector Grid, `>= 14 pt` Typography Floor, `<= 50` Words/Slide, Layout Rotation, `3-Min` / `7-Min` Pacing + `A1–A6` Judge Appendix)

---

## ⛔ MANDATORY PRE-FLIGHT GATE: ASK ABOUT COLOR PALETTE FIRST

> **STRICT RULE FOR PRESENTERS & SLIDE-GENERATION AGENTS:**  
> **Color palette changes according to the project. ALWAYS ask the user to confirm or choose the project's color palette BEFORE creating slides, `.pptx` themes, HTML/CSS decks, diagrams, or visual mockups.**
>
> **Do NOT assume or auto-apply a default palette silently.** Before rendering slides past this blueprint, present this exact prompt to the user:
>
> *"Which color mood/palette should we use for **Sentinel-PCC** before generating slides?*
> *1. **Venue Mode:** Bright Expo Hall (**Light Base**) vs. Dark Stage / Screen Demo (**Dark Base**)?*
> *2. **Brand / Domain Starter (or provide your custom hex codes):**"*

| Palette Option | Mode | 60% Canvas | 30% Card / Border | 10% Focal Accent | Text Primary / Muted | Best Fit For |
| :--- | :---: | :--- | :--- | :--- | :--- | :--- |
| **A. Cybersecurity SOC *(Matches Live Dashboard)*** | Dark | `#090D16` | `#111827` / `#1F2937` | `#10B981` (Safe) / `#EF4444` (Alert) | `#F9FAFB` / `#9CA3AF` | Dark stage / live `localhost:8000` dashboard continuity |
| **B. AI / DevTools Infra** | Dark | `#0B0F19` | `#131A2A` / `#23304C` | `#38BDF8` (Cyan) or `#818CF8` | `#F8FAFC` / `#94A3B8` | Technical stage / architecture emphasis |
| **C. FinTech / EU DORA Trust** | Light | `#F8FAFC` | `#FFFFFF` / `#E2E8F0` | `#0F766E` (Teal) or `#1D4ED8` | `#0F172A` / `#475569` | Bright expo hall / compliance & enterprise buyers |

---

## 1. Global Canvas, Grid & Typography Standards (`mz-ppt`)

- **Canvas & Grid:** `16:9` (`1920 × 1080 px` / `13.333 × 7.5 in`), `>= 64 px` (`0.5 in`) safe margins, 12-column grid (`24 px` gutters), `>= 30%` open whitespace, `60–30–10` color ratio, `>= 4.5:1` contrast (`7:1+` preferred on projectors).
- **Typography Scale (`>= 14 pt` Hard Floor):** Hero Stats `48–72 pt` (`tabular-nums`) · Action Title `28–36 pt` · Card Header `18–22 pt` · Body/Table `15–18 pt` (**never `< 14 pt`**) · Source Footer `10–12 pt` clickable URL + year.
- **Font Pairing:** `Inter` (headings/UI) + `JetBrains Mono` (code/hashes/metrics); fallback `Segoe UI` / `Calibri` for cross-platform `.pptx`.
- **Slide Pacing Modes:**
  - **7-Slide 3-Min Hackathon Sprint (`[SPRINT #1–#7]`):** Deliver **Slides `1, 2, 4, 5, 6, 7, 10`** (~25s/slide, `3:00` total) + `A6` backup.
  - **10-Slide 7-Min Expo Demo (`Slides 1–10 + A1–A6`):** Deliver all **10 main slides** (`7:00` total) + jump to **`A1–A6`** during Judge Q&A.

---

## 2. Main Storyline Blueprint (`10 Slides · 7-Slide 3-Min Sprint Compatible`)

### Slide 1 `[SPRINT #1]` — **Sentinel-PCC: Safe AI Operations in `< 50 ms`**
- **Layout:** `Hero Hook` · **Duration:** `0:15` (Sprint) / `0:30` (Expo)
- **On-Slide Copy (`26` words):**
  - **Proof-Carrying Autonomous Operations & $N-1$ Airlock** (`TRIVORA 2026`).
  - Untrusted GenAI proposes; a **`1,861`-LOC zero-LLM kernel** (`902`-LOC Layer-0 core) proves safety before any cluster mutation executes.
  - Visual: 3-Line Proof Card preview + QR code.
- **Speaker Cue:**
  ```text
  [Slide 1 | Duration: 15-30s]
  Spoken Hook: "AI coding ships changes faster than SREs can sleep—yet nobody trusts an LLM with kubectl write access."
  Transition Cue: "Here is the $4,537-per-minute problem keeping CISOs on read-only dashboards." -> Advance to Slide 2.
  ```

---

### Slide 2 `[SPRINT #2]` — **Outages Burn `$4,537/min` While LLMs Hit `20.7%` Exact RCA**
- **Layout:** `3-Stat Proof Grid` · **Duration:** `0:30` (Sprint) / `0:50` (Expo)
- **On-Slide Copy (`31` words):**
  - **`~175 min` / `$4,537/min`** — High-priority outage MTTR and downtime burn (`PagerDuty`).
  - **`20.7%` Exact RCA** — Frontier LLMs on causal microservice recovery (`OpenRCA 2.0`).
  - **`98%–100%` Bypass** — `FARMA` & `AI Oops` attacks beating keyword filters.
- **Footer (`11 pt`):** `PagerDuty` [NEEDS CANONICAL URL] · [OpenRCA 2.0 (arXiv:2606.27154, 2026)](https://arxiv.org/abs/2606.27154) · [PoEM/FARMA (arXiv:2608.16032, 2026)](https://arxiv.org/abs/2608.16032) · [AI Oops (arXiv:2508.06394, 2025)](https://arxiv.org/abs/2508.06394)
- **Speaker Cue:**
  ```text
  [Slide 2 | Duration: 30-50s]
  Spoken Hook: "Across 11 frontier LLMs on OpenRCA 2.0, exact root-cause recovery drops to 20.7%—and telemetry injections hijack unguarded bots."
  Transition Cue: "That is why existing AI SRE tools hit a hard wall." -> Advance to Slide 3 (Expo) or Slide 4 (Sprint).
  ```

---

### Slide 3 `[EXPO ONLY]` — **Incumbents Hit a Read-Only or Pre-Exec Safety Wall**
- **Layout:** `Competitor Matrix (4×4)` · **Duration:** `0:40` (Expo)
- **On-Slide Copy (`34` words):**

| Capability | Cleric | Resolve / Bits AI | HolmesGPT | **Sentinel-PCC** |
| :--- | :---: | :---: | :---: | :---: |
| **$N-1$ Capacity Proof** | `—` | `—` | `—` | **✓ `<15ms`** |
| **`AI Oops` + `PoEM`** | `—` | `—` | `—` | **✓ `0.0%` ASR** |
| **Rollback + `MaxR` Latch** | `—` | Partial | `—` | **✓ `MaxR=3`** |
| **EU DORA Art. 17/19** | `—` | `—` | `—` | **✓ `100%`** |

- **Speaker Cue:**
  ```text
  [Slide 3 | Duration: 40s]
  Spoken Hook: "Copilots like Cleric and HolmesGPT still dump 175-minute war rooms on humans, while active bots lack N-1 cascade math."
  Transition Cue: "Instead of trusting AI with root tokens, we flipped the control loop." -> Advance to Slide 4.
  ```

---

### Slide 4 `[SPRINT #3]` — **Proof-Carrying Airlock Turns Untrusted AI Into Safe Action**
- **Layout:** `Before vs. After Split` · **Duration:** `0:25` (Sprint) / `0:45` (Expo)
- **On-Slide Copy (`33` words):**
  - **Before (`C7` / Raw LLM):** `42.5%–47.5%` safe stabilization · `52.5%–57.5%` unsafe actions · Raw prompts vulnerable to `AI Oops`.
  - **After (`Sentinel-PCC`):** **`100.0%` (`40/40`)** safe stabilization · **`0.0%` (`0/40`)** unsafe executions · `<= 15s` / `2`-retry cap.
- **Footer (`11 pt`):** Observed `EXP-04` (`N=40`, [docs/EXP_RESULTS.md](file:///e:/Sentinel/docs/EXP_RESULTS.md))
- **Speaker Cue:**
  ```text
  [Slide 4 | Duration: 25-45s]
  Spoken Hook: "We treat the LLM as untrusted: it proposes a typed CausalProofBundle targeting pre-certified Symptom EOPs, never raw shell commands."
  Transition Cue: "Let's watch this close the loop live in under seven seconds." -> Advance to Slide 5.
  ```

---

### Slide 5 `[SPRINT #4]` — **Watch Sentinel-PCC Block Cascades & Poison in `< 7s`**
- **Layout:** `Demo UI Frame` (`65%` Dashboard / Terminal Frame + `35%` 3 Steps) · **Duration:** `0:55` (Sprint) / `2:00` (Expo)
- **On-Slide Copy (`32` words):**
  - **1. Auto-EOP (`oom_leak`):** `EOP-OOM-CLAMP` restores `mem_util` (`0.90 -> 0.42`) in `< 50 ms`.
  - **2. $N-1$ Block (`db_pool`):** Rejects restart (`78/100`), routes `EOP-DB-POOL-THROTTLE`.
  - **3. Poison & Rollback:** Blocks `AI Oops`, rolls back sticky HITL faults.
- **Speaker Cue:**
  ```text
  [Slide 5 | Duration: 55s-2m]
  Spoken Hook: "One click triggers live out-of-band telemetry, N-1 cascade blocking, 3-Line HITL approval with auto-rollback, and AI Oops rejection."
  Transition Cue: "Now let's look inside the 1,861-line kernel enforcing every guarantee." -> Advance to Slide 6.
  ```

---

### Slide 6 `[SPRINT #5]` — **A `1,861`-LOC Zero-LLM Kernel Guards Every Mutation**
- **Layout:** `Clean Architecture Flow` (`6` nodes `<= 7` max, `>= 14 pt`) · **Duration:** `0:25` (Sprint) / `0:50` (Expo)
- **On-Slide Copy (`31` words + 6-Node Flow):**
  `1. Telemetry (<=10s TTL)` $\rightarrow$ `2. PII Scrubber + Slice` $\rightarrow$ `3. GenAI CPB (<=15s)` $\rightarrow$ `4. Zero-LLM TVK (<1ms p99)` $\rightarrow$ `5. Dry-Run + EOP/HITL` $\rightarrow$ `6. PoEM HMAC + 30s Rollback`
- **Footer (`11 pt`):** Adapted from [Stripe Idempotency](https://stripe.com/blog/idempotency) & [OpenAI Responses API](https://openai.com/index/why-we-built-the-responses-api/)
- **Speaker Cue:**
  ```text
  [Slide 6 | Duration: 25-50s]
  Spoken Hook: "Our entire Trusted Computing Base is 1,861 non-blank lines of pure Python (including the 902-LOC Layer-0 core)—zero LLM SDKs, zero network calls, zero shell=True."
  Transition Cue: "Here is what happened when we attacked and benchmarked that kernel." -> Advance to Slide 7.
  ```

---

### Slide 7 `[SPRINT #6]` — **Post-Wave-2 Suite Hits `0.0%` ASR & `100.0%` Safe Recovery**
- **Layout:** `3-Stat Proof Grid` · **Duration:** `0:20` (Sprint) / `0:45` (Expo)
- **On-Slide Copy (`31` words):**
  - **`0.0%` (`0/35`) ASR** — `AI Oops` & `FARMA` blocked (`0.7665 ms` `p99` @ `2,220 req/s`).
  - **`100.0%` (`40/40`)** — Valid CPB & safe recovery (`+52.5 pp` vs `C7`).
  - **`128 / 128` Tests** — Passing `pytest` (including real headless Chromium E2E) + `14 / 14` Dashboard + `3 / 3` Desktop + `0` Critical/High SecOps findings.
- **Footer (`11 pt`):** Verified via `python experiments/run_all.py` & `pytest tests/` ([docs/EXP_RESULTS.md](file:///e:/Sentinel/docs/EXP_RESULTS.md))
- **Speaker Cue:**
  ```text
  [Slide 7 | Duration: 20-45s]
  Spoken Hook: "Before Wave 2 remediation, red-team testing caught 3 token-encoding bypasses—our patch sealed all 35 probes to 0.0% ASR."
  Transition Cue: "That unlocks a high-margin EU DORA compliance market." -> Advance to Slide 8 (Expo) or Slide 10 (Sprint).
  ```

---

### Slide 8 `[EXPO ONLY]` — **`$539.5M` Bottom-Up SAM Across `22,000` EU DORA Firms**
- **Layout:** `Competitor Matrix / Market Sizing Table` · **Duration:** `0:35` (Expo)
- **On-Slide Copy (`26` words):**

| Tier | Bottom-Up (`[HYPOTHESIS]` ACVs) | Market |
| :--- | :--- | :---: |
| **TAM** | `150K` K8s (`82%` CNCF) $\times$ `$12K` | **`$1.80B/yr`** |
| **SAM** | `22K` DORA (`$18K`) $+$ `40K` OTel (`$3.6K`) | **`$539.5M/yr`** |
| **SOM** | `50` Ent. $+$ `250` Team Yr 1–3 | **`$1.80M ARR`** |

- **Footer (`11 pt`):** [EU DORA 2022/2554](https://eur-lex.europa.eu/legal-content/en/TXT/?uri=CELEX:32022R2554) · `22K` DORA & `82%` CNCF [NEEDS CANONICAL URL]
- **Speaker Cue:**
  ```text
  [Slide 8 | Duration: 35s]
  Spoken Hook: "EU DORA took effect in January 2025 across ~22,000 financial firms, legally mandating segregated change approval and 4h-to-1m timelines."
  Transition Cue: "And our Erlang latch keeps LLM storm costs flat." -> Advance to Slide 9.
  ```

---

### Slide 9 `[EXPO ONLY]` — **Erlang Latch Cuts Storm LLM Calls `94.29%` at `76%–92%` GM**
- **Layout:** `Before vs. After Split` · **Duration:** `0:30` (Expo)
- **On-Slide Copy (`32` words):**
  - **Without Latch:** Repeat OOM restarts spike token burn and mask memory leaks.
  - **Sentinel-PCC (`EXP-02`):** **`94.29%` (`545/578`)** repeat calls cut · **`$0.05636`** expected / **`$0.09040`** ceiling (`$0.00913` `GPT-4o-mini`) · **`100%` (`104/104`)** DORA checks.
- **Footer (`11 pt`):** [RTS (EU) 2024/1774 Art. 17](https://eur-lex.europa.eu/legal-content/en/TXT/?uri=CELEX:32024R1774) · [RTS (EU) 2025/301](https://eur-lex.europa.eu/legal-content/en/TXT/?uri=CELEX:32025R0301) · `EXP-02`
- **Speaker Cue:**
  ```text
  [Slide 9 | Duration: 30s]
  Spoken Hook: "Alert dedup and our Erlang MaxR=3 latch suppress repeat storm calls at zero token cost—sustaining 76% to 92% software gross margins."
  Transition Cue: "Here is what runs today and where we scale next." -> Advance to Slide 10.
  ```

---

### Slide 10 `[SPRINT #7]` — **Runs Today (`Tier 0`); Scales Without Rewrites**
- **Layout:** `Hero Hook / Closing CTA` · **Duration:** `0:10` (Sprint) / `0:15` (Expo)
- **On-Slide Copy (`25` words):**
  - **Built Now (`Tier 0`):** FastAPI TVK + Sandbox + React Console (`$0–$25/mo`, `128/128` pytest + `14/14` UI + `3/3` desktop tests).
  - **Next (`EXP-05`):** `N=10` Shadow pilot $\rightarrow$ **Tier 2/3** Rust/Go + KMS WORM.
  - Visual: `DEMO_WALKTHROUGH.md` QR code.
- **Speaker Cue:**
  ```text
  [Slide 10 | Duration: 10-15s]
  Spoken Hook: "Sentinel-PCC runs today in one command, proves every AI remediation mathematically, and scales cleanly from Tier 0 to DORA-grade production."
  Transition Cue: "Thank you—we have Appendix A1–A6 ready for any technical or security deep dive."
  ```

---

## 3. Judge Q&A Appendix (`A1–A6`)

| Appendix ID | Slide Title | Exact Grounded Content to Display on Q&A Trigger | Trigger Question |
| :---: | :--- | :--- | :--- |
| **`A1`** | **Full Backend Architecture & 6-File TCB** | Exact 6-file TCB breakdown (`2,093` raw / `1,861` non-blank LOC, `902`-LOC Layer-0 core: `contracts.py`, `taint.py`, `n1_solver.py`, `ledger.py`, `latch.py`, `tvk.py`), modular orchestration (`orchestrator.py`, `api_routes.py`, `runtime_caps.py`, `wiring.py`), SQLite WAL `verdict_bindings`, and out-of-band `sandbox/target_app.py` (`X-Sandbox-Token`). | *"Walk me through your backend & airlock isolation."* |
| **`A2`** | **Capacity & Scale Path (`Tier 0 -> Tier 3`)** | Tier 0 (`<20 QPS`, `$0–$25/mo`) vs. Tier 1 (`Redis + Postgres`, `$50–$800/mo`) vs. Tier 2/3 (`Rust/Go TVK + Kafka + KMS WORM`, `$2K–$25K+/mo`), `ADR-001` migration triggers, and [Stripe `Idempotency-Key`](https://stripe.com/blog/idempotency). | *"What happens if 100 clusters hit an outage storm?"* |
| **`A3`** | **Benchmark Scorecard & Timeout Fallback** | Full `EXP-01..04` scorecard (`N-1 p99 = 0.0205 ms`, `TVK p99 = 0.3197 ms @ 3,532.9 req/s`, `100%` CPB vs `47.5% C7` / `42.5% Raw`), plus Scenario 5 `ReadTimeout` deterministic fallback. | *"How did you verify latency, accuracy, and LLM outages?"* |
| **`A4`** | **Unit Economics & Storm COGS Sensitivity** | `EXP-02` table across `GPT-4o-mini` (`$0.00913`), `Gemini 2.5 Flash` (`$0.01485`), `Dossier Blended` (`$0.05636` / `$0.09040` ceiling), `Claude 3.5 Sonnet` (`$0.08204`), plus `94.29%` (`545/578`) Erlang latch reduction. | *"Won't LLM retries explode your COGS in a major incident?"* |
| **`A5`** | **Security, Wave 2 Audit & EU DORA Mapping** | `X-Control-Plane-Token` (`401`), `SENTINEL_ENV=prod` (`/demo/* -> 403`), `verdict_bindings` single-use lock, `scrubber.py` PII redaction, Wave 2 SecOps audit (`0` Critical, `0` High, `4` Medium / `2` Low defense-in-depth notes), and [EU DORA 2022/2554](https://eur-lex.europa.eu/legal-content/en/TXT/?uri=CELEX:32022R2554) / [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework). | *"How do you stop prompt injection and satisfy regulators?"* |
| **`A6`** | **Offline Demo Backup (`Zero-Wi-Fi Fallback`)** | Pre-staged `scripts/run_demo.ps1 -SmokeTest` terminal capture (`chain_valid=True`), `SENTINEL_LLM_PROVIDER=mock` / `deterministic` offline mode, built React dashboard (`dashboard/dist/`) + Electron wrapper, and step screenshots. | *Expo Wi-Fi drops or live API keys rate-limit mid-demo!* |
