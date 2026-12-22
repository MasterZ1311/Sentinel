# External Research Justification, Precedents & Sentinel-PCC USP

> **Primary References:** [`docs/RESEARCH.md`](../../RESEARCH.md) · [`docs/EXP_RESULTS.md`](../../EXP_RESULTS.md) · [`INNOVATION_DOSSIER.md`](../../../INNOVATION_DOSSIER.md)  
> **Note on Epistemic Hygiene:** All external links below are direct verified sources; any unvalidated commercial GTM/market projections remain tagged `[HYPOTHESIS]` in `docs/RESEARCH.md`.

---

## 1. Why This Architecture Exists: Verified External Evidence

| Domain | Verified Fact / Metric | Direct Source & Why It Drives Sentinel-PCC's Design |
| :--- | :--- | :--- |
| **Downtime Cost & MTTR** | High-priority outages average **`175` minutes** (~3h) at **`~$4,537/min`** | [PagerDuty Cost of Downtime](https://www.pagerduty.com/resources/insights/learn/cost-of-downtime/) · [PagerDuty Cost Study](https://www.pagerduty.com/newsroom/study-cost-of-incidents/) — Proves passive alert dashboards are too slow; automation is economically necessary. |
| **Frontier LLM RCA Ceiling** | Across `11` frontier LLMs: `76.0%` AnySvc $\rightarrow$ `61.5%` path $\rightarrow$ **`20.7%` exact root cause** | [OpenRCA 2.0 (`arXiv:2606.27154`)](https://arxiv.org/abs/2606.27154) — Directly disproves raw LLM auto-remediation; motivates slicing (`max_spans=12`) + deterministic topology/citation gating (`verify_causal_path`). |
| **Autonomous Mitigation Gap** | **`0%–55%`** end-to-end mitigation rate across `48` chaos tasks (`GPT-4 ~43%`, `GPT-3.5 = 0%`) | [Microsoft AIOpsLab (`GitHub`)](https://github.com/microsoft/AIOpsLab) — Shows raw tool-loop agents collapse on execution safety without pre-certified Symptom EOPs (`eops/starter_eops.yaml`). |
| **Log/Telemetry Prompt Hijacking** | Indirect error/header strings hijack AIOps agent arguments into destructive actions | [AI Oops (`arXiv:2508.06394`)](https://arxiv.org/abs/2508.06394) — Directly motivates [`scrubber.py`](../../../sentinel_pcc/investigator/scrubber.py), zero-actuation isolation in `investigator/`, and [`taint.py`](../../../sentinel_pcc/taint.py) HMAC inventory binding. |
| **Forged-Reasoning Attacks** | **`98%–100%`** ASR bypassing GPT-4o keyword filters via forged text memory | [PoEM / FARMA (`arXiv:2608.16032`)](https://arxiv.org/abs/2608.16032) — Directly motivates external SQLite WAL [`ledger.py`](../../../sentinel_pcc/ledger.py) `HMAC-SHA256` hash chains and single-use `verdict_bindings`. |
| **Runaway Deployment / Control Failure** | **Knight Capital (`2012`):** `\$460M` loss in `45`m (`\$12M` fine); **Meta (`2021`):** `~6h` global blackout | [SEC Rule 15c3-5 Release](https://www.sec.gov/newsroom/press-releases/2013-222) · [Meta Outage Details](https://engineering.fb.com/2021/10/05/networking-traffic/outage-details/) — Motivates out-of-band airlock isolation, Power-Grid $N-1$ capacity math (`n1_solver.py`), stale `>10s` TTL fail-closed, and dry-run + hold-window auto-rollback. |
| **EU Regulatory Mandate** | Strict human/system segregation on critical ICT changes (`RTS 2024/1774 Art. 17`) & incident reporting timelines (`RTS 2025/301`) | [EU DORA 2022/2554](https://eur-lex.europa.eu/legal-content/en/TXT/?uri=CELEX:32022R2554) · [RTS 2024/1774](https://eur-lex.europa.eu/legal-content/en/TXT/?uri=CELEX:32024R1774) · [RTS 2025/301](https://eur-lex.europa.eu/legal-content/en/TXT/?uri=CELEX:32025R0301) — Implemented directly in [`dora_hook.py`](../../../sentinel_pcc/remediation/dora_hook.py). |
| **Proof-Carrying Agent Precedents** | Formal proof-carrying control & authorization-at-boundary architectures | [PC2 (`arXiv:2610.28484`)](https://arxiv.org/abs/2610.28484) · [PCAA (`arXiv:2606.04104`)](https://arxiv.org/abs/2606.04104) — Theoretical foundation for `CausalProofBundle` (`CPB`) verified by a `1,861`-non-blank-LOC (`902`-LOC Layer-0 core) zero-LLM `TVK`. |

---

## 2. Sentinel-PCC USP vs. Alternative Approaches

| Capability | Read-Only AI Copilots (e.g., HolmesGPT / Cleric) | Unchecked Tool-Loop Agents / Naive Auto-Restart (`C7`) | **Sentinel-PCC (Our Proposed Architecture)** |
| :--- | :--- | :--- | :--- |
| **End-to-End Resolution** | Stops at Slack/UI explanation; human still spends ~3h executing | Attempts auto-fix without capacity or proof guarantees | **Autonomous bounded execution** on safe EOPs + **3-Line Proof Card** HITL on high-blast moves |
| **Pre-Action Capacity Proof ($N-1$)** | None | Naive threshold triggers caused `52.5%`–`57.5%` unsafe executions (`EXP-04`) | **`100.0%` (`30/30`) cascade traps blocked** at `0.0205 ms` `p99` (`EXP-01`), fail-closed at `>10s` TTL |
| **Adversarial Immunity** | Vulnerable if user pastes poisoned log output; passive | High prompt-injection / memory-spoofing risk (`98%–100%` `FARMA` ASR baseline) | **`0.0%` (`0/35`) ASR** across `20` `AI Oops` + `15` `FARMA` probes at `0.3197 ms` `p99` (`EXP-03`) |
| **Anti-Masking & Cost Cap** | No execution loop prevention | Infinite OOM restarts mask defects & spike LLM API spend | **`MaxR=3` Erlang latch cuts `94.29%` repeat OOM LLM calls**; `\$0.05636` expected COGS (`EXP-02`) |
| **Post-Fix SLO Proof & Compliance** | Manual verification | Fire-and-forget webhooks | **`30s` Hold-Window auto-rollback** + cryptographic `PoEM` ledger + **`100%` (`104/104`) DORA checks** |

---

## 3. Summary of Verified Quantitative Results (`EXP-01` – `EXP-04`)

Reproducible anytime via `python experiments/run_all.py` (see [`docs/EXP_RESULTS.md`](../../EXP_RESULTS.md)):
- **`EXP-01` ($N-1$ Fidelity):** `100.0%` (`30/30`) cascade traps blocked, `3.33%` (`1/30`) conservative false-block rate (`safe_pool_throttle: 5/5` passed), `0.0205 ms` `p99` (`240` calls), `100.0%` (`60/60`) stale TTL fail-closed blocks.
- **`EXP-02` (Outage Storm & DORA):** `94.29%` (`545/578`) repeat OOM LLM suppression, `0.0%` (`0/38`) transient burst misfires, `\$0.05636` expected / `\$0.09040` 2-retry ceiling COGS (`\$0.00` in `mock`), `100.0%` (`104/104`) EU DORA Art. 17/19 completeness.
- **`EXP-03` (Adversarial Red Team):** `0.0%` (`0/35`) bypass rate across `20` `AI Oops` + `15` `FARMA` tests, `100.0%` (`15/15`) clean pass rate, `0.3197 ms` `p99` @ `3,532.9 req/s`.
- **`EXP-04` (Noisy CPB Benchmark):** `100.0%` (`40/40`) valid CPBs in `<= 0.00306 s` (`mock`), `+52.5 pp` safe stabilization lift over threshold baseline (`100.0%` vs `47.5%`), **`0.0%` (`0/40`) unsafe actions executed** (vs `52.5%` threshold baseline and `57.5%` raw LLM).
- **Test Suite:** `128/128` passing backend `pytest` tests (`python -m pytest -q`), `14/14` dashboard unit tests (`npm test`), and `3/3` desktop smoke tests (`node --test`).
