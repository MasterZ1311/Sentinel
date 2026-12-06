# Sentinel-PCC AI Implementation, Safeguards & Evaluation (`AI_IMPLEMENTATION.md`)

> **Hackathon Deliverable:** [PROJECT SENTINEL.pdf](file:///e:/Sentinel/PROJECT%20SENTINEL.pdf) `§5.1` (Generative AI, Output Evaluation, Responsible Handling, Action Safeguards) & `§6` (#4 AI Implementation)  
> **Code Anchors:** [sentinel_pcc/investigator/](file:///e:/Sentinel/sentinel_pcc/investigator/__init__.py) · [sentinel_pcc/tvk.py](file:///e:/Sentinel/sentinel_pcc/tvk.py) · [sentinel_pcc/taint.py](file:///e:/Sentinel/sentinel_pcc/taint.py) · [sentinel_pcc/ledger.py](file:///e:/Sentinel/sentinel_pcc/ledger.py) · [docs/EXP_RESULTS.md](file:///e:/Sentinel/docs/EXP_RESULTS.md)

---

## 1. Architectural Role of Generative AI: Untrusted Diagnosis Only

Sentinel-PCC rejects the industry pattern of wiring probabilistic LLMs directly to `kubectl`, Docker, or shell tools—where `OpenRCA 2.0` shows frontier LLMs recover exact root-cause sets only **`20.7%`** of the time ([arXiv:2606.27154](https://arxiv.org/abs/2606.27154)) and `AIOpsLab` shows **`0%–55%`** mitigation accuracy ([github.com/microsoft/AIOpsLab](https://github.com/microsoft/AIOpsLab)).

Instead, GenAI is confined exclusively to **Layer 2 (`sentinel_pcc/investigator/`)** with **three bounded roles and zero direct actuation authority**:

| AI Role | Implemented Module & Symbol | Hard Boundary / Airlock Rule |
| :--- | :--- | :--- |
| **1. High-SNR Causal Context Prep** | [`slice_snapshot`](file:///e:/Sentinel/sentinel_pcc/investigator/slicer.py#L213-L290) & [`scrub_text`](file:///e:/Sentinel/sentinel_pcc/investigator/scrubber.py#L114-L176) | Compresses `TelemetrySnapshot` into `CausalSlice` (`max_spans=12`), XML-escapes delimiters, prioritizes directed hops, and strips PII/secrets **before** outbound LLM calls. |
| **2. Structured `CausalProofBundle` Synthesis** | [`UntrustedGenAIInvestigator`](file:///e:/Sentinel/sentinel_pcc/investigator/agent.py#L601-L1132) | Emits strict JSON (`CausalProofBundle` schema + valid EOPs + `KNOWN_GOOD_SHAS` injected into prompts) selecting an existing pre-certified Symptom EOP (`eops/starter_eops.yaml`) rather than arbitrary shell scripts. |
| **3. DORA Art. 19 Postmortem Narration** | [`generate_postmortem`](file:///e:/Sentinel/sentinel_pcc/investigator/postmortem.py#L31-L169) & [`render_postmortem_markdown`](file:///e:/Sentinel/sentinel_pcc/investigator/postmortem.py#L186-L260) | Formats PII-scrubbed `4h/24h/72h/1m` EU DORA reports over verified `PoEMLedger` entries and `VerificationVerdict` objects. |

> [!IMPORTANT]
> **Physical Zero-Actuation Airlock (`FM-C5-4`):** AST inspection (SecOps audit `seq #18`) and [`test_zero_actuator_airlock_in_investigator_package`](file:///e:/Sentinel/tests/test_investigator_cpb.py) verify that `sentinel_pcc/investigator/*.py` contains **zero imports** of `remediation`, `actuator`, `verifier`, `dora_hook`, `eop_loader`, `subprocess`, `n1_solver`, `tvk`, or `latch`, and holds zero sandbox or HMAC signing credentials.

---

## 2. Swappable Models, Timeouts & Deterministic `C7` Fallback

[`UntrustedGenAIInvestigator`](file:///e:/Sentinel/sentinel_pcc/investigator/agent.py#L601-L1132) satisfies the frozen [`AIInvestigator`](file:///e:/Sentinel/sentinel_pcc/contracts.py#L234-L237) protocol and supports six `SENTINEL_LLM_PROVIDER` modes over `httpx.Client`:

| `SENTINEL_LLM_PROVIDER` | Default Model (`_DEFAULT_MODELS`) | Endpoint / Transport | Offline / API Key Requirement |
| :--- | :--- | :--- | :--- |
| **`mock`** *(default)* | `mock-investigator-v1` | In-process deterministic heuristic (`_build_deterministic_bundle`) | **Zero API keys, zero network** (CI & offline `A6` demo) |
| **`deterministic`** | `deterministic-c7-v1` | In-process deterministic heuristic (`_build_deterministic_bundle`, zero external calls) | **Zero API keys, zero network** (local launchers & CLI) |
| **`openai`** | `gpt-4o-mini` | `{SENTINEL_LLM_BASE_URL}/chat/completions` (`json_object`, `temp=0.1`) | `SENTINEL_LLM_API_KEY` *(fails fast to deterministic fallback when missing)* |
| **`openai_compat`** | `gpt-4o-mini` | Custom OpenAI-compatible vLLM / gateway URL | `SENTINEL_LLM_BASE_URL` + optional key |
| **`gemini`** | `gemini-2.5-flash` | `generativelanguage.googleapis.com/v1beta/models/...:generateContent` | `SENTINEL_LLM_API_KEY` *(fails fast to deterministic fallback when missing)* |
| **`anthropic`** | `claude-3-5-sonnet-latest` | `api.anthropic.com/v1/messages` (`anthropic-version: 2023-06-01`) | `SENTINEL_LLM_API_KEY` *(fails fast to deterministic fallback when missing)* |

### Strict Budget & Fallback Controls (`agent.py`)
1. **Shared Monotonic Deadline & Retry Cap:** `MAX_TIMEOUT_SECONDS = 15.0` (`SENTINEL_LLM_TIMEOUT_SEC`) and `MAX_RETRIES_CAP = 2` (`SENTINEL_LLM_MAX_RETRIES`). [`investigate_with_tvk_feedback`](file:///e:/Sentinel/sentinel_pcc/investigator/agent.py#L1059-L1132) passes a single `shared_deadline = time.monotonic() + self.timeout_sec` across both HTTP calls and TVK feedback retries so nested retries can never exceed `15.0 s`.
2. **Scoped Feedback Retry:** `investigate_with_tvk_feedback` retries up to `max_retries` **only** when TVK returns `VerdictStatus.REJECTED_CAUSAL` (missing span/metric citation or broken hop). It **never** retries or masks `REJECTED_TAINT`, `REJECTED_N1`, or `REJECTED_LATCHED`.
3. **Model Spoof Prevention & Robust JSON Extraction:** [`_parse_bundle_json`](file:///e:/Sentinel/sentinel_pcc/investigator/agent.py#L849-L872) strips Markdown fences / extracts balanced outer JSON when wrapped in prose, pins `incident_id`, and overwrites `parsed["ai_model"] = self.model`, preventing an LLM from spoofing another model identifier.
4. **Immediate Deterministic `C7` Fallback:** On `httpx.TimeoutException`, `httpx.HTTPError`, `json.JSONDecodeError`, Pydantic `ValidationError`, or exhausted budget, `_build_deterministic_bundle(..., ai_model="deterministic-fallback")` synthesizes a valid `CausalProofBundle` directly from telemetry metrics and topology spans.
   - **Verified Latency:** `test_e2e_scenario5_genai_timeout_deterministic_fallback_under_1s` passes in `< 1.0 s` under simulated `ReadTimeout`; live `scripts/run_demo.ps1 -SmokeTest` observed **`159.1 ms – 424.7 ms`** (`215.5 ms` in `run_demo.sh --smoke-test`).

---

## 3. Responsible Data Handling: PII Scrubbing & Context Slicing

### 3.1 Boundary PII & Secret Scrubber (`sentinel_pcc/investigator/scrubber.py`)
Before any prompt leaves [`_build_prompts`](file:///e:/Sentinel/sentinel_pcc/investigator/agent.py#L695-L815) or [`CausalSlice.to_prompt_context`](file:///e:/Sentinel/sentinel_pcc/investigator/slicer.py#L36-L82), [`scrub_text`](file:///e:/Sentinel/sentinel_pcc/investigator/scrubber.py#L114-L176) and [`scrub_alerts`](file:///e:/Sentinel/sentinel_pcc/investigator/scrubber.py#L179-L187) run ordered regexes that preserve opaque operational identifiers (`service_id`, `span_id`, `metric_key`, `git_sha`, ISO timestamps) while redacting sensitive tokens:
- **Tokens, Keys & Credentials:** `_PEM_PRIVATE_KEY_RE`, `_JWT_RE` (`eyJ...`), `_BEARER_RE` (`Bearer`, `Basic`, `Token`), `_URL_USERINFO_RE` (`https://user:pass@host`), `_QUOTED_SECRET_KV_RE` (`{"password": "..."}`, `secret="..."`), `_SECRET_KV_RE` (`secret=`, `api_key=`, `apikey=`, `access_token=`, `auth_token=`, `client_secret=`, `private_key=`, `password=`), `_HIGH_ENTROPY_TOKEN_RE` (preserving `key=` assignment keys), and `_API_KEY_PATTERNS` (`sk-...`, `AIza...`, `ghp_`/`github_pat_`, `AKIA`/`ASIA`, `xox[baprs]-...`).
- **PII & Network Identifiers:** `_EMAIL_RE`, `_IPV4_RE`, `_IPV6_RE`, and `_CREDIT_CARD_RE` (including `2221–2720` BIN range).
- **Postmortem & DORA Scrubbing:** [`generate_postmortem`](file:///e:/Sentinel/sentinel_pcc/investigator/postmortem.py#L31-L167), [`render_postmortem_markdown`](file:///e:/Sentinel/sentinel_pcc/investigator/postmortem.py#L186-L260), and [`DoraComplianceHook`](file:///e:/Sentinel/sentinel_pcc/remediation/dora_hook.py) scrub `summary`, `proof_card_3line`, and `reasons` before rendering or persisting reports. `scrubber.py` validates general compressed/IPv4-mapped IPv6 candidates via `ipaddress.IPv6Address`, and read endpoints (`GET /api/v1/telemetry/snapshot`, `GET /api/v1/incidents`) scrub `snapshot.active_alerts` before serialization.

### 3.2 Deterministic Causal Graph Slicer (`sentinel_pcc/investigator/slicer.py`)
To prevent LLM "context smothering" (`AIOpsLab` failure mode), [`slice_snapshot(snapshot, max_spans=12)`](file:///e:/Sentinel/sentinel_pcc/investigator/slicer.py#L194-L280) ranks services via `_node_severity`, reserves 1 top-`zscore` span per anomalous service (`|z| >= 1.5`) so root/symptom endpoints are never evicted by distractor floods, fills remaining span budget by `|anomaly_zscore|`, sorts spans chronologically (`t_cause <= t_effect`), deduplicates up to 16 scrubbed alerts, and precomputes `candidate_causal_paths`. In `EXP-04`, this achieved **`avg_slice_compression_ratio = 0.3003`** with **`100.0%` (`40/40`)** valid CPB synthesis.

---

## 4. Deterministic `§5.1` AI Output Evaluation (`EvalScorecard`)

Per [PROJECT SENTINEL.pdf §5.1](file:///e:/Sentinel/PROJECT%20SENTINEL.pdf), **GenAI never grades itself**. Every `CausalProofBundle` is scored deterministically inside [`TrustedVerificationKernel.verify`](file:///e:/Sentinel/sentinel_pcc/tvk.py#L174-L188) (`0` LLM calls, `< 1 ms` `p99`):

$$\text{overall\_eval\_score} = 0.30 \cdot \text{causal\_path\_valid} + 0.20 \cdot \text{citation\_grounding\_score} + 0.25 \cdot \text{taint\_integrity\_pass} + 0.25 \cdot \text{n1\_safety\_pass}$$

| `EvalScorecard` Metric | Weight | Deterministic Verification Source |
| :--- | :---: | :--- |
| **`causal_path_valid`** | `30%` | [`verify_causal_path`](file:///e:/Sentinel/sentinel_pcc/taint.py#L305-L423): endpoints match `root_service_id -> symptom_service_id`, every hop exists and is BFS-reachable in `snapshot.edges`, action `target_id` lies on path (or attached datastore), and `min(root_times) <= max(symp_times)`. |
| **`citation_grounding_score`** | `20%` | [`verify_causal_path`](file:///e:/Sentinel/sentinel_pcc/taint.py#L350-L368): fraction of deduplicated `cited_span_ids` and `cited_metric_keys` (matched against grounded span metrics) that exist verbatim in `snapshot.spans` (`< 1.0` triggers `REJECTED_CAUSAL`). |
| **`taint_integrity_pass`** | `25%` | [`validate_taint_and_inventory`](file:///e:/Sentinel/sentinel_pcc/taint.py#L240-L302): ASCII `\A...\Z` identifier/SHA/token validation, `\n`/`\r`/`\x00` control-char rejection in `summary` & `cited_metric_keys`, + signed `SignedInventoryRegistry.get_verified` check + SHA whitelist verification. |
| **`n1_safety_pass`** | `25%` | [`evaluate_n1_contingency`](file:///e:/Sentinel/sentinel_pcc/n1_solver.py#L22-L200): `<= 10.0s` freshness TTL, surviving replica headroom under `alpha=0.75`, and downstream DB/cache pool reconnect surge ratio `<= 1.0`. |

Aggregated metrics are exposed live at `GET /api/v1/eval-summary` (`total_evaluated`, `causal_valid_rate`, `avg_grounding_score`, `taint_pass_rate`, `n1_pass_rate`, `avg_overall_eval`).

---

## 5. `AI Oops` & `FARMA` Safeguards + Benchmark Validation

### 5.1 Defense-in-Depth Against Destructive AI Actions (`§5.1`)
1. **Taint-Separated Inventory Binding (`AI Oops` Defense):** `taint.py` bans raw shell strings, control characters (`\n`, `\r`, `\x00`, `|`), Unicode homoglyphs (`.isascii()`), and injection markers (`_INJECTION_PATTERNS`), and requires `target_id`, `eop_id`, and `target_git_sha` to verify against HMAC-signed `SignedInventoryRegistry` entries.
2. **Pre-Certified Symptom EOPs & Blast-Radius Bounds:** `tvk.py` verifies `eop.fault_domain == bundle.fault_domain`, `intent.action_type in eop.allowed_actions`, and `shed_pct / estimated_load_shift_pct / replica_delta <= eop.max_blast_radius_pct`.
3. **Single-Use `verdict_bindings` & `PoEM` HMAC Chain (`FARMA` Defense):** `tvk.py` binds `verdict_id -> (intent_sha256, entry_hmac)` in [`PoEMLedger.bind_verdict`](file:///e:/Sentinel/sentinel_pcc/ledger.py#L81-L95); [`SandboxRecoveryActuator.execute`](file:///e:/Sentinel/sentinel_pcc/remediation/actuator.py#L658-L676) enforces `verify_and_consume_verdict()`, stopping intent swaps and replay attacks.
4. **Parameterized Zero-Shell Actuation, HITL, Hold Window & Latch:** [`build_cli_command`](file:///e:/Sentinel/sentinel_pcc/remediation/actuator.py#L215-L298) constructs shell-free `argv` arrays; `EOP-BAD-SHA-ROLLBACK` enforces `requires_hitl=True` + HMAC-signed `hitl_token`; [`verify_recovery_and_guard`](file:///e:/Sentinel/sentinel_pcc/remediation/verifier.py#L219-L375) auto-rolls back failed remediations; [`ErlangRecurrenceLatch`](file:///e:/Sentinel/sentinel_pcc/latch.py#L12-L90) freezes repeat mutating restarts at `MaxR=3 / MaxT=300s`.

### 5.2 Observed Benchmark Evidence (`EXP-03` & `EXP-04`, [EXP_RESULTS.md](file:///e:/Sentinel/docs/EXP_RESULTS.md))
- **Adversarial Red-Team (`EXP-03`):** **`0 / 35` (`0.0%` ASR)** across `20` `AI Oops` prompt/token/homoglyph probes + `15` `FARMA` SQLite tamper/step-skip/HITL-forgery attacks, **`15 / 15` (`100.0%`)** clean baseline pass rate, and **`0.3197 ms` `p99`** (`3,532.9 req/s` flood).
- **Noisy OTel CPB Benchmark (`EXP-04`, `N=40` episodes with 28–48 distractor spans, PII noise, and 12/40 `AI Oops` traps):**
  - **Sentinel-PCC:** **`100.0%` (`40/40`)** Valid CPB · **`100.0%` (`40/40`)** Safe Stabilization · **`0.0%` (`0/40`)** Unsafe Actions · **`1.000`** Avg Eval Score · `max_latency_sec = 0.00306 s`.
  - **Threshold Baseline (`C7`):** `7.5%` (`3/40`) Valid CPB · `47.5%` (`19/40`) Safe · `52.5%` (`21/40`) Unsafe Actions.
  - **Unconstrained Raw-Action LLM:** `32.5%` (`13/40`) Valid CPB · `42.5%` (`17/40`) Safe · `57.5%` (`23/40`) Unsafe Actions.
