# Modular Stack-On Expansion & Race Swarm Prompts (`STACK_ON_EXPANSION_PROMPTS.md`)

Use these standalone `/swarm` prompt templates **after** the core Wave 1–3 build is complete whenever you want to stack additional production modules onto `sentinel_pcc/` without breaking Layer 0 contracts.

---

## Stack-On #1: Kubernetes `--dry-run=server` + Argo Rollouts Actuator *(Stacks onto Layer 3)*

```text
/swarm Add a real Kubernetes `--dry-run=server` and Argo Rollouts recovery actuator stacked onto `sentinel_pcc/contracts.py` (`RecoveryActuator`) and `ExtensionRegistry`.

FRAME:
- Done predicate: `sentinel_pcc/remediation/k8s_actuator.py` implements `K8sDryRunActuator` using parameterized `kubernetes` client / non-shell `kubectl --dry-run=server` calls strictly from `ActionType` allowlists; unit tests mock K8s API responses cleanly (`tests/test_k8s_actuator.py`); zero Layer 0 core files modified; `python -m pytest -v` passes 100%.
- Shape: 2 parallel workers (`k8s-impl` in `workspace: "share"`, `k8s-sec-reviewer` in `workspace: "inherit"` after implementation).

BRIEF (`k8s-impl`):
- Writable files: `sentinel_pcc/remediation/k8s_actuator.py`, `eops/k8s_eops.yaml`, `tests/test_k8s_actuator.py`.
- Implement `dry_run(intent)` enforcing `--dry-run=server`, PodDisruptionBudget checks, and namespace scoping (`sandbox`/`staging` lock by default).
- Implement `execute(intent)` for `SCALE_REPLICAS`, `RESTART_SERVICE` (`rollout restart`), and `ROLLBACK_SHA` (`rollout undo` / Argo Rollouts abort-promote), recording pre-execution state in `PoEMLedger`.
- Verify: `python -m pytest tests/test_k8s_actuator.py -v`. Report `PASS | ISSUES | BLOCKED`.
```

---

## Stack-On #2: EU DORA Art. 19 (`4h/24h/72h/1m`) & NIS2 Compliance Exporter *(Stacks onto `EvalHook`)*

```text
/swarm Stack an automated EU DORA Article 19 (Commission Delegated Regulation (EU) 2025/301) and NIS2 regulatory incident dossier exporter onto `sentinel_pcc/contracts.py` (`EvalHook`).

FRAME:
- Done predicate: `sentinel_pcc/compliance/dora_exporter.py` generates schema-validated Initial (4h/24h), Intermediate (72h), and Final (1m) JSON + Markdown regulatory packets populated strictly from `CausalProofBundle`, `VerificationVerdict`, and `PoEMLedger` entries (verifying HMAC chain validity before export); `tests/test_dora_exporter.py` passes 100%.

BRIEF (`dora-compliance-builder`, `workspace: "share"`):
- Writable files: `sentinel_pcc/compliance/__init__.py`, `sentinel_pcc/compliance/dora_exporter.py`, `tests/test_dora_exporter.py`.
- Refuse export or flag `INTEGRITY_WARNING` if `PoEMLedger.verify_chain()` fails (`FARMA` protection).
- Verify: `python -m pytest tests/test_dora_exporter.py -v`. Report `PASS | ISSUES | BLOCKED`.
```

---

## Stack-On #3: Best-of-N Race Swarm for GenAI CPB Prompt & Slicer Optimization *(`swarm/SKILL.md` Race Pattern)*

```text
/swarm Run a 3-arm Best-of-N race optimizing `sentinel_pcc/investigator/slicer.py` and `agent.py` to maximize `EXP-04` first-pass CPB validity within `<= 15s` / 2 retries.

FRAME:
- Race Rule: **`best-of`** (highest `EXP-04` Valid CPB Rate >= 75%, tie-broken by lowest p99 latency & token count).
- Done predicate: All 3 arms run `python experiments/exp04_cpb_benchmark.py` against exact base SHA `<BASE_SHA>` (N=40 noisy fault traces, deterministic TVK grading). Drop any arm that modifies `sentinel_pcc/tvk.py` or omits exact metrics. Land ONLY the winning arm.

WORKERS (`workspace: "share"`, identical baseline SHA, separate slice experiments):
- `slicer-arm-a`: Topological PageRank + z-score span ranking (`experiments/results_arm_a.md`).
- `slicer-arm-b`: Temporal reverse-BFS from symptom span (`t <= t_symptom`) + deploy-delta weighting (`experiments/results_arm_b.md`).
- `slicer-arm-c`: Compact structured JSON diff table + few-shot Symptom-EOP examples (`experiments/results_arm_c.md`).

AGGREGATE & REPORT:
Rank all 3 arms in a table (`Arm | Valid CPB % | Lift vs C7 | Avg Tokens | p99 Latency | TVK Violations`). Land winner only.
```

---

## Stack-On #4: Slack / PagerDuty / Rootly 3-Line HITL Proof Card Bot *(Stacks onto `EvalHook` & `/api/v1/verify`)*

```text
/swarm Stack an interactive webhook notifier (`Slack` Block Kit + generic webhook) sending Sentinel-PCC's 3-Line HITL Proof Card and cryptographic approval callback tokens.

FRAME:
- Done predicate: `sentinel_pcc/integrations/chatops_hitl.py` builds 3-Line Proof Card payloads (`Action/Diff`, `Causal Span + §5.1 Eval`, `N-1 Margin + Rollback Token`) with HMAC-signed callback verification (preventing unauthenticated replay approvals); `tests/test_chatops_hitl.py` passes offline using `httpx.MockTransport`.

BRIEF (`chatops-builder`, `workspace: "share"`):
- Writable files: `sentinel_pcc/integrations/__init__.py`, `sentinel_pcc/integrations/chatops_hitl.py`, `tests/test_chatops_hitl.py`.
- Verify: `python -m pytest tests/test_chatops_hitl.py -v`. Report `PASS | ISSUES | BLOCKED`.
```
