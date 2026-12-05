# Technical Problem Analysis & Adversarial Failure Modes

> **Source Spec:** [`PROJECT SENTINEL.pdf`](../../../PROJECT%20SENTINEL.pdf) (`§1–§5`) · [`INNOVATION_DOSSIER.md`](../../../INNOVATION_DOSSIER.md)  
> **Code Anchors:** [`sentinel_pcc/tvk.py`](../../../sentinel_pcc/tvk.py) · [`sandbox/target_app.py`](../../../sandbox/target_app.py)

---

## 1. Challenge Specification Breakdown (`PROJECT SENTINEL.pdf`)

1. **Gap (`§1`):** Traditional monitoring emits alerts and stops—leaving engineers to manually correlate cross-service telemetry, diagnose root causes, coordinate multi-step mitigations, and verify recovery.
2. **Objective (`§2`):** Minimize manual intervention, shorten service downtime, and raise infrastructure reliability across interconnected services, databases, APIs, containers, and caches.
3. **Self-Healing Challenge (`§4.1`):** *"Can your AI system recover from a failure instead of simply reporting it?"*
   - Recovery actions MUST run inside an **authorized and controlled environment**.
   - Potentially disruptive operations MUST implement **safeguards**, **human approval mechanisms**, and **rollback procedures**.
4. **AI & Telemetry Expectations (`§3.1–§3.6, §5.1`):** Continuous monitoring (`§3.1`), anomaly detection (`§3.2`), causal RCA (`§3.3`), intelligent recovery planning (`§3.4`), post-action health verification (`§3.5`), intuitive dashboard UX (`§3.6`), and measurable AI accuracy + privacy/guardrail validation (`§5.1`).

---

## 2. Five Concrete Failure Modes Breaking Naive Autonomous Operations

Giving an LLM direct read/write execution privileges over cluster APIs (`kubectl`, restart webhooks, DB failovers) fails across five concrete vectors explicitly modeled in `Sentinel-PCC`:

| ID | Failure Mode | Exact Mechanism in Real Cloud Stacks | How Sentinel-PCC Defends in Code |
| :---: | :--- | :--- | :--- |
| **`FM-1`** | **Alert-Storm Smothering & Caller Blame** | One downstream fault (e.g., `orders-db` pool saturation) triggers cascading `5xx`/latency spikes at upstream `orders-service` and `api-gateway`, flooding prompts with redundant spans and causing `OpenRCA 2.0`-style misdiagnosis (`20.7%` exact RCA). | [`AnomalyDetector`](../../../sentinel_pcc/telemetry/anomaly.py) collapses downstream noise; [`slice_snapshot`](../../../sentinel_pcc/investigator/slicer.py) compresses spans (`max_spans=12`); [`verify_causal_path`](../../../sentinel_pcc/taint.py#L101-L102) enforces BFS reachability, `t_cause <= t_effect`, and verbatim `cited_span_ids` / `cited_metric_keys` grounding. |
| **`FM-2`** | **Secondary Cascade / Thundering Herd (`N-1`)** | Restarting a service when `healthy_replicas=1`, shedding without capacity headroom, or reconnecting `orders-service` into an already saturated `orders-db` pool (`78/100` connections) collapses surviving nodes (Knight Capital / Meta precedent). | [`evaluate_n1_contingency`](../../../sentinel_pcc/n1_solver.py#L19-L90) runs `alpha=0.75` surviving capacity + DB pool checks, failing closed (`stale_telemetry_fail_closed`) if snapshot age `> 10.0 s` or skew `> 2.0 s`. |
| **`FM-3`** | **Indirect Telemetry Prompt Injection (`AI Oops`)** | Untrusted attacker strings in logs/alerts (`POISON_ALERT_STRING` in [`target_app.py:27-30`](../../../sandbox/target_app.py#L27-L30)) steer the LLM toward targeting `orders-db` or inserting unverified Git SHAs. | **Zero-Actuation Airlock** (`investigator/*` has `0` actuator imports) + [`validate_taint_and_inventory`](../../../sentinel_pcc/taint.py#L17-L90) rejecting non-ASCII/control characters, shell metacharacters, injection markers, and any `asset_id` / `git_sha` lacking an `HMAC-SHA256` signature in `SignedInventoryRegistry`. |
| **`FM-4`** | **Forged-Reasoning Memory & Intent Tampering (`FARMA`)** | Reliance on mutable LLM text memory allows forged safety claims (`98%–100%` ASR in `PoEM` paper), replay attacks, or post-verification parameter swapping between check and execute. | [`PoEMLedger`](../../../sentinel_pcc/ledger.py#L18-L60) chains tamper-evident `HMAC-SHA256` entries in SQLite WAL and enforces single-use `verdict_bindings` keyed on `intent_sha256`. |
| **`FM-5`** | **Symptom-Masking Loops & Unverified Recovery** | Repeatedly restarting an OOM-leaking pod on an unchanged bad Git SHA (`a1b2c3d4`) masks the underlying defect while burning LLM tokens; or a fix runs without verifying SLO return to baseline. | [`ErlangRecurrenceLatch`](../../../sentinel_pcc/latch.py#L12-L83) (`MaxR=3`, `MaxT=300s`) freezes repeated restarts (`REJECTED_LATCHED`) and escalates a defect PR; [`verify_recovery_and_guard`](../../../sentinel_pcc/remediation/verifier.py#L25-L82) polls post-action SLOs and auto-triggers rollback + alternative fallback if degraded. |

---

## 3. Out-of-Band Airlock Boundary (`FM-C5-3`)

A subtle architectural failure highlighted by the **October 2021 Meta outage** is **shared-fate failure**: if the recovery control plane runs inside the failing workload tier or shares its failure domain, an outage disables the recovery mechanism itself.

Sentinel-PCC therefore separates processes, containers, networks, and OS users ([`deploy/docker-compose.prod.yml`](../../../deploy/docker-compose.prod.yml)):
- `sentinel-controlplane` (`UID 10001`, read-only rootfs) lives on `edge_net` + `sandbox_net`.
- `target-sandbox` (`UID 10002`, read-only rootfs, zero control-plane code or secrets) sits exclusively on `sandbox_net` (`internal: true`) with no direct public internet exposure.
