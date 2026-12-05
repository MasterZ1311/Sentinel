"""EU DORA Art. 19 & RTS 2024/1774 Art. 17 aligned incident postmortem narrator."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, overload

from sentinel_pcc.contracts import (
    CausalProofBundle,
    PoEMLedgerEntry,
    VerificationVerdict,
    VerdictStatus,
)
from sentinel_pcc.investigator.scrubber import scrub_text


def _ensure_utc(ts: datetime) -> datetime:
    if ts.tzinfo is None:
        return ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


def _severity_label(verdict: VerificationVerdict, bundle: CausalProofBundle) -> str:
    if verdict.status in (VerdictStatus.REJECTED_TAINT, VerdictStatus.REJECTED_LATCHED):
        return "critical_escalated"
    if not verdict.n1_result.passed or bundle.fault_domain.value in ("db_pool_saturation", "bad_deploy_sha"):
        return "major"
    return "significant"


def generate_postmortem(
    bundle: CausalProofBundle,
    verdict: VerificationVerdict,
    ledger_entries: list[PoEMLedgerEntry],
) -> dict[str, Any]:
    """Generate a PII-scrubbed, EU DORA Art. 19 incident postmortem record.

    Includes ``4h`` classification, ``24h`` initial notification, ``72h`` intermediate
    report, and ``1m`` final RCA fields (RTS 2025/301), plus RTS 2024/1774 Art. 17
    segregation-of-duties metadata and cryptographic PoEM timeline entries.
    """
    incident_entries = [e for e in ledger_entries if e.incident_id == bundle.incident_id]
    incident_entries.sort(key=lambda e: e.seq)

    detected_at = (
        _ensure_utc(incident_entries[0].timestamp)
        if incident_entries
        else datetime.now(timezone.utc)
    )

    scrub_summary_res = scrub_text(bundle.summary)
    scrub_reasons = [scrub_text(r) for r in verdict.reasons]
    scrub_card = [scrub_text(line) for line in verdict.proof_card_3line]

    total_redactions = (
        scrub_summary_res.redaction_count
        + sum(r.redaction_count for r in scrub_reasons)
        + sum(c.redaction_count for c in scrub_card)
    )

    affected_services = list(
        dict.fromkeys([bundle.root_service_id, *bundle.causal_path, bundle.symptom_service_id])
    )
    severity = _severity_label(verdict, bundle)

    poem_timeline = [
        {
            "seq": entry.seq,
            "timestamp": _ensure_utc(entry.timestamp).isoformat(),
            "incident_id": entry.incident_id,
            "event_type": entry.event_type,
            "verdict_status": entry.verdict_status,
            "cpb_hash": entry.cpb_hash,
            "prev_hmac": entry.prev_hmac,
            "entry_hmac": entry.entry_hmac,
        }
        for entry in incident_entries
    ]

    return {
        "incident_id": bundle.incident_id,
        "verdict_id": verdict.verdict_id,
        "verdict_status": verdict.status.value,
        "fault_domain": bundle.fault_domain.value,
        "severity": severity,
        "root_service_id": bundle.root_service_id,
        "symptom_service_id": bundle.symptom_service_id,
        "affected_services": affected_services,
        "causal_path": list(bundle.causal_path),
        "cited_span_ids": list(bundle.cited_span_ids),
        "cited_metric_keys": list(bundle.cited_metric_keys),
        "summary": scrub_summary_res.scrubbed_text,
        "pii_redaction_count": total_redactions,
        "reasons": [r.scrubbed_text for r in scrub_reasons],
        "proof_card_3line": [c.scrubbed_text for c in scrub_card],
        "eval_scorecard": verdict.eval_scorecard.model_dump(mode="json"),
        "n1_result": verdict.n1_result.model_dump(mode="json"),
        "latch_status": verdict.latch_status.model_dump(mode="json"),
        "remediation_intent": {
            "target_id": bundle.intent.target_id,
            "eop_id": bundle.intent.eop_id,
            "action_type": bundle.intent.action_type.value,
            "target_git_sha": bundle.intent.target_git_sha,
            "pre_signed_rollback_token": bundle.intent.pre_signed_rollback_token,
        },
        "segregation_of_duties": {
            "requestor_plane": f"untrusted_genai:{bundle.ai_model}",
            "verifier_plane": "zero_llm_tvk",
            "approved_to_execute": verdict.approved_to_execute,
            "requires_hitl": verdict.requires_hitl,
            "rts_2024_1774_art_17_compliant": (
                not (verdict.approved_to_execute and verdict.requires_hitl)
                and (
                    not verdict.approved_to_execute
                    or (
                        verdict.eval_scorecard.taint_integrity_pass
                        and verdict.eval_scorecard.causal_path_valid
                        and verdict.eval_scorecard.citation_grounding_score >= 1.0
                        and verdict.eval_scorecard.n1_safety_pass
                        and not verdict.latch_status.tripped
                    )
                )
            ),
        },
        "dora_art19": {
            "framework": "EU DORA Art. 19 / RTS (EU) 2025/301 & RTS (EU) 2024/1774 Art. 17",
            "detected_at_utc": detected_at.isoformat(),
            "classification_4h": {
                "window": "4h",
                "deadline_utc": (detected_at + timedelta(hours=4)).isoformat(),
                "status": "classified",
                "severity": severity,
                "fault_domain": bundle.fault_domain.value,
                "affected_services": affected_services,
            },
            "initial_notification_24h": {
                "window": "24h",
                "deadline_utc": (detected_at + timedelta(hours=24)).isoformat(),
                "status": "ready",
                "verdict_status": verdict.status.value,
                "impact_summary": scrub_summary_res.scrubbed_text,
            },
            "intermediate_report_72h": {
                "window": "72h",
                "deadline_utc": (detected_at + timedelta(hours=72)).isoformat(),
                "status": "ready",
                "eop_id": bundle.intent.eop_id,
                "action_type": bundle.intent.action_type.value,
                "pre_signed_rollback_token": bundle.intent.pre_signed_rollback_token,
                "n1_safety_pass": verdict.n1_result.passed,
                "poem_receipt_count": len(poem_timeline),
            },
            "final_rca_1m": {
                "window": "1m",
                "deadline_utc": (detected_at + timedelta(days=30)).isoformat(),
                "status": "pending_hitl_review" if verdict.requires_hitl else "ready",
                "root_service_id": bundle.root_service_id,
                "symptom_service_id": bundle.symptom_service_id,
                "causal_path": list(bundle.causal_path),
                "cited_span_ids": list(bundle.cited_span_ids),
                "overall_eval_score": verdict.eval_scorecard.overall_eval_score,
                "escalate_defect_pr": verdict.latch_status.escalate_defect_pr,
            },
        },
        "poem_timeline": poem_timeline,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


@overload
def render_postmortem_markdown(
    bundle: CausalProofBundle,
    verdict: VerificationVerdict,
    ledger_entries: list[PoEMLedgerEntry],
) -> str: ...


@overload
def render_postmortem_markdown(
    report: dict[str, Any],
    verdict: None = None,
    ledger_entries: None = None,
) -> str: ...


def render_postmortem_markdown(
    bundle_or_report: CausalProofBundle | dict[str, Any],
    verdict: VerificationVerdict | None = None,
    ledger_entries: list[PoEMLedgerEntry] | None = None,
) -> str:
    """Render a DORA Art. 19 postmortem dictionary or (bundle, verdict, ledger) tuple to Markdown."""
    if isinstance(bundle_or_report, dict):
        report = bundle_or_report
    else:
        if verdict is None:
            raise ValueError("verdict is required when passing a CausalProofBundle")
        report = generate_postmortem(bundle_or_report, verdict, ledger_entries or [])

    dora = report["dora_art19"]
    c4 = dora["classification_4h"]
    i24 = dora["initial_notification_24h"]
    r72 = dora["intermediate_report_72h"]
    f1m = dora["final_rca_1m"]
    sod = report["segregation_of_duties"]
    eval_card = report["eval_scorecard"]
    intent = report["remediation_intent"]

    summary_clean = scrub_text(str(report["summary"])).scrubbed_text
    proof_lines = "\n".join(
        f"- {scrub_text(str(line)).scrubbed_text}" for line in report.get("proof_card_3line", [])
    )
    timeline_rows = "\n".join(
        (
            f"| {row['seq']} | `{row['timestamp']}` | `{row['event_type']}` | "
            f"`{row['verdict_status']}` | `{str(row['entry_hmac'])[:16]}...` |"
        )
        for row in report.get("poem_timeline", [])
    ) or "| — | — | `(no ledger entries)` | — | — |"

    return "\n".join(
        [
            f"# Sentinel-PCC Incident Postmortem: `{report['incident_id']}`",
            "",
            f"- **Verdict:** `{report['verdict_status']}` (`{report['verdict_id']}`)",
            f"- **Fault Domain:** `{report['fault_domain']}` | **Severity:** `{report['severity']}`",
            f"- **Causal Path:** `{' -> '.join(report['causal_path'])}`",
            f"- **Cited Spans:** `{', '.join(report['cited_span_ids'])}`",
            f"- **Cited Metrics:** `{', '.join(report['cited_metric_keys'])}`",
            f"- **PII Scrubbed Redactions:** `{report.get('pii_redaction_count', 0)}`",
            "",
            "## Executive Summary (PII-Scrubbed)",
            summary_clean,
            "",
            "## 3-Line Proof Card & Deterministic §5.1 Eval",
            proof_lines,
            "",
            f"- **Causal Path Valid:** `{eval_card['causal_path_valid']}`",
            f"- **Citation Grounding Score:** `{eval_card['citation_grounding_score']:.3f}`",
            f"- **Taint Integrity Pass:** `{eval_card['taint_integrity_pass']}`",
            f"- **N-1 Safety Pass:** `{eval_card['n1_safety_pass']}`",
            f"- **Overall Eval Score:** `{eval_card['overall_eval_score']:.3f}`",
            "",
            "## Segregation of Duties (EU DORA RTS 2024/1774 Art. 17)",
            f"- **Requestor Plane:** `{sod['requestor_plane']}`",
            f"- **Verifier Plane:** `{sod['verifier_plane']}`",
            f"- **Target / EOP / Action:** `{intent['target_id']}` / `{intent['eop_id']}` / `{intent['action_type']}`",
            f"- **Pre-Signed Rollback Token:** `{intent['pre_signed_rollback_token']}`",
            "",
            "## EU DORA Art. 19 Reporting Windows (4h / 24h / 72h / 1m)",
            f"- **4h Classification (`{c4['status']}`):** deadline `{c4['deadline_utc']}` | services `{', '.join(c4['affected_services'])}`",
            f"- **24h Initial Notification (`{i24['status']}`):** deadline `{i24['deadline_utc']}` | verdict `{i24['verdict_status']}`",
            f"- **72h Intermediate Report (`{r72['status']}`):** deadline `{r72['deadline_utc']}` | EOP `{r72['eop_id']}` | N-1 safe `{r72['n1_safety_pass']}`",
            f"- **1m Final RCA (`{f1m['status']}`):** deadline `{f1m['deadline_utc']}` | root `{f1m['root_service_id']}` -> symptom `{f1m['symptom_service_id']}` | defect PR `{f1m['escalate_defect_pr']}`",
            "",
            "## PoEM Cryptographic Audit Timeline",
            "| Seq | Timestamp (UTC) | Event | Verdict | Entry HMAC |",
            "| ---: | :--- | :--- | :--- | :--- |",
            timeline_rows,
        ]
    )
