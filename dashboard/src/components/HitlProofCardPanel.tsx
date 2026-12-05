import { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Download,
  FileText,
  Gauge,
  KeyRound,
  Loader2,
  Lock,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  ThumbsDown,
  ThumbsUp,
} from "lucide-react";
import type { IncidentRecord } from "../types";
import { getVerdictMeta, shortHash } from "../utils";

interface HitlProofCardPanelProps {
  incident: IncidentRecord | null;
  isActionPending: boolean;
  onApprove: (verdictId: string, operator: string) => void;
  onReject: (verdictId: string, operator: string, reason: string) => void;
}

const PROOF_LINE_LABELS = [
  "Action & Target",
  "Causal Grounding",
  "N-1 & Rollback",
];

function triggerTextDownload(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function renderPostmortemMarkdown(markdown: string) {
  const lines = markdown.split(/\r?\n/);
  return (
    <div className="max-w-[72ch] space-y-1.5 text-xs leading-relaxed text-slate-200">
      {lines.map((rawLine, idx) => {
        const line = rawLine.trimEnd();
        if (!line.trim()) {
          return <div key={idx} className="h-1" />;
        }
        if (line.startsWith("# ")) {
          return (
            <h4 key={idx} className="font-mono text-xs font-bold text-sky-300">
              {line.slice(2)}
            </h4>
          );
        }
        if (line.startsWith("## ") || line.startsWith("### ")) {
          const text = line.replace(/^#{2,3}\s+/, "");
          return (
            <h5
              key={idx}
              className="pt-1 text-xs font-semibold text-emerald-300"
            >
              {text}
            </h5>
          );
        }
        if (line.startsWith("- ") || line.startsWith("* ")) {
          return (
            <div key={idx} className="flex items-start gap-2 pl-1">
              <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-sky-400" />
              <span className="text-slate-300">{line.slice(2)}</span>
            </div>
          );
        }
        if (/^\d+\.\s+/.test(line)) {
          return (
            <div key={idx} className="pl-2 font-mono text-[11px] text-slate-300">
              {line}
            </div>
          );
        }
        return (
          <p key={idx} className="text-slate-300">
            {line}
          </p>
        );
      })}
    </div>
  );
}

export function HitlProofCardPanel({
  incident,
  isActionPending,
  onApprove,
  onReject,
}: HitlProofCardPanelProps) {
  const [operator, setOperator] = useState("sre-oncall");
  const [rejectReason, setRejectReason] = useState("Operator vetoed via HITL Proof Card");
  const [showDoraDrawer, setShowDoraDrawer] = useState(false);
  const [doraTab, setDoraTab] = useState<"markdown" | "json">("markdown");

  if (!incident) {
    return (
      <section className="flex h-full flex-col rounded-lg border border-[#1E2634] bg-[#10151E] p-4">
        <div className="mb-3 flex items-center gap-2">
          <Lock className="h-4 w-4 text-emerald-400" />
          <h2 className="text-sm font-semibold text-slate-100">
            Operator Approval &amp; Proof Card
          </h2>
        </div>
        <div className="flex flex-1 flex-col items-center justify-center rounded-md border border-dashed border-[#1E2634] bg-[#0D121A] p-8 text-center">
          <ShieldCheck className="mb-2 h-6 w-6 text-emerald-400" />
          <p className="text-sm font-medium text-slate-200">Airlock Standby</p>
          <p className="mt-1 max-w-md text-xs text-slate-400">
            Every CausalProofBundle clears inventory/taint, causal reachability, Power-Grid N-1 capacity, EOP allowlists, and Erlang MaxR/MaxT guards prior to execution.
          </p>
        </div>
      </section>
    );
  }

  const {
    verdict,
    bundle,
    execution_status,
    hold_verification,
    postmortem,
    postmortem_markdown,
    dora_report,
  } = incident;
  const effectiveMarkdown =
    postmortem_markdown ?? (typeof postmortem === "string" ? postmortem : null);
  const rawAuditPayload = dora_report ?? (typeof postmortem === "object" ? postmortem : null);
  const meta = getVerdictMeta(verdict.status);
  const canHitlAct =
    verdict.requires_hitl &&
    verdict.status === "awaiting_hitl" &&
    execution_status !== "executed" &&
    execution_status !== "rejected_by_operator" &&
    execution_status !== "rolled_back" &&
    execution_status !== "blocked";

  const showPrimaryApprove = canHitlAct;
  const showLatchEscalation =
    verdict.status === "rejected_latched" && execution_status === "blocked";
  const latchPct = Math.min(
    100,
    verdict.latch_status.max_r > 0
      ? (verdict.latch_status.occurrences_in_window / verdict.latch_status.max_r) * 100
      : 0
  );

  return (
    <section
      className={`flex h-full flex-col rounded-lg border bg-[#10151E] p-4 ${meta.borderClass}`}
    >
      {/* Header & Verdict Pill */}
      <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
        <div>
          <div className="flex items-center gap-2">
            <ShieldCheck className={`h-4 w-4 ${meta.textClass}`} />
            <h2 className="text-sm font-semibold text-slate-100">
              Operator Approval &amp; Proof Card
            </h2>
          </div>
          <p className="mt-0.5 text-xs text-slate-400">{meta.description}</p>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 font-mono">
          <span className={`rounded border px-2 py-0.5 text-xs font-bold ${meta.badgeClass}`}>
            {meta.label}
          </span>
          <span className="rounded border border-[#1E2634] bg-[#0D121A] px-2 py-0.5 text-[11px] tabular-nums text-emerald-300">
            {verdict.verified_latency_ms.toFixed(2)}ms
          </span>
        </div>
      </div>

      {/* Kernel Verdict Identifiers */}
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-md border border-[#1E2634] bg-[#0D121A] px-3 py-1.5 font-mono text-[11px] text-slate-300">
        <span>verdict: {verdict.verdict_id}</span>
        <span>exec: {execution_status}</span>
        <span>hmac: {shortHash(verdict.ledger_entry_hmac, 8, 6)}</span>
      </div>

      {/* 3-Line Proof Card Rows */}
      <div className="mb-3 divide-y divide-[#1E2634] rounded-md border border-[#1E2634] bg-[#0D121A]">
        {verdict.proof_card_3line.map((line, idx) => (
          <div
            key={`${idx}-${line.slice(0, 12)}`}
            className="flex flex-col gap-1 px-3 py-2 sm:flex-row sm:items-baseline sm:gap-3"
          >
            <span className="w-32 shrink-0 text-xs font-medium text-sky-400">
              {PROOF_LINE_LABELS[idx] ?? `Proof Line ${idx + 1}`}
            </span>
            <span className="font-mono text-xs leading-snug text-slate-100 break-words">
              {line}
            </span>
          </div>
        ))}
      </div>

      {/* N-1 Contingency Math & Erlang Latch Summary */}
      <div className="mb-3 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
        <div className="rounded-md border border-[#1E2634] bg-[#0D121A] p-2.5">
          <div className="mb-2 flex items-center justify-between">
            <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-300">
              <Gauge className="h-3.5 w-3.5 text-sky-400" />
              N-1 Solver (alpha={verdict.n1_result.alpha_derating.toFixed(2)})
            </span>
            <span
              className={`rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold ${
                verdict.n1_result.passed
                  ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                  : "border-red-500/45 bg-red-500/15 text-red-300"
              }`}
            >
              {verdict.n1_result.passed ? "SAFE" : "BLOCKED"}
            </span>
          </div>
          <div className="grid grid-cols-3 gap-1 font-mono text-[11px] tabular-nums">
            <div>
              <div className="text-[11px] font-sans text-slate-400">Headroom</div>
              <div
                className={
                  verdict.n1_result.min_post_action_headroom < 0
                    ? "font-semibold text-red-400"
                    : "text-emerald-300"
                }
              >
                {(verdict.n1_result.min_post_action_headroom * 100).toFixed(1)}%
              </div>
            </div>
            <div>
              <div className="text-[11px] font-sans text-slate-400">Proj Pool</div>
              <div
                className={
                  verdict.n1_result.projected_db_pool_ratio > 1.0
                    ? "font-semibold text-red-400"
                    : "text-slate-200"
                }
              >
                {verdict.n1_result.projected_db_pool_ratio.toFixed(2)}x
              </div>
            </div>
            <div>
              <div className="text-[11px] font-sans text-slate-400">TTL Age</div>
              <div
                className={
                  verdict.n1_result.stale_telemetry ? "text-red-400" : "text-slate-200"
                }
              >
                {verdict.n1_result.telemetry_age_sec.toFixed(2)}s
              </div>
            </div>
          </div>
          <div
            className="mt-1.5 truncate font-mono text-[11px] text-slate-400"
            title={verdict.n1_result.reason}
          >
            {verdict.n1_result.reason}
          </div>
        </div>

        <div className="rounded-md border border-[#1E2634] bg-[#0D121A] p-2.5">
          <div className="mb-2 flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-slate-300">
              Erlang Latch ({verdict.latch_status.max_r} / {verdict.latch_status.window_sec}s)
            </span>
            {verdict.latch_status.tripped ? (
              <span className="rounded border border-red-500/45 bg-red-500/15 px-1.5 py-0.5 font-mono text-[11px] font-bold text-red-300">
                TRIPPED
              </span>
            ) : (
              <span className="rounded border border-[#1E2634] bg-[#161D29] px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-slate-300">
                {verdict.latch_status.occurrences_in_window}/{verdict.latch_status.max_r}
              </span>
            )}
          </div>
          <div className="mb-2 h-2 w-full overflow-hidden rounded-full bg-[#1E2634]">
            <div
              className={`h-full transition-all duration-300 ${
                verdict.latch_status.tripped ? "bg-red-500" : "bg-amber-400"
              }`}
              style={{ width: `${latchPct}%` }}
            />
          </div>
          <div
            className="truncate font-mono text-[11px] text-slate-400"
            title={verdict.latch_status.key}
          >
            key: {verdict.latch_status.key}
          </div>
        </div>
      </div>

      {/* Reasons & Pre-Signed Rollback Token */}
      <div className="mb-3 flex flex-wrap gap-1.5">
        {verdict.reasons.map((reason) => {
          const isPass = reason.includes("passed");
          return (
            <span
              key={reason}
              className={`rounded border px-2 py-0.5 font-mono text-[11px] ${
                isPass
                  ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                  : "border-red-500/35 bg-red-500/10 text-red-300"
              }`}
            >
              {reason}
            </span>
          );
        })}
        <span className="inline-flex items-center gap-1 rounded border border-[#1E2634] bg-[#0D121A] px-2 py-0.5 font-mono text-[11px] text-slate-300">
          <KeyRound className="h-3 w-3 text-amber-400" />
          rollback: {bundle.intent.pre_signed_rollback_token}
        </span>
      </div>

      {/* Primary Action Area: HITL Approve/Veto OR Latch Escalation */}
      {showPrimaryApprove && (
        <div className="mb-3 rounded-md border border-amber-500/45 bg-amber-500/10 p-3">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-amber-300">
              <AlertTriangle className="h-4 w-4" />
              <span>Human Authorization Required</span>
            </div>
            <input
              type="text"
              value={operator}
              onChange={(e) => setOperator(e.target.value)}
              aria-label="Operator identity"
              placeholder="operator id"
              className="h-8 w-36 rounded-md border border-amber-500/40 bg-[#0D121A] px-2.5 font-mono text-xs text-slate-100 placeholder:text-slate-400 focus:border-amber-400 focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={isActionPending}
              onClick={() => onApprove(verdict.verdict_id, operator || "sre-oncall")}
              className="inline-flex h-9 flex-1 items-center justify-center gap-2 rounded-md bg-emerald-500 px-3.5 text-xs font-bold text-[#0B0F15] transition-colors duration-150 hover:bg-emerald-400 disabled:opacity-60"
            >
              {isActionPending ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <ThumbsUp className="h-4 w-4" />
              )}
              <span>Approve &amp; Execute</span>
            </button>

            <button
              type="button"
              disabled={isActionPending}
              onClick={() =>
                onReject(
                  verdict.verdict_id,
                  operator || "sre-oncall",
                  rejectReason || "Operator vetoed"
                )
              }
              className="inline-flex h-9 items-center justify-center gap-1.5 rounded-md border border-red-500/55 bg-red-500/15 px-3.5 text-xs font-semibold text-red-300 transition-colors duration-150 hover:bg-red-500/25 disabled:opacity-60"
            >
              <ThumbsDown className="h-3.5 w-3.5" />
              <span>Reject / Veto</span>
            </button>
          </div>
          <input
            type="text"
            value={rejectReason}
            onChange={(e) => setRejectReason(e.target.value)}
            aria-label="Optional veto reason"
            placeholder="Veto reason (recorded in PoEM ledger)"
            className="mt-2 h-8 w-full rounded-md border border-[#1E2634] bg-[#0D121A] px-2.5 font-mono text-[11px] text-slate-200 placeholder:text-slate-400 focus:border-slate-500 focus:outline-none"
          />
        </div>
      )}

      {showLatchEscalation && (
        <div className="mb-3 rounded-md border border-red-500/45 bg-red-500/10 p-3">
          <div className="mb-1 flex items-center gap-1.5 text-xs font-semibold text-red-300">
            <ShieldAlert className="h-4 w-4" />
            <span>Restart Latch Tripped: Escalated for Defect PR</span>
          </div>
          <p className="text-xs leading-relaxed text-red-200/90">
            TVK halted further restarts on unchanged SHA <code className="font-mono">{bundle.intent.target_git_sha}</code> to prevent crash masking while keeping healthy replicas online.
          </p>
        </div>
      )}

      {!showPrimaryApprove && !showLatchEscalation && !verdict.approved_to_execute && (
        <div className="mb-3 flex items-start gap-2 rounded-md border border-red-500/40 bg-red-500/10 p-3 text-xs text-red-200">
          <ShieldX className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
          <span>
            Execution blocked before cluster actuation ({execution_status}). Target cluster state remained untouched.
          </span>
        </div>
      )}

      {/* Incident Recovery Lifecycle Timeline */}
      <div className="mb-3 grid grid-cols-5 gap-1 rounded-md border border-[#1E2634] bg-[#0D121A] p-2 font-mono text-[10px]">
        {[
          { label: "Detect", ok: true },
          { label: "AI RCA", ok: true },
          {
            label: "TVK Gate",
            ok: verdict.status === "approved_auto" || verdict.status === "awaiting_hitl",
            warn: verdict.status === "awaiting_hitl",
          },
          {
            label: canHitlAct ? "HITL" : "Actuate",
            ok: execution_status === "executed" || execution_status === "verified_approved_auto",
            warn: canHitlAct,
          },
          {
            label: hold_verification ? "Hold OK" : "Closed",
            ok: Boolean(hold_verification?.passed),
            warn:
              !hold_verification &&
              (execution_status === "pending_hitl" || execution_status === "verified_approved_auto"),
          },
        ].map((step) => (
          <div
            key={step.label}
            className={`truncate rounded border px-1.5 py-1 text-center ${
              step.warn
                ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
                : step.ok
                ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                : "border-[#1E2634] bg-[#10151E] text-slate-400"
            }`}
          >
            {step.label}
          </div>
        ))}
      </div>

      {/* Hold-Window Verification Progress & Audit Record */}
      <div className="mt-auto border-t border-[#1E2634] pt-3">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-medium text-slate-300">
            Hold-Window Verification
          </span>

          {hold_verification ? (
            <div className="flex items-center gap-2 font-mono text-[11px]">
              <span
                className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-semibold ${
                  hold_verification.passed
                    ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                    : "border-red-500/45 bg-red-500/10 text-red-300"
                }`}
              >
                {hold_verification.passed ? (
                  <CheckCircle2 className="h-3 w-3" />
                ) : (
                  <RotateCcw className="h-3 w-3" />
                )}
                {hold_verification.status.toUpperCase()}
              </span>
              <span className="tabular-nums text-slate-400">
                {hold_verification.hold_window_sec}s window
              </span>
            </div>
          ) : (
            <span className="text-xs text-amber-300">
              {execution_status === "rejected_by_operator"
                ? "Vetoed before execution"
                : "Awaiting operator authorization"}
            </span>
          )}
        </div>

        {hold_verification ? (
          <div className="space-y-2">
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#1E2634]">
              <div
                className={`h-full transition-all duration-300 ${
                  hold_verification.passed
                    ? "bg-emerald-500"
                    : hold_verification.rollback_triggered
                    ? "bg-red-500"
                    : "bg-amber-400"
                }`}
                style={{ width: "100%" }}
              />
            </div>
            <p className="text-xs text-slate-300">{hold_verification.summary}</p>
            {hold_verification.failure_reasons && hold_verification.failure_reasons.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {hold_verification.failure_reasons.map((fr) => (
                  <span
                    key={fr}
                    className="rounded border border-red-500/35 bg-red-500/10 px-1.5 py-0.5 font-mono text-[11px] text-red-300"
                  >
                    {fr}
                  </span>
                ))}
              </div>
            )}
            {(hold_verification.poll_count !== undefined ||
              (hold_verification.final_metrics &&
                Object.keys(hold_verification.final_metrics).length > 0)) && (
              <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-300">
                {hold_verification.poll_count !== undefined && (
                  <span className="text-slate-400">Polls: {hold_verification.poll_count}</span>
                )}
                {hold_verification.final_metrics &&
                  Object.entries(hold_verification.final_metrics).map(([k, v]) => (
                    <span
                      key={k}
                      className="rounded border border-[#1E2634] bg-[#0D121A] px-1.5 py-0.5 text-slate-300 tabular-nums"
                    >
                      {k}={typeof v === "number" ? Number(v.toFixed(3)) : String(v)}
                    </span>
                  ))}
              </div>
            )}
            {hold_verification.rollback_triggered && (
              <div
                className={`flex items-start gap-1.5 rounded-md border px-2.5 py-1.5 font-mono text-[11px] ${
                  hold_verification.rollback_ok === false
                    ? "border-red-500 bg-red-950/60 text-red-200"
                    : "border-red-500/40 bg-red-500/10 text-red-300"
                }`}
              >
                <RotateCcw className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>
                  {hold_verification.rollback_ok === false
                    ? `CRITICAL: Auto-Rollback FAILED (${bundle.intent.pre_signed_rollback_token})${
                        hold_verification.rollback_message
                          ? `: ${hold_verification.rollback_message}`
                          : ". Manual operator intervention required."
                      }`
                    : `Auto-Rollback Triggered (${
                        hold_verification.rollback_ok === true ? "OK" : "executed"
                      }) via ${bundle.intent.pre_signed_rollback_token}`}
                </span>
              </div>
            )}
            {hold_verification.alternative_strategy && (
              <div className="rounded-md border border-amber-500/35 bg-amber-500/10 px-2.5 py-1.5 text-xs text-amber-200">
                <span className="font-semibold text-amber-300">
                  Fallback strategy:{" "}
                </span>
                <span>{hold_verification.alternative_strategy}</span>
              </div>
            )}
          </div>
        ) : (
          <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#1E2634]">
            <div className="h-full w-1/4 rounded-full bg-amber-500/70" />
          </div>
        )}

        {/* DORA Art. 19 Postmortem & Audit Drawer */}
        {(effectiveMarkdown || rawAuditPayload) && (
          <div className="mt-3 border-t border-[#1E2634] pt-2.5">
            <button
              type="button"
              aria-expanded={showDoraDrawer}
              onClick={() => setShowDoraDrawer((prev) => !prev)}
              className="flex w-full items-center justify-between text-left text-xs font-medium text-sky-300 transition-colors duration-150 hover:text-sky-200"
            >
              <span className="inline-flex items-center gap-1.5">
                <FileText className="h-3.5 w-3.5" />
                EU DORA Art. 19 Postmortem &amp; Audit Record
              </span>
              {showDoraDrawer ? (
                <ChevronUp className="h-3.5 w-3.5" />
              ) : (
                <ChevronDown className="h-3.5 w-3.5" />
              )}
            </button>
            {showDoraDrawer && (
              <div className="mt-2 rounded-md border border-[#1E2634] bg-[#0D121A] p-3">
                {effectiveMarkdown && rawAuditPayload && (
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2 border-b border-[#1E2634] pb-2 text-[11px]">
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => setDoraTab("markdown")}
                        className={`rounded px-2 py-1 font-medium transition-colors duration-150 ${
                          doraTab === "markdown"
                            ? "bg-sky-500/20 text-sky-300"
                            : "text-slate-400 hover:text-slate-200"
                        }`}
                      >
                        Postmortem Report
                      </button>
                      <button
                        type="button"
                        onClick={() => setDoraTab("json")}
                        className={`rounded px-2 py-1 font-medium transition-colors duration-150 ${
                          doraTab === "json"
                            ? "bg-sky-500/20 text-sky-300"
                            : "text-slate-400 hover:text-slate-200"
                        }`}
                      >
                        Raw DORA JSON
                      </button>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() =>
                          triggerTextDownload(
                            `${incident.incident_id}-postmortem.md`,
                            effectiveMarkdown,
                            "text/markdown;charset=utf-8"
                          )
                        }
                        className="inline-flex items-center gap-1 rounded border border-[#1E2634] bg-[#10151E] px-2 py-0.5 font-mono text-[10px] text-slate-300 hover:border-slate-500"
                      >
                        <Download className="h-3 w-3" /> .md
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          triggerTextDownload(
                            `${incident.incident_id}-dora.json`,
                            JSON.stringify(rawAuditPayload, null, 2),
                            "application/json;charset=utf-8"
                          )
                        }
                        className="inline-flex items-center gap-1 rounded border border-[#1E2634] bg-[#10151E] px-2 py-0.5 font-mono text-[10px] text-slate-300 hover:border-slate-500"
                      >
                        <Download className="h-3 w-3" /> .json
                      </button>
                    </div>
                  </div>
                )}
                <div className="max-h-56 overflow-auto">
                  {effectiveMarkdown && (doraTab === "markdown" || !rawAuditPayload) ? (
                    renderPostmortemMarkdown(effectiveMarkdown)
                  ) : (
                    <pre className="font-mono text-[11px] leading-relaxed text-slate-300">
                      {JSON.stringify(rawAuditPayload, null, 2)}
                    </pre>
                  )}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
