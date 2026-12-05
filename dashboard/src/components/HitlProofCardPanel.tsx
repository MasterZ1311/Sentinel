import { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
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
  "01 DIFF / ACTION",
  "02 CAUSAL & EVAL",
  "03 N-1 & ROLLBACK",
];

function renderPostmortemMarkdown(markdown: string) {
  const lines = markdown.split(/\r?\n/);
  return (
    <div className="space-y-1.5 text-[11px] leading-relaxed text-slate-200">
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
              className="pt-1 font-mono text-[11px] font-semibold uppercase tracking-wide text-emerald-300"
            >
              {text}
            </h5>
          );
        }
        if (line.startsWith("- ") || line.startsWith("* ")) {
          return (
            <div key={idx} className="flex items-start gap-1.5 pl-1">
              <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-sky-400" />
              <span className="text-slate-300">{line.slice(2)}</span>
            </div>
          );
        }
        if (/^\d+\.\s+/.test(line)) {
          return (
            <div key={idx} className="pl-2 font-mono text-[10.5px] text-slate-300">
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
  const [rejectReason, setRejectReason] = useState("Operator vetoed via 3-Line HITL Proof Card");
  const [showDoraDrawer, setShowDoraDrawer] = useState(false);
  const [doraTab, setDoraTab] = useState<"markdown" | "json">("markdown");

  if (!incident) {
    return (
      <section className="flex h-full flex-col rounded-xl border border-slate-800 bg-[#111827] p-4 shadow-lg shadow-black/25">
        <div className="mb-3 flex items-center gap-2">
          <Lock className="h-4 w-4 text-emerald-400" />
          <h2 className="text-sm font-semibold text-slate-100">
            3-Line HITL Proof Card &amp; Hold-Window Guard (§3.4–3.5)
          </h2>
        </div>
        <div className="flex flex-1 flex-col items-center justify-center rounded-lg border border-dashed border-slate-800 bg-[#090D16]/60 p-8 text-center">
          <ShieldCheck className="mb-2 h-7 w-7 text-emerald-400/80" />
          <p className="text-sm font-medium text-slate-200">
            Zero-LLM TVK Airlock on Standby
          </p>
          <p className="mt-1 max-w-md text-xs text-slate-400">
            Every GenAI CausalProofBundle must clear Taint/Inventory, Causal Reachability, Power-Grid N-1, Symptom EOP, and Erlang MaxR/MaxT checks before actuation.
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
      className={`flex h-full flex-col rounded-xl border bg-[#111827] p-4 shadow-lg shadow-black/25 ${meta.borderClass}`}
    >
      {/* Header & TVK Verdict Badge */}
      <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
        <div>
          <div className="flex items-center gap-2">
            <ShieldCheck className={`h-4 w-4 ${meta.textClass}`} />
            <h2 className="text-sm font-semibold text-slate-100">
              3-Line HITL Proof Card (§3.4, FM-C5-6)
            </h2>
          </div>
          <p className="mt-0.5 text-[11px] text-slate-400">{meta.description}</p>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 font-mono">
          <span className={`rounded-md border px-2 py-0.5 text-xs font-bold ${meta.badgeClass}`}>
            {meta.label}
          </span>
          <span className="rounded-md border border-slate-700 bg-[#090D16] px-2 py-0.5 text-[11px] tabular-nums text-emerald-300">
            {verdict.verified_latency_ms.toFixed(2)}ms
          </span>
        </div>
      </div>

      {/* Metadata Strip */}
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#090D16] px-3 py-1.5 font-mono text-[11px] text-slate-300">
        <span>verdict: {verdict.verdict_id}</span>
        <span>exec: {execution_status}</span>
        <span>hmac: {shortHash(verdict.ledger_entry_hmac, 8, 6)}</span>
      </div>

      {/* THE 3-LINE PROOF CARD */}
      <div className="mb-3 space-y-2 rounded-lg border border-slate-700/90 bg-[#090D16] p-3">
        {verdict.proof_card_3line.map((line, idx) => (
          <div
            key={`${idx}-${line.slice(0, 12)}`}
            className="flex flex-col gap-1 rounded-md border border-slate-800 bg-[#111827] px-3 py-2 sm:flex-row sm:items-baseline sm:gap-3"
          >
            <span className="w-32 shrink-0 font-mono text-[10px] font-bold tracking-wider text-sky-400">
              {PROOF_LINE_LABELS[idx] ?? `0${idx + 1} PROOF`}
            </span>
            <span className="font-mono text-xs leading-snug text-slate-100 break-words">
              {line}
            </span>
          </div>
        ))}
      </div>

      {/* N-1 Math & Erlang Latch Strip */}
      <div className="mb-3 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
        {/* N-1 Contingency Math */}
        <div className="rounded-lg border border-slate-800 bg-[#090D16] p-2.5">
          <div className="mb-1.5 flex items-center justify-between">
            <span className="inline-flex items-center gap-1 font-mono text-[10px] uppercase tracking-wider text-slate-400">
              <Gauge className="h-3.5 w-3.5 text-sky-400" />
              N-1 Solver (α={verdict.n1_result.alpha_derating.toFixed(2)})
            </span>
            <span
              className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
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
              <div className="text-[10px] text-slate-500">Headroom</div>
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
              <div className="text-[10px] text-slate-500">Proj DB Pool</div>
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
              <div className="text-[10px] text-slate-500">TTL Age</div>
              <div
                className={
                  verdict.n1_result.stale_telemetry ? "text-red-400" : "text-slate-200"
                }
              >
                {verdict.n1_result.telemetry_age_sec.toFixed(2)}s
              </div>
            </div>
          </div>
          <div className="mt-1.5 truncate font-mono text-[10px] text-slate-400" title={verdict.n1_result.reason}>
            {verdict.n1_result.reason}
          </div>
        </div>

        {/* Erlang MaxR / MaxT Anti-Masking Latch */}
        <div className="rounded-lg border border-slate-800 bg-[#090D16] p-2.5">
          <div className="mb-1.5 flex items-center justify-between">
            <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
              Erlang Latch (MaxR={verdict.latch_status.max_r}/{verdict.latch_status.window_sec}s)
            </span>
            {verdict.latch_status.tripped ? (
              <span className="rounded border border-red-500/45 bg-red-500/15 px-1.5 py-0.5 font-mono text-[10px] font-bold text-red-300">
                TRIPPED · DEFECT PR
              </span>
            ) : (
              <span className="rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-slate-300">
                {verdict.latch_status.occurrences_in_window}/{verdict.latch_status.max_r}
              </span>
            )}
          </div>
          <div className="mb-1.5 h-2 w-full overflow-hidden rounded-full bg-slate-800">
            <div
              className={`h-full transition-all duration-300 ${
                verdict.latch_status.tripped ? "bg-red-500" : "bg-amber-400"
              }`}
              style={{ width: `${latchPct}%` }}
            />
          </div>
          <div className="truncate font-mono text-[10px] text-slate-400" title={verdict.latch_status.key}>
            key: {verdict.latch_status.key}
          </div>
        </div>
      </div>

      {/* Reasons Chips */}
      <div className="mb-3 flex flex-wrap gap-1.5">
        {verdict.reasons.map((reason) => {
          const isPass = reason.includes("passed");
          return (
            <span
              key={reason}
              className={`rounded border px-2 py-0.5 font-mono text-[10px] ${
                isPass
                  ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                  : "border-red-500/35 bg-red-500/10 text-red-300"
              }`}
            >
              {reason}
            </span>
          );
        })}
        <span className="inline-flex items-center gap-1 rounded border border-slate-700 bg-[#090D16] px-2 py-0.5 font-mono text-[10px] text-slate-300">
          <KeyRound className="h-3 w-3 text-amber-400" />
          rollback: {bundle.intent.pre_signed_rollback_token}
        </span>
      </div>

      {/* 1-Click HITL Approval / Veto Actions OR Airlock Blocked Banner */}
      {showPrimaryApprove && (
        <div className="mb-3 rounded-lg border border-amber-500/45 bg-amber-500/10 p-3">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-amber-300">
              <AlertTriangle className="h-4 w-4" />
              <span>Human-in-the-Loop Authorization Required</span>
            </div>
            <input
              type="text"
              value={operator}
              onChange={(e) => setOperator(e.target.value)}
              aria-label="Operator identity"
              placeholder="operator id"
              className="w-36 rounded border border-amber-500/40 bg-[#090D16] px-2 py-1 font-mono text-xs text-slate-100 focus:border-amber-400 focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={isActionPending}
              onClick={() => onApprove(verdict.verdict_id, operator || "sre-oncall")}
              className="inline-flex flex-1 items-center justify-center gap-2 rounded-lg bg-emerald-500 px-3.5 py-2 text-xs font-bold text-[#090D16] shadow transition hover:bg-emerald-400 disabled:opacity-60"
            >
              {isActionPending ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <ThumbsUp className="h-4 w-4" />
              )}
              <span>1-Click Approve &amp; Execute</span>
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
              className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-red-500/55 bg-red-500/15 px-3.5 py-2 text-xs font-semibold text-red-300 transition hover:bg-red-500/25 disabled:opacity-60"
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
            placeholder="Veto reason (for PoEM ledger)"
            className="mt-2 w-full rounded border border-slate-700 bg-[#090D16] px-2.5 py-1 font-mono text-[11px] text-slate-300 placeholder:text-slate-500 focus:border-slate-500 focus:outline-none"
          />
        </div>
      )}

      {showLatchEscalation && (
        <div className="mb-3 rounded-lg border border-red-500/40 bg-red-500/10 p-3">
          <div className="mb-2 flex items-center justify-between gap-2 text-xs font-semibold text-red-300">
            <span className="inline-flex items-center gap-1.5">
              <ShieldAlert className="h-4 w-4" />
              Erlang Latch Halted Loop — Escalated for Defect PR
            </span>
          </div>
          <button
            type="button"
            disabled={isActionPending}
            onClick={() =>
              onReject(
                verdict.verdict_id,
                operator || "sre-oncall",
                "Confirmed TVK latch block & escalated defect PR"
              )
            }
            className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-red-500/55 bg-red-500/20 px-3 py-1.5 text-xs font-semibold text-red-200 transition hover:bg-red-500/30 disabled:opacity-60"
          >
            <ThumbsDown className="h-3.5 w-3.5" />
            <span>Confirm Block &amp; Escalate Defect PR</span>
          </button>
        </div>
      )}

      {verdict.status === "rejected_taint" ||
      verdict.status === "rejected_n1" ||
      verdict.status === "rejected_causal" ||
      verdict.status === "rejected_dry_run" ? (
        <div className="mb-3 flex items-center gap-2 rounded-lg border border-red-500/45 bg-red-500/10 px-3 py-2 text-xs text-red-200">
          <ShieldX className="h-4 w-4 shrink-0 text-red-400" />
          <span>
            <strong>Zero-LLM Airlock Enforced:</strong> Actuation credentials physically withheld; no unsafe state mutation reached infrastructure.
          </span>
        </div>
      ) : null}

      {/* 30s Hold-Window Recovery Verification (§3.5) */}
      <div className="mt-auto rounded-lg border border-slate-800 bg-[#090D16] p-3">
        <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
          <span className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
            Hold-Window Recovery Verification (§3.5)
          </span>
          {hold_verification ? (
            <span
              className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                hold_verification.passed
                  ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                  : hold_verification.rollback_triggered
                  ? "border-red-500/45 bg-red-500/15 text-red-300"
                  : "border-amber-500/40 bg-amber-500/10 text-amber-300"
              }`}
            >
              {hold_verification.passed ? (
                <CheckCircle2 className="h-3 w-3" />
              ) : (
                <RotateCcw className="h-3 w-3" />
              )}
              {hold_verification.status} ({hold_verification.hold_window_sec}s)
            </span>
          ) : (
            <span className="font-mono text-[10px] text-slate-500">
              {execution_status === "rejected_by_operator"
                ? "Vetoed before execution"
                : "Awaiting execution approval"}
            </span>
          )}
        </div>

        {hold_verification ? (
          <div className="space-y-2">
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
              <div
                className={`h-full transition-all duration-500 ${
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
              <div className="flex flex-wrap gap-1">
                {hold_verification.failure_reasons.map((fr) => (
                  <span
                    key={fr}
                    className="rounded border border-red-500/35 bg-red-500/10 px-1.5 py-0.5 font-mono text-[10px] text-red-300"
                  >
                    {fr}
                  </span>
                ))}
              </div>
            )}
            {(hold_verification.poll_count !== undefined ||
              (hold_verification.final_metrics &&
                Object.keys(hold_verification.final_metrics).length > 0)) && (
              <div className="flex flex-wrap items-center gap-2 font-mono text-[10px] text-slate-400">
                {hold_verification.poll_count !== undefined && (
                  <span>Polls: {hold_verification.poll_count}</span>
                )}
                {hold_verification.final_metrics &&
                  Object.entries(hold_verification.final_metrics).map(([k, v]) => (
                    <span
                      key={k}
                      className="rounded border border-slate-700 bg-slate-900/70 px-1.5 py-0.5 text-slate-300"
                    >
                      {k}={typeof v === "number" ? Number(v.toFixed(3)) : String(v)}
                    </span>
                  ))}
              </div>
            )}
            {hold_verification.rollback_triggered && (
              <div
                className={`flex items-start gap-1.5 rounded border px-2.5 py-1.5 font-mono text-[11px] ${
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
                          ? ` — ${hold_verification.rollback_message}`
                          : " — Manual operator intervention required!"
                      }`
                    : `Auto-Rollback Triggered (${
                        hold_verification.rollback_ok === true ? "OK" : "executed"
                      }) via ${bundle.intent.pre_signed_rollback_token}`}
                </span>
              </div>
            )}
            {hold_verification.alternative_strategy && (
              <div className="rounded border border-amber-500/35 bg-amber-500/10 px-2.5 py-1.5 text-xs text-amber-200">
                <span className="font-mono text-[10px] font-bold uppercase text-amber-400">
                  Alternative Strategy Fallback:{" "}
                </span>
                <span>{hold_verification.alternative_strategy}</span>
              </div>
            )}
          </div>
        ) : (
          <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
            <div className="h-full w-1/4 animate-pulse rounded-full bg-amber-500/60" />
          </div>
        )}

        {/* Optional DORA Art. 19 / Postmortem Drawer */}
        {(effectiveMarkdown || rawAuditPayload) && (
          <div className="mt-2.5 border-t border-slate-800 pt-2">
            <button
              type="button"
              onClick={() => setShowDoraDrawer((prev) => !prev)}
              className="flex w-full items-center justify-between text-left font-mono text-[11px] text-sky-300 hover:text-sky-200"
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
              <div className="mt-2 rounded border border-slate-800 bg-[#111827] p-2.5">
                {effectiveMarkdown && rawAuditPayload && (
                  <div className="mb-2 flex items-center gap-1.5 border-b border-slate-800 pb-1.5 font-mono text-[10px]">
                    <button
                      type="button"
                      onClick={() => setDoraTab("markdown")}
                      className={`rounded px-2 py-0.5 ${
                        doraTab === "markdown"
                          ? "bg-sky-500/20 text-sky-300"
                          : "text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      Postmortem Markdown
                    </button>
                    <button
                      type="button"
                      onClick={() => setDoraTab("json")}
                      className={`rounded px-2 py-0.5 ${
                        doraTab === "json"
                          ? "bg-sky-500/20 text-sky-300"
                          : "text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      Raw DORA JSON
                    </button>
                  </div>
                )}
                <div className="max-h-56 overflow-auto">
                  {effectiveMarkdown && (doraTab === "markdown" || !rawAuditPayload) ? (
                    renderPostmortemMarkdown(effectiveMarkdown)
                  ) : (
                    <pre className="font-mono text-[10px] leading-relaxed text-slate-300">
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
