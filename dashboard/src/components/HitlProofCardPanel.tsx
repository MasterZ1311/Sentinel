import { useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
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
import {
  formatPct,
  getVerdictMeta,
  safeFixed,
  shortHash,
  triggerTextDownload,
} from "../utils";

interface HitlProofCardPanelProps {
  incident: IncidentRecord | null;
  isActionPending: boolean;
  onApprove: (
    verdictId: string,
    operator: string,
    opts?: { mfaCode?: string; hitlToken?: string }
  ) => void;
  onReject: (verdictId: string, operator: string, reason: string) => void;
  onExportEvidencePack?: (incidentId: string) => void;
}

const OPERATOR_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,63}$/;

function executionBadgeStyle(executionStatus: string): { label: string; cls: string } {
  switch (executionStatus) {
    case "executed":
      return {
        label: "EXECUTED",
        cls: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
      };
    case "shadow_verified":
      return {
        label: "SHADOW AUDIT",
        cls: "border-sky-500/45 bg-sky-500/15 text-sky-300",
      };
    case "verifying_hold":
      return {
        label: "VERIFYING HOLD",
        cls: "border-amber-500/45 bg-amber-500/15 text-amber-300",
      };
    case "pending_hitl":
      return {
        label: "AWAITING HITL",
        cls: "border-amber-500/45 bg-amber-500/15 text-amber-300",
      };
    case "rejected_by_operator":
      return {
        label: "DECLINED BY OPERATOR",
        cls: "border-red-500/45 bg-red-500/15 text-red-300",
      };
    case "rolled_back":
      return {
        label: "ROLLED BACK",
        cls: "border-red-500/45 bg-red-500/15 text-red-300",
      };
    case "execution_failed":
      return {
        label: "EXECUTION FAILED",
        cls: "border-red-500/45 bg-red-500/15 text-red-300",
      };
    case "blocked":
      return {
        label: "BLOCKED BEFORE EXECUTION",
        cls: "border-red-500/45 bg-red-500/15 text-red-300",
      };
    default:
      return {
        label: executionStatus.toUpperCase(),
        cls: "border-[#2A3441] bg-[#0F1B2A] text-slate-300",
      };
  }
}

const PROOF_LINE_LABELS = [
  "Proposed Action",
  "Root Cause Evidence",
  "Capacity & Rollback",
];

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
  onExportEvidencePack,
}: HitlProofCardPanelProps) {
  const [operator, setOperator] = useState("sre-oncall");
  const [rejectReason, setRejectReason] = useState("Operator vetoed via HITL Proof Card");
  const [mfaCode, setMfaCode] = useState("");
  const [hitlToken, setHitlToken] = useState("");
  const [showAuthInputs, setShowAuthInputs] = useState(false);
  const [showDoraDrawer, setShowDoraDrawer] = useState(false);
  const [showTechProof, setShowTechProof] = useState(false);
  const [doraTab, setDoraTab] = useState<"markdown" | "json">("markdown");
  const [copiedField, setCopiedField] = useState<string | null>(null);

  const copyValue = (field: string, value: string) => {
    navigator.clipboard?.writeText(value).catch(() => undefined);
    setCopiedField(field);
    window.setTimeout(() => setCopiedField((cur) => (cur === field ? null : cur)), 1500);
  };

  if (!incident) {
    return (
      <section className="panel-surface flex h-full flex-col p-4">
        <div className="mb-3">
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-[#FF9900]" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-white">
              Safety Review &amp; Approval
            </h2>
          </div>
          <p className="mt-0.5 text-xs text-[#94A3B8]">
            Deterministic proof checks, human approval gates, and post-fix health verification.
          </p>
        </div>
        <div className="flex flex-1 flex-col items-center justify-center rounded-md border border-dashed border-[#2A3441] bg-[#0F1B2A] p-8 text-center">
          <ShieldCheck className="mb-2 h-6 w-6 text-emerald-400" aria-hidden="true" />
          <p className="text-sm font-medium text-slate-200">All Safety Gates Ready</p>
          <p className="mt-1 max-w-md text-xs text-[#94A3B8]">
            When a service issue occurs, Sentinel verifies root cause, cluster capacity, and rollback readiness before any change runs.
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
    execution_status !== "shadow_verified" &&
    execution_status !== "verifying_hold" &&
    execution_status !== "rejected_by_operator" &&
    execution_status !== "rolled_back" &&
    execution_status !== "blocked";

  const showPrimaryApprove = canHitlAct;
  const showLatchEscalation =
    verdict.status === "rejected_latched" && execution_status === "blocked";
  const maxR =
    typeof verdict.latch_status?.max_r === "number" && Number.isFinite(verdict.latch_status.max_r)
      ? verdict.latch_status.max_r
      : 0;
  const occurrences =
    typeof verdict.latch_status?.occurrences_in_window === "number" &&
    Number.isFinite(verdict.latch_status.occurrences_in_window)
      ? verdict.latch_status.occurrences_in_window
      : 0;
  const latchPct = Math.max(0, Math.min(100, maxR > 0 ? (occurrences / maxR) * 100 : 0));

  const trimmedOperator = operator.trim();
  const effectiveOperator = trimmedOperator || "sre-oncall";
  const isOperatorValid =
    trimmedOperator.length === 0 || OPERATOR_ID_RE.test(trimmedOperator);
  const execMeta = executionBadgeStyle(execution_status);

  return (
    <section
      className={`flex h-full flex-col rounded-lg border bg-[#161E2D] p-4 ${meta.borderClass}`}
    >
      {/* Header & Verdict Pill */}
      <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
        <div>
          <div className="flex items-center gap-2">
            <ShieldCheck className={`h-4 w-4 ${meta.textClass}`} aria-hidden="true" />
            <h2 className="text-sm font-semibold text-white">
              Safety Review &amp; Approval
            </h2>
          </div>
          <p className="mt-0.5 text-xs text-[#94A3B8]">{meta.description}</p>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <span
            title={meta.label}
            className={`rounded border px-2 py-0.5 text-xs font-semibold ${meta.badgeClass}`}
          >
            {meta.humanLabel ?? meta.label}
          </span>
          <span className={`rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${execMeta.cls}`}>
            {execMeta.label}
          </span>
          <span className="rounded border border-[#2A3441] bg-[#0F1B2A] px-2 py-0.5 font-mono text-[11px] tabular-nums text-emerald-300">
            {safeFixed(verdict.verified_latency_ms, 2)}ms
          </span>
        </div>
      </div>

      {/* Recommended Intent vs Execution Outcome Contrast */}
      <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2 rounded border border-[#2A3441] bg-[#0F1B2A]/80 px-3 py-1.5 font-mono text-[11px]">
        <span className="text-slate-300">
          Recommended:{" "}
          <span className="font-semibold text-white">{bundle.intent.action_type}</span>
          {" -> "}
          <span className="text-[#7AB8F5]">{bundle.intent.target_id}</span>
          {bundle.intent.target_git_sha ? ` (sha ${bundle.intent.target_git_sha})` : ""}
        </span>
        <span className="text-slate-400">EOP: {bundle.intent.eop_id}</span>
      </div>

      {/* 3-Line Plain-English Action Summary */}
      <div className="inset-surface mb-3 divide-y divide-[#2A3441]">
        {(verdict.proof_card_3line ?? []).map((line, idx) => {
          const text = String(line ?? "");
          return (
            <div
              key={`${idx}-${text.slice(0, 12)}`}
              className="flex flex-col gap-1 px-3 py-2.5 sm:flex-row sm:items-baseline sm:gap-3"
            >
              <span className="w-36 shrink-0 text-xs font-medium text-[#7AB8F5]">
                {PROOF_LINE_LABELS[idx] ?? `Check ${idx + 1}`}
              </span>
              <span className="min-w-0 flex-1 break-words font-mono text-xs leading-snug text-slate-100">
                {text}
              </span>
            </div>
          );
        })}
      </div>

      {/* Primary Action Area: HITL Approve/Decline OR Latch Escalation OR Blocked Banner */}
      {showPrimaryApprove && (
        <div className="mb-3 rounded border border-amber-500/45 bg-amber-500/10 p-3.5">
          <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-amber-300">
              <AlertTriangle className="h-4 w-4" aria-hidden="true" />
              <span>Your Approval Is Required Before Changing Production</span>
            </div>
            <input
              type="text"
              value={operator}
              onChange={(e) => setOperator(e.target.value)}
              aria-label="Operator identity"
              placeholder="Approver name"
              className="h-9 w-36 rounded border border-amber-500/40 bg-[#0F1B2A] px-2.5 font-mono text-xs text-slate-100 placeholder:text-slate-400 focus-visible:border-amber-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#539FE5]"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={isActionPending || !isOperatorValid}
              onClick={() =>
                onApprove(verdict.verdict_id, effectiveOperator, {
                  mfaCode: mfaCode.trim() || undefined,
                  hitlToken: hitlToken.trim() || undefined,
                })
              }
              className="inline-flex min-h-[44px] sm:min-h-[38px] flex-1 items-center justify-center gap-2 rounded bg-[#FF9900] px-4 text-xs font-bold text-[#0F141A] transition-colors duration-150 hover:bg-[#EC7211] disabled:opacity-60"
            >
              {isActionPending ? (
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
              ) : (
                <ThumbsUp className="h-4 w-4" aria-hidden="true" />
              )}
              <span>Approve &amp; Run Fix</span>
            </button>

            <button
              type="button"
              disabled={isActionPending || !isOperatorValid}
              onClick={() =>
                onReject(
                  verdict.verdict_id,
                  effectiveOperator,
                  rejectReason || "Operator declined"
                )
              }
              className="inline-flex min-h-[44px] sm:min-h-[38px] items-center justify-center gap-1.5 rounded border border-red-500/55 bg-red-500/15 px-3.5 text-xs font-semibold text-red-300 transition-colors duration-150 hover:bg-red-500/25 disabled:opacity-60"
            >
              <ThumbsDown className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Decline</span>
            </button>
          </div>
          {!isOperatorValid && (
            <p className="mt-1.5 text-[11px] text-red-300" role="alert">
              Operator ID must be 1-64 chars starting with letter/digit (`a-z`, `0-9`, `.`, `_`, `@`, `-`).
            </p>
          )}
          <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
            <button
              type="button"
              onClick={() => setShowAuthInputs((prev) => !prev)}
              className="text-[11px] font-medium text-amber-300 underline-offset-2 hover:underline"
            >
              {showAuthInputs ? "Hide MFA / HITL Token" : "Production MFA / HITL Token (if required)"}
            </button>
          </div>
          {showAuthInputs && (
            <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
              <input
                type="text"
                inputMode="numeric"
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                aria-label="TOTP MFA code"
                placeholder="6-digit MFA TOTP (X-MFA-Code)"
                className="h-8 w-full rounded border border-[#2A3441] bg-[#0F1B2A] px-2.5 font-mono text-xs text-slate-200 placeholder:text-slate-400 focus-visible:border-[#539FE5] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#539FE5]"
              />
              <input
                type="password"
                value={hitlToken}
                onChange={(e) => setHitlToken(e.target.value)}
                aria-label="Pre-signed HITL HMAC token"
                placeholder="HITL HMAC signature token (prod)"
                className="h-8 w-full rounded border border-[#2A3441] bg-[#0F1B2A] px-2.5 font-mono text-xs text-slate-200 placeholder:text-slate-400 focus-visible:border-[#539FE5] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#539FE5]"
              />
            </div>
          )}
          <input
            type="text"
            value={rejectReason}
            onChange={(e) => setRejectReason(e.target.value)}
            aria-label="Optional decline reason"
            placeholder="Reason for declining (optional, saved in audit log)"
            className="mt-2 h-8 w-full rounded border border-[#2A3441] bg-[#0F1B2A] px-2.5 text-xs text-slate-200 placeholder:text-slate-400 focus-visible:border-[#539FE5] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#539FE5]"
          />
        </div>
      )}

      {showLatchEscalation && (
        <div className="mb-3 rounded border border-red-500/45 bg-red-500/10 p-3">
          <div className="mb-1 flex items-center gap-1.5 text-xs font-semibold text-red-300">
            <ShieldAlert className="h-4 w-4" aria-hidden="true" />
            <span>Auto-Fix Paused: Repeated Failure Lockout</span>
          </div>
          <p className="text-xs leading-relaxed text-red-200/90">
            Sentinel halted repeat restarts on code version <code className="font-mono">{bundle.intent.target_git_sha}</code> to prevent crash-loop masking. Human investigation or code rollback is needed.
          </p>
        </div>
      )}

      {!showPrimaryApprove && !showLatchEscalation && !verdict.approved_to_execute && (
        <div className="mb-3 flex items-start gap-2 rounded border border-red-500/40 bg-red-500/10 p-3 text-xs text-red-200">
          <ShieldX className="mt-0.5 h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
          <span>
            Blocked safely before making any cluster change ({execution_status}). Live services remain untouched.
          </span>
        </div>
      )}

      {/* Incident Recovery Lifecycle Timeline */}
      <div className="inset-surface mb-3 grid grid-cols-2 gap-1.5 p-2 text-[11px] sm:grid-cols-3 xl:grid-cols-5">
        {[
          { label: "1. Detected", ok: true },
          { label: "2. Diagnosed", ok: true },
          {
            label: "3. Verified",
            ok: verdict.status === "approved_auto" || verdict.status === "awaiting_hitl",
            warn: verdict.status === "awaiting_hitl",
          },
          {
            label: canHitlAct ? "4. Approval" : "4. Action",
            ok:
              execution_status === "executed" ||
              execution_status === "verified_approved_auto" ||
              execution_status === "verifying_hold",
            warn: canHitlAct,
          },
          {
            label: hold_verification
              ? hold_verification.passed
                ? "5. Healthy"
                : "5. Rolled Back"
              : execution_status === "verifying_hold"
              ? "5. Verifying"
              : "5. Verify",
            ok: Boolean(hold_verification?.passed),
            warn:
              !hold_verification &&
              (execution_status === "pending_hitl" ||
                execution_status === "verified_approved_auto" ||
                execution_status === "verifying_hold"),
          },
        ].map((step) => (
          <div
            key={step.label}
            className={`truncate rounded border px-1.5 py-1 text-center font-medium ${
              step.warn
                ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
                : step.ok
                ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                : "border-[#2A3441] bg-[#161E2D] text-slate-400"
            }`}
          >
            {step.label}
          </div>
        ))}
      </div>

      {/* Progressive Disclosure: Technical Safety Math, Identifiers & Latch */}
      <div className="mb-3">
        <button
          type="button"
          aria-expanded={showTechProof}
          onClick={() => setShowTechProof((prev) => !prev)}
          className="inline-flex min-h-[36px] items-center gap-1.5 rounded border border-[#2A3441] bg-[#0F1B2A] px-2.5 py-1 text-xs font-medium text-slate-200 transition-colors hover:border-[#414D5C] hover:text-white"
        >
          <span>
            {showTechProof ? "Hide" : "Show"} Technical Proof &amp; Capacity Math
          </span>
          {showTechProof ? (
            <ChevronUp className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
          ) : (
            <ChevronDown className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
          )}
        </button>

        {showTechProof && (
          <div className="inset-surface mt-2.5 space-y-2.5 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-slate-300">
              <button
                type="button"
                onClick={() => copyValue("verdict", verdict.verdict_id)}
                title="Copy Verdict ID"
                className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 hover:bg-[#161E2D] hover:text-white"
              >
                <span>verdict: {verdict.verdict_id}</span>
                {copiedField === "verdict" ? (
                  <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" />
                ) : (
                  <Copy className="h-3 w-3 text-slate-400" aria-hidden="true" />
                )}
              </button>
              <span>exec: {execution_status}</span>
              <button
                type="button"
                onClick={() => copyValue("hmac", verdict.ledger_entry_hmac)}
                title="Copy full PoEM HMAC"
                className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 hover:bg-[#161E2D] hover:text-white"
              >
                <span>hmac: {shortHash(verdict.ledger_entry_hmac, 8, 6)}</span>
                {copiedField === "hmac" ? (
                  <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" />
                ) : (
                  <Copy className="h-3 w-3 text-slate-400" aria-hidden="true" />
                )}
              </button>
            </div>

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <div className="rounded border border-[#2A3441] bg-[#161E2D] p-2.5">
                <div className="mb-2 flex items-center justify-between">
                  <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-200">
                    <Gauge className="h-3.5 w-3.5 text-[#7AB8F5]" aria-hidden="true" />
                    N-1 Solver (alpha={safeFixed(verdict.n1_result?.alpha_derating, 2, "0.75")})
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
                    <div className="font-sans text-[11px] text-slate-400">Headroom</div>
                    <div
                      className={
                        verdict.n1_result.min_post_action_headroom < 0
                          ? "font-semibold text-red-400"
                          : "text-emerald-300"
                      }
                    >
                      {formatPct(verdict.n1_result?.min_post_action_headroom, 1)}
                    </div>
                  </div>
                  <div>
                    <div className="font-sans text-[11px] text-slate-400">Proj Pool</div>
                    <div
                      className={
                        verdict.n1_result.projected_db_pool_ratio > 1.0
                          ? "font-semibold text-red-400"
                          : "text-slate-200"
                      }
                    >
                      {safeFixed(verdict.n1_result?.projected_db_pool_ratio, 2)}x
                    </div>
                  </div>
                  <div>
                    <div className="font-sans text-[11px] text-slate-400">TTL Age</div>
                    <div className={verdict.n1_result.stale_telemetry ? "text-red-400" : "text-slate-200"}>
                      {safeFixed(verdict.n1_result?.telemetry_age_sec, 2)}s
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

              <div className="rounded border border-[#2A3441] bg-[#161E2D] p-2.5">
                <div className="mb-2 flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-slate-200">
                    Loop Lockout ({verdict.latch_status.max_r} / {verdict.latch_status.window_sec}s)
                  </span>
                  {verdict.latch_status.tripped ? (
                    <span className="rounded border border-red-500/45 bg-red-500/15 px-1.5 py-0.5 font-mono text-[11px] font-bold text-red-300">
                      LOCKED
                    </span>
                  ) : (
                    <span className="rounded border border-[#2A3441] bg-[#0F1B2A] px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-slate-300">
                      {verdict.latch_status.occurrences_in_window}/{verdict.latch_status.max_r}
                    </span>
                  )}
                </div>
                <div className="mb-2 h-2 w-full overflow-hidden rounded-full bg-[#0F1B2A]">
                  <div
                    className={`h-full transition-[width] duration-300 ${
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

            <div className="flex flex-wrap gap-1.5">
              {(verdict.reasons ?? []).map((reason, idx) => {
                const text = String(reason ?? "");
                const isPass = text.includes("passed");
                return (
                  <span
                    key={`${text}-${idx}`}
                    className={`rounded border px-2 py-0.5 font-mono text-[11px] ${
                      isPass
                        ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                        : "border-red-500/35 bg-red-500/10 text-red-300"
                    }`}
                  >
                    {text}
                  </span>
                );
              })}
              <span className="inline-flex items-center gap-1 rounded border border-[#2A3441] bg-[#161E2D] px-2 py-0.5 font-mono text-[11px] text-slate-300">
                <KeyRound className="h-3 w-3 text-amber-400" aria-hidden="true" />
                rollback: {bundle.intent.pre_signed_rollback_token}
              </span>
            </div>
          </div>
        )}
      </div>

      {/* Hold-Window Verification Progress & Audit Record */}
      <div className="mt-auto border-t border-[#2A3441] pt-3">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-medium text-slate-200">
            Post-Fix Health Verification
          </span>

          {hold_verification ? (
            <div className="flex items-center gap-2 font-mono text-[11px]">
              <span
                className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-semibold ${
                  execution_status === "shadow_verified"
                    ? "border-sky-500/45 bg-sky-500/15 text-sky-300"
                    : hold_verification.passed
                    ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                    : "border-red-500/45 bg-red-500/10 text-red-300"
                }`}
              >
                {hold_verification.passed ? (
                  <CheckCircle2 className="h-3 w-3" />
                ) : (
                  <RotateCcw className="h-3 w-3" />
                )}
                {execution_status === "shadow_verified"
                  ? "SHADOW AUDIT (NO MUTATION)"
                  : execution_status === "blocked"
                  ? "BLOCKED BEFORE EXECUTION"
                  : hold_verification.status.toUpperCase()}
              </span>
              <span className="tabular-nums text-slate-400">
                {hold_verification.hold_window_sec}s window
              </span>
            </div>
          ) : (
            <span
              className={`text-xs ${
                execution_status === "shadow_verified"
                  ? "text-sky-300"
                  : execution_status === "blocked" ||
                    execution_status === "rejected_by_operator" ||
                    execution_status === "execution_failed" ||
                    execution_status === "rolled_back" ||
                    verdict.status !== "awaiting_hitl"
                  ? "text-red-300"
                  : "text-amber-300"
              }`}
            >
              {execution_status === "rejected_by_operator"
                ? "Declined before execution"
                : execution_status === "shadow_verified"
                ? "Shadow Audit: verified safe without mutating cluster"
                : execution_status === "execution_failed"
                ? "Remediation failed prior to recovery hold"
                : execution_status === "rolled_back"
                ? "Rolled back safely before stabilization"
                : execution_status === "blocked"
                ? "Blocked safely before execution"
                : execution_status === "verifying_hold"
                ? "Running async health verification..."
                : verdict.status === "approved_auto"
                ? "Health verification pending"
                : verdict.status !== "awaiting_hitl"
                ? "Blocked safely before execution"
                : "Waiting for your approval"}
            </span>
          )}
        </div>

        {hold_verification ? (
          <div className="space-y-2">
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#0F1B2A]">
              <div
                className={`h-full transition-[width] duration-300 ${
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
                Object.keys(hold_verification.final_metrics).length > 0) ||
              (hold_verification.downstream_checks &&
                Object.keys(hold_verification.downstream_checks).length > 0)) && (
              <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-300">
                {hold_verification.poll_count !== undefined && (
                  <span className="text-slate-400">Checks: {hold_verification.poll_count}</span>
                )}
                {hold_verification.final_metrics &&
                  Object.entries(hold_verification.final_metrics).map(([k, v]) => (
                    <span
                      key={k}
                      className="rounded border border-[#2A3441] bg-[#0F1B2A] px-1.5 py-0.5 text-slate-300 tabular-nums"
                    >
                      {k}={typeof v === "number" ? safeFixed(v, 3, "0") : String(v)}
                    </span>
                  ))}
                {hold_verification.downstream_checks &&
                  Object.entries(hold_verification.downstream_checks).map(([k, v]) => (
                    <span
                      key={`ds-${k}`}
                      className="rounded border border-sky-500/30 bg-sky-500/10 px-1.5 py-0.5 text-sky-200 tabular-nums"
                    >
                      downstream {k}={typeof v === "number" ? safeFixed(v, 3, "0") : String(v)}
                    </span>
                  ))}
              </div>
            )}
            {hold_verification.rollback_triggered && (
              <div
                className={`flex items-start gap-1.5 rounded border px-2.5 py-1.5 text-xs ${
                  hold_verification.rollback_ok === false
                    ? "border-red-500 bg-red-950/60 text-red-200"
                    : "border-red-500/40 bg-red-500/10 text-red-300"
                }`}
              >
                <RotateCcw className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>
                  {hold_verification.rollback_ok === false
                    ? `CRITICAL: Auto-Rollback failed (${bundle.intent.pre_signed_rollback_token})${
                        hold_verification.rollback_message
                          ? `: ${hold_verification.rollback_message}`
                          : ". Manual operator action needed."
                      }`
                    : `Auto-Rollback triggered safely (${
                        hold_verification.rollback_ok === true ? "verified" : "executed"
                      })`}
                </span>
              </div>
            )}
            {hold_verification.alternative_strategy && (
              <div className="rounded border border-amber-500/35 bg-amber-500/10 px-2.5 py-1.5 text-xs text-amber-200">
                <span className="font-semibold text-amber-300">
                  Suggested next step:{" "}
                </span>
                <span>{hold_verification.alternative_strategy}</span>
              </div>
            )}
          </div>
        ) : execution_status === "verifying_hold" ||
          (verdict.status === "approved_auto" &&
            execution_status !== "blocked" &&
            execution_status !== "rejected_by_operator" &&
            execution_status !== "execution_failed" &&
            execution_status !== "rolled_back" &&
            execution_status !== "shadow_verified") ? (
          <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#0F1B2A]">
            <div className="h-full w-1/4 rounded-full bg-amber-500/70" />
          </div>
        ) : (
          <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#0F1B2A]" />
        )}

        {/* Incident Audit Report & Export Drawer */}
        {(effectiveMarkdown || rawAuditPayload) && (
          <div className="mt-3 border-t border-[#2A3441] pt-2.5">
            <button
              type="button"
              aria-expanded={showDoraDrawer}
              onClick={() => setShowDoraDrawer((prev) => !prev)}
              className="flex min-h-[36px] w-full items-center justify-between text-left text-xs font-medium text-[#7AB8F5] transition-colors duration-150 hover:text-sky-200"
            >
              <span className="inline-flex items-center gap-1.5">
                <FileText className="h-3.5 w-3.5" aria-hidden="true" />
                Incident Audit Report (DORA Art. 19)
              </span>
              {showDoraDrawer ? (
                <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
              ) : (
                <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
              )}
            </button>
            {showDoraDrawer && (
              <div className="mt-2 rounded border border-[#2A3441] bg-[#0F1B2A] p-3">
                {effectiveMarkdown && rawAuditPayload && (
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2 border-b border-[#2A3441] pb-2 text-[11px]">
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => setDoraTab("markdown")}
                        className={`rounded px-2 py-1 font-medium transition-colors duration-150 ${
                          doraTab === "markdown"
                            ? "bg-[#539FE5]/20 text-[#7AB8F5]"
                            : "text-slate-400 hover:text-slate-200"
                        }`}
                      >
                        Readable Report
                      </button>
                      <button
                        type="button"
                        onClick={() => setDoraTab("json")}
                        className={`rounded px-2 py-1 font-medium transition-colors duration-150 ${
                          doraTab === "json"
                            ? "bg-[#539FE5]/20 text-[#7AB8F5]"
                            : "text-slate-400 hover:text-slate-200"
                        }`}
                      >
                        JSON Export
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
                        className="inline-flex items-center gap-1 rounded border border-[#2A3441] bg-[#161E2D] px-2 py-0.5 font-mono text-[11px] text-slate-300 hover:border-[#414D5C]"
                      >
                        <Download className="h-3 w-3" aria-hidden="true" /> .md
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
                        className="inline-flex items-center gap-1 rounded border border-[#2A3441] bg-[#161E2D] px-2 py-0.5 font-mono text-[11px] text-slate-300 hover:border-[#414D5C]"
                      >
                        <Download className="h-3 w-3" aria-hidden="true" /> .json
                      </button>
                      {onExportEvidencePack && (
                        <button
                          type="button"
                          onClick={() => onExportEvidencePack(incident.incident_id)}
                          title="Download full self-contained forensic evidence bundle (Proof + PoEM chain + DORA)"
                          className="inline-flex items-center gap-1 rounded border border-[#539FE5]/45 bg-[#539FE5]/15 px-2 py-0.5 font-mono text-[11px] text-[#7AB8F5] hover:bg-[#539FE5]/25"
                        >
                          <Download className="h-3 w-3" aria-hidden="true" /> Evidence Pack
                        </button>
                      )}
                    </div>
                  </div>
                )}
                <div className="max-h-56 overflow-auto overscroll-contain">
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
