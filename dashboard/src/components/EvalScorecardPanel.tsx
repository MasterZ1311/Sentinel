import { useState } from "react";
import { Award, CheckCircle2, FileCheck2, XCircle } from "lucide-react";
import type { EvalSummary, IncidentRecord, SymptomEOP } from "../types";
import { formatPct } from "../utils";

interface EvalScorecardPanelProps {
  evalSummary: EvalSummary;
  selectedIncident: IncidentRecord | null;
  eops: SymptomEOP[];
}

interface MetricRow {
  label: string;
  weight: string;
  value: number;
  incidentPass?: boolean;
}

export function EvalScorecardPanel({
  evalSummary,
  selectedIncident,
  eops,
}: EvalScorecardPanelProps) {
  const [showFormula, setShowFormula] = useState(false);
  const [showAllowlist, setShowAllowlist] = useState(false);
  const card = selectedIncident?.verdict.eval_scorecard;

  const metrics: MetricRow[] = [
    {
      label: "Root Cause Confirmed",
      weight: "30%",
      value: evalSummary.causal_valid_rate,
      incidentPass: card?.causal_path_valid,
    },
    {
      label: "Evidence Verified",
      weight: "20%",
      value: evalSummary.avg_grounding_score,
      incidentPass: card ? card.citation_grounding_score >= 1.0 : undefined,
    },
    {
      label: "Trusted Inputs Only",
      weight: "25%",
      value: evalSummary.taint_pass_rate,
      incidentPass: card?.taint_integrity_pass,
    },
    {
      label: "Safe Capacity Headroom",
      weight: "25%",
      value: evalSummary.n1_pass_rate,
      incidentPass: card?.n1_safety_pass,
    },
  ];

  return (
    <section className="panel-surface flex h-full flex-col p-4">
      <div className="mb-3 flex items-start justify-between gap-2">
        <div>
          <div className="flex items-center gap-2">
            <Award className="h-4 w-4 text-[#FF9900]" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-white">
              Safety Gate Score
            </h2>
          </div>
          <p className="mt-0.5 text-xs text-[#94A3B8]">
            Automated verification pass rates across deterministic checks.
          </p>
        </div>
        <span className="shrink-0 rounded border border-[#2A3441] bg-[#0F1B2A] px-2 py-0.5 font-mono text-[11px] tabular-nums text-[#D1D5DB]">
          {evalSummary.total_evaluated} checked
        </span>
      </div>

      {/* Aggregate Score Band + Collapsible Weight Equation */}
      <div className="inset-surface mb-4 px-3.5 py-2.5">
        <div className="flex items-center justify-between gap-3">
          <div className="min-w-0">
            <div className="text-xs font-medium text-slate-200">
              Overall Verification Score
            </div>
            <button
              type="button"
              aria-expanded={showFormula}
              onClick={() => setShowFormula((prev) => !prev)}
              className="mt-0.5 text-[11px] text-[#7AB8F5] hover:underline"
            >
              {showFormula ? "Hide scoring formula" : "Show scoring formula"}
            </button>
          </div>
          <div className="shrink-0 text-right">
            <div
              className={`font-mono text-2xl font-bold tabular-nums ${
                evalSummary.total_evaluated === 0
                  ? "text-slate-400"
                  : evalSummary.avg_overall_eval >= 0.85
                  ? "text-emerald-400"
                  : evalSummary.avg_overall_eval >= 0.65
                  ? "text-amber-400"
                  : "text-red-400"
              }`}
            >
              {evalSummary.total_evaluated === 0
                ? "Pending"
                : formatPct(evalSummary.avg_overall_eval, 1)}
            </div>
            {card && (
              <div className="font-mono text-[11px] tabular-nums text-slate-400">
                selected: {formatPct(card.overall_eval_score, 1)}
              </div>
            )}
          </div>
        </div>
        {showFormula && (
          <div className="mt-2.5 border-t border-[#2A3441] pt-2 text-[11px] text-[#94A3B8]">
            <div className="font-mono text-slate-300">
              S = 0.30*RootCause + 0.20*Evidence + 0.25*Taint + 0.25*Capacity
            </div>
            <div className="mt-0.5">
              Combines causal path check, telemetry span evidence, untrusted-input gate, and cluster capacity headroom.
            </div>
          </div>
        )}
      </div>

      {/* Deterministic Gate Gauges */}
      <div className="space-y-3">
        {metrics.map((m) => {
          const rawPct =
            typeof m.value === "number" && Number.isFinite(m.value) ? m.value * 100 : 0;
          const pct = Number.isFinite(rawPct) ? Math.max(0, Math.min(100, rawPct)) : 0;
          const barColor =
            evalSummary.total_evaluated === 0
              ? "bg-slate-600"
              : pct >= 90
              ? "bg-emerald-500"
              : pct >= 70
              ? "bg-amber-400"
              : "bg-red-500";

          return (
            <div key={m.label} title={`Weight in safety score: ${m.weight}`}>
              <div className="mb-1 flex items-center justify-between text-xs">
                <div className="flex items-center gap-2">
                  <span className="font-medium text-slate-200">{m.label}</span>
                </div>
                <div className="flex items-center gap-2 font-mono tabular-nums">
                  {m.incidentPass !== undefined && (
                    <span
                      className={`inline-flex items-center gap-1 text-[11px] ${
                        m.incidentPass ? "text-emerald-400" : "text-red-400"
                      }`}
                    >
                      {m.incidentPass ? (
                        <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                      ) : (
                        <XCircle className="h-3 w-3" aria-hidden="true" />
                      )}
                      {m.incidentPass ? "PASS" : "FAIL"}
                    </span>
                  )}
                  <span className="font-semibold text-slate-100">
                    {evalSummary.total_evaluated === 0 ? "—" : formatPct(m.value, 1)}
                  </span>
                </div>
              </div>
              <div className="h-2 w-full overflow-hidden rounded-full bg-[#0F1B2A]">
                <div
                  className={`h-full rounded-full transition-[width] duration-300 ${barColor}`}
                  style={{ width: `${pct}%` }}
                />
              </div>
            </div>
          );
        })}
      </div>

      {/* Certified Symptom EOP Registry (Progressive Disclosure) */}
      <div className="mt-4 border-t border-[#2A3441] pt-3.5">
        <button
          type="button"
          aria-expanded={showAllowlist}
          onClick={() => setShowAllowlist((prev) => !prev)}
          className="flex w-full items-center justify-between text-left text-xs font-medium text-slate-200 hover:text-white"
        >
          <span className="inline-flex items-center gap-1.5">
            <FileCheck2 className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
            Approved Safe-Fix Allowlist ({(eops ?? []).length} policies)
          </span>
          <span className="text-[11px] text-[#94A3B8]">
            {showAllowlist ? "Hide" : "Show"}
          </span>
        </button>
        {showAllowlist && (
          <div className="mt-2.5 flex flex-wrap gap-1.5">
            {(eops ?? []).map((eop) => (
              <span
                key={eop.eop_id}
                title={`${eop.name} (${eop.allowed_actions.join(", ")})`}
                className={`rounded border px-2 py-0.5 font-mono text-[11px] ${
                  selectedIncident?.bundle.intent.eop_id === eop.eop_id
                    ? "border-[#539FE5]/50 bg-[#539FE5]/15 text-[#7AB8F5]"
                    : "border-[#2A3441] bg-[#0F1B2A] text-slate-300"
                }`}
              >
                {eop.name || eop.eop_id}
                {eop.requires_hitl ? " (Approval Req)" : ""}
              </span>
            ))}
          </div>
        )}
      </div>
    </section>
  );
}
