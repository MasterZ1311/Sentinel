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
  const card = selectedIncident?.verdict.eval_scorecard;

  const metrics: MetricRow[] = [
    {
      label: "Causal Path Validity",
      weight: "0.30",
      value: evalSummary.causal_valid_rate,
      incidentPass: card?.causal_path_valid,
    },
    {
      label: "Citation Grounding",
      weight: "0.20",
      value: evalSummary.avg_grounding_score,
      incidentPass: card ? card.citation_grounding_score >= 1.0 : undefined,
    },
    {
      label: "Taint Integrity",
      weight: "0.25",
      value: evalSummary.taint_pass_rate,
      incidentPass: card?.taint_integrity_pass,
    },
    {
      label: "N-1 Safety Pass Rate",
      weight: "0.25",
      value: evalSummary.n1_pass_rate,
      incidentPass: card?.n1_safety_pass,
    },
  ];

  return (
    <section className="flex h-full flex-col rounded-lg border border-[#1E2634] bg-[#10151E] p-4">
      <div className="mb-3 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Award className="h-4 w-4 text-emerald-400" />
          <h2 className="text-sm font-semibold text-slate-100">
            Verification Eval Scorecard
          </h2>
        </div>
        <span className="rounded border border-[#1E2634] bg-[#0D121A] px-2 py-0.5 font-mono text-[11px] tabular-nums text-slate-300">
          n={evalSummary.total_evaluated} verified
        </span>
      </div>

      {/* Aggregate Score Band + Annotated Weight Equation */}
      <div className="mb-4 flex items-center justify-between gap-3 rounded-md border border-[#1E2634] bg-[#0D121A] px-3.5 py-2.5">
        <div className="min-w-0">
          <div className="text-xs font-medium text-slate-200">
            Deterministic Kernel Eval Score
          </div>
          <div className="mt-0.5 font-mono text-[11px] text-slate-400 sm:whitespace-nowrap">
            S = 0.30·C + 0.20·G + 0.25·T + 0.25·N1
          </div>
          <div className="mt-0.5 text-[11px] text-slate-400">
            C: causal path, G: span grounding, T: taint gate, N1: capacity headroom
          </div>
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
            {formatPct(evalSummary.avg_overall_eval, 1)}
          </div>
          {card && (
            <div className="font-mono text-[11px] tabular-nums text-slate-400">
              selected: {formatPct(card.overall_eval_score, 1)}
            </div>
          )}
        </div>
      </div>

      {/* Deterministic Gate Gauges */}
      <div className="space-y-3">
        {metrics.map((m) => {
          const pct = Math.max(0, Math.min(100, m.value * 100));
          const barColor =
            evalSummary.total_evaluated === 0
              ? "bg-slate-600"
              : pct >= 90
              ? "bg-emerald-500"
              : pct >= 70
              ? "bg-amber-400"
              : "bg-red-500";

          return (
            <div key={m.label}>
              <div className="mb-1 flex items-center justify-between text-xs">
                <div className="flex items-center gap-2">
                  <span className="font-medium text-slate-200">{m.label}</span>
                  <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                    w={m.weight}
                  </span>
                </div>
                <div className="flex items-center gap-2 font-mono tabular-nums">
                  {m.incidentPass !== undefined && (
                    <span
                      className={`inline-flex items-center gap-1 text-[11px] ${
                        m.incidentPass ? "text-emerald-400" : "text-red-400"
                      }`}
                    >
                      {m.incidentPass ? (
                        <CheckCircle2 className="h-3 w-3" />
                      ) : (
                        <XCircle className="h-3 w-3" />
                      )}
                      {m.incidentPass ? "PASS" : "FAIL"}
                    </span>
                  )}
                  <span className="font-semibold text-slate-100">{formatPct(m.value, 1)}</span>
                </div>
              </div>
              <div className="h-2 w-full overflow-hidden rounded-full bg-[#1E2634]">
                <div
                  className={`h-full rounded-full transition-all duration-300 ${barColor}`}
                  style={{ width: `${pct}%` }}
                />
              </div>
            </div>
          );
        })}
      </div>

      {/* Certified Symptom EOP Registry (Divider-separated rather than nested box) */}
      <div className="mt-auto border-t border-[#1E2634] pt-3.5">
        <div className="mb-2 flex items-center justify-between">
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-300">
            <FileCheck2 className="h-3.5 w-3.5 text-emerald-400" />
            Certified Symptom EOP Allowlist (DORA Art. 17)
          </span>
          <span className="font-mono text-[11px] tabular-nums text-slate-400">
            {eops.length} loaded
          </span>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {eops.map((eop) => (
            <span
              key={eop.eop_id}
              title={`${eop.name} (${eop.allowed_actions.join(", ")})`}
              className={`rounded border px-2 py-0.5 font-mono text-[11px] ${
                selectedIncident?.bundle.intent.eop_id === eop.eop_id
                  ? "border-sky-400/50 bg-sky-500/15 text-sky-200"
                  : "border-[#1E2634] bg-[#0D121A] text-slate-300"
              }`}
            >
              {eop.eop_id}
              {eop.requires_hitl ? " [HITL]" : ""}
            </span>
          ))}
        </div>
      </div>
    </section>
  );
}
