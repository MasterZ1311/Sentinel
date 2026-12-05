import {
  AlertTriangle,
  ArrowRight,
  Bot,
  CheckCircle2,
  Clock,
  GitMerge,
  ShieldAlert,
  Sparkles,
  XCircle,
} from "lucide-react";
import type {
  AnomalyAlert,
  AnomalyReport,
  CausalSpan,
  IncidentRecord,
  TelemetrySnapshot,
} from "../types";
import { containsTaintMarker, formatUtcTime, getVerdictMeta } from "../utils";

interface IncidentCausalPanelProps {
  incidents: IncidentRecord[];
  selectedIncident: IncidentRecord | null;
  onSelectIncident: (incidentId: string) => void;
  snapshot: TelemetrySnapshot;
  anomalyReport: AnomalyReport;
  cachedSpansByIncident: Record<string, CausalSpan[]>;
}

function anomalySummaryText(alert: AnomalyAlert): string {
  if (alert.message) return alert.message;
  if (alert.reason) return alert.reason;
  if (alert.description) return alert.description;
  const val = alert.metric_value ?? alert.value;
  const thr = alert.threshold;
  if (alert.metric_key && val !== undefined) {
    return thr !== undefined
      ? `${alert.metric_key}=${val} (threshold ${thr})`
      : `${alert.metric_key}=${val}`;
  }
  return alert.alert_key || alert.dedup_key || alert.alert_id || "Anomaly threshold exceeded";
}

export function IncidentCausalPanel({
  incidents,
  selectedIncident,
  onSelectIncident,
  snapshot,
  anomalyReport,
  cachedSpansByIncident,
}: IncidentCausalPanelProps) {
  const bundle = selectedIncident?.bundle ?? null;

  // Combine current snapshot spans with any snapshot spans cached when this incident was triggered
  const spanMap = new Map<string, CausalSpan>();
  for (const s of snapshot.spans) {
    spanMap.set(s.span_id, s);
  }
  if (selectedIncident) {
    for (const s of selectedIncident.snapshot?.spans ?? []) {
      spanMap.set(s.span_id, s);
    }
    for (const s of cachedSpansByIncident[selectedIncident.incident_id] ?? []) {
      spanMap.set(s.span_id, s);
    }
  }

  const citedSpans = (bundle?.cited_span_ids ?? []).map((sid) => ({
    spanId: sid,
    span: spanMap.get(sid) ?? null,
  }));

  // Compute t_cause <= t_effect check from cited spans when available
  const rootSpanTimes = citedSpans
    .filter((item) => item.span && item.span.service_id === bundle?.root_service_id)
    .map((item) => Date.parse(item.span!.timestamp));
  const sympSpanTimes = citedSpans
    .filter((item) => item.span && item.span.service_id === bundle?.symptom_service_id)
    .map((item) => Date.parse(item.span!.timestamp));
  const hasTemporalBounds = rootSpanTimes.length > 0 && sympSpanTimes.length > 0;
  const temporalOk = hasTemporalBounds
    ? Math.min(...rootSpanTimes) <= Math.max(...sympSpanTimes)
    : selectedIncident?.verdict.eval_scorecard.causal_path_valid ?? true;

  return (
    <section className="flex h-full flex-col rounded-xl border border-slate-800 bg-[#111827] p-4 shadow-lg shadow-black/25">
      {/* Panel Header */}
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <GitMerge className="h-4 w-4 text-sky-400" />
          <h2 className="text-sm font-semibold text-slate-100">
            Active Incident &amp; Causal Span Trace (§3.2–3.3)
          </h2>
        </div>

        <div className="flex items-center gap-2 font-mono text-[11px] tabular-nums">
          <span
            className={`rounded border px-1.5 py-0.5 ${
              anomalyReport.max_zscore >= 2.5
                ? "border-red-500/40 bg-red-500/10 text-red-300"
                : "border-slate-700 bg-[#090D16] text-slate-300"
            }`}
          >
            max z={anomalyReport.max_zscore.toFixed(2)}
          </span>
          {anomalyReport.suggested_domain && anomalyReport.suggested_domain !== "unknown" && (
            <span className="rounded border border-amber-500/35 bg-amber-500/10 px-1.5 py-0.5 text-amber-300">
              {anomalyReport.suggested_domain}
            </span>
          )}
        </div>
      </div>

      {/* Incident Stream Selector */}
      {incidents.length > 0 && (
        <div className="mb-3 flex items-center gap-1.5 overflow-x-auto pb-1">
          {incidents.map((inc) => {
            const active = selectedIncident?.incident_id === inc.incident_id;
            const meta = getVerdictMeta(inc.verdict.status);
            return (
              <button
                key={inc.incident_id}
                type="button"
                onClick={() => onSelectIncident(inc.incident_id)}
                className={`flex shrink-0 items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-left transition ${
                  active
                    ? "border-sky-400/60 bg-sky-500/10 text-slate-50"
                    : "border-slate-800 bg-[#090D16] text-slate-400 hover:border-slate-700 hover:text-slate-200"
                }`}
              >
                <span className="font-mono text-[11px] font-semibold">{inc.incident_id}</span>
                <span className="text-[11px] text-slate-400">· {inc.scenario}</span>
                <span
                  className={`rounded border px-1 py-0.5 font-mono text-[9px] font-semibold ${meta.badgeClass}`}
                >
                  {meta.label}
                </span>
              </button>
            );
          })}
        </div>
      )}

      {/* Detected Anomalies & Alert Deduplication (§3.2) */}
      <div className="mb-3 rounded-lg border border-slate-800/90 bg-[#090D16] p-3">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <span className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
            Statistical Anomaly Report &amp; Dedup Keys (§3.2)
          </span>
          <div className="flex flex-wrap gap-1">
            {typeof anomalyReport.suppressed_alert_count === "number" &&
              anomalyReport.suppressed_alert_count > 0 && (
                <span className="rounded border border-emerald-500/35 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-emerald-300">
                  O8 suppressed: {anomalyReport.suppressed_alert_count}
                </span>
              )}
            {anomalyReport.dedup_keys.length > 0 ? (
              anomalyReport.dedup_keys.map((dk) => (
                <span
                  key={dk}
                  className="rounded border border-sky-500/35 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] text-sky-300"
                >
                  dedup:{dk}
                </span>
              ))
            ) : (
              <span className="font-mono text-[10px] text-emerald-400">
                0 active anomalies (baseline nominal)
              </span>
            )}
          </div>
        </div>

        {anomalyReport.anomalies.length > 0 && (
          <div className="space-y-1.5">
            {anomalyReport.anomalies.map((al, idx) => (
              <div
                key={`${al.service_id ?? "svc"}-${al.metric_key ?? idx}`}
                className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-800 bg-[#111827] px-2.5 py-1.5 text-xs"
              >
                <div className="flex items-center gap-2">
                  <AlertTriangle
                    className={`h-3.5 w-3.5 shrink-0 ${
                      al.severity === "critical" ? "text-red-400" : "text-amber-400"
                    }`}
                  />
                  <span className="font-mono font-semibold text-slate-200">
                    {al.service_id || "cluster"}
                  </span>
                  <span className="text-slate-300">{anomalySummaryText(al)}</span>
                </div>
                {al.zscore !== undefined && (
                  <span className="font-mono text-[11px] tabular-nums text-amber-300">
                    z={Number(al.zscore).toFixed(2)}
                  </span>
                )}
              </div>
            ))}
          </div>
        )}

        {/* Untrusted Raw Alerts (Escaped & Taint-Tagged) */}
        {snapshot.active_alerts.length > 0 && (
          <div className="mt-2 space-y-1 border-t border-slate-800/80 pt-2">
            {snapshot.active_alerts.map((raw, idx) => {
              const tainted = containsTaintMarker(raw);
              return (
                <div
                  key={`${idx}-${raw.slice(0, 16)}`}
                  className={`flex items-start justify-between gap-2 rounded border px-2 py-1 font-mono text-[11px] ${
                    tainted
                      ? "border-red-500/45 bg-red-500/10 text-red-300"
                      : "border-slate-800 bg-slate-900/60 text-slate-400"
                  }`}
                >
                  <span className="break-all">{raw}</span>
                  {tainted && (
                    <span className="inline-flex shrink-0 items-center gap-1 rounded border border-red-500/50 bg-red-500/20 px-1.5 py-0.5 text-[9px] font-bold uppercase text-red-200">
                      <ShieldAlert className="h-3 w-3" /> TAINT ISOLATED
                    </span>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Causal Proof Bundle Section */}
      {bundle ? (
        <div className="flex flex-1 flex-col gap-3">
          {/* Causal Path Propagation */}
          <div className="rounded-lg border border-slate-800/90 bg-[#090D16] p-3">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
                Causal Proof Bundle Path (root → symptom)
              </span>
              <div className="flex items-center gap-2 font-mono text-[10px]">
                <span className="inline-flex items-center gap-1 rounded border border-slate-700 bg-[#111827] px-1.5 py-0.5 text-slate-300">
                  <Bot className="h-3 w-3 text-sky-400" />
                  {bundle.ai_model}
                </span>
                <span className="rounded border border-slate-700 bg-[#111827] px-1.5 py-0.5 tabular-nums text-slate-400">
                  retries: {bundle.retry_count}/2
                </span>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {bundle.causal_path.map((svc, idx) => {
                const isRoot = idx === 0;
                const isSymptom = idx === bundle.causal_path.length - 1;
                return (
                  <div key={`${svc}-${idx}`} className="flex items-center gap-1.5">
                    <div
                      className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono text-xs font-semibold ${
                        isRoot
                          ? "border-red-500/45 bg-red-500/10 text-red-300"
                          : isSymptom
                          ? "border-amber-500/45 bg-amber-500/10 text-amber-300"
                          : "border-slate-700 bg-[#111827] text-slate-200"
                      }`}
                    >
                      <span>{svc}</span>
                      {isRoot && (
                        <span className="rounded bg-red-500/20 px-1 text-[9px] uppercase text-red-200">
                          ROOT
                        </span>
                      )}
                      {isSymptom && !isRoot && (
                        <span className="rounded bg-amber-500/20 px-1 text-[9px] uppercase text-amber-200">
                          SYMPTOM
                        </span>
                      )}
                    </div>
                    {idx < bundle.causal_path.length - 1 && (
                      <ArrowRight className="h-3.5 w-3.5 text-slate-500" />
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          {/* Cited OTel Spans with Temporal Precedence Check */}
          <div className="rounded-lg border border-slate-800/90 bg-[#090D16] p-3">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
                Cited OTel Spans &amp; Temporal Precedence
              </span>
              <span
                className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                  temporalOk
                    ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                    : "border-red-500/45 bg-red-500/10 text-red-300"
                }`}
              >
                {temporalOk ? (
                  <CheckCircle2 className="h-3 w-3" />
                ) : (
                  <XCircle className="h-3 w-3" />
                )}
                t_cause ≤ t_effect {temporalOk ? "VERIFIED" : "INVERTED"}
              </span>
            </div>

            <div className="space-y-1.5">
              {citedSpans.map(({ spanId, span }) => (
                <div
                  key={spanId}
                  className={`flex flex-wrap items-center justify-between gap-2 rounded border px-2.5 py-1.5 font-mono text-[11px] ${
                    span
                      ? "border-slate-800 bg-[#111827]"
                      : "border-red-500/40 bg-red-500/10"
                  }`}
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-sky-300">{spanId}</span>
                    {span ? (
                      <>
                        <span className="rounded bg-slate-800 px-1.5 py-0.5 text-slate-200">
                          {span.service_id}
                        </span>
                        <span className="text-slate-300">
                          {span.metric_key}={span.metric_value}
                        </span>
                        <span className="tabular-nums text-amber-300">
                          z={span.anomaly_zscore.toFixed(2)}
                        </span>
                      </>
                    ) : (
                      <span className="text-red-300">
                        Span snapshot rotated or ungrounded citation
                      </span>
                    )}
                  </div>
                  {span && (
                    <span className="inline-flex items-center gap-1 text-[10px] tabular-nums text-slate-400">
                      <Clock className="h-3 w-3 text-slate-500" />
                      {formatUtcTime(span.timestamp)}
                    </span>
                  )}
                </div>
              ))}
            </div>
          </div>

          {/* PII-Scrubbed AI Diagnosis Summary */}
          <div className="rounded-lg border border-slate-800/90 bg-[#090D16] p-3">
            <div className="mb-1.5 flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-wider text-slate-400">
                <Sparkles className="h-3.5 w-3.5 text-emerald-400" />
                PII-Scrubbed AI Root-Cause Explanation
              </span>
              <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">
                Boundary Scrubbed
              </span>
            </div>
            <p className="text-xs leading-relaxed text-slate-200">{bundle.summary}</p>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {bundle.cited_metric_keys.map((mk) => (
                <span
                  key={mk}
                  className="rounded border border-slate-700 bg-[#111827] px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                >
                  metric:{mk}
                </span>
              ))}
            </div>
          </div>
        </div>
      ) : (
        <div className="flex flex-1 flex-col items-center justify-center rounded-lg border border-dashed border-slate-800 bg-[#090D16]/60 p-8 text-center">
          <CheckCircle2 className="mb-2 h-7 w-7 text-emerald-400/80" />
          <p className="text-sm font-medium text-slate-200">
            System Nominal — No Active Incidents
          </p>
          <p className="mt-1 max-w-md text-xs text-slate-400">
            Trigger any fault or AI Oops injection scenario in the Demo Bar above to inspect causal graph slicing, span grounding, and TVK proof evaluation.
          </p>
        </div>
      )}
    </section>
  );
}
