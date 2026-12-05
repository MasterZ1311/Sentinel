import {
  AlertTriangle,
  ArrowRight,
  Bot,
  CheckCircle2,
  Clock,
  FileSearch,
  GitMerge,
  ShieldAlert,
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
  isProdMode?: boolean;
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
  isProdMode = false,
}: IncidentCausalPanelProps) {
  const bundle = selectedIncident?.bundle ?? null;

  // Combine live snapshot spans with spans cached when this incident ran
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
    <section className="flex h-full flex-col rounded-lg border border-[#1E2634] bg-[#10151E] p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <GitMerge className="h-4 w-4 text-sky-400" />
          <h2 className="text-sm font-semibold text-slate-100">
            Incident Stream &amp; Causal Trace
          </h2>
        </div>

        <div className="flex items-center gap-2 font-mono text-[11px] tabular-nums">
          <span
            className={`rounded border px-2 py-0.5 ${
              anomalyReport.max_zscore >= 2.5
                ? "border-red-500/40 bg-red-500/10 text-red-300"
                : "border-[#1E2634] bg-[#0D121A] text-slate-300"
            }`}
          >
            max z={anomalyReport.max_zscore.toFixed(2)}
          </span>
          {anomalyReport.suggested_domain && anomalyReport.suggested_domain !== "unknown" && (
            <span className="rounded border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 text-amber-300">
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
                aria-pressed={active}
                onClick={() => onSelectIncident(inc.incident_id)}
                className={`flex shrink-0 items-center gap-2 rounded-md border px-2.5 py-1.5 text-left transition-colors duration-150 ${
                  active
                    ? "border-sky-400/60 bg-[#161D29] text-slate-50"
                    : "border-[#1E2634] bg-[#0D121A] text-slate-300 hover:border-slate-600"
                }`}
              >
                <span className="font-mono text-[11px] font-semibold">{inc.incident_id}</span>
                <span className="text-[11px] text-slate-400">{inc.scenario}</span>
                <span
                  className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${meta.badgeClass}`}
                >
                  {meta.label}
                </span>
              </button>
            );
          })}
        </div>
      )}

      {/* Anomaly Detection & Alert Deduplication */}
      <div className="border-t border-[#1E2634] py-3">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-medium text-slate-300">
            Anomaly Report &amp; Dedup Keys
          </span>
          <div className="flex flex-wrap gap-1.5">
            {typeof anomalyReport.suppressed_alert_count === "number" &&
              anomalyReport.suppressed_alert_count > 0 && (
                <span className="rounded border border-emerald-500/35 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-emerald-300">
                  O8 suppressed: {anomalyReport.suppressed_alert_count}
                </span>
              )}
            {anomalyReport.dedup_keys.length > 0 ? (
              anomalyReport.dedup_keys.map((dk) => (
                <span
                  key={dk}
                  className="rounded border border-sky-500/35 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[11px] text-sky-300"
                >
                  dedup:{dk}
                </span>
              ))
            ) : (
              <span className="font-mono text-[11px] text-emerald-400">
                0 active anomalies
              </span>
            )}
          </div>
        </div>

        {anomalyReport.anomalies.length > 0 && (
          <div className="space-y-1.5">
            {anomalyReport.anomalies.map((al, idx) => (
              <div
                key={`${al.service_id ?? "svc"}-${al.metric_key ?? idx}`}
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-[#1E2634] bg-[#0D121A] px-2.5 py-1.5 text-xs"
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

        {snapshot.active_alerts.length > 0 && (
          <div className="mt-2 space-y-1">
                {snapshot.active_alerts.map((raw, idx) => {
              const tainted = containsTaintMarker(raw);
              const isLog = raw.startsWith("[log] ");
              const displayRaw = isLog ? raw.slice(6) : raw;
              return (
                <div
                  key={`${idx}-${raw.slice(0, 16)}`}
                  className={`flex items-start justify-between gap-2 rounded-md border px-2.5 py-1.5 font-mono text-[11px] ${
                    tainted
                      ? "border-red-500/45 bg-red-500/10 text-red-300"
                      : "border-[#1E2634] bg-[#0D121A] text-slate-300"
                  }`}
                >
                  <div className="flex min-w-0 items-start gap-2">
                    {isLog && (
                      <span className="shrink-0 rounded border border-sky-500/35 bg-sky-500/10 px-1 py-0.5 text-[10px] font-semibold uppercase text-sky-300">
                        LOG
                      </span>
                    )}
                    <span className="break-all">{displayRaw}</span>
                  </div>
                  {tainted && (
                    <span className="inline-flex shrink-0 items-center gap-1 rounded border border-red-500/50 bg-red-500/20 px-1.5 py-0.5 text-[10px] font-bold uppercase text-red-200">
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
        <div className="flex flex-1 flex-col divide-y divide-[#1E2634]">
          {/* Causal Path Propagation */}
          <div className="py-3">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-300">
                Causal Path (root to symptom)
              </span>
              <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                <span className="inline-flex items-center gap-1 rounded border border-[#1E2634] bg-[#0D121A] px-2 py-0.5 text-slate-300">
                  <Bot className="h-3 w-3 text-sky-400" />
                  {selectedIncident?.ai_diagnostics?.provider
                    ? `${selectedIncident.ai_diagnostics.provider}/${bundle.ai_model}`
                    : bundle.ai_model}
                </span>
                {selectedIncident?.ai_diagnostics && selectedIncident.ai_diagnostics.scrub_redactions > 0 && (
                  <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 tabular-nums text-emerald-300">
                    redacted: {selectedIncident.ai_diagnostics.scrub_redactions}
                  </span>
                )}
                {selectedIncident?.ai_diagnostics?.fallback_used && (
                  <span className="rounded border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 text-amber-300">
                    C7 Fallback
                  </span>
                )}
                <span className="rounded border border-[#1E2634] bg-[#0D121A] px-2 py-0.5 tabular-nums text-slate-400">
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
                          : "border-[#1E2634] bg-[#0D121A] text-slate-200"
                      }`}
                    >
                      <span>{svc}</span>
                      {isRoot && (
                        <span className="rounded bg-red-500/20 px-1 text-[10px] uppercase text-red-200">
                          ROOT
                        </span>
                      )}
                      {isSymptom && !isRoot && (
                        <span className="rounded bg-amber-500/20 px-1 text-[10px] uppercase text-amber-200">
                          SYMPTOM
                        </span>
                      )}
                    </div>
                    {idx < bundle.causal_path.length - 1 && (
                      <ArrowRight className="h-3.5 w-3.5 text-slate-400" />
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          {/* Cited OTel Spans with Temporal Precedence Check */}
          <div className="py-3">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-300">
                Cited Telemetry Spans &amp; Temporal Precedence
              </span>
              <span
                className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${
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
                t_cause &lt;= t_effect {temporalOk ? "VERIFIED" : "INVERTED"}
              </span>
            </div>

            <div className="space-y-1.5">
              {citedSpans.map(({ spanId, span }) => (
                <div
                  key={spanId}
                  className={`flex flex-wrap items-center justify-between gap-2 rounded-md border px-2.5 py-1.5 font-mono text-[11px] ${
                    span
                      ? "border-[#1E2634] bg-[#0D121A]"
                      : "border-red-500/40 bg-red-500/10"
                  }`}
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-sky-300">{spanId}</span>
                    {span ? (
                      <>
                        <span className="rounded bg-[#161D29] px-1.5 py-0.5 text-slate-200">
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
                    <span className="inline-flex items-center gap-1 text-[11px] tabular-nums text-slate-400">
                      <Clock className="h-3 w-3 text-slate-400" />
                      {formatUtcTime(span.timestamp)}
                    </span>
                  )}
                </div>
              ))}
            </div>
          </div>

          {/* Scrubbed Root-Cause Summary */}
          <div className="pt-3">
            <div className="mb-1.5 flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-300">
                <FileSearch className="h-3.5 w-3.5 text-emerald-400" />
                Boundary-Scrubbed Root-Cause Summary
              </span>
              <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[11px] text-emerald-300">
                PII Scrubbed
              </span>
            </div>
            <p className="max-w-[70ch] text-xs leading-relaxed text-slate-200">
              {bundle.summary}
            </p>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {bundle.cited_metric_keys.map((mk) => (
                <span
                  key={mk}
                  className="rounded border border-[#1E2634] bg-[#0D121A] px-1.5 py-0.5 font-mono text-[11px] text-slate-300"
                >
                  {mk}
                </span>
              ))}
            </div>
            {selectedIncident?.knowledge_hints && selectedIncident.knowledge_hints.length > 0 && (
              <div className="mt-3 rounded-md border border-[#1E2634] bg-[#0D121A] p-2.5">
                <div className="mb-1 text-[11px] font-medium text-sky-300">
                  Operational Knowledge Base Precedents ({selectedIncident.knowledge_hints.length})
                </div>
                <ul className="space-y-1 font-mono text-[11px] text-slate-300">
                  {selectedIncident.knowledge_hints.map((hint, idx) => (
                    <li key={`${idx}-${hint.slice(0, 12)}`} className="truncate" title={hint}>
                      {hint}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        </div>
      ) : (
        <div className="flex flex-1 flex-col items-center justify-center rounded-md border border-dashed border-[#1E2634] bg-[#0D121A] p-8 text-center">
          <CheckCircle2 className="mb-2 h-6 w-6 text-emerald-400" />
          <p className="text-sm font-medium text-slate-200">
            No Active Incidents
          </p>
          <p className="mt-1 max-w-md text-xs text-slate-400">
            {isProdMode
              ? "All monitored services are within SLO thresholds. New bundles submitted to POST /api/v1/verify appear here."
              : "Trigger any drill in the bar above to inspect causal slicing, span grounding, and TVK proof evaluation."}
          </p>
        </div>
      )}
    </section>
  );
}
