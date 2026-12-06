import { useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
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
import { containsTaintMarker, formatUtcTime, getVerdictMeta, safeFixed } from "../utils";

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
  const [showTelemetryEvidence, setShowTelemetryEvidence] = useState(false);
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
    .map((item) => Date.parse(item.span!.timestamp))
    .filter((ms) => Number.isFinite(ms));
  const sympSpanTimes = citedSpans
    .filter((item) => item.span && item.span.service_id === bundle?.symptom_service_id)
    .map((item) => Date.parse(item.span!.timestamp))
    .filter((ms) => Number.isFinite(ms));
  const hasTemporalBounds = rootSpanTimes.length > 0 && sympSpanTimes.length > 0;
  const temporalOk = hasTemporalBounds
    ? Math.min(...rootSpanTimes) <= Math.max(...sympSpanTimes)
    : selectedIncident?.verdict.eval_scorecard.causal_path_valid ?? true;

  return (
    <section className="panel-surface flex h-full flex-col p-4">
      <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
        <div>
          <div className="flex items-center gap-2">
            <GitMerge className="h-4 w-4 text-[#FF9900]" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-white">
              Incidents &amp; Root Cause
            </h2>
          </div>
          <p className="mt-0.5 text-xs text-[#94A3B8]">
            Select an alert to see where the failure started and what metrics triggered it.
          </p>
        </div>

        <div className="flex items-center gap-2 font-mono text-[11px] tabular-nums">
          <span
            title="Highest statistical anomaly deviation across active services"
            className={`rounded border px-2 py-0.5 font-sans ${
              Number.isFinite(anomalyReport.max_zscore) && anomalyReport.max_zscore >= 2.5
                ? "border-red-500/40 bg-red-500/10 text-red-300"
                : "border-[#2A3441] bg-[#0F1B2A] text-slate-300"
            }`}
          >
            Peak Anomaly: z={safeFixed(anomalyReport.max_zscore, 2)}
          </span>
          {anomalyReport.suggested_domain && anomalyReport.suggested_domain !== "unknown" && (
            <span className="rounded border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 font-sans text-amber-300">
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
            const timeLabel = formatUtcTime(inc.created_at);
            const shortId = inc.incident_id.replace(/^inc-/, "").slice(0, 8);
            return (
              <button
                key={inc.incident_id}
                type="button"
                aria-pressed={active}
                title={`${inc.incident_id} (${inc.scenario})`}
                onClick={() => onSelectIncident(inc.incident_id)}
                className={`flex min-h-[36px] shrink-0 items-center gap-2 rounded border px-2.5 py-1.5 text-left transition-colors duration-150 ${
                  active
                    ? "border-[#539FE5]/60 bg-[#0F1B2A] text-white"
                    : "border-[#2A3441] bg-[#0F1B2A]/60 text-slate-300 hover:border-[#414D5C]"
                }`}
              >
                <span className="text-xs font-medium text-white">{inc.scenario}</span>
                <span className="font-mono text-[10px] tabular-nums text-[#94A3B8]">
                  #{shortId}{timeLabel !== "--:--:--" ? ` · ${timeLabel}` : ""}
                </span>
                <span
                  title={meta.label}
                  className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${meta.badgeClass}`}
                >
                  {meta.humanLabel ?? meta.label}
                </span>
              </button>
            );
          })}
        </div>
      )}

      {/* Anomaly Detection & Alert Deduplication */}
      <div className="border-t border-[#2A3441] py-3">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-medium text-slate-200">
            Active Alerts
          </span>
          <div className="flex flex-wrap gap-1.5">
            {typeof anomalyReport.suppressed_alert_count === "number" &&
              anomalyReport.suppressed_alert_count > 0 && (
                <span className="rounded border border-emerald-500/35 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-emerald-300">
                  {anomalyReport.suppressed_alert_count} duplicates grouped
                </span>
              )}
            {anomalyReport.dedup_keys.length > 0 ? (
              anomalyReport.dedup_keys.map((dk) => (
                <span
                  key={dk}
                  title={`Deduplication group key: ${dk}`}
                  className="rounded border border-[#539FE5]/35 bg-[#539FE5]/10 px-1.5 py-0.5 font-mono text-[11px] text-[#7AB8F5]"
                >
                  {dk}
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
                className="flex items-start justify-between gap-2 rounded border border-[#2A3441] bg-[#0F1B2A] px-2.5 py-1.5 text-xs"
              >
                <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-2 gap-y-0.5">
                  <AlertTriangle
                    className={`h-3.5 w-3.5 shrink-0 ${
                      al.severity === "critical" ? "text-red-400" : "text-amber-400"
                    }`}
                    aria-hidden="true"
                  />
                  <span className="shrink-0 font-mono font-semibold text-slate-200">
                    {al.service_id || "cluster"}
                  </span>
                  <span className="min-w-0 break-words text-slate-300">{anomalySummaryText(al)}</span>
                </div>
                {al.zscore !== undefined && al.zscore !== null && (
                  <span className="shrink-0 font-mono text-[11px] tabular-nums text-amber-300">
                    z={safeFixed(Number(al.zscore), 2)}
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
                  className={`flex items-start justify-between gap-2 rounded border px-2.5 py-1.5 font-mono text-[11px] ${
                    tainted
                      ? "border-red-500/45 bg-red-500/10 text-red-300"
                      : "border-[#2A3441] bg-[#0F1B2A] text-slate-300"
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
        <div className="flex flex-1 flex-col divide-y divide-[#2A3441]">
          {/* Causal Path Propagation */}
          <div className="py-3.5">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-200">
                Failure Path (Origin to Symptom)
              </span>
              <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                <span className="inline-flex items-center gap-1 rounded border border-[#2A3441] bg-[#0F1B2A] px-2 py-0.5 text-slate-300">
                  <Bot className="h-3 w-3 text-[#539FE5]" aria-hidden="true" />
                  {selectedIncident?.ai_diagnostics?.provider
                    ? selectedIncident.ai_diagnostics.provider === "mock" ||
                      selectedIncident.ai_diagnostics.provider === "deterministic"
                      ? `Offline Rule Engine (${selectedIncident.ai_diagnostics.provider}/${bundle.ai_model})`
                      : selectedIncident.ai_diagnostics.provider === "external_api"
                      ? `External Caller (${bundle.ai_model})`
                      : `Live LLM (${selectedIncident.ai_diagnostics.provider}/${bundle.ai_model})`
                    : bundle.ai_model}
                </span>
                {selectedIncident?.ai_diagnostics && selectedIncident.ai_diagnostics.scrub_redactions > 0 && (
                  <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 tabular-nums text-emerald-300">
                    {selectedIncident.ai_diagnostics.scrub_redactions} secrets hidden
                  </span>
                )}
                {selectedIncident?.ai_diagnostics?.fallback_used && (
                  <span className="rounded border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 text-amber-300">
                    Rule-Based Fallback
                  </span>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {bundle.causal_path.map((svc, idx) => {
                const isRoot = idx === 0;
                const isSymptom = idx === bundle.causal_path.length - 1;
                return (
                  <div key={`${svc}-${idx}`} className="flex items-center gap-1.5">
                    <div
                      className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 font-mono text-xs font-semibold ${
                        isRoot
                          ? "border-red-500/45 bg-red-500/10 text-red-300"
                          : isSymptom
                          ? "border-amber-500/45 bg-amber-500/10 text-amber-300"
                          : "border-[#2A3441] bg-[#0F1B2A] text-slate-200"
                      }`}
                    >
                      <span>{svc}</span>
                      {isRoot && (
                        <span className="rounded bg-red-500/20 px-1 text-[10px] uppercase text-red-200">
                          ROOT CAUSE
                        </span>
                      )}
                      {isSymptom && !isRoot && (
                        <span className="rounded bg-amber-500/20 px-1 text-[10px] uppercase text-amber-200">
                          AFFECTED
                        </span>
                      )}
                    </div>
                    {idx < bundle.causal_path.length - 1 && (
                      <ArrowRight className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          {/* AI Diagnosis Summary (Front and Center for Operators) */}
          <div className="py-3.5">
            <div className="mb-1.5 flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-200">
                <FileSearch className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                Root-Cause Summary
              </span>
              <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[11px] text-emerald-300">
                Secrets Redacted
              </span>
            </div>
            <p className="max-w-[70ch] text-xs leading-relaxed text-slate-200">
              {bundle.summary}
            </p>
            {selectedIncident?.knowledge_hints && selectedIncident.knowledge_hints.length > 0 && (
              <div className="mt-3 rounded border border-[#2A3441] bg-[#0F1B2A] p-2.5">
                <div className="mb-1 text-[11px] font-medium text-[#7AB8F5]">
                  Similar Past Incidents ({selectedIncident.knowledge_hints.length})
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

          {/* Progressive Disclosure: Cited OTel Spans & Temporal Precedence */}
          <div className="pt-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <button
                type="button"
                aria-expanded={showTelemetryEvidence}
                onClick={() => setShowTelemetryEvidence((prev) => !prev)}
                className="inline-flex min-h-[36px] items-center gap-1.5 rounded border border-[#2A3441] bg-[#0F1B2A] px-2.5 py-1 text-xs font-medium text-slate-200 transition-colors hover:border-[#414D5C] hover:text-white"
              >
                <span>
                  {showTelemetryEvidence ? "Hide" : "Show"} Telemetry Evidence ({citedSpans.length} spans)
                </span>
                {showTelemetryEvidence ? (
                  <ChevronUp className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
                ) : (
                  <ChevronDown className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
                )}
              </button>

              <span
                title="Root cause metric timestamp must precede downstream symptom timestamp"
                className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${
                  temporalOk
                    ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                    : "border-red-500/45 bg-red-500/10 text-red-300"
                }`}
              >
                {temporalOk ? (
                  <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                ) : (
                  <XCircle className="h-3 w-3" aria-hidden="true" />
                )}
                Timing Order: {temporalOk ? "Verified" : "Mismatch"}
              </span>
            </div>

            {showTelemetryEvidence && (
              <div className="mt-2.5 space-y-2">
                <div className="flex flex-wrap gap-1.5">
                  {bundle.cited_metric_keys.map((mk) => (
                    <span
                      key={mk}
                      className="rounded border border-[#2A3441] bg-[#0F1B2A] px-1.5 py-0.5 font-mono text-[11px] text-slate-300"
                    >
                      {mk}
                    </span>
                  ))}
                  <span className="rounded border border-[#2A3441] bg-[#0F1B2A] px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-slate-400">
                    AI retries: {bundle.retry_count}/2
                  </span>
                </div>

                <div className="space-y-1.5">
                  {citedSpans.map(({ spanId, span }) => (
                    <div
                      key={spanId}
                      className={`flex flex-wrap items-center justify-between gap-2 rounded border px-2.5 py-1.5 font-mono text-[11px] ${
                        span
                          ? "border-[#2A3441] bg-[#0F1B2A]"
                          : "border-red-500/40 bg-red-500/10"
                      }`}
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-[#7AB8F5]">{spanId}</span>
                        {span ? (
                          <>
                            <span className="rounded bg-[#161E2D] px-1.5 py-0.5 text-slate-200">
                              {span.service_id}
                            </span>
                            <span className="text-slate-300">
                              {span.metric_key}={span.metric_value}
                            </span>
                            <span className="tabular-nums text-amber-300">
                              z={safeFixed(span.anomaly_zscore, 2)}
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
                          <Clock className="h-3 w-3 text-slate-400" aria-hidden="true" />
                          {formatUtcTime(span.timestamp)}
                        </span>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      ) : (
        <div className="flex flex-1 flex-col items-center justify-center rounded-md border border-dashed border-[#2A3441] bg-[#0F1B2A] p-8 text-center">
          <CheckCircle2 className="mb-2 h-6 w-6 text-emerald-400" aria-hidden="true" />
          <p className="text-sm font-medium text-slate-200">
            All Services Healthy
          </p>
          <p className="mt-1 max-w-md text-xs text-slate-400">
            {isProdMode
              ? "All monitored services are within normal thresholds. New alerts appear here automatically."
              : "Click Scan Services or choose a test scenario above to inspect root-cause tracing and safety verification."}
          </p>
        </div>
      )}
    </section>
  );
}
