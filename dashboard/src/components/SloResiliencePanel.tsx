import { useState } from "react";
import {
  Activity,
  Check,
  Copy,
  Flame,
  KeyRound,
  Loader2,
  RotateCcw,
  ShieldCheck,
  Zap,
} from "lucide-react";
import type {
  ChaosAttackType,
  ChaosExperimentSpec,
  DeveloperDiagnosticsState,
  ServiceNode,
} from "../types";
import { safeFixed, shortHash } from "../utils";

interface SloResiliencePanelProps {
  diagnostics: DeveloperDiagnosticsState;
  nodes?: ServiceNode[];
  isLive: boolean;
  onResetBreakers?: () => void;
  isResettingBreakers?: boolean;
  onRunChaos?: (spec: ChaosExperimentSpec) => void;
  isRunningChaos?: boolean;
}

export function SloResiliencePanel({
  diagnostics,
  nodes = [],
  isLive,
  onResetBreakers,
  isResettingBreakers = false,
  onRunChaos,
  isRunningChaos = false,
}: SloResiliencePanelProps) {
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [chaosTarget, setChaosTarget] = useState<string>(
    nodes.find((n) => n.node_type === "service")?.service_id ?? nodes[0]?.service_id ?? "orders-service"
  );
  const [chaosAttack, setChaosAttack] = useState<ChaosAttackType>("latency_spike");
  const [chaosShare, setChaosShare] = useState<number>(0.05);
  const slo = diagnostics.sloStatus;
  const res = diagnostics.resilienceStatus;
  const inventory = diagnostics.inventory ?? [];
  const chaosRuns = diagnostics.chaosExperiments ?? [];
  const anyFastBurn = Boolean(
    slo?.any_fast_burn ||
      (slo?.fast_burn_alerts ?? 0) > 0 ||
      slo?.services.some((s) => s.fast_burn_alert)
  );
  const anySlowBurn = Boolean(
    slo?.any_slow_burn ||
      slo?.services.some((s) => s.slow_burn_alert || s.latency_slo_breached)
  );
  const anyFreeze = Boolean(
    slo?.any_freeze ||
      (slo?.frozen_services?.length ?? 0) > 0 ||
      slo?.services.some((s) => s.freeze_autonomous_changes)
  );

  const copyText = (id: string, value: string) => {
    navigator.clipboard?.writeText(value).catch(() => undefined);
    setCopiedId(id);
    window.setTimeout(() => setCopiedId((cur) => (cur === id ? null : cur)), 1500);
  };

  return (
    <div className="space-y-4">
      {/* SLO Error Budgets & Multi-Window Burn Rates */}
      <section className="panel-surface p-4">
        <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
          <div>
            <div className="flex items-center gap-2">
              <Flame className="h-4 w-4 text-[#FF9900]" aria-hidden="true" />
              <h2 className="text-sm font-semibold text-white">
                SLO Error Budgets &amp; Burn Rates
              </h2>
            </div>
            <p className="mt-0.5 text-xs text-[#94A3B8]">
              Multi-window 1h / 6h error budget burn tracking with autonomous freeze protection.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-[11px]">
            <span
              className={`rounded border px-2 py-0.5 font-medium ${
                anyFreeze || anyFastBurn
                  ? "border-red-500/45 bg-red-500/15 text-red-300"
                  : anySlowBurn
                  ? "border-amber-500/45 bg-amber-500/15 text-amber-300"
                  : "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
              }`}
            >
              {anyFreeze
                ? "Auto-Freeze Active"
                : anyFastBurn
                ? "Fast Burn Alert"
                : anySlowBurn
                ? "Slow Burn Warning"
                : "Budgets Healthy"}
            </span>
            {!isLive && (
              <span className="rounded border border-[#2A3441] bg-[#0F1B2A] px-2 py-0.5 font-mono text-[#94A3B8]">
                Offline
              </span>
            )}
          </div>
        </div>

        {slo && slo.services.length > 0 ? (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
            {slo.services.map((svc) => {
              const budgetPct = Math.max(0, Math.min(100, svc.remaining_budget_pct));
              const toneClass = svc.fast_burn_alert
                ? "border-red-500/45"
                : svc.slow_burn_alert || svc.latency_slo_breached
                ? "border-amber-500/45"
                : "border-[#2A3441]";
              return (
                <div key={svc.service_id} className={`inset-surface flex flex-col p-3.5 ${toneClass}`}>
                  <div className="mb-2 flex items-center justify-between gap-2">
                    <span className="truncate font-mono text-xs font-semibold text-white">
                      {svc.service_id}
                    </span>
                    <span className="shrink-0 rounded border border-[#2A3441] bg-[#161E2D] px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-[#7AB8F5]">
                      {safeFixed(svc.target_availability * 100, 1)}% SLO
                    </span>
                  </div>

                  <div className="mb-2 grid grid-cols-3 gap-2 border-y border-[#2A3441] py-2 text-center font-mono text-xs tabular-nums">
                    <div>
                      <div className="font-sans text-[11px] text-[#94A3B8]">1h Burn</div>
                      <div className={svc.burn_rate_1h >= 14.4 ? "font-semibold text-red-400" : "text-slate-100"}>
                        {safeFixed(svc.burn_rate_1h, 2)}x
                      </div>
                    </div>
                    <div>
                      <div className="font-sans text-[11px] text-[#94A3B8]">6h Burn</div>
                      <div className={svc.burn_rate_6h >= 6.0 ? "font-semibold text-amber-300" : "text-slate-100"}>
                        {safeFixed(svc.burn_rate_6h, 2)}x
                      </div>
                    </div>
                    <div>
                      <div className="font-sans text-[11px] text-[#94A3B8]">p99</div>
                      <div className={svc.latency_slo_breached ? "font-semibold text-amber-300" : "text-slate-100"}>
                        {safeFixed(svc.p99_latency_ms, 0)}ms
                      </div>
                    </div>
                  </div>

                  <div className="mt-auto">
                    <div className="mb-1 flex items-center justify-between text-[11px]">
                      <span className="text-[#94A3B8]">30d Error Budget Left</span>
                      <span className="font-mono tabular-nums text-slate-200">
                        {safeFixed(budgetPct, 1)}%
                      </span>
                    </div>
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#2A3441]">
                      <div
                        className={`h-full rounded-full transition-[width] duration-200 ${
                          budgetPct < 20
                            ? "bg-red-500"
                            : budgetPct < 50
                            ? "bg-amber-400"
                            : "bg-emerald-500"
                        }`}
                        style={{ width: `${budgetPct}%` }}
                      />
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <div className="inset-surface p-6 text-center text-xs text-[#94A3B8]">
            No SLO samples recorded yet. Trigger a scan or push telemetry to populate error budgets.
          </div>
        )}
      </section>

      {/* Circuit Breakers, Bulkheads & Signed Inventory */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <section className="panel-surface flex flex-col p-4 xl:col-span-6">
          <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2">
                <Zap className="h-4 w-4 shrink-0 text-[#FF9900]" aria-hidden="true" />
                <h2 className="text-sm font-semibold text-white">
                  Circuit Breakers &amp; Bulkheads
                </h2>
              </div>
              <p className="mt-0.5 text-xs text-[#94A3B8]">
                Per-target failure isolation preventing cascading timeouts and actuator saturation.
              </p>
            </div>
            {isLive && onResetBreakers && (
              <button
                type="button"
                disabled={isResettingBreakers}
                onClick={onResetBreakers}
                className="btn-press inline-flex min-h-[44px] sm:min-h-[34px] shrink-0 items-center gap-1.5 rounded-md border border-[#2A3441] bg-[#0F1B2A] px-3 text-xs font-medium text-[#E5E7EB] hover:border-[#414D5C] hover:text-white disabled:opacity-55"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Reset Breakers</span>
              </button>
            )}
          </div>

          <div className="space-y-2.5">
            {res?.circuit_breakers && res.circuit_breakers.length > 0 ? (
              res.circuit_breakers.map((cb) => (
                <div
                  key={cb.name}
                  className="inset-surface flex flex-wrap items-center justify-between gap-2 px-3 py-2.5 text-xs"
                >
                  <div className="min-w-0">
                    <div className="truncate font-mono font-semibold text-white">{cb.name}</div>
                    <div className="mt-0.5 font-mono text-[11px] tabular-nums text-[#94A3B8]">
                      ok={cb.total_successes} | fail={cb.total_failures} | short_circuit={cb.total_short_circuits}
                    </div>
                  </div>
                  <span
                    className={`shrink-0 rounded border px-2 py-0.5 font-mono text-[11px] font-semibold uppercase ${
                      cb.state === "closed"
                        ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                        : cb.state === "half_open"
                        ? "border-amber-500/40 bg-amber-500/15 text-amber-300"
                        : "border-red-500/45 bg-red-500/15 text-red-300"
                    }`}
                  >
                    {cb.state}
                  </span>
                </div>
              ))
            ) : (
              <div className="inset-surface p-4 text-xs text-[#94A3B8]">
                No external circuit breakers opened yet (all pathways nominal).
              </div>
            )}

            {res?.bulkheads && Object.keys(res.bulkheads).length > 0 && (
              <div className="inset-surface p-3">
                <div className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-[#94A3B8]">
                  <Activity className="h-3.5 w-3.5 text-[#539FE5]" aria-hidden="true" />
                  <span>Concurrency Bulkhead Pools</span>
                </div>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {Object.entries(res.bulkheads).map(([key, bh]) => (
                    <div
                      key={key}
                      className="flex items-center justify-between rounded border border-[#2A3441] bg-[#161E2D] px-2.5 py-1.5 font-mono text-[11px] tabular-nums"
                    >
                      <span className="truncate text-slate-200">{key}</span>
                      <span className="shrink-0 text-[#7AB8F5]">
                        {bh.active}/{bh.limit} (rej {bh.rejected})
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </section>

        <section className="panel-surface flex flex-col p-4 xl:col-span-6">
          <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
            <div>
              <div className="flex items-center gap-2">
                <KeyRound className="h-4 w-4 text-[#FF9900]" aria-hidden="true" />
                <h2 className="text-sm font-semibold text-white">
                  HMAC-Signed Asset Inventory
                </h2>
              </div>
              <p className="mt-0.5 text-xs text-[#94A3B8]">
                Only assets and Git SHAs cryptographically signed in the registry can pass the TVK Taint Gate.
              </p>
            </div>
            <span className="rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] tabular-nums text-emerald-300">
              {inventory.length} signed
            </span>
          </div>

          <div className="inset-surface max-h-[340px] flex-1 overflow-auto overscroll-contain">
            {inventory.length === 0 ? (
              <div className="p-6 text-center text-xs text-[#94A3B8]">
                No inventory entries loaded.
              </div>
            ) : (
              <table className="w-full border-collapse text-left font-mono text-[11px]">
                <thead className="sticky top-0 border-b border-[#2A3441] bg-[#161E2D] font-sans text-[11px] font-medium text-slate-300">
                  <tr>
                    <th className="px-3 py-2">Asset</th>
                    <th className="px-2 py-2">Type</th>
                    <th className="px-2 py-2">Env</th>
                    <th className="px-2 py-2">Allowed SHAs</th>
                    <th className="px-3 py-2 text-right">HMAC</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#2A3441]">
                  {inventory.map((item) => {
                    const sig = item.signature ?? item.signature_hmac ?? "";
                    return (
                      <tr key={item.asset_id} className="hover:bg-[#1C2636]">
                        <td className="px-3 py-2 font-semibold text-white">{item.asset_id}</td>
                        <td className="px-2 py-2 text-slate-300">{item.asset_type}</td>
                        <td className="px-2 py-2 text-[#7AB8F5]">{item.environment}</td>
                        <td className="max-w-[160px] truncate px-2 py-2 text-emerald-300" title={item.allowed_git_shas.join(", ")}>
                          {item.allowed_git_shas.join(", ")}
                        </td>
                        <td className="px-3 py-2 text-right">
                          <button
                            type="button"
                            onClick={() => copyText(item.asset_id, sig)}
                            title="Copy full HMAC-SHA256 inventory signature"
                            className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-slate-300 hover:bg-[#232F3E] hover:text-white"
                          >
                            <ShieldCheck className="h-3 w-3 text-emerald-400" aria-hidden="true" />
                            <span>{shortHash(sig, 4, 4)}</span>
                            {copiedId === item.asset_id ? (
                              <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" />
                            ) : (
                              <Copy className="h-3 w-3 text-slate-400" aria-hidden="true" />
                            )}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        </section>

        {/* Bounded Chaos GameDay Runner & Experiment History */}
        <section className="panel-surface flex flex-col p-4 xl:col-span-12">
          <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
            <div>
              <div className="flex items-center gap-2">
                <Flame className="h-4 w-4 text-[#FF9900]" aria-hidden="true" />
                <h2 className="text-sm font-semibold text-white">
                  Bounded Chaos GameDay Runner
                </h2>
              </div>
              <p className="mt-0.5 text-xs text-[#94A3B8]">
                Test fault hypotheses against pre-flight blast-radius budgets and automatic steady-state abort guardrails (prod locked without explicit opt-in).
              </p>
            </div>
            <span className="rounded border border-[#2A3441] bg-[#0F1B2A] px-2 py-0.5 font-mono text-[11px] text-slate-300">
              {chaosRuns.length} logged runs
            </span>
          </div>

          {onRunChaos && (
            <div className="inset-surface mb-3 flex flex-wrap items-end gap-2.5 p-3">
              <div className="min-w-[160px] flex-1">
                <label htmlFor="chaos-target" className="mb-1 block text-[11px] text-[#94A3B8]">
                  Target Service
                </label>
                <select
                  id="chaos-target"
                  value={chaosTarget}
                  onChange={(e) => setChaosTarget(e.target.value)}
                  className="min-h-[38px] w-full rounded border border-[#2A3441] bg-[#161E2D] px-2.5 text-xs text-white"
                >
                  {(nodes.length > 0 ? nodes.map((n) => n.service_id) : [chaosTarget]).map((id) => (
                    <option key={id} value={id}>
                      {id}
                    </option>
                  ))}
                </select>
              </div>
              <div className="min-w-[160px] flex-1">
                <label htmlFor="chaos-attack" className="mb-1 block text-[11px] text-[#94A3B8]">
                  Fault Vector
                </label>
                <select
                  id="chaos-attack"
                  value={chaosAttack}
                  onChange={(e) => setChaosAttack(e.target.value as ChaosAttackType)}
                  className="min-h-[38px] w-full rounded border border-[#2A3441] bg-[#161E2D] px-2.5 text-xs text-white"
                >
                  <option value="latency_spike">latency_spike</option>
                  <option value="error_surge">error_surge</option>
                  <option value="resource_exhaustion">resource_exhaustion</option>
                  <option value="dependency_blackhole">dependency_blackhole</option>
                  <option value="packet_loss">packet_loss</option>
                  <option value="clock_skew">clock_skew</option>
                </select>
              </div>
              <div className="w-28">
                <label htmlFor="chaos-share" className="mb-1 block text-[11px] text-[#94A3B8]">
                  Traffic ({Math.round(chaosShare * 100)}%)
                </label>
                <input
                  id="chaos-share"
                  type="number"
                  min={0.01}
                  max={0.5}
                  step={0.05}
                  value={chaosShare}
                  onChange={(e) => {
                    const v = Number(e.target.value);
                    setChaosShare(Number.isFinite(v) ? Math.max(0.01, Math.min(0.5, v)) : 0.05);
                  }}
                  className="min-h-[38px] w-full rounded border border-[#2A3441] bg-[#161E2D] px-2.5 font-mono text-xs text-white"
                />
              </div>
              <button
                type="button"
                disabled={!isLive || isRunningChaos}
                onClick={() =>
                  onRunChaos({
                    target_service: chaosTarget,
                    attack_type: chaosAttack,
                    traffic_share: chaosShare,
                    duration_min: 3.0,
                    auto_remediate: true,
                  })
                }
                className="btn-press inline-flex min-h-[38px] items-center gap-1.5 rounded bg-[#FF9900] px-3.5 text-xs font-semibold text-[#0F141A] hover:bg-[#EC7211] disabled:opacity-55"
              >
                {isRunningChaos ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <Flame className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                <span>Run Bounded GameDay</span>
              </button>
            </div>
          )}

          {chaosRuns.length === 0 ? (
            <div className="inset-surface p-3 text-xs text-[#94A3B8]">
              No chaos GameDay experiments recorded in this control-plane session yet.
            </div>
          ) : (
            <div className="space-y-2">
              {chaosRuns.slice(0, 5).map((run) => (
                <div
                  key={run.experiment_id}
                  className="inset-surface flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                      <span className="font-semibold text-white">{run.experiment_id}</span>
                      <span className="text-[#7AB8F5]">{run.target_service}</span>
                      <span className="text-slate-300">{run.attack_type}</span>
                      <span
                        className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                          run.aborted || run.status.includes("blocked")
                            ? "border-amber-500/45 bg-amber-500/15 text-amber-300"
                            : "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                        }`}
                      >
                        {run.status}
                      </span>
                    </div>
                    <p className="mt-0.5 text-[11px] text-[#94A3B8]">{run.summary}</p>
                  </div>
                  {run.blast_radius && (
                    <span className="rounded border border-[#2A3441] bg-[#161E2D] px-2 py-0.5 font-mono text-[11px] text-slate-300">
                      {run.blast_radius.risk_tier} ({run.blast_radius.error_budget_consumed_pct}% budget)
                    </span>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
