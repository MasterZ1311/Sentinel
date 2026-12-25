import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  BatteryCharging,
  CheckCircle2,
  Cpu,
  Download,
  Gauge,
  HardDrive,
  Lock,
  MemoryStick,
  Monitor,
  Network,
  Power,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Unlock,
  Wrench,
  Zap,
} from "lucide-react";
import { fetchHostSystemAudit } from "../api";
import type { HostSystemAudit, LimitStatus } from "../types";
import { safeFixed, triggerTextDownload } from "../utils";

type AuditTab = "overview" | "compute" | "storage" | "power" | "platform";

interface SystemDiagnosticsPanelProps {
  controlPlaneToken: string;
  isLive: boolean;
}

function formatDuration(sec: number | null | undefined): string {
  if (sec === null || sec === undefined || !Number.isFinite(sec)) return "Unavailable";
  const s = Math.max(0, Math.floor(sec));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return "--";
  if (bytes >= 1024 ** 3) return `${safeFixed(bytes / 1024 ** 3, 2)} GB`;
  if (bytes >= 1024 ** 2) return `${safeFixed(bytes / 1024 ** 2, 1)} MB`;
  if (bytes >= 1024) return `${safeFixed(bytes / 1024, 1)} KB`;
  return `${Math.round(bytes)} B`;
}

function formatDate(iso: string | null | undefined): string {
  if (!iso) return "Unavailable";
  const parsed = Date.parse(iso);
  if (Number.isNaN(parsed)) return iso.slice(0, 10);
  return new Date(parsed).toISOString().slice(0, 10);
}

function statusPillClasses(status: LimitStatus): string {
  if (status === "optimal") return "border-[#2ECC71]/40 bg-[#2ECC71]/10 text-[#6EE7B7]";
  if (status === "warning") return "border-[#FF9900]/45 bg-[#FF9900]/15 text-[#FFB84D]";
  if (status === "critical") return "border-[#D91515]/55 bg-[#D91515]/15 text-[#FCA5A5]";
  return "border-[#334155] bg-[#0F1B2A] text-[#94A3B8]";
}

function statusLabel(status: LimitStatus): string {
  if (status === "optimal") return "OPTIMAL";
  if (status === "warning") return "WARNING";
  if (status === "critical") return "CRITICAL";
  return "GATED / N/A";
}

function barColor(status: LimitStatus): string {
  if (status === "optimal") return "bg-[#2ECC71]";
  if (status === "warning") return "bg-[#FF9900]";
  if (status === "critical") return "bg-[#D91515]";
  return "bg-[#475569]";
}

function verdictMeta(verdict: string): { label: string; tone: string } {
  switch (verdict) {
    case "keep":
      return { label: "KEEP — HEALTHY", tone: "border-[#2ECC71]/50 bg-[#2ECC71]/12 text-[#6EE7B7]" };
    case "monitor":
      return { label: "MONITOR / MAINTAIN", tone: "border-[#539FE5]/50 bg-[#539FE5]/12 text-[#93C5FD]" };
    case "plan_upgrade":
      return { label: "PLAN UPGRADE / PART SWAP", tone: "border-[#FF9900]/55 bg-[#FF9900]/15 text-[#FFB84D]" };
    case "replace_now":
      return { label: "REPLACE NOW", tone: "border-[#D91515]/60 bg-[#D91515]/15 text-[#FCA5A5]" };
    default:
      return { label: verdict.toUpperCase(), tone: "border-[#334155] bg-[#0F1B2A] text-[#CBD5E1]" };
  }
}

export function SystemDiagnosticsPanel({ controlPlaneToken, isLive }: SystemDiagnosticsPanelProps) {
  const [audit, setAudit] = useState<HostSystemAudit | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<AuditTab>("overview");

  const loadAudit = useCallback(
    async (forceRefresh = false) => {
      setLoading(true);
      setError(null);
      try {
        const res = await fetchHostSystemAudit({
          refresh: forceRefresh,
          controlPlaneToken,
        });
        setAudit(res);
      } catch (err) {
        const msg = err instanceof Error ? err.message : "Failed to collect host diagnostics.";
        setError(msg);
      } finally {
        setLoading(false);
      }
    },
    [controlPlaneToken]
  );

  useEffect(() => {
    void loadAudit(false);
  }, [loadAudit]);

  const handleExportJson = () => {
    if (!audit) return;
    const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
    triggerTextDownload(
      `sentinel-pc-kernel-audit-${stamp}.json`,
      JSON.stringify(audit, null, 2),
      "application/json"
    );
  };

  const tabs: Array<{ id: AuditTab; label: string; icon: typeof Cpu }> = useMemo(
    () => [
      { id: "overview", label: "Overview & Limits", icon: Gauge },
      { id: "compute", label: "CPU, RAM & Kernel", icon: Cpu },
      { id: "storage", label: "Storage & SMART", icon: HardDrive },
      { id: "power", label: "Power & Boot Events", icon: Power },
      { id: "platform", label: "Firmware, GPU & Net", icon: Monitor },
    ],
    []
  );

  const adv = audit?.advisory ?? null;
  const vMeta = verdictMeta(adv?.replacement_verdict ?? "monitor");
  const powerBreakdown = adv?.power_budget.breakdown ?? [];
  const totalPowerSum = Math.max(
    1,
    powerBreakdown.reduce((acc, item) => acc + Math.max(0, item.watts), 0)
  );
  const barColors = ["bg-[#FF9900]", "bg-[#539FE5]", "bg-[#2ECC71]", "bg-[#A78BFA]", "bg-[#64748B]"];

  return (
    <div className="space-y-4">
      {/* Header Controls Banner */}
      <div className="panel-surface flex flex-wrap items-center justify-between gap-3 p-4">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-base font-semibold text-white">PC Hardware, Kernel &amp; Lifecycle Audit</h2>
            {audit && (
              <span
                className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[11px] font-medium ${
                  audit.is_elevated
                    ? "border-[#2ECC71]/40 bg-[#2ECC71]/10 text-[#6EE7B7]"
                    : "border-[#FF9900]/40 bg-[#FF9900]/10 text-[#FFB84D]"
                }`}
              >
                {audit.is_elevated ? (
                  <Unlock className="h-3 w-3" aria-hidden="true" />
                ) : (
                  <Lock className="h-3 w-3" aria-hidden="true" />
                )}
                {audit.is_elevated ? "Kernel / Admin Unlocked" : "Standard Privileges"}
              </span>
            )}
            {audit?.redacted_for_prod && (
              <span className="rounded border border-sky-500/40 bg-sky-500/10 px-2 py-0.5 font-mono text-[11px] text-sky-300">
                Prod ID Redaction On
              </span>
            )}
          </div>
          <p className="text-xs text-[#94A3B8]">
            {audit
              ? `${audit.hostname} · ${audit.os_caption} (${audit.kernel_version}) · Collected in ${safeFixed(
                  audit.collector_duration_ms,
                  0
                )}ms${audit.cache_hit ? " (cached)" : ""}`
              : isLive
              ? "Deep read-only audit of CPU, RAM, storage, SMART counters, power budget, firmware, and OS crash/boot history."
              : "Connect to a local Sentinel-PCC control plane to inspect live PC hardware and kernel sensors."}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={loading}
            onClick={() => void loadAudit(true)}
            className="btn-press inline-flex min-h-[36px] items-center gap-1.5 rounded-md border border-[#FF9900]/50 bg-[#FF9900]/15 px-3 text-xs font-semibold text-[#FFB84D] hover:bg-[#FF9900]/25 disabled:opacity-60"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} aria-hidden="true" />
            <span>{loading ? "Inspecting..." : "Re-run Deep Audit"}</span>
          </button>
          <button
            type="button"
            disabled={!audit}
            onClick={handleExportJson}
            className="btn-press inline-flex min-h-[36px] items-center gap-1.5 rounded-md border border-[#2A3441] bg-[#0F1B2A] px-3 text-xs font-medium text-[#CBD5E1] hover:border-[#414D5C] hover:text-white disabled:opacity-50"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Export JSON</span>
          </button>
        </div>
      </div>

      {/* Sub-navigation tabs */}
      <div
        role="tablist"
        aria-label="PC and kernel audit views"
        className="flex flex-wrap gap-1.5 rounded-lg border border-[#2A3441] bg-[#161E2D] p-1.5"
      >
        {tabs.map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setActiveTab(tab.id)}
              className={`inline-flex min-h-[34px] items-center gap-1.5 rounded-md px-3 text-xs font-medium transition-colors ${
                active
                  ? "bg-[#232F3E] text-white ring-1 ring-[#FF9900]/60"
                  : "text-[#94A3B8] hover:bg-[#1D283A] hover:text-white"
              }`}
            >
              <Icon className={`h-3.5 w-3.5 ${active ? "text-[#FF9900]" : "text-[#64748B]"}`} aria-hidden="true" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {error && (
        <div
          role="alert"
          className="rounded-lg border border-[#D91515]/50 bg-[#D91515]/12 px-4 py-3 text-xs text-[#FCA5A5]"
        >
          <strong>Audit request failed:</strong> {error}
        </div>
      )}

      {loading && !audit && (
        <div className="panel-surface flex flex-col items-center justify-center gap-3 py-14 text-center">
          <RefreshCw className="h-7 w-7 animate-spin text-[#FF9900]" aria-hidden="true" />
          <div className="text-sm font-medium text-white">Querying OS, CIM/WMI, storage, power &amp; event logs…</div>
          <div className="max-w-md text-xs text-[#94A3B8]">
            First uncached deep scan typically takes 5–20 seconds on Windows because it pulls kernel performance counters, battery XML, and 90-day boot/crash events. Subsequent loads hit the 15s cache.
          </div>
        </div>
      )}

      {audit && !audit.is_elevated && audit.unavailable_fields.length > 0 && (
        <div className="flex flex-wrap items-start justify-between gap-2 rounded-lg border border-[#FF9900]/35 bg-[#FF9900]/8 px-4 py-2.5 text-xs text-[#FFE0B2]">
          <div className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#FF9900]" aria-hidden="true" />
            <div>
              <span className="font-semibold text-white">Some kernel sensors are privilege-gated: </span>
              <span>{audit.elevation_hint}</span>
            </div>
          </div>
          <span className="rounded bg-[#0F1B2A] px-2 py-0.5 font-mono text-[11px] text-[#FFB84D]">
            {audit.unavailable_fields.length} gated
          </span>
        </div>
      )}

      {/* TAB 1: OVERVIEW & LIMITS */}
      {audit && adv && activeTab === "overview" && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            {/* Score & Replacement Verdict */}
            <div className="panel-surface flex flex-col justify-between gap-4 p-5 lg:col-span-5">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <div className="text-xs font-medium uppercase tracking-wider text-[#94A3B8]">
                    Overall System Health
                  </div>
                  <div className="mt-1 flex items-baseline gap-2.5">
                    <span className="font-mono text-4xl font-bold tabular-nums text-white">
                      {adv.overall_score}
                    </span>
                    <span className="text-sm text-[#94A3B8]">/ 100</span>
                    <span
                      className={`rounded border px-2 py-0.5 font-mono text-sm font-bold ${statusPillClasses(
                        adv.overall_score >= 85
                          ? "optimal"
                          : adv.overall_score >= 65
                          ? "warning"
                          : "critical"
                      )}`}
                    >
                      Grade {adv.grade}
                    </span>
                  </div>
                </div>
                <span className={`rounded-md border px-2.5 py-1 font-mono text-xs font-semibold ${vMeta.tone}`}>
                  {vMeta.label}
                </span>
              </div>
              <p className="text-xs leading-relaxed text-[#CBD5E1]">{adv.replacement_summary}</p>
              <div className="grid grid-cols-2 gap-2 border-t border-[#2A3441] pt-3 text-xs">
                <div>
                  <div className="text-[#94A3B8]">Estimated Age</div>
                  <div className="mt-0.5 font-mono font-semibold text-white">
                    {adv.estimated_age_years !== null ? `${safeFixed(adv.estimated_age_years, 2)} yrs` : "Unknown"}
                    <span className="ml-1.5 text-[10px] uppercase text-[#94A3B8]">({adv.age_confidence})</span>
                  </div>
                </div>
                <div>
                  <div className="text-[#94A3B8]">Expected Useful Life</div>
                  <div className="mt-0.5 font-mono font-semibold text-[#6EE7B7]">
                    {adv.expected_remaining_years_est}
                  </div>
                </div>
                <div className="col-span-2 text-[11px] text-[#94A3B8]">{adv.age_basis}</div>
              </div>
            </div>

            {/* Key Vital Counters */}
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:col-span-7">
              <div className="panel-surface p-3.5">
                <div className="text-[11px] text-[#94A3B8]">Power-On Boots ({audit.power_events.window_days}d)</div>
                <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-white">
                  {audit.power_events.power_on_boot_count ?? "N/A"}
                </div>
                <div className="mt-1 text-[11px] text-[#94A3B8]">
                  Clean stops: {audit.power_events.clean_shutdown_count ?? "N/A"}
                </div>
              </div>
              <div className="panel-surface p-3.5">
                <div className="text-[11px] text-[#94A3B8]">Unexpected Power Loss</div>
                <div
                  className={`mt-1 font-mono text-2xl font-bold tabular-nums ${
                    (audit.power_events.unexpected_shutdown_count ?? 0) > 0 ? "text-[#FFB84D]" : "text-[#6EE7B7]"
                  }`}
                >
                  {audit.power_events.unexpected_shutdown_count ?? "N/A"}
                </div>
                <div className="mt-1 text-[11px] text-[#94A3B8]">Kernel-Power Event 41</div>
              </div>
              <div className="panel-surface p-3.5">
                <div className="text-[11px] text-[#94A3B8]">BSOD / BugCheck</div>
                <div
                  className={`mt-1 font-mono text-2xl font-bold tabular-nums ${
                    (audit.power_events.bugcheck_bsod_count ?? 0) > 0 ? "text-[#FCA5A5]" : "text-[#6EE7B7]"
                  }`}
                >
                  {audit.power_events.bugcheck_bsod_count ?? "N/A"}
                </div>
                <div className="mt-1 text-[11px] text-[#94A3B8]">Event ID 1001 ({audit.power_events.window_days}d)</div>
              </div>
              <div className="panel-surface p-3.5">
                <div className="text-[11px] text-[#94A3B8]">Est. Peak Power</div>
                <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-[#FF9900]">
                  {safeFixed(adv.power_budget.peak_watts_est, 0)}W
                </div>
                <div className="mt-1 text-[11px] text-[#94A3B8]">
                  Rec. supply: {adv.power_budget.recommended_supply_watts}W
                </div>
              </div>
              <div className="panel-surface p-3.5">
                <div className="text-[11px] text-[#94A3B8]">Battery Health</div>
                <div
                  className={`mt-1 font-mono text-2xl font-bold tabular-nums ${
                    audit.battery.health_pct === null
                      ? "text-[#94A3B8]"
                      : audit.battery.health_pct < 65
                      ? "text-[#FCA5A5]"
                      : audit.battery.health_pct < 80
                      ? "text-[#FFB84D]"
                      : "text-[#6EE7B7]"
                  }`}
                >
                  {audit.battery.present && audit.battery.health_pct !== null
                    ? `${safeFixed(audit.battery.health_pct, 1)}%`
                    : audit.battery.present
                    ? "N/A"
                    : "AC Only"}
                </div>
                <div className="mt-1 text-[11px] text-[#94A3B8]">
                  {audit.battery.present && audit.battery.wear_pct !== null
                    ? `Wear: ${safeFixed(audit.battery.wear_pct, 1)}%`
                    : "Desktop / No battery"}
                </div>
              </div>
              <div className="panel-surface p-3.5">
                <div className="text-[11px] text-[#94A3B8]">Continuous Uptime</div>
                <div className="mt-1 font-mono text-xl font-bold tabular-nums text-white">
                  {formatDuration(audit.kernel.uptime_sec)}
                </div>
                <div className="mt-1 text-[11px] text-[#94A3B8]">
                  Boot: {formatDate(audit.kernel.boot_time_utc)}
                </div>
              </div>
            </div>
          </div>

          {/* System Designer Brief */}
          <div className="rounded-lg border border-[#539FE5]/35 bg-[#539FE5]/8 px-4 py-3 text-xs text-[#E2E8F0]">
            <span className="font-semibold text-[#7AB8F5]">System Designer Brief: </span>
            {adv.designer_brief}
          </div>

          {/* Component Health Breakdown */}
          <div className="panel-surface p-4">
            <h3 className="mb-3 text-sm font-semibold text-white">Subsystem Health Scores</h3>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
              {adv.component_scores.map((cs) => (
                <div key={cs.category} className="rounded-md border border-[#2A3441] bg-[#0F1B2A] p-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-medium text-[#E2E8F0]">{cs.category}</span>
                    <span className="font-mono text-xs font-bold tabular-nums text-white">
                      {cs.score !== null ? `${cs.score}/100` : "N/A"}
                    </span>
                  </div>
                  <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-[#1D283A]">
                    <div
                      className={`h-full rounded-full ${barColor(cs.status)}`}
                      style={{ width: `${cs.score ?? 0}%` }}
                    />
                  </div>
                  <div className="mt-1.5 text-[11px] text-[#94A3B8]">{cs.summary}</div>
                </div>
              ))}
            </div>
          </div>

          {/* Is It Under Perfect Limit? Matrix */}
          <div className="panel-surface overflow-hidden">
            <div className="border-b border-[#2A3441] px-4 py-3">
              <h3 className="text-sm font-semibold text-white">Is It Under the Perfect Limit?</h3>
              <p className="mt-0.5 text-xs text-[#94A3B8]">
                Deterministic engineering thresholds checked directly against measured OS &amp; firmware telemetry.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[680px] text-left text-xs">
                <thead className="bg-[#0F1B2A] text-[11px] uppercase tracking-wider text-[#94A3B8]">
                  <tr>
                    <th className="px-4 py-2.5">Metric</th>
                    <th className="px-4 py-2.5">Category</th>
                    <th className="px-4 py-2.5">Current</th>
                    <th className="px-4 py-2.5">Ideal Limit</th>
                    <th className="px-4 py-2.5">Status</th>
                    <th className="px-4 py-2.5">Engineering Note</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#2A3441]">
                  {adv.limit_checks.map((item) => (
                    <tr key={item.id} className="hover:bg-[#1D283A]/45">
                      <td className="px-4 py-2.5 font-medium text-white">{item.metric}</td>
                      <td className="px-4 py-2.5 text-[#94A3B8]">{item.category}</td>
                      <td className="px-4 py-2.5 font-mono tabular-nums text-[#E2E8F0]">
                        {item.current_display}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[#94A3B8]">{item.ideal_limit}</td>
                      <td className="px-4 py-2.5">
                        <span
                          className={`inline-block rounded border px-2 py-0.5 font-mono text-[10px] font-semibold ${statusPillClasses(
                            item.status
                          )}`}
                        >
                          {statusLabel(item.status)}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 text-[#94A3B8]">{item.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Upgrade / Replacement Recommendations */}
          <div className="panel-surface p-4">
            <div className="mb-3 flex items-center gap-2">
              <Wrench className="h-4 w-4 text-[#FF9900]" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-white">Actionable Upgrade &amp; Maintenance Plan</h3>
            </div>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              {adv.recommendations.map((rec, idx) => (
                <div key={`${rec.component}-${idx}`} className="rounded-md border border-[#2A3441] bg-[#0F1B2A] p-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-white">{rec.title}</span>
                    <span
                      className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${statusPillClasses(
                        rec.priority === "critical"
                          ? "critical"
                          : rec.priority === "high" || rec.priority === "medium"
                          ? "warning"
                          : "optimal"
                      )}`}
                    >
                      {rec.priority}
                    </span>
                  </div>
                  <div className="mt-1 text-[11px] text-[#94A3B8]">{rec.rationale}</div>
                  <div className="mt-2 rounded bg-[#161E2D] px-2.5 py-1.5 text-[11px] text-[#E2E8F0]">
                    <span className="font-semibold text-[#6EE7B7]">Action: </span>
                    {rec.suggested_action}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: CPU, RAM & KERNEL */}
      {audit && activeTab === "compute" && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {/* CPU Deep Card */}
            <div className="panel-surface space-y-3 p-4">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Cpu className="h-4 w-4 text-[#FF9900]" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-white">Processor (CPU)</h3>
                </div>
                <span className="font-mono text-sm font-bold text-[#FFB84D]">
                  {safeFixed(audit.cpu.utilization_pct, 1)}% Load
                </span>
              </div>
              <div className="text-xs font-medium text-[#E2E8F0]">{audit.cpu.name ?? "Unknown CPU"}</div>
              <div className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-3">
                <InfoCell label="Cores / Threads" value={`${audit.cpu.physical_cores ?? "?"}C / ${audit.cpu.logical_processors}T`} />
                <InfoCell label="Architecture" value={audit.cpu.architecture ?? "Unknown"} />
                <InfoCell label="Socket" value={audit.cpu.socket ?? "N/A"} />
                <InfoCell
                  label="Current / Max Clock"
                  value={
                    audit.cpu.current_clock_mhz
                      ? `${safeFixed(audit.cpu.current_clock_mhz, 0)} / ${safeFixed(audit.cpu.max_clock_mhz ?? audit.cpu.current_clock_mhz, 0)} MHz`
                      : "N/A"
                  }
                />
                <InfoCell
                  label="L2 / L3 Cache"
                  value={`${audit.cpu.l2_cache_kb ? `${safeFixed(audit.cpu.l2_cache_kb / 1024, 1)} MB` : "N/A"} / ${
                    audit.cpu.l3_cache_kb ? `${safeFixed(audit.cpu.l3_cache_kb / 1024, 1)} MB` : "N/A"
                  }`}
                />
                <InfoCell
                  label="Queue Length"
                  value={audit.cpu.processor_queue_length !== null ? String(audit.cpu.processor_queue_length) : "N/A"}
                />
                <InfoCell
                  label="Temperature"
                  value={audit.cpu.temperature_c !== null ? `${safeFixed(audit.cpu.temperature_c, 1)} °C` : "Admin Required"}
                />
                <InfoCell
                  label="Virtualization"
                  value={
                    audit.cpu.virtualization_enabled
                      ? "VT-x / AMD-V On"
                      : audit.platform_firmware.hypervisor_present
                      ? "Hypervisor Active"
                      : "Off / Unknown"
                  }
                />
                <InfoCell label="Vendor" value={audit.cpu.manufacturer ?? "N/A"} />
              </div>
            </div>

            {/* Kernel Runtime Card */}
            <div className="panel-surface space-y-3 p-4">
              <div className="flex items-center gap-2">
                <Activity className="h-4 w-4 text-[#539FE5]" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-white">Kernel &amp; Scheduler Telemetry</h3>
              </div>
              <div className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-3">
                <InfoCell label="Kernel" value={audit.kernel_version} />
                <InfoCell label="OS Build" value={audit.os_build ?? audit.os_version} />
                <InfoCell label="Page Size" value={audit.kernel.page_size_bytes ? `${audit.kernel.page_size_bytes} B` : "N/A"} />
                <InfoCell label="Active Processes" value={audit.kernel.process_count !== null ? String(audit.kernel.process_count) : "N/A"} />
                <InfoCell label="Active Threads" value={audit.kernel.thread_count !== null ? String(audit.kernel.thread_count) : "N/A"} />
                <InfoCell label="TCP Established" value={String(audit.kernel.tcp_established)} />
                <InfoCell
                  label="Ctx Switches / sec"
                  value={audit.kernel.context_switches_per_sec !== null ? Math.round(audit.kernel.context_switches_per_sec).toLocaleString() : "N/A"}
                />
                <InfoCell
                  label="Interrupts / sec"
                  value={audit.kernel.interrupts_per_sec !== null ? Math.round(audit.kernel.interrupts_per_sec).toLocaleString() : "N/A"}
                />
                <InfoCell
                  label="System Calls / sec"
                  value={audit.kernel.system_calls_per_sec !== null ? Math.round(audit.kernel.system_calls_per_sec).toLocaleString() : "N/A"}
                />
                <InfoCell label="Uptime" value={formatDuration(audit.kernel.uptime_sec)} />
                <InfoCell label="Sentinel RSS" value={`${safeFixed(audit.kernel.process_rss_mb, 1)} MB`} />
                <InfoCell label="Python Runtime" value={audit.kernel.python_version} />
              </div>
            </div>
          </div>

          {/* Memory & DIMM Slot Map */}
          <div className="panel-surface space-y-4 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <MemoryStick className="h-4 w-4 text-[#2ECC71]" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-white">Memory (RAM) &amp; Physical DIMM Map</h3>
              </div>
              <span className="font-mono text-xs text-[#CBD5E1]">
                {safeFixed(audit.memory.used_gb, 2)} / {safeFixed(audit.memory.total_gb, 2)} GB ({safeFixed(audit.memory.utilization_pct, 1)}%)
              </span>
            </div>

            <div className="h-3 w-full overflow-hidden rounded-full bg-[#0F1B2A]">
              <div
                className={`h-full rounded-full ${barColor(
                  audit.memory.utilization_pct >= 90
                    ? "critical"
                    : audit.memory.utilization_pct >= 80
                    ? "warning"
                    : "optimal"
                )}`}
                style={{ width: `${Math.min(100, audit.memory.utilization_pct)}%` }}
              />
            </div>

            <div className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-4 lg:grid-cols-6">
              <InfoCell label="Available RAM" value={`${safeFixed(audit.memory.available_gb, 2)} GB`} />
              <InfoCell
                label="DIMM Slots Used"
                value={`${audit.memory.populated_slots} / ${audit.memory.total_slots ?? audit.memory.populated_slots}`}
              />
              <InfoCell label="Channel Mode" value={audit.memory.channel_mode_hint ?? "N/A"} />
              <InfoCell
                label="Max Bandwidth (est)"
                value={audit.memory.theoretical_bandwidth_gbs ? `${safeFixed(audit.memory.theoretical_bandwidth_gbs, 1)} GB/s` : "N/A"}
              />
              <InfoCell
                label="Max Supported"
                value={audit.memory.max_supported_gb ? `${safeFixed(audit.memory.max_supported_gb, 0)} GB` : "N/A"}
              />
              <InfoCell
                label="Swap / Pagefile"
                value={
                  audit.memory.swap_total_gb !== null
                    ? `${safeFixed(audit.memory.swap_used_gb ?? 0, 1)} / ${safeFixed(audit.memory.swap_total_gb, 1)} GB`
                    : "N/A"
                }
              />
            </div>

            {audit.memory.modules.length > 0 && (
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                {audit.memory.modules.map((mod, idx) => (
                  <div key={`${mod.slot}-${idx}`} className="rounded-md border border-[#2ECC71]/35 bg-[#0F1B2A] p-3">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-xs font-semibold text-[#6EE7B7]">{mod.slot}</span>
                      <span className="font-mono text-sm font-bold text-white">{safeFixed(mod.capacity_gb, 0)} GB</span>
                    </div>
                    <div className="mt-1.5 space-y-0.5 text-[11px] text-[#94A3B8]">
                      <div>
                        {mod.memory_type ?? "RAM"} · {mod.form_factor ?? "Module"} ·{" "}
                        {mod.configured_speed_mts || mod.speed_mts ? `${mod.configured_speed_mts || mod.speed_mts} MT/s` : "--"}
                      </div>
                      <div className="truncate font-mono text-[#CBD5E1]">{mod.part_number ?? "Part N/A"}</div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: STORAGE & SMART */}
      {audit && activeTab === "storage" && (
        <div className="space-y-4">
          <div className="panel-surface space-y-3 p-4">
            <div className="flex items-center gap-2">
              <HardDrive className="h-4 w-4 text-[#FF9900]" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-white">Physical Drives &amp; SMART Reliability</h3>
            </div>
            {audit.physical_disks.length === 0 ? (
              <div className="text-xs text-[#94A3B8]">No physical disk inventory exposed on this host.</div>
            ) : (
              <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                {audit.physical_disks.map((d, idx) => (
                  <div key={`${d.model}-${idx}`} className="rounded-md border border-[#2A3441] bg-[#0F1B2A] p-4">
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="text-sm font-semibold text-white">{d.model}</div>
                        <div className="mt-0.5 font-mono text-[11px] text-[#94A3B8]">
                          {d.media_type ?? "?"} · {d.bus_type ?? "?"} · {d.size_gb ? `${safeFixed(d.size_gb, 1)} GB` : "?"} · FW{" "}
                          {d.firmware_version ?? "N/A"}
                        </div>
                      </div>
                      <span
                        className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold ${statusPillClasses(
                          (d.health_status ?? "").toLowerCase() === "healthy" ? "optimal" : "warning"
                        )}`}
                      >
                        {d.health_status ?? d.operational_status ?? "UNKNOWN"}
                      </span>
                    </div>

                    <div className="mt-3 grid grid-cols-2 gap-2 text-xs sm:grid-cols-3">
                      <InfoCell label="Power-On Hours" value={d.power_on_hours !== null ? `${d.power_on_hours.toLocaleString()} h` : d.smart_status === "permission_denied" ? "Admin Req." : "N/A"} />
                      <InfoCell label="Power Cycles" value={d.power_cycles !== null ? String(d.power_cycles) : d.smart_status === "permission_denied" ? "Admin Req." : "N/A"} />
                      <InfoCell label="SSD Wear Used" value={d.wear_pct !== null ? `${safeFixed(d.wear_pct, 0)}%` : d.smart_status === "permission_denied" ? "Admin Req." : "N/A"} />
                      <InfoCell label="Drive Temp" value={d.temperature_c !== null ? `${safeFixed(d.temperature_c, 0)} °C` : d.smart_status === "permission_denied" ? "Admin Req." : "N/A"} />
                      <InfoCell
                        label="Uncorrected Errors"
                        value={
                          d.read_errors_uncorrected !== null || d.write_errors_uncorrected !== null
                            ? String((d.read_errors_uncorrected ?? 0) + (d.write_errors_uncorrected ?? 0))
                            : d.smart_status === "permission_denied"
                            ? "Admin Req."
                            : "N/A"
                        }
                      />
                      <InfoCell
                        label="Max Read/Write"
                        value={
                          d.read_latency_max_ms !== null || d.write_latency_max_ms !== null
                            ? `${d.read_latency_max_ms ?? 0} / ${d.write_latency_max_ms ?? 0} ms`
                            : d.smart_status === "permission_denied"
                            ? "Admin Req."
                            : "N/A"
                        }
                      />
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            <div className="panel-surface space-y-3 p-4 lg:col-span-8">
              <h3 className="text-sm font-semibold text-white">Mounted Partitions &amp; Free Space Headroom</h3>
              <div className="space-y-3">
                {audit.storage_partitions.map((p) => {
                  const st: LimitStatus = p.free_pct < 10 ? "critical" : p.free_pct < 20 ? "warning" : "optimal";
                  return (
                    <div key={p.mount} className="rounded-md border border-[#2A3441] bg-[#0F1B2A] p-3">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                        <span className="font-mono font-semibold text-white">{p.mount}</span>
                        <span className="font-mono text-[#CBD5E1]">
                          {safeFixed(p.used_gb, 1)} / {safeFixed(p.total_gb, 1)} GB ({safeFixed(p.free_gb, 1)} GB free · {safeFixed(p.free_pct, 1)}%)
                        </span>
                      </div>
                      <div className="mt-2 h-2 w-full overflow-hidden rounded-full bg-[#1D283A]">
                        <div className={`h-full rounded-full ${barColor(st)}`} style={{ width: `${Math.min(100, p.utilization_pct)}%` }} />
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            <div className="panel-surface space-y-2 p-4 lg:col-span-4">
              <h3 className="text-sm font-semibold text-white">Live Disk I/O Queue</h3>
              <div className="grid grid-cols-2 gap-2 text-xs">
                <InfoCell label="Queue Length" value={audit.disk_io.current_disk_queue_length !== null ? safeFixed(audit.disk_io.current_disk_queue_length, 1) : "N/A"} />
                <InfoCell label="Busy Time" value={audit.disk_io.pct_disk_time !== null ? `${safeFixed(audit.disk_io.pct_disk_time, 1)}%` : "N/A"} />
                <InfoCell label="Read MB/s" value={audit.disk_io.read_mb_per_sec !== null ? safeFixed(audit.disk_io.read_mb_per_sec, 2) : "N/A"} />
                <InfoCell label="Write MB/s" value={audit.disk_io.write_mb_per_sec !== null ? safeFixed(audit.disk_io.write_mb_per_sec, 2) : "N/A"} />
                <InfoCell label="Avg Read Lat" value={audit.disk_io.avg_read_ms !== null ? `${safeFixed(audit.disk_io.avg_read_ms, 2)} ms` : "N/A"} />
                <InfoCell label="Avg Write Lat" value={audit.disk_io.avg_write_ms !== null ? `${safeFixed(audit.disk_io.avg_write_ms, 2)} ms` : "N/A"} />
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: POWER & BOOT EVENTS */}
      {audit && adv && activeTab === "power" && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {/* Battery Card */}
            <div className="panel-surface space-y-3 p-4">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <BatteryCharging className="h-4 w-4 text-[#2ECC71]" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-white">Battery &amp; AC Health</h3>
                </div>
                {audit.battery.active_power_plan && (
                  <span className="rounded border border-[#2A3441] bg-[#0F1B2A] px-2 py-0.5 font-mono text-[11px] text-[#CBD5E1]">
                    Plan: {audit.battery.active_power_plan}
                  </span>
                )}
              </div>
              {audit.battery.present ? (
                <>
                  <div className="flex items-baseline justify-between">
                    <span className="text-xs text-[#CBD5E1]">{audit.battery.name ?? "Internal Battery"}</span>
                    <span className="font-mono text-lg font-bold text-white">
                      {audit.battery.health_pct !== null ? `${safeFixed(audit.battery.health_pct, 1)}% Health` : "Health N/A"}
                    </span>
                  </div>
                  <div className="h-3 w-full overflow-hidden rounded-full bg-[#0F1B2A]">
                    <div
                      className={`h-full rounded-full ${barColor(
                        audit.battery.health_pct === null
                          ? "unavailable"
                          : audit.battery.health_pct < 65
                          ? "critical"
                          : audit.battery.health_pct < 80
                          ? "warning"
                          : "optimal"
                      )}`}
                      style={{ width: `${Math.min(100, audit.battery.health_pct ?? 0)}%` }}
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-3">
                    <InfoCell label="Current Charge" value={audit.battery.charge_pct !== null ? `${safeFixed(audit.battery.charge_pct, 0)}%` : "N/A"} />
                    <InfoCell label="Design Capacity" value={audit.battery.design_capacity_mwh ? `${audit.battery.design_capacity_mwh.toLocaleString()} mWh` : "N/A"} />
                    <InfoCell label="Full Charge Now" value={audit.battery.full_charge_capacity_mwh ? `${audit.battery.full_charge_capacity_mwh.toLocaleString()} mWh` : "N/A"} />
                    <InfoCell label="Wear Level" value={audit.battery.wear_pct !== null ? `${safeFixed(audit.battery.wear_pct, 1)}%` : "N/A"} />
                    <InfoCell label="Cycle Count" value={audit.battery.cycle_count !== null && audit.battery.cycle_count > 0 ? String(audit.battery.cycle_count) : "0 / Unreported"} />
                    <InfoCell label="Voltage" value={audit.battery.voltage_mv ? `${safeFixed(audit.battery.voltage_mv / 1000, 2)} V` : "N/A"} />
                  </div>
                  <div className="text-[11px] text-[#94A3B8]">
                    Status: {audit.battery.status_label ?? "Unknown"} · Source: {audit.battery.battery_source ?? "OS"}
                  </div>
                </>
              ) : (
                <div className="rounded-md border border-[#2A3441] bg-[#0F1B2A] p-4 text-xs text-[#94A3B8]">
                  No battery detected — host appears to be desktop/server AC powered.
                </div>
              )}
            </div>

            {/* Power Budget Estimator */}
            <div className="panel-surface space-y-3 p-4">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Zap className="h-4 w-4 text-[#FF9900]" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-white">Power Envelope Estimate</h3>
                </div>
                <span className="rounded border border-[#FF9900]/40 bg-[#FF9900]/10 px-2 py-0.5 font-mono text-[10px] uppercase text-[#FFB84D]">
                  Heuristic Budget
                </span>
              </div>
              <div className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-4">
                <InfoCell label="Idle (est)" value={`${safeFixed(adv.power_budget.idle_watts_est, 0)} W`} />
                <InfoCell label="Typical (est)" value={`${safeFixed(adv.power_budget.typical_load_watts_est, 0)} W`} />
                <InfoCell label="Peak (est)" value={`${safeFixed(adv.power_budget.peak_watts_est, 0)} W`} />
                <InfoCell label="Rec. Supply" value={`${adv.power_budget.recommended_supply_watts} W`} />
              </div>

              <div className="flex h-3.5 w-full overflow-hidden rounded-full bg-[#0F1B2A]">
                {powerBreakdown.map((seg, i) =>
                  seg.watts > 0 ? (
                    <div
                      key={seg.component}
                      title={`${seg.component}: ${seg.watts} W`}
                      className={`h-full ${barColors[i % barColors.length]}`}
                      style={{ width: `${(seg.watts / totalPowerSum) * 100}%` }}
                    />
                  ) : null
                )}
              </div>

              <div className="grid grid-cols-1 gap-1.5 text-[11px] sm:grid-cols-2">
                {powerBreakdown.map((seg, i) => (
                  <div key={seg.component} className="flex items-center justify-between rounded bg-[#0F1B2A] px-2.5 py-1.5">
                    <span className="flex items-center gap-2 text-[#CBD5E1]">
                      <span className={`inline-block h-2 w-2 rounded-full ${barColors[i % barColors.length]}`} />
                      {seg.component}
                    </span>
                    <span className="font-mono font-semibold text-white">{safeFixed(seg.watts, 1)} W</span>
                  </div>
                ))}
              </div>
              <p className="text-[11px] text-[#94A3B8]">{adv.power_budget.note}</p>
            </div>
          </div>

          {/* 90-Day Power & Crash Event Log */}
          <div className="panel-surface space-y-3 p-4">
            <div className="flex items-center gap-2">
              <Power className="h-4 w-4 text-[#539FE5]" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-white">
                OS Power-On, Shutdown &amp; Crash History ({audit.power_events.window_days} Days)
              </h3>
            </div>
            <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
              <InfoCell
                label="Power-On Boots (ID 6005)"
                value={audit.power_events.power_on_boot_count !== null ? String(audit.power_events.power_on_boot_count) : "Unavailable"}
              />
              <InfoCell
                label="Clean Shutdowns (ID 6006)"
                value={audit.power_events.clean_shutdown_count !== null ? String(audit.power_events.clean_shutdown_count) : "Unavailable"}
              />
              <InfoCell
                label="Unexpected Loss (ID 41)"
                value={audit.power_events.unexpected_shutdown_count !== null ? String(audit.power_events.unexpected_shutdown_count) : "Unavailable"}
              />
              <InfoCell
                label="BugCheck / BSOD (ID 1001)"
                value={audit.power_events.bugcheck_bsod_count !== null ? String(audit.power_events.bugcheck_bsod_count) : "Unavailable"}
              />
            </div>
            {audit.power_events.event_log_accessible && (
              <div className="text-[11px] text-[#94A3B8]">
                Window sample: {formatDate(audit.power_events.oldest_boot_in_window_utc)} →{" "}
                {formatDate(audit.power_events.latest_boot_utc)} (capped at 500 recent events; source:{" "}
                {audit.power_events.source}).
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 5: FIRMWARE, GPU, NET & SOURCES */}
      {audit && activeTab === "platform" && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {/* Platform & Security */}
            <div className="panel-surface space-y-3 p-4">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-[#2ECC71]" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-white">Motherboard, BIOS &amp; Security Posture</h3>
              </div>
              <div className="grid grid-cols-2 gap-2 text-xs">
                <InfoCell label="System" value={`${audit.platform_firmware.system_manufacturer ?? ""} ${audit.platform_firmware.system_model ?? ""}`.trim() || "N/A"} />
                <InfoCell label="Motherboard" value={`${audit.platform_firmware.motherboard_manufacturer ?? ""} ${audit.platform_firmware.motherboard_product ?? ""}`.trim() || "N/A"} />
                <InfoCell label="BIOS Version" value={audit.platform_firmware.bios_version ?? "N/A"} />
                <InfoCell label="BIOS Release Date" value={formatDate(audit.platform_firmware.bios_release_date)} />
                <InfoCell label="OS Install Date" value={formatDate(audit.platform_firmware.os_install_date)} />
                <InfoCell label="Hypervisor Present" value={audit.platform_firmware.hypervisor_present === null ? "N/A" : audit.platform_firmware.hypervisor_present ? "Yes" : "No"} />
                <InfoCell label="UEFI Secure Boot" value={audit.platform_firmware.secure_boot_enabled === null ? "Admin Required" : audit.platform_firmware.secure_boot_enabled ? "Enabled" : "Disabled"} />
                <InfoCell label="TPM Module" value={audit.platform_firmware.tpm_present === null ? "Admin Required" : audit.platform_firmware.tpm_enabled ? `Enabled (${audit.platform_firmware.tpm_version ?? "TPM"})` : "Disabled"} />
                <InfoCell label="VBS / Device Guard" value={audit.platform_firmware.vbs_status ?? "N/A"} />
                <InfoCell label="HVCI Memory Integrity" value={audit.platform_firmware.hvci_running === null ? "N/A" : audit.platform_firmware.hvci_running ? "Running" : "Stopped"} />
              </div>
            </div>

            {/* GPUs */}
            <div className="panel-surface space-y-3 p-4">
              <div className="flex items-center gap-2">
                <Monitor className="h-4 w-4 text-[#539FE5]" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-white">Graphics Adapters (GPU)</h3>
              </div>
              {audit.gpus.length === 0 ? (
                <div className="text-xs text-[#94A3B8]">No GPU devices reported.</div>
              ) : (
                <div className="space-y-3">
                  {audit.gpus.map((g, idx) => (
                    <div key={`${g.name}-${idx}`} className="rounded-md border border-[#2A3441] bg-[#0F1B2A] p-3">
                      <div className="text-xs font-semibold text-white">{g.name}</div>
                      <div className="mt-2 grid grid-cols-2 gap-2 text-xs sm:grid-cols-3">
                        <InfoCell label="Driver" value={g.driver_version ?? "N/A"} />
                        <InfoCell label="Driver Date" value={formatDate(g.driver_date)} />
                        <InfoCell label="Display" value={g.resolution ? `${g.resolution} @ ${g.refresh_rate_hz ?? "?"}Hz` : "Headless"} />
                        <InfoCell label="VRAM" value={g.vram_total_mb ? `${g.vram_used_mb ?? 0} / ${g.vram_total_mb} MB` : g.adapter_ram_mb ? `${g.adapter_ram_mb} MB (reported)` : "Shared / N/A"} />
                        <InfoCell label="GPU Temp" value={g.temperature_c !== null ? `${safeFixed(g.temperature_c, 0)} °C` : "N/A"} />
                        <InfoCell label="GPU Power" value={g.power_draw_watts !== null ? `${safeFixed(g.power_draw_watts, 1)} W` : "N/A"} />
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Network Interfaces */}
          <div className="panel-surface overflow-hidden">
            <div className="flex items-center gap-2 border-b border-[#2A3441] px-4 py-3">
              <Network className="h-4 w-4 text-[#FF9900]" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-white">Network Adapters &amp; Link Health</h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[680px] text-left text-xs">
                <thead className="bg-[#0F1B2A] text-[11px] uppercase tracking-wider text-[#94A3B8]">
                  <tr>
                    <th className="px-4 py-2">Adapter</th>
                    <th className="px-4 py-2">Status</th>
                    <th className="px-4 py-2">Speed</th>
                    <th className="px-4 py-2">MAC</th>
                    <th className="px-4 py-2">RX / TX</th>
                    <th className="px-4 py-2">Drops (RX/TX)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#2A3441]">
                  {audit.network_interfaces.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-4 py-3 text-[#94A3B8]">
                        No network adapter telemetry exposed.
                      </td>
                    </tr>
                  ) : (
                    audit.network_interfaces.map((n, idx) => (
                      <tr key={`${n.name}-${idx}`}>
                        <td className="px-4 py-2">
                          <div className="font-medium text-white">{n.name}</div>
                          <div className="text-[11px] text-[#94A3B8]">{n.description ?? n.media_type ?? ""}</div>
                        </td>
                        <td className="px-4 py-2">
                          <span
                            className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${statusPillClasses(
                              (n.status ?? "").toLowerCase() === "up" ? "optimal" : "unavailable"
                            )}`}
                          >
                            {n.status ?? "Unknown"}
                          </span>
                        </td>
                        <td className="px-4 py-2 font-mono text-[#CBD5E1]">
                          {n.link_speed_mbps ? `${safeFixed(n.link_speed_mbps, 0)} Mbps` : "--"}
                        </td>
                        <td className="px-4 py-2 font-mono text-[#94A3B8]">{n.mac_address ?? "--"}</td>
                        <td className="px-4 py-2 font-mono text-[#CBD5E1]">
                          {formatBytes(n.rx_bytes)} / {formatBytes(n.tx_bytes)}
                        </td>
                        <td className="px-4 py-2 font-mono text-[#94A3B8]">
                          {n.rx_errors ?? 0} / {n.tx_errors ?? 0}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Transparent Data Sources Audit */}
          <div className="panel-surface p-4">
            <h3 className="mb-3 text-sm font-semibold text-white">Kernel Probe &amp; Privilege Audit</h3>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
              {audit.data_sources.map((src) => (
                <div key={src.source} className="flex items-start gap-2 rounded-md border border-[#2A3441] bg-[#0F1B2A] p-2.5 text-xs">
                  {src.status === "ok" ? (
                    <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#2ECC71]" aria-hidden="true" />
                  ) : (
                    <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#FF9900]" aria-hidden="true" />
                  )}
                  <div className="min-w-0">
                    <div className="truncate font-mono text-[11px] text-white">{src.source}</div>
                    <div className="text-[10px] text-[#94A3B8]">
                      {src.status}
                      {src.detail ? ` · ${src.detail}` : ""}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function InfoCell({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-md border border-[#2A3441] bg-[#0F1B2A] px-2.5 py-2">
      <div className="text-[10px] uppercase tracking-wide text-[#94A3B8]">{label}</div>
      <div className="mt-0.5 truncate font-mono text-xs font-medium text-white" title={value}>
        {value}
      </div>
    </div>
  );
}
