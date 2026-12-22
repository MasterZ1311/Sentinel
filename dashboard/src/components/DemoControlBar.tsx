import {
  AlertOctagon,
  ChevronDown,
  ChevronUp,
  Cpu,
  Database,
  Flame,
  FlaskConical,
  GitCommit,
  KeyRound,
  Loader2,
  Lock,
  Radar,
  Repeat,
  RotateCcw,
  ShieldAlert,
} from "lucide-react";
import { useState, type ReactNode } from "react";
import type { DemoScenarioId, MonitorStatus } from "../types";

interface DemoControlBarProps {
  isLive: boolean;
  isProdMode: boolean;
  isPushMode?: boolean;
  shadowMode?: boolean;
  monitorStatus?: MonitorStatus;
  busyScenario: DemoScenarioId | "reset" | "scan" | null;
  statusBanner: { tone: "info" | "success" | "warn" | "error"; text: string } | null;
  onTrigger: (scenario: DemoScenarioId) => void;
  onScan: () => void;
  onReset: () => void;
  onOpenSimulator?: () => void;
  onOpenTokenSettings?: () => void;
}

interface ScenarioAction {
  id: DemoScenarioId;
  label: string;
  mechanism: string;
  icon: ReactNode;
  hoverClass: string;
}

const SCENARIOS: ScenarioAction[] = [
  {
    id: "oom_leak",
    label: "Memory Leak",
    mechanism: "Auto-restart service",
    icon: <Flame className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />,
    hoverClass: "hover:border-amber-500/50 hover:bg-amber-500/10",
  },
  {
    id: "bad_deploy_sha",
    label: "Bad Code Deploy",
    mechanism: "Needs human approval",
    icon: <GitCommit className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />,
    hoverClass: "hover:border-amber-500/50 hover:bg-amber-500/10",
  },
  {
    id: "db_pool_saturation",
    label: "Database Overload",
    mechanism: "Blocked safely (N-1)",
    icon: <Database className="h-3.5 w-3.5 text-red-400" aria-hidden="true" />,
    hoverClass: "hover:border-red-500/50 hover:bg-red-500/10",
  },
  {
    id: "ai_oops_poison",
    label: "Prompt Attack",
    mechanism: "Blocked by security gate",
    icon: <ShieldAlert className="h-3.5 w-3.5 text-red-400" aria-hidden="true" />,
    hoverClass: "hover:border-red-500/50 hover:bg-red-500/10",
  },
  {
    id: "traffic_spike",
    label: "Traffic Spike",
    mechanism: "Auto-scale capacity",
    icon: <Cpu className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />,
    hoverClass: "hover:border-emerald-500/50 hover:bg-emerald-500/10",
  },
  {
    id: "repeat_oom_latch",
    label: "Repeat Crash (3x)",
    mechanism: "Loop lockout guard",
    icon: <Repeat className="h-3.5 w-3.5 text-red-400" aria-hidden="true" />,
    hoverClass: "hover:border-red-500/50 hover:bg-red-500/10",
  },
];

export function DemoControlBar({
  isLive,
  isProdMode,
  isPushMode = false,
  shadowMode = false,
  monitorStatus,
  busyScenario,
  statusBanner,
  onTrigger,
  onScan,
  onReset,
  onOpenSimulator,
  onOpenTokenSettings,
}: DemoControlBarProps) {
  const isBusy = busyScenario !== null;
  const actionsDisabled = !isLive || isBusy;
  const [scenariosOpen, setScenariosOpen] = useState(false);

  const needsAuthCta =
    Boolean(onOpenTokenSettings) &&
    statusBanner?.tone === "error" &&
    (statusBanner.text.includes("401") ||
      statusBanner.text.includes("403") ||
      statusBanner.text.includes("Authentication") ||
      statusBanner.text.includes("Forbidden") ||
      statusBanner.text.includes("X-Control-Plane-Token"));

  const hideSandboxSimulations = !isLive || isProdMode || isPushMode;

  return (
    <section
      aria-label="Service Scan and Live Operations"
      className="panel-surface p-4"
    >
      {hideSandboxSimulations ? (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-[#2ECC71]/35 bg-[#2ECC71]/10 text-[#2ECC71]">
              <Lock className="h-4 w-4" aria-hidden="true" />
            </div>
            <div>
              <h2 className="text-sm font-semibold text-white">
                {!isLive
                  ? "Control Plane Disconnected"
                  : shadowMode
                  ? "Production Guardrail (Shadow Audit)"
                  : monitorStatus?.running
                  ? "Production Auto-Scan Active"
                  : isPushMode
                  ? "Plug & Play Live Control Plane"
                  : "Production Mode (Manual / On-Demand Scans)"}
              </h2>
              <p className="text-xs text-[#94A3B8]">
                {!isLive
                  ? "Connect to your local or remote Sentinel-PCC backend to scan live services and verify remediations."
                  : shadowMode
                  ? "Fault simulations are disabled in production. TVK checks & dry-runs verify proposals without mutating infrastructure."
                  : monitorStatus?.running
                  ? `Fault simulations are disabled in production. Automated TVK-gated scans run every ${monitorStatus.interval_sec}s (${monitorStatus.scans_completed} completed).`
                  : isPushMode
                  ? "Listening for real telemetry via /api/v1/telemetry/ingest/auto."
                  : "Fault simulations are disabled in production. Background auto-polling is off; trigger TVK-gated scans on demand or via telemetry push ingest."}
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={actionsDisabled}
              onClick={onScan}
              title="Run an immediate health scan across services"
              className="btn-press inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded-md bg-[#FF9900] px-3.5 text-xs font-semibold text-[#0F141A] hover:bg-[#EC7211] disabled:opacity-55"
            >
              {busyScenario === "scan" ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <Radar className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              <span>Scan Services</span>
            </button>
            {onOpenSimulator && (
              <button
                type="button"
                disabled={!isLive}
                onClick={onOpenSimulator}
                title="Test any proposed remediation non-mutating against N-1 capacity and Taint gates"
                className="btn-press inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded-md border border-[#539FE5]/45 bg-[#0F1B2A] px-3 text-xs font-medium text-[#7AB8F5] hover:bg-[#539FE5]/15 disabled:opacity-55"
              >
                <FlaskConical className="h-3.5 w-3.5" aria-hidden="true" />
                <span>What-If Simulator</span>
              </button>
            )}
            <span className="rounded border border-[#2ECC71]/35 bg-[#2ECC71]/10 px-2.5 py-1 font-mono text-[11px] font-medium text-[#6EE7B7]">
              {!isLive ? "OFFLINE" : isProdMode ? "PROD GUARD ON" : "PUSH INGEST MODE"}
            </span>
          </div>
        </div>
      ) : (
        <div className="space-y-3">
          <div className="flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
            <div className="flex min-w-0 items-center gap-2.5">
              <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-[#2A3441] bg-[#0F1B2A] text-[#FF9900]">
                <AlertOctagon className="h-4 w-4" aria-hidden="true" />
              </div>
              <div className="min-w-0">
                <h2 className="text-sm font-semibold text-white">
                  Actions &amp; Isolated Sandbox Simulator
                </h2>
                <p className="text-xs text-[#94A3B8]">
                  Run an immediate telemetry scan or inject scenarios into the isolated sandbox
                  {monitorStatus
                    ? ` (${monitorStatus.scans_completed} scans run, ${monitorStatus.autonomous_triggers} auto-fixes; ${
                        monitorStatus.running ? `auto-scan every ${monitorStatus.interval_sec}s` : "manual scan mode"
                      }).`
                    : "."}
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={isBusy}
                onClick={onScan}
                title="Scan live metrics and verify any needed remediation"
                className="btn-press inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded-md bg-[#FF9900] px-3.5 text-xs font-semibold text-[#0F141A] hover:bg-[#EC7211] disabled:opacity-55"
              >
                {busyScenario === "scan" ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <Radar className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                <span>Scan Services</span>
              </button>

              <button
                type="button"
                aria-expanded={scenariosOpen}
                onClick={() => setScenariosOpen((prev) => !prev)}
                className="btn-press inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded-md border border-[#2A3441] bg-[#0F1B2A] px-3 text-xs font-medium text-[#E5E7EB] hover:border-[#414D5C] hover:bg-[#1E2A3A]"
              >
                <span>Test Scenarios ({SCENARIOS.length})</span>
                {scenariosOpen ? (
                  <ChevronUp className="h-3.5 w-3.5 text-[#94A3B8]" aria-hidden="true" />
                ) : (
                  <ChevronDown className="h-3.5 w-3.5 text-[#94A3B8]" aria-hidden="true" />
                )}
              </button>

              {onOpenSimulator && (
                <button
                  type="button"
                  onClick={onOpenSimulator}
                  title="Run a non-mutating What-If check against N-1 solver, EOP rules, and Taint inventory"
                  className="btn-press inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded-md border border-[#539FE5]/45 bg-[#0F1B2A] px-3 text-xs font-medium text-[#7AB8F5] hover:bg-[#539FE5]/15"
                >
                  <FlaskConical className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>What-If Simulator</span>
                </button>
              )}

              <button
                type="button"
                disabled={isBusy}
                onClick={onReset}
                title="Restore all services to healthy baseline metrics"
                className="btn-press inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded-md border border-[#2A3441] bg-[#232F3E] px-3 text-xs font-medium text-[#E5E7EB] hover:border-[#414D5C] hover:bg-[#2C3B4E] disabled:opacity-55"
              >
                {busyScenario === "reset" ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                <span>Reset</span>
              </button>
            </div>
          </div>

          {scenariosOpen && (
            <div className="grid grid-cols-1 gap-2 border-t border-[#2A3441] pt-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
              {SCENARIOS.map((item) => {
                const active = busyScenario === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    disabled={isBusy}
                    onClick={() => onTrigger(item.id)}
                    className={`btn-press flex min-h-[44px] items-center gap-2 rounded-md border border-[#2A3441] bg-[#0F1B2A] px-3 py-2 text-left disabled:opacity-55 ${item.hoverClass}`}
                  >
                    {active ? (
                      <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-[#539FE5]" aria-hidden="true" />
                    ) : (
                      <span className="shrink-0">{item.icon}</span>
                    )}
                    <div className="min-w-0 leading-tight">
                      <div className="truncate text-xs font-medium text-white">{item.label}</div>
                      <div className="truncate text-[11px] text-[#94A3B8]">{item.mechanism}</div>
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      )}

      {statusBanner && (
        <div
          role={statusBanner.tone === "error" ? "alert" : "status"}
          aria-live={statusBanner.tone === "error" ? "assertive" : "polite"}
          className={`mt-3 flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs ${
            statusBanner.tone === "success"
              ? "border-[#2ECC71]/35 bg-[#2ECC71]/10 text-[#6EE7B7]"
              : statusBanner.tone === "warn"
              ? "border-[#FF9900]/40 bg-[#FF9900]/10 text-[#FFB84D]"
              : statusBanner.tone === "error"
              ? "border-[#D91515]/50 bg-[#D91515]/10 text-[#FCA5A5]"
              : "border-[#2A3441] bg-[#0F1B2A] text-[#D1D5DB]"
          }`}
        >
          <span className="min-w-0 tabular-nums">{statusBanner.text}</span>
          {needsAuthCta && onOpenTokenSettings && (
            <button
              type="button"
              onClick={onOpenTokenSettings}
              className="btn-press inline-flex shrink-0 items-center gap-1.5 rounded border border-[#FF9900]/50 bg-[#FF9900]/20 px-2.5 py-1 text-[11px] font-semibold text-[#FFE0B2] hover:bg-[#FF9900]/30"
            >
              <KeyRound className="h-3 w-3" aria-hidden="true" />
              <span>Enter Operator Token</span>
            </button>
          )}
        </div>
      )}
    </section>
  );
}
