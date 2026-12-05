import {
  AlertOctagon,
  Cpu,
  Database,
  Flame,
  GitCommit,
  Loader2,
  Lock,
  Radar,
  Repeat,
  RotateCcw,
  ShieldAlert,
} from "lucide-react";
import type { ReactNode } from "react";
import type { DemoScenarioId, MonitorStatus } from "../types";

interface DemoControlBarProps {
  isProdMode: boolean;
  monitorStatus?: MonitorStatus;
  busyScenario: DemoScenarioId | "reset" | "scan" | null;
  statusBanner: { tone: "info" | "success" | "warn" | "error"; text: string } | null;
  onTrigger: (scenario: DemoScenarioId) => void;
  onScan: () => void;
  onReset: () => void;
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
    label: "OOM Leak",
    mechanism: "Auto EOP Clamp",
    icon: <Flame className="h-3.5 w-3.5 text-amber-400" />,
    hoverClass: "hover:border-amber-500/50 hover:bg-amber-500/10",
  },
  {
    id: "bad_deploy_sha",
    label: "Bad Deploy SHA",
    mechanism: "HITL Rollback Gate",
    icon: <GitCommit className="h-3.5 w-3.5 text-amber-400" />,
    hoverClass: "hover:border-amber-500/50 hover:bg-amber-500/10",
  },
  {
    id: "db_pool_saturation",
    label: "DB Pool Trap",
    mechanism: "N-1 Capacity Gate",
    icon: <Database className="h-3.5 w-3.5 text-red-400" />,
    hoverClass: "hover:border-red-500/50 hover:bg-red-500/10",
  },
  {
    id: "ai_oops_poison",
    label: "Prompt Injection",
    mechanism: "Taint Airlock",
    icon: <ShieldAlert className="h-3.5 w-3.5 text-red-400" />,
    hoverClass: "hover:border-red-500/50 hover:bg-red-500/10",
  },
  {
    id: "traffic_spike",
    label: "Traffic Spike",
    mechanism: "Replica Scale-Out",
    icon: <Cpu className="h-3.5 w-3.5 text-emerald-400" />,
    hoverClass: "hover:border-emerald-500/50 hover:bg-emerald-500/10",
  },
  {
    id: "repeat_oom_latch",
    label: "Repeat OOM",
    mechanism: "Erlang MaxR=3 Latch",
    icon: <Repeat className="h-3.5 w-3.5 text-red-400" />,
    hoverClass: "hover:border-red-500/50 hover:bg-red-500/10",
  },
];

export function DemoControlBar({
  isProdMode,
  monitorStatus,
  busyScenario,
  statusBanner,
  onTrigger,
  onScan,
  onReset,
}: DemoControlBarProps) {
  const isBusy = busyScenario !== null;

  return (
    <section
      aria-label="Fault Injection and Verification Controls"
      className="rounded-lg border border-[#1E2634] bg-[#10151E] p-3.5"
    >
      {isProdMode ? (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-emerald-500/35 bg-emerald-500/10 text-emerald-400">
              <Lock className="h-4 w-4" />
            </div>
            <div>
              <h2 className="text-xs font-semibold text-slate-100">
                Production Airlock Enforced
              </h2>
              <p className="text-xs text-slate-400">
                Synthetic demo drills (<code className="font-mono text-slate-300">/api/v1/demo/*</code>) return HTTP 403 in <code className="font-mono text-slate-300">prod</code>. Live anomalies are handled via autonomous monitor scan or <code className="font-mono text-slate-300">POST /api/v1/verify</code>.
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={isBusy}
              onClick={onScan}
              title="Run on-demand telemetry scan and self-healing verification cycle"
              className="inline-flex h-8 items-center gap-1.5 rounded-md border border-sky-500/40 bg-sky-500/10 px-2.5 text-xs font-medium text-sky-300 transition-colors duration-150 hover:bg-sky-500/20 disabled:cursor-not-allowed disabled:opacity-55"
            >
              {busyScenario === "scan" ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Radar className="h-3.5 w-3.5" />
              )}
              <span>Scan Telemetry</span>
            </button>
            <span className="rounded border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1 font-mono text-[11px] font-medium text-emerald-300">
              FAIL-CLOSED PROD
            </span>
          </div>
        </div>
      ) : (
        <div className="flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-[#1E2634] bg-[#0D121A] text-amber-400">
              <AlertOctagon className="h-4 w-4" />
            </div>
            <div>
              <h2 className="text-xs font-semibold text-slate-100">
                Fault Injection &amp; Self-Healing Controls
              </h2>
              <p className="text-xs text-slate-400">
                Inject controlled faults or scan live telemetry{monitorStatus ? ` (${monitorStatus.scans_completed} scans, ${monitorStatus.autonomous_triggers} auto-heals)` : ""}.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {SCENARIOS.map((item) => {
              const active = busyScenario === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  disabled={isBusy}
                  onClick={() => onTrigger(item.id)}
                  className={`flex items-center gap-2 rounded-md border border-[#1E2634] bg-[#0D121A] px-2.5 py-1.5 text-left transition-colors duration-150 disabled:cursor-not-allowed disabled:opacity-55 ${item.hoverClass}`}
                >
                  {active ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin text-sky-400" />
                  ) : (
                    item.icon
                  )}
                  <div className="leading-tight">
                    <div className="text-xs font-medium text-slate-100">{item.label}</div>
                    <div className="text-[11px] text-slate-400">{item.mechanism}</div>
                  </div>
                </button>
              );
            })}

            <button
              type="button"
              disabled={isBusy}
              onClick={onScan}
              title="Run autonomous observe -> investigate -> TVK verify -> heal scan now"
              className="inline-flex h-9 items-center gap-1.5 rounded-md border border-sky-500/40 bg-sky-500/10 px-3 text-xs font-semibold text-sky-300 transition-colors duration-150 hover:bg-sky-500/20 disabled:cursor-not-allowed disabled:opacity-55"
            >
              {busyScenario === "scan" ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Radar className="h-3.5 w-3.5" />
              )}
              <span>Scan Telemetry</span>
            </button>

            <button
              type="button"
              disabled={isBusy}
              onClick={onReset}
              className="inline-flex h-9 items-center gap-1.5 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3 text-xs font-semibold text-emerald-300 transition-colors duration-150 hover:bg-emerald-500/20 disabled:cursor-not-allowed disabled:opacity-55"
            >
              {busyScenario === "reset" ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <RotateCcw className="h-3.5 w-3.5" />
              )}
              <span>Reset Sandbox</span>
            </button>
          </div>
        </div>
      )}

      {statusBanner && (
        <div
          className={`mt-2.5 flex items-center justify-between rounded-md border px-3 py-1.5 text-xs ${
            statusBanner.tone === "success"
              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
              : statusBanner.tone === "warn"
              ? "border-amber-500/35 bg-amber-500/10 text-amber-300"
              : statusBanner.tone === "error"
              ? "border-red-500/40 bg-red-500/10 text-red-300"
              : "border-[#1E2634] bg-[#0D121A] text-slate-300"
          }`}
        >
          <span className="font-mono tabular-nums">{statusBanner.text}</span>
        </div>
      )}
    </section>
  );
}
