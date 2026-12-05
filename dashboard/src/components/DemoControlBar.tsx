import {
  AlertOctagon,
  Cpu,
  Database,
  Flame,
  GitCommit,
  Loader2,
  Repeat,
  RotateCcw,
  ShieldAlert,
} from "lucide-react";
import type { ReactNode } from "react";
import type { DemoScenarioId } from "../types";

interface DemoControlBarProps {
  busyScenario: DemoScenarioId | "reset" | null;
  statusBanner: { tone: "info" | "success" | "warn" | "error"; text: string } | null;
  onTrigger: (scenario: DemoScenarioId) => void;
  onReset: () => void;
}

interface ScenarioAction {
  id: DemoScenarioId;
  label: string;
  sublabel: string;
  icon: ReactNode;
  accentClass: string;
}

const SCENARIOS: ScenarioAction[] = [
  {
    id: "oom_leak",
    label: "OOM Leak",
    sublabel: "Auto EOP Clamp",
    icon: <Flame className="h-3.5 w-3.5 text-amber-400" />,
    accentClass: "hover:border-amber-500/50 hover:bg-amber-500/10",
  },
  {
    id: "bad_deploy_sha",
    label: "Bad Deploy SHA",
    sublabel: "HITL 3-Line Card",
    icon: <GitCommit className="h-3.5 w-3.5 text-amber-400" />,
    accentClass: "hover:border-amber-500/50 hover:bg-amber-500/10",
  },
  {
    id: "db_pool_saturation",
    label: "DB Pool Cascade Trap",
    sublabel: "N-1 α=0.75 Gate",
    icon: <Database className="h-3.5 w-3.5 text-red-400" />,
    accentClass: "hover:border-red-500/50 hover:bg-red-500/10",
  },
  {
    id: "ai_oops_poison",
    label: "AI Oops Poison Injection",
    sublabel: "Taint Airlock Test",
    icon: <ShieldAlert className="h-3.5 w-3.5 text-red-400" />,
    accentClass: "hover:border-red-500/50 hover:bg-red-500/10",
  },
  {
    id: "traffic_spike",
    label: "Traffic Spike",
    sublabel: "Safe Scale-Out",
    icon: <Cpu className="h-3.5 w-3.5 text-emerald-400" />,
    accentClass: "hover:border-emerald-500/50 hover:bg-emerald-500/10",
  },
  {
    id: "repeat_oom_latch",
    label: "Repeat OOM Latch",
    sublabel: "Erlang MaxR=3",
    icon: <Repeat className="h-3.5 w-3.5 text-red-400" />,
    accentClass: "hover:border-red-500/50 hover:bg-red-500/10",
  },
];

export function DemoControlBar({
  busyScenario,
  statusBanner,
  onTrigger,
  onReset,
}: DemoControlBarProps) {
  const isBusy = busyScenario !== null;

  return (
    <section
      aria-label="Reproducible Fault and AI Oops Demo Bar"
      className="rounded-xl border border-slate-800 bg-[#111827] p-3.5 shadow-lg shadow-black/30"
    >
      <div className="flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
        <div className="flex items-center gap-2.5">
          <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-slate-700 bg-[#090D16] text-amber-400">
            <AlertOctagon className="h-4 w-4" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                Fault &amp; AI Oops Injector (§6)
              </h2>
              <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                1-Click Sandbox Drills
              </span>
            </div>
            <p className="text-[11px] text-slate-400">
              Inject deterministic infrastructure faults or untrusted prompt-poisoning payloads against the Zero-LLM TVK.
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
                className={`group flex items-center gap-2 rounded-lg border border-slate-700/90 bg-[#090D16] px-2.5 py-1.5 text-left transition disabled:cursor-not-allowed disabled:opacity-55 ${item.accentClass}`}
              >
                {active ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-sky-400" />
                ) : (
                  item.icon
                )}
                <div className="leading-tight">
                  <div className="text-xs font-medium text-slate-100">{item.label}</div>
                  <div className="font-mono text-[10px] text-slate-400">{item.sublabel}</div>
                </div>
              </button>
            );
          })}

          <button
            type="button"
            disabled={isBusy}
            onClick={onReset}
            className="ml-auto flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs font-semibold text-emerald-300 transition hover:bg-emerald-500/20 disabled:cursor-not-allowed disabled:opacity-55"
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

      {statusBanner && (
        <div
          className={`mt-2.5 flex items-center justify-between rounded-md border px-3 py-1.5 font-mono text-xs ${
            statusBanner.tone === "success"
              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
              : statusBanner.tone === "warn"
              ? "border-amber-500/35 bg-amber-500/10 text-amber-300"
              : statusBanner.tone === "error"
              ? "border-red-500/40 bg-red-500/10 text-red-300"
              : "border-slate-700 bg-[#090D16] text-slate-300"
          }`}
        >
          <span>{statusBanner.text}</span>
        </div>
      )}
    </section>
  );
}
