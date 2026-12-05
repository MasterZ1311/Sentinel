import { useState } from "react";
import {
  Activity,
  Bot,
  Clock,
  Eye,
  EyeOff,
  KeyRound,
  Pause,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Wifi,
  WifiOff,
  Zap,
} from "lucide-react";
import type { HealthResponse, LedgerVerifyResult, MonitorStatus } from "../types";

interface HeaderBarProps {
  isLive: boolean;
  health: HealthResponse;
  monitorStatus?: MonitorStatus;
  telemetryAgeSec: number;
  ledgerVerify: LedgerVerifyResult;
  ledgerCount: number;
  lastVerdictLatencyMs: number | null;
  fastHold: boolean;
  onToggleFastHold: () => void;
  autoPoll: boolean;
  onToggleAutoPoll: () => void;
  isRefreshing: boolean;
  onRefreshNow: () => void;
  onRetryLive: () => void;
  controlPlaneToken: string;
  onChangeControlPlaneToken: (token: string) => void;
}

export function HeaderBar({
  isLive,
  health,
  monitorStatus,
  telemetryAgeSec,
  ledgerVerify,
  ledgerCount,
  lastVerdictLatencyMs,
  fastHold,
  onToggleFastHold,
  autoPoll,
  onToggleAutoPoll,
  isRefreshing,
  onRefreshNow,
  onRetryLive,
  controlPlaneToken,
  onChangeControlPlaneToken,
}: HeaderBarProps) {
  const [showToken, setShowToken] = useState(false);
  const isStale = telemetryAgeSec > 10.0;
  const hasToken = controlPlaneToken.trim().length > 0;

  return (
    <header className="sticky top-0 z-30 border-b border-[#1E2634] bg-[#0B0F15]">
      <div className="mx-auto flex max-w-[1640px] flex-wrap items-center justify-between gap-3 px-4 py-2.5 sm:px-6">
        {/* Brand & Operational Posture */}
        <div className="flex min-w-0 items-center gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-[#1E2634] bg-[#10151E]">
            <svg
              viewBox="0 0 32 32"
              className="h-5 w-5"
              aria-hidden="true"
            >
              <path
                d="M16 4L6 8.5v7.2c0 6.1 4.3 11.7 10 13.3 5.7-1.6 10-7.2 10-13.3V8.5L16 4z"
                fill="none"
                stroke="#10B981"
                strokeWidth="2.2"
              />
              <path
                d="M11.5 16.5l3 3 6-6.5"
                fill="none"
                stroke="#10B981"
                strokeWidth="2.2"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-sm font-semibold tracking-tight text-slate-50 sm:text-base">
                Sentinel-PCC
              </h1>
              <span className="rounded border border-[#1E2634] bg-[#10151E] px-1.5 py-0.5 font-mono text-[11px] text-slate-300 tabular-nums">
                v{health.version || "0.1.0"}
              </span>
              {health.environment && (
                <span className="rounded border border-sky-500/35 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[11px] uppercase text-sky-300">
                  {health.environment}
                </span>
              )}
              {monitorStatus && (
                <span
                  title={`Autonomous watcher: ${monitorStatus.running ? "running" : "idle"} (${monitorStatus.scans_completed} scans) | GenAI provider: ${monitorStatus.llm_provider} (${monitorStatus.llm_model})`}
                  className={`hidden items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[11px] sm:inline-flex ${
                    monitorStatus.running
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                      : "border-[#1E2634] bg-[#10151E] text-slate-300"
                  }`}
                >
                  <Bot className="h-3 w-3" />
                  <span>
                    {monitorStatus.running ? `Auto-Heal ${monitorStatus.interval_sec}s` : "Manual Scan"} | {monitorStatus.llm_provider}
                  </span>
                </span>
              )}
              {lastVerdictLatencyMs !== null && (
                <span className="hidden rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-emerald-300 md:inline-flex">
                  TVK {lastVerdictLatencyMs.toFixed(2)}ms (&lt;50ms)
                </span>
              )}
            </div>
            <p className="truncate text-xs text-slate-400">
              Deterministic verification airlock for autonomous remediation
            </p>
          </div>
        </div>

        {/* Status Indicators & Operator Controls */}
        <div className="flex flex-wrap items-center gap-2">
          {isLive ? (
            <span className="inline-flex h-8 items-center gap-1.5 rounded-md border border-emerald-500/35 bg-emerald-500/10 px-2.5 text-xs font-medium text-emerald-300">
              <Wifi className="h-3.5 w-3.5 text-emerald-400" />
              <span>Live Control Plane</span>
            </span>
          ) : (
            <div className="inline-flex h-8 items-center gap-1.5 rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 text-xs font-medium text-amber-300">
              <WifiOff className="h-3.5 w-3.5 text-amber-400" />
              <span>Offline Preview</span>
              <button
                type="button"
                onClick={onRetryLive}
                className="ml-1 rounded border border-amber-400/40 bg-amber-500/20 px-1.5 py-0.5 text-[11px] font-semibold text-amber-200 transition-colors duration-150 hover:bg-amber-500/30"
              >
                Reconnect
              </button>
            </div>
          )}

          {/* Telemetry Freshness Window */}
          <span
            title="Layer 0 N-1 solver fails closed to AWAITING_HITL if snapshot age exceeds 10.0s"
            className={`inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 font-mono text-xs tabular-nums ${
              isStale
                ? "border-red-500/45 bg-red-500/15 text-red-300"
                : "border-[#1E2634] bg-[#10151E] text-slate-200"
            }`}
          >
            <Clock className={`h-3.5 w-3.5 ${isStale ? "text-red-400" : "text-emerald-400"}`} />
            TTL {telemetryAgeSec.toFixed(1)}s / 10.0s
          </span>

          {/* PoEM Chain State */}
          <span
            className={`inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 font-mono text-xs tabular-nums ${
              ledgerVerify.chain_valid
                ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                : "border-red-500/50 bg-red-500/15 text-red-300"
            }`}
          >
            {ledgerVerify.chain_valid ? (
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
            ) : (
              <ShieldAlert className="h-3.5 w-3.5 text-red-400" />
            )}
            PoEM {ledgerVerify.chain_valid ? "Verified" : "Tamper Alert"} ({ledgerCount})
          </span>

          {/* Hold Window Mode Toggle */}
          <button
            type="button"
            aria-pressed={!fastHold}
            onClick={onToggleFastHold}
            title="Toggle post-remediation verification hold window (0.05s fast or 30s production guard)"
            className={`inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium transition-colors duration-150 ${
              fastHold
                ? "border-sky-500/40 bg-sky-500/10 text-sky-300 hover:bg-sky-500/20"
                : "border-amber-500/40 bg-amber-500/10 text-amber-300 hover:bg-amber-500/20"
            }`}
          >
            <Zap className="h-3.5 w-3.5" />
            <span>Hold: {fastHold ? "0.05s Fast" : "30s Guard"}</span>
          </button>

          {/* Auto-Poll Toggle */}
          <button
            type="button"
            aria-pressed={autoPoll}
            onClick={onToggleAutoPoll}
            className="inline-flex h-8 items-center gap-1.5 rounded-md border border-[#1E2634] bg-[#10151E] px-2.5 text-xs font-medium text-slate-300 transition-colors duration-150 hover:border-slate-600 hover:text-white"
          >
            {autoPoll ? (
              <>
                <Pause className="h-3.5 w-3.5 text-emerald-400" />
                <Activity className="h-3.5 w-3.5 text-emerald-400" />
                <span>Live Poll</span>
              </>
            ) : (
              <>
                <Play className="h-3.5 w-3.5 text-slate-400" />
                <span>Paused</span>
              </>
            )}
          </button>

          {/* Session-Scoped Operator Token */}
          <form
            onSubmit={(e) => e.preventDefault()}
            className="inline-flex"
          >
            <label
              title={
                hasToken
                  ? "X-Control-Plane-Token stored in sessionStorage for authenticated requests"
                  : "Enter X-Control-Plane-Token (from SENTINEL_CONTROL_PLANE_TOKEN) to authorize control actions"
              }
              className={`inline-flex h-8 items-center gap-1.5 rounded-md border px-2 text-xs ${
                isLive && !hasToken
                  ? "border-amber-500/45 bg-amber-500/10 text-amber-200"
                  : "border-[#1E2634] bg-[#10151E] text-slate-300"
              }`}
            >
              <KeyRound
                className={`h-3.5 w-3.5 shrink-0 ${
                  hasToken ? "text-emerald-400" : "text-amber-400"
                }`}
              />
              <input
                type={showToken ? "text" : "password"}
                value={controlPlaneToken}
                onChange={(e) => onChangeControlPlaneToken(e.target.value)}
                aria-label="X-Control-Plane-Token"
                autoComplete="off"
                placeholder={isLive ? "CP token" : "Token"}
                className="w-20 min-w-0 bg-transparent font-mono text-xs text-slate-100 placeholder:text-slate-400 focus:outline-none sm:w-24"
              />
              <button
                type="button"
                onClick={(e) => {
                  e.preventDefault();
                  setShowToken((prev) => !prev);
                }}
                aria-label={showToken ? "Hide operator token" : "Show operator token"}
                title={showToken ? "Hide token" : "Reveal token"}
                className="shrink-0 text-slate-400 transition-colors duration-150 hover:text-slate-200"
              >
                {showToken ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
              </button>
              <span
                className={`shrink-0 rounded px-1.5 py-0.5 font-mono text-[11px] font-medium ${
                  hasToken
                    ? "bg-emerald-500/15 text-emerald-300"
                    : isLive
                    ? "bg-amber-500/20 text-amber-300"
                    : "bg-[#161D29] text-slate-400"
                }`}
              >
                {hasToken ? "Ready" : isLive ? "Needed" : "Optional"}
              </span>
            </label>
          </form>

          {/* Manual Refresh */}
          <button
            type="button"
            onClick={onRefreshNow}
            disabled={isRefreshing}
            title="Sync control plane state now"
            className="inline-flex h-8 items-center gap-1.5 rounded-md border border-[#1E2634] bg-[#10151E] px-2.5 text-xs font-medium text-slate-200 transition-colors duration-150 hover:border-slate-500 hover:bg-[#161D29] disabled:opacity-60"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${isRefreshing ? "animate-spin text-sky-400" : ""}`} />
            <span>Sync</span>
          </button>
        </div>
      </div>
    </header>
  );
}
