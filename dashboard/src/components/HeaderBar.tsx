import {
  Activity,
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
import { useState } from "react";
import type { HealthResponse, LedgerVerifyResult } from "../types";

interface HeaderBarProps {
  isLive: boolean;
  health: HealthResponse;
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

  return (
    <header className="sticky top-0 z-30 border-b border-slate-800/90 bg-[#090D16]/95 backdrop-blur-md">
      <div className="mx-auto flex max-w-[1640px] flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
        {/* Brand & Kernel Identity */}
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-emerald-500/35 bg-emerald-500/10 text-emerald-400 shadow-inner">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-base font-semibold tracking-tight text-slate-50 sm:text-lg">
                SENTINEL-PCC
              </h1>
              <span className="rounded border border-slate-700 bg-slate-800/80 px-1.5 py-0.5 font-mono text-[11px] text-slate-300">
                v{health.version || "0.1.0"}
              </span>
              {health.environment && (
                <span className="rounded border border-sky-500/35 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[11px] uppercase text-sky-300">
                  {health.environment}
                </span>
              )}
              {lastVerdictLatencyMs !== null && (
                <span className="hidden rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-emerald-300 md:inline-flex">
                  TVK {lastVerdictLatencyMs.toFixed(2)}ms &lt;50ms
                </span>
              )}
            </div>
            <p className="text-xs text-slate-400">
              Proof-Carrying Autonomous Operations &amp; Power-Grid N-1 Airlock
            </p>
          </div>
        </div>

        {/* Status Badges & Operational Controls */}
        <div className="flex flex-wrap items-center gap-2">
          {/* Live / Offline Preview Status Pill */}
          {isLive ? (
            <span className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-300">
              <Wifi className="h-3.5 w-3.5 text-emerald-400" />
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-400" />
              LIVE CONTROL PLANE
            </span>
          ) : (
            <div className="inline-flex items-center gap-1.5 rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 text-xs font-medium text-amber-300">
              <WifiOff className="h-3.5 w-3.5 text-amber-400" />
              <span>OFFLINE PREVIEW</span>
              <button
                type="button"
                onClick={onRetryLive}
                className="ml-1 rounded border border-amber-400/40 bg-amber-500/20 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-amber-200 transition hover:bg-amber-500/30"
              >
                Reconnect
              </button>
            </div>
          )}

          {/* Snapshot Freshness TTL <= 10s */}
          <span
            title="Layer 0 N-1 solver fails closed to AWAITING_HITL if telemetry age > 10.0s"
            className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono text-xs tabular-nums ${
              isStale
                ? "border-red-500/45 bg-red-500/15 text-red-300"
                : "border-slate-700 bg-[#111827] text-slate-200"
            }`}
          >
            <Clock className={`h-3.5 w-3.5 ${isStale ? "text-red-400" : "text-emerald-400"}`} />
            TTL {telemetryAgeSec.toFixed(1)}s / 10.0s
          </span>

          {/* PoEM Chain Verification Badge */}
          <span
            className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono text-xs tabular-nums ${
              ledgerVerify.chain_valid
                ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                : "border-red-500/50 bg-red-500/15 text-red-300 animate-pulse"
            }`}
          >
            {ledgerVerify.chain_valid ? (
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
            ) : (
              <ShieldAlert className="h-3.5 w-3.5 text-red-400" />
            )}
            PoEM: {ledgerVerify.chain_valid ? "CHAIN VERIFIED" : "TAMPER ALERT"} ({ledgerCount})
          </span>

          {/* Fast Hold Toggle */}
          <button
            type="button"
            onClick={onToggleFastHold}
            title="Toggle between Fast Hold (0.05s demo speed) and Real 30s Hold-Window"
            className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium transition ${
              fastHold
                ? "border-sky-500/40 bg-sky-500/10 text-sky-300 hover:bg-sky-500/20"
                : "border-amber-500/40 bg-amber-500/10 text-amber-300 hover:bg-amber-500/20"
            }`}
          >
            <Zap className="h-3.5 w-3.5" />
            Hold: {fastHold ? "0.05s Fast" : "30s Guard"}
          </button>

          {/* Auto-Poll Toggle */}
          <button
            type="button"
            onClick={onToggleAutoPoll}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-[#111827] px-2.5 py-1 text-xs font-medium text-slate-300 transition hover:border-slate-600 hover:text-white"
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

          {/* Session-Scoped Operator Token (never hardcoded in bundle) */}
          <label
            title={
              controlPlaneToken.trim()
                ? "X-Control-Plane-Token configured in sessionStorage for mutating control plane requests"
                : "Enter X-Control-Plane-Token (from .env.example SENTINEL_CONTROL_PLANE_TOKEN or deployment secret) for trigger/reset/HITL actions"
            }
            className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-xs ${
              isLive && !controlPlaneToken.trim()
                ? "border-amber-500/45 bg-amber-500/10 text-amber-200"
                : "border-slate-700 bg-[#111827] text-slate-300"
            }`}
          >
            <KeyRound
              className={`h-3.5 w-3.5 shrink-0 ${
                controlPlaneToken.trim() ? "text-emerald-400" : "text-amber-400"
              }`}
            />
            <input
              type={showToken ? "text" : "password"}
              value={controlPlaneToken}
              onChange={(e) => onChangeControlPlaneToken(e.target.value)}
              aria-label="X-Control-Plane-Token"
              placeholder={isLive ? "Paste CP token..." : "Operator token"}
              className="w-28 bg-transparent font-mono text-[11px] text-slate-200 placeholder:text-slate-500 focus:outline-none"
            />
            <button
              type="button"
              onClick={(e) => {
                e.preventDefault();
                setShowToken((prev) => !prev);
              }}
              aria-label={showToken ? "Hide operator token" : "Show operator token"}
              title={showToken ? "Hide token" : "Reveal token"}
              className="text-slate-400 transition hover:text-slate-200"
            >
              {showToken ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
            </button>
            <span
              className={`rounded px-1 py-0.5 font-mono text-[9px] font-semibold uppercase ${
                controlPlaneToken.trim()
                  ? "bg-emerald-500/15 text-emerald-300"
                  : isLive
                  ? "bg-amber-500/20 text-amber-300"
                  : "bg-slate-800 text-slate-400"
              }`}
            >
              {controlPlaneToken.trim() ? "Auth Set" : isLive ? "Needed" : "Optional"}
            </span>
          </label>

          {/* Manual Refresh */}
          <button
            type="button"
            onClick={onRefreshNow}
            disabled={isRefreshing}
            title="Poll control plane immediately"
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-[#111827] px-2.5 py-1 text-xs font-medium text-slate-200 transition hover:border-slate-500 hover:bg-slate-800 disabled:opacity-60"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${isRefreshing ? "animate-spin text-emerald-400" : ""}`} />
            <span>Sync</span>
          </button>
        </div>
      </div>
    </header>
  );
}
