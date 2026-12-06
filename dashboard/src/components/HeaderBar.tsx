import { useEffect, useState } from "react";
import {
  Activity,
  ChevronDown,
  ChevronUp,
  Clock,
  Download,
  Eye,
  EyeOff,
  Globe,
  HelpCircle,
  KeyRound,
  Menu,
  Pause,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
  Wifi,
  WifiOff,
  Zap,
} from "lucide-react";
import { normalizeControlPlaneBaseUrl } from "../api";
import type {
  HealthResponse,
  LedgerVerifyResult,
  MonitorStatus,
  RuntimeCapabilities,
} from "../types";
import { safeFixed } from "../utils";

interface HeaderBarProps {
  isLive: boolean;
  sseConnected?: boolean;
  authRequired?: boolean;
  health: HealthResponse;
  capabilities?: RuntimeCapabilities;
  monitorStatus?: MonitorStatus;
  telemetryAgeSec: number | null;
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
  controlPlaneBaseUrl: string;
  onChangeControlPlaneBaseUrl: (url: string) => void;
  settingsOpen: boolean;
  onToggleSettings: () => void;
  mobileMenuOpen: boolean;
  onOpenMobileMenu: () => void;
  guideOpen: boolean;
  onOpenGuide: () => void;
  onOpenCommandPalette: () => void;
  onOpenDevSetup: () => void;
  canInstallPwa: boolean;
  onInstallPwa: () => void;
  isDesktopApp: boolean;
}

export function HeaderBar({
  isLive,
  sseConnected = false,
  authRequired = false,
  health,
  capabilities,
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
  controlPlaneBaseUrl,
  onChangeControlPlaneBaseUrl,
  settingsOpen,
  onToggleSettings,
  mobileMenuOpen,
  onOpenMobileMenu,
  guideOpen,
  onOpenGuide,
  onOpenCommandPalette,
  onOpenDevSetup,
  canInstallPwa,
  onInstallPwa,
  isDesktopApp,
}: HeaderBarProps) {
  const [showToken, setShowToken] = useState(false);
  const [tokenDraft, setTokenDraft] = useState(controlPlaneToken);
  const [endpointDraft, setEndpointDraft] = useState(controlPlaneBaseUrl);
  const [endpointError, setEndpointError] = useState<string | null>(null);
  const safeAgeSec =
    telemetryAgeSec !== null && Number.isFinite(telemetryAgeSec) ? telemetryAgeSec : null;
  const isStale = safeAgeSec !== null && safeAgeSec > 10.0;
  const hasToken = controlPlaneToken.trim().length > 0;
  const tokenDirty = tokenDraft !== controlPlaneToken;
  const hasTamperAlert = !ledgerVerify.chain_valid;

  useEffect(() => {
    setTokenDraft(controlPlaneToken);
  }, [controlPlaneToken]);

  const commitToken = () => {
    if (tokenDraft !== controlPlaneToken) {
      onChangeControlPlaneToken(tokenDraft);
    }
  };

  useEffect(() => {
    setEndpointDraft(controlPlaneBaseUrl);
    setEndpointError(null);
  }, [controlPlaneBaseUrl]);

  const commitEndpoint = () => {
    const trimmed = endpointDraft.trim();
    if (!trimmed) {
      setEndpointError(null);
      setEndpointDraft("");
      if (controlPlaneBaseUrl !== "") {
        onChangeControlPlaneBaseUrl("");
      }
      return;
    }
    const normalized = normalizeControlPlaneBaseUrl(trimmed);
    if (!normalized) {
      setEndpointError("Use http:// or https:// URL");
      return;
    }
    setEndpointError(null);
    setEndpointDraft(normalized);
    if (normalized !== controlPlaneBaseUrl) {
      onChangeControlPlaneBaseUrl(normalized);
    }
  };

  return (
    <header className="pwa-titlebar-safe sticky top-0 z-30 border-b border-[#2A3441] bg-[#0F141A]/95 backdrop-blur">
      <div className="flex flex-wrap items-center justify-between gap-2.5 px-3 py-2 sm:px-5">
        {/* Brand, Environment & Connection State */}
        <div className="flex min-w-0 items-center gap-2.5">
          <button
            type="button"
            onClick={onOpenMobileMenu}
            aria-label="Open navigation menu"
            aria-expanded={mobileMenuOpen}
            aria-controls="sentinel-console-sidebar"
            className="btn-press inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded-md border border-[#2A3441] bg-[#161E2D] text-[#D1D5DB] hover:border-[#414D5C] hover:text-white lg:hidden"
          >
            <Menu className="h-4 w-4" aria-hidden="true" />
          </button>

          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-[#2A3441] bg-[#1D283A]">
            <svg viewBox="0 0 32 32" className="h-5 w-5" aria-hidden="true">
              <path
                d="M16 4L6 8.5v7.2c0 6.1 4.3 11.7 10 13.3 5.7-1.6 10-7.2 10-13.3V8.5L16 4z"
                fill="none"
                stroke="#FF9900"
                strokeWidth="2.2"
              />
              <path
                d="M11.5 16.5l3 3 6-6.5"
                fill="none"
                stroke="#2ECC71"
                strokeWidth="2.2"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          </div>

          <div className="flex min-w-0 flex-wrap items-center gap-1.5 sm:gap-2">
            <span className="text-sm font-semibold tracking-tight text-white">
              Sentinel-PCC
            </span>
            {isDesktopApp && (
              <span className="rounded border border-emerald-500/35 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] uppercase text-emerald-300">
                Desktop
              </span>
            )}
            {health.environment && (
              <span className="rounded border border-[#539FE5]/40 bg-[#539FE5]/10 px-2 py-0.5 font-mono text-[11px] uppercase text-[#7AB8F5]">
                {health.environment}
              </span>
            )}
            {(health.shadow_mode || monitorStatus?.shadow_mode) && (
              <span
                title="Shadow Audit Mode: all TVK proofs & DORA ledgers run with zero mutation to live targets"
                className="rounded border border-sky-500/45 bg-sky-500/15 px-2 py-0.5 font-mono text-[11px] uppercase text-sky-300"
              >
                Shadow Audit
              </span>
            )}
            {isLive && !authRequired ? (
              <span className="inline-flex items-center gap-1.5 rounded border border-[#2ECC71]/35 bg-[#2ECC71]/10 px-2 py-0.5 text-xs font-medium text-[#6EE7B7]">
                <Wifi className="h-3 w-3 text-[#2ECC71]" aria-hidden="true" />
                <span>{sseConnected ? "Live Stream" : "Connected"}</span>
              </span>
            ) : authRequired ? (
              <span className="inline-flex items-center gap-1.5 rounded border border-[#FF9900]/45 bg-[#FF9900]/15 px-2 py-0.5 text-xs font-medium text-[#FFB84D]">
                <KeyRound className="h-3 w-3 text-[#FF9900]" aria-hidden="true" />
                <span>Auth Required</span>
                <button
                  type="button"
                  onClick={onToggleSettings}
                  className="ml-0.5 rounded border border-[#FF9900]/45 bg-[#FF9900]/20 px-1.5 py-0.5 text-[11px] font-semibold text-[#FFE0B2] transition-colors hover:bg-[#FF9900]/30"
                >
                  Enter Token
                </button>
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 rounded border border-[#FF9900]/40 bg-[#FF9900]/10 px-2 py-0.5 text-xs font-medium text-[#FFB84D]">
                <WifiOff className="h-3 w-3 text-[#FF9900]" aria-hidden="true" />
                <span>Offline</span>
                <button
                  type="button"
                  onClick={onRetryLive}
                  className="ml-0.5 rounded border border-[#FF9900]/45 bg-[#FF9900]/20 px-1.5 py-0.5 text-[11px] font-semibold text-[#FFE0B2] transition-colors hover:bg-[#FF9900]/30"
                >
                  Reconnect
                </button>
              </span>
            )}
            {hasTamperAlert && (
              <span className="inline-flex items-center gap-1 rounded border border-[#D91515]/50 bg-[#D91515]/15 px-2 py-0.5 text-xs font-medium text-[#FCA5A5]">
                <ShieldAlert className="h-3.5 w-3.5 text-[#F87171]" aria-hidden="true" />
                <span>Audit Integrity Alert</span>
              </span>
            )}
          </div>
        </div>

        {/* Focused Primary Controls */}
        <div className="flex flex-wrap items-center gap-1.5 sm:gap-2">
          <button
            type="button"
            onClick={onOpenCommandPalette}
            aria-label="Command palette"
            title="Open Command Palette (Ctrl+K or Cmd+K)"
            className="btn-press inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded-md border border-[#2A3441] bg-[#161E2D] px-2.5 text-xs font-medium text-[#CBD5E1] hover:border-[#414D5C] hover:text-white"
          >
            <Search className="h-3.5 w-3.5 text-[#94A3B8]" aria-hidden="true" />
            <span className="sr-only xl:not-sr-only">Command</span>
            <kbd className="hidden sm:inline rounded border border-[#2A3441] bg-[#0F1B2A] px-1.5 py-0.5 font-mono text-[10px] text-[#94A3B8]">
              Ctrl+K
            </kbd>
          </button>

          {canInstallPwa && !isDesktopApp && (
            <button
              type="button"
              onClick={onInstallPwa}
              title="Install Sentinel-PCC as a standalone desktop/mobile web app"
              className="btn-press inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded-md border border-[#2ECC71]/40 bg-[#2ECC71]/15 px-2.5 text-xs font-semibold text-[#6EE7B7] hover:bg-[#2ECC71]/25"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              <span className="sr-only xl:not-sr-only">Install App</span>
            </button>
          )}

          <button
            type="button"
            aria-pressed={autoPoll}
            onClick={onToggleAutoPoll}
            title="Toggle automatic live polling"
            className="btn-press inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded-md border border-[#2A3441] bg-[#161E2D] px-2.5 text-xs font-medium text-[#D1D5DB] hover:border-[#414D5C] hover:text-white"
          >
            {autoPoll ? (
              <>
                <Pause className="h-3.5 w-3.5 text-[#2ECC71]" aria-hidden="true" />
                <Activity className="hidden xl:block h-3.5 w-3.5 text-[#2ECC71]" aria-hidden="true" />
                <span className="sr-only sm:not-sr-only">Auto-Refresh</span>
              </>
            ) : (
              <>
                <Play className="h-3.5 w-3.5 text-[#94A3B8]" aria-hidden="true" />
                <span className="sr-only sm:not-sr-only">Paused</span>
              </>
            )}
          </button>

          <button
            type="button"
            aria-expanded={settingsOpen}
            onClick={onToggleSettings}
            className={`btn-press inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium ${
              isLive && !hasToken
                ? "border-[#FF9900]/45 bg-[#FF9900]/10 text-[#FFB84D] hover:bg-[#FF9900]/20"
                : "border-[#2A3441] bg-[#161E2D] text-[#D1D5DB] hover:border-[#414D5C] hover:text-white"
            }`}
          >
            <SlidersHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Settings &amp; Auth</span>
            {settingsOpen ? (
              <ChevronUp className="h-3.5 w-3.5 text-[#94A3B8]" aria-hidden="true" />
            ) : (
              <ChevronDown className="h-3.5 w-3.5 text-[#94A3B8]" aria-hidden="true" />
            )}
          </button>

          <button
            type="button"
            onClick={onOpenDevSetup}
            title="CLI commands, Native Windows/Mac Launchers, and Docker/SDK setup"
            className="btn-press hidden sm:inline-flex min-h-[34px] items-center gap-1.5 rounded-md border border-[#2A3441] bg-[#161E2D] px-2.5 text-xs font-medium text-[#D1D5DB] hover:border-[#414D5C] hover:text-white"
          >
            <Terminal className="h-3.5 w-3.5 text-[#FF9900]" aria-hidden="true" />
            <span>CLI &amp; Apps</span>
          </button>

          <button
            type="button"
            onClick={onOpenGuide}
            aria-expanded={guideOpen}
            aria-label="Guide"
            title="Learn how different roles use Sentinel, accessibility features, and security protections"
            className="btn-press inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded-md border border-[#2A3441] bg-[#161E2D] px-2.5 text-xs font-medium text-[#D1D5DB] hover:border-[#414D5C] hover:text-white"
          >
            <HelpCircle className="h-3.5 w-3.5 text-[#539FE5]" aria-hidden="true" />
            <span className="sr-only xl:not-sr-only">Guide</span>
          </button>

          <button
            type="button"
            onClick={onRefreshNow}
            disabled={isRefreshing}
            aria-label="Refresh"
            title="Refresh dashboard telemetry now"
            className="btn-press inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded-md border border-[#2A3441] bg-[#161E2D] px-2.5 text-xs font-medium text-[#E5E7EB] hover:border-[#414D5C] hover:bg-[#1D283A] disabled:opacity-60"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${isRefreshing ? "animate-spin text-[#539FE5]" : ""}`}
              aria-hidden="true"
            />
            <span className="sr-only xl:not-sr-only">Refresh</span>
          </button>
        </div>
      </div>

      {/* Collapsible Runtime, Endpoint & Auth Bar (Progressive Disclosure) */}
      {(settingsOpen || hasTamperAlert) && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#2A3441] bg-[#161E2D]/80 px-3 py-2.5 text-xs sm:px-5">
          <div className="flex flex-wrap items-center gap-2">
            <span
              title="Snapshots older than 10s fail safely to protect capacity checks"
              className={`inline-flex items-center gap-1.5 rounded border px-2 py-1 font-mono text-[11px] tabular-nums ${
                isStale
                  ? "border-[#D91515]/50 bg-[#D91515]/15 text-[#FCA5A5]"
                  : "border-[#2A3441] bg-[#0F1B2A] text-[#CBD5E1]"
              }`}
            >
              <Clock className={`h-3 w-3 ${isStale ? "text-[#F87171]" : "text-[#2ECC71]"}`} aria-hidden="true" />
              Data Age: {safeAgeSec !== null ? `${safeFixed(safeAgeSec, 1, "0.0")}s / 10.0s limit` : "-- (offline)"}
            </span>

            <span
              className={`inline-flex items-center gap-1.5 rounded border px-2 py-1 font-mono text-[11px] tabular-nums ${
                ledgerVerify.chain_valid
                  ? "border-[#2ECC71]/35 bg-[#2ECC71]/10 text-[#6EE7B7]"
                  : "border-[#D91515]/50 bg-[#D91515]/15 text-[#FCA5A5]"
              }`}
            >
              {ledgerVerify.chain_valid ? (
                <ShieldCheck className="h-3 w-3 text-[#2ECC71]" aria-hidden="true" />
              ) : (
                <ShieldAlert className="h-3 w-3 text-[#F87171]" aria-hidden="true" />
              )}
              Audit Chain: {ledgerVerify.chain_valid ? "Verified" : "Tamper Alert"} ({ledgerCount})
            </span>

            {monitorStatus && (
              <span className="inline-flex items-center gap-1.5 rounded border border-[#2A3441] bg-[#0F1B2A] px-2 py-1 font-mono text-[11px] text-[#CBD5E1]">
                {monitorStatus.running ? `Auto-Scan every ${monitorStatus.interval_sec}s` : "Manual Scan"} |{" "}
                {capabilities?.llm_is_live
                  ? `AI: Live ${monitorStatus.llm_provider}`
                  : `AI: Offline Rule Engine (${monitorStatus.llm_provider})`}
              </span>
            )}

            {capabilities && (
              <span className="inline-flex items-center gap-1.5 rounded border border-[#2A3441] bg-[#0F1B2A] px-2 py-1 font-mono text-[11px] text-[#CBD5E1]">
                Target: {capabilities.sandbox_mode} | WORM:{" "}
                {capabilities.worm_checkpoint_active ? capabilities.worm_checkpoint_mode : "local WAL only"} |{" "}
                MFA: {capabilities.mfa_enabled ? "on" : "off"}
              </span>
            )}

            {lastVerdictLatencyMs !== null && Number.isFinite(lastVerdictLatencyMs) && (
              <span className="inline-flex items-center gap-1 rounded border border-[#2ECC71]/35 bg-[#2ECC71]/10 px-2 py-1 font-mono text-[11px] tabular-nums text-[#6EE7B7]">
                TVK Check: {safeFixed(lastVerdictLatencyMs, 2)}ms (&lt;50ms budget)
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              aria-pressed={!fastHold}
              onClick={onToggleFastHold}
              title="Toggle post-fix verification wait time (0.05s quick demo vs 30s production guard)"
              className={`btn-press inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium ${
                fastHold
                  ? "border-[#539FE5]/40 bg-[#539FE5]/10 text-[#7AB8F5] hover:bg-[#539FE5]/20"
                  : "border-[#FF9900]/45 bg-[#FF9900]/10 text-[#FFB84D] hover:bg-[#FF9900]/20"
              }`}
            >
              <Zap className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Hold Guard: {fastHold ? "Fast Demo (0.05s)" : "Prod Safe (30s)"}</span>
            </button>

            <form
              noValidate
              onSubmit={(e) => {
                e.preventDefault();
                commitEndpoint();
              }}
              className="inline-flex flex-col"
            >
              <div
                role="group"
                aria-label="Control Plane endpoint URL"
                className={`inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded-md border bg-[#0F1B2A] px-2 text-xs text-[#D1D5DB] ${
                  endpointError ? "border-red-500/70" : "border-[#2A3441]"
                }`}
              >
                <label htmlFor="cp-endpoint-input" className="sr-only">
                  Control Plane Server URL
                </label>
                <Globe className="h-3.5 w-3.5 shrink-0 text-[#539FE5]" aria-hidden="true" />
                <input
                  id="cp-endpoint-input"
                  type="text"
                  inputMode="url"
                  value={endpointDraft}
                  aria-invalid={endpointError ? "true" : undefined}
                  onChange={(e) => {
                    setEndpointDraft(e.target.value);
                    if (endpointError) setEndpointError(null);
                  }}
                  onKeyDown={(e) => {
                    if (e.key === "Escape") {
                      setEndpointDraft(controlPlaneBaseUrl);
                      setEndpointError(null);
                    }
                  }}
                  onBlur={commitEndpoint}
                  aria-label="Control Plane Server URL"
                  placeholder="Same origin (or http://host:port)"
                  className="w-44 sm:w-52 min-w-0 rounded bg-transparent font-mono text-xs text-white placeholder:text-[#94A3B8] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#539FE5]"
                />
                {endpointDraft !== controlPlaneBaseUrl && (
                  <button
                    type="submit"
                    className="rounded border border-[#539FE5]/40 bg-[#539FE5]/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#7AB8F5] hover:bg-[#539FE5]/25"
                  >
                    Connect
                  </button>
                )}
                {(endpointDraft || controlPlaneBaseUrl) && (
                  <button
                    type="button"
                    onClick={() => {
                      setEndpointDraft("");
                      setEndpointError(null);
                      onChangeControlPlaneBaseUrl("");
                    }}
                    className="rounded px-1.5 py-0.5 font-mono text-[10px] text-[#94A3B8] hover:bg-[#161E2D] hover:text-white"
                  >
                    Local
                  </button>
                )}
              </div>
              {endpointError && (
                <span role="alert" className="mt-1 font-mono text-[10px] text-red-300">
                  {endpointError}
                </span>
              )}
            </form>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                commitToken();
              }}
              className="inline-flex"
            >
              <div
                role="group"
                aria-label="Operator control plane token"
                title={
                  hasToken
                    ? "Operator token stored in sessionStorage for authenticated requests"
                    : "Enter X-Control-Plane-Token (from SENTINEL_CONTROL_PLANE_TOKEN) to authorize live control actions"
                }
                className={`inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded-md border px-2 text-xs ${
                  isLive && !hasToken
                    ? "border-[#FF9900]/50 bg-[#FF9900]/10 text-[#FFE0B2]"
                    : "border-[#2A3441] bg-[#0F1B2A] text-[#D1D5DB]"
                }`}
              >
                <label htmlFor="cp-token-input" className="sr-only">
                  Operator Control Plane Token
                </label>
                <KeyRound
                  className={`h-3.5 w-3.5 shrink-0 ${
                    hasToken ? "text-[#2ECC71]" : "text-[#FF9900]"
                  }`}
                  aria-hidden="true"
                />
                <input
                  id="cp-token-input"
                  type={showToken ? "text" : "password"}
                  value={tokenDraft}
                  onChange={(e) => setTokenDraft(e.target.value)}
                  onBlur={commitToken}
                  aria-label="X-Control-Plane-Token"
                  autoComplete="off"
                  placeholder={isLive ? "Operator token" : "Token (optional)"}
                  className="w-36 sm:w-44 min-w-0 rounded bg-transparent font-mono text-xs text-white placeholder:text-[#94A3B8] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#539FE5]"
                />
                {tokenDirty && (
                  <button
                    type="submit"
                    className="shrink-0 rounded bg-[#539FE5]/20 px-2 py-0.5 text-[11px] font-semibold text-[#7AB8F5] hover:bg-[#539FE5]/30"
                  >
                    Apply
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setShowToken((prev) => !prev)}
                  aria-label={showToken ? "Hide operator token" : "Show operator token"}
                  title={showToken ? "Hide token" : "Reveal token"}
                  className="shrink-0 rounded p-1 text-[#94A3B8] transition-colors hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#539FE5]"
                >
                  {showToken ? (
                    <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                </button>
                <span
                  className={`shrink-0 rounded px-1.5 py-0.5 font-mono text-[11px] font-medium ${
                    hasToken
                      ? "bg-[#2ECC71]/15 text-[#6EE7B7]"
                      : isLive
                      ? "bg-[#FF9900]/20 text-[#FFB84D]"
                      : "bg-[#232F3E] text-[#94A3B8]"
                  }`}
                >
                  {tokenDirty ? "Pending" : hasToken ? "Ready" : isLive ? "Needed" : "Optional"}
                </span>
              </div>
            </form>
          </div>
        </div>
      )}
    </header>
  );
}
