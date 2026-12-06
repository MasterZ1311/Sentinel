import { useRef, useState } from "react";
import { useDialogFocusTrap } from "../hooks/useDialogFocusTrap";
import { Accessibility, Lock, ShieldCheck, Users, X } from "lucide-react";

import type { MonitorStatus, RuntimeCapabilities } from "../types";

interface GuideModalProps {
  open: boolean;
  onClose: () => void;
  capabilities?: RuntimeCapabilities;
  monitorStatus?: MonitorStatus;
}

type GuideTab = "roles" | "accessibility" | "protection";

export function GuideModal({
  open,
  onClose,
  capabilities,
  monitorStatus,
}: GuideModalProps) {
  const [tab, setTab] = useState<GuideTab>("roles");
  const dialogRef = useRef<HTMLDivElement | null>(null);
  useDialogFocusTrap(open, dialogRef, onClose);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="sentinel-guide-title"
    >
      <div
        className="fixed inset-0"
        onClick={onClose}
        aria-hidden="true"
      />
      <div
        ref={dialogRef}
        className="relative z-10 flex max-h-[88vh] w-full max-w-2xl flex-col overflow-hidden rounded-lg border border-[#2A3441] bg-[#161E2D] shadow-2xl"
      >
        {/* Modal Header */}
        <div className="flex items-start justify-between gap-3 border-b border-[#2A3441] px-5 py-4">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="h-5 w-5 text-[#FF9900]" aria-hidden="true" />
            <div>
              <h2 id="sentinel-guide-title" className="text-sm font-semibold text-white">
                Sentinel-PCC Knowledge &amp; Protection Guide
              </h2>
              <p className="text-xs text-[#94A3B8]">
                Clear roles, inclusive accessibility, and defense-in-depth security overview.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close guide dialog"
            className="inline-flex min-h-[44px] min-w-[44px] sm:min-h-[34px] sm:min-w-[34px] items-center justify-center rounded border border-[#2A3441] bg-[#0F1B2A] text-[#CBD5E1] transition-colors hover:border-[#414D5C] hover:text-white"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {/* Section Tabs */}
        <div
          role="tablist"
          aria-label="Guide topics"
          className="flex flex-wrap gap-1.5 border-b border-[#2A3441] bg-[#0F1B2A] px-5 py-2.5"
        >
          <button
            type="button"
            role="tab"
            aria-selected={tab === "roles"}
            onClick={() => setTab("roles")}
            className={`inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded border px-3 text-xs font-medium transition-colors ${
              tab === "roles"
                ? "border-[#FF9900]/50 bg-[#FF9900]/15 text-[#FFB84D]"
                : "border-[#2A3441] bg-[#161E2D] text-[#CBD5E1] hover:text-white"
            }`}
          >
            <Users className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Team &amp; User Roles</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "accessibility"}
            onClick={() => setTab("accessibility")}
            className={`inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded border px-3 text-xs font-medium transition-colors ${
              tab === "accessibility"
                ? "border-[#FF9900]/50 bg-[#FF9900]/15 text-[#FFB84D]"
                : "border-[#2A3441] bg-[#161E2D] text-[#CBD5E1] hover:text-white"
            }`}
          >
            <Accessibility className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Accessibility Design</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "protection"}
            onClick={() => setTab("protection")}
            className={`inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded border px-3 text-xs font-medium transition-colors ${
              tab === "protection"
                ? "border-[#FF9900]/50 bg-[#FF9900]/15 text-[#FFB84D]"
                : "border-[#2A3441] bg-[#161E2D] text-[#CBD5E1] hover:text-white"
            }`}
          >
            <Lock className="h-3.5 w-3.5" aria-hidden="true" />
            <span>How Site Is Protected</span>
          </button>
        </div>

        {/* Tab Body */}
        <div className="flex-1 space-y-3 overflow-y-auto overscroll-contain px-5 py-4 text-xs leading-relaxed text-[#E2E8F0]">
          {tab === "roles" && (
            <div className="space-y-3">
              <p className="text-[#94A3B8]">
                Every discipline plays a practical part in making this dashboard understandable and effortless for anyone opening it:
              </p>
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <div className="rounded border border-[#2A3441] bg-[#0F1B2A] p-3">
                  <div className="font-semibold text-white">Product &amp; UX Designers</div>
                  <p className="mt-1 text-[#CBD5E1]">
                    Replace internal protocol jargon with plain-English badges, clear visual hierarchy, high color contrast, and calm spacing.
                  </p>
                </div>
                <div className="rounded border border-[#2A3441] bg-[#0F1B2A] p-3">
                  <div className="font-semibold text-white">Frontend Engineers</div>
                  <p className="mt-1 text-[#CBD5E1]">
                    Build keyboard focus navigation, skip-to-content links, ARIA live alerts, mobile 44px touch targets, and reduced-motion styles.
                  </p>
                </div>
                <div className="rounded border border-[#2A3441] bg-[#0F1B2A] p-3">
                  <div className="font-semibold text-white">Backend &amp; SRE Teams</div>
                  <p className="mt-1 text-[#CBD5E1]">
                    Return actionable error explanations (like 401 token prompts), bounded lists, and clear 3-line safety summaries instead of raw dumps.
                  </p>
                </div>
                <div className="rounded border border-[#2A3441] bg-[#0F1B2A] p-3">
                  <div className="font-semibold text-white">Security &amp; Compliance Auditors</div>
                  <p className="mt-1 text-[#CBD5E1]">
                    Verify least-privilege defaults, redacted sensitive data, and tamper-evident audit reports exportable in Markdown and JSON.
                  </p>
                </div>
              </div>
            </div>
          )}

          {tab === "accessibility" && (
            <div className="space-y-2.5">
              <div className="rounded border border-[#2A3441] bg-[#0F1B2A] p-3">
                <div className="font-semibold text-white">Keyboard &amp; Screen-Reader Navigation</div>
                <p className="mt-1 text-[#CBD5E1]">
                  Includes a keyboard Skip to Main Content shortcut, semantic header/navigation/main landmarks, visible blue focus rings, Escape key closing for drawers and dialogs, and polite live-region announcements on scan and approval actions.
                </p>
              </div>
              <div className="rounded border border-[#2A3441] bg-[#0F1B2A] p-3">
                <div className="font-semibold text-white">Color-Independent Clarity</div>
                <p className="mt-1 text-[#CBD5E1]">
                  Every status indicator pairs color with clear text labels and icons (such as Healthy, Needs Approval, Blocked Safely, and Chain Verified) so information never relies on color alone.
                </p>
              </div>
              <div className="rounded border border-[#2A3441] bg-[#0F1B2A] p-3">
                <div className="font-semibold text-white">Progressive Disclosure &amp; Motion Comfort</div>
                <p className="mt-1 text-[#CBD5E1]">
                  Deep math formulas, telemetry span evidence, and cryptographic hashes stay tucked behind expandable toggles until needed, and reduced-motion preferences disable animations automatically.
                </p>
              </div>
            </div>
          )}

          {tab === "protection" && (
            <div className="space-y-2.5">
              <div className="rounded border border-[#2A3441] bg-[#0F1B2A] p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-semibold text-white">1. Scoped Auth, Optional MFA &amp; Edge Limits</div>
                  {capabilities && (
                    <span className="rounded border border-[#2A3441] bg-[#161E2D] px-2 py-0.5 font-mono text-[10px] text-[#7AB8F5]">
                      MFA: {capabilities.mfa_enabled ? "Configured" : "Not configured"} | Signed HITL: {capabilities.signed_hitl_required ? "Required" : "Optional"} | Read Auth: {capabilities.read_auth_required ? "Required" : "Open"}
                    </span>
                  )}
                </div>
                <p className="mt-1 text-[#CBD5E1]">
                  Mutating APIs verify tokens in constant time (<code className="font-mono text-[#7AB8F5]">hmac.compare_digest</code>), support separate collector (<code className="font-mono text-[#7AB8F5]">SENTINEL_INGEST_TOKEN</code>) vs. approver (<code className="font-mono text-[#7AB8F5]">SENTINEL_APPROVER_TOKEN</code>) scopes with comma/file token rotation, optional TOTP MFA &amp; signed HITL tokens when configured, strict <code className="font-mono text-[#7AB8F5]">HTTP 403</code> demo lockout in prod, and 30 req/10s rate limits (<code className="font-mono text-[#7AB8F5]">HTTP 429</code>).
                </p>
              </div>
              <div className="rounded border border-[#2A3441] bg-[#0F1B2A] p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-semibold text-white">2. Zero-LLM Airlock &amp; SSRF Prevention</div>
                  {monitorStatus && (
                    <span className="rounded border border-[#2A3441] bg-[#161E2D] px-2 py-0.5 font-mono text-[10px] text-[#CBD5E1]">
                      AI: {capabilities?.llm_is_live ? `Live (${monitorStatus.llm_provider})` : `Offline Rule Engine (${monitorStatus.llm_provider})`}
                    </span>
                  )}
                </div>
                <p className="mt-1 text-[#CBD5E1]">
                  AI diagnosis stays untrusted. Deterministic guards verify signed inventory, injection markers, anomalous causal span evidence, a 25% N-1 reserve margin (75% max derated utilization, alpha=0.75), 10s snapshot freshness, a 3-attempt loop lockout, webhook SSRF CIDR/DNS/redirect blocks, and 5-minute replay-bounded webhook signatures.
                </p>
              </div>
              <div className="rounded border border-[#2A3441] bg-[#0F1B2A] p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-semibold text-white">3. Infrastructure, Scrubbing, CSP &amp; Audit Ledger</div>
                  {capabilities && (
                    <span className="rounded border border-[#2A3441] bg-[#161E2D] px-2 py-0.5 font-mono text-[10px] text-emerald-300">
                      WORM Checkpoints: {capabilities.worm_checkpoint_active ? capabilities.worm_checkpoint_mode : "Local WAL HMAC Only"}
                    </span>
                  )}
                </div>
                <p className="mt-1 text-[#CBD5E1]">
                  Outbound AI prompts strip URL query strings and scrub API keys, JWTs, high-entropy tokens, emails, IPs, and card numbers. Containers and static assets enforce strict Content-Security-Policy headers (self-contained assets), shared WAL SQLite coordination, async <code className="font-mono text-[#7AB8F5]">202</code> hold workers, HMAC-SHA256 PoEM chaining, and optional externally anchored WORM/KMS checkpoints when configured.
                </p>
              </div>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between border-t border-[#2A3441] px-5 py-3 text-[11px] text-[#94A3B8]">
          <span>Press Esc or click outside to close</span>
          <button
            type="button"
            onClick={onClose}
            className="inline-flex min-h-[36px] items-center rounded bg-[#FF9900] px-3.5 text-xs font-semibold text-[#0F141A] transition-colors hover:bg-[#EC7211]"
          >
            Got it
          </button>
        </div>
      </div>
    </div>
  );
}
