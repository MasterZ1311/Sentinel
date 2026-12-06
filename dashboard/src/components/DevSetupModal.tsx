import { useRef, useState } from "react";
import { useDialogFocusTrap } from "../hooks/useDialogFocusTrap";
import {
  Check,
  Code2,
  Container,
  Copy,
  Download,
  Laptop,
  Monitor,
  Terminal,
  X,
} from "lucide-react";

interface DevSetupModalProps {
  open: boolean;
  onClose: () => void;
  canInstallPwa: boolean;
  onInstallPwa: () => void;
  isDesktopApp: boolean;
}

type SetupTab = "cli" | "desktop" | "containers";

function CopySnippet({ title, code }: { title: string; code: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = () => {
    navigator.clipboard?.writeText(code).catch(() => undefined);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div className="inset-surface overflow-hidden">
      <div className="flex items-center justify-between border-b border-[#2A3441] bg-[#161E2D] px-3 py-1.5">
        <span className="text-[11px] font-medium text-[#CBD5E1]">{title}</span>
        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex items-center gap-1 rounded px-2 py-0.5 font-mono text-[11px] text-[#7AB8F5] hover:bg-[#232F3E]"
        >
          {copied ? (
            <>
              <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" />
              <span className="text-emerald-300">Copied</span>
            </>
          ) : (
            <>
              <Copy className="h-3 w-3" aria-hidden="true" />
              <span>Copy</span>
            </>
          )}
        </button>
      </div>
      <pre className="overflow-x-auto p-3 font-mono text-[11px] leading-relaxed text-slate-200">
        {code}
      </pre>
    </div>
  );
}

export function DevSetupModal({
  open,
  onClose,
  canInstallPwa,
  onInstallPwa,
  isDesktopApp,
}: DevSetupModalProps) {
  const [tab, setTab] = useState<SetupTab>("desktop");
  const dialogRef = useRef<HTMLDivElement | null>(null);
  useDialogFocusTrap(open, dialogRef, onClose);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="dev-setup-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={dialogRef}
        className="flex max-h-[88vh] w-full max-w-3xl flex-col overflow-hidden rounded-lg border border-[#2A3441] bg-[#161E2D] shadow-2xl"
      >
        <div className="flex items-start justify-between gap-3 border-b border-[#2A3441] px-5 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-[#FF9900]/40 bg-[#FF9900]/15 text-[#FF9900]">
              <Terminal className="h-4 w-4" aria-hidden="true" />
            </div>
            <div>
              <h2 id="dev-setup-title" className="text-sm font-semibold text-white">
                CLI, Native Launchers &amp; Web App Installation
              </h2>
              <p className="text-xs text-[#94A3B8]">
                Run Sentinel-PCC like Docker Desktop or GitHub CLI on Windows, macOS, Linux, or in the browser.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close developer setup dialog"
            className="inline-flex min-h-[44px] min-w-[44px] sm:min-h-[34px] sm:min-w-[34px] items-center justify-center rounded-md border border-[#2A3441] bg-[#0F1B2A] text-[#CBD5E1] hover:border-[#414D5C] hover:text-white"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div
          role="tablist"
          aria-label="Platform setup options"
          className="flex flex-wrap gap-1.5 border-b border-[#2A3441] bg-[#0F1B2A] px-5 py-2.5"
        >
          <button
            type="button"
            role="tab"
            aria-selected={tab === "desktop"}
            onClick={() => setTab("desktop")}
            className={`inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded-md border px-3 text-xs font-medium transition-colors ${
              tab === "desktop"
                ? "border-[#FF9900]/50 bg-[#FF9900]/15 text-[#FFB84D]"
                : "border-[#2A3441] bg-[#161E2D] text-[#CBD5E1] hover:text-white"
            }`}
          >
            <Monitor className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Win, Mac, Linux &amp; PWA</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "cli"}
            onClick={() => setTab("cli")}
            className={`inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded-md border px-3 text-xs font-medium transition-colors ${
              tab === "cli"
                ? "border-[#FF9900]/50 bg-[#FF9900]/15 text-[#FFB84D]"
                : "border-[#2A3441] bg-[#161E2D] text-[#CBD5E1] hover:text-white"
            }`}
          >
            <Code2 className="h-3.5 w-3.5" aria-hidden="true" />
            <span>CLI &amp; Python SDK</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "containers"}
            onClick={() => setTab("containers")}
            className={`inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded-md border px-3 text-xs font-medium transition-colors ${
              tab === "containers"
                ? "border-[#FF9900]/50 bg-[#FF9900]/15 text-[#FFB84D]"
                : "border-[#2A3441] bg-[#161E2D] text-[#CBD5E1] hover:text-white"
            }`}
          >
            <Container className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Docker &amp; Kubernetes</span>
          </button>
        </div>

        <div className="flex-1 space-y-3 overflow-y-auto overscroll-contain p-5 text-xs">
          {tab === "desktop" && (
            <>
              <div className="inset-surface flex flex-wrap items-center justify-between gap-3 p-3.5">
                <div className="flex items-center gap-2.5">
                  <Laptop className="h-4 w-4 text-[#2ECC71]" aria-hidden="true" />
                  <div>
                    <div className="font-semibold text-white">
                      {isDesktopApp
                        ? "Running inside Sentinel-PCC Native Desktop Shell"
                        : "Installable Progressive Web App (Standalone Window)"}
                    </div>
                    <p className="text-[11px] text-[#94A3B8]">
                      {isDesktopApp
                        ? "Native OS window, tray controls, and isolated IPC bridge are active."
                        : "Install from Chrome/Edge address bar or Safari Share -> Add to Dock for a standalone window with cached UI shell & offline reconnect screen (live telemetry requires a connected server)."}
                    </p>
                  </div>
                </div>
                {canInstallPwa && !isDesktopApp && (
                  <button
                    type="button"
                    onClick={onInstallPwa}
                    className="btn-press inline-flex min-h-[34px] items-center gap-1.5 rounded-md bg-[#FF9900] px-3 text-xs font-bold text-[#0F141A] hover:bg-[#EC7211]"
                  >
                    <Download className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Install App</span>
                  </button>
                )}
              </div>

              <CopySnippet
                title="Windows Native Launcher & Start Menu Shortcut (PowerShell)"
                code={`# 1. Launch Control Plane + Sandbox + Standalone App Window directly:\n.\\launchers\\windows\\Sentinel-PCC.cmd\n\n# 2. Or install Desktop & Start Menu shortcuts (or via CLI):\nsentinel-pcc install-launcher\npowershell -ExecutionPolicy Bypass -File .\\launchers\\windows\\Install-Windows-App.ps1`}
              />

              <CopySnippet
                title="macOS Native .app Bundle & Finder Launcher"
                code={`# 1. Double-click or run Finder launcher:\n./launchers/macos/Sentinel-PCC.command\n\n# 2. Build & install /Applications/Sentinel-PCC.app (Spotlight & Dock):\n./launchers/macos/build_macos_app.sh --install`}
              />

              <CopySnippet
                title="Linux XDG Desktop App Launcher"
                code={`# 1. Launch Control Plane + Standalone App Window:\n./launchers/linux/sentinel-pcc.sh\n\n# 2. Install XDG desktop entry & icon (~/.local/share/applications):\nbash ./launchers/linux/install-linux-app.sh`}
              />

              <CopySnippet
                title="Cross-Platform Electron Desktop App (Win .exe / Mac .dmg / Linux .AppImage)"
                code={`cd desktop\nnpm install\nnpm start           # Launch native desktop window with System Tray\nnpm run dist:win    # Build Windows NSIS installer\nnpm run dist:mac    # Build macOS DMG + ZIP`}
              />
            </>
          )}

          {tab === "cli" && (
            <>
              <CopySnippet
                title="One-Command Developer CLI Workflow"
                code={`pip install -e .\nsentinel-pcc up --open          # Boot Control Plane (:8000) + Target Sandbox (:8010) & open UI\nsentinel-pcc up --live-host     # Sample local host CPU/RAM/TCP metrics directly\nsentinel-pcc status              # Live health, ledger HMAC verification & monitor status\nsentinel-pcc doctor -c sentinel.yaml\nsentinel-pcc simulate --target orders-db --action restart_service --replicas 1 --healthy-replicas 1\nsentinel-pcc completion powershell > sentinel-pcc.ps1   # bash | zsh | fish | powershell`}
              />
              <CopySnippet
                title="5-Line Python Airlock SDK"
                code={`from sentinel_pcc import SentinelAirlock\n\nairlock = SentinelAirlock.from_yaml("sentinel.yaml")\n\n@airlock.on_execute("checkout-api")\ndef remediate_checkout(intent):\n    return (True, f"scaled {intent.target_id} delta={intent.replica_delta}")\n\napp = airlock.app()`}
              />
            </>
          )}

          {tab === "containers" && (
            <>
              <CopySnippet
                title="Docker Compose Template (Caddy TLS + Non-Root Read-Only Containers — Requires Docker)"
                code={`cp deploy/.env.prod.example deploy/.env.prod\ndocker compose --env-file deploy/.env.prod -f deploy/docker-compose.prod.yml up -d --build`}
              />
              <CopySnippet
                title="Kubernetes Hardened Manifests (NetworkPolicy + PodSecurity — Replace Image Placeholders First)"
                code={`kubectl apply -k deploy/k8s/`}
              />
            </>
          )}
        </div>

        <div className="flex items-center justify-between border-t border-[#2A3441] px-5 py-3 text-[11px] text-[#94A3B8]">
          <span>Press Esc or click outside to close</span>
          <button
            type="button"
            onClick={onClose}
            className="btn-press inline-flex min-h-[34px] items-center rounded-md bg-[#FF9900] px-3.5 text-xs font-semibold text-[#0F141A] hover:bg-[#EC7211]"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
