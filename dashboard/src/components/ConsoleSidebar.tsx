import { useRef } from "react";
import { useDialogFocusTrap } from "../hooks/useDialogFocusTrap";
import {
  Activity,
  ChevronLeft,
  Cpu,
  FileCheck2,
  GitBranch,
  LayoutDashboard,
  ShieldCheck,
  Terminal,
  X,
  Zap,
} from "lucide-react";

export type ConsoleSection =
  | "overview"
  | "topology"
  | "incidents"
  | "hitl"
  | "ledger"
  | "resilience"
  | "hardware";

interface ConsoleSidebarProps {
  activeSection: ConsoleSection;
  onSelectSection: (section: ConsoleSection) => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  incidentCount: number;
  pendingHitlCount: number;
  ledgerCount: number;
  sloAlertCount?: number;
  onOpenDevSetup: () => void;
}

interface NavItem {
  id: ConsoleSection;
  label: string;
  icon: typeof LayoutDashboard;
  badge?: number;
  badgeTone?: "warn" | "neutral";
}

export function ConsoleSidebar({
  activeSection,
  onSelectSection,
  mobileOpen,
  onCloseMobile,
  collapsed,
  onToggleCollapse,
  incidentCount,
  pendingHitlCount,
  ledgerCount,
  sloAlertCount = 0,
  onOpenDevSetup,
}: ConsoleSidebarProps) {
  const drawerRef = useRef<HTMLDivElement | null>(null);
  useDialogFocusTrap(mobileOpen, drawerRef, onCloseMobile);

  const items: NavItem[] = [
    { id: "overview", label: "Overview", icon: LayoutDashboard },
    { id: "topology", label: "Service Map", icon: GitBranch },
    {
      id: "incidents",
      label: "Incidents & Cause",
      icon: Activity,
      badge: incidentCount,
      badgeTone: "neutral",
    },
    {
      id: "hitl",
      label: "Safety & Approvals",
      icon: ShieldCheck,
      badge: pendingHitlCount,
      badgeTone: pendingHitlCount > 0 ? "warn" : "neutral",
    },
    {
      id: "ledger",
      label: "Audit Log & Scores",
      icon: FileCheck2,
      badge: ledgerCount,
      badgeTone: "neutral",
    },
    {
      id: "resilience",
      label: "SLOs & Resilience",
      icon: Zap,
      badge: sloAlertCount,
      badgeTone: sloAlertCount > 0 ? "warn" : "neutral",
    },
    {
      id: "hardware",
      label: "PC & Kernel Audit",
      icon: Cpu,
    },
  ];

  const handleSelect = (id: ConsoleSection) => {
    onSelectSection(id);
    onCloseMobile();
  };

  const navContent = (isMobile: boolean) => {
    const showExpanded = !collapsed || isMobile;
    return (
      <div className="flex h-full flex-col border-r border-[#2A3441] bg-[#161E2D]">
        <div
          className={`flex items-center border-b border-[#2A3441] px-3 py-2.5 ${
            showExpanded ? "justify-between" : "justify-center"
          }`}
        >
          {showExpanded && (
            <span className="text-xs font-semibold uppercase tracking-wider text-[#B8C2CC]">
              Sentinel-PCC
            </span>
          )}
          {isMobile ? (
            <button
              type="button"
              onClick={onCloseMobile}
              aria-label="Close navigation menu"
              className="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded-md text-[#B8C2CC] hover:bg-[#232F3E] hover:text-white"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          ) : (
            <button
              type="button"
              onClick={onToggleCollapse}
              aria-label={collapsed ? "Expand navigation sidebar" : "Collapse navigation sidebar"}
              title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
              className="inline-flex h-7 w-7 items-center justify-center rounded-md text-[#B8C2CC] hover:bg-[#232F3E] hover:text-white"
            >
              <ChevronLeft
                className={`h-4 w-4 transition-transform duration-150 ${collapsed ? "rotate-180" : ""}`}
                aria-hidden="true"
              />
            </button>
          )}
        </div>

        <nav aria-label="Console navigation" className="space-y-0.5 overflow-y-auto overscroll-contain p-2">
          {items.map((item) => {
            const Icon = item.icon;
            const isActive = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleSelect(item.id)}
                aria-current={isActive ? "page" : undefined}
                title={!showExpanded ? item.label : undefined}
                className={`flex w-full min-h-[44px] sm:min-h-[36px] items-center rounded-md py-1.5 text-left text-xs font-medium transition-colors ${
                  showExpanded ? "justify-between gap-2 px-2.5" : "justify-center px-0"
                } ${
                  isActive
                    ? "border-l-2 border-[#FF9900] bg-[#232F3E] text-white"
                    : "border-l-2 border-transparent text-[#B8C2CC] hover:bg-[#1D283A] hover:text-white"
                }`}
              >
                <span className="flex min-w-0 items-center gap-2.5">
                  <Icon
                    className={`h-4 w-4 shrink-0 ${
                      isActive ? "text-[#FF9900]" : "text-[#8D99A8]"
                    }`}
                    aria-hidden="true"
                  />
                  {showExpanded && <span className="truncate">{item.label}</span>}
                </span>
                {showExpanded &&
                  typeof item.badge === "number" &&
                  item.badge > 0 && (
                    <span
                      className={`shrink-0 rounded px-1.5 py-0.5 font-mono text-[11px] tabular-nums ${
                        item.badgeTone === "warn"
                          ? "bg-[#FF9900]/20 text-[#FFB84D]"
                          : "bg-[#0F1B2A] text-[#B8C2CC]"
                      }`}
                    >
                      {item.badge}
                    </span>
                  )}
              </button>
            );
          })}
        </nav>

        <div className="border-t border-[#2A3441] p-2">
          <button
            type="button"
            onClick={() => {
              onOpenDevSetup();
              onCloseMobile();
            }}
            title={!showExpanded ? "CLI, SDK & Native Launchers" : undefined}
            className={`btn-press flex w-full min-h-[44px] sm:min-h-[34px] items-center rounded-md border border-[#2A3441] bg-[#0F1B2A] text-xs font-medium text-[#CBD5E1] hover:border-[#414D5C] hover:text-white ${
              showExpanded ? "gap-2 px-2.5" : "justify-center px-0"
            }`}
          >
            <Terminal className="h-3.5 w-3.5 shrink-0 text-[#FF9900]" aria-hidden="true" />
            {showExpanded && <span className="truncate">CLI &amp; Native Apps</span>}
          </button>
          {showExpanded && (
            <div className="mt-2 px-1 text-[11px] text-[#8D99A8]">
              Zero-LLM TVK Airlock
            </div>
          )}
        </div>
      </div>
    );
  };

  return (
    <>
      {/* Desktop persistent navigation rail */}
      <aside
        id="sentinel-console-sidebar"
        className={`hidden shrink-0 transition-[width] duration-150 lg:block ${
          collapsed ? "w-14" : "w-56"
        }`}
      >
        {navContent(false)}
      </aside>

      {/* Mobile slide-over navigation drawer */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 flex lg:hidden"
          role="dialog"
          aria-modal="true"
          aria-label="Console navigation"
        >
          <div
            className="fixed inset-0 bg-black/60"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <div ref={drawerRef} className="relative z-50 w-64 max-w-[80vw]">
            {navContent(true)}
          </div>
        </div>
      )}
    </>
  );
}
