import { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  Command,
  Cpu,
  FileCheck2,
  FlaskConical,
  GitBranch,
  HelpCircle,
  LayoutDashboard,
  Radar,
  RefreshCw,
  Search,
  ShieldCheck,
  Terminal,
  Zap,
} from "lucide-react";
import { useDialogFocusTrap } from "../hooks/useDialogFocusTrap";
import type { ConsoleSection } from "./ConsoleSidebar";
import type { IncidentRecord, ServiceNode } from "../types";

export interface PaletteAction {
  id: string;
  group: string;
  label: string;
  hint?: string;
  keywords: string;
  icon: typeof Command;
  run: () => void;
}

interface CommandPaletteModalProps {
  open: boolean;
  onClose: () => void;
  nodes: ServiceNode[];
  incidents: IncidentRecord[];
  onSelectSection: (section: ConsoleSection) => void;
  onScan: () => void;
  onRefresh: () => void;
  onOpenSimulator: (targetId?: string) => void;
  onOpenSetup: () => void;
  onOpenGuide: () => void;
  onSelectIncident: (incidentId: string) => void;
}

export function CommandPaletteModal({
  open,
  onClose,
  nodes,
  incidents,
  onSelectSection,
  onScan,
  onRefresh,
  onOpenSimulator,
  onOpenSetup,
  onOpenGuide,
  onSelectIncident,
}: CommandPaletteModalProps) {
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const itemRefs = useRef<Array<HTMLButtonElement | null>>([]);
  useDialogFocusTrap(open, dialogRef, onClose, inputRef);

  useEffect(() => {
    if (!open) return;
    itemRefs.current[activeIndex]?.scrollIntoView({ block: "nearest" });
  }, [activeIndex, open]);

  useEffect(() => {
    if (!open) return;
    setQuery("");
    setActiveIndex(0);
    const timer = window.setTimeout(() => inputRef.current?.focus(), 20);
    return () => window.clearTimeout(timer);
  }, [open]);

  const actions = useMemo<PaletteAction[]>(() => {
    const base: PaletteAction[] = [
      {
        id: "nav-overview",
        group: "Views",
        label: "Go to Overview",
        hint: "1",
        keywords: "overview home summary dashboard",
        icon: LayoutDashboard,
        run: () => onSelectSection("overview"),
      },
      {
        id: "nav-topology",
        group: "Views",
        label: "Go to Service Map",
        hint: "2",
        keywords: "topology service map dag graph nodes",
        icon: GitBranch,
        run: () => onSelectSection("topology"),
      },
      {
        id: "nav-incidents",
        group: "Views",
        label: "Go to Incidents & Cause",
        hint: "3",
        keywords: "incidents root cause alerts spans",
        icon: Activity,
        run: () => onSelectSection("incidents"),
      },
      {
        id: "nav-hitl",
        group: "Views",
        label: "Go to Safety & Approvals",
        hint: "4",
        keywords: "hitl approval proof card dora",
        icon: ShieldCheck,
        run: () => onSelectSection("hitl"),
      },
      {
        id: "nav-ledger",
        group: "Views",
        label: "Go to Audit Log & Scores",
        hint: "5",
        keywords: "poem ledger audit hmac eval score",
        icon: FileCheck2,
        run: () => onSelectSection("ledger"),
      },
      {
        id: "nav-resilience",
        group: "Views",
        label: "Go to SLOs & Resilience",
        hint: "6",
        keywords: "slo error budget burn rate circuit breaker bulkhead inventory",
        icon: Zap,
        run: () => onSelectSection("resilience"),
      },
      {
        id: "nav-hardware",
        group: "Views",
        label: "Go to PC & Kernel Audit",
        hint: "7",
        keywords: "hardware pc cpu ram storage nvme smart battery power watts bios age replace kernel audit",
        icon: Cpu,
        run: () => onSelectSection("hardware"),
      },
      {
        id: "act-scan",
        group: "Operations",
        label: "Scan Services Now",
        hint: "Action",
        keywords: "scan health anomaly monitor",
        icon: Radar,
        run: onScan,
      },
      {
        id: "act-sim",
        group: "Operations",
        label: "Open What-If Safety Simulator",
        hint: "Non-mutating",
        keywords: "simulate what-if n1 gate test",
        icon: FlaskConical,
        run: () => onOpenSimulator(),
      },
      {
        id: "act-refresh",
        group: "Operations",
        label: "Refresh Control Plane State",
        hint: "Sync",
        keywords: "refresh reload sync",
        icon: RefreshCw,
        run: onRefresh,
      },
      {
        id: "act-setup",
        group: "Developer Tools",
        label: "CLI, SDK & Desktop Launchers",
        hint: "Win / Mac / PWA",
        keywords: "cli desktop windows macos launcher docker sdk install pwa",
        icon: Terminal,
        run: onOpenSetup,
      },
      {
        id: "act-guide",
        group: "Developer Tools",
        label: "Open Knowledge & Protection Guide",
        hint: "?",
        keywords: "help guide roles accessibility security",
        icon: HelpCircle,
        run: onOpenGuide,
      },
    ];

    for (const node of nodes) {
      base.push({
        id: `svc-${node.service_id}`,
        group: "Simulate Service",
        label: `What-If Check: ${node.service_id}`,
        hint: `${node.healthy_replicas}/${node.replicas} • ${node.current_git_sha}`,
        keywords: `service ${node.service_id} ${node.node_type} ${node.current_git_sha}`,
        icon: GitBranch,
        run: () => onOpenSimulator(node.service_id),
      });
    }

    for (const inc of incidents.slice(0, 8)) {
      base.push({
        id: `inc-${inc.incident_id}`,
        group: "Recent Incidents",
        label: `Inspect ${inc.incident_id} (${inc.scenario})`,
        hint: inc.verdict.status,
        keywords: `incident ${inc.incident_id} ${inc.scenario} ${inc.bundle.root_service_id} ${inc.verdict.status}`,
        icon: Activity,
        run: () => {
          onSelectIncident(inc.incident_id);
          onSelectSection("incidents");
        },
      });
    }

    return base;
  }, [
    incidents,
    nodes,
    onOpenGuide,
    onOpenSetup,
    onOpenSimulator,
    onRefresh,
    onScan,
    onSelectIncident,
    onSelectSection,
  ]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return actions;
    return actions.filter(
      (a) =>
        a.label.toLowerCase().includes(q) ||
        a.group.toLowerCase().includes(q) ||
        a.keywords.toLowerCase().includes(q)
    );
  }, [actions, query]);

  useEffect(() => {
    if (!open) return;
    itemRefs.current[activeIndex]?.scrollIntoView({ block: "nearest" });
  }, [activeIndex, open]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
        return;
      }
      if (e.key === "ArrowDown") {
        e.preventDefault();
        setActiveIndex((idx) => (filtered.length ? (idx + 1) % filtered.length : 0));
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setActiveIndex((idx) =>
          filtered.length ? (idx - 1 + filtered.length) % filtered.length : 0
        );
      } else if (e.key === "Enter" && filtered[activeIndex]) {
        e.preventDefault();
        filtered[activeIndex].run();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [activeIndex, filtered, onClose, open]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 px-4 pt-16 sm:pt-24 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={dialogRef}
        className="w-full max-w-xl overflow-hidden rounded-lg border border-[#2A3441] bg-[#161E2D] shadow-2xl"
      >
        <div className="flex items-center gap-2.5 border-b border-[#2A3441] bg-[#0F141A] px-3.5 py-2.5">
          <Search className="h-4 w-4 shrink-0 text-[#94A3B8]" aria-hidden="true" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIndex(0);
            }}
            aria-label="Search commands, views, services, and incidents"
            placeholder="Type a command, view, service, or incident..."
            className="w-full min-w-0 bg-transparent text-xs text-white placeholder:text-[#94A3B8] focus:outline-none"
          />
          <kbd className="shrink-0 rounded border border-[#2A3441] bg-[#161E2D] px-1.5 py-0.5 font-mono text-[10px] text-[#94A3B8]">
            ESC
          </kbd>
        </div>

        <div className="max-h-80 overflow-y-auto overscroll-contain p-2">
          {filtered.length === 0 ? (
            <div className="py-8 text-center text-xs text-[#94A3B8]">
              No matching commands found for &ldquo;{query}&rdquo;.
            </div>
          ) : (
            <div className="space-y-0.5">
              {filtered.map((item, idx) => {
                const Icon = item.icon;
                const active = idx === activeIndex;
                return (
                  <button
                    key={item.id}
                    ref={(el) => {
                      itemRefs.current[idx] = el;
                    }}
                    type="button"
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => {
                      item.run();
                      onClose();
                    }}
                    className={`flex w-full min-h-[38px] items-center justify-between gap-3 rounded-md px-3 py-1.5 text-left text-xs transition-colors ${
                      active
                        ? "bg-[#232F3E] text-white"
                        : "text-[#CBD5E1] hover:bg-[#1D283A]"
                    }`}
                  >
                    <span className="flex min-w-0 items-center gap-2.5">
                      <Icon
                        className={`h-3.5 w-3.5 shrink-0 ${
                          active ? "text-[#FF9900]" : "text-[#94A3B8]"
                        }`}
                        aria-hidden="true"
                      />
                      <span className="truncate font-medium">{item.label}</span>
                    </span>
                    <span className="flex shrink-0 items-center gap-2 font-mono text-[11px] text-[#94A3B8]">
                      <span>{item.group}</span>
                      {item.hint && (
                        <span className="rounded border border-[#2A3441] bg-[#0F1B2A] px-1.5 py-0.5 text-[10px] text-[#7AB8F5]">
                          {item.hint}
                        </span>
                      )}
                    </span>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        <div className="flex items-center justify-between border-t border-[#2A3441] bg-[#0F141A] px-3.5 py-2 text-[11px] text-[#94A3B8]">
          <span>Use Up/Down arrows and Enter to execute</span>
          <span className="font-mono">Ctrl+K / Cmd+K</span>
        </div>
      </div>
    </div>
  );
}
