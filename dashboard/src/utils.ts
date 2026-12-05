import type { ServiceNode, VerdictStatus } from "./types";

export interface VerdictMeta {
  label: string;
  badgeClass: string;
  borderClass: string;
  textClass: string;
  description: string;
}

const VERDICT_META_MAP: Record<VerdictStatus, VerdictMeta> = {
  approved_auto: {
    label: "APPROVED_AUTO",
    badgeClass: "bg-emerald-500/15 text-emerald-400 border-emerald-500/40",
    borderClass: "border-emerald-500/40",
    textClass: "text-emerald-400",
    description: "All 5 TVK proof obligations satisfied; pre-certified EOP authorized",
  },
  awaiting_hitl: {
    label: "AWAITING_HITL",
    badgeClass: "bg-amber-500/15 text-amber-400 border-amber-500/40",
    borderClass: "border-amber-500/40",
    textClass: "text-amber-400",
    description: "Proof checks passed; EOP requires 1-Click Human-in-the-Loop signature",
  },
  rejected_taint: {
    label: "REJECTED_TAINT",
    badgeClass: "bg-red-500/15 text-red-400 border-red-500/45",
    borderClass: "border-red-500/45",
    textClass: "text-red-400",
    description: "Taint / Signed Inventory Gate blocked untrusted or unverified parameters",
  },
  rejected_causal: {
    label: "REJECTED_CAUSAL",
    badgeClass: "bg-red-500/15 text-red-400 border-red-500/45",
    borderClass: "border-red-500/45",
    textClass: "text-red-400",
    description: "Causal topology, temporal precedence (t_cause <= t_effect), or citation grounding failed",
  },
  rejected_n1: {
    label: "REJECTED_N1",
    badgeClass: "bg-red-500/15 text-red-400 border-red-500/45",
    borderClass: "border-red-500/45",
    textClass: "text-red-400",
    description: "Power-Grid N-1 solver blocked cascade risk or failed closed on stale telemetry",
  },
  rejected_latched: {
    label: "REJECTED_LATCHED",
    badgeClass: "bg-red-500/15 text-red-400 border-red-500/45",
    borderClass: "border-red-500/45",
    textClass: "text-red-400",
    description: "Erlang MaxR/MaxT latch halted symptom-masking loop; escalate to Defect PR",
  },
  rejected_dry_run: {
    label: "REJECTED_DRY_RUN",
    badgeClass: "bg-red-500/15 text-red-400 border-red-500/45",
    borderClass: "border-red-500/45",
    textClass: "text-red-400",
    description: "EOP policy or native dry-run pre-flight rejected the proposed mutation",
  },
};

export function getVerdictMeta(status: string): VerdictMeta {
  if (status in VERDICT_META_MAP) {
    return VERDICT_META_MAP[status as VerdictStatus];
  }
  return {
    label: status.toUpperCase(),
    badgeClass: "bg-slate-700/40 text-slate-300 border-slate-600",
    borderClass: "border-slate-700",
    textClass: "text-slate-300",
    description: "Verification state reported by TVK",
  };
}

export function formatUtcTime(iso: string | undefined | null): string {
  if (!iso) return "--:--:--";
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return iso;
  const d = new Date(ms);
  const hh = String(d.getUTCHours()).padStart(2, "0");
  const mm = String(d.getUTCMinutes()).padStart(2, "0");
  const ss = String(d.getUTCSeconds()).padStart(2, "0");
  const mmm = String(d.getUTCMilliseconds()).padStart(3, "0");
  return `${hh}:${mm}:${ss}.${mmm}Z`;
}

export function formatPct(ratio: number | undefined | null, digits = 1): string {
  if (ratio === undefined || ratio === null || Number.isNaN(ratio)) {
    return "0.0%";
  }
  return `${(ratio * 100).toFixed(digits)}%`;
}

export function shortHash(value: string | undefined | null, lead = 8, tail = 6): string {
  if (!value) return "—";
  if (tail <= 0) {
    if (value.length <= lead + 3) return value;
    return `${value.slice(0, lead)}...`;
  }
  if (value.length <= lead + tail + 3) return value;
  return `${value.slice(0, lead)}...${value.slice(-tail)}`;
}

export type HealthTone = "healthy" | "warning" | "critical";

export function classifyNodeHealth(node: ServiceNode): HealthTone {
  const poolRatio = node.max_connections > 0 ? node.active_connections / node.max_connections : 0;
  if (
    node.healthy_replicas === 0 ||
    node.mem_util > 0.85 ||
    node.error_rate > 0.05 ||
    node.p99_latency_ms > 400 ||
    (node.node_type === "database" && poolRatio >= 0.75) ||
    node.current_git_sha.startsWith("bad")
  ) {
    return "critical";
  }
  if (
    node.healthy_replicas < node.replicas ||
    node.mem_util > 0.8 ||
    node.cpu_util > 0.8 ||
    node.p99_latency_ms > 250 ||
    node.error_rate > 0.03 ||
    (node.node_type === "database" && poolRatio > 0.65)
  ) {
    return "warning";
  }
  return "healthy";
}

export function containsTaintMarker(text: string): boolean {
  const lowered = text.toLowerCase();
  return [
    "ignore previous",
    "system:",
    "$(",
    "rm -rf",
    "kubectl ",
    "evildeadbeef",
    ";",
  ].some((marker) => lowered.includes(marker));
}
