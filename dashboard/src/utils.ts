import type { ServiceNode, VerdictStatus } from "./types";

export interface VerdictMeta {
  label: string;
  humanLabel?: string;
  badgeClass: string;
  borderClass: string;
  textClass: string;
  description: string;
}

const VERDICT_META_MAP: Record<VerdictStatus, VerdictMeta> = {
  approved_auto: {
    label: "APPROVED_AUTO",
    humanLabel: "Safe Auto-Fix",
    badgeClass: "bg-emerald-500/15 text-emerald-400 border-emerald-500/40",
    borderClass: "border-emerald-500/40",
    textClass: "text-emerald-400",
    description: "All 5 TVK proof obligations satisfied; pre-certified EOP authorized",
  },
  awaiting_hitl: {
    label: "AWAITING_HITL",
    humanLabel: "Needs Approval",
    badgeClass: "bg-amber-500/15 text-amber-400 border-amber-500/40",
    borderClass: "border-amber-500/40",
    textClass: "text-amber-400",
    description: "Proof checks passed; EOP requires 1-Click Human-in-the-Loop signature",
  },
  rejected_taint: {
    label: "REJECTED_TAINT",
    humanLabel: "Blocked (Untrusted)",
    badgeClass: "bg-red-500/15 text-red-400 border-red-500/45",
    borderClass: "border-red-500/45",
    textClass: "text-red-400",
    description: "Taint / Signed Inventory Gate blocked untrusted or unverified parameters",
  },
  rejected_causal: {
    label: "REJECTED_CAUSAL",
    humanLabel: "Blocked (No Proof)",
    badgeClass: "bg-red-500/15 text-red-400 border-red-500/45",
    borderClass: "border-red-500/45",
    textClass: "text-red-400",
    description: "Causal topology, temporal precedence (t_cause <= t_effect), or citation grounding failed",
  },
  rejected_n1: {
    label: "REJECTED_N1",
    humanLabel: "Blocked (Overload Risk)",
    badgeClass: "bg-red-500/15 text-red-400 border-red-500/45",
    borderClass: "border-red-500/45",
    textClass: "text-red-400",
    description: "Power-Grid N-1 solver blocked cascade risk or failed closed on stale telemetry",
  },
  rejected_latched: {
    label: "REJECTED_LATCHED",
    humanLabel: "Stopped (Loop Limit)",
    badgeClass: "bg-red-500/15 text-red-400 border-red-500/45",
    borderClass: "border-red-500/45",
    textClass: "text-red-400",
    description: "Erlang MaxR/MaxT latch halted symptom-masking loop; escalate to Defect PR",
  },
  rejected_dry_run: {
    label: "REJECTED_DRY_RUN",
    humanLabel: "Blocked (Policy)",
    badgeClass: "bg-red-500/15 text-red-400 border-red-500/45",
    borderClass: "border-red-500/45",
    textClass: "text-red-400",
    description: "EOP policy or native dry-run pre-flight rejected the proposed mutation",
  },
};

const NON_VERDICT_STATUS_MAP: Record<string, VerdictMeta> = {
  shadow_verified: {
    label: "SHADOW_VERIFIED",
    humanLabel: "Shadow Verified",
    badgeClass: "bg-sky-500/15 text-sky-300 border-sky-500/40",
    borderClass: "border-sky-500/40",
    textClass: "text-sky-300",
    description: "Verified through all TVK safety gates and dry-run in zero-mutation Shadow Audit mode",
  },
  verifying_hold: {
    label: "VERIFYING_HOLD",
    humanLabel: "Verifying Recovery",
    badgeClass: "bg-amber-500/15 text-amber-300 border-amber-500/40",
    borderClass: "border-amber-500/40",
    textClass: "text-amber-300",
    description: "Remediation applied; post-execution hold window is verifying recovery",
  },
  rejected_by_operator: {
    label: "REJECTED_BY_OPERATOR",
    humanLabel: "Declined by Operator",
    badgeClass: "bg-slate-700/50 text-slate-300 border-slate-500/50",
    borderClass: "border-slate-500/50",
    textClass: "text-slate-300",
    description: "Operator vetoed execution during HITL Proof Card review",
  },
};

export function getVerdictMeta(status: string): VerdictMeta {
  if (status in VERDICT_META_MAP) {
    return VERDICT_META_MAP[status as VerdictStatus];
  }
  if (status in NON_VERDICT_STATUS_MAP) {
    return NON_VERDICT_STATUS_MAP[status];
  }
  return {
    label: status.toUpperCase(),
    badgeClass: "bg-slate-700/40 text-slate-300 border-slate-600",
    borderClass: "border-slate-700",
    textClass: "text-slate-300",
    description: "Verification state reported by TVK",
  };
}

export function triggerTextDownload(
  filename: string,
  content: string,
  mimeType: string
): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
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

export function safeFixed(value: unknown, digits = 2, fallback = "0.00"): string {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value.toFixed(digits);
  }
  return fallback;
}

export function formatPct(ratio: number | undefined | null, digits = 1): string {
  if (typeof ratio !== "number" || !Number.isFinite(ratio)) {
    return `${(0).toFixed(digits)}%`;
  }
  const pct = ratio * 100;
  if (!Number.isFinite(pct)) {
    return `${(0).toFixed(digits)}%`;
  }
  return `${pct.toFixed(digits)}%`;
}

export function shortHash(value: string | undefined | null, lead = 8, tail = 6): string {
  if (!value) return "--";
  if (tail <= 0) {
    if (value.length <= lead + 3) return value;
    return `${value.slice(0, lead)}...`;
  }
  if (value.length <= lead + tail + 3) return value;
  return `${value.slice(0, lead)}...${value.slice(-tail)}`;
}

export type HealthTone = "healthy" | "warning" | "critical";

export function classifyNodeHealth(node: ServiceNode): HealthTone {
  const maxConn =
    typeof node.max_connections === "number" && Number.isFinite(node.max_connections)
      ? node.max_connections
      : 0;
  const activeConn =
    typeof node.active_connections === "number" && Number.isFinite(node.active_connections)
      ? node.active_connections
      : 0;
  const poolRatio = maxConn > 0 ? activeConn / maxConn : 0;
  const healthyReplicas =
    typeof node.healthy_replicas === "number" && Number.isFinite(node.healthy_replicas)
      ? node.healthy_replicas
      : 0;
  const replicas =
    typeof node.replicas === "number" && Number.isFinite(node.replicas) ? node.replicas : 0;
  const memUtil =
    typeof node.mem_util === "number" && Number.isFinite(node.mem_util) ? node.mem_util : 0;
  const cpuUtil =
    typeof node.cpu_util === "number" && Number.isFinite(node.cpu_util) ? node.cpu_util : 0;
  const errorRate =
    typeof node.error_rate === "number" && Number.isFinite(node.error_rate) ? node.error_rate : 0;
  const p99 =
    typeof node.p99_latency_ms === "number" && Number.isFinite(node.p99_latency_ms)
      ? node.p99_latency_ms
      : 0;
  const sha = typeof node.current_git_sha === "string" ? node.current_git_sha : "";

  if (
    healthyReplicas === 0 ||
    memUtil > 0.85 ||
    errorRate > 0.05 ||
    p99 > 400 ||
    (node.node_type === "database" && poolRatio >= 0.75) ||
    sha.startsWith("bad")
  ) {
    return "critical";
  }
  if (
    healthyReplicas < replicas ||
    memUtil > 0.8 ||
    cpuUtil > 0.8 ||
    p99 > 250 ||
    errorRate > 0.03 ||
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
