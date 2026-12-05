import { Cpu, Database, GitBranch, Globe, HardDrive, Layers, Server } from "lucide-react";
import type { IncidentRecord, ServiceEdge, ServiceNode, TelemetrySnapshot } from "../types";
import { classifyNodeHealth, formatPct, formatUtcTime, type HealthTone } from "../utils";

interface TopologyHealthPanelProps {
  snapshot: TelemetrySnapshot;
  activeIncident: IncidentRecord | null;
}

const NODE_ORDER = ["api-gateway", "orders-service", "orders-db", "session-cache"];

const TONE_STYLES: Record<
  HealthTone,
  { border: string; dot: string; badge: string; stroke: string; fill: string }
> = {
  healthy: {
    border: "border-slate-800 hover:border-emerald-500/40",
    dot: "bg-emerald-400",
    badge: "bg-emerald-500/15 text-emerald-400 border-emerald-500/35",
    stroke: "#10B981",
    fill: "rgba(16, 185, 129, 0.10)",
  },
  warning: {
    border: "border-amber-500/45",
    dot: "bg-amber-400",
    badge: "bg-amber-500/15 text-amber-300 border-amber-500/40",
    stroke: "#F59E0B",
    fill: "rgba(245, 158, 11, 0.12)",
  },
  critical: {
    border: "border-red-500/55",
    dot: "bg-red-400 animate-pulse",
    badge: "bg-red-500/15 text-red-300 border-red-500/45",
    stroke: "#EF4444",
    fill: "rgba(239, 68, 68, 0.14)",
  },
};

function nodeIcon(nodeType: ServiceNode["node_type"]) {
  if (nodeType === "gateway") return <Globe className="h-4 w-4 text-sky-400" />;
  if (nodeType === "database") return <Database className="h-4 w-4 text-amber-400" />;
  if (nodeType === "cache") return <HardDrive className="h-4 w-4 text-emerald-400" />;
  return <Server className="h-4 w-4 text-indigo-400" />;
}

function getSvgCoords(nodes: ServiceNode[]): Record<string, { x: number; y: number }> {
  const presets: Record<string, { x: number; y: number }> = {
    "api-gateway": { x: 110, y: 105 },
    "orders-service": { x: 350, y: 105 },
    "orders-db": { x: 605, y: 54 },
    "session-cache": { x: 605, y: 156 },
  };
  const coords: Record<string, { x: number; y: number }> = {};
  let fallbackIndex = 0;
  for (const n of nodes) {
    if (presets[n.service_id]) {
      coords[n.service_id] = presets[n.service_id];
    } else {
      coords[n.service_id] = {
        x: 130 + (fallbackIndex % 3) * 230,
        y: 65 + Math.floor(fallbackIndex / 3) * 90,
      };
      fallbackIndex += 1;
    }
  }
  return coords;
}

function isCausalEdge(edge: ServiceEdge, causalPath: string[]): boolean {
  for (let i = 0; i < causalPath.length - 1; i += 1) {
    const a = causalPath[i];
    const b = causalPath[i + 1];
    if ((edge.source === a && edge.target === b) || (edge.source === b && edge.target === a)) {
      return true;
    }
  }
  return false;
}

export function TopologyHealthPanel({
  snapshot,
  activeIncident,
}: TopologyHealthPanelProps) {
  const sortedNodes = [...snapshot.nodes].sort((a, b) => {
    const ia = NODE_ORDER.indexOf(a.service_id);
    const ib = NODE_ORDER.indexOf(b.service_id);
    if (ia !== -1 && ib !== -1) return ia - ib;
    if (ia !== -1) return -1;
    if (ib !== -1) return 1;
    return a.service_id.localeCompare(b.service_id);
  });

  const coords = getSvgCoords(sortedNodes);
  const causalPath = activeIncident?.bundle.causal_path ?? [];
  const rootId = activeIncident?.bundle.root_service_id;
  const symptomId = activeIncident?.bundle.symptom_service_id;

  return (
    <section className="rounded-xl border border-slate-800 bg-[#111827] p-4 shadow-lg shadow-black/25">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Layers className="h-4 w-4 text-emerald-400" />
          <h2 className="text-sm font-semibold text-slate-100">
            Infrastructure &amp; Topology Health (§3.1)
          </h2>
        </div>
        <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-slate-400 tabular-nums">
          <span>snap: {snapshot.snapshot_id}</span>
          <span>captured: {formatUtcTime(snapshot.captured_at)}</span>
          <span className="inline-flex items-center gap-1 rounded border border-amber-500/35 bg-amber-500/10 px-1.5 py-0.5 text-amber-300">
            N-1 Derating α = 0.75
          </span>
        </div>
      </div>

      {/* Directed Dependency Topology Graph */}
      <div className="mb-4 overflow-hidden rounded-lg border border-slate-800/90 bg-[#090D16] p-3">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
          <span className="font-mono uppercase tracking-wider text-slate-400">
            Live Service Dependency Flow
          </span>
          <div className="flex items-center gap-3">
            <span className="inline-flex items-center gap-1">
              <span className="h-2 w-2 rounded-full bg-emerald-400" /> Healthy
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="h-2 w-2 rounded-full bg-amber-400" /> Degraded / HITL
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="h-2 w-2 rounded-full bg-red-400" /> Fault / N-1 Risk
            </span>
            {causalPath.length > 0 && (
              <span className="inline-flex items-center gap-1 font-mono text-amber-300">
                <span className="inline-block h-0.5 w-3 bg-amber-400" /> Causal Path
              </span>
            )}
          </div>
        </div>

        <svg
          viewBox="0 0 740 210"
          className="h-40 w-full select-none sm:h-44"
          role="img"
          aria-label="Service dependency topology graph"
        >
          <defs>
            <marker
              id="arrow-normal"
              viewBox="0 0 10 10"
              refX="9"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#475569" />
            </marker>
            <marker
              id="arrow-causal"
              viewBox="0 0 10 10"
              refX="9"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#F59E0B" />
            </marker>
          </defs>

          {/* Edges */}
          {snapshot.edges.map((edge) => {
            const from = coords[edge.source];
            const to = coords[edge.target];
            if (!from || !to) return null;
            const highlighted = isCausalEdge(edge, causalPath);
            // Offset endpoints to stop cleanly at card borders (width 156, height 68)
            const x1 = from.x + 78;
            const y1 = from.y;
            const x2 = to.x - 80;
            const y2 = to.y;
            return (
              <g key={`${edge.source}->${edge.target}`}>
                <line
                  x1={x1}
                  y1={y1}
                  x2={x2}
                  y2={y2}
                  stroke={highlighted ? "#F59E0B" : "#334155"}
                  strokeWidth={highlighted ? 2.6 : 1.75}
                  strokeDasharray={highlighted ? "6 4" : undefined}
                  markerEnd={highlighted ? "url(#arrow-causal)" : "url(#arrow-normal)"}
                />
              </g>
            );
          })}

          {/* Nodes */}
          {sortedNodes.map((node) => {
            const pt = coords[node.service_id];
            if (!pt) return null;
            const tone = classifyNodeHealth(node);
            const styles = TONE_STYLES[tone];
            const isRoot = rootId === node.service_id;
            const isSymptom = symptomId === node.service_id;
            const poolPct =
              node.max_connections > 0
                ? Math.round((node.active_connections / node.max_connections) * 100)
                : 0;

            return (
              <g key={node.service_id} transform={`translate(${pt.x - 78}, ${pt.y - 34})`}>
                <rect
                  width={156}
                  height={68}
                  rx={8}
                  fill="#111827"
                  stroke={styles.stroke}
                  strokeWidth={isRoot || isSymptom ? 2.2 : 1.4}
                />
                <rect width={156} height={68} rx={8} fill={styles.fill} />
                <circle cx={14} cy={17} r={4} fill={styles.stroke} />
                <text
                  x={24}
                  y={21}
                  fill="#F8FAFC"
                  fontSize={12}
                  fontWeight={600}
                  fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                >
                  {node.service_id}
                </text>
                <text x={14} y={39} fill="#94A3B8" fontSize={10} fontFamily="ui-monospace, monospace">
                  {`rep ${node.healthy_replicas}/${node.replicas} · p99 ${Math.round(
                    node.p99_latency_ms
                  )}ms`}
                </text>
                <text x={14} y={55} fill="#CBD5E1" fontSize={10} fontFamily="ui-monospace, monospace">
                  {node.node_type === "database"
                    ? `pool ${node.active_connections}/${node.max_connections} (${poolPct}%)`
                    : `mem ${Math.round(node.mem_util * 100)}% · err ${(
                        node.error_rate * 100
                      ).toFixed(1)}%`}
                </text>
                {(isRoot || isSymptom) && (
                  <g transform="translate(102, -8)">
                    <rect
                      width={50}
                      height={15}
                      rx={4}
                      fill={isRoot ? "#EF4444" : "#F59E0B"}
                    />
                    <text
                      x={25}
                      y={10.5}
                      textAnchor="middle"
                      fill="#090D16"
                      fontSize={8.5}
                      fontWeight={700}
                      fontFamily="ui-monospace, monospace"
                    >
                      {isRoot ? "ROOT" : "SYMPTOM"}
                    </text>
                  </g>
                )}
              </g>
            );
          })}
        </svg>
      </div>

      {/* 4 Service Cards Grid */}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
        {sortedNodes.map((node) => {
          const tone = classifyNodeHealth(node);
          const styles = TONE_STYLES[tone];
          const poolRatio =
            node.max_connections > 0 ? node.active_connections / node.max_connections : 0;
          const poolPct = Math.min(100, poolRatio * 100);
          const badSha = node.current_git_sha.startsWith("bad");

          return (
            <div
              key={node.service_id}
              className={`rounded-lg border bg-[#090D16] p-3 transition ${styles.border}`}
            >
              {/* Card Header */}
              <div className="mb-2.5 flex items-start justify-between gap-2">
                <div className="flex items-center gap-2">
                  {nodeIcon(node.node_type)}
                  <div>
                    <div className="flex items-center gap-1.5">
                      <span className="font-mono text-xs font-semibold text-slate-100">
                        {node.service_id}
                      </span>
                      <span className={`h-2 w-2 rounded-full ${styles.dot}`} />
                    </div>
                    <span className="text-[10px] uppercase tracking-wider text-slate-400">
                      {node.node_type}
                    </span>
                  </div>
                </div>

                {/* Git SHA Badge */}
                <span
                  title="Running Git SHA / Artifact Tag"
                  className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium ${
                    badSha
                      ? "border-red-500/50 bg-red-500/15 text-red-300"
                      : "border-slate-700 bg-slate-800/80 text-slate-300"
                  }`}
                >
                  <GitBranch className="h-2.5 w-2.5" />
                  {node.current_git_sha}
                </span>
              </div>

              {/* Key Telemetry Row */}
              <div className="mb-2.5 grid grid-cols-3 gap-1.5 rounded-md border border-slate-800/80 bg-[#111827] p-2 text-center">
                <div>
                  <div className="text-[10px] text-slate-400">Replicas</div>
                  <div
                    className={`font-mono text-xs font-semibold tabular-nums ${
                      node.healthy_replicas < node.replicas ? "text-amber-400" : "text-emerald-400"
                    }`}
                  >
                    {node.healthy_replicas}/{node.replicas}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] text-slate-400">p99 Lat</div>
                  <div
                    className={`font-mono text-xs font-semibold tabular-nums ${
                      node.p99_latency_ms > 250 ? "text-red-400" : "text-slate-100"
                    }`}
                  >
                    {node.p99_latency_ms.toFixed(0)}ms
                  </div>
                </div>
                <div>
                  <div className="text-[10px] text-slate-400">5xx Err</div>
                  <div
                    className={`font-mono text-xs font-semibold tabular-nums ${
                      node.error_rate > 0.03 ? "text-red-400" : "text-slate-100"
                    }`}
                  >
                    {formatPct(node.error_rate, 1)}
                  </div>
                </div>
              </div>

              {/* CPU & Memory Gauges */}
              <div className="space-y-2">
                <div>
                  <div className="mb-0.5 flex items-center justify-between text-[11px]">
                    <span className="inline-flex items-center gap-1 text-slate-400">
                      <Cpu className="h-3 w-3" /> CPU
                    </span>
                    <span
                      className={`font-mono tabular-nums ${
                        node.cpu_util > 0.8 ? "text-amber-300" : "text-slate-200"
                      }`}
                    >
                      {formatPct(node.cpu_util, 0)}
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                    <div
                      className={`h-full transition-all duration-300 ${
                        node.cpu_util > 0.85
                          ? "bg-red-500"
                          : node.cpu_util > 0.7
                          ? "bg-amber-400"
                          : "bg-sky-400"
                      }`}
                      style={{ width: `${Math.min(100, node.cpu_util * 100)}%` }}
                    />
                  </div>
                </div>

                <div>
                  <div className="mb-0.5 flex items-center justify-between text-[11px]">
                    <span className="text-slate-400">Memory</span>
                    <span
                      className={`font-mono tabular-nums ${
                        node.mem_util > 0.8 ? "text-red-400 font-semibold" : "text-slate-200"
                      }`}
                    >
                      {formatPct(node.mem_util, 0)}
                    </span>
                  </div>
                  <div className="relative h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                    <div
                      className={`h-full transition-all duration-300 ${
                        node.mem_util > 0.8
                          ? "bg-red-500"
                          : node.mem_util > 0.7
                          ? "bg-amber-400"
                          : "bg-emerald-500"
                      }`}
                      style={{ width: `${Math.min(100, node.mem_util * 100)}%` }}
                    />
                  </div>
                </div>

                {/* Connection Pool Bar with explicit alpha=0.75 Derated N-1 Threshold Marker */}
                <div>
                  <div className="mb-0.5 flex items-center justify-between text-[11px]">
                    <span className="text-slate-400">
                      {node.node_type === "database" ? "DB Pool Saturation" : "Conn Pool"}
                    </span>
                    <span
                      className={`font-mono tabular-nums ${
                        poolRatio >= 0.75
                          ? "font-semibold text-red-400"
                          : poolRatio > 0.65
                          ? "text-amber-300"
                          : "text-slate-300"
                      }`}
                    >
                      {node.active_connections}/{node.max_connections} ({poolPct.toFixed(0)}%)
                    </span>
                  </div>
                  <div
                    className="relative h-2 w-full rounded-full bg-slate-800"
                    title="Vertical tick at 75% shows N-1 α=0.75 derated safety limit"
                  >
                    <div
                      className={`h-full rounded-full transition-all duration-300 ${
                        poolRatio >= 0.75
                          ? "bg-red-500"
                          : poolRatio > 0.65
                          ? "bg-amber-400"
                          : "bg-emerald-500/80"
                      }`}
                      style={{ width: `${poolPct}%` }}
                    />
                    {/* Alpha=0.75 Derated Limit Marker */}
                    <div
                      className="absolute -top-0.5 h-3 w-0.5 bg-amber-300 shadow-[0_0_6px_rgba(251,191,36,0.9)]"
                      style={{ left: "75%" }}
                    />
                  </div>
                  {node.node_type === "database" && (
                    <div className="mt-0.5 flex justify-between font-mono text-[9px] text-slate-500">
                      <span>0%</span>
                      <span className="text-amber-400/90">▲ α=0.75 limit (75)</span>
                      <span>100%</span>
                    </div>
                  )}
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}
