import { Cpu, Database, FlaskConical, GitBranch, Globe, HardDrive, Layers, Server } from "lucide-react";
import { computeTopologyLayout } from "../topologyLayout";
import type {
  IncidentRecord,
  ServiceNode,
  TelemetryHistoryPoint,
  TelemetrySnapshot,
} from "../types";
import {
  classifyNodeHealth,
  formatPct,
  formatUtcTime,
  safeFixed,
  type HealthTone,
} from "../utils";

interface TopologyHealthPanelProps {
  snapshot: TelemetrySnapshot;
  telemetryHistory?: TelemetryHistoryPoint[];
  activeIncident: IncidentRecord | null;
  selectedServiceId?: string | null;
  onSelectService?: (serviceId: string | null) => void;
  onSimulateService?: (serviceId: string) => void;
}

const TIER_ORDER: Record<ServiceNode["node_type"], number> = {
  gateway: 0,
  service: 1,
  cache: 2,
  database: 3,
};

const TONE_STYLES: Record<
  HealthTone,
  { border: string; dot: string; badge: string; stroke: string; fill: string }
> = {
  healthy: {
    border: "border-[#2A3441] hover:border-[#2ECC71]/45",
    dot: "bg-[#2ECC71]",
    badge: "bg-[#2ECC71]/15 text-[#6EE7B7] border-[#2ECC71]/35",
    stroke: "#2ECC71",
    fill: "rgba(46, 204, 113, 0.08)",
  },
  warning: {
    border: "border-[#FF9900]/45",
    dot: "bg-[#FF9900]",
    badge: "bg-[#FF9900]/15 text-[#FFB84D] border-[#FF9900]/40",
    stroke: "#FF9900",
    fill: "rgba(255, 153, 0, 0.10)",
  },
  critical: {
    border: "border-[#D91515]/55",
    dot: "bg-[#D91515]",
    badge: "bg-[#D91515]/15 text-[#FCA5A5] border-[#D91515]/45",
    stroke: "#D91515",
    fill: "rgba(217, 21, 21, 0.12)",
  },
};

function nodeIcon(nodeType: ServiceNode["node_type"]) {
  if (nodeType === "gateway") return <Globe className="h-4 w-4 text-sky-400" aria-hidden="true" />;
  if (nodeType === "database") return <Database className="h-4 w-4 text-amber-400" aria-hidden="true" />;
  if (nodeType === "cache") return <HardDrive className="h-4 w-4 text-emerald-400" aria-hidden="true" />;
  return <Server className="h-4 w-4 text-sky-400" aria-hidden="true" />;
}

function isCausalEdge(source: string, target: string, causalPath: string[]): boolean {
  for (let i = 0; i < causalPath.length - 1; i += 1) {
    const a = causalPath[i];
    const b = causalPath[i + 1];
    if ((source === a && target === b) || (source === b && target === a)) {
      return true;
    }
  }
  return false;
}

function renderSparklinePoints(values: number[], maxVal: number): string {
  if (values.length < 2) return "";
  const w = 112;
  const h = 24;
  const safeMax = maxVal > 0 ? maxVal : 1;
  return values
    .map((val, idx) => {
      const x = (idx / (values.length - 1)) * w;
      const clamped = Math.max(0, Math.min(safeMax, Number.isFinite(val) ? val : 0));
      const y = h - 2 - (clamped / safeMax) * (h - 4);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");
}

export function TopologyHealthPanel({
  snapshot,
  telemetryHistory = [],
  activeIncident,
  selectedServiceId = null,
  onSelectService,
  onSimulateService,
}: TopologyHealthPanelProps) {
  const uniqueNodes: ServiceNode[] = [];
  const seenNodeIds = new Set<string>();
  for (const node of snapshot.nodes ?? []) {
    if (!node?.service_id || seenNodeIds.has(node.service_id)) continue;
    seenNodeIds.add(node.service_id);
    uniqueNodes.push(node);
  }

  const sortedNodes = uniqueNodes.sort((a, b) => {
    const ta = TIER_ORDER[a.node_type] ?? 1;
    const tb = TIER_ORDER[b.node_type] ?? 1;
    if (ta !== tb) return ta - tb;
    return a.service_id.localeCompare(b.service_id);
  });

  const layout = computeTopologyLayout(sortedNodes, snapshot.edges ?? []);
  const causalPath = activeIncident?.bundle.causal_path ?? [];
  const rootId = activeIncident?.bundle.root_service_id;
  const symptomId = activeIncident?.bundle.symptom_service_id;

  const toggleService = (serviceId: string) => {
    if (!onSelectService) return;
    onSelectService(selectedServiceId === serviceId ? null : serviceId);
  };

  return (
    <section className="panel-surface p-4">
      <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
        <div>
          <div className="flex items-center gap-2">
            <Layers className="h-4 w-4 text-[#FF9900]" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-white">
              Service Health &amp; Dependency Map
            </h2>
          </div>
          <p className="mt-0.5 text-xs text-[#94A3B8]">
            Live service status, latency, and connection headroom. Select a service to inspect or test in What-If.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-[#94A3B8] tabular-nums">
          <span title={snapshot.snapshot_id ? `Snapshot ID: ${snapshot.snapshot_id}` : "Waiting for live telemetry"}>
            {snapshot.captured_at ? `Updated ${formatUtcTime(snapshot.captured_at)} UTC` : "Waiting for backend"}
          </span>
          <span
            title="Power-Grid N-1 safety rule: post-fix pool load must stay at or below 75% capacity"
            className="rounded border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 font-sans font-medium text-amber-300"
          >
            Safe Limit &lt;= 75% Pool
          </span>
        </div>
      </div>

      {/* Observed Session Telemetry Trend Strip */}
      {telemetryHistory.length >= 2 && (
        <div className="mb-4 grid grid-cols-2 gap-2.5 lg:grid-cols-4">
          {[
            {
              key: "cpu",
              label: "Avg CPU Trend",
              stroke: "#38BDF8",
              values: telemetryHistory.map((p) => p.avg_cpu_util * 100),
              max: 100,
              display: `${safeFixed(telemetryHistory[telemetryHistory.length - 1].avg_cpu_util * 100, 1)}%`,
            },
            {
              key: "mem",
              label: "Peak Mem Trend",
              stroke: "#2ECC71",
              values: telemetryHistory.map((p) => p.max_mem_util * 100),
              max: 100,
              display: `${safeFixed(telemetryHistory[telemetryHistory.length - 1].max_mem_util * 100, 1)}%`,
            },
            {
              key: "p99",
              label: "Peak p99 Latency",
              stroke: "#FF9900",
              values: telemetryHistory.map((p) => p.max_p99_ms),
              max: Math.max(300, ...telemetryHistory.map((p) => p.max_p99_ms)),
              display: `${safeFixed(telemetryHistory[telemetryHistory.length - 1].max_p99_ms, 0)}ms`,
            },
            {
              key: "pool",
              label: "Peak Pool Load",
              stroke: "#F59E0B",
              values: telemetryHistory.map((p) => p.max_pool_ratio * 100),
              max: 100,
              display: `${safeFixed(telemetryHistory[telemetryHistory.length - 1].max_pool_ratio * 100, 1)}%`,
            },
          ].map((metric) => (
            <div
              key={metric.key}
              title={`Real observed session metrics over ${telemetryHistory.length} snapshots`}
              className="inset-surface flex items-center justify-between gap-2 px-3 py-2"
            >
              <div className="min-w-0">
                <div className="text-[11px] text-[#94A3B8]">{metric.label}</div>
                <div className="font-mono text-xs font-semibold tabular-nums text-white">
                  {metric.display}
                </div>
              </div>
              <svg
                width={112}
                height={24}
                viewBox="0 0 112 24"
                aria-hidden="true"
                className="shrink-0 overflow-visible"
              >
                <polyline
                  fill="none"
                  stroke={metric.stroke}
                  strokeWidth={1.75}
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  points={renderSparklinePoints(metric.values, metric.max)}
                />
              </svg>
            </div>
          ))}
        </div>
      )}

      {/* Directed Dependency Topology Graph */}
      {sortedNodes.length === 0 ? (
        <div className="inset-surface flex flex-col items-center justify-center gap-2 p-8 text-center">
          <Layers className="h-6 w-6 text-[#64748B]" aria-hidden="true" />
          <div className="text-xs font-semibold text-slate-200">
            No live services in topology yet
          </div>
          <p className="max-w-md text-xs text-[#94A3B8]">
            Start the Sentinel-PCC backend (<code className="font-mono text-slate-200">sentinel-pcc up</code>) or push telemetry to{" "}
            <code className="font-mono text-[#7AB8F5]">/api/v1/telemetry/ingest/auto</code> using{" "}
            <code className="font-mono text-[#7AB8F5]">sentinel.yaml</code>.
          </p>
        </div>
      ) : (
        <>
      <div className="inset-surface mb-4 overflow-x-auto overscroll-contain p-3">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
          <span className="font-medium text-slate-300">
            Dependency Graph ({sortedNodes.length} services)
          </span>
          <div className="flex flex-wrap items-center gap-3">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-emerald-400" /> Healthy
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-amber-400" /> Degraded / HITL
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-red-400" /> Fault / N-1 Risk
            </span>
            {causalPath.length > 0 && (
              <span className="inline-flex items-center gap-1.5 font-mono text-amber-300">
                <span className="inline-block h-0.5 w-3 bg-amber-400" /> Causal Path
              </span>
            )}
          </div>
        </div>

        <svg
          viewBox={`0 0 ${layout.width} ${layout.height}`}
          style={{
            minWidth: `${Math.max(620, Math.round(layout.width * 0.85))}px`,
            height: `${Math.min(380, Math.max(196, Math.round(layout.height * 0.9)))}px`,
          }}
          className="w-full select-none"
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

          {layout.edges.map((edgeLayout) => {
            const highlighted = isCausalEdge(edgeLayout.from, edgeLayout.to, causalPath);
            return (
              <g key={`${edgeLayout.from}->${edgeLayout.to}`}>
                <path
                  d={edgeLayout.path}
                  fill="none"
                  stroke={highlighted ? "#F59E0B" : "#334155"}
                  strokeWidth={highlighted ? 2.4 : 1.6}
                  strokeDasharray={highlighted || edgeLayout.isFeedback ? "6 4" : undefined}
                  markerEnd={highlighted ? "url(#arrow-causal)" : "url(#arrow-normal)"}
                />
              </g>
            );
          })}

          {sortedNodes.map((node) => {
            const pt = layout.coords[node.service_id];
            if (!pt) return null;
            const tone = classifyNodeHealth(node);
            const styles = TONE_STYLES[tone];
            const isRoot = rootId === node.service_id;
            const isSymptom = symptomId === node.service_id;
            const isSelected = selectedServiceId === node.service_id;
            const maxConn = Number.isFinite(node.max_connections) ? node.max_connections : 0;
            const activeConn = Number.isFinite(node.active_connections) ? node.active_connections : 0;
            const poolPct = maxConn > 0 ? Math.round((activeConn / maxConn) * 100) : 0;
            const p99Ms = Number.isFinite(node.p99_latency_ms) ? Math.round(node.p99_latency_ms) : 0;
            const memPct = Number.isFinite(node.mem_util) ? Math.round(node.mem_util * 100) : 0;
            const labelId =
              node.service_id.length > 16
                ? `${node.service_id.slice(0, 15)}…`
                : node.service_id;
            const cardX = pt.x - layout.nodeWidth / 2;
            const cardY = pt.y - layout.nodeHeight / 2;

            return (
              <g
                key={node.service_id}
                transform={`translate(${cardX}, ${cardY})`}
                role={onSelectService ? "button" : undefined}
                tabIndex={onSelectService ? 0 : undefined}
                aria-pressed={onSelectService ? isSelected : undefined}
                aria-label={`${node.service_id} (${node.healthy_replicas}/${node.replicas} healthy)`}
                onClick={() => toggleService(node.service_id)}
                onKeyDown={
                  onSelectService
                    ? (e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          toggleService(node.service_id);
                        }
                      }
                    : undefined
                }
                className={
                  onSelectService
                    ? "cursor-pointer focus:outline-none focus-visible:opacity-95"
                    : undefined
                }
              >
                <title>{node.service_id}</title>
                <rect
                  width={layout.nodeWidth}
                  height={layout.nodeHeight}
                  rx={6}
                  fill="#161E2D"
                  stroke={isSelected ? "#539FE5" : styles.stroke}
                  strokeWidth={isSelected || isRoot || isSymptom ? 2.2 : 1.25}
                />
                <rect
                  width={layout.nodeWidth}
                  height={layout.nodeHeight}
                  rx={6}
                  fill={styles.fill}
                />
                <circle cx={14} cy={19} r={4} fill={styles.stroke} />
                <text
                  x={24}
                  y={23}
                  fill="#F8FAFC"
                  fontSize={12}
                  fontWeight={600}
                  fontFamily="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"
                >
                  {labelId}
                </text>
                <text
                  x={14}
                  y={42}
                  fill="#94A3B8"
                  fontSize={10.5}
                  fontFamily="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"
                >
                  {`healthy ${node.healthy_replicas}/${node.replicas} | p99 ${p99Ms}ms`}
                </text>
                <text
                  x={14}
                  y={59}
                  fill="#CBD5E1"
                  fontSize={10.5}
                  fontFamily="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"
                >
                  {node.node_type === "database" || node.node_type === "cache"
                    ? `pool ${activeConn}/${maxConn} (${poolPct}%)`
                    : `mem ${memPct}% | err ${formatPct(node.error_rate, 1)}`}
                </text>
                {(isRoot || isSymptom) && (
                  <g transform={`translate(${layout.nodeWidth - 70}, -8)`}>
                    <rect
                      width={66}
                      height={15}
                      rx={3}
                      fill={isRoot ? "#EF4444" : "#F59E0B"}
                    />
                    <text
                      x={33}
                      y={10.5}
                      textAnchor="middle"
                      fill="#0B0F15"
                      fontSize={8.5}
                      fontWeight={700}
                      fontFamily="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"
                    >
                      {isRoot ? "ROOT CAUSE" : "AFFECTED"}
                    </text>
                  </g>
                )}
              </g>
            );
          })}
        </svg>
        <div className="mt-1 text-right text-[11px] text-[#8D99A8] sm:hidden">
          Swipe horizontally to pan dependency graph
        </div>
      </div>

      {/* Service Node Telemetry Strip (Uniform Card Baselines) */}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
        {sortedNodes.map((node) => {
          const tone = classifyNodeHealth(node);
          const styles = TONE_STYLES[tone];
          const isSelected = selectedServiceId === node.service_id;
          const maxConn = Number.isFinite(node.max_connections) ? node.max_connections : 0;
          const activeConn = Number.isFinite(node.active_connections) ? node.active_connections : 0;
          const poolRatio = maxConn > 0 ? activeConn / maxConn : 0;
          const poolPct = Math.max(0, Math.min(100, poolRatio * 100));
          const cpuPct = Number.isFinite(node.cpu_util)
            ? Math.max(0, Math.min(100, node.cpu_util * 100))
            : 0;
          const memPct = Number.isFinite(node.mem_util)
            ? Math.max(0, Math.min(100, node.mem_util * 100))
            : 0;
          const badSha =
            typeof node.current_git_sha === "string" && node.current_git_sha.startsWith("bad");

          return (
            <div
              key={node.service_id}
              role={onSelectService ? "button" : undefined}
              tabIndex={onSelectService ? 0 : undefined}
              aria-pressed={onSelectService ? isSelected : undefined}
              onClick={() => toggleService(node.service_id)}
              onKeyDown={
                onSelectService
                  ? (e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        toggleService(node.service_id);
                      }
                    }
                  : undefined
              }
              className={`flex flex-col rounded-md border bg-[#0F1B2A] p-3.5 transition-colors duration-150 ${
                onSelectService ? "cursor-pointer" : ""
              } ${isSelected ? "border-[#539FE5] ring-1 ring-[#539FE5]/40" : styles.border}`}
            >
              <div className="mb-2.5 flex items-start justify-between gap-2">
                <div className="flex min-w-0 items-center gap-2">
                  {nodeIcon(node.node_type)}
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5">
                      <span className="truncate font-mono text-xs font-semibold text-slate-100">
                        {node.service_id}
                      </span>
                      <span className={`h-2 w-2 shrink-0 rounded-full ${styles.dot}`} />
                    </div>
                    <span className="text-[11px] uppercase tracking-wide text-slate-400">
                      {node.node_type}
                    </span>
                  </div>
                </div>

                <span
                  title="Running build tag / Git SHA"
                  className={`inline-flex shrink-0 items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[11px] font-medium ${
                    badSha
                      ? "border-red-500/50 bg-red-500/15 text-red-300"
                      : "border-[#2A3441] bg-[#161E2D] text-slate-300"
                  }`}
                >
                  <GitBranch className="h-3 w-3" aria-hidden="true" />
                  {node.current_git_sha}
                </span>
              </div>

              {/* Key Latency / Replica / Error Figures */}
              <div className="mb-3 grid grid-cols-3 gap-2 border-y border-[#2A3441] py-2 text-center">
                <div>
                  <div className="text-[11px] text-slate-400">Healthy</div>
                  <div
                    className={`font-mono text-xs font-semibold tabular-nums ${
                      node.healthy_replicas < node.replicas ? "text-amber-300" : "text-slate-100"
                    }`}
                  >
                    {node.healthy_replicas}/{node.replicas}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">Latency (p99)</div>
                  <div
                    className={`font-mono text-xs font-semibold tabular-nums ${
                      node.p99_latency_ms > 250 ? "text-red-400" : "text-slate-100"
                    }`}
                  >
                    {safeFixed(node.p99_latency_ms, 0, "0")}ms
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">5xx Errors</div>
                  <div
                    className={`font-mono text-xs font-semibold tabular-nums ${
                      node.error_rate > 0.03 ? "text-red-400" : "text-slate-100"
                    }`}
                  >
                    {formatPct(node.error_rate, 1)}
                  </div>
                </div>
              </div>

              {/* CPU, Memory & Connection Pool Bars */}
              <div className="mb-3 space-y-2">
                <div>
                  <div className="mb-1 flex items-center justify-between text-[11px]">
                    <span className="inline-flex items-center gap-1 text-slate-400">
                      <Cpu className="h-3 w-3" aria-hidden="true" /> CPU
                    </span>
                    <span
                      className={`font-mono tabular-nums ${
                        node.cpu_util > 0.8 ? "text-amber-300" : "text-slate-200"
                      }`}
                    >
                      {formatPct(node.cpu_util, 0)}
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#2A3441]">
                    <div
                      className={`h-full transition-[width] duration-200 ${
                        node.cpu_util > 0.85
                          ? "bg-red-500"
                          : node.cpu_util > 0.7
                          ? "bg-amber-400"
                          : "bg-sky-400"
                      }`}
                      style={{ width: `${cpuPct}%` }}
                    />
                  </div>
                </div>

                <div>
                  <div className="mb-1 flex items-center justify-between text-[11px]">
                    <span className="text-slate-400">Memory</span>
                    <span
                      className={`font-mono tabular-nums ${
                        node.mem_util > 0.8 ? "font-semibold text-red-400" : "text-slate-200"
                      }`}
                    >
                      {formatPct(node.mem_util, 0)}
                    </span>
                  </div>
                  <div className="relative h-1.5 w-full overflow-hidden rounded-full bg-[#2A3441]">
                    <div
                      className={`h-full transition-[width] duration-200 ${
                        node.mem_util > 0.8
                          ? "bg-red-500"
                          : node.mem_util > 0.7
                          ? "bg-amber-400"
                          : "bg-emerald-500"
                      }`}
                      style={{ width: `${memPct}%` }}
                    />
                  </div>
                </div>

                <div>
                  <div className="mb-1 flex items-center justify-between text-[11px]">
                    <span className="text-slate-400">
                      {node.node_type === "database" ? "DB Pool" : "Conn Pool"}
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
                      {activeConn}/{maxConn} ({safeFixed(poolPct, 0, "0")}%)
                    </span>
                  </div>
                  <div
                    className="relative h-2 w-full rounded-full bg-[#2A3441]"
                    title="Vertical marker at 75% shows N-1 alpha=0.75 derated safety ceiling"
                  >
                    <div
                      className={`h-full rounded-full transition-[width] duration-200 ${
                        poolRatio >= 0.75
                          ? "bg-red-500"
                          : poolRatio > 0.65
                          ? "bg-amber-400"
                          : "bg-emerald-500/80"
                      }`}
                      style={{ width: `${poolPct}%` }}
                    />
                    <div
                      className="absolute -top-0.5 h-3 w-0.5 bg-amber-300"
                      style={{ left: "75%" }}
                    />
                  </div>
                </div>
              </div>

              {/* Uniform Footer Baseline across all service cards */}
              <div className="mt-auto flex items-center justify-between border-t border-[#2A3441]/70 pt-2.5 text-[11px]">
                <span className="font-mono text-amber-300/90">
                  {node.node_type === "database" ? "75% N-1 safe ceiling" : "75% pool limit"}
                </span>
                {onSimulateService && (
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onSimulateService(node.service_id);
                    }}
                    className="inline-flex min-h-[44px] sm:min-h-[28px] items-center gap-1 rounded px-2 py-1 font-medium text-[#7AB8F5] hover:bg-[#161E2D] hover:text-white"
                  >
                    <FlaskConical className="h-3 w-3" aria-hidden="true" />
                    <span>What-If</span>
                  </button>
                )}
              </div>
            </div>
          );
        })}
      </div>
        </>
      )}
    </section>
  );
}
