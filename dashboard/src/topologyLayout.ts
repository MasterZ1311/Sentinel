import type { ServiceEdge, ServiceNode } from "./types";

export interface LayoutPoint {
  x: number;
  y: number;
}

export interface TopologyEdgeLayout {
  from: string;
  to: string;
  path: string;
  labelX: number;
  labelY: number;
  isFeedback: boolean;
}

export interface TopologyLayout {
  width: number;
  height: number;
  nodeWidth: number;
  nodeHeight: number;
  coords: Record<string, LayoutPoint>;
  edges: TopologyEdgeLayout[];
  layers: number;
}

const NODE_WIDTH = 156;
const NODE_HEIGHT = 78;
const COL_GAP = 84;
const ROW_GAP = 32;
const PAD_X = 36;
const PAD_TOP = 38;
const PAD_BOTTOM = 24;
const MIN_WIDTH = 740;
const MIN_HEIGHT = 210;

const NODE_TYPE_RANK: Record<string, number> = {
  ingress: 0,
  gateway: 0,
  edge: 0,
  service: 1,
  worker: 1,
  cache: 2,
  queue: 2,
  database: 3,
  storage: 3,
};

function getNodeRank(node: ServiceNode): number {
  return NODE_TYPE_RANK[(node.node_type ?? "").toLowerCase()] ?? 1;
}

/**
 * Computes a deterministic layered DAG layout and dynamic SVG viewBox
 * for an arbitrary number of topology nodes and edges.
 */
export function computeTopologyLayout(
  nodes: ServiceNode[],
  edges: ServiceEdge[]
): TopologyLayout {
  const uniqueNodes: ServiceNode[] = [];
  const seenNodeIds = new Set<string>();
  for (const n of nodes) {
    if (!n?.service_id || seenNodeIds.has(n.service_id)) continue;
    seenNodeIds.add(n.service_id);
    uniqueNodes.push(n);
  }

  if (uniqueNodes.length === 0) {
    return {
      width: MIN_WIDTH,
      height: MIN_HEIGHT,
      nodeWidth: NODE_WIDTH,
      nodeHeight: NODE_HEIGHT,
      coords: {},
      edges: [],
      layers: 0,
    };
  }

  const nodeIds = new Set(uniqueNodes.map((n) => n.service_id));
  const nodeIndex = new Map<string, number>(uniqueNodes.map((n, idx) => [n.service_id, idx]));
  const nodeById = new Map<string, ServiceNode>(uniqueNodes.map((n) => [n.service_id, n]));

  const seenEdgeKeys = new Set<string>();
  const validEdges: ServiceEdge[] = [];
  for (const e of edges) {
    if (!e || !nodeIds.has(e.source) || !nodeIds.has(e.target) || e.source === e.target) {
      continue;
    }
    const edgeKey = `${e.source}->${e.target}`;
    if (seenEdgeKeys.has(edgeKey)) continue;
    seenEdgeKeys.add(edgeKey);
    validEdges.push(e);
  }

  // Detect back-edges via DFS so cycles never trap topological layering.
  const outgoing = new Map<string, string[]>();
  const rawIncomingCount = new Map<string, number>();
  for (const n of uniqueNodes) {
    outgoing.set(n.service_id, []);
    rawIncomingCount.set(n.service_id, 0);
  }
  for (const e of validEdges) {
    outgoing.get(e.source)?.push(e.target);
    rawIncomingCount.set(e.target, (rawIncomingCount.get(e.target) ?? 0) + 1);
  }

  const state = new Map<string, 0 | 1 | 2>();
  const backEdgeKeys = new Set<string>();
  const dfsRoots = [...uniqueNodes].sort((a, b) => {
    const inDiff =
      (rawIncomingCount.get(a.service_id) ?? 0) - (rawIncomingCount.get(b.service_id) ?? 0);
    if (inDiff !== 0) return inDiff;
    const rankDiff = getNodeRank(a) - getNodeRank(b);
    if (rankDiff !== 0) return rankDiff;
    return (nodeIndex.get(a.service_id) ?? 0) - (nodeIndex.get(b.service_id) ?? 0);
  });

  const dfs = (u: string): void => {
    state.set(u, 1);
    for (const v of outgoing.get(u) ?? []) {
      const vState = state.get(v) ?? 0;
      if (vState === 1) {
        backEdgeKeys.add(`${u}->${v}`);
      } else if (vState === 0) {
        dfs(v);
      }
    }
    state.set(u, 2);
  };

  for (const root of dfsRoots) {
    if ((state.get(root.service_id) ?? 0) === 0) {
      dfs(root.service_id);
    }
  }

  // Topological longest-path layer assignment on the acyclic subgraph.
  const dagOut = new Map<string, string[]>();
  const dagIn = new Map<string, string[]>();
  const inDeg = new Map<string, number>();
  for (const n of uniqueNodes) {
    dagOut.set(n.service_id, []);
    dagIn.set(n.service_id, []);
    inDeg.set(n.service_id, 0);
  }
  for (const e of validEdges) {
    if (backEdgeKeys.has(`${e.source}->${e.target}`)) continue;
    dagOut.get(e.source)?.push(e.target);
    dagIn.get(e.target)?.push(e.source);
    inDeg.set(e.target, (inDeg.get(e.target) ?? 0) + 1);
  }

  const layerOf = new Map<string, number>();
  const queue: string[] = [];
  for (const root of dfsRoots) {
    if ((inDeg.get(root.service_id) ?? 0) === 0) {
      layerOf.set(root.service_id, 0);
      queue.push(root.service_id);
    }
  }

  let head = 0;
  while (head < queue.length) {
    const u = queue[head++];
    const uLayer = layerOf.get(u) ?? 0;
    for (const v of dagOut.get(u) ?? []) {
      const nextLayer = Math.max(layerOf.get(v) ?? 0, uLayer + 1);
      layerOf.set(v, nextLayer);
      const remaining = (inDeg.get(v) ?? 1) - 1;
      inDeg.set(v, remaining);
      if (remaining === 0) {
        queue.push(v);
      }
    }
  }

  for (const n of uniqueNodes) {
    if (!layerOf.has(n.service_id)) {
      layerOf.set(n.service_id, 0);
    }
  }

  const maxLayer = Math.max(0, ...Array.from(layerOf.values()));
  const layerBuckets: string[][] = Array.from({ length: maxLayer + 1 }, () => []);
  for (const n of uniqueNodes) {
    layerBuckets[layerOf.get(n.service_id) ?? 0].push(n.service_id);
  }

  // Layer 0 sorted by semantic node type and input order; deeper layers by parent barycenter.
  layerBuckets[0].sort((a, b) => {
    const rankDiff = getNodeRank(nodeById.get(a)!) - getNodeRank(nodeById.get(b)!);
    if (rankDiff !== 0) return rankDiff;
    return (nodeIndex.get(a) ?? 0) - (nodeIndex.get(b) ?? 0);
  });

  const orderPos = new Map<string, number>();
  layerBuckets[0].forEach((id, idx) => orderPos.set(id, idx));

  for (let l = 1; l <= maxLayer; l += 1) {
    layerBuckets[l].sort((a, b) => {
      const aParents = dagIn.get(a) ?? [];
      const bParents = dagIn.get(b) ?? [];
      const aBary =
        aParents.length > 0
          ? aParents.reduce((sum, p) => sum + (orderPos.get(p) ?? 0), 0) / aParents.length
          : Number.MAX_SAFE_INTEGER;
      const bBary =
        bParents.length > 0
          ? bParents.reduce((sum, p) => sum + (orderPos.get(p) ?? 0), 0) / bParents.length
          : Number.MAX_SAFE_INTEGER;
      if (aBary !== bBary) return aBary - bBary;
      const rankDiff = getNodeRank(nodeById.get(a)!) - getNodeRank(nodeById.get(b)!);
      if (rankDiff !== 0) return rankDiff;
      return (nodeIndex.get(a) ?? 0) - (nodeIndex.get(b) ?? 0);
    });
    layerBuckets[l].forEach((id, idx) => orderPos.set(id, idx));
  }

  const maxRows = Math.max(1, ...layerBuckets.map((b) => b.length));
  const layerCount = layerBuckets.length;
  const contentWidth = layerCount * NODE_WIDTH + Math.max(0, layerCount - 1) * COL_GAP;
  const contentHeight = maxRows * NODE_HEIGHT + Math.max(0, maxRows - 1) * ROW_GAP;

  const width = Math.max(MIN_WIDTH, contentWidth + PAD_X * 2);
  const height = Math.max(MIN_HEIGHT, contentHeight + PAD_TOP + PAD_BOTTOM);

  const usableWidth = width - PAD_X * 2;
  const usableHeight = height - PAD_TOP - PAD_BOTTOM;

  const coords: Record<string, LayoutPoint> = {};
  for (let l = 0; l < layerCount; l += 1) {
    const bucket = layerBuckets[l];
    const x =
      layerCount === 1
        ? width / 2
        : PAD_X + NODE_WIDTH / 2 + (l / (layerCount - 1)) * (usableWidth - NODE_WIDTH);
    const bucketHeight = bucket.length * NODE_HEIGHT + Math.max(0, bucket.length - 1) * ROW_GAP;
    const startY = PAD_TOP + (usableHeight - bucketHeight) / 2 + NODE_HEIGHT / 2;

    for (let r = 0; r < bucket.length; r += 1) {
      coords[bucket[r]] = {
        x: Math.round(x),
        y: Math.round(startY + r * (NODE_HEIGHT + ROW_GAP)),
      };
    }
  }

  const edgeLayouts: TopologyEdgeLayout[] = validEdges.map((edge, idx) => {
    const fromPos = coords[edge.source];
    const toPos = coords[edge.target];
    const isFeedback = backEdgeKeys.has(`${edge.source}->${edge.target}`) || fromPos.x >= toPos.x;

    if (!isFeedback && fromPos.x < toPos.x) {
      const startX = fromPos.x + NODE_WIDTH / 2;
      const startY = fromPos.y;
      const endX = toPos.x - NODE_WIDTH / 2;
      const endY = toPos.y;
      const midX = (startX + endX) / 2;
      return {
        from: edge.source,
        to: edge.target,
        path: `M ${startX} ${startY} C ${midX} ${startY}, ${midX} ${endY}, ${endX} ${endY}`,
        labelX: Math.round(midX),
        labelY: Math.round((startY + endY) / 2),
        isFeedback: false,
      };
    }

    // Route backward or same-layer edges around boxes so they remain readable.
    const startX = fromPos.x;
    const startY = fromPos.y + NODE_HEIGHT / 2;
    const endX = toPos.x;
    const endY = toPos.y + NODE_HEIGHT / 2;
    const dipY = Math.min(height - 8, Math.max(startY, endY) + 28 + (idx % 3) * 12);
    return {
      from: edge.source,
      to: edge.target,
      path: `M ${startX} ${startY} C ${startX} ${dipY}, ${endX} ${dipY}, ${endX} ${endY}`,
      labelX: Math.round((startX + endX) / 2),
      labelY: Math.round(dipY - 4),
      isFeedback: true,
    };
  });

  return {
    width,
    height,
    nodeWidth: NODE_WIDTH,
    nodeHeight: NODE_HEIGHT,
    coords,
    edges: edgeLayouts,
    layers: layerCount,
  };
}
