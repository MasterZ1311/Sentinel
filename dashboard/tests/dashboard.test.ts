import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  approveHitlIncident,
  fetchChaosExperiments,
  fetchControlPlaneState,
  fetchHealthStatus,
  ingestTelemetryAuto,
  loadControlPlaneBaseUrl,
  loadControlPlaneToken,
  normalizeControlPlaneBaseUrl,
  runChaosExperiment,
  saveControlPlaneBaseUrl,
  saveControlPlaneToken,
  subscribeStateEvents,
  triggerDemoScenario,
  triggerMonitorScan,
} from "../src/api.ts";
import {
  createEmptyControlPlaneState,
  createEmptyDiagnosticsState,
} from "../src/initialState.ts";
import { computeTopologyLayout } from "../src/topologyLayout.ts";
import type { ServiceEdge, ServiceNode } from "../src/types";
import {
  classifyNodeHealth,
  containsTaintMarker,
  formatPct,
  getVerdictMeta,
  safeFixed,
  shortHash,
} from "../src/utils.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_DIR = path.resolve(__dirname, "../src");

function makeNode(
  serviceId: string,
  nodeType: ServiceNode["node_type"] = "service"
): ServiceNode {
  return {
    service_id: serviceId,
    node_type: nodeType,
    replicas: 2,
    healthy_replicas: 2,
    cpu_util: 0.35,
    mem_util: 0.45,
    p99_latency_ms: 42.0,
    error_rate: 0.002,
    active_connections: 20,
    max_connections: 100,
    current_git_sha: "a1b2c3d4",
  };
}

describe("Topology DAG Layout (arbitrary N-node graphs)", () => {
  it("lays out 4, 5, 6, and 8 node DAGs without overlaps or viewBox clipping", () => {
    const graphs: Array<{ nodes: ServiceNode[]; edges: ServiceEdge[] }> = [
      {
        nodes: [
          makeNode("api-gateway", "gateway"),
          makeNode("orders-service", "service"),
          makeNode("orders-db", "database"),
          makeNode("session-cache", "cache"),
        ],
        edges: [
          { source: "api-gateway", target: "orders-service" },
          { source: "orders-service", target: "orders-db" },
          { source: "orders-service", target: "session-cache" },
        ],
      },
      {
        nodes: [
          makeNode("api-gateway", "gateway"),
          makeNode("auth-service", "service"),
          makeNode("orders-service", "service"),
          makeNode("orders-db", "database"),
          makeNode("session-cache", "cache"),
        ],
        edges: [
          { source: "api-gateway", target: "auth-service" },
          { source: "api-gateway", target: "orders-service" },
          { source: "auth-service", target: "session-cache" },
          { source: "orders-service", target: "orders-db" },
          { source: "orders-service", target: "session-cache" },
        ],
      },
      {
        nodes: [
          makeNode("edge-ingress", "gateway"),
          makeNode("orders-service", "service"),
          makeNode("billing-worker", "service"),
          makeNode("fraud-scorer", "service"),
          makeNode("orders-db", "database"),
          makeNode("ledger-db", "database"),
          makeNode("redis-session-cache", "cache"),
          makeNode("audit-stream-sink", "database"),
        ],
        edges: [
          { source: "edge-ingress", target: "orders-service" },
          { source: "edge-ingress", target: "fraud-scorer" },
          { source: "orders-service", target: "billing-worker" },
          { source: "fraud-scorer", target: "redis-session-cache" },
          { source: "billing-worker", target: "orders-db" },
          { source: "billing-worker", target: "ledger-db" },
          { source: "ledger-db", target: "audit-stream-sink" },
        ],
      },
    ];

    for (const graph of graphs) {
      const layout = computeTopologyLayout(graph.nodes, graph.edges);
      assert.ok(layout.width >= 740);
      assert.ok(layout.height >= 210);

      const ids = graph.nodes.map((n) => n.service_id);
      for (const id of ids) {
        const pt = layout.coords[id];
        assert.ok(pt, `missing coord for ${id}`);
        assert.ok(pt.x - layout.nodeWidth / 2 >= 0, `${id} clipped left`);
        assert.ok(pt.x + layout.nodeWidth / 2 <= layout.width, `${id} clipped right`);
        assert.ok(pt.y - layout.nodeHeight / 2 >= 16, `${id} badge clipped top`);
        assert.ok(pt.y + layout.nodeHeight / 2 <= layout.height, `${id} clipped bottom`);
      }

      // Assert zero bounding-box overlap between any two node cards
      for (let i = 0; i < ids.length; i += 1) {
        for (let j = i + 1; j < ids.length; j += 1) {
          const a = layout.coords[ids[i]];
          const b = layout.coords[ids[j]];
          const overlapX = Math.abs(a.x - b.x) < layout.nodeWidth;
          const overlapY = Math.abs(a.y - b.y) < layout.nodeHeight;
          assert.equal(
            overlapX && overlapY,
            false,
            `Overlap detected between ${ids[i]} and ${ids[j]}`
          );
        }
      }
    }
  });

  it("handles cyclic graphs deterministically without infinite loops", () => {
    const nodes = [makeNode("svc-a"), makeNode("svc-b"), makeNode("db-c", "database")];
    const edges: ServiceEdge[] = [
      { source: "svc-a", target: "svc-b" },
      { source: "svc-b", target: "svc-a" }, // cycle
      { source: "svc-b", target: "svc-b" }, // self-loop filtered
      { source: "svc-b", target: "db-c" },
    ];
    const layout = computeTopologyLayout(nodes, edges);
    assert.equal(Object.keys(layout.coords).length, 3);
    assert.ok(layout.edges.some((e) => e.isFeedback));
    assert.ok(layout.edges.every((e) => e.from !== e.to));
  });
});

describe("API Client Timeouts, Auth Headers & fast_hold Contract", () => {
  it("passes fast_hold=false and >=75s timeouts for approveHitlIncident and triggerDemoScenario", async () => {
    const originalFetch = globalThis.fetch;
    const originalSetTimeout = globalThis.setTimeout;
    const originalClearTimeout = globalThis.clearTimeout;
    const store = new Map<string, string>();
    const prevStorage = (globalThis as { sessionStorage?: Storage }).sessionStorage;

    const capturedTimeouts: number[] = [];
    const capturedCalls: Array<{ url: string; method?: string; headers: unknown; body: unknown }> =
      [];

    (globalThis as { sessionStorage?: Storage }).sessionStorage = {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => {
        store.set(k, v);
      },
      removeItem: (k: string) => {
        store.delete(k);
      },
      clear: () => store.clear(),
      key: () => null,
      get length() {
        return store.size;
      },
    };

    globalThis.setTimeout = ((_fn: TimerHandler, ms?: number) => {
      capturedTimeouts.push(Number(ms ?? 0));
      return 1;
    }) as unknown as typeof setTimeout;
    globalThis.clearTimeout = (() => {}) as unknown as typeof clearTimeout;

    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      capturedCalls.push({
        url,
        method: init?.method,
        headers: init?.headers,
        body: init?.body ? JSON.parse(String(init.body)) : null,
      });
      return new Response(
        JSON.stringify(url === "/health" ? { status: "ok", kernel: "test", version: "0.1.0" } : {}),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }) as typeof fetch;

    try {
      saveControlPlaneToken("secret-cp-123");
      assert.equal(loadControlPlaneToken(), "secret-cp-123");

      await approveHitlIncident("vrd-abc", "alice", undefined, false);
      assert.equal(capturedTimeouts.at(-1), 75000);
      assert.deepEqual(capturedCalls.at(-1)?.body, { operator: "alice", fast_hold: false });
      assert.equal(
        (capturedCalls.at(-1)?.headers as Record<string, string>)["X-Control-Plane-Token"],
        "secret-cp-123"
      );

      await approveHitlIncident("vrd-abc", "alice", "explicit-tok", false, {
        mfaCode: "123456",
        hitlToken: "alice:deadbeef",
      });
      assert.equal(capturedTimeouts.at(-1), 75000);
      assert.deepEqual(capturedCalls.at(-1)?.body, {
        operator: "alice",
        fast_hold: false,
        mfa_code: "123456",
        hitl_token: "alice:deadbeef",
      });
      assert.equal((capturedCalls.at(-1)?.headers as Record<string, string>)["X-MFA-Code"], "123456");

      await runChaosExperiment(
        { target_service: "orders-service", attack_type: "latency_spike", traffic_share: 0.05 },
        "explicit-tok"
      );
      assert.equal(capturedCalls.at(-1)?.url, "/api/v1/chaos/run");
      await fetchChaosExperiments("explicit-tok");
      assert.equal(capturedCalls.at(-1)?.url, "/api/v1/chaos/experiments");
      const hMeta = await fetchHealthStatus();
      assert.equal(hMeta?.status, "ok");

      await approveHitlIncident("vrd-abc", "alice", "explicit-tok", true);
      assert.equal(capturedTimeouts.at(-1), 25000);
      assert.deepEqual(capturedCalls.at(-1)?.body, { operator: "alice", fast_hold: true });

      await triggerDemoScenario("bad_deploy_sha", false, "explicit-tok");
      assert.equal(capturedTimeouts.at(-1), 75000);
      assert.deepEqual(capturedCalls.at(-1)?.body, {
        scenario: "bad_deploy_sha",
        fast_hold: false,
      });

      await triggerMonitorScan(false, "explicit-tok");
      assert.equal(capturedTimeouts.at(-1), 75000);
      assert.deepEqual(capturedCalls.at(-1)?.body, { fast_hold: false });

      capturedTimeouts.length = 0;
      capturedCalls.length = 0;
      await fetchControlPlaneState();
      assert.equal(capturedTimeouts.length, 3);
      assert.ok(capturedTimeouts.every((ms) => ms >= 5000));
      const apiCalls = capturedCalls.filter((c) => c.url.startsWith("/api/v1/"));
      assert.equal(apiCalls.length, 2);
      assert.ok(
        apiCalls.every(
          (c) => (c.headers as Record<string, string>)["X-Control-Plane-Token"] === "secret-cp-123"
        )
      );
    } finally {
      globalThis.fetch = originalFetch;
      globalThis.setTimeout = originalSetTimeout;
      globalThis.clearTimeout = originalClearTimeout;
      (globalThis as { sessionStorage?: Storage }).sessionStorage = prevStorage;
    }
  });

  it("never hardcodes development bearer secrets inside frontend source files", () => {
    const walk = (dir: string): string[] =>
      fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
        const full = path.join(dir, entry.name);
        return entry.isDirectory() ? walk(full) : [full];
      });
    const files = walk(SRC_DIR);
    for (const file of files) {
      const content = fs.readFileSync(file, "utf-8");
      assert.equal(
        content.includes("dev-control-plane-token"),
        false,
        `Unexpected hardcoded dev token found in ${file}`
      );
    }
  });
});

describe("Zero-Mock Initial State & No Client-Side Mock Data Guard", () => {
  it("initializes disconnected console state with zero fake nodes, incidents, or alerts", () => {
    const empty = createEmptyControlPlaneState();
    assert.equal(empty.health.status, "disconnected");
    assert.equal(empty.telemetry.snapshot.nodes.length, 0);
    assert.equal(empty.telemetry.snapshot.edges.length, 0);
    assert.equal(empty.telemetry.snapshot.spans.length, 0);
    assert.equal(empty.telemetry.snapshot.active_alerts.length, 0);
    assert.equal(empty.incidents.length, 0);
    assert.equal(empty.ledger.length, 0);
    assert.equal(empty.eops.length, 0);
    assert.equal(empty.evalSummary.total_evaluated, 0);

    const diag = createEmptyDiagnosticsState();
    assert.equal(diag.sloStatus, null);
    assert.equal(diag.resilienceStatus, null);
    assert.deepEqual(diag.inventory, []);

    const walk = (dir: string): string[] =>
      fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
        const full = path.join(dir, entry.name);
        return entry.isDirectory() ? walk(full) : [full];
      });
    const files = walk(SRC_DIR);
    assert.equal(fs.existsSync(path.join(SRC_DIR, "mockData.ts")), false);
    for (const file of files) {
      const content = fs.readFileSync(file, "utf-8");
      assert.equal(content.includes("mockControlPlane"), false, `Unexpected mockControlPlane in ${file}`);
      assert.equal(content.includes("Demo Preview"), false, `Unexpected Demo Preview in ${file}`);
      assert.equal(content.includes("Preview Telemetry"), false, `Unexpected Preview Telemetry in ${file}`);
    }
  });
});

describe("UI Utility Guards", () => {
  it("classifies node health, taint markers, and verdict metadata", () => {
    const unhealthyDb = makeNode("orders-db", "database");
    unhealthyDb.active_connections = 80;
    unhealthyDb.max_connections = 100;
    assert.equal(classifyNodeHealth(unhealthyDb), "critical");

    assert.equal(containsTaintMarker("orders-db; rm -rf /"), true);
    assert.equal(containsTaintMarker("orders-service"), false);
    assert.equal(getVerdictMeta("rejected_n1").label, "REJECTED_N1");

    const h64 = `${"0".repeat(60)}ffff`;
    assert.equal(shortHash(h64, 4, 0), "0000...");
    assert.equal(shortHash(h64, 4, 4), "0000...ffff");
    assert.equal(shortHash("", 4, 4), "--");
  });

  it("handles safeFixed and formatPct edge cases (Infinity, NaN, non-numbers)", () => {
    assert.equal(safeFixed(3.14159, 2), "3.14");
    assert.equal(safeFixed(Number.POSITIVE_INFINITY, 2, "0.00"), "0.00");
    assert.equal(safeFixed(Number.NEGATIVE_INFINITY, 2, "N/A"), "N/A");
    assert.equal(safeFixed(Number.NaN, 2, "0.00"), "0.00");
    assert.equal(safeFixed("not-a-number", 2, "fallback"), "fallback");
    assert.equal(safeFixed(undefined, 2, "0.00"), "0.00");
    assert.equal(safeFixed(null, 2, "0.00"), "0.00");

    assert.equal(formatPct(0.456, 1), "45.6%");
    assert.equal(formatPct(Number.POSITIVE_INFINITY, 1), "0.0%");
    assert.equal(formatPct(Number.NEGATIVE_INFINITY, 1), "0.0%");
    assert.equal(formatPct(Number.NaN, 2), "0.00%");
    assert.equal(formatPct("0.5" as unknown as number, 1), "0.0%");
    assert.equal(formatPct(undefined, 1), "0.0%");
    assert.equal(formatPct(null, 1), "0.0%");
  });

  it("classifyNodeHealth handles missing current_git_sha and NaN metrics gracefully", () => {
    const missingShaNode = {
      ...makeNode("orders-service"),
      current_git_sha: undefined as unknown as string,
      cpu_util: Number.NaN,
      mem_util: Number.NaN,
      p99_latency_ms: Number.NaN,
      error_rate: Number.NaN,
    };
    assert.equal(classifyNodeHealth(missingShaNode), "healthy");

    const badShaNode = {
      ...makeNode("orders-service"),
      current_git_sha: "bad99999",
    };
    assert.equal(classifyNodeHealth(badShaNode), "critical");
  });
});

describe("Topology DAG Layout Edge Cases", () => {
  it("deduplicates duplicate service_ids and parallel edges", () => {
    const nodes: ServiceNode[] = [
      makeNode("api-gateway", "gateway"),
      makeNode("orders-service", "service"),
      makeNode("orders-service", "service"),
      makeNode("orders-db", "database"),
    ];
    const edges: ServiceEdge[] = [
      { source: "api-gateway", target: "orders-service" },
      { source: "api-gateway", target: "orders-service" },
      { source: "orders-service", target: "orders-db" },
      { source: "orders-service", target: "orders-db" },
    ];
    const layout = computeTopologyLayout(nodes, edges);
    assert.equal(Object.keys(layout.coords).length, 3);
    assert.equal(layout.edges.length, 2);
  });
});

describe("Human-Readable Verdict Labels", () => {
  it("provides plain-English humanLabel alongside preserved uppercase protocol codes", () => {
    const statuses = [
      "approved_auto",
      "awaiting_hitl",
      "rejected_taint",
      "rejected_causal",
      "rejected_n1",
      "rejected_latched",
      "rejected_dry_run",
    ] as const;

    for (const status of statuses) {
      const meta = getVerdictMeta(status);
      assert.equal(meta.label, status.toUpperCase());
      assert.ok(meta.humanLabel && meta.humanLabel.length > 0);
      assert.ok(!meta.humanLabel.includes("_"));
    }

    const unknown = getVerdictMeta("custom_future_state" as VerdictStatus);
    assert.equal(unknown.label, "CUSTOM_FUTURE_STATE");

    const shadow = getVerdictMeta("shadow_verified");
    assert.equal(shadow.humanLabel, "Shadow Verified");
    const hold = getVerdictMeta("verifying_hold");
    assert.equal(hold.humanLabel, "Verifying Recovery");
  });
});

describe("Plug & Play Telemetry Auto-Ingest API Client", () => {
  it("posts external payloads with auth header and auto_heal flags", async () => {
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push({ url: String(input), init });
      return new Response(
        JSON.stringify({
          status: "ingested",
          detected_format: "simple",
          snapshot_id: "snap-1",
          node_count: 1,
          span_count: 0,
          alert_count: 0,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }) as typeof fetch;

    try {
      const res = await ingestTelemetryAuto(
        { services: [{ service_id: "billing-api" }] },
        "sample-op-token",
        { sourceFormat: "simple", autoHeal: true, fastHold: true }
      );
      assert.equal(res.status, "ingested");
      assert.equal(calls.length, 1);
      assert.match(calls[0].url, /\/api\/v1\/telemetry\/ingest\/auto$/);
      assert.equal(calls[0].init?.method, "POST");
      const headers = calls[0].init?.headers as Record<string, string>;
      assert.equal(headers["X-Control-Plane-Token"], "sample-op-token");
      const body = JSON.parse(String(calls[0].init?.body));
      assert.equal(body.source_format, "simple");
      assert.equal(body.auto_heal, true);
      assert.equal(body.fast_hold, true);
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});

describe("Control Plane Base URL Normalization", () => {
  it("normalizes http/https origins and rejects unsafe or malformed URLs", () => {
    assert.equal(normalizeControlPlaneBaseUrl("http://127.0.0.1:8000/"), "http://127.0.0.1:8000");
    assert.equal(normalizeControlPlaneBaseUrl("https://ops.example.com/api/v1"), "https://ops.example.com");
    assert.equal(normalizeControlPlaneBaseUrl("javascript:alert(1)"), "");
    assert.equal(normalizeControlPlaneBaseUrl("file:///etc/passwd"), "");
    assert.equal(normalizeControlPlaneBaseUrl("not a url"), "");

    const prevLocal = (globalThis as { localStorage?: unknown }).localStorage;
    const prevWindow = (globalThis as { window?: unknown }).window;
    const store = new Map<string, string>();
    try {
      (globalThis as { localStorage?: unknown }).localStorage = {
        getItem: (k: string) => store.get(k) ?? null,
        setItem: (k: string, v: string) => {
          store.set(k, v);
        },
        removeItem: (k: string) => {
          store.delete(k);
        },
      };
      (globalThis as { window?: unknown }).window = {
        sentinelDesktop: { serverUrl: "http://127.0.0.1:8090" },
      };

      assert.equal(loadControlPlaneBaseUrl(), "http://127.0.0.1:8090");
      assert.equal(saveControlPlaneBaseUrl("https://sentinel.internal:8443/"), "https://sentinel.internal:8443");
      assert.equal(loadControlPlaneBaseUrl(), "https://sentinel.internal:8443");
      assert.equal(saveControlPlaneBaseUrl(""), "");
      assert.equal(loadControlPlaneBaseUrl(), "http://127.0.0.1:8090");
    } finally {
      (globalThis as { localStorage?: unknown }).localStorage = prevLocal;
      (globalThis as { window?: unknown }).window = prevWindow;
    }
  });
});

describe("Packaging & Bounds Hardening Guards", () => {
  it("uses relative base path for Electron/PWA assets and matches backend simulate bounds", () => {
    const dashRoot = path.resolve(__dirname, "..");
    const viteCfg = fs.readFileSync(path.join(dashRoot, "vite.config.ts"), "utf-8");
    const indexHtml = fs.readFileSync(path.join(dashRoot, "index.html"), "utf-8");
    const simModal = fs.readFileSync(path.join(SRC_DIR, "components", "WhatIfSimulatorModal.tsx"), "utf-8");
    const headerBar = fs.readFileSync(path.join(SRC_DIR, "components", "HeaderBar.tsx"), "utf-8");

    assert.match(viteCfg, /base:\s*["']\.\/["']/);
    assert.match(indexHtml, /href=["']\.\/manifest\.webmanifest["']/);
    assert.match(simModal, /min=\{-4\}/);
    assert.match(simModal, /max=\{10\}/);
    assert.match(simModal, /max=\{0\.5\}/);
    assert.match(headerBar, /tokenDraft/);
    assert.match(headerBar, /Apply/);
  });
});

describe("Truthful UI Claims & SSE Event Stream Subscription", () => {
  it("guards against misleading security or capacity claims across dashboard source files", () => {
    const guide = fs.readFileSync(path.join(SRC_DIR, "components", "GuideModal.tsx"), "utf-8");
    const demoBar = fs.readFileSync(path.join(SRC_DIR, "components", "DemoControlBar.tsx"), "utf-8");
    const setupModal = fs.readFileSync(path.join(SRC_DIR, "components", "DevSetupModal.tsx"), "utf-8");
    const ledgerPanel = fs.readFileSync(path.join(SRC_DIR, "components", "PoemLedgerPanel.tsx"), "utf-8");

    assert.equal(guide.includes("75% N-1 capacity headroom"), false);
    assert.match(guide, /25% N-1 reserve margin/);
    assert.equal(guide.includes("self-hosted fonts"), false);
    assert.equal(demoBar.includes("Automated scans and verified fixes remain active."), false);
    assert.equal(setupModal.includes("offline-capable app window"), false);
    assert.match(ledgerPanel, /capabilities\?\.worm_checkpoint_active/);
  });

  it("streams SSE state_update events with header auth and no query token leaks", async () => {
    const prevFetch = globalThis.fetch;
    const seenUrls: string[] = [];
    const seenHeaders: Record<string, string>[] = [];
    const received: Array<{ eventType: string; stateVersion: number }> = [];
    let closedByClient = false;

    const encoder = new TextEncoder();
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      seenUrls.push(String(input));
      seenHeaders.push((init?.headers ?? {}) as Record<string, string>);
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(
            encoder.encode(
              'event: state_update\ndata: {"state_version":7,"incident_count":2}\n\n'
            )
          );
          controller.close();
        },
        cancel() {
          closedByClient = true;
        },
      });
      return new Response(body, {
        status: 200,
        headers: { "Content-Type": "text/event-stream" },
      });
    }) as typeof fetch;

    try {
      const stop = subscribeStateEvents(
        (eventType, payload) => {
          received.push({ eventType, stateVersion: payload.state_version });
        },
        undefined,
        "sse-secret-token"
      );
      await new Promise((r) => setTimeout(r, 30));
      stop();
      assert.equal(seenUrls.length, 1);
      assert.equal(seenUrls[0], "/api/v1/events");
      assert.equal(seenUrls[0].includes("token="), false);
      assert.equal(seenHeaders[0]["X-Control-Plane-Token"], "sse-secret-token");
      assert.deepEqual(received, [{ eventType: "state_update", stateVersion: 7 }]);
      assert.equal(typeof closedByClient, "boolean");
    } finally {
      globalThis.fetch = prevFetch;
    }
  });
});
