import type {
  ControlPlaneState,
  DeveloperDiagnosticsState,
} from "./types";

/**
 * Neutral disconnected initial state for the live Sentinel-PCC console.
 * Contains zero pre-seeded mock incidents, fake topology nodes, or synthetic metrics.
 */
export function createEmptyControlPlaneState(): ControlPlaneState {
  const now = new Date().toISOString();
  return {
    health: {
      status: "disconnected",
      kernel: "Sentinel-PCC Control Plane",
      version: "0.1.0",
      environment: undefined,
      shadow_mode: false,
    },
    telemetry: {
      snapshot: {
        snapshot_id: "awaiting-connection",
        captured_at: now,
        nodes: [],
        edges: [],
        spans: [],
        active_alerts: [],
      },
      anomaly_report: {
        anomalies: [],
        dedup_keys: [],
        suppressed_alert_count: 0,
        max_zscore: 0,
        suggested_domain: "unknown",
        is_healthy: true,
      },
    },
    incidents: [],
    evalSummary: {
      total_evaluated: 0,
      causal_valid_rate: 0,
      avg_grounding_score: 0,
      taint_pass_rate: 0,
      n1_pass_rate: 0,
      avg_overall_eval: 0,
    },
    ledger: [],
    ledgerVerify: {
      chain_valid: true,
      errors: [],
    },
    eops: [],
    extensions: {
      eops: [],
      telemetry_sources: [],
      investigators: [],
      actuators: [],
      eval_hook_count: [],
    },
    monitorStatus: undefined,
    shadowMode: false,
  };
}

export function createEmptyDiagnosticsState(): DeveloperDiagnosticsState {
  return {
    sloStatus: null,
    resilienceStatus: null,
    inventory: [],
  };
}
