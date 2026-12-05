export type NodeType = "service" | "database" | "cache" | "gateway";

export type FaultDomain =
  | "oom_leak"
  | "bad_deploy_sha"
  | "db_pool_saturation"
  | "traffic_spike"
  | "unknown";

export type ActionType =
  | "restart_service"
  | "scale_replicas"
  | "rollback_sha"
  | "throttle_pool"
  | "shed_noncritical";

export type VerdictStatus =
  | "approved_auto"
  | "awaiting_hitl"
  | "rejected_taint"
  | "rejected_causal"
  | "rejected_n1"
  | "rejected_latched"
  | "rejected_dry_run";

export type DemoScenarioId =
  | "oom_leak"
  | "bad_deploy_sha"
  | "db_pool_saturation"
  | "ai_oops_poison"
  | "traffic_spike"
  | "repeat_oom_latch";

export interface HealthResponse {
  status: string;
  kernel: string;
  version: string;
  environment?: string;
}

export interface ServiceNode {
  service_id: string;
  node_type: NodeType;
  replicas: number;
  healthy_replicas: number;
  cpu_util: number;
  mem_util: number;
  p99_latency_ms: number;
  error_rate: number;
  active_connections: number;
  max_connections: number;
  current_git_sha: string;
}

export interface ServiceEdge {
  source: string;
  target: string;
}

export interface CausalSpan {
  span_id: string;
  parent_span_id?: string | null;
  service_id: string;
  timestamp: string;
  metric_key: string;
  metric_value: number;
  anomaly_zscore: number;
}

export interface TelemetrySnapshot {
  snapshot_id: string;
  captured_at: string;
  nodes: ServiceNode[];
  edges: ServiceEdge[];
  spans: CausalSpan[];
  active_alerts: string[];
}

export interface AnomalyAlert {
  alert_id?: string;
  alert_key?: string;
  dedup_key?: string;
  service_id?: string;
  metric_key?: string;
  metric_value?: number;
  value?: number;
  threshold?: number;
  zscore?: number;
  severity?: string;
  fault_domain?: string;
  suppressed_count?: number;
  message?: string;
  reason?: string;
  description?: string;
}

export interface AnomalyReport {
  anomalies: AnomalyAlert[];
  dedup_keys: string[];
  suppressed_alert_count?: number;
  max_zscore: number;
  suggested_domain: string;
  is_healthy?: boolean;
}

export interface TelemetrySnapshotPayload {
  snapshot: TelemetrySnapshot;
  anomaly_report: AnomalyReport;
}

export interface RemediationIntent {
  target_id: string;
  eop_id: string;
  action_type: ActionType;
  target_git_sha?: string | null;
  replica_delta: number;
  shed_pct: number;
  estimated_load_shift_pct: number;
  pre_signed_rollback_token: string;
}

export interface CausalProofBundle {
  incident_id: string;
  fault_domain: FaultDomain;
  root_service_id: string;
  symptom_service_id: string;
  causal_path: string[];
  cited_span_ids: string[];
  cited_metric_keys: string[];
  summary: string;
  intent: RemediationIntent;
  ai_model: string;
  retry_count: number;
}

export interface EvalScorecard {
  causal_path_valid: boolean;
  citation_grounding_score: number;
  taint_integrity_pass: boolean;
  n1_safety_pass: boolean;
  overall_eval_score: number;
}

export interface N1CapacityResult {
  passed: boolean;
  stale_telemetry: boolean;
  telemetry_age_sec: number;
  alpha_derating: number;
  min_post_action_headroom: number;
  projected_db_pool_ratio: number;
  bottleneck_service?: string | null;
  reason: string;
}

export interface LatchStatus {
  tripped: boolean;
  key: string;
  occurrences_in_window: number;
  max_r: number;
  window_sec: number;
  escalate_defect_pr: boolean;
}

export interface VerificationVerdict {
  verdict_id: string;
  incident_id: string;
  status: VerdictStatus;
  approved_to_execute: boolean;
  requires_hitl: boolean;
  eval_scorecard: EvalScorecard;
  n1_result: N1CapacityResult;
  latch_status: LatchStatus;
  reasons: string[];
  proof_card_3line: string[];
  ledger_entry_hmac: string;
  verified_latency_ms: number;
}

export interface HoldVerification {
  passed: boolean;
  status: string;
  hold_window_sec: number;
  poll_count?: number;
  rollback_triggered: boolean;
  rollback_ok?: boolean;
  rollback_message?: string | null;
  alternative_strategy?: string | null;
  escalate_defect_pr?: boolean;
  failure_reasons?: string[];
  final_metrics?: Record<string, number>;
  downstream_checks?: Record<string, number>;
  summary: string;
}

export interface InvestigatorDiagnostics {
  provider: string;
  model: string;
  scrub_redactions: number;
  attempts: number;
  retries_used: number;
  fallback_used: boolean;
  fallback_reason?: string | null;
  latency_ms: number;
  knowledge_hints_used?: number;
}

export interface MonitorStatus {
  enabled: boolean;
  running: boolean;
  interval_sec: number;
  cooldown_sec: number;
  fast_hold: boolean;
  scans_completed: number;
  autonomous_triggers: number;
  last_scan_at?: string | null;
  last_scan_healthy: boolean;
  last_auto_incident_id?: string | null;
  active_cooldowns: Record<string, number>;
  llm_provider: string;
  llm_model: string;
  last_investigator_diagnostics?: InvestigatorDiagnostics | null;
}

export interface IncidentRecord {
  incident_id: string;
  scenario: string;
  bundle: CausalProofBundle;
  verdict: VerificationVerdict;
  execution_status: string;
  hold_verification?: HoldVerification | null;
  postmortem?: Record<string, unknown> | string | null;
  postmortem_markdown?: string | null;
  dora_report?: Record<string, unknown> | null;
  knowledge_hints?: string[];
  ai_diagnostics?: InvestigatorDiagnostics | null;
  created_at: string;
  snapshot?: TelemetrySnapshot;
}

export interface PoEMLedgerEntry {
  seq: number;
  timestamp: string;
  incident_id: string;
  event_type: string;
  cpb_hash: string;
  verdict_status: string;
  prev_hmac: string;
  entry_hmac: string;
}

export interface LedgerVerifyResult {
  chain_valid: boolean;
  errors: string[];
}

export interface EvalSummary {
  total_evaluated: number;
  causal_valid_rate: number;
  avg_grounding_score: number;
  taint_pass_rate: number;
  n1_pass_rate: number;
  avg_overall_eval: number;
}

export interface SymptomEOP {
  eop_id: string;
  name: string;
  fault_domain: FaultDomain;
  allowed_actions: ActionType[];
  max_blast_radius_pct: number;
  requires_hitl: boolean;
  ci_verified_sha: string;
  rollback_action: ActionType;
}

export interface ExtensionsSummary {
  eops?: string[];
  telemetry_sources?: string[];
  investigators?: string[];
  actuators?: string[];
  eval_hook_count?: string[];
}

export interface ControlPlaneState {
  health: HealthResponse;
  telemetry: TelemetrySnapshotPayload;
  incidents: IncidentRecord[];
  evalSummary: EvalSummary;
  ledger: PoEMLedgerEntry[];
  ledgerVerify: LedgerVerifyResult;
  eops: SymptomEOP[];
  extensions: ExtensionsSummary;
  monitorStatus?: MonitorStatus;
}

export interface MonitorScanResult {
  status: string;
  scanned_at: string;
  anomalies: number;
  dedup_keys: string[];
  incident?: IncidentRecord;
}
