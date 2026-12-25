import type {
  ChaosExperimentResult,
  ChaosExperimentSpec,
  ControlPlaneState,
  DemoScenarioId,
  DeveloperDiagnosticsState,
  EvalSummary,
  ExtensionsSummary,
  ForensicEvidencePack,
  HealthResponse,
  HostSystemAudit,
  IncidentRecord,
  LedgerVerifyResult,
  MonitorScanResult,
  MonitorStatus,
  PoEMLedgerEntry,
  ResilienceStatus,
  RuntimeCapabilities,
  SignedInventoryEntry,
  SimulateRequest,
  SimulationResult,
  SLOStatusSummary,
  SymptomEOP,
  TelemetryHistoryPoint,
  TelemetrySnapshot,
  TelemetrySnapshotPayload,
} from "./types";

const TOKEN_STORAGE_KEY = "sentinel_cp_token";
const BASE_URL_STORAGE_KEY = "sentinel_cp_base_url";

function getSessionStorage(): Storage | undefined {
  return (globalThis as { sessionStorage?: Storage }).sessionStorage;
}

function getLocalStorage(): Storage | undefined {
  return (globalThis as { localStorage?: Storage }).localStorage;
}

export function normalizeControlPlaneBaseUrl(raw: string): string {
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (!trimmed) return "";
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return "";
    }
    return parsed.origin;
  } catch {
    return "";
  }
}

export function loadControlPlaneBaseUrl(): string {
  try {
    const desktopUrl = (globalThis as { window?: { sentinelDesktop?: { serverUrl?: string } } })
      .window?.sentinelDesktop?.serverUrl;
    const stored = getLocalStorage()?.getItem(BASE_URL_STORAGE_KEY) || "";
    return normalizeControlPlaneBaseUrl(stored || desktopUrl || "");
  } catch {
    return "";
  }
}

export function saveControlPlaneBaseUrl(url: string): string {
  const normalized = normalizeControlPlaneBaseUrl(url);
  try {
    const storage = getLocalStorage();
    if (storage) {
      if (normalized) {
        storage.setItem(BASE_URL_STORAGE_KEY, normalized);
      } else {
        storage.removeItem(BASE_URL_STORAGE_KEY);
      }
    }
  } catch {
    // Ignore storage unavailability
  }
  return normalized;
}

function resolveApiUrl(path: string, baseUrlOverride?: string): string {
  const base =
    baseUrlOverride !== undefined
      ? normalizeControlPlaneBaseUrl(baseUrlOverride)
      : loadControlPlaneBaseUrl();
  return base ? `${base}${path}` : path;
}

export function loadControlPlaneToken(): string {
  try {
    return getSessionStorage()?.getItem(TOKEN_STORAGE_KEY) || "";
  } catch {
    return "";
  }
}

export function saveControlPlaneToken(token: string): void {
  try {
    const storage = getSessionStorage();
    if (!storage) return;
    if (token) {
      storage.setItem(TOKEN_STORAGE_KEY, token);
    } else {
      storage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage unavailability
  }
}

function buildAuthHeaders(controlPlaneToken?: string): Record<string, string> {
  const token = (controlPlaneToken ?? loadControlPlaneToken()).trim();
  return token ? { "X-Control-Plane-Token": token } : {};
}

async function fetchJson<T>(
  url: string,
  options: RequestInit = {},
  timeoutMs = 5000
): Promise<T> {
  const controller = new AbortController();
  const timer = globalThis.setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, {
      ...options,
      headers: {
        Accept: "application/json",
        ...(options.body ? { "Content-Type": "application/json" } : {}),
        ...(options.headers || {}),
      },
      signal: controller.signal,
    });
    if (!response.ok) {
      let detail = `HTTP ${response.status}`;
      try {
        const body = (await response.json()) as {
          detail?: string | Array<{ msg?: string; loc?: unknown[] }>;
          message?: string;
        };
        let raw: string | undefined;
        if (Array.isArray(body.detail)) {
          raw = body.detail
            .map((item) => item?.msg || JSON.stringify(item))
            .filter(Boolean)
            .join("; ");
        } else if (typeof body.detail === "string") {
          raw = body.detail;
        } else if (typeof body.message === "string") {
          raw = body.message;
        }
        if (raw) {
          detail =
            response.status === 401 || response.status === 403 || response.status === 429
              ? `HTTP ${response.status}: ${raw}`
              : raw;
        }
      } catch {
        // Ignore parse failures on non-JSON error payloads
      }
      throw new Error(detail);
    }
    return (await response.json()) as T;
  } finally {
    globalThis.clearTimeout(timer);
  }
}

const EMPTY_EXTENSIONS: ExtensionsSummary = {
  eops: [],
  telemetry_sources: [],
  investigators: [],
  actuators: [],
  eval_hook_count: [],
};

export async function fetchControlPlaneState(
  controlPlaneToken?: string
): Promise<ControlPlaneState> {
  const authHeaders = buildAuthHeaders(controlPlaneToken);
  const [health, statePayload, extensions] = await Promise.all([
    fetchJson<HealthResponse>(resolveApiUrl("/health"), {}, 5000),
    fetchJson<{
      snapshot: TelemetrySnapshotPayload;
      telemetry_history?: TelemetryHistoryPoint[];
      incidents: IncidentRecord[];
      eval_summary: EvalSummary;
      ledger: PoEMLedgerEntry[];
      ledger_verify: LedgerVerifyResult;
      eops: SymptomEOP[];
      monitor_status?: MonitorStatus;
      shadow_mode?: boolean;
      capabilities?: RuntimeCapabilities;
    }>(resolveApiUrl("/api/v1/state"), { headers: authHeaders }, 6000),
    fetchJson<ExtensionsSummary>(resolveApiUrl("/api/v1/extensions"), { headers: authHeaders }, 5000).catch(
      () => EMPTY_EXTENSIONS
    ),
  ]);

  return {
    health,
    telemetry: statePayload.snapshot,
    telemetryHistory: statePayload.telemetry_history ?? [],
    incidents: statePayload.incidents,
    evalSummary: statePayload.eval_summary,
    ledger: statePayload.ledger,
    ledgerVerify: statePayload.ledger_verify,
    eops: statePayload.eops,
    extensions,
    monitorStatus: statePayload.monitor_status,
    shadowMode: Boolean(statePayload.shadow_mode ?? health.shadow_mode),
    capabilities: statePayload.capabilities ?? health.capabilities,
  };
}

export interface StreamStateEvent {
  state_version: number;
  incident_count: number;
  capabilities?: RuntimeCapabilities;
}

export function subscribeStateEvents(
  onEvent: (eventType: string, payload: StreamStateEvent) => void,
  onStatusChange?: (connected: boolean) => void,
  controlPlaneToken?: string
): () => void {
  const controller = new AbortController();
  let stopped = false;

  const run = async () => {
    try {
      const response = await fetch(resolveApiUrl("/api/v1/events"), {
        method: "GET",
        headers: {
          Accept: "text/event-stream",
          ...buildAuthHeaders(controlPlaneToken),
        },
        signal: controller.signal,
      });
      if (!response.ok || !response.body) {
        onStatusChange?.(false);
        return;
      }
      onStatusChange?.(true);
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let currentEvent = "message";
      while (!stopped) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let sepIdx = buffer.indexOf("\n\n");
        while (sepIdx !== -1) {
          const chunk = buffer.slice(0, sepIdx);
          buffer = buffer.slice(sepIdx + 2);
          let dataText = "";
          currentEvent = "message";
          for (const rawLine of chunk.split(/\r?\n/)) {
            if (rawLine.startsWith("event:")) {
              currentEvent = rawLine.slice(6).trim();
            } else if (rawLine.startsWith("data:")) {
              dataText += rawLine.slice(5).trim();
            }
          }
          if (dataText) {
            try {
              onEvent(currentEvent, JSON.parse(dataText) as StreamStateEvent);
            } catch {
              // Ignore malformed keepalive frames
            }
          }
          sepIdx = buffer.indexOf("\n\n");
        }
      }
    } catch {
      // Abort or transient disconnect falls back cleanly to polling
    } finally {
      if (!stopped) onStatusChange?.(false);
    }
  };

  void run();
  return () => {
    stopped = true;
    controller.abort();
    onStatusChange?.(false);
  };
}

export async function triggerDemoScenario(
  scenario: DemoScenarioId,
  fastHold: boolean,
  controlPlaneToken?: string
): Promise<IncidentRecord> {
  return fetchJson<IncidentRecord>(
    resolveApiUrl("/api/v1/demo/trigger"),
    {
      method: "POST",
      headers: buildAuthHeaders(controlPlaneToken),
      body: JSON.stringify({ scenario, fast_hold: fastHold }),
    },
    fastHold ? 25000 : 75000
  );
}

export async function resetDemoSandbox(
  controlPlaneToken?: string
): Promise<{
  status: string;
  snapshot: TelemetrySnapshot;
}> {
  return fetchJson<{ status: string; snapshot: TelemetrySnapshot }>(
    resolveApiUrl("/api/v1/demo/reset"),
    { method: "POST", headers: buildAuthHeaders(controlPlaneToken) },
    10000
  );
}

export async function triggerMonitorScan(
  fastHold: boolean,
  controlPlaneToken?: string
): Promise<MonitorScanResult> {
  return fetchJson<MonitorScanResult>(
    resolveApiUrl("/api/v1/monitor/scan"),
    {
      method: "POST",
      headers: buildAuthHeaders(controlPlaneToken),
      body: JSON.stringify({ fast_hold: fastHold }),
    },
    fastHold ? 25000 : 75000
  );
}

export async function fetchHealthStatus(): Promise<HealthResponse | null> {
  try {
    const res = await fetch(resolveApiUrl("/health"), {
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) return null;
    return (await res.json()) as HealthResponse;
  } catch {
    return null;
  }
}

export async function approveHitlIncident(
  verdictId: string,
  operator = "sre-oncall",
  controlPlaneToken?: string,
  fastHold = true,
  opts?: { mfaCode?: string; hitlToken?: string }
): Promise<IncidentRecord> {
  const headers = { ...buildAuthHeaders(controlPlaneToken) };
  const payload: Record<string, unknown> = { operator, fast_hold: fastHold };
  if (opts?.mfaCode) {
    headers["X-MFA-Code"] = opts.mfaCode;
    payload.mfa_code = opts.mfaCode;
  }
  if (opts?.hitlToken) {
    payload.hitl_token = opts.hitlToken;
  }
  return fetchJson<IncidentRecord>(
    resolveApiUrl(`/api/v1/incidents/${encodeURIComponent(verdictId)}/approve`),
    {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
    },
    fastHold ? 25000 : 75000
  );
}

export async function rejectHitlIncident(
  verdictId: string,
  operator = "sre-oncall",
  reason = "Operator vetoed via 3-Line HITL Proof Card",
  controlPlaneToken?: string
): Promise<IncidentRecord> {
  return fetchJson<IncidentRecord>(
    resolveApiUrl(`/api/v1/incidents/${encodeURIComponent(verdictId)}/reject`),
    {
      method: "POST",
      headers: buildAuthHeaders(controlPlaneToken),
      body: JSON.stringify({ operator, reason }),
    },
    10000
  );
}

export async function simulateRemediation(
  req: SimulateRequest,
  controlPlaneToken?: string
): Promise<SimulationResult> {
  return fetchJson<SimulationResult>(
    resolveApiUrl("/api/v1/simulate"),
    {
      method: "POST",
      headers: buildAuthHeaders(controlPlaneToken),
      body: JSON.stringify(req),
    },
    10000
  );
}

export async function fetchIncidentEvidencePack(
  incidentId: string,
  controlPlaneToken?: string
): Promise<ForensicEvidencePack> {
  return fetchJson<ForensicEvidencePack>(
    resolveApiUrl(`/api/v1/incidents/${encodeURIComponent(incidentId)}/evidence-pack`),
    { headers: buildAuthHeaders(controlPlaneToken) },
    10000
  );
}

export async function exportAuditChain(
  controlPlaneToken?: string
): Promise<Record<string, unknown>> {
  return fetchJson<Record<string, unknown>>(
    resolveApiUrl("/api/v1/ledger/export"),
    { headers: buildAuthHeaders(controlPlaneToken) },
    10000
  );
}

export async function fetchChaosExperiments(
  controlPlaneToken?: string
): Promise<ChaosExperimentResult[]> {
  return fetchJson<ChaosExperimentResult[]>(
    resolveApiUrl("/api/v1/chaos/experiments"),
    { headers: buildAuthHeaders(controlPlaneToken) },
    5000
  );
}

export async function fetchDeveloperDiagnostics(
  controlPlaneToken?: string
): Promise<DeveloperDiagnosticsState> {
  const authHeaders = buildAuthHeaders(controlPlaneToken);
  const [sloStatus, resilienceStatus, inventory, chaosExperiments] = await Promise.all([
    fetchJson<SLOStatusSummary>(resolveApiUrl("/api/v1/slos/status"), { headers: authHeaders }, 5000).catch(
      () => null
    ),
    fetchJson<ResilienceStatus>(resolveApiUrl("/api/v1/resilience/status"), { headers: authHeaders }, 5000).catch(
      () => null
    ),
    fetchJson<SignedInventoryEntry[]>(resolveApiUrl("/api/v1/inventory"), { headers: authHeaders }, 5000).catch(
      () => []
    ),
    fetchChaosExperiments(controlPlaneToken).catch(() => []),
  ]);
  return { sloStatus, resilienceStatus, inventory, chaosExperiments };
}

export async function runChaosExperiment(
  spec: ChaosExperimentSpec,
  controlPlaneToken?: string
): Promise<ChaosExperimentResult> {
  return fetchJson<ChaosExperimentResult>(
    resolveApiUrl("/api/v1/chaos/run"),
    {
      method: "POST",
      headers: buildAuthHeaders(controlPlaneToken),
      body: JSON.stringify(spec),
    },
    20000
  );
}

export async function resetResilienceBreakers(
  controlPlaneToken?: string
): Promise<ResilienceStatus> {
  return fetchJson<ResilienceStatus>(
    resolveApiUrl("/api/v1/resilience/reset"),
    { method: "POST", headers: buildAuthHeaders(controlPlaneToken) },
    5000
  );
}

export interface TelemetryIngestAutoResponse {
  status: string;
  detected_format: string;
  snapshot_id: string;
  node_count: number;
  span_count: number;
  alert_count: number;
  auto_heal_result?: Record<string, unknown> | null;
}

export async function fetchHostSystemAudit(
  options: { refresh?: boolean; controlPlaneToken?: string } = {}
): Promise<HostSystemAudit> {
  const qs = options.refresh ? "?refresh=true" : "";
  return fetchJson<HostSystemAudit>(
    resolveApiUrl(`/api/v1/host/audit${qs}`),
    { headers: buildAuthHeaders(options.controlPlaneToken) },
    30000
  );
}

export async function ingestTelemetryAuto(
  payload: unknown,
  controlPlaneToken?: string,
  options: {
    sourceFormat?: "auto" | "sentinel" | "alertmanager" | "otlp" | "simple";
    autoHeal?: boolean;
    fastHold?: boolean;
  } = {}
): Promise<TelemetryIngestAutoResponse> {
  return fetchJson<TelemetryIngestAutoResponse>(
    resolveApiUrl("/api/v1/telemetry/ingest/auto"),
    {
      method: "POST",
      headers: buildAuthHeaders(controlPlaneToken),
      body: JSON.stringify({
        payload,
        source_format: options.sourceFormat ?? "auto",
        auto_heal: Boolean(options.autoHeal),
        fast_hold: options.fastHold ?? true,
      }),
    },
    15000
  );
}
