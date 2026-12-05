import type {
  ControlPlaneState,
  DemoScenarioId,
  EvalSummary,
  ExtensionsSummary,
  HealthResponse,
  IncidentRecord,
  LedgerVerifyResult,
  MonitorScanResult,
  MonitorStatus,
  PoEMLedgerEntry,
  SymptomEOP,
  TelemetrySnapshot,
  TelemetrySnapshotPayload,
} from "./types";

const TOKEN_STORAGE_KEY = "sentinel_cp_token";

function getSessionStorage(): Storage | undefined {
  return (globalThis as { sessionStorage?: Storage }).sessionStorage;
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
        const body = (await response.json()) as { detail?: string; message?: string };
        const raw = body.detail || body.message;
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

export async function fetchControlPlaneState(
  controlPlaneToken?: string
): Promise<ControlPlaneState> {
  const authHeaders = buildAuthHeaders(controlPlaneToken);
  const [
    health,
    telemetry,
    incidents,
    evalSummary,
    ledger,
    ledgerVerify,
    eops,
    extensions,
    monitorStatus,
  ] = await Promise.all([
    fetchJson<HealthResponse>("/health", {}, 5000),
    fetchJson<TelemetrySnapshotPayload>(
      "/api/v1/telemetry/snapshot",
      { headers: authHeaders },
      6000
    ),
    fetchJson<IncidentRecord[]>("/api/v1/incidents", { headers: authHeaders }, 6000),
    fetchJson<EvalSummary>("/api/v1/eval-summary", { headers: authHeaders }, 5000),
    fetchJson<PoEMLedgerEntry[]>("/api/v1/ledger", { headers: authHeaders }, 6000),
    fetchJson<LedgerVerifyResult>("/api/v1/ledger/verify", { headers: authHeaders }, 5000),
    fetchJson<SymptomEOP[]>("/api/v1/eops", { headers: authHeaders }, 5000),
    fetchJson<ExtensionsSummary>("/api/v1/extensions", { headers: authHeaders }, 5000),
    fetchJson<MonitorStatus>("/api/v1/monitor/status", { headers: authHeaders }, 5000).catch(
      () => undefined
    ),
  ]);

  return {
    health,
    telemetry,
    incidents,
    evalSummary,
    ledger,
    ledgerVerify,
    eops,
    extensions,
    monitorStatus,
  };
}

export async function triggerDemoScenario(
  scenario: DemoScenarioId,
  fastHold: boolean,
  controlPlaneToken?: string
): Promise<IncidentRecord> {
  return fetchJson<IncidentRecord>(
    "/api/v1/demo/trigger",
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
    "/api/v1/demo/reset",
    { method: "POST", headers: buildAuthHeaders(controlPlaneToken) },
    10000
  );
}

export async function triggerMonitorScan(
  fastHold: boolean,
  controlPlaneToken?: string
): Promise<MonitorScanResult> {
  return fetchJson<MonitorScanResult>(
    "/api/v1/monitor/scan",
    {
      method: "POST",
      headers: buildAuthHeaders(controlPlaneToken),
      body: JSON.stringify({ fast_hold: fastHold }),
    },
    fastHold ? 25000 : 75000
  );
}

export async function approveHitlIncident(
  verdictId: string,
  operator = "sre-oncall",
  controlPlaneToken?: string,
  fastHold = true
): Promise<IncidentRecord> {
  return fetchJson<IncidentRecord>(
    `/api/v1/incidents/${encodeURIComponent(verdictId)}/approve`,
    {
      method: "POST",
      headers: buildAuthHeaders(controlPlaneToken),
      body: JSON.stringify({ operator, fast_hold: fastHold }),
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
    `/api/v1/incidents/${encodeURIComponent(verdictId)}/reject`,
    {
      method: "POST",
      headers: buildAuthHeaders(controlPlaneToken),
      body: JSON.stringify({ operator, reason }),
    },
    10000
  );
}
