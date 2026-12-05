import type {
  ControlPlaneState,
  DemoScenarioId,
  EvalSummary,
  ExtensionsSummary,
  HealthResponse,
  IncidentRecord,
  LedgerVerifyResult,
  PoEMLedgerEntry,
  SymptomEOP,
  TelemetrySnapshot,
  TelemetrySnapshotPayload,
} from "./types";

const TOKEN_STORAGE_KEY = "sentinel_cp_token";

export function loadControlPlaneToken(): string {
  try {
    return window.sessionStorage.getItem(TOKEN_STORAGE_KEY) || "";
  } catch {
    return "";
  }
}

export function saveControlPlaneToken(token: string): void {
  try {
    if (token) {
      window.sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
    } else {
      window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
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
  timeoutMs = 3500
): Promise<T> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);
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
          detail = response.status === 401 || response.status === 403 ? `HTTP ${response.status}: ${raw}` : raw;
        }
      } catch {
        // Ignore parse failures on non-JSON error payloads
      }
      throw new Error(detail);
    }
    return (await response.json()) as T;
  } finally {
    window.clearTimeout(timer);
  }
}

export async function fetchControlPlaneState(): Promise<ControlPlaneState> {
  const [
    health,
    telemetry,
    incidents,
    evalSummary,
    ledger,
    ledgerVerify,
    eops,
    extensions,
  ] = await Promise.all([
    fetchJson<HealthResponse>("/health", {}, 3000),
    fetchJson<TelemetrySnapshotPayload>("/api/v1/telemetry/snapshot", {}, 3500),
    fetchJson<IncidentRecord[]>("/api/v1/incidents", {}, 3500),
    fetchJson<EvalSummary>("/api/v1/eval-summary", {}, 3000),
    fetchJson<PoEMLedgerEntry[]>("/api/v1/ledger", {}, 3500),
    fetchJson<LedgerVerifyResult>("/api/v1/ledger/verify", {}, 3000),
    fetchJson<SymptomEOP[]>("/api/v1/eops", {}, 3000),
    fetchJson<ExtensionsSummary>("/api/v1/extensions", {}, 3000),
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
    fastHold ? 15000 : 45000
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

export async function approveHitlIncident(
  verdictId: string,
  operator = "sre-oncall",
  controlPlaneToken?: string
): Promise<IncidentRecord> {
  return fetchJson<IncidentRecord>(
    `/api/v1/incidents/${encodeURIComponent(verdictId)}/approve`,
    {
      method: "POST",
      headers: buildAuthHeaders(controlPlaneToken),
      body: JSON.stringify({ operator }),
    },
    45000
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
