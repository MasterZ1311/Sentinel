import { useEffect, useState } from "react";
import {
  Check,
  Copy,
  Eye,
  EyeOff,
  PlugZap,
  Send,
  Terminal,
  Wifi,
} from "lucide-react";
import { normalizeControlPlaneBaseUrl } from "../api";

type IngestFormat = "auto" | "simple" | "alertmanager" | "otlp";

const FORMAT_TEMPLATES: Record<IngestFormat, string> = {
  auto: JSON.stringify(
    {
      services: [
        {
          service_id: "checkout-api",
          node_type: "service",
          replicas: 2,
          healthy_replicas: 2,
          cpu_util: 0.35,
          mem_util: 0.42,
          p99_latency_ms: 48,
          error_rate: 0.002,
          current_git_sha: "rel-1.0.0",
        },
        {
          service_id: "checkout-db",
          node_type: "database",
          replicas: 1,
          healthy_replicas: 1,
          cpu_util: 0.4,
          mem_util: 0.55,
          p99_latency_ms: 18,
          error_rate: 0.001,
          active_connections: 28,
          max_connections: 100,
          current_git_sha: "pg16-lts",
        },
      ],
      edges: [{ source: "checkout-api", target: "checkout-db" }],
    },
    null,
    2
  ),
  simple: JSON.stringify(
    {
      services: [
        {
          service_id: "my-service",
          node_type: "service",
          replicas: 2,
          healthy_replicas: 2,
          cpu_util: 0.3,
          mem_util: 0.4,
          p99_latency_ms: 42,
          error_rate: 0.001,
          current_git_sha: "main",
        },
      ],
    },
    null,
    2
  ),
  alertmanager: JSON.stringify(
    {
      receiver: "sentinel-pcc",
      status: "firing",
      alerts: [
        {
          status: "firing",
          labels: {
            alertname: "HighLatency",
            service: "checkout-api",
            severity: "warning",
          },
          annotations: {
            summary: "p99 latency above threshold on checkout-api",
          },
        },
      ],
    },
    null,
    2
  ),
  otlp: JSON.stringify(
    {
      resourceSpans: [
        {
          resource: {
            attributes: [{ key: "service.name", value: { stringValue: "checkout-api" } }],
          },
          scopeSpans: [
            {
              spans: [
                {
                  spanId: "span-ingress-1",
                  name: "POST /checkout",
                  startTimeUnixNano: String(Date.now() * 1_000_000),
                  endTimeUnixNano: String((Date.now() + 45) * 1_000_000),
                },
              ],
            },
          ],
        },
      ],
    },
    null,
    2
  ),
};

interface PlugAndPlayPanelProps {
  isLive: boolean;
  nodeCount: number;
  controlPlaneBaseUrl: string;
  controlPlaneToken: string;
  onChangeControlPlaneBaseUrl: (url: string) => void;
  onChangeControlPlaneToken: (token: string) => void;
  onConnect: () => void;
  onOpenDevSetup: () => void;
  onIngestTelemetry: (
    payload: unknown,
    sourceFormat: IngestFormat,
    autoHeal: boolean
  ) => Promise<void>;
  isIngesting?: boolean;
}

export function PlugAndPlayPanel({
  isLive,
  nodeCount,
  controlPlaneBaseUrl,
  controlPlaneToken,
  onChangeControlPlaneBaseUrl,
  onChangeControlPlaneToken,
  onConnect,
  onOpenDevSetup,
  onIngestTelemetry,
  isIngesting = false,
}: PlugAndPlayPanelProps) {
  const [urlDraft, setUrlDraft] = useState(controlPlaneBaseUrl);
  const [tokenDraft, setTokenDraft] = useState(controlPlaneToken);
  const [showToken, setShowToken] = useState(false);
  const [urlError, setUrlError] = useState<string | null>(null);
  const [format, setFormat] = useState<IngestFormat>("auto");
  const [payloadDraft, setPayloadDraft] = useState(FORMAT_TEMPLATES.auto);
  const [autoHeal, setAutoHeal] = useState(false);
  const [ingestError, setIngestError] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  useEffect(() => {
    setUrlDraft(controlPlaneBaseUrl);
  }, [controlPlaneBaseUrl]);

  useEffect(() => {
    setTokenDraft(controlPlaneToken);
  }, [controlPlaneToken]);

  const copyText = (id: string, text: string) => {
    navigator.clipboard?.writeText(text).catch(() => undefined);
    setCopiedId(id);
    window.setTimeout(() => setCopiedId(null), 1500);
  };

  const handleConnectSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedUrl = urlDraft.trim();
    if (trimmedUrl) {
      const normalized = normalizeControlPlaneBaseUrl(trimmedUrl);
      if (!normalized) {
        setUrlError("Enter a valid http:// or https:// URL (or leave empty for same-origin).");
        return;
      }
      setUrlError(null);
      onChangeControlPlaneBaseUrl(normalized);
    } else {
      setUrlError(null);
      onChangeControlPlaneBaseUrl("");
    }
    onChangeControlPlaneToken(tokenDraft.trim());
    onConnect();
  };

  const handleIngestSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setIngestError(null);
    let parsed: unknown;
    try {
      parsed = JSON.parse(payloadDraft);
    } catch (err) {
      setIngestError(err instanceof Error ? err.message : "Invalid JSON payload");
      return;
    }
    await onIngestTelemetry(parsed, format, autoHeal);
  };

  const effectiveEndpoint =
    controlPlaneBaseUrl ||
    (typeof window !== "undefined" ? window.location.origin : "http://127.0.0.1:8000");

  const startCmd = "sentinel-pcc serve -c sentinel.yaml --port 8000";
  const curlSnippet = `curl -X POST "${effectiveEndpoint}/api/v1/telemetry/ingest/auto" -H "Content-Type: application/json" -H "X-Control-Plane-Token: <YOUR_OPERATOR_TOKEN>" -d '{"services":[{"service_id":"checkout-api","replicas":2,"healthy_replicas":2,"cpu_util":0.35,"mem_util":0.42,"p99_latency_ms":48,"error_rate":0.002,"current_git_sha":"rel-1.0.0"}]}'`;

  if (!isLive) {
    return (
      <section className="panel-surface border-[#539FE5]/40 p-5" aria-label="Plug and Play Setup">
        <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-[#FF9900]/45 bg-[#FF9900]/15 text-[#FF9900]">
              <PlugZap className="h-4 w-4" aria-hidden="true" />
            </div>
            <div>
              <h2 className="text-sm font-semibold text-white">
                Plug &amp; Play Connection Setup
              </h2>
              <p className="mt-0.5 text-xs text-[#94A3B8]">
                Connect to your live Sentinel-PCC backend. No mock data is shown — metrics and incidents appear once connected.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onOpenDevSetup}
            className="btn-press inline-flex min-h-[34px] items-center gap-1.5 rounded-md border border-[#2A3441] bg-[#0F1B2A] px-3 text-xs font-medium text-[#CBD5E1] hover:border-[#414D5C] hover:text-white"
          >
            <Terminal className="h-3.5 w-3.5 text-[#7AB8F5]" aria-hidden="true" />
            <span>CLI &amp; Install Guide</span>
          </button>
        </div>

        <form onSubmit={handleConnectSubmit} className="grid grid-cols-1 gap-3 lg:grid-cols-12">
          <div className="lg:col-span-5">
            <label htmlFor="pnp-url" className="mb-1 block text-xs font-medium text-[#CBD5E1]">
              Control Plane URL
            </label>
            <input
              id="pnp-url"
              type="text"
              value={urlDraft}
              onChange={(e) => {
                setUrlDraft(e.target.value);
                setUrlError(null);
              }}
              placeholder="Same-origin or http://127.0.0.1:8000"
              className="w-full rounded-md border border-[#2A3441] bg-[#0F1B2A] px-3 py-2 font-mono text-xs text-white placeholder-[#64748B] focus:border-[#FF9900] focus:outline-none"
            />
            <div className="mt-1.5 flex items-center gap-2 text-[11px]">
              <button
                type="button"
                onClick={() => setUrlDraft("http://127.0.0.1:8000")}
                className="text-[#7AB8F5] hover:underline"
              >
                Use http://127.0.0.1:8000
              </button>
              <span className="text-[#475569]">|</span>
              <button
                type="button"
                onClick={() => setUrlDraft("")}
                className="text-[#94A3B8] hover:text-white"
              >
                Same Origin
              </button>
            </div>
            {urlError && <p className="mt-1 text-[11px] text-red-400">{urlError}</p>}
          </div>

          <div className="lg:col-span-5">
            <label htmlFor="pnp-token" className="mb-1 block text-xs font-medium text-[#CBD5E1]">
              Operator Token (X-Control-Plane-Token)
            </label>
            <div className="flex items-center gap-1.5">
              <input
                id="pnp-token"
                type={showToken ? "text" : "password"}
                value={tokenDraft}
                onChange={(e) => setTokenDraft(e.target.value)}
                placeholder="Enter operator token for control-plane mutations"
                className="w-full rounded-md border border-[#2A3441] bg-[#0F1B2A] px-3 py-2 font-mono text-xs text-white placeholder-[#64748B] focus:border-[#FF9900] focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setShowToken((prev) => !prev)}
                aria-label={showToken ? "Hide token" : "Show token"}
                className="inline-flex h-[34px] w-[34px] shrink-0 items-center justify-center rounded-md border border-[#2A3441] bg-[#0F1B2A] text-[#CBD5E1] hover:border-[#414D5C]"
              >
                {showToken ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
              </button>
            </div>
          </div>

          <div className="flex items-end lg:col-span-2">
            <button
              type="submit"
              className="btn-press inline-flex h-[36px] w-full items-center justify-center gap-1.5 rounded-md bg-[#FF9900] px-4 text-xs font-semibold text-[#0F141A] hover:bg-[#EC7211]"
            >
              <Wifi className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Connect</span>
            </button>
          </div>
        </form>

        <div className="mt-4 inset-surface flex flex-wrap items-center justify-between gap-2 px-3 py-2.5">
          <div className="min-w-0">
            <div className="text-[11px] font-medium text-[#94A3B8]">
              Start Plug &amp; Play Control Plane locally (YAML push-mode, zero mock data):
            </div>
            <code className="block truncate font-mono text-xs text-slate-200">{startCmd}</code>
          </div>
          <button
            type="button"
            onClick={() => copyText("start-cmd", startCmd)}
            className="inline-flex shrink-0 items-center gap-1 rounded border border-[#2A3441] bg-[#161E2D] px-2.5 py-1 font-mono text-[11px] text-[#7AB8F5] hover:border-[#414D5C]"
          >
            {copiedId === "start-cmd" ? (
              <>
                <Check className="h-3 w-3 text-emerald-400" /> Copied
              </>
            ) : (
              <>
                <Copy className="h-3 w-3" /> Copy
              </>
            )}
          </button>
        </div>
      </section>
    );
  }

  // When connected live and waiting for external telemetry push (0 nodes)
  if (nodeCount > 0) return null;

  return (
    <section className="panel-surface border-emerald-500/35 p-5" aria-label="Plug and Play Telemetry Onboarding">
      <div className="mb-3 flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-emerald-500/40 bg-emerald-500/15 text-emerald-300">
            <PlugZap className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <h2 className="text-sm font-semibold text-white">
              Ready for Live Telemetry Ingestion
            </h2>
            <p className="mt-0.5 text-xs text-[#94A3B8]">
              Control plane is online with 0 services registered yet. Push a live snapshot, Prometheus Alertmanager webhook, or OpenTelemetry OTLP trace below.
            </p>
          </div>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {(["auto", "simple", "alertmanager", "otlp"] as const).map((tab) => (
            <button
              key={tab}
              type="button"
              onClick={() => {
                setFormat(tab);
                setPayloadDraft(FORMAT_TEMPLATES[tab]);
                setIngestError(null);
              }}
              className={`rounded-md border px-2.5 py-1 font-mono text-[11px] uppercase transition-colors ${
                format === tab
                  ? "border-[#FF9900] bg-[#FF9900]/15 text-[#FFB84D]"
                  : "border-[#2A3441] bg-[#0F1B2A] text-[#94A3B8] hover:text-white"
              }`}
            >
              {tab}
            </button>
          ))}
        </div>
      </div>

      <form onSubmit={(e) => void handleIngestSubmit(e)} className="space-y-3">
        <textarea
          value={payloadDraft}
          onChange={(e) => {
            setPayloadDraft(e.target.value);
            setIngestError(null);
          }}
          rows={9}
          spellCheck={false}
          aria-label="Telemetry JSON payload"
          className="w-full rounded-md border border-[#2A3441] bg-[#0F1B2A] p-3 font-mono text-xs text-slate-200 focus:border-[#FF9900] focus:outline-none"
        />
        {ingestError && <p className="text-xs text-red-400">JSON Error: {ingestError}</p>}

        <div className="flex flex-wrap items-center justify-between gap-3">
          <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-[#CBD5E1]">
            <input
              type="checkbox"
              checked={autoHeal}
              onChange={(e) => setAutoHeal(e.target.checked)}
              className="h-3.5 w-3.5 accent-[#FF9900]"
            />
            <span>Run anomaly check &amp; TVK verification on ingest (`auto_heal`)</span>
          </label>
          <button
            type="submit"
            disabled={isIngesting}
            className="btn-press inline-flex min-h-[36px] items-center gap-1.5 rounded-md bg-[#FF9900] px-4 text-xs font-semibold text-[#0F141A] hover:bg-[#EC7211] disabled:opacity-55"
          >
            <Send className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{isIngesting ? "Ingesting..." : "Push Live Telemetry"}</span>
          </button>
        </div>
      </form>

      <div className="mt-4 inset-surface flex flex-wrap items-center justify-between gap-2 px-3 py-2.5">
        <div className="min-w-0 flex-1">
          <div className="text-[11px] font-medium text-[#94A3B8]">
            Or push directly from CI/CD, Prometheus, or any service via HTTP POST:
          </div>
          <code className="block truncate font-mono text-[11px] text-[#7AB8F5]">{curlSnippet}</code>
        </div>
        <button
          type="button"
          onClick={() => copyText("curl-cmd", curlSnippet)}
          className="inline-flex shrink-0 items-center gap-1 rounded border border-[#2A3441] bg-[#161E2D] px-2.5 py-1 font-mono text-[11px] text-[#7AB8F5] hover:border-[#414D5C]"
        >
          {copiedId === "curl-cmd" ? (
            <>
              <Check className="h-3 w-3 text-emerald-400" /> Copied
            </>
          ) : (
            <>
              <Copy className="h-3 w-3" /> Copy cURL
            </>
          )}
        </button>
      </div>
    </section>
  );
}
