import { useState, type ReactNode } from "react";
import {
  BookOpen,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Database,
  Laptop,
  Server,
  ShieldCheck,
  Sliders,
} from "lucide-react";

type GuideSection = "effective" | "servers" | "databases" | "config";

interface OperationsGuidePanelProps {
  controlPlaneBaseUrl: string;
}

function CopyCodeBlock({ title, code }: { title: string; code: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = () => {
    navigator.clipboard?.writeText(code).catch(() => undefined);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div className="inset-surface overflow-hidden">
      <div className="flex items-center justify-between gap-2 border-b border-[#2A3441] bg-[#161E2D] px-3 py-1.5">
        <span className="truncate text-[11px] font-medium text-[#CBD5E1]">{title}</span>
        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex shrink-0 items-center gap-1 rounded px-2 py-0.5 font-mono text-[11px] text-[#7AB8F5] hover:bg-[#232F3E]"
        >
          {copied ? (
            <>
              <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" />
              <span className="text-emerald-300">Copied</span>
            </>
          ) : (
            <>
              <Copy className="h-3 w-3" aria-hidden="true" />
              <span>Copy</span>
            </>
          )}
        </button>
      </div>
      <pre className="overflow-x-auto p-3 font-mono text-[11px] leading-relaxed text-slate-200">
        {code}
      </pre>
    </div>
  );
}

export function OperationsGuidePanel({ controlPlaneBaseUrl }: OperationsGuidePanelProps) {
  const [tab, setTab] = useState<GuideSection>("effective");
  const [collapsed, setCollapsed] = useState(false);

  const endpoint =
    controlPlaneBaseUrl ||
    (typeof window !== "undefined" ? window.location.origin : "http://127.0.0.1:8000");

  const tabs: Array<{ id: GuideSection; label: string; icon: ReactNode }> = [
    {
      id: "effective",
      label: "How to Use Effectively",
      icon: <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />,
    },
    {
      id: "servers",
      label: "Company Servers & Webhooks",
      icon: <Server className="h-3.5 w-3.5" aria-hidden="true" />,
    },
    {
      id: "databases",
      label: "Databases & Computers",
      icon: <Database className="h-3.5 w-3.5" aria-hidden="true" />,
    },
    {
      id: "config",
      label: "Full Configuration & Env",
      icon: <Sliders className="h-3.5 w-3.5" aria-hidden="true" />,
    },
  ];

  const serverPushScript = `# Push live host/service metrics from any Linux/company server every 10s
curl -sS -X POST "${endpoint}/api/v1/telemetry/ingest/auto?auto_heal=true" \\
  -H "Content-Type: application/json" \\
  -H "X-Control-Plane-Token: <YOUR_INGEST_OR_OPERATOR_TOKEN>" \\
  -d '{
    "services": [{
      "service_id": "prod-billing-api",
      "node_type": "service",
      "replicas": 3,
      "healthy_replicas": 3,
      "cpu_util": 0.42,
      "mem_util": 0.51,
      "p99_latency_ms": 48,
      "error_rate": 0.002,
      "current_git_sha": "rel-2026-12-01"
    }],
    "edges": [{"source": "prod-billing-api", "target": "prod-billing-db"}]
  }'`;

  const workstationPsScript = `# Push Windows PC / workstation CPU & memory telemetry via PowerShell
$cpu = [math]::Round((Get-Counter '\\Processor(_Total)\\% Processor Time').CounterSamples[0].CookedValue / 100, 2)
$os = Get-CimInstance Win32_OperatingSystem
$mem = [math]::Round(($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize, 2)
$body = @{ services = @(@{ service_id=$env:COMPUTERNAME.ToLower(); node_type="service"; replicas=1; healthy_replicas=1; cpu_util=$cpu; mem_util=$mem; p99_latency_ms=12; error_rate=0; current_git_sha="workstation-v1" }) } | ConvertTo-Json -Depth 4
Invoke-RestMethod -Method Post -Uri "${endpoint}/api/v1/telemetry/ingest/auto" -Headers @{ "X-Control-Plane-Token" = "<YOUR_INGEST_TOKEN>" } -ContentType "application/json" -Body $body`;

  const dbYamlSnippet = `# Register company databases, caches & apps in sentinel.yaml
version: "1.0"
environment: prod            # sandbox | staging | prod
ledger_path: ./data/poem_ledger.db
eops_file: eops/starter_eops.yaml

services:
  - asset_id: prod-billing-api
    asset_type: service      # service | deployment | database | cache | eop
    allowed_git_shas: ["rel-2026-12-01", "rel-2026-11-15"]
    environment: prod
  - asset_id: prod-billing-db
    asset_type: database
    allowed_git_shas: ["pg16-lts"]
    environment: prod

slos:
  - service_id: prod-billing-api
    target_availability: 0.999
    latency_p99_target_ms: 200.0
    window_days: 30

telemetry:
  mode: push                 # push | http | memory
actuator:
  mode: webhook              # memory | webhook | docker | k8s_dryrun
  webhook_url: https://ops-runner.company.internal/sentinel/actuate
  webhook_timeout_sec: 15.0

guardrails:
  alpha: 0.75                # Power-Grid N-1 derating (<= 75% pool load)
  ttl_seconds: 10.0          # Reject stale snapshots > 10s
  hold_window_sec: 30.0      # Post-fix monitoring before clearing fix
  latch_max_r: 3             # Max restarts per MaxT window before defect escalation
  latch_window_sec: 300
  shadow_mode: false         # Set true for 48h dry-run observation on first rollout`;

  const securityEnvSnippet = `# Production Auth, LLM & WORM Audit Environment Variables
SENTINEL_ENV=prod
SENTINEL_CONTROL_PLANE_TOKEN=<32+-char-operator-secret>
SENTINEL_INGEST_TOKEN=<separate-collector-only-token>
SENTINEL_APPROVER_TOKEN=<separate-hitl-approver-token>
SENTINEL_HMAC_SECRET=<32+-char-hmac-signing-key>
SENTINEL_MFA_SECRET=<base32-totp-secret>
SENTINEL_REQUIRE_SIGNED_HITL=true
SENTINEL_REQUIRE_AUTH_FOR_READS=true

# Outbound Actuator Webhook SSRF Allowlist (required in prod)
SENTINEL_WEBHOOK_ALLOWED_HOSTS=ops-runner.company.internal
SENTINEL_WEBHOOK_BLOCK_PRIVATE_IPS=true

# AI Investigator (PII-scrubbed before prompt; set local VPC LLM or OpenAI/Gemini/Anthropic)
SENTINEL_LLM_PROVIDER=rule_based      # rule_based | openai | openai_compat | gemini | anthropic
SENTINEL_LLM_BASE_URL=http://vllm.company.internal:8080/v1
SENTINEL_LLM_MODEL=llama-3.3-70b
SENTINEL_LLM_API_KEY=<provider-key>
SENTINEL_LLM_LOCAL_OR_VPC_ONLY=true

# Tamper-Evident WORM Ledger Checkpoints & Autonomy
SENTINEL_CHECKPOINT_DIR=./data/worm_checkpoints
SENTINEL_AUTONOMOUS_MONITOR=true
SENTINEL_MONITOR_INTERVAL_SEC=15`;

  return (
    <section
      aria-label="Sentinel Operations and Integration Handbook"
      className="panel-surface p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-[#539FE5]/40 bg-[#539FE5]/15 text-[#7AB8F5]">
            <BookOpen className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <h2 className="text-sm font-semibold text-white">
              Sentinel Field Handbook: Effective Usage, Server &amp; DB Connections &amp; Configuration
            </h2>
            <p className="text-xs text-[#94A3B8]">
              Complete setup reference for connecting company servers, databases, endpoints, webhooks, and security policies.
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setCollapsed((prev) => !prev)}
          aria-expanded={!collapsed}
          className="btn-press inline-flex min-h-[32px] items-center gap-1 rounded border border-[#2A3441] bg-[#0F1B2A] px-2.5 text-xs font-medium text-[#CBD5E1] hover:border-[#414D5C] hover:text-white"
        >
          <span>{collapsed ? "Expand Guide" : "Minimize"}</span>
          {collapsed ? (
            <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
          ) : (
            <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
          )}
        </button>
      </div>

      {!collapsed && (
        <div className="mt-3 space-y-3">
          <div
            role="tablist"
            aria-label="Sentinel guide sections"
            className="flex flex-wrap gap-1.5 border-y border-[#2A3441] py-2.5"
          >
            {tabs.map((item) => {
              const active = tab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setTab(item.id)}
                  className={`inline-flex min-h-[34px] items-center gap-1.5 rounded-md border px-3 text-xs font-medium transition-colors ${
                    active
                      ? "border-[#FF9900]/60 bg-[#FF9900]/15 text-[#FFB84D]"
                      : "border-[#2A3441] bg-[#0F1B2A] text-[#CBD5E1] hover:border-[#414D5C] hover:text-white"
                  }`}
                >
                  {item.icon}
                  <span>{item.label}</span>
                </button>
              );
            })}
          </div>

          {tab === "effective" && (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4 text-xs leading-relaxed">
              <div className="inset-surface p-3.5">
                <div className="font-semibold text-white">1. Start with Shadow Mode First</div>
                <p className="mt-1 text-[#CBD5E1]">
                  On first rollout, set <code className="font-mono text-[#7AB8F5]">guardrails.shadow_mode: true</code> (or <code className="font-mono text-[#7AB8F5]">SENTINEL_SHADOW_MODE=true</code>) for 48 hours. Sentinel verifies live incidents, calculates N-1 math, and writes PoEM + DORA logs without executing any cluster mutations.
                </p>
              </div>
              <div className="inset-surface p-3.5">
                <div className="font-semibold text-white">2. Register Signed Assets &amp; EOPs</div>
                <p className="mt-1 text-[#CBD5E1]">
                  Whitelist every real service, DB, and CI Git SHA in <code className="font-mono text-[#7AB8F5]">sentinel.yaml</code>. Sentinel rejects any AI proposal referencing unregistered targets, unsigned SHAs, or raw shell injection strings before reaching actuators.
                </p>
              </div>
              <div className="inset-surface p-3.5">
                <div className="font-semibold text-white">3. Always Pre-Test in What-If Simulator</div>
                <p className="mt-1 text-[#CBD5E1]">
                  Before approving a risky scale, bounce, or SHA rollback, click <strong className="text-white">What-If Simulator</strong> (or <code className="font-mono text-[#7AB8F5]">POST /api/v1/simulate</code>) to preview post-action DB pool load under the <code className="font-mono text-[#7AB8F5]">75%</code> N-1 safety rule with zero state mutation.
                </p>
              </div>
              <div className="inset-surface p-3.5">
                <div className="font-semibold text-white">4. Keep 30s Hold Guard &amp; Scopes Split</div>
                <p className="mt-1 text-[#CBD5E1]">
                  Disable <strong className="text-white">Fast Verification</strong> in production so fixes undergo full <code className="font-mono text-[#7AB8F5]">30s</code> hold-window polling (auto-rollback if downstream degrades). Use separate <code className="font-mono text-[#7AB8F5]">SENTINEL_INGEST_TOKEN</code> for collectors and <code className="font-mono text-[#7AB8F5]">SENTINEL_APPROVER_TOKEN</code> for HITL sign-off.
                </p>
              </div>
            </div>
          )}

          {tab === "servers" && (
            <div className="space-y-3 text-xs leading-relaxed">
              <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
                <div className="inset-surface p-3.5">
                  <div className="font-semibold text-white">Telemetry Push Adapters (Auto-Detected)</div>
                  <p className="mt-1 text-[#CBD5E1]">
                    Send native JSON snapshots to <code className="font-mono text-[#7AB8F5]">POST /api/v1/telemetry/ingest</code>, or send Prometheus Alertmanager webhooks, OpenTelemetry OTLP (<code className="font-mono text-[#7AB8F5]">resourceSpans</code>), or flat fleet metrics directly to <code className="font-mono text-[#7AB8F5]">/api/v1/telemetry/ingest/auto</code>.
                  </p>
                </div>
                <div className="inset-surface p-3.5">
                  <div className="font-semibold text-white">Python / FastAPI App Integration</div>
                  <p className="mt-1 text-[#CBD5E1]">
                    Embed <code className="font-mono text-[#7AB8F5]">SentinelAirlock.from_yaml("sentinel.yaml")</code> with <code className="font-mono text-[#7AB8F5]">@airlock.on_execute("*")</code> to connect internal Kubernetes, systemd, or ECS restart/scale handlers directly under TVK &amp; N-1 protection.
                  </p>
                </div>
                <div className="inset-surface p-3.5">
                  <div className="font-semibold text-white">Signed Outbound Webhooks</div>
                  <p className="mt-1 text-[#CBD5E1]">
                    Set <code className="font-mono text-[#7AB8F5]">actuator.mode: webhook</code>. Sentinel signs payloads using <code className="font-mono text-[#7AB8F5]">X-Sentinel-Timestamp</code> (&le;300s) + HMAC-SHA256 (<code className="font-mono text-[#7AB8F5]">X-Sentinel-Signature-V2</code>) and enforces HTTPS + <code className="font-mono text-[#7AB8F5]">SENTINEL_WEBHOOK_ALLOWED_HOSTS</code> SSRF allowlisting.
                  </p>
                </div>
              </div>
              <CopyCodeBlock title="Push Server / Microservice Metrics (Linux / cURL / Alertmanager / OTLP)" code={serverPushScript} />
            </div>
          )}

          {tab === "databases" && (
            <div className="space-y-3 text-xs leading-relaxed">
              <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                <div className="inset-surface p-3.5">
                  <div className="flex items-center gap-2 font-semibold text-white">
                    <Database className="h-3.5 w-3.5 text-[#FF9900]" aria-hidden="true" />
                    <span>Connecting Company Databases &amp; Caches</span>
                  </div>
                  <ul className="mt-1.5 list-disc space-y-1 pl-4 text-[#CBD5E1]">
                    <li>
                      Declare DBs in <code className="font-mono text-[#7AB8F5]">sentinel.yaml</code> with <code className="font-mono text-[#7AB8F5]">asset_type: database</code> (or <code className="font-mono text-[#7AB8F5]">cache</code>) and pinned image/schema SHA tags.
                    </li>
                    <li>
                      Include <code className="font-mono text-[#7AB8F5]">active_connections</code>, <code className="font-mono text-[#7AB8F5]">max_connections</code>, and <code className="font-mono text-[#7AB8F5]">edges</code> (<code className="font-mono text-[#7AB8F5]">app -&gt; db</code>) so N-1 stops cascading reconnect storms when pool usage exceeds <code className="font-mono text-[#7AB8F5]">75%</code>.
                    </li>
                    <li>
                      Map database incidents to <code className="font-mono text-[#7AB8F5]">EOP-DB-POOL-THROTTLE</code> (<code className="font-mono text-[#7AB8F5]">throttle_pool</code> / <code className="font-mono text-[#7AB8F5]">shed_noncritical</code>) instead of blind restarts.
                    </li>
                  </ul>
                </div>
                <div className="inset-surface p-3.5">
                  <div className="flex items-center gap-2 font-semibold text-white">
                    <Laptop className="h-3.5 w-3.5 text-[#7AB8F5]" aria-hidden="true" />
                    <span>Connecting Workstations, Edge PCs &amp; Operator Consoles</span>
                  </div>
                  <ul className="mt-1.5 list-disc space-y-1 pl-4 text-[#CBD5E1]">
                    <li>
                      <strong className="text-white">Monitor a computer/edge host:</strong> Run a scheduled 10s telemetry push script (below) reporting CPU, RAM, and service latency under <code className="font-mono text-[#7AB8F5]">SENTINEL_INGEST_TOKEN</code>.
                    </li>
                    <li>
                      <strong className="text-white">Connect PC App to company server:</strong> Open <strong className="text-white">Settings &amp; Auth</strong> in the header, set Endpoint URL to <code className="font-mono text-[#7AB8F5]">https://sentinel.company.internal</code>, or run <code className="font-mono text-[#7AB8F5]">Sentinel-PCC.ps1 -RemoteUrl https://...</code>.
                    </li>
                    <li>
                      <strong className="text-white">Check CLI health anytime:</strong> <code className="font-mono text-[#7AB8F5]">sentinel-pcc status --url https://sentinel.company.internal</code> verifies API + PoEM ledger HMAC chain integrity.
                    </li>
                  </ul>
                </div>
              </div>
              <CopyCodeBlock title="Push Windows Computer / Server Resource Telemetry (PowerShell)" code={workstationPsScript} />
            </div>
          )}

          {tab === "config" && (
            <div className="space-y-3 text-xs leading-relaxed">
              <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                <CopyCodeBlock title="sentinel.yaml — Complete Service, SLO, EOP & Guardrail Config" code={dbYamlSnippet} />
                <CopyCodeBlock title="Environment Variables — Production Auth, LLM & Audit Checkpoints" code={securityEnvSnippet} />
              </div>
              <div className="inset-surface grid grid-cols-1 gap-2 p-3 sm:grid-cols-2 lg:grid-cols-4 font-mono text-[11px] text-[#CBD5E1]">
                <div><span className="text-[#FF9900]">Init:</span> sentinel-pcc init -o sentinel.yaml</div>
                <div><span className="text-[#FF9900]">Validate:</span> sentinel-pcc check -c sentinel.yaml</div>
                <div><span className="text-[#FF9900]">Audit Score:</span> sentinel-pcc doctor -c sentinel.yaml</div>
                <div><span className="text-[#FF9900]">Start:</span> sentinel-pcc serve -c sentinel.yaml</div>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
