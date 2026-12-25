import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ChevronRight } from "lucide-react";
import {
  approveHitlIncident,
  exportAuditChain,
  fetchControlPlaneState,
  fetchDeveloperDiagnostics,
  fetchHealthStatus,
  fetchIncidentEvidencePack,
  ingestTelemetryAuto,
  loadControlPlaneBaseUrl,
  loadControlPlaneToken,
  rejectHitlIncident,
  resetDemoSandbox,
  resetResilienceBreakers,
  runChaosExperiment,
  saveControlPlaneBaseUrl,
  saveControlPlaneToken,
  simulateRemediation,
  subscribeStateEvents,
  triggerDemoScenario,
  triggerMonitorScan,
} from "./api";
import { CommandPaletteModal } from "./components/CommandPaletteModal";
import {
  ConsoleSidebar,
  type ConsoleSection,
} from "./components/ConsoleSidebar";
import { DemoControlBar } from "./components/DemoControlBar";
import { DevSetupModal } from "./components/DevSetupModal";
import { EvalScorecardPanel } from "./components/EvalScorecardPanel";
import { GuideModal } from "./components/GuideModal";
import { HeaderBar } from "./components/HeaderBar";
import { HitlProofCardPanel } from "./components/HitlProofCardPanel";
import { IncidentCausalPanel } from "./components/IncidentCausalPanel";
import { OperationsGuidePanel } from "./components/OperationsGuidePanel";
import { PoemLedgerPanel } from "./components/PoemLedgerPanel";
import { PlugAndPlayPanel } from "./components/PlugAndPlayPanel";
import { SloResiliencePanel } from "./components/SloResiliencePanel";
import { SystemDiagnosticsPanel } from "./components/SystemDiagnosticsPanel";
import { TopologyHealthPanel } from "./components/TopologyHealthPanel";
import { WhatIfSimulatorModal } from "./components/WhatIfSimulatorModal";
import {
  createEmptyControlPlaneState,
  createEmptyDiagnosticsState,
} from "./initialState";
import { getVerdictMeta, safeFixed, triggerTextDownload } from "./utils";
import type {
  CausalSpan,
  ChaosExperimentSpec,
  ControlPlaneState,
  DemoScenarioId,
  DeveloperDiagnosticsState,
  IncidentRecord,
  SimulateRequest,
  SimulationResult,
} from "./types";

function formatControlPlaneError(err: unknown, fallback: string): string {
  const rawMsg = err instanceof Error ? err.message : fallback;
  if (rawMsg.startsWith("HTTP 401")) {
    return "Unauthorized (401): enter a valid Operator Token in Settings & Auth.";
  }
  if (rawMsg.startsWith("HTTP 403")) {
    return `Forbidden (403): ${rawMsg}`;
  }
  return rawMsg;
}

interface StatusBanner {
  tone: "info" | "success" | "warn" | "error";
  text: string;
}

interface BeforeInstallPromptEvent extends Event {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: "accepted" | "dismissed"; platform: string }>;
}

const VALID_SECTIONS: ReadonlySet<string> = new Set([
  "overview",
  "topology",
  "incidents",
  "hitl",
  "ledger",
  "resilience",
  "hardware",
]);

function readInitialSection(): ConsoleSection {
  try {
    const viewParam = new URLSearchParams(window.location.search).get("view") ?? "";
    if (VALID_SECTIONS.has(viewParam)) {
      return viewParam as ConsoleSection;
    }
  } catch {
    // Ignore non-browser environments
  }
  return "overview";
}

function sortIncidentsNewestFirst(incidents: IncidentRecord[]): IncidentRecord[] {
  return [...incidents].sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
}

export function App() {
  const [state, setState] = useState<ControlPlaneState>(() =>
    createEmptyControlPlaneState()
  );
  const [diagnostics, setDiagnostics] = useState<DeveloperDiagnosticsState>(() =>
    createEmptyDiagnosticsState()
  );
  const [isLive, setIsLive] = useState<boolean>(false);
  const [authRequired, setAuthRequired] = useState<boolean>(false);
  const [autoPoll, setAutoPoll] = useState<boolean>(true);
  const [fastHold, setFastHold] = useState<boolean>(true);
  const [controlPlaneToken, setControlPlaneToken] = useState<string>(() =>
    loadControlPlaneToken()
  );
  const [controlPlaneBaseUrl, setControlPlaneBaseUrl] = useState<string>(() =>
    loadControlPlaneBaseUrl()
  );
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [activeSection, setActiveSection] = useState<ConsoleSection>(() => readInitialSection());
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [guideOpen, setGuideOpen] = useState(false);
  const [devSetupOpen, setDevSetupOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [simOpen, setSimOpen] = useState(false);
  const [simTargetId, setSimTargetId] = useState<string | null>(null);
  const [selectedServiceId, setSelectedServiceId] = useState<string | null>(null);
  const [isSimulating, setIsSimulating] = useState(false);
  const [isIngesting, setIsIngesting] = useState(false);
  const [isResettingBreakers, setIsResettingBreakers] = useState(false);
  const [isRunningChaos, setIsRunningChaos] = useState(false);
  const [simResult, setSimResult] = useState<SimulationResult | null>(null);
  const [simError, setSimError] = useState<string | null>(null);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
  const [sseConnected, setSseConnected] = useState<boolean>(false);
  const [busyScenario, setBusyScenario] = useState<DemoScenarioId | "reset" | "scan" | null>(
    null
  );
  const [isHitlActionPending, setIsHitlActionPending] = useState<boolean>(false);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(
    () => state.incidents[0]?.incident_id ?? null
  );
  const [cachedSpansByIncident, setCachedSpansByIncident] = useState<
    Record<string, CausalSpan[]>
  >(() => {
    const initial: Record<string, CausalSpan[]> = {};
    for (const inc of state.incidents) {
      if (inc.snapshot?.spans) {
        initial[inc.incident_id] = inc.snapshot.spans;
      }
    }
    return initial;
  });
  const [statusBanner, setStatusBanner] = useState<StatusBanner | null>({
    tone: "info",
    text: "Probing Sentinel-PCC FastAPI control plane...",
  });
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [installPromptEvent, setInstallPromptEvent] =
    useState<BeforeInstallPromptEvent | null>(null);
  const firstProbeRef = useRef(true);
  const wasLiveRef = useRef(false);
  const syncGenRef = useRef(0);
  const busyScenarioRef = useRef(busyScenario);
  busyScenarioRef.current = busyScenario;
  const isHitlPendingRef = useRef(isHitlActionPending);
  isHitlPendingRef.current = isHitlActionPending;
  const isDesktopApp = Boolean(
    typeof window !== "undefined" && window.sentinelDesktop?.isDesktop
  );

  const cacheIncidentSpans = useCallback(
    (incidents: IncidentRecord[], currentSpans: CausalSpan[]) => {
      setCachedSpansByIncident((prev) => {
        const activeIds = new Set(incidents.map((inc) => inc.incident_id));
        const next: Record<string, CausalSpan[]> = {};
        for (const id of Object.keys(prev)) {
          if (activeIds.has(id)) {
            next[id] = prev[id];
          }
        }
        for (const inc of incidents) {
          if (inc.snapshot?.spans?.length) {
            next[inc.incident_id] = inc.snapshot.spans;
          } else if (!next[inc.incident_id] && currentSpans.length > 0) {
            const cited = new Set(inc.bundle.cited_span_ids);
            const matched = currentSpans.filter((s) => cited.has(s.span_id));
            if (matched.length > 0) {
              next[inc.incident_id] = matched;
            }
          }
        }
        return next;
      });
    },
    []
  );

  const syncLiveState = useCallback(
    async (preferNewest = false) => {
      const gen = ++syncGenRef.current;
      setIsRefreshing(true);
      try {
        const next = await fetchControlPlaneState(controlPlaneToken);
        if (gen !== syncGenRef.current) return;
        const ordered = sortIncidentsNewestFirst(next.incidents);
        next.incidents = ordered;
        setState(next);
        setIsLive(true);
        cacheIncidentSpans(ordered, next.telemetry.snapshot.spans);
        setSelectedIncidentId((prevId) => {
          if (preferNewest || !prevId || !ordered.some((i) => i.incident_id === prevId)) {
            return ordered[0]?.incident_id ?? null;
          }
          return prevId;
        });
        if (firstProbeRef.current || !wasLiveRef.current) {
          setStatusBanner({
            tone: "success",
            text: `Connected to ${next.health.kernel} v${next.health.version} (${next.health.environment || "runtime"}).`,
          });
        }
        wasLiveRef.current = true;
        setAuthRequired(false);
        fetchDeveloperDiagnostics(controlPlaneToken)
          .then((diag) => {
            if (gen === syncGenRef.current) {
              setDiagnostics(diag);
            }
          })
          .catch(() => undefined);
      } catch (err) {
        if (gen !== syncGenRef.current) return;
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.startsWith("HTTP 401") || msg.startsWith("HTTP 403")) {
          setIsLive(true);
          setAuthRequired(true);
          wasLiveRef.current = false;
          void fetchHealthStatus().then((h) => {
            if (h && gen === syncGenRef.current) {
              setState((prev) => ({ ...prev, health: h }));
            }
          });
          setStatusBanner({
            tone: "error",
            text: msg.startsWith("HTTP 403")
              ? "Forbidden (403): operator or approver role token required."
              : "Authentication required (401): enter a valid X-Control-Plane-Token to inspect live telemetry.",
          });
        } else {
          setIsLive(false);
          setAuthRequired(false);
          wasLiveRef.current = false;
          setState(createEmptyControlPlaneState());
          setDiagnostics(createEmptyDiagnosticsState());
          setCachedSpansByIncident({});
          setSelectedIncidentId(null);
          if (firstProbeRef.current) {
            setStatusBanner({
              tone: "error",
              text: "Control plane unreachable. Start the live backend (sentinel-pcc up or sentinel-pcc serve -c sentinel.yaml) and click Reconnect.",
            });
          }
        }
      } finally {
        if (gen === syncGenRef.current) {
          firstProbeRef.current = false;
          setIsRefreshing(false);
        }
      }
    },
    [cacheIncidentSpans, controlPlaneToken]
  );

  // Initial probe on mount & when endpoint changes
  useEffect(() => {
    void syncLiveState(true);
  }, [syncLiveState, controlPlaneBaseUrl]);

  // PWA install prompt listener
  useEffect(() => {
    const onBeforeInstall = (e: Event) => {
      e.preventDefault();
      setInstallPromptEvent(e as BeforeInstallPromptEvent);
    };
    const onInstalled = () => {
      setInstallPromptEvent(null);
      setStatusBanner({
        tone: "success",
        text: "Sentinel-PCC installed as a standalone desktop/web application.",
      });
    };
    window.addEventListener("beforeinstallprompt", onBeforeInstall);
    window.addEventListener("appinstalled", onInstalled);
    return () => {
      window.removeEventListener("beforeinstallprompt", onBeforeInstall);
      window.removeEventListener("appinstalled", onInstalled);
    };
  }, []);

  // Pro developer keyboard shortcuts (Ctrl+K / Cmd+K for Command Palette, ? for Guide)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
        return;
      }
      const target = e.target as HTMLElement | null;
      const isTyping =
        target?.tagName === "INPUT" ||
        target?.tagName === "TEXTAREA" ||
        target?.tagName === "SELECT" ||
        target?.isContentEditable;
      if (isTyping) return;
      if (e.key === "?" && !e.ctrlKey && !e.metaKey) {
        e.preventDefault();
        setGuideOpen(true);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    const unsubDesktopPalette = window.sentinelDesktop?.onCommandPalette?.(() => {
      setPaletteOpen((prev) => !prev);
    });
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      unsubDesktopPalette?.();
    };
  }, []);

  // 1-second clock for TTL freshness badge
  useEffect(() => {
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);

  // Live SSE event stream subscription + resilient polling fallback
  useEffect(() => {
    if (!isLive || !autoPoll || authRequired) {
      setSseConnected(false);
      return;
    }
    let lastSeenVersion = 0;
    return subscribeStateEvents(
      (eventType, payload) => {
        if (
          eventType === "state_update" &&
          payload.state_version > lastSeenVersion &&
          busyScenarioRef.current === null &&
          !isHitlPendingRef.current
        ) {
          lastSeenVersion = payload.state_version;
          void syncLiveState(false);
        }
      },
      setSseConnected,
      controlPlaneToken
    );
  }, [isLive, autoPoll, authRequired, controlPlaneToken, controlPlaneBaseUrl, syncLiveState]);

  // Auto-poll loop (every 2.5s when live without SSE, every 10s heartbeat refresh when SSE active, 5s when offline)
  useEffect(() => {
    if (!autoPoll || authRequired) return;
    const intervalMs = !isLive ? 5000 : sseConnected ? 10000 : 2500;
    const timer = window.setInterval(() => {
      if (busyScenario !== null || isHitlActionPending) return;
      void syncLiveState(false);
    }, intervalMs);
    return () => window.clearInterval(timer);
  }, [autoPoll, authRequired, isLive, sseConnected, busyScenario, isHitlActionPending, syncLiveState]);

  const handleInstallPwa = async () => {
    if (!installPromptEvent) return;
    await installPromptEvent.prompt();
    await installPromptEvent.userChoice.catch(() => undefined);
    setInstallPromptEvent(null);
  };

  const openTokenSettings = () => {
    setSettingsOpen(true);
    window.setTimeout(() => {
      document.getElementById("cp-token-input")?.focus();
    }, 30);
  };

  const openSimulatorForTarget = (targetId?: string) => {
    setSimResult(null);
    setSimError(null);
    setSimTargetId(targetId ?? selectedServiceId ?? null);
    setSimOpen(true);
  };

  const handleTriggerScenario = async (scenario: DemoScenarioId) => {
    setBusyScenario(scenario);
    setStatusBanner({
      tone: "info",
      text: fastHold
        ? `Running test scenario '${scenario}' (fast verification)...`
        : `Running test scenario '${scenario}' with 30s safety hold...`,
    });

    if (isLive) {
      try {
        const inc = await triggerDemoScenario(scenario, fastHold, controlPlaneToken);
        await syncLiveState(true);
        setSelectedIncidentId(inc.incident_id);
        const verdictLabel = getVerdictMeta(inc.verdict.status).humanLabel ?? inc.verdict.status;
        setStatusBanner({
          tone:
            inc.verdict.status === "approved_auto"
              ? "success"
              : inc.verdict.status === "awaiting_hitl"
              ? "warn"
              : "error",
          text: `${verdictLabel}: checked in ${safeFixed(
            inc.verdict.verified_latency_ms,
            2
          )}ms (status: ${inc.execution_status})`,
        });
      } catch (err) {
        setStatusBanner({
          tone: "error",
          text: `Simulation failed: ${formatControlPlaneError(err, "Failed to trigger scenario")}`,
        });
      } finally {
        setBusyScenario(null);
      }
      return;
    }

    setStatusBanner({
      tone: "error",
      text: "Control plane is offline. Start the backend server to run scenarios against live telemetry.",
    });
    setBusyScenario(null);
  };

  const handleResetSandbox = async () => {
    setBusyScenario("reset");
    if (isLive) {
      try {
        await resetDemoSandbox(controlPlaneToken);
        setCachedSpansByIncident({});
        setSelectedIncidentId(null);
        await syncLiveState(true);
        setStatusBanner({
          tone: "success",
          text: "Telemetry baseline restored and active demo incidents cleared.",
        });
      } catch (err) {
        const rawMsg = err instanceof Error ? err.message : "Reset failed";
        const message = rawMsg.startsWith("HTTP 401")
          ? "Unauthorized (401): enter your Operator Token in Settings & Auth."
          : rawMsg;
        setStatusBanner({ tone: "error", text: `Reset failed: ${message}` });
      } finally {
        setBusyScenario(null);
      }
      return;
    }

    setStatusBanner({
      tone: "error",
      text: "Control plane is offline. Start the backend server to reset live state.",
    });
    setBusyScenario(null);
  };

  const handleMonitorScan = async () => {
    setBusyScenario("scan");
    setStatusBanner({
      tone: "info",
      text: fastHold
        ? "Scanning live services for issues..."
        : "Scanning live services with 30s safety verification...",
    });

    if (isLive) {
      try {
        const res = await triggerMonitorScan(fastHold, controlPlaneToken);
        await syncLiveState(Boolean(res.incident));
        if (res.incident) {
          setSelectedIncidentId(res.incident.incident_id);
          const scanLabel =
            getVerdictMeta(res.incident.verdict.status).humanLabel ??
            res.incident.verdict.status;
          setStatusBanner({
            tone:
              res.incident.verdict.status === "approved_auto"
                ? "success"
                : res.incident.verdict.status === "awaiting_hitl"
                ? "warn"
                : "error",
            text: `Service scan found an issue: ${scanLabel} (${res.incident.execution_status})`,
          });
        } else {
          setStatusBanner({
            tone: "success",
            text: `Service scan complete: all services healthy (${res.anomalies} anomalies).`,
          });
        }
      } catch (err) {
        setStatusBanner({
          tone: "error",
          text: `Service scan failed: ${formatControlPlaneError(err, "Scan failed")}`,
        });
      } finally {
        setBusyScenario(null);
      }
      return;
    }

    setStatusBanner({
      tone: "error",
      text: "Control plane is offline. Start the backend server to scan live services.",
    });
    setBusyScenario(null);
  };

  const handleApproveHitl = async (
    verdictId: string,
    operator: string,
    opts?: { mfaCode?: string; hitlToken?: string }
  ) => {
    setIsHitlActionPending(true);
    if (isLive) {
      try {
        const updated = await approveHitlIncident(
          verdictId,
          operator,
          controlPlaneToken,
          fastHold,
          opts
        );
        await syncLiveState(false);
        setSelectedIncidentId(updated.incident_id);
        setStatusBanner({
          tone: updated.hold_verification?.passed === false ? "warn" : "success",
          text: `Approved by ${operator}: ${updated.execution_status}${
            updated.hold_verification ? ` (verification: ${updated.hold_verification.status})` : ""
          }`,
        });
      } catch (err) {
        setStatusBanner({
          tone: "error",
          text: `Approval failed: ${formatControlPlaneError(err, "Approval failed")}`,
        });
      } finally {
        setIsHitlActionPending(false);
      }
      return;
    }

    setStatusBanner({
      tone: "error",
      text: "Control plane is offline. Cannot execute HITL approval without live backend.",
    });
    setIsHitlActionPending(false);
  };

  const handleRunChaos = async (spec: ChaosExperimentSpec) => {
    if (!isLive) return;
    setIsRunningChaos(true);
    try {
      const res = await runChaosExperiment(spec, controlPlaneToken);
      const diag = await fetchDeveloperDiagnostics(controlPlaneToken);
      setDiagnostics(diag);
      await syncLiveState(false);
      setStatusBanner({
        tone: res.aborted || res.status.includes("blocked") ? "warn" : "success",
        text: `Chaos GameDay ${res.experiment_id} (${res.status}): ${res.summary}`,
      });
    } catch (err) {
      setStatusBanner({
        tone: "error",
        text: `Chaos GameDay failed: ${formatControlPlaneError(err, "Chaos execution failed")}`,
      });
    } finally {
      setIsRunningChaos(false);
    }
  };

  const handleRejectHitl = async (
    verdictId: string,
    operator: string,
    reason: string
  ) => {
    setIsHitlActionPending(true);
    if (isLive) {
      try {
        const updated = await rejectHitlIncident(verdictId, operator, reason, controlPlaneToken);
        await syncLiveState(false);
        setSelectedIncidentId(updated.incident_id);
        setStatusBanner({
          tone: "warn",
          text: `Action declined by ${operator} (${updated.execution_status}); recorded in audit log.`,
        });
      } catch (err) {
        const rawMsg = err instanceof Error ? err.message : "Reject failed";
        const message = rawMsg.startsWith("HTTP 401")
          ? "Unauthorized (401): enter your Operator Token in Settings & Auth."
          : rawMsg;
        setStatusBanner({ tone: "error", text: `Decline action failed: ${message}` });
      } finally {
        setIsHitlActionPending(false);
      }
      return;
    }

    setStatusBanner({
      tone: "error",
      text: "Control plane is offline. Cannot record HITL veto without live backend.",
    });
    setIsHitlActionPending(false);
  };

  const handleSimulate = async (req: SimulateRequest) => {
    setIsSimulating(true);
    setSimError(null);
    if (isLive) {
      try {
        const res = await simulateRemediation(req, controlPlaneToken);
        setSimResult(res);
      } catch (err) {
        setSimError(err instanceof Error ? err.message : "Simulation failed");
      } finally {
        setIsSimulating(false);
      }
      return;
    }

    setSimError("Control plane is offline. Connect to the live backend to run TVK gate simulations.");
    setIsSimulating(false);
  };

  const handleIngestTelemetry = async (
    payload: unknown,
    sourceFormat: "auto" | "simple" | "alertmanager" | "otlp",
    autoHeal: boolean
  ) => {
    if (!isLive) {
      setStatusBanner({
        tone: "warn",
        text: "Connect to the live control plane before pushing telemetry.",
      });
      return;
    }
    setIsIngesting(true);
    try {
      const res = await ingestTelemetryAuto(payload, controlPlaneToken, {
        sourceFormat,
        autoHeal,
        fastHold,
      });
      await syncLiveState(true);
      setStatusBanner({
        tone: "success",
        text: `Ingested live ${res.detected_format} telemetry (${res.node_count} services, ${res.span_count} spans, ${res.alert_count} alerts).`,
      });
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : "Ingestion failed";
      const message = rawMsg.startsWith("HTTP 401")
        ? "Unauthorized (401): enter your Operator Token in Settings & Auth."
        : rawMsg;
      setStatusBanner({ tone: "error", text: `Telemetry ingest failed: ${message}` });
    } finally {
      setIsIngesting(false);
    }
  };

  const handleResetBreakers = async () => {
    if (!isLive) return;
    setIsResettingBreakers(true);
    try {
      const nextRes = await resetResilienceBreakers(controlPlaneToken);
      setDiagnostics((prev) => ({ ...prev, resilienceStatus: nextRes }));
      setStatusBanner({
        tone: "success",
        text: "All target circuit breakers reset to CLOSED.",
      });
    } catch (err) {
      setStatusBanner({
        tone: "error",
        text: `Failed to reset breakers: ${err instanceof Error ? err.message : "unknown error"}`,
      });
    } finally {
      setIsResettingBreakers(false);
    }
  };

  const handleExportEvidencePack = async (incidentId: string) => {
    if (isLive) {
      try {
        const pack = await fetchIncidentEvidencePack(incidentId, controlPlaneToken);
        triggerTextDownload(
          `${incidentId}-evidence-pack.json`,
          JSON.stringify(pack, null, 2),
          "application/json;charset=utf-8"
        );
        setStatusBanner({
          tone: "success",
          text: `Exported verified forensic evidence pack for ${incidentId}.`,
        });
      } catch (err) {
        setStatusBanner({
          tone: "error",
          text: `Evidence pack export failed: ${err instanceof Error ? err.message : "unknown error"}`,
        });
      }
      return;
    }

    setStatusBanner({
      tone: "error",
      text: "Control plane is offline. Connect to the live backend to export forensic packs.",
    });
  };

  const handleExportLedgerChain = async () => {
    if (isLive) {
      try {
        const exported = await exportAuditChain(controlPlaneToken);
        triggerTextDownload(
          "sentinel-poem-ledger-export.json",
          JSON.stringify(exported, null, 2),
          "application/json;charset=utf-8"
        );
        setStatusBanner({
          tone: "success",
          text: `Exported tamper-evident PoEM ledger (${state.ledger.length} entries).`,
        });
      } catch (err) {
        setStatusBanner({
          tone: "error",
          text: `Ledger export failed: ${err instanceof Error ? err.message : "unknown error"}`,
        });
      }
      return;
    }

    setStatusBanner({
      tone: "error",
      text: "Control plane is offline. Connect to the live backend to export the PoEM ledger.",
    });
  };

  const selectedIncident = useMemo(() => {
    if (!state.incidents.length) return null;
    if (selectedIncidentId) {
      const found = state.incidents.find((i) => i.incident_id === selectedIncidentId);
      if (found) return found;
    }
    return state.incidents[0];
  }, [state.incidents, selectedIncidentId]);

  const telemetryAgeSec = useMemo(() => {
    if (!isLive || !state.telemetry.snapshot.captured_at) {
      return null;
    }
    const capturedMs = Date.parse(state.telemetry.snapshot.captured_at);
    if (Number.isNaN(capturedMs)) return null;
    return Math.max(0, (nowMs - capturedMs) / 1000);
  }, [isLive, nowMs, state.telemetry.snapshot.captured_at, state.telemetry.snapshot.nodes.length]);

  const isProdMode = isLive && state.health.environment === "prod";
  const isPushMode =
    isLive &&
    (state.telemetry.snapshot.snapshot_id === "snap-awaiting-ingest" ||
      state.health.environment !== "sandbox");
  const pendingHitlCount = useMemo(
    () =>
      state.incidents.filter(
        (i) => i.execution_status === "pending_hitl" && i.verdict.status === "awaiting_hitl"
      ).length,
    [state.incidents]
  );
  const healthyServiceCount = useMemo(
    () =>
      state.telemetry.snapshot.nodes.filter(
        (n) => n.healthy_replicas > 0 && n.error_rate < 0.05
      ).length,
    [state.telemetry.snapshot.nodes]
  );
  const sloAlertCount = useMemo(
    () =>
      (diagnostics.sloStatus?.services ?? []).filter(
        (s) => s.fast_burn_alert || s.slow_burn_alert || s.latency_slo_breached
      ).length,
    [diagnostics.sloStatus]
  );

  const sectionTitles: Record<ConsoleSection, string> = {
    overview: "Overview",
    topology: "Service Map",
    incidents: "Incidents & Cause",
    hitl: "Safety & Approvals",
    ledger: "Audit Log & Scores",
    resilience: "SLOs & Resilience",
    hardware: "PC & Kernel Audit",
  };

  const showHardware = activeSection === "hardware";
  const showTopology = activeSection === "overview" || activeSection === "topology";
  const showIncidents = activeSection === "overview" || activeSection === "incidents";
  const showHitl = activeSection === "overview" || activeSection === "hitl";
  const showLedger = activeSection === "overview" || activeSection === "ledger";
  const showResilience = activeSection === "resilience";

  const workflowSteps = [
    "1. Monitor Service Map",
    "2. Inspect Root Cause",
    "3. Verify Safety & Approve",
    "4. Review Audit Log",
  ];

  return (
    <div className="flex min-h-screen flex-col bg-[#0F1B2A] text-[#F2F3F3]">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded-md focus:bg-[#FF9900] focus:px-3 focus:py-2 focus:text-xs focus:font-bold focus:text-[#0F141A]"
      >
        Skip to main content
      </a>

      <HeaderBar
        isLive={isLive}
        sseConnected={sseConnected}
        authRequired={authRequired}
        health={state.health}
        capabilities={state.capabilities}
        monitorStatus={state.monitorStatus}
        telemetryAgeSec={telemetryAgeSec}
        ledgerVerify={state.ledgerVerify}
        ledgerCount={state.ledger.length}
        lastVerdictLatencyMs={selectedIncident?.verdict.verified_latency_ms ?? null}
        fastHold={fastHold}
        onToggleFastHold={() => setFastHold((prev) => !prev)}
        autoPoll={autoPoll}
        onToggleAutoPoll={() => setAutoPoll((prev) => !prev)}
        isRefreshing={isRefreshing}
        onRefreshNow={() => void syncLiveState(false)}
        onRetryLive={() => {
          firstProbeRef.current = true;
          setAuthRequired(false);
          void syncLiveState(true);
        }}
        controlPlaneToken={controlPlaneToken}
        onChangeControlPlaneToken={(token) => {
          setAuthRequired(false);
          setControlPlaneToken(token);
          saveControlPlaneToken(token);
        }}
        controlPlaneBaseUrl={controlPlaneBaseUrl}
        onChangeControlPlaneBaseUrl={(url) => {
          const saved = saveControlPlaneBaseUrl(url);
          setControlPlaneBaseUrl(saved);
          firstProbeRef.current = true;
          if (isDesktopApp && window.sentinelDesktop?.setServerUrl) {
            void window.sentinelDesktop.setServerUrl(saved);
          }
        }}
        settingsOpen={settingsOpen}
        onToggleSettings={() => setSettingsOpen((prev) => !prev)}
        mobileMenuOpen={mobileMenuOpen}
        onOpenMobileMenu={() => setMobileMenuOpen(true)}
        guideOpen={guideOpen}
        onOpenGuide={() => setGuideOpen(true)}
        onOpenCommandPalette={() => setPaletteOpen(true)}
        onOpenDevSetup={() => setDevSetupOpen(true)}
        canInstallPwa={Boolean(installPromptEvent)}
        onInstallPwa={() => void handleInstallPwa()}
        isDesktopApp={isDesktopApp}
      />

      <div className="flex min-w-0 flex-1">
        <ConsoleSidebar
          activeSection={activeSection}
          onSelectSection={setActiveSection}
          mobileOpen={mobileMenuOpen}
          onCloseMobile={() => setMobileMenuOpen(false)}
          collapsed={sidebarCollapsed}
          onToggleCollapse={() => setSidebarCollapsed((prev) => !prev)}
          incidentCount={state.incidents.length}
          pendingHitlCount={pendingHitlCount}
          ledgerCount={state.ledger.length}
          sloAlertCount={sloAlertCount}
          onOpenDevSetup={() => setDevSetupOpen(true)}
        />

        <main
          id="main-content"
          tabIndex={-1}
          className="min-w-0 flex-1 space-y-4 px-4 py-4 sm:px-6 focus:outline-none"
        >
          {/* Console Breadcrumb & Page Header */}
          <div className="flex flex-wrap items-end justify-between gap-2 border-b border-[#2A3441] pb-3">
            <div>
              <nav aria-label="Breadcrumb" className="text-xs text-[#94A3B8]">
                <span>Sentinel-PCC</span>
                <span aria-hidden="true" className="mx-1.5 text-[#94A3B8]">/</span>
                <span>Operations Console</span>
                <span aria-hidden="true" className="mx-1.5 text-[#94A3B8]">/</span>
                <span className="text-[#E2E8F0]">{sectionTitles[activeSection]}</span>
              </nav>
              <h1 className="mt-1 text-lg font-semibold tracking-tight text-white">
                {sectionTitles[activeSection]}
              </h1>
            </div>
            <div className="flex items-center gap-2 font-mono text-[11px] text-[#94A3B8]">
              <span>Endpoint:</span>
              <span className="rounded border border-[#2A3441] bg-[#161E2D] px-2 py-0.5 text-[#CBD5E1]">
                {controlPlaneBaseUrl || (typeof window !== "undefined" ? window.location.host : "same-origin")}
              </span>
            </div>
          </div>

          {showHardware ? (
            <SystemDiagnosticsPanel
              controlPlaneToken={controlPlaneToken}
              isLive={isLive}
            />
          ) : (
            <>
              {/* Live Console Summary Strip */}
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <div className="panel-surface px-4 py-3">
              <div className="text-xs text-[#94A3B8]">Healthy Services</div>
              <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-white">
                {healthyServiceCount} / {state.telemetry.snapshot.nodes.length}
              </div>
              <div className="mt-0.5 text-[11px] text-[#94A3B8]">Active with low error rate</div>
            </div>
            <div className="panel-surface px-4 py-3">
              <div className="text-xs text-[#94A3B8]">Needs Your Approval</div>
              <div
                className={`mt-1 font-mono text-lg font-semibold tabular-nums ${
                  pendingHitlCount > 0 ? "text-[#FF9900]" : "text-white"
                }`}
              >
                {pendingHitlCount}
              </div>
              <div className="mt-0.5 text-[11px] text-[#94A3B8]">
                {pendingHitlCount > 0 ? "Waiting for sign-off" : "No actions waiting"}
              </div>
            </div>
            <div className="panel-surface px-4 py-3">
              <div className="text-xs text-[#94A3B8]">Audit Log Entries</div>
              <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-white">
                {state.ledger.length}
              </div>
              <div className="mt-0.5 text-[11px] text-[#94A3B8]">Tamper-evident records</div>
            </div>
            <div className="panel-surface px-4 py-3">
              <div className="text-xs text-[#94A3B8]">Safety Gate Score</div>
              <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-white">
                {state.evalSummary.total_evaluated > 0
                  ? `${safeFixed(state.evalSummary.avg_overall_eval * 100, 1)}%`
                  : "No runs"}
              </div>
              <div className="mt-0.5 text-[11px] text-[#94A3B8]">Deterministic verification</div>
            </div>
          </div>

          <DemoControlBar
            isLive={isLive}
            isProdMode={isProdMode}
            isPushMode={isPushMode}
            shadowMode={state.shadowMode}
            monitorStatus={state.monitorStatus}
            busyScenario={busyScenario}
            statusBanner={statusBanner}
            onTrigger={(scenario) => void handleTriggerScenario(scenario)}
            onScan={() => void handleMonitorScan()}
            onReset={() => void handleResetSandbox()}
            onOpenSimulator={() => openSimulatorForTarget()}
            onOpenTokenSettings={openTokenSettings}
          />

          <PlugAndPlayPanel
            isLive={isLive}
            nodeCount={state.telemetry.snapshot.nodes.length}
            controlPlaneBaseUrl={controlPlaneBaseUrl}
            controlPlaneToken={controlPlaneToken}
            onChangeControlPlaneBaseUrl={(url) => {
              const saved = saveControlPlaneBaseUrl(url);
              setControlPlaneBaseUrl(saved);
              firstProbeRef.current = true;
              if (isDesktopApp && window.sentinelDesktop?.setServerUrl) {
                void window.sentinelDesktop.setServerUrl(saved);
              }
            }}
            onChangeControlPlaneToken={(token) => {
              setControlPlaneToken(token);
              saveControlPlaneToken(token);
            }}
            onConnect={() => {
              firstProbeRef.current = true;
              void syncLiveState(true);
            }}
            onOpenDevSetup={() => setDevSetupOpen(true)}
            onIngestTelemetry={handleIngestTelemetry}
            isIngesting={isIngesting}
          />

          {/* Quiet 4-Step Mental Model Guide */}
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5 rounded-lg border border-[#2A3441] bg-[#161E2D]/55 px-3.5 py-2 text-xs text-[#94A3B8]">
            <span className="font-semibold text-[#E5E7EB]">Workflow:</span>
            {workflowSteps.map((step, idx) => (
              <span key={step} className="inline-flex items-center gap-1.5">
                <span>{step}</span>
                {idx < workflowSteps.length - 1 && (
                  <ChevronRight className="h-3.5 w-3.5 text-[#64748B]" aria-hidden="true" />
                )}
              </span>
            ))}
          </div>

          {activeSection === "overview" && (
            <OperationsGuidePanel controlPlaneBaseUrl={controlPlaneBaseUrl} />
          )}

          {showTopology && (
            <TopologyHealthPanel
              snapshot={state.telemetry.snapshot}
              telemetryHistory={state.telemetryHistory}
              activeIncident={selectedIncident}
              selectedServiceId={selectedServiceId}
              onSelectService={setSelectedServiceId}
              onSimulateService={(serviceId) => openSimulatorForTarget(serviceId)}
            />
          )}

          {(showIncidents || showHitl) && (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
              {showIncidents && (
                <div className={showHitl ? "lg:col-span-6" : "lg:col-span-12"}>
                  <IncidentCausalPanel
                    incidents={state.incidents}
                    selectedIncident={selectedIncident}
                    onSelectIncident={setSelectedIncidentId}
                    snapshot={state.telemetry.snapshot}
                    anomalyReport={state.telemetry.anomaly_report}
                    cachedSpansByIncident={cachedSpansByIncident}
                    isProdMode={isProdMode}
                  />
                </div>
              )}
              {showHitl && (
                <div className={showIncidents ? "lg:col-span-6" : "lg:col-span-12"}>
                  <HitlProofCardPanel
                    incident={selectedIncident}
                    isActionPending={isHitlActionPending}
                    onApprove={(verdictId, op, opts) => void handleApproveHitl(verdictId, op, opts)}
                    onReject={(verdictId, op, reason) =>
                      void handleRejectHitl(verdictId, op, reason)
                    }
                    onExportEvidencePack={(incId) => void handleExportEvidencePack(incId)}
                  />
                </div>
              )}
            </div>
          )}

          {showLedger && (
            <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
              <div className="xl:col-span-4">
                <EvalScorecardPanel
                  evalSummary={state.evalSummary}
                  selectedIncident={selectedIncident}
                  eops={state.eops}
                />
              </div>
              <div className="xl:col-span-8">
                <PoemLedgerPanel
                  entries={state.ledger}
                  verifyResult={state.ledgerVerify}
                  capabilities={state.capabilities}
                  selectedIncidentId={selectedIncident?.incident_id ?? null}
                  onExportChain={() => void handleExportLedgerChain()}
                />
              </div>
            </div>
          )}

          {showResilience && (
            <SloResiliencePanel
              diagnostics={diagnostics}
              nodes={state.telemetry.snapshot.nodes}
              isLive={isLive}
              onResetBreakers={() => void handleResetBreakers()}
              isResettingBreakers={isResettingBreakers}
              onRunChaos={(spec) => void handleRunChaos(spec)}
              isRunningChaos={isRunningChaos}
            />
          )}
            </>
          )}
        </main>
      </div>

      <WhatIfSimulatorModal
        open={simOpen}
        onClose={() => {
          setSimOpen(false);
          setSimResult(null);
          setSimError(null);
        }}
        nodes={state.telemetry.snapshot.nodes}
        eops={state.eops}
        initialTargetId={simTargetId}
        isSimulating={isSimulating}
        result={simResult}
        errorMsg={simError}
        onSimulate={(req) => void handleSimulate(req)}
      />

      <CommandPaletteModal
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        nodes={state.telemetry.snapshot.nodes}
        incidents={state.incidents}
        onSelectSection={setActiveSection}
        onScan={() => void handleMonitorScan()}
        onRefresh={() => void syncLiveState(false)}
        onOpenSimulator={(targetId) => openSimulatorForTarget(targetId)}
        onOpenSetup={() => setDevSetupOpen(true)}
        onOpenGuide={() => setGuideOpen(true)}
        onSelectIncident={setSelectedIncidentId}
      />

      <DevSetupModal
        open={devSetupOpen}
        onClose={() => setDevSetupOpen(false)}
        canInstallPwa={Boolean(installPromptEvent)}
        onInstallPwa={() => void handleInstallPwa()}
        isDesktopApp={isDesktopApp}
      />

      <GuideModal
        open={guideOpen}
        onClose={() => setGuideOpen(false)}
        capabilities={state.capabilities}
        monitorStatus={state.monitorStatus}
      />
    </div>
  );
}

export default App;
