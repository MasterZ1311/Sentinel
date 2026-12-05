import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  approveHitlIncident,
  fetchControlPlaneState,
  loadControlPlaneToken,
  rejectHitlIncident,
  resetDemoSandbox,
  saveControlPlaneToken,
  triggerDemoScenario,
  triggerMonitorScan,
} from "./api";
import { DemoControlBar } from "./components/DemoControlBar";
import { EvalScorecardPanel } from "./components/EvalScorecardPanel";
import { HeaderBar } from "./components/HeaderBar";
import { HitlProofCardPanel } from "./components/HitlProofCardPanel";
import { IncidentCausalPanel } from "./components/IncidentCausalPanel";
import { PoemLedgerPanel } from "./components/PoemLedgerPanel";
import { TopologyHealthPanel } from "./components/TopologyHealthPanel";
import { mockControlPlane } from "./mockData";
import type {
  CausalSpan,
  ControlPlaneState,
  DemoScenarioId,
  IncidentRecord,
} from "./types";

interface StatusBanner {
  tone: "info" | "success" | "warn" | "error";
  text: string;
}

function sortIncidentsNewestFirst(incidents: IncidentRecord[]): IncidentRecord[] {
  return [...incidents].sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
}

export function App() {
  const [state, setState] = useState<ControlPlaneState>(() =>
    mockControlPlane.getSnapshotWithFreshTimestamp()
  );
  const [isLive, setIsLive] = useState<boolean>(false);
  const [autoPoll, setAutoPoll] = useState<boolean>(true);
  const [fastHold, setFastHold] = useState<boolean>(true);
  const [controlPlaneToken, setControlPlaneToken] = useState<string>(() =>
    loadControlPlaneToken()
  );
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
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
  const firstProbeRef = useRef(true);

  const cacheIncidentSpans = useCallback(
    (incidents: IncidentRecord[], currentSpans: CausalSpan[]) => {
      setCachedSpansByIncident((prev) => {
        const next = { ...prev };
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
      setIsRefreshing(true);
      try {
        const next = await fetchControlPlaneState(controlPlaneToken);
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
        if (firstProbeRef.current) {
          setStatusBanner({
            tone: "success",
            text: `Connected to ${next.health.kernel} v${next.health.version} (${next.health.environment || "runtime"}).`,
          });
        }
      } catch {
        setIsLive(false);
        if (firstProbeRef.current) {
          setStatusBanner({
            tone: "warn",
            text: "Control plane unreachable; running interactive Offline Preview simulator.",
          });
        }
      } finally {
        firstProbeRef.current = false;
        setIsRefreshing(false);
      }
    },
    [cacheIncidentSpans, controlPlaneToken]
  );

  // Initial probe on mount
  useEffect(() => {
    void syncLiveState(true);
  }, [syncLiveState]);

  // 1-second clock for TTL freshness badge
  useEffect(() => {
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);

  // Auto-poll loop (every 2.5s when live, every 5s probing /health when offline so starting backend auto-connects)
  useEffect(() => {
    if (!autoPoll) return;
    const intervalMs = isLive ? 2500 : 5000;
    const timer = window.setInterval(() => {
      if (busyScenario !== null || isHitlActionPending) return;
      void syncLiveState(false);
    }, intervalMs);
    return () => window.clearInterval(timer);
  }, [autoPoll, isLive, busyScenario, isHitlActionPending, syncLiveState]);

  const handleTriggerScenario = async (scenario: DemoScenarioId) => {
    setBusyScenario(scenario);
    setStatusBanner({
      tone: "info",
      text: fastHold
        ? `Injecting scenario '${scenario}' (fast hold)...`
        : `Injecting scenario '${scenario}' with 30s Hold-Window Guard...`,
    });

    if (isLive) {
      try {
        const inc = await triggerDemoScenario(scenario, fastHold, controlPlaneToken);
        await syncLiveState(true);
        setSelectedIncidentId(inc.incident_id);
        setStatusBanner({
          tone:
            inc.verdict.status === "approved_auto"
              ? "success"
              : inc.verdict.status === "awaiting_hitl"
              ? "warn"
              : "error",
          text: `${scenario} -> ${inc.verdict.status.toUpperCase()} (${inc.verdict.verified_latency_ms.toFixed(
            2
          )}ms TVK, exec=${inc.execution_status})`,
        });
      } catch (err) {
        const rawMsg = err instanceof Error ? err.message : "Failed to trigger scenario";
        const message = rawMsg.startsWith("HTTP 401")
          ? "Unauthorized (401): enter your X-Control-Plane-Token in the header bar token field."
          : rawMsg;
        setStatusBanner({ tone: "error", text: `Trigger failed: ${message}` });
      } finally {
        setBusyScenario(null);
      }
      return;
    }

    // Offline Preview deterministic simulation
    const { incident, state: nextState } = mockControlPlane.trigger(scenario, fastHold);
    nextState.incidents = sortIncidentsNewestFirst(nextState.incidents);
    setState(nextState);
    cacheIncidentSpans(nextState.incidents, nextState.telemetry.snapshot.spans);
    setSelectedIncidentId(incident.incident_id);
    setStatusBanner({
      tone:
        incident.verdict.status === "approved_auto"
          ? "success"
          : incident.verdict.status === "awaiting_hitl"
          ? "warn"
          : "error",
      text: `[Preview] ${scenario} -> ${incident.verdict.status.toUpperCase()} (${incident.verdict.verified_latency_ms.toFixed(
        2
      )}ms TVK, exec=${incident.execution_status})`,
    });
    setBusyScenario(null);
  };

  const handleResetSandbox = async () => {
    setBusyScenario("reset");
    if (isLive) {
      try {
        await resetDemoSandbox(controlPlaneToken);
        await syncLiveState(true);
        setStatusBanner({
          tone: "success",
          text: "Sandbox reset to healthy baseline (3/3 replicas, normal pool utilization).",
        });
      } catch (err) {
        const rawMsg = err instanceof Error ? err.message : "Reset failed";
        const message = rawMsg.startsWith("HTTP 401")
          ? "Unauthorized (401): enter your X-Control-Plane-Token in the header bar token field."
          : rawMsg;
        setStatusBanner({ tone: "error", text: `Reset failed: ${message}` });
      } finally {
        setBusyScenario(null);
      }
      return;
    }

    const { state: resetState } = mockControlPlane.reset();
    setState(resetState);
    setSelectedIncidentId(null);
    setCachedSpansByIncident({});
    setStatusBanner({
      tone: "success",
      text: "[Preview] Sandbox reset to healthy baseline.",
    });
    setBusyScenario(null);
  };

  const handleMonitorScan = async () => {
    setBusyScenario("scan");
    setStatusBanner({
      tone: "info",
      text: fastHold
        ? "Scanning live telemetry for anomalies (fast hold)..."
        : "Scanning live telemetry with 30s Hold-Window Guard...",
    });

    if (isLive) {
      try {
        const res = await triggerMonitorScan(fastHold, controlPlaneToken);
        await syncLiveState(Boolean(res.incident));
        if (res.incident) {
          setSelectedIncidentId(res.incident.incident_id);
          setStatusBanner({
            tone:
              res.incident.verdict.status === "approved_auto"
                ? "success"
                : res.incident.verdict.status === "awaiting_hitl"
                ? "warn"
                : "error",
            text: `Autonomous scan -> ${res.incident.incident_id} (${res.incident.verdict.status.toUpperCase()}, exec=${res.incident.execution_status})`,
          });
        } else {
          setStatusBanner({
            tone: "success",
            text: `Monitor scan complete: ${res.status} (anomalies=${res.anomalies})`,
          });
        }
      } catch (err) {
        const rawMsg = err instanceof Error ? err.message : "Scan failed";
        const message = rawMsg.startsWith("HTTP 401")
          ? "Unauthorized (401): enter your X-Control-Plane-Token in the header bar token field."
          : rawMsg;
        setStatusBanner({ tone: "error", text: `Monitor scan failed: ${message}` });
      } finally {
        setBusyScenario(null);
      }
      return;
    }

    const { result, state: nextState } = mockControlPlane.scan(fastHold);
    setState(nextState);
    setStatusBanner({
      tone: result.anomalies === 0 ? "success" : "info",
      text: `[Preview] Monitor scan: ${result.status} (anomalies=${result.anomalies})`,
    });
    setBusyScenario(null);
  };

  const handleApproveHitl = async (verdictId: string, operator: string) => {
    setIsHitlActionPending(true);
    if (isLive) {
      try {
        const updated = await approveHitlIncident(
          verdictId,
          operator,
          controlPlaneToken,
          fastHold
        );
        await syncLiveState(false);
        setSelectedIncidentId(updated.incident_id);
        setStatusBanner({
          tone: updated.hold_verification?.passed === false ? "warn" : "success",
          text: `HITL approved by ${operator} -> ${updated.execution_status}${
            updated.hold_verification ? ` (${updated.hold_verification.status})` : ""
          }`,
        });
      } catch (err) {
        const rawMsg = err instanceof Error ? err.message : "Approval failed";
        const message = rawMsg.startsWith("HTTP 401")
          ? "Unauthorized (401): enter your X-Control-Plane-Token in the header bar token field."
          : rawMsg;
        setStatusBanner({ tone: "error", text: `HITL approve failed: ${message}` });
      } finally {
        setIsHitlActionPending(false);
      }
      return;
    }

    const { incident, state: nextState } = mockControlPlane.approve(
      verdictId,
      operator,
      fastHold
    );
    nextState.incidents = sortIncidentsNewestFirst(nextState.incidents);
    setState(nextState);
    if (incident) {
      setSelectedIncidentId(incident.incident_id);
    }
    setStatusBanner({
      tone: "success",
      text: `[Preview] HITL approved by ${operator}; hold-window verified healthy recovery.`,
    });
    setIsHitlActionPending(false);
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
          text: `HITL vetoed by ${operator} (${updated.execution_status}); logged to PoEM ledger.`,
        });
      } catch (err) {
        const rawMsg = err instanceof Error ? err.message : "Reject failed";
        const message = rawMsg.startsWith("HTTP 401")
          ? "Unauthorized (401): enter your X-Control-Plane-Token in the header bar token field."
          : rawMsg;
        setStatusBanner({ tone: "error", text: `HITL veto failed: ${message}` });
      } finally {
        setIsHitlActionPending(false);
      }
      return;
    }

    const { incident, state: nextState } = mockControlPlane.reject(
      verdictId,
      operator,
      reason
    );
    nextState.incidents = sortIncidentsNewestFirst(nextState.incidents);
    setState(nextState);
    if (incident) {
      setSelectedIncidentId(incident.incident_id);
    }
    setStatusBanner({
      tone: "warn",
      text: `[Preview] HITL vetoed by ${operator}; logged to PoEM ledger.`,
    });
    setIsHitlActionPending(false);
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
    if (!isLive) {
      // Preview snapshot stays fresh until user inspects; keep simulated live TTL ~0.4s
      return 0.4;
    }
    const capturedMs = Date.parse(state.telemetry.snapshot.captured_at);
    if (Number.isNaN(capturedMs)) return 0.0;
    return Math.max(0, (nowMs - capturedMs) / 1000);
  }, [isLive, nowMs, state.telemetry.snapshot.captured_at]);

  const isProdMode = isLive && state.health.environment === "prod";

  return (
    <div className="min-h-screen bg-[#0B0F15] text-slate-100">
      <HeaderBar
        isLive={isLive}
        health={state.health}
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
          void syncLiveState(true);
        }}
        controlPlaneToken={controlPlaneToken}
        onChangeControlPlaneToken={(token) => {
          setControlPlaneToken(token);
          saveControlPlaneToken(token);
        }}
      />

      <main className="mx-auto max-w-[1640px] space-y-4 px-4 py-4 sm:px-6">
        <DemoControlBar
          isProdMode={isProdMode}
          monitorStatus={state.monitorStatus}
          busyScenario={busyScenario}
          statusBanner={statusBanner}
          onTrigger={(scenario) => void handleTriggerScenario(scenario)}
          onScan={() => void handleMonitorScan()}
          onReset={() => void handleResetSandbox()}
        />

        <TopologyHealthPanel
          snapshot={state.telemetry.snapshot}
          activeIncident={selectedIncident}
        />

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          <div className="lg:col-span-6">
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
          <div className="lg:col-span-6">
            <HitlProofCardPanel
              incident={selectedIncident}
              isActionPending={isHitlActionPending}
              onApprove={(verdictId, op) => void handleApproveHitl(verdictId, op)}
              onReject={(verdictId, op, reason) =>
                void handleRejectHitl(verdictId, op, reason)
              }
            />
          </div>
        </div>

        {/* Panel 4 & Panel 5: Verification Eval Scorecard + PoEM Tamper-Evident Timeline */}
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
              selectedIncidentId={selectedIncident?.incident_id ?? null}
            />
          </div>
        </div>
      </main>
    </div>
  );
}

export default App;
