"""FastAPI route registration for Sentinel-PCC Control Plane & Dashboard UI."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse

from sentinel_pcc.api_schemas import (
    DemoTriggerRequest,
    HitlApproveRequest,
    HitlRejectRequest,
    MonitorScanRequest,
    SimulateRequest,
    TelemetryIngestRequest,
)
from sentinel_pcc.chaos import ChaosExperimentSpec
from sentinel_pcc.orchestrator import _ACTIVE_HOLD_STATUS
from sentinel_pcc.remediation import DoraComplianceHook
from sentinel_pcc.slo import SLOSpec
from sentinel_pcc.telemetry import inspect_system_hardware, normalize_telemetry_payload
from sentinel_pcc.ui_routes import create_ui_router

if TYPE_CHECKING:
    from sentinel_pcc.app import KernelState
    from sentinel_pcc.orchestrator import ControlPlaneOrchestrator


def register_control_plane_routes(
    app: FastAPI,
    ks: KernelState,
    orchestrator: ControlPlaneOrchestrator,
    resolved_telemetry: Any,
    resolved_dora: DoraComplianceHook,
    *,
    dashboard_dist_dir: str | Path | None = None,
) -> None:
    """Register all /api/v1 orchestrator endpoints, SSE event stream, and SPA router."""
    from sentinel_pcc.app import (
        _read_secret_source,
        mark_totp_used,
        require_approver_token_dep,
        require_control_plane_token_dep,
        require_ingest_scope_dep,
        require_read_auth_if_configured as _require_read_auth_if_configured,
        verify_totp_code,
    )

    def _reject_demo_in_prod() -> None:
        if os.getenv("SENTINEL_ENV", "sandbox").lower() == "prod":
            raise HTTPException(status_code=403, detail="Demo endpoints disabled in prod environment")

    api = APIRouter(prefix="/api/v1", tags=["orchestrator"])

    @api.get("/state")
    def get_dashboard_state(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> dict[str, Any]:
        _require_read_auth_if_configured(x_control_plane_token)
        valid, errors = ks.ledger.verify_chain()
        return {
            "snapshot": orchestrator.get_snapshot_payload(),
            "telemetry_history": orchestrator.get_telemetry_history(),
            "inventory": [e.model_dump(mode="json") for e in ks.inventory.list_entries()],
            "eops": [e.model_dump(mode="json") for e in ks.registry.list_eops()],
            "incidents": orchestrator.list_incidents(),
            "ledger": [e.model_dump(mode="json") for e in ks.ledger.list_entries(limit=200)],
            "ledger_verify": {"chain_valid": valid, "errors": errors},
            "eval_summary": ks.tvk.eval_summary(),
            "dora_reports": resolved_dora.list_reports(),
            "monitor_status": orchestrator.get_monitor_status(),
            "shadow_mode": orchestrator.shadow_mode,
            "capabilities": orchestrator.get_capabilities(),
        }

    @api.get("/events")
    async def stream_state_events(
        request: Request,
        once: bool = Query(default=False),
        max_events: int | None = Query(default=None, ge=1, le=500),
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> StreamingResponse:
        """Server-Sent Events stream pushing state versions and observed trend updates."""
        _require_read_auth_if_configured(x_control_plane_token)

        async def _event_generator():
            last_version = 0
            emitted = 0
            while True:
                if await request.is_disconnected():
                    break
                cur_ver = orchestrator.current_state_version()
                event_type = "state_update" if cur_ver != last_version or emitted == 0 else "heartbeat"
                last_version = cur_ver
                payload = {
                    "state_version": cur_ver,
                    "incident_count": len(orchestrator.list_incidents()),
                    "capabilities": orchestrator.get_capabilities(),
                }
                yield f"event: {event_type}\ndata: {json.dumps(payload)}\n\n"
                emitted += 1
                if once or (max_events is not None and emitted >= max_events):
                    break
                await asyncio.to_thread(orchestrator.wait_for_state_change, last_version, 2.5)

        return StreamingResponse(
            _event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @api.get("/host/audit")
    def get_host_system_audit(
        refresh: bool = Query(default=False),
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> dict[str, Any]:
        """Deep host CPU, RAM, storage, SMART, power, firmware, kernel, and lifecycle audit."""
        _require_read_auth_if_configured(x_control_plane_token)
        return inspect_system_hardware(force_refresh=refresh).model_dump(mode="json")

    @api.get("/telemetry/snapshot")
    def get_telemetry_snapshot(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> dict[str, Any]:
        _require_read_auth_if_configured(x_control_plane_token)
        return orchestrator.get_snapshot_payload()

    @api.post("/telemetry/ingest")
    def ingest_telemetry_snapshot(
        req: TelemetryIngestRequest,
        scope: str = Depends(require_ingest_scope_dep),
    ) -> dict[str, Any]:
        if scope == "ingest" and req.auto_heal:
            raise HTTPException(
                status_code=403,
                detail="insufficient_scope: ingest token cannot trigger auto_heal mutations",
            )
        if not hasattr(resolved_telemetry, "ingest"):
            raise HTTPException(
                status_code=400,
                detail="Telemetry push ingest requires SENTINEL_SANDBOX_MODE=push or PushTelemetryAdapter",
            )
        resolved_telemetry.ingest(req.snapshot)
        orchestrator.slo_engine.record_snapshot(req.snapshot)
        orchestrator._record_telemetry_sample(req.snapshot)
        orchestrator.notify_state_changed()
        scan_res = (
            orchestrator.scan_and_heal_once(fast_hold=req.fast_hold, blocking=True)
            if req.auto_heal
            else None
        )
        return {
            "status": "ingested",
            "snapshot_id": req.snapshot.snapshot_id,
            "node_count": len(req.snapshot.nodes),
            "span_count": len(req.snapshot.spans),
            "auto_heal_result": scan_res,
        }

    @api.post("/telemetry/ingest/auto")
    async def ingest_external_telemetry(
        request: Request,
        source_format: Literal["auto", "sentinel", "alertmanager", "otlp", "simple"] = Query(default="auto"),
        auto_heal: bool = Query(default=False),
        fast_hold: bool = Query(default=False),
        scope: str = Depends(require_ingest_scope_dep),
    ) -> dict[str, Any]:
        try:
            body = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from exc

        resolved_format = source_format
        resolved_auto_heal = auto_heal
        resolved_fast_hold = fast_hold
        payload_data: Any = body
        if isinstance(body, dict) and "payload" in body and (
            "source_format" in body or "auto_heal" in body or "fast_hold" in body
        ):
            payload_data = body["payload"]
            if isinstance(body.get("source_format"), str):
                resolved_format = body["source_format"]  # type: ignore[assignment]
            if "auto_heal" in body:
                resolved_auto_heal = bool(body["auto_heal"])
            if "fast_hold" in body:
                resolved_fast_hold = bool(body["fast_hold"])

        if scope == "ingest" and resolved_auto_heal:
            raise HTTPException(
                status_code=403,
                detail="insufficient_scope: ingest token cannot trigger auto_heal mutations",
            )
        if not hasattr(resolved_telemetry, "ingest"):
            raise HTTPException(
                status_code=400,
                detail="Telemetry push ingest requires SENTINEL_SANDBOX_MODE=push or PushTelemetryAdapter",
            )
        try:
            detected_fmt, snap = normalize_telemetry_payload(payload_data, source_format=resolved_format)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"telemetry_normalization_failed:{exc}") from exc

        resolved_telemetry.ingest(snap)
        orchestrator.slo_engine.record_snapshot(snap)
        orchestrator._record_telemetry_sample(snap)
        orchestrator.notify_state_changed()
        scan_res = (
            orchestrator.scan_and_heal_once(fast_hold=resolved_fast_hold, blocking=True)
            if resolved_auto_heal
            else None
        )
        return {
            "status": "ingested",
            "detected_format": detected_fmt,
            "snapshot_id": snap.snapshot_id,
            "node_count": len(snap.nodes),
            "span_count": len(snap.spans),
            "alert_count": len(snap.active_alerts),
            "auto_heal_result": scan_res,
        }

    @api.post("/simulate", dependencies=[Depends(require_control_plane_token_dep)])
    def simulate_remediation_gate(req: SimulateRequest) -> dict[str, Any]:
        return orchestrator.simulate_remediation(req)

    @api.get("/incidents/{incident_id}/evidence-pack")
    def export_incident_evidence_pack(
        incident_id: str,
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> dict[str, Any]:
        _require_read_auth_if_configured(x_control_plane_token)
        return orchestrator.build_evidence_pack(incident_id)

    @api.get("/slos/status")
    def get_slo_status(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> dict[str, Any]:
        _require_read_auth_if_configured(x_control_plane_token)
        snap = orchestrator.telemetry.fetch_snapshot()
        return orchestrator.slo_engine.status_summary(snap)

    @api.post("/slos", dependencies=[Depends(require_control_plane_token_dep)])
    def upsert_slo(spec: SLOSpec) -> dict[str, Any]:
        registered = orchestrator.slo_engine.register_slo(spec)
        return registered.model_dump(mode="json")

    @api.get("/resilience/status")
    def get_resilience_status(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> dict[str, Any]:
        _require_read_auth_if_configured(x_control_plane_token)
        return orchestrator.resilience.status()

    @api.post("/resilience/reset", dependencies=[Depends(require_control_plane_token_dep)])
    def reset_resilience() -> dict[str, Any]:
        orchestrator.resilience.reset_all()
        return {"status": "resilience_reset_ok", **orchestrator.resilience.status()}

    @api.post("/chaos/run", dependencies=[Depends(require_control_plane_token_dep)])
    def run_chaos_gameday(spec: ChaosExperimentSpec) -> dict[str, Any]:
        return orchestrator.run_chaos_experiment(spec)

    @api.get("/chaos/experiments")
    def list_chaos_experiments(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> list[dict[str, Any]]:
        _require_read_auth_if_configured(x_control_plane_token)
        return orchestrator.list_chaos_experiments()

    @api.get("/incidents")
    def list_incidents(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> list[dict[str, Any]]:
        _require_read_auth_if_configured(x_control_plane_token)
        return orchestrator.list_incidents()

    @api.get("/dora/reports")
    def list_dora_reports(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> list[dict[str, Any]]:
        _require_read_auth_if_configured(x_control_plane_token)
        return resolved_dora.list_reports()

    @api.get("/monitor/status")
    def get_monitor_status(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> dict[str, Any]:
        _require_read_auth_if_configured(x_control_plane_token)
        return orchestrator.get_monitor_status()

    @api.post("/monitor/scan", dependencies=[Depends(require_control_plane_token_dep)])
    def scan_monitor(
        req: MonitorScanRequest | None = None,
    ) -> Any:
        resolved = req or MonitorScanRequest()
        res = orchestrator.scan_and_heal_once(
            fast_hold=resolved.fast_hold,
            blocking=True,
            async_hold=resolved.async_hold,
        )
        inc = res.get("incident") if isinstance(res, dict) else None
        if isinstance(inc, dict) and inc.get("execution_status") == _ACTIVE_HOLD_STATUS:
            return JSONResponse(status_code=202, content=res)
        return res

    @api.post("/demo/trigger", dependencies=[Depends(require_control_plane_token_dep)])
    def trigger_demo(
        req: DemoTriggerRequest,
    ) -> dict[str, Any]:
        _reject_demo_in_prod()
        return orchestrator.trigger_scenario(req)

    @api.post("/demo/reset", dependencies=[Depends(require_control_plane_token_dep)])
    def reset_demo() -> dict[str, Any]:
        _reject_demo_in_prod()
        return orchestrator.reset_demo()

    @api.post("/incidents/{verdict_id}/approve")
    def approve_incident(
        verdict_id: str,
        req: HitlApproveRequest | None = None,
        _scope: str = Depends(require_approver_token_dep),
        x_mfa_code: str | None = Header(default=None, alias="X-MFA-Code"),
    ) -> Any:
        resolved_req = req or HitlApproveRequest()
        mfa_secret = _read_secret_source("SENTINEL_MFA_SECRET", "SENTINEL_MFA_SECRET_FILE")
        provided_mfa: str | None = None
        if mfa_secret and mfa_secret.strip():
            provided_mfa = x_mfa_code or resolved_req.mfa_code
            if not verify_totp_code(mfa_secret, provided_mfa, check_replay=True):
                raise HTTPException(status_code=403, detail="mfa_required_or_invalid")
        result = orchestrator.approve_hitl(verdict_id, resolved_req)
        if mfa_secret and mfa_secret.strip() and provided_mfa:
            mark_totp_used(mfa_secret, provided_mfa)
        if result.get("execution_status") == _ACTIVE_HOLD_STATUS:
            return JSONResponse(status_code=202, content=result)
        return result

    @api.post(
        "/incidents/{verdict_id}/reject",
        dependencies=[Depends(require_approver_token_dep)],
    )
    def reject_incident(
        verdict_id: str,
        req: HitlRejectRequest | None = None,
    ) -> dict[str, Any]:
        return orchestrator.reject_hitl(verdict_id, req or HitlRejectRequest())

    app.include_router(api)
    app.include_router(create_ui_router(dashboard_dist_dir))
