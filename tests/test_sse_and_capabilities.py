"""Tests for truthful runtime capabilities, telemetry trend history, SSE /api/v1/events, and CLI up modes."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sentinel_pcc.app import build_kernel_state, create_app
from sentinel_pcc.cli import main as cli_main


def test_health_and_state_report_truthful_capabilities(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("SENTINEL_ENV", "sandbox")
    monkeypatch.setenv("SENTINEL_SANDBOX_MODE", "memory")
    monkeypatch.setenv("SENTINEL_LLM_PROVIDER", "mock")
    monkeypatch.setenv("SENTINEL_MONITOR_ENABLED", "false")
    monkeypatch.delenv("SENTINEL_MFA_SECRET", raising=False)
    monkeypatch.delenv("SENTINEL_CHECKPOINT_DIR", raising=False)
    monkeypatch.delenv("SENTINEL_CHECKPOINT_S3_BUCKET", raising=False)
    monkeypatch.delenv("SENTINEL_KMS_KEY_ID", raising=False)
    monkeypatch.delenv("SENTINEL_REQUIRE_SIGNED_HITL", raising=False)

    app = create_app(build_kernel_state(ledger_path=":memory:"), wire=True)
    with TestClient(app) as client:
        health = client.get("/health").json()
        caps = health["capabilities"]
        assert caps["sandbox_mode"] == "memory"
        assert caps["llm_provider"] == "mock"
        assert caps["llm_is_live"] is False
        assert caps["mfa_enabled"] is False
        assert caps["worm_checkpoint_active"] is False
        assert caps["worm_checkpoint_mode"] == "none"
        assert caps["autonomous_monitor_running"] is False
        assert caps["demo_endpoints_enabled"] is True

        state = client.get("/api/v1/state").json()
        assert state["capabilities"]["worm_checkpoint_active"] is False
        assert len(state["telemetry_history"]) >= 1

        # Triggering a scenario appends observed trend sample & increments state_version
        r_trig = client.post(
            "/api/v1/demo/trigger",
            headers={"X-Control-Plane-Token": "dev-control-plane-token"},
            json={"scenario": "oom_leak", "fast_hold": True},
        )
        assert r_trig.status_code == 200
        state_after = client.get("/api/v1/state").json()
        assert len(state_after["telemetry_history"]) >= 1

        # Reset clears history and re-seeds current baseline
        r_reset = client.post(
            "/api/v1/demo/reset",
            headers={"X-Control-Plane-Token": "dev-control-plane-token"},
        )
        assert r_reset.status_code == 200
        state_reset = client.get("/api/v1/state").json()
        assert len(state_reset["telemetry_history"]) == 1

    # Now enable optional security controls and verify capabilities reflect them truthfully
    ckpt_dir = tmp_path / "worm_ckpt"
    monkeypatch.setenv("SENTINEL_CHECKPOINT_DIR", str(ckpt_dir))
    monkeypatch.setenv("SENTINEL_MFA_SECRET", "JBSWY3DPEHPK3PXP")
    monkeypatch.setenv("SENTINEL_REQUIRE_SIGNED_HITL", "true")
    monkeypatch.setenv("SENTINEL_REQUIRE_AUTH_FOR_READS", "true")
    app_hardened = create_app(
        build_kernel_state(ledger_path=str(tmp_path / "hardened.db")),
        wire=True,
    )
    with TestClient(app_hardened) as client2:
        h2 = client2.get("/health").json()
        c2 = h2["capabilities"]
        assert c2["worm_checkpoint_active"] is True
        assert c2["worm_checkpoint_mode"] == "local_dir"
        assert c2["mfa_enabled"] is True
        assert c2["signed_hitl_required"] is True
        assert c2["read_auth_required"] is True


def test_sse_events_endpoint_enforces_read_auth_and_emits_state_update(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SENTINEL_ENV", "staging")
    monkeypatch.setenv("SENTINEL_HMAC_SECRET", "staging-hmac-secret-32-bytes-test!")
    monkeypatch.setenv("SENTINEL_CONTROL_PLANE_TOKEN", "staging-operator-token-16c")
    monkeypatch.setenv("SENTINEL_INGEST_TOKEN", "staging-ingest-token-16chars")
    monkeypatch.setenv("SENTINEL_REQUIRE_AUTH_FOR_READS", "true")
    monkeypatch.setenv("SENTINEL_SANDBOX_MODE", "memory")
    monkeypatch.setenv("SENTINEL_LLM_PROVIDER", "mock")
    monkeypatch.setenv("SENTINEL_MONITOR_ENABLED", "false")

    app = create_app(
        build_kernel_state(hmac_secret="staging-hmac-secret-32-bytes-test!", ledger_path=":memory:"),
        wire=True,
    )
    with TestClient(app) as client:
        unauth = client.get("/api/v1/events?once=true")
        assert unauth.status_code == 401

        ingest_denied = client.get(
            "/api/v1/events?once=true",
            headers={"X-Control-Plane-Token": "staging-ingest-token-16chars"},
        )
        assert ingest_denied.status_code == 403

        ok = client.get(
            "/api/v1/events?once=true",
            headers={"X-Control-Plane-Token": "staging-operator-token-16c"},
        )
        assert ok.status_code == 200
        assert ok.headers["content-type"].startswith("text/event-stream")
        assert ok.headers.get("cache-control") == "no-cache"
        assert "event: state_update" in ok.text
        data_line = next(ln for ln in ok.text.splitlines() if ln.startswith("data:"))
        parsed = json.loads(data_line[5:].strip())
        assert parsed["state_version"] >= 1
        assert parsed["capabilities"]["sandbox_mode"] == "memory"


def test_cli_up_defaults_to_http_sandbox_and_supports_live_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spawned: list[tuple[list[str], str]] = []

    class _FakeProc:
        def __init__(self, args: list[str], env: dict[str, str]) -> None:
            self.args = args
            self.env = env
            self.returncode = 0

        def poll(self) -> int | None:
            return None

        def wait(self, timeout: float | None = None) -> int:
            return 0

        def terminate(self) -> None:
            return None

        def kill(self) -> None:
            return None

    def _fake_popen(cmd: list[str], **kwargs: object) -> _FakeProc:
        env = kwargs.get("env")
        assert isinstance(env, dict)
        spawned.append((cmd, env.get("SENTINEL_SANDBOX_MODE", "")))
        return _FakeProc(cmd, env)

    monkeypatch.delenv("SENTINEL_SANDBOX_MODE", raising=False)
    monkeypatch.setattr("sentinel_pcc.cli.subprocess.Popen", _fake_popen)
    monkeypatch.setattr("sentinel_pcc.cli._is_sentinel_healthy", lambda host, port: False)
    monkeypatch.setattr("sentinel_pcc.cli._port_open", lambda host, port: False)
    monkeypatch.setattr("sentinel_pcc.cli._wait_http_ok", lambda *args, **kwargs: True)

    rc_default = cli_main(["up"])
    assert rc_default == 0
    assert len(spawned) == 2
    assert "sandbox.target_app:app" in " ".join(spawned[0][0])
    assert "sentinel_pcc.app:app" in " ".join(spawned[1][0])
    assert spawned[0][1] == "http"
    assert spawned[1][1] == "http"

    spawned.clear()
    rc_live = cli_main(["up", "--live-host"])
    assert rc_live == 0
    assert len(spawned) == 1
    assert "sentinel_pcc.app:app" in " ".join(spawned[0][0])
    assert spawned[0][1] == "live"
    assert sys.executable  # keeps import used
