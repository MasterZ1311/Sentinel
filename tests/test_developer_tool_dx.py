"""Verification suite for Sentinel-PCC developer-tool ergonomics, PWA serving, CLI commands, and OS launchers."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from sentinel_pcc.app import build_kernel_state, create_app, resolve_csp_header
from sentinel_pcc.cli import (
    __version__,
    _client_host,
    main as cli_main,
    open_console_window,
    render_shell_completion,
)
from sentinel_pcc.plugin import SentinelConfig, create_airlock

REPO_ROOT = Path(__file__).resolve().parent.parent
DASHBOARD_DIST = REPO_ROOT / "dashboard" / "dist"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_cli_version_and_subcommand_help() -> None:
    res_ver = subprocess.run(
        [sys.executable, "-m", "sentinel_pcc.cli", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_ver.returncode == 0
    assert f"sentinel-pcc {__version__}" in res_ver.stdout
    assert "StarletteDeprecationWarning" not in res_ver.stderr
    assert res_ver.stderr.strip() == ""

    import sentinel_pcc

    for export_name in sentinel_pcc.__all__:
        assert getattr(sentinel_pcc, export_name) is not None

    res_help = subprocess.run(
        [sys.executable, "-m", "sentinel_pcc.cli", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_help.returncode == 0
    for cmd in ("up", "open", "status", "doctor", "simulate", "gameday", "completion", "install-launcher"):
        assert cmd in res_help.stdout


@pytest.mark.parametrize(
    ("shell", "expected_marker"),
    [
        ("bash", "complete -F _sentinel_pcc_completions sentinel-pcc"),
        ("zsh", "#compdef sentinel-pcc"),
        ("fish", "complete -c sentinel-pcc -f"),
        ("powershell", "Register-ArgumentCompleter -Native -CommandName 'sentinel-pcc'"),
    ],
)
def test_cli_completion_scripts(shell: str, expected_marker: str, capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli_main(["completion", shell])
    assert rc == 0
    out = capsys.readouterr().out
    assert expected_marker in out
    for subcmd in ("up", "open", "status", "doctor", "verify-ledger", "simulate", "gameday"):
        assert subcmd in out
    assert _client_host("0.0.0.0") == "127.0.0.1"
    assert _client_host("127.0.0.1") == "127.0.0.1"


def test_cli_completion_unknown_shell_rejected() -> None:
    with pytest.raises(ValueError, match="Unsupported shell"):
        render_shell_completion("csh")


def test_cli_open_console_window_validation_and_app_mode(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    with pytest.raises(ValueError):
        open_console_window("javascript:alert(1)")
    with pytest.raises(ValueError):
        open_console_window("file:///etc/passwd")

    launched: list[list[str]] = []
    monkeypatch.setattr("sentinel_pcc.cli.Path.home", classmethod(lambda cls: tmp_path))
    monkeypatch.setattr("sentinel_pcc.cli._find_chromium_app_browser", lambda: "C:/FakeBrowser/msedge.exe")

    def _fake_popen(cmd: list[str], **kwargs: object) -> object:
        launched.append(cmd)
        return object()

    monkeypatch.setattr("sentinel_pcc.cli.subprocess.Popen", _fake_popen)
    mode, target = open_console_window("http://127.0.0.1:8000/")
    assert mode == "app_window"
    assert target == "C:/FakeBrowser/msedge.exe"
    assert len(launched) == 1
    assert "--app=http://127.0.0.1:8000" in launched[0]
    assert "--class=Sentinel-PCC" in launched[0]


def test_cli_install_launcher_dry_run_and_live_output_dir(
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    rc = cli_main(["install-launcher", "--dry-run", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["dry_run"] is True
    assert payload["platform"] in ("windows", "macos", "linux")
    assert len(payload["targets"]) >= 1

    if sys.platform == "win32":
        rc_live = cli_main(["install-launcher", "--output-dir", str(tmp_path), "--json"])
        assert rc_live == 0
        live_payload = json.loads(capsys.readouterr().out)
        assert live_payload["returncode"] == 0
        assert (tmp_path / "Sentinel-PCC.lnk").is_file()
        assert (tmp_path / "Stop Sentinel-PCC.lnk").is_file()


def test_cli_status_unreachable_and_live_server(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    unused_port = _free_port()
    rc_down = cli_main(["status", "--url", f"http://127.0.0.1:{unused_port}", "--json"])
    assert rc_down == 1
    down_payload = json.loads(capsys.readouterr().out)
    assert down_payload["reachable"] is False

    import uvicorn

    monkeypatch.setenv("SENTINEL_ENV", "sandbox")
    monkeypatch.setenv("SENTINEL_SANDBOX_MODE", "memory")
    monkeypatch.setenv("SENTINEL_LLM_PROVIDER", "mock")
    monkeypatch.setenv("SENTINEL_MONITOR_ENABLED", "false")
    app = create_app(build_kernel_state(ledger_path=":memory:"), wire=True)

    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 8.0
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.05)
        assert server.started, "Embedded test uvicorn server failed to start"

        rc_up = cli_main(["status", "--url", f"http://127.0.0.1:{port}", "--json"])
        assert rc_up == 0
        up_payload = json.loads(capsys.readouterr().out)
        assert up_payload["reachable"] is True
        assert up_payload["health"]["status"] == "ok"
        assert up_payload["ledger_verify"]["chain_valid"] is True
        assert up_payload["ledger_auth_required"] is False

        # When read auth is required and no token is given, status must NOT claim ledger is verified
        monkeypatch.setenv("SENTINEL_REQUIRE_AUTH_FOR_READS", "true")
        monkeypatch.delenv("SENTINEL_CONTROL_PLANE_TOKEN", raising=False)
        import io

        buf = io.StringIO()
        buf.isatty = lambda: True  # type: ignore[method-assign]
        monkeypatch.setattr(sys, "stdout", buf)
        rc_auth = cli_main(["status", "--url", f"http://127.0.0.1:{port}"])
        assert rc_auth == 0
        tty_out = buf.getvalue()
        assert "auth required" in tty_out
        assert "PoEM Chain  : verified" not in tty_out
    finally:
        server.should_exit = True
        thread.join(timeout=5)


def test_pwa_assets_service_worker_and_csp_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    if not (DASHBOARD_DIST / "index.html").is_file():
        pytest.skip("dashboard/dist not built yet")

    monkeypatch.setenv("SENTINEL_ENV", "staging")
    monkeypatch.setenv("SENTINEL_HMAC_SECRET", "staging-test-hmac-secret-32-bytes!!")
    monkeypatch.setenv("SENTINEL_CONTROL_PLANE_TOKEN", "staging-cp-token-16chars")
    monkeypatch.setenv("SENTINEL_SANDBOX_MODE", "memory")
    monkeypatch.setenv("SENTINEL_LLM_PROVIDER", "mock")
    monkeypatch.setenv("SENTINEL_MONITOR_ENABLED", "false")
    monkeypatch.setenv("SENTINEL_DASHBOARD_DIST", str(DASHBOARD_DIST))

    app = create_app(
        build_kernel_state(
            hmac_secret="staging-test-hmac-secret-32-bytes!!",
            ledger_path=":memory:",
        ),
        wire=True,
    )
    with TestClient(app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        csp = health.headers.get("content-security-policy", "")
        assert "default-src 'self'" in csp
        assert "worker-src 'self'" in csp
        assert "manifest-src 'self'" in csp

        manifest = client.get("/manifest.webmanifest")
        assert manifest.status_code == 200
        assert manifest.headers["content-type"].startswith("application/manifest+json")
        manifest_json = manifest.json()
        assert manifest_json["short_name"] == "Sentinel-PCC"
        assert any(icon.get("sizes") == "512x512" for icon in manifest_json["icons"])

        sw = client.get("/sw.js")
        assert sw.status_code == 200
        assert sw.headers.get("service-worker-allowed") == "/"
        assert sw.headers.get("cache-control") == "no-cache"
        assert "/api/" in sw.text

        offline = client.get("/offline.html")
        assert offline.status_code == 200
        assert "Offline" in offline.text
        assert "onclick=" not in offline.text
        assert 'href="/"' in offline.text

        # Non-prod CSP allows loopback multi-port endpoints; prod keeps strict 'self' unless overridden
        assert "http://127.0.0.1:*" in csp
        monkeypatch.setenv("SENTINEL_ENV", "prod")
        prod_csp = resolve_csp_header()
        assert "connect-src 'self';" in prod_csp

        icon_png = client.get("/icons/icon-192.png")
        assert icon_png.status_code == 200
        assert icon_png.headers["content-type"].startswith("image/png")

        # Missing PWA/icon files must fail closed with 404 rather than returning SPA index.html
        assert client.get("/nonexistent.webmanifest").status_code == 404
        assert client.get("/nonexistent.icns").status_code == 404


def test_cross_platform_launchers_icons_and_compose_validity(tmp_path: Path) -> None:
    # Icon bundle completeness
    required_icons = [
        REPO_ROOT / "dashboard" / "public" / "icons" / "icon.svg",
        REPO_ROOT / "dashboard" / "public" / "icons" / "icon-192.png",
        REPO_ROOT / "dashboard" / "public" / "icons" / "icon-512.png",
        REPO_ROOT / "dashboard" / "public" / "icons" / "icon-maskable-512.png",
        REPO_ROOT / "dashboard" / "public" / "icons" / "apple-touch-icon.png",
        REPO_ROOT / "dashboard" / "public" / "icons" / "sentinel-pcc.ico",
        REPO_ROOT / "desktop" / "resources" / "icon.png",
        REPO_ROOT / "desktop" / "resources" / "tray.png",
        REPO_ROOT / "desktop" / "resources" / "icon.ico",
        REPO_ROOT / "desktop" / "resources" / "icon.icns",
    ]
    for path in required_icons:
        assert path.is_file() and path.stat().st_size > 0, f"Missing icon asset: {path}"

    # Docker compose YAML should parse without duplicate keys
    compose_raw = (REPO_ROOT / "deploy" / "docker-compose.prod.yml").read_text(encoding="utf-8")
    assert compose_raw.count("internal: true") == 1
    compose_doc = yaml.safe_load(compose_raw)
    assert compose_doc["networks"]["sandbox_net"]["internal"] is True

    # Unix shell scripts, desktop entry, plist, and Caddy/Nginx configs must use LF line endings
    unix_files = [
        REPO_ROOT / "launchers" / "macos" / "Sentinel-PCC.command",
        REPO_ROOT / "launchers" / "macos" / "build_macos_app.sh",
        REPO_ROOT / "launchers" / "macos" / "com.sentinel-pcc.controlplane.plist",
        REPO_ROOT / "launchers" / "linux" / "sentinel-pcc.sh",
        REPO_ROOT / "launchers" / "linux" / "sentinel-pcc.desktop",
        REPO_ROOT / "launchers" / "linux" / "install-linux-app.sh",
    ]
    for uf in unix_files:
        raw_bytes = uf.read_bytes()
        assert b"\r\n" not in raw_bytes, f"Expected LF line endings in {uf}"

    # macOS LaunchAgent plist must be valid XML
    ET.fromstring((REPO_ROOT / "launchers" / "macos" / "com.sentinel-pcc.controlplane.plist").read_text(encoding="utf-8"))

    # Windows PowerShell AST validation + non-destructive -RemoteUrl validation & -Stop isolation
    ps_exe = shutil.which("powershell.exe") or shutil.which("pwsh")
    if ps_exe:
        ps_scripts = [
            REPO_ROOT / "launchers" / "windows" / "Sentinel-PCC.ps1",
            REPO_ROOT / "launchers" / "windows" / "Install-Windows-App.ps1",
            REPO_ROOT / "launchers" / "windows" / "Uninstall-Windows-App.ps1",
        ]
        for script in ps_scripts:
            ast_cmd = (
                "$errs=$null; "
                f"[System.Management.Automation.Language.Parser]::ParseFile('{script}', [ref]$null, [ref]$errs) | Out-Null; "
                "if ($errs.Count -gt 0) { $errs | ForEach-Object { $_.Message }; exit 1 }"
            )
            parsed = subprocess.run([ps_exe, "-NoProfile", "-Command", ast_cmd], capture_output=True, text=True, check=False)
            assert parsed.returncode == 0, f"PowerShell syntax error in {script}: {parsed.stderr or parsed.stdout}"

        env_ps = dict(os.environ)
        env_ps["LOCALAPPDATA"] = str(tmp_path)
        bad_remote = subprocess.run(
            [
                ps_exe,
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(REPO_ROOT / "launchers" / "windows" / "Sentinel-PCC.ps1"),
                "-RemoteUrl",
                "ftp://bad.example",
            ],
            env=env_ps,
            capture_output=True,
            text=True,
            check=False,
        )
        assert bad_remote.returncode != 0
        assert "http://" in (bad_remote.stderr + bad_remote.stdout)

        stop_res = subprocess.run(
            [
                ps_exe,
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(REPO_ROOT / "launchers" / "windows" / "Sentinel-PCC.ps1"),
                "-Stop",
            ],
            env=env_ps,
            capture_output=True,
            text=True,
            check=False,
        )
        assert stop_res.returncode == 0
        assert "No managed Sentinel-PCC background PIDs found" in stop_res.stdout

        # End-to-end headless startup -> /health -> PID file -> -Stop cleanup in isolated LOCALAPPDATA
        ps_port = _free_port()
        ps_up_out = tmp_path / "ps_up.out.log"
        ps_up_err = tmp_path / "ps_up.err.log"
        with ps_up_out.open("w", encoding="utf-8") as fout, ps_up_err.open("w", encoding="utf-8") as ferr:
            up_res = subprocess.run(
                [
                    ps_exe,
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(REPO_ROOT / "launchers" / "windows" / "Sentinel-PCC.ps1"),
                    "-NoSandbox",
                    "-Headless",
                    "-Port",
                    str(ps_port),
                ],
                env=env_ps,
                stdin=subprocess.DEVNULL,
                stdout=fout,
                stderr=ferr,
                timeout=30,
                check=False,
            )
        try:
            out_txt = ps_up_out.read_text(encoding="utf-8", errors="replace")
            err_txt = ps_up_err.read_text(encoding="utf-8", errors="replace")
            assert up_res.returncode == 0, f"Sentinel-PCC.ps1 failed: {err_txt or out_txt}"
            pid_file = tmp_path / "Sentinel-PCC" / "sentinel-pids.json"
            assert pid_file.is_file()
            import httpx

            health_r = httpx.get(f"http://127.0.0.1:{ps_port}/health", timeout=2.0, trust_env=False)
            assert health_r.status_code == 200
            assert health_r.json()["status"] == "ok"
        finally:
            stop_live = subprocess.run(
                [
                    ps_exe,
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(REPO_ROOT / "launchers" / "windows" / "Sentinel-PCC.ps1"),
                    "-Stop",
                ],
                env=env_ps,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            assert stop_live.returncode == 0


def test_airlock_default_ledger_path_never_touches_root_data_and_honors_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = SentinelConfig()
    assert not cfg.ledger_path.startswith("/data/")
    custom_db = tmp_path / "custom_airlock.db"
    monkeypatch.setenv("SENTINEL_ENV", "sandbox")
    monkeypatch.setenv("SENTINEL_LEDGER_PATH", str(custom_db))
    airlock = create_airlock()
    app = airlock.app()
    assert str(app.state.kernel.ledger.db_path) == str(custom_db)
    app.state.kernel.inventory.close()
    app.state.kernel.latch.close()
    app.state.kernel.ledger.close()
    app.state.orchestrator.close()
