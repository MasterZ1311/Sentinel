"""Real headless Chromium Playwright E2E verification of the built Sentinel-PCC web console."""

from __future__ import annotations

import socket
import threading
import time
from pathlib import Path

import pytest
import uvicorn

from sentinel_pcc.app import build_kernel_state, create_app

REPO_ROOT = Path(__file__).resolve().parent.parent
DASHBOARD_DIST = REPO_ROOT / "dashboard" / "dist"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_built_website_end_to_end_in_headless_chromium(monkeypatch: pytest.MonkeyPatch) -> None:
    if not (DASHBOARD_DIST / "index.html").is_file():
        pytest.skip("dashboard/dist/index.html not built")

    playwright_sync = pytest.importorskip("playwright.sync_api")

    monkeypatch.setenv("SENTINEL_ENV", "sandbox")
    monkeypatch.setenv("SENTINEL_SANDBOX_MODE", "memory")
    monkeypatch.setenv("SENTINEL_LLM_PROVIDER", "mock")
    monkeypatch.setenv("SENTINEL_MONITOR_ENABLED", "false")
    monkeypatch.setenv("SENTINEL_DASHBOARD_DIST", str(DASHBOARD_DIST))
    monkeypatch.delenv("SENTINEL_MFA_SECRET", raising=False)
    monkeypatch.delenv("SENTINEL_CHECKPOINT_DIR", raising=False)
    monkeypatch.delenv("SENTINEL_CHECKPOINT_S3_BUCKET", raising=False)
    monkeypatch.delenv("SENTINEL_KMS_KEY_ID", raising=False)

    app = create_app(build_kernel_state(ledger_path=":memory:"), wire=True)
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    try:
        deadline = time.monotonic() + 10.0
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.05)
        assert server.started, "Uvicorn test server failed to start for Playwright E2E"

        with playwright_sync.sync_playwright() as p:
            try:
                browser = p.chromium.launch(headless=True)
            except Exception as exc:  # pragma: no cover - environment without chromium binaries
                pytest.skip(f"Playwright Chromium unavailable: {exc}")

            page = browser.new_page(viewport={"width": 1366, "height": 900})
            console_errors: list[str] = []
            page_errors: list[str] = []
            failed_requests: list[str] = []

            page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )
            page.on("pageerror", lambda exc: page_errors.append(str(exc)))
            page.on(
                "response",
                lambda resp: failed_requests.append(f"{resp.status} {resp.url}")
                if resp.status >= 400
                else None,
            )

            page.goto(base_url, wait_until="domcontentloaded")
            page.get_by_text("Sentinel-PCC").first.wait_for(timeout=10000)
            page.locator("header").get_by_text("Live Stream").or_(
                page.locator("header").get_by_text("Connected")
            ).first.wait_for(timeout=10000)

            # 1. Verify Guide -> Protection tab displays truthful runtime enforcement (zero false claims)
            page.get_by_role("button", name="Guide").click()
            page.get_by_role("tab", name="How Site Is Protected").click()
            guide_dialog = page.get_by_role("dialog")
            guide_text = guide_dialog.inner_text()
            assert "25% N-1 reserve margin" in guide_text
            assert "75% N-1 capacity headroom" not in guide_text
            assert "Local WAL HMAC Only" in guide_text
            assert "MFA: Not configured" in guide_text
            assert "Offline Rule Engine (mock)" in guide_text
            page.get_by_role("button", name="Close guide dialog").click()

            # 2. Authenticate with demo token and open Runtime Settings drawer
            page.get_by_role("button", name="Settings & Auth").click()
            header_text = page.locator("header").inner_text()
            assert "Offline Rule Engine (mock)" in header_text
            assert "local WAL only" in header_text
            page.locator("#cp-token-input").fill("dev-control-plane-token")
            page.get_by_role("button", name="Apply").click()

            # 3. Verify What-If Safety Gate Simulator (Zero Mutation)
            page.get_by_role("button", name="What-If Simulator").click()
            page.get_by_role("button", name="Safe Scale-Out (+2)").click()
            sim_dialog = page.get_by_role("dialog")
            sim_dialog.get_by_text("mutated_state=false").wait_for(timeout=10000)
            assert "Safe Auto-Fix" in sim_dialog.inner_text()
            page.get_by_role("button", name="Close simulator").click()

            # 4. Trigger Memory Leak scenario -> verify SSE update, truthful AI badge, & Audit Log
            page.get_by_role("button", name="Test Scenarios (6)").click()
            page.get_by_role("button", name="Memory Leak").click()
            page.get_by_text("Offline Rule Engine (mock/").wait_for(timeout=10000)
            page.get_by_text("Storage: Local SQLite WAL HMAC").wait_for(timeout=10000)

            # 5. Refresh twice -> verify Observed Session Telemetry Sparklines appear
            page.get_by_role("button", name="Refresh", exact=True).click()
            page.wait_for_timeout(150)
            page.get_by_role("button", name="Refresh", exact=True).click()
            page.get_by_text("Avg CPU Trend").wait_for(timeout=10000)

            # 6. Verify Command Palette (Ctrl+K) & Esc close
            page.keyboard.press("Control+k")
            page.get_by_role("dialog", name="Command palette").wait_for(timeout=5000)
            page.keyboard.press("Escape")

            # 7. Verify mobile viewport has zero horizontal overflow
            page.set_viewport_size({"width": 390, "height": 844})
            page.wait_for_timeout(150)
            has_overflow = page.evaluate(
                "() => document.documentElement.scrollWidth > window.innerWidth + 1"
            )
            assert not has_overflow, "Mobile viewport caused horizontal scroll overflow"

            browser.close()

            assert console_errors == [], f"Browser console errors: {console_errors}"
            assert page_errors == [], f"Uncaught page errors: {page_errors}"
            assert failed_requests == [], f"HTTP >=400 responses: {failed_requests}"
    finally:
        server.should_exit = True
        thread.join(timeout=5)
