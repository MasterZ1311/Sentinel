"""Tests validating AWS EC2 Docker Compose, Caddy, env template, and cloud smoke scripts."""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def test_aws_docker_compose_prod_hardening() -> None:
    compose_path = ROOT / "deploy" / "docker-compose.prod.yml"
    data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))

    services = data["services"]
    networks = data["networks"]

    # Out-of-band sandbox network must be internal-only (no internet / IMDS egress)
    assert networks["sandbox_net"].get("internal") is True

    # Non-root, read-only rootfs, cap_drop ALL, no-new-privileges on app containers
    for svc_name in ("target-sandbox", "controlplane"):
        svc = services[svc_name]
        assert svc["read_only"] is True
        assert "no-new-privileges:true" in svc["security_opt"]
        assert "ALL" in svc["cap_drop"]
        assert "healthcheck" in svc

    cp_env = services["controlplane"]["environment"]
    assert cp_env["SENTINEL_SANDBOX_MODE"] == "${SENTINEL_SANDBOX_MODE:-http}"
    assert cp_env["SENTINEL_REQUIRE_AUTH_FOR_READS"] == "${SENTINEL_REQUIRE_AUTH_FOR_READS:-true}"
    assert cp_env["SENTINEL_TRUST_PROXY_HEADERS"] == "${SENTINEL_TRUST_PROXY_HEADERS:-true}"
    assert cp_env["SENTINEL_REQUIRE_STRONG_SECRETS"] == "${SENTINEL_REQUIRE_STRONG_SECRETS:-true}"

    # Split-UI nginx dashboard must bind only loopback so Caddy remains the single public edge
    assert services["dashboard"]["ports"] == ["127.0.0.1:8080:8080"]


def test_aws_caddyfile_env_and_dockerfile_airlock() -> None:
    caddy = (ROOT / "deploy" / "Caddyfile").read_text(encoding="utf-8")
    assert "reverse_proxy controlplane:8000" in caddy
    assert "health_uri /health" in caddy
    assert "response_header_timeout 90s" in caddy

    env_example = (ROOT / "deploy" / ".env.prod.example").read_text(encoding="utf-8")
    for key in (
        "SENTINEL_ENV=prod",
        "SENTINEL_REQUIRE_STRONG_SECRETS=true",
        "SENTINEL_REQUIRE_AUTH_FOR_READS=true",
        "SENTINEL_TRUST_PROXY_HEADERS=true",
        "SENTINEL_HMAC_SECRET=",
        "SENTINEL_CONTROL_PLANE_TOKEN=",
        "SENTINEL_SANDBOX_TOKEN=",
        "SENTINEL_SANDBOX_MODE=http",
    ):
        assert key in env_example

    cp_dockerfile = (ROOT / "deploy" / "Dockerfile.controlplane").read_text(encoding="utf-8")
    assert "COPY --chown=${UID}:${GID} sandbox/" not in cp_dockerfile
    assert 'SENTINEL_SANDBOX_MODE="http"' in cp_dockerfile

    verify_ps1 = (ROOT / "deploy" / "verify_cloud.ps1").read_text(encoding="utf-8")
    assert "$BaseUrl/api/v1/verify" in verify_ps1
    assert "$unauthVerify.StatusCode -eq 401" in verify_ps1
    assert "-Headers $AuthHeaders" in verify_ps1
