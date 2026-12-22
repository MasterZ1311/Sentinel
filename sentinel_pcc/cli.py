"""Plug-and-play CLI for Sentinel-PCC: up, open, status, doctor, verify-ledger, simulate, completion, install-launcher."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse
import webbrowser
from datetime import timedelta
from pathlib import Path
from typing import Any

__version__ = "0.1.0"

_DEFAULT_HMAC_SECRET = "dev-local-change-in-prod-32bytes"
_SUBCOMMANDS = (
    "up",
    "open",
    "status",
    "init",
    "check",
    "serve",
    "doctor",
    "verify-ledger",
    "simulate",
    "sign-hitl",
    "hitl",
    "gameday",
    "completion",
    "install-launcher",
)


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _use_color() -> bool:
    return sys.stdout.isatty() and not os.getenv("NO_COLOR")


def _style(text: str, code: str) -> str:
    if not _use_color():
        return text
    return f"\033[{code}m{text}\033[0m"


def _emit_output(payload: dict[str, Any], *, as_json: bool, human_lines: list[str] | None = None) -> None:
    if as_json or not sys.stdout.isatty() or human_lines is None:
        print(json.dumps(payload, indent=2))
        return
    for line in human_lines:
        print(line)


def _read_env_or_file(var_name: str, file_var: str | None = None) -> str:
    val = os.getenv(var_name, "").strip()
    if val:
        return val
    if file_var:
        p = os.getenv(file_var, "").strip()
        if p and Path(p).is_file():
            return Path(p).read_text(encoding="utf-8").strip()
    return ""


def _resolve_hmac_secret(raw_secret: str | None, env_name: str) -> str:
    if raw_secret:
        return raw_secret
    return _read_env_or_file(env_name, f"{env_name}_FILE") or _DEFAULT_HMAC_SECRET


def _validate_http_url(url: str) -> str:
    cleaned = url.strip().rstrip("/")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid HTTP/HTTPS URL: {url}")
    return cleaned


def _find_chromium_app_browser() -> str | None:
    if sys.platform == "win32":
        candidates = [
            Path(os.getenv("ProgramFiles(x86)", "")) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
            Path(os.getenv("ProgramFiles", "")) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
            Path(os.getenv("LOCALAPPDATA", "")) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
            Path(os.getenv("ProgramFiles", "")) / "Google" / "Chrome" / "Application" / "chrome.exe",
            Path(os.getenv("ProgramFiles(x86)", "")) / "Google" / "Chrome" / "Application" / "chrome.exe",
            Path(os.getenv("LOCALAPPDATA", "")) / "Google" / "Chrome" / "Application" / "chrome.exe",
        ]
        for cand in candidates:
            if str(cand) and cand.is_file():
                return str(cand)
    elif sys.platform == "darwin":
        for app_path in (
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        ):
            if Path(app_path).is_file():
                return app_path
    else:
        for cmd in ("google-chrome", "chromium", "chromium-browser", "microsoft-edge"):
            found = shutil.which(cmd)
            if found:
                return found
    return None


def open_console_window(url: str, *, browser_only: bool = False) -> tuple[str, str]:
    """Open Sentinel-PCC UI in standalone desktop app mode or system default browser."""
    safe_url = _validate_http_url(url)
    if not browser_only:
        app_browser = _find_chromium_app_browser()
        if app_browser:
            profile_dir = Path.home() / ".sentinel-pcc" / "webview-profile"
            profile_dir.mkdir(parents=True, exist_ok=True)
            subprocess.Popen(
                [
                    app_browser,
                    f"--app={safe_url}",
                    f"--user-data-dir={profile_dir}",
                    "--window-size=1400,900",
                    "--class=Sentinel-PCC",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return ("app_window", app_browser)
    webbrowser.open(safe_url)
    return ("default_browser", safe_url)


def run_doctor(config_path: str | None = None) -> dict[str, Any]:
    """Run an automated readiness & security audit against config YAML and runtime environment."""
    from sentinel_pcc.plugin import SentinelConfig

    checks: list[dict[str, Any]] = []
    cfg: SentinelConfig | None = None
    if config_path and Path(config_path).is_file():
        cfg = SentinelConfig.from_yaml(config_path)

    env_name = (os.getenv("SENTINEL_ENV") or (cfg.environment if cfg else "sandbox")).lower()
    min_hmac_len = 32 if env_name == "prod" else 16
    hmac_val = _read_env_or_file("SENTINEL_HMAC_SECRET", "SENTINEL_HMAC_SECRET_FILE")
    hmac_ok = bool(hmac_val and hmac_val != _DEFAULT_HMAC_SECRET and len(hmac_val) >= min_hmac_len)
    checks.append(
        {
            "check": "hmac_secret_strength",
            "weight": 20,
            "passed": hmac_ok,
            "detail": f"Strong non-default HMAC secret configured (>={min_hmac_len} chars)"
            if hmac_ok
            else f"Set SENTINEL_HMAC_SECRET (or *_FILE) >= {min_hmac_len} chars before {env_name or 'staging/prod'}",
        }
    )

    cp_tok = _read_env_or_file("SENTINEL_CONTROL_PLANE_TOKEN", "SENTINEL_CONTROL_PLANE_TOKEN_FILE")
    ing_tok = _read_env_or_file("SENTINEL_INGEST_TOKEN", "SENTINEL_INGEST_TOKEN_FILE")
    app_tok = _read_env_or_file("SENTINEL_APPROVER_TOKEN", "SENTINEL_APPROVER_TOKEN_FILE")
    min_tok_len = 16 if env_name == "prod" else 1
    toks_valid = all(len(t) >= min_tok_len for t in (cp_tok, ing_tok, app_tok)) and len({cp_tok, ing_tok, app_tok}) == 3
    read_auth_raw = os.getenv("SENTINEL_REQUIRE_AUTH_FOR_READS", "").strip().lower()
    read_auth_ok = (
        (env_name == "prod" and read_auth_raw not in ("0", "false", "no"))
        or (env_name == "staging" and read_auth_raw in ("1", "true", "yes"))
        or (env_name not in ("prod", "staging"))
    )
    split_ok = bool(toks_valid and read_auth_ok)
    checks.append(
        {
            "check": "split_auth_scopes",
            "weight": 20,
            "passed": split_ok,
            "detail": "Distinct CONTROL_PLANE, INGEST, and APPROVER bearer scopes & read auth configured"
            if split_ok
            else (
                "Enable SENTINEL_REQUIRE_AUTH_FOR_READS=true in staging or remove false override in prod"
                if toks_valid and not read_auth_ok
                else f"Configure separate SENTINEL_CONTROL_PLANE_TOKEN, SENTINEL_INGEST_TOKEN, and SENTINEL_APPROVER_TOKEN (>={min_tok_len} chars)"
            ),
        }
    )

    mfa_ok = bool(_read_env_or_file("SENTINEL_MFA_SECRET", "SENTINEL_MFA_SECRET_FILE"))
    signed_hitl_ok = os.getenv("SENTINEL_REQUIRE_SIGNED_HITL", "").strip().lower() in ("1", "true", "yes")
    checks.append(
        {
            "check": "hitl_mfa_and_signing",
            "weight": 15,
            "passed": mfa_ok and signed_hitl_ok,
            "detail": "TOTP MFA + SENTINEL_REQUIRE_SIGNED_HITL enforced"
            if (mfa_ok and signed_hitl_ok)
            else "Enable SENTINEL_MFA_SECRET + SENTINEL_REQUIRE_SIGNED_HITL=true for cryptographic operator proof",
        }
    )

    worm_ok = bool(
        os.getenv("SENTINEL_CHECKPOINT_DIR", "").strip()
        or os.getenv("SENTINEL_CHECKPOINT_S3_BUCKET", "").strip()
        or os.getenv("SENTINEL_KMS_KEY_ID", "").strip()
    )
    worm_mode = (
        "S3/KMS checkpointing"
        if (
            os.getenv("SENTINEL_CHECKPOINT_S3_BUCKET", "").strip()
            or os.getenv("SENTINEL_KMS_KEY_ID", "").strip()
        )
        else "Local directory checkpointing"
    )
    checks.append(
        {
            "check": "worm_ledger_checkpoints",
            "weight": 15,
            "passed": worm_ok,
            "detail": f"{worm_mode} configured for external PoEM ledger checkpoints"
            if worm_ok
            else "Set SENTINEL_CHECKPOINT_DIR, SENTINEL_CHECKPOINT_S3_BUCKET, or SENTINEL_KMS_KEY_ID",
        }
    )

    webhook_ok = True
    webhook_detail = "Actuator not using external webhooks"
    if cfg and cfg.actuator.mode == "webhook":
        url = os.getenv("SENTINEL_ACTUATOR_WEBHOOK_URL") or (cfg.actuator.webhook_url or "")
        allow_hosts = os.getenv("SENTINEL_WEBHOOK_ALLOWED_HOSTS", "").strip()
        webhook_ok = url.startswith("https://") and bool(allow_hosts)
        webhook_detail = (
            f"Webhook HTTPS + allowlist ({allow_hosts}) verified"
            if webhook_ok
            else "Set https:// webhook_url and SENTINEL_WEBHOOK_ALLOWED_HOSTS allowlist"
        )
    checks.append(
        {
            "check": "webhook_ssrf_allowlist",
            "weight": 15,
            "passed": webhook_ok,
            "detail": webhook_detail,
        }
    )

    eop_count = len(cfg.eops) if cfg else 4
    service_count = len(cfg.services) if cfg else 4
    eop_ok = eop_count > 0 or bool(cfg and cfg.eops_file)
    checks.append(
        {
            "check": "services_and_eop_coverage",
            "weight": 15,
            "passed": eop_ok,
            "detail": f"Configured {service_count} services and EOP catalog",
        }
    )

    score = sum(c["weight"] for c in checks if c["passed"])
    recommendations = [c["detail"] for c in checks if not c["passed"]]
    return {
        "status": "ready" if score >= 85 else "needs_hardening",
        "environment": env_name,
        "readiness_score": score,
        "shadow_mode": bool(
            (cfg.guardrails.shadow_mode if cfg else False)
            or os.getenv("SENTINEL_SHADOW_MODE", "").strip().lower() in ("1", "true", "yes")
        ),
        "checks": checks,
        "recommendations": recommendations,
    }


def _run_cli_simulation(args: argparse.Namespace) -> dict[str, Any]:
    from sentinel_pcc.contracts import (
        ActionType,
        CausalProofBundle,
        CausalSpan,
        FaultDomain,
        RemediationIntent,
        ServiceNode,
        TelemetrySnapshot,
        utc_now,
    )
    from sentinel_pcc.extensions import build_default_registry
    from sentinel_pcc.latch import ErlangRecurrenceLatch
    from sentinel_pcc.ledger import PoEMLedger
    from sentinel_pcc.plugin import SentinelConfig
    from sentinel_pcc.taint import SignedInventoryRegistry
    from sentinel_pcc.tvk import TrustedVerificationKernel

    hmac_secret = _resolve_hmac_secret(args.hmac_secret, "SENTINEL_HMAC_SECRET")
    inv = SignedInventoryRegistry(signing_secret=hmac_secret)
    reg = build_default_registry(inv)
    alpha = 0.75
    ttl = 10.0
    latch = ErlangRecurrenceLatch(max_r=3, window_sec=300)
    if args.config:
        cfg = SentinelConfig.from_yaml(args.config)
        cfg.apply_to_registry(reg, inv, base_dir=Path(args.config).resolve().parent)
        alpha = float(cfg.guardrails.alpha)
        ttl = float(cfg.guardrails.ttl_seconds)
        latch = ErlangRecurrenceLatch(max_r=cfg.guardrails.latch_max_r, window_sec=cfg.guardrails.latch_window_sec)

    ledger = PoEMLedger(db_path=":memory:", hmac_secret=hmac_secret)
    tvk = TrustedVerificationKernel(inv, reg, ledger, latch, alpha=alpha, ttl_seconds=ttl)

    now = utc_now()
    if args.snapshot:
        snap = TelemetrySnapshot.model_validate_json(Path(args.snapshot).read_text(encoding="utf-8"))
        snap = snap.model_copy(update={"captured_at": now})
    else:
        verified_entry = inv.get_verified(args.target)
        default_sha = args.git_sha or (verified_entry.allowed_git_shas[0] if verified_entry else "a1b2c3d4")
        span_id = "sp-cli-root"
        snap = TelemetrySnapshot(
            snapshot_id="snap-cli-sim",
            captured_at=now,
            nodes=[
                ServiceNode(
                    service_id=args.target,
                    node_type="database" if "db" in args.target else "service",
                    replicas=args.replicas,
                    healthy_replicas=args.healthy_replicas,
                    cpu_util=args.cpu,
                    mem_util=args.mem,
                    p99_latency_ms=260.0,
                    error_rate=0.04,
                    active_connections=35,
                    max_connections=200,
                    current_git_sha=default_sha,
                )
            ],
            edges=[],
            spans=[
                CausalSpan(
                    span_id=span_id,
                    parent_span_id=None,
                    service_id=args.target,
                    timestamp=now - timedelta(seconds=2),
                    metric_key=f"{args.target}.mem_util",
                    metric_value=args.mem,
                    anomaly_zscore=4.2,
                )
            ],
            active_alerts=[f"CLI What-If simulation on {args.target}"],
        )

    domain = FaultDomain(args.fault_domain)
    eop_id = args.eop_id or next(
        (e.eop_id for e in reg.list_eops() if e.fault_domain == domain),
        "EOP-OOM-CLAMP",
    )
    target_node = next((n for n in snap.nodes if n.service_id == args.target), None)
    sha = args.git_sha or (target_node.current_git_sha if target_node else "a1b2c3d4")
    root_span = next((s for s in snap.spans if s.service_id == args.target), snap.spans[0])

    bundle = CausalProofBundle(
        incident_id="inc-cli-sim",
        fault_domain=domain,
        root_service_id=args.target,
        symptom_service_id=args.target,
        causal_path=[args.target],
        cited_span_ids=[root_span.span_id],
        cited_metric_keys=[root_span.metric_key],
        summary=args.summary,
        intent=RemediationIntent(
            target_id=args.target,
            eop_id=eop_id,
            action_type=ActionType(args.action),
            target_git_sha=sha,
            replica_delta=args.replicas_delta,
            shed_pct=args.shed_pct,
            estimated_load_shift_pct=max(args.shed_pct, 0.2),
            pre_signed_rollback_token="rbk-cli-sim",
        ),
        ai_model="cli-what-if-simulator",
        retry_count=0,
    )
    return tvk.simulate(bundle, snap, now_ts=now)


def render_shell_completion(shell: str) -> str:
    """Return bash, zsh, fish, or powershell completion script for sentinel-pcc."""
    cmds = " ".join(_SUBCOMMANDS)
    flags = (
        "--help --version --json --config --host --port --sandbox-port "
        "--no-sandbox --live-host --open --app --browser --url --token --dry-run --output-dir"
    )
    if shell == "bash":
        return (
            "_sentinel_pcc_completions() {\n"
            '  local cur="${COMP_WORDS[COMP_CWORD]}"\n'
            '  if [[ ${COMP_CWORD} -eq 1 ]]; then\n'
            f'    COMPREPLY=( $(compgen -W "{cmds}" -- "${{cur}}") )\n'
            "    return 0\n"
            "  fi\n"
            f'  COMPREPLY=( $(compgen -W "{flags}" -- "${{cur}}") )\n'
            "}\n"
            "complete -F _sentinel_pcc_completions sentinel-pcc\n"
        )
    if shell == "zsh":
        return (
            "#compdef sentinel-pcc\n"
            "_sentinel_pcc() {\n"
            "  local -a subcmds\n"
            "  subcmds=(\n"
            "    'up:Start Sentinel-PCC control plane & optional sandbox'\n"
            "    'open:Open running Sentinel-PCC console in native app window or browser'\n"
            "    'status:Inspect live control plane health and ledger chain integrity'\n"
            "    'init:Generate starter sentinel.yaml'\n"
            "    'check:Validate sentinel.yaml'\n"
            "    'serve:Run Sentinel-PCC control plane server'\n"
            "    'doctor:Audit security and production readiness'\n"
            "    'verify-ledger:Verify PoEM SQLite HMAC chain'\n"
            "    'simulate:Non-mutating What-If check across 5 TVK gates'\n"
            "    'sign-hitl:Sign operator HITL approval token'\n"
            "    'hitl:Approve or reject a pending HITL remediation'\n"
            "    'gameday:Run bounded Chaos GameDay experiment'\n"
            "    'completion:Generate shell completion scripts'\n"
            "    'install-launcher:Install OS desktop/menu app launcher'\n"
            "  )\n"
            "  _describe 'command' subcmds\n"
            "}\n"
            "_sentinel_pcc \"$@\"\n"
        )
    if shell == "fish":
        lines = ["complete -c sentinel-pcc -f"]
        for c in _SUBCOMMANDS:
            lines.append(f"complete -c sentinel-pcc -n '__fish_use_subcommand' -a '{c}'")
        for fl in ("help", "version", "json", "config", "host", "port", "open", "app", "browser", "url", "token", "dry-run", "output-dir", "no-sandbox", "live-host"):
            lines.append(f"complete -c sentinel-pcc -l '{fl}'")
        return "\n".join(lines) + "\n"
    if shell == "powershell":
        quoted = ", ".join(f"'{c}'" for c in _SUBCOMMANDS)
        quoted_flags = ", ".join(f"'{f}'" for f in flags.split())
        return (
            "Register-ArgumentCompleter -Native -CommandName 'sentinel-pcc' -ScriptBlock {\n"
            "  param($wordToComplete, $commandAst, $cursorPosition)\n"
            f"  $cmds = @({quoted})\n"
            f"  $flags = @({quoted_flags})\n"
            "  $pool = if ($wordToComplete -like '-*') { $flags } else { $cmds }\n"
            "  $pool | Where-Object { $_ -like \"$wordToComplete*\" } | ForEach-Object {\n"
            "    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n"
            "  }\n"
            "}\n"
        )
    raise ValueError(f"Unsupported shell: {shell}")


def install_native_launcher(*, output_dir: str | None = None, dry_run: bool = False) -> dict[str, Any]:
    """Install OS-native Windows/macOS/Linux app launcher or report dry-run plan."""
    root = _repo_root()
    plat = sys.platform
    if plat == "win32":
        installer = root / "launchers" / "windows" / "Install-Windows-App.ps1"
        if output_dir:
            planned = [
                str(Path(output_dir) / "Sentinel-PCC.lnk"),
                str(Path(output_dir) / "Stop Sentinel-PCC.lnk"),
            ]
        else:
            start_dir = Path(os.getenv("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Sentinel-PCC"
            planned = [
                str(Path.home() / "Desktop" / "Sentinel-PCC.lnk"),
                str(start_dir / "Sentinel-PCC.lnk"),
                str(start_dir / "Stop Sentinel-PCC.lnk"),
            ]
        if dry_run:
            return {"platform": "windows", "dry_run": True, "installer": str(installer), "targets": planned}
        cmd = [
            "powershell.exe",
            "-NoLogo",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(installer),
        ]
        if output_dir:
            cmd.extend(["-OutputDir", str(output_dir), "-SkipRegistry"])
        proc = subprocess.run(cmd, check=False, capture_output=True, text=True)
        return {
            "platform": "windows",
            "dry_run": False,
            "returncode": proc.returncode,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
            "targets": planned,
        }
    if plat == "darwin":
        builder = root / "launchers" / "macos" / "build_macos_app.sh"
        dest_dir = Path(output_dir) if output_dir else (root / "dist")
        planned = [str(dest_dir / "Sentinel-PCC.app")]
        if dry_run:
            return {"platform": "macos", "dry_run": True, "installer": str(builder), "targets": planned}
        cmd = ["bash", str(builder), "--output", str(dest_dir)]
        if not output_dir:
            cmd.append("--install")
        proc = subprocess.run(cmd, check=False, capture_output=True, text=True)
        return {
            "platform": "macos",
            "dry_run": False,
            "returncode": proc.returncode,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
            "targets": planned,
        }
    installer_sh = root / "launchers" / "linux" / "install-linux-app.sh"
    apps_dir = Path(output_dir) if output_dir else (Path(os.getenv("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "applications")
    planned = [str(apps_dir / "sentinel-pcc.desktop")]
    if dry_run:
        return {"platform": "linux", "dry_run": True, "installer": str(installer_sh), "targets": planned}
    cmd_lnx = ["bash", str(installer_sh)]
    if output_dir:
        cmd_lnx.extend(["--output-dir", str(output_dir)])
    proc = subprocess.run(cmd_lnx, check=False, capture_output=True, text=True)
    return {
        "platform": "linux",
        "dry_run": False,
        "returncode": proc.returncode,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
        "targets": planned,
    }


def _client_host(host: str) -> str:
    cleaned = host.strip()
    if cleaned in ("0.0.0.0", "::", "[::]", ""):
        return "127.0.0.1"
    return cleaned


def _probe_live_status(base_url: str, token: str | None = None) -> dict[str, Any]:
    import httpx

    safe_url = _validate_http_url(base_url)
    headers = {"X-Control-Plane-Token": token.strip()} if token and token.strip() else {}
    with httpx.Client(base_url=safe_url, timeout=3.0, trust_env=False) as client:
        r_health = client.get("/health")
        r_health.raise_for_status()
        health = r_health.json()
        ledger_verify: dict[str, Any] | None = None
        monitor_status: dict[str, Any] | None = None
        r_lv = client.get("/api/v1/ledger/verify", headers=headers)
        if r_lv.status_code == 200:
            ledger_verify = r_lv.json()
        r_ms = client.get("/api/v1/monitor/status", headers=headers)
        if r_ms.status_code == 200:
            monitor_status = r_ms.json()
    return {
        "reachable": True,
        "url": safe_url,
        "health": health,
        "ledger_verify": ledger_verify,
        "ledger_auth_required": ledger_verify is None,
        "monitor_status": monitor_status,
    }


def _wait_http_ok(url: str, timeout_sec: float = 15.0, proc: subprocess.Popen[Any] | None = None) -> bool:
    import httpx

    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            return False
        try:
            r = httpx.get(url, timeout=0.6, trust_env=False)
            if r.status_code == 200:
                return True
        except Exception:
            pass
        time.sleep(0.15)
    return False


def _is_sentinel_healthy(host: str, port: int) -> bool:
    import httpx

    connect_host = _client_host(host)
    try:
        resp = httpx.get(f"http://{connect_host}:{port}/health", timeout=0.8, trust_env=False)
        if resp.status_code != 200:
            return False
        data = resp.json()
        return isinstance(data, dict) and data.get("status") == "ok"
    except Exception:
        return False


def _port_open(host: str, port: int) -> bool:
    connect_host = _client_host(host)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex((connect_host, port)) == 0


def _resolve_default_config(explicit: str | None) -> Path | None:
    if explicit:
        return Path(explicit).resolve()
    env_cfg = os.getenv("SENTINEL_CONFIG_PATH", "").strip()
    if env_cfg and Path(env_cfg).is_file():
        return Path(env_cfg).resolve()
    for candidate in (Path.cwd() / "sentinel.yaml", _repo_root() / "sentinel.yaml"):
        if candidate.is_file():
            return candidate.resolve()
    return None


def _run_up(args: argparse.Namespace) -> int:
    repo = _repo_root()
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    resolved_cfg = (
        Path(args.config).resolve()
        if args.config
        else (Path(env["SENTINEL_CONFIG_PATH"]).resolve() if env.get("SENTINEL_CONFIG_PATH") else None)
    )
    if resolved_cfg is not None:
        env["SENTINEL_CONFIG_PATH"] = str(resolved_cfg)
        env.setdefault("SENTINEL_ENV", "staging")
    else:
        env.setdefault("SENTINEL_ENV", "sandbox")
    env.setdefault("SENTINEL_LLM_PROVIDER", "deterministic")
    env.setdefault("SENTINEL_SANDBOX_TOKEN", "dev-sandbox-token")
    env.setdefault("SENTINEL_LEDGER_PATH", str(Path.home() / ".sentinel-pcc" / "poem_ledger.db"))

    probe_host = _client_host(args.host)
    cp_url = f"http://{probe_host}:{args.port}"
    sb_url = f"http://{probe_host}:{args.sandbox_port}"
    procs: list[subprocess.Popen[Any]] = []

    try:
        if args.no_sandbox:
            env["SENTINEL_SANDBOX_MODE"] = "memory"
        elif getattr(args, "live_host", False):
            env["SENTINEL_SANDBOX_MODE"] = "live"
        elif resolved_cfg is None:
            env.setdefault("SENTINEL_SANDBOX_MODE", "http")
            if env.get("SENTINEL_SANDBOX_MODE") == "http":
                env["SENTINEL_TARGET_BASE_URL"] = sb_url
                if _is_sentinel_healthy(probe_host, args.sandbox_port):
                    pass
                elif _port_open(probe_host, args.sandbox_port):
                    print(
                        f"Error: sandbox port {args.sandbox_port} on {probe_host} is already occupied by another process.",
                        file=sys.stderr,
                    )
                    return 1
                else:
                    p_sb = subprocess.Popen(
                        [
                            sys.executable,
                            "-m",
                            "uvicorn",
                            "sandbox.target_app:app",
                            "--host",
                            args.host,
                            "--port",
                            str(args.sandbox_port),
                            "--log-level",
                            "warning",
                        ],
                        cwd=str(repo),
                        env=env,
                    )
                    procs.append(p_sb)
                    if not _wait_http_ok(f"{sb_url}/health", timeout_sec=12.0, proc=p_sb):
                        print(f"Error: Target sandbox failed to become healthy at {sb_url}", file=sys.stderr)
                        return 1

        if _is_sentinel_healthy(probe_host, args.port):
            print(f"Sentinel-PCC Control Plane already listening at {cp_url}")
            if args.open or args.app:
                open_console_window(cp_url, browser_only=args.browser)
            return 0
        if _port_open(probe_host, args.port):
            print(
                f"Error: control plane port {args.port} on {probe_host} is already in use by another process.",
                file=sys.stderr,
            )
            return 1

        p_cp = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "sentinel_pcc.app:app",
                "--host",
                args.host,
                "--port",
                str(args.port),
            ],
            cwd=str(repo),
            env=env,
        )
        procs.append(p_cp)

        if not _wait_http_ok(f"{cp_url}/health", timeout_sec=15.0, proc=p_cp):
            print(f"Error: Control Plane failed to become healthy at {cp_url}", file=sys.stderr)
            return 1

        print(_style(f"Sentinel-PCC Control Plane live at {cp_url}", "32"))
        if env.get("SENTINEL_SANDBOX_MODE") == "http" and not args.no_sandbox:
            print(f"Target Sandbox listening at {sb_url}")
        if args.open or args.app:
            mode, target = open_console_window(cp_url, browser_only=args.browser)
            print(f"Opened UI ({mode}): {target}")
        print("Press Ctrl+C to stop.")
        return p_cp.wait()
    except KeyboardInterrupt:
        print("\nShutting down Sentinel-PCC...")
        return 0
    finally:
        for proc in reversed(procs):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    proc.kill()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sentinel-pcc",
        description="Sentinel-PCC plug-and-play autonomous remediation airlock CLI",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_up = sub.add_parser("up", help="Boot Sentinel-PCC control plane + sandbox and optionally launch UI")
    p_up.add_argument("-c", "--config", default=None, help="Optional path to sentinel.yaml")
    p_up.add_argument("--host", default="127.0.0.1", help="Bind host (default 127.0.0.1)")
    p_up.add_argument("--port", type=int, default=8000, help="Control plane port (default 8000)")
    p_up.add_argument("--sandbox-port", type=int, default=8010, help="Sandbox port (default 8010)")
    p_up.add_argument("--no-sandbox", action="store_true", help="Run in memory telemetry mode without local sandbox")
    p_up.add_argument("--live-host", action="store_true", help="Sample real local host CPU/RAM/TCP metrics instead of sandbox")
    p_up.add_argument("--open", action="store_true", help="Open Sentinel-PCC UI once healthy")
    p_up.add_argument("--app", action="store_true", help="Open Sentinel-PCC in standalone native app window")
    p_up.add_argument("--browser", action="store_true", help="Force opening in default system web browser")

    p_open = sub.add_parser("open", help="Open a running Sentinel-PCC console in app window or browser")
    p_open.add_argument("--url", default="http://127.0.0.1:8000", help="Target Sentinel-PCC URL")
    p_open.add_argument("--browser", action="store_true", help="Open in default browser instead of app window")

    p_status = sub.add_parser("status", help="Inspect live Sentinel-PCC control plane health & PoEM chain")
    p_status.add_argument("--url", default="http://127.0.0.1:8000", help="Target Sentinel-PCC URL")
    p_status.add_argument("--token", default=None, help="Optional X-Control-Plane-Token")
    p_status.add_argument("--strict", action="store_true", help="Exit non-zero if PoEM chain verification requires auth")
    p_status.add_argument("--json", action="store_true", help="Emit machine-readable JSON")

    p_init = sub.add_parser("init", help="Generate a starter sentinel.yaml configuration file")
    p_init.add_argument("-o", "--output", default="sentinel.yaml", help="Output YAML path")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing config file")

    p_check = sub.add_parser("check", help="Validate sentinel.yaml, services, EOPs, and guardrails")
    p_check.add_argument("-c", "--config", default="sentinel.yaml", help="Path to sentinel.yaml")

    p_serve = sub.add_parser("serve", help="Run Sentinel-PCC Control Plane from sentinel.yaml")
    p_serve.add_argument("-c", "--config", default=None, help="Optional path to sentinel.yaml")
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind host (default 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=8000, help="Bind port (default 8000)")

    p_doc = sub.add_parser("doctor", help="Audit security, scopes, WORM ledger & EOP readiness (0-100 score)")
    p_doc.add_argument("-c", "--config", default=None, help="Optional path to sentinel.yaml")
    p_doc.add_argument("--json", action="store_true", help="Emit machine-readable JSON")

    p_vled = sub.add_parser("verify-ledger", help="Cryptographically verify PoEM SQLite chain & WORM checkpoints")
    p_vled.add_argument("--db", default=None, help="Path to PoEM SQLite ledger (auto-detects local stores when omitted)")
    p_vled.add_argument("--checkpoint-dir", default=None, help="Optional external checkpoint directory")
    p_vled.add_argument("--hmac-secret", default=None, help="Override HMAC secret")
    p_vled.add_argument("--hmac-env", default="SENTINEL_HMAC_SECRET", help="Env var holding HMAC secret")
    p_vled.add_argument("--json", action="store_true", help="Emit machine-readable JSON")

    p_sim = sub.add_parser("simulate", help="Non-mutating What-If check across all 5 TVK gates")
    p_sim.add_argument("-c", "--config", default=None, help="Optional sentinel.yaml path")
    p_sim.add_argument("--target", default="orders-service", help="Target service_id")
    p_sim.add_argument(
        "--action",
        default="restart_service",
        choices=["restart_service", "scale_replicas", "rollback_sha", "throttle_pool", "shed_noncritical"],
    )
    p_sim.add_argument(
        "--fault-domain",
        default="oom_leak",
        choices=["oom_leak", "bad_deploy_sha", "db_pool_saturation", "traffic_spike", "unknown"],
    )
    p_sim.add_argument("--eop-id", default=None, help="Explicit EOP identifier")
    p_sim.add_argument("--git-sha", default=None, help="Proposed target Git SHA")
    p_sim.add_argument("--replicas", type=int, default=3, help="Current replica count (default 3)")
    p_sim.add_argument("--healthy-replicas", type=int, default=3, help="Healthy replica count (default 3)")
    p_sim.add_argument("--replicas-delta", type=int, default=0, help="Replica change delta (default 0)")
    p_sim.add_argument("--shed-pct", type=float, default=0.0, help="Shed load ratio 0..1 (default 0.0)")
    p_sim.add_argument("--cpu", type=float, default=0.45, help="Simulated CPU utilization 0..1")
    p_sim.add_argument("--mem", type=float, default=0.88, help="Simulated memory utilization 0..1")
    p_sim.add_argument("--summary", default="CLI What-If remediation check", help="Bundle summary text")
    p_sim.add_argument("--snapshot", default=None, help="Optional TelemetrySnapshot JSON path")
    p_sim.add_argument("--hmac-secret", default=None, help="Override HMAC secret")
    p_sim.add_argument("--json", action="store_true", help="Emit JSON output")

    p_sign = sub.add_parser("sign-hitl", help="Generate operator-bound HMAC approval token for HITL")
    p_sign.add_argument("--verdict-id", required=True, help="Target verdict_id (vrd-...)")
    p_sign.add_argument("--operator", required=True, help="Operator identifier")
    p_sign.add_argument("--hmac-secret", default=None, help="Override root SENTINEL_HMAC_SECRET")
    p_sign.add_argument("--hmac-env", default="SENTINEL_HMAC_SECRET", help="Env var holding root HMAC secret")
    p_sign.add_argument("--raw-secret", action="store_true", help="Sign with raw secret instead of sentinel-hitl-v1 derivation")

    p_hitl = sub.add_parser("hitl", help="Approve or reject a pending HITL incident against a running control plane")
    p_hitl.add_argument("action", choices=["approve", "reject"], help="HITL decision")
    p_hitl.add_argument("--verdict-id", required=True, help="Target verdict_id (vrd-...)")
    p_hitl.add_argument("--operator", default="sre-oncall", help="Operator identifier")
    p_hitl.add_argument("--reason", default="Operator vetoed via CLI", help="Rejection reason (reject only)")
    p_hitl.add_argument("--url", default="http://127.0.0.1:8000", help="Control plane base URL")
    p_hitl.add_argument("--token", default=None, help="Optional X-Control-Plane-Token")
    p_hitl.add_argument("--mfa-code", default=None, help="Optional TOTP MFA code (X-MFA-Code)")
    p_hitl.add_argument("--hitl-token", default=None, help="Optional pre-signed HITL HMAC token")
    p_hitl.add_argument("--fast-hold", action="store_true", help="Use fast hold verification window")
    p_hitl.add_argument("--json", action="store_true", help="Emit JSON output")

    p_gd = sub.add_parser("gameday", help="Run bounded Chaos GameDay experiment with blast-radius & abort checks")
    p_gd.add_argument("--target", default="orders-service", help="Target service_id")
    p_gd.add_argument(
        "--attack",
        default="latency_spike",
        choices=["latency_spike", "error_surge", "resource_exhaustion", "dependency_blackhole", "packet_loss", "clock_skew"],
        help="Chaos fault injection type",
    )
    p_gd.add_argument("--traffic-share", type=float, default=0.05, help="Fraction of traffic impacted (0..1)")
    p_gd.add_argument("--duration-min", type=float, default=5.0, help="Planned duration in minutes")
    p_gd.add_argument("--magnitude", type=float, default=320.0, help="Attack magnitude (latency ms or ratio)")
    p_gd.add_argument("--allow-red", action="store_true", help="Allow RED blast radius experiments (>10% error budget)")
    p_gd.add_argument("--json", action="store_true", help="Emit JSON output")

    p_comp = sub.add_parser("completion", help="Generate shell completion script (bash, zsh, fish, powershell)")
    p_comp.add_argument("shell", choices=["bash", "zsh", "fish", "powershell"], help="Target shell")

    p_inst = sub.add_parser("install-launcher", help="Install native Windows, macOS, or Linux desktop launcher")
    p_inst.add_argument("--output-dir", default=None, help="Optional custom output directory for shortcut/bundle")
    p_inst.add_argument("--dry-run", action="store_true", help="Print launcher targets without modifying disk")
    p_inst.add_argument("--json", action="store_true", help="Emit machine-readable JSON")

    args = parser.parse_args(argv)

    try:
        if args.command == "up":
            return _run_up(args)

        if args.command == "open":
            mode, target = open_console_window(args.url, browser_only=args.browser)
            print(f"Opened Sentinel-PCC ({mode}): {target}")
            return 0

        if args.command == "status":
            tok = (
                args.token
                if args.token is not None
                else _read_env_or_file("SENTINEL_CONTROL_PLANE_TOKEN", "SENTINEL_CONTROL_PLANE_TOKEN_FILE")
            )
            try:
                status_out = _probe_live_status(args.url, token=tok)
            except Exception as exc:
                err_payload = {
                    "reachable": False,
                    "url": args.url,
                    "error": f"{type(exc).__name__}:{exc}",
                }
                _emit_output(
                    err_payload,
                    as_json=args.json,
                    human_lines=[f"Sentinel-PCC unreachable at {args.url}: {err_payload['error']}"],
                )
                return 1
            lv = status_out.get("ledger_verify")
            if lv is None:
                chain_ok = not bool(args.strict)
                status_out["chain_status"] = "unverified_auth_required"
                chain_text = "auth required (pass --token)"
            elif lv.get("chain_valid"):
                chain_ok = True
                status_out["chain_status"] = "verified"
                chain_text = "verified"
            else:
                chain_ok = False
                status_out["chain_status"] = "tamper_alert"
                chain_text = _style("TAMPER ALERT", "31")
            h = status_out["health"]
            human = [
                f"Sentinel-PCC Status ({status_out['url']}): {_style(str(h.get('status', 'ok')).upper(), '32')}",
                f"  Kernel      : {h.get('kernel')} v{h.get('version')} ({h.get('environment')})",
                f"  Shadow Mode : {h.get('shadow_mode')}",
                f"  PoEM Chain  : {chain_text}",
            ]
            _emit_output(status_out, as_json=args.json, human_lines=human)
            return 0 if chain_ok else 1

        if args.command == "init":
            from sentinel_pcc.plugin import render_starter_config

            out = Path(args.output)
            if out.exists() and not args.force:
                print(f"Error: {out} already exists (pass --force to overwrite).", file=sys.stderr)
                return 2
            out.write_text(render_starter_config(), encoding="utf-8")
            print(f"Created plug-and-play config at {out}")
            return 0

        if args.command == "check":
            from sentinel_pcc.plugin import SentinelConfig

            cfg = SentinelConfig.from_yaml(args.config)
            summary = {
                "status": "valid",
                "environment": cfg.environment,
                "services": [s.asset_id for s in cfg.services],
                "eops_file": cfg.eops_file,
                "inline_eops": [e.eop_id for e in cfg.eops],
                "telemetry_mode": cfg.telemetry.mode,
                "actuator_mode": cfg.actuator.mode,
                "guardrails": cfg.guardrails.model_dump(mode="json"),
            }
            print(json.dumps(summary, indent=2))
            return 0

        if args.command == "serve":
            import uvicorn
            from sentinel_pcc.plugin import create_airlock

            resolved_cfg = _resolve_default_config(args.config)
            cfg_arg = str(resolved_cfg) if resolved_cfg is not None else None
            if resolved_cfg is None and not os.getenv("SENTINEL_CONFIG_PATH"):
                os.environ.setdefault("SENTINEL_ENV", "sandbox")
                os.environ.setdefault("SENTINEL_SANDBOX_MODE", "live")
                os.environ.setdefault("SENTINEL_LLM_PROVIDER", "deterministic")
                os.environ.setdefault(
                    "SENTINEL_LEDGER_PATH",
                    str(Path.home() / ".sentinel-pcc" / "poem_ledger.db"),
                )
            else:
                os.environ.setdefault("SENTINEL_ENV", "staging")
                os.environ.setdefault(
                    "SENTINEL_LEDGER_PATH",
                    str(Path.home() / ".sentinel-pcc" / "poem_ledger.db"),
                )
            airlock = create_airlock(cfg_arg)
            uvicorn.run(airlock.app(), host=args.host, port=args.port)
            return 0

        if args.command == "doctor":
            report = run_doctor(args.config)
            lines = [
                f"Sentinel-PCC Doctor ({report['environment']}): score {report['readiness_score']}/100 [{report['status']}]",
                *[
                    f"  [{'PASS' if c['passed'] else 'FAIL'}] {c['check']} ({c['weight']}w): {c['detail']}"
                    for c in report["checks"]
                ],
            ]
            _emit_output(report, as_json=args.json, human_lines=lines)
            return 0

        if args.command == "verify-ledger":
            from sentinel_pcc.ledger import PoEMLedger

            if args.db:
                db_candidate = Path(args.db)
            else:
                env_db = os.getenv("SENTINEL_LEDGER_PATH", "").strip()
                candidates = [
                    *( [Path(env_db)] if env_db else [] ),
                    Path("./data/poem_ledger.db"),
                    Path.home() / ".sentinel-pcc" / "poem_ledger.db",
                ]
                local_app = os.getenv("LOCALAPPDATA", "").strip()
                if local_app:
                    candidates.append(Path(local_app) / "Sentinel-PCC" / "poem_ledger.db")
                db_candidate = next((c for c in candidates if c.is_file()), candidates[0])

            if not db_candidate.is_file():
                err_out = {
                    "db_path": str(db_candidate),
                    "entry_count": 0,
                    "chain_valid": False,
                    "errors": [f"ledger_file_not_found:{db_candidate}"],
                }
                _emit_output(
                    err_out,
                    as_json=args.json,
                    human_lines=[f"PoEM Ledger not found at {db_candidate} (pass --db PATH)."],
                )
                return 2

            secret = _resolve_hmac_secret(args.hmac_secret, args.hmac_env)
            ledger = PoEMLedger(
                db_path=str(db_candidate),
                hmac_secret=secret,
                checkpoint_dir=args.checkpoint_dir or os.getenv("SENTINEL_CHECKPOINT_DIR"),
            )
            try:
                valid, errors = ledger.verify_chain()
                entries = ledger.list_entries(limit=1000)
            finally:
                ledger.close()
            out = {
                "db_path": str(db_candidate),
                "entry_count": len(entries),
                "chain_valid": valid,
                "errors": errors,
            }
            lines = [
                f"PoEM Ledger ({out['db_path']}): {'VERIFIED' if valid else 'TAMPER ALERT'} ({out['entry_count']} entries)",
                *([f"  Error: {e}" for e in errors]),
            ]
            _emit_output(out, as_json=args.json, human_lines=lines)
            return 0 if valid else 1

        if args.command == "simulate":
            res = _run_cli_simulation(args)
            v = res["verdict"]
            lines = [
                f"What-If Simulation: {v['status']} (would_execute={res['would_execute']}, mutated_state={res['mutated_state']})",
                *[f"  [{'PASS' if g['passed'] else 'FAIL'}] {g['label']}: {g['detail']}" for g in res["gate_checks"]],
            ]
            _emit_output(res, as_json=args.json, human_lines=lines)
            return 0

        if args.command == "sign-hitl":
            from sentinel_pcc.remediation.actuator import sign_hitl_approval

            root_secret = _resolve_hmac_secret(args.hmac_secret, args.hmac_env)
            signing_secret = (
                root_secret
                if args.raw_secret
                else hmac.new(root_secret.encode("utf-8"), b"sentinel-hitl-v1", hashlib.sha256).hexdigest()
            )
            token = sign_hitl_approval(args.verdict_id, signing_secret, operator=args.operator)
            print(
                json.dumps(
                    {
                        "verdict_id": args.verdict_id,
                        "operator": args.operator,
                        "hitl_token": token,
                    },
                    indent=2,
                )
            )
            return 0

        if args.command == "hitl":
            import httpx

            base_url = _validate_http_url(args.url)
            tok = (
                args.token
                or _read_env_or_file("SENTINEL_APPROVER_TOKEN", "SENTINEL_APPROVER_TOKEN_FILE")
                or _read_env_or_file("SENTINEL_CONTROL_PLANE_TOKEN", "SENTINEL_CONTROL_PLANE_TOKEN_FILE")
            )
            headers: dict[str, str] = {}
            if tok:
                headers["X-Control-Plane-Token"] = tok
            if args.mfa_code:
                headers["X-MFA-Code"] = args.mfa_code
            path = (
                f"/api/v1/incidents/{urllib.parse.quote(args.verdict_id, safe='')}/approve"
                if args.action == "approve"
                else f"/api/v1/incidents/{urllib.parse.quote(args.verdict_id, safe='')}/reject"
            )
            body: dict[str, Any] = (
                {"operator": args.operator, "fast_hold": bool(args.fast_hold)}
                if args.action == "approve"
                else {"operator": args.operator, "reason": args.reason}
            )
            if args.action == "approve" and args.hitl_token:
                body["hitl_token"] = args.hitl_token
            timeout = 25.0 if args.fast_hold else 75.0
            with httpx.Client(base_url=base_url, timeout=timeout, trust_env=False) as client:
                resp = client.post(path, json=body, headers=headers)
            try:
                payload = resp.json()
            except Exception:
                payload = {"status_code": resp.status_code, "detail": resp.text}
            if resp.status_code >= 400:
                _emit_output(
                    payload if isinstance(payload, dict) else {"detail": payload},
                    as_json=args.json,
                    human_lines=[f"HITL {args.action} failed (HTTP {resp.status_code}): {payload}"],
                )
                return 1
            lines = [
                f"HITL {args.action}: {payload.get('incident_id', args.verdict_id)} -> {payload.get('execution_status', 'ok')}"
            ]
            _emit_output(payload, as_json=args.json, human_lines=lines)
            return 0

        if args.command == "gameday":
            from sentinel_pcc.chaos import ChaosExperimentSpec, ChaosGameDayRunner
            from sentinel_pcc.ledger import PoEMLedger
            from sentinel_pcc.slo import SLOPolicyEngine
            from sentinel_pcc.telemetry import SandboxTelemetrySource

            hmac_secret = _resolve_hmac_secret(None, "SENTINEL_HMAC_SECRET")
            telemetry = SandboxTelemetrySource(mode="memory")
            ledger = PoEMLedger(db_path=":memory:", hmac_secret=hmac_secret)
            try:
                runner = ChaosGameDayRunner(telemetry, ledger, SLOPolicyEngine())
                res = runner.run(
                    ChaosExperimentSpec(
                        target_service=args.target,
                        attack_type=args.attack,
                        traffic_share=args.traffic_share,
                        duration_min=args.duration_min,
                        magnitude=args.magnitude,
                        auto_remediate=False,
                        allow_red_blast_radius=args.allow_red,
                    )
                )
            finally:
                telemetry.close()
                ledger.close()
            lines = [
                f"Chaos GameDay ({res['experiment_id']}): {res['status']} | {res['summary']}",
            ]
            _emit_output(res, as_json=args.json, human_lines=lines)
            return 0 if not str(res.get("status", "")).startswith(("blocked", "rejected")) else 1

        if args.command == "completion":
            sys.stdout.write(render_shell_completion(args.shell))
            return 0

        if args.command == "install-launcher":
            res = install_native_launcher(output_dir=args.output_dir, dry_run=args.dry_run)
            lines = [
                f"Native launcher ({res['platform']}, dry_run={res['dry_run']}):",
                *[f"  -> {t}" for t in res.get("targets", [])],
            ]
            _emit_output(res, as_json=args.json, human_lines=lines)
            return int(res.get("returncode", 0))
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
