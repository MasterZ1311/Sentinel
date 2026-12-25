"""Unit and API tests for deep PC hardware, kernel, power, storage, and lifecycle audit."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from sentinel_pcc.app import create_app
from sentinel_pcc.telemetry.system_advisory import _estimate_cpu_tdp, build_system_advisory
from sentinel_pcc.telemetry.system_inspector import (
    CpuDeepInfo,
    HostSystemAudit,
    KernelRuntimeInfo,
    MemoryDeepInfo,
    MemoryModuleInfo,
    PhysicalDiskInfo,
    PlatformFirmwareInfo,
    PowerBatteryInfo,
    PowerEventHistory,
    StoragePartitionInfo,
    _estimate_channel_and_bandwidth,
    _mask_secret_id,
    _parse_link_speed_mbps,
)


def _sample_audit(
    *,
    cpu_name: str = "11th Gen Intel(R) Core(TM) i5-1155G7 @ 2.50GHz",
    cpu_util: float = 22.0,
    ram_util: float = 48.0,
    disk_wear: float | None = 18.0,
    uncorrected_errors: int = 0,
    battery_health: float | None = 88.0,
    kp41: int = 0,
    bsods: int = 0,
    bios_age_days: int = 365,
    poh: int | None = 4200,
) -> HostSystemAudit:
    bios_date = (datetime.now(timezone.utc) - timedelta(days=bios_age_days)).isoformat()
    audit = HostSystemAudit(
        collected_at_utc=datetime.now(timezone.utc).isoformat(),
        collector_duration_ms=12.5,
        is_elevated=True,
        elevation_hint="Elevated",
        hostname="test-workstation",
        os_platform="win32",
        os_caption="Microsoft Windows 11 Pro",
        os_version="10.0.22631",
        kernel_version="NT 10.0.22631",
        architecture="x86_64",
        cpu=CpuDeepInfo(
            name=cpu_name,
            physical_cores=4,
            logical_processors=8,
            utilization_pct=cpu_util,
            processor_queue_length=0,
            temperature_c=52.0,
        ),
        memory=MemoryDeepInfo(
            total_gb=32.0,
            used_gb=round(32.0 * ram_util / 100.0, 2),
            available_gb=round(32.0 * (1.0 - ram_util / 100.0), 2),
            utilization_pct=ram_util,
            total_slots=2,
            populated_slots=2,
            channel_mode_hint="Dual-Channel (2 DIMMs)",
            theoretical_bandwidth_gbs=51.2,
        ),
        storage_partitions=[
            StoragePartitionInfo(
                mount="C:\\",
                total_gb=931.5,
                used_gb=400.0,
                free_gb=531.5,
                utilization_pct=42.9,
                free_pct=57.1,
            )
        ],
        physical_disks=[
            PhysicalDiskInfo(
                device_id="0",
                model="KINGSTON SNV2S1000G",
                media_type="SSD",
                bus_type="NVMe",
                size_gb=931.5,
                health_status="Healthy",
                operational_status="OK",
                wear_pct=disk_wear,
                power_on_hours=poh,
                power_cycles=512,
                read_errors_uncorrected=uncorrected_errors,
                write_errors_uncorrected=0,
                smart_status="ok" if disk_wear is not None else "permission_denied",
            )
        ],
        battery=PowerBatteryInfo(
            present=True,
            name="TEST-BAT",
            charge_pct=92.0,
            design_capacity_mwh=40000,
            full_charge_capacity_mwh=int(40000 * (battery_health / 100.0)) if battery_health is not None else None,
            health_pct=battery_health,
            wear_pct=round(100.0 - battery_health, 1) if battery_health is not None else None,
            active_power_plan="Balanced",
        ),
        power_events=PowerEventHistory(
            window_days=90,
            power_on_boot_count=45,
            clean_shutdown_count=45 - kp41,
            unexpected_shutdown_count=kp41,
            bugcheck_bsod_count=bsods,
            event_log_accessible=True,
            source="windows_system_event_log",
        ),
        platform_firmware=PlatformFirmwareInfo(
            bios_release_date=bios_date,
            tpm_present=True,
            tpm_enabled=True,
            secure_boot_enabled=True,
            hypervisor_present=True,
        ),
        kernel=KernelRuntimeInfo(uptime_sec=86400.0, tcp_established=12),
    )
    return audit


def test_cpu_tdp_classification_handles_11th_gen_laptop_correctly() -> None:
    assert _estimate_cpu_tdp("11th Gen Intel(R) Core(TM) i5-1155G7 @ 2.50GHz", 8, True) == 28.0
    assert _estimate_cpu_tdp("13th Gen Intel(R) Core(TM) i7-13700H", 20, True) == 45.0
    assert _estimate_cpu_tdp("AMD Ryzen 9 7945HX", 32, True) == 55.0
    assert _estimate_cpu_tdp("Intel(R) Xeon(R) Gold 6338", 64, False) == 280.0
    assert _estimate_cpu_tdp("AMD Ryzen 5 7600", 12, False) == 65.0


def test_channel_bandwidth_and_helpers() -> None:
    mods = [
        MemoryModuleInfo(slot="DIMM A", capacity_gb=16.0, speed_mts=3200, configured_speed_mts=3200, form_factor="SODIMM"),
        MemoryModuleInfo(slot="DIMM B", capacity_gb=16.0, speed_mts=3200, configured_speed_mts=3200, form_factor="SODIMM"),
    ]
    mode, bw = _estimate_channel_and_bandwidth(mods)
    assert mode == "Dual-Channel (2 DIMMs)"
    assert bw == 51.2
    assert _parse_link_speed_mbps("1.2 Gbps") == 1200.0
    assert _parse_link_speed_mbps("100 Mbps") == 100.0
    assert _mask_secret_id("ABCDEF123456", prod=True, prefix=4) == "ABCD***"
    assert _mask_secret_id("ABCDEF123456", prod=False) == "ABCDEF123456"


def test_advisory_keep_verdict_on_healthy_host() -> None:
    adv = build_system_advisory(_sample_audit())
    assert adv.overall_score >= 90
    assert adv.grade in ("A+", "A")
    assert adv.replacement_verdict == "keep"
    assert adv.power_budget.recommended_supply_watts == 65
    assert adv.age_confidence == "high"


def test_advisory_detects_degraded_battery_and_crashes() -> None:
    adv = build_system_advisory(_sample_audit(battery_health=62.0, kp41=6, bsods=4))
    assert adv.replacement_verdict in ("plan_upgrade", "replace_now")
    ids = {x.id: x.status for x in adv.limit_checks}
    assert ids["battery_health"] == "critical"
    assert ids["kernel_power_41"] == "critical"
    assert ids["bugcheck_1001"] == "critical"
    assert any("battery" in r.component.lower() for r in adv.recommendations)


def test_advisory_replace_now_on_uncorrected_disk_errors() -> None:
    adv = build_system_advisory(_sample_audit(disk_wear=94.0, uncorrected_errors=3))
    assert adv.replacement_verdict == "replace_now"
    ids = {x.id: x.status for x in adv.limit_checks}
    assert ids["ssd_wear"] == "critical"
    assert ids["disk_uncorrected"] == "critical"


def test_host_audit_endpoint_returns_schema_and_respects_prod_auth(monkeypatch, tmp_path) -> None:
    sample = _sample_audit()
    sample = sample.model_copy(update={"advisory": build_system_advisory(sample)})
    monkeypatch.setattr(
        "sentinel_pcc.api_routes.inspect_system_hardware",
        lambda force_refresh=False: sample,
    )
    monkeypatch.setenv("SENTINEL_ENV", "sandbox")
    monkeypatch.setenv("SENTINEL_HMAC_SECRET", "test-secret-key-minimum-32-bytes-ok")
    monkeypatch.setenv("SENTINEL_LEDGER_PATH", str(tmp_path / "ledger.db"))
    monkeypatch.setenv("SENTINEL_CONTROL_PLANE_TOKEN", "test-cp-token-16chars")
    app = create_app()
    client = TestClient(app)

    resp = client.get("/api/v1/host/audit", headers={"X-Control-Plane-Token": "test-cp-token-16chars"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["cpu"]["physical_cores"] == 4
    assert body["advisory"]["replacement_verdict"] == "keep"
    assert body["power_events"]["power_on_boot_count"] == 45

    monkeypatch.setenv("SENTINEL_ENV", "prod")
    unauth = client.get("/api/v1/host/audit")
    assert unauth.status_code == 401
