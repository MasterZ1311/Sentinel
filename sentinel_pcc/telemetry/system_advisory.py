"""Deterministic zero-LLM System Designer Advisory, Power Envelope & Replacement Engine."""

from __future__ import annotations

import math
import re
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from sentinel_pcc.telemetry.system_inspector import HostSystemAudit


def _parse_any_date(raw: str | None) -> datetime | None:
    if not raw:
        return None
    text = raw.strip()
    for candidate in (text.replace("Z", "+00:00"),):
        try:
            dt = datetime.fromisoformat(candidate)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    for fmt in ("%m/%d/%Y", "%Y-%m-%d", "%d/%m/%Y"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return None


def _estimate_cpu_tdp(cpu_name: str, logical_cores: int, is_laptop: bool) -> float:
    upper = cpu_name.upper()
    if any(tok in upper for tok in ("XEON", "EPYC", "THREADRIPPER")):
        return max(120.0, min(280.0, logical_cores * 4.5))
    if is_laptop:
        if re.search(r"\b\d{4,5}(?:HX|HK)\b", upper):
            return 55.0
        if re.search(r"(?:G[147]|U|P)\b", upper) or "ULTRA" in upper and "H" not in upper:
            return 28.0
        if re.search(r"\b\d{4,5}H[S]?\b", upper) or re.search(r"\b\d{3}H\b", upper):
            return 45.0
        return 30.0
    if any(tok in upper for tok in ("I9-", "RYZEN 9", "K ", "KF", "X3D")):
        return 125.0
    if any(tok in upper for tok in ("I7-", "RYZEN 7")):
        return 95.0
    if any(tok in upper for tok in ("I5-", "RYZEN 5")):
        return 65.0
    return max(35.0, min(125.0, logical_cores * 6.5))


def _estimate_power_budget(audit: HostSystemAudit) -> dict:
    from sentinel_pcc.telemetry.system_inspector import PowerBudgetEstimate

    cpu_name = audit.cpu.name or ""
    cpu_upper = cpu_name.upper()
    is_server = any(tok in cpu_upper for tok in ("XEON", "EPYC"))
    is_laptop = audit.battery.present
    chassis: Literal["laptop", "desktop", "workstation", "server", "unknown"] = (
        "laptop" if is_laptop else ("server" if is_server else ("workstation" if audit.cpu.logical_processors >= 24 else "desktop"))
    )

    cpu_tdp = _estimate_cpu_tdp(cpu_name, audit.cpu.logical_processors, is_laptop)
    dimm_count = max(1, audit.memory.populated_slots or (1 if audit.memory.total_gb <= 16 else 2))
    ram_w = round(dimm_count * (3.0 if is_laptop else 4.5), 1)
    disk_count = max(1, len(audit.physical_disks))
    disk_w = round(disk_count * (3.5 if is_laptop else 6.0), 1)

    gpu_w = 0.0
    measured_gpu_w = 0.0
    has_measured_gpu = False
    for gpu in audit.gpus:
        if gpu.power_draw_watts is not None:
            measured_gpu_w += gpu.power_draw_watts
            has_measured_gpu = True
        gu = gpu.name.upper()
        if any(tok in gu for tok in ("RTX 4090", "RTX 5090", "RTX 3090")):
            gpu_w += 350.0
        elif any(tok in gu for tok in ("RTX 4080", "RTX 3080", "RX 7900")):
            gpu_w += 250.0
        elif any(tok in gu for tok in ("RTX 4070", "RTX 3070", "RX 7800", "RTX 4060", "RTX 3060")):
            gpu_w += 150.0 if not is_laptop else 95.0
        elif any(tok in gu for tok in ("NVIDIA", "GEFORCE", "QUADRO", "RADEON RX")):
            gpu_w += 110.0 if not is_laptop else 60.0
        else:
            # Integrated GPU shares package TDP
            gpu_w += 0.0

    board_misc_w = 14.0 if is_laptop else (45.0 if is_server else 30.0)
    peak_w = round(cpu_tdp + gpu_w + ram_w + disk_w + board_misc_w, 1)
    typical_w = round((cpu_tdp * 0.45) + (gpu_w * 0.35) + (ram_w * 0.7) + (disk_w * 0.5) + (board_misc_w * 0.8), 1)
    idle_w = round((cpu_tdp * 0.14) + (gpu_w * 0.08) + (ram_w * 0.4) + (disk_w * 0.25) + (board_misc_w * 0.5), 1)

    headroom_pct = 25
    raw_rec = peak_w * (1.0 + headroom_pct / 100.0)
    if is_laptop:
        tiers = [45, 65, 90, 100, 130, 140, 180, 240, 330]
    else:
        tiers = [350, 450, 550, 650, 750, 850, 1000, 1200, 1600]
    rec_w = next((t for t in tiers if t >= raw_rec), int(math.ceil(raw_rec / 50.0) * 50))

    breakdown = [
        {"component": "CPU Package", "watts": round(cpu_tdp, 1)},
        {"component": "Discrete GPU", "watts": round(gpu_w, 1)},
        {"component": f"Memory ({dimm_count} DIMM)", "watts": ram_w},
        {"component": f"Storage ({disk_count} drive)", "watts": disk_w},
        {"component": "Board / VRM / Display / I/O", "watts": board_misc_w},
    ]
    note = (
        f"Estimated from CPU/GPU class, {dimm_count} DIMM(s), and {disk_count} drive(s) with +{headroom_pct}% headroom "
        "(firmware/wall-meter watts unavailable without PMIC/PDU telemetry)."
    )
    return PowerBudgetEstimate(
        chassis_class=chassis,
        measured_total_watts=round(measured_gpu_w, 1) if has_measured_gpu else None,
        cpu_tdp_est_watts=round(cpu_tdp, 1),
        idle_watts_est=idle_w,
        typical_load_watts_est=typical_w,
        peak_watts_est=peak_w,
        recommended_supply_watts=rec_w,
        headroom_pct_applied=headroom_pct,
        breakdown=breakdown,
        note=note,
    )


def build_system_advisory(audit: HostSystemAudit) -> object:
    from sentinel_pcc.telemetry.system_inspector import (
        ComponentScore,
        LimitCheckItem,
        SystemDesignerAdvisory,
        UpgradeRecommendation,
    )

    now = datetime.now(timezone.utc)
    limits: list[LimitCheckItem] = []
    recs: list[UpgradeRecommendation] = []

    def _add_score_bucket(name: str, items: list[LimitCheckItem], fallback_msg: str) -> ComponentScore:
        active = [x for x in items if x.status != "unavailable"]
        if not active:
            return ComponentScore(category=name, score=None, status="unavailable", summary=fallback_msg)
        score = 100
        for item in active:
            if item.status == "critical":
                score -= 35
            elif item.status == "warning":
                score -= 15
        score = max(0, min(100, score))
        status: Literal["optimal", "warning", "critical"] = (
            "critical" if score < 60 else ("warning" if score < 85 else "optimal")
        )
        issues = [i.metric for i in active if i.status != "optimal"]
        summary = "All checked limits optimal" if not issues else f"Attention: {', '.join(issues)}"
        return ComponentScore(category=name, score=score, status=status, summary=summary)

    # ---- CPU Limits ----
    cpu_items: list[LimitCheckItem] = []
    cpu_u = audit.cpu.utilization_pct
    cpu_status: Literal["optimal", "warning", "critical"] = (
        "critical" if cpu_u >= 90 else ("warning" if cpu_u >= 70 else "optimal")
    )
    cpu_items.append(
        LimitCheckItem(
            id="cpu_util",
            category="CPU",
            metric="CPU Utilization",
            current_display=f"{cpu_u:.1f}%",
            ideal_limit="< 70%",
            warning_limit="70–90%",
            status=cpu_status,
            detail="Sustained load above 70% reduces burst headroom for latency-sensitive workloads.",
        )
    )
    if cpu_status != "optimal":
        recs.append(
            UpgradeRecommendation(
                priority="high" if cpu_status == "critical" else "medium",
                component="CPU",
                title="High CPU utilization pressure",
                rationale=f"Current host CPU utilization is {cpu_u:.1f}%.",
                suggested_action="Profile top CPU processes or plan a higher core-count upgrade.",
            )
        )

    if audit.cpu.processor_queue_length is not None:
        q = audit.cpu.processor_queue_length
        threads = max(1, audit.cpu.logical_processors)
        qs: Literal["optimal", "warning", "critical"] = (
            "critical" if q > threads * 2 else ("warning" if q > threads else "optimal")
        )
        cpu_items.append(
            LimitCheckItem(
                id="cpu_queue",
                category="CPU",
                metric="Processor Queue Length",
                current_display=str(q),
                ideal_limit=f"<= {threads} threads",
                warning_limit=f"{threads + 1}–{threads * 2}",
                status=qs,
                detail="Runnable threads waiting for a CPU core right now.",
            )
        )

    if audit.cpu.temperature_c is not None:
        tc = audit.cpu.temperature_c
        ts: Literal["optimal", "warning", "critical"] = (
            "critical" if tc >= 88 else ("warning" if tc >= 75 else "optimal")
        )
        cpu_items.append(
            LimitCheckItem(
                id="cpu_temp",
                category="Thermal",
                metric="CPU / Thermal Zone Temp",
                current_display=f"{tc:.1f} °C",
                ideal_limit="< 75 °C",
                warning_limit="75–88 °C",
                status=ts,
                detail=f"Source: {audit.cpu.temperature_source or 'firmware sensor'}",
            )
        )
        if ts != "optimal":
            recs.append(
                UpgradeRecommendation(
                    priority="high" if ts == "critical" else "medium",
                    component="Cooling / Thermal",
                    title="Elevated thermal zone reading",
                    rationale=f"Measured thermal zone is {tc:.1f} °C (ideal < 75 °C).",
                    suggested_action="Clean vents/fans, check airflow, or repaste CPU heatsink.",
                )
            )
    else:
        cpu_items.append(
            LimitCheckItem(
                id="cpu_temp",
                category="Thermal",
                metric="CPU / Thermal Zone Temp",
                current_display="Unavailable",
                ideal_limit="< 75 °C",
                warning_limit="75–88 °C",
                status="unavailable",
                detail="Requires Administrator/root or hardware monitor sensor.",
            )
        )

    # ---- Memory Limits ----
    mem_items: list[LimitCheckItem] = []
    mu = audit.memory.utilization_pct
    ms: Literal["optimal", "warning", "critical"] = (
        "critical" if mu >= 90 else ("warning" if mu >= 80 else "optimal")
    )
    mem_items.append(
        LimitCheckItem(
            id="ram_util",
            category="Memory",
            metric="RAM Utilization",
            current_display=f"{mu:.1f}% ({audit.memory.used_gb:.1f}/{audit.memory.total_gb:.1f} GB)",
            ideal_limit="< 80%",
            warning_limit="80–90%",
            status=ms,
            detail=f"{audit.memory.available_gb:.1f} GB free physical headroom.",
        )
    )
    if ms != "optimal":
        recs.append(
            UpgradeRecommendation(
                priority="high" if ms == "critical" else "medium",
                component="Memory",
                title="RAM headroom running tight",
                rationale=f"Memory utilization is {mu:.1f}% ({audit.memory.available_gb:.1f} GB available).",
                suggested_action="Upgrade RAM capacity or audit memory-heavy background processes.",
            )
        )

    if audit.memory.total_slots and audit.memory.populated_slots == 1 and audit.memory.total_slots >= 2:
        mem_items.append(
            LimitCheckItem(
                id="ram_channel",
                category="Memory",
                metric="Memory Channel Balance",
                current_display=f"1/{audit.memory.total_slots} slots (Single-Ch)",
                ideal_limit="Dual-Channel (2+ matched DIMMs)",
                warning_limit="Single-Channel",
                status="warning",
                detail="Populating a second matching DIMM typically doubles memory bandwidth.",
            )
        )
        recs.append(
            UpgradeRecommendation(
                priority="medium",
                component="Memory",
                title="Single-channel RAM bottleneck detected",
                rationale=f"Only 1 of {audit.memory.total_slots} DIMM slots is populated.",
                suggested_action="Add a matching DIMM to enable dual-channel memory bandwidth.",
            )
        )
    elif audit.memory.populated_slots >= 2:
        mem_items.append(
            LimitCheckItem(
                id="ram_channel",
                category="Memory",
                metric="Memory Channel Balance",
                current_display=f"{audit.memory.populated_slots}/{audit.memory.total_slots or audit.memory.populated_slots} slots",
                ideal_limit="Dual/Multi-Channel",
                warning_limit="Single-Channel",
                status="optimal",
                detail=audit.memory.channel_mode_hint or "Multi-DIMM configuration active.",
            )
        )

    # ---- Storage Limits ----
    stor_items: list[LimitCheckItem] = []
    for part in audit.storage_partitions:
        fp = part.free_pct
        ps: Literal["optimal", "warning", "critical"] = (
            "critical" if fp < 10 else ("warning" if fp < 20 else "optimal")
        )
        stor_items.append(
            LimitCheckItem(
                id=f"disk_free_{part.mount}",
                category="Storage",
                metric=f"Free Space ({part.mount})",
                current_display=f"{fp:.1f}% ({part.free_gb:.1f} GB free)",
                ideal_limit=">= 20% free",
                warning_limit="10–20% free",
                status=ps,
                detail="SSDs lose write endurance & speed rapidly below 10–15% free space.",
            )
        )
        if ps != "optimal":
            recs.append(
                UpgradeRecommendation(
                    priority="high" if ps == "critical" else "medium",
                    component=f"Storage ({part.mount})",
                    title=f"Low free disk space on {part.mount}",
                    rationale=f"Only {part.free_gb:.1f} GB ({fp:.1f}%) remains free.",
                    suggested_action="Reclaim space or upgrade drive capacity before write amplification rises.",
                )
            )

    oldest_poh: int | None = None
    max_wear: float | None = None
    any_uncorrected = 0
    for d in audit.physical_disks:
        if d.power_on_hours is not None:
            oldest_poh = max(oldest_poh or 0, d.power_on_hours)
        if d.wear_pct is not None:
            max_wear = max(max_wear or 0.0, d.wear_pct)
        any_uncorrected += int(d.read_errors_uncorrected or 0) + int(d.write_errors_uncorrected or 0)
        if d.health_status and d.health_status.lower() not in ("healthy", "ok"):
            stor_items.append(
                LimitCheckItem(
                    id=f"disk_health_{d.device_id or d.model}",
                    category="Storage",
                    metric=f"Drive Health ({d.model})",
                    current_display=d.health_status,
                    ideal_limit="Healthy",
                    warning_limit="Warning",
                    status="critical",
                    detail="OS storage subsystem reported non-healthy drive status.",
                )
            )
            recs.append(
                UpgradeRecommendation(
                    priority="critical",
                    component="Storage",
                    title=f"Unhealthy physical drive: {d.model}",
                    rationale=f"OS reports HealthStatus={d.health_status}.",
                    suggested_action="Back up data immediately and replace the drive.",
                )
            )

    if max_wear is not None:
        ws: Literal["optimal", "warning", "critical"] = (
            "critical" if max_wear >= 85 else ("warning" if max_wear >= 65 else "optimal")
        )
        stor_items.append(
            LimitCheckItem(
                id="ssd_wear",
                category="Storage",
                metric="Peak SSD / NVMe Wear",
                current_display=f"{max_wear:.0f}% used",
                ideal_limit="< 65% used",
                warning_limit="65–85% used",
                status=ws,
                detail="SMART media wear indicator across inspected drives.",
            )
        )
        if ws != "optimal":
            recs.append(
                UpgradeRecommendation(
                    priority="critical" if ws == "critical" else "high",
                    component="Storage",
                    title="SSD approaching end of write endurance",
                    rationale=f"Peak drive wear reached {max_wear:.0f}%.",
                    suggested_action="Schedule SSD replacement and verify off-host backups.",
                )
            )
    elif audit.physical_disks:
        stor_items.append(
            LimitCheckItem(
                id="ssd_wear",
                category="Storage",
                metric="SSD Wear / Power-On Hours",
                current_display="Admin required",
                ideal_limit="< 65% wear",
                warning_limit="65–85% wear",
                status="unavailable",
                detail="Run Sentinel-PCC as Administrator to read Get-StorageReliabilityCounter / SMART.",
            )
        )

    if any_uncorrected > 0:
        stor_items.append(
            LimitCheckItem(
                id="disk_uncorrected",
                category="Storage",
                metric="Uncorrected Disk Errors",
                current_display=str(any_uncorrected),
                ideal_limit="0",
                warning_limit=">= 1",
                status="critical",
                detail="Uncorrected read/write errors indicate media degradation.",
            )
        )

    # ---- Battery & Power Limits ----
    pwr_items: list[LimitCheckItem] = []
    if audit.battery.present and audit.battery.health_pct is not None:
        bh = audit.battery.health_pct
        bs: Literal["optimal", "warning", "critical"] = (
            "critical" if bh < 65 else ("warning" if bh < 80 else "optimal")
        )
        pwr_items.append(
            LimitCheckItem(
                id="battery_health",
                category="Power",
                metric="Battery Health",
                current_display=f"{bh:.1f}% ({audit.battery.full_charge_capacity_mwh}/{audit.battery.design_capacity_mwh} mWh)",
                ideal_limit=">= 80%",
                warning_limit="65–80%",
                status=bs,
                detail=f"Battery wear is {audit.battery.wear_pct:.1f}% vs original design capacity.",
            )
        )
        if bs != "optimal":
            recs.append(
                UpgradeRecommendation(
                    priority="high" if bs == "critical" else "medium",
                    component="Battery",
                    title="Battery capacity significantly degraded",
                    rationale=f"Full-charge capacity is {bh:.1f}% of design ({audit.battery.full_charge_capacity_mwh} / {audit.battery.design_capacity_mwh} mWh).",
                    suggested_action="Replace the battery pack (no need to replace the whole PC if other scores are healthy).",
                )
            )
    elif audit.battery.present:
        pwr_items.append(
            LimitCheckItem(
                id="battery_health",
                category="Power",
                metric="Battery Health",
                current_display="Unavailable",
                ideal_limit=">= 80%",
                warning_limit="65–80%",
                status="unavailable",
                detail="Design capacity was not exposed by firmware/batteryreport.",
            )
        )

    # ---- Stability & Event History Limits ----
    stab_items: list[LimitCheckItem] = []
    pe = audit.power_events
    if pe.event_log_accessible:
        kp41 = int(pe.unexpected_shutdown_count or 0)
        bsods = int(pe.bugcheck_bsod_count or 0)
        kps: Literal["optimal", "warning", "critical"] = (
            "critical" if kp41 >= 5 else ("warning" if kp41 >= 1 else "optimal")
        )
        stab_items.append(
            LimitCheckItem(
                id="kernel_power_41",
                category="Stability",
                metric=f"Unexpected Shutdowns ({pe.window_days}d)",
                current_display=f"{kp41} events",
                ideal_limit="0",
                warning_limit="1–4",
                status=kps,
                detail="Windows Kernel-Power Event ID 41 (hard resets, crashes, or power loss).",
            )
        )
        if kps != "optimal":
            recs.append(
                UpgradeRecommendation(
                    priority="high" if kps == "critical" else "medium",
                    component="Power / Stability",
                    title=f"{kp41} unexpected power-loss/crash events in {pe.window_days} days",
                    rationale="Frequent Kernel-Power 41 events risk filesystem corruption and indicate PSU, battery, thermal, or driver faults.",
                    suggested_action="Inspect Event Viewer minidumps, check AC adapter/PSU stability, and update chipset/GPU drivers.",
                )
            )
        bsod_s: Literal["optimal", "warning", "critical"] = (
            "critical" if bsods >= 3 else ("warning" if bsods >= 1 else "optimal")
        )
        stab_items.append(
            LimitCheckItem(
                id="bugcheck_1001",
                category="Stability",
                metric=f"BSOD / BugCheck ({pe.window_days}d)",
                current_display=f"{bsods} events",
                ideal_limit="0",
                warning_limit="1–2",
                status=bsod_s,
                detail="Windows Error Reporting Event ID 1001 crash dumps.",
            )
        )
        if bsod_s != "optimal":
            recs.append(
                UpgradeRecommendation(
                    priority="high" if bsod_s == "critical" else "medium",
                    component="Kernel / Drivers",
                    title=f"{bsods} BugCheck (BSOD) crashes recorded",
                    rationale="Repeated kernel crashes suggest unstable drivers, RAM faults, or failing storage.",
                    suggested_action="Run Windows Memory Diagnostic (`mdsched.exe`) and update GPU/NVMe drivers.",
                )
            )

    if audit.kernel.uptime_sec is not None:
        up_days = audit.kernel.uptime_sec / 86400.0
        ups: Literal["optimal", "warning", "critical"] = (
            "warning" if up_days > 14 else "optimal"
        )
        stab_items.append(
            LimitCheckItem(
                id="uptime_hygiene",
                category="Stability",
                metric="OS Continuous Uptime",
                current_display=f"{up_days:.1f} days",
                ideal_limit="<= 14 days",
                warning_limit="> 14 days",
                status=ups,
                detail="Regular reboots apply pending kernel security patches cleanly.",
            )
        )

    # ---- Security & Firmware Posture ----
    sec_items: list[LimitCheckItem] = []
    if audit.platform_firmware.secure_boot_enabled is not None:
        sb_ok = bool(audit.platform_firmware.secure_boot_enabled)
        sec_items.append(
            LimitCheckItem(
                id="secure_boot",
                category="Security",
                metric="UEFI Secure Boot",
                current_display="Enabled" if sb_ok else "Disabled",
                ideal_limit="Enabled",
                warning_limit="Disabled",
                status="optimal" if sb_ok else "warning",
                detail="Blocks unsigned bootloaders and bootkits.",
            )
        )
    else:
        sec_items.append(
            LimitCheckItem(
                id="secure_boot",
                category="Security",
                metric="UEFI Secure Boot",
                current_display="Admin required",
                ideal_limit="Enabled",
                warning_limit="Disabled",
                status="unavailable",
                detail="Confirm-SecureBootUEFI requires elevated privileges.",
            )
        )

    if audit.platform_firmware.tpm_present is not None:
        tpm_ok = bool(audit.platform_firmware.tpm_present and audit.platform_firmware.tpm_enabled)
        sec_items.append(
            LimitCheckItem(
                id="tpm_2",
                category="Security",
                metric="TPM Security Module",
                current_display="Enabled & Ready" if tpm_ok else "Missing / Disabled",
                ideal_limit="Enabled",
                warning_limit="Disabled",
                status="optimal" if tpm_ok else "warning",
                detail="Hardware root-of-trust for disk encryption and attestation.",
            )
        )

    if audit.cpu.virtualization_enabled is not None:
        vt = bool(audit.cpu.virtualization_enabled)
        sec_items.append(
            LimitCheckItem(
                id="virtualization",
                category="Security",
                metric="Firmware Virtualization (VT-x/AMD-V)",
                current_display="Enabled" if vt else ("Hypervisor Active" if audit.platform_firmware.hypervisor_present else "Disabled"),
                ideal_limit="Enabled",
                warning_limit="Disabled",
                status="optimal" if (vt or audit.platform_firmware.hypervisor_present) else "warning",
                detail="Windows reports false inside BIOS when Hyper-V already occupies VT-x; check Hypervisor Active.",
            )
        )

    # ---- Hardware Age Estimation ----
    bios_dt = _parse_any_date(audit.platform_firmware.bios_release_date)
    os_dt = _parse_any_date(audit.platform_firmware.os_install_date)
    poh_years = round(oldest_poh / 8760.0, 2) if oldest_poh else None
    bios_age_yrs = round(max(0.0, (now - bios_dt).total_seconds() / (365.25 * 86400.0)), 2) if bios_dt else None
    os_age_yrs = round(max(0.0, (now - os_dt).total_seconds() / (365.25 * 86400.0)), 2) if os_dt else None

    if poh_years is not None and bios_age_yrs is not None:
        est_age = max(poh_years, bios_age_yrs)
        age_basis = f"Oldest disk power-on ({oldest_poh}h ≈ {poh_years:.1f}y powered) & BIOS date ({audit.platform_firmware.bios_release_date[:10]})"
        age_conf: Literal["high", "medium", "low"] = "high"
    elif bios_age_yrs is not None:
        est_age = bios_age_yrs
        age_basis = f"BIOS release date ({audit.platform_firmware.bios_release_date[:10]}) — note BIOS updates can make this appear newer than purchase date"
        age_conf = "medium"
    elif os_age_yrs is not None:
        est_age = os_age_yrs
        age_basis = f"OS install date ({audit.platform_firmware.os_install_date[:10]})"
        age_conf = "low"
    else:
        est_age = None
        age_basis = "No BIOS date, OS install date, or SMART power-on hours exposed."
        age_conf = "low"

    limits = cpu_items + mem_items + stor_items + pwr_items + stab_items + sec_items

    scores = [
        _add_score_bucket("CPU & Queue", [x for x in cpu_items if x.category == "CPU"], "CPU telemetry unavailable"),
        _add_score_bucket("Memory", mem_items, "RAM telemetry unavailable"),
        _add_score_bucket("Storage", stor_items, "Storage telemetry unavailable"),
        _add_score_bucket("Power & Battery", pwr_items, "AC/desktop power (no battery)"),
        _add_score_bucket("Stability", stab_items, "Event log unavailable"),
        _add_score_bucket("Thermal", [x for x in cpu_items if x.category == "Thermal"], "Needs Admin / thermal sensor"),
        _add_score_bucket("Security & Firmware", sec_items, "Needs Admin for TPM/Secure Boot"),
    ]
    valid_scores = [s.score for s in scores if s.score is not None]
    overall = round(sum(valid_scores) / len(valid_scores)) if valid_scores else 75

    if overall >= 92:
        grade = "A+"
    elif overall >= 85:
        grade = "A"
    elif overall >= 76:
        grade = "B"
    elif overall >= 65:
        grade = "C"
    elif overall >= 50:
        grade = "D"
    else:
        grade = "F"

    crit_count = sum(1 for x in limits if x.status == "critical")
    warn_count = sum(1 for x in limits if x.status == "warning")
    overall_status: Literal["optimal", "warning", "critical"] = (
        "critical" if crit_count >= 2 or overall < 55 else ("warning" if crit_count >= 1 or warn_count >= 2 or overall < 80 else "optimal")
    )

    if any_uncorrected > 0 or (max_wear is not None and max_wear >= 90) or overall < 50:
        verdict: Literal["keep", "monitor", "plan_upgrade", "replace_now"] = "replace_now"
        rem_years = "< 0.5 yr (heuristic)"
        verdict_summary = "Critical hardware degradation or instability detected. Back up immediately and replace affected hardware."
    elif overall < 68 or (est_age is not None and est_age >= 5.5) or crit_count >= 1:
        verdict = "plan_upgrade"
        rem_years = "0.5–1.5 yrs (heuristic)"
        verdict_summary = "Multiple subsystems are outside ideal limits. Targeted upgrades (battery/RAM/SSD) or planned refresh recommended."
    elif warn_count >= 1 or (est_age is not None and est_age >= 3.5):
        verdict = "monitor"
        rem_years = "1.5–3 yrs (heuristic)"
        verdict_summary = "Core platform is healthy. Keep in service while monitoring flagged items and addressing targeted maintenance."
    else:
        verdict = "keep"
        rem_years = "3+ yrs (heuristic)"
        verdict_summary = "Hardware operates well within ideal engineering limits. No full-system replacement needed."

    priority_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    recs.sort(key=lambda r: priority_order.get(r.priority, 4))

    power_budget = _estimate_power_budget(audit)
    if not recs:
        recs.append(
            UpgradeRecommendation(
                priority="low",
                component="System",
                title="No urgent hardware replacements detected",
                rationale="All inspected sensors and limits are currently healthy.",
                suggested_action="Re-run elevated as Administrator periodically to inspect SMART wear, TPM, and thermals.",
            )
        )

    bw_part = f" (~{audit.memory.theoretical_bandwidth_gbs:.1f} GB/s theoretical)" if audit.memory.theoretical_bandwidth_gbs else ""
    brief = (
        f"{audit.cpu.name or audit.architecture} ({audit.cpu.physical_cores or '?'}C/{audit.cpu.logical_processors}T, "
        f"L3 {round((audit.cpu.l3_cache_kb or 0)/1024, 1)} MB) paired with {audit.memory.total_gb:.1f} GB RAM"
        f"{bw_part} and {len(audit.physical_disks)} physical drive(s). "
        f"Estimated {power_budget.chassis_class} peak power budget: {power_budget.peak_watts_est:.0f} W "
        f"(recommended supply {power_budget.recommended_supply_watts} W). "
        f"Overall score {overall}/100 ({grade}) — verdict: {verdict.upper().replace('_', ' ')}."
    )

    return SystemDesignerAdvisory(
        overall_score=overall,
        grade=grade,
        overall_status=overall_status,
        estimated_age_years=est_age,
        age_basis=age_basis,
        age_confidence=age_conf,
        expected_remaining_years_est=rem_years,
        replacement_verdict=verdict,
        replacement_summary=verdict_summary,
        power_budget=power_budget,
        component_scores=scores,
        limit_checks=limits,
        recommendations=recs,
        designer_brief=brief,
    )
