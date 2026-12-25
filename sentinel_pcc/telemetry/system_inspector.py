"""Cross-platform zero-dependency kernel, hardware, power, storage, and lifecycle inspector.

Design invariants:
- Never fabricate sensor values: unavailable or privilege-gated metrics return ``None``
  and are explicitly listed in ``unavailable_fields`` with their reason and remediation hint.
- No shell interpolation: every external OS command uses fixed argument lists and strict timeouts.
- Respects ``SENTINEL_ENV=prod`` by redacting host-identifying serials, MACs, and hostname.
"""

from __future__ import annotations

import ctypes
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from sentinel_pcc.telemetry.live_host import _HostMetricsSampler


class DataSourceStatus(BaseModel):
    model_config = ConfigDict(frozen=True)

    source: str
    status: Literal["ok", "partial", "permission_denied", "unavailable", "skipped"]
    detail: str = ""


class CpuDeepInfo(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str | None = None
    manufacturer: str | None = None
    architecture: str | None = None
    socket: str | None = None
    physical_cores: int | None = None
    logical_processors: int = 1
    current_clock_mhz: float | None = None
    max_clock_mhz: float | None = None
    l2_cache_kb: int | None = None
    l3_cache_kb: int | None = None
    virtualization_enabled: bool | None = None
    utilization_pct: float = 0.0
    load_avg_1m: float | None = None
    load_avg_5m: float | None = None
    load_avg_15m: float | None = None
    processor_queue_length: int | None = None
    temperature_c: float | None = None
    temperature_source: str | None = None


class MemoryModuleInfo(BaseModel):
    model_config = ConfigDict(frozen=True)

    slot: str
    capacity_gb: float
    speed_mts: int | None = None
    configured_speed_mts: int | None = None
    memory_type: str | None = None
    form_factor: str | None = None
    manufacturer: str | None = None
    part_number: str | None = None


class MemoryDeepInfo(BaseModel):
    model_config = ConfigDict(frozen=True)

    total_gb: float = 0.0
    used_gb: float = 0.0
    available_gb: float = 0.0
    utilization_pct: float = 0.0
    swap_total_gb: float | None = None
    swap_used_gb: float | None = None
    swap_utilization_pct: float | None = None
    total_slots: int | None = None
    populated_slots: int = 0
    max_supported_gb: float | None = None
    ecc_supported: bool | None = None
    channel_mode_hint: str | None = None
    theoretical_bandwidth_gbs: float | None = None
    modules: list[MemoryModuleInfo] = Field(default_factory=list)


class StoragePartitionInfo(BaseModel):
    model_config = ConfigDict(frozen=True)

    mount: str
    filesystem: str | None = None
    total_gb: float
    used_gb: float
    free_gb: float
    utilization_pct: float
    free_pct: float


class PhysicalDiskInfo(BaseModel):
    model_config = ConfigDict(frozen=True)

    device_id: str | None = None
    model: str
    media_type: str | None = None
    bus_type: str | None = None
    size_gb: float | None = None
    health_status: str | None = None
    operational_status: str | None = None
    firmware_version: str | None = None
    serial_number: str | None = None
    temperature_c: float | None = None
    temperature_max_c: float | None = None
    wear_pct: float | None = None
    power_on_hours: int | None = None
    power_cycles: int | None = None
    read_errors_total: int | None = None
    write_errors_total: int | None = None
    read_errors_uncorrected: int | None = None
    write_errors_uncorrected: int | None = None
    read_latency_max_ms: float | None = None
    write_latency_max_ms: float | None = None
    flush_latency_max_ms: float | None = None
    smart_status: Literal["ok", "permission_denied", "unavailable"] = "unavailable"


class DiskIoSummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    current_disk_queue_length: float | None = None
    read_mb_per_sec: float | None = None
    write_mb_per_sec: float | None = None
    avg_read_ms: float | None = None
    avg_write_ms: float | None = None
    pct_disk_time: float | None = None


class PowerBatteryInfo(BaseModel):
    model_config = ConfigDict(frozen=True)

    present: bool = False
    name: str | None = None
    on_ac_power: bool | None = None
    status_label: str | None = None
    charge_pct: float | None = None
    design_capacity_mwh: int | None = None
    full_charge_capacity_mwh: int | None = None
    health_pct: float | None = None
    wear_pct: float | None = None
    cycle_count: int | None = None
    voltage_mv: int | None = None
    active_power_plan: str | None = None
    battery_source: str | None = None


class PowerBudgetEstimate(BaseModel):
    model_config = ConfigDict(frozen=True)

    chassis_class: Literal["laptop", "desktop", "workstation", "server", "unknown"] = "unknown"
    estimation_method: Literal["component_class_heuristic"] = "component_class_heuristic"
    measured_total_watts: float | None = None
    cpu_tdp_est_watts: float
    idle_watts_est: float
    typical_load_watts_est: float
    peak_watts_est: float
    recommended_supply_watts: int
    headroom_pct_applied: int = 25
    breakdown: list[dict[str, Any]] = Field(default_factory=list)
    note: str = ""


class PowerEventHistory(BaseModel):
    model_config = ConfigDict(frozen=True)

    window_days: int = 90
    power_on_boot_count: int | None = None
    clean_shutdown_count: int | None = None
    unexpected_shutdown_count: int | None = None
    bugcheck_bsod_count: int | None = None
    oldest_boot_in_window_utc: str | None = None
    latest_boot_utc: str | None = None
    event_log_accessible: bool = False
    source: str | None = None


class PlatformFirmwareInfo(BaseModel):
    model_config = ConfigDict(frozen=True)

    system_manufacturer: str | None = None
    system_model: str | None = None
    system_type: str | None = None
    motherboard_manufacturer: str | None = None
    motherboard_product: str | None = None
    motherboard_version: str | None = None
    bios_manufacturer: str | None = None
    bios_version: str | None = None
    bios_release_date: str | None = None
    os_install_date: str | None = None
    tpm_present: bool | None = None
    tpm_ready: bool | None = None
    tpm_enabled: bool | None = None
    tpm_version: str | None = None
    secure_boot_enabled: bool | None = None
    vbs_status: str | None = None
    hvci_running: bool | None = None
    hypervisor_present: bool | None = None


class GpuDeviceInfo(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    adapter_ram_mb: int | None = None
    driver_version: str | None = None
    driver_date: str | None = None
    resolution: str | None = None
    refresh_rate_hz: int | None = None
    status: str | None = None
    utilization_pct: float | None = None
    temperature_c: float | None = None
    power_draw_watts: float | None = None
    vram_used_mb: int | None = None
    vram_total_mb: int | None = None


class NetworkInterfaceInfo(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    description: str | None = None
    status: str | None = None
    link_speed_mbps: float | None = None
    media_type: str | None = None
    mac_address: str | None = None
    driver_version: str | None = None
    rx_bytes: int | None = None
    tx_bytes: int | None = None
    rx_errors: int | None = None
    tx_errors: int | None = None


class KernelRuntimeInfo(BaseModel):
    model_config = ConfigDict(frozen=True)

    process_count: int | None = None
    thread_count: int | None = None
    handle_count: int | None = None
    context_switches_per_sec: float | None = None
    interrupts_per_sec: float | None = None
    system_calls_per_sec: float | None = None
    tcp_established: int = 0
    uptime_sec: float | None = None
    boot_time_utc: str | None = None
    page_size_bytes: int | None = None
    python_version: str = ""
    process_rss_mb: float = 0.0
    process_cpu_pct: float = 0.0


class LimitCheckItem(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    category: str
    metric: str
    current_display: str
    ideal_limit: str
    warning_limit: str
    status: Literal["optimal", "warning", "critical", "unavailable"]
    detail: str


class ComponentScore(BaseModel):
    model_config = ConfigDict(frozen=True)

    category: str
    score: int | None = None
    status: Literal["optimal", "warning", "critical", "unavailable"]
    summary: str


class UpgradeRecommendation(BaseModel):
    model_config = ConfigDict(frozen=True)

    priority: Literal["critical", "high", "medium", "low"]
    component: str
    title: str
    rationale: str
    suggested_action: str


class SystemDesignerAdvisory(BaseModel):
    model_config = ConfigDict(frozen=True)

    overall_score: int
    grade: str
    overall_status: Literal["optimal", "warning", "critical"]
    estimated_age_years: float | None = None
    age_basis: str
    age_confidence: Literal["high", "medium", "low"]
    expected_remaining_years_est: str
    replacement_verdict: Literal["keep", "monitor", "plan_upgrade", "replace_now"]
    replacement_summary: str
    power_budget: PowerBudgetEstimate
    component_scores: list[ComponentScore] = Field(default_factory=list)
    limit_checks: list[LimitCheckItem] = Field(default_factory=list)
    recommendations: list[UpgradeRecommendation] = Field(default_factory=list)
    designer_brief: str


class HostSystemAudit(BaseModel):
    model_config = ConfigDict(frozen=True)

    collected_at_utc: str
    collector_duration_ms: float
    cache_hit: bool = False
    is_elevated: bool
    elevation_hint: str
    redacted_for_prod: bool = False
    hostname: str
    os_platform: str
    os_caption: str
    os_version: str
    os_build: str | None = None
    kernel_version: str
    architecture: str
    cpu: CpuDeepInfo
    memory: MemoryDeepInfo
    storage_partitions: list[StoragePartitionInfo] = Field(default_factory=list)
    physical_disks: list[PhysicalDiskInfo] = Field(default_factory=list)
    disk_io: DiskIoSummary = Field(default_factory=DiskIoSummary)
    battery: PowerBatteryInfo = Field(default_factory=PowerBatteryInfo)
    power_events: PowerEventHistory = Field(default_factory=PowerEventHistory)
    platform_firmware: PlatformFirmwareInfo = Field(default_factory=PlatformFirmwareInfo)
    gpus: list[GpuDeviceInfo] = Field(default_factory=list)
    network_interfaces: list[NetworkInterfaceInfo] = Field(default_factory=list)
    kernel: KernelRuntimeInfo = Field(default_factory=KernelRuntimeInfo)
    data_sources: list[DataSourceStatus] = Field(default_factory=list)
    unavailable_fields: list[str] = Field(default_factory=list)
    advisory: SystemDesignerAdvisory | None = None


_SMBIOS_MEM_TYPE: dict[int, str] = {
    20: "DDR",
    21: "DDR2",
    24: "DDR3",
    26: "DDR4",
    27: "LPDDR",
    28: "LPDDR2",
    29: "LPDDR3",
    30: "LPDDR4",
    34: "DDR5",
    35: "LPDDR5",
}

_SMBIOS_FORM_FACTOR: dict[int, str] = {
    8: "DIMM",
    12: "SODIMM",
    13: "SRIMM",
    15: "FB-DIMM",
}

_ARCH_MAP: dict[int, str] = {
    0: "x86",
    5: "ARM",
    6: "Itanium",
    9: "x86_64",
    12: "ARM64",
}

_BATTERY_STATUS_MAP: dict[int, str] = {
    1: "Discharging",
    2: "AC Connected / Charging",
    3: "Fully Charged",
    4: "Low",
    5: "Critical",
    6: "Charging",
    7: "Charging (High)",
    8: "Charging (Low)",
    9: "Charging (Critical)",
    11: "Partially Charged",
}

# Fixed, audited read-only PowerShell probe script (zero dynamic interpolation).
_WIN_PROBE_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

function Safe-Date($d) {
  if ($null -eq $d) { return $null }
  try {
    return ([datetime]$d).ToUniversalTime().ToString('o')
  } catch {
    return $null
  }
}

$out = [ordered]@{}
$sources = [ordered]@{}

$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
if ($cpu) {
  $out.cpu = [ordered]@{
    name = $cpu.Name
    manufacturer = $cpu.Manufacturer
    socket = $cpu.SocketDesignation
    physical_cores = $cpu.NumberOfCores
    logical_processors = $cpu.NumberOfLogicalProcessors
    current_clock_mhz = $cpu.CurrentClockSpeed
    max_clock_mhz = $cpu.MaxClockSpeed
    l2_cache_kb = $cpu.L2CacheSize
    l3_cache_kb = $cpu.L3CacheSize
    arch_code = $cpu.Architecture
    virtualization_enabled = $cpu.VirtualizationFirmwareEnabled
  }
  $sources.win32_processor = 'ok'
} else { $sources.win32_processor = 'unavailable' }

$os = Get-CimInstance Win32_OperatingSystem
if ($os) {
  $out.os = [ordered]@{
    caption = $os.Caption
    version = $os.Version
    build = $os.BuildNumber
    install_date = Safe-Date $os.InstallDate
    last_boot = Safe-Date $os.LastBootUpTime
    total_visible_kb = $os.TotalVisibleMemorySize
    free_physical_kb = $os.FreePhysicalMemory
    total_virtual_kb = $os.TotalVirtualMemorySize
    free_virtual_kb = $os.FreeVirtualMemory
    processes = $os.NumberOfProcesses
  }
  $sources.win32_os = 'ok'
} else { $sources.win32_os = 'unavailable' }

$cs = Get-CimInstance Win32_ComputerSystem
if ($cs) {
  $out.computer = [ordered]@{
    manufacturer = $cs.Manufacturer
    model = $cs.Model
    system_type = $cs.SystemType
    hypervisor_present = $cs.HypervisorPresent
    total_physical_memory = $cs.TotalPhysicalMemory
  }
  $sources.win32_computersystem = 'ok'
}

$bb = Get-CimInstance Win32_BaseBoard | Select-Object -First 1
if ($bb) {
  $out.baseboard = [ordered]@{
    manufacturer = $bb.Manufacturer
    product = $bb.Product
    version = $bb.Version
  }
}

$bios = Get-CimInstance Win32_BIOS | Select-Object -First 1
if ($bios) {
  $out.bios = [ordered]@{
    manufacturer = $bios.Manufacturer
    version = $bios.SMBIOSBIOSVersion
    release_date = Safe-Date $bios.ReleaseDate
    serial = $bios.SerialNumber
  }
  $sources.win32_bios = 'ok'
}

$memArr = Get-CimInstance Win32_PhysicalMemoryArray | Select-Object -First 1
if ($memArr) {
  $out.memory_array = [ordered]@{
    memory_devices = $memArr.MemoryDevices
    max_capacity_kb = $memArr.MaxCapacity
    use = $memArr.Use
    err_correction = $memArr.MemoryErrorCorrection
  }
}

$memMods = @(Get-CimInstance Win32_PhysicalMemory | ForEach-Object {
  [ordered]@{
    slot = $_.DeviceLocator
    capacity_bytes = $_.Capacity
    speed = $_.Speed
    configured_speed = $_.ConfiguredClockSpeed
    smbios_type = $_.SMBIOSMemoryType
    form_factor = $_.FormFactor
    manufacturer = $_.Manufacturer
    part_number = if ($_.PartNumber) { $_.PartNumber.Trim() } else { $null }
  }
})
$out.memory_modules = $memMods
$sources.win32_physicalmemory = if ($memMods.Count -gt 0) { 'ok' } else { 'unavailable' }

$disks = @()
$relMap = @{}
try {
  $rels = @(Get-PhysicalDisk | Get-StorageReliabilityCounter -ErrorAction Stop)
  foreach ($r in $rels) {
    $relMap[[string]$r.DeviceId] = [ordered]@{
      temperature_c = $r.Temperature
      temperature_max_c = $r.TemperatureMax
      wear_pct = $r.Wear
      power_on_hours = $r.PowerOnHours
      power_cycles = $r.PowerCycleCount
      read_errors_total = $r.ReadErrorsTotal
      write_errors_total = $r.WriteErrorsTotal
      read_errors_uncorrected = $r.ReadErrorsUncorrected
      write_errors_uncorrected = $r.WriteErrorsUncorrected
      read_latency_max_ms = $r.ReadLatencyMax
      write_latency_max_ms = $r.WriteLatencyMax
      flush_latency_max_ms = $r.FlushLatencyMax
    }
  }
  $sources.storage_reliability = if ($rels.Count -gt 0) { 'ok' } else { 'unavailable' }
} catch {
  $sources.storage_reliability = 'permission_denied'
}

foreach ($d in @(Get-PhysicalDisk)) {
  $did = [string]$d.DeviceId
  $disks += [ordered]@{
    device_id = $did
    model = $d.FriendlyName
    media_type = [string]$d.MediaType
    bus_type = [string]$d.BusType
    size_bytes = $d.Size
    health_status = [string]$d.HealthStatus
    operational_status = [string]$d.OperationalStatus
    firmware_version = $d.FirmwareVersion
    serial = $d.SerialNumber
    reliability = if ($relMap.ContainsKey($did)) { $relMap[$did] } else { $null }
  }
}
$out.physical_disks = $disks
$sources.physical_disks = if ($disks.Count -gt 0) { 'ok' } else { 'unavailable' }

$perfSys = Get-CimInstance Win32_PerfFormattedData_PerfOS_System | Select-Object -First 1
if ($perfSys) {
  $out.perf_sys = [ordered]@{
    threads = $perfSys.Threads
    processes = $perfSys.Processes
    processor_queue_length = $perfSys.ProcessorQueueLength
    context_switches_per_sec = $perfSys.ContextSwitchesPersec
    system_calls_per_sec = $perfSys.SystemCallsPersec
  }
  $sources.perf_os = 'ok'
}

$perfProc = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" | Select-Object -First 1
if ($perfProc) {
  $out.interrupts_per_sec = $perfProc.InterruptsPersec
}

$perfDisk = Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk -Filter "Name='_Total'" | Select-Object -First 1
if ($perfDisk) {
  $out.disk_io = [ordered]@{
    queue = $perfDisk.CurrentDiskQueueLength
    read_bps = $perfDisk.DiskReadBytesPersec
    write_bps = $perfDisk.DiskWriteBytesPersec
    avg_read_sec = $perfDisk.AvgDiskSecPerRead
    avg_write_sec = $perfDisk.AvgDiskSecPerWrite
    pct_time = $perfDisk.PercentDiskTime
  }
}

$bat = Get-CimInstance Win32_Battery | Select-Object -First 1
if ($bat) {
  $batStatic = Get-CimInstance -Namespace root/WMI -ClassName BatteryStaticData | Select-Object -First 1
  $batFull = Get-CimInstance -Namespace root/WMI -ClassName BatteryFullChargedCapacity | Select-Object -First 1
  $batCycle = Get-CimInstance -Namespace root/WMI -ClassName BatteryCycleCount | Select-Object -First 1
  $out.battery = [ordered]@{
    present = $true
    name = $bat.Name
    charge_pct = $bat.EstimatedChargeRemaining
    status_code = $bat.BatteryStatus
    voltage_mv = $bat.DesignVoltage
    design_mwh = if ($batStatic) { $batStatic.DesignedCapacity } else { $null }
    full_mwh = if ($batFull) { $batFull.FullChargedCapacity } else { $null }
    cycle_count = if ($batCycle) { $batCycle.CycleCount } else { $null }
  }
  $sources.battery = 'ok'
} else {
  $out.battery = [ordered]@{ present = $false }
  $sources.battery = 'unavailable'
}

try {
  $tz = Get-CimInstance -Namespace root/WMI -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction Stop | Select-Object -First 1
  if ($tz -and $tz.CurrentTemperature) {
    $out.thermal_zone_c = [math]::Round(($tz.CurrentTemperature / 10.0) - 273.15, 1)
    $sources.thermal_zone = 'ok'
  } else {
    $sources.thermal_zone = 'unavailable'
  }
} catch {
  $sources.thermal_zone = 'permission_denied'
}

try {
  $scheme = (powercfg /getactivescheme 2>$null | Out-String).Trim()
  if ($scheme -match '\(([^)]+)\)\s*$') { $out.power_plan = $matches[1] }
} catch {}

$gpus = @(Get-CimInstance Win32_VideoController | ForEach-Object {
  [ordered]@{
    name = $_.Name
    adapter_ram = $_.AdapterRAM
    driver_version = $_.DriverVersion
    driver_date = Safe-Date $_.DriverDate
    width = $_.CurrentHorizontalResolution
    height = $_.CurrentVerticalResolution
    refresh_hz = $_.CurrentRefreshRate
    status = $_.Status
  }
})
$out.gpus = $gpus

$nets = @()
try {
  $adapters = @(Get-NetAdapter -IncludeHidden:$false | Select-Object -First 12)
  $statsMap = @{}
  foreach ($s in @(Get-NetAdapterStatistics)) {
    $statsMap[$s.Name] = $s
  }
  foreach ($a in $adapters) {
    $st = if ($statsMap.ContainsKey($a.Name)) { $statsMap[$a.Name] } else { $null }
    $nets += [ordered]@{
      name = $a.Name
      description = $a.InterfaceDescription
      status = [string]$a.Status
      link_speed = $a.LinkSpeed
      media_type = [string]$a.PhysicalMediaType
      mac = $a.MacAddress
      driver_version = $a.DriverVersion
      rx_bytes = if ($st) { $st.ReceivedBytes } else { $null }
      tx_bytes = if ($st) { $st.SentBytes } else { $null }
      rx_errors = if ($st) { $st.ReceivedDiscardedPackets } else { $null }
      tx_errors = if ($st) { $st.OutboundDiscardedPackets } else { $null }
    }
  }
  $sources.network = 'ok'
} catch { $sources.network = 'unavailable' }
$out.network = $nets

try {
  $tpm = Get-Tpm -ErrorAction Stop
  if ($tpm -and $null -ne $tpm.TpmPresent) {
    $out.tpm = [ordered]@{
      present = $tpm.TpmPresent
      ready = $tpm.TpmReady
      enabled = $tpm.TpmEnabled
      version = $tpm.ManufacturerVersion
    }
    $sources.tpm = 'ok'
  } else {
    $sources.tpm = 'permission_denied'
  }
} catch {
  $sources.tpm = 'permission_denied'
}

try {
  $sb = Confirm-SecureBootUEFI -ErrorAction Stop
  $out.secure_boot = [bool]$sb
  $sources.secure_boot = 'ok'
} catch {
  $sources.secure_boot = 'permission_denied'
}

try {
  $dg = Get-CimInstance -Namespace root/Microsoft/Windows/DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop | Select-Object -First 1
  if ($dg) {
    $out.device_guard = [ordered]@{
      vbs_status = $dg.VirtualizationBasedSecurityStatus
      services_running = @($dg.SecurityServicesRunning)
    }
    $sources.device_guard = 'ok'
  }
} catch {
  $sources.device_guard = 'permission_denied'
}

try {
  $start = (Get-Date).AddDays(-90)
  $evts = @(Get-WinEvent -FilterHashtable @{ LogName='System'; Id=41,6005,6006,1001; StartTime=$start } -MaxEvents 500 -ErrorAction Stop)
  $counts = @{ '41'=0; '6005'=0; '6006'=0; '1001'=0 }
  $bootDates = @()
  foreach ($e in $evts) {
    $k = [string]$e.Id
    if ($counts.ContainsKey($k)) { $counts[$k]++ }
    if ($e.Id -eq 6005) { $bootDates += $e.TimeCreated }
  }
  $bootDates = @($bootDates | Sort-Object)
  $out.power_events = [ordered]@{
    accessible = $true
    window_days = 90
    boot_count = $counts['6005']
    clean_shutdown_count = $counts['6006']
    unexpected_shutdown_count = $counts['41']
    bsod_count = $counts['1001']
    oldest_boot = if ($bootDates.Count -gt 0) { Safe-Date $bootDates[0] } else { $null }
    latest_boot = if ($bootDates.Count -gt 0) { Safe-Date $bootDates[-1] } else { $null }
  }
  $sources.event_log = 'ok'
} catch {
  $sources.event_log = 'permission_denied'
}

$out.sources = $sources
$out | ConvertTo-Json -Depth 6 -Compress
"""


def _is_elevated() -> bool:
    if sys.platform == "win32":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    if hasattr(os, "geteuid"):
        try:
            return os.geteuid() == 0
        except OSError:
            return False
    return False


def _is_prod_redaction() -> bool:
    return os.getenv("SENTINEL_ENV", "sandbox").strip().lower() == "prod"


def _mask_secret_id(val: str | None, *, prod: bool, prefix: int = 4) -> str | None:
    if not val:
        return None
    cleaned = str(val).strip()
    if not cleaned:
        return None
    if not prod:
        return cleaned
    if len(cleaned) <= prefix:
        return "***"
    return f"{cleaned[:prefix]}***"


def _parse_link_speed_mbps(raw: Any) -> float | None:
    if raw is None:
        return None
    if isinstance(raw, (int, float)):
        return float(raw)
    text = str(raw).strip()
    m = re.match(r"([0-9]+(?:\.[0-9]+)?)\s*(Gbps|Mbps|Kbps|bps)", text, re.IGNORECASE)
    if not m:
        return None
    val = float(m.group(1))
    unit = m.group(2).lower()
    if unit == "gbps":
        return round(val * 1000.0, 2)
    if unit == "mbps":
        return round(val, 2)
    if unit == "kbps":
        return round(val / 1000.0, 4)
    return round(val / 1_000_000.0, 6)


def _read_windows_battery_report_xml() -> dict[str, int | None]:
    """Extract battery DesignCapacity/FullChargeCapacity/CycleCount via powercfg XML (works non-admin)."""
    tmp_path: str | None = None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix="sentinel_bat_", suffix=".xml")
        os.close(fd)
        res = subprocess.run(
            ["powercfg", "/batteryreport", "/xml", "/output", tmp_path],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if res.returncode != 0 or not Path(tmp_path).is_file():
            return {}
        root = ET.parse(tmp_path).getroot()
        ns = ""
        if root.tag.startswith("{"):
            ns = root.tag.split("}", 1)[0] + "}"
        bat_el = root.find(f".//{ns}Battery")
        if bat_el is None:
            return {}

        def _int_tag(tag: str) -> int | None:
            node = bat_el.find(f"{ns}{tag}")
            if node is None or not (node.text or "").strip():
                return None
            try:
                return int(float(node.text.strip()))
            except ValueError:
                return None

        return {
            "design_mwh": _int_tag("DesignCapacity"),
            "full_mwh": _int_tag("FullChargeCapacity"),
            "cycle_count": _int_tag("CycleCount"),
        }
    except Exception:
        return {}
    finally:
        if tmp_path:
            try:
                Path(tmp_path).unlink(missing_ok=True)
            except OSError:
                pass


def _probe_nvidia_smi() -> list[dict[str, Any]]:
    exe = shutil.which("nvidia-smi")
    if not exe:
        return []
    try:
        res = subprocess.run(
            [
                exe,
                "--query-gpu=name,utilization.gpu,temperature.gpu,power.draw,memory.used,memory.total,driver_version",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode != 0:
            return []
        rows: list[dict[str, Any]] = []
        for line in res.stdout.splitlines():
            parts = [p.strip() for p in line.split(",")]
            if len(parts) < 7:
                continue

            def _num(s: str) -> float | None:
                try:
                    return float(s)
                except ValueError:
                    return None

            rows.append(
                {
                    "name": parts[0],
                    "utilization_pct": _num(parts[1]),
                    "temperature_c": _num(parts[2]),
                    "power_draw_watts": _num(parts[3]),
                    "vram_used_mb": int(v) if (v := _num(parts[4])) is not None else None,
                    "vram_total_mb": int(v) if (v := _num(parts[5])) is not None else None,
                    "driver_version": parts[6] or None,
                }
            )
        return rows
    except Exception:
        return []


def _collect_partitions() -> list[StoragePartitionInfo]:
    parts: list[StoragePartitionInfo] = []
    if sys.platform == "win32":
        candidates: list[str] = []
        for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            drive = f"{letter}:\\"
            if os.path.exists(drive):
                candidates.append(drive)
    else:
        candidates = ["/"]
        for mount in ("/home", "/var", "/tmp", "/data"):
            if os.path.exists(mount) and os.path.ismount(mount):
                candidates.append(mount)

    for mount in candidates:
        try:
            usage = shutil.disk_usage(mount)
            total_gb = round(usage.total / (1024.0**3), 2)
            used_gb = round(usage.used / (1024.0**3), 2)
            free_gb = round(usage.free / (1024.0**3), 2)
            util_pct = round((usage.used / usage.total) * 100.0, 1) if usage.total > 0 else 0.0
            free_pct = round(max(0.0, 100.0 - util_pct), 1)
            parts.append(
                StoragePartitionInfo(
                    mount=mount,
                    total_gb=total_gb,
                    used_gb=used_gb,
                    free_gb=free_gb,
                    utilization_pct=util_pct,
                    free_pct=free_pct,
                )
            )
        except OSError:
            continue
    return parts


def _estimate_channel_and_bandwidth(modules: list[MemoryModuleInfo]) -> tuple[str | None, float | None]:
    if not modules:
        return (None, None)
    count = len(modules)
    speeds = [m.configured_speed_mts or m.speed_mts for m in modules if (m.configured_speed_mts or m.speed_mts)]
    eff_speed = min(speeds) if speeds else None
    if count >= 4:
        channels = 2 if all((m.form_factor or "").upper() == "SODIMM" for m in modules) else 4
        mode = f"Multi-channel ({count} DIMMs)"
    elif count == 2:
        channels = 2
        mode = "Dual-Channel (2 DIMMs)"
    else:
        channels = 1
        mode = "Single-Channel (1 DIMM)"
    bw = round((eff_speed * 8.0 * channels) / 1000.0, 1) if eff_speed else None
    return (mode, bw)


def _calc_uptime_from_iso(last_boot_iso: str | None) -> float | None:
    if not last_boot_iso:
        return None
    try:
        dt = datetime.fromisoformat(last_boot_iso.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return round(max(0.0, (datetime.now(timezone.utc) - dt).total_seconds()), 1)
    except ValueError:
        return None


def _run_windows_probe() -> dict[str, Any] | None:
    ps = shutil.which("powershell") or shutil.which("pwsh")
    if not ps:
        return None
    try:
        res = subprocess.run(
            [ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", _WIN_PROBE_SCRIPT],
            capture_output=True,
            text=True,
            timeout=25,
        )
        if res.returncode != 0 or not res.stdout.strip():
            return None
        return json.loads(res.stdout.strip())
    except Exception:
        return None


def _read_first_line(path: Path) -> str | None:
    try:
        if path.is_file():
            txt = path.read_text(encoding="utf-8", errors="ignore").strip()
            return txt.splitlines()[0].strip() if txt else None
    except OSError:
        pass
    return None


def _collect_linux_deep(
    *,
    prod: bool,
    data_sources: list[DataSourceStatus],
    unavailable: list[str],
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        text = cpuinfo.read_text(encoding="utf-8", errors="ignore")
        model = vendor = None
        cores: int | None = None
        mhz: float | None = None
        for line in text.splitlines():
            if ":" not in line:
                continue
            k, v = (p.strip() for p in line.split(":", 1))
            if k == "model name" and not model:
                model = v
            elif k == "vendor_id" and not vendor:
                vendor = v
            elif k == "cpu cores" and cores is None and v.isdigit():
                cores = int(v)
            elif k == "cpu MHz" and mhz is None:
                try:
                    mhz = round(float(v), 1)
                except ValueError:
                    pass
        out["cpu"] = {"name": model, "manufacturer": vendor, "physical_cores": cores, "current_clock_mhz": mhz}
        data_sources.append(DataSourceStatus(source="proc_cpuinfo", status="ok", detail="CPU topology read"))
    else:
        data_sources.append(DataSourceStatus(source="proc_cpuinfo", status="unavailable"))

    uptime_file = Path("/proc/uptime")
    if uptime_file.is_file():
        try:
            up_sec = float(uptime_file.read_text(encoding="utf-8").split()[0])
            out["uptime_sec"] = round(up_sec, 1)
        except Exception:
            pass

    dmi = Path("/sys/class/dmi/id")
    if dmi.is_dir():
        out["dmi"] = {
            "system_manufacturer": _read_first_line(dmi / "sys_vendor"),
            "system_model": _read_first_line(dmi / "product_name"),
            "board_manufacturer": _read_first_line(dmi / "board_vendor"),
            "board_product": _read_first_line(dmi / "board_name"),
            "board_version": _read_first_line(dmi / "board_version"),
            "bios_vendor": _read_first_line(dmi / "bios_vendor"),
            "bios_version": _read_first_line(dmi / "bios_version"),
            "bios_date": _read_first_line(dmi / "bios_date"),
        }
        data_sources.append(DataSourceStatus(source="sysfs_dmi", status="ok", detail="SMBIOS DMI read"))

    # Linux thermal zone
    thermal_root = Path("/sys/class/thermal")
    if thermal_root.is_dir():
        temps: list[float] = []
        for tz in sorted(thermal_root.glob("thermal_zone*/temp")):
            raw = _read_first_line(tz)
            if raw and raw.lstrip("-").isdigit():
                val = int(raw)
                c = val / 1000.0 if val > 200 else float(val)
                if 0 < c < 130:
                    temps.append(round(c, 1))
        if temps:
            out["cpu_temp_c"] = max(temps)
            data_sources.append(DataSourceStatus(source="sysfs_thermal", status="ok", detail=f"{len(temps)} zones"))

    # Linux battery
    ps_root = Path("/sys/class/power_supply")
    if ps_root.is_dir():
        for entry in sorted(ps_root.iterdir()):
            if entry.name.upper().startswith("BAT"):
                cap = _read_first_line(entry / "capacity")
                status = _read_first_line(entry / "status")
                cyc = _read_first_line(entry / "cycle_count")
                design = _read_first_line(entry / "energy_full_design") or _read_first_line(entry / "charge_full_design")
                full = _read_first_line(entry / "energy_full") or _read_first_line(entry / "charge_full")
                out["battery"] = {
                    "present": True,
                    "name": entry.name,
                    "charge_pct": float(cap) if cap and cap.isdigit() else None,
                    "status_label": status,
                    "cycle_count": int(cyc) if cyc and cyc.isdigit() else None,
                    "design_mwh": int(design) // 1000 if design and design.isdigit() else None,
                    "full_mwh": int(full) // 1000 if full and full.isdigit() else None,
                }
                data_sources.append(DataSourceStatus(source="sysfs_power_supply", status="ok", detail=entry.name))
                break

    # Physical disks via lsblk + optional smartctl
    disks: list[PhysicalDiskInfo] = []
    lsblk = shutil.which("lsblk")
    smartctl = shutil.which("smartctl")
    if lsblk:
        try:
            res = subprocess.run(
                [lsblk, "-J", "-b", "-d", "-o", "NAME,MODEL,SIZE,ROTA,TRAN,SERIAL,STATE"],
                capture_output=True,
                text=True,
                timeout=6,
            )
            if res.returncode == 0:
                devs = json.loads(res.stdout).get("blockdevices", [])
                for dev in devs:
                    name = str(dev.get("name", ""))
                    if not name or name.startswith(("loop", "ram", "sr")):
                        continue
                    size_b = dev.get("size")
                    rota = bool(dev.get("rota"))
                    tran = str(dev.get("tran") or "").upper()
                    media = "HDD" if rota else ("SSD" if tran in ("NVME", "SATA", "SAS") else "Flash")
                    smart_status: Literal["ok", "permission_denied", "unavailable"] = "unavailable"
                    poh = pcycles = wear = temp_c = None
                    if smartctl:
                        try:
                            sr = subprocess.run(
                                [smartctl, "-j", "-a", f"/dev/{name}"],
                                capture_output=True,
                                text=True,
                                timeout=6,
                            )
                            sdata = json.loads(sr.stdout) if sr.stdout.strip().startswith("{") else {}
                            if sdata.get("power_on_time") or sdata.get("nvme_smart_health_information_log"):
                                smart_status = "ok"
                                poh = (sdata.get("power_on_time") or {}).get("hours")
                                pcycles = sdata.get("power_cycle_count")
                                temp_c = (sdata.get("temperature") or {}).get("current")
                                nvme_log = sdata.get("nvme_smart_health_information_log") or {}
                                wear = nvme_log.get("percentage_used")
                                if poh is None:
                                    poh = nvme_log.get("power_on_hours")
                                if pcycles is None:
                                    pcycles = nvme_log.get("power_cycles")
                                if temp_c is None:
                                    temp_c = nvme_log.get("temperature")
                            else:
                                smart_status = "permission_denied"
                        except Exception:
                            smart_status = "permission_denied"
                    disks.append(
                        PhysicalDiskInfo(
                            device_id=f"/dev/{name}",
                            model=str(dev.get("model") or name).strip(),
                            media_type=media,
                            bus_type=tran or None,
                            size_gb=round(float(size_b) / (1024.0**3), 1) if size_b else None,
                            operational_status=dev.get("state"),
                            serial_number=_mask_secret_id(dev.get("serial"), prod=prod),
                            power_on_hours=int(poh) if poh is not None else None,
                            power_cycles=int(pcycles) if pcycles is not None else None,
                            wear_pct=float(wear) if wear is not None else None,
                            temperature_c=float(temp_c) if temp_c is not None else None,
                            smart_status=smart_status,
                        )
                    )
                data_sources.append(DataSourceStatus(source="lsblk", status="ok", detail=f"{len(disks)} disks"))
        except Exception:
            data_sources.append(DataSourceStatus(source="lsblk", status="unavailable"))
    else:
        unavailable.append("physical_disks (lsblk unavailable)")
    out["physical_disks"] = disks

    # Swap from /proc/meminfo
    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        kv: dict[str, int] = {}
        for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
            if ":" in line:
                k, rest = line.split(":", 1)
                tok = rest.strip().split()
                if tok and tok[0].isdigit():
                    kv[k] = int(tok[0])
        st = kv.get("SwapTotal", 0)
        sf = kv.get("SwapFree", 0)
        if st > 0:
            out["swap_total_gb"] = round(st / (1024.0**2), 2)
            out["swap_used_gb"] = round(max(0, st - sf) / (1024.0**2), 2)
            out["swap_util_pct"] = round(((st - sf) / st) * 100.0, 1)

    return out


class SystemHardwareInspector:
    """Thread-safe, TTL-cached deep host hardware & kernel diagnostics collector."""

    def __init__(self, *, cache_ttl_sec: float = 15.0) -> None:
        self._lock = threading.Lock()
        self._cache_ttl_sec = max(2.0, cache_ttl_sec)
        self._cached_audit: HostSystemAudit | None = None
        self._cached_at: float = 0.0
        self._sampler = _HostMetricsSampler()

    def collect(self, *, force_refresh: bool = False) -> HostSystemAudit:
        from sentinel_pcc.telemetry.system_advisory import build_system_advisory

        now_mono = time.monotonic()
        with self._lock:
            if (
                not force_refresh
                and self._cached_audit is not None
                and (now_mono - self._cached_at) < self._cache_ttl_sec
            ):
                return self._cached_audit.model_copy(update={"cache_hit": True})

        t0 = time.perf_counter()
        elevated = _is_elevated()
        prod = _is_prod_redaction()
        data_sources: list[DataSourceStatus] = []
        unavailable: list[str] = []

        # Fast OS metrics (zero subprocess)
        cpu_util_pct = round(self._sampler.read_os_cpu_util() * 100.0, 1)
        mem_ratio, mem_total_mb, mem_avail_mb = self._sampler.read_os_mem_util()
        proc_cpu, proc_rss_mb = self._sampler.read_process_stats()
        tcp_estab = self._sampler.read_tcp_established()
        partitions = _collect_partitions()
        data_sources.append(DataSourceStatus(source="native_os_sampler", status="ok", detail="CPU, RAM, TCP, partitions"))

        load1 = load5 = load15 = None
        if hasattr(os, "getloadavg"):
            try:
                l1, l5, l15 = os.getloadavg()
                load1, load5, load15 = round(l1, 2), round(l5, 2), round(l15, 2)
            except OSError:
                pass

        raw_hostname = socket.gethostname()
        hostname = "redacted-host" if prod else raw_hostname
        os_caption = f"{platform.system()} {platform.release()}"
        os_version = platform.version()
        os_build: str | None = None
        kernel_version = platform.release()
        arch = platform.machine() or "unknown"

        cpu = CpuDeepInfo(
            name=platform.processor() or None,
            architecture=arch,
            logical_processors=max(1, os.cpu_count() or 1),
            utilization_pct=cpu_util_pct,
            load_avg_1m=load1,
            load_avg_5m=load5,
            load_avg_15m=load15,
        )
        mem_total_gb = round(mem_total_mb / 1024.0, 2) if mem_total_mb > 0 else 0.0
        mem_avail_gb = round(mem_avail_mb / 1024.0, 2) if mem_avail_mb > 0 else 0.0
        mem_used_gb = round(max(0.0, mem_total_gb - mem_avail_gb), 2)
        memory = MemoryDeepInfo(
            total_gb=mem_total_gb,
            used_gb=mem_used_gb,
            available_gb=mem_avail_gb,
            utilization_pct=round(mem_ratio * 100.0, 1),
        )
        disks: list[PhysicalDiskInfo] = []
        disk_io = DiskIoSummary()
        battery = PowerBatteryInfo()
        power_events = PowerEventHistory()
        firmware = PlatformFirmwareInfo()
        gpus: list[GpuDeviceInfo] = []
        nets: list[NetworkInterfaceInfo] = []
        kernel_info = KernelRuntimeInfo(
            tcp_established=tcp_estab,
            page_size_bytes=os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096,
            python_version=platform.python_version(),
            process_rss_mb=proc_rss_mb,
            process_cpu_pct=round(proc_cpu * 100.0, 2),
        )

        if sys.platform == "win32":
            probe = _run_windows_probe() or {}
            src_map = probe.get("sources") or {}
            for src_name, src_status in src_map.items():
                valid_status: Literal["ok", "partial", "permission_denied", "unavailable", "skipped"] = (
                    src_status if src_status in ("ok", "partial", "permission_denied", "unavailable", "skipped") else "unavailable"
                )
                detail = "Requires elevated Administrator session" if valid_status == "permission_denied" else ""
                data_sources.append(DataSourceStatus(source=str(src_name), status=valid_status, detail=detail))

            p_cpu = probe.get("cpu") or {}
            temp_c = probe.get("thermal_zone_c")
            perf_sys = probe.get("perf_sys") or {}
            if p_cpu:
                cpu = CpuDeepInfo(
                    name=(p_cpu.get("name") or "").strip() or cpu.name,
                    manufacturer=p_cpu.get("manufacturer"),
                    architecture=_ARCH_MAP.get(p_cpu.get("arch_code"), arch),
                    socket=p_cpu.get("socket"),
                    physical_cores=p_cpu.get("physical_cores"),
                    logical_processors=int(p_cpu.get("logical_processors") or cpu.logical_processors),
                    current_clock_mhz=p_cpu.get("current_clock_mhz"),
                    max_clock_mhz=p_cpu.get("max_clock_mhz"),
                    l2_cache_kb=p_cpu.get("l2_cache_kb"),
                    l3_cache_kb=p_cpu.get("l3_cache_kb"),
                    virtualization_enabled=p_cpu.get("virtualization_enabled"),
                    utilization_pct=cpu_util_pct,
                    processor_queue_length=perf_sys.get("processor_queue_length"),
                    temperature_c=float(temp_c) if temp_c is not None else None,
                    temperature_source="MSAcpi_ThermalZoneTemperature" if temp_c is not None else None,
                )
            if temp_c is None:
                unavailable.append("cpu.temperature_c (needs Administrator / WMI thermal zone or hardware monitor)")

            p_os = probe.get("os") or {}
            if p_os:
                os_caption = str(p_os.get("caption") or os_caption).strip()
                os_version = str(p_os.get("version") or os_version)
                os_build = str(p_os.get("build")) if p_os.get("build") else None
                kernel_version = f"NT {os_version}"

            # Memory modules
            mods: list[MemoryModuleInfo] = []
            for m in probe.get("memory_modules") or []:
                cap_b = m.get("capacity_bytes")
                if not cap_b:
                    continue
                mods.append(
                    MemoryModuleInfo(
                        slot=str(m.get("slot") or "DIMM"),
                        capacity_gb=round(float(cap_b) / (1024.0**3), 2),
                        speed_mts=m.get("speed"),
                        configured_speed_mts=m.get("configured_speed"),
                        memory_type=_SMBIOS_MEM_TYPE.get(m.get("smbios_type")),
                        form_factor=_SMBIOS_FORM_FACTOR.get(m.get("form_factor")),
                        manufacturer=_mask_secret_id(m.get("manufacturer"), prod=False),
                        part_number=m.get("part_number") or None,
                    )
                )
            mem_arr = probe.get("memory_array") or {}
            ch_mode, bw_gbs = _estimate_channel_and_bandwidth(mods)
            swap_tot_gb = swap_used_gb = swap_util_pct = None
            if p_os.get("total_virtual_kb") and p_os.get("free_virtual_kb") is not None:
                tv = float(p_os["total_virtual_kb"])
                fv = float(p_os["free_virtual_kb"])
                vis = float(p_os.get("total_visible_kb") or 0)
                pf_tot = max(0.0, tv - vis)
                if pf_tot > 0:
                    swap_tot_gb = round(pf_tot / (1024.0**2), 2)
                    commit_used = max(0.0, tv - fv)
                    est_pf_used = max(0.0, commit_used - (vis - float(p_os.get("free_physical_kb") or 0)))
                    swap_used_gb = round(min(pf_tot, est_pf_used) / (1024.0**2), 2)
                    swap_util_pct = round((swap_used_gb / swap_tot_gb) * 100.0, 1) if swap_tot_gb > 0 else 0.0
            memory = MemoryDeepInfo(
                total_gb=mem_total_gb,
                used_gb=mem_used_gb,
                available_gb=mem_avail_gb,
                utilization_pct=round(mem_ratio * 100.0, 1),
                swap_total_gb=swap_tot_gb,
                swap_used_gb=swap_used_gb,
                swap_utilization_pct=swap_util_pct,
                total_slots=mem_arr.get("memory_devices"),
                populated_slots=len(mods),
                max_supported_gb=round(float(mem_arr["max_capacity_kb"]) / (1024.0**2), 1)
                if mem_arr.get("max_capacity_kb")
                else None,
                ecc_supported=(mem_arr.get("err_correction") in (5, 6)) if mem_arr.get("err_correction") is not None else None,
                channel_mode_hint=ch_mode,
                theoretical_bandwidth_gbs=bw_gbs,
                modules=mods,
            )

            # Physical disks + SMART reliability
            for d in probe.get("physical_disks") or []:
                rel = d.get("reliability")
                rel_status: Literal["ok", "permission_denied", "unavailable"] = (
                    "ok"
                    if isinstance(rel, dict)
                    else ("permission_denied" if src_map.get("storage_reliability") == "permission_denied" else "unavailable")
                )
                disks.append(
                    PhysicalDiskInfo(
                        device_id=d.get("device_id"),
                        model=str(d.get("model") or "Unknown Disk").strip(),
                        media_type=d.get("media_type"),
                        bus_type=d.get("bus_type"),
                        size_gb=round(float(d["size_bytes"]) / (1024.0**3), 1) if d.get("size_bytes") else None,
                        health_status=d.get("health_status"),
                        operational_status=d.get("operational_status"),
                        firmware_version=d.get("firmware_version"),
                        serial_number=_mask_secret_id(d.get("serial"), prod=prod),
                        temperature_c=float(rel["temperature_c"]) if rel and rel.get("temperature_c") is not None else None,
                        temperature_max_c=float(rel["temperature_max_c"]) if rel and rel.get("temperature_max_c") is not None else None,
                        wear_pct=float(rel["wear_pct"]) if rel and rel.get("wear_pct") is not None else None,
                        power_on_hours=int(rel["power_on_hours"]) if rel and rel.get("power_on_hours") is not None else None,
                        power_cycles=int(rel["power_cycles"]) if rel and rel.get("power_cycles") is not None else None,
                        read_errors_total=rel.get("read_errors_total") if rel else None,
                        write_errors_total=rel.get("write_errors_total") if rel else None,
                        read_errors_uncorrected=rel.get("read_errors_uncorrected") if rel else None,
                        write_errors_uncorrected=rel.get("write_errors_uncorrected") if rel else None,
                        read_latency_max_ms=float(rel["read_latency_max_ms"]) if rel and rel.get("read_latency_max_ms") is not None else None,
                        write_latency_max_ms=float(rel["write_latency_max_ms"]) if rel and rel.get("write_latency_max_ms") is not None else None,
                        flush_latency_max_ms=float(rel["flush_latency_max_ms"]) if rel and rel.get("flush_latency_max_ms") is not None else None,
                        smart_status=rel_status,
                    )
                )
            if src_map.get("storage_reliability") == "permission_denied":
                unavailable.append("storage.smart_reliability (wear%, power_on_hours, temp, errors require Administrator)")

            # Disk IO
            dio = probe.get("disk_io") or {}
            if dio:
                disk_io = DiskIoSummary(
                    current_disk_queue_length=float(dio["queue"]) if dio.get("queue") is not None else None,
                    read_mb_per_sec=round(float(dio["read_bps"]) / (1024.0**2), 2) if dio.get("read_bps") is not None else None,
                    write_mb_per_sec=round(float(dio["write_bps"]) / (1024.0**2), 2) if dio.get("write_bps") is not None else None,
                    avg_read_ms=round(float(dio["avg_read_sec"]) * 1000.0, 2) if dio.get("avg_read_sec") is not None else None,
                    avg_write_ms=round(float(dio["avg_write_sec"]) * 1000.0, 2) if dio.get("avg_write_sec") is not None else None,
                    pct_disk_time=float(dio["pct_time"]) if dio.get("pct_time") is not None else None,
                )

            # Battery + powercfg XML fallback for non-admin design capacity
            p_bat = probe.get("battery") or {}
            if p_bat.get("present"):
                design_mwh = p_bat.get("design_mwh")
                full_mwh = p_bat.get("full_mwh")
                cycle_cnt = p_bat.get("cycle_count")
                bat_src = "win32_wmi"
                if design_mwh is None or full_mwh is None or cycle_cnt in (None, 0):
                    xml_bat = _read_windows_battery_report_xml()
                    if xml_bat:
                        bat_src = "win32_wmi+powercfg_xml"
                        design_mwh = design_mwh or xml_bat.get("design_mwh")
                        full_mwh = full_mwh or xml_bat.get("full_mwh")
                        if xml_bat.get("cycle_count") not in (None, 0):
                            cycle_cnt = xml_bat.get("cycle_count")
                        data_sources.append(DataSourceStatus(source="powercfg_batteryreport", status="ok", detail="XML capacity parsed"))
                health_pct = wear_pct = None
                if design_mwh and full_mwh and design_mwh > 0:
                    health_pct = round(min(100.0, (full_mwh / design_mwh) * 100.0), 1)
                    wear_pct = round(max(0.0, 100.0 - health_pct), 1)
                scode = p_bat.get("status_code")
                battery = PowerBatteryInfo(
                    present=True,
                    name=p_bat.get("name"),
                    on_ac_power=(scode in (2, 3, 6, 7, 8, 9)) if scode is not None else None,
                    status_label=_BATTERY_STATUS_MAP.get(scode, f"Code {scode}" if scode is not None else None),
                    charge_pct=float(p_bat["charge_pct"]) if p_bat.get("charge_pct") is not None else None,
                    design_capacity_mwh=design_mwh,
                    full_charge_capacity_mwh=full_mwh,
                    health_pct=health_pct,
                    wear_pct=wear_pct,
                    cycle_count=cycle_cnt,
                    voltage_mv=p_bat.get("voltage_mv"),
                    active_power_plan=probe.get("power_plan"),
                    battery_source=bat_src,
                )
            else:
                battery = PowerBatteryInfo(present=False, active_power_plan=probe.get("power_plan"))

            # Power events
            pe = probe.get("power_events") or {}
            if pe.get("accessible"):
                power_events = PowerEventHistory(
                    window_days=int(pe.get("window_days") or 90),
                    power_on_boot_count=pe.get("boot_count"),
                    clean_shutdown_count=pe.get("clean_shutdown_count"),
                    unexpected_shutdown_count=pe.get("unexpected_shutdown_count"),
                    bugcheck_bsod_count=pe.get("bsod_count"),
                    oldest_boot_in_window_utc=pe.get("oldest_boot"),
                    latest_boot_utc=pe.get("latest_boot"),
                    event_log_accessible=True,
                    source="windows_system_event_log",
                )
            else:
                unavailable.append("power_events (Windows System Event Log access denied)")

            # Platform, BIOS, Security
            p_cs = probe.get("computer") or {}
            p_bb = probe.get("baseboard") or {}
            p_bios = probe.get("bios") or {}
            p_tpm = probe.get("tpm") or {}
            p_dg = probe.get("device_guard") or {}
            vbs_map = {0: "Not Enabled", 1: "Enabled (Not Running)", 2: "Enabled & Running"}
            dg_services = p_dg.get("services_running") or []
            firmware = PlatformFirmwareInfo(
                system_manufacturer=p_cs.get("manufacturer"),
                system_model=p_cs.get("model"),
                system_type=p_cs.get("system_type"),
                motherboard_manufacturer=p_bb.get("manufacturer"),
                motherboard_product=p_bb.get("product"),
                motherboard_version=p_bb.get("version"),
                bios_manufacturer=p_bios.get("manufacturer"),
                bios_version=p_bios.get("version"),
                bios_release_date=p_bios.get("release_date"),
                os_install_date=p_os.get("install_date"),
                tpm_present=p_tpm.get("present"),
                tpm_ready=p_tpm.get("ready"),
                tpm_enabled=p_tpm.get("enabled"),
                tpm_version=p_tpm.get("version"),
                secure_boot_enabled=probe.get("secure_boot"),
                vbs_status=vbs_map.get(p_dg.get("vbs_status")) if p_dg.get("vbs_status") is not None else None,
                hvci_running=(2 in dg_services) if p_dg else None,
                hypervisor_present=p_cs.get("hypervisor_present"),
            )
            if src_map.get("tpm") == "permission_denied":
                unavailable.append("platform_firmware.tpm (requires Administrator)")
            if src_map.get("secure_boot") == "permission_denied":
                unavailable.append("platform_firmware.secure_boot (requires Administrator)")

            # GPUs
            for g in probe.get("gpus") or []:
                w, h = g.get("width"), g.get("height")
                res_str = f"{w}x{h}" if w and h else None
                ram_b = g.get("adapter_ram")
                gpus.append(
                    GpuDeviceInfo(
                        name=str(g.get("name") or "Unknown GPU"),
                        adapter_ram_mb=round(float(ram_b) / (1024.0**2)) if ram_b else None,
                        driver_version=g.get("driver_version"),
                        driver_date=g.get("driver_date"),
                        resolution=res_str,
                        refresh_rate_hz=g.get("refresh_hz"),
                        status=g.get("status"),
                    )
                )

            # Network interfaces
            for n in probe.get("network") or []:
                nets.append(
                    NetworkInterfaceInfo(
                        name=str(n.get("name") or "nic"),
                        description=n.get("description"),
                        status=n.get("status"),
                        link_speed_mbps=_parse_link_speed_mbps(n.get("link_speed")),
                        media_type=n.get("media_type"),
                        mac_address=_mask_secret_id(n.get("mac"), prod=prod, prefix=8),
                        driver_version=n.get("driver_version"),
                        rx_bytes=n.get("rx_bytes"),
                        tx_bytes=n.get("tx_bytes"),
                        rx_errors=n.get("rx_errors"),
                        tx_errors=n.get("tx_errors"),
                    )
                )

            # Kernel runtime
            last_boot = p_os.get("last_boot")
            kernel_info = KernelRuntimeInfo(
                process_count=perf_sys.get("processes") or p_os.get("processes"),
                thread_count=perf_sys.get("threads"),
                context_switches_per_sec=float(perf_sys["context_switches_per_sec"]) if perf_sys.get("context_switches_per_sec") is not None else None,
                interrupts_per_sec=float(probe["interrupts_per_sec"]) if probe.get("interrupts_per_sec") is not None else None,
                system_calls_per_sec=float(perf_sys["system_calls_per_sec"]) if perf_sys.get("system_calls_per_sec") is not None else None,
                tcp_established=tcp_estab,
                uptime_sec=_calc_uptime_from_iso(last_boot),
                boot_time_utc=last_boot,
                page_size_bytes=4096,
                python_version=platform.python_version(),
                process_rss_mb=proc_rss_mb,
                process_cpu_pct=round(proc_cpu * 100.0, 2),
            )
        else:
            # Linux / POSIX / macOS deep probe
            linux_data = _collect_linux_deep(prod=prod, data_sources=data_sources, unavailable=unavailable)
            l_cpu = linux_data.get("cpu") or {}
            cpu = CpuDeepInfo(
                name=l_cpu.get("name") or cpu.name,
                manufacturer=l_cpu.get("manufacturer"),
                architecture=arch,
                physical_cores=l_cpu.get("physical_cores"),
                logical_processors=cpu.logical_processors,
                current_clock_mhz=l_cpu.get("current_clock_mhz"),
                utilization_pct=cpu_util_pct,
                load_avg_1m=load1,
                load_avg_5m=load5,
                load_avg_15m=load15,
                temperature_c=linux_data.get("cpu_temp_c"),
                temperature_source="sysfs_thermal" if linux_data.get("cpu_temp_c") is not None else None,
            )
            memory = memory.model_copy(
                update={
                    "swap_total_gb": linux_data.get("swap_total_gb"),
                    "swap_used_gb": linux_data.get("swap_used_gb"),
                    "swap_utilization_pct": linux_data.get("swap_util_pct"),
                }
            )
            disks = linux_data.get("physical_disks") or []
            l_bat = linux_data.get("battery") or {}
            if l_bat.get("present"):
                d_mwh = l_bat.get("design_mwh")
                f_mwh = l_bat.get("full_mwh")
                hp = round(min(100.0, (f_mwh / d_mwh) * 100.0), 1) if d_mwh and f_mwh else None
                wp = round(max(0.0, 100.0 - hp), 1) if hp is not None else None
                battery = PowerBatteryInfo(
                    present=True,
                    name=l_bat.get("name"),
                    charge_pct=l_bat.get("charge_pct"),
                    status_label=l_bat.get("status_label"),
                    cycle_count=l_bat.get("cycle_count"),
                    design_capacity_mwh=d_mwh,
                    full_charge_capacity_mwh=f_mwh,
                    health_pct=hp,
                    wear_pct=wp,
                    battery_source="sysfs_power_supply",
                )
            dmi = linux_data.get("dmi") or {}
            if dmi:
                firmware = PlatformFirmwareInfo(
                    system_manufacturer=dmi.get("system_manufacturer"),
                    system_model=dmi.get("system_model"),
                    motherboard_manufacturer=dmi.get("board_manufacturer"),
                    motherboard_product=dmi.get("board_product"),
                    motherboard_version=dmi.get("board_version"),
                    bios_manufacturer=dmi.get("bios_vendor"),
                    bios_version=dmi.get("bios_version"),
                    bios_release_date=dmi.get("bios_date"),
                )
            if linux_data.get("uptime_sec") is not None:
                kernel_info = kernel_info.model_copy(update={"uptime_sec": linux_data["uptime_sec"]})

        # Enrich GPUs with NVIDIA live telemetry if available
        nv_gpus = _probe_nvidia_smi()
        if nv_gpus:
            data_sources.append(DataSourceStatus(source="nvidia_smi", status="ok", detail=f"{len(nv_gpus)} GPU(s)"))
            for nv in nv_gpus:
                matched = False
                for idx, existing in enumerate(gpus):
                    if nv["name"].lower() in existing.name.lower() or existing.name.lower() in nv["name"].lower():
                        gpus[idx] = existing.model_copy(
                            update={
                                "utilization_pct": nv["utilization_pct"],
                                "temperature_c": nv["temperature_c"],
                                "power_draw_watts": nv["power_draw_watts"],
                                "vram_used_mb": nv["vram_used_mb"],
                                "vram_total_mb": nv["vram_total_mb"],
                            }
                        )
                        matched = True
                        break
                if not matched:
                    gpus.append(GpuDeviceInfo(**nv))

        elevation_hint = (
            "Elevated privileges active: kernel SMART, TPM, Secure Boot, and thermal probes are unlocked."
            if elevated
            else (
                "Running unprivileged: restart Sentinel-PCC as Administrator to unlock SMART wear/power-on hours, TPM, Secure Boot, and thermal zone sensors."
                if sys.platform == "win32"
                else "Running unprivileged: run with sudo/root (or grant smartctl/dmidecode caps) to unlock SMART wear, power-on hours, and DMI serials."
            )
        )

        audit = HostSystemAudit(
            collected_at_utc=datetime.now(timezone.utc).isoformat(),
            collector_duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            cache_hit=False,
            is_elevated=elevated,
            elevation_hint=elevation_hint,
            redacted_for_prod=prod,
            hostname=hostname,
            os_platform=sys.platform,
            os_caption=os_caption,
            os_version=os_version,
            os_build=os_build,
            kernel_version=kernel_version,
            architecture=arch,
            cpu=cpu,
            memory=memory,
            storage_partitions=partitions,
            physical_disks=disks,
            disk_io=disk_io,
            battery=battery,
            power_events=power_events,
            platform_firmware=firmware,
            gpus=gpus,
            network_interfaces=nets,
            kernel=kernel_info,
            data_sources=data_sources,
            unavailable_fields=unavailable,
        )
        advisory = build_system_advisory(audit)
        final_audit = audit.model_copy(update={"advisory": advisory})

        with self._lock:
            self._cached_audit = final_audit
            self._cached_at = time.monotonic()

        return final_audit


_DEFAULT_INSPECTOR = SystemHardwareInspector(cache_ttl_sec=15.0)


def inspect_system_hardware(*, force_refresh: bool = False) -> HostSystemAudit:
    """Collect a deep hardware, kernel, power, storage, and advisory snapshot for this host."""
    return _DEFAULT_INSPECTOR.collect(force_refresh=force_refresh)
