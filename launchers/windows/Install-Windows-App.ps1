<#
.SYNOPSIS
    Installs native Windows Start Menu and Desktop shortcuts for Sentinel-PCC.
#>
[CmdletBinding()]
param(
    [string]$OutputDir = "",
    [switch]$NoDesktopShortcut,
    [switch]$SkipRegistry
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$LauncherCmd = Join-Path $PSScriptRoot "Sentinel-PCC.cmd"
$IconPath = Join-Path $RepoRoot "desktop\resources\icon.ico"
if (-not (Test-Path $IconPath)) {
    $IconPath = Join-Path $RepoRoot "dashboard\public\icons\sentinel-pcc.ico"
}
if (-not (Test-Path $LauncherCmd)) {
    throw "Missing Windows launcher script: $LauncherCmd"
}

$wsh = New-Object -ComObject WScript.Shell
$created = @()

function New-SentinelShortcut {
    param([string]$ShortcutPath, [string]$Args = "", [string]$Desc = "Sentinel-PCC Operations Console")
    $parent = Split-Path -Parent $ShortcutPath
    New-Item -ItemType Directory -Force -Path $parent | Out-Null
    $sc = $wsh.CreateShortcut($ShortcutPath)
    $sc.TargetPath = $LauncherCmd
    if ($Args) { $sc.Arguments = $Args }
    $sc.WorkingDirectory = $RepoRoot
    $sc.Description = $Desc
    $sc.WindowStyle = 7
    if (Test-Path $IconPath) {
        $sc.IconLocation = "$IconPath,0"
    }
    $sc.Save()
    return $ShortcutPath
}

if (-not [string]::IsNullOrWhiteSpace($OutputDir)) {
    $created += New-SentinelShortcut -ShortcutPath (Join-Path $OutputDir "Sentinel-PCC.lnk")
    $created += New-SentinelShortcut -ShortcutPath (Join-Path $OutputDir "Stop Sentinel-PCC.lnk") -Args "-Stop" -Desc "Stop background Sentinel-PCC services"
}
else {
    $startPrograms = [Environment]::GetFolderPath("Programs")
    $startFolder = Join-Path $startPrograms "Sentinel-PCC"
    $created += New-SentinelShortcut -ShortcutPath (Join-Path $startFolder "Sentinel-PCC.lnk")
    $created += New-SentinelShortcut -ShortcutPath (Join-Path $startFolder "Stop Sentinel-PCC.lnk") -Args "-Stop" -Desc "Stop background Sentinel-PCC services"

    if (-not $NoDesktopShortcut) {
        $desktopDir = [Environment]::GetFolderPath("Desktop")
        $created += New-SentinelShortcut -ShortcutPath (Join-Path $desktopDir "Sentinel-PCC.lnk")
    }

    if (-not $SkipRegistry) {
        foreach ($appKey in @("Sentinel-PCC.cmd", "sentinel-pcc-app.cmd")) {
            $regPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\App Paths\$appKey"
            New-Item -Path $regPath -Force | Out-Null
            Set-ItemProperty -Path $regPath -Name "(default)" -Value $LauncherCmd
            Set-ItemProperty -Path $regPath -Name "Path" -Value $PSScriptRoot
        }
    }
}

foreach ($item in $created) {
    Write-Host "Installed Windows shortcut: $item"
}
