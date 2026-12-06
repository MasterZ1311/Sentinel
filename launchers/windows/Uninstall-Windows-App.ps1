<#
.SYNOPSIS
    Removes Sentinel-PCC Windows Start Menu and Desktop shortcuts.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "SilentlyContinue"

$startFolder = Join-Path ([Environment]::GetFolderPath("Programs")) "Sentinel-PCC"
if (Test-Path $startFolder) {
    Remove-Item $startFolder -Recurse -Force
    Write-Host "Removed Start Menu folder: $startFolder"
}

$desktopShortcut = Join-Path ([Environment]::GetFolderPath("Desktop")) "Sentinel-PCC.lnk"
if (Test-Path $desktopShortcut) {
    Remove-Item $desktopShortcut -Force
    Write-Host "Removed Desktop shortcut: $desktopShortcut"
}

foreach ($appKey in @("Sentinel-PCC.cmd", "sentinel-pcc-app.cmd")) {
    $regPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\App Paths\$appKey"
    if (Test-Path $regPath) {
        Remove-Item $regPath -Recurse -Force
    }
}
