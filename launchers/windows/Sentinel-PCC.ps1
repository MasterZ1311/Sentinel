<#
.SYNOPSIS
    Sentinel-PCC Native Windows Desktop & Operations Console Launcher.

.DESCRIPTION
    Starts (or attaches to) the Sentinel-PCC Control Plane + optional 3-tier
    Target Sandbox, waits for /health readiness, and opens the Operations
    Console as a standalone native app window via Microsoft Edge / Google Chrome
    (--app mode) or the system default browser.
#>
[CmdletBinding()]
param(
    [int]$Port = 8000,
    [int]$SandboxPort = 8010,
    [string]$HostAddr = "127.0.0.1",
    [string]$RemoteUrl = "",
    [string]$ConfigPath = "",
    [string]$PythonExe = "",
    [switch]$Sandbox,
    [switch]$NoSandbox,
    [switch]$LiveHost,
    [switch]$BrowserOnly,
    [switch]$Headless,
    [switch]$Stop
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$AppDataDir = Join-Path $env:LOCALAPPDATA "Sentinel-PCC"
$LogDir = Join-Path $AppDataDir "logs"
$PidFile = Join-Path $AppDataDir "sentinel-pids.json"
$WebViewProfile = Join-Path $AppDataDir "WebViewProfile"

New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

function Stop-ManagedProcesses {
    if (Test-Path $PidFile) {
        try {
            $meta = Get-Content $PidFile -Raw | ConvertFrom-Json
            foreach ($procId in @($meta.controlplane_pid, $meta.sandbox_pid)) {
                if ($procId -and ($procId -as [int])) {
                    $p = Get-Process -Id ([int]$procId) -ErrorAction SilentlyContinue
                    if ($null -ne $p) {
                        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
                        Write-Host "Stopped Sentinel-PCC process PID $($p.Id)"
                    }
                }
            }
        }
        catch {
            Write-Warning "Could not parse $PidFile : $_"
        }
        Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
    }
    else {
        Write-Host "No managed Sentinel-PCC background PIDs found."
    }
}

if ($Stop) {
    Stop-ManagedProcesses
    exit 0
}

function Find-PythonExe {
    param([string]$Requested)
    if (-not [string]::IsNullOrWhiteSpace($Requested)) {
        return $Requested
    }
    $venvPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"
    if (Test-Path $venvPy) { return $venvPy }
    foreach ($cmd in @("python", "python3")) {
        $found = Get-Command $cmd -ErrorAction SilentlyContinue
        if ($null -ne $found) { return $found.Source }
    }
    throw "Python 3.11+ executable not found. Install Python or pass -PythonExe."
}

function Test-ControlPlaneHealthy {
    param([string]$BaseUrl)
    try {
        $resp = Invoke-RestMethod -Uri "$BaseUrl/health" -TimeoutSec 2 -ErrorAction Stop
        return ($resp.status -eq "ok")
    }
    catch {
        return $false
    }
}

function Open-NativeAppWindow {
    param([string]$Url, [switch]$UseDefaultBrowser)
    if (-not $UseDefaultBrowser) {
        $appCandidates = @(
            (Join-Path ${env:ProgramFiles(x86)} "Microsoft\Edge\Application\msedge.exe"),
            (Join-Path $env:ProgramFiles "Microsoft\Edge\Application\msedge.exe"),
            (Join-Path $env:LOCALAPPDATA "Microsoft\Edge\Application\msedge.exe"),
            (Join-Path $env:ProgramFiles "Google\Chrome\Application\chrome.exe"),
            (Join-Path ${env:ProgramFiles(x86)} "Google\Chrome\Application\chrome.exe"),
            (Join-Path $env:LOCALAPPDATA "Google\Chrome\Application\chrome.exe")
        )
        foreach ($exe in $appCandidates) {
            if ($exe -and (Test-Path $exe)) {
                New-Item -ItemType Directory -Force -Path $WebViewProfile | Out-Null
                Start-Process -FilePath $exe -ArgumentList @(
                    "--app=$Url",
                    "--user-data-dir=$WebViewProfile",
                    "--window-size=1400,900",
                    "--class=Sentinel-PCC"
                ) | Out-Null
                Write-Host "Opened Sentinel-PCC native app window via $([System.IO.Path]::GetFileName($exe))"
                return
            }
        }
    }
    Start-Process $Url | Out-Null
    Write-Host "Opened Sentinel-PCC in default browser: $Url"
}

if (-not [string]::IsNullOrWhiteSpace($RemoteUrl)) {
    $TargetUrl = $RemoteUrl.TrimEnd("/")
    if ($TargetUrl -notmatch "^https?://") {
        throw "RemoteUrl must start with http:// or https://"
    }
    if (-not $Headless) {
        Open-NativeAppWindow -Url $TargetUrl -UseDefaultBrowser:$BrowserOnly
    }
    exit 0
}

$ClientHost = if ($HostAddr -eq "0.0.0.0" -or $HostAddr -eq "::" -or [string]::IsNullOrWhiteSpace($HostAddr)) { "127.0.0.1" } else { $HostAddr }
$ControlPlaneUrl = "http://${ClientHost}:${Port}"
$SandboxUrl = "http://${ClientHost}:${SandboxPort}"

if (Test-ControlPlaneHealthy -BaseUrl $ControlPlaneUrl) {
    Write-Host "Sentinel-PCC Control Plane already running at $ControlPlaneUrl"
    if (-not $Headless) {
        Open-NativeAppWindow -Url $ControlPlaneUrl -UseDefaultBrowser:$BrowserOnly
    }
    exit 0
}

$Py = Find-PythonExe -Requested $PythonExe
& $Py -c "import fastapi, uvicorn, sentinel_pcc" 2>$null
if ($LASTEXITCODE -ne 0) {
    throw "Required packages (fastapi, uvicorn, sentinel_pcc) missing in '$Py'. Run: pip install -e ."
}

$DashboardDist = Join-Path $RepoRoot "dashboard\dist\index.html"
if (-not (Test-Path $DashboardDist)) {
    $npmCmd = Get-Command "npm" -ErrorAction SilentlyContinue
    if ($null -ne $npmCmd -and (Test-Path (Join-Path $RepoRoot "dashboard\node_modules"))) {
        Write-Host "Building dashboard SPA bundle..."
        & $npmCmd.Source --prefix (Join-Path $RepoRoot "dashboard") run build
    }
}

$env:PYTHONPATH = $RepoRoot
$env:PYTHONUNBUFFERED = "1"
$ResolvedConfigPath = $ConfigPath
if ([string]::IsNullOrWhiteSpace($ResolvedConfigPath) -and -not [string]::IsNullOrWhiteSpace($env:SENTINEL_CONFIG_PATH)) {
    $ResolvedConfigPath = $env:SENTINEL_CONFIG_PATH
}
if ([string]::IsNullOrWhiteSpace($ResolvedConfigPath) -and -not $Sandbox) {
    $DefaultYaml = Join-Path $RepoRoot "sentinel.yaml"
    if (Test-Path $DefaultYaml) {
        $ResolvedConfigPath = $DefaultYaml
    }
}
if (-not [string]::IsNullOrWhiteSpace($ResolvedConfigPath)) {
    if (-not (Test-Path $ResolvedConfigPath)) {
        throw "ConfigPath does not exist: $ResolvedConfigPath"
    }
    $env:SENTINEL_CONFIG_PATH = (Resolve-Path $ResolvedConfigPath).Path
    if ([string]::IsNullOrWhiteSpace($env:SENTINEL_ENV)) {
        $env:SENTINEL_ENV = "staging"
    }
}
elseif ([string]::IsNullOrWhiteSpace($env:SENTINEL_ENV)) {
    $env:SENTINEL_ENV = "sandbox"
}
if ([string]::IsNullOrWhiteSpace($env:SENTINEL_LEDGER_PATH)) {
    $env:SENTINEL_LEDGER_PATH = (Join-Path $AppDataDir "poem_ledger.db")
}
if ([string]::IsNullOrWhiteSpace($env:SENTINEL_SANDBOX_TOKEN)) {
    $env:SENTINEL_SANDBOX_TOKEN = "dev-sandbox-token"
}
if ([string]::IsNullOrWhiteSpace($env:SENTINEL_LLM_PROVIDER)) {
    $env:SENTINEL_LLM_PROVIDER = "deterministic"
}
if ($NoSandbox) {
    $env:SENTINEL_SANDBOX_MODE = "memory"
}
elseif ($LiveHost) {
    $env:SENTINEL_SANDBOX_MODE = "live"
}
elseif ([string]::IsNullOrWhiteSpace($env:SENTINEL_SANDBOX_MODE)) {
    $env:SENTINEL_SANDBOX_MODE = "http"
}
if (-not [string]::IsNullOrWhiteSpace($ConfigPath)) {
    if (-not (Test-Path $ConfigPath)) {
        throw "ConfigPath does not exist: $ConfigPath"
    }
    $env:SENTINEL_CONFIG_PATH = (Resolve-Path $ConfigPath).Path
}

$SkipSandboxTarget = $NoSandbox.IsPresent -or (-not $Sandbox.IsPresent -and -not [string]::IsNullOrWhiteSpace($ResolvedConfigPath))
$sandboxPid = $null
if (-not $SkipSandboxTarget -and $env:SENTINEL_SANDBOX_MODE -eq "http") {
    $env:SENTINEL_SANDBOX_MODE = "http"
    $env:SENTINEL_TARGET_BASE_URL = $SandboxUrl
    if (Test-ControlPlaneHealthy -BaseUrl $SandboxUrl) {
        Write-Host "Reusing running Target Sandbox at $SandboxUrl"
    }
    else {
        $sbOut = Join-Path $LogDir "sandbox.out.log"
        $sbErr = Join-Path $LogDir "sandbox.err.log"
        $sbStartArgs = @{
            FilePath               = $Py
            ArgumentList           = @("-m", "uvicorn", "sandbox.target_app:app", "--host", $HostAddr, "--port", "$SandboxPort", "--log-level", "warning")
            WorkingDirectory       = $RepoRoot
            RedirectStandardOutput = $sbOut
            RedirectStandardError  = $sbErr
            PassThru               = $true
        }
        if ($env:OS -eq "Windows_NT" -or $PSVersionTable.Platform -eq "Win32NT") {
            $sbStartArgs.WindowStyle = "Hidden"
        }
        $sbProc = Start-Process @sbStartArgs
        $sandboxPid = $sbProc.Id

        $sbDeadline = (Get-Date).AddSeconds(35)
        $sbReady = $false
        while ((Get-Date) -lt $sbDeadline) {
            if ($sbProc.HasExited) {
                throw "Target sandbox exited early with code $($sbProc.ExitCode). Check $sbErr"
            }
            if (Test-ControlPlaneHealthy -BaseUrl $SandboxUrl) {
                $sbReady = $true
                break
            }
            Start-Sleep -Milliseconds 150
        }
        if (-not $sbReady) {
            Stop-Process -Id $sandboxPid -Force -ErrorAction SilentlyContinue
            throw "Timed out waiting for Target Sandbox at $SandboxUrl. Logs: $sbErr"
        }
    }
}
elseif ([string]::IsNullOrWhiteSpace($ResolvedConfigPath) -and [string]::IsNullOrWhiteSpace($env:SENTINEL_SANDBOX_MODE)) {
    $env:SENTINEL_SANDBOX_MODE = "memory"
}

$cpOut = Join-Path $LogDir "controlplane.out.log"
$cpErr = Join-Path $LogDir "controlplane.err.log"
$cpStartArgs = @{
    FilePath               = $Py
    ArgumentList           = @("-m", "uvicorn", "sentinel_pcc.app:app", "--host", $HostAddr, "--port", "$Port", "--log-level", "info")
    WorkingDirectory       = $RepoRoot
    RedirectStandardOutput = $cpOut
    RedirectStandardError  = $cpErr
    PassThru               = $true
}
if ($env:OS -eq "Windows_NT" -or $PSVersionTable.Platform -eq "Win32NT") {
    $cpStartArgs.WindowStyle = "Hidden"
}
$cpProc = Start-Process @cpStartArgs

$cpDeadline = (Get-Date).AddSeconds(45)
$ready = $false
while ((Get-Date) -lt $cpDeadline) {
    if ($cpProc.HasExited) {
        if ($sandboxPid) { Stop-Process -Id $sandboxPid -Force -ErrorAction SilentlyContinue }
        throw "Control Plane exited early with code $($cpProc.ExitCode). Check $cpErr"
    }
    if (Test-ControlPlaneHealthy -BaseUrl $ControlPlaneUrl) {
        $ready = $true
        break
    }
    Start-Sleep -Milliseconds 150
}

if (-not $ready) {
    Stop-Process -Id $cpProc.Id -Force -ErrorAction SilentlyContinue
    if ($sandboxPid) { Stop-Process -Id $sandboxPid -Force -ErrorAction SilentlyContinue }
    throw "Timed out waiting for Control Plane at $ControlPlaneUrl. Logs: $cpErr"
}

@{
    controlplane_pid = $cpProc.Id
    sandbox_pid = $sandboxPid
    url = $ControlPlaneUrl
    started_at = (Get-Date).ToUniversalTime().ToString("o")
} | ConvertTo-Json | Set-Content -Path $PidFile -Encoding UTF8

Write-Host "Sentinel-PCC running at $ControlPlaneUrl (PID $($cpProc.Id))"
Write-Host "Logs: $LogDir"
Write-Host "Stop background stack anytime with: `"$PSCommandPath`" -Stop"

if (-not $Headless) {
    Open-NativeAppWindow -Url $ControlPlaneUrl -UseDefaultBrowser:$BrowserOnly
}
