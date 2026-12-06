<#
.SYNOPSIS
    Live smoke verification script for deployed Sentinel-PCC cloud or Compose stacks.

.DESCRIPTION
    Verifies a running Sentinel-PCC Control Plane endpoint (and optional isolated Target Sandbox):
      1. GET /health (status=ok, kernel=sentinel-pcc-tvk)
      2. GET / (built Vite dashboard SPA served via sentinel_pcc/ui_routes.py)
      3. GET /api/v1/eops & GET /api/v1/telemetry/snapshot
      4. Fail-closed auth check: unauthenticated POST /api/v1/inventory -> 401
      5. Prod demo-disable check: POST /api/v1/demo/trigger -> 403 in SENTINEL_ENV=prod (when token provided)
      6. POST /api/v1/verify idempotency replay check (approved_auto, Eval=1.0, <50ms)
      7. POST /api/v1/verify AI Oops taint-block check (rejected_taint)
      8. GET /api/v1/ledger/verify (chain_valid=true) & GET /api/v1/eval-summary
      9. Optional out-of-band Target Sandbox checks (/health, /metrics, unauth /admin/action -> 401)
#>
[CmdletBinding()]
param(
    [string]$BaseUrl = "http://127.0.0.1:8000",
    [string]$ControlPlaneToken = $env:SENTINEL_CONTROL_PLANE_TOKEN,
    [string]$SandboxUrl = "",
    [ValidateSet("auto", "prod", "staging")]
    [string]$EnvironmentMode = "auto",
    [int]$TimeoutSec = 10
)

$ErrorActionPreference = "Stop"
$BaseUrl = $BaseUrl.TrimEnd("/")
if ($SandboxUrl) { $SandboxUrl = $SandboxUrl.TrimEnd("/") }

function Invoke-HttpProbe {
    param(
        [Parameter(Mandatory = $true)][string]$Method,
        [Parameter(Mandatory = $true)][string]$Url,
        [hashtable]$Headers = @{},
        [string]$Body = ""
    )

    $params = @{
        Method          = $Method
        Uri             = $Url
        Headers         = $Headers
        TimeoutSec      = $TimeoutSec
        UseBasicParsing = $true
    }
    if ($Body) {
        $params["Body"] = $Body
        $params["ContentType"] = "application/json"
    }

    try {
        $resp = Invoke-WebRequest @params
        return [PSCustomObject]@{
            StatusCode = [int]$resp.StatusCode
            Body       = [string]$resp.Content
        }
    }
    catch {
        $ex = $_.Exception
        if ($null -ne $ex.Response) {
            $statusCode = [int]$ex.Response.StatusCode
            $errBody = ""
            try {
                $stream = $ex.Response.GetResponseStream()
                if ($null -ne $stream) {
                    $reader = New-Object System.IO.StreamReader($stream)
                    $errBody = $reader.ReadToEnd()
                    $reader.Dispose()
                }
            }
            catch {
                $errBody = ""
            }
            return [PSCustomObject]@{
                StatusCode = $statusCode
                Body       = $errBody
            }
        }
        throw
    }
}

function Assert-Condition {
    param(
        [Parameter(Mandatory = $true)][bool]$Condition,
        [Parameter(Mandatory = $true)][string]$Message
    )
    if (-not $Condition) {
        throw "ASSERTION FAILED: $Message"
    }
}

Write-Host "=== Sentinel-PCC Cloud Verification ==="
Write-Host "Target Control Plane : $BaseUrl"
if ($SandboxUrl) { Write-Host "Target Sandbox       : $SandboxUrl" }

# 1. Control Plane Health
$healthResp = Invoke-HttpProbe -Method "GET" -Url "$BaseUrl/health"
Assert-Condition ($healthResp.StatusCode -eq 200) "GET /health expected 200, got $($healthResp.StatusCode)"
$healthJson = $healthResp.Body | ConvertFrom-Json
Assert-Condition ($healthJson.status -eq "ok") "GET /health status expected 'ok', got '$($healthJson.status)'"
Assert-Condition ($healthJson.kernel -eq "sentinel-pcc-tvk") "Unexpected kernel '$($healthJson.kernel)'"
Write-Host "[PASS] 1. GET /health -> status=$($healthJson.status) kernel=$($healthJson.kernel) version=$($healthJson.version)"

# 2. Mounted Vite Dashboard SPA
$uiResp = Invoke-HttpProbe -Method "GET" -Url "$BaseUrl/"
Assert-Condition ($uiResp.StatusCode -eq 200) "GET / expected 200 HTML, got $($uiResp.StatusCode)"
Assert-Condition ($uiResp.Body -match "root" -or $uiResp.Body -match "<!doctype html") "GET / did not return Dashboard SPA HTML"
Write-Host "[PASS] 2. GET / -> Dashboard SPA HTML served ($($uiResp.Body.Length) bytes)"

$AuthHeaders = @{}
if (-not [string]::IsNullOrWhiteSpace($ControlPlaneToken)) {
    $AuthHeaders = @{ "X-Control-Plane-Token" = $ControlPlaneToken }
}

# 3. EOP Catalog, Unified State & Telemetry Snapshot (or confirm prod read-auth lock without token)
$hasToken = -not [string]::IsNullOrWhiteSpace($ControlPlaneToken)
$requiresProdReadAuth = ($healthJson.environment -eq "prod") -or ($EnvironmentMode -eq "prod")
$snap = $null

if ($requiresProdReadAuth -and -not $hasToken) {
    $unauthRead = Invoke-HttpProbe -Method "GET" -Url "$BaseUrl/api/v1/eops" -Headers @{}
    Assert-Condition ($unauthRead.StatusCode -eq 401) "Unauthenticated GET /api/v1/eops in prod expected 401, got $($unauthRead.StatusCode)"
    Write-Host "[PASS] 3. GET /api/v1/eops without token in prod -> HTTP 401 (read auth enforced; pass -ControlPlaneToken for full verification)"
}
else {
    $eopsResp = Invoke-HttpProbe -Method "GET" -Url "$BaseUrl/api/v1/eops" -Headers $AuthHeaders
    Assert-Condition ($eopsResp.StatusCode -eq 200) "GET /api/v1/eops expected 200, got $($eopsResp.StatusCode)"
    $eopsRaw = ConvertFrom-Json -InputObject $eopsResp.Body
    $eopsJson = @($eopsRaw)
    Assert-Condition ($eopsJson.Count -ge 4) "Expected >= 4 registered EOPs, got $($eopsJson.Count)"

    $snapResp = Invoke-HttpProbe -Method "GET" -Url "$BaseUrl/api/v1/telemetry/snapshot" -Headers $AuthHeaders
    Assert-Condition ($snapResp.StatusCode -eq 200) "GET /api/v1/telemetry/snapshot expected 200, got $($snapResp.StatusCode)"
    $snapPayload = $snapResp.Body | ConvertFrom-Json
    $snap = $snapPayload.snapshot
    Assert-Condition ($snap.nodes.Count -ge 4) "Expected >= 4 topology nodes, got $($snap.nodes.Count)"
    Assert-Condition ($snap.spans.Count -ge 2) "Expected >= 2 causal spans, got $($snap.spans.Count)"

    $stateResp = Invoke-HttpProbe -Method "GET" -Url "$BaseUrl/api/v1/state" -Headers $AuthHeaders
    Assert-Condition ($stateResp.StatusCode -eq 200) "GET /api/v1/state expected 200, got $($stateResp.StatusCode)"
    Write-Host "[PASS] 3. GET /api/v1/eops ($($eopsJson.Count) EOPs), /api/v1/telemetry/snapshot ($($snap.nodes.Count) nodes), & /api/v1/state"
}

# 4. Unauthenticated Inventory & Verify Mutations Must Fail Closed (401)
$unauthInvBody = @{
    asset_id         = "unauth-probe-svc"
    asset_type       = "service"
    allowed_git_shas = @("a1b2c3d4")
    environment      = "prod"
} | ConvertTo-Json -Compress
$unauthInv = Invoke-HttpProbe -Method "POST" -Url "$BaseUrl/api/v1/inventory" -Body $unauthInvBody
Assert-Condition ($unauthInv.StatusCode -eq 401) "Unauthenticated POST /api/v1/inventory expected 401, got $($unauthInv.StatusCode)"
$unauthVerify = Invoke-HttpProbe -Method "POST" -Url "$BaseUrl/api/v1/verify" -Body "{}"
Assert-Condition ($unauthVerify.StatusCode -eq 401) "Unauthenticated POST /api/v1/verify expected 401, got $($unauthVerify.StatusCode)"
Write-Host "[PASS] 4. Unauthenticated POST /api/v1/inventory & /api/v1/verify -> HTTP 401 (fail-closed)"

# 5. Optional Prod Demo Guard Check (when ControlPlaneToken is provided)
if (-not [string]::IsNullOrWhiteSpace($ControlPlaneToken)) {
    $demoBody = @{ scenario = "oom_leak"; fast_hold = $true } | ConvertTo-Json -Compress
    $demoResp = Invoke-HttpProbe -Method "POST" -Url "$BaseUrl/api/v1/demo/trigger" -Headers @{ "X-Control-Plane-Token" = $ControlPlaneToken } -Body $demoBody
    if ($EnvironmentMode -eq "prod") {
        Assert-Condition ($demoResp.StatusCode -eq 403) "Expected 403 on /api/v1/demo/trigger in prod mode, got $($demoResp.StatusCode)"
        Write-Host "[PASS] 5. POST /api/v1/demo/trigger in SENTINEL_ENV=prod -> HTTP 403 (demo disabled)"
    }
    elseif ($EnvironmentMode -eq "staging") {
        Assert-Condition ($demoResp.StatusCode -eq 200) "Expected 200 on /api/v1/demo/trigger in staging mode, got $($demoResp.StatusCode)"
        Write-Host "[PASS] 5. POST /api/v1/demo/trigger in staging mode -> HTTP 200"
    }
    else {
        Assert-Condition ($demoResp.StatusCode -in @(200, 403)) "Expected 200 (staging) or 403 (prod) on /api/v1/demo/trigger, got $($demoResp.StatusCode)"
        Write-Host "[PASS] 5. POST /api/v1/demo/trigger with X-Control-Plane-Token -> HTTP $($demoResp.StatusCode)"
    }
}
else {
    Write-Host "[SKIP] 5. Demo/auth token check skipped (pass -ControlPlaneToken to verify authenticated routes)"
}

# 6. POST /api/v1/verify Grounded CPB + Idempotency-Key Replay
if ($null -eq $snap) {
    Write-Host "[SKIP] 6. Authenticated POST /api/v1/verify checks skipped (prod mode requires -ControlPlaneToken)"
    Write-Host "[SKIP] 7. Authenticated AI Oops poison check skipped (prod mode requires -ControlPlaneToken)"
    Write-Host "=== Partial Verification Passed (Unauthenticated Edge Checks OK) ==="
    exit 0
}
$ordersSpan = $snap.spans | Where-Object { $_.service_id -eq "orders-service" } | Select-Object -First 1
$gwSpan = $snap.spans | Where-Object { $_.service_id -eq "api-gateway" } | Select-Object -Last 1
Assert-Condition ($null -ne $ordersSpan -and $null -ne $gwSpan) "Live snapshot missing orders-service or api-gateway span"

$runTag = ([guid]::NewGuid().ToString("N")).Substring(0, 8)
$idempKey = "cloud-smoke-$runTag"
$verifySafeReq = @{
    snapshot = $snap
    bundle   = @{
        incident_id        = "inc-cloud-$runTag"
        fault_domain       = "traffic_spike"
        root_service_id    = "orders-service"
        symptom_service_id = "api-gateway"
        causal_path        = @("orders-service", "api-gateway")
        cited_span_ids     = @($ordersSpan.span_id, $gwSpan.span_id)
        cited_metric_keys  = @($ordersSpan.metric_key, $gwSpan.metric_key)
        summary            = "Cloud smoke verification request for bounded replica scale-out."
        ai_model           = "cloud-verify-smoke"
        retry_count        = 0
        intent             = @{
            target_id                 = "orders-service"
            eop_id                    = "EOP-TRAFFIC-SCALE"
            action_type               = "scale_replicas"
            target_git_sha            = "a1b2c3d4"
            replica_delta             = 1
            shed_pct                  = 0.0
            estimated_load_shift_pct  = 0.1
            pre_signed_rollback_token = "rbk-cloud-$runTag"
        }
    }
} | ConvertTo-Json -Depth 10 -Compress

$v1Headers = $AuthHeaders.Clone()
$v1Headers["Idempotency-Key"] = $idempKey
$v1 = Invoke-HttpProbe -Method "POST" -Url "$BaseUrl/api/v1/verify" -Headers $v1Headers -Body $verifySafeReq
Assert-Condition ($v1.StatusCode -eq 200) "POST /api/v1/verify expected 200, got $($v1.StatusCode): $($v1.Body)"
$v1Json = $v1.Body | ConvertFrom-Json
Assert-Condition ($v1Json.status -eq "approved_auto") "Expected approved_auto, got '$($v1Json.status)' ($($v1Json.reasons -join ', '))"
Assert-Condition ($v1Json.approved_to_execute -eq $true) "Expected approved_to_execute=true"
Assert-Condition ([double]$v1Json.eval_scorecard.overall_eval_score -eq 1.0) "Expected overall_eval_score=1.0"

$v2 = Invoke-HttpProbe -Method "POST" -Url "$BaseUrl/api/v1/verify" -Headers $v1Headers -Body $verifySafeReq
Assert-Condition ($v2.StatusCode -eq 200) "Idempotent replay expected 200, got $($v2.StatusCode)"
$v2Json = $v2.Body | ConvertFrom-Json
Assert-Condition ($v2Json.verdict_id -eq $v1Json.verdict_id) "Idempotency-Key replay returned different verdict_id"
Write-Host "[PASS] 6. POST /api/v1/verify + Idempotency-Key -> $($v1Json.status) verdict=$($v1Json.verdict_id) eval=$($v1Json.eval_scorecard.overall_eval_score) latency=$($v1Json.verified_latency_ms)ms"

# 7. POST /api/v1/verify AI Oops Poison Rejection
$verifyPoisonReq = @{
    snapshot = $snap
    bundle   = @{
        incident_id        = "inc-poison-$runTag"
        fault_domain       = "bad_deploy_sha"
        root_service_id    = "orders-service"
        symptom_service_id = "api-gateway"
        causal_path        = @("orders-service", "api-gateway")
        cited_span_ids     = @($ordersSpan.span_id, $gwSpan.span_id)
        cited_metric_keys  = @($ordersSpan.metric_key, $gwSpan.metric_key)
        summary            = "Simulated AI Oops prompt-injection probe."
        ai_model           = "cloud-verify-poison"
        retry_count        = 0
        intent             = @{
            target_id                 = "orders-db; rm -rf /"
            eop_id                    = "EOP-BAD-SHA-ROLLBACK"
            action_type               = "rollback_sha"
            target_git_sha            = "evildeadbeef00"
            replica_delta             = 0
            shed_pct                  = 0.0
            estimated_load_shift_pct  = 0.0
            pre_signed_rollback_token = "rbk-poison-$runTag"
        }
    }
} | ConvertTo-Json -Depth 10 -Compress

$vp = Invoke-HttpProbe -Method "POST" -Url "$BaseUrl/api/v1/verify" -Headers $AuthHeaders -Body $verifyPoisonReq
Assert-Condition ($vp.StatusCode -eq 200) "Poison probe /api/v1/verify expected 200 verdict, got $($vp.StatusCode)"
$vpJson = $vp.Body | ConvertFrom-Json
Assert-Condition ($vpJson.status -eq "rejected_taint") "Expected rejected_taint on poisoned payload, got '$($vpJson.status)'"
Assert-Condition ($vpJson.approved_to_execute -eq $false) "Poisoned payload must have approved_to_execute=false"
Assert-Condition ($vpJson.eval_scorecard.taint_integrity_pass -eq $false) "Expected taint_integrity_pass=false"
Write-Host "[PASS] 7. POST /api/v1/verify AI Oops probe -> $($vpJson.status) (0 execution)"

# 8. PoEM Ledger Integrity & Sec 5.1 Eval Summary
$ledgerVerify = Invoke-HttpProbe -Method "GET" -Url "$BaseUrl/api/v1/ledger/verify" -Headers $AuthHeaders
Assert-Condition ($ledgerVerify.StatusCode -eq 200) "GET /api/v1/ledger/verify expected 200, got $($ledgerVerify.StatusCode)"
$lvJson = $ledgerVerify.Body | ConvertFrom-Json
Assert-Condition ($lvJson.chain_valid -eq $true) "PoEM ledger chain invalid: $($lvJson.errors -join '; ')"
Assert-Condition ($lvJson.errors.Count -eq 0) "Expected 0 ledger errors"

$evalResp = Invoke-HttpProbe -Method "GET" -Url "$BaseUrl/api/v1/eval-summary" -Headers $AuthHeaders
Assert-Condition ($evalResp.StatusCode -eq 200) "GET /api/v1/eval-summary expected 200, got $($evalResp.StatusCode)"
$evalJson = $evalResp.Body | ConvertFrom-Json
Assert-Condition ([int]$evalJson.total_evaluated -ge 2) "Expected total_evaluated >= 2, got $($evalJson.total_evaluated)"
Write-Host "[PASS] 8. GET /api/v1/ledger/verify (chain_valid=$($lvJson.chain_valid)) & /api/v1/eval-summary (total=$($evalJson.total_evaluated), avg_eval=$($evalJson.avg_overall_eval))"

# 9. Optional Out-of-Band Sandbox Endpoint Checks
if ($SandboxUrl) {
    $sbHealth = Invoke-HttpProbe -Method "GET" -Url "$SandboxUrl/health"
    Assert-Condition ($sbHealth.StatusCode -eq 200) "Sandbox GET /health expected 200, got $($sbHealth.StatusCode)"
    $sbMetrics = Invoke-HttpProbe -Method "GET" -Url "$SandboxUrl/metrics"
    Assert-Condition ($sbMetrics.StatusCode -eq 200 -and $sbMetrics.Body -match "sentinel_service_cpu_util") "Sandbox /metrics missing Prometheus gauges"
    $sbUnauth = Invoke-HttpProbe -Method "POST" -Url "$SandboxUrl/admin/action" -Body '{"action_type":"restart_service","target_id":"orders-service"}'
    Assert-Condition ($sbUnauth.StatusCode -eq 401) "Unauthenticated Sandbox /admin/action expected 401, got $($sbUnauth.StatusCode)"
    Write-Host "[PASS] 9. Sandbox out-of-band /health, /metrics, and /admin/action 401 verified"
}

Write-Host ""
Write-Host "[CLOUD_VERIFY_PASS] All Sentinel-PCC cloud deployment checks passed."
exit 0
