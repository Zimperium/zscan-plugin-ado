<#
.SYNOPSIS
Uploads mobile build artifacts to zScan, waits for analysis, and downloads reports.

.DESCRIPTION
This script supports both Azure DevOps task parameters and legacy direct-invocation
parameters. Credentials are treated as sensitive values and are cleared or redacted
where practical before errors are reported.
#>
param(
    # Legacy console_url/server_url and client_env parameters remain for existing callers.
    [string]$server_url, # Legacy Azure DevOps parameter
    [string]$console_url,
    [string]$client_env,
    # API credentials default to environment variables so callers do not need to embed secrets.
    [string]$client_id = $env:ZSCAN_CLIENT_ID,
    [string]$secret = $env:ZSCAN_CLIENT_SECRET,
    [string]$team_name = "Default",
    [Parameter(Mandatory)][string]$input_file,
    # Report format can contain one format or a comma/semicolon/space-separated list.
    [string]$report_format = "sarif",
    [string]$report_location = ".",
    [string]$report_file_name,
    # Boolean task parameters arrive as objects in Azure DevOps, so they are normalized later.
    [object]$wait_for_report = "true",
    [int]$report_timeout,
    [int]$polling_interval,
    [int]$network_timeout = 600,
    # Pipeline metadata is forwarded with the uploaded build for traceability.
    [string]$branch_name,
    [string]$build_number,
    [string]$environment,
    [object]$fail_on_scan_findings = "false",
    [string]$scan_evaluation_mode = "any_finding",
    [string]$minimum_severity = "low",
    [int]$retry_attempts = 3,
    [int]$retry_delay_seconds = 5,
    [double]$retry_backoff_factor = 2,
    [int]$status_timeout_minutes = 45,
    [int]$status_poll_interval_seconds = 30,
    [int]$report_timeout_minutes = 20,
    [int]$report_poll_interval_seconds = 6
)

$ErrorActionPreference = "Stop"
# HTTP responses in these lists are safe to retry because they commonly indicate
# temporary service or network saturation rather than an invalid request.
$transientHttpStatuses = @(408, 429, 500, 502, 503, 504)
$transientReportStatuses = @(0, 404, 425, 408, 429, 500, 502, 503, 504)
$supportedFormats = @("sarif", "json", "pdf")
$tokenForRedaction = $null

function Get-PropertyValue {
    # API payload shapes vary; this helper returns null instead of leaking property lookup exceptions.
    param($Object, [string]$Name)
    if ($null -eq $Object -or $null -eq $Object.PSObject.Properties[$Name]) { return $null }
    return $Object.PSObject.Properties[$Name].Value
}

function Get-SafeErrorMessage {
    param([Parameter(Mandatory)]$ErrorRecord)
    # Sanitize credentials and URL query data before writing an error to pipeline logs.
    $message = $ErrorRecord.Exception.Message
    foreach ($value in @($client_id, $secret, $tokenForRedaction)) {
        if ($value) { $message = $message.Replace([string]$value, "***") }
    }
    $message = [regex]::Replace($message, '(https?://[^\s?#]+)[?#][^\s]*', '$1[redacted]')
    return [regex]::Replace($message, '(Bearer\s+)[A-Za-z0-9._~+/=-]+', '$1***', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
}

function Test-TransientNetworkError {
    param([Parameter(Mandatory)]$ErrorRecord)
    # Walk nested exceptions so known network failures are retried even when
    # PowerShell wraps them in a higher-level HTTP exception.
    $exception = $ErrorRecord.Exception
    while ($null -ne $exception) {
        if ($exception -is [System.Net.WebException]) {
            return $exception.Status -in @(
                [System.Net.WebExceptionStatus]::Timeout,
                [System.Net.WebExceptionStatus]::ConnectFailure,
                [System.Net.WebExceptionStatus]::NameResolutionFailure,
                [System.Net.WebExceptionStatus]::ConnectionClosed,
                [System.Net.WebExceptionStatus]::ReceiveFailure,
                [System.Net.WebExceptionStatus]::SendFailure,
                [System.Net.WebExceptionStatus]::ProxyNameResolutionFailure
            )
        }
        if ($exception -is [System.Net.Sockets.SocketException]) {
            return $exception.SocketErrorCode -in @(
                [System.Net.Sockets.SocketError]::ConnectionReset,
                [System.Net.Sockets.SocketError]::ConnectionRefused,
                [System.Net.Sockets.SocketError]::TimedOut,
                [System.Net.Sockets.SocketError]::HostNotFound,
                [System.Net.Sockets.SocketError]::TryAgain,
                [System.Net.Sockets.SocketError]::NetworkUnreachable,
                [System.Net.Sockets.SocketError]::HostUnreachable
            )
        }
        if ($exception -is [System.Net.Http.HttpRequestException]) {
            $inner = $exception.InnerException
            while ($null -ne $inner) {
                if ($inner -is [System.Security.Authentication.AuthenticationException]) { return $false }
                $inner = $inner.InnerException
            }
            return $true
        }
        $exception = $exception.InnerException
    }
    return $false
}

function Invoke-ZScanRequest {
    param(
        [Parameter(Mandatory)][scriptblock]$Operation,
        [Parameter(Mandatory)][string]$Label,
        [int[]]$RetryableStatusCodes = $transientHttpStatuses,
        [switch]$ReturnHttpErrors
    )
    # Exponential backoff is capped at 60 seconds to keep pipeline retries bounded.
    for ($attempt = 1; $attempt -le $retry_attempts; $attempt++) {
        try {
            $response = & $Operation
        } catch {
            if (-not (Test-TransientNetworkError $_)) { throw }
            if ($attempt -ge $retry_attempts) {
                if ($ReturnHttpErrors) { return [pscustomobject]@{ StatusCode = 0; Body = $null } }
                throw
            }
            $delay = [Math]::Min($retry_delay_seconds * [Math]::Pow($retry_backoff_factor, $attempt - 1), 60)
            Write-Warning "$Label had a transient network error. Retrying in $([Math]::Ceiling($delay))s (attempt $($attempt + 1) of $retry_attempts)."
            if ($delay -gt 0) { Start-Sleep -Seconds ([Math]::Ceiling($delay)) }
            continue
        }
        $status = [int]$response.StatusCode
        if (($status -ge 200 -and $status -lt 300) -or $ReturnHttpErrors) { return $response }
        if ($status -eq 401 -or $status -eq 403) {
            throw "$Label failed authentication (HTTP $status). Verify API credentials and permissions."
        }
        if ($status -notin $RetryableStatusCodes) { throw "$Label failed with HTTP status $status." }
        if ($attempt -ge $retry_attempts) { throw "$Label failed after $retry_attempts attempt(s). Last HTTP status: $status." }
        $delay = [Math]::Min($retry_delay_seconds * [Math]::Pow($retry_backoff_factor, $attempt - 1), 60)
        Write-Warning "$Label failed with transient HTTP status $status. Retrying in $([Math]::Ceiling($delay))s (attempt $($attempt + 1) of $retry_attempts)."
        if ($delay -gt 0) { Start-Sleep -Seconds ([Math]::Ceiling($delay)) }
    }
}

function Get-ZScanReportFormats {
    param([string]$Value)
    # "all" expands to every supported format; unsupported names are ignored with a warning.
    $formats = @($Value.ToLowerInvariant() -split '[\s,;|]+' | Where-Object { $_ })
    if ($formats -contains "all") { return $supportedFormats }
    $invalid = @($formats | Where-Object { $_ -notin $supportedFormats } | Select-Object -Unique)
    if ($invalid.Count -gt 0) {
        Write-Warning "Ignoring unsupported report_format value(s): $($invalid -join ', '). Supported values are json, sarif, pdf, or all."
    }
    $result = @($formats | Where-Object { $_ -in $supportedFormats } | Select-Object -Unique)
    if ($result.Count -eq 0) {
        Write-Warning "No supported report formats were provided; defaulting to sarif."
        return @("sarif")
    }
    return $result
}

function Get-ReportPath {
    param([string]$InputPath, [string]$AssessmentId, [string]$Format, [int]$FileCount, [int]$FormatCount)
    # Avoid filename collisions when an input pattern matches multiple files or
    # multiple report formats are requested.
    $inputBase = [System.IO.Path]::GetFileNameWithoutExtension($InputPath)
    if (-not $report_file_name) {
        $name = "zscan-results-$inputBase-$AssessmentId.$Format"
    } elseif ($FileCount -eq 1 -and $FormatCount -eq 1) {
        $name = [System.IO.Path]::GetFileName($report_file_name)
    } else {
        $base = [System.IO.Path]::GetFileNameWithoutExtension($report_file_name)
        if ($FileCount -gt 1) { $base = "${base}_${inputBase}" }
        if ($FormatCount -gt 1) { $base = "${base}_${Format}" }
        $name = "$base.$Format"
    }
    return Join-Path $report_location $name
}

function Update-ZScanAccessToken {
    # Refresh an access token near the 15-minute age threshold; a refresh failure
    # is non-fatal because the existing token may still be valid.
    if (((Get-Date) - $lastRefresh).TotalMinutes -lt 15 -or -not $refreshToken) { return }
    try {
        $refresh = Invoke-ZScanApi -Uri "$server_url/api/auth/v1/api_keys/access" -Method Post `
            -Body (@{ refreshToken = $refreshToken } | ConvertTo-Json -Compress) -Label "Token refresh"
        $token = Get-PropertyValue $refresh.Body "accessToken"
        if (-not $token) { throw "Token refresh response did not contain an access token." }
        $script:tokenForRedaction = [string]$token
        $script:access_token = ConvertTo-SecureString $token -AsPlainText -Force
        $script:refreshToken = Get-PropertyValue $refresh.Body "refreshToken"
        $script:lastRefresh = Get-Date
    } catch {
        Write-Warning "Token refresh failed: $(Get-SafeErrorMessage $_). Continuing with the current token."
        $script:lastRefresh = Get-Date
    }
}

function Get-FindingSeverity {
    param($Finding)
    # Prefer the human-readable severity; fall back to the API ordinal when needed.
    $severity = Get-PropertyValue $Finding "severity"
    if ($severity -is [string]) {
        $value = $severity.Trim().ToLowerInvariant()
        if ($value -in @("informational", "low", "medium", "high", "critical", "best practices")) { return $value }
        return "unknown"
    }
    $ordinal = Get-PropertyValue $Finding "severityOrdinal"
    if ($null -ne $ordinal -and [string]$ordinal -match '^\d+$' -and [int]$ordinal -ge 0 -and [int]$ordinal -le 5) {
        return @("informational", "low", "medium", "high", "critical", "best practices")[[int]$ordinal]
    }
    return "unknown"
}

function Test-ScanFindings {
    param($Report, [string]$InputPath, [string]$AssessmentId)
    # Numeric ranks allow the script to compare a finding against minimum_severity.
    # "Best practices" and unknown findings do not trigger severity failures.
    $ranks = @{
        informational = 0; low = 1; medium = 2; high = 3; critical = 4
        "best practices" = -2; unknown = -1
    }
    $summary = @{}
    foreach ($severity in $ranks.Keys) { $summary[$severity] = @{ total = 0; unaccepted = 0 } }
    $threshold = $ranks[$minimum_severity]
    $matched = $false
    foreach ($finding in @(Get-PropertyValue $Report "findings")) {
        $severity = Get-FindingSeverity $finding
        $summary[$severity].total++
        $accepted = Get-PropertyValue $finding "accepted_status"
        if ($accepted -ceq $false) { $summary[$severity].unaccepted++ }
        if ($ranks[$severity] -ge $threshold -and $ranks[$severity] -ge 0 -and
            ($scan_evaluation_mode -ne "unaccepted_finding_only" -or $accepted -ceq $false)) {
            $matched = $true
        }
    }
    Write-Host "Scan Summary for assessment ${AssessmentId}:"
    foreach ($severity in @("informational", "low", "medium", "high", "critical", "best practices", "unknown")) {
        $counts = $summary[$severity]
        if ($counts.total -gt 0) { Write-Host "  ${severity}: total=$($counts.total), unaccepted=$($counts.unaccepted)" }
    }
    if ($matched) {
        Write-Warning "Scan findings met the configured criteria (mode=$scan_evaluation_mode, minimum severity=$minimum_severity) for $InputPath."
    } else {
        Write-Host "Scan findings did not meet the configured criteria (mode=$scan_evaluation_mode, minimum severity=$minimum_severity) for $InputPath."
    }
    return $matched
}

function Invoke-ZScanApi {
    param([string]$Uri, [string]$Method = "Get", [string]$Body, [switch]$Authenticated, [switch]$ReturnHttpErrors, [string]$Label = "zScan request")
    # Authenticated calls refresh credentials when needed; SkipHttpErrorCheck lets
    # the shared retry helper consistently handle both HTTP and transport failures.
    if ($Authenticated) { Update-ZScanAccessToken }
    Invoke-ZScanRequest -Label $Label -ReturnHttpErrors:$ReturnHttpErrors -Operation {
        $status = 0
        $parameters = @{
            Uri = $Uri; Method = $Method; TimeoutSec = $network_timeout
            SkipHttpErrorCheck = $true; StatusCodeVariable = "status"
        }
        if ($Authenticated) {
            $parameters.Authentication = "Bearer"
            $parameters.Token = $access_token
            $parameters.AllowUnencryptedAuthentication = $server_url.StartsWith("http://")
        }
        if ($Body) {
            $parameters.ContentType = "application/json"
            $parameters.Body = $Body
        }
        $content = Invoke-RestMethod @parameters
        [pscustomobject]@{ StatusCode = [int]$status; Body = $content }
    }
}

function Get-ZScanReport {
    param([string]$Format, [string]$AssessmentId, [string]$Destination)
    # Download to a temporary file first so a partial response cannot replace a valid report.
    $tempPath = "$Destination.$([guid]::NewGuid().ToString('N')).tmp"
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $lastStatus = 0
    Start-Sleep -Seconds $report_poll_interval_seconds
    try {
        while ($watch.Elapsed.TotalSeconds -lt $reportTimeoutSeconds) {
            if ($Format -eq "pdf") {
                $metadata = Invoke-ZScanApi -Uri "$server_url/api/zdev-app/public/v1/assessments/$AssessmentId/report" `
                    -Authenticated -ReturnHttpErrors -Label "PDF report metadata request"
                $lastStatus = [int]$metadata.StatusCode
                if ($lastStatus -ge 200 -and $lastStatus -lt 300) {
                    $reportUrl = Get-PropertyValue $metadata.Body "cdn_link"
                    if (-not $reportUrl) { throw "PDF report URL was not returned for assessment $AssessmentId." }
                    $download = Invoke-ZScanRequest -Label "PDF report download" -ReturnHttpErrors -Operation {
                        $response = Invoke-WebRequest -Uri $reportUrl -TimeoutSec $network_timeout -SkipHttpErrorCheck `
                            -PassThru -OutFile $tempPath
                        [pscustomobject]@{ StatusCode = [int]$response.StatusCode }
                    }
                    $lastStatus = [int]$download.StatusCode
                }
            } else {
                Update-ZScanAccessToken
                $download = Invoke-ZScanRequest -Label "$($Format.ToUpperInvariant()) report download" -ReturnHttpErrors -Operation {
                    $response = Invoke-WebRequest -Uri "$server_url/api/zdev-app/public/v1/assessments/$AssessmentId/$Format" `
                        -Authentication Bearer -Token $access_token -TimeoutSec $network_timeout `
                        -AllowUnencryptedAuthentication:$($server_url.StartsWith("http://")) `
                        -SkipHttpErrorCheck -PassThru -OutFile $tempPath
                    [pscustomobject]@{ StatusCode = [int]$response.StatusCode }
                }
                $lastStatus = [int]$download.StatusCode
            }

            if ($lastStatus -eq 200) {
                if (-not (Test-Path -LiteralPath $tempPath -PathType Leaf) -or (Get-Item -LiteralPath $tempPath).Length -eq 0) {
                    throw "$($Format.ToUpperInvariant()) report for assessment $AssessmentId was empty."
                }
                Move-Item -LiteralPath $tempPath -Destination $Destination -Force
                return
            }
            if ($lastStatus -eq 401 -or $lastStatus -eq 403) { throw "Report download failed authentication (HTTP $lastStatus)." }
            if ($lastStatus -notin $transientReportStatuses) { throw "Report download failed with HTTP status $lastStatus." }
            Write-Output "$($Format.ToUpperInvariant()) report is not ready (HTTP $lastStatus); retrying."
            if (Test-Path -LiteralPath $tempPath) { Remove-Item -LiteralPath $tempPath -Force }
            Start-Sleep -Seconds $report_poll_interval_seconds
        }
        $timeoutText = "$report_timeout_minutes minute(s)"
        throw "Timed out after $timeoutText waiting for the $($Format.ToUpperInvariant()) report for assessment $AssessmentId (last status $lastStatus)."
    } finally {
        if (Test-Path -LiteralPath $tempPath) { Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue }
    }
}

$exitCode = 0
$reportFiles = [System.Collections.Generic.List[string]]::new()
try {
    # Initial setup validates configuration before any credential or upload API call.
    if (-not $input_file) { throw "Please provide the path to the APK/IPA file(s)." }
    if (-not $client_id -or -not $secret) { throw "Provide client_id and secret as parameters or ZSCAN_CLIENT_ID and ZSCAN_CLIENT_SECRET environment variables." }
    if ($console_url) { $server_url = $console_url }
    if (-not $server_url) {
        $server_url = if ($client_env) { "https://$client_env.zimperium.com" } else { "https://zc202.zimperium.com" }
    }
    $server_url = $server_url.TrimEnd(' ', '/')
    if ($server_url -notmatch '^https?://') { throw "Console URL must start with http:// or https://." }
    if ($retry_attempts -lt 1 -or $retry_attempts -gt 10) { throw "retry_attempts must be between 1 and 10." }
    if ($retry_delay_seconds -lt 0 -or $retry_delay_seconds -gt 60) { throw "retry_delay_seconds must be between 0 and 60." }
    if ([double]::IsNaN($retry_backoff_factor) -or [double]::IsInfinity($retry_backoff_factor) -or
        $retry_backoff_factor -lt 1 -or $retry_backoff_factor -gt 5) {
        throw "retry_backoff_factor must be between 1 and 5."
    }
    if ($network_timeout -lt 1) { throw "network_timeout must be greater than zero." }
    if ($polling_interval -lt 0 -or $report_timeout -lt 0) { throw "Legacy timeout and polling values cannot be negative." }
    if ($polling_interval -gt 0) { $status_poll_interval_seconds = $polling_interval }
    if ($report_timeout -gt 21600) { throw "Legacy report_timeout must not exceed 21600 seconds (360 minutes)." }
    $statusTimeoutSeconds = $status_timeout_minutes * 60
    if ($report_timeout -gt 0) { $statusTimeoutSeconds = $report_timeout }
    $reportTimeoutSeconds = $report_timeout_minutes * 60
    if ($status_timeout_minutes -lt 1 -or $status_timeout_minutes -gt 360) { throw "status_timeout_minutes must be between 1 and 360." }
    if ($report_timeout_minutes -lt 1 -or $report_timeout_minutes -gt 180) { throw "report_timeout_minutes must be between 1 and 180." }
    if ($status_poll_interval_seconds -lt 5 -or $status_poll_interval_seconds -gt 300) { throw "status_poll_interval_seconds must be between 5 and 300." }
    if ($report_poll_interval_seconds -lt 1 -or $report_poll_interval_seconds -gt 120) { throw "report_poll_interval_seconds must be between 1 and 120." }

    # Azure DevOps passes booleans as strings or objects; normalize all forms to actual booleans.
    $wait_for_report = ([string]$wait_for_report).Trim().ToLowerInvariant()
    $fail_on_scan_findings = ([string]$fail_on_scan_findings).Trim().ToLowerInvariant()
    if ($wait_for_report -notin @("true", "false")) { throw "wait_for_report must be true or false." }
    if ($fail_on_scan_findings -notin @("true", "false")) { throw "fail_on_scan_findings must be true or false." }
    $wait_for_report = $wait_for_report -eq "true"
    $fail_on_scan_findings = $fail_on_scan_findings -eq "true"

    $scan_evaluation_mode = $scan_evaluation_mode.Trim().ToLowerInvariant()
    if ($scan_evaluation_mode -notin @("any_finding", "unaccepted_finding_only")) {
        Write-Warning "Invalid scan_evaluation_mode; defaulting to any_finding."
        $scan_evaluation_mode = "any_finding"
    }
    $minimum_severity = $minimum_severity.Trim().ToLowerInvariant()
    if ($minimum_severity -notin @("informational", "low", "medium", "high", "critical")) {
        Write-Warning "Invalid minimum_severity; defaulting to low."
        $minimum_severity = "low"
    }
    $formats = @(Get-ZScanReportFormats $report_format)
    $files = @(Get-ChildItem -Path $input_file -File -ErrorAction SilentlyContinue)
    if ($files.Count -eq 0) { throw "No files found matching input: $input_file" }
    if ($files.Count -gt 5) { throw "Pattern matched $($files.Count) files, exceeding the maximum of 5. Narrow the input pattern." }
    if (-not (Test-Path -LiteralPath $report_location -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $report_location -Force
    }

    # Login once for the batch, then use the access token for uploads and assessment requests.
    # Remove the client secret from memory immediately after creating the login payload.
    $login = Invoke-ZScanApi -Uri "$server_url/api/auth/v1/api_keys/login" -Method Post `
        -Body (@{ clientId = $client_id; secret = $secret } | ConvertTo-Json -Compress) -Label "Authentication request"
    $secret = $null
    $token = Get-PropertyValue $login.Body "accessToken"
    $refreshToken = Get-PropertyValue $login.Body "refreshToken"
    if (-not $token) { throw "Authentication response did not contain an access token." }
    $tokenForRedaction = [string]$token
    $access_token = ConvertTo-SecureString $token -AsPlainText -Force
    $lastRefresh = Get-Date
    Write-Output "Authenticated to zScan at $server_url."
} catch {
    Write-Error (Get-SafeErrorMessage $_) -ErrorAction Continue
    exit 3
}

$index = 0
foreach ($file in $files) {
    # Process each matching artifact independently so one failed file does not prevent
    # later files in the batch from being uploaded.
    $index++
    $inputPath = $file.FullName
    Write-Output "--- Processing file $index of $($files.Count): $inputPath ---"
    try {
        $upload = Invoke-ZScanRequest -Label "Upload of $inputPath" -Operation {
            $status = 0
            $body = Invoke-RestMethod -Uri "$server_url/api/zdev-upload/public/v1/uploads/build" -Method Post `
                -Authentication Bearer -Token $access_token -TimeoutSec $network_timeout `
                -AllowUnencryptedAuthentication:$($server_url.StartsWith("http://")) `
                -SkipHttpErrorCheck -StatusCodeVariable status `
                -Form @{
                    buildFile = Get-Item -LiteralPath $inputPath
                    notifyUploader = "false"
                    buildNumber = $build_number
                    environment = $environment
                    branchName = $branch_name
                    ciToolId = "ADO"
                    ciToolName = "Azure DevOps"
                }
            [pscustomobject]@{ StatusCode = [int]$status; Body = $body }
        }
        $buildId = Get-PropertyValue $upload.Body "buildId"
        $appId = Get-PropertyValue $upload.Body "zdevAppId"
        $teamId = Get-PropertyValue $upload.Body "teamId"
        if (-not $buildId) { throw "Upload of $inputPath returned a malformed response without buildId." }
        Write-Output "Upload successful for $inputPath; buildId: $buildId"

        # Older API responses may not include teamId. Resolve and assign the app only when
        # needed, and treat team assignment failures as non-fatal.
        if ($null -eq $teamId -and $appId) {
            try {
                Start-Sleep -Seconds $status_poll_interval_seconds
                $teamsResponse = Invoke-ZScanApi -Uri "$server_url/api/auth/public/v1/teams" -Authenticated -Label "Team list request"
                $teams = Get-PropertyValue $teamsResponse.Body "content"
                $team = @($teams | Where-Object { $_.name -eq $team_name } | Select-Object -First 1)
                if ($team.Count -eq 0 -and $team_name -ne "Default") {
                    Write-Output "Team '$team_name' not found; falling back to Default."
                    $team = @($teams | Where-Object { $_.name -eq "Default" } | Select-Object -First 1)
                }
                if ($team.Count -eq 0) {
                    Write-Warning "Could not find team '$team_name' or Default; continuing with scan."
                } else {
                    $targetTeamId = Get-PropertyValue $team[0] "id"
                    $null = Invoke-ZScanApi -Uri "$server_url/api/zdev-app/public/v1/apps/$appId/upload" `
                        -Method Put -Authenticated -Label "Team assignment" `
                        -Body (@{ teamId = $targetTeamId } | ConvertTo-Json -Compress)
                    Write-Output "App $appId assigned to team '$team_name'."
                }
            } catch {
                Write-Warning "Team assignment failed for ${inputPath}: $(Get-SafeErrorMessage $_). Continuing with scan."
            }
        } elseif ($null -eq $teamId) {
            Write-Warning "Upload did not return an app ID for team assignment; continuing with scan."
        } else {
            Write-Output "App $appId already belongs to team ID $teamId."
        }

        if (-not $wait_for_report -and -not $fail_on_scan_findings) {
            Write-Output "wait_for_report is false; upload submitted."
            continue
        }

        # Poll until the assessment is complete or the configured status timeout expires.
        $statusWatch = [System.Diagnostics.Stopwatch]::StartNew()
        $malformedCount = 0
        Start-Sleep -Seconds $status_poll_interval_seconds
        while ($true) {
            if (((Get-Date) - $lastRefresh).TotalMinutes -ge 15 -and $refreshToken) {
                try {
                    $refresh = Invoke-ZScanApi -Uri "$server_url/api/auth/v1/api_keys/access" -Method Post `
                        -Body (@{ refreshToken = $refreshToken } | ConvertTo-Json -Compress) -Label "Token refresh"
                    $token = Get-PropertyValue $refresh.Body "accessToken"
                    if (-not $token) { throw "Token refresh response did not contain an access token." }
                    $tokenForRedaction = [string]$token
                    $access_token = ConvertTo-SecureString $token -AsPlainText -Force
                    $refreshToken = Get-PropertyValue $refresh.Body "refreshToken"
                    $lastRefresh = Get-Date
                } catch {
                    Write-Warning "Token refresh failed: $(Get-SafeErrorMessage $_). Continuing with the current token."
                    $lastRefresh = Get-Date
                }
            }
            $statusResult = Invoke-ZScanApi -Uri "$server_url/api/zdev-app/public/v1/assessments/status?buildId=$([uri]::EscapeDataString([string]$buildId))" `
                -Authenticated -ReturnHttpErrors -Label "Assessment status request"
            $status = [int]$statusResult.StatusCode
            if ($status -eq 401 -or $status -eq 403) { throw "Assessment status request failed authentication (HTTP $status)." }
            if ($status -eq 0 -or $status -eq 404 -or $status -in $transientHttpStatuses) {
                Write-Output "Assessment is not ready (HTTP $status); polling again."
            } elseif ($status -lt 200 -or $status -ge 300) {
                throw "Assessment status request failed with HTTP status $status."
            } else {
                $metadata = Get-PropertyValue $statusResult.Body "zdevMetadata"
                $analysis = Get-PropertyValue $metadata "analysis"
                if ($null -eq $metadata -or $null -eq $analysis -or [string]$analysis -eq "") {
                    $malformedCount++
                    if ($malformedCount -ge $retry_attempts) { throw "Assessment status was malformed $malformedCount times in a row." }
                    Write-Warning "Assessment status response was malformed; retrying ($malformedCount of $retry_attempts)."
                } elseif ([string]$analysis -eq "Failed") {
                    throw "zScan analysis reported Failed for buildId $buildId; no report was produced."
                } elseif ([string]$analysis -eq "Done") {
                    $assessmentId = Get-PropertyValue $statusResult.Body "id"
                    if (-not $assessmentId) { throw "Completed assessment did not return an assessment ID." }
                    break
                } else {
                    $malformedCount = 0
                    Write-Output "zScan status for buildId $buildId is $analysis."
                }
            }
            if ($statusWatch.Elapsed.TotalSeconds -ge $statusTimeoutSeconds) {
                $statusTimeoutText = if ($report_timeout -gt 0) { "$report_timeout second(s)" } else { "$status_timeout_minutes minute(s)" }
                throw "Timed out after $statusTimeoutText waiting for assessment $buildId."
            }
            Start-Sleep -Seconds $status_poll_interval_seconds
        }
        Write-Output "zScan finished; assessment ID: $assessmentId."

        # Finding-gated builds need JSON for evaluation even if the caller did not request
        # it as an output report.
        $formatsToDownload = @($formats)
        if ($fail_on_scan_findings -and $formatsToDownload -notcontains "json") { $formatsToDownload += "json" }
        $downloaded = @{}
        foreach ($format in $formatsToDownload) {
            # Evaluation-only JSON files are temporary and are removed after the findings check.
            $evaluationOnly = $fail_on_scan_findings -and $format -eq "json" -and $formats -notcontains "json"
            if ($evaluationOnly) {
                $destination = Join-Path $report_location "zscan-eval-$([guid]::NewGuid().ToString('N')).json"
            } else {
                $destination = Get-ReportPath -InputPath $inputPath -AssessmentId $assessmentId -Format $format `
                    -FileCount $files.Count -FormatCount $formats.Count
            }
            Get-ZScanReport -Format $format -AssessmentId $assessmentId -Destination $destination
            $downloaded[$format] = $destination
            if (-not $evaluationOnly) {
                $reportFiles.Add($destination)
                Write-Output "$($format.ToUpperInvariant()) report saved to: $destination"
            }
        }

        if ($fail_on_scan_findings) {
            try {
                try {
                    $jsonReport = Get-Content -LiteralPath $downloaded["json"] -Raw | ConvertFrom-Json
                } catch {
                    throw "Unable to parse the JSON report required for scan evaluation: $(Get-SafeErrorMessage $_)"
                }
                # A matching finding changes the pipeline exit code to 1; processing can continue
                # for other files before the script exits.
                if (Test-ScanFindings -Report $jsonReport -InputPath $inputPath -AssessmentId $assessmentId) { $exitCode = 1 }
            } finally {
                # Do not expose or retain JSON downloaded solely for exit-code evaluation.
                if ($formats -notcontains "json" -and $downloaded["json"]) {
                    Remove-Item -LiteralPath $downloaded["json"] -Force
                }
            }
        }
    } catch {
        # Per-file failures set an unsuccessful exit code but do not abort the remaining batch.
        Write-Warning "Processing failed for ${inputPath}: $(Get-SafeErrorMessage $_)"
        $exitCode = 1
    }
}

if ($reportFiles.Count -gt 0) {
    # Expose successful report paths to downstream Azure DevOps task steps and logging.
    Write-Output "All reports generated:"
    $reportFiles | ForEach-Object { Write-Output "- $_" }
    $env:ZSCAN_REPORT_FILE = $reportFiles -join ','
    Write-Output "Environment variable ZSCAN_REPORT_FILE set to: $env:ZSCAN_REPORT_FILE"
    if ($env:TF_BUILD -eq "True") {
        $pipelineReportFiles = $env:ZSCAN_REPORT_FILE.Replace('%', '%AZP25').Replace(';', '%3B').Replace(']', '%5D').Replace("`r", '%0D').Replace("`n", '%0A')
        Write-Host "##vso[task.setvariable variable=ZSCAN_REPORT_FILE]$pipelineReportFiles"
    }
} elseif ($wait_for_report -or $fail_on_scan_findings) {
    Write-Warning "No reports were successfully generated."
}
Write-Output "Script finished."
exit $exitCode
