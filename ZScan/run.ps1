<#
.SYNOPSIS
Azure DevOps task entry point for zScan.

.DESCRIPTION
Maps task input environment variables into the script parameters used by zScan.ps1.
#>
$ErrorActionPreference = "Stop"

# Azure DevOps exposes secret inputs as environment variables; pass them through
# the names already supported by the underlying script.
$env:ZSCAN_CLIENT_ID = $env:INPUT_CLIENTID
$env:ZSCAN_CLIENT_SECRET = $env:INPUT_CLIENTSECRET

# Build a hashtable so task inputs can be forwarded consistently as named parameters.
$parameters = @{
    server_url = $env:INPUT_SERVERURL
    console_url = $env:INPUT_CONSOLEURL
    client_env = $env:INPUT_CLIENTENV
    team_name = $env:INPUT_TEAMNAME
    input_file = $env:INPUT_INPUTFILE
    report_format = $env:INPUT_REPORTFORMAT
    report_location = $env:INPUT_REPORTLOCATION
    report_file_name = $env:INPUT_REPORTFILENAME
    wait_for_report = $env:INPUT_WAITFORREPORT
    report_timeout = $env:INPUT_REPORTTIMEOUT
    polling_interval = $env:INPUT_POLLINGINTERVAL
    network_timeout = $env:INPUT_NETWORKTIMEOUT
    branch_name = $env:INPUT_BRANCHNAME
    build_number = $env:INPUT_BUILDNUMBER
    environment = $env:INPUT_ENVIRONMENT
    fail_on_scan_findings = $env:INPUT_FAILONSCANFINDINGS
    scan_evaluation_mode = $env:INPUT_SCANEVALUATIONMODE
    minimum_severity = $env:INPUT_MINIMUMSEVERITY
    retry_attempts = $env:INPUT_RETRYATTEMPTS
    retry_delay_seconds = $env:INPUT_RETRYDELAYSECONDS
    retry_backoff_factor = $env:INPUT_RETRYBACKOFFFACTOR
    status_timeout_minutes = $env:INPUT_STATUSTIMEOUTMINUTES
    status_poll_interval_seconds = $env:INPUT_STATUSPOLLINTERVALSECONDS
    report_timeout_minutes = $env:INPUT_REPORTTIMEOUTMINUTES
    report_poll_interval_seconds = $env:INPUT_REPORTPOLLINTERVALSECONDS
}

# Resolve zScan.ps1 relative to this entry-point script in the packaged task.
$zScanScript = Join-Path $PSScriptRoot "zScan.ps1"
if (-not (Test-Path -LiteralPath $zScanScript -PathType Leaf)) {
    throw "The packaged zScan script was not found at '$zScanScript'."
}

# @parameters splats the hashtable as named arguments to zScan.ps1.
& $zScanScript @parameters
