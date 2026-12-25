<#
.SYNOPSIS
  Runs the whole lab: VM, server rules, endpoint, cases and evidence. Safe to run again after an error.
.DESCRIPTION
  Steps 1-2 run as the normal user. Steps 3-5 run in a second window after one UAC prompt.
  Progress and errors are written to logs\ (not published).
#>
param([switch]$Elevated)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$logs = Join-Path $root 'logs'
New-Item -ItemType Directory -Force -Path $logs | Out-Null
$part = if ($Elevated) { 'endpoint' } else { 'server' }
$statusFile = Join-Path $logs "status-$part.json"

function Set-Status([string]$Step, [string]$State, [string]$Message) {
    [ordered]@{ time = (Get-Date).ToString('s'); step = $Step; state = $State; message = $Message } |
        ConvertTo-Json | Set-Content -Path $statusFile -Encoding UTF8
}
function Invoke-Step([string]$Script) {
    $script:step = $Script
    Set-Status $Script 'running' ''
    Write-Host "`n=== $Script ===" -ForegroundColor Cyan
    & (Join-Path $PSScriptRoot $Script)
    Set-Status $Script 'ok' ''
}

$step = 'start'
$exitCode = 0
Start-Transcript -Path (Join-Path $logs "$part.log") -Append | Out-Null
try {
    if ($Elevated) {
        Invoke-Step '03-Setup-Endpoint.ps1'
        Invoke-Step '04-Run-Cases.ps1'
        Write-Host 'Waiting 60 seconds for the alerts to arrive...'
        Start-Sleep -Seconds 60
        Invoke-Step '05-Collect-Evidence.ps1'
        Set-Status 'all' 'done' ''
    } else {
        Invoke-Step '01-Create-WazuhVM.ps1'
        Invoke-Step '02-Configure-Server.ps1'
        $step = 'elevated part'
        Write-Host "`nWindows will now ask for administrator rights. Choose Yes." -ForegroundColor Yellow
        $arguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -Elevated' -f $PSCommandPath
        $endpointStatus = Join-Path $logs 'status-endpoint.json'
        if (Test-Path $endpointStatus) { Clear-Content $endpointStatus }
        Start-Process powershell.exe -Verb RunAs -Wait -ArgumentList $arguments
        $state = ''
        if (Test-Path $endpointStatus) { $state = (Get-Content $endpointStatus -Raw | ConvertFrom-Json).state }
        if ($state -ne 'done') { throw 'The administrator part failed. See logs\status-endpoint.json.' }
        Set-Status 'all' 'done' ''
        Write-Host "`nALL DONE." -ForegroundColor Green
    }
} catch {
    $exitCode = 1
    Set-Status $step 'failed' ($_ | Out-String)
    Write-Host "`nFAILED at $step" -ForegroundColor Red
    Write-Host ($_ | Out-String)
    if ($Elevated) { Read-Host 'Press Enter to close' | Out-Null }
} finally {
    Stop-Transcript | Out-Null
}
exit $exitCode
