#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Exports the events and alerts that belong to the three cases into evidence\ (read-only on the logs).
.DESCRIPTION
  Admin rights are needed to read the Security log. The lab SSH key made by step 2 is used.
  Only events inside the recorded time windows that match each case are kept.
  The computer name, user name and SIDs are replaced. Check the files before publishing them.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$ev   = Join-Path $root 'evidence'
. (Join-Path $PSScriptRoot '_ssh.ps1')
$run  = Get-Content "$ev\run.json" -Raw | ConvertFrom-Json

function Protect-Text([string]$s) {
    $s = [regex]::Replace($s, 'S-1-5-21-\d+-\d+-\d+-\d+', 'S-1-5-21-REDACTED')
    $names = @($env:COMPUTERNAME, $env:USERNAME, (Split-Path $env:USERPROFILE -Leaf))
    foreach ($u in Get-ChildItem "$env:SystemDrive\Users" -Directory) { $names += $u.Name }
    foreach ($n in ($names | Where-Object { $_ -and $_ -notin 'Public', 'Default', 'SOC_Lab' } | Sort-Object Length -Descending -Unique)) {
        $label = if ($n -eq $env:COMPUTERNAME) { 'WIN11-LAB' } else { 'labuser' }
        $s = [regex]::Replace($s, '(?:(?<!\w)|(?<=\\[nrt]))' + [regex]::Escape($n) + '(?!\w)', $label, 'IgnoreCase')
    }
    $s
}

function Get-CaseEvent($Case, [string]$Log, [int[]]$Id, [scriptblock]$Keep) {
    $filter = @{
        LogName = $Log; Id = $Id
        StartTime = ([datetime]$Case.start).ToLocalTime(); EndTime = ([datetime]$Case.end).ToLocalTime()
    }
    foreach ($e in @(Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue)) {
        $data = [ordered]@{}
        foreach ($d in ([xml]$e.ToXml()).Event.EventData.Data) { $data[$d.Name] = $d.'#text' }
        # Source addresses can identify the home network.
        foreach ($k in 'SourceIp', 'SourceHostname') { if ($data.Contains($k)) { $data[$k] = 'REDACTED' } }
        if (& $Keep $data) {
            [pscustomobject]@{
                timeUtc = $e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
                log = $Log; eventId = $e.Id; recordId = $e.RecordId; data = $data
            }
        }
    }
}

$sysmon = 'Microsoft-Windows-Sysmon/Operational'
$ps     = 'Microsoft-Windows-PowerShell/Operational'
$result = [ordered]@{}
$result['case01'] = @(Get-CaseEvent $run.case01 'Security' 4625 { param($d) $d.TargetUserName -eq 'lab_bruteforce' })
$result['case02'] = @(
    Get-CaseEvent $run.case02 'Security' 4688 { param($d) $d.CommandLine -match '-EncodedCommand' }
    Get-CaseEvent $run.case02 $sysmon 1 { param($d) $d.CommandLine -match '-EncodedCommand' }
    Get-CaseEvent $run.case02 $ps 4104 { param($d) $d.ScriptBlockText -match 'Base64String' }
)
$result['case03'] = @(
    Get-CaseEvent $run.case03 $sysmon 1 { param($d) $d.CommandLine -match 'soc-lab-case03' }
    Get-CaseEvent $run.case03 $sysmon 22 { param($d) $d.QueryName -match 'example\.com' -and $d.Image -match 'powershell' }
    Get-CaseEvent $run.case03 $sysmon 3 { param($d) $d.Image -match 'powershell' }
)
foreach ($c in $result.Keys) {
    $items = $result[$c]
    $sorted = @($items | Sort-Object -Property 'timeUtc', 'recordId')
    $json = ConvertTo-Json -InputObject $sorted -Depth 6
    [IO.File]::WriteAllText("$ev\$c-windows-events.json", (Protect-Text $json), (New-Object Text.UTF8Encoding($false)))
    Write-Host ("{0}: {1} Windows events" -f $c, $sorted.Count)
}

Write-Host 'Fetching Wazuh alerts for the same time windows...'
$fmt  = 'yyyy-MM-ddTHH:mm:ss.fffZ'
$from = ([datetime]$run.case01.start).ToUniversalTime().ToString($fmt)
$to   = ([datetime]$run.case03.end).ToUniversalTime().AddMinutes(3).ToString($fmt)
& ssh.exe -p 2222 @SshOpts $SshHost "sudo -n /usr/local/sbin/soc-lab-export $from $to" | Out-Host
if ($LASTEXITCODE -ne 0) { throw 'Alert export failed.' }
$raw = Join-Path $env:TEMP 'soc-lab-alerts.json'
& scp.exe -P 2222 @SshOpts "${SshHost}:/tmp/soc-lab-alerts.json" $raw
if ($LASTEXITCODE -ne 0) { throw 'Could not copy the alerts.' }
$alerts = [IO.File]::ReadAllText($raw)
[IO.File]::WriteAllText("$ev\wazuh-alerts.json", (Protect-Text $alerts), (New-Object Text.UTF8Encoding($false)))
Remove-Item $raw

# Agent warnings help to explain events that never reached the manager.
$agentLog = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent\ossec.log'
New-Item -ItemType Directory -Force -Path "$root\logs" | Out-Null
@(Select-String -Path $agentLog -Pattern 'WARNING|ERROR|buffer' | Select-Object -Last 200 | ForEach-Object { $_.Line }) |
    Set-Content -Path "$root\logs\agent-warnings.txt" -Encoding UTF8
Write-Host "Evidence saved in $ev" -ForegroundColor Green
