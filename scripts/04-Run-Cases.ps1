<#
.SYNOPSIS
  Generates harmless activity for the three investigation cases on this computer only.
.DESCRIPTION
  Run in a normal PowerShell window.
    Case 1: 10 failed logons to 127.0.0.1 with an account that does not exist (no real account can be locked).
    Case 2: cmd.exe starts PowerShell with an encoded command that only prints a line of text.
    Case 3: PowerShell resolves example.com and opens 5 short TCP connections to it on port 443.
  Start and end times are saved, so that evidence can be collected for these windows only.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$run  = [ordered]@{}
function Get-Utc { (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ') }

$fake = 'lab_bruteforce'
if (Get-LocalUser -Name $fake -ErrorAction SilentlyContinue) { throw "A real account named $fake exists; stopping." }

Write-Host 'Case 1: failed logons'
$start = Get-Utc
$failed = 0
foreach ($i in 1..10) {
    # Input comes from nul because net use asks for new credentials after a failure.
    & cmd.exe /c "net use \\127.0.0.1\IPC$ WrongPass$i /user:$fake <nul >nul 2>&1"
    if ($LASTEXITCODE -ne 0) { $failed++ }
}
Start-Sleep -Seconds 5
$run['case01'] = [ordered]@{ start = $start; end = Get-Utc; attempts = 10; failed = $failed }

Write-Host 'Case 2: encoded PowerShell'
$start = Get-Utc
# The method name is split so that this script's own text does not match the detection.
$text    = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('SOC-LAB case 02: harmless test string'))
$method  = 'From' + 'Base64String'
$payload = "Write-Output ([Text.Encoding]::UTF8.GetString([Convert]::$method('$text')))"
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($payload))
& cmd.exe /c "powershell.exe -NoProfile -EncodedCommand $encoded"
Start-Sleep -Seconds 5
$run['case02'] = [ordered]@{ start = $start; end = Get-Utc }

Write-Host 'Case 3: DNS query and outbound connections'
$start = Get-Utc
$net = @'
Resolve-DnsName example.com -Type A | Out-Null
1..5 | ForEach-Object {
  $c = New-Object Net.Sockets.TcpClient
  try { $c.Connect('example.com', 443) } catch { Write-Warning $_.Exception.Message } finally { $c.Close() }
  Start-Sleep -Seconds 5
}
'@
$netFile = Join-Path $env:TEMP 'soc-lab-case03.ps1'
Set-Content -Path $netFile -Value $net -Encoding ASCII
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $netFile
Remove-Item $netFile
Start-Sleep -Seconds 5
$run['case03'] = [ordered]@{ start = $start; end = Get-Utc }

New-Item -ItemType Directory -Force -Path "$root\evidence" | Out-Null
$run | ConvertTo-Json -Depth 4 | Set-Content -Path "$root\evidence\run.json" -Encoding ASCII
if ($failed -ne 10) { Write-Warning "Only $failed of 10 logons failed; check case 1 before using it." }
Write-Host 'Done. Wait one minute, then run 05-Collect-Evidence.ps1 as administrator.' -ForegroundColor Green
