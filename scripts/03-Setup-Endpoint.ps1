#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Turns on the Windows log sources, Sysmon and the Wazuh agent.
.DESCRIPTION
  Changes made (previous values are saved in C:\ProgramData\SOC-Lab\backup):
    - Audit policy: Process Creation (success) and Logon (success + failure)
    - Registry: command line in Event ID 4688, PowerShell Script Block Logging (4104)
    - Sysmon (built-in Windows 11 feature if available, otherwise Sysinternals)
    - Wazuh agent 4.14.12 pointing at 127.0.0.1
  Windows Defender and other protections are left alone.
  Undo: scripts\99-Restore.ps1
#>
$ErrorActionPreference = 'Stop'
$root    = Split-Path $PSScriptRoot -Parent
$state   = 'C:\ProgramData\SOC-Lab'
$backup  = Join-Path $state 'backup'
$tmp     = Join-Path $state 'downloads'
New-Item -ItemType Directory -Force -Path $backup, $tmp | Out-Null

function Assert-MicrosoftOrWazuhSignature([string]$Path, [string]$Publisher) {
    $sig = Get-AuthenticodeSignature -FilePath $Path
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch $Publisher) {
        throw "Signature check failed for $Path (status: $($sig.Status), signer: $($sig.SignerCertificate.Subject))"
    }
}

# --- 1. Back up current settings (first run only) --------------------------
$auditBackup = Join-Path $backup 'auditpol.csv'
if (-not (Test-Path $auditBackup)) {
    & auditpol.exe /backup /file:$auditBackup | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not back up the audit policy.' }
}
$regItems = @(
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; Name = 'ProcessCreationIncludeCmdLine_Enabled' },
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; Name = 'EnableScriptBlockLogging' }
)
$regBackup = Join-Path $backup 'registry.json'
if (-not (Test-Path $regBackup)) {
    $saved = foreach ($r in $regItems) {
        $old = $null
        if (Test-Path $r.Path) { $old = (Get-ItemProperty -Path $r.Path -Name $r.Name -ErrorAction SilentlyContinue).($r.Name) }
        [pscustomobject]@{ Path = $r.Path; Name = $r.Name; Old = $old }
    }
    ConvertTo-Json -InputObject @($saved) | Set-Content -Path $regBackup -Encoding ASCII
}

# --- 2. Log sources --------------------------------------------------------
# GUIDs work on every Windows display language.
& auditpol.exe /set '/subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'auditpol failed for Process Creation.' }
& auditpol.exe /set '/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}' /success:enable /failure:enable | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'auditpol failed for Logon.' }
foreach ($r in $regItems) {
    if (-not (Test-Path $r.Path)) { New-Item -Path $r.Path -Force | Out-Null }
    New-ItemProperty -Path $r.Path -Name $r.Name -Value 1 -PropertyType DWord -Force | Out-Null
}
Write-Host '[1/3] Windows log sources enabled.' -ForegroundColor Green

# --- 3. Sysmon -------------------------------------------------------------
$config = Join-Path $root 'sysmon\sysmonconfig.xml'
$modeFile = Join-Path $backup 'sysmon-mode.txt'
$service = Get-Service -Name 'Sysmon*' -ErrorAction SilentlyContinue
if ($service) {
    if (-not (Test-Path $modeFile)) {
        throw 'Sysmon is already installed and was not set up by this lab. Stopping, so its configuration is not overwritten.'
    }
    $exe = if ((Get-Content $modeFile -Raw).Trim() -eq 'builtin') { 'sysmon.exe' } else { "$tmp\Sysmon\Sysmon64.exe" }
    & $exe -c $config
    if ($LASTEXITCODE -ne 0) { throw "Sysmon configuration update failed (exit $LASTEXITCODE)." }
} else {
    $feature = $null
    try { $feature = Get-WindowsOptionalFeature -Online -FeatureName Sysmon -ErrorAction Stop } catch { Write-Host 'Built-in Sysmon is not available here; using the Sysinternals version.' }
    if ($feature) {
        $result = Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -All -NoRestart
        Set-Content -Path $modeFile -Value 'builtin' -Encoding ASCII
        if ($result.RestartNeeded) { throw 'Windows needs a restart to finish enabling Sysmon. Restart, then run this script again.' }
        $sysmonExe = 'sysmon.exe'
    } else {
        $zip = Join-Path $tmp 'Sysmon.zip'
        & curl.exe -L --fail -o $zip 'https://download.sysinternals.com/files/Sysmon.zip'
        if ($LASTEXITCODE -ne 0) { throw 'Sysmon download failed.' }
        Expand-Archive -Path $zip -DestinationPath (Join-Path $tmp 'Sysmon') -Force
        $sysmonExe = Join-Path $tmp 'Sysmon\Sysmon64.exe'
        Assert-MicrosoftOrWazuhSignature $sysmonExe 'O=Microsoft Corporation'
        Set-Content -Path $modeFile -Value 'standalone' -Encoding ASCII
    }
    if ($feature) { & $sysmonExe -i $config } else { & $sysmonExe -accepteula -i $config }
    if ($LASTEXITCODE -ne 0) { throw "Sysmon install failed (exit $LASTEXITCODE)." }
}
Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' | Out-Null
Write-Host '[2/3] Sysmon running.' -ForegroundColor Green

# --- 4. Wazuh agent --------------------------------------------------------
$agentDir = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent'
if (-not (Get-Service -Name WazuhSvc -ErrorAction SilentlyContinue)) {
    $msi = Join-Path $tmp 'wazuh-agent-4.14.12-1.msi'
    & curl.exe -L --fail -o $msi 'https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.12-1.msi'
    if ($LASTEXITCODE -ne 0) { throw 'Wazuh agent download failed.' }
    Assert-MicrosoftOrWazuhSignature $msi 'Wazuh'
    $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "/i `"$msi`" /q WAZUH_MANAGER=`"127.0.0.1`" WAZUH_AGENT_NAME=`"WIN11-LAB`""
    if ($p.ExitCode -notin 0, 3010) { throw "Agent install failed (msiexec exit $($p.ExitCode))." }
}

# Add the two channels that the default agent configuration does not collect.
$conf = Join-Path $agentDir 'ossec.conf'
$text = [IO.File]::ReadAllText($conf)
if ($text -notmatch 'Microsoft-Windows-Sysmon/Operational') {
    Copy-Item $conf (Join-Path $backup 'ossec.conf') -Force
    $block = @'
  <!-- SOC-Lab: extra channels -->
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Microsoft-Windows-PowerShell/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

'@
    $at = $text.LastIndexOf('</ossec_config>')
    if ($at -lt 0) { throw 'Unexpected ossec.conf layout; nothing was changed in it.' }
    [IO.File]::WriteAllText($conf, $text.Insert($at, $block), (New-Object Text.UTF8Encoding($false)))
}
Restart-Service WazuhSvc
$stateFile = Join-Path $agentDir 'wazuh-agent.state'
$connected = $false
foreach ($i in 1..24) {
    Start-Sleep -Seconds 5
    if ((Test-Path $stateFile) -and (Select-String -Path $stateFile -Pattern "^status='connected'" -Quiet)) { $connected = $true; break }
}
if (-not $connected) { throw "The agent has not connected yet. See $agentDir\ossec.log and check that the VM is running." }
Write-Host '[3/3] Wazuh agent connected.' -ForegroundColor Green
