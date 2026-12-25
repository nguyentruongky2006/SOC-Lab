#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Undoes 03-Setup-Endpoint.ps1. Add -RemoveVM to delete the Wazuh VM and its data as well.
#>
param([switch]$RemoveVM, [string]$VmName = 'Wazuh-SOC-Lab')
$ErrorActionPreference = 'Stop'
$backup = 'C:\ProgramData\SOC-Lab\backup'

$agent = Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -eq 'Wazuh Agent' } | Select-Object -First 1
if ($agent) {
    Start-Process msiexec.exe -Wait -ArgumentList "/x $($agent.PSChildName) /qn"
    Write-Host 'Wazuh agent removed.'
}

$modeFile = Join-Path $backup 'sysmon-mode.txt'
if (Test-Path $modeFile) {
    $mode = (Get-Content $modeFile -Raw).Trim()
    if ($mode -eq 'builtin') {
        & sysmon.exe -u
        Disable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart | Out-Null
    } else {
        & 'C:\ProgramData\SOC-Lab\downloads\Sysmon\Sysmon64.exe' -u
    }
    Remove-Item $modeFile
    Write-Host 'Sysmon removed.'
}

if (Test-Path "$backup\registry.json") {
    foreach ($r in (Get-Content "$backup\registry.json" -Raw | ConvertFrom-Json)) {
        if ($null -eq $r.Old) { Remove-ItemProperty -Path $r.Path -Name $r.Name -ErrorAction SilentlyContinue }
        else { Set-ItemProperty -Path $r.Path -Name $r.Name -Value $r.Old }
    }
    Write-Host 'Registry values restored.'
}
if (Test-Path "$backup\auditpol.csv") {
    & auditpol.exe /restore /file:"$backup\auditpol.csv" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Audit policy restore failed.' }
    Write-Host 'Audit policy restored.'
}

if ($RemoveVM) {
    $answer = Read-Host "Type DELETE to permanently remove the VM $VmName and all its alerts"
    if ($answer -ceq 'DELETE') {
        $vbox = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
        $ErrorActionPreference = 'Continue'  # poweroff reports an error when the VM is already off
        & $vbox controlvm $VmName poweroff
        Start-Sleep -Seconds 5
        & $vbox unregistervm $VmName --delete
        Remove-Item (Join-Path $env:USERPROFILE '.ssh\soc-lab_*') -ErrorAction SilentlyContinue
    }
}
