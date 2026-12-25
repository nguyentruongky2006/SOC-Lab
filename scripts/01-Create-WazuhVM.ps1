<#
.SYNOPSIS
  Downloads the official Wazuh 4.14.12 OVA, verifies its SHA-512, imports it into VirtualBox and starts it.
.DESCRIPTION
  Run in a normal (non-admin) PowerShell window.
  The VM uses NAT. SSH, dashboard and agent ports are forwarded to 127.0.0.1 only,
  so nothing is reachable from the LAN or from VPN adapters.
  Undo: scripts\99-Restore.ps1 -RemoveVM
#>
[CmdletBinding()]
param(
    [string]$VmName       = 'Wazuh-SOC-Lab',
    [string]$VmFolder     = 'C:\SOC-Lab-VM',
    [string]$DownloadDir  = 'E:\SOC-Lab-Downloads',
    [int]$MemoryMB        = 5120,
    [int]$Cpus            = 4,
    [switch]$IgnoreLowMemory
)
$ErrorActionPreference = 'Stop'
$version = '4.14.12'
$ovaUrl  = "https://packages.wazuh.com/4.x/vm/wazuh-$version.ova"
$shaUrl  = "https://packages.wazuh.com/4.x/checksums/wazuh/$version/wazuh-$version.ova.sha512"
$ports   = [ordered]@{ ssh = @(2222, 22); dashboard = @(8443, 443); agent = @(1514, 1514); enroll = @(1515, 1515) }

function Invoke-VBox([string[]]$Arguments) {
    & $script:vbox $Arguments
    if ($LASTEXITCODE -ne 0) { throw "VBoxManage failed (exit $LASTEXITCODE): $($Arguments -join ' ')" }
}

$vbox = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
if (-not (Test-Path $vbox)) { throw "VBoxManage.exe not found at $vbox" }

function Test-VmListed([string]$List) {
    [bool]((& $vbox list $List) -match [regex]::Escape("`"$VmName`""))
}
$needGB = [math]::Round($MemoryMB / 1024 + 0.5, 1)

if (-not (Test-VmListed 'vms')) {
    # --- Preflight ---
    $sysDrive = Get-PSDrive -Name $VmFolder.Substring(0, 1)
    $diskGB = [math]::Round($sysDrive.Free / 1073741824, 1)
    Write-Host "Free disk on $($sysDrive.Name): $diskGB GB"
    if ($diskGB -lt 60) { throw 'The VM disk can grow to 50 GB. Free up space or pass another -VmFolder.' }

    # --- Download and verify ---
    New-Item -ItemType Directory -Force -Path $DownloadDir, $VmFolder | Out-Null
    $ova = Join-Path $DownloadDir "wazuh-$version.ova"
    $shaText = (& curl.exe -sSL --fail $shaUrl) -join ' '
    if ($LASTEXITCODE -ne 0) { throw 'Could not download the SHA-512 file.' }
    $expected = ($shaText.Trim() -split '\s+')[0].ToUpper()
    Write-Host "Downloading $ovaUrl (several GB; running again resumes the download)"
    & curl.exe -L --fail --retry 5 --continue-at '-' --output $ova $ovaUrl
    $curlExit = $LASTEXITCODE
    if (-not (Test-Path $ova)) { throw "Download failed (curl exit $curlExit)." }
    Write-Host 'Checking SHA-512...'
    $actual = (Get-FileHash -Algorithm SHA512 -Path $ova).Hash
    if ($actual -ne $expected) {
        throw "SHA-512 mismatch (curl exit $curlExit). If the download was cut off, run this again to resume it. Otherwise delete $ova first."
    }
    Write-Host 'SHA-512 OK. Importing...'
    Invoke-VBox @('import', $ova, '--vsys', '0', '--vmname', $VmName, '--basefolder', $VmFolder, '--cpus', $Cpus, '--memory', $MemoryMB)
}

if (Test-VmListed 'runningvms') {
    Write-Host "$VmName is already running."
} else {
    foreach ($name in $ports.Keys) {
        $p = $ports[$name][0]
        if (Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue) {
            throw "Port $p ($name) is already in use on this computer."
        }
    }
    # Repeated on every start, so that an interrupted first run is completed.
    Invoke-VBox @('modifyvm', $VmName, '--graphicscontroller', 'vmsvga', '--rtcuseutc', 'on', '--nic1', 'nat')
    $info = (& $vbox showvminfo $VmName --machinereadable) -join "`n"
    foreach ($name in $ports.Keys) {
        if ($info -match "`"$name,tcp,") { continue }
        $hostPort = $ports[$name][0]
        $guestPort = $ports[$name][1]
        $forward = '{0},tcp,127.0.0.1,{1},,{2}' -f $name, $hostPort, $guestPort
        Invoke-VBox @('modifyvm', $VmName, '--natpf1', $forward)
    }
    while (-not $IgnoreLowMemory) {
        $freeGB = [math]::Round((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1048576, 1)
        Write-Host "Free RAM: $freeGB GB (needed: $needGB GB)"
        if ($freeGB -ge $needGB) { break }
        Write-Host 'Close browsers and games. Checking again in 15 seconds...' -ForegroundColor Yellow
        Start-Sleep -Seconds 15
    }
    Invoke-VBox @('startvm', $VmName, '--type', 'headless')
}

# --- Wait for the dashboard ------------------------------------------------
Write-Host 'Waiting for the dashboard (up to 15 minutes on first boot)...'
$deadline = (Get-Date).AddMinutes(15)
$ready = $false
while ((Get-Date) -lt $deadline) {
    $code = & curl.exe -k -s -o NUL -m 10 -w '%{http_code}' 'https://127.0.0.1:8443/app/login'
    if ($code -in '200', '302') { $ready = $true; break }
    Start-Sleep -Seconds 15
}
if (-not $ready) { throw 'The dashboard did not answer in time. Open the VM window in VirtualBox to see its state.' }
Write-Host 'Ready: https://127.0.0.1:8443' -ForegroundColor Green
