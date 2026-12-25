<#
.SYNOPSIS
  Copies the custom rules to the Wazuh VM, validates them and restarts the manager.
.DESCRIPTION
  Run in a normal PowerShell window. The wazuh-user password is asked for once, to install a lab-only SSH key.
  The server script backs up every file it changes and rolls back the rules if validation fails.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot '_ssh.ps1')

New-Item -ItemType Directory -Force -Path $SshDir | Out-Null
if (-not (Test-Path $SshKey)) {
    # cmd.exe is used because Windows PowerShell drops empty arguments.
    & cmd.exe /c "ssh-keygen -q -t ecdsa -b 256 -N `"`" -C soc-lab -f `"$SshKey`""
    if ($LASTEXITCODE -ne 0) { throw 'ssh-keygen failed.' }
}
# Quiet check: a refused key is normal before the key has been installed.
$check = @('-o', 'BatchMode=yes', '-o', 'LogLevel=QUIET')
& ssh.exe -p 2222 @SshOpts @check $SshHost true
if ($LASTEXITCODE -ne 0) {
    Write-Host 'Type the password of wazuh-user and press Enter (nothing is shown while you type):' -ForegroundColor Yellow
    $pub = (Get-Content "$SshKey.pub" -Raw).Trim()
    $install = "umask 077; mkdir -p ~/.ssh; touch ~/.ssh/authorized_keys; grep -qxF '$pub' ~/.ssh/authorized_keys || printf '\n%s\n' '$pub' >> ~/.ssh/authorized_keys; chmod go-w ~; chmod 700 ~/.ssh; chmod 600 ~/.ssh/authorized_keys; restorecon -R ~/.ssh 2>/dev/null; true"
    & ssh.exe -p 2222 @SshOpts $SshHost $install
    if ($LASTEXITCODE -ne 0) { throw 'Could not log in to the VM.' }
    & ssh.exe -p 2222 @SshOpts @check $SshHost true
    if ($LASTEXITCODE -eq 0) {
        Write-Host 'Password accepted. It will not be needed again.' -ForegroundColor Green
    } else {
        Write-Host 'Password accepted, but the VM refused the lab key. The password will be asked for a few more times.' -ForegroundColor Yellow
        New-Item -ItemType Directory -Force -Path "$root\logs" | Out-Null
        & cmd.exe /c "ssh -v -p 2222 -i `"$SshKey`" -o IdentitiesOnly=yes -o BatchMode=yes -o `"UserKnownHostsFile=$SshDir\soc-lab_known_hosts`" $SshHost true 2> `"$root\logs\ssh-debug.txt`""
    }
}
$files = @("$root\wazuh\local_rules.xml", "$root\wazuh\server-setup.sh", "$root\wazuh\export-alerts.sh")
& scp.exe -P 2222 @SshOpts @files "${SshHost}:/tmp/"
if ($LASTEXITCODE -ne 0) { throw 'scp failed. Is the VM running?' }
$setup = "sed -i 's/\r$//' /tmp/*.sh /tmp/local_rules.xml && sudo bash /tmp/server-setup.sh"
& ssh.exe -p 2222 @SshOpts $SshHost 'sudo -n true'
if ($LASTEXITCODE -eq 0) {
    & ssh.exe -p 2222 @SshOpts $SshHost $setup | Out-Host
} else {
    Write-Host 'sudo needs the wazuh-user password again:' -ForegroundColor Yellow
    & ssh.exe -t -p 2222 @SshOpts $SshHost $setup
}
if ($LASTEXITCODE -ne 0) { throw 'Server setup failed. Read the message above.' }
Write-Host 'Server configured.' -ForegroundColor Green
