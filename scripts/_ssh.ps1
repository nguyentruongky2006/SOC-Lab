# Shared SSH settings. A key made only for this lab avoids typing the VM password at every step.
# ECDSA is used because the SSH server in the Wazuh 4.14.12 OVA does not accept Ed25519 keys.
$SshDir  = Join-Path $env:USERPROFILE '.ssh'
$SshKey  = Join-Path $SshDir 'soc-lab_ecdsa'
$SshHost = 'wazuh-user@127.0.0.1'
$SshOpts = @('-i', $SshKey, '-o', 'IdentitiesOnly=yes', '-o', 'StrictHostKeyChecking=accept-new',
             '-o', "UserKnownHostsFile=$SshDir\soc-lab_known_hosts", '-o', 'ConnectTimeout=20')
