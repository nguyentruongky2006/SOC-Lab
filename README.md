# Windows Security Monitoring & Incident Investigation Lab

A small home SOC lab: Windows 11 endpoint telemetry is collected by a Wazuh agent, analysed by a Wazuh 4.14.12 server, and used for three alert investigations.

## Results

The three cases were run twice on 25 December 2026. Run 2 tested a corrected version of rule 100100.

| Case | Windows events per run | Main alerts | Report |
|---|---|---|---|
| 1. Brute force | 10 | 100100, 60204 (run 2) | [Report](investigations/case-01-brute-force/report.md) |
| 2. Suspicious PowerShell | 5 | 100110, 92057, 91809 | [Report](investigations/case-02-suspicious-powershell/report.md) |
| 3. Network activity | 8 | 100122, 100121, 100120 | [Report](investigations/case-03-network-activity/report.md) |

All five custom rules fired in both runs. What the runs showed:

- **Rule conflict, fixed.** The first version of rule 100100 stopped default rule 60204 from counting the same failures. After the fix, both rules fired. The first version is kept in [`wazuh/history`](wazuh/history/local_rules-run1.xml).
- **Missing alert, open.** One of ten failed logons raised no alert in run 1. All ten did in run 2. The cause is unknown.
- **Correlation limit, open.** Rule 100122 needs the DNS event to arrive before the connection event. Sysmon wrote them in the opposite order for the first connection in both runs, so that connection only raised 100121.

## Architecture

```mermaid
flowchart LR
  subgraph W["Windows 11 endpoint"]
    S["Security log<br/>4624, 4625, 4688"] --> A["Wazuh agent"]
    Y["Sysmon<br/>1, 3, 11, 22"] --> A
    P["PowerShell Operational<br/>4104"] --> A
  end
  subgraph V["VirtualBox VM: Wazuh 4.14.12"]
    M["Manager<br/>decoders and rules"] --> I["Indexer"] --> D["Dashboard"]
  end
  A -->|"TCP 1514 / 1515, localhost only"| M
```

| Component | Choice | Reason |
|---|---|---|
| Host | Windows 11 Pro, i3-10100F, 12 GB RAM | The computer that was available |
| SIEM | Official Wazuh OVA, 5 GB RAM, 4 vCPU | Below the documented 8 GB, so the indexer heap is set to 1.5 GB. About 2.6 GB was in use right after setup |
| Network | NAT, ports forwarded to 127.0.0.1 only | The lab is not reachable from the LAN |

## Detection rules

Custom rules are in [`wazuh/local_rules.xml`](wazuh/local_rules.xml).

| Rule | Level | Detects | ATT&CK | Why it was added |
|---|---|---|---|---|
| 100100 | 9 | 5 failed logons for one account in 120 s | T1110 | Default rule 60204 groups by source IP and needs 8 failures |
| 100110 | 12 | Encoded PowerShell not started by PowerShell | T1059.001, T1027 | Default rule 92057 only covers PowerShell started by PowerShell |
| 100120 | 3 | DNS query by PowerShell | T1071.004 | Context for 100122 |
| 100121 | 6 | PowerShell connection to an external address | T1071.001 | Separates external from internal traffic |
| 100122 | 10 | 100120 followed by 100121 from the same process | T1071.001 | Correlates Sysmon events 22 and 3 |

Known limits: 100100 misses slow password spraying across many accounts. 100110 misses obfuscation without `-EncodedCommand`. 100121 and 100122 also fire on legitimate admin scripts and module downloads, so they need an allowlist in a real environment.

## Investigation cases

All activity is harmless and stays on my own computer, apart from connections to `example.com`.

| Case | Simulated activity | Main log sources |
|---|---|---|
| 1. Brute force | 10 failed logons to 127.0.0.1 with an account that does not exist | Security 4625 |
| 2. Suspicious PowerShell | `cmd.exe` starts PowerShell with an encoded command that prints text | Security 4688, Sysmon 1, PowerShell 4104 |
| 3. Network activity | PowerShell resolves `example.com` and connects to it five times | Sysmon 1, 3, 22 |

## Reproduce

Run `RUN-LAB.cmd` for everything, or run the steps one by one:

| Step | Script | Admin |
|---|---|---|
| 1 | `scripts/01-Create-WazuhVM.ps1` | No |
| 2 | `scripts/02-Configure-Server.ps1` | No |
| 3 | `scripts/03-Setup-Endpoint.ps1` | Yes |
| 4 | `scripts/04-Run-Cases.ps1` | No |
| 5 | `scripts/05-Collect-Evidence.ps1` | Yes |
| Undo | `scripts/99-Restore.ps1` | Yes |

The endpoint script backs up the audit policy, registry values and agent configuration before changing them. Windows Defender stays on.
