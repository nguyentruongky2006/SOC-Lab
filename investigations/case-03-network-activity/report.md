# Case 3: PowerShell DNS query and repeated outbound connections

| | |
|---|---|
| Date | 25 December 2026, 06:52:59 to 06:53:23 UTC |
| Endpoint | WIN11-LAB |
| Alerts | 100122, level 10 (4 times); 100121, level 6; 100120, level 3 (twice); 92213, level 15; 92029, level 6 |
| ATT&CK | T1071.001 and T1071.004 Application Layer Protocol |
| Verdict | True positive on simulated activity. The destination is harmless |

## What happened

PowerShell ran a script from the user's Temp folder, resolved `example.com` and opened five TCP connections to it on port 443. I generated the activity with `scripts/04-Run-Cases.ps1`.

## Timeline (UTC, Sysmon UtcTime)

| Time | Sysmon ID | Event |
|---|---|---|
| 06:52:59.818 | 11 | `soc-lab-case03.ps1` written to the Temp folder |
| 06:52:59.821 | 1 | `powershell.exe` (PID 4896) starts with this script |
| 06:53:01.107 | 22 | `example.com` resolves to 104.20.23.154 and 172.66.147.243 |
| 06:53:01.235 | 22 | Second query for `example.com` |
| 06:53:01.266 | 3 | Connection 1 to 104.20.23.154:443 |
| 06:53:06.312 | 3 | Connection 2 |
| 06:53:11.340 | 3 | Connection 3 |
| 06:53:16.367 | 3 | Connection 4 |
| 06:53:21.410 | 3 | Connection 5 |

## Analysis

- **Correlation.** The DNS and network events share one `ProcessGuid`, and the destination address is in the DNS answer. This ties the domain, address and process together.
- **Pattern.** The connections are 5.03 to 5.05 seconds apart. Regular intervals like this are typical of beaconing, and here they come from a `Start-Sleep` in the test script.
- **The level 15 alert.** Rule 92213 reported an executable file dropped in a folder used by malware. The file was the test script. The alert describes the behaviour correctly, but the severity alone does not make it an incident.

## Detection gaps

1. **The first connection was not correlated.** It raised 100121 instead of 100122. The connection happened after the DNS query, but its event reached the log first (record 469, against 470 and 471 for DNS). Rule 100122 needs the DNS event to arrive first. The other four connections were correlated. Run 2 gave the same result, so this limit is repeatable.
2. **No content.** Sysmon shows the process, address and port, but not what was sent. A packet capture or proxy log would be needed for that. The T1071.001 mapping is based on port 443 only.

## False positives

Module updates, cloud tools and admin scripts behave in the same way. A real environment needs a list of known destinations and scripts.

## Response in a real environment

Check the reputation of the domain and address, get the script and identify what created it, then search for the same destination on other endpoints.

Files: run 1 [events](windows-events.json) and [alerts](wazuh-alerts.json), run 2 [events](run2-windows-events.json) and [alerts](run2-wazuh-alerts.json)
