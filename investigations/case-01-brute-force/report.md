# Case 1: repeated failed logons

| | |
|---|---|
| Date | 25 December 2026, 06:50:38 to 06:51:47 UTC |
| Endpoint | WIN11-LAB |
| Alert | Rule 100100, level 10 (level 9 since run 2): 5 failed logons for account `lab_bruteforce` within 120 seconds |
| ATT&CK | T1110 Brute Force |
| Verdict | True positive on simulated activity. No account was compromised |

## What happened

Ten network logons to the endpoint failed in 70 seconds. Every attempt used the same account name, `lab_bruteforce`, which does not exist on the computer. I generated the activity with `scripts/04-Run-Cases.ps1`.

## Evidence

All ten Security events with ID 4625 share these values:

| Field | Value | Meaning |
|---|---|---|
| TargetUserName | `lab_bruteforce` | One account was targeted |
| Status / SubStatus | `0xC000006D` / `0xC0000064` | Logon failed because the user name does not exist |
| LogonType | 3 | Network logon, such as SMB |
| AuthenticationPackageName | NTLM | |
| IpAddress | 127.0.0.1 | The attempts came from the endpoint itself |

## Timeline (UTC)

| Time | Event |
|---|---|
| 06:50:38.207 | First 4625 |
| 06:51:18.120 | Sixth 4625. It is the fifth one processed by Wazuh, and rule 100100 fires on it |
| 06:51:47.866 | Tenth and last 4625 |

## Analysis

- **Origin.** The source address is the endpoint itself, so I pivoted to process creation events (4688 and Sysmon 1). They show PowerShell starting `cmd.exe`, which starts `net.exe use \\127.0.0.1\IPC$` for each attempt.
- **Impact.** SubStatus `0xC0000064` means the account does not exist, so none of these attempts could succeed. The collected evidence covers this account only. In a real case I would also search for a 4624 from the same source.
- **Side finding.** Command-line logging recorded the test passwords in clear text, because they were passed to `net.exe` as arguments. Access to these logs should be restricted.

## Detection gaps

1. **One failure is missing from Wazuh.** Windows recorded ten 4625 events and Wazuh raised alerts for nine. The event at 06:51:08.577 has no alert. For the same attempt, the `net.exe` 4688 event and both Sysmon events have no alert either, while the `cmd.exe` event at 06:51:05.494 does. Several sources being affected at once suggests that events were lost before rule matching. The cause has not been established.
2. **Default rule 60204 did not fire.** The first version of rule 100100 used `if_matched_sid` on 60122. In the Wazuh 4.14.12 source, events of a rule referenced that way are stored in that rule's own list and not in the group list that 60204 reads. My custom rule had therefore weakened a default detection. The rule now uses `if_matched_group` and level 9.

## Retest (run 2, 07:17:18 to 07:17:55 UTC)

I repeated the test with the corrected rule. All ten failed logons raised an alert:

| Failed logon | Rule |
|---|---|
| 1 to 4 | 60122 |
| 5 | 100100 |
| 6 to 8 | 60122 |
| 9 | 60204 |
| 10 | 60122 |

The custom and the default rule now both fire. The missing alert from run 1 did not come back, but its cause is still unknown.

## Response in a real environment

Block or isolate the source, check for successful logons from it, and review whether SMB has to be reachable. For an internal source, investigate that computer first.

Files: run 1 [events](windows-events.json) and [alerts](wazuh-alerts.json), run 2 [events](run2-windows-events.json) and [alerts](run2-wazuh-alerts.json)
