# Case 2: encoded PowerShell command

| | |
|---|---|
| Date | 25 December 2026, 06:51:58 to 06:52:54 UTC |
| Endpoint | WIN11-LAB |
| Alerts | 100110 and 92057, both level 12; 91809, level 10 |
| ATT&CK | T1059.001 PowerShell, T1027 Obfuscated Files or Information, T1140 Deobfuscate/Decode |
| Verdict | True positive on simulated activity. The decoded command is harmless |

## What happened

`cmd.exe` started PowerShell with `-EncodedCommand`. The command decoded a second Base64 string and printed it. I generated the activity with `scripts/04-Run-Cases.ps1`.

## Process tree

```text
powershell.exe (PID 15528)  00-Run-All.ps1 -Elevated
└─ cmd.exe (PID 15096)  /c "powershell.exe -NoProfile -EncodedCommand VwByAGkA..."
   └─ powershell.exe (PID 2844)  -NoProfile -EncodedCommand VwByAGkA...
```

The Sysmon `ProcessGuid` and `ParentProcessGuid` values confirm both links. All three ran at High integrity.

## Timeline (UTC)

| Time | Source | Event |
|---|---|---|
| 06:51:58.399 | Security 4688 | `cmd.exe` created |
| 06:52:35.594 | Security 4688 | Child `powershell.exe` created |
| 06:52:54.627 | PowerShell 4104 | Decoded script block logged |

## Decoded content

Event 4104 shows the script after the first decoding step:

```powershell
Write-Output ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('U09DLUxBQiBjYXNlIDAyOiBoYXJtbGVzcyB0ZXN0IHN0cmluZw==')))
```

The inner string decodes to `SOC-LAB case 02: harmless test string`. The script block contains no download, file write or persistence.

## Analysis

- **Three alerts, one activity.** Default rule 92057 fired on the `cmd.exe` process, because its parent was PowerShell and its command line contained the encoded command. Custom rule 100110 fired on the PowerShell process itself, whose parent was `cmd.exe`. Rule 91809 fired on the decoded script block.
- **Value of the custom rule.** If `cmd.exe` had been started by a program other than PowerShell, the parent condition of 92057 would not have matched, while 100110 does not depend on that. This variant was not run.
- **4688 compared with 4104.** Process events show how PowerShell was started. Only 4104 shows what it ran.
- **Open question.** `cmd.exe` took 37 seconds to start its child process. The logs collected here do not explain the delay. In run 2 it took 18 milliseconds, and the same three rules fired.

## False positives and gaps

Deployment and management tools also use `-EncodedCommand`, so parent process, user and decoded content have to be checked before escalating. Rule 100110 misses obfuscation that does not use this parameter.

## Response in a real environment

Decode the command, isolate the endpoint if the content is malicious, then look for the program that started `cmd.exe` and for the same command on other computers.

Files: run 1 [events](windows-events.json) and [alerts](wazuh-alerts.json), run 2 [events](run2-windows-events.json) and [alerts](run2-wazuh-alerts.json)
