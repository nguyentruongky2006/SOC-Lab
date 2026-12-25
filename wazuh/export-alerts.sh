#!/usr/bin/env bash
# Runs inside the Wazuh VM as root. Usage: soc-lab-export <from-utc> <to-utc>
# Writes the alerts of agent WIN11-LAB that belong to the three cases to /tmp/soc-lab-alerts.json.
set -euo pipefail
python3 - "$1" "$2" <<'PY'
import json, re, sys
from datetime import datetime, timezone

def ts(s):
    s = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", s.replace("Z", "+00:00"))
    return datetime.fromisoformat(s).astimezone(timezone.utc)

start, end = ts(sys.argv[1]), ts(sys.argv[2])

def wanted(a):
    if a.get("agent", {}).get("name") != "WIN11-LAB":
        return False
    d = a.get("data", {}).get("win", {}).get("eventdata", {})
    text = json.dumps(d)
    return ("lab_bruteforce" in text or "-EncodedCommand" in text or "Base64String" in d.get("scriptBlockText", "")
            or "soc-lab-case03" in text or a["rule"]["id"] in ("100120", "100121", "100122", "92101"))

out = []
with open("/var/ossec/logs/alerts/alerts.json", encoding="utf-8", errors="replace") as f:
    for line in f:
        try:
            a = json.loads(line)
            if start <= ts(a["timestamp"]) <= end and wanted(a):
                win = a["data"]["win"]
                if "sourceIp" in win.get("eventdata", {}):
                    # Source addresses can identify the home network.
                    win["eventdata"]["sourceIp"] = win["eventdata"]["sourceHostname"] = "REDACTED"
                    win.get("system", {}).pop("message", None)
                out.append(a)
        except (ValueError, KeyError):
            continue
with open("/tmp/soc-lab-alerts.json", "w", encoding="utf-8") as f:
    json.dump(out, f, indent=1)
counts = {}
for a in out:
    key = (a["rule"]["id"], a["rule"]["level"], a["rule"]["description"])
    counts[key] = counts.get(key, 0) + 1
for (rid, lvl, desc), n in sorted(counts.items()):
    print(f"{n:4d}x rule {rid} (level {lvl}) {desc}")
print(f"{len(out)} alerts exported")
PY
chmod 644 /tmp/soc-lab-alerts.json
