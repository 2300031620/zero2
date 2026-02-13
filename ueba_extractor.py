import json
from datetime import datetime
from collections import defaultdict

LOG_FILE = "windows_logs.json"
OUTPUT_FILE = "ueba_features.json"

FAILED_LOGIN_EVENTS = {4625}
PRIVILEGE_EVENTS = {4672}

users = defaultdict(list)

with open(LOG_FILE, "r") as f:
    logs = json.load(f)

for log in logs:
    user = log.get("user", "SYSTEM")

    time_str = log.get("time")
    if not time_str:
        continue

    try:
        time = datetime.strptime(time_str, "%a %b %d %H:%M:%S %Y")
    except ValueError:
        continue

    users[user].append({
        "event_id": log.get("event_id"),
        "time": time,
        "event_type": log.get("event_type")
    })

ueba_output = []

for user, events in users.items():
    failed_logins = sum(1 for e in events if e["event_id"] in FAILED_LOGIN_EVENTS)
    privilege_escalation = any(e["event_id"] in PRIVILEGE_EVENTS for e in events)
    off_hours = any(e["time"].hour < 6 or e["time"].hour > 22 for e in events)

    risk = failed_logins * 10
    if privilege_escalation:
        risk += 40
    if off_hours:
        risk += 15

    risk = min(risk, 100)

    ueba_output.append({
        "user": user,
        "failed_logins": failed_logins,
        "privilege_escalation": privilege_escalation,
        "off_hours_activity": off_hours,
        "risk_score": risk
    })

with open(OUTPUT_FILE, "w") as f:
    json.dump(ueba_output, f, indent=4)

print("[+] UEBA features generated successfully")
