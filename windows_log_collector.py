import win32evtlog
import json
from datetime import datetime

server = 'localhost'
log_type = 'Security'  # Can also be System or Application

handle = win32evtlog.OpenEventLog(server, log_type)

flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

events = win32evtlog.ReadEventLog(handle, flags, 0)

logs = []

for event in events[:20]:
    logs.append({
        "event_id": event.EventID,
        "source": event.SourceName,
        "time": event.TimeGenerated.Format(),
        "event_type": event.EventType,
    })

with open("windows_logs.json", "w") as f:
    json.dump(logs, f, indent=4)

print("Windows logs collected successfully")
