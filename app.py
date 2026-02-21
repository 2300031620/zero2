from flask import Flask, request, jsonify, render_template
import pandas as pd
import os
import json
from datetime import datetime

app = Flask(__name__)

LOG_FILE = "logs.csv"

FIELDS = [
    "Time", "User", "IP", "Device",
    "Action", "Files",
    "Risk", "Decision", "Status"
]


# =========================================================
# Utility Functions
# =========================================================

def load_logs():
    if not os.path.exists(LOG_FILE):
        df = pd.DataFrame(columns=FIELDS)
        df.to_csv(LOG_FILE, index=False)
    return pd.read_csv(LOG_FILE)


def save_log(entry):
    df = load_logs()
    df = pd.concat([df, pd.DataFrame([entry])], ignore_index=True)
    df.to_csv(LOG_FILE, index=False)


def load_policies():
    if not os.path.exists("policies.json"):
        return {}
    with open("policies.json", "r") as f:
        return json.load(f)


# =========================================================
# UEBA BASELINE
# =========================================================

def get_user_baseline(user):
    df = load_logs()
    user_logs = df[df["User"] == user]

    if user_logs.empty:
        return {
            "avg_files": 1,
            "known_ips": [],
            "known_devices": [],
            "active_hours": []
        }

    avg_files = user_logs["Files"].apply(
        lambda x: len(str(x).split(",")) if pd.notna(x) and x != "No Files" else 0
    ).mean()

    known_ips = list(user_logs["IP"].dropna().unique())
    known_devices = list(user_logs["Device"].dropna().unique())

    active_hours = []
    for t in user_logs["Time"].dropna():
        try:
            active_hours.append(datetime.fromisoformat(t).hour)
        except:
            pass

    return {
        "avg_files": avg_files if avg_files else 1,
        "known_ips": known_ips,
        "known_devices": known_devices,
        "active_hours": active_hours
    }


# =========================================================
# RISK ENGINE (UEBA + MICRO SEGMENTATION)
# =========================================================

def calculate_risk(user, files, action, source_ip, device):

    risk = 0
    anomalies = []

    policies = load_policies()
    role = policies.get("users", {}).get(user, "employee")
    role_policy = policies.get("roles", {}).get(role, {})

    baseline = get_user_baseline(user)

    # 🔐 Sensitive path rule
    for f in files:
        if "/etc" in f:
            if not role_policy.get("allow_sensitive_paths", False):
                risk += 50
                anomalies.append("Policy Violation: Sensitive Path")

    # 🔐 File limit rule
    max_files = role_policy.get("max_files_per_event", 10)
    if len(files) > max_files:
        risk += 40
        anomalies.append("Policy Violation: File Limit")

    # 🧠 UEBA
    if len(files) > baseline["avg_files"] * 3:
        risk += 35
        anomalies.append("File Spike")

    if device not in baseline["known_devices"] and baseline["known_devices"]:
        risk += 30
        anomalies.append("New Device")

    if source_ip not in baseline["known_ips"] and baseline["known_ips"]:
        risk += 30
        anomalies.append("New IP")

    current_hour = datetime.now().hour
    if baseline["active_hours"]:
        avg_hour = sum(baseline["active_hours"]) / len(baseline["active_hours"])
        if abs(current_hour - avg_hour) > 5:
            risk += 20
            anomalies.append("Unusual Time")

    if action in ["DELETE", "MODIFY"]:
        risk += 25

    return min(risk, 100), anomalies


# =========================================================
# ROUTES
# =========================================================

@app.route("/")
def home():
    return render_template("dashboard.html")


@app.route("/logs")
def get_logs():
    df = load_logs().fillna("")
    return jsonify(df.to_dict(orient="records"))


@app.route("/ingest_log", methods=["POST"])
def ingest_log():

    data = request.json

    user = data.get("user")
    source_ip = data.get("ip")
    device = data.get("device")
    action = data.get("action")
    files = data.get("files", [])

    # Ensure list
    if isinstance(files, str):
        files = [f.strip() for f in files.split(",") if f.strip()]

    if not isinstance(files, list):
        files = []

    files = [f for f in files if f]

    risk, anomalies = calculate_risk(user, files, action, source_ip, device)

    decision = "DENY" if risk >= 70 else "ALLOW"
    status = ", ".join(anomalies) if anomalies else "Normal"

    entry = {
        "Time": datetime.now().isoformat(),
        "User": user,
        "IP": source_ip,
        "Device": device,
        "Action": action,
        "Files": ", ".join(files) if files else "No Files",
        "Risk": risk,
        "Decision": decision,
        "Status": status
    }

    save_log(entry)

    return jsonify({"message": "Log processed", "risk": risk})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)