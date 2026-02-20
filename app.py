from flask import Flask, request, jsonify, render_template
import csv, os, json
import pandas as pd

app = Flask(__name__)

LOG_FILE = "logs.csv"

FIELDS = [
    "timestamp",
    "user",
    "action",
    "source_ip",
    "login_time",
    "location",
    "device",
    "file_access_count",
    "failed_logins",
    "files_accessed",
    "file_names"
]

# ---------- CREATE CSV IF NOT EXISTS ----------
if not os.path.exists(LOG_FILE):
    with open(LOG_FILE, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(FIELDS)

# ---------- DASHBOARD ----------
@app.route("/")
def dashboard():
    return render_template("dashboard.html")

# ---------- INGEST LOGS ----------
@app.route("/ingest_log", methods=["POST"])
def ingest_log():
    data = request.get_json(force=True)

    # Safe extraction
    timestamp = data.get("timestamp", "")
    user = data.get("user", "")
    action = data.get("action", "")
    source_ip = data.get("source_ip", "")
    login_time = data.get("login_time", "")
    location = data.get("location", "")
    device = data.get("device", "")
    file_access_count = data.get("file_access_count", 0)
    failed_logins = data.get("failed_logins", 0)

    # Handle file lists safely
    file_names = data.get("file_names", [])
    if isinstance(file_names, str):
        file_names = [file_names]

    files_accessed = data.get("files_accessed", len(file_names))

    # Append to CSV
    with open(LOG_FILE, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            timestamp,
            user,
            action,
            source_ip,
            login_time,
            location,
            device,
            file_access_count,
            failed_logins,
            files_accessed,
            json.dumps(file_names)
        ])

    return jsonify({"status": "log ingested"}), 200

# ---------- API FOR LIVE DATA ----------
@app.route("/logs")
def logs():
    if not os.path.exists(LOG_FILE):
        return jsonify([])
    df = pd.read_csv(LOG_FILE)
    return jsonify(df.to_dict(orient="records"))

# ---------- START SERVER ----------
if __name__ == "__main__":
    # Listen on all interfaces so Kali VM can reach it
    app.run(host="0.0.0.0", port=5000, debug=True)