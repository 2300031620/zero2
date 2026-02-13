from flask import Flask, jsonify, render_template
import pandas as pd
import json

app = Flask(__name__)
# ---------- LOG REPORTS ----------
@app.route("/logs")
def logs():
    print("LOGS ENDPOINT HIT")   # 👈 ADD THIS LINE
    logs_df = pd.read_csv("logs.csv")
    return jsonify(logs_df.to_dict(orient="records"))
# ---------- LOAD DATA ----------
data = pd.read_csv("logs.csv")

# ---------- DASHBOARD ----------
@app.route("/")
def dashboard():
    return render_template("dashboard.html")

# ---------- CSV RULE ENGINE ----------
@app.route("/evaluate/<user>")
def evaluate(user):
    user_data = data[data['user'] == user]

    if user_data.empty:
        return jsonify({"error": "User not found"}), 404

    row = user_data.iloc[0]
    risk = int(row['file_access_count']) * 2 + int(row['failed_logins']) * 10

    decision = (
        "DENY" if risk > 60 else
        "MFA_REQUIRED" if risk > 30 else
        "ALLOW"
    )

    return jsonify({
        "user": user,
        "risk_score": risk,
        "decision": decision,
        "engine": "CSV_RULE_BASED"
    })

# ---------- UEBA ZERO TRUST ----------
@app.route("/access_decision")
def access_decision():
    with open("ueba_features.json") as f:
        users = json.load(f)

    decisions = []
    for u in users:
        decision = (
            "DENY" if u["risk_score"] >= 75 else
            "MFA_REQUIRED" if u["risk_score"] >= 40 else
            "ALLOW"
        )

        decisions.append({
            "user": u["user"],
            "risk_score": u["risk_score"],
            "decision": decision,
            "engine": "UEBA_ZERO_TRUST"
        })

    return jsonify(decisions)

if __name__ == "__main__":
    app.run(debug=True)
