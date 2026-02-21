import pandas as pd
import json
import os

LOG_FILE = "logs.csv"
FEATURE_FILE = "ueba_features.json"

def extract_features():
    if not os.path.exists(LOG_FILE):
        return {}

    df = pd.read_csv(LOG_FILE)

    user_profiles = {}

    for _, row in df.iterrows():
        user = row["user"]

        if user not in user_profiles:
            user_profiles[user] = {
                "known_ips": set(),
                "known_devices": set(),
                "avg_file_access": [],
                "avg_failed_logins": []
            }

        user_profiles[user]["known_ips"].add(row["source_ip"])
        user_profiles[user]["known_devices"].add(row["device"])
        user_profiles[user]["avg_file_access"].append(row["file_access_count"])
        user_profiles[user]["avg_failed_logins"].append(row["failed_logins"])

    # Normalize
    for user in user_profiles:
        user_profiles[user]["known_ips"] = list(user_profiles[user]["known_ips"])
        user_profiles[user]["known_devices"] = list(user_profiles[user]["known_devices"])
        user_profiles[user]["avg_file_access"] = sum(user_profiles[user]["avg_file_access"]) / max(1, len(user_profiles[user]["avg_file_access"]))
        user_profiles[user]["avg_failed_logins"] = sum(user_profiles[user]["avg_failed_logins"]) / max(1, len(user_profiles[user]["avg_failed_logins"]))

    with open(FEATURE_FILE, "w") as f:
        json.dump(user_profiles, f, indent=4)

    return user_profiles


if __name__ == "__main__":
    extract_features()