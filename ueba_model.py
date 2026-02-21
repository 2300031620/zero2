import json
import os

FEATURE_FILE = "ueba_features.json"

OP_RISK = {
    "READ": 1,
    "CREATE": 2,
    "MODIFY": 4,
    "DELETE": 5
}

def load_features():
    with open(FEATURE_FILE) as f:
        return json.load(f)

def get_priority(path, fmap):
    for p, v in fmap.items():
        if path.startswith(p):
            return v
    return 1

def calculate_risk(event):
    features = load_features()
    fmap = features["file_priority"]
    risk = 0

    for f in event["files"]:
        pr = get_priority(f["path"], fmap)
        op = OP_RISK.get(f["operation"], 1)
        risk += pr * op

    if event.get("failed_logins", 0) > 3:
        risk += 20

    return min(risk, 100)