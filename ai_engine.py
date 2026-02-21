import os
import numpy as np
import pandas as pd
from datetime import datetime
from sklearn.ensemble import IsolationForest
import joblib

LOG_FILE = "logs.csv"
MODEL_FILE = "insider_model.pkl"

# =====================================================
# Utility
# =====================================================

def load_logs():
    if not os.path.exists(LOG_FILE):
        df = pd.DataFrame(columns=[
            "Time", "User", "IP", "Device",
            "Action", "Files",
            "Risk", "Decision", "Status"
        ])
        df.to_csv(LOG_FILE, index=False)
    return pd.read_csv(LOG_FILE)


# =====================================================
# Feature Extraction
# =====================================================

def extract_features(user, files, action):

    df = load_logs()

    file_count = len(files)

    action_map = {"READ": 1, "MODIFY": 2, "DELETE": 3, "CREATE": 4}
    action_value = action_map.get(action, 0)

    hour = datetime.now().hour

    user_logs = df[df["User"] == user]

    if not user_logs.empty:
        avg_files = user_logs["Files"].apply(
            lambda x: len(str(x).split(",")) if x != "No Files" else 0
        ).mean()
    else:
        avg_files = 1

    return np.array([file_count, action_value, hour, avg_files]).reshape(1, -1)


# =====================================================
# Model Handling
# =====================================================

def train_model():

    df = load_logs()

    if len(df) < 15:
        return None

    features = []
    action_map = {"READ": 1, "MODIFY": 2, "DELETE": 3, "CREATE": 4}

    for _, row in df.iterrows():

        file_count = len(str(row["Files"]).split(",")) if row["Files"] != "No Files" else 0
        action_value = action_map.get(row["Action"], 0)

        try:
            hour = datetime.fromisoformat(row["Time"]).hour
        except:
            hour = 12

        avg_files = file_count

        features.append([file_count, action_value, hour, avg_files])

    X = np.array(features)

    model = IsolationForest(contamination=0.1, random_state=42)
    model.fit(X)

    joblib.dump(model, MODEL_FILE)

    return model


def load_model():
    if os.path.exists(MODEL_FILE):
        return joblib.load(MODEL_FILE)
    return train_model()


# =====================================================
# Public Function (used by app.py)
# =====================================================

def calculate_ai_risk(user, files, action):

    model = load_model()

    if model is None:
        return 10, ["Training Phase"]

    features = extract_features(user, files, action)

    prediction = model.predict(features)
    score = model.decision_function(features)[0]

    if prediction[0] == -1:
        risk = int(abs(score) * 100) + 50
        status = ["AI Anomaly Detected"]
    else:
        risk = int((1 - score) * 30)
        status = ["Normal Behavior"]

    return min(max(risk, 0), 100), status