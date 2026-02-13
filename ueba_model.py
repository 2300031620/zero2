import pandas as pd
from sklearn.ensemble import IsolationForest

# Load logs
data = pd.read_csv("logs.csv")

features = data[['file_access_count', 'failed_logins']]
model = IsolationForest(contamination=0.3, random_state=42)
model.fit(features)

# Predict anomaly
data['anomaly'] = model.predict(features)
data['risk_score'] = model.decision_function(features) * -100

print(data[['user', 'risk_score', 'anomaly']])
