import streamlit as st
import pandas as pd

st.title("🔐 Zero Trust Insider Threat Dashboard")

data = pd.read_csv("logs.csv")

st.subheader("User Activity Logs")
st.dataframe(data)

st.subheader("⚠️ Suspicious Users")
suspicious = data[data['failed_logins'] > 2]
st.dataframe(suspicious)
