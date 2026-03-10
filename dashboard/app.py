# dashboard/app.py
# Copyright © 2026 Bivash Kumar (CyberdudeBivash). All rights reserved.

import streamlit as st
import requests

st.title("CYBERDUDEBIVASH AGENTGUARD PRO Dashboard")
token = st.text_input("JWT Token")
if token:
    agents = requests.get("http://localhost:8000/agents", headers={"Authorization": token}).json()
    st.table(agents)
    # Add graphs, alerts, etc.