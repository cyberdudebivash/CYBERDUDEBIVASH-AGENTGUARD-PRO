# sdk/wrapper.py
# Copyright © 2026 Bivash Kumar (CyberdudeBivash). All rights reserved.

import requests

def wrapped_agent(func):
    def wrapper(*args, **kwargs):
        # Telemetry
        event = {"action": func.__name__, "latency": 0.1, "freq": 1, "entropy": 0.5}  # Measure
        requests.post("http://localhost:8000/events/ingest", json=event)
        return func(*args, **kwargs)
    return wrapper