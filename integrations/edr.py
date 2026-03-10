# integrations/edr.py
"""
Production-grade EDR/SIEM integration module for CYBERDUDEBIVASH AGENTGUARD PRO
Primarily supports CrowdStrike Falcon Detects/Incidents API, with fallback to generic webhook.

Copyright © 2026 Bivash Kumar (CyberdudeBivash). All rights reserved.
"""

import os
import json
import time
import logging
from logging.handlers import RotatingFileHandler
from typing import Dict, Any, Optional
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from pathlib import Path
from dotenv import load_dotenv

# ────────────────────────────────────────────────────────────────
#  Logging Setup – safe directory creation
# ────────────────────────────────────────────────────────────────

logger = logging.getLogger("agentguard.edr")
logger.setLevel(logging.INFO)

# Console handler
console_handler = logging.StreamHandler()
console_handler.setFormatter(logging.Formatter(
    "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
))
logger.addHandler(console_handler)

# Ensure logs directory exists
LOG_DIR = Path("logs")
LOG_DIR.mkdir(exist_ok=True, parents=True)

# File handler (rotating) – now safe
log_file_path = LOG_DIR / "edr_alerts.log"
file_handler = RotatingFileHandler(
    log_file_path,
    maxBytes=10 * 1024 * 1024,      # 10 MB
    backupCount=5,
    encoding="utf-8"
)
file_handler.setFormatter(logging.Formatter(
    "%(asctime)s [%(levelname)s] %(message)s"
))
logger.addHandler(file_handler)

logger.info(f"EDR logging initialized → file: {log_file_path.resolve()}")

# ────────────────────────────────────────────────────────────────
#  Configuration
# ────────────────────────────────────────────────────────────────

load_dotenv()  # Load .env file if present

# CrowdStrike Falcon (recommended primary)
FALCON_BASE_URL     = os.getenv("FALCON_BASE_URL",     "https://api.crowdstrike.com")
FALCON_CLIENT_ID    = os.getenv("FALCON_CLIENT_ID")
FALCON_CLIENT_SECRET = os.getenv("FALCON_CLIENT_SECRET")
FALCON_TOKEN_URL    = f"{FALCON_BASE_URL}/oauth2/token"

# Generic webhook fallback (SIEM, Slack, Teams, custom endpoint, etc.)
WEBHOOK_URL = os.getenv("EDR_WEBHOOK_URL")

# Tuning parameters
MAX_RETRIES     = int(os.getenv("EDR_MAX_RETRIES",     "3"))
BACKOFF_FACTOR  = float(os.getenv("EDR_BACKOFF_FACTOR","1.5"))
TIMEOUT         = int(os.getenv("EDR_TIMEOUT",         "10"))

# ────────────────────────────────────────────────────────────────
#  Falcon OAuth2 Token Management (cached + refresh)
# ────────────────────────────────────────────────────────────────

_falcon_token: Optional[str] = None
_token_expiry: float = 0.0

def _get_falcon_token() -> str:
    """Fetch OAuth2 bearer token from CrowdStrike (cached + refresh logic)"""
    global _falcon_token, _token_expiry

    now = time.time()
    if _falcon_token and now < _token_expiry - 60:  # 1 min buffer
        return _falcon_token

    if not FALCON_CLIENT_ID or not FALCON_CLIENT_SECRET:
        logger.warning("CrowdStrike credentials missing → will fall back to webhook")
        raise ValueError("Missing FALCON_CLIENT_ID or FALCON_CLIENT_SECRET")

    payload = {
        "client_id": FALCON_CLIENT_ID,
        "client_secret": FALCON_CLIENT_SECRET
    }

    try:
        resp = requests.post(
            FALCON_TOKEN_URL,
            data=payload,
            timeout=10
        )
        resp.raise_for_status()
        data = resp.json()
        _falcon_token = data["access_token"]
        _token_expiry = now + data["expires_in"]
        logger.info("CrowdStrike OAuth token refreshed")
        return _falcon_token
    except Exception as e:
        logger.error(f"Failed to get Falcon token: {e}", exc_info=True)
        raise

# ────────────────────────────────────────────────────────────────
#  Core alert sending function
# ────────────────────────────────────────────────────────────────

def send_to_edr(alert_data: Dict[str, Any], severity: str = "medium") -> bool:
    """
    Send an anomaly/alert to the configured EDR/SIEM system.

    Priority order:
    1. CrowdStrike Falcon Detects API (if credentials present)
    2. Generic webhook (if URL present)
    3. Console + file log only (degraded mode)

    Returns True if successfully sent (or gracefully degraded), False on hard failure.
    """
    enriched_data = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "source": "CYBERDUDEBIVASH AGENTGUARD PRO",
        "severity": severity.upper(),
        **alert_data
    }

    success = False

    # ── Try CrowdStrike Falcon first ──────────────────────────────────────
    if FALCON_CLIENT_ID and FALCON_CLIENT_SECRET:
        try:
            token = _get_falcon_token()
            session = requests.Session()
            retries = Retry(
                total=MAX_RETRIES,
                backoff_factor=BACKOFF_FACTOR,
                status_forcelist=[429, 500, 502, 503, 504]
            )
            session.mount("https://", HTTPAdapter(max_retries=retries))

            # Falcon Detects API endpoint (example – adjust per your use-case)
            url = f"{FALCON_BASE_URL}/detects/entities/detects/v2"
            headers = {
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json"
            }

            # Minimal payload example – customize as needed
            payload = {
                "behaviors": [{
                    "user_name": "agentguard-system",
                    "tactic": "Execution",
                    "technique": "Anomalous AI Agent Behavior",
                    "description": json.dumps(enriched_data, indent=2)
                }]
            }

            resp = session.post(url, json=payload, headers=headers, timeout=TIMEOUT)
            resp.raise_for_status()

            trace_id = resp.json().get('meta', {}).get('trace_id', 'unknown')
            logger.info(f"Falcon alert created successfully → trace_id: {trace_id}")
            success = True

        except Exception as e:
            logger.error(f"Falcon API failed: {e}", exc_info=True)

    # ── Fallback to generic webhook ───────────────────────────────────────
    if not success and WEBHOOK_URL:
        try:
            resp = requests.post(
                WEBHOOK_URL,
                json=enriched_data,
                timeout=TIMEOUT
            )
            resp.raise_for_status()
            logger.info(f"Webhook alert delivered to {WEBHOOK_URL}")
            success = True
        except Exception as e:
            logger.error(f"Webhook failed: {e}")

    # ── Ultimate fallback: log only ───────────────────────────────────────
    if not success:
        logger.warning("EDR delivery degraded → console & file only")
        logger.info(f"ALERT:\n{json.dumps(enriched_data, indent=2)}")

    return success


# ────────────────────────────────────────────────────────────────
#  Convenience high-level helpers
# ────────────────────────────────────────────────────────────────

def send_anomaly_detected(agent_id: str, details: Dict[str, Any]):
    """Helper for anomaly detection events"""
    alert = {
        "type": "ANOMALY_DETECTED",
        "agent_id": agent_id,
        "details": details,
        "severity": "high" if details.get("score", 0) > 0.9 else "medium"
    }
    send_to_edr(alert, severity=alert["severity"])


def send_hijack_attempt(agent_id: str, attack_vector: str):
    """Helper for detected hijack / manipulation attempts"""
    alert = {
        "type": "AGENT_HIJACK_ATTEMPT",
        "agent_id": agent_id,
        "attack_vector": attack_vector,
        "severity": "critical"
    }
    send_to_edr(alert, severity="critical")


# ────────────────────────────────────────────────────────────────
#  Quick self-test when run directly
# ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    test_alert = {
        "agent_id": "test-agent-001",
        "action": "suspicious_tool_call",
        "entropy": 0.92,
        "latency_spike_ms": 4500,
        "reason": "GNN behavioral deviation"
    }
    success = send_to_edr(test_alert, severity="high")
    print(f"Test alert sent: {'SUCCESS' if success else 'DEGRADED / LOGGED ONLY'}")