# core/main.py
"""
CYBERDUDEBIVASH AGENTGUARD PRO - Core Runtime Engine
Zero-trust monitoring & anomaly detection for autonomous AI agents.

Copyright © 2026 Bivash Kumar (CyberdudeBivash). All rights reserved.
"""

import asyncio
import json
import logging
import os
from pathlib import Path
from typing import Dict, Any

from fastapi import FastAPI, HTTPException, Depends, Request, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import jwt
from dotenv import load_dotenv
from confluent_kafka import Producer, Consumer, KafkaError
from redis import Redis
import psycopg2
from psycopg2 import OperationalError
from kubernetes import client, config as k8s_config

from anomaly.detector import detect_anomaly
from audit.blockchain import BlockchainAuditor
from integrations.edr import send_to_edr, send_anomaly_detected  # ← fixed import

# ────────────────────────────────────────────────────────────────
#  Logging Setup – safe directory creation
# ────────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=[
        logging.StreamHandler(),
        logging.handlers.RotatingFileHandler(
            Path("logs") / "core.log",
            maxBytes=10 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8"
        )
    ]
)

logger = logging.getLogger("agentguard.core")
logger.info("Starting CYBERDUDEBIVASH AGENTGUARD PRO core engine")

# Ensure logs directory exists
Path("logs").mkdir(exist_ok=True, parents=True)

# ────────────────────────────────────────────────────────────────
#  Configuration
# ────────────────────────────────────────────────────────────────

load_dotenv()

# JWT / Auth
SECRET_KEY = os.getenv("JWT_SECRET_KEY", "cyberdudebivash_super_secret_change_me_in_prod")
JWT_ALGO = "HS256"

# Services
KAFKA_BROKER = os.getenv("KAFKA_BROKER", "localhost:9092")
KAFKA_TOPIC = "agent-events"

REDIS_HOST = os.getenv("REDIS_HOST", "localhost")
REDIS_PORT = int(os.getenv("REDIS_PORT", 6379))

PG_CONN_STR = os.getenv(
    "PG_CONN",
    "dbname=agentguard user=cyberdude password=pro host=localhost port=5432"
)

ETH_RPC = os.getenv("ETH_RPC", "http://localhost:8545")  # Ganache / local node

# ────────────────────────────────────────────────────────────────
#  FastAPI App
# ────────────────────────────────────────────────────────────────

app = FastAPI(
    title="CYBERDUDEBIVASH AGENTGUARD PRO",
    description="Zero-trust runtime & anomaly detection for AI agents",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

# CORS (adjust origins in production!)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # ← tighten in prod: ["https://your-frontend.com"]
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# JWT Bearer scheme
security = HTTPBearer()

# ────────────────────────────────────────────────────────────────
#  Service Clients
# ────────────────────────────────────────────────────────────────

producer = Producer({'bootstrap.servers': KAFKA_BROKER})
consumer = Consumer({
    'bootstrap.servers': KAFKA_BROKER,
    'group.id': 'agentguard-consumer',
    'auto.offset.reset': 'earliest'
})
consumer.subscribe([KAFKA_TOPIC])

redis_client = Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)

try:
    pg_conn = psycopg2.connect(PG_CONN_STR)
    pg_cursor = pg_conn.cursor()
    logger.info("PostgreSQL connection established")
except OperationalError as e:
    logger.critical(f"PostgreSQL connection failed: {e}")
    pg_conn = None
    pg_cursor = None

# Blockchain auditor (Ethereum / Hyperledger)
try:
    auditor = BlockchainAuditor(ETH_RPC)
    logger.info("Blockchain auditor initialized")
except Exception as e:
    logger.error(f"Blockchain init failed: {e}")
    auditor = None

# Kubernetes client (for quarantine/rollback)
try:
    k8s_config.load_kube_config()  # or load_incluster_config() in-cluster
    k8s_v1 = client.CoreV1Api()
    logger.info("Kubernetes client initialized")
except Exception as e:
    logger.warning(f"Kubernetes client not available: {e}")
    k8s_v1 = None

# ────────────────────────────────────────────────────────────────
#  Models
# ────────────────────────────────────────────────────────────────

class Event(BaseModel):
    agent_id: str
    action: str
    latency: float
    freq: int
    entropy: float

class AgentRegistration(BaseModel):
    agent_id: str
    workflow: str

# ────────────────────────────────────────────────────────────────
#  JWT Dependency
# ────────────────────────────────────────────────────────────────

async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[JWT_ALGO])
        return payload
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

# ────────────────────────────────────────────────────────────────
#  Background Event Processor
# ────────────────────────────────────────────────────────────────

async def process_events():
    while True:
        msg = consumer.poll(1.0)
        if msg is None:
            await asyncio.sleep(0.1)
            continue
        if msg.error():
            if msg.error().code() == KafkaError._PARTITION_EOF:
                continue
            else:
                logger.error(f"Kafka error: {msg.error()}")
                continue

        try:
            event_data = msg.value().decode('utf-8')
            event = Event.parse_raw(event_data)
            events = [event]  # in real prod → batch processing

            is_anomalous = detect_anomaly(events)

            if is_anomalous:
                # Quarantine
                if k8s_v1:
                    try:
                        pod_name = f"agent-{event.agent_id}"
                        k8s_v1.delete_namespaced_pod(
                            name=pod_name,
                            namespace="default",
                            body=client.V1DeleteOptions()
                        )
                        logger.info(f"Quarantined pod: {pod_name}")
                    except Exception as e:
                        logger.error(f"K8s quarantine failed: {e}")

                # Alert EDR
                send_anomaly_detected(
                    event.agent_id,
                    {"score": 0.95, "reason": "GNN behavioral anomaly"}
                )

                # Audit
                if auditor:
                    auditor.log_event(event_data)

                # Meter usage
                redis_client.incr(f"usage:{event.agent_id}")

        except Exception as e:
            logger.error(f"Event processing failed: {e}", exc_info=True)

        await asyncio.sleep(0.01)  # prevent tight loop

# ────────────────────────────────────────────────────────────────
#  Endpoints
# ────────────────────────────────────────────────────────────────

@app.on_event("startup")
async def startup_event():
    asyncio.create_task(process_events())
    logger.info("Event processing background task started")

@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "kafka_connected": producer is not None,
        "redis_connected": redis_client.ping() if redis_client else False,
        "postgres_connected": pg_conn is not None,
        "blockchain_connected": auditor is not None
    }

@app.post("/agents/register")
async def register_agent(reg: AgentRegistration, user=Depends(get_current_user)):
    if pg_cursor:
        pg_cursor.execute(
            "INSERT INTO agents (id, workflow) VALUES (%s, %s) ON CONFLICT (id) DO NOTHING",
            (reg.agent_id, reg.workflow)
        )
        pg_conn.commit()
    token = jwt.encode({"agent_id": reg.agent_id}, SECRET_KEY, algorithm=JWT_ALGO)
    return {"token": token, "agent_id": reg.agent_id}

@app.post("/events/ingest")
async def ingest_event(event: Event, request: Request):
    # Optional: basic rate limiting or auth check
    producer.produce(KAFKA_TOPIC, event.json().encode('utf-8'))
    producer.flush()
    redis_client.incr("api_calls_total")
    return {"status": "ingested", "event_id": event.agent_id}

@app.get("/billing/usage")
async def get_usage(agent_id: str, user=Depends(get_current_user)):
    if user.get("agent_id") != agent_id:
        raise HTTPException(status_code=403, detail="Forbidden")
    calls = int(redis_client.get(f"usage:{agent_id}") or 0)
    bill_estimate = calls * 0.05  # $0.05 per call example
    return {"agent_id": agent_id, "api_calls": calls, "estimated_bill": bill_estimate}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("core.main:app", host="0.0.0.0", port=8000, reload=True)