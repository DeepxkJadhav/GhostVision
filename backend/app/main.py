import os
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel
from typing import Dict, Any, Optional

from app.detector import AnomalyDetector
from app.threat_intel import ThreatIntelEnricher

app = FastAPI(
    title="GhostVision",
    version="1.0.0",
    description="Cyber Threat Telemetry Anomaly Detection & MITRE ATT&CK Enrichment Service"
)

# Explicit allowed origins to fix wildcard credential security vulnerability
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://localhost:5173",
        "http://127.0.0.1:3000",
        "http://127.0.0.1:5173",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)

detector = AnomalyDetector()
enricher = ThreatIntelEnricher()

class TelemetryPayload(BaseModel):
    ip_address: Optional[str] = "10.0.4.15"
    dest_port: Optional[int] = 4444
    failed_login_count: Optional[int] = 8
    packet_entropy: Optional[float] = 7.4
    outbound_volume_mb: Optional[float] = 320.0

@app.get("/")
def root():
    static_file = os.path.join(os.path.dirname(__file__), "static", "index.html")
    if os.path.exists(static_file):
        return FileResponse(static_file)
    return {"service": "GhostVision", "status": "ONLINE"}

@app.post("/api/v1/analyze")
def analyze_telemetry_event(payload: TelemetryPayload):
    # Pydantic v2 model_dump for clean serialization
    data = payload.model_dump()
    analysis = detector.analyze_telemetry(data)
    intel = enricher.enrich_event(analysis["threat_level"], ip_address=payload.ip_address)
    
    return {
        "telemetry_input": data,
        "ml_anomaly_analysis": analysis,
        "threat_intelligence": intel,
        "verdict": "FLAGGED_ALERT" if analysis["is_anomalous"] else "BASELINE_CLEAN"
    }

@app.get("/api/v1/health")
def health():
    return {
        "status": "healthy",
        "service": "GhostVision",
        "engine": "Normalized Variance Telemetry Anomaly & MITRE ATT&CK Enrichment"
    }
