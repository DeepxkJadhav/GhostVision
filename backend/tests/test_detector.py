import sys
import os
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.main import app

client = TestClient(app)

def test_health_endpoint():
    res = client.get("/api/v1/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "healthy"
    assert "engine" in data

def test_critical_anomaly_detection():
    payload = {
        "ip_address": "192.168.1.50",
        "dest_port": 4444,
        "failed_login_count": 9,
        "packet_entropy": 7.8,
        "outbound_volume_mb": 400.0
    }
    res = client.post("/api/v1/analyze", json=payload)
    assert res.status_code == 200
    data = res.json()
    assert data["verdict"] == "FLAGGED_ALERT"
    assert data["ml_anomaly_analysis"]["is_anomalous"] is True
    assert data["ml_anomaly_analysis"]["threat_level"] in ["CRITICAL", "HIGH"]
    assert "mitre_att_ck" in data["threat_intelligence"]
    assert data["threat_intelligence"]["virustotal_risk_score"] > 80

def test_benign_traffic_baseline():
    payload = {
        "ip_address": "10.0.0.12",
        "dest_port": 443,
        "failed_login_count": 0,
        "packet_entropy": 3.2,
        "outbound_volume_mb": 5.0
    }
    res = client.post("/api/v1/analyze", json=payload)
    assert res.status_code == 200
    data = res.json()
    assert data["verdict"] == "BASELINE_CLEAN"
    assert data["ml_anomaly_analysis"]["is_anomalous"] is False
    assert data["ml_anomaly_analysis"]["threat_level"] == "LOW"
    assert data["threat_intelligence"]["virustotal_risk_score"] == 12

def test_default_telemetry_payload():
    res = client.post("/api/v1/analyze", json={})
    assert res.status_code == 200
    data = res.json()
    assert "ml_anomaly_analysis" in data
    assert "anomaly_score" in data["ml_anomaly_analysis"]
