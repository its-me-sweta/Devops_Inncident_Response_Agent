"""FastAPI REST Layer + AgentCore Handler — DevOps Incident Response Agent"""
import time, uuid, json, logging
from datetime import datetime
from fastapi import FastAPI
from pydantic import BaseModel
from typing import Optional, Dict, Any
from agents.orchestrator_agent import orchestrate_incident

logging.basicConfig(level=logging.INFO)
app = FastAPI(title="DevOps Incident Response Agent", version="1.0.0")

class IncidentAlert(BaseModel):
    alert_source: str              # cloudwatch|pagerduty|datadog|newrelic|slack|synthetic
    title: str
    description: str
    affected_service: str
    severity: str                  # SEV-1|SEV-2|SEV-3|SEV-4
    region: str = "us-east-1"
    log_group: Optional[str] = ""
    cluster_name: Optional[str] = ""
    raw_alert: Optional[Dict[str, Any]] = {}

@app.post("/incident/create")
async def create_incident(alert: IncidentAlert):
    incident_id = f"INC-{datetime.utcnow().strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    payload = alert.dict()
    payload["incident_id"] = incident_id
    payload["received_at"] = datetime.utcnow().isoformat()
    start = time.time()
    result = orchestrate_incident(payload)
    return {"incident_id": incident_id, "severity": alert.severity,
            "status": "responding", "processing_time_ms": round((time.time()-start)*1000),
            "result": result}

@app.post("/incident/cloudwatch-webhook")
async def cloudwatch_webhook(alarm: Dict[str, Any]):
    """Auto-ingest CloudWatch Alarms via SNS → this endpoint."""
    detail = alarm.get("detail", alarm)
    state = detail.get("state", {}).get("value", "ALARM")
    if state != "ALARM":
        return {"status": "ignored", "reason": f"State: {state}"}
    severity = "SEV-1" if "Critical" in detail.get("alarmName", "") else "SEV-2"
    alert = IncidentAlert(
        alert_source="cloudwatch",
        title=detail.get("alarmName", "CloudWatch Alarm"),
        description=detail.get("alarmDescription", "Alarm triggered"),
        affected_service=detail.get("alarmName", "unknown").split("-")[0],
        severity=severity, raw_alert=alarm)
    return await create_incident(alert)

@app.get("/incident/{incident_id}")
async def get_incident(incident_id: str):
    from tools.all_tools import get_incident_status
    return get_incident_status(incident_id)

@app.get("/health")
async def health():
    return {"status": "healthy", "service": "devops-incident-response-agent"}

def handler(event: dict, context) -> dict:
    try:
        result = orchestrate_incident(event.get("incident", event))
        return {"statusCode": 200, "body": json.dumps(result)}
    except Exception as e:
        return {"statusCode": 500, "body": json.dumps({"error": str(e)})}
