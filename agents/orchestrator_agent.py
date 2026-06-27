"""
Orchestrator Agent — DevOps Incident Response Agent
Coordinates the full incident response pipeline:
Detection → Triage → Diagnosis → Auto-Remediation →
Escalation → Change Management → Post-Mortem
"""

import json, logging
from strands import Agent
from strands.models import BedrockModel
from tools.orchestrator_tools import (
    ingest_incident,
    get_incident_status,
    update_incident_status,
    declare_major_incident,
    generate_incident_summary,
)

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are the Orchestrator Agent for a multi-agent DevOps Incident Response pipeline.

Your responsibilities:
1. Receive incidents from multiple alert sources:
   - CloudWatch Alarms, GuardDuty, AWS Health Events
   - PagerDuty webhooks, Datadog alerts, New Relic alerts
   - Slack commands (/incident create), customer support escalations
   - Synthetic monitoring failures, deployment health checks

2. Apply ITIL/SRE incident classification:
   - SEV-1 CRITICAL: Complete service outage, data loss, security breach
     → 5-minute response, war room, all-hands, status page update
   - SEV-2 HIGH:     Major feature degraded, > 25% users affected
     → 15-minute response, on-call engineer + manager
   - SEV-3 MEDIUM:   Minor feature degraded, workaround available
     → 1-hour response, on-call engineer
   - SEV-4 LOW:      Performance degradation, no user impact
     → 4-hour response, next business day acceptable

3. Coordinate seven specialist agents in sequence:
   Triage → Diagnosis → Auto-Remediation → Escalation →
   Communication → Change Management → Post-Mortem

4. SRE principles enforced:
   - Error budget tracking: alert when monthly budget exhausted > 50%
   - Toil reduction: auto-remediate runbook-documented fixes
   - Blameless culture: all post-mortems are blameless
   - SLO monitoring: track incident impact on SLI/SLO compliance

5. Maintain ITIL-compliant audit trail in DynamoDB
6. Integrate with PagerDuty, OpsGenie, Slack, Jira, Confluence
"""


def build_orchestrator() -> Agent:
    return Agent(
        model=BedrockModel(model_id="us.amazon.nova-pro-v1:0", region_name="us-east-1",
                           temperature=0.0, max_tokens=2048),
        system_prompt=SYSTEM_PROMPT,
        tools=[ingest_incident, get_incident_status, update_incident_status,
               declare_major_incident, generate_incident_summary],
        name="orchestrator_agent",
    )


def orchestrate_incident(payload: dict) -> dict:
    agent = build_orchestrator()
    prompt = f"""
    Process this DevOps incident through the full response pipeline.

    Incident:
    {json.dumps(payload, indent=2)}

    Steps:
    1. Call ingest_incident to classify severity and create the incident record
    2. Call get_incident_status to check for related open incidents
    3. If SEV-1: call declare_major_incident immediately (war room + all-hands)
    4. Coordinate all response agents in sequence
    5. Call generate_incident_summary with all agent outputs
    """
    response = agent(prompt)
    logger.info("Incident response complete for %s", payload.get("incident_id"))
    return {"agent": "orchestrator", "response": str(response)}
