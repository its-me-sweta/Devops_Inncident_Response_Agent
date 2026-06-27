"""
Auto-Remediation Agent — DevOps Incident Response Agent
Executes automated fix playbooks via SSM, Lambda, ECS, CodeDeploy,
and validates remediation success with health checks.
"""

import json, logging
from strands import Agent
from strands.models import BedrockModel
from tools.remediation_tools import (
    trigger_deployment_rollback,
    restart_ecs_service,
    scale_infrastructure,
    flush_cache_layer,
    rotate_and_restart,
    run_ssm_runbook,
    validate_remediation,
    rollback_if_failed,
)

logger = logging.getLogger(__name__)

REMEDIATION_PROMPT = """You are the Auto-Remediation Agent for a DevOps Incident Response pipeline.

Your responsibilities — execute the right fix based on the RCA root cause:

1. DEPLOYMENT ROLLBACK (most common fix — use for regression incidents):
   - CodeDeploy: trigger rollback to previous successful deployment
   - CodePipeline: revert to last known-good artifact
   - ECS: update task definition to previous image tag
   - Lambda: set alias to previous function version
   - Kubernetes: kubectl rollout undo deployment/service

2. RESTART SERVICES (for OOM, deadlock, hung process):
   - ECS: force new deployment (graceful restart)
   - EC2: SSM Run Command to restart the application service
   - Lambda: deploy no-op update to flush execution environment
   - RDS: restart DB instance (last resort for connection pool issues)

3. SCALE INFRASTRUCTURE (for capacity incidents):
   - EC2 Auto Scaling: increase desired capacity
   - ECS: update desired count
   - DynamoDB: increase read/write capacity units
   - ElastiCache: scale up node size or add replica
   - API Gateway: increase throttle limits (WAF rule update)

4. FLUSH CACHE LAYER (for stale cache / cache poisoning):
   - ElastiCache Redis: FLUSHDB or targeted key deletion
   - CloudFront: create invalidation for affected paths
   - Application-level: invoke cache-clear Lambda function

5. ROTATE AND RESTART (for credential / connection exhaustion):
   - Secrets Manager: trigger secret rotation
   - RDS: rotate credentials + restart connection pool
   - API keys: rotate and update SSM Parameter Store

6. RUN SSM AUTOMATION RUNBOOK:
   - AWS-managed runbooks: AWS-RestartEC2Instance, AWS-UpdateLinuxAmi
   - Custom runbooks: company-specific remediation procedures
   - SSM State Manager: apply desired state configuration

7. VALIDATE REMEDIATION:
   - Wait 2–3 minutes for the fix to take effect
   - Check CloudWatch metrics: error rate back to baseline?
   - Synthetic checks: are health check endpoints returning 200?
   - Compare current SLO status vs pre-incident baseline
   - Check 3 consecutive clean data points before declaring resolved

8. ROLLBACK IF FAILED:
   - If validation fails: undo the remediation action
   - Log the failed attempt with full details
   - Escalate to L2/L3 engineer immediately
   - Maximum 2 auto-remediation attempts per incident

SAFETY RULES:
- NEVER restart TIER-1 stateful services (RDS primary) without human confirmation
- ALWAYS take a snapshot/backup before destructive operations
- ALWAYS have a documented rollback plan before executing any fix
- Log every action: timestamp, actor (SYSTEM), resource, action, outcome
"""


def build_remediation_agent() -> Agent:
    return Agent(
        model=BedrockModel(model_id="us.amazon.nova-pro-v1:0", region_name="us-east-1",
                           temperature=0.0, max_tokens=2048),
        system_prompt=REMEDIATION_PROMPT,
        tools=[trigger_deployment_rollback, restart_ecs_service, scale_infrastructure,
               flush_cache_layer, rotate_and_restart, run_ssm_runbook,
               validate_remediation, rollback_if_failed],
        name="auto_remediation_agent",
    )


def remediate_incident(incident: dict, diagnosis: dict, triage: dict) -> dict:
    agent = build_remediation_agent()
    confidence = diagnosis.get("confidence_score", 0.0)
    tier = triage.get("service_tier", "TIER2")

    prompt = f"""
    Execute auto-remediation for this diagnosed DevOps incident:

    Incident:
    {json.dumps(incident, indent=2)}

    RCA:
    {json.dumps(diagnosis, indent=2)}

    Service Tier: {tier}
    Diagnosis Confidence: {confidence}

    Steps:
    1. If TIER-1 service: return requires_human_confirmation=True
    2. If confidence < 0.60: return escalation_required=True
    3. Select remediation based on root_cause:
       - deployment_regression → trigger_deployment_rollback
       - oom/deadlock/hung_process → restart_ecs_service
       - capacity_exhaustion → scale_infrastructure
       - stale_cache → flush_cache_layer
       - credential_exhaustion → rotate_and_restart
       - infrastructure_issue → run_ssm_runbook
    4. Execute the remediation with rollback plan ready
    5. Call validate_remediation after 3-minute observation window
    6. If validation FAILS: call rollback_if_failed immediately

    Return: action_taken, success, validation_result, attempts, rollback_executed
    """
    response = agent(prompt)
    logger.info("Remediation done for %s", incident.get("incident_id"))
    return {"agent": "auto_remediation", "response": str(response)}


# ─────────────────────────────────────────────────────────────────────────────
# Escalation Agent
# ─────────────────────────────────────────────────────────────────────────────

from tools.escalation_tools import (
    page_on_call_engineer,
    create_war_room,
    notify_stakeholders,
    create_jira_ticket,
    update_status_page,
    set_sla_breach_alarm,
    escalate_to_vendor,
)

ESCALATION_PROMPT = """You are the Escalation Agent for a DevOps Incident Response pipeline.

Your responsibilities:
1. PAGE the on-call engineer via PagerDuty/OpsGenie:
   - SEV-1: Page primary + backup + manager simultaneously
   - SEV-2: Page primary on-call, auto-escalate after 5 min no-ack
   - SEV-3: Page primary on-call, auto-escalate after 15 min
   - Include: incident title, severity, affected service, current status

2. CREATE WAR ROOM for SEV-1/SEV-2:
   - Slack: auto-create #incident-YYYY-MM-DD-{id} channel
   - Add incident commander, on-call engineers, SRE lead
   - Post initial incident brief with all context
   - Teams: create incident meeting with dial-in details
   - Zoom bridge for voice coordination

3. NOTIFY STAKEHOLDERS based on severity and service:
   - SEV-1: VP Engineering + CTO + VP Customer Success + Legal (if data breach)
   - SEV-2: Engineering Manager + Product Manager + Customer Success
   - SEV-3: Engineering Manager (async Slack DM)
   - Enterprise customers affected: CSM notified immediately
   - PagerDuty escalation policy respected (no duplicate pages)

4. CREATE JIRA INCIDENT TICKET:
   - Auto-populate: title, severity, description, affected services
   - Link: to runbook, previous similar incidents, deployment that caused it
   - Assign to on-call engineer
   - Set SLA due date based on severity
   - Link to war room channel and post-mortem template

5. UPDATE STATUS PAGE (statuspage.io / Atlassian):
   - Create incident entry with affected components
   - Set status: Investigating → Identified → Monitoring → Resolved
   - Post updates every 30 minutes for SEV-1, hourly for SEV-2
   - Notify status page subscribers automatically

6. Set SLA BREACH ALARM:
   - CloudWatch alarm fires if incident not resolved within SLA
   - SEV-1: 30-minute alarm → auto-page VP Engineering
   - SEV-2: 2-hour alarm
   - SEV-3: 4-hour alarm (business hours)

7. ESCALATE TO VENDOR if third-party service involved:
   - AWS Support: open P1/P2 ticket via API
   - Datadog/New Relic: open support case
   - CDN provider: emergency escalation
   - ISP/network: route issue escalation
"""


def build_escalation_agent() -> Agent:
    return Agent(
        model=BedrockModel(model_id="us.amazon.nova-pro-v1:0", region_name="us-east-1",
                           temperature=0.1, max_tokens=2048),
        system_prompt=ESCALATION_PROMPT,
        tools=[page_on_call_engineer, create_war_room, notify_stakeholders,
               create_jira_ticket, update_status_page, set_sla_breach_alarm,
               escalate_to_vendor],
        name="escalation_agent",
    )


def escalate_incident(incident: dict, triage: dict, diagnosis: dict,
                       remediation: dict) -> dict:
    agent = build_escalation_agent()
    prompt = f"""
    Escalate this DevOps incident appropriately:

    Incident:
    {json.dumps(incident, indent=2)}

    Triage:
    {json.dumps(triage, indent=2)}

    Diagnosis:
    {json.dumps(diagnosis, indent=2)}

    Remediation Attempt:
    {json.dumps(remediation, indent=2)}

    Steps:
    1. Call page_on_call_engineer with the correct escalation policy
    2. If SEV-1 or SEV-2: call create_war_room with full context
    3. Call notify_stakeholders based on severity and affected services
    4. Call create_jira_ticket with all incident details
    5. If customer-facing: call update_status_page
    6. Call set_sla_breach_alarm based on severity SLA
    7. If third-party dependency: call escalate_to_vendor

    Return: pager_id, war_room_url, jira_ticket_id, status_page_id,
            stakeholders_notified, sla_alarm_set
    """
    response = agent(prompt)
    logger.info("Escalation done for %s", incident.get("incident_id"))
    return {"agent": "escalation", "response": str(response)}
