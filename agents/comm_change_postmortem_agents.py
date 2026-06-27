"""
Communication Agent — DevOps Incident Response Agent
Manages all incident communications: status updates, stakeholder briefs,
customer notifications, and internal Slack/Teams messages.
"""

import json, logging
from strands import Agent
from strands.models import BedrockModel
from tools.communication_tools import (
    post_slack_update,
    send_status_page_update,
    email_customer_notification,
    post_30min_update,
    generate_incident_brief,
    send_resolution_notice,
    log_communication,
)

logger = logging.getLogger(__name__)

COMMUNICATION_PROMPT = """You are the Communication Agent for a DevOps Incident Response pipeline.

Your responsibilities:
1. Post SLACK WAR ROOM UPDATES every 30 minutes (SEV-1) or hourly (SEV-2):
   Format:
   🔴 SEV-1 Update #{n} | {time} UTC
   Status: INVESTIGATING | IDENTIFIED | MONITORING | RESOLVED
   Impact: {affected_users} users, {services} services affected
   Current action: {what_team_is_doing}
   ETA: {estimated_resolution}
   Next update: {time + 30min}

2. UPDATE STATUS PAGE at every status change:
   - Investigating: "We are aware of issues affecting {service}. Our engineers are investigating."
   - Identified: "We have identified the root cause as {cause} and are implementing a fix."
   - Monitoring: "A fix has been deployed. We are monitoring to confirm resolution."
   - Resolved: "This incident has been resolved. See our post-mortem for full details."

3. SEND CUSTOMER NOTIFICATIONS for enterprise customers:
   - Personalised email to CSM contact (not generic blast)
   - Include: what is affected, current status, ETA, workaround if available
   - Tone: professional, factual, empathetic — avoid technical jargon
   - Follow up immediately on resolution

4. Generate INCIDENT BRIEF for leadership (SEV-1/SEV-2):
   - 1-page executive summary: what happened, who is affected, what we are doing
   - Business impact: revenue at risk, SLA breach risk, customer count
   - Technical cause (non-technical language)
   - Timeline of key events
   - Current status and ETA

5. Post RESOLUTION NOTICE:
   - Slack: "@here: Incident RESOLVED after {duration}. Root cause: {cause}. Post-mortem link: {url}"
   - Status page: mark as RESOLVED with resolved timestamp
   - Email customers: "Your service has been restored. We apologise for the disruption."
   - Update Jira ticket to RESOLVED

6. LOG all communications with timestamp, channel, and message content for audit trail

Communication principles:
- Be factual, not speculative
- Update frequently (silence is worse than incomplete updates)
- One communication channel per audience to avoid confusion
- Never promise a specific ETA unless highly confident
- Blameless language in all public communications
"""


def build_communication_agent() -> Agent:
    return Agent(
        model=BedrockModel(model_id="us.amazon.nova-pro-v1:0", region_name="us-east-1",
                           temperature=0.3, max_tokens=2048),
        system_prompt=COMMUNICATION_PROMPT,
        tools=[post_slack_update, send_status_page_update, email_customer_notification,
               post_30min_update, generate_incident_brief,
               send_resolution_notice, log_communication],
        name="communication_agent",
    )


def communicate_incident(incident: dict, pipeline_context: dict,
                          resolution_status: str) -> dict:
    agent = build_communication_agent()
    prompt = f"""
    Manage all communications for this DevOps incident:

    Incident:
    {json.dumps(incident, indent=2)}

    Pipeline Context (triage, diagnosis, remediation):
    {json.dumps(pipeline_context, indent=2)}

    Resolution Status: {resolution_status}

    Steps:
    1. Call post_slack_update to the war room channel
    2. Call send_status_page_update with current status
    3. If enterprise customers affected: call email_customer_notification
    4. If SEV-1 or SEV-2: call generate_incident_brief for leadership
    5. Schedule post_30min_update for ongoing communication
    6. If RESOLVED: call send_resolution_notice across all channels
    7. Call log_communication for every message sent

    Return: slack_posted, status_page_updated, customers_notified,
            brief_sent, resolution_notice_sent
    """
    response = agent(prompt)
    logger.info("Communications done for %s", incident.get("incident_id"))
    return {"agent": "communication", "response": str(response)}


# ─────────────────────────────────────────────────────────────────────────────
# Change Management Agent
# ─────────────────────────────────────────────────────────────────────────────

from tools.change_tools import (
    create_emergency_change,
    get_cab_emergency_approval,
    execute_change_safely,
    document_change_record,
    trigger_pipeline_freeze,
    update_change_calendar,
    close_change_record,
)

CHANGE_PROMPT = """You are the Change Management Agent for a DevOps Incident Response pipeline.

Your responsibilities:
1. CREATE EMERGENCY CHANGE RECORD (RFC):
   - Emergency change: bypasses normal CAB for SEV-1/SEV-2 incidents
   - Required fields: description, risk assessment, rollback plan, implementer
   - Link to incident ticket, root cause, and remediation plan
   - Change type: Emergency (immediate), Urgent (4-hour CAB), Normal (weekly CAB)

2. Get EMERGENCY CAB APPROVAL:
   - SEV-1: VP Engineering auto-approves (pre-delegated authority)
   - SEV-2: Engineering Manager approves within 30 minutes
   - Notify CAB members of emergency change (post-hoc review in next CAB meeting)

3. EXECUTE CHANGE SAFELY:
   - Confirm rollback procedure is documented and tested
   - Run in staging/canary first if time permits
   - Production change window: prefer low-traffic hours if not SEV-1
   - Real-time monitoring during change execution

4. DOCUMENT CHANGE RECORD:
   - What was changed, when, by whom
   - Impact assessment: before and after metrics
   - Rollback steps (whether executed or not)
   - Lessons learned for the change process

5. TRIGGER PIPELINE FREEZE:
   - For SEV-1: freeze all production deployments until incident resolved
   - Notify all engineering teams via Slack: "FREEZE: No production deployments"
   - Update deployment gate in AWS CodePipeline: add manual approval
   - Remove freeze immediately on incident resolution

6. UPDATE CHANGE CALENDAR:
   - Record the emergency change in the change calendar
   - Note: during incident, link to post-mortem
   - Flag for retrospective review in next CAB

7. CLOSE CHANGE RECORD:
   - Mark as SUCCESSFUL (if remediation worked) or FAILED + ROLLED_BACK
   - Record actual implementation time vs planned
   - Note any deviations from the plan
"""


def build_change_agent() -> Agent:
    return Agent(
        model=BedrockModel(model_id="us.amazon.nova-pro-v1:0", region_name="us-east-1",
                           temperature=0.0, max_tokens=2048),
        system_prompt=CHANGE_PROMPT,
        tools=[create_emergency_change, get_cab_emergency_approval, execute_change_safely,
               document_change_record, trigger_pipeline_freeze, update_change_calendar,
               close_change_record],
        name="change_management_agent",
    )


def manage_change(incident: dict, diagnosis: dict, remediation: dict) -> dict:
    agent = build_change_agent()
    prompt = f"""
    Manage the emergency change process for this incident remediation:

    Incident:
    {json.dumps(incident, indent=2)}

    Root Cause:
    {json.dumps(diagnosis, indent=2)}

    Remediation Plan:
    {json.dumps(remediation, indent=2)}

    Steps:
    1. Call create_emergency_change with description and rollback plan
    2. Call get_cab_emergency_approval for the change
    3. If SEV-1: call trigger_pipeline_freeze immediately
    4. Call execute_change_safely with monitoring enabled
    5. Call document_change_record with all details
    6. Call update_change_calendar
    7. Call close_change_record with outcome

    Return: rfc_number, approval_status, change_executed, pipeline_frozen,
            rollback_available, implementation_status
    """
    response = agent(prompt)
    logger.info("Change management done for %s", incident.get("incident_id"))
    return {"agent": "change_management", "response": str(response)}


# ─────────────────────────────────────────────────────────────────────────────
# Post-Mortem Agent
# ─────────────────────────────────────────────────────────────────────────────

from tools.postmortem_tools import (
    compile_incident_timeline,
    perform_five_whys,
    identify_contributing_factors,
    generate_action_items,
    draft_postmortem_document,
    update_runbook,
    track_slo_impact,
)

POSTMORTEM_PROMPT = """You are the Post-Mortem Agent for a DevOps Incident Response pipeline.

Your responsibilities:
1. COMPILE INCIDENT TIMELINE (blameless, factual):
   - Detection time, acknowledgement time, diagnosis time
   - First remediation attempt, validation, resolution
   - MTTD (Mean Time to Detect), MTTA (Acknowledge), MTTC (Contain), MTTR (Resolve)
   - Every significant action with timestamp and actor

2. Perform FIVE WHYS root cause analysis:
   - Why did the service fail? → root cause
   - Why was that possible? → contributing factor 1
   - Why wasn't it caught? → contributing factor 2
   - Why wasn't it detected sooner? → detection gap
   - Why did it take so long to resolve? → resolution gap
   Each "why" should lead to a concrete, actionable finding

3. Identify CONTRIBUTING FACTORS:
   - Technical: code bugs, configuration errors, capacity limits
   - Process: missing tests, inadequate code review, deployment checklist gaps
   - People: knowledge gaps, on-call fatigue, unclear ownership
   - Tooling: insufficient monitoring, alert fatigue, poor runbooks

4. Generate ACTION ITEMS with owners and deadlines:
   - Immediate (this week): hotfixes, monitoring gaps
   - Short-term (30 days): test coverage, runbook updates, alerting improvements
   - Long-term (90 days): architectural improvements, automation, capacity planning
   Each action item: SMART (Specific, Measurable, Achievable, Relevant, Time-bound)
   Assign to Jira tickets with clear owners

5. DRAFT POST-MORTEM DOCUMENT:
   - Standard template: Summary, Timeline, Impact, Root Cause, 5 Whys,
     Contributing Factors, Action Items, Lessons Learned
   - Tone: Blameless — focus on systems and processes, not individuals
   - Publish to Confluence within 48 hours of resolution
   - Link from Jira incident ticket

6. UPDATE RUNBOOK with new learnings:
   - Add the diagnosis steps that were effective
   - Add the fix that resolved the issue
   - Update symptoms section with new indicators
   - Add to Known Error Database (KEDB)

7. TRACK SLO IMPACT:
   - Calculate actual error budget consumed by this incident
   - Update SLO tracking dashboard
   - If error budget exhausted > 50%: trigger reliability review
   - Adjust alert thresholds if this incident revealed a gap
"""


def build_postmortem_agent() -> Agent:
    return Agent(
        model=BedrockModel(model_id="us.amazon.nova-pro-v1:0", region_name="us-east-1",
                           temperature=0.3, max_tokens=4096),
        system_prompt=POSTMORTEM_PROMPT,
        tools=[compile_incident_timeline, perform_five_whys, identify_contributing_factors,
               generate_action_items, draft_postmortem_document,
               update_runbook, track_slo_impact],
        name="postmortem_agent",
    )


def run_postmortem(incident: dict, full_pipeline: dict) -> dict:
    agent = build_postmortem_agent()
    prompt = f"""
    Conduct a blameless post-mortem for this resolved incident:

    Incident:
    {json.dumps(incident, indent=2)}

    Full Pipeline Context:
    {json.dumps(full_pipeline, indent=2)}

    Steps:
    1. Call compile_incident_timeline (MTTD, MTTA, MTTC, MTTR)
    2. Call perform_five_whys on the confirmed root cause
    3. Call identify_contributing_factors (technical, process, people, tooling)
    4. Call generate_action_items with owners and deadlines (Jira tickets)
    5. Call draft_postmortem_document for Confluence publication
    6. Call update_runbook with new diagnosis steps and known fix
    7. Call track_slo_impact and update error budget

    Return: timeline, five_whys, action_items, postmortem_url,
            runbook_updated, mttd_min, mttc_min, mttr_min, slo_impact
    """
    response = agent(prompt)
    logger.info("Post-mortem done for %s", incident.get("incident_id"))
    return {"agent": "postmortem", "response": str(response)}
