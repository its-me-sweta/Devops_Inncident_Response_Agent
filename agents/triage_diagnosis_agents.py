"""
Triage Agent — DevOps Incident Response Agent
Performs intelligent incident triage: service graph lookup, SLO impact
assessment, blast radius mapping, and affected user estimation.
"""

import json, logging
from strands import Agent
from strands.models import BedrockModel
from tools.triage_tools import (
    lookup_service_graph,
    assess_slo_impact,
    estimate_affected_users,
    check_recent_deployments,
    map_blast_radius,
    assign_on_call,
    generate_triage_report,
)

logger = logging.getLogger(__name__)

TRIAGE_PROMPT = """You are the Triage Agent for a DevOps Incident Response pipeline.

Your responsibilities:
1. Look up the SERVICE GRAPH for the affected service:
   - Identify upstream dependencies (what does this service depend on?)
   - Identify downstream dependents (what depends on this service?)
   - Determine if the incident is in the reported service or a dependency
   - Service graph stored in DynamoDB adjacency list / AWS Service Catalog

2. Assess SLO/SLI IMPACT:
   - What SLOs are currently at risk?
   - Current error rate vs SLO threshold (e.g. 99.9% availability)
   - Remaining error budget for the month
   - Time to SLO breach if incident continues
   - CRITICAL: SLO already breached → immediate escalation

3. Estimate AFFECTED USERS:
   - Query CloudWatch metrics for active user sessions during incident
   - Cross-reference with feature flags (who has this feature enabled?)
   - Geographic distribution (regional vs global impact)
   - VIP/enterprise customers affected? (trigger CSM notification)

4. Check RECENT DEPLOYMENTS (change correlation):
   - Any deployments in the last 2 hours to the affected service?
   - Any infrastructure changes (Terraform, CloudFormation) in last 4 hours?
   - Any feature flag changes?
   - Any third-party dependency updates?
   - Correlation probability: if change within 2h of incident → HIGH correlation

5. Map BLAST RADIUS:
   - Which downstream services are now degraded?
   - Are any revenue-generating endpoints affected?
   - Customer-facing vs internal impact
   - Any SLA with external customers at risk?

6. ASSIGN ON-CALL engineer:
   - PagerDuty/OpsGenie: find current on-call for the affected service
   - Respect escalation policy (primary → backup → manager)
   - Check on-call engineer's current incident load
   - Assign incident commander for SEV-1/SEV-2

7. Generate TRIAGE REPORT with impact assessment and recommended next steps
"""


def build_triage_agent() -> Agent:
    return Agent(
        model=BedrockModel(model_id="us.amazon.nova-pro-v1:0", region_name="us-east-1",
                           temperature=0.0, max_tokens=2048),
        system_prompt=TRIAGE_PROMPT,
        tools=[lookup_service_graph, assess_slo_impact, estimate_affected_users,
               check_recent_deployments, map_blast_radius, assign_on_call,
               generate_triage_report],
        name="triage_agent",
    )


def triage_incident(incident: dict) -> dict:
    agent = build_triage_agent()
    prompt = f"""
    Perform full triage for this DevOps incident:

    {json.dumps(incident, indent=2)}

    Steps:
    1. Call lookup_service_graph for the affected_service
    2. Call assess_slo_impact for current SLO status
    3. Call estimate_affected_users from CloudWatch metrics
    4. Call check_recent_deployments (2-hour lookback)
    5. Call map_blast_radius for downstream impact
    6. Call assign_on_call to page the responsible engineer
    7. Call generate_triage_report with all findings

    Return: service_graph, slo_status, affected_users, change_correlation,
            blast_radius, on_call_engineer, triage_report
    """
    response = agent(prompt)
    logger.info("Triage done for %s", incident.get("incident_id"))
    return {"agent": "triage", "response": str(response)}


# ─────────────────────────────────────────────────────────────────────────────
# Diagnosis Agent
# ─────────────────────────────────────────────────────────────────────────────

from tools.diagnosis_tools import (
    analyse_cloudwatch_metrics,
    query_logs_insights,
    run_xray_trace_analysis,
    check_infrastructure_health,
    correlate_deployment_events,
    query_runbook_rag,
    generate_rca,
)

DIAGNOSIS_PROMPT = """You are the Diagnosis Agent for a DevOps Incident Response pipeline.

Your responsibilities:
1. Analyse CLOUDWATCH METRICS (30-minute pre-incident window):
   - CPU, memory, disk I/O, network throughput
   - Application metrics: latency (p50/p90/p99), error rate, throughput
   - Custom metrics: queue depth, cache hit rate, DB connection pool
   - Detect anomaly: > 3σ deviation from 7-day baseline

2. Query CLOUDWATCH LOGS INSIGHTS:
   - Search for ERROR, FATAL, CRITICAL, Exception log patterns
   - Correlate log timestamps with incident start time
   - Extract structured fields: error_code, stack_trace, user_id
   - Identify first occurrence of error pattern (patient zero log entry)

3. Run AWS X-RAY TRACE ANALYSIS:
   - Find traces with high latency (> 2x p99 baseline)
   - Identify slowest segments in distributed traces
   - Detect downstream service failures in traces
   - Find error traces and extract root service call

4. Check INFRASTRUCTURE HEALTH:
   - EC2 instance health: status checks, CPU credit balance
   - ECS/EKS: pod/task health, resource limits, OOM events
   - RDS: connection count, replication lag, slow queries
   - ElastiCache: memory utilisation, eviction rate
   - Load balancer: unhealthy target count, 5xx rate

5. CORRELATE DEPLOYMENT EVENTS from CodePipeline/CodeDeploy:
   - Match deployment timestamps with metric anomaly start
   - Identify which commit or configuration change triggered the issue
   - Check deployment rollback status

6. Query RUNBOOK RAG (FAISS + Titan Embed v2):
   - Search runbook knowledge base for this error pattern
   - Retrieve relevant troubleshooting steps
   - Check Known Error Database for previously resolved similar incidents

7. Generate ROOT CAUSE ANALYSIS (RCA) with:
   - Probable root cause (confidence %)
   - Evidence trail (metrics, logs, traces)
   - Contributing factors
   - Recommended remediation steps
   - Time to resolution estimate

RCA confidence thresholds:
- ≥ 0.85: High → proceed to auto-remediation
- 0.60–0.84: Medium → attempt remediation with human monitoring
- < 0.60: Low → escalate to L2/L3 for manual diagnosis
"""


def build_diagnosis_agent() -> Agent:
    return Agent(
        model=BedrockModel(model_id="us.amazon.nova-pro-v1:0", region_name="us-east-1",
                           temperature=0.0, max_tokens=3072),
        system_prompt=DIAGNOSIS_PROMPT,
        tools=[analyse_cloudwatch_metrics, query_logs_insights, run_xray_trace_analysis,
               check_infrastructure_health, correlate_deployment_events,
               query_runbook_rag, generate_rca],
        name="diagnosis_agent",
    )


def diagnose_incident(incident: dict, triage_result: dict) -> dict:
    agent = build_diagnosis_agent()
    prompt = f"""
    Perform AI-driven diagnosis for this DevOps incident:

    Incident:
    {json.dumps(incident, indent=2)}

    Triage Result:
    {json.dumps(triage_result, indent=2)}

    Steps:
    1. Call analyse_cloudwatch_metrics for the affected service (30-min window)
    2. Call query_logs_insights for ERROR/FATAL patterns
    3. Call run_xray_trace_analysis for distributed trace anomalies
    4. Call check_infrastructure_health for all affected components
    5. Call correlate_deployment_events if recent change detected
    6. Call query_runbook_rag with the error pattern and service name
    7. Call generate_rca with all evidence

    Return: root_cause, confidence_score, evidence, remediation_steps, rca_report
    """
    response = agent(prompt)
    logger.info("Diagnosis done for %s", incident.get("incident_id"))
    return {"agent": "diagnosis", "response": str(response)}
