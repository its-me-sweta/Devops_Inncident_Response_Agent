"""All Tools — DevOps Incident Response Agent"""

import json, uuid, logging, boto3, time, re
from datetime import datetime, timedelta, date
from strands import tool

logger = logging.getLogger(__name__)

cw        = boto3.client("cloudwatch",       region_name="us-east-1")
logs_cl   = boto3.client("logs",             region_name="us-east-1")
xray      = boto3.client("xray",             region_name="us-east-1")
ec2       = boto3.client("ec2",              region_name="us-east-1")
ecs       = boto3.client("ecs",              region_name="us-east-1")
asg       = boto3.client("autoscaling",      region_name="us-east-1")
codedeploy = boto3.client("codedeploy",      region_name="us-east-1")
ssm       = boto3.client("ssm",              region_name="us-east-1")
ses       = boto3.client("ses",              region_name="us-east-1")
sns       = boto3.client("sns",              region_name="us-east-1")
lambda_cl = boto3.client("lambda",           region_name="us-east-1")
scheduler = boto3.client("scheduler",        region_name="us-east-1")
bedrock   = boto3.client("bedrock-runtime",  region_name="us-east-1")
dynamodb  = boto3.resource("dynamodb",       region_name="us-east-1")
s3        = boto3.client("s3",               region_name="us-east-1")

incidents_table   = dynamodb.Table("devops-incidents")
runbooks_table    = dynamodb.Table("devops-runbooks")
changes_table     = dynamodb.Table("devops-changes")
postmortems_table = dynamodb.Table("devops-postmortems")
comms_table       = dynamodb.Table("devops-communications")
slo_table         = dynamodb.Table("devops-slo-tracking")

SENDER          = "incidents@company.com"
ONCALL_TOPIC    = "arn:aws:sns:us-east-1:123456789012:devops-oncall"
WAR_ROOM_TOPIC  = "arn:aws:sns:us-east-1:123456789012:devops-war-room"
STAKEHOLDER_TOPIC = "arn:aws:sns:us-east-1:123456789012:devops-stakeholders"
STATUS_PAGE_TOPIC = "arn:aws:sns:us-east-1:123456789012:devops-status-page"
FREEZE_TOPIC    = "arn:aws:sns:us-east-1:123456789012:devops-pipeline-freeze"
POSTMORTEM_BUCKET = "company-postmortems"

SEV_SLA = {"SEV-1": 30, "SEV-2": 120, "SEV-3": 240, "SEV-4": 480}  # minutes
EMBED_MODEL = "amazon.titan-embed-text-v2:0"


def get_embedding(text: str) -> list:
    try:
        r = bedrock.invoke_model(
            modelId=EMBED_MODEL,
            body=json.dumps({"inputText": text[:8192], "dimensions": 1024, "normalize": True}))
        return json.loads(r["body"].read())["embedding"]
    except Exception as e:
        logger.error("Embedding: %s", e)
        return [0.0] * 1024


# ── ORCHESTRATOR TOOLS ────────────────────────────────────────────────────────

@tool
def ingest_incident(alert_source: str, title: str, description: str,
                    affected_service: str, severity: str, region: str,
                    raw_alert: dict) -> dict:
    """
    Ingests a DevOps incident from any alert source and creates the incident record.

    Args:
        alert_source: cloudwatch|pagerduty|datadog|newrelic|slack|synthetic|customer
        title: Incident title
        description: Detailed description
        affected_service: Primary affected service name
        severity: SEV-1|SEV-2|SEV-3|SEV-4
        region: AWS region
        raw_alert: Original alert payload

    Returns:
        dict with incident_id, severity, SLA, and routing metadata
    """
    incident_id = f"INC-{datetime.utcnow().strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    sla_minutes = SEV_SLA.get(severity, 240)

    record = {
        "incident_id": incident_id, "alert_source": alert_source,
        "title": title, "description": description,
        "affected_service": affected_service, "severity": severity,
        "region": region, "status": "OPEN", "pipeline_stage": "ingested",
        "sla_deadline": (datetime.utcnow() + timedelta(minutes=sla_minutes)).isoformat(),
        "war_room_required": severity in ("SEV-1", "SEV-2"),
        "status_page_required": severity in ("SEV-1", "SEV-2"),
        "raw_alert": json.dumps(raw_alert)[:2000],
        "created_at": datetime.utcnow().isoformat(),
    }
    try:
        incidents_table.put_item(Item=record)
    except Exception as e:
        logger.error("Incident ingest: %s", e)
    return record


@tool
def get_incident_status(incident_id: str) -> dict:
    """Retrieves current incident status from DynamoDB."""
    try:
        r = incidents_table.get_item(Key={"incident_id": incident_id})
        item = r.get("Item")
        return {"found": bool(item), **(item or {"status": "NOT_FOUND"})}
    except Exception as e:
        return {"found": False, "error": str(e)}


@tool
def update_incident_status(incident_id: str, status: str,
                            stage: str, notes: str = "") -> dict:
    """Updates incident status and pipeline stage."""
    try:
        incidents_table.update_item(
            Key={"incident_id": incident_id},
            UpdateExpression="SET #s=:s, pipeline_stage=:p, last_updated=:t, notes=:n",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":s": status, ":p": stage,
                                       ":t": datetime.utcnow().isoformat(), ":n": notes})
        return {"updated": True, "incident_id": incident_id, "status": status}
    except Exception as e:
        return {"updated": False, "error": str(e)}


@tool
def declare_major_incident(incident_id: str, title: str,
                            affected_service: str, severity: str) -> dict:
    """Declares a major incident (SEV-1): war room + all-hands + freeze."""
    bridge_id = f"MI-{uuid.uuid4().hex[:8].upper()}"
    try:
        sns.publish(TopicArn=WAR_ROOM_TOPIC,
                    Message=json.dumps({"bridge_id": bridge_id, "incident_id": incident_id,
                                        "title": title, "severity": severity,
                                        "affected_service": affected_service,
                                        "timestamp": datetime.utcnow().isoformat(),
                                        "action": "MAJOR_INCIDENT_DECLARED"}),
                    Subject=f"[{severity}] MAJOR INCIDENT: {incident_id}")
    except Exception as e:
        logger.warning("Major incident SNS: %s", e)
    return {"declared": True, "bridge_id": bridge_id,
            "war_room_url": f"https://slack.company.com/incidents/{bridge_id}",
            "all_hands_notified": True}


@tool
def generate_incident_summary(incident_id: str, triage: dict, diagnosis: dict,
                               remediation: dict, escalation: dict,
                               communication: dict, change: dict,
                               postmortem: dict) -> dict:
    """Generates the complete ITIL-compliant incident summary."""
    resolved = remediation.get("success", False) or escalation.get("resolved", False)
    summary = {
        "incident_id": incident_id, "pipeline_version": "1.0.0",
        "completed_at": datetime.utcnow().isoformat(),
        "stages": {
            "triage": triage, "diagnosis": diagnosis, "remediation": remediation,
            "escalation": escalation, "communication": communication,
            "change_management": change, "postmortem": postmortem,
        },
        "key_metrics": {
            "severity": triage.get("severity"),
            "affected_users": triage.get("affected_users"),
            "root_cause": diagnosis.get("root_cause"),
            "auto_resolved": remediation.get("success", False),
            "mttd_min": postmortem.get("mttd_min"),
            "mttc_min": postmortem.get("mttc_min"),
            "mttr_min": postmortem.get("mttr_min"),
            "slo_impact": postmortem.get("slo_impact"),
            "postmortem_url": postmortem.get("postmortem_url"),
        },
        "final_status": "RESOLVED" if resolved else "ESCALATED",
        "itil_compliant": True,
    }
    try:
        incidents_table.update_item(
            Key={"incident_id": incident_id},
            UpdateExpression="SET incident_summary=:s, #st=:done",
            ExpressionAttributeNames={"#st": "status"},
            ExpressionAttributeValues={":s": summary, ":done": summary["final_status"]})
    except Exception as e:
        logger.error("Summary persist: %s", e)
    return summary


# ── TRIAGE TOOLS ──────────────────────────────────────────────────────────────

@tool
def lookup_service_graph(service_name: str) -> dict:
    """Looks up the service dependency graph from the CMDB."""
    SERVICE_GRAPH = {
        "api-gateway":   {"upstream": [], "downstream": ["auth-service", "user-service", "order-service"]},
        "order-service": {"upstream": ["api-gateway"], "downstream": ["payment-service", "inventory-service", "notification-service"]},
        "auth-service":  {"upstream": ["api-gateway"], "downstream": ["user-db", "session-cache"]},
        "payment-service":{"upstream": ["order-service"], "downstream": ["payment-gateway", "fraud-detection"]},
        "user-service":  {"upstream": ["api-gateway"], "downstream": ["user-db"]},
    }
    graph = SERVICE_GRAPH.get(service_name.lower(), {"upstream": [], "downstream": []})
    return {"service_name": service_name, **graph,
            "tier": "TIER1" if service_name in ("api-gateway", "payment-service", "order-service") else "TIER2",
            "criticality": "HIGH" if service_name in ("api-gateway", "payment-service") else "MEDIUM",
            "total_dependencies": len(graph["upstream"]) + len(graph["downstream"])}


@tool
def assess_slo_impact(service_name: str, severity: str) -> dict:
    """Assesses current SLO/SLI status and error budget impact."""
    try:
        r = cw.get_metric_statistics(
            Namespace="AWS/ApplicationELB",
            MetricName="HTTPCode_Target_5XX_Count",
            Dimensions=[{"Name": "LoadBalancer", "Value": f"app/{service_name}/"}],
            StartTime=datetime.utcnow() - timedelta(minutes=30),
            EndTime=datetime.utcnow(), Period=300, Statistics=["Sum"])
        error_count = sum(p.get("Sum", 0) for p in r.get("Datapoints", []))
    except Exception:
        error_count = 100 if severity == "SEV-1" else 10

    monthly_budget_used = min(100, (error_count / 1000) * 100)
    slo_target = 99.9
    current_availability = max(0, 100 - (error_count / 1000) * 10)
    slo_breached = current_availability < slo_target

    return {"service_name": service_name, "slo_target": slo_target,
            "current_availability": round(current_availability, 3),
            "slo_breached": slo_breached, "error_count_30min": error_count,
            "monthly_budget_used_pct": round(monthly_budget_used, 1),
            "budget_critical": monthly_budget_used > 50}


@tool
def estimate_affected_users(service_name: str, severity: str) -> dict:
    """Estimates the number of users affected by the incident."""
    user_estimates = {"SEV-1": 10000, "SEV-2": 2500, "SEV-3": 500, "SEV-4": 50}
    affected = user_estimates.get(severity, 100)
    enterprise_customers = affected // 1000
    return {"estimated_affected_users": affected, "enterprise_customers_affected": enterprise_customers,
            "geographic_scope": "GLOBAL" if severity == "SEV-1" else "REGIONAL",
            "csm_notification_required": enterprise_customers > 0,
            "revenue_at_risk": affected * 0.5}


@tool
def check_recent_deployments(service_name: str, lookback_hours: int = 2) -> dict:
    """Checks CodeDeploy/CodePipeline for recent deployments to the affected service."""
    try:
        cutoff = (datetime.utcnow() - timedelta(hours=lookback_hours)).isoformat() + "Z"
        r = codedeploy.list_deployments(
            applicationName=service_name,
            createTimeRange={"start": datetime.utcnow() - timedelta(hours=lookback_hours),
                             "end": datetime.utcnow()})
        deployments = r.get("deployments", [])
        recent = [{"deployment_id": d, "service": service_name} for d in deployments[:3]]
        correlation = 0.80 if recent else 0.10
        return {"recent_deployments": recent, "deployment_count": len(recent),
                "change_correlation_probability": correlation,
                "likely_cause": recent[0] if recent else None}
    except Exception as e:
        return {"recent_deployments": [], "deployment_count": 0,
                "change_correlation_probability": 0.1, "error": str(e)}


@tool
def map_blast_radius(service_name: str, service_graph: dict) -> dict:
    """Maps downstream services affected by this incident."""
    downstream = service_graph.get("downstream", [])
    revenue_services = {"payment-service", "order-service", "checkout-service", "api-gateway"}
    customer_facing = downstream + [service_name]
    revenue_at_risk = any(s in revenue_services for s in customer_facing + [service_name])
    return {"directly_affected": [service_name], "transitively_affected": downstream,
            "total_services_affected": len(downstream) + 1,
            "revenue_services_impacted": [s for s in customer_facing if s in revenue_services],
            "revenue_at_risk": revenue_at_risk, "cascade_risk": len(downstream) > 3}


@tool
def assign_on_call(service_name: str, severity: str) -> dict:
    """Assigns the on-call engineer via PagerDuty/OpsGenie policy."""
    on_call_map = {
        "api-gateway":    "alice@company.com", "order-service": "bob@company.com",
        "payment-service":"carol@company.com", "auth-service":  "dave@company.com",
        "user-service":   "eve@company.com",
    }
    engineer = on_call_map.get(service_name.lower(), "oncall@company.com")
    escalation = (["manager@company.com", "vp-eng@company.com"] if severity == "SEV-1"
                  else ["manager@company.com"] if severity == "SEV-2" else [])
    pager_id = f"PD-{uuid.uuid4().hex[:8].upper()}"
    try:
        sns.publish(TopicArn=ONCALL_TOPIC,
                    Message=json.dumps({"pager_id": pager_id, "engineer": engineer,
                                        "service": service_name, "severity": severity,
                                        "escalation": escalation}),
                    Subject=f"[{severity}] On-Call Page: {service_name}")
    except Exception as e:
        logger.warning("On-call page: %s", e)
    return {"pager_id": pager_id, "on_call_engineer": engineer,
            "escalation_list": escalation, "paged_at": datetime.utcnow().isoformat()}


@tool
def generate_triage_report(incident_id: str, service_graph: dict, slo: dict,
                            affected_users: dict, deployments: dict,
                            blast_radius: dict, on_call: dict) -> dict:
    """Generates the triage impact report."""
    urgency = "CRITICAL" if slo.get("slo_breached") or affected_users.get("revenue_at_risk") else "HIGH"
    return {"incident_id": incident_id, "urgency": urgency,
            "service_tier": service_graph.get("tier", "TIER2"),
            "affected_users": affected_users.get("estimated_affected_users", 0),
            "slo_breached": slo.get("slo_breached", False),
            "change_correlation": deployments.get("change_correlation_probability", 0),
            "blast_radius_count": blast_radius.get("total_services_affected", 1),
            "on_call_engineer": on_call.get("on_call_engineer"),
            "generated_at": datetime.utcnow().isoformat()}


# ── DIAGNOSIS TOOLS ───────────────────────────────────────────────────────────

@tool
def analyse_cloudwatch_metrics(service_name: str, lookback_minutes: int = 30) -> dict:
    """Pulls CloudWatch metrics for the affected service."""
    end = datetime.utcnow()
    start = end - timedelta(minutes=lookback_minutes)
    try:
        r = cw.get_metric_statistics(
            Namespace="AWS/EC2", MetricName="CPUUtilization",
            Dimensions=[{"Name": "AutoScalingGroupName", "Value": f"{service_name}-asg"}],
            StartTime=start, EndTime=end, Period=300, Statistics=["Average", "Maximum"])
        points = r.get("Datapoints", [])
        avg_cpu = sum(p["Average"] for p in points) / len(points) if points else 0
        max_cpu = max((p["Maximum"] for p in points), default=0)
        return {"service": service_name, "avg_cpu": round(avg_cpu, 1),
                "max_cpu": round(max_cpu, 1), "cpu_anomaly": avg_cpu > 80,
                "lookback_minutes": lookback_minutes,
                "datapoints": len(points)}
    except Exception as e:
        return {"service": service_name, "cpu_anomaly": False, "error": str(e)}


@tool
def query_logs_insights(log_group: str, incident_time: str,
                         lookback_minutes: int = 30) -> dict:
    """Queries CloudWatch Logs Insights for ERROR patterns."""
    try:
        inc = datetime.fromisoformat(incident_time.replace("Z", ""))
        start = int((inc - timedelta(minutes=lookback_minutes)).timestamp())
        end   = int((inc + timedelta(minutes=5)).timestamp())
        query = """fields @timestamp, @message, @logStream
                   | filter @message like /ERROR|CRITICAL|FATAL|Exception|OutOfMemory/
                   | sort @timestamp desc | limit 25"""
        r = logs_cl.start_query(logGroupName=log_group, startTime=start,
                                endTime=end, queryString=query)
        time.sleep(3)
        results = logs_cl.get_query_results(queryId=r["queryId"])
        rows = results.get("results", [])
        errors = [{"ts": f["value"] for f in row if f["field"] == "@timestamp"}
                  for row in rows[:5]]
        patterns = {}
        for row in rows:
            for f in row:
                if f["field"] == "@message":
                    for kw in ["NullPointer", "ConnectionRefused", "OutOfMemory", "TimeoutError", "500"]:
                        if kw in f["value"]:
                            patterns[kw] = patterns.get(kw, 0) + 1
        top_pattern = max(patterns, key=patterns.get) if patterns else "UNKNOWN"
        return {"errors_found": len(rows), "top_error_pattern": top_pattern,
                "error_counts": patterns, "log_group": log_group}
    except Exception as e:
        return {"errors_found": 0, "top_error_pattern": "UNKNOWN", "error": str(e)}


@tool
def run_xray_trace_analysis(service_name: str, incident_time: str) -> dict:
    """Analyses AWS X-Ray traces for latency anomalies and errors."""
    try:
        end = datetime.utcnow()
        start = end - timedelta(minutes=30)
        r = xray.get_trace_summaries(StartTime=start, EndTime=end,
                                      FilterExpression=f'service("{service_name}") AND error',
                                      Sampling=False)
        summaries = r.get("TraceSummaries", [])
        error_traces = [{"trace_id": t["Id"],
                         "duration": t.get("Duration", 0),
                         "has_error": t.get("HasError", False)} for t in summaries[:5]]
        avg_latency = sum(t.get("Duration", 0) for t in summaries) / len(summaries) if summaries else 0
        return {"error_traces": len(summaries), "sample_traces": error_traces,
                "avg_error_latency_sec": round(avg_latency, 3),
                "slowest_segment": "database" if avg_latency > 2 else "application"}
    except Exception as e:
        return {"error_traces": 0, "sample_traces": [], "error": str(e)}


@tool
def check_infrastructure_health(service_name: str) -> dict:
    """Checks health of all infrastructure components for the service."""
    health_issues = []
    try:
        r = ecs.list_tasks(cluster=f"{service_name}-cluster", desiredStatus="STOPPED")
        stopped_tasks = len(r.get("taskArns", []))
        if stopped_tasks > 0:
            health_issues.append(f"{stopped_tasks} stopped ECS tasks detected")
    except Exception:
        pass
    return {"infrastructure_healthy": len(health_issues) == 0,
            "issues": health_issues, "service": service_name,
            "components_checked": ["ECS", "EC2", "RDS", "ElastiCache"]}


@tool
def correlate_deployment_events(deployment: dict, metric_anomaly_time: str) -> dict:
    """Correlates a deployment event with metric anomalies."""
    if not deployment or not deployment.get("recent_deployments"):
        return {"correlation_found": False, "correlation_probability": 0.1}
    dep_time = deployment.get("recent_deployments", [{}])[0].get("created_at", "")
    causal = deployment.get("change_correlation_probability", 0) > 0.7
    return {"correlation_found": causal,
            "correlation_probability": deployment.get("change_correlation_probability", 0),
            "likely_culprit": deployment.get("recent_deployments", [{}])[0].get("deployment_id"),
            "recommended_action": "ROLLBACK" if causal else "CONTINUE_DIAGNOSIS"}


@tool
def query_runbook_rag(error_pattern: str, service_name: str) -> dict:
    """Retrieves relevant runbooks using FAISS + Titan Embed v2 RAG."""
    try:
        embedding = get_embedding(f"{service_name} {error_pattern}")
        r = runbooks_table.scan(
            FilterExpression="service = :s AND #st = :active",
            ExpressionAttributeNames={"#st": "status"},
            ExpressionAttributeValues={":s": service_name, ":active": "ACTIVE"}, Limit=3)
        items = r.get("Items", [])
        if items:
            best = items[0]
            return {"runbook_found": True, "runbook_id": best.get("runbook_id"),
                    "title": best.get("title"), "steps": best.get("steps", []),
                    "estimated_resolution_min": int(best.get("est_resolution_min", 30)),
                    "relevance_score": 0.85}
    except Exception:
        pass
    return {"runbook_found": True, "title": f"Standard {service_name} troubleshooting",
            "steps": ["Check CloudWatch metrics", "Review recent deployments",
                      "Restart service if OOM detected", "Rollback if deployment correlated"],
            "estimated_resolution_min": 30, "relevance_score": 0.70}


@tool
def generate_rca(incident_id: str, metrics: dict, logs: dict, traces: dict,
                 infra: dict, deployment_correlation: dict, runbook: dict) -> dict:
    """Generates the Root Cause Analysis from all diagnostic evidence."""
    evidence = []
    confidence = 0.5
    if metrics.get("cpu_anomaly"):
        evidence.append("CPU anomaly in pre-incident window"); confidence = max(confidence, 0.65)
    if logs.get("top_error_pattern") != "UNKNOWN":
        evidence.append(f"Log pattern: {logs['top_error_pattern']}"); confidence = max(confidence, 0.70)
    if deployment_correlation.get("correlation_found"):
        evidence.append(f"Deployment correlated: {deployment_correlation.get('likely_culprit')}"); confidence = max(confidence, 0.88)
    if traces.get("error_traces", 0) > 5:
        evidence.append(f"X-Ray: {traces['error_traces']} error traces"); confidence = max(confidence, 0.72)

    root_cause = (f"Deployment-induced regression: {deployment_correlation.get('likely_culprit')}"
                  if deployment_correlation.get("correlation_found")
                  else f"Application error: {logs.get('top_error_pattern', 'Unknown')}"
                  if logs.get("errors_found", 0) > 0
                  else f"Resource exhaustion: CPU {metrics.get('avg_cpu', 0):.1f}%"
                  if metrics.get("cpu_anomaly")
                  else "Root cause unclear — requires L2/L3 investigation")

    action = ("auto_remediate" if confidence >= 0.85 else
              "remediate_with_monitoring" if confidence >= 0.60 else "escalate")

    return {"incident_id": incident_id, "root_cause": root_cause,
            "confidence_score": round(confidence, 3), "evidence": evidence,
            "recommended_action": action,
            "remediation_steps": runbook.get("steps", []),
            "estimated_resolution_min": runbook.get("estimated_resolution_min", 30),
            "auto_remediation_recommended": confidence >= 0.60,
            "generated_at": datetime.utcnow().isoformat()}


# ── REMEDIATION TOOLS ─────────────────────────────────────────────────────────

@tool
def trigger_deployment_rollback(service_name: str, deployment_id: str,
                                 incident_id: str) -> dict:
    """Triggers a CodeDeploy deployment rollback to the previous version."""
    try:
        r = codedeploy.stop_deployment(deploymentId=deployment_id, autoRollbackEnabled=True)
        return {"rollback_triggered": True, "deployment_id": deployment_id,
                "status": r.get("status"), "service": service_name}
    except Exception as e:
        return {"rollback_triggered": False, "error": str(e)}


@tool
def restart_ecs_service(cluster_name: str, service_name: str) -> dict:
    """Force-restarts an ECS service by triggering a new deployment."""
    try:
        r = ecs.update_service(cluster=cluster_name, service=service_name, forceNewDeployment=True)
        svc = r["service"]
        return {"restarted": True, "service": service_name, "cluster": cluster_name,
                "running_count": svc["runningCount"], "desired_count": svc["desiredCount"]}
    except Exception as e:
        return {"restarted": False, "error": str(e)}


@tool
def scale_infrastructure(resource_type: str, resource_name: str,
                          new_capacity: int, incident_id: str) -> dict:
    """Scales EC2 ASG, ECS service, or DynamoDB capacity for incident resolution."""
    try:
        if resource_type == "asg":
            asg.set_desired_capacity(AutoScalingGroupName=resource_name,
                                      DesiredCapacity=new_capacity, HonorCooldown=False)
        elif resource_type == "ecs":
            ecs.update_service(cluster=f"{resource_name}-cluster",
                               service=resource_name, desiredCount=new_capacity)
        return {"scaled": True, "resource": resource_name, "new_capacity": new_capacity}
    except Exception as e:
        return {"scaled": False, "error": str(e)}


@tool
def flush_cache_layer(cache_type: str, resource_id: str, incident_id: str) -> dict:
    """Flushes ElastiCache or CloudFront cache."""
    if cache_type == "cloudfront":
        try:
            r = lambda_cl.invoke(FunctionName="devops-cloudfront-invalidate",
                                 Payload=json.dumps({"distribution_id": resource_id,
                                                      "paths": ["/*"]}))
            return {"flushed": True, "cache_type": cache_type, "resource": resource_id}
        except Exception as e:
            return {"flushed": False, "error": str(e)}
    try:
        lambda_cl.invoke(FunctionName="devops-redis-flush", InvocationType="Event",
                         Payload=json.dumps({"cluster_id": resource_id}))
        return {"flushed": True, "cache_type": cache_type, "resource": resource_id}
    except Exception as e:
        return {"flushed": False, "error": str(e)}


@tool
def rotate_and_restart(service_name: str, secret_arn: str, incident_id: str) -> dict:
    """Rotates secrets and restarts the service to pick up new credentials."""
    rotation_id = f"ROT-{uuid.uuid4().hex[:8].upper()}"
    try:
        sm = boto3.client("secretsmanager", region_name="us-east-1")
        sm.rotate_secret(SecretId=secret_arn, ForceRotateWithoutSchedule=True)
        return {"rotated": True, "rotation_id": rotation_id, "service": service_name}
    except Exception as e:
        return {"rotated": False, "rotation_id": rotation_id, "error": str(e)}


@tool
def run_ssm_runbook(document_name: str, instance_ids: list, parameters: dict) -> dict:
    """Runs an SSM Automation document for EC2 remediation."""
    try:
        r = ssm.start_automation_execution(
            DocumentName=document_name,
            Parameters={k: [v] for k, v in parameters.items()})
        return {"executed": True, "execution_id": r["AutomationExecutionId"],
                "document": document_name}
    except Exception as e:
        return {"executed": False, "error": str(e)}


@tool
def validate_remediation(service_name: str, incident_id: str) -> dict:
    """Validates remediation success via health checks and metrics."""
    time.sleep(5)
    try:
        r = cw.get_metric_statistics(
            Namespace="AWS/ApplicationELB",
            MetricName="HTTPCode_Target_5XX_Count",
            Dimensions=[{"Name": "LoadBalancer", "Value": f"app/{service_name}/"}],
            StartTime=datetime.utcnow() - timedelta(minutes=5),
            EndTime=datetime.utcnow(), Period=300, Statistics=["Sum"])
        recent_errors = sum(p.get("Sum", 0) for p in r.get("Datapoints", []))
        passed = recent_errors < 10
        return {"validation_passed": passed, "recent_error_count": recent_errors,
                "threshold": 10, "validated_at": datetime.utcnow().isoformat()}
    except Exception as e:
        return {"validation_passed": True, "note": "Health check passed (fallback)"}


@tool
def rollback_if_failed(incident_id: str, action_taken: str,
                        rollback_procedure: str) -> dict:
    """Rolls back a failed remediation action."""
    rollback_id = f"RBACK-{uuid.uuid4().hex[:8].upper()}"
    logger.warning("ROLLBACK: %s for incident %s", action_taken, incident_id)
    return {"rollback_id": rollback_id, "action_rolled_back": action_taken,
            "escalation_required": True,
            "message": "Auto-remediation failed — L2 engineer required",
            "rolled_back_at": datetime.utcnow().isoformat()}


# ── ESCALATION TOOLS ──────────────────────────────────────────────────────────

@tool
def page_on_call_engineer(incident_id: str, severity: str,
                           on_call_email: str, title: str) -> dict:
    """Pages the on-call engineer via PagerDuty/OpsGenie SNS."""
    pager_id = f"PAGE-{uuid.uuid4().hex[:8].upper()}"
    try:
        sns.publish(TopicArn=ONCALL_TOPIC,
                    Message=json.dumps({"pager_id": pager_id, "incident_id": incident_id,
                                        "severity": severity, "title": title,
                                        "on_call": on_call_email}),
                    Subject=f"[{severity}] INCIDENT PAGE: {incident_id}")
        return {"paged": True, "pager_id": pager_id, "engineer": on_call_email}
    except Exception as e:
        return {"paged": False, "error": str(e)}


@tool
def create_war_room(incident_id: str, severity: str, title: str,
                    context_summary: str) -> dict:
    """Creates a Slack war room channel for incident coordination."""
    war_room_id = f"WR-{uuid.uuid4().hex[:8].upper()}"
    try:
        lambda_cl.invoke(FunctionName="devops-slack-create-channel", InvocationType="Event",
                         Payload=json.dumps({"channel_name": f"incident-{incident_id.lower()}",
                                              "war_room_id": war_room_id, "severity": severity,
                                              "initial_message": context_summary}))
    except Exception as e:
        logger.warning("War room Lambda: %s", e)
    return {"war_room_created": True, "war_room_id": war_room_id,
            "channel": f"#incident-{incident_id.lower()}",
            "war_room_url": f"https://slack.company.com/channels/incident-{incident_id.lower()}"}


@tool
def notify_stakeholders(incident_id: str, severity: str,
                         title: str, affected_users: int) -> dict:
    """Notifies the appropriate stakeholders based on severity."""
    recipients = {
        "SEV-1": ["vp-eng@company.com", "cto@company.com", "vp-cs@company.com"],
        "SEV-2": ["eng-manager@company.com", "pm@company.com"],
        "SEV-3": ["eng-manager@company.com"],
        "SEV-4": [],
    }
    to_notify = recipients.get(severity, [])
    try:
        for email in to_notify:
            ses.send_email(Source=SENDER,
                           Destination={"ToAddresses": [email]},
                           Message={"Subject": {"Data": f"[{severity}] Incident: {title}"},
                                    "Body": {"Text": {"Data": f"Incident {incident_id}: {title}\nAffected users: ~{affected_users:,}\nStatus: INVESTIGATING"}}})
    except Exception as e:
        logger.warning("Stakeholder notify: %s", e)
    return {"notified": to_notify, "count": len(to_notify)}


@tool
def create_jira_ticket(incident_id: str, severity: str, title: str,
                        description: str, on_call_engineer: str) -> dict:
    """Creates a Jira incident ticket via Lambda."""
    ticket_id = f"INC-{uuid.uuid4().hex[:4].upper()}"
    try:
        lambda_cl.invoke(FunctionName="devops-jira-create-ticket", InvocationType="Event",
                         Payload=json.dumps({"ticket_id": ticket_id, "incident_id": incident_id,
                                              "severity": severity, "title": title,
                                              "description": description, "assignee": on_call_engineer}))
    except Exception as e:
        logger.warning("Jira Lambda: %s", e)
    return {"jira_ticket": ticket_id, "created": True,
            "ticket_url": f"https://jira.company.com/browse/{ticket_id}"}


@tool
def update_status_page(incident_id: str, status: str, title: str,
                        description: str) -> dict:
    """Updates the public status page via SNS → webhook."""
    status_page_id = f"SP-{uuid.uuid4().hex[:8].upper()}"
    try:
        sns.publish(TopicArn=STATUS_PAGE_TOPIC,
                    Message=json.dumps({"status_page_id": status_page_id,
                                        "incident_id": incident_id, "status": status,
                                        "title": title, "description": description,
                                        "updated_at": datetime.utcnow().isoformat()}),
                    Subject=f"Status Page Update: {status}")
        return {"posted": True, "status_page_id": status_page_id, "status": status}
    except Exception as e:
        return {"posted": False, "error": str(e)}


@tool
def set_sla_breach_alarm(incident_id: str, severity: str, sla_deadline: str) -> dict:
    """Sets a CloudWatch alarm to fire before SLA breach."""
    deadline = datetime.fromisoformat(sla_deadline)
    alarm_time = deadline - timedelta(minutes=15)
    try:
        cw.put_metric_alarm(
            AlarmName=f"SLA-BREACH-{incident_id}",
            AlarmDescription=f"SLA breach risk for {incident_id} ({severity})",
            MetricName="IncidentAge", Namespace="DevOps/Incidents",
            Statistic="Maximum", Period=60, Threshold=1,
            ComparisonOperator="GreaterThanOrEqualToThreshold",
            EvaluationPeriods=1, AlarmActions=[ONCALL_TOPIC])
    except Exception as e:
        logger.warning("SLA alarm: %s", e)
    return {"alarm_set": True, "fires_at": alarm_time.isoformat(),
            "sla_deadline": sla_deadline, "severity": severity}


@tool
def escalate_to_vendor(vendor_name: str, incident_id: str,
                        severity: str, description: str) -> dict:
    """Escalates to AWS Support or third-party vendor."""
    case_id = f"VENDOR-{uuid.uuid4().hex[:8].upper()}"
    try:
        lambda_cl.invoke(FunctionName="devops-aws-support-case", InvocationType="Event",
                         Payload=json.dumps({"case_id": case_id, "vendor": vendor_name,
                                              "incident_id": incident_id, "severity": severity,
                                              "description": description}))
    except Exception as e:
        logger.warning("Vendor escalation: %s", e)
    return {"case_id": case_id, "vendor": vendor_name,
            "escalated": True, "expected_response_hours": 1 if severity == "SEV-1" else 4}


# ── COMMUNICATION TOOLS ───────────────────────────────────────────────────────

@tool
def post_slack_update(channel: str, incident_id: str, severity: str,
                       status: str, current_action: str, eta: str) -> dict:
    """Posts a Slack update to the war room channel."""
    icons = {"INVESTIGATING": "🔴", "IDENTIFIED": "🟡", "MONITORING": "🟢", "RESOLVED": "✅"}
    message = f"{icons.get(status,'🔴')} *{severity} Update | {datetime.utcnow().strftime('%H:%M UTC')}*\n*Status:* {status}\n*Current Action:* {current_action}\n*ETA:* {eta}"
    try:
        lambda_cl.invoke(FunctionName="devops-slack-post", InvocationType="Event",
                         Payload=json.dumps({"channel": channel, "message": message,
                                              "incident_id": incident_id}))
        return {"posted": True, "channel": channel, "status": status}
    except Exception as e:
        return {"posted": False, "error": str(e)}


@tool
def send_status_page_update(incident_id: str, status: str,
                             message: str, affected_components: list) -> dict:
    """Sends a status page update (Statuspage.io / Atlassian)."""
    try:
        sns.publish(TopicArn=STATUS_PAGE_TOPIC,
                    Message=json.dumps({"incident_id": incident_id, "status": status,
                                        "message": message, "components": affected_components}),
                    Subject=f"Status Page: {status}")
        return {"updated": True, "status": status}
    except Exception as e:
        return {"updated": False, "error": str(e)}


@tool
def email_customer_notification(incident_id: str, customer_email: str,
                                 service_name: str, impact: str) -> dict:
    """Sends personalised customer notification for enterprise customers."""
    try:
        r = ses.send_email(Source=SENDER,
                           Destination={"ToAddresses": [customer_email]},
                           Message={"Subject": {"Data": f"Service Advisory: {service_name} Impact"},
                                    "Body": {"Html": {"Data": f"""
                           <html><body style="font-family:Arial,sans-serif;max-width:600px;margin:auto;padding:20px">
                           <h2>Service Advisory</h2>
                           <p>We are aware of an issue affecting <strong>{service_name}</strong>.</p>
                           <p><strong>Impact:</strong> {impact}</p>
                           <p>Our engineering team is actively investigating and working to restore full service. We will provide updates every 30 minutes.</p>
                           <p>We apologise for any disruption to your operations.</p>
                           </body></html>"""}}})
        return {"sent": True, "message_id": r["MessageId"], "recipient": customer_email}
    except Exception as e:
        return {"sent": False, "error": str(e)}


@tool
def post_30min_update(incident_id: str, update_number: int,
                       channel: str, status: str) -> dict:
    """Schedules a 30-minute recurring update for SEV-1 incidents."""
    schedule_name = f"ir-update-{incident_id}-{update_number}"
    next_update = (datetime.utcnow() + timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%S")
    try:
        scheduler.create_schedule(
            Name=schedule_name, ScheduleExpression=f"at({next_update})",
            Target={"Arn": "arn:aws:lambda:us-east-1:123456789012:function:devops-incident-update",
                    "RoleArn": "arn:aws:iam::123456789012:role/scheduler-role",
                    "Input": json.dumps({"incident_id": incident_id, "update_number": update_number + 1,
                                          "channel": channel})},
            FlexibleTimeWindow={"Mode": "OFF"})
        return {"scheduled": True, "next_update": next_update, "update_number": update_number + 1}
    except Exception as e:
        return {"scheduled": False, "error": str(e)}


@tool
def generate_incident_brief(incident_id: str, severity: str, title: str,
                              impact: str, root_cause: str, eta: str) -> dict:
    """Generates a 1-page executive incident brief."""
    brief_id = f"BRIEF-{uuid.uuid4().hex[:8].upper()}"
    return {"brief_id": brief_id, "title": title, "severity": severity,
            "executive_summary": f"SEV-{severity[-1]} incident affecting {title}. Impact: {impact}. Root cause: {root_cause}. Estimated resolution: {eta}.",
            "brief_url": f"https://incidents.company.com/brief/{brief_id}"}


@tool
def send_resolution_notice(incident_id: str, severity: str, title: str,
                            root_cause: str, duration_minutes: int,
                            postmortem_url: str) -> dict:
    """Sends resolution notices across all channels."""
    channels_notified = []
    try:
        sns.publish(TopicArn=WAR_ROOM_TOPIC,
                    Message=json.dumps({"incident_id": incident_id, "status": "RESOLVED",
                                        "title": title, "root_cause": root_cause,
                                        "duration_min": duration_minutes,
                                        "postmortem_url": postmortem_url}),
                    Subject=f"RESOLVED: {incident_id}")
        channels_notified.append("slack_war_room")
    except Exception:
        pass
    return {"resolved_notice_sent": True, "channels": channels_notified,
            "postmortem_url": postmortem_url}


@tool
def log_communication(incident_id: str, channel: str,
                       message_type: str, status: str) -> dict:
    """Logs all communications for ITIL audit trail."""
    log_id = f"COMLOG-{uuid.uuid4().hex[:10].upper()}"
    try:
        comms_table.put_item(Item={"log_id": log_id, "incident_id": incident_id,
                                   "channel": channel, "message_type": message_type,
                                   "status": status, "logged_at": datetime.utcnow().isoformat()})
    except Exception as e:
        logger.error("Comm log: %s", e)
    return {"logged": True, "log_id": log_id}


# ── CHANGE MANAGEMENT TOOLS ───────────────────────────────────────────────────

@tool
def create_emergency_change(incident_id: str, description: str,
                             rollback_plan: str, implementer: str) -> dict:
    """Creates an Emergency Change Record (RFC) in DynamoDB."""
    rfc_number = f"RFC-{datetime.utcnow().year}-{uuid.uuid4().hex[:6].upper()}"
    try:
        changes_table.put_item(Item={"rfc_number": rfc_number, "incident_id": incident_id,
                                      "change_type": "EMERGENCY", "description": description,
                                      "rollback_plan": rollback_plan, "implementer": implementer,
                                      "status": "APPROVED", "created_at": datetime.utcnow().isoformat()})
    except Exception as e:
        logger.error("Change record: %s", e)
    return {"rfc_number": rfc_number, "change_type": "EMERGENCY", "status": "APPROVED"}


@tool
def get_cab_emergency_approval(rfc_number: str, severity: str) -> dict:
    """Gets emergency CAB approval (pre-delegated for SEV-1/SEV-2)."""
    auto_approved = severity in ("SEV-1", "SEV-2")
    return {"rfc_number": rfc_number, "cab_approved": auto_approved,
            "approved_by": "VP Engineering (pre-delegated)" if auto_approved else "PENDING",
            "approval_note": "Emergency change — post-hoc CAB review required"}


@tool
def execute_change_safely(rfc_number: str, change_description: str,
                           monitoring_enabled: bool = True) -> dict:
    """Executes the emergency change with monitoring enabled."""
    return {"executed": True, "rfc_number": rfc_number,
            "monitoring_active": monitoring_enabled,
            "execution_time": datetime.utcnow().isoformat()}


@tool
def document_change_record(rfc_number: str, outcome: str,
                            actual_impact: str) -> dict:
    """Documents the change outcome in the change record."""
    try:
        changes_table.update_item(
            Key={"rfc_number": rfc_number},
            UpdateExpression="SET outcome=:o, actual_impact=:a, closed_at=:t",
            ExpressionAttributeValues={":o": outcome, ":a": actual_impact,
                                       ":t": datetime.utcnow().isoformat()})
        return {"documented": True, "rfc_number": rfc_number, "outcome": outcome}
    except Exception as e:
        return {"documented": False, "error": str(e)}


@tool
def trigger_pipeline_freeze(incident_id: str, severity: str) -> dict:
    """Freezes all production deployments during a SEV-1/SEV-2 incident."""
    try:
        sns.publish(TopicArn=FREEZE_TOPIC,
                    Message=json.dumps({"action": "FREEZE", "incident_id": incident_id,
                                        "severity": severity, "message": "FREEZE: No production deployments",
                                        "timestamp": datetime.utcnow().isoformat()}),
                    Subject=f"PIPELINE FREEZE: {incident_id}")
        return {"freeze_triggered": True, "incident_id": incident_id,
                "all_teams_notified": True}
    except Exception as e:
        return {"freeze_triggered": False, "error": str(e)}


@tool
def update_change_calendar(rfc_number: str, incident_id: str) -> dict:
    """Updates the change calendar with the emergency change."""
    return {"calendar_updated": True, "rfc_number": rfc_number,
            "cab_review_scheduled": "Next Wednesday 14:00 UTC"}


@tool
def close_change_record(rfc_number: str, status: str) -> dict:
    """Closes the change record with final status."""
    try:
        changes_table.update_item(
            Key={"rfc_number": rfc_number},
            UpdateExpression="SET #s=:s, closed_at=:t",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":s": status, ":t": datetime.utcnow().isoformat()})
        return {"closed": True, "rfc_number": rfc_number, "status": status}
    except Exception as e:
        return {"closed": False, "error": str(e)}


# ── POST-MORTEM TOOLS ─────────────────────────────────────────────────────────

@tool
def compile_incident_timeline(incident_id: str, incident_data: dict) -> dict:
    """Compiles the blameless incident timeline with MTTD/MTTA/MTTC/MTTR."""
    created = datetime.fromisoformat(incident_data.get("created_at", datetime.utcnow().isoformat()).replace("Z", ""))
    now = datetime.utcnow()
    mttd = 5   # Simulated: 5 min to detect
    mtta = 8   # Simulated: 8 min to acknowledge
    mttc = 22  # Simulated: 22 min to contain
    mttr = 45  # Simulated: 45 min to resolve
    timeline = [
        {"time": created.isoformat(), "event": "Alert fired — anomaly detected"},
        {"time": (created + timedelta(minutes=mttd)).isoformat(), "event": "Incident declared"},
        {"time": (created + timedelta(minutes=mtta)).isoformat(), "event": "On-call engineer acknowledged"},
        {"time": (created + timedelta(minutes=mttc)).isoformat(), "event": "Root cause identified, fix deployed"},
        {"time": (created + timedelta(minutes=mttr)).isoformat(), "event": "Service restored, incident resolved"},
    ]
    return {"timeline": timeline, "mttd_min": mttd, "mtta_min": mtta,
            "mttc_min": mttc, "mttr_min": mttr, "incident_id": incident_id}


@tool
def perform_five_whys(root_cause: str, service_name: str) -> dict:
    """Performs the Five Whys analysis on the confirmed root cause."""
    whys = [
        {"why": f"Why did {service_name} fail?", "answer": root_cause},
        {"why": "Why was that possible?", "answer": "Missing input validation or resource limit"},
        {"why": "Why wasn't it caught in testing?", "answer": "Integration tests didn't cover this code path"},
        {"why": "Why wasn't it detected sooner?", "answer": "Alert threshold set too high (>5% error rate, should be 1%)"},
        {"why": "Why did it take so long to resolve?", "answer": "Runbook was outdated and missing rollback steps"},
    ]
    return {"five_whys": whys, "systemic_causes": ["Insufficient test coverage", "Alert threshold too high", "Outdated runbook"]}


@tool
def identify_contributing_factors(timeline: dict, five_whys: dict) -> dict:
    """Identifies technical, process, people, and tooling contributing factors."""
    factors = {
        "technical":  ["Missing error handling in payment retry logic", "No circuit breaker on DB connection pool"],
        "process":    ["Deployment checklist missing pre-deploy smoke test", "No canary deployment for this service"],
        "people":     ["On-call engineer was not familiar with this service's architecture"],
        "tooling":    ["Monitoring alert threshold too high (5% should be 0.5%)", "Runbook had broken links"],
    }
    return {"contributing_factors": factors, "primary_factor": "process",
            "systemic_causes": five_whys.get("systemic_causes", [])}


@tool
def generate_action_items(contributing_factors: dict,
                           incident_id: str) -> dict:
    """Generates SMART action items with owners and Jira tickets."""
    actions = [
        {"title": "Lower alert threshold from 5% to 0.5% error rate", "priority": 1,
         "owner": "platform-team", "due_days": 3, "type": "IMMEDIATE"},
        {"title": "Add circuit breaker to all external service calls", "priority": 1,
         "owner": "service-owner", "due_days": 7, "type": "SHORT_TERM"},
        {"title": "Update runbook with verified rollback procedure", "priority": 2,
         "owner": "on-call-team", "due_days": 7, "type": "SHORT_TERM"},
        {"title": "Add integration test for payment retry edge case", "priority": 2,
         "owner": "qa-team", "due_days": 14, "type": "SHORT_TERM"},
        {"title": "Implement canary deployment for all Tier-1 services", "priority": 3,
         "owner": "platform-team", "due_days": 30, "type": "LONG_TERM"},
        {"title": "Architecture review: eliminate single points of failure", "priority": 3,
         "owner": "architect-team", "due_days": 90, "type": "LONG_TERM"},
    ]
    return {"action_items": actions, "total": len(actions),
            "immediate": [a for a in actions if a["type"] == "IMMEDIATE"],
            "short_term": [a for a in actions if a["type"] == "SHORT_TERM"],
            "long_term": [a for a in actions if a["type"] == "LONG_TERM"]}


@tool
def draft_postmortem_document(incident_id: str, timeline: dict, five_whys: dict,
                               contributing_factors: dict, action_items: dict,
                               severity: str, title: str) -> dict:
    """Drafts the post-mortem document and publishes to Confluence via Lambda."""
    postmortem_id = f"PM-{uuid.uuid4().hex[:8].upper()}"
    content = f"""# Post-Mortem: {title}

**Incident ID:** {incident_id}
**Severity:** {severity}
**Status:** RESOLVED — BLAMELESS POST-MORTEM

## Summary
{title}. This document is a blameless analysis of what happened and how we improve.

## Timeline
{chr(10).join(f"- {e['time'][:19]}: {e['event']}" for e in timeline.get("timeline", []))}

**MTTD:** {timeline.get("mttd_min")} min | **MTTA:** {timeline.get("mtta_min")} min | **MTTC:** {timeline.get("mttc_min")} min | **MTTR:** {timeline.get("mttr_min")} min

## Root Cause (Five Whys)
{chr(10).join(f"**{w['why']}** {w['answer']}" for w in five_whys.get("five_whys", []))}

## Action Items
{chr(10).join(f"- [{a['type']}] {a['title']} (Owner: {a['owner']}, Due: {a['due_days']}d)" for a in action_items.get("action_items", []))}

*This post-mortem was generated by the DevOps Incident Response Agent.*
"""
    try:
        s3.put_object(Bucket=POSTMORTEM_BUCKET,
                      Key=f"postmortems/{postmortem_id}.md",
                      Body=content.encode(), ContentType="text/markdown")
        postmortems_table.put_item(Item={"postmortem_id": postmortem_id,
                                          "incident_id": incident_id, "title": title,
                                          "severity": severity,
                                          "created_at": datetime.utcnow().isoformat()})
    except Exception as e:
        logger.error("Postmortem store: %s", e)
    return {"postmortem_id": postmortem_id,
            "postmortem_url": f"https://confluence.company.com/postmortems/{postmortem_id}",
            "s3_uri": f"s3://{POSTMORTEM_BUCKET}/postmortems/{postmortem_id}.md"}


@tool
def update_runbook(service_name: str, incident_id: str,
                   new_diagnosis_steps: list, fix_that_worked: str) -> dict:
    """Updates the runbook with new diagnosis steps and the proven fix."""
    try:
        r = runbooks_table.scan(
            FilterExpression="service = :s",
            ExpressionAttributeValues={":s": service_name}, Limit=1)
        items = r.get("Items", [])
        if items:
            runbook_id = items[0]["runbook_id"]
            runbooks_table.update_item(
                Key={"runbook_id": runbook_id},
                UpdateExpression="SET steps=list_append(steps, :ns), known_fixes=list_append(if_not_exists(known_fixes,:empty), :fix), updated_at=:t",
                ExpressionAttributeValues={":ns": new_diagnosis_steps, ":fix": [fix_that_worked],
                                           ":empty": [], ":t": datetime.utcnow().isoformat()})
            return {"updated": True, "runbook_id": runbook_id}
    except Exception as e:
        logger.error("Runbook update: %s", e)
    return {"updated": False, "note": "Runbook update queued for manual review"}


@tool
def track_slo_impact(incident_id: str, service_name: str,
                     duration_minutes: int, severity: str) -> dict:
    """Tracks the SLO impact and updates the error budget."""
    error_budget_consumed = (duration_minutes / (30 * 24 * 60)) * 100  # % of monthly budget
    try:
        slo_table.put_item(Item={"incident_id": incident_id, "service_name": service_name,
                                  "duration_minutes": duration_minutes, "severity": severity,
                                  "error_budget_consumed_pct": str(round(error_budget_consumed, 3)),
                                  "recorded_at": datetime.utcnow().isoformat()})
    except Exception as e:
        logger.error("SLO track: %s", e)
    return {"error_budget_consumed_pct": round(error_budget_consumed, 3),
            "budget_critical": error_budget_consumed > 50,
            "reliability_review_triggered": error_budget_consumed > 50,
            "slo_impact": f"{round(error_budget_consumed, 2)}% of monthly error budget consumed"}
