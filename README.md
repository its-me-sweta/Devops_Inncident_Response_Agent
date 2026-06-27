# DevOps Incident Response Agent

## Multi-Agent AI Pipeline | Strands Agents SDK + Amazon Bedrock Nova Pro

## Pipeline

```
Alert → Triage → Diagnosis → Auto-Remediation →
Escalation → Communication → Change Management → Post-Mortem
```

## Severity SLAs

| Severity | Response | War Room | Status Page | Pipeline Freeze |
| -------- | -------- | -------- | ----------- | --------------- |
| SEV-1    | 5 min    | ✅       | ✅          | ✅              |
| SEV-2    | 15 min   | ✅       | ✅          | ❌              |
| SEV-3    | 1 hour   | ❌       | ❌          | ❌              |
| SEV-4    | 4 hours  | ❌       | ❌          | ❌              |

## Quick Start

```bash
pip install -r requirements.txt
uvicorn main:app --reload
```
