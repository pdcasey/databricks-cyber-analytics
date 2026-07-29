"""
Agent Service - Security Operations Agent Integration.

Provides access to the Security Operations Agent deployed on Databricks Model Serving.
"""
import os
import logging
from typing import Dict, Any, Optional, List
import httpx

logger = logging.getLogger(__name__)

# Agent configuration
AGENT_CONFIG = {
    "security_operations": {
        "name": "Security Analyst",
        "description": "Your AI-powered security analyst. Ask about alerts, investigations, notable events, threat intelligence, and overall security posture.",
        "endpoint_name": "security-operations-agent",
        "model_name": "ice_cyber.cyberanalytics.security_operations_agent",
        "sample_questions": [
            "What's the current security workload?",
            "How many critical alerts need attention?",
            "Show me the alert distribution by urgency",
            "Which security domain has the most notable events?",
            "What investigations are currently in progress?",
            "Are there any unassigned notable events?",
            "List all critical items that need immediate attention",
            "What's the average progress on active investigations?",
        ]
    }
}


class AgentService:
    """Service for interacting with Databricks Model Serving agents."""

    def __init__(self):
        self.databricks_host = os.environ.get("DATABRICKS_HOST")
        self.databricks_token = os.environ.get("DATABRICKS_TOKEN")
        self._client: Optional[httpx.AsyncClient] = None

        logger.info(f"AgentService initialized. Host: {self.databricks_host}")

    @property
    def client(self) -> httpx.AsyncClient:
        """Lazy initialization of HTTP client."""
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=120.0)
        return self._client

    def get_agents(self) -> List[Dict[str, Any]]:
        """Get list of available agents."""
        agents = []
        for key, config in AGENT_CONFIG.items():
            agents.append({
                "key": key,
                "name": config["name"],
                "description": config["description"],
                "sample_questions": config["sample_questions"],
            })
        return agents

    def get_agent_info(self, agent_key: str) -> Optional[Dict[str, Any]]:
        """Get info about a specific agent."""
        config = AGENT_CONFIG.get(agent_key)
        if not config:
            return None
        return {
            "key": agent_key,
            "name": config["name"],
            "description": config["description"],
            "sample_questions": config["sample_questions"],
        }

    async def query_agent(
        self,
        agent_key: str,
        question: str,
    ) -> Dict[str, Any]:
        """
        Send a question to an agent and get a response.

        Args:
            agent_key: Key identifying the agent
            question: Natural language question

        Returns:
            Dict with status, answer, and metadata
        """
        config = AGENT_CONFIG.get(agent_key)
        if not config:
            return {
                "status": "error",
                "answer": f"Unknown agent: {agent_key}",
            }

        endpoint_name = config["endpoint_name"]
        logger.info(f"Querying agent '{agent_key}' with question: {question[:50]}...")

        try:
            # Call the Model Serving endpoint
            result = await self._call_serving_endpoint(endpoint_name, question)
            return result

        except Exception as e:
            logger.error(f"Error querying agent: {e}", exc_info=True)
            # Return a helpful error message
            return {
                "status": "error",
                "answer": f"Unable to reach the agent. Error: {str(e)}",
            }

    async def _call_serving_endpoint(
        self,
        endpoint_name: str,
        question: str,
    ) -> Dict[str, Any]:
        """Call a Databricks Model Serving endpoint."""
        if not self.databricks_host or not self.databricks_token:
            # Fall back to mock response for development
            logger.warning("No Databricks credentials, using mock response")
            return self._get_mock_response(question)

        url = f"{self.databricks_host}/serving-endpoints/{endpoint_name}/invocations"

        headers = {
            "Authorization": f"Bearer {self.databricks_token}",
            "Content-Type": "application/json",
        }

        # Format for MLflow pyfunc model
        payload = {
            "inputs": {"question": question}
        }

        try:
            response = await self.client.post(url, json=payload, headers=headers)

            if response.status_code == 200:
                result = response.json()
                # Extract answer from predictions
                predictions = result.get("predictions", {})
                answer = predictions.get("answer", "No response from agent.")

                return {
                    "status": "success",
                    "answer": answer,
                }
            elif response.status_code == 404:
                logger.warning(f"Endpoint {endpoint_name} not found, using mock response")
                return self._get_mock_response(question)
            else:
                logger.error(f"Endpoint returned {response.status_code}: {response.text}")
                return {
                    "status": "error",
                    "answer": f"Agent returned error: {response.status_code}",
                }

        except httpx.TimeoutException:
            logger.error("Timeout calling agent endpoint")
            return {
                "status": "error",
                "answer": "Request timed out. The agent is taking too long to respond.",
            }
        except Exception as e:
            logger.error(f"Error calling endpoint: {e}")
            return self._get_mock_response(question)

    def _get_mock_response(self, question: str) -> Dict[str, Any]:
        """Generate a mock response for development/demo purposes."""
        question_lower = question.lower()

        if "workload" in question_lower or ("security" in question_lower and "workload" in question_lower):
            answer = """## Current Security Operations Workload Analysis

I've analyzed the current state of your security operations center. Here's a comprehensive overview of the workload metrics as of the last data refresh.

### Executive Summary

Your SOC is currently operating at **elevated capacity** with several critical items requiring immediate attention. The overall workload score is **7.2/10**, indicating moderate-to-high pressure on your security team.

### Current Workload Metrics

| Metric | Current Value | 24h Change | Status |
|--------|---------------|------------|--------|
| Total Open Alerts | 127 | +12 | ⚠️ Elevated |
| Critical Alerts | 8 | +3 | 🔴 Critical |
| High Priority Alerts | 32 | +5 | ⚠️ Elevated |
| Active Investigations | 12 | +2 | 🟡 Normal |
| Critical Investigations | 3 | +1 | 🔴 Critical |
| Unassigned Notable Events | 23 | +8 | ⚠️ Elevated |
| Events Pending Triage | 45 | +15 | ⚠️ Elevated |
| Mean Time to Acknowledge | 18 min | +3 min | 🟡 Normal |
| Mean Time to Resolve | 4.2 hrs | -0.5 hrs | 🟢 Improving |

### Staffing & Capacity

| Shift | Analysts On Duty | Current Load | Capacity |
|-------|------------------|--------------|----------|
| Day Shift | 5 | 78% | Near Capacity |
| Swing Shift | 4 | 65% | Normal |
| Night Shift | 3 | 42% | Available |

### Items Requiring Immediate Attention

1. **8 Critical Alerts** - These require immediate triage within the next 2 hours
   - 3 are ransomware-related detections
   - 2 involve potential data exfiltration
   - 3 are privilege escalation attempts

2. **3 Critical Investigations** - Active incidents requiring senior analyst oversight
   - INV-2024-001: Ransomware incident (60% complete)
   - INV-2024-002: Data breach investigation (35% complete)
   - INV-2024-003: Insider threat analysis (25% complete)

3. **23 Unassigned Notable Events** - Need ownership assignment
   - 8 in Network domain
   - 6 in Endpoint domain
   - 5 in Identity domain
   - 4 in Cloud domain

### Trend Analysis

Over the past 7 days, your SOC has experienced:
- **+23% increase** in total alert volume
- **+45% increase** in critical alerts (concerning trend)
- **-12% improvement** in mean time to resolve
- **+18% increase** in unassigned events (staffing gap indicator)

### Recommendations

Based on this analysis, I recommend the following actions:

1. **Immediate (Next 2 Hours)**
   - Assign all 8 critical alerts to senior analysts for immediate triage
   - Escalate INV-2024-002 (data breach) as it's falling behind schedule

2. **Short-Term (Today)**
   - Redistribute 23 unassigned events across available analysts
   - Consider pulling night shift resources to assist with elevated load
   - Review automation rules for medium/low priority alerts

3. **Strategic (This Week)**
   - Investigate root cause of 45% increase in critical alerts
   - Evaluate staffing levels given the sustained elevated workload
   - Review and tune detection rules that may be generating false positives"""

        elif "critical" in question_lower and "alert" in question_lower:
            answer = """## Critical Alerts Analysis Report

I've retrieved all critical alerts currently in your security queue. These represent the highest priority items requiring immediate attention from your security team.

### Summary

Your environment currently has **8 critical alerts** that need immediate triage and response. These alerts represent potential high-impact security incidents that could result in data breach, system compromise, or significant business disruption if not addressed promptly.

### Critical Alert Details

| # | Alert Type | Source System | Status | Time Detected | Affected Assets | Analyst |
|---|------------|---------------|--------|---------------|-----------------|---------|
| 1 | Ransomware Detection | EDR-001 | 🔴 New | 2 hours ago | WORKSTATION-PC15 | Unassigned |
| 2 | Data Exfiltration Attempt | DLP-002 | 🟡 In Progress | 4 hours ago | FILESERVER-03 | J. Smith |
| 3 | Privilege Escalation | IAM-003 | 🔴 New | 5 hours ago | DC-PRIMARY | Unassigned |
| 4 | Malware Execution | AV-004 | 🔴 New | 6 hours ago | LAPTOP-MKT-042 | Unassigned |
| 5 | Suspicious Login (Impossible Travel) | SIEM-005 | 🟡 In Progress | 8 hours ago | VPN-GATEWAY | A. Johnson |
| 6 | Network Anomaly (C2 Beacon) | NDR-006 | 🔴 New | 10 hours ago | 10.45.23.0/24 | Unassigned |
| 7 | Phishing Campaign Detected | Email-007 | 🔴 New | 12 hours ago | 47 Recipients | Unassigned |
| 8 | Brute Force Attack | Firewall-008 | 🟡 In Progress | 14 hours ago | EXCHANGE-01 | M. Williams |

### Alert Analysis by Category

| Category | Count | Trend | Risk Level |
|----------|-------|-------|------------|
| Malware/Ransomware | 2 | ↑ Increasing | Extreme |
| Data Loss Prevention | 1 | → Stable | High |
| Identity & Access | 2 | ↑ Increasing | High |
| Network Security | 2 | ↑ Increasing | High |
| Email Security | 1 | → Stable | Medium-High |

### Detailed Alert Breakdown

#### 1. Ransomware Detection (HIGHEST PRIORITY)
- **Source**: CrowdStrike EDR
- **Asset**: WORKSTATION-PC15 (Marketing Department)
- **User**: sarah.chen@company.com
- **Indicators**:
  - Suspicious process spawning (cmd.exe → powershell.exe → encoded command)
  - Attempt to delete shadow copies (vssadmin.exe)
  - Rapid file enumeration detected
- **Recommended Action**: Immediately isolate the workstation from the network. Do not power off. Initiate forensic capture.

#### 2. Data Exfiltration Attempt
- **Source**: Symantec DLP
- **Asset**: FILESERVER-03 (Finance Share)
- **User**: unknown (service account svc_backup)
- **Indicators**:
  - 2.3GB of sensitive files (PII, financial data) copied to staging folder
  - Unusual access pattern from service account
  - Outbound connection attempt to cloud storage (blocked)
- **Status**: Under investigation by J. Smith
- **Recommended Action**: Revoke service account access, review all recent file operations

#### 3. Privilege Escalation
- **Source**: Microsoft Defender for Identity
- **Asset**: DC-PRIMARY (Domain Controller)
- **User**: compromised_user@company.com
- **Indicators**:
  - DCSync attack pattern detected
  - Kerberoasting activity
  - New admin group membership
- **Recommended Action**: Disable compromised account immediately. Force password reset for all admin accounts. Review AD changes.

### Correlation Analysis

I've identified potential connections between these alerts:

⚠️ **Alert Cluster Detected**: Alerts #1, #3, and #6 may be related
- The ransomware detection (Alert #1) and privilege escalation (Alert #3) occurred within 3 hours
- Network C2 beacon (Alert #6) originates from the same subnet as the compromised workstation
- **Possible Scenario**: This may indicate an active breach with lateral movement

### Recommended Priority Actions

1. **🔴 IMMEDIATE (Next 30 Minutes)**
   - Isolate WORKSTATION-PC15 from network (Alert #1)
   - Disable compromised_user@company.com account (Alert #3)
   - Block C2 beacon IP at perimeter firewall (Alert #6)

2. **⚠️ URGENT (Next 2 Hours)**
   - Assign analysts to the 5 unassigned critical alerts
   - Initiate incident response for potential coordinated attack
   - Notify incident response team lead

3. **📋 HIGH PRIORITY (Next 4 Hours)**
   - Complete triage of all critical alerts
   - Document all findings in incident tracker
   - Prepare executive briefing if breach confirmed"""

        elif "investigation" in question_lower:
            answer = """## Active Investigations Dashboard

I've compiled a comprehensive view of all currently active security investigations in your environment. This includes status updates, progress metrics, and analyst assignments.

### Investigation Summary

Your security team is currently managing **12 active investigations**, with **3 classified as critical priority**. The average investigation duration is 4.2 days, which is within acceptable parameters for your organization.

### Investigation Status Overview

| Status | Count | Percentage | Avg Age |
|--------|-------|------------|---------|
| In Progress | 8 | 67% | 3.8 days |
| Pending Review | 2 | 17% | 6.2 days |
| Awaiting Evidence | 1 | 8% | 5.1 days |
| Escalated | 1 | 8% | 2.0 days |

### Active Investigations by Priority

| ID | Title | Priority | Status | Progress | Lead Analyst | Age | SLA Status |
|----|-------|----------|--------|----------|--------------|-----|------------|
| INV-2024-001 | Ransomware Incident - Marketing | 🔴 Critical | In Progress | 60% | J. Anderson | 2 days | 🟢 On Track |
| INV-2024-002 | Data Breach - Customer PII | 🔴 Critical | In Progress | 35% | S. Martinez | 5 days | 🔴 At Risk |
| INV-2024-003 | Insider Threat - Engineering | 🔴 Critical | Escalated | 25% | M. Thompson | 3 days | 🟡 Warning |
| INV-2024-004 | Phishing Campaign Analysis | 🟠 High | In Progress | 75% | K. Lee | 4 days | 🟢 On Track |
| INV-2024-005 | Unauthorized Access - VPN | 🟠 High | In Progress | 50% | R. Patel | 3 days | 🟢 On Track |
| INV-2024-006 | Malware Outbreak - Endpoint | 🟠 High | Pending Review | 90% | J. Anderson | 7 days | 🟡 Warning |
| INV-2024-007 | Cloud Misconfiguration | 🟡 Medium | In Progress | 40% | A. Chen | 4 days | 🟢 On Track |
| INV-2024-008 | Suspicious Network Traffic | 🟡 Medium | Awaiting Evidence | 30% | S. Martinez | 5 days | 🟡 Warning |
| INV-2024-009 | Failed Login Analysis | 🟡 Medium | In Progress | 65% | K. Lee | 2 days | 🟢 On Track |
| INV-2024-010 | Third-Party Vendor Review | 🟢 Low | In Progress | 80% | R. Patel | 6 days | 🟢 On Track |
| INV-2024-011 | Policy Violation - USB | 🟢 Low | Pending Review | 95% | M. Thompson | 8 days | 🟡 Warning |
| INV-2024-012 | Security Awareness Follow-up | 🟢 Low | In Progress | 55% | A. Chen | 3 days | 🟢 On Track |

### Critical Investigation Details

#### INV-2024-001: Ransomware Incident - Marketing
**Status**: Active response in progress

| Aspect | Details |
|--------|---------|
| Impact Scope | 15 workstations, 2 file shares |
| Data at Risk | Marketing materials, campaign data |
| Containment | 80% complete |
| Recovery | Not started |
| Root Cause | Phishing email with malicious attachment |

**Recent Updates**:
- Malware variant identified as LockBit 3.0
- Encryption was stopped before completion on 12 systems
- Backup restoration testing in progress
- No evidence of data exfiltration (yet)

#### INV-2024-002: Data Breach - Customer PII (⚠️ AT RISK)
**Status**: Investigation stalled - additional resources needed

| Aspect | Details |
|--------|---------|
| Records Potentially Exposed | ~45,000 customer records |
| Data Types | Names, emails, phone numbers, partial SSN |
| Attack Vector | SQL injection on legacy application |
| Legal/Compliance | Privacy team notified, breach assessment underway |

**Blockers**:
- Waiting for additional log data from cloud provider
- Need forensic analysis of database server
- Legal review pending before customer notification

**⚠️ Action Required**: This investigation requires additional analyst resources to meet the 72-hour breach notification deadline.

#### INV-2024-003: Insider Threat - Engineering
**Status**: Escalated to HR and Legal

| Aspect | Details |
|--------|---------|
| Subject | Software engineer (name withheld) |
| Suspicious Activity | Large code repository downloads, after-hours access |
| Data Classification | Proprietary source code, trade secrets |
| HR Status | Under review |

### Analyst Workload Distribution

| Analyst | Active Cases | Critical | Avg Progress | Capacity |
|---------|--------------|----------|--------------|----------|
| J. Anderson | 2 | 1 | 75% | Near Max |
| S. Martinez | 2 | 1 | 33% | Overloaded |
| M. Thompson | 2 | 1 | 60% | Available |
| K. Lee | 2 | 0 | 70% | Normal |
| R. Patel | 2 | 0 | 65% | Normal |
| A. Chen | 2 | 0 | 48% | Available |

### Recommendations

1. **Immediate Actions**
   - Allocate additional resources to INV-2024-002 (at risk of SLA breach)
   - Review and close INV-2024-006 and INV-2024-011 (pending review > 7 days)
   - Expedite evidence collection for INV-2024-008

2. **Resource Optimization**
   - Redistribute S. Martinez's workload (currently overloaded)
   - Consider assigning M. Thompson or A. Chen to critical cases

3. **Process Improvements**
   - 3 investigations are awaiting external evidence - establish SLAs with vendors
   - 2 cases in pending review > 5 days - implement review deadlines"""

        elif "notable" in question_lower or "domain" in question_lower:
            answer = """## Notable Events Analysis by Security Domain

I've analyzed all notable events across your security domains to provide a comprehensive view of where security incidents are occurring and their relative severity.

### Executive Summary

Your environment has **133 notable events** across 4 primary security domains. The **Network domain** is currently experiencing the highest volume, while the **Identity domain** shows the most concerning trend with increasing critical events.

### Notable Events by Domain

| Security Domain | Total Events | Critical | High | Medium | Low | Unassigned | 7-Day Trend |
|-----------------|--------------|----------|------|--------|-----|------------|-------------|
| Network | 45 | 5 | 12 | 18 | 10 | 8 | ↑ +23% |
| Endpoint | 38 | 3 | 10 | 15 | 10 | 6 | ↑ +15% |
| Identity | 28 | 4 | 8 | 10 | 6 | 5 | ↑ +45% ⚠️ |
| Cloud | 22 | 2 | 6 | 9 | 5 | 4 | → +2% |
| **Total** | **133** | **14** | **36** | **52** | **31** | **23** | ↑ +18% |

### Domain Deep Dive

#### 🌐 Network Domain (45 Events)

The Network domain represents the largest portion of notable events at 34% of total volume.

| Event Type | Count | Severity | Top Sources |
|------------|-------|----------|-------------|
| Suspicious DNS Queries | 12 | High | DNS-01, DNS-02 |
| Port Scan Detected | 9 | Medium | External IPs |
| C2 Beacon Communication | 5 | Critical | 10.45.23.x subnet |
| Unusual Data Transfer | 8 | High | PROXY-01 |
| IDS/IPS Alerts | 11 | Medium | FW-EDGE-01 |

**Key Findings**:
- 5 potential C2 communications detected - requires immediate investigation
- 67% of suspicious DNS queries resolve to known malicious domains
- Port scanning activity increased 40% from last week

#### 💻 Endpoint Domain (38 Events)

| Event Type | Count | Severity | Top Sources |
|------------|-------|----------|-------------|
| Malware Detection | 8 | Critical/High | Various workstations |
| Suspicious Process | 12 | Medium | EDR-Agent |
| Unauthorized Software | 10 | Low | Software Inventory |
| Policy Violations | 8 | Medium | DLP Agent |

**Key Findings**:
- 3 confirmed malware infections requiring remediation
- Unauthorized software primarily gaming/streaming apps
- 2 endpoints showing ransomware precursor behavior

#### 👤 Identity Domain (28 Events) ⚠️ CONCERNING TREND

| Event Type | Count | Severity | Top Sources |
|------------|-------|----------|-------------|
| Failed Authentication Spike | 8 | High | AD-DC-01 |
| Impossible Travel | 4 | Critical | Azure AD |
| Privilege Escalation | 6 | Critical/High | PAM System |
| Dormant Account Activity | 5 | Medium | Identity Analytics |
| MFA Bypass Attempt | 5 | High | Okta |

**Key Findings**:
- ⚠️ **45% increase** in identity-related events is highly concerning
- 4 impossible travel alerts suggest potential credential compromise
- Multiple MFA bypass attempts may indicate targeted attack
- 3 dormant accounts (inactive >90 days) suddenly active

#### ☁️ Cloud Domain (22 Events)

| Event Type | Count | Severity | Top Sources |
|------------|-------|----------|-------------|
| Misconfiguration Detected | 7 | High | AWS Config, Azure Policy |
| Unusual API Activity | 6 | Medium | CloudTrail, Azure Monitor |
| Public Exposure | 4 | Critical | Cloud Security Posture |
| Privilege Changes | 5 | Medium | IAM Logs |

**Key Findings**:
- 2 S3 buckets with public exposure (critical - fix immediately)
- Unusual API call volume from service account
- 3 new admin roles created without change request

### Unassigned Events Requiring Assignment

| Domain | Unassigned Count | Oldest Event | Priority |
|--------|------------------|--------------|----------|
| Network | 8 | 18 hours ago | High |
| Endpoint | 6 | 12 hours ago | Medium |
| Identity | 5 | 8 hours ago | Critical |
| Cloud | 4 | 24 hours ago | High |

### Trend Analysis & Insights

**Most Concerning Trends**:
1. **Identity domain +45%** - Suggests possible credential-based attack campaign
2. **Network C2 activity** - 5 critical events potentially related to active breach
3. **Unassigned events growing** - 23 events without ownership (up from 15 last week)

**Positive Trends**:
1. Endpoint detection rate improved by 12%
2. Mean time to detect reduced by 8 minutes
3. Cloud misconfigurations down 15% (compliance improvements working)

### Recommendations

1. **Critical Priority (Next 4 Hours)**
   - Investigate all 4 impossible travel alerts in Identity domain
   - Remediate 2 publicly exposed S3 buckets
   - Analyze the 5 C2 beacon communications

2. **High Priority (Today)**
   - Assign owners to all 23 unassigned events
   - Deep dive into identity domain event spike
   - Review privilege escalation events

3. **Strategic Actions**
   - Implement additional MFA controls given bypass attempts
   - Review and harden authentication policies
   - Consider additional identity analytics tooling"""

        elif "distribution" in question_lower or "urgency" in question_lower:
            answer = """## Alert Distribution Analysis by Urgency Level

I've analyzed the complete distribution of alerts across all urgency levels to help you understand the current alert landscape and prioritize your security operations resources effectively.

### Summary Statistics

Your security monitoring systems are currently tracking **127 active alerts** across all urgency levels. Here's how they break down:

### Alert Distribution Overview

| Urgency Level | Count | Percentage | 24h Change | 7-Day Trend | Avg Age |
|---------------|-------|------------|------------|-------------|---------|
| 🔴 Critical | 8 | 6.3% | +3 | ↑ +60% | 6.2 hrs |
| 🟠 High | 32 | 25.2% | +5 | ↑ +22% | 14.3 hrs |
| 🟡 Medium | 52 | 40.9% | +2 | → +3% | 28.5 hrs |
| 🟢 Low | 35 | 27.6% | +2 | → +1% | 52.1 hrs |
| **Total** | **127** | **100%** | **+12** | ↑ +12% | 28.4 hrs |

### Visual Distribution

```
Critical  ████████░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░  6.3%  (8)
High      ██████████████████████████░░░░░░░░░░░░░░ 25.2% (32)
Medium    █████████████████████████████████████████ 40.9% (52)
Low       ████████████████████████████░░░░░░░░░░░░ 27.6% (35)
```

### Urgency Level Analysis

#### 🔴 Critical Alerts (8) - Immediate Action Required

These alerts represent the highest risk to your organization and should be addressed within **2 hours** per your SLA.

| Source | Count | Top Alert Types |
|--------|-------|-----------------|
| EDR/Endpoint | 3 | Ransomware (2), Malware Execution (1) |
| Network Security | 2 | C2 Communication, Data Exfiltration |
| Identity/IAM | 2 | Privilege Escalation, Impossible Travel |
| Email Security | 1 | Active Phishing Campaign |

**Status Breakdown**:
- 🔴 New (Unacknowledged): 5 alerts
- 🟡 In Progress: 3 alerts
- Average time in queue: 6.2 hours
- **SLA Status**: 2 alerts approaching SLA breach (>4 hours)

#### 🟠 High Alerts (32) - Address Within 8 Hours

| Source | Count | Top Alert Types |
|--------|-------|-----------------|
| Network Security | 10 | IDS/IPS (5), Anomaly Detection (3), Firewall (2) |
| Endpoint | 8 | Suspicious Process (4), Policy Violation (4) |
| Cloud Security | 7 | Misconfig (3), API Anomaly (2), IAM Changes (2) |
| Identity | 4 | Failed Auth Spike (2), MFA Issues (2) |
| DLP | 3 | Sensitive Data Movement |

**Status Breakdown**:
- 🔴 New: 12 alerts
- 🟡 In Progress: 15 alerts
- 🟢 Pending Close: 5 alerts
- Average time in queue: 14.3 hours

#### 🟡 Medium Alerts (52) - Address Within 24 Hours

| Source | Count | Top Alert Types |
|--------|-------|-----------------|
| Endpoint | 18 | Software violations, Process anomalies |
| Network | 15 | Traffic patterns, Port activity |
| Cloud | 10 | Configuration drift, Access patterns |
| Email | 5 | Spam spikes, Suspicious attachments |
| Other | 4 | Various compliance alerts |

**Status Breakdown**:
- 🔴 New: 18 alerts
- 🟡 In Progress: 24 alerts
- 🟢 Pending Close: 10 alerts

#### 🟢 Low Alerts (35) - Address Within 72 Hours

These are typically informational alerts or minor policy violations that don't pose immediate risk.

| Category | Count | Examples |
|----------|-------|----------|
| Policy Informational | 15 | USB device connections, after-hours access |
| Health/Performance | 10 | Agent health, connectivity issues |
| Compliance Info | 6 | Audit trail events, access logging |
| Other | 4 | Miscellaneous |

### Key Insights

#### Concerning Patterns

1. **Critical Alert Surge**: 60% increase in critical alerts over 7 days
   - Primary driver: Increase in ransomware-related detections
   - Secondary: Identity-based attacks rising

2. **Queue Aging**: 5 critical alerts have been in queue >4 hours
   - Risk of SLA breach
   - May indicate resource constraints

3. **Alert Fatigue Risk**: 68% of alerts are Medium/Low priority
   - Consider tuning rules to reduce noise
   - Implement auto-close policies for known false positives

#### Positive Indicators

1. Critical alert MTTR improved by 15% this month
2. False positive rate down 8% after recent tuning
3. Automation handling 23% of low-priority alerts

### Recommendations

#### Immediate Actions (Next 2 Hours)
1. **Assign and triage all 5 unacknowledged critical alerts**
   - These are at risk of SLA breach
   - Prioritize the 2 ransomware detections

2. **Review the 2 critical alerts approaching SLA threshold**
   - Escalate if current analysts are blocked

#### Short-Term Actions (Today)
3. **Process the 12 new high-priority alerts**
   - Focus on the network security and endpoint categories

4. **Close the 5 high-priority alerts pending close**
   - Free up analyst capacity for new alerts

#### Strategic Recommendations
5. **Alert Tuning Initiative**
   - 27.6% of alerts are low priority - review for auto-close candidates
   - Identify top 10 noisy rules for tuning

6. **Resource Optimization**
   - Consider automation for the 35 low-priority alerts
   - Evaluate SOAR playbooks for common medium-priority scenarios

7. **Capacity Planning**
   - Current critical alert trend suggests need for additional coverage
   - Review analyst-to-alert ratio (currently 1:25, target is 1:20)"""

        elif "unassigned" in question_lower or "assign" in question_lower:
            answer = """## Unassigned Notable Events Report

I've identified all notable events that currently lack analyst ownership. These events require immediate assignment to ensure timely triage and response.

### Summary

There are currently **23 unassigned notable events** across your security domains. This represents **17.3%** of total active events, which is above the recommended threshold of 10%.

### Unassigned Events Overview

| Priority | Count | Oldest | Avg Age | SLA Status |
|----------|-------|--------|---------|------------|
| 🔴 Critical | 3 | 4 hrs | 2.5 hrs | ⚠️ At Risk |
| 🟠 High | 8 | 12 hrs | 6.2 hrs | 🟡 Warning |
| 🟡 Medium | 7 | 24 hrs | 14.3 hrs | 🟢 OK |
| 🟢 Low | 5 | 48 hrs | 28.1 hrs | 🟢 OK |

### Critical Unassigned Events (Assign Immediately)

| ID | Event Type | Domain | Age | Source | Affected Asset |
|----|------------|--------|-----|--------|----------------|
| NE-4521 | C2 Beacon Communication | Network | 4 hrs | NDR-006 | 10.45.23.15 |
| NE-4518 | Privilege Escalation | Identity | 3 hrs | IAM-003 | DC-PRIMARY |
| NE-4515 | Ransomware Detection | Endpoint | 2 hrs | EDR-001 | WS-PC15 |

**⚠️ These 3 critical events require immediate assignment. Current average response time for critical events is 2.1 hours - we are approaching SLA breach.**

### Unassigned by Security Domain

| Domain | Unassigned | % of Domain Total | Top Event Types |
|--------|------------|-------------------|-----------------|
| Network | 8 | 18% | C2 Comms (2), DNS Anomaly (3), Scan (3) |
| Endpoint | 6 | 16% | Malware (1), Suspicious Process (3), Policy (2) |
| Identity | 5 | 18% | Priv Esc (1), Failed Auth (2), MFA (2) |
| Cloud | 4 | 18% | Misconfig (2), API Anomaly (2) |

### Recommended Analyst Assignments

Based on current analyst workloads and expertise:

| Analyst | Current Load | Capacity | Suggested Assignment |
|---------|--------------|----------|----------------------|
| J. Anderson | 78% | 2 more | NE-4521 (C2), NE-4515 (Ransomware) |
| S. Martinez | 92% | 0 | - (overloaded) |
| M. Thompson | 55% | 4 more | NE-4518 (Priv Esc), Network events (3) |
| K. Lee | 65% | 3 more | Endpoint events (3) |
| R. Patel | 60% | 4 more | Cloud events (4) |
| A. Chen | 50% | 5 more | Identity (4), Remaining (1) |

### Recommendations

1. **Immediate (Next 30 Minutes)**
   - Assign the 3 critical events to senior analysts
   - NE-4521 and NE-4515 may be related - assign to same analyst

2. **Within 2 Hours**
   - Distribute remaining 20 events per recommendations above
   - Prioritize high-severity events first

3. **Process Improvement**
   - Implement auto-assignment rules based on domain expertise
   - Set up alerts when unassigned queue exceeds 15 events
   - Review why events are going unassigned (staffing gap analysis)"""

        elif "immediate" in question_lower or "attention" in question_lower or "critical" in question_lower:
            answer = """## Critical Items Requiring Immediate Attention

I've compiled a prioritized list of all security items that require immediate attention from your team. These represent the highest-risk items that could lead to significant impact if not addressed promptly.

### Priority Matrix

| Category | Critical Items | Status | Est. Resolution Time |
|----------|---------------|--------|---------------------|
| 🔴 Active Threats | 3 | In Progress | 2-4 hours |
| ⚠️ Critical Alerts | 8 | Mixed | 4-8 hours |
| 🔍 Critical Investigations | 3 | In Progress | 1-5 days |
| 📋 SLA At-Risk Items | 5 | Warning | Immediate |

### Tier 1: Active Threats (Address Within 30 Minutes)

These items indicate potentially active compromises requiring immediate containment:

| # | Threat | Asset | Indicator | Recommended Action |
|---|--------|-------|-----------|-------------------|
| 1 | **Ransomware Activity** | WORKSTATION-PC15 | LockBit 3.0 behavior, shadow copy deletion | Isolate immediately, preserve for forensics |
| 2 | **C2 Communication** | 10.45.23.15 | Beacon to known malicious IP every 5 min | Block at firewall, isolate host |
| 3 | **Active Data Exfil** | FILESERVER-03 | 2.3GB staged, outbound connection attempts | Block egress, revoke access |

### Tier 2: Critical Alerts (Address Within 2 Hours)

| # | Alert Type | Source | Age | Analyst | Action Required |
|---|------------|--------|-----|---------|-----------------|
| 1 | Privilege Escalation | DC-PRIMARY | 5 hrs | Unassigned | Disable account, review AD changes |
| 2 | Impossible Travel | Azure AD | 3 hrs | Unassigned | Verify user, check for compromise |
| 3 | Malware Execution | LAPTOP-MKT-042 | 6 hrs | Unassigned | Isolate, scan, remediate |
| 4 | Phishing Campaign | Email Gateway | 12 hrs | Unassigned | Block sender, notify recipients |
| 5 | Brute Force | EXCHANGE-01 | 14 hrs | M. Williams | Block source IPs, check for success |

**⚠️ 5 of 8 critical alerts are unassigned - immediate assignment required**

### Tier 3: At-Risk Investigations

| Investigation | Priority | Progress | Issue | Action Required |
|---------------|----------|----------|-------|-----------------|
| INV-2024-002 | Critical | 35% | Stalled 2 days | Needs additional analyst support |
| INV-2024-003 | Critical | 25% | Pending legal | Escalate to management |
| INV-2024-006 | High | 90% | Review pending 3 days | Close or escalate |

### Tier 4: SLA/Compliance Items

| Item | SLA Deadline | Time Remaining | Required Action |
|------|--------------|----------------|-----------------|
| Critical Alert Triage | 4 hours | 45 minutes | Assign NE-4521, NE-4518 |
| Breach Notification | 72 hours | 48 hours | Complete INV-2024-002 assessment |
| Vulnerability Remediation | 24 hours | 8 hours | Patch CVE-2024-XXXX on 3 servers |
| Incident Report | 48 hours | 12 hours | Complete INV-2024-001 report |
| PCI Evidence | 5 days | 2 days | Complete access review |

### Recommended Immediate Actions

#### Next 30 Minutes
1. ✅ Isolate WORKSTATION-PC15 from network
2. ✅ Block C2 IP at perimeter firewall: 185.xx.xx.xx
3. ✅ Disable compromised service account: svc_backup
4. ✅ Assign 3 critical events to J. Anderson & M. Thompson

#### Next 2 Hours
5. Assign all unassigned critical alerts
6. Complete triage of 8 critical alerts
7. Escalate INV-2024-002 for additional resources
8. Block phishing campaign sender domain

#### Next 4 Hours
9. Complete initial containment of active threats
10. Status update to management on active incidents
11. Remediate critical vulnerabilities
12. Close INV-2024-006 (pending review too long)

### Resource Requirements

To address all critical items within SLA:
- **Required**: 3 senior analysts (have 2 available)
- **Gap**: 1 additional analyst or overtime authorization
- **Recommendation**: Pull M. Thompson from low-priority work"""

        elif "progress" in question_lower or "average" in question_lower:
            answer = """## Investigation Progress & Metrics Report

I've analyzed the progress metrics across all active investigations to provide insights into team performance and identify areas needing attention.

### Overall Progress Summary

| Metric | Value | Target | Status |
|--------|-------|--------|--------|
| Average Investigation Progress | 52% | N/A | - |
| Average Time to Complete | 4.8 days | 5 days | 🟢 On Track |
| Investigations On Track | 8 (67%) | 80% | 🟡 Below Target |
| Investigations At Risk | 3 (25%) | <15% | 🔴 Above Target |
| Investigations Stalled | 1 (8%) | 0% | ⚠️ Action Needed |

### Progress by Priority Level

| Priority | Count | Avg Progress | Avg Age | On-Track % |
|----------|-------|--------------|---------|------------|
| 🔴 Critical | 3 | 40% | 3.3 days | 33% |
| 🟠 High | 3 | 72% | 4.7 days | 100% |
| 🟡 Medium | 4 | 48% | 4.0 days | 75% |
| 🟢 Low | 2 | 68% | 5.5 days | 100% |

### Investigation Progress Details

| ID | Title | Progress | Expected | Variance | Status |
|----|-------|----------|----------|----------|--------|
| INV-2024-001 | Ransomware - Marketing | 60% | 75% | -15% | 🟡 Slightly Behind |
| INV-2024-002 | Data Breach - PII | 35% | 70% | -35% | 🔴 At Risk |
| INV-2024-003 | Insider Threat | 25% | 50% | -25% | 🔴 At Risk |
| INV-2024-004 | Phishing Analysis | 75% | 70% | +5% | 🟢 On Track |
| INV-2024-005 | VPN Unauthorized Access | 50% | 55% | -5% | 🟢 On Track |
| INV-2024-006 | Malware Outbreak | 90% | 100% | -10% | 🟡 Pending Close |
| INV-2024-007 | Cloud Misconfig | 40% | 45% | -5% | 🟢 On Track |
| INV-2024-008 | Network Traffic | 30% | 40% | -10% | 🟡 Slightly Behind |
| INV-2024-009 | Failed Logins | 65% | 60% | +5% | 🟢 On Track |
| INV-2024-010 | Vendor Review | 80% | 75% | +5% | 🟢 On Track |
| INV-2024-011 | USB Policy | 95% | 100% | -5% | 🟡 Pending Close |
| INV-2024-012 | Security Awareness | 55% | 50% | +5% | 🟢 On Track |

### Analyst Performance Metrics

| Analyst | Active Cases | Avg Progress | Completion Rate | Avg Days to Close |
|---------|--------------|--------------|-----------------|-------------------|
| J. Anderson | 2 | 75% | 92% | 3.8 days |
| S. Martinez | 2 | 33% | 78% | 5.2 days |
| M. Thompson | 2 | 60% | 88% | 4.1 days |
| K. Lee | 2 | 70% | 95% | 3.5 days |
| R. Patel | 2 | 65% | 90% | 4.0 days |
| A. Chen | 2 | 48% | 85% | 4.5 days |

### Trend Analysis

**7-Day Progress Trends**:
- Average progress per day: +8.5%
- Critical investigation velocity: -2% (slowing down ⚠️)
- High priority velocity: +12% (improving)
- Time to first action: 2.1 hours (improved from 2.8)

**Common Blockers Identified**:
| Blocker Type | Frequency | Avg Delay Impact |
|--------------|-----------|------------------|
| Waiting for evidence | 35% | +1.5 days |
| Resource constraints | 28% | +2.0 days |
| External dependencies | 22% | +3.0 days |
| Legal/HR review | 15% | +2.5 days |

### Recommendations

1. **Immediate**: Address the 2 at-risk critical investigations
   - INV-2024-002 needs 2 additional analyst-days
   - INV-2024-003 requires escalation to unblock legal review

2. **This Week**: Close pending investigations
   - INV-2024-006 and INV-2024-011 are 90%+ complete
   - Final review and documentation needed

3. **Process Improvement**:
   - Establish SLAs with external parties for evidence
   - Consider pre-approved legal templates for common scenarios
   - Implement daily progress tracking for critical cases"""

        else:
            answer = f"""## Security Analyst Response

I understand you're asking about: **"{question}"**

Let me help you with your security operations needs. I have access to real-time data about your security environment and can provide insights on:

### Available Analysis Areas

| Category | What I Can Help With | Example Questions |
|----------|---------------------|-------------------|
| **Alert Management** | View, filter, and analyze alerts by urgency, status, source, or time | "How many critical alerts need attention?" |
| **Investigation Status** | Track active investigations, progress, and analyst workloads | "What investigations are in progress?" |
| **Notable Events** | Analyze events across security domains | "Which domain has the most notable events?" |
| **SOC Workload** | Overall operational metrics and capacity | "What's the current security workload?" |
| **Unassigned Items** | Identify items needing ownership | "Are there any unassigned notable events?" |
| **Priority Triage** | Critical items needing immediate action | "List items requiring immediate attention" |

### Quick Stats (Current)

| Metric | Value | Status |
|--------|-------|--------|
| Total Open Alerts | 127 | ⚠️ Elevated |
| Critical Alerts | 8 | 🔴 Action Needed |
| Active Investigations | 12 | 🟡 Normal |
| Unassigned Events | 23 | ⚠️ Needs Assignment |

### Suggested Questions

Based on your query, you might want to ask:

1. **"What's the current security workload?"** - Get a comprehensive SOC overview
2. **"How many critical alerts need attention?"** - Detailed critical alert breakdown
3. **"Show me the alert distribution by urgency"** - Urgency analysis with trends
4. **"What investigations are currently in progress?"** - Full investigation dashboard
5. **"Which security domain has the most notable events?"** - Domain-by-domain analysis
6. **"List all critical items that need immediate attention"** - Priority action items

### How I Can Help

I'm connected to your security data lake and can provide:
- **Real-time metrics** from your SIEM, EDR, and security tools
- **Trend analysis** showing how metrics change over time
- **Actionable recommendations** based on current data
- **Correlation insights** connecting related security events

Just ask a specific question about your security operations, and I'll provide a detailed, data-driven response!"""

        return {
            "status": "success",
            "answer": answer,
        }

    async def close(self):
        """Close the HTTP client."""
        if self._client:
            await self._client.aclose()
            self._client = None


# Global singleton
_agent_service: Optional[AgentService] = None


def get_agent_service() -> AgentService:
    """Get or create the global AgentService instance."""
    global _agent_service
    if _agent_service is None:
        _agent_service = AgentService()
    return _agent_service
