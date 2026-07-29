"""
Incident Responder Brick

Specialized agent for Incident Response:
- Investigation management
- Containment recommendations
- Remediation guidance
- Timeline reconstruction
"""

import logging
from datetime import datetime
from typing import Any, Dict, List

from .base import (
    AgentBrick, BrickContext, BrickResult, BrickType, IntentType, Task, Tool
)
from ..tools import (
    query_alerts, query_notable_events, query_investigations,
    query_iocs, query_threat_actors, genie_query
)

logger = logging.getLogger(__name__)


# Incident response playbooks
IR_PLAYBOOKS = {
    "malware": {
        "name": "Malware Incident",
        "containment": [
            "Isolate affected endpoint from network",
            "Disable affected user accounts",
            "Block C2 communication at firewall",
            "Preserve memory image if possible"
        ],
        "eradication": [
            "Run full AV scan on affected systems",
            "Remove identified malware artifacts",
            "Reset compromised credentials",
            "Patch exploited vulnerabilities"
        ],
        "recovery": [
            "Restore systems from clean backups",
            "Re-enable network connectivity gradually",
            "Monitor for reinfection indicators",
            "Update detection rules"
        ]
    },
    "phishing": {
        "name": "Phishing Incident",
        "containment": [
            "Block sender and similar domains",
            "Remove malicious emails from all mailboxes",
            "Reset credentials for affected users",
            "Block URLs/IPs in email security"
        ],
        "eradication": [
            "Scan affected endpoints for payloads",
            "Revoke OAuth tokens if applicable",
            "Update email filtering rules",
            "Block similar campaigns proactively"
        ],
        "recovery": [
            "Restore email flow monitoring",
            "Conduct user security awareness",
            "Update phishing indicators in tools",
            "Document attack patterns"
        ]
    },
    "ransomware": {
        "name": "Ransomware Incident",
        "containment": [
            "IMMEDIATELY isolate infected systems",
            "Disable network shares and SMB",
            "Block lateral movement at network level",
            "Preserve encrypted file samples"
        ],
        "eradication": [
            "Identify ransomware variant",
            "Check for decryption tools",
            "Remove persistence mechanisms",
            "Identify initial access vector"
        ],
        "recovery": [
            "Restore from offline backups",
            "Rebuild compromised systems",
            "Implement additional segmentation",
            "Enhance backup verification"
        ]
    },
    "data_breach": {
        "name": "Data Breach Incident",
        "containment": [
            "Identify scope of data exposure",
            "Disable compromised access paths",
            "Preserve logs and evidence",
            "Engage legal and compliance teams"
        ],
        "eradication": [
            "Close data exfiltration channels",
            "Revoke compromised credentials",
            "Patch vulnerabilities exploited",
            "Update access controls"
        ],
        "recovery": [
            "Notify affected parties as required",
            "Implement additional monitoring",
            "Conduct forensic analysis",
            "Update data protection controls"
        ]
    },
    "unauthorized_access": {
        "name": "Unauthorized Access Incident",
        "containment": [
            "Disable compromised accounts",
            "Terminate active sessions",
            "Block source IPs",
            "Enable enhanced logging"
        ],
        "eradication": [
            "Reset all potentially compromised credentials",
            "Review access control changes",
            "Remove unauthorized persistence",
            "Audit privileged access"
        ],
        "recovery": [
            "Re-enable accounts with new credentials",
            "Implement MFA if not present",
            "Review and update access policies",
            "Enhance monitoring for similar attempts"
        ]
    }
}


class IncidentResponderBrick(AgentBrick):
    """
    Incident Responder Agent Brick

    Handles incident response tasks including:
    - Investigation scoping and management
    - Containment recommendations
    - Remediation guidance
    - Timeline reconstruction
    - Post-incident reporting
    """

    brick_type = BrickType.INCIDENT_RESPONDER
    name = "Incident Responder"
    description = "Incident response specialist for investigation, containment, remediation, and post-incident analysis"
    serving_endpoint = "incident-responder-agent"

    def _setup_tools(self) -> None:
        """Initialize Incident Responder tools"""

        self.add_tool(Tool(
            name="query_alerts",
            description="Query security alerts related to incidents",
            function=query_alerts,
            parameters={
                "urgency": {"type": "string"},
                "status": {"type": "string"},
                "source": {"type": "string"},
                "limit": {"type": "integer", "default": 20}
            }
        ))

        self.add_tool(Tool(
            name="query_notable_events",
            description="Query notable events for incident timeline",
            function=query_notable_events,
            parameters={
                "urgency": {"type": "string"},
                "status": {"type": "string"},
                "security_domain": {"type": "string"},
                "limit": {"type": "integer", "default": 20}
            }
        ))

        self.add_tool(Tool(
            name="query_investigations",
            description="Query ongoing investigations",
            function=query_investigations,
            parameters={
                "status": {"type": "string"},
                "priority": {"type": "string"},
                "lead": {"type": "string"},
                "limit": {"type": "integer", "default": 10}
            }
        ))

        self.add_tool(Tool(
            name="query_iocs",
            description="Query IOCs for incident indicators",
            function=query_iocs,
            parameters={
                "ioc_type": {"type": "string"},
                "threat_level": {"type": "string"},
                "value": {"type": "string"},
                "limit": {"type": "integer", "default": 20}
            }
        ))

        self.add_tool(Tool(
            name="query_threat_actors",
            description="Query threat actors for attribution",
            function=query_threat_actors,
            parameters={
                "origin": {"type": "string"},
                "motivation": {"type": "string"},
                "name": {"type": "string"},
                "limit": {"type": "integer", "default": 10}
            }
        ))

        self.add_tool(Tool(
            name="genie_query",
            description="Query Genie for incident-related analysis",
            function=genie_query,
            parameters={
                "space_key": {"type": "string"},
                "question": {"type": "string"},
                "conversation_id": {"type": "string"}
            },
            required_params=["space_key", "question"]
        ))

        # Set up Genie spaces
        self.genie_spaces = ["security_operations", "threat_intelligence", "security_metrics"]

    def _setup_capabilities(self) -> None:
        """Define Incident Responder capabilities"""
        self.capabilities = [
            "Incident investigation management",
            "Containment recommendation",
            "Remediation guidance",
            "Timeline reconstruction",
            "Evidence collection guidance",
            "Playbook execution",
            "Post-incident reporting",
            "Lessons learned documentation",
        ]

    def can_handle(self, intent: IntentType, keywords: List[str]) -> float:
        """Determine confidence for handling this request"""

        # Primary intent for Incident Responder
        if intent == IntentType.RESPOND:
            return 0.95

        # IR-specific keywords
        ir_keywords = {
            "incident", "response", "respond", "contain", "containment",
            "remediate", "remediation", "eradicate", "recover", "recovery",
            "investigate", "investigation", "timeline", "forensic", "evidence",
            "playbook", "breach", "compromise", "affected", "scope"
        }

        keyword_matches = sum(1 for k in keywords if k.lower() in ir_keywords)
        keyword_score = min(keyword_matches * 0.15, 0.6)

        # Base score for related intents
        intent_scores = {
            IntentType.INVESTIGATE: 0.7,  # Strong overlap with investigation
            IntentType.TRIAGE: 0.4,       # Can help with initial triage
            IntentType.REPORT: 0.5,       # Post-incident reporting
            IntentType.GENERAL: 0.2,
        }

        base_score = intent_scores.get(intent, 0.2)
        return min(base_score + keyword_score, 1.0)

    async def _execute_local(self, task: Task, context: BrickContext) -> BrickResult:
        """Execute an Incident Responder task"""

        start_time = datetime.utcnow()
        tools_used = []
        sql_queries = []
        data = {}

        try:
            query = context.user_query.lower()

            # Determine response type based on query
            if any(word in query for word in ["playbook", "contain", "containment", "remediate", "response plan"]):
                # Playbook/containment guidance
                result = await self._get_playbook_guidance(query, task.parameters, context)
                tools_used.extend(result.get("tools_used", []))
                sql_queries.extend(result.get("sql_queries", []))
                data = result.get("data", {})
                content = result.get("content", "")

            elif any(word in query for word in ["timeline", "reconstruct", "sequence", "history"]):
                # Timeline reconstruction
                result = await self._reconstruct_timeline(query, task.parameters, context)
                tools_used.extend(result.get("tools_used", []))
                sql_queries.extend(result.get("sql_queries", []))
                data = result.get("data", {})
                content = result.get("content", "")

            elif any(word in query for word in ["investigation", "investigate", "scope", "affected"]):
                # Investigation management
                result = await self._manage_investigation(query, task.parameters, context)
                tools_used.extend(result.get("tools_used", []))
                sql_queries.extend(result.get("sql_queries", []))
                data = result.get("data", {})
                content = result.get("content", "")

            elif any(word in query for word in ["status", "progress", "update"]):
                # Investigation status
                result = await self._get_investigation_status(query, task.parameters, context)
                tools_used.extend(result.get("tools_used", []))
                sql_queries.extend(result.get("sql_queries", []))
                data = result.get("data", {})
                content = result.get("content", "")

            else:
                # General incident response query via Genie
                genie_result = await self.use_tool(
                    "genie_query",
                    space_key="security_operations",
                    question=f"Incident response: {context.user_query}"
                )
                tools_used.append("genie_query")
                if genie_result.get("sql"):
                    sql_queries.append(genie_result["sql"])
                data["genie_response"] = genie_result
                content = genie_result.get("content", "Unable to process incident response request.")

            end_time = datetime.utcnow()
            execution_time = (end_time - start_time).total_seconds() * 1000

            return BrickResult(
                brick_name=self.name,
                task_id=task.id,
                success=True,
                content=content,
                data=data,
                sql_queries=sql_queries,
                tools_used=tools_used,
                confidence=0.9,
                suggestions=self._get_suggestions(data, query),
                execution_time_ms=execution_time
            )

        except Exception as e:
            logger.error(f"Incident Responder execution error: {e}")
            end_time = datetime.utcnow()
            execution_time = (end_time - start_time).total_seconds() * 1000

            return BrickResult(
                brick_name=self.name,
                task_id=task.id,
                success=False,
                content=f"Error executing Incident Responder task: {str(e)}",
                error=str(e),
                tools_used=tools_used,
                execution_time_ms=execution_time
            )

    async def _get_playbook_guidance(self, query: str, params: Dict, context: BrickContext) -> Dict[str, Any]:
        """Get incident response playbook guidance"""
        tools_used = []
        sql_queries = []

        # Detect incident type
        incident_type = self._detect_incident_type(query)
        playbook = IR_PLAYBOOKS.get(incident_type, IR_PLAYBOOKS["unauthorized_access"])

        # Get related alerts and events
        alerts_result = await self.use_tool("query_alerts", urgency="critical", limit=10)
        tools_used.append("query_alerts")
        sql_queries.append(alerts_result.get("sql", ""))

        # Get related IOCs
        iocs_result = await self.use_tool("query_iocs", threat_level="high", limit=10)
        tools_used.append("query_iocs")
        sql_queries.append(iocs_result.get("sql", ""))

        content = self._format_playbook_response(playbook, alerts_result, iocs_result)

        return {
            "content": content,
            "tools_used": tools_used,
            "sql_queries": sql_queries,
            "data": {
                "incident_type": incident_type,
                "playbook": playbook,
                "alerts": alerts_result.get("alerts", []),
                "iocs": iocs_result.get("iocs", [])
            }
        }

    async def _reconstruct_timeline(self, query: str, params: Dict, context: BrickContext) -> Dict[str, Any]:
        """Reconstruct incident timeline"""
        tools_used = []
        sql_queries = []

        # Get alerts for timeline
        alerts_result = await self.use_tool("query_alerts", limit=20)
        tools_used.append("query_alerts")
        sql_queries.append(alerts_result.get("sql", ""))

        # Get notable events
        events_result = await self.use_tool("query_notable_events", limit=20)
        tools_used.append("query_notable_events")
        sql_queries.append(events_result.get("sql", ""))

        # Use Genie for additional timeline context
        genie_result = await self.use_tool(
            "genie_query",
            space_key="security_operations",
            question="Show chronological sequence of security events with timestamps"
        )
        tools_used.append("genie_query")
        if genie_result.get("sql"):
            sql_queries.append(genie_result["sql"])

        content = self._format_timeline_response(alerts_result, events_result, genie_result)

        return {
            "content": content,
            "tools_used": tools_used,
            "sql_queries": sql_queries,
            "data": {
                "alerts": alerts_result.get("alerts", []),
                "notable_events": events_result.get("notable_events", []),
                "genie_analysis": genie_result
            }
        }

    async def _manage_investigation(self, query: str, params: Dict, context: BrickContext) -> Dict[str, Any]:
        """Manage investigation workflow"""
        tools_used = []
        sql_queries = []

        # Get active investigations
        inv_result = await self.use_tool("query_investigations", status="In Progress", limit=10)
        tools_used.append("query_investigations")
        sql_queries.append(inv_result.get("sql", ""))

        # Get related alerts
        alerts_result = await self.use_tool("query_alerts", status="new", urgency="critical", limit=10)
        tools_used.append("query_alerts")
        sql_queries.append(alerts_result.get("sql", ""))

        # Get unassigned events
        events_result = await self.use_tool("query_notable_events", limit=15)
        tools_used.append("query_notable_events")
        sql_queries.append(events_result.get("sql", ""))

        content = self._format_investigation_response(inv_result, alerts_result, events_result)

        return {
            "content": content,
            "tools_used": tools_used,
            "sql_queries": sql_queries,
            "data": {
                "investigations": inv_result.get("investigations", []),
                "critical_alerts": alerts_result.get("alerts", []),
                "notable_events": events_result.get("notable_events", [])
            }
        }

    async def _get_investigation_status(self, query: str, params: Dict, context: BrickContext) -> Dict[str, Any]:
        """Get investigation status update"""
        tools_used = []
        sql_queries = []

        # Get all investigations
        inv_result = await self.use_tool("query_investigations", limit=10)
        tools_used.append("query_investigations")
        sql_queries.append(inv_result.get("sql", ""))

        # Get metrics from Genie
        genie_result = await self.use_tool(
            "genie_query",
            space_key="security_metrics",
            question="Show current MTTD and MTTR metrics for open investigations"
        )
        tools_used.append("genie_query")
        if genie_result.get("sql"):
            sql_queries.append(genie_result["sql"])

        content = self._format_status_response(inv_result, genie_result)

        return {
            "content": content,
            "tools_used": tools_used,
            "sql_queries": sql_queries,
            "data": {
                "investigations": inv_result.get("investigations", []),
                "metrics": genie_result
            }
        }

    def _detect_incident_type(self, query: str) -> str:
        """Detect incident type from query"""
        type_keywords = {
            "malware": ["malware", "virus", "trojan", "cobalt", "beacon", "backdoor"],
            "phishing": ["phishing", "phish", "email", "credential", "harvest"],
            "ransomware": ["ransomware", "ransom", "encrypt", "locked", "bitcoin"],
            "data_breach": ["breach", "exfil", "data leak", "stolen data", "exposed"],
            "unauthorized_access": ["unauthorized", "brute force", "compromise", "access"]
        }

        for incident_type, keywords in type_keywords.items():
            if any(kw in query for kw in keywords):
                return incident_type

        return "unauthorized_access"  # Default

    def _format_playbook_response(self, playbook: Dict, alerts: Dict, iocs: Dict) -> str:
        """Format playbook response"""
        alert_list = alerts.get("alerts", [])
        ioc_list = iocs.get("iocs", [])

        response = f"""## Incident Response Playbook: {playbook['name']}

### Phase 1: Containment
"""
        for step in playbook["containment"]:
            response += f"- [ ] {step}\n"

        response += """
### Phase 2: Eradication
"""
        for step in playbook["eradication"]:
            response += f"- [ ] {step}\n"

        response += """
### Phase 3: Recovery
"""
        for step in playbook["recovery"]:
            response += f"- [ ] {step}\n"

        response += f"""
### Current Context
**Critical Alerts**: {len([a for a in alert_list if a.get('urgency') == 'critical'])}
**Related IOCs**: {len(ioc_list)}

### Immediate Actions Required
1. Assess scope of compromise
2. Begin containment actions
3. Preserve evidence for forensics
4. Notify stakeholders as required
"""
        return response

    def _format_timeline_response(self, alerts: Dict, events: Dict, genie: Dict) -> str:
        """Format timeline response"""
        alert_list = alerts.get("alerts", [])
        event_list = events.get("notable_events", [])

        response = f"""## Incident Timeline Reconstruction

### Alert Sequence ({len(alert_list)} events)
"""
        for i, alert in enumerate(alert_list[:10], 1):
            urgency_icon = "🔴" if alert["urgency"] == "critical" else "🟠" if alert["urgency"] == "high" else "🟡"
            response += f"{i}. {urgency_icon} **{alert['alert_type']}** - {alert['message']}\n"
            response += f"   Source: {alert['source']} | Status: {alert['status']}\n"

        response += f"""
### Notable Events ({len(event_list)} events)
"""
        for i, event in enumerate(event_list[:10], 1):
            response += f"{i}. **{event['title']}** ({event['security_domain']})\n"
            response += f"   Status: {event['status']} | Owner: {event['owner']}\n"

        response += f"""
### Additional Context
{genie.get('content', 'No additional timeline context available.')}
"""
        return response

    def _format_investigation_response(self, inv: Dict, alerts: Dict, events: Dict) -> str:
        """Format investigation management response"""
        investigations = inv.get("investigations", [])
        alert_list = alerts.get("alerts", [])
        event_list = events.get("notable_events", [])

        response = f"""## Active Investigations ({len(investigations)})
"""
        for investigation in investigations:
            priority_icon = "🔴" if investigation["priority"] == "Critical" else "🟠"
            progress_bar = "█" * (investigation["progress"] // 10) + "░" * (10 - investigation["progress"] // 10)
            response += f"""
{priority_icon} **{investigation['id']}: {investigation['title']}**
   Priority: {investigation['priority']} | Status: {investigation['status']}
   Lead: {investigation['lead']} | Progress: [{progress_bar}] {investigation['progress']}%
"""

        unassigned = [e for e in event_list if e.get("owner") == "Unassigned"]
        response += f"""
### Pending Work
- **New Critical Alerts**: {len(alert_list)}
- **Unassigned Events**: {len(unassigned)}

### Recommended Actions
1. Assign unassigned events to available analysts
2. Prioritize critical investigation INV-001
3. Review new critical alerts for escalation
"""
        return response

    def _format_status_response(self, inv: Dict, genie: Dict) -> str:
        """Format investigation status response"""
        investigations = inv.get("investigations", [])

        active = len([i for i in investigations if i["status"] == "In Progress"])
        pending = len([i for i in investigations if i["status"] == "Pending"])
        critical = len([i for i in investigations if i["priority"] == "Critical"])

        response = f"""## Investigation Status Summary

### Overview
- **Active Investigations**: {active}
- **Pending Investigations**: {pending}
- **Critical Priority**: {critical}

### Performance Metrics
{genie.get('content', 'Metrics data not available.')}

### Investigation Details
"""
        for inv_item in investigations:
            response += f"- **{inv_item['id']}**: {inv_item['title']} ({inv_item['status']}, {inv_item['progress']}%)\n"

        return response

    def _get_suggestions(self, data: Dict[str, Any], query: str) -> List[str]:
        """Generate follow-up suggestions"""
        suggestions = []

        if data.get("playbook"):
            suggestions = [
                "Show me the incident timeline",
                "What systems are affected?",
                "Generate post-incident report"
            ]
        elif data.get("investigations"):
            suggestions = [
                "Show containment playbook",
                "What are the related IOCs?",
                "Update investigation status"
            ]
        elif "timeline" in str(data):
            suggestions = [
                "What is the root cause?",
                "Show containment recommendations",
                "Identify affected assets"
            ]
        else:
            suggestions = [
                "Show active investigations",
                "Get incident response playbook",
                "Reconstruct incident timeline"
            ]

        return suggestions[:3]
