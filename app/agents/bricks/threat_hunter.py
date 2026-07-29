"""
Threat Hunter Brick

Specialized agent for proactive Threat Hunting:
- Hypothesis-driven hunting
- Behavioral analysis
- Anomaly detection queries
- MITRE ATT&CK based hunting
"""

import logging
from datetime import datetime
from typing import Any, Dict, List

from .base import (
    AgentBrick, BrickContext, BrickResult, BrickType, IntentType, Task, Tool
)
from ..tools import (
    query_alerts, query_notable_events, query_iocs,
    query_threat_actors, genie_query
)

logger = logging.getLogger(__name__)


# MITRE ATT&CK Tactics for hunting
MITRE_TACTICS = {
    "reconnaissance": "TA0043",
    "resource_development": "TA0042",
    "initial_access": "TA0001",
    "execution": "TA0002",
    "persistence": "TA0003",
    "privilege_escalation": "TA0004",
    "defense_evasion": "TA0005",
    "credential_access": "TA0006",
    "discovery": "TA0007",
    "lateral_movement": "TA0008",
    "collection": "TA0009",
    "command_and_control": "TA0011",
    "exfiltration": "TA0010",
    "impact": "TA0040",
}


class ThreatHunterBrick(AgentBrick):
    """
    Threat Hunter Agent Brick

    Handles proactive threat hunting tasks including:
    - Hypothesis-driven threat hunting
    - Behavioral anomaly detection
    - IOC-based hunting
    - MITRE ATT&CK technique hunting
    """

    brick_type = BrickType.THREAT_HUNTER
    name = "Threat Hunter"
    description = "Proactive threat hunter for hypothesis-driven hunting, behavioral analysis, and MITRE ATT&CK based detection"
    serving_endpoint = "threat-hunter-agent"

    def _setup_tools(self) -> None:
        """Initialize Threat Hunter tools"""

        self.add_tool(Tool(
            name="query_alerts",
            description="Query security alerts for hunting leads",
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
            description="Query notable events for behavioral patterns",
            function=query_notable_events,
            parameters={
                "urgency": {"type": "string"},
                "status": {"type": "string"},
                "security_domain": {"type": "string"},
                "limit": {"type": "integer", "default": 20}
            }
        ))

        self.add_tool(Tool(
            name="query_iocs",
            description="Query IOCs for hunting indicators",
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
            description="Query threat actors for TTP-based hunting",
            function=query_threat_actors,
            parameters={
                "origin": {"type": "string"},
                "motivation": {"type": "string"},
                "threat_level": {"type": "string"},
                "name": {"type": "string"},
                "limit": {"type": "integer", "default": 10}
            }
        ))

        self.add_tool(Tool(
            name="genie_query",
            description="Query Genie for natural language hunting queries",
            function=genie_query,
            parameters={
                "space_key": {"type": "string"},
                "question": {"type": "string"},
                "conversation_id": {"type": "string"}
            },
            required_params=["space_key", "question"]
        ))

        # Set up Genie spaces this brick can access
        self.genie_spaces = ["security_operations", "threat_intelligence", "data_platform"]

    def _setup_capabilities(self) -> None:
        """Define Threat Hunter capabilities"""
        self.capabilities = [
            "Hypothesis-driven threat hunting",
            "Behavioral anomaly detection",
            "IOC-based hunting sweeps",
            "MITRE ATT&CK technique hunting",
            "Living-off-the-land detection",
            "Lateral movement detection",
            "C2 beacon hunting",
            "Data exfiltration detection",
        ]

    def can_handle(self, intent: IntentType, keywords: List[str]) -> float:
        """Determine confidence for handling this request"""

        # Primary intent for Threat Hunter
        if intent == IntentType.HUNT:
            return 0.95

        # Hunting-specific keywords
        hunt_keywords = {
            "hunt", "hunting", "search", "find", "detect", "anomaly", "suspicious",
            "behavioral", "pattern", "sweep", "lateral", "movement", "c2", "beacon",
            "exfiltration", "persistence", "mitre", "att&ck", "technique", "ttp",
            "hypothesis", "proactive", "reconnaissance", "discovery"
        }

        keyword_matches = sum(1 for k in keywords if k.lower() in hunt_keywords)
        keyword_score = min(keyword_matches * 0.15, 0.6)

        # Base score for related intents
        intent_scores = {
            IntentType.INVESTIGATE: 0.5,  # Hunting supports investigation
            IntentType.ENRICH: 0.3,       # Can enrich with hunting context
            IntentType.GENERAL: 0.2,
        }

        base_score = intent_scores.get(intent, 0.2)
        return min(base_score + keyword_score, 1.0)

    async def _execute_local(self, task: Task, context: BrickContext) -> BrickResult:
        """Execute a Threat Hunter task"""

        start_time = datetime.utcnow()
        tools_used = []
        sql_queries = []
        data = {}

        try:
            query = context.user_query.lower()

            # Determine hunt type based on query
            if any(word in query for word in ["mitre", "att&ck", "technique", "tactic", "ttp"]):
                # MITRE ATT&CK based hunting
                result = await self._hunt_by_mitre(query, task.parameters, context)
                tools_used.extend(result.get("tools_used", []))
                sql_queries.extend(result.get("sql_queries", []))
                data = result.get("data", {})
                content = result.get("content", "")

            elif any(word in query for word in ["lateral", "movement", "pivot"]):
                # Lateral movement hunting
                result = await self._hunt_lateral_movement(query, task.parameters, context)
                tools_used.extend(result.get("tools_used", []))
                sql_queries.extend(result.get("sql_queries", []))
                data = result.get("data", {})
                content = result.get("content", "")

            elif any(word in query for word in ["c2", "beacon", "command", "control", "callback"]):
                # C2 beacon hunting
                result = await self._hunt_c2_beacons(query, task.parameters, context)
                tools_used.extend(result.get("tools_used", []))
                sql_queries.extend(result.get("sql_queries", []))
                data = result.get("data", {})
                content = result.get("content", "")

            elif any(word in query for word in ["exfil", "exfiltration", "data theft", "staging"]):
                # Data exfiltration hunting
                result = await self._hunt_exfiltration(query, task.parameters, context)
                tools_used.extend(result.get("tools_used", []))
                sql_queries.extend(result.get("sql_queries", []))
                data = result.get("data", {})
                content = result.get("content", "")

            elif any(word in query for word in ["actor", "apt", "group"]):
                # Hunt for specific threat actor TTPs
                result = await self._hunt_by_actor(query, task.parameters, context)
                tools_used.extend(result.get("tools_used", []))
                sql_queries.extend(result.get("sql_queries", []))
                data = result.get("data", {})
                content = result.get("content", "")

            else:
                # General hunting query via Genie
                genie_result = await self.use_tool(
                    "genie_query",
                    space_key="security_operations",
                    question=f"Threat hunting: {context.user_query}"
                )
                tools_used.append("genie_query")
                if genie_result.get("sql"):
                    sql_queries.append(genie_result["sql"])
                data["genie_response"] = genie_result
                content = self._format_general_hunt_response(genie_result)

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
                confidence=0.85,
                suggestions=self._get_suggestions(data, query),
                execution_time_ms=execution_time
            )

        except Exception as e:
            logger.error(f"Threat Hunter execution error: {e}")
            end_time = datetime.utcnow()
            execution_time = (end_time - start_time).total_seconds() * 1000

            return BrickResult(
                brick_name=self.name,
                task_id=task.id,
                success=False,
                content=f"Error executing Threat Hunter task: {str(e)}",
                error=str(e),
                tools_used=tools_used,
                execution_time_ms=execution_time
            )

    async def _hunt_by_mitre(self, query: str, params: Dict, context: BrickContext) -> Dict[str, Any]:
        """Hunt based on MITRE ATT&CK framework"""
        tools_used = []
        sql_queries = []

        # Detect which tactic/technique to hunt
        detected_tactic = None
        for tactic, tactic_id in MITRE_TACTICS.items():
            if tactic.replace("_", " ") in query or tactic in query:
                detected_tactic = tactic
                break

        # Query alerts related to the tactic
        alerts_result = await self.use_tool("query_alerts", limit=15)
        tools_used.append("query_alerts")
        sql_queries.append(alerts_result.get("sql", ""))

        # Query notable events
        events_result = await self.use_tool("query_notable_events", limit=15)
        tools_used.append("query_notable_events")
        sql_queries.append(events_result.get("sql", ""))

        content = self._format_mitre_hunt_response(detected_tactic, alerts_result, events_result)

        return {
            "content": content,
            "tools_used": tools_used,
            "sql_queries": sql_queries,
            "data": {
                "tactic": detected_tactic,
                "alerts": alerts_result.get("alerts", []),
                "notable_events": events_result.get("notable_events", [])
            }
        }

    async def _hunt_lateral_movement(self, query: str, params: Dict, context: BrickContext) -> Dict[str, Any]:
        """Hunt for lateral movement indicators"""
        tools_used = []
        sql_queries = []

        # Query network-related notable events
        events_result = await self.use_tool("query_notable_events", security_domain="Network", limit=15)
        tools_used.append("query_notable_events")
        sql_queries.append(events_result.get("sql", ""))

        # Query endpoint alerts
        alerts_result = await self.use_tool("query_alerts", limit=15)
        tools_used.append("query_alerts")
        sql_queries.append(alerts_result.get("sql", ""))

        # Use Genie for deeper analysis
        genie_result = await self.use_tool(
            "genie_query",
            space_key="security_operations",
            question="Show any evidence of lateral movement, RDP connections, or SMB activity between internal hosts"
        )
        tools_used.append("genie_query")
        if genie_result.get("sql"):
            sql_queries.append(genie_result["sql"])

        content = self._format_lateral_movement_response(events_result, alerts_result, genie_result)

        return {
            "content": content,
            "tools_used": tools_used,
            "sql_queries": sql_queries,
            "data": {
                "hunt_type": "lateral_movement",
                "notable_events": events_result.get("notable_events", []),
                "alerts": alerts_result.get("alerts", []),
                "genie_analysis": genie_result
            }
        }

    async def _hunt_c2_beacons(self, query: str, params: Dict, context: BrickContext) -> Dict[str, Any]:
        """Hunt for C2 beacon activity"""
        tools_used = []
        sql_queries = []

        # Query C2-related IOCs
        iocs_result = await self.use_tool("query_iocs", ioc_type="Domain", limit=20)
        tools_used.append("query_iocs")
        sql_queries.append(iocs_result.get("sql", ""))

        # Query IP IOCs
        ip_iocs = await self.use_tool("query_iocs", ioc_type="IP", threat_level="high", limit=20)
        tools_used.append("query_iocs")
        sql_queries.append(ip_iocs.get("sql", ""))

        # Use Genie for beacon pattern analysis
        genie_result = await self.use_tool(
            "genie_query",
            space_key="threat_intelligence",
            question="Analyze network traffic for periodic beaconing patterns or connections to known C2 infrastructure"
        )
        tools_used.append("genie_query")
        if genie_result.get("sql"):
            sql_queries.append(genie_result["sql"])

        content = self._format_c2_hunt_response(iocs_result, ip_iocs, genie_result)

        return {
            "content": content,
            "tools_used": tools_used,
            "sql_queries": sql_queries,
            "data": {
                "hunt_type": "c2_beacons",
                "domain_iocs": iocs_result.get("iocs", []),
                "ip_iocs": ip_iocs.get("iocs", []),
                "genie_analysis": genie_result
            }
        }

    async def _hunt_exfiltration(self, query: str, params: Dict, context: BrickContext) -> Dict[str, Any]:
        """Hunt for data exfiltration indicators"""
        tools_used = []
        sql_queries = []

        # Query data exfiltration alerts
        alerts_result = await self.use_tool("query_alerts", limit=15)
        tools_used.append("query_alerts")
        sql_queries.append(alerts_result.get("sql", ""))

        # Use Genie for exfiltration analysis
        genie_result = await self.use_tool(
            "genie_query",
            space_key="data_platform",
            question="Show large data transfers, unusual upload patterns, or connections to external storage services"
        )
        tools_used.append("genie_query")
        if genie_result.get("sql"):
            sql_queries.append(genie_result["sql"])

        content = self._format_exfiltration_response(alerts_result, genie_result)

        return {
            "content": content,
            "tools_used": tools_used,
            "sql_queries": sql_queries,
            "data": {
                "hunt_type": "exfiltration",
                "alerts": alerts_result.get("alerts", []),
                "genie_analysis": genie_result
            }
        }

    async def _hunt_by_actor(self, query: str, params: Dict, context: BrickContext) -> Dict[str, Any]:
        """Hunt for specific threat actor TTPs"""
        tools_used = []
        sql_queries = []

        # Extract actor name from query
        actor_name = None
        actor_keywords = ["apt29", "apt41", "lazarus", "cozy bear", "fancy bear"]
        for keyword in actor_keywords:
            if keyword in query:
                actor_name = keyword
                break

        # Query threat actors
        actors_result = await self.use_tool("query_threat_actors", name=actor_name, limit=5)
        tools_used.append("query_threat_actors")
        sql_queries.append(actors_result.get("sql", ""))

        # Query related IOCs
        iocs_result = await self.use_tool("query_iocs", threat_level="critical", limit=15)
        tools_used.append("query_iocs")
        sql_queries.append(iocs_result.get("sql", ""))

        # Query alerts
        alerts_result = await self.use_tool("query_alerts", urgency="critical", limit=10)
        tools_used.append("query_alerts")
        sql_queries.append(alerts_result.get("sql", ""))

        content = self._format_actor_hunt_response(actor_name, actors_result, iocs_result, alerts_result)

        return {
            "content": content,
            "tools_used": tools_used,
            "sql_queries": sql_queries,
            "data": {
                "hunt_type": "actor_ttp",
                "actor_name": actor_name,
                "threat_actors": actors_result.get("threat_actors", []),
                "iocs": iocs_result.get("iocs", []),
                "alerts": alerts_result.get("alerts", [])
            }
        }

    def _format_mitre_hunt_response(self, tactic: str, alerts: Dict, events: Dict) -> str:
        """Format MITRE ATT&CK hunt response"""
        tactic_display = tactic.replace("_", " ").title() if tactic else "General"
        tactic_id = MITRE_TACTICS.get(tactic, "N/A") if tactic else "N/A"

        alert_list = alerts.get("alerts", [])
        event_list = events.get("notable_events", [])

        response = f"""## MITRE ATT&CK Hunt: {tactic_display}
**Tactic ID**: {tactic_id}

### Hunt Results

**Relevant Alerts** ({len(alert_list)} found):
"""
        for alert in alert_list[:5]:
            response += f"- {alert['alert_type']}: {alert['message']} ({alert['urgency']})\n"

        response += f"""
**Notable Events** ({len(event_list)} found):
"""
        for event in event_list[:5]:
            response += f"- {event['title']} ({event['urgency']}) - {event['security_domain']}\n"

        response += """
### Hunt Hypothesis
Based on the MITRE ATT&CK framework, this hunt looks for indicators of adversary behavior patterns.
"""
        return response

    def _format_lateral_movement_response(self, events: Dict, alerts: Dict, genie: Dict) -> str:
        """Format lateral movement hunt response"""
        response = f"""## Lateral Movement Hunt

### Indicators Found

**Network Events**: {len(events.get('notable_events', []))} relevant events
**Security Alerts**: {len(alerts.get('alerts', []))} relevant alerts

### Analysis
{genie.get('content', 'No additional analysis available.')}

### Hunt Focus Areas
- Internal RDP connections
- SMB file share access patterns
- Admin share usage (C$, ADMIN$)
- Pass-the-hash/Pass-the-ticket indicators
- WMI/PSExec remote execution
"""
        return response

    def _format_c2_hunt_response(self, domains: Dict, ips: Dict, genie: Dict) -> str:
        """Format C2 beacon hunt response"""
        domain_iocs = domains.get("iocs", [])
        ip_iocs = ips.get("iocs", [])

        response = f"""## C2 Beacon Hunt

### Known C2 Indicators

**Malicious Domains**: {len(domain_iocs)} tracked
"""
        for ioc in domain_iocs[:5]:
            response += f"- `{ioc['value']}` ({ioc['threat_level']}) - {ioc['hits']} hits\n"

        response += f"""
**Malicious IPs**: {len(ip_iocs)} tracked
"""
        for ioc in ip_iocs[:5]:
            response += f"- `{ioc['value']}` ({ioc['threat_level']}) - {ioc['hits']} hits\n"

        response += f"""
### Beacon Analysis
{genie.get('content', 'No beacon patterns detected.')}

### Hunt Focus Areas
- Periodic outbound connections (beaconing intervals)
- DNS tunneling indicators
- Encoded/encrypted traffic to unknown destinations
- HTTP/HTTPS connections with unusual user-agents
"""
        return response

    def _format_exfiltration_response(self, alerts: Dict, genie: Dict) -> str:
        """Format exfiltration hunt response"""
        alert_list = alerts.get("alerts", [])
        exfil_alerts = [a for a in alert_list if "exfil" in a.get("alert_type", "").lower()]

        response = f"""## Data Exfiltration Hunt

### Indicators Found
**Data Transfer Alerts**: {len(exfil_alerts)} detected

### Analysis
{genie.get('content', 'No exfiltration patterns detected.')}

### Hunt Focus Areas
- Large outbound data transfers
- Connections to cloud storage services
- Compressed/encrypted file uploads
- Unusual after-hours data movement
- DNS exfiltration patterns
"""
        return response

    def _format_actor_hunt_response(self, actor: str, actors: Dict, iocs: Dict, alerts: Dict) -> str:
        """Format actor-specific hunt response"""
        actor_list = actors.get("threat_actors", [])
        actor_display = actor.upper() if actor else "Unknown Actor"

        response = f"""## Threat Actor Hunt: {actor_display}

### Actor Profile
"""
        if actor_list:
            a = actor_list[0]
            response += f"""- **Name**: {a['name']}
- **Aliases**: {', '.join(a.get('aliases', []))}
- **Origin**: {a['origin']}
- **Motivation**: {a['motivation']}
- **Threat Level**: {a['threat_level'].upper()}
"""
        else:
            response += "No specific actor profile found.\n"

        response += f"""
### Related IOCs
Found {len(iocs.get('iocs', []))} critical indicators potentially linked to this actor.

### Related Alerts
Found {len(alerts.get('alerts', []))} critical alerts that may indicate actor activity.

### Hunt Recommendations
- Monitor for known TTPs associated with this actor
- Check for IOC matches in network and endpoint logs
- Review historical alerts for pattern matching
"""
        return response

    def _format_general_hunt_response(self, genie_result: Dict) -> str:
        """Format general hunt response"""
        return f"""## Threat Hunt Results

{genie_result.get('content', 'Hunt query executed.')}

### Hunt Methodology
This hunt used natural language queries against the security data lake to identify potential threats.
"""

    def _get_suggestions(self, data: Dict[str, Any], query: str) -> List[str]:
        """Generate follow-up hunt suggestions"""
        suggestions = []

        hunt_type = data.get("hunt_type", "")

        if hunt_type == "lateral_movement":
            suggestions = [
                "Hunt for credential access indicators",
                "Check for persistence mechanisms",
                "Look for privilege escalation attempts"
            ]
        elif hunt_type == "c2_beacons":
            suggestions = [
                "Hunt for data staging activity",
                "Check for encoded PowerShell execution",
                "Look for scheduled task persistence"
            ]
        elif hunt_type == "exfiltration":
            suggestions = [
                "Hunt for data staging locations",
                "Check for compression tool usage",
                "Look for credential access before exfil"
            ]
        elif hunt_type == "actor_ttp":
            suggestions = [
                "Hunt for specific malware indicators",
                "Check for known actor infrastructure",
                "Review historical campaign patterns"
            ]
        else:
            suggestions = [
                "Hunt for lateral movement",
                "Look for C2 beacon activity",
                "Check for data exfiltration indicators"
            ]

        return suggestions[:3]
