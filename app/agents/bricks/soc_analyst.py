"""
SOC Analyst Brick

Specialized agent for Security Operations Center tasks:
- Alert triage and prioritization
- Notable event review
- SOC workload management
- Initial investigation and enrichment
"""

import logging
from datetime import datetime
from typing import Any, Dict, List

from .base import (
    AgentBrick, BrickContext, BrickResult, BrickType, IntentType, Task, Tool
)
from ..tools import (
    query_alerts, query_notable_events, query_investigations,
    get_alert_statistics, get_soc_workload, genie_query
)

logger = logging.getLogger(__name__)


class SOCAnalystBrick(AgentBrick):
    """
    SOC Analyst Agent Brick

    Handles day-to-day security operations tasks including:
    - Triaging alerts by urgency and source
    - Reviewing notable events
    - Managing SOC workload
    - Providing situational awareness
    """

    brick_type = BrickType.SOC_ANALYST
    name = "SOC Analyst"
    description = "Security Operations Center analyst for alert triage, notable events, and SOC workflow management"
    serving_endpoint = "security-operations-agent"

    def _setup_tools(self) -> None:
        """Initialize SOC Analyst tools"""

        self.add_tool(Tool(
            name="query_alerts",
            description="Query security alerts with optional filters for urgency, status, and source",
            function=query_alerts,
            parameters={
                "urgency": {"type": "string", "enum": ["critical", "high", "medium", "low"]},
                "status": {"type": "string", "enum": ["new", "in_progress", "closed"]},
                "source": {"type": "string"},
                "limit": {"type": "integer", "default": 10}
            }
        ))

        self.add_tool(Tool(
            name="query_notable_events",
            description="Query notable events with filters for urgency, status, domain, and owner",
            function=query_notable_events,
            parameters={
                "urgency": {"type": "string"},
                "status": {"type": "string"},
                "security_domain": {"type": "string", "enum": ["Network", "Endpoint", "Identity", "Cloud"]},
                "owner": {"type": "string"},
                "limit": {"type": "integer", "default": 10}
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
            name="get_alert_statistics",
            description="Get summary statistics of alerts by urgency and status",
            function=get_alert_statistics,
            parameters={}
        ))

        self.add_tool(Tool(
            name="get_soc_workload",
            description="Get overall SOC workload metrics including open alerts, investigations, and unassigned events",
            function=get_soc_workload,
            parameters={}
        ))

        self.add_tool(Tool(
            name="genie_query",
            description="Query Genie for natural language analysis of security data",
            function=genie_query,
            parameters={
                "space_key": {"type": "string"},
                "question": {"type": "string"},
                "conversation_id": {"type": "string"}
            },
            required_params=["space_key", "question"]
        ))

        # Set up Genie spaces this brick can access
        self.genie_spaces = ["security_operations", "security_metrics"]

    def _setup_capabilities(self) -> None:
        """Define SOC Analyst capabilities"""
        self.capabilities = [
            "Alert triage and prioritization",
            "Notable event review and assignment",
            "SOC workload assessment",
            "Alert statistics and trends",
            "Initial alert investigation",
            "Situational awareness reporting",
            "Shift handoff summaries",
        ]

    def can_handle(self, intent: IntentType, keywords: List[str]) -> float:
        """Determine confidence for handling this request"""

        # Primary intents for SOC Analyst
        if intent == IntentType.TRIAGE:
            return 0.95

        # SOC-specific keywords
        soc_keywords = {
            "alert", "alerts", "triage", "notable", "soc", "workload",
            "priority", "urgent", "critical", "new", "unassigned",
            "queue", "pending", "review", "status", "shift"
        }

        keyword_matches = sum(1 for k in keywords if k.lower() in soc_keywords)
        keyword_score = min(keyword_matches * 0.15, 0.6)

        # Base score for related intents
        intent_scores = {
            IntentType.INVESTIGATE: 0.4,  # Can do initial investigation
            IntentType.REPORT: 0.5,       # Good for status reports
            IntentType.GENERAL: 0.3,
        }

        base_score = intent_scores.get(intent, 0.2)
        return min(base_score + keyword_score, 1.0)

    async def _execute_local(self, task: Task, context: BrickContext) -> BrickResult:
        """Execute a SOC Analyst task with local tools (fallback path)."""

        start_time = datetime.utcnow()
        tools_used = []
        sql_queries = []
        data = {}

        try:
            query = context.user_query.lower()

            # Determine what actions to take based on the query
            if any(word in query for word in ["workload", "summary", "overview", "status", "shift"]):
                # Get SOC workload summary
                workload_result = await self.use_tool("get_soc_workload")
                tools_used.append("get_soc_workload")
                sql_queries.append(workload_result.get("sql", ""))
                data["workload"] = workload_result.get("workload", {})

                content = self._format_workload_response(workload_result)

            elif any(word in query for word in ["alert", "alerts"]):
                # Query alerts based on context
                params = self._extract_alert_params(query, task.parameters)
                alert_result = await self.use_tool("query_alerts", **params)
                tools_used.append("query_alerts")
                sql_queries.append(alert_result.get("sql", ""))
                data["alerts"] = alert_result.get("alerts", [])

                # Also get statistics
                stats_result = await self.use_tool("get_alert_statistics")
                tools_used.append("get_alert_statistics")
                sql_queries.append(stats_result.get("sql", ""))
                data["statistics"] = stats_result.get("statistics", {})

                content = self._format_alerts_response(alert_result, stats_result)

            elif any(word in query for word in ["notable", "event", "events"]):
                # Query notable events
                params = self._extract_notable_params(query, task.parameters)
                events_result = await self.use_tool("query_notable_events", **params)
                tools_used.append("query_notable_events")
                sql_queries.append(events_result.get("sql", ""))
                data["notable_events"] = events_result.get("notable_events", [])

                content = self._format_notable_events_response(events_result)

            elif any(word in query for word in ["investigation", "investigations", "case", "cases"]):
                # Query investigations
                params = self._extract_investigation_params(query, task.parameters)
                inv_result = await self.use_tool("query_investigations", **params)
                tools_used.append("query_investigations")
                sql_queries.append(inv_result.get("sql", ""))
                data["investigations"] = inv_result.get("investigations", [])

                content = self._format_investigations_response(inv_result)

            else:
                # Use Genie for natural language query
                genie_result = await self.use_tool(
                    "genie_query",
                    space_key="security_operations",
                    question=context.user_query
                )
                tools_used.append("genie_query")
                if genie_result.get("sql"):
                    sql_queries.append(genie_result["sql"])
                data["genie_response"] = genie_result

                content = genie_result.get("content", "Unable to process your request.")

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
                suggestions=self._get_suggestions(data),
                execution_time_ms=execution_time
            )

        except Exception as e:
            logger.error(f"SOC Analyst execution error: {e}")
            end_time = datetime.utcnow()
            execution_time = (end_time - start_time).total_seconds() * 1000

            return BrickResult(
                brick_name=self.name,
                task_id=task.id,
                success=False,
                content=f"Error executing SOC Analyst task: {str(e)}",
                error=str(e),
                tools_used=tools_used,
                execution_time_ms=execution_time
            )

    def _extract_alert_params(self, query: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """Extract alert query parameters from query and task params"""
        result = {"limit": params.get("limit", 10)}

        if "critical" in query:
            result["urgency"] = "critical"
        elif "high" in query:
            result["urgency"] = "high"
        elif "medium" in query:
            result["urgency"] = "medium"
        elif "low" in query:
            result["urgency"] = "low"

        if "new" in query:
            result["status"] = "new"
        elif "in progress" in query or "open" in query:
            result["status"] = "in_progress"
        elif "closed" in query:
            result["status"] = "closed"

        # Override with explicit params
        result.update({k: v for k, v in params.items() if v is not None})
        return result

    def _extract_notable_params(self, query: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """Extract notable event query parameters"""
        result = {"limit": params.get("limit", 10)}

        domains = ["network", "endpoint", "identity", "cloud"]
        for domain in domains:
            if domain in query:
                result["security_domain"] = domain.capitalize()
                break

        if "unassigned" in query:
            result["owner"] = "Unassigned"

        result.update({k: v for k, v in params.items() if v is not None})
        return result

    def _extract_investigation_params(self, query: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """Extract investigation query parameters"""
        result = {"limit": params.get("limit", 10)}

        if "critical" in query:
            result["priority"] = "Critical"
        elif "high" in query:
            result["priority"] = "High"

        if "pending" in query:
            result["status"] = "Pending"
        elif "in progress" in query or "active" in query:
            result["status"] = "In Progress"

        result.update({k: v for k, v in params.items() if v is not None})
        return result

    def _format_workload_response(self, result: Dict[str, Any]) -> str:
        """Format SOC workload response"""
        workload = result.get("workload", {})
        summary = result.get("summary", "")

        response = f"""## SOC Workload Summary

{summary}

### Key Metrics
- **Total Alerts**: {workload.get('total_alerts', 0)}
  - Critical: {workload.get('critical_alerts', 0)}
  - High: {workload.get('high_alerts', 0)}
  - New/Unreviewed: {workload.get('new_alerts', 0)}
- **Open Investigations**: {workload.get('open_investigations', 0)}
  - Critical Priority: {workload.get('critical_investigations', 0)}
- **Unassigned Events**: {workload.get('unassigned_events', 0)}
- **Active IOCs**: {workload.get('active_iocs', 0)}
"""
        return response

    def _format_alerts_response(self, alert_result: Dict, stats_result: Dict) -> str:
        """Format alerts response"""
        alerts = alert_result.get("alerts", [])
        stats = stats_result.get("statistics", {})

        response = f"""## Alert Summary

**Total Alerts**: {stats.get('total', 0)} (Critical: {stats.get('critical', 0)}, High: {stats.get('high', 0)}, Medium: {stats.get('medium', 0)})

### Recent Alerts ({len(alerts)} shown)
"""
        for alert in alerts:
            urgency_icon = "🔴" if alert["urgency"] == "critical" else "🟠" if alert["urgency"] == "high" else "🟡"
            response += f"\n{urgency_icon} **{alert['alert_type']}** ({alert['urgency'].upper()})\n"
            response += f"   - {alert['message']}\n"
            response += f"   - Source: {alert['source']} | Status: {alert['status']}\n"

        return response

    def _format_notable_events_response(self, result: Dict) -> str:
        """Format notable events response"""
        events = result.get("notable_events", [])

        response = f"""## Notable Events ({len(events)} found)
"""
        for event in events:
            urgency_icon = "🔴" if event["urgency"] == "critical" else "🟠" if event["urgency"] == "high" else "🟡"
            response += f"\n{urgency_icon} **{event['title']}**\n"
            response += f"   - Domain: {event['security_domain']} | Status: {event['status']}\n"
            response += f"   - Owner: {event['owner']}\n"

        return response

    def _format_investigations_response(self, result: Dict) -> str:
        """Format investigations response"""
        investigations = result.get("investigations", [])

        response = f"""## Active Investigations ({len(investigations)} found)
"""
        for inv in investigations:
            priority_icon = "🔴" if inv["priority"] == "Critical" else "🟠" if inv["priority"] == "High" else "🟡"
            response += f"\n{priority_icon} **{inv['id']}: {inv['title']}**\n"
            response += f"   - Priority: {inv['priority']} | Status: {inv['status']}\n"
            response += f"   - Lead: {inv['lead']} | Progress: {inv['progress']}%\n"

        return response

    def _get_suggestions(self, data: Dict[str, Any]) -> List[str]:
        """Generate follow-up suggestions based on results"""
        suggestions = []

        if data.get("workload"):
            workload = data["workload"]
            if workload.get("critical_alerts", 0) > 0:
                suggestions.append("Show me the critical alerts")
            if workload.get("unassigned_events", 0) > 0:
                suggestions.append("Show unassigned notable events")
            if workload.get("critical_investigations", 0) > 0:
                suggestions.append("What are the critical investigations?")

        if data.get("alerts"):
            suggestions.append("Can you investigate the most critical alert?")
            suggestions.append("Show me alerts from the last 24 hours")

        if data.get("notable_events"):
            suggestions.append("Assign these events to me")
            suggestions.append("What are the network-related events?")

        if not suggestions:
            suggestions = [
                "Show me the current SOC workload",
                "What are the critical alerts?",
                "List unassigned notable events"
            ]

        return suggestions[:3]
