"""
Intel Analyst Brick

Specialized agent for Threat Intelligence tasks:
- IOC management and enrichment
- Threat actor profiling
- Intelligence reporting
- Threat landscape analysis
"""

import logging
from datetime import datetime
from typing import Any, Dict, List

from .base import (
    AgentBrick, BrickContext, BrickResult, BrickType, IntentType, Task, Tool
)
from ..tools import query_iocs, query_threat_actors, genie_query

logger = logging.getLogger(__name__)


class IntelAnalystBrick(AgentBrick):
    """
    Intel Analyst Agent Brick

    Handles threat intelligence tasks including:
    - IOC lookup and enrichment
    - Threat actor research and profiling
    - Intelligence correlation
    - Threat landscape reporting
    """

    brick_type = BrickType.INTEL_ANALYST
    name = "Intel Analyst"
    description = "Threat intelligence analyst for IOC management, threat actor profiling, and intelligence analysis"
    serving_endpoint = "intel-analyst-agent"

    def _setup_tools(self) -> None:
        """Initialize Intel Analyst tools"""

        self.add_tool(Tool(
            name="query_iocs",
            description="Query indicators of compromise (IOCs) with filters for type, threat level, and value",
            function=query_iocs,
            parameters={
                "ioc_type": {"type": "string", "enum": ["IP", "Domain", "Hash", "URL", "Email"]},
                "threat_level": {"type": "string", "enum": ["critical", "high", "medium", "low"]},
                "value": {"type": "string", "description": "Search for specific IOC value"},
                "limit": {"type": "integer", "default": 10}
            }
        ))

        self.add_tool(Tool(
            name="query_threat_actors",
            description="Query threat actor database with filters for origin, motivation, and threat level",
            function=query_threat_actors,
            parameters={
                "origin": {"type": "string", "description": "Country of origin"},
                "motivation": {"type": "string", "enum": ["Espionage", "Financial Gain", "Hacktivism", "Destruction"]},
                "threat_level": {"type": "string", "enum": ["critical", "high", "medium", "low"]},
                "name": {"type": "string", "description": "Search by name or alias"},
                "limit": {"type": "integer", "default": 10}
            }
        ))

        self.add_tool(Tool(
            name="genie_query",
            description="Query Genie for natural language analysis of threat intelligence data",
            function=genie_query,
            parameters={
                "space_key": {"type": "string"},
                "question": {"type": "string"},
                "conversation_id": {"type": "string"}
            },
            required_params=["space_key", "question"]
        ))

        # Set up Genie spaces this brick can access
        self.genie_spaces = ["threat_intelligence", "security_operations"]

    def _setup_capabilities(self) -> None:
        """Define Intel Analyst capabilities"""
        self.capabilities = [
            "IOC lookup and enrichment",
            "IOC reputation scoring",
            "Threat actor profiling",
            "APT group analysis",
            "Campaign tracking",
            "Intelligence correlation",
            "Threat landscape reporting",
            "MITRE ATT&CK mapping",
        ]

    def can_handle(self, intent: IntentType, keywords: List[str]) -> float:
        """Determine confidence for handling this request"""

        # Primary intent for Intel Analyst
        if intent == IntentType.ENRICH:
            return 0.95

        # Intel-specific keywords
        intel_keywords = {
            "ioc", "iocs", "indicator", "indicators", "threat", "actor", "apt",
            "intelligence", "intel", "campaign", "attribution", "ttps",
            "malware", "c2", "command", "control", "ip", "domain", "hash",
            "enrichment", "reputation", "mitre", "att&ck"
        }

        keyword_matches = sum(1 for k in keywords if k.lower() in intel_keywords)
        keyword_score = min(keyword_matches * 0.15, 0.6)

        # Base score for related intents
        intent_scores = {
            IntentType.INVESTIGATE: 0.5,  # Can help with investigation enrichment
            IntentType.HUNT: 0.4,         # Provides intel for hunting
            IntentType.REPORT: 0.4,       # Intel reports
            IntentType.GENERAL: 0.2,
        }

        base_score = intent_scores.get(intent, 0.2)
        return min(base_score + keyword_score, 1.0)

    async def _execute_local(self, task: Task, context: BrickContext) -> BrickResult:
        """Execute an Intel Analyst task"""

        start_time = datetime.utcnow()
        tools_used = []
        sql_queries = []
        data = {}

        try:
            query = context.user_query.lower()

            # Determine what actions to take based on the query
            if any(word in query for word in ["ioc", "indicator", "ip", "domain", "hash", "url"]):
                # Query IOCs
                params = self._extract_ioc_params(query, task.parameters)
                ioc_result = await self.use_tool("query_iocs", **params)
                tools_used.append("query_iocs")
                sql_queries.append(ioc_result.get("sql", ""))
                data["iocs"] = ioc_result.get("iocs", [])

                content = self._format_iocs_response(ioc_result)

            elif any(word in query for word in ["actor", "apt", "group", "adversary", "attribution"]):
                # Query threat actors
                params = self._extract_actor_params(query, task.parameters)
                actor_result = await self.use_tool("query_threat_actors", **params)
                tools_used.append("query_threat_actors")
                sql_queries.append(actor_result.get("sql", ""))
                data["threat_actors"] = actor_result.get("threat_actors", [])

                content = self._format_actors_response(actor_result)

            elif any(word in query for word in ["enrich", "lookup", "reputation", "check"]):
                # Enrichment request - check if there's a specific value
                value = self._extract_value_to_enrich(query, task.parameters)
                if value:
                    ioc_result = await self.use_tool("query_iocs", value=value, limit=5)
                    tools_used.append("query_iocs")
                    sql_queries.append(ioc_result.get("sql", ""))
                    data["iocs"] = ioc_result.get("iocs", [])
                    content = self._format_enrichment_response(value, ioc_result)
                else:
                    content = "Please provide an IOC value (IP, domain, hash) to enrich."

            else:
                # Use Genie for natural language query
                genie_result = await self.use_tool(
                    "genie_query",
                    space_key="threat_intelligence",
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
            logger.error(f"Intel Analyst execution error: {e}")
            end_time = datetime.utcnow()
            execution_time = (end_time - start_time).total_seconds() * 1000

            return BrickResult(
                brick_name=self.name,
                task_id=task.id,
                success=False,
                content=f"Error executing Intel Analyst task: {str(e)}",
                error=str(e),
                tools_used=tools_used,
                execution_time_ms=execution_time
            )

    def _extract_ioc_params(self, query: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """Extract IOC query parameters from query and task params"""
        result = {"limit": params.get("limit", 10)}

        # IOC type detection
        if "ip" in query or "address" in query:
            result["ioc_type"] = "IP"
        elif "domain" in query:
            result["ioc_type"] = "Domain"
        elif "hash" in query or "md5" in query or "sha" in query:
            result["ioc_type"] = "Hash"
        elif "url" in query:
            result["ioc_type"] = "URL"

        # Threat level
        if "critical" in query:
            result["threat_level"] = "critical"
        elif "high" in query:
            result["threat_level"] = "high"
        elif "medium" in query:
            result["threat_level"] = "medium"

        # Override with explicit params
        result.update({k: v for k, v in params.items() if v is not None})
        return result

    def _extract_actor_params(self, query: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """Extract threat actor query parameters"""
        result = {"limit": params.get("limit", 10)}

        # Origin detection
        origins = {
            "russia": "Russia", "russian": "Russia",
            "china": "China", "chinese": "China",
            "north korea": "North Korea", "dprk": "North Korea",
            "iran": "Iran", "iranian": "Iran",
        }
        for key, value in origins.items():
            if key in query:
                result["origin"] = value
                break

        # Motivation
        if "espionage" in query or "spy" in query:
            result["motivation"] = "Espionage"
        elif "financial" in query or "money" in query or "ransomware" in query:
            result["motivation"] = "Financial Gain"
        elif "activist" in query or "hacktivism" in query:
            result["motivation"] = "Hacktivism"

        # Specific actor names
        actor_names = ["apt29", "apt41", "lazarus", "cozy bear", "fancy bear", "winnti"]
        for name in actor_names:
            if name in query:
                result["name"] = name
                break

        result.update({k: v for k, v in params.items() if v is not None})
        return result

    def _extract_value_to_enrich(self, query: str, params: Dict[str, Any]) -> str:
        """Extract a specific value to enrich from the query"""
        import re

        # Check params first
        if params.get("value"):
            return params["value"]

        # Try to find IP address
        ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        ip_match = re.search(ip_pattern, query)
        if ip_match:
            return ip_match.group()

        # Try to find domain
        domain_pattern = r'\b[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}\b'
        domain_match = re.search(domain_pattern, query)
        if domain_match:
            return domain_match.group()

        # Try to find hash (MD5, SHA1, SHA256)
        hash_pattern = r'\b[a-fA-F0-9]{32,64}\b'
        hash_match = re.search(hash_pattern, query)
        if hash_match:
            return hash_match.group()

        return ""

    def _format_iocs_response(self, result: Dict) -> str:
        """Format IOCs response"""
        iocs = result.get("iocs", [])

        response = f"""## Indicators of Compromise ({len(iocs)} found)
"""
        for ioc in iocs:
            threat_icon = "🔴" if ioc["threat_level"] == "critical" else "🟠" if ioc["threat_level"] == "high" else "🟡"
            response += f"\n{threat_icon} **{ioc['ioc_type']}**: `{ioc['value']}`\n"
            response += f"   - Threat Level: {ioc['threat_level'].upper()}\n"
            response += f"   - Hits: {ioc['hits']} | Source: {ioc['source']}\n"

        return response

    def _format_actors_response(self, result: Dict) -> str:
        """Format threat actors response"""
        actors = result.get("threat_actors", [])

        response = f"""## Threat Actors ({len(actors)} found)
"""
        for actor in actors:
            threat_icon = "🔴" if actor["threat_level"] == "critical" else "🟠" if actor["threat_level"] == "high" else "🟡"
            aliases = ", ".join(actor.get("aliases", []))
            response += f"\n{threat_icon} **{actor['name']}** ({aliases})\n"
            response += f"   - Origin: {actor['origin']}\n"
            response += f"   - Motivation: {actor['motivation']}\n"
            response += f"   - Threat Level: {actor['threat_level'].upper()}\n"

        return response

    def _format_enrichment_response(self, value: str, ioc_result: Dict) -> str:
        """Format enrichment response"""
        iocs = ioc_result.get("iocs", [])

        if not iocs:
            response = f"""## IOC Enrichment: `{value}`

**Status**: Not found in threat intelligence database

This indicator has not been previously observed or catalogued. Consider:
- Submitting to VirusTotal for analysis
- Checking against external threat feeds
- Monitoring for future activity
"""
        else:
            ioc = iocs[0]
            threat_icon = "🔴" if ioc["threat_level"] == "critical" else "🟠" if ioc["threat_level"] == "high" else "🟡"
            response = f"""## IOC Enrichment: `{value}`

{threat_icon} **Status**: FOUND - {ioc['threat_level'].upper()} threat

### Details
- **Type**: {ioc['ioc_type']}
- **Threat Level**: {ioc['threat_level'].upper()}
- **Historical Hits**: {ioc['hits']}
- **Source**: {ioc['source']}

### Recommendation
{"Immediate blocking recommended" if ioc['threat_level'] in ['critical', 'high'] else "Monitor and investigate further"}
"""

        return response

    def _get_suggestions(self, data: Dict[str, Any]) -> List[str]:
        """Generate follow-up suggestions based on results"""
        suggestions = []

        if data.get("iocs"):
            suggestions.append("Show me related threat actors")
            suggestions.append("What campaigns are associated with these IOCs?")
            suggestions.append("Export IOCs for blocking")

        if data.get("threat_actors"):
            actors = data["threat_actors"]
            if actors:
                suggestions.append(f"What TTPs does {actors[0]['name']} use?")
            suggestions.append("Show me IOCs associated with these actors")
            suggestions.append("Map to MITRE ATT&CK framework")

        if not suggestions:
            suggestions = [
                "Show me critical IOCs",
                "What threat actors are active?",
                "Enrich an IP address or domain"
            ]

        return suggestions[:3]
