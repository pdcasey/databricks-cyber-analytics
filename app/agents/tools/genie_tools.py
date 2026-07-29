"""
Genie Tools for Agent Bricks

These tools interface with Databricks Genie Spaces for natural language
data exploration.
"""

import logging
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)

# Import the existing Genie service
try:
    from app.services.genie_service import get_genie_service
    GENIE_AVAILABLE = True
except ImportError:
    GENIE_AVAILABLE = False
    logger.warning("Genie service not available")


async def genie_query(
    space_key: str,
    question: str,
    conversation_id: Optional[str] = None
) -> Dict[str, Any]:
    """
    Send a natural language query to a Genie Space.

    Args:
        space_key: The Genie space to query (security_operations, threat_intelligence, etc.)
        question: Natural language question
        conversation_id: Optional conversation ID for multi-turn queries

    Returns:
        Dictionary with Genie response including content, SQL, and results
    """
    logger.info(f"Genie query to {space_key}: {question}")

    if not GENIE_AVAILABLE:
        # Return mock response for development
        return _get_mock_genie_response(space_key, question)

    try:
        genie_service = get_genie_service()
        response = await genie_service.send_message(
            space_key=space_key,
            message=question,
            conversation_id=conversation_id
        )

        return {
            "success": True,
            "space_key": space_key,
            "question": question,
            "content": response.get("content", ""),
            "sql": response.get("sql"),
            "results": response.get("results"),
            "conversation_id": response.get("conversation_id"),
            "suggested_questions": response.get("suggested_questions", []),
        }

    except Exception as e:
        logger.error(f"Genie query failed: {e}")
        return {
            "success": False,
            "space_key": space_key,
            "question": question,
            "error": str(e),
            "content": f"Error querying Genie: {str(e)}",
        }


def _get_mock_genie_response(space_key: str, question: str) -> Dict[str, Any]:
    """Generate mock Genie response for development"""

    mock_responses = {
        "security_operations": {
            "content": "Based on the security operations data, I found 5 critical alerts and 12 high priority alerts. "
                      "The majority are from CrowdStrike (40%) and Azure AD (30%). "
                      "There are 3 active investigations, with 1 critical investigation requiring immediate attention.",
            "sql": "SELECT urgency, COUNT(*) as count FROM ice_cyber.cyberanalytics.alerts GROUP BY urgency",
            "results": {
                "columns": [{"name": "urgency", "type": "string"}, {"name": "count", "type": "int"}],
                "rows": [["critical", 5], ["high", 12], ["medium", 8], ["low", 3]],
                "row_count": 4
            }
        },
        "threat_intelligence": {
            "content": "I found 45 active IOCs in the threat intelligence database. "
                      "The most common types are IP addresses (60%) and domains (25%). "
                      "3 IOCs are associated with known APT groups: APT29, APT41, and Lazarus Group.",
            "sql": "SELECT ioc_type, COUNT(*) as count FROM ice_cyber.cyberanalytics.iocs GROUP BY ioc_type",
            "results": {
                "columns": [{"name": "ioc_type", "type": "string"}, {"name": "count", "type": "int"}],
                "rows": [["IP", 27], ["Domain", 11], ["Hash", 5], ["URL", 2]],
                "row_count": 4
            }
        },
        "security_metrics": {
            "content": "Current security metrics show MTTD at 4.2 hours (target: 6 hours) and MTTR at 12.5 hours. "
                      "Detection rate is 94% and false positive rate is 8.5%. "
                      "Overall risk score is Medium at 62/100.",
            "sql": "SELECT metric_name, metric_value FROM ice_cyber.cyberanalytics.security_metrics ORDER BY metric_date DESC LIMIT 10",
            "results": {
                "columns": [{"name": "metric_name", "type": "string"}, {"name": "metric_value", "type": "float"}],
                "rows": [["mttd", 4.2], ["mttr", 12.5], ["detection_rate", 94], ["false_positive_rate", 8.5]],
                "row_count": 4
            }
        },
        "data_platform": {
            "content": "All 22 data sources are healthy and ingesting data. "
                      "Total daily ingestion volume is 45 TB across Cloud (40%), Endpoint (35%), Network (15%), and Identity (10%).",
            "sql": "SELECT category, SUM(volume_tb_per_day) as total_volume FROM ice_cyber.cyberanalytics.data_sources GROUP BY category",
            "results": {
                "columns": [{"name": "category", "type": "string"}, {"name": "total_volume", "type": "float"}],
                "rows": [["Cloud", 18], ["Endpoint", 15.75], ["Network", 6.75], ["Identity", 4.5]],
                "row_count": 4
            }
        }
    }

    response = mock_responses.get(space_key, mock_responses["security_operations"])

    return {
        "success": True,
        "space_key": space_key,
        "question": question,
        "content": response["content"],
        "sql": response["sql"],
        "results": response["results"],
        "conversation_id": "mock-conv-123",
        "suggested_questions": [
            "Show me the trend over the last 7 days",
            "Which sources have the highest volume?",
            "What are the top threats by category?"
        ],
    }
