"""
Genie Service - Databricks Genie Space Integration.

Provides natural language query capabilities against security data
using Databricks Genie Spaces.
"""
import os
import logging
from typing import Dict, Any, Optional, List
from datetime import timedelta

logger = logging.getLogger(__name__)

# Genie Space configuration for CyberAnalytics
GENIE_SPACES = {
    "security_operations": {
        "id": "<GENIE_SPACE_ID_SECURITY_OPS>",
        "name": "Security Operations",
        "description": "Query security alerts, notable events, and investigations. Ask about alert volumes, triage status, and SOC workload."
    },
    "threat_intelligence": {
        "id": "<GENIE_SPACE_ID_THREAT_INTEL>",
        "name": "Threat Intelligence",
        "description": "Query IOCs, threat actor profiles, and intelligence feed status. Ask about malicious IPs, domains, APT groups."
    },
    "security_metrics": {
        "id": "<GENIE_SPACE_ID_SECURITY_METRICS>",
        "name": "Security Analytics",
        "description": "Query security KPIs, metrics trends, threat hunting stats, and risk profiles. Ask about MTTD, MTTR, compliance."
    },
    "data_platform": {
        "id": "<GENIE_SPACE_ID_DATA_PLATFORM>",
        "name": "Data Platform",
        "description": "Query data source health, ingestion volumes, and pipeline latency. Ask about source status and volumes."
    }
}

# Sample questions for each space (designed for good visualizations)
SAMPLE_QUESTIONS = {
    "security_operations": [
        "Show count of alerts by urgency level as a pie chart",
        "What's the distribution of notable events by security domain?",
        "Show investigations grouped by status",
        "Count alerts by source system",
        "How many events per hour today?",
    ],
    "threat_intelligence": [
        "Show IOC count by type as a bar chart",
        "What's the distribution of threat actors by origin country?",
        "Show top 10 IOCs by hit count",
        "Count threat actors by threat level",
        "Show intelligence feeds by indicator count",
    ],
    "security_metrics": [
        "Show risk profile scores by category",
        "What's the threat hunting detection vs resolution by category?",
        "Show network segments by risk score",
        "Display compliance scores across network segments",
        "Show KPIs grouped by category",
    ],
    "data_platform": [
        "Show data volume by category as a pie chart",
        "What's the latency distribution across data sources?",
        "Count data sources by status",
        "Show top 5 data sources by volume",
        "Display sources grouped by category",
    ]
}


class GenieService:
    """Service for interacting with Databricks Genie Spaces."""

    def __init__(self):
        self._workspace_client = None
        self.databricks_host = os.environ.get("DATABRICKS_HOST")
        self.databricks_token = os.environ.get("DATABRICKS_TOKEN")

        # Check for explicit token or SDK auto-auth
        self._has_explicit_auth = bool(self.databricks_token and self.databricks_host)

        logger.info(f"GenieService initialized. Explicit auth: {self._has_explicit_auth}")

    @property
    def workspace_client(self):
        """Lazy initialization of WorkspaceClient."""
        if self._workspace_client is None:
            try:
                from databricks.sdk import WorkspaceClient

                if self._has_explicit_auth:
                    logger.info("Creating WorkspaceClient with explicit token")
                    self._workspace_client = WorkspaceClient(
                        host=self.databricks_host,
                        token=self.databricks_token
                    )
                else:
                    # Let SDK auto-discover credentials (Databricks Apps runtime)
                    # Pass host if available to help with discovery
                    logger.info(f"Creating WorkspaceClient with auto-discovery, host={self.databricks_host}")
                    if self.databricks_host:
                        self._workspace_client = WorkspaceClient(host=self.databricks_host)
                    else:
                        self._workspace_client = WorkspaceClient()
                    logger.info(f"WorkspaceClient created successfully")

            except Exception as e:
                logger.error(f"Failed to create WorkspaceClient: {e}", exc_info=True)
                raise

        return self._workspace_client

    def get_spaces(self) -> List[Dict[str, Any]]:
        """Get list of available Genie Spaces."""
        spaces = []
        for key, space in GENIE_SPACES.items():
            spaces.append({
                "key": key,
                "id": space["id"],
                "name": space["name"],
                "description": space["description"],
                "sample_questions": SAMPLE_QUESTIONS.get(key, [])
            })
        return spaces

    def get_space_info(self, space_key: str) -> Optional[Dict[str, Any]]:
        """Get info about a specific Genie Space."""
        space = GENIE_SPACES.get(space_key)
        if not space:
            return None
        return {
            "key": space_key,
            "id": space["id"],
            "name": space["name"],
            "description": space["description"],
            "sample_questions": SAMPLE_QUESTIONS.get(space_key, [])
        }

    async def send_message(
        self,
        space_key: str,
        message: str,
        conversation_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Send a message to a Genie Space and get a response.

        Args:
            space_key: Key identifying the Genie Space
            message: Natural language message/question
            conversation_id: Optional ID to continue an existing conversation

        Returns:
            Dict with status, content, sql, results, conversation_id
        """
        space = GENIE_SPACES.get(space_key)
        if not space:
            return {
                "status": "error",
                "content": f"Unknown space: {space_key}",
                "conversation_id": None
            }

        space_id = space["id"]
        logger.info(f"Sending message to Genie Space '{space_key}' (ID: {space_id})")

        try:
            if conversation_id:
                # Continue existing conversation
                result = await self._continue_conversation(space_id, conversation_id, message)
            else:
                # Start new conversation
                result = await self._start_conversation(space_id, message)

            return result

        except Exception as e:
            logger.error(f"Error communicating with Genie Space: {e}", exc_info=True)
            # Re-raise the exception - don't silently fall back to mock data
            # This allows proper error handling in the UI
            raise Exception(f"Failed to communicate with Genie Space: {str(e)}")

    async def _start_conversation(self, space_id: str, message: str) -> Dict[str, Any]:
        """Start a new conversation with Genie."""
        import asyncio

        logger.info(f"Starting new Genie conversation in space {space_id}")

        try:
            # Run synchronous SDK call in thread pool
            def _sync_start():
                wait_obj = self.workspace_client.genie.start_conversation(
                    space_id=space_id,
                    content=message
                )
                return wait_obj.result(timeout=timedelta(seconds=60))

            loop = asyncio.get_event_loop()
            result = await loop.run_in_executor(None, _sync_start)

            return self._extract_response(result, message)

        except Exception as e:
            logger.error(f"Error starting Genie conversation: {e}")
            raise

    async def _continue_conversation(
        self,
        space_id: str,
        conversation_id: str,
        message: str
    ) -> Dict[str, Any]:
        """Continue an existing conversation with Genie."""
        import asyncio

        logger.info(f"Continuing Genie conversation {conversation_id}")

        try:
            def _sync_continue():
                result = self.workspace_client.genie.create_message_and_wait(
                    space_id=space_id,
                    conversation_id=conversation_id,
                    content=message,
                    timeout=timedelta(seconds=60)
                )
                return result

            loop = asyncio.get_event_loop()
            result = await loop.run_in_executor(None, _sync_continue)

            return self._extract_response(result, message, conversation_id)

        except Exception as e:
            logger.error(f"Error continuing Genie conversation: {e}")
            raise

    def _extract_response(
        self,
        result: Any,
        original_message: str,
        conversation_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Extract response data from Genie result."""
        response = {
            "status": "success",
            "content": "",
            "sql": None,
            "results": None,
            "conversation_id": conversation_id,
            "attachments": [],
            "suggested_questions": []
        }

        try:
            # Extract conversation_id if not provided
            if not conversation_id and hasattr(result, 'conversation_id'):
                response["conversation_id"] = result.conversation_id

            # Extract message content from attachments
            if hasattr(result, 'attachments') and result.attachments:
                for attachment in result.attachments:
                    # Text attachments
                    if hasattr(attachment, 'text') and attachment.text:
                        if hasattr(attachment.text, 'content'):
                            response["content"] += attachment.text.content + "\n"
                        response["attachments"].append({
                            "type": "text",
                            "content": getattr(attachment.text, 'content', str(attachment.text))
                        })

                    # Query attachments (SQL)
                    if hasattr(attachment, 'query') and attachment.query:
                        query = attachment.query
                        if hasattr(query, 'query'):
                            response["sql"] = query.query

                        # Fetch query results using statement_id
                        if hasattr(query, 'statement_id') and query.statement_id:
                            response["results"] = self._fetch_query_results_by_statement_id(query.statement_id)

                        # Get description if available
                        query_description = getattr(query, 'description', None)

                        response["attachments"].append({
                            "type": "query",
                            "sql": response["sql"],
                            "description": query_description
                        })

                    # Suggested questions attachment
                    if hasattr(attachment, 'suggested_questions') and attachment.suggested_questions:
                        sq = attachment.suggested_questions
                        if hasattr(sq, 'questions') and sq.questions:
                            response["suggested_questions"] = list(sq.questions)
                            logger.info(f"Found {len(response['suggested_questions'])} suggested questions")

            # Clean up content
            response["content"] = response["content"].strip()

            # If no text content, try to use query description
            if not response["content"]:
                for att in response["attachments"]:
                    if att.get("type") == "query" and att.get("description"):
                        response["content"] = att["description"]
                        break

            # If still no content, generate a summary from results
            if not response["content"] and response["results"]:
                row_count = response["results"].get("row_count", 0)
                col_count = len(response["results"].get("columns", []))
                response["content"] = f"Found {row_count:,} rows with {col_count} columns."

            # Fallback
            if not response["content"]:
                response["content"] = "Query executed successfully."

        except Exception as e:
            logger.error(f"Error extracting Genie response: {e}")
            response["content"] = f"Received response but had trouble parsing it: {str(e)}"

        return response

    def _fetch_query_results_by_statement_id(self, statement_id: str) -> Optional[Dict[str, Any]]:
        """Fetch and parse query results from statement execution by statement ID."""
        try:
            logger.info(f"Fetching results for statement {statement_id}")

            stmt_response = self.workspace_client.statement_execution.get_statement(statement_id)

            if not stmt_response:
                logger.warning(f"No response for statement {statement_id}")
                return None

            # Check if query succeeded
            if hasattr(stmt_response, 'status') and stmt_response.status:
                state = str(stmt_response.status.state) if stmt_response.status.state else ""
                if "FAILED" in state or "CANCELED" in state:
                    logger.warning(f"Statement {statement_id} failed with state: {state}")
                    return None

            if not hasattr(stmt_response, 'result') or not stmt_response.result:
                logger.warning(f"No result data for statement {statement_id}")
                return None

            result = stmt_response.result
            manifest = stmt_response.manifest if hasattr(stmt_response, 'manifest') else None

            # Extract columns
            columns = []
            if manifest and hasattr(manifest, 'schema') and manifest.schema:
                schema = manifest.schema
                if hasattr(schema, 'columns') and schema.columns:
                    columns = [
                        {"name": col.name, "type": str(getattr(col, 'type_name', 'STRING'))}
                        for col in schema.columns
                    ]

            # Extract rows
            rows = []
            if hasattr(result, 'data_array') and result.data_array:
                rows = result.data_array

            logger.info(f"Fetched {len(rows)} rows with {len(columns)} columns")

            return {
                "columns": columns,
                "rows": rows,
                "row_count": len(rows)
            }

        except Exception as e:
            logger.error(f"Error fetching query results: {e}", exc_info=True)
            return None


# Global singleton
_genie_service: Optional[GenieService] = None


def get_genie_service() -> GenieService:
    """Get or create the global GenieService instance."""
    global _genie_service
    if _genie_service is None:
        _genie_service = GenieService()
    return _genie_service
