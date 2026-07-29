"""
Genie API Endpoints

Provides natural language query capabilities against security data
using Databricks Genie Spaces.
"""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import List, Optional, Dict, Any
import logging

from app.services.genie_service import get_genie_service

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/genie", tags=["genie"])


# =============================================================================
# Request/Response Models
# =============================================================================

class GenieSpace(BaseModel):
    """Genie Space info"""
    key: str
    id: str
    name: str
    description: str
    sample_questions: List[str]


class SendMessageRequest(BaseModel):
    """Request to send a message to Genie"""
    space_key: str
    message: str
    conversation_id: Optional[str] = None


class QueryResult(BaseModel):
    """Query results from Genie"""
    columns: List[Dict[str, str]]
    rows: List[List[Any]]
    row_count: int


class GenieAttachment(BaseModel):
    """Attachment in a Genie response"""
    type: str
    content: Optional[str] = None
    sql: Optional[str] = None
    description: Optional[str] = None


class SendMessageResponse(BaseModel):
    """Response from sending a message to Genie"""
    status: str
    content: str
    sql: Optional[str] = None
    results: Optional[QueryResult] = None
    conversation_id: Optional[str] = None
    attachments: List[GenieAttachment] = []
    suggested_questions: List[str] = []


class SpacesResponse(BaseModel):
    """List of available Genie spaces"""
    spaces: List[GenieSpace]


# =============================================================================
# API Endpoints
# =============================================================================

@router.get("/spaces", response_model=SpacesResponse)
async def get_genie_spaces():
    """
    Get list of available Genie Spaces.

    Returns all configured Genie Spaces that users can query.
    """
    try:
        service = get_genie_service()
        spaces = service.get_spaces()
        return SpacesResponse(
            spaces=[
                GenieSpace(
                    key=s["key"],
                    id=s["id"],
                    name=s["name"],
                    description=s["description"],
                    sample_questions=s["sample_questions"]
                )
                for s in spaces
            ]
        )
    except Exception as e:
        logger.error(f"Error getting Genie spaces: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/spaces/{space_key}", response_model=GenieSpace)
async def get_space_info(space_key: str):
    """
    Get information about a specific Genie Space.

    Args:
        space_key: The key identifying the Genie Space
    """
    try:
        service = get_genie_service()
        space = service.get_space_info(space_key)
        if not space:
            raise HTTPException(status_code=404, detail=f"Space not found: {space_key}")
        return GenieSpace(
            key=space["key"],
            id=space["id"],
            name=space["name"],
            description=space["description"],
            sample_questions=space["sample_questions"]
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting space info: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/send-message", response_model=SendMessageResponse)
async def send_message(request: SendMessageRequest):
    """
    Send a natural language message to a Genie Space.

    Sends the user's question to the specified Genie Space and returns
    the AI-generated response, including any SQL queries executed and
    their results.

    Args:
        request: Contains space_key, message, and optional conversation_id

    Returns:
        Response with content, SQL (if any), query results, and conversation_id
    """
    try:
        service = get_genie_service()
        result = await service.send_message(
            space_key=request.space_key,
            message=request.message,
            conversation_id=request.conversation_id
        )

        # Build response
        response = SendMessageResponse(
            status=result["status"],
            content=result["content"],
            sql=result.get("sql"),
            conversation_id=result.get("conversation_id"),
            attachments=[
                GenieAttachment(
                    type=att["type"],
                    content=att.get("content"),
                    sql=att.get("sql"),
                    description=att.get("description")
                )
                for att in result.get("attachments", [])
            ]
        )

        # Add query results if present
        if result.get("results"):
            response.results = QueryResult(
                columns=result["results"]["columns"],
                rows=result["results"]["rows"],
                row_count=result["results"]["row_count"]
            )

        # Add suggested questions if present
        if result.get("suggested_questions"):
            response.suggested_questions = result["suggested_questions"]

        return response

    except Exception as e:
        logger.error(f"Error sending message to Genie: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/health")
async def genie_health():
    """
    Check Genie service health.

    Verifies that the Genie service is initialized and can connect
    to Databricks.
    """
    try:
        service = get_genie_service()
        spaces = service.get_spaces()

        return {
            "status": "healthy",
            "spaces_available": len(spaces),
            "databricks_connected": service._workspace_client is not None or service._has_explicit_auth
        }
    except Exception as e:
        logger.error(f"Genie health check failed: {e}")
        return {
            "status": "unhealthy",
            "error": str(e)
        }
