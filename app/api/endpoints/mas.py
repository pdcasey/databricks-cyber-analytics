"""
MAS (Multi-Agent Supervisor) API Endpoints

These endpoints provide access to the Agent Bricks MAS system.
"""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from typing import Any, Dict, List, Optional
import logging

from ...agents import get_supervisor

logger = logging.getLogger(__name__)
router = APIRouter()


class MASQueryRequest(BaseModel):
    """Request model for MAS queries"""
    query: str = Field(..., description="Natural language query for the security agents")
    conversation_id: Optional[str] = Field(None, description="Optional conversation ID for context")
    user_id: Optional[str] = Field(None, description="Optional user ID")


class MASQueryResponse(BaseModel):
    """Response model for MAS queries"""
    success: bool
    content: str
    intent: str
    intent_confidence: float
    keywords: List[str]
    conversation_id: str
    bricks_used: List[Dict[str, Any]]
    tools_used: List[str]
    sql_queries: List[str]
    suggestions: List[str]
    data: Dict[str, Any]
    metrics: Dict[str, Any]
    total_processing_time_ms: float


class BrickInfo(BaseModel):
    """Information about an Agent Brick"""
    type: str
    name: str
    description: str
    capabilities: List[str]
    tools: List[str]
    genie_spaces: List[str]


class IntentClassificationRequest(BaseModel):
    """Request for intent classification only"""
    query: str


class IntentClassificationResponse(BaseModel):
    """Response for intent classification"""
    intent: str
    keywords: List[str]
    confidence: float


@router.post("/query", response_model=MASQueryResponse)
async def process_mas_query(request: MASQueryRequest):
    """
    Process a natural language query through the Multi-Agent Supervisor.

    The supervisor will:
    1. Classify your intent
    2. Select appropriate agent bricks
    3. Decompose the query into tasks
    4. Execute tasks (potentially in parallel)
    5. Synthesize and return results
    """
    try:
        supervisor = get_supervisor()
        result = await supervisor.process_query(
            query=request.query,
            conversation_id=request.conversation_id,
            user_id=request.user_id
        )

        return MASQueryResponse(
            success=result.get("success", False),
            content=result.get("content", ""),
            intent=result.get("intent", "general"),
            intent_confidence=result.get("intent_confidence", 0.0),
            keywords=result.get("keywords", []),
            conversation_id=result.get("conversation_id", ""),
            bricks_used=result.get("bricks_used", []),
            tools_used=result.get("tools_used", []),
            sql_queries=result.get("sql_queries", []),
            suggestions=result.get("suggestions", []),
            data=result.get("data", {}),
            metrics=result.get("metrics", {}),
            total_processing_time_ms=result.get("total_processing_time_ms", 0.0)
        )

    except Exception as e:
        logger.error(f"MAS query error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/bricks", response_model=List[BrickInfo])
async def get_available_bricks():
    """
    Get information about all available Agent Bricks.

    Returns details about each specialized agent including:
    - Type and name
    - Description
    - Capabilities
    - Available tools
    - Accessible Genie spaces
    """
    try:
        supervisor = get_supervisor()
        bricks = supervisor.get_available_bricks()
        return [BrickInfo(**brick) for brick in bricks]

    except Exception as e:
        logger.error(f"Error getting bricks: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/classify", response_model=IntentClassificationResponse)
async def classify_intent(request: IntentClassificationRequest):
    """
    Classify the intent of a query without executing it.

    Useful for understanding how the MAS will interpret a query
    before processing.
    """
    try:
        supervisor = get_supervisor()
        intent, keywords, confidence = supervisor.classify_intent(request.query)

        return IntentClassificationResponse(
            intent=intent.value,
            keywords=keywords,
            confidence=confidence
        )

    except Exception as e:
        logger.error(f"Intent classification error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/conversation/{conversation_id}")
async def get_conversation_history(conversation_id: str):
    """
    Get the conversation history for a session.

    Returns all queries and responses from the conversation.
    """
    try:
        supervisor = get_supervisor()
        history = supervisor.get_conversation_history(conversation_id)
        return {"conversation_id": conversation_id, "history": history}

    except Exception as e:
        logger.error(f"Error getting conversation: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/conversation/{conversation_id}")
async def clear_conversation(conversation_id: str):
    """Clear conversation history for a session."""
    try:
        supervisor = get_supervisor()
        cleared = supervisor.clear_conversation(conversation_id)
        return {"success": cleared, "conversation_id": conversation_id}

    except Exception as e:
        logger.error(f"Error clearing conversation: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/health")
async def mas_health_check():
    """
    Check the health of the MAS system.

    Returns status of all agent bricks.
    """
    try:
        supervisor = get_supervisor()
        bricks = supervisor.get_available_bricks()

        return {
            "status": "healthy",
            "bricks_loaded": len(bricks),
            "brick_names": [b["name"] for b in bricks],
            "capabilities_count": sum(len(b["capabilities"]) for b in bricks),
            "tools_count": sum(len(b["tools"]) for b in bricks)
        }

    except Exception as e:
        logger.error(f"Health check error: {e}")
        return {
            "status": "unhealthy",
            "error": str(e)
        }
