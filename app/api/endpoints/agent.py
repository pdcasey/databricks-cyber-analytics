"""
Agent API Endpoints.

Provides REST API for interacting with the Security Operations Agent.
"""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import Optional, List, Dict, Any

from ...services.agent_service import get_agent_service

router = APIRouter(prefix="/agent", tags=["agent"])


class AgentQueryRequest(BaseModel):
    """Request model for agent queries."""
    question: str
    agent_key: str = "security_operations"


class AgentQueryResponse(BaseModel):
    """Response model for agent queries."""
    status: str
    answer: str


class AgentInfo(BaseModel):
    """Agent information model."""
    key: str
    name: str
    description: str
    sample_questions: List[str]


@router.get("/agents", response_model=List[AgentInfo])
async def list_agents():
    """Get list of available agents."""
    service = get_agent_service()
    return service.get_agents()


@router.get("/agents/{agent_key}", response_model=AgentInfo)
async def get_agent(agent_key: str):
    """Get information about a specific agent."""
    service = get_agent_service()
    agent = service.get_agent_info(agent_key)
    if not agent:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_key}' not found")
    return agent


@router.post("/query", response_model=AgentQueryResponse)
async def query_agent(request: AgentQueryRequest):
    """
    Send a question to an agent and get a response.

    The agent will analyze the question and use its tools to query
    security data and provide an intelligent response.
    """
    service = get_agent_service()

    # Validate agent exists
    agent = service.get_agent_info(request.agent_key)
    if not agent:
        raise HTTPException(status_code=404, detail=f"Agent '{request.agent_key}' not found")

    # Query the agent
    result = await service.query_agent(request.agent_key, request.question)

    return AgentQueryResponse(
        status=result.get("status", "error"),
        answer=result.get("answer", "No response from agent."),
    )
