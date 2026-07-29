"""
Agent Bricks - Multi-Agent Supervisor (MAS) Architecture

This module implements a composable agent framework for security operations,
with specialized "Agent Bricks" orchestrated by a Supervisor Agent.

Architecture:
    - Supervisor Agent: Orchestrates task decomposition and agent routing
    - Agent Bricks: Specialized agents (SOC Analyst, Threat Hunter, Intel Analyst, etc.)
    - Tool Bricks: Reusable tools (SQL, Genie, Notifications, etc.)
    - Genie Bricks: Natural language to SQL via Databricks Genie Spaces
"""

from .supervisor import SupervisorAgent, get_supervisor
from .bricks import (
    AgentBrick,
    BrickResult,
    BrickContext,
    SOCAnalystBrick,
    IntelAnalystBrick,
    ThreatHunterBrick,
    IncidentResponderBrick,
)

__all__ = [
    "SupervisorAgent",
    "get_supervisor",
    "AgentBrick",
    "BrickResult",
    "BrickContext",
    "SOCAnalystBrick",
    "IntelAnalystBrick",
    "ThreatHunterBrick",
    "IncidentResponderBrick",
]
