"""
Base classes for Agent Bricks

This module defines the foundational types and abstract base class
for all Agent Bricks in the MAS architecture.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Union
import logging

logger = logging.getLogger(__name__)


class TaskStatus(str, Enum):
    """Status of a task in the execution pipeline"""
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"


class BrickType(str, Enum):
    """Types of Agent Bricks"""
    SOC_ANALYST = "soc_analyst"
    THREAT_HUNTER = "threat_hunter"
    INTEL_ANALYST = "intel_analyst"
    INCIDENT_RESPONDER = "incident_responder"
    COMPLIANCE_AUDITOR = "compliance_auditor"
    GENIE = "genie"


class IntentType(str, Enum):
    """Types of user intents that can be classified"""
    TRIAGE = "triage"
    INVESTIGATE = "investigate"
    HUNT = "hunt"
    REPORT = "report"
    RESPOND = "respond"
    COMPLIANCE = "compliance"
    ENRICH = "enrich"
    GENERAL = "general"


@dataclass
class Tool:
    """Definition of a tool that an agent can use"""
    name: str
    description: str
    function: Callable
    parameters: Dict[str, Any] = field(default_factory=dict)
    required_params: List[str] = field(default_factory=list)

    async def execute(self, **kwargs) -> Any:
        """Execute the tool with given parameters"""
        # Validate required parameters
        for param in self.required_params:
            if param not in kwargs:
                raise ValueError(f"Missing required parameter: {param}")

        # Execute the function
        if callable(self.function):
            import asyncio
            if asyncio.iscoroutinefunction(self.function):
                return await self.function(**kwargs)
            else:
                return self.function(**kwargs)
        raise ValueError("Tool function is not callable")


@dataclass
class Task:
    """A task to be executed by an Agent Brick"""
    id: str
    description: str
    intent: IntentType
    target_brick: Optional[BrickType] = None
    parameters: Dict[str, Any] = field(default_factory=dict)
    dependencies: List[str] = field(default_factory=list)  # Task IDs this depends on
    status: TaskStatus = TaskStatus.PENDING
    result: Optional[Any] = None
    error: Optional[str] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None

    @property
    def duration_ms(self) -> Optional[float]:
        """Calculate task duration in milliseconds"""
        if self.started_at and self.completed_at:
            return (self.completed_at - self.started_at).total_seconds() * 1000
        return None


@dataclass
class BrickContext:
    """Context passed to agent bricks during execution"""
    user_query: str
    conversation_id: Optional[str] = None
    user_id: Optional[str] = None
    session_data: Dict[str, Any] = field(default_factory=dict)
    previous_results: Dict[str, Any] = field(default_factory=dict)  # Results from dependent tasks
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class BrickResult:
    """Result from an Agent Brick execution"""
    brick_name: str
    task_id: str
    success: bool
    content: str  # Natural language response
    data: Dict[str, Any] = field(default_factory=dict)  # Structured data
    sql_queries: List[str] = field(default_factory=list)  # SQL queries executed
    tools_used: List[str] = field(default_factory=list)  # Tools that were invoked
    confidence: float = 1.0  # Confidence score 0-1
    suggestions: List[str] = field(default_factory=list)  # Follow-up suggestions
    error: Optional[str] = None
    execution_time_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for API responses"""
        return {
            "brick_name": self.brick_name,
            "task_id": self.task_id,
            "success": self.success,
            "content": self.content,
            "data": self.data,
            "sql_queries": self.sql_queries,
            "tools_used": self.tools_used,
            "confidence": self.confidence,
            "suggestions": self.suggestions,
            "error": self.error,
            "execution_time_ms": self.execution_time_ms,
        }


@dataclass
class ExecutionPlan:
    """Plan for executing multiple tasks across bricks"""
    id: str
    tasks: List[Task]
    execution_order: List[List[str]]  # List of parallel task groups (by task ID)
    estimated_duration_ms: float = 0.0
    created_at: datetime = field(default_factory=datetime.utcnow)

    def get_next_tasks(self, completed_task_ids: set) -> List[Task]:
        """Get the next batch of tasks that can be executed in parallel"""
        for task_group in self.execution_order:
            # Check if all tasks in previous groups are complete
            pending_in_group = [
                tid for tid in task_group
                if tid not in completed_task_ids
            ]
            if pending_in_group:
                # Return tasks from this group that haven't been completed
                return [t for t in self.tasks if t.id in pending_in_group]
        return []


class AgentBrick(ABC):
    """
    Abstract base class for all Agent Bricks.

    An Agent Brick is a specialized agent that handles specific types
    of security operations tasks. Each brick has:
    - A set of tools it can use
    - A set of Genie spaces it can query
    - A list of capabilities it provides
    """

    # Class attributes to be overridden by subclasses
    brick_type: BrickType
    name: str
    description: str
    # If set, the brick delegates answer generation to this Model Serving endpoint
    # (a real deployed agent) and only falls back to local tool logic on failure.
    serving_endpoint: Optional[str] = None

    def __init__(self):
        self.tools: Dict[str, Tool] = {}
        self.genie_spaces: List[str] = []
        self.capabilities: List[str] = []
        self._setup_tools()
        self._setup_capabilities()

    @abstractmethod
    def _setup_tools(self) -> None:
        """Initialize the tools available to this brick"""
        pass

    @abstractmethod
    def _setup_capabilities(self) -> None:
        """Define the capabilities this brick provides"""
        pass

    async def execute(self, task: Task, context: BrickContext) -> BrickResult:
        """
        Execute a task. If this brick is backed by a deployed agent endpoint,
        delegate to it and return its answer; otherwise (or if the endpoint call
        fails) run the local tool logic in `_execute_local`.
        """
        if self.serving_endpoint:
            start = datetime.utcnow()
            try:
                answer = await self._invoke_endpoint(context.user_query)
                if answer and answer.strip():
                    return BrickResult(
                        brick_name=self.name,
                        task_id=task.id,
                        success=True,
                        content=answer,
                        data={"agent_endpoint": self.serving_endpoint},
                        tools_used=[f"serving:{self.serving_endpoint}"],
                        confidence=0.9,
                        suggestions=[],
                        execution_time_ms=(datetime.utcnow() - start).total_seconds() * 1000,
                    )
                logger.warning(f"[{self.name}] endpoint '{self.serving_endpoint}' returned empty; using local tools")
            except Exception as e:
                logger.warning(
                    f"[{self.name}] serving endpoint '{self.serving_endpoint}' failed, "
                    f"falling back to local tools: {e}"
                )
        return await self._execute_local(task, context)

    @abstractmethod
    async def _execute_local(self, task: Task, context: BrickContext) -> BrickResult:
        """
        Execute a task using this brick's local tools (the fallback path when no
        serving endpoint is configured or the endpoint call fails).

        Args:
            task: The task to execute
            context: Execution context with user query and previous results

        Returns:
            BrickResult with the execution outcome
        """
        pass

    async def _invoke_endpoint(self, query: str) -> str:
        """Query the brick's Model Serving agent endpoint (off the event loop)."""
        import asyncio
        return await asyncio.to_thread(self._invoke_endpoint_sync, query)

    def _invoke_endpoint_sync(self, query: str) -> str:
        """Blocking call to the serving endpoint via the SDK (uses app OAuth)."""
        from databricks.sdk import WorkspaceClient

        w = WorkspaceClient()
        resp = w.serving_endpoints.query(
            name=self.serving_endpoint,
            inputs={"question": query},
        )
        return self._extract_answer(getattr(resp, "predictions", None))

    @staticmethod
    def _extract_answer(preds: Any) -> str:
        """Pull the answer string out of the pyfunc predictions payload."""
        if preds is None:
            return ""
        if isinstance(preds, list):
            if not preds:
                return ""
            first = preds[0]
            if isinstance(first, dict):
                return str(first.get("answer") or next(iter(first.values()), ""))
            return str(first)
        if isinstance(preds, dict):
            answer = preds.get("answer", preds)
            if isinstance(answer, dict):
                return str(next(iter(answer.values()), ""))
            if isinstance(answer, list):
                return str(answer[0]) if answer else ""
            return str(answer)
        return str(preds)

    def can_handle(self, intent: IntentType, keywords: List[str]) -> float:
        """
        Determine if this brick can handle the given intent.

        Args:
            intent: The classified intent type
            keywords: Keywords extracted from the user query

        Returns:
            Confidence score 0-1 for handling this request
        """
        # Base implementation - subclasses should override for specific logic
        return 0.0

    def get_capabilities(self) -> List[str]:
        """Return the list of capabilities this brick provides"""
        return self.capabilities

    def get_tools(self) -> Dict[str, Tool]:
        """Return the tools available to this brick"""
        return self.tools

    def add_tool(self, tool: Tool) -> None:
        """Add a tool to this brick"""
        self.tools[tool.name] = tool

    async def use_tool(self, tool_name: str, **kwargs) -> Any:
        """Execute a specific tool by name"""
        if tool_name not in self.tools:
            raise ValueError(f"Tool '{tool_name}' not found in {self.name}")

        tool = self.tools[tool_name]
        logger.info(f"[{self.name}] Using tool: {tool_name}")
        return await tool.execute(**kwargs)

    def get_info(self) -> Dict[str, Any]:
        """Get brick information for API responses"""
        return {
            "type": self.brick_type.value,
            "name": self.name,
            "description": self.description,
            "capabilities": self.capabilities,
            "tools": list(self.tools.keys()),
            "genie_spaces": self.genie_spaces,
        }
