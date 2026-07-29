"""
Supervisor Agent for Multi-Agent System (MAS)

The Supervisor Agent orchestrates the Agent Bricks:
- Classifies user intents
- Decomposes complex queries into tasks
- Routes tasks to appropriate bricks
- Aggregates and synthesizes results
"""

import asyncio
import logging
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from .bricks.base import (
    AgentBrick, BrickContext, BrickResult, BrickType, ExecutionPlan,
    IntentType, Task, TaskStatus
)
from .bricks import (
    SOCAnalystBrick, IntelAnalystBrick, ThreatHunterBrick, IncidentResponderBrick
)

logger = logging.getLogger(__name__)


# Intent classification keywords
INTENT_KEYWORDS = {
    IntentType.TRIAGE: [
        "triage", "prioritize", "alert", "alerts", "queue", "new", "pending",
        "workload", "shift", "handoff", "status", "review"
    ],
    IntentType.INVESTIGATE: [
        "investigate", "investigation", "dig", "analyze", "look into",
        "what happened", "root cause", "scope", "affected"
    ],
    IntentType.HUNT: [
        "hunt", "hunting", "search", "find", "detect", "anomaly", "suspicious",
        "lateral", "c2", "beacon", "exfil", "mitre", "att&ck"
    ],
    IntentType.REPORT: [
        "report", "summary", "summarize", "overview", "dashboard", "metrics",
        "statistics", "trend", "performance"
    ],
    IntentType.RESPOND: [
        "respond", "response", "incident", "contain", "containment", "remediate",
        "playbook", "eradicate", "recover", "breach"
    ],
    IntentType.COMPLIANCE: [
        "compliance", "audit", "regulation", "policy", "framework", "control",
        "requirement", "standard"
    ],
    IntentType.ENRICH: [
        "enrich", "lookup", "ioc", "indicator", "threat actor", "apt",
        "intelligence", "reputation", "hash", "domain", "ip"
    ],
}


class SupervisorAgent:
    """
    Supervisor Agent - Orchestrates the Multi-Agent System

    Responsibilities:
    1. Intent Classification - Understand what the user wants
    2. Task Decomposition - Break complex queries into subtasks
    3. Brick Selection - Choose the right agent(s) for each task
    4. Execution Orchestration - Run tasks in parallel where possible
    5. Result Synthesis - Combine results into coherent response
    """

    def __init__(self):
        # Initialize all Agent Bricks
        self.bricks: Dict[BrickType, AgentBrick] = {
            BrickType.SOC_ANALYST: SOCAnalystBrick(),
            BrickType.INTEL_ANALYST: IntelAnalystBrick(),
            BrickType.THREAT_HUNTER: ThreatHunterBrick(),
            BrickType.INCIDENT_RESPONDER: IncidentResponderBrick(),
        }

        # Track conversation context
        self.conversation_history: Dict[str, List[Dict]] = {}

        logger.info(f"Supervisor Agent initialized with {len(self.bricks)} bricks")

    def get_available_bricks(self) -> List[Dict[str, Any]]:
        """Get information about all available bricks"""
        return [brick.get_info() for brick in self.bricks.values()]

    def classify_intent(self, query: str) -> Tuple[IntentType, List[str], float]:
        """
        Classify the user's intent from their query.

        Returns:
            Tuple of (primary_intent, extracted_keywords, confidence)
        """
        query_lower = query.lower()
        keywords_found = []
        intent_scores: Dict[IntentType, float] = {}

        # Score each intent based on keyword matches
        for intent, keywords in INTENT_KEYWORDS.items():
            matches = [kw for kw in keywords if kw in query_lower]
            if matches:
                keywords_found.extend(matches)
                intent_scores[intent] = len(matches) / len(keywords)

        if not intent_scores:
            return IntentType.GENERAL, keywords_found, 0.5

        # Get the highest scoring intent
        primary_intent = max(intent_scores, key=intent_scores.get)
        confidence = min(intent_scores[primary_intent] * 2, 1.0)  # Scale up confidence

        return primary_intent, list(set(keywords_found)), confidence

    def select_bricks(
        self, intent: IntentType, keywords: List[str]
    ) -> List[Tuple[AgentBrick, float]]:
        """
        Select appropriate bricks for the given intent.

        Returns:
            List of (brick, confidence) tuples sorted by confidence
        """
        brick_scores = []

        for brick in self.bricks.values():
            confidence = brick.can_handle(intent, keywords)
            if confidence > 0.3:  # Minimum threshold
                brick_scores.append((brick, confidence))

        # Sort by confidence descending
        brick_scores.sort(key=lambda x: x[1], reverse=True)
        return brick_scores

    def decompose_query(
        self, query: str, intent: IntentType, keywords: List[str]
    ) -> List[Task]:
        """
        Decompose a complex query into subtasks.

        For simple queries, returns a single task.
        For complex queries, returns multiple tasks with dependencies.
        """
        tasks = []
        task_id_base = str(uuid.uuid4())[:8]

        # Check for compound queries (AND, then, also, etc.)
        compound_indicators = ["and also", "and then", "additionally", "also"]
        is_compound = any(ind in query.lower() for ind in compound_indicators)

        if is_compound:
            # Split into multiple tasks
            # For now, create a primary task and a follow-up
            tasks.append(Task(
                id=f"{task_id_base}-1",
                description=query,
                intent=intent,
                parameters={"keywords": keywords}
            ))
        else:
            # Single task
            tasks.append(Task(
                id=f"{task_id_base}-1",
                description=query,
                intent=intent,
                parameters={"keywords": keywords}
            ))

        return tasks

    def create_execution_plan(
        self,
        tasks: List[Task],
        selected_bricks: List[Tuple[AgentBrick, float]]
    ) -> ExecutionPlan:
        """
        Create an execution plan for the tasks.

        Determines which tasks can run in parallel and assigns bricks.
        """
        plan_id = str(uuid.uuid4())[:8]

        # Assign bricks to tasks
        for task in tasks:
            if selected_bricks:
                # Use the highest confidence brick
                task.target_brick = selected_bricks[0][0].brick_type

        # For now, execute all tasks in sequence (can be parallelized later)
        execution_order = [[task.id for task in tasks]]

        return ExecutionPlan(
            id=plan_id,
            tasks=tasks,
            execution_order=execution_order
        )

    async def execute_plan(
        self, plan: ExecutionPlan, context: BrickContext
    ) -> List[BrickResult]:
        """
        Execute the plan and return results from all tasks.
        """
        results: List[BrickResult] = []
        completed_task_ids: set = set()

        while True:
            # Get next batch of tasks
            next_tasks = plan.get_next_tasks(completed_task_ids)
            if not next_tasks:
                break

            # Execute tasks (can be parallel)
            task_results = await asyncio.gather(*[
                self._execute_task(task, context)
                for task in next_tasks
            ])

            for task, result in zip(next_tasks, task_results):
                task.status = TaskStatus.COMPLETED if result.success else TaskStatus.FAILED
                task.result = result
                task.completed_at = datetime.utcnow()
                completed_task_ids.add(task.id)
                results.append(result)

                # Add result to context for dependent tasks
                context.previous_results[task.id] = result.data

        return results

    async def _execute_task(self, task: Task, context: BrickContext) -> BrickResult:
        """Execute a single task using the assigned brick"""
        task.status = TaskStatus.IN_PROGRESS
        task.started_at = datetime.utcnow()

        if not task.target_brick:
            return BrickResult(
                brick_name="Supervisor",
                task_id=task.id,
                success=False,
                content="No brick assigned to task",
                error="No target brick"
            )

        brick = self.bricks.get(task.target_brick)
        if not brick:
            return BrickResult(
                brick_name="Supervisor",
                task_id=task.id,
                success=False,
                content=f"Brick {task.target_brick} not found",
                error="Brick not found"
            )

        try:
            logger.info(f"Executing task {task.id} with {brick.name}")
            return await brick.execute(task, context)
        except Exception as e:
            logger.error(f"Task execution error: {e}")
            return BrickResult(
                brick_name=brick.name,
                task_id=task.id,
                success=False,
                content=f"Error executing task: {str(e)}",
                error=str(e)
            )

    def synthesize_results(self, results: List[BrickResult], query: str) -> Dict[str, Any]:
        """
        Synthesize results from multiple bricks into a coherent response.
        """
        if not results:
            return {
                "success": False,
                "content": "No results generated",
                "data": {},
                "bricks_used": [],
                "suggestions": []
            }

        # Combine content from all results
        combined_content = []
        combined_data = {}
        all_suggestions = []
        all_sql = []
        all_tools = []
        bricks_used = []

        for result in results:
            if result.success:
                combined_content.append(result.content)
                combined_data.update(result.data)
                all_suggestions.extend(result.suggestions)
                all_sql.extend(result.sql_queries)
                all_tools.extend(result.tools_used)
                bricks_used.append({
                    "name": result.brick_name,
                    "task_id": result.task_id,
                    "confidence": result.confidence,
                    "execution_time_ms": result.execution_time_ms
                })

        # Calculate overall metrics
        total_time = sum(r.execution_time_ms for r in results)
        avg_confidence = sum(r.confidence for r in results) / len(results) if results else 0

        return {
            "success": all(r.success for r in results),
            "content": "\n\n---\n\n".join(combined_content),
            "data": combined_data,
            "bricks_used": bricks_used,
            "tools_used": list(set(all_tools)),
            "sql_queries": all_sql,
            "suggestions": list(set(all_suggestions))[:5],  # Dedupe and limit
            "metrics": {
                "total_execution_time_ms": total_time,
                "average_confidence": avg_confidence,
                "tasks_completed": len([r for r in results if r.success]),
                "tasks_failed": len([r for r in results if not r.success])
            }
        }

    async def process_query(
        self,
        query: str,
        conversation_id: Optional[str] = None,
        user_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Main entry point for processing user queries.

        This is the orchestration method that:
        1. Classifies intent
        2. Selects appropriate bricks
        3. Decomposes into tasks
        4. Executes the plan
        5. Synthesizes results
        """
        start_time = datetime.utcnow()
        conversation_id = conversation_id or str(uuid.uuid4())

        logger.info(f"Processing query: {query[:100]}...")

        # Step 1: Classify intent
        intent, keywords, intent_confidence = self.classify_intent(query)
        logger.info(f"Classified intent: {intent.value} (confidence: {intent_confidence:.2f})")

        # Step 2: Select bricks
        selected_bricks = self.select_bricks(intent, keywords)
        if not selected_bricks:
            return {
                "success": False,
                "content": "I couldn't determine how to help with your request. Please try rephrasing.",
                "intent": intent.value,
                "conversation_id": conversation_id
            }

        logger.info(f"Selected bricks: {[b[0].name for b in selected_bricks[:3]]}")

        # Step 3: Decompose into tasks
        tasks = self.decompose_query(query, intent, keywords)
        logger.info(f"Decomposed into {len(tasks)} task(s)")

        # Step 4: Create and execute plan
        plan = self.create_execution_plan(tasks, selected_bricks)
        context = BrickContext(
            user_query=query,
            conversation_id=conversation_id,
            user_id=user_id
        )

        results = await self.execute_plan(plan, context)

        # Step 5: Synthesize results
        response = self.synthesize_results(results, query)

        # Add metadata
        end_time = datetime.utcnow()
        response["intent"] = intent.value
        response["intent_confidence"] = intent_confidence
        response["keywords"] = keywords
        response["conversation_id"] = conversation_id
        response["total_processing_time_ms"] = (end_time - start_time).total_seconds() * 1000

        # Store in conversation history
        if conversation_id not in self.conversation_history:
            self.conversation_history[conversation_id] = []
        self.conversation_history[conversation_id].append({
            "query": query,
            "response": response,
            "timestamp": end_time.isoformat()
        })

        return response

    def get_conversation_history(self, conversation_id: str) -> List[Dict]:
        """Get conversation history for a session"""
        return self.conversation_history.get(conversation_id, [])

    def clear_conversation(self, conversation_id: str) -> bool:
        """Clear conversation history"""
        if conversation_id in self.conversation_history:
            del self.conversation_history[conversation_id]
            return True
        return False


# Singleton instance
_supervisor_instance: Optional[SupervisorAgent] = None


def get_supervisor() -> SupervisorAgent:
    """Get or create the supervisor agent singleton"""
    global _supervisor_instance
    if _supervisor_instance is None:
        _supervisor_instance = SupervisorAgent()
    return _supervisor_instance
