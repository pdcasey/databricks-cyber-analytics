"""API endpoints module."""
from .auth import router as auth_router
from .health import router as health_router
from .data import router as data_router
from .genie import router as genie_router
from .agent import router as agent_router
from .pipeline import router as pipeline_router
from .mas import router as mas_router
from .mitre import router as mitre_router

__all__ = ["auth_router", "health_router", "data_router", "genie_router", "agent_router", "pipeline_router", "mas_router", "mitre_router"]
