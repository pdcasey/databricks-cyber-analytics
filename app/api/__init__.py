"""API module initialization."""
from .endpoints import auth_router, health_router

__all__ = ["auth_router", "health_router"]
