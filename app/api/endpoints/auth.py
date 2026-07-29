"""Authentication API endpoints."""
from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel
from typing import Optional

from app.api.dependencies.auth import get_current_user, get_optional_user

router = APIRouter(prefix="/auth", tags=["Authentication"])


class AuthStatusResponse(BaseModel):
    """Response model for auth status."""
    authenticated: bool
    email: str = ""
    name: str = ""
    user_id: str = ""
    auth_source: str = ""


class UserInfoResponse(BaseModel):
    """Response model for user info."""
    email: str
    name: str
    user_id: str
    auth_source: str


@router.get("/status", response_model=AuthStatusResponse)
async def get_auth_status(user: Optional[dict] = Depends(get_optional_user)):
    """
    Get current authentication status.

    Returns user information if authenticated, otherwise returns unauthenticated status.
    This endpoint does not require authentication.
    """
    if user:
        return AuthStatusResponse(
            authenticated=True,
            email=user["email"],
            name=user["name"],
            user_id=user["user_id"],
            auth_source=user["auth_source"],
        )
    return AuthStatusResponse(authenticated=False)


@router.get("/me", response_model=UserInfoResponse)
async def get_current_user_info(user: dict = Depends(get_current_user)):
    """
    Get current user information.

    Requires authentication. Returns 401 if not authenticated.
    """
    return UserInfoResponse(
        email=user["email"],
        name=user["name"],
        user_id=user["user_id"],
        auth_source=user["auth_source"],
    )


@router.get("/debug-headers")
async def debug_headers(request: Request):
    """
    Debug endpoint to inspect request headers.

    Only available in development mode.
    """
    from app.core.config import settings

    if not settings.DEBUG:
        return {"error": "Debug endpoints disabled in production"}

    # Extract relevant headers
    relevant_headers = {}
    for key in ["x-forwarded-email", "x-forwarded-access-token", "authorization", "x-auth-token"]:
        value = request.headers.get(key)
        if value:
            # Truncate tokens for security
            if "token" in key.lower() or key.lower() == "authorization":
                relevant_headers[key] = f"{value[:20]}..." if len(value) > 20 else value
            else:
                relevant_headers[key] = value

    return {
        "headers": relevant_headers,
        "client_host": request.client.host if request.client else None,
        "url": str(request.url),
    }
