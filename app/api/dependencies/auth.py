"""
Authentication dependencies for FastAPI.

Implements OBO (On-Behalf-Of) authentication for Databricks Apps.
User identity is passed via the x-forwarded-email HTTP header.
"""
import os
import logging
from typing import Optional
from fastapi import Request, HTTPException, status
from jose import jwt, JWTError

from app.core.config import settings

logger = logging.getLogger(__name__)


async def get_current_user(request: Request) -> dict:
    """
    Extract user identity from Databricks Apps headers.

    In Databricks Apps with OBO enabled:
    1. Primary: x-forwarded-email header (recommended)
    2. Secondary: Decode x-forwarded-access-token JWT
    3. Fallback: Mock user in development mode

    Returns:
        dict with user information (email, name, user_id, auth_source)
    """
    # Method 1: Check x-forwarded-email header (OBO)
    forwarded_email = request.headers.get("x-forwarded-email")
    if forwarded_email:
        logger.info(f"OBO Auth: User identified via x-forwarded-email: {forwarded_email}")
        return {
            "email": forwarded_email,
            "name": forwarded_email.split("@")[0],
            "user_id": forwarded_email,
            "auth_source": "x_forwarded_email_header",
        }

    # Method 2: Try to decode x-forwarded-access-token
    access_token = request.headers.get("x-forwarded-access-token")
    if access_token:
        try:
            # Decode without signature verification (Databricks pre-verified)
            payload = jwt.decode(
                access_token,
                options={"verify_signature": False}
            )
            email = payload.get("email") or payload.get("preferred_username") or payload.get("sub")
            if email:
                logger.info(f"OBO Auth: User identified via x-forwarded-access-token: {email}")
                return {
                    "email": email,
                    "name": payload.get("name", email.split("@")[0]),
                    "user_id": payload.get("sub", email),
                    "auth_source": "x_forwarded_access_token",
                }
        except JWTError as e:
            logger.warning(f"Failed to decode x-forwarded-access-token: {e}")

    # Method 3: Check custom X-Auth-Token header (for custom JWT auth)
    custom_token = request.headers.get("X-Auth-Token")
    if not custom_token:
        auth_header = request.headers.get("Authorization")
        if auth_header and auth_header.startswith("Bearer "):
            custom_token = auth_header[7:]

    if custom_token:
        try:
            payload = jwt.decode(
                custom_token,
                settings.SECRET_KEY,
                algorithms=[settings.ALGORITHM]
            )
            email = payload.get("sub") or payload.get("email")
            if email:
                logger.info(f"Auth: User identified via custom JWT: {email}")
                return {
                    "email": email,
                    "name": payload.get("username", email.split("@")[0]),
                    "user_id": payload.get("sub", email),
                    "auth_source": "custom_jwt",
                }
        except JWTError as e:
            logger.warning(f"Failed to decode custom JWT: {e}")

    # Method 4: Development fallback
    if settings.ENV == "development" or settings.DEBUG:
        logger.info("OBO Auth: Using development mock user")
        return {
            "email": "dev@example.com",
            "name": "Development User",
            "user_id": "dev-user-001",
            "auth_source": "development_mock",
        }

    # No authentication found
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Not authenticated",
        headers={"WWW-Authenticate": "Bearer"},
    )


async def get_optional_user(request: Request) -> Optional[dict]:
    """
    Get current user if authenticated, otherwise return None.

    Use this for endpoints that should work for both authenticated
    and unauthenticated users.
    """
    try:
        return await get_current_user(request)
    except HTTPException:
        return None
