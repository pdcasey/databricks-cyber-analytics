"""Database session management with LakeBase OAuth support."""
import os
import logging
from typing import Generator

from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker, Session
from sqlalchemy.pool import NullPool

from app.core.config import settings
from app.db.lakebase_oauth import get_lakebase_oauth_manager

logger = logging.getLogger(__name__)

_engine = None
_SessionLocal = None


def get_engine():
    """
    Create SQLAlchemy engine with OAuth token refresh support.

    Uses NullPool for OAuth connections to ensure fresh tokens on each request.
    """
    global _engine

    if _engine is None:
        oauth_mgr = get_lakebase_oauth_manager()

        if oauth_mgr and oauth_mgr.can_connect:
            logger.info("Creating SQLAlchemy engine with LakeBase (OAuth/PAT/CLI auth)")

            # Use NullPool - each connection gets fresh token
            _engine = create_engine(
                oauth_mgr.get_database_url(),
                poolclass=NullPool,
                connect_args={"connect_timeout": 10},
            )

            # Refresh token on each connection
            @event.listens_for(_engine, "do_connect")
            def provide_token_on_connect(dialect, conn_rec, cargs, cparams):
                fresh_mgr = get_lakebase_oauth_manager()
                if fresh_mgr:
                    params = fresh_mgr.get_connection_params()
                    cparams['user'] = params['user']
                    cparams['password'] = params['password']
                    logger.debug("Refreshed OAuth token for database connection")

        elif settings.DATABASE_URL:
            logger.info("Creating SQLAlchemy engine with static DATABASE_URL")
            _engine = create_engine(
                settings.DATABASE_URL,
                pool_pre_ping=True,
                pool_size=5,
                max_overflow=10,
            )
        else:
            logger.warning("No database configuration found, using SQLite for development")
            _engine = create_engine(
                "sqlite:///./cyberanalytics.db",
                connect_args={"check_same_thread": False},
            )

    return _engine


def get_session_local():
    """Get or create SessionLocal factory."""
    global _SessionLocal

    if _SessionLocal is None:
        _SessionLocal = sessionmaker(
            autocommit=False,
            autoflush=False,
            bind=get_engine(),
        )

    return _SessionLocal


def get_db() -> Generator[Session, None, None]:
    """
    Dependency that provides a database session.

    Yields:
        SQLAlchemy Session instance
    """
    SessionLocal = get_session_local()
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
