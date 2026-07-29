"""Health check endpoints."""
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from typing import Optional, List, Dict, Any
from sqlalchemy.orm import Session
from sqlalchemy import text
import logging
import os

from app.core.config import settings
from app.db.lakebase_oauth import get_lakebase_oauth_manager
from app.db.session import get_db

router = APIRouter(tags=["Health"])
logger = logging.getLogger(__name__)


class HealthResponse(BaseModel):
    """Health check response model."""
    status: str
    environment: str
    version: str = "1.0.0"
    databricks_configured: bool
    lakebase_configured: bool
    oauth_available: bool


class DetailedHealthResponse(HealthResponse):
    """Detailed health check response."""
    lakebase_token_expires_in: Optional[int] = None
    database_connection: str = "unknown"


class ServiceStatus(BaseModel):
    """Status of a single service."""
    name: str
    status: str  # "connected", "disconnected", "error"
    details: Optional[str] = None
    config: Optional[Dict[str, Any]] = None


class TableInfo(BaseModel):
    """Information about a synced table."""
    name: str
    schema_name: str
    row_count: Optional[int] = None
    status: str  # "synced", "error", "unknown"


class DataFlowStep(BaseModel):
    """A step in the data flow."""
    name: str
    type: str  # "source", "sync", "api", "frontend"
    status: str
    description: str
    icon: Optional[str] = None


class SystemStatusResponse(BaseModel):
    """Comprehensive system status response."""
    overall_status: str
    environment: str
    version: str = "1.0.0"
    services: List[ServiceStatus]
    synced_tables: List[TableInfo]
    data_flow: List[DataFlowStep]
    auth_info: Dict[str, Any]
    config: Dict[str, Any]


class QuickStatusResponse(BaseModel):
    """Quick status for app bar indicator."""
    overall: str  # "healthy", "degraded", "error"
    workspace: str  # "ok", "error"
    warehouse: str  # "ok", "stopped", "error"
    lakebase: str  # "ok", "error"
    unity_catalog: str  # "ok", "error"
    message: Optional[str] = None


@router.get("/health", response_model=HealthResponse)
async def health_check():
    """
    Basic health check endpoint.

    Returns service status and configuration info.
    """
    oauth_mgr = get_lakebase_oauth_manager()

    return HealthResponse(
        status="healthy",
        environment=settings.ENV,
        databricks_configured=bool(settings.DATABRICKS_HOST),
        lakebase_configured=settings.has_lakebase_config,
        oauth_available=bool(oauth_mgr and oauth_mgr.is_oauth_available),
    )


@router.get("/health/quick", response_model=QuickStatusResponse)
async def quick_status_check(db: Session = Depends(get_db)):
    """
    Quick status check for app bar indicator.

    Returns a simple status for each key dependency:
    - Databricks Workspace
    - SQL Warehouse
    - LakeBase (PostgreSQL)
    - Unity Catalog

    This endpoint is optimized for frequent polling from the frontend.
    """
    statuses = {
        "workspace": "ok",
        "warehouse": "error",
        "lakebase": "error",
        "unity_catalog": "error"
    }
    messages = []

    # Check Databricks Workspace
    if settings.DATABRICKS_HOST:
        statuses["workspace"] = "ok"
    else:
        statuses["workspace"] = "error"
        messages.append("Databricks not configured")

    # Check SQL Warehouse
    warehouse_id = os.environ.get("DATABRICKS_WAREHOUSE_ID", "")
    if warehouse_id:
        try:
            from databricks.sdk import WorkspaceClient
            w = WorkspaceClient()
            wh = w.warehouses.get(warehouse_id)
            if wh:
                # State can be an enum like State.RUNNING or string
                state = str(wh.state).upper()
                # Handle both "RUNNING" and "STATE.RUNNING" formats
                if "RUNNING" in state:
                    statuses["warehouse"] = "ok"
                elif "STOPPED" in state or "STOPPING" in state:
                    statuses["warehouse"] = "stopped"
                    messages.append(f"Warehouse {wh.name} is stopped")
                else:
                    statuses["warehouse"] = "error"
                    messages.append(f"Warehouse state: {state}")
        except Exception as e:
            statuses["warehouse"] = "error"
            error_msg = str(e)
            if "not a valid endpoint" in error_msg.lower():
                messages.append("Warehouse ID invalid or no access")
            else:
                messages.append(f"Warehouse error: {error_msg[:50]}")
    else:
        statuses["warehouse"] = "error"
        messages.append("DATABRICKS_WAREHOUSE_ID not configured")

    # Check Unity Catalog
    try:
        from databricks.sdk import WorkspaceClient
        w = WorkspaceClient()
        # Try to list catalogs (quick check)
        catalogs = list(w.catalogs.list())
        if catalogs:
            statuses["unity_catalog"] = "ok"
        else:
            statuses["unity_catalog"] = "error"
            messages.append("No catalogs accessible")
    except Exception as e:
        statuses["unity_catalog"] = "error"
        error_msg = str(e)
        if "permission" in error_msg.lower():
            messages.append("No Unity Catalog access")
        else:
            messages.append(f"UC error: {error_msg[:50]}")

    # Check LakeBase
    try:
        oauth_mgr = get_lakebase_oauth_manager()
        if oauth_mgr and oauth_mgr.can_connect:
            result = db.execute(text("SELECT 1"))
            result.fetchone()
            statuses["lakebase"] = "ok"
    except Exception as e:
        statuses["lakebase"] = "error"
        messages.append(f"LakeBase error: {str(e)[:50]}")

    # Determine overall status
    error_count = sum(1 for s in statuses.values() if s == "error")

    if all(s == "ok" for s in statuses.values()):
        overall = "healthy"
    elif error_count == 0 and statuses["warehouse"] == "stopped":
        # Only warehouse stopped, everything else ok
        overall = "degraded"
    elif error_count <= 1:
        # One service has issues
        overall = "degraded"
    else:
        # Multiple services have issues
        overall = "error"

    return QuickStatusResponse(
        overall=overall,
        workspace=statuses["workspace"],
        warehouse=statuses["warehouse"],
        lakebase=statuses["lakebase"],
        unity_catalog=statuses["unity_catalog"],
        message="; ".join(messages) if messages else None
    )


@router.get("/health/detailed", response_model=DetailedHealthResponse)
async def detailed_health_check():
    """
    Detailed health check with database status.

    Returns comprehensive health information including token status.
    """
    oauth_mgr = get_lakebase_oauth_manager()

    # Check database connection
    db_status = "unknown"
    try:
        from app.db.session import get_engine
        engine = get_engine()
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            db_status = "connected"
    except Exception as e:
        logger.error(f"Database connection check failed: {e}")
        db_status = f"error: {str(e)[:50]}"

    return DetailedHealthResponse(
        status="healthy",
        environment=settings.ENV,
        databricks_configured=bool(settings.DATABRICKS_HOST),
        lakebase_configured=settings.has_lakebase_config,
        oauth_available=bool(oauth_mgr and oauth_mgr.is_oauth_available),
        lakebase_token_expires_in=oauth_mgr.token_expires_in if oauth_mgr else None,
        database_connection=db_status,
    )


@router.get("/health/system-status", response_model=SystemStatusResponse)
async def get_system_status(db: Session = Depends(get_db)):
    """
    Comprehensive system status for Settings page visualization.

    Returns detailed information about all services, data flow, and configuration.
    """
    oauth_mgr = get_lakebase_oauth_manager()
    services = []
    synced_tables = []

    # 1. Check Databricks connection
    databricks_status = "disconnected"
    databricks_details = None
    try:
        if settings.DATABRICKS_HOST:
            databricks_status = "connected"
            databricks_details = f"Workspace: {settings.DATABRICKS_HOST}"
    except Exception as e:
        databricks_status = "error"
        databricks_details = str(e)[:100]

    services.append(ServiceStatus(
        name="Databricks Workspace",
        status=databricks_status,
        details=databricks_details,
        config={
            "host": settings.DATABRICKS_HOST or "Not configured",
            "auth_method": "OAuth SP" if oauth_mgr and oauth_mgr.is_oauth_available else "CLI/PAT"
        }
    ))

    # 2. Check SQL Warehouse connection
    warehouse_status = "disconnected"
    warehouse_details = None
    warehouse_id = os.environ.get("DATABRICKS_WAREHOUSE_ID", "")
    try:
        if warehouse_id:
            from databricks.sdk import WorkspaceClient
            w = WorkspaceClient()
            # Try to get warehouse info
            wh = w.warehouses.get(warehouse_id)
            if wh:
                warehouse_status = "connected" if str(wh.state).upper() == "RUNNING" else "stopped"
                warehouse_details = f"{wh.name} ({wh.cluster_size}) - {wh.state}"
        else:
            warehouse_details = "DATABRICKS_WAREHOUSE_ID not set"
    except Exception as e:
        warehouse_status = "error"
        warehouse_details = str(e)[:100]

    services.append(ServiceStatus(
        name="SQL Warehouse",
        status=warehouse_status,
        details=warehouse_details,
        config={
            "warehouse_id": warehouse_id or "Not configured",
            "type": "Serverless"
        }
    ))

    # 3. Check Lakebase connection
    lakebase_status = "disconnected"
    lakebase_details = None
    token_expires_in = None
    try:
        if oauth_mgr and oauth_mgr.can_connect:
            # Try a simple query
            result = db.execute(text("SELECT 1"))
            result.fetchone()
            lakebase_status = "connected"
            token_expires_in = oauth_mgr.token_expires_in
            lakebase_details = f"Token expires in {token_expires_in}s" if token_expires_in else "Connected"
    except Exception as e:
        lakebase_status = "error"
        lakebase_details = str(e)[:100]

    services.append(ServiceStatus(
        name="LakeBase (PostgreSQL)",
        status=lakebase_status,
        details=lakebase_details,
        config={
            "instance": os.environ.get("LAKEBASE_INSTANCE", "Not configured"),
            "host": os.environ.get("LAKEBASE_HOST", "Not configured")[:50] + "..." if os.environ.get("LAKEBASE_HOST") else "Not configured",
            "database": "databricks_postgres",
            "token_expires_in": token_expires_in
        }
    ))

    # 3. Check synced tables
    tables_to_check = [
        "alerts", "iocs", "threat_actors", "investigations",
        "notable_events", "data_sources", "security_metrics",
        "intelligence_feeds", "kpis"
    ]

    for table_name in tables_to_check:
        table_status = "unknown"
        row_count = None
        try:
            result = db.execute(text(f"SELECT COUNT(*) FROM cyberanalytics.{table_name}"))
            row_count = result.scalar()
            table_status = "synced"
        except Exception as e:
            logger.warning(f"Could not check table {table_name}: {e}")
            table_status = "error"

        synced_tables.append(TableInfo(
            name=table_name,
            schema_name="cyberanalytics",
            row_count=row_count,
            status=table_status
        ))

    # 4. Backend API status
    services.append(ServiceStatus(
        name="Backend API (FastAPI)",
        status="connected",
        details=f"Running on {settings.ENV} environment",
        config={
            "framework": "FastAPI",
            "python_version": "3.11+",
            "endpoints": 9
        }
    ))

    # 5. Data flow visualization
    data_flow = [
        DataFlowStep(
            name="Unity Catalog (Delta)",
            type="source",
            status="active",
            description="Source Delta tables in ice_cyber.cyberanalytics.*",
            icon="storage"
        ),
        DataFlowStep(
            name="Continuous Sync",
            type="sync",
            status="active",
            description="Real-time sync to LakeBase (PostgreSQL)",
            icon="sync"
        ),
        DataFlowStep(
            name="LakeBase",
            type="storage",
            status=lakebase_status,
            description="PostgreSQL-compatible database for app queries",
            icon="database"
        ),
        DataFlowStep(
            name="Backend API",
            type="api",
            status="active",
            description="FastAPI backend with OAuth token management",
            icon="api"
        ),
        DataFlowStep(
            name="Frontend",
            type="frontend",
            status="active",
            description="React + MUI dashboard",
            icon="web"
        )
    ]

    # 6. Auth info
    auth_info = {
        "method": "OAuth Service Principal" if oauth_mgr and oauth_mgr.is_oauth_available else "CLI/PAT Token",
        "token_refresh": "Automatic (5 min before expiry)",
        "token_expires_in": token_expires_in,
        "obo_enabled": True,
        "header": "x-forwarded-email"
    }

    # 7. Overall config
    config = {
        "databricks_host": settings.DATABRICKS_HOST or "Not configured",
        "lakebase_instance": os.environ.get("LAKEBASE_INSTANCE", "Not configured"),
        "environment": settings.ENV,
        "oauth_enabled": bool(oauth_mgr and oauth_mgr.is_oauth_available),
        "schema": "cyberanalytics",
        "tables_synced": len([t for t in synced_tables if t.status == "synced"])
    }

    # Determine overall status
    overall_status = "healthy"
    if lakebase_status == "error":
        overall_status = "degraded"
    elif lakebase_status == "disconnected":
        overall_status = "disconnected"

    return SystemStatusResponse(
        overall_status=overall_status,
        environment=settings.ENV,
        services=services,
        synced_tables=synced_tables,
        data_flow=data_flow,
        auth_info=auth_info,
        config=config
    )
