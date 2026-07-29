"""
Security Lakehouse - FastAPI Application

Modern Security Operations with Databricks.
Implements OBO authentication and LakeBase database integration.
"""
import os
import logging
from pathlib import Path
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

from app.core.config import settings
from app.api.endpoints import auth_router, health_router, data_router, genie_router, agent_router, pipeline_router, mas_router, mitre_router
from app.api.endpoints.security import router as security_router

# Configure logging
logging.basicConfig(
    level=logging.DEBUG if settings.DEBUG else logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan handler."""
    logger.info(f"Starting Security Lakehouse in {settings.ENV} mode")
    logger.info(f"Databricks configured: {bool(settings.DATABRICKS_HOST)}")
    logger.info(f"LakeBase configured: {settings.has_lakebase_config}")
    logger.info(f"OAuth available: {settings.has_oauth_credentials}")
    yield
    logger.info("Shutting down Security Lakehouse")


# Create FastAPI application
app = FastAPI(
    title="Security Lakehouse",
    description="Modern Security Operations with Databricks",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# Configure CORS for local development
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3333", "http://127.0.0.1:3333", "*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include API routers
app.include_router(health_router, prefix="/api")
app.include_router(auth_router, prefix="/api")
app.include_router(security_router, prefix="/api/v1")
app.include_router(data_router, prefix="/api/v1")
app.include_router(genie_router, prefix="/api/v1")
app.include_router(agent_router, prefix="/api/v1")
app.include_router(pipeline_router, prefix="/api/v1")
app.include_router(mas_router, prefix="/api/v1/mas", tags=["MAS - Multi-Agent System"])
app.include_router(mitre_router, prefix="/api/v1")


# Sample data endpoint
@app.get("/api/data")
async def get_sample_data():
    """Sample data endpoint for testing."""
    return {
        "message": "Security Lakehouse API",
        "data": {
            "threats_detected": 1234,
            "events_processed": "2.4B",
            "cost_savings": "$24M+",
            "data_sources": 200,
        }
    }


# Determine static files directory
STATIC_DIR = Path(__file__).parent.parent / "static"
FRONTEND_DIST = Path(__file__).parent.parent.parent / "frontend" / "dist"

# Mount static files if they exist
if STATIC_DIR.exists():
    logger.info(f"Serving static files from {STATIC_DIR}")
    app.mount("/assets", StaticFiles(directory=STATIC_DIR / "assets"), name="assets")
elif FRONTEND_DIST.exists():
    logger.info(f"Serving static files from {FRONTEND_DIST}")
    app.mount("/assets", StaticFiles(directory=FRONTEND_DIST / "assets"), name="assets")


@app.get("/databricks-logo.svg")
async def serve_logo():
    """Serve the Databricks logo."""
    for static_path in [STATIC_DIR, FRONTEND_DIST]:
        logo_path = static_path / "databricks-logo.svg"
        if logo_path.exists():
            return FileResponse(logo_path, media_type="image/svg+xml")
    return JSONResponse({"error": "Logo not found"}, status_code=404)


@app.get("/{full_path:path}")
async def serve_spa(request: Request, full_path: str):
    """
    Catch-all route to serve the React SPA.

    For any path that doesn't match an API route, serve index.html
    to enable client-side routing.
    """
    # Skip API and docs routes
    if full_path.startswith(("api/", "docs", "redoc", "openapi.json")):
        return JSONResponse({"error": "Not found"}, status_code=404)

    # Try to serve static file first
    for static_path in [STATIC_DIR, FRONTEND_DIST]:
        file_path = static_path / full_path
        if file_path.exists() and file_path.is_file():
            return FileResponse(file_path)

        # Serve index.html for SPA routing
        index_path = static_path / "index.html"
        if index_path.exists():
            return FileResponse(index_path)

    # Development mode - return helpful message
    if settings.DEBUG:
        return JSONResponse({
            "message": "Frontend not built yet",
            "hint": "Run 'cd frontend && npm install && npm run build' to build the frontend",
            "api_docs": "/docs"
        })

    return JSONResponse({"error": "Not found"}, status_code=404)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=settings.PORT,
        reload=settings.DEBUG,
    )
