"""FastAPI application factory, exception handlers, and frontend static hosting."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from backend.config import BASE_DIR, Settings, get_settings
from backend.routes import router as api_router
from backend.services import AgentShieldServices
from detection.ingestion import IngestionError


def create_app(settings: Optional[Settings] = None) -> FastAPI:
    """Create and configure the AgentShield AI FastAPI application."""
    cfg = settings or get_settings()

    app = FastAPI(
        title="AgentShield AI — AI Agent Security Framework",
        version="1.0.0",
        description=(
            "Detects prompt injection and malicious instructions across text, emails, and documents, "
            "and enforces deny-by-default RBAC authorization on LangGraph agent tool calls."
        ),
    )

    app.state.services = AgentShieldServices(settings=cfg)

    @app.exception_handler(IngestionError)
    async def ingestion_error_handler(_: Request, exc: IngestionError):
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": exc.error_code, "message": exc.message},
        )

    @app.exception_handler(Exception)
    async def unhandled_error_handler(_: Request, exc: Exception):
        return JSONResponse(
            status_code=500,
            content={"error": "INTERNAL_ERROR", "message": "An unexpected internal error occurred."},
        )

    app.include_router(api_router)

    frontend_dir = BASE_DIR / "frontend"
    if frontend_dir.exists():
        app.mount("/static", StaticFiles(directory=str(frontend_dir)), name="static")

        @app.get("/", include_in_schema=False)
        def serve_dashboard():
            return FileResponse(str(frontend_dir / "index.html"))

    return app


app = create_app()
