"""FastAPI application entrypoint with security headers middleware, CORS, and seeded lifespan."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from starlette.responses import Response

from app.config import get_settings
from app.database import Base, SessionLocal, engine
from app.routers import assets, audit, auth, copilot, dashboard, vulnerabilities
from app.seed import seed_database


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize schema and seed baseline enterprise IT asset & CVE data."""
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description="Secure IT-AI Asset & Vulnerability Management System with RBAC, tamper-evident audit logs, and a guarded AI Security Copilot.",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.get_cors_origins(),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Cache-Control"] = "no-store"
        return response

    app.include_router(auth.router)
    app.include_router(dashboard.router)
    app.include_router(assets.router)
    app.include_router(vulnerabilities.router)
    app.include_router(copilot.router)
    app.include_router(audit.router)

    @app.get("/api/health", tags=["Health"])
    def health():
        return {
            "status": "ok",
            "app": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "llm_mode": "llm_api" if bool(settings.LLM_API_KEY) else "local_engine",
        }

    return app


app = create_app()
