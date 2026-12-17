"""
Central API router for AI Guardian.
"""

from fastapi import APIRouter

from app.api.routes import (
    agent,
    alerts,
    approvals,
    audit,
    auth,
    commands,
    health,
)


api_router = APIRouter()

# Register health-check endpoints.
api_router.include_router(health.router)

# Register Stage 7 security and governance routes.
api_router.include_router(auth.router)
api_router.include_router(commands.router)
api_router.include_router(agent.router)
api_router.include_router(approvals.router)
api_router.include_router(alerts.router)
api_router.include_router(audit.router)
