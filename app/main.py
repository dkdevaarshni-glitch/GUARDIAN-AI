
"""
Main entry point for AI Guardian.

Creates the FastAPI application and connects
the central API router.
"""

from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api.router import api_router
from app.core.config import settings
from app.db.init_db import init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Manage application startup and shutdown.
    """

    # Initialize the database when the application starts.
    init_db()

    yield

    # Future shutdown cleanup can be added here.


app = FastAPI(
    title=settings.app_name,
    description="Intelligent AI Agent Security and Governance System",
    version="1.0.0",
    debug=settings.debug,
    lifespan=lifespan,
)


# Register the central API router.
app.include_router(api_router)
