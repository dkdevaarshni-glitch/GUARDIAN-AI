
"""
Health-check endpoint for AI Guardian.
"""

from fastapi import APIRouter

router = APIRouter(tags=["Health"])


@router.get("/health")
def health_check() -> dict[str, str]:
    """Check whether the AI Guardian backend is running."""

    return {
        "status": "healthy",
        "message": "AI Guardian backend is running",
    }
