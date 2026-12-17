"""
Security alerts endpoints for AI Guardian administrators.
"""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import get_current_admin, get_db
from app.models.admin import Admin
from app.schemas.alert import SecurityAlertResponse
from app.services.audit_service import list_security_alerts


router = APIRouter(prefix="/alerts", tags=["Alerts"])


@router.get("", response_model=list[SecurityAlertResponse])
def get_security_alerts(
    current_admin: Annotated[Admin, Depends(get_current_admin)],
    db: Annotated[Session, Depends(get_db)],
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] | None = Query(default=None),
    is_resolved: bool | None = Query(default=None),
) -> list[SecurityAlertResponse]:
    """Retrieve paginated security alerts for authenticated administrators."""
    _ = current_admin
    alerts = list_security_alerts(
        db,
        skip=skip,
        limit=limit,
        severity=severity,
        is_resolved=is_resolved,
    )
    return [SecurityAlertResponse.model_validate(alert) for alert in alerts]
