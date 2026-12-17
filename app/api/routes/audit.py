"""
Audit history endpoints for AI Guardian administrators.
"""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import get_current_admin, get_db
from app.models.admin import Admin
from app.schemas.audit import AuditLogResponse
from app.services.audit_service import list_audit_logs


router = APIRouter(prefix="/audit", tags=["Audit"])


@router.get("", response_model=list[AuditLogResponse])
def get_audit_history(
    current_admin: Annotated[Admin, Depends(get_current_admin)],
    db: Annotated[Session, Depends(get_db)],
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
    actor_type: Literal["ADMIN", "AGENT", "SYSTEM"] | None = Query(default=None),
    action: str | None = Query(default=None, max_length=100),
    outcome: Literal["SUCCESS", "FAILURE", "BLOCKED", "PENDING"] | None = Query(default=None),
) -> list[AuditLogResponse]:
    """Retrieve paginated, secret-redacted audit records."""
    _ = current_admin
    records = list_audit_logs(
        db,
        skip=skip,
        limit=limit,
        actor_type=actor_type,
        action=action,
        outcome=outcome,
    )
    return [AuditLogResponse.model_validate(record) for record in records]
