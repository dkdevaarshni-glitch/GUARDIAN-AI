"""
Administrator approval endpoints for AI Guardian.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import (
    get_current_admin,
    get_db,
    get_gateway_client,
    raise_http_exception,
)
from app.core.exceptions import ApplicationException
from app.models.admin import Admin
from app.schemas.approval import (
    ApprovalDecisionRequest,
    ApprovalDecisionResponse,
    ApprovalResponse,
)
from app.services.approval_service import decide_approval, list_pending_approvals
from app.services.gateway_client import GatewayClient


router = APIRouter(prefix="/approvals", tags=["Approvals"])


@router.get("/pending", response_model=list[ApprovalResponse])
def get_pending_approvals(
    current_admin: Annotated[Admin, Depends(get_current_admin)],
    db: Annotated[Session, Depends(get_db)],
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
) -> list[ApprovalResponse]:
    """Retrieve active pending approval requests for administrator review."""
    _ = current_admin
    approvals = list_pending_approvals(db, skip=skip, limit=limit)
    return [ApprovalResponse.model_validate(item) for item in approvals]


@router.post("/{approval_id}/decide", response_model=ApprovalDecisionResponse)
def decide_pending_approval(
    approval_id: str,
    payload: ApprovalDecisionRequest,
    current_admin: Annotated[Admin, Depends(get_current_admin)],
    db: Annotated[Session, Depends(get_db)],
    gateway_client: Annotated[GatewayClient, Depends(get_gateway_client)],
) -> ApprovalDecisionResponse:
    """
    Approve or reject a pending operation request. On approval, the backend
    consumes the single-use approval and dispatches the stored operation.
    """
    try:
        return decide_approval(
            db,
            approval_id=approval_id,
            admin=current_admin,
            decision_request=payload,
            gateway_client=gateway_client,
        )
    except ApplicationException as exc:
        raise_http_exception(exc)
