"""
AI agent operation request endpoint for AI Guardian.
"""

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import (
    get_current_agent,
    get_db,
    get_gateway_client,
    raise_http_exception,
)
from app.core.exceptions import ApplicationException
from app.models.agent import Agent
from app.schemas.operation import OperationRequestCreate, OperationRequestResponse
from app.services.approval_service import process_agent_operation_request
from app.services.gateway_client import GatewayClient


router = APIRouter(prefix="/agent", tags=["Agent"])


@router.post("/request", response_model=OperationRequestResponse)
def submit_agent_request(
    payload: OperationRequestCreate,
    current_agent: Annotated[Agent, Depends(get_current_agent)],
    db: Annotated[Session, Depends(get_db)],
    gateway_client: Annotated[GatewayClient, Depends(get_gateway_client)],
) -> OperationRequestResponse:
    """
    Authenticate an AI agent by API key, evaluate its structured operation
    request, and return ALLOW, PENDING, or BLOCK with request identifiers.
    """
    try:
        op_request = process_agent_operation_request(
            db,
            agent=current_agent,
            operation=payload,
            gateway_client=gateway_client,
        )
        return OperationRequestResponse.model_validate(op_request)
    except ApplicationException as exc:
        raise_http_exception(exc)
