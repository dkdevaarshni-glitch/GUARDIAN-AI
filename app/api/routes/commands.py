"""
Manager command creation, retrieval, and revocation endpoints for AI Guardian.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_admin, get_db, raise_http_exception
from app.core.exceptions import ApplicationException
from app.models.admin import Admin
from app.schemas.command import ManagerCommandCreate, ManagerCommandResponse
from app.services.command_service import (
    create_command,
    get_command_by_id,
    list_commands,
    revoke_command,
)


router = APIRouter(prefix="/commands", tags=["Commands"])


@router.post(
    "",
    response_model=ManagerCommandResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_manager_command(
    payload: ManagerCommandCreate,
    current_admin: Annotated[Admin, Depends(get_current_admin)],
    db: Annotated[Session, Depends(get_db)],
) -> ManagerCommandResponse:
    """Create a scoped command authorizing an agent within policy limits."""
    try:
        command = create_command(db, manager=current_admin, payload=payload)
        return ManagerCommandResponse.model_validate(command)
    except ApplicationException as exc:
        raise_http_exception(exc)


@router.get("", response_model=list[ManagerCommandResponse])
def get_manager_commands(
    current_admin: Annotated[Admin, Depends(get_current_admin)],
    db: Annotated[Session, Depends(get_db)],
    agent_id: int | None = Query(default=None, gt=0),
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
) -> list[ManagerCommandResponse]:
    """List manager-issued commands with pagination and optional agent filter."""
    _ = current_admin
    commands = list_commands(db, agent_id=agent_id, skip=skip, limit=limit)
    return [ManagerCommandResponse.model_validate(cmd) for cmd in commands]


@router.get("/{command_id}", response_model=ManagerCommandResponse)
def get_manager_command(
    command_id: int,
    current_admin: Annotated[Admin, Depends(get_current_admin)],
    db: Annotated[Session, Depends(get_db)],
) -> ManagerCommandResponse:
    """Retrieve a single manager command by ID."""
    _ = current_admin
    try:
        command = get_command_by_id(db, command_id)
        return ManagerCommandResponse.model_validate(command)
    except ApplicationException as exc:
        raise_http_exception(exc)


@router.post("/{command_id}/revoke", response_model=ManagerCommandResponse)
def revoke_manager_command(
    command_id: int,
    current_admin: Annotated[Admin, Depends(get_current_admin)],
    db: Annotated[Session, Depends(get_db)],
) -> ManagerCommandResponse:
    """Revoke an existing manager command."""
    try:
        command = revoke_command(db, command_id=command_id, manager=current_admin)
        return ManagerCommandResponse.model_validate(command)
    except ApplicationException as exc:
        raise_http_exception(exc)
