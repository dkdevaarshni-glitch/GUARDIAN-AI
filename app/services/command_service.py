"""
Manager command lifecycle and quota enforcement service for AI Guardian.

Creates scoped commands within system policy boundaries, validates ownership,
expiry, and status, and atomically consumes remaining operation quota.
"""

from datetime import datetime, timezone
import uuid

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.constants import OperationAction
from app.core.exceptions import (
    ApplicationException,
    InvalidOperationError,
    PolicyViolationError,
)
from app.models.admin import Admin
from app.models.agent import Agent
from app.models.manager_command import ManagerCommand
from app.schemas.command import ManagerCommandCreate
from app.services.audit_service import record_audit_event
from app.services.policy_engine import (
    PROHIBITED_SYSTEM_TABLES,
    is_valid_identifier,
)


def _as_utc(dt: datetime) -> datetime:
    """Normalize SQLite naive/aware datetimes to timezone-aware UTC."""
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _validate_command_scope(payload: ManagerCommandCreate) -> None:
    """Ensure manager-issued command permissions never exceed system policy."""
    allowed_action_values = {action.value for action in OperationAction}
    for action in payload.allowed_actions:
        action_val = action.value if isinstance(action, OperationAction) else str(action)
        if action_val not in allowed_action_values:
            raise InvalidOperationError("Command contains an unsupported action.")

    for table in payload.allowed_tables:
        if not is_valid_identifier(table) or table.lower() in PROHIBITED_SYSTEM_TABLES:
            raise PolicyViolationError(
                f"Table '{table}' is invalid or prohibited by system policy."
            )

    if set(payload.allowed_columns.keys()) != set(payload.allowed_tables):
        raise InvalidOperationError(
            "allowed_columns keys must exactly match allowed_tables."
        )

    for table, columns in payload.allowed_columns.items():
        if not columns:
            raise InvalidOperationError(
                f"At least one allowed column is required for table '{table}'."
            )
        for col in columns:
            if not is_valid_identifier(col):
                raise InvalidOperationError(
                    f"Column '{col}' for table '{table}' is invalid."
                )


def create_command(
    db: Session,
    *,
    manager: Admin,
    payload: ManagerCommandCreate,
) -> ManagerCommand:
    """
    Create a scoped manager command for a registered active agent.
    """
    _validate_command_scope(payload)

    agent = db.execute(
        select(Agent).where(Agent.id == payload.agent_id)
    ).scalar_one_or_none()
    if agent is None:
        raise ApplicationException(
            "Target agent not found.",
            error_code="AGENT_NOT_FOUND",
            status_code=404,
        )
    if not agent.is_active:
        raise InvalidOperationError(
            "Cannot issue a command to an inactive agent."
        )

    command = ManagerCommand(
        command_id=f"cmd_{uuid.uuid4().hex[:16]}",
        manager_id=manager.id,
        agent_id=agent.id,
        allowed_actions=[action.value for action in payload.allowed_actions],
        allowed_tables=list(payload.allowed_tables),
        allowed_columns={k: list(v) for k, v in payload.allowed_columns.items()},
        max_rows=payload.max_rows,
        remaining_quota=payload.remaining_quota,
        expires_at=payload.expires_at.astimezone(timezone.utc),
        is_active=True,
        is_revoked=False,
    )
    db.add(command)
    db.flush()

    record_audit_event(
        db,
        actor_type="ADMIN",
        actor_id=str(manager.id),
        action="COMMAND_CREATED",
        resource_type="manager_command",
        resource_id=str(command.id),
        outcome="SUCCESS",
        details={
            "command_id": command.command_id,
            "agent_id": command.agent_id,
            "allowed_actions": command.allowed_actions,
            "allowed_tables": command.allowed_tables,
            "max_rows": command.max_rows,
            "remaining_quota": command.remaining_quota,
        },
        commit=True,
    )
    db.refresh(command)
    return command


def get_command_by_id(db: Session, command_id: int) -> ManagerCommand:
    """Retrieve a manager command by primary key or raise 404."""
    command = db.execute(
        select(ManagerCommand).where(ManagerCommand.id == command_id)
    ).scalar_one_or_none()
    if command is None:
        raise ApplicationException(
            "Manager command not found.",
            error_code="COMMAND_NOT_FOUND",
            status_code=404,
        )
    return command


def list_commands(
    db: Session,
    *,
    agent_id: int | None = None,
    skip: int = 0,
    limit: int = 50,
) -> list[ManagerCommand]:
    """List manager commands with optional agent filter and pagination."""
    safe_skip = max(0, skip)
    safe_limit = min(max(1, limit), 200)

    stmt = select(ManagerCommand)
    if agent_id is not None:
        stmt = stmt.where(ManagerCommand.agent_id == agent_id)
    stmt = stmt.order_by(ManagerCommand.id.desc()).offset(safe_skip).limit(safe_limit)
    return list(db.execute(stmt).scalars().all())


def revoke_command(
    db: Session,
    *,
    command_id: int,
    manager: Admin,
) -> ManagerCommand:
    """Revoke an existing manager command and audit the revocation."""
    command = get_command_by_id(db, command_id)
    command.is_revoked = True
    command.is_active = False

    record_audit_event(
        db,
        actor_type="ADMIN",
        actor_id=str(manager.id),
        action="COMMAND_REVOKED",
        resource_type="manager_command",
        resource_id=str(command.id),
        outcome="SUCCESS",
        details={"command_id": command.command_id},
        commit=True,
    )
    db.refresh(command)
    return command


def consume_command_quota(
    db: Session,
    *,
    command_id: int,
    agent_id: int,
    now: datetime | None = None,
) -> ManagerCommand:
    """
    Validate command status/expiry and atomically decrement remaining_quota by 1.

    Uses a conditional SQL UPDATE so concurrent requests cannot consume quota
    below zero.
    """
    current_utc = (
        now.astimezone(timezone.utc)
        if now is not None and now.tzinfo is not None
        else datetime.now(timezone.utc)
    )
    command = get_command_by_id(db, command_id)

    if command.agent_id != agent_id:
        raise PolicyViolationError(
            "Manager command does not belong to this agent."
        )
    if not command.is_active or command.is_revoked:
        raise PolicyViolationError("Manager command is inactive or revoked.")
    if _as_utc(command.expires_at) <= current_utc:
        raise PolicyViolationError("Manager command has expired.")

    stmt = (
        update(ManagerCommand)
        .where(
            ManagerCommand.id == command_id,
            ManagerCommand.agent_id == agent_id,
            ManagerCommand.is_active.is_(True),
            ManagerCommand.is_revoked.is_(False),
            ManagerCommand.remaining_quota > 0,
        )
        .values(remaining_quota=ManagerCommand.remaining_quota - 1)
    )
    result = db.execute(stmt)
    if result.rowcount != 1:
        raise PolicyViolationError(
            "Manager command operation quota is exhausted or command is invalid."
        )

    db.expire(command)
    refreshed = get_command_by_id(db, command_id)
    return refreshed
