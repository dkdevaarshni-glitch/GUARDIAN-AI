
"""
Operation request database model for AI Guardian.

Stores structured operations submitted by agents and their
security decisions. It does not store executable SQL.
"""

from datetime import datetime, timezone

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Integer,
    JSON,
    String,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.constants import DecisionStatus
from app.models.base import Base


def utc_now() -> datetime:
    """Return the current UTC-aware datetime."""
    return datetime.now(timezone.utc)


class OperationRequest(Base):
    """Represents a structured operation requested by an agent."""

    __tablename__ = "operation_requests"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        index=True,
    )

    request_id: Mapped[str] = mapped_column(
        String(100),
        unique=True,
        nullable=False,
        index=True,
    )

    agent_id: Mapped[int] = mapped_column(
        ForeignKey("agents.id"),
        nullable=False,
        index=True,
    )

    command_id: Mapped[int] = mapped_column(
        ForeignKey("manager_commands.id"),
        nullable=False,
        index=True,
    )

    operation_details: Mapped[dict] = mapped_column(
        JSON,
        nullable=False,
    )

    operation_hash: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
        index=True,
    )

    decision_status: Mapped[DecisionStatus] = mapped_column(
        String(20),
        default=DecisionStatus.BLOCK.value,
        nullable=False,
        index=True,
    )

    execution_status: Mapped[str] = mapped_column(
        String(30),
        default="NOT_EXECUTED",
        nullable=False,
    )

    decision_reason: Mapped[str | None] = mapped_column(
        String(500),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
        index=True,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )

    def __repr__(self) -> str:
        return (
            f"<OperationRequest("
            f"id={self.id}, request_id={self.request_id!r}, "
            f"decision={self.decision_status!r})>"
        )
