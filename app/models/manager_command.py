
"""
Manager command database model for AI Guardian.

Stores permissions granted to agents by administrators.
"""

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    JSON,
    String,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


def utc_now() -> datetime:
    """Return the current UTC-aware datetime."""
    return datetime.now(timezone.utc)


class ManagerCommand(Base):
    """Represents an administrator-authorized command for an agent."""

    __tablename__ = "manager_commands"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        index=True,
    )

    command_id: Mapped[str] = mapped_column(
        String(100),
        unique=True,
        nullable=False,
        index=True,
    )

    manager_id: Mapped[int] = mapped_column(
        ForeignKey("admins.id"),
        nullable=False,
        index=True,
    )

    agent_id: Mapped[int] = mapped_column(
        ForeignKey("agents.id"),
        nullable=False,
        index=True,
    )

    allowed_actions: Mapped[list[str]] = mapped_column(
        JSON,
        nullable=False,
    )

    allowed_tables: Mapped[list[str]] = mapped_column(
        JSON,
        nullable=False,
    )

    allowed_columns: Mapped[dict[str, list[str]]] = mapped_column(
        JSON,
        nullable=False,
    )

    max_rows: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    remaining_quota: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
    )

    is_active: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False,
    )

    is_revoked: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )

    def __repr__(self) -> str:
        return (
            f"<ManagerCommand("
            f"id={self.id}, command_id={self.command_id!r})>"
        )
