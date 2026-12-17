
"""
Security alert database model for AI Guardian.

Stores security events and suspicious activities
without exposing credentials or sensitive secrets.
"""

from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


def utc_now() -> datetime:
    """Return the current UTC-aware datetime."""
    return datetime.now(timezone.utc)


class SecurityAlert(Base):
    """Represents a security incident detected by AI Guardian."""

    __tablename__ = "security_alerts"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        index=True,
    )

    alert_id: Mapped[str] = mapped_column(
        String(100),
        unique=True,
        nullable=False,
        index=True,
    )

    alert_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        index=True,
    )

    severity: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        index=True,
    )

    description: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    agent_id: Mapped[int | None] = mapped_column(
        ForeignKey("agents.id"),
        nullable=True,
        index=True,
    )

    operation_request_id: Mapped[int | None] = mapped_column(
        ForeignKey("operation_requests.id"),
        nullable=True,
        index=True,
    )

    is_resolved: Mapped[bool] = mapped_column(
        default=False,
        nullable=False,
    )

    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
        index=True,
    )

    def __repr__(self) -> str:
        return (
            f"<SecurityAlert("
            f"id={self.id}, alert_id={self.alert_id!r}, "
            f"severity={self.severity!r})>"
        )
