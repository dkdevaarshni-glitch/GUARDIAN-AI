
"""
Audit log schemas for AI Guardian.

Defines the public response format for audit records
without exposing internal integrity hashes.
"""

from datetime import datetime
from typing import Literal, Any

from pydantic import BaseModel, ConfigDict, Field


class AuditLogResponse(BaseModel):
    """Defines the public audit log response."""

    model_config = ConfigDict(
        from_attributes=True,
        extra="forbid",
    )

    id: int

    actor_type: Literal[
        "ADMIN",
        "AGENT",
        "SYSTEM",
    ]

    actor_id: str | None

    action: str = Field(
        min_length=1,
        max_length=100,
    )

    resource_type: str = Field(
        min_length=1,
        max_length=100,
    )

    resource_id: str | None

    outcome: Literal[
        "SUCCESS",
        "FAILURE",
        "BLOCKED",
        "PENDING",
    ]

    details: dict[str, Any] | None

    created_at: datetime
