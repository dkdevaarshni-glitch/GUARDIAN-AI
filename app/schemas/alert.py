
"""
Security alert schemas for AI Guardian.

Defines the public response format for security alerts.
"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class SecurityAlertResponse(BaseModel):
    """Defines the public security alert response."""

    model_config = ConfigDict(
        from_attributes=True,
        extra="forbid",
    )

    id: int

    alert_id: str

    alert_type: str = Field(
        min_length=1,
        max_length=100,
    )

    severity: Literal[
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL",
    ]

    description: str

    agent_id: int | None

    operation_request_id: int | None

    is_resolved: bool

    resolved_at: datetime | None

    created_at: datetime
