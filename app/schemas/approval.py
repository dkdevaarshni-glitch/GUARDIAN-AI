
"""
Approval schemas for AI Guardian.

Validates administrator approval and rejection decisions.
"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ApprovalDecisionRequest(BaseModel):
    """Validates an administrator's decision on an operation."""

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    decision: Literal["APPROVED", "REJECTED"]

    decision_reason: str | None = Field(
        default=None,
        max_length=500,
    )


class ApprovalResponse(BaseModel):
    """Defines the public approval response."""

    model_config = ConfigDict(
        from_attributes=True,
        extra="forbid",
    )

    id: int
    approval_id: str
    operation_request_id: int
    status: Literal[
        "PENDING",
        "APPROVED",
        "REJECTED",
        "EXPIRED",
    ]
    expires_at: datetime
    is_consumed: bool
    consumed_at: datetime | None
    decision_reason: str | None
    created_at: datetime
    updated_at: datetime


class ApprovalDecisionResponse(BaseModel):
    """Returns the result of an administrator's decision."""

    model_config = ConfigDict(
        extra="forbid",
    )

    approval_id: str

    operation_request_id: int

    status: Literal[
        "APPROVED",
        "REJECTED",
    ]

    decision_reason: str | None

    decided_at: datetime
