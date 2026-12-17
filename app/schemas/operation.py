
"""
Operation request schemas for AI Guardian.

Accepts structured database operations instead of raw SQL.
"""

from datetime import datetime
from typing import Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from app.core.constants import OperationAction, DecisionStatus


ALLOWED_FILTER_OPERATORS = {
    "eq",
    "ne",
    "gt",
    "gte",
    "lt",
    "lte",
    "in",
    "nin",
    "contains",
}


class OperationFilter(BaseModel):
    """Validates one structured filter condition."""

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    column: str = Field(
        min_length=1,
        max_length=100,
    )

    operator: str

    value: Any

    @field_validator("operator")
    @classmethod
    def validate_operator(cls, value: str) -> str:
        """Allow only explicitly supported filter operators."""
        if value not in ALLOWED_FILTER_OPERATORS:
            raise ValueError("Unsupported filter operator.")

        return value


class OperationRequestCreate(BaseModel):
    """Validates an agent's structured operation request."""

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    command_id: int = Field(gt=0)

    action: OperationAction

    table: str = Field(
        min_length=1,
        max_length=100,
    )

    values: dict[str, Any] | None = None

    filters: list[OperationFilter] = Field(
        default_factory=list,
        max_length=20,
    )

    limit: int = Field(
        default=100,
        gt=0,
        le=10000,
    )

    @field_validator("table")
    @classmethod
    def validate_table(cls, value: str) -> str:
        """Reject blank table names."""
        if not value.strip():
            raise ValueError("Table name cannot be empty.")

        return value

    @field_validator("values")
    @classmethod
    def validate_values(
        cls,
        value: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        """Reject empty column names in operation values."""
        if value is None:
            return value

        if not value:
            raise ValueError("Operation values cannot be empty.")

        if any(not column.strip() for column in value):
            raise ValueError("Column names cannot be empty.")

        return value

    @model_validator(mode="after")
    def validate_operation_structure(self):
        """Ensure values and filters match the requested action."""

        if self.action == OperationAction.SELECT:
            if self.values is not None:
                raise ValueError("SELECT cannot contain update values.")

        elif self.action == OperationAction.INSERT:
            if not self.values:
                raise ValueError("INSERT requires values.")

            if self.filters:
                raise ValueError("INSERT cannot contain filters.")

        elif self.action == OperationAction.UPDATE:
            if not self.values:
                raise ValueError("UPDATE requires values.")

            if not self.filters:
                raise ValueError("UPDATE requires filters.")

        elif self.action == OperationAction.DELETE:
            if self.values is not None:
                raise ValueError("DELETE cannot contain values.")

            if not self.filters:
                raise ValueError("DELETE requires filters.")

        return self


class OperationRequestResponse(BaseModel):
    """Defines the public operation request response."""

    model_config = ConfigDict(
        from_attributes=True,
        extra="forbid",
    )

    id: int
    request_id: str
    command_id: int
    operation_details: dict[str, Any]
    decision_status: DecisionStatus
    execution_status: str
    decision_reason: str | None
    created_at: datetime
    updated_at: datetime
