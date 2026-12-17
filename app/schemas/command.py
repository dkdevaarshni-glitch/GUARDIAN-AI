
"""
Manager command schemas for AI Guardian.

Validates administrator-created permissions granted to agents.
"""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.constants import OperationAction


class ManagerCommandCreate(BaseModel):
    """Validates a new manager command."""

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    agent_id: int = Field(gt=0)

    allowed_actions: list[OperationAction] = Field(
        min_length=1,
    )

    allowed_tables: list[str] = Field(
        min_length=1,
    )

    allowed_columns: dict[str, list[str]] = Field(
        min_length=1,
    )

    max_rows: int = Field(
        gt=0,
        le=10000,
    )

    remaining_quota: int = Field(
        gt=0,
    )

    expires_at: datetime

    @field_validator("allowed_tables")
    @classmethod
    def validate_tables(cls, tables: list[str]) -> list[str]:
        """Reject empty or duplicate table names."""
        cleaned = [table.strip() for table in tables]

        if any(not table for table in cleaned):
            raise ValueError("Table names cannot be empty.")

        if len(cleaned) != len(set(cleaned)):
            raise ValueError("Duplicate table names are not allowed.")

        return cleaned

    @field_validator("allowed_columns")
    @classmethod
    def validate_columns(
        cls,
        columns: dict[str, list[str]],
    ) -> dict[str, list[str]]:
        """Validate table-to-column permission mappings."""
        cleaned: dict[str, list[str]] = {}

        for table, column_list in columns.items():
            table_name = table.strip()

            if not table_name:
                raise ValueError("Table names cannot be empty.")

            if not column_list:
                raise ValueError(
                    f"At least one column is required for {table_name}."
                )

            values = [column.strip() for column in column_list]

            if any(not column for column in values):
                raise ValueError("Column names cannot be empty.")

            if len(values) != len(set(values)):
                raise ValueError(
                    f"Duplicate columns are not allowed for {table_name}."
                )

            cleaned[table_name] = values

        return cleaned

    @field_validator("allowed_actions")
    @classmethod
    def validate_actions(
        cls,
        actions: list[OperationAction],
    ) -> list[OperationAction]:
        """Reject duplicate actions."""
        if len(actions) != len(set(actions)):
            raise ValueError("Duplicate actions are not allowed.")

        return actions

    @field_validator("expires_at")
    @classmethod
    def validate_expiry(cls, value: datetime) -> datetime:
        """Require a timezone-aware future expiry time."""
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Expiry time must include a timezone.")

        if value <= datetime.now(value.tzinfo):
            raise ValueError("Expiry time must be in the future.")

        return value


class ManagerCommandUpdate(BaseModel):
    """Validates partial updates to an existing manager command."""

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    allowed_actions: list[OperationAction] | None = None

    allowed_tables: list[str] | None = None

    allowed_columns: dict[str, list[str]] | None = None

    max_rows: int | None = Field(
        default=None,
        gt=0,
        le=10000,
    )

    remaining_quota: int | None = Field(
        default=None,
        ge=0,
    )

    expires_at: datetime | None = None

    is_active: bool | None = None

    is_revoked: bool | None = None


class ManagerCommandResponse(BaseModel):
    """Defines the public manager command response."""

    model_config = ConfigDict(
        from_attributes=True,
        extra="forbid",
    )

    id: int
    command_id: str
    agent_id: int
    allowed_actions: list[str]
    allowed_tables: list[str]
    allowed_columns: dict[str, list[str]]
    max_rows: int
    remaining_quota: int
    expires_at: datetime
    is_active: bool
    is_revoked: bool
    created_at: datetime
    updated_at: datetime
