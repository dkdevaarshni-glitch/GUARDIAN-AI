
"""
Authentication schemas for AI Guardian.

Defines validated login requests and authentication responses.
"""

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class LoginRequest(BaseModel):
    """Validates administrator login credentials."""

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    email: EmailStr

    password: str = Field(
        min_length=8,
        max_length=128,
    )


class TokenResponse(BaseModel):
    """Represents a successful authentication response."""

    model_config = ConfigDict(
        extra="forbid",
    )

    access_token: str

    token_type: str = "bearer"

    expires_in: int = Field(
        gt=0,
        description="Token lifetime in seconds.",
    )
