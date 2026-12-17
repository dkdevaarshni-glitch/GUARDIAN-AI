"""
JWT creation and verification utilities for AI Guardian human users.

Used exclusively for authenticated administrators/managers, never for
AI agent API-key authentication.
"""

from datetime import datetime, timedelta, timezone
from typing import Any

import jwt

from app.core.config import settings
from app.core.exceptions import ApplicationException, AuthenticationError


_ALLOWED_JWT_ALGORITHMS = frozenset({"HS256", "HS384", "HS512"})
_ACCESS_TOKEN_TYPE = "access"
_RESERVED_CLAIMS = frozenset({"sub", "role", "type", "exp", "iat"})


def _get_jwt_configuration() -> tuple[str, str, int]:
    """Load and validate JWT signing configuration without insecure fallbacks."""
    secret = settings.jwt_secret_key.get_secret_value()
    if not secret or not secret.strip():
        raise ApplicationException(
            "JWT signing secret is not configured.",
            error_code="JWT_CONFIGURATION_ERROR",
            status_code=500,
        )

    algorithm = settings.jwt_algorithm.strip()
    if algorithm not in _ALLOWED_JWT_ALGORITHMS:
        raise ApplicationException(
            "Configured JWT algorithm is not supported.",
            error_code="JWT_CONFIGURATION_ERROR",
            status_code=500,
        )

    return secret, algorithm, settings.access_token_expire_minutes


def get_access_token_expires_in() -> int:
    """Return the configured access token lifetime in seconds."""
    return settings.access_token_expire_minutes * 60


def create_access_token(
    subject: str | int,
    role: str = "admin",
    expires_delta: timedelta | None = None,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    """
    Create a signed JWT access token for an authenticated administrator/manager.

    Includes ``sub``, ``role``, ``type``, ``iat``, and ``exp`` claims.
    """
    secret, algorithm, expire_minutes = _get_jwt_configuration()

    subject_str = str(subject).strip() if subject is not None else ""
    if not subject_str:
        raise ValueError("Token subject must be non-empty.")

    if not isinstance(role, str) or not role.strip():
        raise ValueError("Token role must be a non-empty string.")

    lifetime = (
        expires_delta
        if expires_delta is not None
        else timedelta(minutes=expire_minutes)
    )
    if lifetime.total_seconds() <= 0:
        raise ValueError("Token expiry duration must be positive.")

    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {}

    if extra_claims:
        for key, value in extra_claims.items():
            if key in _RESERVED_CLAIMS:
                raise ValueError(
                    f"Cannot override reserved JWT claim: {key}."
                )
            payload[key] = value

    payload.update(
        {
            "sub": subject_str,
            "role": role.strip(),
            "type": _ACCESS_TOKEN_TYPE,
            "iat": int(now.timestamp()),
            "exp": int((now + lifetime).timestamp()),
        }
    )

    return jwt.encode(payload, secret, algorithm=algorithm)


def verify_access_token(token: str) -> dict[str, Any]:
    """
    Verify a JWT access token and return its validated claims.

    Validates signature, expiration, token type, subject, and role.
    Raises ``AuthenticationError`` for expired or malformed tokens.
    """
    if not isinstance(token, str) or not token.strip():
        raise AuthenticationError("Missing or malformed access token.")

    secret, algorithm, _ = _get_jwt_configuration()

    try:
        payload = jwt.decode(
            token.strip(),
            secret,
            algorithms=[algorithm],
            options={"require": ["sub", "role", "type", "exp"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise AuthenticationError("Access token has expired.") from exc
    except jwt.PyJWTError as exc:
        raise AuthenticationError("Invalid access token.") from exc

    if not isinstance(payload, dict):
        raise AuthenticationError("Invalid access token payload.")

    if payload.get("type") != _ACCESS_TOKEN_TYPE:
        raise AuthenticationError("Invalid access token type.")

    subject = payload.get("sub")
    if not isinstance(subject, str) or not subject.strip():
        raise AuthenticationError("Invalid access token subject.")

    role = payload.get("role")
    if not isinstance(role, str) or not role.strip():
        raise AuthenticationError("Invalid access token role.")

    return payload
