"""
Canonical operation hashing and server-to-server HMAC signing for AI Guardian.

Ensures the backend and internal secure gateway compute identical operation
hashes and verify request integrity, expiry, and protocol context.
"""

from collections.abc import Mapping
from datetime import datetime, timezone
from enum import Enum
import hashlib
import hmac
import json
import math
from typing import Any

from app.core.config import settings
from app.core.exceptions import (
    ApplicationException,
    AuthenticationError,
    InvalidOperationError,
)


GATEWAY_SIGNING_CONTEXT = "ai-guardian.gateway.execute.v1"

_SHA256_HEX_LENGTH = 64
_FORBIDDEN_RAW_SQL_KEYS = frozenset(
    {
        "sql",
        "raw_sql",
        "query",
        "statement",
        "sql_query",
        "command_text",
    }
)


def _get_hmac_secret() -> bytes:
    """Retrieve the configured HMAC secret without insecure fallback."""
    secret = settings.hmac_signing_secret.get_secret_value()
    if not secret or not secret.strip():
        raise ApplicationException(
            "HMAC signing secret is not configured.",
            error_code="HMAC_CONFIGURATION_ERROR",
            status_code=500,
        )
    return secret.encode("utf-8")


def _parse_utc_datetime(value: datetime | str | int | float) -> datetime:
    """Parse an expiry timestamp into a timezone-aware UTC datetime."""
    if isinstance(value, bool):
        raise InvalidOperationError("Expiry timestamp must not be a boolean.")

    if isinstance(value, (int, float)):
        if math.isnan(value) or math.isinf(value):
            raise InvalidOperationError("Expiry timestamp must be finite.")
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc)
        except (ValueError, OSError, OverflowError) as exc:
            raise InvalidOperationError("Invalid numeric expiry timestamp.") from exc

    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            raise InvalidOperationError("Expiry timestamp cannot be empty.")
        try:
            parsed = datetime.fromisoformat(raw)
        except ValueError as exc:
            raise InvalidOperationError("Invalid ISO-8601 expiry timestamp.") from exc
    elif isinstance(value, datetime):
        parsed = value
    else:
        raise InvalidOperationError("Unsupported expiry timestamp type.")

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise InvalidOperationError("Expiry timestamp must include a timezone.")

    return parsed.astimezone(timezone.utc)


def _is_valid_sha256_hex(value: str) -> bool:
    """Return True if value is a 64-character hex string."""
    if not isinstance(value, str) or len(value) != _SHA256_HEX_LENGTH:
        return False
    try:
        int(value, 16)
    except ValueError:
        return False
    return True


def _normalize_operation_value(value: Any) -> Any:
    """
    Recursively normalize structured operation values into deterministic
    JSON-serializable primitives while rejecting raw SQL keys and NaN/Inf.
    """
    if value is None:
        return None

    if isinstance(value, bool):
        return value

    if isinstance(value, int):
        return value

    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise InvalidOperationError(
                "Operation payload cannot contain NaN or Infinity."
            )
        return value

    if isinstance(value, Enum):
        return _normalize_operation_value(value.value)

    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise InvalidOperationError(
                "Operation datetime values must be timezone-aware."
            )
        return value.astimezone(timezone.utc).isoformat()

    if isinstance(value, str):
        return value

    if isinstance(value, Mapping):
        normalized_dict: dict[str, Any] = {}
        for key in sorted(value.keys(), key=lambda item: str(item)):
            if not isinstance(key, str) or not key.strip():
                raise InvalidOperationError(
                    "Operation mapping keys must be non-empty strings."
                )
            if key.strip().lower() in _FORBIDDEN_RAW_SQL_KEYS:
                raise InvalidOperationError(
                    "Raw SQL fields are prohibited in structured operations."
                )
            normalized_dict[key] = _normalize_operation_value(value[key])
        return normalized_dict

    if isinstance(value, (list, tuple)):
        return [_normalize_operation_value(item) for item in value]

    raise InvalidOperationError(
        f"Unsupported value type in structured operation: {type(value).__name__}."
    )


def canonicalize_operation(operation: Mapping[str, Any]) -> str:
    """
    Serialize a structured operation into canonical UTF-8 JSON.

    Rules:
    - Rejects empty mappings and raw SQL keys.
    - Normalizes Enums to values and datetimes to UTC ISO-8601 strings.
    - Sorts dictionary keys lexicographically at all depths.
    - Uses compact separators ``(",", ":")`` with ``ensure_ascii=False``.
    """
    if not isinstance(operation, Mapping) or not operation:
        raise InvalidOperationError(
            "Operation payload must be a non-empty mapping."
        )

    normalized = _normalize_operation_value(operation)
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def compute_operation_hash(operation: Mapping[str, Any]) -> str:
    """Calculate the deterministic SHA-256 hex digest of a structured operation."""
    canonical_json = canonicalize_operation(operation)
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def _build_signing_message(
    request_id: str,
    op_hash: str,
    expires_at: datetime | str | int | float,
) -> bytes:
    """
    Build the canonical UTF-8 byte message bound to context, request_id,
    operation hash, and UTC expiry.
    """
    if not isinstance(request_id, str) or not request_id.strip():
        raise InvalidOperationError("request_id must be a non-empty string.")

    if not _is_valid_sha256_hex(op_hash):
        raise InvalidOperationError("op_hash must be a valid SHA-256 hex digest.")

    canonical_expiry = _parse_utc_datetime(expires_at).isoformat()

    payload = {
        "context": GATEWAY_SIGNING_CONTEXT,
        "expires_at": canonical_expiry,
        "op_hash": op_hash.lower(),
        "request_id": request_id.strip(),
    }
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sign_gateway_request(
    request_id: str,
    op_hash: str,
    expires_at: datetime | str | int | float,
) -> str:
    """
    Create an HMAC-SHA256 signature for an internal gateway execution request.
    """
    secret = _get_hmac_secret()
    message = _build_signing_message(request_id, op_hash, expires_at)
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def validate_signed_gateway_request(
    request_id: str,
    op_hash: str,
    expires_at: datetime | str | int | float,
    signature: str,
    *,
    operation: Mapping[str, Any] | None = None,
    now: datetime | None = None,
) -> None:
    """
    Validate a signed gateway request's format, expiry, optional operation hash,
    and HMAC signature using constant-time comparison.

    Raises ``AuthenticationError`` or ``InvalidOperationError`` on failure.
    """
    secret = _get_hmac_secret()

    if not _is_valid_sha256_hex(signature):
        raise AuthenticationError("Malformed gateway request signature.")

    expiry_dt = _parse_utc_datetime(expires_at)
    current_utc = (
        now.astimezone(timezone.utc)
        if now is not None and now.tzinfo is not None
        else datetime.now(timezone.utc)
    )
    if expiry_dt <= current_utc:
        raise AuthenticationError("Signed gateway request has expired.")

    message = _build_signing_message(request_id, op_hash, expiry_dt)

    if operation is not None:
        expected_op_hash = compute_operation_hash(operation)
        if not hmac.compare_digest(expected_op_hash, op_hash.lower()):
            raise AuthenticationError("Operation hash mismatch.")

    expected_signature = hmac.new(secret, message, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_signature, signature.lower()):
        raise AuthenticationError("Invalid gateway request signature.")


def verify_gateway_signature(
    request_id: str,
    op_hash: str,
    expires_at: datetime | str | int | float,
    signature: str,
    *,
    operation: Mapping[str, Any] | None = None,
    now: datetime | None = None,
) -> bool:
    """
    Verify a signed gateway request, returning ``True`` when valid and ``False``
    when expired, malformed, or tampered.
    """
    try:
        validate_signed_gateway_request(
            request_id=request_id,
            op_hash=op_hash,
            expires_at=expires_at,
            signature=signature,
            operation=operation,
            now=now,
        )
        return True
    except (AuthenticationError, InvalidOperationError):
        return False
