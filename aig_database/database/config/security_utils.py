"""Cryptographic, Argon2id, and canonical JSON helpers for AI Guardian."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

# Argon2id tuned for secure hashing of human passwords and agent API keys
_PH = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
)


def canonical_json(obj: Any) -> str:
    """Return deterministic canonical JSON for hashing and audit chaining."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def hash_password(password: str) -> str:
    """Hash a human password using Argon2id."""
    if not password or len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    return _PH.hash(password)


def verify_password(password_hash: str, candidate: str) -> bool:
    try:
        return _PH.verify(password_hash, candidate)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


MIN_PEPPER_LENGTH = 32


def _require_pepper(pepper: str) -> None:
    if not pepper or len(pepper) < MIN_PEPPER_LENGTH:
        raise ValueError(f"API key pepper must be at least {MIN_PEPPER_LENGTH} characters.")


def generate_agent_api_key(pepper: str) -> tuple[str, str, str]:
    """Generate (raw_api_key, key_prefix, argon2id_hash) for an AI agent."""
    _require_pepper(pepper)
    prefix = f"agk_{secrets.token_hex(4)}"
    secret = secrets.token_urlsafe(24)
    raw_key = f"{prefix}_{secret}"
    peppered = hmac.new(pepper.encode("utf-8"), raw_key.encode("utf-8"), hashlib.sha256).hexdigest()
    key_hash = _PH.hash(peppered)
    return raw_key, prefix, key_hash


def hash_agent_api_key(raw_key: str, pepper: str) -> str:
    _require_pepper(pepper)
    peppered = hmac.new(pepper.encode("utf-8"), raw_key.encode("utf-8"), hashlib.sha256).hexdigest()
    return _PH.hash(peppered)


def verify_agent_api_key(stored_hash: str, raw_key: str, pepper: str) -> bool:
    _require_pepper(pepper)
    peppered = hmac.new(pepper.encode("utf-8"), raw_key.encode("utf-8"), hashlib.sha256).hexdigest()
    try:
        return _PH.verify(stored_hash, peppered)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def compute_audit_entry_hash(
    prev_hash: str,
    event_ts_iso: str,
    actor_type: str,
    actor_id: str,
    action: str,
    target_type: str,
    target_id: str | None,
    request_id: str | None,
    outcome: str,
    details: dict[str, Any],
) -> str:
    payload = canonical_json(
        {
            "event_ts": event_ts_iso,
            "actor_type": actor_type,
            "actor_id": actor_id,
            "action": action,
            "target_type": target_type,
            "target_id": target_id,
            "request_id": request_id,
            "outcome": outcome,
            "details": details,
        }
    )
    return sha256_hex(f"{prev_hash}{payload}")
