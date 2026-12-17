"""
Agent API key generation, hashing, and verification utilities for AI Guardian.

Plaintext API keys are generated once during provisioning and never stored
or logged; only cryptographic SHA-256 digests are persisted.
"""

import hashlib
import hmac
import secrets

from app.core.config import settings
from app.core.exceptions import AuthenticationError


_API_KEY_RANDOM_BYTES = 32
_MIN_KEY_RANDOM_CHARS = 16
_SHA256_HEX_LENGTH = 64


def _is_valid_api_key_format(api_key: str) -> bool:
    """Return True if the presented API key matches the configured prefix/length."""
    if not isinstance(api_key, str) or not api_key:
        return False

    prefix = settings.agent_api_key_prefix
    if prefix and not api_key.startswith(prefix):
        return False

    return len(api_key) >= len(prefix) + _MIN_KEY_RANDOM_CHARS


def _is_valid_sha256_hex(value: str) -> bool:
    """Return True if value is a 64-character hexadecimal SHA-256 digest."""
    if not isinstance(value, str) or len(value) != _SHA256_HEX_LENGTH:
        return False

    try:
        int(value, 16)
    except ValueError:
        return False

    return True


def generate_agent_api_key() -> str:
    """
    Generate a cryptographically secure plaintext agent API key.

    Callers must return this key only once at provisioning time and never
    store or log the plaintext value.
    """
    token = secrets.token_urlsafe(_API_KEY_RANDOM_BYTES)
    return f"{settings.agent_api_key_prefix}{token}"


def hash_agent_api_key(api_key: str) -> str:
    """
    Compute the deterministic SHA-256 hex digest of an agent API key.

    Raises ``AuthenticationError`` when the key format is invalid.
    """
    if not _is_valid_api_key_format(api_key):
        raise AuthenticationError("Malformed agent API key.")

    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def create_agent_api_key_pair() -> tuple[str, str]:
    """
    Generate a new ``(plaintext_api_key, api_key_hash)`` pair for provisioning.
    """
    raw_key = generate_agent_api_key()
    return raw_key, hash_agent_api_key(raw_key)


def verify_agent_api_key(api_key: str, stored_hash: str) -> bool:
    """
    Verify a presented agent API key against a stored SHA-256 digest
    using constant-time comparison.
    """
    if not _is_valid_api_key_format(api_key) or not _is_valid_sha256_hex(stored_hash):
        return False

    candidate_hash = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
    return hmac.compare_digest(candidate_hash, stored_hash.lower())
