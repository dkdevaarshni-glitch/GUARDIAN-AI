"""
Password hashing and verification primitives for AI Guardian.

Uses Python's standard-library scrypt key derivation function with
per-password cryptographic salts and constant-time digest comparison.
"""

import hashlib
import hmac
import secrets


_HASH_ALGORITHM = "scrypt"
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SALT_BYTES = 16
_DK_LEN = 32
_MAX_SCRYPT_MEMORY = 32 * 1024 * 1024
_MIN_SCRYPT_N = 1024
_MAX_SCRYPT_P = 16


def hash_password(password: str) -> str:
    """
    Hash a plaintext password using scrypt with a random salt.

    Format: ``scrypt$<n>$<r>$<p>$<salt_hex>$<digest_hex>``.
    """
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string.")

    salt = secrets.token_bytes(_SALT_BYTES)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        maxmem=_MAX_SCRYPT_MEMORY,
        dklen=_DK_LEN,
    )
    return (
        f"{_HASH_ALGORITHM}${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}"
        f"${salt.hex()}${derived.hex()}"
    )


def verify_password(plain_password: str, password_hash: str) -> bool:
    """
    Verify a plaintext password against a stored scrypt password hash.

    Returns ``False`` safely for mismatched passwords or malformed hashes.
    """
    if (
        not isinstance(plain_password, str)
        or not plain_password
        or not isinstance(password_hash, str)
        or not password_hash
    ):
        return False

    parts = password_hash.split("$")
    if len(parts) != 6:
        return False

    algorithm, n_str, r_str, p_str, salt_hex, digest_hex = parts
    if algorithm != _HASH_ALGORITHM:
        return False

    try:
        n = int(n_str)
        r = int(r_str)
        p = int(p_str)
        salt = bytes.fromhex(salt_hex)
        expected_digest = bytes.fromhex(digest_hex)
    except (ValueError, TypeError):
        return False

    # Reject invalid or resource-exhausting cost parameters.
    if (
        n < _MIN_SCRYPT_N
        or (n & (n - 1)) != 0
        or r < 1
        or p < 1
        or p > _MAX_SCRYPT_P
        or len(salt) < _SALT_BYTES
        or len(expected_digest) != _DK_LEN
        or (128 * n * r) > _MAX_SCRYPT_MEMORY
    ):
        return False

    try:
        derived = hashlib.scrypt(
            plain_password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            maxmem=_MAX_SCRYPT_MEMORY,
            dklen=len(expected_digest),
        )
    except (ValueError, TypeError, OverflowError):
        return False

    return hmac.compare_digest(derived, expected_digest)
