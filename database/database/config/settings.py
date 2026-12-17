"""Environment-driven settings for TiDB Cloud connections (never logs secrets)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import certifi
from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")


def _as_bool(value: str | None, default: bool = True) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _apply_cluster_prefix(owner_user: str, service_user: str) -> str:
    """Apply TiDB Cloud Serverless tenant prefix (e.g. '<prefix>.') respecting 32-char max."""
    if "." in owner_user and "." not in service_user:
        prefix = owner_user.split(".", 1)[0]
        max_suffix = max(1, 32 - len(prefix) - 1)
        short_aliases = {"guardian_readonly": "guardian_ro"}
        suffix = service_user
        if len(suffix) > max_suffix:
            suffix = short_aliases.get(service_user, service_user[:max_suffix])
        return f"{prefix}.{suffix}"
    return service_user


@dataclass(frozen=True)
class TiDBSettings:
    host: str
    port: int
    ssl_ca: str
    ssl_verify_cert: bool
    ssl_verify_identity: bool
    connect_timeout: int
    read_timeout: int
    write_timeout: int
    security_db: str
    biz_db: str
    owner_user: str
    owner_password: str
    guardian_app_user: str
    guardian_app_password: str
    guardian_readonly_user: str
    guardian_readonly_password: str
    gw_reader_user: str
    gw_reader_password: str
    gw_writer_user: str
    gw_writer_password: str
    seed_random_seed: int
    api_key_pepper: str

    def resolve_ssl_ca(self) -> str:
        if self.ssl_ca:
            candidate = Path(self.ssl_ca)
            if not candidate.is_absolute():
                candidate = PROJECT_ROOT / candidate
            if candidate.exists():
                return str(candidate)
        return certifi.where()

    def credentials_for_role(self, role: str) -> tuple[str, str, str | None]:
        """Return (username, password, default_database) for a named DB role."""
        mapping = {
            "owner": (self.owner_user, self.owner_password, None),
            "guardian_owner": (self.owner_user, self.owner_password, self.security_db),
            "biz_owner": (self.owner_user, self.owner_password, self.biz_db),
            "guardian_app": (self.guardian_app_user, self.guardian_app_password, self.security_db),
            "guardian_readonly": (self.guardian_readonly_user, self.guardian_readonly_password, self.security_db),
            "gw_reader": (self.gw_reader_user, self.gw_reader_password, self.biz_db),
            "gw_writer": (self.gw_writer_user, self.gw_writer_password, self.biz_db),
        }
        if role not in mapping:
            raise ValueError(f"Unknown database role: {role}")
        return mapping[role]


@lru_cache(maxsize=1)
def get_settings() -> TiDBSettings:
    owner_user = os.getenv("TIDB_OWNER_USER", "").strip()
    return TiDBSettings(
        host=os.getenv("TIDB_HOST", "").strip(),
        port=int(os.getenv("TIDB_PORT", "4000")),
        ssl_ca=os.getenv("TIDB_SSL_CA", "certs/ca.pem").strip(),
        ssl_verify_cert=_as_bool(os.getenv("TIDB_SSL_VERIFY_CERT"), True),
        ssl_verify_identity=_as_bool(os.getenv("TIDB_SSL_VERIFY_IDENTITY"), True),
        connect_timeout=int(os.getenv("TIDB_CONNECT_TIMEOUT", "10")),
        read_timeout=int(os.getenv("TIDB_READ_TIMEOUT", "15")),
        write_timeout=int(os.getenv("TIDB_WRITE_TIMEOUT", "15")),
        security_db=os.getenv("TIDB_SECURITY_DB", "ai_guardian_security").strip(),
        biz_db=os.getenv("TIDB_BIZ_DB", "ai_guardian_biz").strip(),
        owner_user=owner_user,
        owner_password=os.getenv("TIDB_OWNER_PASSWORD", ""),
        guardian_app_user=_apply_cluster_prefix(owner_user, os.getenv("TIDB_GUARDIAN_APP_USER", "guardian_app").strip()),
        guardian_app_password=os.getenv("TIDB_GUARDIAN_APP_PASSWORD", ""),
        guardian_readonly_user=_apply_cluster_prefix(owner_user, os.getenv("TIDB_GUARDIAN_READONLY_USER", "guardian_readonly").strip()),
        guardian_readonly_password=os.getenv("TIDB_GUARDIAN_READONLY_PASSWORD", ""),
        gw_reader_user=_apply_cluster_prefix(owner_user, os.getenv("TIDB_GW_READER_USER", "gw_reader").strip()),
        gw_reader_password=os.getenv("TIDB_GW_READER_PASSWORD", ""),
        gw_writer_user=_apply_cluster_prefix(owner_user, os.getenv("TIDB_GW_WRITER_USER", "gw_writer").strip()),
        gw_writer_password=os.getenv("TIDB_GW_WRITER_PASSWORD", ""),
        seed_random_seed=int(os.getenv("SEED_RANDOM_SEED", "20261217")),
        api_key_pepper=os.getenv("API_KEY_PEPPER", "").strip(),
    )


MIN_PASSWORD_LENGTH = 12
MIN_PEPPER_LENGTH = 32

_SERVICE_SECRET_VARS = (
    "TIDB_OWNER_PASSWORD",
    "TIDB_GUARDIAN_APP_PASSWORD",
    "TIDB_GUARDIAN_READONLY_PASSWORD",
    "TIDB_GW_READER_PASSWORD",
    "TIDB_GW_WRITER_PASSWORD",
)
_DEMO_SECRET_VARS = (
    "DEMO_ADMIN_PASSWORD",
    "DEMO_MANAGER_PASSWORD",
    "DEMO_APPROVER_PASSWORD",
    "DEMO_AUDITOR_PASSWORD",
)


def _is_placeholder(value: str) -> bool:
    upper = value.strip().upper()
    return not upper or "REPLACE_WITH" in upper or upper.startswith("YOUR_")


def require_provisioning_secrets(
    *, include_service_accounts: bool = True, include_demo: bool = True
) -> None:
    """Fail fast (without printing any secret) when .env still holds placeholders or weak values.

    There are deliberately NO built-in default passwords or peppers: every secret must come
    from the local .env file.
    """
    problems: list[str] = []
    names: list[str] = ["TIDB_OWNER_PASSWORD"]
    if include_service_accounts:
        names = list(_SERVICE_SECRET_VARS)
    if include_demo:
        names += list(_DEMO_SECRET_VARS)
    for name in names:
        value = os.getenv(name, "")
        if _is_placeholder(value):
            problems.append(f"{name} is missing or still a placeholder")
        elif name != "TIDB_OWNER_PASSWORD" and len(value) < MIN_PASSWORD_LENGTH:
            problems.append(f"{name} must be at least {MIN_PASSWORD_LENGTH} characters")
    if include_demo:
        pepper = os.getenv("API_KEY_PEPPER", "")
        if _is_placeholder(pepper) or len(pepper.strip()) < MIN_PEPPER_LENGTH:
            problems.append(f"API_KEY_PEPPER must be set and at least {MIN_PEPPER_LENGTH} characters")
    if problems:
        raise SystemExit("Refusing to continue; fix .env first:\n  - " + "\n  - ".join(problems))
