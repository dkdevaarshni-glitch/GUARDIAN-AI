"""TiDB Cloud connection utilities, session hardening, and hash-chained audit writer."""

from __future__ import annotations

import json
import ssl
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

import pymysql
from pymysql.cursors import DictCursor

from database.config.security_utils import compute_audit_entry_hash
from database.config.settings import TiDBSettings, get_settings


class ConfigurationError(RuntimeError):
    """Raised when required TiDB connection configuration is missing."""


def utc_now() -> datetime:
    """Return naive UTC datetime with microsecond precision for DATETIME(6)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _build_ssl_context(settings: TiDBSettings) -> ssl.SSLContext:
    ca_path = settings.resolve_ssl_ca()
    ctx = ssl.create_default_context(cafile=ca_path)
    ctx.check_hostname = settings.ssl_verify_identity
    ctx.verify_mode = ssl.CERT_REQUIRED if settings.ssl_verify_cert else ssl.CERT_NONE
    return ctx


def get_connection(
    role: str = "owner",
    database: str | None = None,
    settings: TiDBSettings | None = None,
    autocommit: bool = False,
) -> pymysql.connections.Connection:
    """Open a TLS-verified TiDB Cloud connection for the specified role."""
    cfg = settings or get_settings()
    if not cfg.host:
        raise ConfigurationError("TIDB_HOST is not configured in .env")

    user, password, default_db = cfg.credentials_for_role(role)
    if not user or not password:
        raise ConfigurationError(f"Credentials for role '{role}' are not configured in .env")

    target_db = database if database is not None else default_db

    conn = pymysql.connect(
        host=cfg.host,
        port=cfg.port,
        user=user,
        password=password,
        database=target_db,
        charset="utf8mb4",
        cursorclass=DictCursor,
        ssl=_build_ssl_context(cfg),
        connect_timeout=cfg.connect_timeout,
        read_timeout=cfg.read_timeout,
        write_timeout=cfg.write_timeout,
        autocommit=autocommit,
    )

    with conn.cursor() as cur:
        cur.execute("SET SESSION time_zone = '+00:00'")
        for session_sql in (
            "SET SESSION tidb_enable_check_constraint = ON",
            "SET SESSION tidb_txn_mode = 'pessimistic'",
        ):
            try:
                cur.execute(session_sql)
            except pymysql.MySQLError:
                # Some TiDB versions/tiers reject or deprecate certain session variables;
                # verification scripts explicitly test actual enforcement.
                pass
    if not autocommit:
        conn.commit()
    return conn


@contextmanager
def db_session(
    role: str = "owner",
    database: str | None = None,
    settings: TiDBSettings | None = None,
) -> Iterator[pymysql.connections.Connection]:
    """Transactional context manager that commits on success and rolls back on error."""
    conn = get_connection(role=role, database=database, settings=settings, autocommit=False)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def append_audit_event(
    conn: pymysql.connections.Connection,
    *,
    actor_type: str,
    actor_id: str,
    action: str,
    target_type: str,
    target_id: str | None = None,
    request_id: str | None = None,
    outcome: str = "SUCCESS",
    ip_address: str | None = None,
    details: dict[str, Any] | None = None,
    event_ts: datetime | None = None,
) -> str:
    """Append a hash-chained event to ai_guardian_security.audit_log inside a transaction.

    Serializes concurrent chain writes using SELECT ... FOR UPDATE on audit_chain_head.
    """
    ts = (event_ts or utc_now()).replace(tzinfo=None)
    ts_iso = ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    event_uuid = str(uuid.uuid4())
    details_obj = details or {}
    details_str = json.dumps(details_obj, sort_keys=True, ensure_ascii=True)

    with conn.cursor() as cur:
        cur.execute(
            "SELECT last_audit_id, last_entry_hash FROM audit_chain_head WHERE head_id = 1 FOR UPDATE"
        )
        head = cur.fetchone()
        if not head:
            raise RuntimeError("audit_chain_head row (head_id=1) is missing.")

        prev_hash = head["last_entry_hash"]
        entry_hash = compute_audit_entry_hash(
            prev_hash=prev_hash,
            event_ts_iso=ts_iso,
            actor_type=actor_type,
            actor_id=actor_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            request_id=request_id,
            outcome=outcome,
            details=details_obj,
        )

        cur.execute(
            """
            INSERT INTO audit_log (
                event_uuid, event_ts, actor_type, actor_id, action,
                target_type, target_id, request_id, outcome, ip_address,
                details_json, prev_hash, entry_hash
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                event_uuid,
                ts,
                actor_type,
                actor_id,
                action,
                target_type,
                target_id,
                request_id,
                outcome,
                ip_address,
                details_str,
                prev_hash,
                entry_hash,
            ),
        )
        new_audit_id = cur.lastrowid

        cur.execute(
            "UPDATE audit_chain_head SET last_audit_id = %s, last_entry_hash = %s WHERE head_id = 1",
            (new_audit_id, entry_hash),
        )

    return entry_hash
