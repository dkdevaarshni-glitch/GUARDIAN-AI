"""
Audit logging and security alert service for AI Guardian.

Records security-relevant events without storing credentials or secrets,
populates hash-chain fields for future integrity checks, and manages
security alerts.
"""

from collections.abc import Mapping
from datetime import datetime, timezone
import hashlib
import json
from typing import Any
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog
from app.models.security_alert import SecurityAlert


_SENSITIVE_KEY_MARKERS = (
    "password",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "signature",
    "gateway_service_key",
    "jwt",
    "hmac",
    "credential",
)

_ALLOWED_ACTOR_TYPES = frozenset({"ADMIN", "AGENT", "SYSTEM"})
_ALLOWED_OUTCOMES = frozenset({"SUCCESS", "FAILURE", "BLOCKED", "PENDING"})
_ALLOWED_SEVERITIES = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})
_GENESIS_PREVIOUS_HASH = "0" * 64


def _is_sensitive_key(key: str) -> bool:
    """Return True if a key name looks like a secret or credential."""
    lowered = key.strip().lower().replace("-", "_")
    return any(marker in lowered for marker in _SENSITIVE_KEY_MARKERS)


def sanitize_audit_details(details: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """
    Return a JSON-safe copy of audit details with secret fields redacted.
    """
    if details is None:
        return None

    def _clean(value: Any) -> Any:
        if isinstance(value, Mapping):
            cleaned: dict[str, Any] = {}
            for k, v in value.items():
                key_str = str(k)
                if _is_sensitive_key(key_str):
                    cleaned[key_str] = "[REDACTED]"
                else:
                    cleaned[key_str] = _clean(v)
            return cleaned
        if isinstance(value, (list, tuple)):
            return [_clean(item) for item in value]
        if isinstance(value, datetime):
            dt = (
                value.replace(tzinfo=timezone.utc)
                if value.tzinfo is None
                else value.astimezone(timezone.utc)
            )
            return dt.isoformat()
        if isinstance(value, (str, int, float, bool)) or value is None:
            return value
        return str(value)

    return _clean(details)


def _compute_audit_entry_hash(
    *,
    previous_hash: str,
    actor_type: str,
    actor_id: str | None,
    action: str,
    resource_type: str,
    resource_id: str | None,
    outcome: str,
    details: dict[str, Any] | None,
    created_at: datetime,
) -> str:
    """Compute a deterministic SHA-256 entry hash chained to previous_hash."""
    payload = {
        "previous_hash": previous_hash,
        "actor_type": actor_type,
        "actor_id": actor_id,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "outcome": outcome,
        "details": details,
        "created_at": created_at.astimezone(timezone.utc).isoformat(),
    }
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def record_audit_event(
    db: Session,
    *,
    actor_type: str,
    actor_id: str | None,
    action: str,
    resource_type: str,
    resource_id: str | None,
    outcome: str,
    details: Mapping[str, Any] | None = None,
    commit: bool = False,
) -> AuditLog:
    """
    Create and persist an audit log record with secret redaction and
    hash-chain linkage to the latest existing audit entry.
    """
    normalized_actor_type = actor_type.strip().upper()
    if normalized_actor_type not in _ALLOWED_ACTOR_TYPES:
        normalized_actor_type = "SYSTEM"

    normalized_outcome = outcome.strip().upper()
    if normalized_outcome not in _ALLOWED_OUTCOMES:
        normalized_outcome = "FAILURE"

    sanitized_details = sanitize_audit_details(details) or {}
    sanitized_details.setdefault("event_id", uuid.uuid4().hex)

    latest_hash = db.execute(
        select(AuditLog.entry_hash)
        .order_by(AuditLog.id.desc())
        .limit(1)
    ).scalar_one_or_none()
    previous_hash = latest_hash or _GENESIS_PREVIOUS_HASH

    now = datetime.now(timezone.utc)
    actor_id_str = str(actor_id)[:100] if actor_id is not None else None
    resource_id_str = str(resource_id)[:100] if resource_id is not None else None

    entry_hash = _compute_audit_entry_hash(
        previous_hash=previous_hash,
        actor_type=normalized_actor_type,
        actor_id=actor_id_str,
        action=action[:100],
        resource_type=resource_type[:100],
        resource_id=resource_id_str,
        outcome=normalized_outcome,
        details=sanitized_details,
        created_at=now,
    )

    record = AuditLog(
        actor_type=normalized_actor_type,
        actor_id=actor_id_str,
        action=action[:100],
        resource_type=resource_type[:100],
        resource_id=resource_id_str,
        outcome=normalized_outcome,
        details=sanitized_details,
        previous_hash=previous_hash,
        entry_hash=entry_hash,
        integrity_status="CHAINED",
        created_at=now,
    )
    db.add(record)

    if commit:
        db.commit()
        db.refresh(record)
    else:
        db.flush()

    return record


def create_security_alert(
    db: Session,
    *,
    alert_type: str,
    severity: str,
    description: str,
    agent_id: int | None = None,
    operation_request_id: int | None = None,
    commit: bool = False,
) -> SecurityAlert:
    """Create and persist a security alert without sensitive secrets."""
    normalized_severity = severity.strip().upper()
    if normalized_severity not in _ALLOWED_SEVERITIES:
        normalized_severity = "HIGH"

    alert = SecurityAlert(
        alert_id=f"alt_{uuid.uuid4().hex[:16]}",
        alert_type=alert_type[:100],
        severity=normalized_severity,
        description=description,
        agent_id=agent_id,
        operation_request_id=operation_request_id,
        is_resolved=False,
        created_at=datetime.now(timezone.utc),
    )
    db.add(alert)

    if commit:
        db.commit()
        db.refresh(alert)
    else:
        db.flush()

    return alert


def list_audit_logs(
    db: Session,
    *,
    skip: int = 0,
    limit: int = 50,
    actor_type: str | None = None,
    action: str | None = None,
    outcome: str | None = None,
) -> list[AuditLog]:
    """Retrieve paginated audit log records with safe optional filters."""
    safe_skip = max(0, skip)
    safe_limit = min(max(1, limit), 200)

    stmt = select(AuditLog)
    if actor_type:
        stmt = stmt.where(AuditLog.actor_type == actor_type.strip().upper())
    if action:
        stmt = stmt.where(AuditLog.action == action.strip())
    if outcome:
        stmt = stmt.where(AuditLog.outcome == outcome.strip().upper())

    stmt = stmt.order_by(AuditLog.id.desc()).offset(safe_skip).limit(safe_limit)
    return list(db.execute(stmt).scalars().all())


def list_security_alerts(
    db: Session,
    *,
    skip: int = 0,
    limit: int = 50,
    severity: str | None = None,
    is_resolved: bool | None = None,
) -> list[SecurityAlert]:
    """Retrieve paginated security alerts with safe optional filters."""
    safe_skip = max(0, skip)
    safe_limit = min(max(1, limit), 200)

    stmt = select(SecurityAlert)
    if severity:
        stmt = stmt.where(SecurityAlert.severity == severity.strip().upper())
    if is_resolved is not None:
        stmt = stmt.where(SecurityAlert.is_resolved.is_(is_resolved))

    stmt = stmt.order_by(SecurityAlert.id.desc()).offset(safe_skip).limit(safe_limit)
    return list(db.execute(stmt).scalars().all())
