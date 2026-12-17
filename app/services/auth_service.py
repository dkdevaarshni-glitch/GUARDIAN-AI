"""
Authentication and provisioning service for AI Guardian.

Handles administrator login via stored password hashes, JWT issuance,
secure agent provisioning, and API-key authentication for agents.
"""

from datetime import datetime, timezone
import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.exceptions import (
    AuthenticationError,
    AuthorizationError,
    InvalidOperationError,
)
from app.models.admin import Admin
from app.models.agent import Agent
from app.schemas.auth import TokenResponse
from app.security.agent_api_key import (
    create_agent_api_key_pair,
    hash_agent_api_key,
    verify_agent_api_key,
)
from app.security.jwt import create_access_token, get_access_token_expires_in
from app.security.password import verify_password
from app.services.audit_service import record_audit_event


def _as_utc(dt: datetime) -> datetime:
    """Normalize SQLite naive/aware datetimes to timezone-aware UTC."""
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def authenticate_admin(
    db: Session,
    *,
    email: str,
    password: str,
) -> tuple[Admin, TokenResponse]:
    """
    Authenticate an administrator/manager using email and password hash.

    Returns ``(admin, TokenResponse)`` on success; raises ``AuthenticationError``
    on invalid credentials or inactive account.
    """
    normalized_email = email.strip().lower()
    admin = db.execute(
        select(Admin).where(func.lower(Admin.email) == normalized_email)
    ).scalar_one_or_none()

    if admin is None or not verify_password(password, admin.password_hash):
        record_audit_event(
            db,
            actor_type="ADMIN",
            actor_id=normalized_email,
            action="ADMIN_LOGIN",
            resource_type="admin",
            resource_id=str(admin.id) if admin else None,
            outcome="FAILURE",
            details={"reason": "Invalid credentials"},
            commit=True,
        )
        raise AuthenticationError("Invalid email or password.")

    if not admin.is_active:
        record_audit_event(
            db,
            actor_type="ADMIN",
            actor_id=str(admin.id),
            action="ADMIN_LOGIN",
            resource_type="admin",
            resource_id=str(admin.id),
            outcome="BLOCKED",
            details={"reason": "Inactive administrator account"},
            commit=True,
        )
        raise AuthenticationError("Administrator account is inactive.")

    access_token = create_access_token(
        subject=str(admin.id),
        role="admin",
    )
    token_response = TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=get_access_token_expires_in(),
    )

    record_audit_event(
        db,
        actor_type="ADMIN",
        actor_id=str(admin.id),
        action="ADMIN_LOGIN",
        resource_type="admin",
        resource_id=str(admin.id),
        outcome="SUCCESS",
        commit=True,
    )

    return admin, token_response


def get_active_admin_by_id(db: Session, admin_id: int) -> Admin:
    """Resolve an active administrator from a verified JWT subject."""
    admin = db.execute(
        select(Admin).where(Admin.id == admin_id)
    ).scalar_one_or_none()

    if admin is None or not admin.is_active:
        raise AuthenticationError("Administrator account not found or inactive.")

    return admin


def provision_agent(
    db: Session,
    *,
    name: str,
    agent_id: str | None = None,
    actor_admin_id: int | None = None,
) -> tuple[Agent, str]:
    """
    Provision a new AI agent and return ``(agent, plaintext_api_key)``.

    Only the SHA-256 hash of the API key is stored; the plaintext key is
    returned once and never persisted or logged.
    """
    cleaned_name = name.strip()
    if not cleaned_name:
        raise InvalidOperationError("Agent name cannot be empty.")

    cleaned_agent_id = (
        agent_id.strip() if agent_id and agent_id.strip() else f"agent_{uuid.uuid4().hex[:16]}"
    )

    existing = db.execute(
        select(Agent).where(Agent.agent_id == cleaned_agent_id)
    ).scalar_one_or_none()
    if existing is not None:
        raise InvalidOperationError("Agent identifier already exists.")

    raw_api_key, api_key_hash = create_agent_api_key_pair()
    agent = Agent(
        agent_id=cleaned_agent_id,
        name=cleaned_name,
        api_key_hash=api_key_hash,
        is_active=True,
        is_suspended=False,
    )
    db.add(agent)
    db.flush()

    record_audit_event(
        db,
        actor_type="ADMIN" if actor_admin_id is not None else "SYSTEM",
        actor_id=str(actor_admin_id) if actor_admin_id is not None else "system",
        action="AGENT_PROVISIONED",
        resource_type="agent",
        resource_id=str(agent.id),
        outcome="SUCCESS",
        details={"agent_id": agent.agent_id, "name": agent.name},
        commit=True,
    )
    db.refresh(agent)
    return agent, raw_api_key


def authenticate_agent(db: Session, api_key: str) -> Agent:
    """
    Authenticate an AI agent by its API key hash and enforce active/suspension status.
    """
    try:
        candidate_hash = hash_agent_api_key(api_key)
    except AuthenticationError:
        record_audit_event(
            db,
            actor_type="AGENT",
            actor_id=None,
            action="AGENT_AUTHENTICATION",
            resource_type="agent",
            resource_id=None,
            outcome="FAILURE",
            details={"reason": "Malformed agent API key"},
            commit=True,
        )
        raise

    agent = db.execute(
        select(Agent).where(Agent.api_key_hash == candidate_hash)
    ).scalar_one_or_none()

    if agent is None or not verify_agent_api_key(api_key, agent.api_key_hash):
        record_audit_event(
            db,
            actor_type="AGENT",
            actor_id=None,
            action="AGENT_AUTHENTICATION",
            resource_type="agent",
            resource_id=None,
            outcome="FAILURE",
            details={"reason": "Invalid agent API key"},
            commit=True,
        )
        raise AuthenticationError("Invalid agent API key.")

    if not agent.is_active:
        record_audit_event(
            db,
            actor_type="AGENT",
            actor_id=agent.agent_id,
            action="AGENT_AUTHENTICATION",
            resource_type="agent",
            resource_id=str(agent.id),
            outcome="BLOCKED",
            details={"reason": "Agent is inactive"},
            commit=True,
        )
        raise AuthenticationError("Agent account is inactive.")

    if agent.is_suspended:
        now_utc = datetime.now(timezone.utc)
        if (
            agent.suspended_until is not None
            and _as_utc(agent.suspended_until) <= now_utc
        ):
            agent.is_suspended = False
            agent.suspended_until = None
            db.commit()
        else:
            record_audit_event(
                db,
                actor_type="AGENT",
                actor_id=agent.agent_id,
                action="AGENT_AUTHENTICATION",
                resource_type="agent",
                resource_id=str(agent.id),
                outcome="BLOCKED",
                details={"reason": "Agent is suspended"},
                commit=True,
            )
            raise AuthorizationError("Agent is currently suspended.")

    return agent
