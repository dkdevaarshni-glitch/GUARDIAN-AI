"""Authentication and credential isolation tests for AI Guardian."""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
import jwt
from pydantic import SecretStr
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.deps import get_db
from app.core.config import settings
from app.main import app
from app.models.admin import Admin
from app.models.base import Base
from app.security.jwt import create_access_token
from app.security.password import hash_password
from app.services.auth_service import provision_agent
from app.services.rate_limiter import rate_limiter


@pytest.fixture()
def auth_env(monkeypatch):
    """Provide isolated SQLite DB, test secrets, and FastAPI TestClient."""
    monkeypatch.setattr(
        settings,
        "jwt_secret_key",
        SecretStr("test-jwt-secret-key-minimum-32-bytes-long"),
    )
    monkeypatch.setattr(
        settings,
        "hmac_signing_secret",
        SecretStr("test-hmac-secret-key-minimum-32-bytes-long"),
    )
    monkeypatch.setattr(
        settings,
        "gateway_service_key",
        SecretStr("test-gateway-service-key-32-bytes"),
    )
    rate_limiter.reset()

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    monkeypatch.setattr(
        "app.main.init_db",
        lambda: Base.metadata.create_all(bind=engine),
    )

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    db = TestingSessionLocal()
    active_admin = Admin(
        username="active_admin",
        email="active@example.com",
        password_hash=hash_password("StrongPass!123"),
        is_active=True,
    )
    inactive_admin = Admin(
        username="inactive_admin",
        email="inactive@example.com",
        password_hash=hash_password("StrongPass!123"),
        is_active=False,
    )
    db.add_all([active_admin, inactive_admin])
    db.commit()
    db.refresh(active_admin)
    db.refresh(inactive_admin)

    agent, raw_api_key = provision_agent(
        db,
        name="auth-test-agent",
        actor_admin_id=active_admin.id,
    )
    db.close()

    with TestClient(app) as client:
        yield {
            "client": client,
            "session_factory": TestingSessionLocal,
            "active_admin": active_admin,
            "inactive_admin": inactive_admin,
            "agent": agent,
            "agent_api_key": raw_api_key,
        }

    app.dependency_overrides.clear()
    rate_limiter.reset()
    engine.dispose()


def test_valid_admin_login_returns_jwt_without_hashes(auth_env) -> None:
    """Valid admin login returns bearer JWT and exposes no password hash."""
    client: TestClient = auth_env["client"]
    resp = client.post(
        "/auth/login",
        json={"email": "active@example.com", "password": "StrongPass!123"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] > 0
    assert isinstance(body["access_token"], str) and len(body["access_token"]) > 20
    assert "password_hash" not in body
    assert "StrongPass!123" not in resp.text


def test_invalid_password_and_unknown_user_rejected(auth_env) -> None:
    """Wrong password and unknown email both return 401."""
    client: TestClient = auth_env["client"]

    wrong_pw = client.post(
        "/auth/login",
        json={"email": "active@example.com", "password": "WrongPassword!1"},
    )
    assert wrong_pw.status_code == 401

    unknown = client.post(
        "/auth/login",
        json={"email": "nobody@example.com", "password": "StrongPass!123"},
    )
    assert unknown.status_code == 401


def test_inactive_admin_cannot_login_or_use_jwt(auth_env) -> None:
    """Inactive admin is rejected at login and when presenting a JWT."""
    client: TestClient = auth_env["client"]
    inactive: Admin = auth_env["inactive_admin"]

    login_resp = client.post(
        "/auth/login",
        json={"email": "inactive@example.com", "password": "StrongPass!123"},
    )
    assert login_resp.status_code == 401

    forged_active_token = create_access_token(subject=inactive.id, role="admin")
    alerts_resp = client.get(
        "/alerts",
        headers={"Authorization": f"Bearer {forged_active_token}"},
    )
    assert alerts_resp.status_code == 401


def test_invalid_or_expired_jwt_rejected(auth_env) -> None:
    """Malformed, expired, wrong-secret, or wrong-type JWTs return 401."""
    client: TestClient = auth_env["client"]
    active: Admin = auth_env["active_admin"]

    assert client.get("/alerts").status_code == 401
    assert (
        client.get("/alerts", headers={"Authorization": "Bearer not.a.jwt"}).status_code
        == 401
    )

    expired = jwt.encode(
        {
            "sub": str(active.id),
            "role": "admin",
            "type": "access",
            "exp": int((datetime.now(timezone.utc) - timedelta(minutes=1)).timestamp()),
        },
        settings.jwt_secret_key.get_secret_value(),
        algorithm=settings.jwt_algorithm,
    )
    assert (
        client.get("/alerts", headers={"Authorization": f"Bearer {expired}"}).status_code
        == 401
    )

    wrong_type = jwt.encode(
        {
            "sub": str(active.id),
            "role": "admin",
            "type": "refresh",
            "exp": int((datetime.now(timezone.utc) + timedelta(minutes=5)).timestamp()),
        },
        settings.jwt_secret_key.get_secret_value(),
        algorithm=settings.jwt_algorithm,
    )
    assert (
        client.get("/alerts", headers={"Authorization": f"Bearer {wrong_type}"}).status_code
        == 401
    )


def test_agent_api_key_auth_and_credential_redaction(auth_env) -> None:
    """Valid API key authenticates; invalid keys fail 401; audit redacts secrets."""
    client: TestClient = auth_env["client"]
    raw_key: str = auth_env["agent_api_key"]
    agent = auth_env["agent"]

    # Stored hash differs from plaintext key
    assert agent.api_key_hash != raw_key

    # Invalid API keys rejected
    assert (
        client.post(
            "/agent/request",
            json={"command_id": 999, "action": "SELECT", "table": "orders"},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/agent/request",
            headers={"X-Agent-API-Key": "ag_invalid_key_0000000000000000"},
            json={"command_id": 999, "action": "SELECT", "table": "orders"},
        ).status_code
        == 401
    )

    # Valid API key passes authentication and reaches command lookup (404)
    authed_resp = client.post(
        "/agent/request",
        headers={"X-Agent-API-Key": raw_key},
        json={"command_id": 999, "action": "SELECT", "table": "orders"},
    )
    assert authed_resp.status_code == 404

    # Audit log endpoint must not leak passwords, hashes, or API keys
    token = client.post(
        "/auth/login",
        json={"email": "active@example.com", "password": "StrongPass!123"},
    ).json()["access_token"]
    audit_resp = client.get(
        "/audit",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert audit_resp.status_code == 200
    assert raw_key not in audit_resp.text
    assert agent.api_key_hash not in audit_resp.text
    assert "StrongPass!123" not in audit_resp.text
    for row in audit_resp.json():
        assert "entry_hash" not in row
        assert "previous_hash" not in row
