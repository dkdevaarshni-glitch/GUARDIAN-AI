"""Manager command scoping, lifecycle, and quota tests for AI Guardian."""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
import httpx
from pydantic import SecretStr
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.deps import get_db, get_gateway_client
from app.core.config import settings
from app.main import app
from app.models.admin import Admin
from app.models.base import Base
from app.models.manager_command import ManagerCommand
from app.security.password import hash_password
from app.services.auth_service import provision_agent
from app.services.gateway_client import GatewayClient
from app.services.rate_limiter import rate_limiter


@pytest.fixture()
def command_env(monkeypatch):
    """Set up admin, two agents, isolated SQLite DB, and mocked gateway."""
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

    def override_gateway_client():
        return GatewayClient(
            http_client=httpx.Client(
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(
                        200,
                        json={
                            "status": "SUCCESS",
                            "rows": [{"id": 1, "status": "OPEN"}],
                            "affected_count": 1,
                            "error": None,
                        },
                    )
                )
            )
        )

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_gateway_client] = override_gateway_client

    db = TestingSessionLocal()
    admin = Admin(
        username="cmd_admin",
        email="cmd_admin@example.com",
        password_hash=hash_password("AdminPass!123"),
        is_active=True,
    )
    db.add(admin)
    db.commit()
    db.refresh(admin)

    agent1, key1 = provision_agent(db, name="agent-one", actor_admin_id=admin.id)
    agent2, key2 = provision_agent(db, name="agent-two", actor_admin_id=admin.id)
    db.close()

    with TestClient(app) as client:
        token = client.post(
            "/auth/login",
            json={"email": "cmd_admin@example.com", "password": "AdminPass!123"},
        ).json()["access_token"]
        yield {
            "client": client,
            "session_factory": TestingSessionLocal,
            "admin_headers": {"Authorization": f"Bearer {token}"},
            "agent1": agent1,
            "key1": key1,
            "agent2": agent2,
            "key2": key2,
        }

    app.dependency_overrides.clear()
    rate_limiter.reset()
    engine.dispose()


def test_manager_creates_valid_scoped_command(command_env) -> None:
    """Authenticated manager creates a scoped command within policy."""
    client: TestClient = command_env["client"]
    agent1 = command_env["agent1"]
    expires = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()

    resp = client.post(
        "/commands",
        headers=command_env["admin_headers"],
        json={
            "agent_id": agent1.id,
            "allowed_actions": ["SELECT"],
            "allowed_tables": ["orders"],
            "allowed_columns": {"orders": ["id", "status"]},
            "max_rows": 50,
            "remaining_quota": 3,
            "expires_at": expires,
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["agent_id"] == agent1.id
    assert data["allowed_actions"] == ["SELECT"]
    assert data["allowed_tables"] == ["orders"]
    assert data["remaining_quota"] == 3
    assert data["is_active"] is True
    assert data["is_revoked"] is False


def test_invalid_command_scope_rejected(command_env) -> None:
    """Prohibited tables, wildcard columns, past expiry, and mismatched columns fail."""
    client: TestClient = command_env["client"]
    agent1 = command_env["agent1"]
    future = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
    past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()

    # Prohibited system table
    r_sys = client.post(
        "/commands",
        headers=command_env["admin_headers"],
        json={
            "agent_id": agent1.id,
            "allowed_actions": ["SELECT"],
            "allowed_tables": ["admins"],
            "allowed_columns": {"admins": ["id", "email"]},
            "max_rows": 10,
            "remaining_quota": 1,
            "expires_at": future,
        },
    )
    assert r_sys.status_code == 403

    # Wildcard column rejected
    r_wild = client.post(
        "/commands",
        headers=command_env["admin_headers"],
        json={
            "agent_id": agent1.id,
            "allowed_actions": ["SELECT"],
            "allowed_tables": ["orders"],
            "allowed_columns": {"orders": ["*"]},
            "max_rows": 10,
            "remaining_quota": 1,
            "expires_at": future,
        },
    )
    assert r_wild.status_code == 422

    # Mismatched allowed_columns keys
    r_mismatch = client.post(
        "/commands",
        headers=command_env["admin_headers"],
        json={
            "agent_id": agent1.id,
            "allowed_actions": ["SELECT"],
            "allowed_tables": ["orders"],
            "allowed_columns": {"customers": ["id"]},
            "max_rows": 10,
            "remaining_quota": 1,
            "expires_at": future,
        },
    )
    assert r_mismatch.status_code == 422

    # Past expiry rejected
    r_exp = client.post(
        "/commands",
        headers=command_env["admin_headers"],
        json={
            "agent_id": agent1.id,
            "allowed_actions": ["SELECT"],
            "allowed_tables": ["orders"],
            "allowed_columns": {"orders": ["id"]},
            "max_rows": 10,
            "remaining_quota": 1,
            "expires_at": past,
        },
    )
    assert r_exp.status_code == 422


def test_expired_and_revoked_commands_blocked(command_env) -> None:
    """Expired and revoked commands result in BLOCK and never execute."""
    client: TestClient = command_env["client"]
    agent1 = command_env["agent1"]
    future = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()

    cmd_id = client.post(
        "/commands",
        headers=command_env["admin_headers"],
        json={
            "agent_id": agent1.id,
            "allowed_actions": ["SELECT"],
            "allowed_tables": ["orders"],
            "allowed_columns": {"orders": ["id", "status"]},
            "max_rows": 10,
            "remaining_quota": 5,
            "expires_at": future,
        },
    ).json()["id"]

    # Revoke command
    rev_resp = client.post(
        f"/commands/{cmd_id}/revoke",
        headers=command_env["admin_headers"],
    )
    assert rev_resp.status_code == 200
    assert rev_resp.json()["is_revoked"] is True

    agent_resp = client.post(
        "/agent/request",
        headers={"X-Agent-API-Key": command_env["key1"]},
        json={"command_id": cmd_id, "action": "SELECT", "table": "orders", "limit": 5},
    )
    assert agent_resp.status_code == 200
    assert agent_resp.json()["decision_status"] == "BLOCK"
    assert agent_resp.json()["execution_status"] == "NOT_EXECUTED"

    # Expired command
    cmd2_id = client.post(
        "/commands",
        headers=command_env["admin_headers"],
        json={
            "agent_id": agent1.id,
            "allowed_actions": ["SELECT"],
            "allowed_tables": ["orders"],
            "allowed_columns": {"orders": ["id"]},
            "max_rows": 10,
            "remaining_quota": 5,
            "expires_at": future,
        },
    ).json()["id"]

    db = command_env["session_factory"]()
    cmd2 = db.get(ManagerCommand, cmd2_id)
    cmd2.expires_at = datetime.now(timezone.utc) - timedelta(seconds=30)
    db.commit()
    db.close()

    exp_resp = client.post(
        "/agent/request",
        headers={"X-Agent-API-Key": command_env["key1"]},
        json={"command_id": cmd2_id, "action": "SELECT", "table": "orders", "limit": 5},
    )
    assert exp_resp.status_code == 200
    assert exp_resp.json()["decision_status"] == "BLOCK"


def test_quota_enforced_and_cross_agent_or_permission_expansion_blocked(command_env) -> None:
    """Quota limits executions; other agents cannot use command; scope cannot expand."""
    client: TestClient = command_env["client"]
    agent1 = command_env["agent1"]
    future = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()

    cmd_id = client.post(
        "/commands",
        headers=command_env["admin_headers"],
        json={
            "agent_id": agent1.id,
            "allowed_actions": ["SELECT"],
            "allowed_tables": ["orders"],
            "allowed_columns": {"orders": ["id", "status"]},
            "max_rows": 25,
            "remaining_quota": 2,
            "expires_at": future,
        },
    ).json()["id"]

    # Cross-agent command access is denied (403)
    cross_resp = client.post(
        "/agent/request",
        headers={"X-Agent-API-Key": command_env["key2"]},
        json={"command_id": cmd_id, "action": "SELECT", "table": "orders", "limit": 5},
    )
    assert cross_resp.status_code == 403

    # Scope expansion (unapproved table / action / row limit) -> BLOCK without spending quota
    expand_table = client.post(
        "/agent/request",
        headers={"X-Agent-API-Key": command_env["key1"]},
        json={"command_id": cmd_id, "action": "SELECT", "table": "customers", "limit": 5},
    )
    assert expand_table.status_code == 200
    assert expand_table.json()["decision_status"] == "BLOCK"

    # Two valid requests succeed and exhaust quota of 2
    for _ in range(2):
        ok_resp = client.post(
            "/agent/request",
            headers={"X-Agent-API-Key": command_env["key1"]},
            json={"command_id": cmd_id, "action": "SELECT", "table": "orders", "limit": 10},
        )
        assert ok_resp.status_code == 200
        assert ok_resp.json()["decision_status"] == "ALLOW"
        assert ok_resp.json()["execution_status"] == "EXECUTED"

    # Third request is blocked due to exhausted quota
    exhausted_resp = client.post(
        "/agent/request",
        headers={"X-Agent-API-Key": command_env["key1"]},
        json={"command_id": cmd_id, "action": "SELECT", "table": "orders", "limit": 10},
    )
    assert exhausted_resp.status_code == 200
    assert exhausted_resp.json()["decision_status"] == "BLOCK"
    assert exhausted_resp.json()["execution_status"] == "NOT_EXECUTED"
