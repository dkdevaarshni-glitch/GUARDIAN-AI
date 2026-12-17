"""Agent operation request workflow and rate-limiting tests for AI Guardian."""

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
from app.models.agent import Agent
from app.models.base import Base
from app.security.password import hash_password
from app.services.auth_service import provision_agent
from app.services.gateway_client import GatewayClient
from app.services.rate_limiter import rate_limiter


@pytest.fixture()
def agent_env(monkeypatch):
    """Set up isolated DB, admin, agent, command, and counting mock gateway."""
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
    monkeypatch.setattr(settings, "rate_limit_max_requests", 20)
    monkeypatch.setattr(settings, "rate_limit_window_seconds", 60)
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

    gateway_calls: list[dict] = []

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    def handler(request: httpx.Request) -> httpx.Response:
        gateway_calls.append({"url": str(request.url)})
        return httpx.Response(
            200,
            json={
                "status": "SUCCESS",
                "rows": [{"id": 1, "status": "OPEN"}],
                "affected_count": 1,
                "error": None,
            },
        )

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_gateway_client] = lambda: GatewayClient(
        http_client=httpx.Client(transport=httpx.MockTransport(handler))
    )

    db = TestingSessionLocal()
    admin = Admin(
        username="req_admin",
        email="req_admin@example.com",
        password_hash=hash_password("AdminPass!123"),
        is_active=True,
    )
    db.add(admin)
    db.commit()
    db.refresh(admin)
    agent, raw_key = provision_agent(db, name="req-agent", actor_admin_id=admin.id)
    db.close()

    with TestClient(app) as client:
        token = client.post(
            "/auth/login",
            json={"email": "req_admin@example.com", "password": "AdminPass!123"},
        ).json()["access_token"]
        admin_headers = {"Authorization": f"Bearer {token}"}
        cmd_id = client.post(
            "/commands",
            headers=admin_headers,
            json={
                "agent_id": agent.id,
                "allowed_actions": ["SELECT", "UPDATE", "DELETE"],
                "allowed_tables": ["orders"],
                "allowed_columns": {"orders": ["id", "status"]},
                "max_rows": 100,
                "remaining_quota": 20,
                "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(),
            },
        ).json()["id"]
        yield {
            "client": client,
            "session_factory": TestingSessionLocal,
            "admin_headers": admin_headers,
            "agent": agent,
            "agent_headers": {"X-Agent-API-Key": raw_key},
            "command_id": cmd_id,
            "gateway_calls": gateway_calls,
        }

    app.dependency_overrides.clear()
    rate_limiter.reset()
    engine.dispose()


def test_allow_pending_block_behaviours(agent_env) -> None:
    """Verify ALLOW dispatches, PENDING queues approval, and BLOCK stops."""
    client: TestClient = agent_env["client"]
    cmd_id: int = agent_env["command_id"]
    headers = agent_env["agent_headers"]
    gw_calls = agent_env["gateway_calls"]

    # ALLOW: SELECT within scope
    r_allow = client.post(
        "/agent/request",
        headers=headers,
        json={"command_id": cmd_id, "action": "SELECT", "table": "orders", "limit": 10},
    )
    assert r_allow.status_code == 200
    assert r_allow.json()["decision_status"] == "ALLOW"
    assert r_allow.json()["execution_status"] == "EXECUTED"
    assert len(gw_calls) == 1

    # PENDING: UPDATE within scope
    r_pending = client.post(
        "/agent/request",
        headers=headers,
        json={
            "command_id": cmd_id,
            "action": "UPDATE",
            "table": "orders",
            "values": {"status": "SHIPPED"},
            "filters": [{"column": "id", "operator": "eq", "value": 1}],
        },
    )
    assert r_pending.status_code == 200
    assert r_pending.json()["decision_status"] == "PENDING"
    assert r_pending.json()["execution_status"] == "NOT_EXECUTED"
    assert len(gw_calls) == 1

    # BLOCK: unauthorized column
    r_block = client.post(
        "/agent/request",
        headers=headers,
        json={
            "command_id": cmd_id,
            "action": "SELECT",
            "table": "orders",
            "filters": [{"column": "secret_col", "operator": "eq", "value": "x"}],
            "limit": 10,
        },
    )
    assert r_block.status_code == 200
    assert r_block.json()["decision_status"] == "BLOCK"
    assert r_block.json()["execution_status"] == "NOT_EXECUTED"
    assert len(gw_calls) == 1


def test_missing_command_raw_sql_and_unknown_action_rejected(agent_env) -> None:
    """Missing command returns 404; raw SQL and unknown action are rejected 422/BLOCK."""
    client: TestClient = agent_env["client"]
    cmd_id: int = agent_env["command_id"]
    headers = agent_env["agent_headers"]

    # Missing command ID
    r_missing = client.post(
        "/agent/request",
        headers=headers,
        json={"command_id": 999999, "action": "SELECT", "table": "orders", "limit": 5},
    )
    assert r_missing.status_code == 404

    # Raw SQL key rejected by strict Pydantic schema (422)
    r_raw_sql = client.post(
        "/agent/request",
        headers=headers,
        json={"command_id": cmd_id, "action": "SELECT", "table": "orders", "sql": "SELECT 1"},
    )
    assert r_raw_sql.status_code == 422

    # SQL injection attempt inside table identifier -> BLOCK
    r_sqli_table = client.post(
        "/agent/request",
        headers=headers,
        json={
            "command_id": cmd_id,
            "action": "SELECT",
            "table": "orders; DROP TABLE admins;--",
            "limit": 5,
        },
    )
    assert r_sqli_table.status_code == 200
    assert r_sqli_table.json()["decision_status"] == "BLOCK"

    # Unknown / DDL action rejected (422)
    r_unknown = client.post(
        "/agent/request",
        headers=headers,
        json={"command_id": cmd_id, "action": "DROP", "table": "orders"},
    )
    assert r_unknown.status_code == 422


def test_suspended_agent_and_rate_limit_exceeded(agent_env, monkeypatch) -> None:
    """Exceeding rate limit returns 429, suspends agent, and raises an alert."""
    client: TestClient = agent_env["client"]
    cmd_id: int = agent_env["command_id"]
    headers = agent_env["agent_headers"]

    monkeypatch.setattr(settings, "rate_limit_max_requests", 2)
    rate_limiter.reset()

    for _ in range(2):
        ok = client.post(
            "/agent/request",
            headers=headers,
            json={"command_id": cmd_id, "action": "SELECT", "table": "orders", "limit": 5},
        )
        assert ok.status_code == 200

    # 3rd request exceeds limit -> 429 + suspension
    limited = client.post(
        "/agent/request",
        headers=headers,
        json={"command_id": cmd_id, "action": "SELECT", "table": "orders", "limit": 5},
    )
    assert limited.status_code == 429

    # Subsequent request while suspended -> 403
    suspended_resp = client.post(
        "/agent/request",
        headers=headers,
        json={"command_id": cmd_id, "action": "SELECT", "table": "orders", "limit": 5},
    )
    assert suspended_resp.status_code == 403

    # Verify DB state and security alert
    db = agent_env["session_factory"]()
    agent = db.get(Agent, agent_env["agent"].id)
    assert agent.is_suspended is True
    assert agent.suspended_until is not None
    db.close()

    alerts = client.get("/alerts", headers=agent_env["admin_headers"]).json()
    assert any(alert["alert_type"] == "RATE_LIMIT_EXCEEDED" for alert in alerts)
