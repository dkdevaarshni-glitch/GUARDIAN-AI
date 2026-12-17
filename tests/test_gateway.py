"""Mock gateway verification and full end-to-end integration tests."""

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
from app.core.exceptions import GatewayError
from app.main import app
from app.models.admin import Admin
from app.models.base import Base
from app.models.operation_request import OperationRequest
from app.security.password import hash_password
from app.security.signatures import compute_operation_hash, sign_gateway_request
from app.services.auth_service import provision_agent
from app.services.gateway_client import GatewayClient
from app.services.rate_limiter import rate_limiter
from gateway.mock_gateway import app as mock_gateway_app, reset_mock_gateway_state


SERVICE_KEY = "test-gateway-service-key-32-bytes"
HMAC_SECRET = "test-hmac-secret-key-minimum-32-bytes-long"
JWT_SECRET = "test-jwt-secret-key-minimum-32-bytes-long"


@pytest.fixture()
def gateway_env(monkeypatch):
    """Configure shared secrets and reset mock gateway state."""
    monkeypatch.setenv("GATEWAY_SERVICE_KEY", SERVICE_KEY)
    monkeypatch.setenv("HMAC_SIGNING_SECRET", HMAC_SECRET)
    monkeypatch.setattr(settings, "gateway_service_key", SecretStr(SERVICE_KEY))
    monkeypatch.setattr(settings, "hmac_signing_secret", SecretStr(HMAC_SECRET))
    monkeypatch.setattr(settings, "jwt_secret_key", SecretStr(JWT_SECRET))
    reset_mock_gateway_state()
    yield TestClient(mock_gateway_app)
    reset_mock_gateway_state()


def _signed_payload(
    *,
    request_id: str = "req-gw-test-1",
    operation: dict | None = None,
    expires_at: datetime | None = None,
) -> dict:
    op = operation or {
        "action": "SELECT",
        "table": "orders",
        "columns": ["id", "status"],
        "filters": [{"column": "id", "operator": "eq", "value": 1}],
        "limit": 10,
    }
    op_hash = compute_operation_hash(op)
    exp_iso = (expires_at or (datetime.now(timezone.utc) + timedelta(minutes=2))).isoformat()
    sig = sign_gateway_request(request_id, op_hash, exp_iso)
    return {
        "request_id": request_id,
        "op_hash": op_hash,
        "operation": op,
        "expires_at": exp_iso,
        "signature": sig,
    }


def test_valid_signed_gateway_request_succeeds(gateway_env: TestClient) -> None:
    """Valid signed request authenticates and returns mock demonstration rows."""
    payload = _signed_payload()
    resp = gateway_env.post(
        "/gateway/execute",
        headers={"X-Gateway-Service-Key": SERVICE_KEY},
        json=payload,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "SUCCESS"
    assert body["affected_count"] == 1
    assert body["rows"] == [{"id": 1, "status": "OPEN"}]
    assert body["error"] is None


def test_gateway_rejects_invalid_service_key_signature_and_tampering(
    gateway_env: TestClient,
) -> None:
    """Gateway rejects bad service key, bad HMAC signature, hash mismatch, and tampering."""
    payload = _signed_payload(request_id="req-neg-1")

    # Wrong service key
    assert (
        gateway_env.post(
            "/gateway/execute",
            headers={"X-Gateway-Service-Key": "wrong-key"},
            json=payload,
        ).status_code
        == 401
    )

    # Wrong HMAC signature
    bad_sig = {**payload, "signature": "a" * 64}
    assert (
        gateway_env.post(
            "/gateway/execute",
            headers={"X-Gateway-Service-Key": SERVICE_KEY},
            json=bad_sig,
        ).status_code
        == 401
    )

    # Tampered operation
    tampered_op = {**payload, "operation": {**payload["operation"], "limit": 999}}
    assert (
        gateway_env.post(
            "/gateway/execute",
            headers={"X-Gateway-Service-Key": SERVICE_KEY},
            json=tampered_op,
        ).status_code
        == 401
    )

    # Mismatched op_hash (even with signature matching the fake op_hash)
    fake_hash = "b" * 64
    fake_sig = sign_gateway_request("req-neg-2", fake_hash, payload["expires_at"])
    mismatched = {
        **payload,
        "request_id": "req-neg-2",
        "op_hash": fake_hash,
        "signature": fake_sig,
    }
    assert (
        gateway_env.post(
            "/gateway/execute",
            headers={"X-Gateway-Service-Key": SERVICE_KEY},
            json=mismatched,
        ).status_code
        == 401
    )


def test_gateway_rejects_expired_replayed_unauthorized_and_raw_sql(
    gateway_env: TestClient,
) -> None:
    """Gateway rejects expired requests, replayed IDs, bad allowlists, and raw SQL."""
    # Expired request
    expired_payload = _signed_payload(
        request_id="req-exp-1",
        expires_at=datetime.now(timezone.utc) - timedelta(seconds=10),
    )
    assert (
        gateway_env.post(
            "/gateway/execute",
            headers={"X-Gateway-Service-Key": SERVICE_KEY},
            json=expired_payload,
        ).status_code
        == 401
    )

    # Replay protection
    valid_payload = _signed_payload(request_id="req-replay-1")
    assert (
        gateway_env.post(
            "/gateway/execute",
            headers={"X-Gateway-Service-Key": SERVICE_KEY},
            json=valid_payload,
        ).status_code
        == 200
    )
    assert (
        gateway_env.post(
            "/gateway/execute",
            headers={"X-Gateway-Service-Key": SERVICE_KEY},
            json=valid_payload,
        ).status_code
        == 409
    )

    # Unauthorized table and column
    bad_table = _signed_payload(
        request_id="req-bad-tbl",
        operation={"action": "SELECT", "table": "admins", "columns": ["id"], "filters": [], "limit": 5},
    )
    assert (
        gateway_env.post(
            "/gateway/execute",
            headers={"X-Gateway-Service-Key": SERVICE_KEY},
            json=bad_table,
        ).status_code
        == 403
    )

    bad_col = _signed_payload(
        request_id="req-bad-col",
        operation={"action": "SELECT", "table": "orders", "columns": ["password_hash"], "filters": [], "limit": 5},
    )
    assert (
        gateway_env.post(
            "/gateway/execute",
            headers={"X-Gateway-Service-Key": SERVICE_KEY},
            json=bad_col,
        ).status_code
        == 403
    )

    # Row limit exceeded (>10000) -> 422
    over_limit = {
        **valid_payload,
        "request_id": "req-limit",
        "operation": {**valid_payload["operation"], "limit": 10001},
    }
    assert (
        gateway_env.post(
            "/gateway/execute",
            headers={"X-Gateway-Service-Key": SERVICE_KEY},
            json=over_limit,
        ).status_code
        == 422
    )

    # Raw SQL key rejected -> 422
    raw_sql_req = {
        **valid_payload,
        "request_id": "req-sql",
        "operation": {**valid_payload["operation"], "sql": "SELECT * FROM orders"},
    }
    assert (
        gateway_env.post(
            "/gateway/execute",
            headers={"X-Gateway-Service-Key": SERVICE_KEY},
            json=raw_sql_req,
        ).status_code
        == 422
    )


def test_gateway_timeout_and_failure_recorded_safely(monkeypatch) -> None:
    """Gateway timeouts return 502 and never mark the operation as EXECUTED."""
    monkeypatch.setattr(settings, "jwt_secret_key", SecretStr(JWT_SECRET))
    monkeypatch.setattr(settings, "hmac_signing_secret", SecretStr(HMAC_SECRET))
    monkeypatch.setattr(settings, "gateway_service_key", SecretStr(SERVICE_KEY))
    rate_limiter.reset()

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    monkeypatch.setattr("app.main.init_db", lambda: Base.metadata.create_all(bind=engine))

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    def timeout_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("Simulated gateway timeout")

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_gateway_client] = lambda: GatewayClient(
        http_client=httpx.Client(transport=httpx.MockTransport(timeout_handler))
    )

    db = TestingSessionLocal()
    admin = Admin(
        username="gw_admin",
        email="gw_admin@example.com",
        password_hash=hash_password("AdminPass!123"),
        is_active=True,
    )
    db.add(admin)
    db.commit()
    db.refresh(admin)
    agent, raw_key = provision_agent(db, name="gw-agent", actor_admin_id=admin.id)
    db.close()

    with TestClient(app) as client:
        token = client.post(
            "/auth/login",
            json={"email": "gw_admin@example.com", "password": "AdminPass!123"},
        ).json()["access_token"]
        cmd_id = client.post(
            "/commands",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "agent_id": agent.id,
                "allowed_actions": ["SELECT"],
                "allowed_tables": ["orders"],
                "allowed_columns": {"orders": ["id"]},
                "max_rows": 10,
                "remaining_quota": 5,
                "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(),
            },
        ).json()["id"]

        resp = client.post(
            "/agent/request",
            headers={"X-Agent-API-Key": raw_key},
            json={"command_id": cmd_id, "action": "SELECT", "table": "orders", "limit": 5},
        )
        assert resp.status_code == 502

    db = TestingSessionLocal()
    op_row = db.query(OperationRequest).one()
    assert op_row.execution_status == "EXECUTION_FAILED"
    db.close()

    app.dependency_overrides.clear()
    engine.dispose()


def test_end_to_end_governance_flow_with_mock_gateway(gateway_env: TestClient, monkeypatch) -> None:
    """
    Full end-to-end verification:
    Admin login -> Command creation -> Agent auth -> ALLOW/PENDING/BLOCK ->
    Signed Gateway execution -> Admin approval -> Stored op dispatch -> Audit logs.
    """
    rate_limiter.reset()
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    monkeypatch.setattr("app.main.init_db", lambda: Base.metadata.create_all(bind=engine))

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    # Connect backend GatewayClient directly to the Stage 8 mock gateway app.
    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_gateway_client] = lambda: GatewayClient(
        http_client=gateway_env
    )

    db = TestingSessionLocal()
    admin = Admin(
        username="e2e_admin",
        email="e2e@example.com",
        password_hash=hash_password("StrongE2E!123"),
        is_active=True,
    )
    db.add(admin)
    db.commit()
    db.refresh(admin)
    agent, raw_key = provision_agent(db, name="e2e-agent", actor_admin_id=admin.id)
    db.close()

    with TestClient(app) as client:
        # 1. Administrator authenticates
        login_resp = client.post(
            "/auth/login",
            json={"email": "e2e@example.com", "password": "StrongE2E!123"},
        )
        assert login_resp.status_code == 200
        admin_headers = {"Authorization": f"Bearer {login_resp.json()['access_token']}"}

        # 2. Manager creates scoped command
        cmd_resp = client.post(
            "/commands",
            headers=admin_headers,
            json={
                "agent_id": agent.id,
                "allowed_actions": ["SELECT", "UPDATE", "DELETE"],
                "allowed_tables": ["orders"],
                "allowed_columns": {"orders": ["id", "status", "total"]},
                "max_rows": 50,
                "remaining_quota": 5,
                "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(),
            },
        )
        assert cmd_resp.status_code == 201
        cmd_id = cmd_resp.json()["id"]
        agent_headers = {"X-Agent-API-Key": raw_key}

        # 3-7. ALLOW SELECT -> signed and executed by mock gateway
        sel_resp = client.post(
            "/agent/request",
            headers=agent_headers,
            json={"command_id": cmd_id, "action": "SELECT", "table": "orders", "limit": 10},
        )
        assert sel_resp.status_code == 200
        assert sel_resp.json()["decision_status"] == "ALLOW"
        assert sel_resp.json()["execution_status"] == "EXECUTED"

        # 6. Unfiltered DELETE rejected at schema layer (422); wildcard DELETE -> policy BLOCK
        unfiltered_del = client.post(
            "/agent/request",
            headers=agent_headers,
            json={"command_id": cmd_id, "action": "DELETE", "table": "orders", "filters": []},
        )
        assert unfiltered_del.status_code == 422

        block_resp = client.post(
            "/agent/request",
            headers=agent_headers,
            json={
                "command_id": cmd_id,
                "action": "DELETE",
                "table": "orders",
                "filters": [{"column": "status", "operator": "contains", "value": "%"}],
                "limit": 10,
            },
        )
        assert block_resp.status_code == 200
        assert block_resp.json()["decision_status"] == "BLOCK"
        assert block_resp.json()["execution_status"] == "NOT_EXECUTED"

        # 8. In-scope UPDATE -> PENDING (creates approval)
        upd_resp = client.post(
            "/agent/request",
            headers=agent_headers,
            json={
                "command_id": cmd_id,
                "action": "UPDATE",
                "table": "orders",
                "values": {"status": "DELIVERED"},
                "filters": [{"column": "id", "operator": "eq", "value": 1}],
                "limit": 10,
            },
        )
        assert upd_resp.status_code == 200
        assert upd_resp.json()["decision_status"] == "PENDING"
        assert upd_resp.json()["execution_status"] == "NOT_EXECUTED"

        # 9-11. Admin approves exact stored operation -> backend dispatches to mock gateway
        pending = client.get("/approvals/pending", headers=admin_headers).json()
        assert len(pending) == 1
        approval_id = pending[0]["approval_id"]

        decide_resp = client.post(
            f"/approvals/{approval_id}/decide",
            headers=admin_headers,
            json={"decision": "APPROVED", "decision_reason": "Order confirmed"},
        )
        assert decide_resp.status_code == 200
        assert decide_resp.json()["status"] == "APPROVED"

        # Verify mock gateway dataset actually reflects the approved UPDATE
        verify_payload = _signed_payload(
            request_id="req-e2e-verify",
            operation={
                "action": "SELECT",
                "table": "orders",
                "columns": ["id", "status"],
                "filters": [{"column": "id", "operator": "eq", "value": 1}],
                "limit": 1,
            },
        )
        gw_check = gateway_env.post(
            "/gateway/execute",
            headers={"X-Gateway-Service-Key": SERVICE_KEY},
            json=verify_payload,
        )
        assert gw_check.status_code == 200
        assert gw_check.json()["rows"] == [{"id": 1, "status": "DELIVERED"}]

        # 12. Audit logs recorded all key events without exposing secrets
        audit_resp = client.get("/audit?limit=100", headers=admin_headers)
        assert audit_resp.status_code == 200
        actions = {row["action"] for row in audit_resp.json()}
        assert {
            "ADMIN_LOGIN",
            "COMMAND_CREATED",
            "OPERATION_EVALUATED",
            "GATEWAY_EXECUTION",
            "APPROVAL_CREATED",
            "APPROVAL_APPROVED",
            "APPROVED_GATEWAY_EXECUTION",
        }.issubset(actions)
        assert raw_key not in audit_resp.text
        assert SERVICE_KEY not in audit_resp.text
        assert HMAC_SECRET not in audit_resp.text

    app.dependency_overrides.clear()
    rate_limiter.reset()
    engine.dispose()
