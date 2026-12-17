"""Approval lifecycle, binding, replay, and atomicity tests for AI Guardian."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import threading

from fastapi.testclient import TestClient
import httpx
from pydantic import SecretStr
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.deps import get_db, get_gateway_client
from app.core.config import settings
from app.core.constants import DecisionStatus
from app.core.exceptions import ApprovalError, PolicyViolationError
from app.main import app
from app.models.admin import Admin
from app.models.approval import Approval
from app.models.base import Base
from app.models.manager_command import ManagerCommand
from app.models.operation_request import OperationRequest
from app.schemas.approval import ApprovalDecisionRequest
from app.security.password import hash_password
from app.security.signatures import compute_operation_hash
from app.services.approval_service import create_pending_approval, decide_approval
from app.services.auth_service import provision_agent
from app.services.gateway_client import GatewayClient
from app.services.rate_limiter import rate_limiter


@pytest.fixture()
def approval_env(monkeypatch):
    """Provide isolated SQLite DB, admin, agent, command, and counting gateway."""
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

    dispatched: list[dict] = []

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        dispatched.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(
            200,
            json={"status": "SUCCESS", "rows": [], "affected_count": 1, "error": None},
        )

    gw = GatewayClient(http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_gateway_client] = lambda: gw

    db = TestingSessionLocal()
    admin = Admin(
        username="apr_admin",
        email="apr_admin@example.com",
        password_hash=hash_password("AdminPass!123"),
        is_active=True,
    )
    db.add(admin)
    db.commit()
    db.refresh(admin)
    agent, raw_key = provision_agent(db, name="apr-agent", actor_admin_id=admin.id)
    db.close()

    with TestClient(app) as client:
        token = client.post(
            "/auth/login",
            json={"email": "apr_admin@example.com", "password": "AdminPass!123"},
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
                "remaining_quota": 10,
                "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(),
            },
        ).json()["id"]
        yield {
            "client": client,
            "session_factory": TestingSessionLocal,
            "admin": admin,
            "admin_headers": admin_headers,
            "agent": agent,
            "agent_headers": {"X-Agent-API-Key": raw_key},
            "command_id": cmd_id,
            "dispatched": dispatched,
            "gateway": gw,
        }

    app.dependency_overrides.clear()
    rate_limiter.reset()
    engine.dispose()


def _submit_pending_update(env) -> tuple[str, dict]:
    """Helper to submit a PENDING UPDATE operation and return (approval_id, op_resp)."""
    client: TestClient = env["client"]
    op_resp = client.post(
        "/agent/request",
        headers=env["agent_headers"],
        json={
            "command_id": env["command_id"],
            "action": "UPDATE",
            "table": "orders",
            "values": {"status": "SHIPPED"},
            "filters": [{"column": "id", "operator": "eq", "value": 1}],
        },
    ).json()
    assert op_resp["decision_status"] == "PENDING"
    pending = client.get("/approvals/pending", headers=env["admin_headers"]).json()
    match = next(item for item in pending if item["operation_request_id"] == op_resp["id"])
    return match["approval_id"], op_resp


def test_approve_dispatches_stored_operation_and_blocks_reuse(approval_env) -> None:
    """Approved operation dispatches stored operation directly; reuse returns 409."""
    approval_id, op_resp = _submit_pending_update(approval_env)
    client: TestClient = approval_env["client"]

    decide_resp = client.post(
        f"/approvals/{approval_id}/decide",
        headers=approval_env["admin_headers"],
        json={"decision": "APPROVED", "decision_reason": "Verified change"},
    )
    assert decide_resp.status_code == 200
    assert decide_resp.json()["status"] == "APPROVED"

    # Gateway dispatched exact stored request_id and operation without agent resubmission
    assert len(approval_env["dispatched"]) == 1
    sent = approval_env["dispatched"][0]
    assert sent["request_id"] == op_resp["request_id"]
    assert sent["operation"] == op_resp["operation_details"]

    # Reused approval attempt rejected with 409
    replay_resp = client.post(
        f"/approvals/{approval_id}/decide",
        headers=approval_env["admin_headers"],
        json={"decision": "APPROVED"},
    )
    assert replay_resp.status_code == 409
    assert len(approval_env["dispatched"]) == 1


def test_reject_approval_never_dispatches(approval_env) -> None:
    """Rejected approval marks operation REJECTED and never calls gateway."""
    approval_id, op_resp = _submit_pending_update(approval_env)
    client: TestClient = approval_env["client"]

    resp = client.post(
        f"/approvals/{approval_id}/decide",
        headers=approval_env["admin_headers"],
        json={"decision": "REJECTED", "decision_reason": "Unsafe time window"},
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "REJECTED"
    assert len(approval_env["dispatched"]) == 0

    db = approval_env["session_factory"]()
    stored = db.get(OperationRequest, op_resp["id"])
    assert stored.execution_status == "REJECTED"
    db.close()


def test_expired_approval_and_tampered_hash_rejected(approval_env) -> None:
    """Expired approvals and operation-hash mismatches fail 409 without dispatch."""
    approval_id_exp, _ = _submit_pending_update(approval_env)
    client: TestClient = approval_env["client"]

    db = approval_env["session_factory"]()
    apr_exp = db.query(Approval).filter(Approval.approval_id == approval_id_exp).one()
    apr_exp.expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
    db.commit()
    db.close()

    resp_exp = client.post(
        f"/approvals/{approval_id_exp}/decide",
        headers=approval_env["admin_headers"],
        json={"decision": "APPROVED"},
    )
    assert resp_exp.status_code == 409
    assert len(approval_env["dispatched"]) == 0

    # Hash mismatch detection
    approval_id_tamper, _ = _submit_pending_update(approval_env)
    db = approval_env["session_factory"]()
    apr_tamper = db.query(Approval).filter(Approval.approval_id == approval_id_tamper).one()
    apr_tamper.operation_hash = "f" * 64
    db.commit()
    db.close()

    resp_tamper = client.post(
        f"/approvals/{approval_id_tamper}/decide",
        headers=approval_env["admin_headers"],
        json={"decision": "APPROVED"},
    )
    assert resp_tamper.status_code == 409
    assert len(approval_env["dispatched"]) == 0


def test_wrong_command_or_absolute_block_cannot_be_approved(approval_env) -> None:
    """Revoked command fails approval; absolute BLOCK cannot be approved or queued."""
    approval_id, _ = _submit_pending_update(approval_env)
    client: TestClient = approval_env["client"]

    # Revoke command before admin approves
    client.post(
        f"/commands/{approval_env['command_id']}/revoke",
        headers=approval_env["admin_headers"],
    )
    resp_revoked = client.post(
        f"/approvals/{approval_id}/decide",
        headers=approval_env["admin_headers"],
        json={"decision": "APPROVED"},
    )
    assert resp_revoked.status_code == 409
    assert len(approval_env["dispatched"]) == 0

    # Absolute BLOCK cannot create or decide an approval
    db = approval_env["session_factory"]()
    cmd = db.get(ManagerCommand, approval_env["command_id"])
    op = {"action": "DELETE", "table": "orders", "columns": [], "filters": [], "limit": 10}
    blocked_req = OperationRequest(
        request_id="req_abs_block_1",
        agent_id=approval_env["agent"].id,
        command_id=cmd.id,
        operation_details=op,
        operation_hash=compute_operation_hash(op),
        decision_status=DecisionStatus.BLOCK.value,
        execution_status="NOT_EXECUTED",
        decision_reason="Unfiltered DELETE prohibited",
    )
    db.add(blocked_req)
    db.commit()
    db.refresh(blocked_req)

    with pytest.raises(ApprovalError):
        create_pending_approval(db, operation_request=blocked_req, command=cmd)

    forced_apr = Approval(
        approval_id="apr_forced_block",
        operation_request_id=blocked_req.id,
        admin_id=approval_env["admin"].id,
        status="PENDING",
        operation_hash=blocked_req.operation_hash,
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
        is_consumed=False,
    )
    db.add(forced_apr)
    db.commit()

    with pytest.raises(PolicyViolationError):
        decide_approval(
            db,
            approval_id="apr_forced_block",
            admin=approval_env["admin"],
            decision_request=ApprovalDecisionRequest(decision="APPROVED"),
            gateway_client=approval_env["gateway"],
        )
    db.close()
    assert len(approval_env["dispatched"]) == 0


def test_atomic_approval_consumption_under_concurrency(tmp_path, monkeypatch) -> None:
    """Concurrent approval decisions execute at most once."""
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

    db_path = tmp_path / "concurrent_approvals.db"
    engine = create_engine(
        f"sqlite:///{db_path}",
        connect_args={"check_same_thread": False, "timeout": 15},
    )
    Base.metadata.create_all(bind=engine)
    LocalSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    db = LocalSession()
    admin = Admin(
        username="conc_admin",
        email="conc@example.com",
        password_hash=hash_password("AdminPass!123"),
        is_active=True,
    )
    db.add(admin)
    db.commit()
    db.refresh(admin)
    agent, _ = provision_agent(db, name="conc-agent", actor_admin_id=admin.id)
    cmd = ManagerCommand(
        command_id="cmd_conc",
        manager_id=admin.id,
        agent_id=agent.id,
        allowed_actions=["UPDATE"],
        allowed_tables=["orders"],
        allowed_columns={"orders": ["id", "status"]},
        max_rows=10,
        remaining_quota=1,
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        is_active=True,
        is_revoked=False,
    )
    db.add(cmd)
    db.commit()
    db.refresh(cmd)

    op = {
        "action": "UPDATE",
        "table": "orders",
        "columns": ["status"],
        "filters": [{"column": "id", "operator": "eq", "value": 1}],
        "limit": 10,
        "values": {"status": "SHIPPED"},
    }
    op_req = OperationRequest(
        request_id="req_conc_1",
        agent_id=agent.id,
        command_id=cmd.id,
        operation_details=op,
        operation_hash=compute_operation_hash(op),
        decision_status=DecisionStatus.PENDING.value,
        execution_status="NOT_EXECUTED",
    )
    db.add(op_req)
    db.commit()
    db.refresh(op_req)
    apr = create_pending_approval(db, operation_request=op_req, command=cmd)
    db.commit()
    apr_id = apr.approval_id
    admin_id = admin.id
    db.close()

    gw_lock = threading.Lock()
    gw_count = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal gw_count
        with gw_lock:
            gw_count += 1
        return httpx.Response(
            200,
            json={"status": "SUCCESS", "rows": [], "affected_count": 1, "error": None},
        )

    barrier = threading.Barrier(2)

    def worker() -> str:
        session = LocalSession()
        try:
            worker_admin = session.get(Admin, admin_id)
            gw = GatewayClient(
                http_client=httpx.Client(transport=httpx.MockTransport(handler))
            )
            barrier.wait(timeout=5)
            decide_approval(
                session,
                approval_id=apr_id,
                admin=worker_admin,
                decision_request=ApprovalDecisionRequest(decision="APPROVED"),
                gateway_client=gw,
            )
            return "SUCCESS"
        except Exception as exc:
            session.rollback()
            return type(exc).__name__
        finally:
            session.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: worker(), range(2)))

    assert results.count("SUCCESS") == 1
    assert gw_count == 1
    engine.dispose()
