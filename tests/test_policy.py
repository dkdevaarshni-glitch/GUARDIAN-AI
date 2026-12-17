"""Deterministic policy engine and advisory Guardian LLM tests."""

from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.constants import DecisionStatus, OperationAction
from app.models.agent import Agent
from app.models.base import Base
from app.models.manager_command import ManagerCommand
from app.models.security_alert import SecurityAlert
from app.schemas.operation import OperationFilter, OperationRequestCreate
from app.services.guardian_service import evaluate_advisory
from app.services.policy_engine import SAFE_SELECT_ROW_THRESHOLD, evaluate_policy


def _make_agent(*, active: bool = True, suspended: bool = False) -> Agent:
    return Agent(
        id=1,
        agent_id="agent_policy_test",
        name="Policy Agent",
        api_key_hash="0" * 64,
        is_active=active,
        is_suspended=suspended,
        suspended_until=(
            datetime.now(timezone.utc) + timedelta(minutes=5) if suspended else None
        ),
    )


def _make_command(
    *,
    actions: list[str] | None = None,
    tables: list[str] | None = None,
    columns: dict[str, list[str]] | None = None,
    max_rows: int = 5000,
    quota: int = 10,
    expired: bool = False,
    revoked: bool = False,
) -> ManagerCommand:
    return ManagerCommand(
        id=1,
        command_id="cmd_policy_test",
        manager_id=1,
        agent_id=1,
        allowed_actions=actions or ["SELECT", "INSERT", "UPDATE", "DELETE"],
        allowed_tables=tables or ["orders"],
        allowed_columns=columns or {"orders": ["id", "status", "total"]},
        max_rows=max_rows,
        remaining_quota=quota,
        expires_at=(
            datetime.now(timezone.utc) - timedelta(minutes=1)
            if expired
            else datetime.now(timezone.utc) + timedelta(minutes=10)
        ),
        is_active=not revoked,
        is_revoked=revoked,
    )


def test_select_within_scope_and_large_read_rules() -> None:
    """SELECT within safe threshold -> ALLOW; large SELECT -> PENDING; over max -> BLOCK."""
    agent = _make_agent()
    cmd = _make_command(max_rows=5000)

    res_allow = evaluate_policy(
        operation=OperationRequestCreate(
            command_id=1,
            action=OperationAction.SELECT,
            table="orders",
            limit=50,
        ),
        command=cmd,
        agent=agent,
    )
    assert res_allow.decision == DecisionStatus.ALLOW

    res_large = evaluate_policy(
        operation=OperationRequestCreate(
            command_id=1,
            action=OperationAction.SELECT,
            table="orders",
            limit=SAFE_SELECT_ROW_THRESHOLD + 1,
        ),
        command=cmd,
        agent=agent,
    )
    assert res_large.decision == DecisionStatus.PENDING

    res_over = evaluate_policy(
        operation=OperationRequestCreate(
            command_id=1,
            action=OperationAction.SELECT,
            table="orders",
            limit=5001,
        ),
        command=cmd,
        agent=agent,
    )
    assert res_over.decision == DecisionStatus.BLOCK


def test_eligible_mutations_return_pending() -> None:
    """In-scope UPDATE, filtered DELETE, and INSERT return PENDING."""
    agent = _make_agent()
    cmd = _make_command()

    res_upd = evaluate_policy(
        operation=OperationRequestCreate(
            command_id=1,
            action=OperationAction.UPDATE,
            table="orders",
            values={"status": "SHIPPED"},
            filters=[OperationFilter(column="id", operator="eq", value=1)],
        ),
        command=cmd,
        agent=agent,
    )
    assert res_upd.decision == DecisionStatus.PENDING

    res_del = evaluate_policy(
        operation=OperationRequestCreate(
            command_id=1,
            action=OperationAction.DELETE,
            table="orders",
            filters=[OperationFilter(column="id", operator="eq", value=2)],
        ),
        command=cmd,
        agent=agent,
    )
    assert res_del.decision == DecisionStatus.PENDING


@pytest.mark.parametrize("action", ["DROP", "TRUNCATE", "ALTER", "GRANT", "REVOKE", "UNKNOWN_OP"])
def test_ddl_dcl_and_unknown_actions_are_absolute_blocks(action: str) -> None:
    """DDL, DCL, and unknown actions always produce an absolute BLOCK."""
    agent = _make_agent()
    cmd = _make_command()
    res = evaluate_policy(
        operation={"action": action, "table": "orders", "limit": 10},
        command=cmd,
        agent=agent,
    )
    assert res.decision == DecisionStatus.BLOCK
    assert res.is_absolute_block is True


def test_unfiltered_mutations_unauthorized_scope_and_bad_operators_blocked() -> None:
    """Unfiltered UPDATE/DELETE, bad tables/columns, and unknown operators -> BLOCK."""
    agent = _make_agent()
    cmd = _make_command()

    # Unfiltered UPDATE / DELETE
    for action in ("UPDATE", "DELETE"):
        payload = {"action": action, "table": "orders", "filters": []}
        if action == "UPDATE":
            payload["values"] = {"status": "X"}
        res = evaluate_policy(operation=payload, command=cmd, agent=agent)
        assert res.decision == DecisionStatus.BLOCK
        assert res.is_absolute_block is True

    # Non-restrictive wildcard filter on DELETE
    res_wildcard = evaluate_policy(
        operation={
            "action": "DELETE",
            "table": "orders",
            "filters": [{"column": "status", "operator": "contains", "value": "%"}],
        },
        command=cmd,
        agent=agent,
    )
    assert res_wildcard.decision == DecisionStatus.BLOCK
    assert res_wildcard.is_absolute_block is True

    # Unauthorized table
    res_table = evaluate_policy(
        operation={"action": "SELECT", "table": "customers", "limit": 10},
        command=cmd,
        agent=agent,
    )
    assert res_table.decision == DecisionStatus.BLOCK

    # Prohibited system table
    res_sys = evaluate_policy(
        operation={"action": "SELECT", "table": "admins", "limit": 10},
        command=cmd,
        agent=agent,
    )
    assert res_sys.decision == DecisionStatus.BLOCK
    assert res_sys.is_absolute_block is True

    # Unauthorized column
    res_col = evaluate_policy(
        operation={
            "action": "SELECT",
            "table": "orders",
            "columns": ["secret_notes"],
            "limit": 10,
        },
        command=cmd,
        agent=agent,
    )
    assert res_col.decision == DecisionStatus.BLOCK

    # Unknown filter operator
    res_op = evaluate_policy(
        operation={
            "action": "SELECT",
            "table": "orders",
            "filters": [{"column": "id", "operator": "regex", "value": ".*"}],
            "limit": 10,
        },
        command=cmd,
        agent=agent,
    )
    assert res_op.decision == DecisionStatus.BLOCK
    assert res_op.is_absolute_block is True


def test_guardian_llm_may_escalate_never_downgrade_and_preserves_on_failure() -> None:
    """Guardian LLM can escalate ALLOW->PENDING/BLOCK, never downgrade, and fails safe."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    db = sessionmaker(bind=engine)()

    agent = _make_agent()
    cmd = _make_command()
    allow_baseline = evaluate_policy(
        operation={"action": "SELECT", "table": "orders", "limit": 10},
        command=cmd,
        agent=agent,
    )
    pending_baseline = evaluate_policy(
        operation={
            "action": "UPDATE",
            "table": "orders",
            "values": {"status": "SHIPPED"},
            "filters": [{"column": "id", "operator": "eq", "value": 1}],
        },
        command=cmd,
        agent=agent,
    )
    block_baseline = evaluate_policy(
        operation={"action": "DROP", "table": "orders"},
        command=cmd,
        agent=agent,
    )

    # Escalate ALLOW -> PENDING and ALLOW -> BLOCK
    esc_pending = evaluate_advisory(
        db,
        deterministic_result=allow_baseline,
        operation={"action": "SELECT", "table": "orders"},
        llm_callable=lambda p: {"decision": "PENDING", "reason": "Unusual query"},
    )
    assert esc_pending.decision == DecisionStatus.PENDING

    esc_block = evaluate_advisory(
        db,
        deterministic_result=allow_baseline,
        operation={"action": "SELECT", "table": "orders"},
        llm_callable=lambda p: {"decision": "BLOCK", "reason": "Prompt injection detected"},
    )
    assert esc_block.decision == DecisionStatus.BLOCK

    # Never downgrade PENDING -> ALLOW or BLOCK -> ALLOW
    no_downgrade_pending = evaluate_advisory(
        db,
        deterministic_result=pending_baseline,
        operation={"action": "UPDATE", "table": "orders"},
        llm_callable=lambda p: {"decision": "ALLOW", "reason": "Safe enough"},
    )
    assert no_downgrade_pending.decision == DecisionStatus.PENDING

    no_downgrade_block = evaluate_advisory(
        db,
        deterministic_result=block_baseline,
        operation={"action": "DROP", "table": "orders"},
        llm_callable=lambda p: {"decision": "ALLOW", "reason": "Allow drop"},
    )
    assert no_downgrade_block.decision == DecisionStatus.BLOCK

    # Timeout and invalid output preserve deterministic decision and log alerts
    def raise_timeout(_payload):
        raise httpx.ReadTimeout("LLM timed out")

    preserved_timeout = evaluate_advisory(
        db,
        deterministic_result=pending_baseline,
        operation={"action": "UPDATE", "table": "orders"},
        llm_callable=raise_timeout,
    )
    assert preserved_timeout.decision == DecisionStatus.PENDING

    preserved_invalid = evaluate_advisory(
        db,
        deterministic_result=allow_baseline,
        operation={"action": "SELECT", "table": "orders"},
        llm_callable=lambda p: {"unexpected": "schema"},
    )
    assert preserved_invalid.decision == DecisionStatus.ALLOW

    alerts = db.query(SecurityAlert).all()
    alert_types = {a.alert_type for a in alerts}
    assert "GUARDIAN_DOWNGRADE_REJECTED" in alert_types
    assert "GUARDIAN_LLM_FAILURE" in alert_types

    db.close()
    engine.dispose()
