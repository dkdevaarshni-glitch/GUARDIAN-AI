"""
Approval workflow and agent operation orchestration service for AI Guardian.

Manages operation request persistence, deterministic + advisory evaluation,
5-minute single-use approval binding, atomic approval consumption, and
direct backend dispatch of approved stored operations to the secure gateway.
"""

from datetime import datetime, timedelta, timezone
import hmac
from typing import Any
import uuid

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.constants import (
    APPROVAL_EXPIRY_SECONDS,
    DecisionStatus,
    OperationAction,
)
from app.core.exceptions import (
    ApplicationException,
    ApprovalError,
    AuthorizationError,
    GatewayError,
    PolicyViolationError,
)
from app.models.admin import Admin
from app.models.agent import Agent
from app.models.approval import Approval
from app.models.manager_command import ManagerCommand
from app.models.operation_request import OperationRequest
from app.schemas.approval import ApprovalDecisionRequest, ApprovalDecisionResponse
from app.schemas.operation import OperationRequestCreate
from app.security.signatures import compute_operation_hash
from app.services.audit_service import create_security_alert, record_audit_event
from app.services.command_service import consume_command_quota
from app.services.gateway_client import GatewayClient
from app.services.guardian_service import evaluate_advisory
from app.services.policy_engine import evaluate_policy
from app.services.rate_limiter import rate_limiter


def _as_utc(dt: datetime) -> datetime:
    """Normalize SQLite naive/aware datetimes to timezone-aware UTC."""
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def build_operation_payload(
    operation: OperationRequestCreate,
    command: ManagerCommand | None,
) -> dict[str, Any]:
    """
    Build the canonical structured operation dictionary stored and signed
    for internal gateway execution without raw SQL.
    """
    filters_payload = [flt.model_dump() for flt in operation.filters]
    if operation.action == OperationAction.SELECT:
        allowed_cols = (
            (command.allowed_columns or {}).get(operation.table, [])
            if command is not None
            else []
        )
        columns = sorted(allowed_cols)
    elif operation.action in {OperationAction.INSERT, OperationAction.UPDATE}:
        columns = sorted(operation.values.keys()) if operation.values else []
    else:
        columns = sorted({flt.column for flt in operation.filters})

    payload: dict[str, Any] = {
        "action": operation.action.value,
        "table": operation.table,
        "columns": columns,
        "filters": filters_payload,
        "limit": operation.limit,
    }
    if operation.values is not None:
        payload["values"] = dict(operation.values)
    return payload


def create_pending_approval(
    db: Session,
    *,
    operation_request: OperationRequest,
    command: ManagerCommand,
    now: datetime | None = None,
) -> Approval:
    """
    Create a 5-minute approval record bound to an eligible PENDING operation.

    Rejects BLOCK or ALLOW operations so absolute blocks can never enter
    the approval queue.
    """
    if operation_request.decision_status != DecisionStatus.PENDING.value:
        raise ApprovalError(
            "Approvals can only be created for PENDING operations."
        )

    current_utc = (
        now.astimezone(timezone.utc)
        if now is not None and now.tzinfo is not None
        else datetime.now(timezone.utc)
    )
    approval = Approval(
        approval_id=f"apr_{uuid.uuid4().hex[:16]}",
        operation_request_id=operation_request.id,
        admin_id=command.manager_id,
        status="PENDING",
        operation_hash=operation_request.operation_hash,
        expires_at=current_utc + timedelta(seconds=APPROVAL_EXPIRY_SECONDS),
        is_consumed=False,
    )
    db.add(approval)
    db.flush()
    return approval


def process_agent_operation_request(
    db: Session,
    *,
    agent: Agent,
    operation: OperationRequestCreate,
    gateway_client: GatewayClient | None = None,
    llm_callable: Any = None,
) -> OperationRequest:
    """
    Execute the end-to-end Stage 6 backend governance workflow for an agent:
    rate limit -> command check -> hash -> deterministic policy -> optional
    Guardian advisory -> persist & audit -> BLOCK / PENDING / ALLOW dispatch.
    """
    rate_limiter.check_and_record(db, agent)

    command = db.execute(
        select(ManagerCommand).where(ManagerCommand.id == operation.command_id)
    ).scalar_one_or_none()

    if command is None:
        create_security_alert(
            db,
            alert_type="INVALID_COMMAND_REFERENCE",
            severity="MEDIUM",
            description=(
                f"Agent {agent.agent_id} referenced missing command ID "
                f"{operation.command_id}."
            ),
            agent_id=agent.id,
            commit=False,
        )
        record_audit_event(
            db,
            actor_type="AGENT",
            actor_id=agent.agent_id,
            action="OPERATION_REQUEST",
            resource_type="manager_command",
            resource_id=str(operation.command_id),
            outcome="FAILURE",
            details={"reason": "Command not found"},
            commit=True,
        )
        raise ApplicationException(
            "Manager command not found.",
            error_code="COMMAND_NOT_FOUND",
            status_code=404,
        )

    if command.agent_id != agent.id:
        create_security_alert(
            db,
            alert_type="UNAUTHORIZED_COMMAND_ACCESS",
            severity="HIGH",
            description=(
                f"Agent {agent.agent_id} attempted to use command "
                f"{command.command_id} assigned to another agent."
            ),
            agent_id=agent.id,
            commit=False,
        )
        record_audit_event(
            db,
            actor_type="AGENT",
            actor_id=agent.agent_id,
            action="OPERATION_REQUEST",
            resource_type="manager_command",
            resource_id=str(command.id),
            outcome="BLOCKED",
            details={"reason": "Command ownership mismatch"},
            commit=True,
        )
        raise AuthorizationError(
            "Agent is not authorized to use this manager command."
        )

    operation_details = build_operation_payload(operation, command)
    op_hash = compute_operation_hash(operation_details)

    deterministic_result = evaluate_policy(
        operation=operation,
        command=command,
        agent=agent,
    )
    final_result = evaluate_advisory(
        db,
        deterministic_result=deterministic_result,
        operation=operation_details,
        command_context={
            "command_id": command.command_id,
            "allowed_actions": command.allowed_actions,
            "allowed_tables": command.allowed_tables,
            "max_rows": command.max_rows,
        },
        agent_id=agent.id,
        llm_callable=llm_callable,
    )

    op_request = OperationRequest(
        request_id=f"req_{uuid.uuid4().hex[:16]}",
        agent_id=agent.id,
        command_id=command.id,
        operation_details=operation_details,
        operation_hash=op_hash,
        decision_status=final_result.decision.value,
        execution_status="NOT_EXECUTED",
        decision_reason=final_result.reason[:500],
    )
    db.add(op_request)
    db.flush()

    audit_outcome = {
        DecisionStatus.ALLOW: "SUCCESS",
        DecisionStatus.PENDING: "PENDING",
        DecisionStatus.BLOCK: "BLOCKED",
    }[final_result.decision]

    record_audit_event(
        db,
        actor_type="AGENT",
        actor_id=agent.agent_id,
        action="OPERATION_EVALUATED",
        resource_type="operation_request",
        resource_id=op_request.request_id,
        outcome=audit_outcome,
        details={
            "command_id": command.command_id,
            "action": operation.action.value,
            "table": operation.table,
            "decision": final_result.decision.value,
            "matched_rule": final_result.matched_rule,
            "op_hash": op_hash,
        },
        commit=False,
    )

    if final_result.decision == DecisionStatus.BLOCK:
        if final_result.is_absolute_block:
            create_security_alert(
                db,
                alert_type="POLICY_ABSOLUTE_BLOCK",
                severity="HIGH",
                description=(
                    f"Blocked operation {op_request.request_id} by agent "
                    f"{agent.agent_id}: {final_result.reason}"
                ),
                agent_id=agent.id,
                operation_request_id=op_request.id,
                commit=False,
            )
        db.commit()
        db.refresh(op_request)
        return op_request

    # Atomically consume quota for ALLOW and PENDING operations.
    try:
        consume_command_quota(
            db,
            command_id=command.id,
            agent_id=agent.id,
        )
    except PolicyViolationError as exc:
        op_request.decision_status = DecisionStatus.BLOCK.value
        op_request.decision_reason = exc.message[:500]
        record_audit_event(
            db,
            actor_type="SYSTEM",
            actor_id="command_quota",
            action="QUOTA_CHECK_FAILED",
            resource_type="operation_request",
            resource_id=op_request.request_id,
            outcome="BLOCKED",
            details={"reason": exc.message},
            commit=False,
        )
        db.commit()
        db.refresh(op_request)
        return op_request

    if final_result.decision == DecisionStatus.PENDING:
        approval = create_pending_approval(
            db,
            operation_request=op_request,
            command=command,
        )
        record_audit_event(
            db,
            actor_type="SYSTEM",
            actor_id="approval_workflow",
            action="APPROVAL_CREATED",
            resource_type="approval",
            resource_id=approval.approval_id,
            outcome="PENDING",
            details={
                "request_id": op_request.request_id,
                "op_hash": op_hash,
                "expires_at": approval.expires_at.isoformat(),
            },
            commit=False,
        )
        db.commit()
        db.refresh(op_request)
        return op_request

    # ALLOW: commit durable state prior to external gateway dispatch.
    op_request.execution_status = "DISPATCHING"
    db.commit()
    db.refresh(op_request)

    client = gateway_client or GatewayClient()
    try:
        gateway_result = client.execute_operation(
            request_id=op_request.request_id,
            operation=op_request.operation_details,
            op_hash=op_request.operation_hash,
        )
    except GatewayError as exc:
        op_request.execution_status = "EXECUTION_FAILED"
        record_audit_event(
            db,
            actor_type="SYSTEM",
            actor_id="gateway_client",
            action="GATEWAY_EXECUTION",
            resource_type="operation_request",
            resource_id=op_request.request_id,
            outcome="FAILURE",
            details={"error": exc.message, "op_hash": op_hash},
            commit=True,
        )
        raise

    op_request.execution_status = "EXECUTED"
    record_audit_event(
        db,
        actor_type="SYSTEM",
        actor_id="gateway_client",
        action="GATEWAY_EXECUTION",
        resource_type="operation_request",
        resource_id=op_request.request_id,
        outcome="SUCCESS",
        details={
            "affected_count": gateway_result.affected_count,
            "row_count": len(gateway_result.rows),
            "op_hash": op_hash,
        },
        commit=True,
    )
    db.refresh(op_request)
    return op_request


def list_pending_approvals(
    db: Session,
    *,
    skip: int = 0,
    limit: int = 50,
    now: datetime | None = None,
) -> list[Approval]:
    """
    List active, unconsumed PENDING approvals (marking expired ones EXPIRED).
    """
    current_utc = (
        now.astimezone(timezone.utc)
        if now is not None and now.tzinfo is not None
        else datetime.now(timezone.utc)
    )
    safe_skip = max(0, skip)
    safe_limit = min(max(1, limit), 200)

    pending_rows = list(
        db.execute(
            select(Approval)
            .where(
                Approval.status == "PENDING",
                Approval.is_consumed.is_(False),
            )
            .order_by(Approval.id.desc())
        )
        .scalars()
        .all()
    )

    active_rows: list[Approval] = []
    expired_any = False
    for row in pending_rows:
        if _as_utc(row.expires_at) <= current_utc:
            row.status = "EXPIRED"
            expired_any = True
        else:
            active_rows.append(row)

    if expired_any:
        db.commit()

    return active_rows[safe_skip : safe_skip + safe_limit]


def decide_approval(
    db: Session,
    *,
    approval_id: str,
    admin: Admin,
    decision_request: ApprovalDecisionRequest,
    gateway_client: GatewayClient | None = None,
    now: datetime | None = None,
) -> ApprovalDecisionResponse:
    """
    Process an administrator's APPROVE or REJECT decision for a pending approval.

    - Enforces single-use atomic consumption before gateway dispatch.
    - Rejects expired, consumed, mismatched, or BLOCKed operations.
    - Dispatches the stored operation directly without agent resubmission.
    """
    current_utc = (
        now.astimezone(timezone.utc)
        if now is not None and now.tzinfo is not None
        else datetime.now(timezone.utc)
    )

    approval = db.execute(
        select(Approval).where(Approval.approval_id == approval_id)
    ).scalar_one_or_none()
    if approval is None:
        raise ApplicationException(
            "Approval request not found.",
            error_code="APPROVAL_NOT_FOUND",
            status_code=404,
        )

    op_request = db.execute(
        select(OperationRequest).where(
            OperationRequest.id == approval.operation_request_id
        )
    ).scalar_one_or_none()
    if op_request is None:
        raise ApprovalError("Linked operation request is missing.")

    if op_request.decision_status == DecisionStatus.BLOCK.value:
        raise PolicyViolationError(
            "Absolute BLOCK decisions cannot be overridden by approval."
        )

    if op_request.decision_status != DecisionStatus.PENDING.value:
        raise ApprovalError(
            "Only PENDING operations can be decided through approval."
        )

    expected_hash = compute_operation_hash(op_request.operation_details)
    if not (
        hmac.compare_digest(approval.operation_hash.lower(), op_request.operation_hash.lower())
        and hmac.compare_digest(approval.operation_hash.lower(), expected_hash)
    ):
        create_security_alert(
            db,
            alert_type="APPROVAL_HASH_MISMATCH",
            severity="CRITICAL",
            description=(
                f"Operation hash mismatch detected for approval {approval.approval_id}."
            ),
            agent_id=op_request.agent_id,
            operation_request_id=op_request.id,
            commit=True,
        )
        raise ApprovalError(
            "Approval operation hash does not match stored operation."
        )

    if approval.is_consumed or approval.status != "PENDING":
        raise ApprovalError(
            "Approval request has already been decided or consumed."
        )

    if _as_utc(approval.expires_at) <= current_utc:
        approval.status = "EXPIRED"
        record_audit_event(
            db,
            actor_type="ADMIN",
            actor_id=str(admin.id),
            action="APPROVAL_EXPIRED",
            resource_type="approval",
            resource_id=approval.approval_id,
            outcome="FAILURE",
            details={"request_id": op_request.request_id},
            commit=True,
        )
        raise ApprovalError("Approval request has expired.")

    if decision_request.decision == "REJECTED":
        stmt = (
            update(Approval)
            .where(
                Approval.id == approval.id,
                Approval.status == "PENDING",
                Approval.is_consumed.is_(False),
            )
            .values(
                status="REJECTED",
                admin_id=admin.id,
                is_consumed=True,
                consumed_at=current_utc,
                decision_reason=decision_request.decision_reason,
            )
        )
        res = db.execute(stmt)
        if res.rowcount != 1:
            raise ApprovalError(
                "Approval request was already consumed concurrently."
            )

        op_request.execution_status = "REJECTED"
        record_audit_event(
            db,
            actor_type="ADMIN",
            actor_id=str(admin.id),
            action="APPROVAL_REJECTED",
            resource_type="approval",
            resource_id=approval.approval_id,
            outcome="BLOCKED",
            details={
                "request_id": op_request.request_id,
                "reason": decision_request.decision_reason,
            },
            commit=True,
        )
        return ApprovalDecisionResponse(
            approval_id=approval.approval_id,
            operation_request_id=op_request.id,
            status="REJECTED",
            decision_reason=decision_request.decision_reason,
            decided_at=current_utc,
        )

    # APPROVED: verify command and agent are still valid, atomically consume approval.
    command = db.execute(
        select(ManagerCommand).where(ManagerCommand.id == op_request.command_id)
    ).scalar_one_or_none()
    agent = db.execute(
        select(Agent).where(Agent.id == op_request.agent_id)
    ).scalar_one_or_none()

    if (
        command is None
        or command.agent_id != op_request.agent_id
        or not command.is_active
        or command.is_revoked
        or _as_utc(command.expires_at) <= current_utc
    ):
        raise ApprovalError(
            "Associated manager command is no longer active or valid."
        )

    if agent is None or not agent.is_active or (
        agent.is_suspended
        and (
            agent.suspended_until is None
            or _as_utc(agent.suspended_until) > current_utc
        )
    ):
        raise ApprovalError("Associated agent is inactive or suspended.")

    stmt = (
        update(Approval)
        .where(
            Approval.id == approval.id,
            Approval.status == "PENDING",
            Approval.is_consumed.is_(False),
        )
        .values(
            status="APPROVED",
            admin_id=admin.id,
            is_consumed=True,
            consumed_at=current_utc,
            decision_reason=decision_request.decision_reason,
        )
    )
    res = db.execute(stmt)
    if res.rowcount != 1:
        raise ApprovalError(
            "Approval request has already been consumed concurrently."
        )

    op_request.execution_status = "DISPATCHING"
    record_audit_event(
        db,
        actor_type="ADMIN",
        actor_id=str(admin.id),
        action="APPROVAL_APPROVED",
        resource_type="approval",
        resource_id=approval.approval_id,
        outcome="SUCCESS",
        details={
            "request_id": op_request.request_id,
            "op_hash": op_request.operation_hash,
        },
        commit=False,
    )
    # Persist single-use consumption before calling external gateway.
    db.commit()

    client = gateway_client or GatewayClient()
    try:
        gateway_result = client.execute_operation(
            request_id=op_request.request_id,
            operation=op_request.operation_details,
            op_hash=op_request.operation_hash,
        )
    except GatewayError as exc:
        op_request.execution_status = "EXECUTION_FAILED"
        record_audit_event(
            db,
            actor_type="SYSTEM",
            actor_id="gateway_client",
            action="APPROVED_GATEWAY_EXECUTION",
            resource_type="operation_request",
            resource_id=op_request.request_id,
            outcome="FAILURE",
            details={
                "approval_id": approval.approval_id,
                "error": exc.message,
            },
            commit=True,
        )
        raise

    op_request.execution_status = "EXECUTED"
    record_audit_event(
        db,
        actor_type="SYSTEM",
        actor_id="gateway_client",
        action="APPROVED_GATEWAY_EXECUTION",
        resource_type="operation_request",
        resource_id=op_request.request_id,
        outcome="SUCCESS",
        details={
            "approval_id": approval.approval_id,
            "affected_count": gateway_result.affected_count,
            "row_count": len(gateway_result.rows),
        },
        commit=True,
    )

    return ApprovalDecisionResponse(
        approval_id=approval.approval_id,
        operation_request_id=op_request.id,
        status="APPROVED",
        decision_reason=decision_request.decision_reason,
        decided_at=current_utc,
    )
