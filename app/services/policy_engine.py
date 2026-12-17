"""
Deterministic security policy engine for AI Guardian.

Evaluates structured operation requests against manager-issued command scopes
and non-overridable security invariants without invoking the Guardian LLM.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
import re
from typing import Any

from app.core.constants import DecisionStatus, OperationAction
from app.models.agent import Agent
from app.models.manager_command import ManagerCommand
from app.schemas.operation import ALLOWED_FILTER_OPERATORS, OperationRequestCreate


SAFE_SELECT_ROW_THRESHOLD = 1000

PROHIBITED_SYSTEM_TABLES = frozenset(
    {
        "admins",
        "agents",
        "manager_commands",
        "operation_requests",
        "approvals",
        "audit_logs",
        "security_alerts",
        "sqlite_master",
        "sqlite_schema",
        "sqlite_temp_master",
        "information_schema",
        "pg_catalog",
        "pg_roles",
        "pg_user",
        "pg_shadow",
        "mysql",
        "sys",
    }
)

FORBIDDEN_DDL_DCL_ACTIONS = frozenset(
    {
        "DROP",
        "TRUNCATE",
        "ALTER",
        "GRANT",
        "REVOKE",
        "CREATE",
        "RENAME",
        "EXEC",
        "EXECUTE",
        "CALL",
        "MERGE",
        "REPLACE",
        "SET",
    }
)

_RAW_SQL_KEYS = frozenset(
    {
        "sql",
        "raw_sql",
        "query",
        "statement",
        "sql_query",
        "command_text",
    }
)

_VALID_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SUPPORTED_ACTIONS = frozenset(action.value for action in OperationAction)


@dataclass(frozen=True, slots=True)
class PolicyEvaluationResult:
    """Deterministic outcome returned by the policy engine."""

    decision: DecisionStatus
    reason: str
    is_absolute_block: bool = False
    matched_rule: str = "DEFAULT_BLOCK"


def _as_utc(dt: datetime) -> datetime:
    """Normalize SQLite naive/aware datetimes to timezone-aware UTC."""
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def is_valid_identifier(identifier: Any) -> bool:
    """Return True if identifier is a safe SQL table/column identifier."""
    if not isinstance(identifier, str):
        return False
    cleaned = identifier.strip()
    return bool(cleaned) and bool(_VALID_IDENTIFIER_RE.match(cleaned))


def _contains_raw_sql_keys(payload: Mapping[str, Any]) -> bool:
    """Detect forbidden raw SQL keys in a mapping."""
    for key, value in payload.items():
        if isinstance(key, str) and key.strip().lower() in _RAW_SQL_KEYS:
            return True
        if isinstance(value, Mapping) and _contains_raw_sql_keys(value):
            return True
    return False


def _has_restrictive_filter(filters: list[dict[str, Any]]) -> bool:
    """
    Verify that at least one filter provides a meaningful, restrictive predicate.
    """
    if not filters:
        return False

    for flt in filters:
        operator = flt.get("operator")
        value = flt.get("value")
        if operator not in ALLOWED_FILTER_OPERATORS:
            return False
        if operator in {"in", "nin"}:
            if not isinstance(value, list) or len(value) == 0:
                return False
        elif operator == "contains":
            if not isinstance(value, str) or not value.strip() or value.strip() in {"%", "*"}:
                return False
        elif operator in {"eq", "gt", "gte", "lt", "lte"}:
            if value is None or (isinstance(value, str) and not value.strip()):
                return False
    return True


def _extract_operation_fields(
    operation: OperationRequestCreate | Mapping[str, Any],
) -> tuple[str | None, str | None, list[str] | None, dict[str, Any] | None, list[dict[str, Any]], Any]:
    """Normalize an OperationRequestCreate or raw dict into standard fields."""
    if isinstance(operation, OperationRequestCreate):
        return (
            operation.action.value,
            operation.table,
            None,
            operation.values,
            [flt.model_dump() for flt in operation.filters],
            operation.limit,
        )

    raw_action = operation.get("action")
    action_str = (
        raw_action.value
        if isinstance(raw_action, OperationAction)
        else (raw_action.strip() if isinstance(raw_action, str) else None)
    )
    raw_table = operation.get("table")
    table_str = raw_table.strip() if isinstance(raw_table, str) else None
    raw_columns = operation.get("columns")
    columns_list = list(raw_columns) if isinstance(raw_columns, (list, tuple)) else None
    raw_values = operation.get("values")
    values_dict = dict(raw_values) if isinstance(raw_values, Mapping) else (
        None if raw_values is None else {"__invalid__": raw_values}
    )
    raw_filters = operation.get("filters") or []
    filters_list: list[dict[str, Any]] = []
    if isinstance(raw_filters, (list, tuple)):
        for item in raw_filters:
            if isinstance(item, Mapping):
                filters_list.append(dict(item))
            elif hasattr(item, "model_dump"):
                filters_list.append(item.model_dump())
            else:
                filters_list.append({"__invalid__": item})
    else:
        filters_list.append({"__invalid__": raw_filters})

    limit = operation.get("limit", 100)
    return action_str, table_str, columns_list, values_dict, filters_list, limit


def evaluate_policy(
    *,
    operation: OperationRequestCreate | Mapping[str, Any],
    command: ManagerCommand | None,
    agent: Agent | None,
    now: datetime | None = None,
) -> PolicyEvaluationResult:
    """
    Deterministically evaluate an operation request into ALLOW, PENDING, or BLOCK.

    Never invokes the Guardian LLM and defaults to BLOCK on any ambiguity.
    """
    current_utc = (
        now.astimezone(timezone.utc)
        if now is not None and now.tzinfo is not None
        else datetime.now(timezone.utc)
    )

    if agent is None or not agent.is_active:
        return PolicyEvaluationResult(
            decision=DecisionStatus.BLOCK,
            reason="Agent is missing or inactive.",
            is_absolute_block=True,
            matched_rule="INACTIVE_AGENT",
        )

    if agent.is_suspended and (
        agent.suspended_until is None or _as_utc(agent.suspended_until) > current_utc
    ):
        return PolicyEvaluationResult(
            decision=DecisionStatus.BLOCK,
            reason="Agent is suspended.",
            is_absolute_block=True,
            matched_rule="SUSPENDED_AGENT",
        )

    if isinstance(operation, Mapping) and _contains_raw_sql_keys(operation):
        return PolicyEvaluationResult(
            decision=DecisionStatus.BLOCK,
            reason="Raw SQL payloads are strictly prohibited.",
            is_absolute_block=True,
            matched_rule="RAW_SQL_PROHIBITED",
        )

    action_raw, table, columns, values, filters, limit = _extract_operation_fields(
        operation
    )

    if not action_raw:
        return PolicyEvaluationResult(
            decision=DecisionStatus.BLOCK,
            reason="Operation action is missing or invalid.",
            is_absolute_block=True,
            matched_rule="UNKNOWN_ACTION",
        )

    action = action_raw.upper()
    if action in FORBIDDEN_DDL_DCL_ACTIONS or action not in _SUPPORTED_ACTIONS:
        return PolicyEvaluationResult(
            decision=DecisionStatus.BLOCK,
            reason=f"Action '{action}' is forbidden or unsupported.",
            is_absolute_block=True,
            matched_rule="FORBIDDEN_ACTION",
        )

    if not is_valid_identifier(table) or table.lower() in PROHIBITED_SYSTEM_TABLES:
        return PolicyEvaluationResult(
            decision=DecisionStatus.BLOCK,
            reason="Target table name is invalid or protected.",
            is_absolute_block=True,
            matched_rule="PROTECTED_OR_INVALID_TABLE",
        )

    if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
        return PolicyEvaluationResult(
            decision=DecisionStatus.BLOCK,
            reason="Row limit must be a positive integer.",
            is_absolute_block=True,
            matched_rule="INVALID_LIMIT",
        )

    if values is not None and "__invalid__" in values:
        return PolicyEvaluationResult(
            decision=DecisionStatus.BLOCK,
            reason="Operation values must be a valid column mapping.",
            is_absolute_block=True,
            matched_rule="INVALID_VALUES",
        )

    requested_columns: set[str] = set()
    if columns is not None:
        if not columns:
            return PolicyEvaluationResult(
                decision=DecisionStatus.BLOCK,
                reason="Explicit column projection cannot be empty.",
                is_absolute_block=True,
                matched_rule="INVALID_COLUMNS",
            )
        for col in columns:
            if not is_valid_identifier(col):
                return PolicyEvaluationResult(
                    decision=DecisionStatus.BLOCK,
                    reason="Invalid column identifier in operation.",
                    is_absolute_block=True,
                    matched_rule="INVALID_COLUMN_IDENTIFIER",
                )
            requested_columns.add(col.strip())

    if values is not None:
        if not values:
            return PolicyEvaluationResult(
                decision=DecisionStatus.BLOCK,
                reason="Operation values mapping cannot be empty.",
                is_absolute_block=True,
                matched_rule="INVALID_VALUES",
            )
        for col in values:
            if not is_valid_identifier(col):
                return PolicyEvaluationResult(
                    decision=DecisionStatus.BLOCK,
                    reason="Invalid column identifier in operation values.",
                    is_absolute_block=True,
                    matched_rule="INVALID_COLUMN_IDENTIFIER",
                )
            requested_columns.add(col.strip())

    for flt in filters:
        if "__invalid__" in flt:
            return PolicyEvaluationResult(
                decision=DecisionStatus.BLOCK,
                reason="Malformed filter condition.",
                is_absolute_block=True,
                matched_rule="INVALID_FILTER",
            )
        flt_col = flt.get("column")
        flt_op = flt.get("operator")
        if not is_valid_identifier(flt_col):
            return PolicyEvaluationResult(
                decision=DecisionStatus.BLOCK,
                reason="Invalid column identifier in filter.",
                is_absolute_block=True,
                matched_rule="INVALID_COLUMN_IDENTIFIER",
            )
        if flt_op not in ALLOWED_FILTER_OPERATORS:
            return PolicyEvaluationResult(
                decision=DecisionStatus.BLOCK,
                reason="Unsupported filter operator.",
                is_absolute_block=True,
                matched_rule="UNSUPPORTED_FILTER_OPERATOR",
            )
        requested_columns.add(flt_col.strip())

    # Structural invariants before command scope checks (absolute blocks).
    if action in {OperationAction.UPDATE.value, OperationAction.DELETE.value}:
        if not _has_restrictive_filter(filters):
            return PolicyEvaluationResult(
                decision=DecisionStatus.BLOCK,
                reason=f"Unfiltered or non-restrictive {action} is strictly prohibited.",
                is_absolute_block=True,
                matched_rule="UNFILTERED_MUTATION_BLOCK",
            )

    if action in {OperationAction.INSERT.value, OperationAction.UPDATE.value} and not values:
        return PolicyEvaluationResult(
            decision=DecisionStatus.BLOCK,
            reason=f"{action} operations require non-empty values.",
            is_absolute_block=True,
            matched_rule="MISSING_VALUES",
        )

    if action in {OperationAction.SELECT.value, OperationAction.DELETE.value} and values is not None:
        return PolicyEvaluationResult(
            decision=DecisionStatus.BLOCK,
            reason=f"{action} operations cannot contain values.",
            is_absolute_block=True,
            matched_rule="UNEXPECTED_VALUES",
        )

    if action == OperationAction.INSERT.value and filters:
        return PolicyEvaluationResult(
            decision=DecisionStatus.BLOCK,
            reason="INSERT operations cannot contain filters.",
            is_absolute_block=True,
            matched_rule="UNEXPECTED_FILTERS",
        )

    # Manager command validity and ownership checks.
    if command is None:
        return PolicyEvaluationResult(
            decision=DecisionStatus.BLOCK,
            reason="Manager command is missing.",
            is_absolute_block=False,
            matched_rule="MISSING_COMMAND",
        )

    if command.agent_id != agent.id:
        return PolicyEvaluationResult(
            decision=DecisionStatus.BLOCK,
            reason="Manager command does not belong to the authenticated agent.",
            is_absolute_block=False,
            matched_rule="COMMAND_OWNERSHIP_MISMATCH",
        )

    if not command.is_active or command.is_revoked:
        return PolicyEvaluationResult(
            decision=DecisionStatus.BLOCK,
            reason="Manager command is inactive or revoked.",
            is_absolute_block=False,
            matched_rule="REVOKED_OR_INACTIVE_COMMAND",
        )

    if _as_utc(command.expires_at) <= current_utc:
        return PolicyEvaluationResult(
            decision=DecisionStatus.BLOCK,
            reason="Manager command has expired.",
            is_absolute_block=False,
            matched_rule="EXPIRED_COMMAND",
        )

    if command.remaining_quota <= 0:
        return PolicyEvaluationResult(
            decision=DecisionStatus.BLOCK,
            reason="Manager command operation quota is exhausted.",
            is_absolute_block=False,
            matched_rule="QUOTA_EXHAUSTED",
        )

    allowed_actions = {str(item).upper() for item in (command.allowed_actions or [])}
    if action not in allowed_actions:
        return PolicyEvaluationResult(
            decision=DecisionStatus.BLOCK,
            reason=f"Action '{action}' is not permitted by the manager command.",
            is_absolute_block=False,
            matched_rule="UNAPPROVED_ACTION",
        )

    allowed_tables = set(command.allowed_tables or [])
    if table not in allowed_tables:
        return PolicyEvaluationResult(
            decision=DecisionStatus.BLOCK,
            reason=f"Table '{table}' is not permitted by the manager command.",
            is_absolute_block=False,
            matched_rule="UNAPPROVED_TABLE",
        )

    table_allowed_columns = set((command.allowed_columns or {}).get(table, []))
    if not table_allowed_columns or not requested_columns.issubset(table_allowed_columns):
        return PolicyEvaluationResult(
            decision=DecisionStatus.BLOCK,
            reason="One or more requested columns are outside command scope.",
            is_absolute_block=False,
            matched_rule="UNAPPROVED_COLUMNS",
        )

    if limit > command.max_rows:
        return PolicyEvaluationResult(
            decision=DecisionStatus.BLOCK,
            reason="Requested row limit exceeds manager command max_rows.",
            is_absolute_block=False,
            matched_rule="ROW_LIMIT_EXCEEDED",
        )

    # Deterministic decision for valid in-scope operations.
    if action == OperationAction.SELECT.value:
        if limit > SAFE_SELECT_ROW_THRESHOLD:
            return PolicyEvaluationResult(
                decision=DecisionStatus.PENDING,
                reason="Large SELECT read exceeds safe threshold and requires approval.",
                is_absolute_block=False,
                matched_rule="LARGE_READ_PENDING",
            )
        return PolicyEvaluationResult(
            decision=DecisionStatus.ALLOW,
            reason="SELECT operation is within approved command scope and row limits.",
            is_absolute_block=False,
            matched_rule="SELECT_IN_SCOPE_ALLOW",
        )

    if action == OperationAction.UPDATE.value:
        return PolicyEvaluationResult(
            decision=DecisionStatus.PENDING,
            reason="In-scope UPDATE operation requires administrator approval.",
            is_absolute_block=False,
            matched_rule="UPDATE_PENDING",
        )

    if action == OperationAction.DELETE.value:
        return PolicyEvaluationResult(
            decision=DecisionStatus.PENDING,
            reason="In-scope filtered DELETE operation requires administrator approval.",
            is_absolute_block=False,
            matched_rule="FILTERED_DELETE_PENDING",
        )

    if action == OperationAction.INSERT.value:
        return PolicyEvaluationResult(
            decision=DecisionStatus.PENDING,
            reason="In-scope INSERT operation requires administrator approval.",
            is_absolute_block=False,
            matched_rule="INSERT_PENDING",
        )

    return PolicyEvaluationResult(
        decision=DecisionStatus.BLOCK,
        reason="Operation did not match an explicit allow rule.",
        is_absolute_block=True,
        matched_rule="DEFAULT_BLOCK",
    )
