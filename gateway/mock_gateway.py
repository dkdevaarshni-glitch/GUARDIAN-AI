"""
Local mock of the AI Guardian Internal Secure Gateway for integration testing.

This module is strictly a test/demonstration mock and never connects to a real
business database. It independently authenticates the backend service key,
verifies canonical operation hashes and HMAC-SHA256 signatures, rejects expired
or replayed requests, and enforces independent operation allowlists.
"""

from collections.abc import Mapping
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import hmac
import json
import math
import os
import re
import threading
from typing import Any, Literal

from dotenv import load_dotenv
from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field


load_dotenv()

GATEWAY_SIGNING_CONTEXT = "ai-guardian.gateway.execute.v1"
GATEWAY_MAX_ROW_LIMIT = 10000
_SHA256_HEX_LENGTH = 64
_VALID_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_FORBIDDEN_RAW_SQL_KEYS = frozenset(
    {
        "sql",
        "raw_sql",
        "query",
        "statement",
        "sql_query",
        "command_text",
    }
)

ALLOWED_ACTIONS = frozenset({"SELECT", "INSERT", "UPDATE", "DELETE"})
ALLOWED_FILTER_OPERATORS = frozenset(
    {"eq", "ne", "gt", "gte", "lt", "lte", "in", "nin", "contains"}
)

# Independent gateway table and column allowlists.
GATEWAY_ALLOWED_TABLES: dict[str, frozenset[str]] = {
    "orders": frozenset({"id", "customer_id", "status", "total", "created_at"}),
    "customers": frozenset({"id", "name", "email", "tier"}),
    "products": frozenset({"id", "sku", "name", "price", "stock"}),
}

_INITIAL_MOCK_DATASET: dict[str, list[dict[str, Any]]] = {
    "orders": [
        {
            "id": 1,
            "customer_id": 101,
            "status": "OPEN",
            "total": 150.00,
            "created_at": "2026-01-10T10:00:00+00:00",
        },
        {
            "id": 2,
            "customer_id": 102,
            "status": "SHIPPED",
            "total": 299.50,
            "created_at": "2026-01-11T12:30:00+00:00",
        },
        {
            "id": 3,
            "customer_id": 101,
            "status": "DELIVERED",
            "total": 75.25,
            "created_at": "2026-01-12T15:45:00+00:00",
        },
    ],
    "customers": [
        {"id": 101, "name": "Acme Corp", "email": "ops@acme.example", "tier": "GOLD"},
        {"id": 102, "name": "Northwind", "email": "it@northwind.example", "tier": "SILVER"},
    ],
    "products": [
        {"id": 10, "sku": "SKU-001", "name": "Widget A", "price": 50.00, "stock": 40},
        {"id": 11, "sku": "SKU-002", "name": "Widget B", "price": 75.00, "stock": 15},
    ],
}


class GatewayFilter(BaseModel):
    """Structured filter accepted by the mock gateway."""

    model_config = ConfigDict(extra="forbid")

    column: str = Field(min_length=1, max_length=100)
    operator: str = Field(min_length=1, max_length=20)
    value: Any


class GatewayOperation(BaseModel):
    """Structured database operation accepted by the mock gateway."""

    model_config = ConfigDict(extra="forbid")

    action: str = Field(min_length=1, max_length=20)
    table: str = Field(min_length=1, max_length=100)
    columns: list[str] = Field(default_factory=list)
    filters: list[GatewayFilter] = Field(default_factory=list, max_length=20)
    limit: int = Field(default=100, gt=0, le=GATEWAY_MAX_ROW_LIMIT)
    values: dict[str, Any] | None = None


class GatewayExecuteRequest(BaseModel):
    """Signed internal execution request from AI Guardian backend."""

    model_config = ConfigDict(extra="forbid")

    request_id: str = Field(min_length=1, max_length=100)
    op_hash: str = Field(min_length=64, max_length=64)
    operation: GatewayOperation
    expires_at: str = Field(min_length=1, max_length=100)
    signature: str = Field(min_length=64, max_length=64)


class GatewayExecuteResponse(BaseModel):
    """Standard internal gateway response contract."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["SUCCESS", "ERROR"]
    rows: list[dict[str, Any]] = Field(default_factory=list)
    affected_count: int = 0
    error: str | None = None


class _MockGatewayState:
    """Thread-safe in-memory replay cache and demonstration dataset."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seen_request_ids: set[str] = set()
        self._dataset: dict[str, list[dict[str, Any]]] = deepcopy(_INITIAL_MOCK_DATASET)

    def reset(self) -> None:
        """Restore initial demonstration rows and clear replay cache."""
        with self._lock:
            self._seen_request_ids.clear()
            self._dataset = deepcopy(_INITIAL_MOCK_DATASET)

    def mark_request_seen_or_reject(self, request_id: str) -> bool:
        """Atomically record request_id; return False if already seen."""
        with self._lock:
            if request_id in self._seen_request_ids:
                return False
            self._seen_request_ids.add(request_id)
            return True

    def execute_in_memory(self, op: GatewayOperation) -> tuple[list[dict[str, Any]], int]:
        """Execute a validated operation against the mock in-memory dataset."""
        action = op.action.strip().upper()
        table = op.table.strip()
        allowed_cols = GATEWAY_ALLOWED_TABLES[table]

        with self._lock:
            table_rows = self._dataset[table]

            if action == "SELECT":
                projected_cols = op.columns if op.columns else sorted(allowed_cols)
                matched = [
                    row for row in table_rows if _row_matches_filters(row, op.filters)
                ][: op.limit]
                rows = [
                    {col: row.get(col) for col in projected_cols if col in allowed_cols}
                    for row in matched
                ]
                return rows, len(rows)

            if action == "INSERT":
                new_row = {col: None for col in allowed_cols}
                if op.values:
                    new_row.update(op.values)
                if new_row.get("id") is None:
                    existing_ids = [
                        int(r["id"]) for r in table_rows if isinstance(r.get("id"), int)
                    ]
                    new_row["id"] = (max(existing_ids) + 1) if existing_ids else 1
                table_rows.append(new_row)
                return [], 1

            if action == "UPDATE":
                affected = 0
                for row in table_rows:
                    if _row_matches_filters(row, op.filters):
                        if op.values:
                            row.update(op.values)
                        affected += 1
                return [], affected

            if action == "DELETE":
                kept: list[dict[str, Any]] = []
                deleted = 0
                for row in table_rows:
                    if _row_matches_filters(row, op.filters):
                        deleted += 1
                    else:
                        kept.append(row)
                self._dataset[table] = kept
                return [], deleted

        return [], 0


_state = _MockGatewayState()


def reset_mock_gateway_state() -> None:
    """Reset the mock gateway dataset and replay protection store."""
    _state.reset()


def _error_response(status_code: int, message: str) -> JSONResponse:
    """Return a structured error response without secrets or stack traces."""
    body = GatewayExecuteResponse(
        status="ERROR",
        rows=[],
        affected_count=0,
        error=message,
    )
    return JSONResponse(status_code=status_code, content=body.model_dump())


def _is_valid_sha256_hex(value: str) -> bool:
    if not isinstance(value, str) or len(value) != _SHA256_HEX_LENGTH:
        return False
    try:
        int(value, 16)
    except ValueError:
        return False
    return True


def _normalize_operation_value(value: Any) -> Any:
    """Canonicalize values identically to backend app.security.signatures."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError("Operation cannot contain NaN or Infinity.")
        return value
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for key in sorted(value.keys(), key=lambda item: str(item)):
            if not isinstance(key, str) or not key.strip():
                raise ValueError("Operation keys must be non-empty strings.")
            if key.strip().lower() in _FORBIDDEN_RAW_SQL_KEYS:
                raise ValueError("Raw SQL fields are prohibited.")
            result[key] = _normalize_operation_value(value[key])
        return result
    if isinstance(value, (list, tuple)):
        return [_normalize_operation_value(item) for item in value]
    raise ValueError(f"Unsupported type in operation: {type(value).__name__}")


def compute_canonical_operation_hash(operation: Mapping[str, Any]) -> str:
    """Recompute the canonical SHA-256 operation hash independently."""
    normalized = _normalize_operation_value(operation)
    canonical = json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _parse_utc_datetime(raw_value: str) -> datetime:
    parsed = datetime.fromisoformat(raw_value.strip())
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("expires_at must include a timezone.")
    return parsed.astimezone(timezone.utc)


def _compute_expected_signature(
    *,
    hmac_secret: str,
    request_id: str,
    op_hash: str,
    expires_at: datetime,
) -> str:
    """Compute the expected HMAC-SHA256 signature bound to context, ID, hash, expiry."""
    payload = {
        "context": GATEWAY_SIGNING_CONTEXT,
        "expires_at": expires_at.isoformat(),
        "op_hash": op_hash.lower(),
        "request_id": request_id.strip(),
    }
    message = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hmac.new(hmac_secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def _row_matches_filters(row: Mapping[str, Any], filters: list[GatewayFilter]) -> bool:
    """Evaluate structured filter predicates safely in memory."""
    for flt in filters:
        col_val = row.get(flt.column)
        op = flt.operator
        target = flt.value
        if op == "eq" and col_val != target:
            return False
        if op == "ne" and col_val == target:
            return False
        if op == "gt" and not (col_val is not None and col_val > target):
            return False
        if op == "gte" and not (col_val is not None and col_val >= target):
            return False
        if op == "lt" and not (col_val is not None and col_val < target):
            return False
        if op == "lte" and not (col_val is not None and col_val <= target):
            return False
        if op == "in" and (not isinstance(target, list) or col_val not in target):
            return False
        if op == "nin" and (not isinstance(target, list) or col_val in target):
            return False
        if op == "contains" and (
            not isinstance(col_val, str)
            or not isinstance(target, str)
            or target not in col_val
        ):
            return False
    return True


def _validate_operation_allowlist(op: GatewayOperation) -> str | None:
    """Independently enforce action, table, column, filter, and limit allowlists."""
    action = op.action.strip().upper()
    if action not in ALLOWED_ACTIONS:
        return f"Action '{action}' is not allowed by gateway policy."

    table = op.table.strip()
    if not _VALID_IDENTIFIER_RE.match(table) or table not in GATEWAY_ALLOWED_TABLES:
        return f"Table '{table}' is not allowed by gateway policy."

    if op.limit <= 0 or op.limit > GATEWAY_MAX_ROW_LIMIT:
        return "Requested row limit exceeds gateway maximum."

    allowed_cols = GATEWAY_ALLOWED_TABLES[table]
    for col in op.columns:
        if not _VALID_IDENTIFIER_RE.match(col) or col not in allowed_cols:
            return f"Column '{col}' is not allowed for table '{table}'."

    if op.values is not None:
        if not op.values:
            return "Operation values cannot be empty."
        for col in op.values:
            if not _VALID_IDENTIFIER_RE.match(col) or col not in allowed_cols:
                return f"Value column '{col}' is not allowed for table '{table}'."

    for flt in op.filters:
        if not _VALID_IDENTIFIER_RE.match(flt.column) or flt.column not in allowed_cols:
            return f"Filter column '{flt.column}' is not allowed for table '{table}'."
        if flt.operator not in ALLOWED_FILTER_OPERATORS:
            return f"Filter operator '{flt.operator}' is not allowed."

    if action in {"UPDATE", "DELETE"} and not op.filters:
        return f"{action} operations require restrictive filters."

    if action in {"INSERT", "UPDATE"} and not op.values:
        return f"{action} operations require values."

    if action in {"SELECT", "DELETE"} and op.values is not None:
        return f"{action} operations cannot include values."

    if action == "INSERT" and op.filters:
        return "INSERT operations cannot include filters."

    return None


app = FastAPI(
    title="AI Guardian Mock Secure Gateway",
    description="Isolated local mock gateway for signed integration testing.",
    version="1.0.0",
)


@app.post("/gateway/execute", response_model=GatewayExecuteResponse)
def execute_gateway_operation(
    payload: GatewayExecuteRequest,
    x_gateway_service_key: str | None = Header(default=None, alias="X-Gateway-Service-Key"),
) -> JSONResponse:
    """
    Independently verify service key, expiry, canonical operation hash,
    HMAC signature, replay uniqueness, and allowlists before mock execution.
    """
    expected_service_key = os.getenv("GATEWAY_SERVICE_KEY", "")
    hmac_secret = os.getenv("HMAC_SIGNING_SECRET", "")
    if not expected_service_key.strip() or not hmac_secret.strip():
        return _error_response(503, "Gateway security configuration is incomplete.")

    # 1. Authenticate backend-to-gateway service key in constant time.
    if not x_gateway_service_key or not hmac.compare_digest(
        x_gateway_service_key, expected_service_key
    ):
        return _error_response(401, "Invalid or missing gateway service key.")

    # 2. Validate hex formats and expiry timestamp.
    if not _is_valid_sha256_hex(payload.op_hash) or not _is_valid_sha256_hex(
        payload.signature
    ):
        return _error_response(422, "Malformed operation hash or signature format.")

    try:
        expiry_dt = _parse_utc_datetime(payload.expires_at)
    except ValueError:
        return _error_response(422, "Invalid expires_at timestamp.")

    if expiry_dt <= datetime.now(timezone.utc):
        return _error_response(401, "Gateway request has expired.")

    # 3. Independently recompute canonical operation hash over transmitted fields.
    operation_dict = payload.operation.model_dump(exclude_unset=True)
    try:
        recomputed_hash = compute_canonical_operation_hash(operation_dict)
    except ValueError as exc:
        return _error_response(422, str(exc))

    if not hmac.compare_digest(recomputed_hash, payload.op_hash.lower()):
        return _error_response(401, "Operation hash mismatch.")

    # 4. Verify HMAC signature using constant-time comparison.
    expected_signature = _compute_expected_signature(
        hmac_secret=hmac_secret,
        request_id=payload.request_id,
        op_hash=recomputed_hash,
        expires_at=expiry_dt,
    )
    if not hmac.compare_digest(expected_signature, payload.signature.lower()):
        return _error_response(401, "Invalid HMAC signature.")

    # 5. Independently enforce action, table, column, filter, and limit allowlists.
    allowlist_error = _validate_operation_allowlist(payload.operation)
    if allowlist_error is not None:
        return _error_response(403, allowlist_error)

    # 6. Reject replayed request IDs.
    if not _state.mark_request_seen_or_reject(payload.request_id.strip()):
        return _error_response(409, "Replayed gateway request ID.")

    # 7. Execute against isolated in-memory demonstration dataset.
    rows, affected_count = _state.execute_in_memory(payload.operation)
    return JSONResponse(
        status_code=200,
        content=GatewayExecuteResponse(
            status="SUCCESS",
            rows=rows,
            affected_count=affected_count,
            error=None,
        ).model_dump(),
    )
