"""
Internal secure gateway client for AI Guardian.

Communicates exclusively with the configured internal secure gateway using
HMAC-signed structured operation requests and server-to-server credentials.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

import httpx

from app.core.config import settings
from app.core.exceptions import GatewayError
from app.security.signatures import compute_operation_hash, sign_gateway_request


DEFAULT_GATEWAY_TIMEOUT_SECONDS = 10.0
DEFAULT_GATEWAY_REQUEST_TTL_SECONDS = 60
GATEWAY_SERVICE_KEY_HEADER = "X-Gateway-Service-Key"


@dataclass(frozen=True, slots=True)
class GatewayExecutionResult:
    """Structured result returned by the internal secure gateway."""

    status: str
    rows: list[dict[str, Any]]
    affected_count: int
    error: str | None = None
    outcome_known: bool = True


def _validate_gateway_url(base_url: str) -> str:
    """Ensure the configured internal gateway URL is a valid HTTP/HTTPS URL."""
    cleaned = base_url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise GatewayError("Internal secure gateway URL is invalid.")
    return cleaned


def _get_gateway_service_key() -> str:
    """Return the configured backend-to-gateway service key without fallback."""
    key = settings.gateway_service_key.get_secret_value()
    if not key or not key.strip():
        raise GatewayError("Gateway service key is not configured.")
    return key


class GatewayClient:
    """HTTP client for signed communication with the internal secure gateway."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        timeout_seconds: float = DEFAULT_GATEWAY_TIMEOUT_SECONDS,
        http_client: httpx.Client | None = None,
    ) -> None:
        self._base_url = _validate_gateway_url(
            base_url or settings.internal_gateway_url
        )
        self._timeout_seconds = timeout_seconds
        self._external_client = http_client

    def execute_operation(
        self,
        *,
        request_id: str,
        operation: Mapping[str, Any],
        op_hash: str | None = None,
        ttl_seconds: int = DEFAULT_GATEWAY_REQUEST_TTL_SECONDS,
    ) -> GatewayExecutionResult:
        """
        Sign and dispatch a structured operation to ``POST /gateway/execute``.

        Never sends raw SQL or exposes gateway credentials. Does not retry
        automatically to prevent duplicate non-idempotent execution.
        """
        service_key = _get_gateway_service_key()
        computed_hash = compute_operation_hash(operation)
        if op_hash is not None and op_hash.lower() != computed_hash:
            raise GatewayError(
                "Operation hash mismatch prior to gateway dispatch."
            )

        expires_at = datetime.now(timezone.utc) + timedelta(
            seconds=max(1, ttl_seconds)
        )
        expires_at_iso = expires_at.isoformat()
        signature = sign_gateway_request(
            request_id=request_id,
            op_hash=computed_hash,
            expires_at=expires_at_iso,
        )

        payload = {
            "request_id": request_id,
            "op_hash": computed_hash,
            "operation": dict(operation),
            "expires_at": expires_at_iso,
            "signature": signature,
        }
        headers = {
            GATEWAY_SERVICE_KEY_HEADER: service_key,
            "Content-Type": "application/json",
        }
        url = f"{self._base_url}/gateway/execute"

        try:
            if self._external_client is not None:
                response = self._external_client.post(
                    url,
                    json=payload,
                    headers=headers,
                    timeout=self._timeout_seconds,
                )
            else:
                with httpx.Client(timeout=self._timeout_seconds) as client:
                    response = client.post(url, json=payload, headers=headers)
        except httpx.TimeoutException as exc:
            raise GatewayError(
                "Internal secure gateway request timed out."
            ) from exc
        except httpx.HTTPError as exc:
            raise GatewayError(
                "Unable to communicate with the internal secure gateway."
            ) from exc

        try:
            data = response.json()
        except ValueError as exc:
            raise GatewayError(
                "Internal secure gateway returned an invalid response."
            ) from exc

        if not isinstance(data, dict):
            raise GatewayError(
                "Internal secure gateway returned a malformed payload."
            )

        if response.status_code >= 400:
            err_msg = data.get("error") or data.get("detail") or (
                f"Gateway rejected operation with status {response.status_code}."
            )
            raise GatewayError(str(err_msg))

        status = str(data.get("status", "")).upper()
        if status != "SUCCESS":
            err_msg = data.get("error") or "Gateway execution did not succeed."
            raise GatewayError(str(err_msg))

        rows = data.get("rows")
        affected_count = data.get("affected_count", 0)
        return GatewayExecutionResult(
            status=status,
            rows=rows if isinstance(rows, list) else [],
            affected_count=int(affected_count)
            if isinstance(affected_count, int)
            else 0,
            error=data.get("error"),
            outcome_known=True,
        )
