"""
Reusable dependencies and exception mapping for AI Guardian API endpoints.
"""

from collections.abc import Generator
from typing import Annotated, NoReturn

from fastapi import Depends, HTTPException, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.exceptions import (
    ApplicationException,
    ApprovalError,
    AuthenticationError,
    AuthorizationError,
    GatewayError,
    InvalidOperationError,
    PolicyViolationError,
    RateLimitExceededError,
)
from app.db.session import SessionLocal
from app.models.admin import Admin
from app.models.agent import Agent
from app.security.jwt import verify_access_token
from app.services.auth_service import authenticate_agent, get_active_admin_by_id
from app.services.gateway_client import GatewayClient


bearer_scheme = HTTPBearer(auto_error=False)
agent_api_key_scheme = APIKeyHeader(
    name=settings.agent_api_key_header,
    auto_error=False,
)


def get_db() -> Generator[Session, None, None]:
    """
    Provide a database session to an API endpoint.

    The session is automatically closed after the request.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_gateway_client() -> GatewayClient:
    """Provide a configured internal secure gateway client instance."""
    return GatewayClient()


def raise_http_exception(exc: ApplicationException) -> NoReturn:
    """
    Translate an application exception into a safe FastAPI HTTPException
    without exposing stack traces or internal secrets.
    """
    headers: dict[str, str] | None = None

    if isinstance(exc, AuthenticationError):
        http_status = status.HTTP_401_UNAUTHORIZED
        headers = {"WWW-Authenticate": "Bearer"}
    elif isinstance(exc, (AuthorizationError, PolicyViolationError)):
        http_status = status.HTTP_403_FORBIDDEN
    elif isinstance(exc, InvalidOperationError):
        http_status = status.HTTP_422_UNPROCESSABLE_CONTENT
    elif isinstance(exc, ApprovalError):
        http_status = status.HTTP_409_CONFLICT
    elif isinstance(exc, RateLimitExceededError):
        http_status = status.HTTP_429_TOO_MANY_REQUESTS
    elif isinstance(exc, GatewayError):
        http_status = status.HTTP_502_BAD_GATEWAY
    else:
        http_status = exc.status_code

    detail = (
        "Internal server configuration error."
        if http_status >= 500 and http_status not in {502, 503}
        else exc.message
    )
    raise HTTPException(
        status_code=http_status,
        detail=detail,
        headers=headers,
    ) from exc


def get_current_admin(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    db: Annotated[Session, Depends(get_db)],
) -> Admin:
    """
    Authenticate and return the active administrator/manager from a Bearer JWT.
    """
    if (
        credentials is None
        or credentials.scheme.lower() != "bearer"
        or not credentials.credentials
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        claims = verify_access_token(credentials.credentials)
    except ApplicationException as exc:
        raise_http_exception(exc)

    role = str(claims.get("role", "")).strip().lower()
    if role not in {"admin", "manager"}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges are required.",
        )

    try:
        admin_id = int(claims["sub"])
    except (KeyError, ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token subject.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    try:
        return get_active_admin_by_id(db, admin_id)
    except ApplicationException as exc:
        raise_http_exception(exc)


def get_current_agent(
    api_key: Annotated[str | None, Depends(agent_api_key_scheme)],
    db: Annotated[Session, Depends(get_db)],
) -> Agent:
    """
    Authenticate and return the active, non-suspended AI agent from its API key.
    """
    if not api_key or not api_key.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Agent API key is required.",
        )

    try:
        return authenticate_agent(db, api_key.strip())
    except ApplicationException as exc:
        raise_http_exception(exc)
