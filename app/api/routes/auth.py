"""
Authentication endpoints for AI Guardian administrators and managers.
"""

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import get_db, raise_http_exception
from app.core.exceptions import ApplicationException
from app.schemas.auth import LoginRequest, TokenResponse
from app.services.auth_service import authenticate_admin


router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    db: Annotated[Session, Depends(get_db)],
) -> TokenResponse:
    """Authenticate an administrator/manager and return a JWT access token."""
    try:
        _, token_response = authenticate_admin(
            db,
            email=payload.email,
            password=payload.password,
        )
        return token_response
    except ApplicationException as exc:
        raise_http_exception(exc)
