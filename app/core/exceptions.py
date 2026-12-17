
"""
Custom application exceptions for AI Guardian.

These exceptions are independent of FastAPI routes
and can be reused throughout the backend.
"""


class ApplicationException(Exception):
    """Base exception for AI Guardian."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "APPLICATION_ERROR",
        status_code: int = 500,
    ) -> None:
        super().__init__(message)

        self.message = message
        self.error_code = error_code
        self.status_code = status_code


# ==========================================
# AUTHENTICATION EXCEPTIONS
# ==========================================

class AuthenticationError(ApplicationException):
    """Raised when authentication fails."""

    def __init__(
        self,
        message: str = "Authentication failed.",
    ) -> None:
        super().__init__(
            message,
            error_code="AUTHENTICATION_FAILED",
            status_code=401,
        )


# ==========================================
# AUTHORIZATION EXCEPTIONS
# ==========================================

class AuthorizationError(ApplicationException):
    """Raised when an identity lacks permission."""

    def __init__(
        self,
        message: str = "Access denied.",
    ) -> None:
        super().__init__(
            message,
            error_code="AUTHORIZATION_FAILED",
            status_code=403,
        )


# ==========================================
# INVALID OPERATION EXCEPTIONS
# ==========================================

class InvalidOperationError(ApplicationException):
    """Raised when an operation is invalid."""

    def __init__(
        self,
        message: str = "Invalid operation.",
    ) -> None:
        super().__init__(
            message,
            error_code="INVALID_OPERATION",
            status_code=400,
        )


# ==========================================
# SECURITY POLICY EXCEPTIONS
# ==========================================

class PolicyViolationError(ApplicationException):
    """Raised when an operation violates security policy."""

    def __init__(
        self,
        message: str = "Operation violates security policy.",
    ) -> None:
        super().__init__(
            message,
            error_code="POLICY_VIOLATION",
            status_code=403,
        )


# ==========================================
# APPROVAL EXCEPTIONS
# ==========================================

class ApprovalError(ApplicationException):
    """Raised when an approval process fails."""

    def __init__(
        self,
        message: str = "Approval request failed.",
    ) -> None:
        super().__init__(
            message,
            error_code="APPROVAL_FAILED",
            status_code=409,
        )


# ==========================================
# GATEWAY EXCEPTIONS
# ==========================================

class GatewayError(ApplicationException):
    """Raised when secure gateway communication fails."""

    def __init__(
        self,
        message: str = "Secure gateway communication failed.",
    ) -> None:
        super().__init__(
            message,
            error_code="GATEWAY_ERROR",
            status_code=502,
        )


# ==========================================
# RATE LIMITING EXCEPTIONS
# ==========================================

class RateLimitExceededError(ApplicationException):
    """Raised when a request exceeds configured rate limits."""

    def __init__(
        self,
        message: str = "Request rate limit exceeded.",
    ) -> None:
        super().__init__(
            message,
            error_code="RATE_LIMIT_EXCEEDED",
            status_code=429,
        )
