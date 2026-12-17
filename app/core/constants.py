
"""
Shared constants for AI Guardian.

Contains security decisions, operation names,
and fixed application security limits.
"""

from enum import Enum


# ==========================================
# SECURITY DECISION STATUSES
# ==========================================

class DecisionStatus(str, Enum):
    """Possible outcomes of deterministic policy evaluation."""

    ALLOW = "ALLOW"
    PENDING = "PENDING"
    BLOCK = "BLOCK"


# ==========================================
# OPERATION ACTIONS
# ==========================================

class OperationAction(str, Enum):
    """Supported business operation categories."""

    SELECT = "SELECT"
    INSERT = "INSERT"
    UPDATE = "UPDATE"
    DELETE = "DELETE"


# ==========================================
# APPROVAL CONFIGURATION
# ==========================================

# Approval requests expire after 5 minutes.
APPROVAL_EXPIRY_SECONDS = 300


# ==========================================
# MANAGER COMMAND CONFIGURATION
# ==========================================

# Manager commands expire after 1 minute.
MANAGER_COMMAND_EXPIRY_SECONDS = 60


# ==========================================
# RATE LIMITING CONFIGURATION
# ==========================================

# Suspension duration after a rate-limit violation.
RATE_LIMIT_SUSPENSION_SECONDS = 300


# ==========================================
# SECURITY DEFAULTS
# ==========================================

# Default decision when a request cannot be safely evaluated.
DEFAULT_SECURITY_DECISION = DecisionStatus.BLOCK

# The Guardian LLM cannot independently authorize operations.
LLM_AUTHORITY = "ADVISORY_ONLY"

# Absolute forbidden operations cannot be administrator-approved.
ABSOLUTE_FORBIDDEN_APPROVAL_ALLOWED = False
