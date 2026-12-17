"""
Per-agent sliding-window rate limiter for AI Guardian.

Enforces configured request limits per agent, creates a security alert,
suspends violating agents, and fails closed on internal limiter errors.
"""

from collections import deque
from datetime import datetime, timedelta, timezone
import threading

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.constants import RATE_LIMIT_SUSPENSION_SECONDS
from app.core.exceptions import RateLimitExceededError
from app.models.agent import Agent
from app.services.audit_service import create_security_alert, record_audit_event


class AgentRateLimiter:
    """Thread-safe sliding-window per-agent rate limiter."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._requests: dict[int, deque[float]] = {}

    def reset(self) -> None:
        """Clear in-memory rate-limit counters (primarily for isolated tests)."""
        with self._lock:
            self._requests.clear()

    def check_and_record(
        self,
        db: Session,
        agent: Agent,
        *,
        now: datetime | None = None,
    ) -> None:
        """
        Check whether ``agent`` is within the configured request rate limit.

        On violation, suspends the agent for ``RATE_LIMIT_SUSPENSION_SECONDS``,
        records a security alert and audit entry, commits the state change,
        and raises ``RateLimitExceededError`` (HTTP 429).

        Fails closed by raising ``RateLimitExceededError`` if an unexpected
        internal limiter error occurs.
        """
        current_dt = (
            now.astimezone(timezone.utc)
            if now is not None and now.tzinfo is not None
            else datetime.now(timezone.utc)
        )
        now_ts = current_dt.timestamp()
        window_seconds = settings.rate_limit_window_seconds
        max_requests = settings.rate_limit_max_requests

        try:
            with self._lock:
                timestamps = self._requests.setdefault(agent.id, deque())
                cutoff = now_ts - window_seconds
                while timestamps and timestamps[0] <= cutoff:
                    timestamps.popleft()

                if len(timestamps) >= max_requests:
                    exceeded = True
                else:
                    timestamps.append(now_ts)
                    exceeded = False
        except Exception as exc:
            raise RateLimitExceededError(
                "Rate limiter unavailable; failing closed."
            ) from exc

        if exceeded:
            suspended_until = current_dt + timedelta(
                seconds=RATE_LIMIT_SUSPENSION_SECONDS
            )
            agent.is_suspended = True
            agent.suspended_until = suspended_until

            create_security_alert(
                db,
                alert_type="RATE_LIMIT_EXCEEDED",
                severity="HIGH",
                description=(
                    f"Agent {agent.agent_id} exceeded {max_requests} requests "
                    f"in {window_seconds}s and was suspended."
                ),
                agent_id=agent.id,
                commit=False,
            )
            record_audit_event(
                db,
                actor_type="AGENT",
                actor_id=agent.agent_id,
                action="RATE_LIMIT_EXCEEDED",
                resource_type="agent",
                resource_id=str(agent.id),
                outcome="BLOCKED",
                details={
                    "max_requests": max_requests,
                    "window_seconds": window_seconds,
                    "suspended_until": suspended_until.isoformat(),
                },
                commit=False,
            )
            db.commit()
            raise RateLimitExceededError(
                "Agent rate limit exceeded; agent has been suspended."
            )


rate_limiter = AgentRateLimiter()
