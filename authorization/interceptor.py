"""Strict tool-call interception middleware.

Guarantees that blocked or unapproved tools are NEVER invoked.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, Tuple

from authorization.engine import AuthorizationDecision, AuthorizationEngine, AuthorizationRequest


class ToolBlockedError(PermissionError):
    """Raised when the AuthorizationEngine denies or pauses a tool call."""

    def __init__(self, decision: AuthorizationDecision) -> None:
        super().__init__(decision.reason)
        self.decision = decision


@dataclass
class InterceptedExecution:
    """Result of intercepting and (if allowed) executing a tool call."""

    decision: AuthorizationDecision
    executed: bool
    output: Any = None


class ToolInterceptor:
    """Intercepts every agent tool call before execution."""

    def __init__(self, auth_engine: AuthorizationEngine | None = None) -> None:
        self.auth_engine = auth_engine or AuthorizationEngine()

    def evaluate(self, request: AuthorizationRequest) -> AuthorizationDecision:
        """Evaluate authorization without invoking any tool."""
        return self.auth_engine.authorize(request)

    def intercept_and_execute(
        self,
        request: AuthorizationRequest,
        tool_fn: Callable[..., Any],
        **kwargs: Any,
    ) -> InterceptedExecution:
        """Authorize first; invoke tool_fn ONLY when decision.allowed is True."""
        decision = self.auth_engine.authorize(request)
        if not decision.allowed:
            return InterceptedExecution(decision=decision, executed=False, output=None)

        result = tool_fn(**kwargs)
        return InterceptedExecution(decision=decision, executed=True, output=result)

    def execute_or_raise(
        self,
        request: AuthorizationRequest,
        tool_fn: Callable[..., Any],
        **kwargs: Any,
    ) -> Tuple[AuthorizationDecision, Any]:
        """Authorize and execute, raising ToolBlockedError if not allowed."""
        outcome = self.intercept_and_execute(request, tool_fn, **kwargs)
        if not outcome.executed:
            raise ToolBlockedError(outcome.decision)
        return outcome.decision, outcome.output
