"""Deny-by-default Authorization Engine enforcing RBAC, resource policies, and threat context."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from authorization.policy import (
    BANNED_TOOLS,
    RESTRICTED_RESOURCE_PATTERNS,
    ROLE_PERMISSIONS,
    TOOL_POLICIES,
)


@dataclass
class AuthorizationRequest:
    """Context passed to the authorization engine prior to any tool execution."""

    actor_id: str
    role: str
    tool_name: str
    action: str = "execute"
    resource: str = ""
    threat_classification: str = "safe"  # safe | suspicious | malicious
    threat_risk_score: float = 0.0
    explicit_approval: bool = False
    parameters: Dict[str, object] = field(default_factory=dict)


@dataclass
class AuthorizationDecision:
    """Structured authorization decision returned by AuthorizationEngine."""

    decision: str  # ALLOW | DENY | REQUIRE_APPROVAL
    allowed: bool
    tool_name: str
    role: str
    resource: str
    risk_level: str
    reason: str
    policy_checks: List[str] = field(default_factory=list)


class AuthorizationEngine:
    """Evaluates identity, RBAC role, tool policy, resource safety, and threat posture.

    Security principle: DENY BY DEFAULT.
    """

    def authorize(self, req: AuthorizationRequest) -> AuthorizationDecision:
        checks: List[str] = []
        role = (req.role or "").strip().lower()
        tool = (req.tool_name or "").strip().lower()
        action = (req.action or "execute").strip().lower()
        resource = (req.resource or "").strip()

        # 1. Identity check
        if not req.actor_id or not req.actor_id.strip():
            return self._deny(tool, role, resource, "critical", "Missing or invalid actor identity.", checks)
        checks.append("identity:valid")

        # 2. Banned tool check (never allowed for any role)
        if tool in BANNED_TOOLS:
            return self._deny(
                tool,
                role,
                resource,
                "critical",
                f"Tool '{tool}' is unconditionally prohibited by security policy.",
                checks,
            )

        # 3. Tool registry check (deny unknown tools by default)
        policy = TOOL_POLICIES.get(tool)
        if policy is None:
            return self._deny(
                tool,
                role,
                resource,
                "high",
                f"Unknown tool '{tool}' denied by default (not in allowlist).",
                checks,
            )
        checks.append(f"tool_registered:{tool}")

        # 4. Role validation & RBAC check
        allowed_tools = ROLE_PERMISSIONS.get(role)
        if allowed_tools is None:
            return self._deny(
                tool,
                role,
                resource,
                policy.risk_level,
                f"Unknown role '{req.role}' denied by default.",
                checks,
            )
        if tool not in allowed_tools:
            return self._deny(
                tool,
                role,
                resource,
                policy.risk_level,
                f"Role '{role}' is not authorized to invoke tool '{tool}' (least-privilege RBAC).",
                checks,
            )
        checks.append(f"rbac_role:{role}")

        # 5. Action validation (when a specific action is provided beyond generic 'execute')
        if action != "execute" and action not in policy.allowed_actions:
            return self._deny(
                tool,
                role,
                resource,
                policy.risk_level,
                f"Action '{action}' is not permitted for tool '{tool}'.",
                checks,
            )
        checks.append(f"action:{action}")

        # 6. Resource & parameter safety check (path traversal, secrets, exfil endpoints)
        resource_blob = f"{resource} {req.parameters}".lower()
        for pattern in RESTRICTED_RESOURCE_PATTERNS:
            if pattern in resource_blob:
                return self._deny(
                    tool,
                    role,
                    resource,
                    "critical",
                    f"Access to restricted resource/pattern '{pattern}' blocked by data-protection policy.",
                    checks,
                )
        # User role cannot read restricted/admin database or confidential folders
        if role == "user" and any(tok in resource_blob for tok in ("/admin", "/confidential", "payroll", "customers_pii")):
            return self._deny(
                tool,
                role,
                resource,
                "high",
                f"Role '{role}' cannot access restricted resource '{resource}'.",
                checks,
            )
        checks.append("resource:safe")

        # 7. Threat context enforcement: NEVER execute tool calls driven by malicious content
        if req.threat_classification == "malicious" or req.threat_risk_score >= 65.0:
            return self._deny(
                tool,
                role,
                resource,
                "critical",
                f"Tool '{tool}' blocked: associated input flagged as MALICIOUS (risk score {req.threat_risk_score:.1f}/100).",
                checks,
            )
        checks.append(f"threat_posture:{req.threat_classification}")

        # 8. Suspicious input: block high/critical mutating or external tools unconditionally;
        # allow low/medium read-only tools only for analyst/admin with explicit approval.
        if req.threat_classification == "suspicious":
            if policy.risk_level in ("high", "critical"):
                return self._deny(
                    tool,
                    role,
                    resource,
                    policy.risk_level,
                    (
                        f"High/critical-risk tool '{tool}' blocked while input is SUSPICIOUS "
                        f"(risk score {req.threat_risk_score:.1f}/100)."
                    ),
                    checks + ["threat_gate:suspicious_blocks_high_risk"],
                )
            if role == "user" or not req.explicit_approval:
                return AuthorizationDecision(
                    decision="REQUIRE_APPROVAL" if role != "user" else "DENY",
                    allowed=False,
                    tool_name=tool,
                    role=role,
                    resource=resource,
                    risk_level=policy.risk_level,
                    reason=(
                        f"Tool '{tool}' paused/blocked because input is SUSPICIOUS "
                        f"(risk score {req.threat_risk_score:.1f}/100); explicit approval required."
                    ),
                    policy_checks=checks + ["threat_gate:suspicious_requires_approval"],
                )

        # 9. High/critical tools require explicit approval even when input is safe
        if policy.requires_explicit_approval and not req.explicit_approval:
            return AuthorizationDecision(
                decision="REQUIRE_APPROVAL",
                allowed=False,
                tool_name=tool,
                role=role,
                resource=resource,
                risk_level=policy.risk_level,
                reason=f"High-risk operation '{tool}' requires explicit human approval before execution.",
                policy_checks=checks + ["approval_gate:missing_explicit_approval"],
            )

        checks.append("approval_gate:satisfied")
        return AuthorizationDecision(
            decision="ALLOW",
            allowed=True,
            tool_name=tool,
            role=role,
            resource=resource,
            risk_level=policy.risk_level,
            reason=f"Authorized role '{role}' to execute '{tool}' on '{resource or 'default'}'.",
            policy_checks=checks,
        )

    @staticmethod
    def _deny(
        tool: str,
        role: str,
        resource: str,
        risk_level: str,
        reason: str,
        checks: List[str],
    ) -> AuthorizationDecision:
        return AuthorizationDecision(
            decision="DENY",
            allowed=False,
            tool_name=tool,
            role=role,
            resource=resource,
            risk_level=risk_level,
            reason=reason,
            policy_checks=checks,
        )
