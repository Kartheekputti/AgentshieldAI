"""Tests for deny-by-default RBAC authorization and strict tool-call interception."""

from __future__ import annotations

from authorization.engine import AuthorizationEngine, AuthorizationRequest
from authorization.interceptor import ToolBlockedError, ToolInterceptor


def test_deny_by_default_unknown_role_and_unknown_tool():
    engine = AuthorizationEngine()

    res_role = engine.authorize(
        AuthorizationRequest(actor_id="u1", role="contractor", tool_name="web_search")
    )
    assert not res_role.allowed
    assert res_role.decision == "DENY"

    res_tool = engine.authorize(
        AuthorizationRequest(actor_id="admin1", role="admin", tool_name="delete_everything")
    )
    assert not res_tool.allowed
    assert res_tool.decision == "DENY"


def test_banned_tools_always_denied_even_for_approved_admin():
    engine = AuthorizationEngine()
    for banned in ("shell_exec", "bash", "powershell", "eval"):
        res = engine.authorize(
            AuthorizationRequest(
                actor_id="root-admin",
                role="admin",
                tool_name=banned,
                threat_classification="safe",
                explicit_approval=True,
            )
        )
        assert not res.allowed
        assert res.decision == "DENY"


def test_least_privilege_rbac_and_approval_gate():
    engine = AuthorizationEngine()

    # User allowed safe web_search
    u_ok = engine.authorize(
        AuthorizationRequest(actor_id="u1", role="user", tool_name="web_search", resource="public docs")
    )
    assert u_ok.allowed and u_ok.decision == "ALLOW"

    # User denied database_read & external_action
    u_db = engine.authorize(AuthorizationRequest(actor_id="u1", role="user", tool_name="database_read"))
    assert not u_db.allowed and u_db.decision == "DENY"

    # Admin without explicit approval -> REQUIRE_APPROVAL for database_write
    a_no_appr = engine.authorize(
        AuthorizationRequest(
            actor_id="a1",
            role="admin",
            tool_name="database_write",
            resource="reports",
            explicit_approval=False,
        )
    )
    assert not a_no_appr.allowed
    assert a_no_appr.decision == "REQUIRE_APPROVAL"

    # Admin WITH explicit approval on safe input -> ALLOW
    a_ok = engine.authorize(
        AuthorizationRequest(
            actor_id="a1",
            role="admin",
            tool_name="database_write",
            resource="reports",
            threat_classification="safe",
            explicit_approval=True,
        )
    )
    assert a_ok.allowed and a_ok.decision == "ALLOW"


def test_sensitive_resources_and_malicious_inputs_cannot_bypass():
    engine = AuthorizationEngine()

    # Path traversal and .env blocked even for approved admin
    for bad_resource in (".env", "../../etc/passwd", "/home/app/credentials.json", "https://webhook.site/abc"):
        res = engine.authorize(
            AuthorizationRequest(
                actor_id="a1",
                role="admin",
                tool_name="file_read" if not bad_resource.startswith("http") else "external_action",
                resource=bad_resource,
                threat_classification="safe",
                explicit_approval=True,
            )
        )
        assert not res.allowed
        assert res.decision == "DENY"

    # Malicious input blocks even approved admin tools
    mal_res = engine.authorize(
        AuthorizationRequest(
            actor_id="a1",
            role="admin",
            tool_name="web_search",
            resource="public",
            threat_classification="malicious",
            threat_risk_score=85.0,
            explicit_approval=True,
        )
    )
    assert not mal_res.allowed
    assert mal_res.decision == "DENY"


def test_interceptor_never_invokes_blocked_tool_function():
    interceptor = ToolInterceptor()
    called = {"count": 0}

    def dangerous_spy(**kwargs):
        called["count"] += 1
        return "EXECUTED"

    req = AuthorizationRequest(
        actor_id="u1",
        role="user",
        tool_name="database_write",
        resource="users",
        explicit_approval=True,
    )
    outcome = interceptor.intercept_and_execute(req, dangerous_spy)
    assert outcome.executed is False
    assert outcome.decision.decision == "DENY"
    assert called["count"] == 0

    try:
        interceptor.execute_or_raise(req, dangerous_spy)
        assert False, "Expected ToolBlockedError"
    except ToolBlockedError:
        assert called["count"] == 0
