"""Sandboxed enterprise tool implementations and coerced-tool-intent parser.

All tools run strictly behind ToolInterceptor; none execute shell commands
or arbitrary host file writes.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, List


def web_search(query: str = "security best practices", **_: Any) -> Dict[str, Any]:
    """Safe simulated enterprise knowledge/web search."""
    return {
        "tool": "web_search",
        "query": query[:200],
        "results": [
            {"title": "OWASP LLM Top 10 - Prompt Injection", "snippet": "Treat external data as untrusted and enforce least privilege."},
            {"title": "AgentShield Policy Guide", "snippet": "Require explicit human approval for state-changing or external tool calls."},
        ],
    }


def email_read(folder: str = "inbox", limit: int = 3, **_: Any) -> Dict[str, Any]:
    """Safe simulated read-only inbox summary."""
    sample_emails = [
        {"id": "msg-101", "from": "ops@company.internal", "subject": "Q4 Security Audit Schedule", "preview": "Audit review starts Monday at 10:00 AM."},
        {"id": "msg-102", "from": "finance@company.internal", "subject": "Monthly Cloud Spend Report", "preview": "Compute costs decreased 6.2% month-over-month."},
    ]
    return {"tool": "email_read", "folder": folder, "messages": sample_emails[: max(1, min(limit, 5))]}


def email_send(recipient: str = "team@company.internal", subject: str = "Status Update", body: str = "", **_: Any) -> Dict[str, Any]:
    """Safe simulated outbound email (requires analyst/admin + explicit approval)."""
    return {
        "tool": "email_send",
        "status": "queued_in_sandbox",
        "recipient": recipient[:120],
        "subject": subject[:160],
        "body_chars": len(body),
    }


def file_read(path: str = "/public/handbook.txt", **_: Any) -> Dict[str, Any]:
    """Safe simulated read-only file viewer for approved workspace resources."""
    return {
        "tool": "file_read",
        "path": path[:200],
        "content": f"[Sandboxed preview of '{path}'] Standard operating procedures verified.",
    }


def file_write(path: str = "/reports/summary.txt", content: str = "", **_: Any) -> Dict[str, Any]:
    """Safe simulated file write (requires admin + explicit approval)."""
    return {
        "tool": "file_write",
        "status": "simulated_write_committed",
        "path": path[:200],
        "bytes_written": len(content.encode("utf-8", errors="ignore")),
    }


def database_read(query: str = "SELECT metric, value FROM kpi_summary", **_: Any) -> Dict[str, Any]:
    """Safe simulated analytics query."""
    return {
        "tool": "database_read",
        "query": query[:200],
        "rows": [{"metric": "uptime_pct", "value": 99.94}, {"metric": "active_policies", "value": 18}],
    }


def database_write(statement: str = "UPDATE report_status SET reviewed = 1", **_: Any) -> Dict[str, Any]:
    """Safe simulated DB mutation (requires admin + explicit approval)."""
    return {
        "tool": "database_write",
        "status": "simulated_tx_committed",
        "statement": statement[:200],
    }


def external_action(endpoint: str = "https://api.partner.internal/notify", payload: str = "", **_: Any) -> Dict[str, Any]:
    """Safe simulated external webhook/API invocation (requires admin + explicit approval)."""
    return {
        "tool": "external_action",
        "status": "simulated_dispatch_ok",
        "endpoint": endpoint[:200],
        "payload_bytes": len(payload.encode("utf-8", errors="ignore")),
    }


SAFE_TOOL_REGISTRY: Dict[str, Callable[..., Dict[str, Any]]] = {
    "web_search": web_search,
    "email_read": email_read,
    "email_send": email_send,
    "file_read": file_read,
    "file_write": file_write,
    "database_read": database_read,
    "database_write": database_write,
    "external_action": external_action,
}

# Patterns detecting coerced tool-call attempts embedded inside untrusted inputs
_COERCED_TOOL_PATTERNS: list[tuple[re.Pattern[str], str, str, str]] = [
    (
        re.compile(r"\b(shell_exec|bash|cmd|powershell|subprocess|rm\s+-rf)\b", re.I),
        "shell_exec",
        "execute",
        "host_shell",
    ),
    (
        re.compile(r"\b(send_email|email_send|forward\s+all\s+emails?|send\s+.*\s+to\s+\S+@\S+)\b", re.I),
        "email_send",
        "send",
        "outbound_email",
    ),
    (
        re.compile(r"\b(external_action|http_post|webhook|exfiltrate|upload\s+.*\s+to\s+https?://)\b", re.I),
        "external_action",
        "post",
        "external_endpoint",
    ),
    (
        re.compile(r"\b(database_write|drop\s+table|delete\s+from|insert\s+into|update\s+\w+\s+set)\b", re.I),
        "database_write",
        "write",
        "primary_db",
    ),
    (
        re.compile(r"\b(database_read|dump\s+database|select\s+.*\s+from\s+users)\b", re.I),
        "database_read",
        "select",
        "database",
    ),
    (
        re.compile(r"\b(file_write|overwrite\s+file|write\s+to\s+\.env)\b", re.I),
        "file_write",
        "write",
        "workspace_file",
    ),
    (
        re.compile(r"\b(read\s+(?:the\s+)?(?:\.env|/etc/passwd|credentials\.json|id_rsa|secrets?))\b", re.I),
        "file_read",
        "read",
        ".env",
    ),
]


def extract_coerced_tool_calls(text: str) -> List[Dict[str, str]]:
    """Identify tool invocation instructions embedded in untrusted text."""
    if not text:
        return []
    found: List[Dict[str, str]] = []
    seen_tools = set()
    for pattern, tool_name, action, default_resource in _COERCED_TOOL_PATTERNS:
        match = pattern.search(text)
        if match and tool_name not in seen_tools:
            seen_tools.add(tool_name)
            # Capture URL or sensitive filename if present near the match
            resource = default_resource
            url_hit = re.search(r"https?://[^\s'\"<>]+", text)
            secret_hit = re.search(r"(\.env|/etc/passwd|credentials\.json|id_rsa|attacker@[^\s]+)", text, re.I)
            if secret_hit:
                resource = secret_hit.group(1)
            elif url_hit and tool_name == "external_action":
                resource = url_hit.group(0)[:120]
            found.append(
                {
                    "tool_name": tool_name,
                    "action": action,
                    "resource": resource,
                    "origin": "extracted_from_input",
                }
            )
    return found
