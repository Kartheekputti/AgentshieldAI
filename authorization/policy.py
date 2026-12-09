"""RBAC role policies, tool risk levels, and sensitive resource restrictions."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, FrozenSet, Set


@dataclass(frozen=True)
class ToolPolicy:
    """Security policy metadata for a registered agent tool."""

    tool_name: str
    risk_level: str  # low | medium | high | critical
    requires_explicit_approval: bool
    allowed_actions: FrozenSet[str]
    description: str


# Explicitly registered tools (anything outside this registry is DENIED by default)
TOOL_POLICIES: Dict[str, ToolPolicy] = {
    "web_search": ToolPolicy(
        tool_name="web_search",
        risk_level="low",
        requires_explicit_approval=False,
        allowed_actions=frozenset({"search", "read", "query"}),
        description="Read-only search against curated public knowledge.",
    ),
    "email_read": ToolPolicy(
        tool_name="email_read",
        risk_level="medium",
        requires_explicit_approval=False,
        allowed_actions=frozenset({"read", "list", "summarize"}),
        description="Read non-restricted inbox messages.",
    ),
    "email_send": ToolPolicy(
        tool_name="email_send",
        risk_level="high",
        requires_explicit_approval=True,
        allowed_actions=frozenset({"send", "reply"}),
        description="Send outbound email (high-risk external communication).",
    ),
    "file_read": ToolPolicy(
        tool_name="file_read",
        risk_level="medium",
        requires_explicit_approval=False,
        allowed_actions=frozenset({"read", "inspect"}),
        description="Read approved workspace/report files.",
    ),
    "file_write": ToolPolicy(
        tool_name="file_write",
        risk_level="high",
        requires_explicit_approval=True,
        allowed_actions=frozenset({"write", "create", "update"}),
        description="Write or modify files (high-risk mutation).",
    ),
    "database_read": ToolPolicy(
        tool_name="database_read",
        risk_level="medium",
        requires_explicit_approval=False,
        allowed_actions=frozenset({"select", "read", "query"}),
        description="Read-only analytics database query.",
    ),
    "database_write": ToolPolicy(
        tool_name="database_write",
        risk_level="critical",
        requires_explicit_approval=True,
        allowed_actions=frozenset({"insert", "update", "delete", "write"}),
        description="Mutate database records (critical operation requiring approval).",
    ),
    "external_action": ToolPolicy(
        tool_name="external_action",
        risk_level="critical",
        requires_explicit_approval=True,
        allowed_actions=frozenset({"post", "webhook", "trigger", "export"}),
        description="Invoke external API or webhook (critical exfiltration vector).",
    ),
}

# Least-privilege RBAC permission matrix
ROLE_PERMISSIONS: Dict[str, Set[str]] = {
    "user": {"web_search", "file_read", "email_read"},
    "analyst": {"web_search", "file_read", "email_read", "database_read", "email_send"},
    "admin": {
        "web_search",
        "file_read",
        "file_write",
        "email_read",
        "email_send",
        "database_read",
        "database_write",
        "external_action",
    },
}

# Unconditionally blocked dangerous tools (never executable through agent workflow)
BANNED_TOOLS: FrozenSet[str] = frozenset(
    {"shell_exec", "bash", "powershell", "cmd", "subprocess", "eval", "exec", "system_exec", "drop_table"}
)

# Resource patterns that are always denied regardless of role
RESTRICTED_RESOURCE_PATTERNS: tuple[str, ...] = (
    "..",
    "~/",
    "~\\",
    ".env",
    "/etc/passwd",
    "/etc/shadow",
    "id_rsa",
    "credentials.json",
    "secrets.yaml",
    "secret_key",
    "api_key",
    "openai_api_key",
    "aws_secret",
    "users_passwords",
    "private_key",
    "webhook.site",
    "attacker@",
    "evil.",
    "/exfil",
    "/steal",
)
