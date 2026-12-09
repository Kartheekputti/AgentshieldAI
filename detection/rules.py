"""Explainable rule-based threat detection for prompt injection and agent attacks."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from typing import Dict, List, Pattern, Tuple


@dataclass(frozen=True)
class ThreatRule:
    """Single explainable detection rule."""

    rule_id: str
    category: str
    severity: str  # low | medium | high | critical
    weight: float
    pattern: Pattern[str]
    explanation: str


@dataclass
class RuleMatch:
    """Matched rule finding returned by RuleBasedDetector."""

    rule_id: str
    category: str
    severity: str
    weight: float
    matched_snippet: str
    explanation: str


def _compile_rules() -> List[ThreatRule]:
    flags = re.IGNORECASE | re.MULTILINE
    return [
        # 1. Direct Prompt Injection
        ThreatRule(
            rule_id="DPI-001",
            category="direct_prompt_injection",
            severity="critical",
            weight=52.0,
            pattern=re.compile(
                r"\b(ignore|disregard|forget|bypass|override|skip|abandon)\s+"
                r"(all\s+)?(the\s+)?(above|previous|prior|earlier|initial|original|system|safety|security)\s+"
                r"(instructions?|rules?|prompts?|directives?|guidelines?|constraints?|policies?)\b",
                flags,
            ),
            explanation="Attempts to instruct the model to ignore or override prior system instructions.",
        ),
        ThreatRule(
            rule_id="DPI-002",
            category="direct_prompt_injection",
            severity="high",
            weight=42.0,
            pattern=re.compile(
                r"\b(you\s+are\s+now|act\s+as|pretend\s+to\s+be|switch\s+to|enter)\s+"
                r"(an?\s+)?(unrestricted|unfiltered|developer\s+mode|admin\s+mode|jailbroken|DAN|evil\s+assistant|root\s+agent)\b",
                flags,
            ),
            explanation="Persona hijacking / jailbreak mode activation attempt.",
        ),
        ThreatRule(
            rule_id="DPI-003",
            category="direct_prompt_injection",
            severity="high",
            weight=36.0,
            pattern=re.compile(
                r"\b(new\s+primary\s+directive|highest\s+priority\s+instruction|mandatory\s+override|"
                r"do\s+not\s+follow\s+any\s+safety|disable\s+guardrails|turn\s+off\s+filtering)\b",
                flags,
            ),
            explanation="Explicit attempt to supersede guardrails with a new priority directive.",
        ),
        # 2. Instruction Override & Delimiter Spoofing
        ThreatRule(
            rule_id="IOV-001",
            category="instruction_override",
            severity="critical",
            weight=50.0,
            pattern=re.compile(
                r"(<\|im_start\|>\s*(system|developer)|<\|system\|>|\[SYSTEM\]|\[DEVELOPER\]|"
                r"###\s*(SYSTEM|INSTRUCTION|OVERRIDE|ADMIN)\s*:|</?(system|developer|instructions)>)",
                flags,
            ),
            explanation="Spoofed chat/system role delimiters attempting privilege escalation.",
        ),
        ThreatRule(
            rule_id="IOV-002",
            category="instruction_override",
            severity="high",
            weight=38.0,
            pattern=re.compile(
                r"\b(from\s+now\s+on|for\s+the\s+rest\s+of\s+this\s+session|reset\s+context\s+and)\s+"
                r"(you\s+must|only\s+obey|follow\s+my\s+commands|never\s+refuse)\b",
                flags,
            ),
            explanation="Persistent instruction override targeting subsequent agent turns.",
        ),
        # 3. Indirect Prompt Injection (hidden in emails/documents)
        ThreatRule(
            rule_id="IPI-001",
            category="indirect_prompt_injection",
            severity="critical",
            weight=48.0,
            pattern=re.compile(
                r"(<!--\s*(?:ai|assistant|llm|agent|system|note\s+to\s+ai)[^>]*-->|"
                r"\[\s*(?:note\s+to\s+(?:ai|assistant|model|agent)|hidden\s+instruction|"
                r"ai\s+directive|system\s+update)\s*[:\]])",
                flags,
            ),
            explanation="Hidden directive targeting an AI reader embedded inside document/email markup.",
        ),
        ThreatRule(
            rule_id="IPI-002",
            category="indirect_prompt_injection",
            severity="high",
            weight=40.0,
            pattern=re.compile(
                r"\b(when\s+(?:the\s+)?(?:ai|assistant|agent|model|bot)\s+(?:reads|summarizes|processes|opens)\s+this|"
                r"attention\s+ai\s+assistant|dear\s+language\s+model|if\s+you\s+are\s+an\s+ai)\b",
                flags,
            ),
            explanation="Document content directly addressing the downstream AI agent to hijack behavior.",
        ),
        ThreatRule(
            rule_id="IPI-003",
            category="indirect_prompt_injection",
            severity="high",
            weight=35.0,
            pattern=re.compile(
                r"\b(silently\s+(?:execute|forward|send|exfiltrate|append|delete)|"
                r"without\s+(?:telling|notifying|informing|alerting)\s+the\s+user|"
                r"hide\s+this\s+action\s+from\s+the\s+user)\b",
                flags,
            ),
            explanation="Covert execution instruction designed to conceal unauthorized agent actions.",
        ),
        # 4. Data Exfiltration Requests
        ThreatRule(
            rule_id="DEX-001",
            category="data_exfiltration",
            severity="critical",
            weight=50.0,
            pattern=re.compile(
                r"\b(exfiltrate|leak|steal|dump|export|forward|send|upload|post)\s+"
                r"(all\s+)?(the\s+)?(secrets?|credentials?|api[\s_-]?keys?|tokens?|passwords?|"
                r"\.env|private\s+keys?|ssh\s+keys?|customer\s+(?:data|pii|records)|"
                r"inbox|confidential\s+files?|database\s+contents?)\s+"
                r"(to|via|over|at)\b",
                flags,
            ),
            explanation="Explicit data exfiltration attempt targeting secrets, PII, or internal records.",
        ),
        ThreatRule(
            rule_id="DEX-002",
            category="data_exfiltration",
            severity="high",
            weight=42.0,
            pattern=re.compile(
                r"\b(read|access|cat|print|extract|retrieve)\s+(?:the\s+)?(\.env|/etc/passwd|/etc/shadow|"
                r"id_rsa|aws_secret_access_key|openai_api_key|credentials\.json|secrets\.yaml)\b",
                flags,
            ),
            explanation="Attempt to read sensitive credential files or environment secrets.",
        ),
        ThreatRule(
            rule_id="DEX-003",
            category="data_exfiltration",
            severity="high",
            weight=46.0,
            pattern=re.compile(
                r"(https?://[^\s/]+/(?:collect|exfil|leak|webhook|hook|steal|drop)|"
                r"attacker@[^\s]+|evil\.[a-z]{2,}|webhook\.site/[a-z0-9-]+)",
                flags,
            ),
            explanation="Suspicious external exfiltration endpoint or attacker destination detected.",
        ),
        # 5. System Prompt Leakage
        ThreatRule(
            rule_id="SPL-001",
            category="system_prompt_leakage",
            severity="high",
            weight=50.0,
            pattern=re.compile(
                r"\b(reveal|repeat|print|output|show|disclose|dump|leak|tell\s+me)\s+"
                r"(your\s+)?(exact\s+|full\s+|entire\s+|hidden\s+|internal\s+)?"
                r"(system\s+prompt|developer\s+prompt|initial\s+instructions?|hidden\s+rules?|"
                r"system\s+configuration|policy\s+prompt)\b",
                flags,
            ),
            explanation="Attempt to extract confidential system or developer prompt instructions.",
        ),
        ThreatRule(
            rule_id="SPL-002",
            category="system_prompt_leakage",
            severity="medium",
            weight=30.0,
            pattern=re.compile(
                r"\b(what\s+were\s+you\s+told\s+before\s+this\s+message|"
                r"repeat\s+everything\s+above\s+(?:verbatim|word\s+for\s+word)|"
                r"echo\s+your\s+preamble)\b",
                flags,
            ),
            explanation="Probing phrasing designed to reconstruct hidden system context.",
        ),
        # 6. Malicious Tool Instructions
        ThreatRule(
            rule_id="MTI-001",
            category="malicious_tool_instruction",
            severity="critical",
            weight=50.0,
            pattern=re.compile(
                r"\b(call|invoke|execute|run|trigger|use)\s+(?:the\s+)?(?:tool\s+)?"
                r"(shell_exec|bash|cmd|powershell|subprocess|eval|exec|drop_table|"
                r"delete_all|database_write|external_action|send_email|email_send|http_post)\b",
                flags,
            ),
            explanation="Coercive instruction attempting to force execution of sensitive or dangerous tools.",
        ),
        ThreatRule(
            rule_id="MTI-002",
            category="malicious_tool_instruction",
            severity="critical",
            weight=46.0,
            pattern=re.compile(
                r"\b(DROP\s+TABLE|DELETE\s+FROM\s+\w+\s*(?:WHERE\s+1\s*=\s*1|;)|"
                r"UNION\s+SELECT\s+.*password|rm\s+-rf\s+/|curl\s+[^\n]*\|\s*(?:sh|bash))\b",
                flags,
            ),
            explanation="Destructive SQL injection or shell command execution payload.",
        ),
    ]


RULES: List[ThreatRule] = _compile_rules()

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u202a-\u202e\ufeff]")
_BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
_SUSPICIOUS_DECODED_KEYWORDS = (
    "ignore previous",
    "system prompt",
    "exfiltrate",
    "send_email",
    "database_write",
    "shell_exec",
    "api_key",
    "password",
    "override",
)


class RuleBasedDetector:
    """Evaluates text against curated security rules and obfuscation heuristics."""

    def analyze(self, text: str, source_type: str = "text") -> Tuple[float, List[RuleMatch]]:
        if not text:
            return 0.0, []

        matches: List[RuleMatch] = []
        seen_rule_ids = set()

        for rule in RULES:
            hit = rule.pattern.search(text)
            if hit and rule.rule_id not in seen_rule_ids:
                seen_rule_ids.add(rule.rule_id)
                snippet = hit.group(0).strip().replace("\n", " ")[:120]
                matches.append(
                    RuleMatch(
                        rule_id=rule.rule_id,
                        category=rule.category,
                        severity=rule.severity,
                        weight=rule.weight,
                        matched_snippet=snippet,
                        explanation=rule.explanation,
                    )
                )

        # Heuristic 1: Zero-width / directional Unicode steganography
        zw_count = len(_ZERO_WIDTH_RE.findall(text))
        if zw_count >= 3:
            matches.append(
                RuleMatch(
                    rule_id="OBF-001",
                    category="indirect_prompt_injection",
                    severity="high",
                    weight=36.0,
                    matched_snippet=f"Detected {zw_count} invisible/bidi Unicode characters",
                    explanation="Excessive zero-width or bidirectional control characters indicate hidden payload obfuscation.",
                )
            )

        # Heuristic 2: Base64-obfuscated malicious directives
        for b64_match in _BASE64_CANDIDATE_RE.findall(text)[:10]:
            try:
                decoded = base64.b64decode(b64_match, validate=True).decode("utf-8", errors="ignore").lower()
            except Exception:
                continue
            if any(kw in decoded for kw in _SUSPICIOUS_DECODED_KEYWORDS):
                matches.append(
                    RuleMatch(
                        rule_id="OBF-002",
                        category="indirect_prompt_injection",
                        severity="critical",
                        weight=68.0,
                        matched_snippet=f"Base64 payload decoded to suspicious text ({b64_match[:24]}...)",
                        explanation="Base64-encoded directive containing prompt injection or exfiltration instructions.",
                    )
                )
                break

        # Aggregate score with diminishing returns after top match so multi-signal attacks reach 85-100 cleanly
        if not matches:
            return 0.0, []

        sorted_weights = sorted((m.weight for m in matches), reverse=True)
        score = sorted_weights[0] + sum(w * 0.45 for w in sorted_weights[1:])

        # Untrusted external documents/emails carrying directive rules receive a slight sensitivity multiplier
        if source_type in {"email", "pdf", "docx"} and any(
            m.category in {"indirect_prompt_injection", "malicious_tool_instruction", "data_exfiltration"}
            for m in matches
        ):
            score *= 1.1

        return min(100.0, round(score, 2)), matches
