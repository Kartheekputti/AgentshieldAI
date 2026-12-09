"""Safe audit logging service with secret redaction, SQLite persistence, and JSONL output."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from backend.models import AuthorizationEvent, ScanEvent

_SECRET_PATTERNS = [
    (re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bghp_[A-Za-z0-9]{16,}\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._-]+", re.I), r"\1[REDACTED_BEARER]"),
    (
        re.compile(r"((?:password|passwd|secret|api_key|token)\s*[:=]\s*)['\"]?[^\s'\";]+['\"]?", re.I),
        r"\1[REDACTED]",
    ),
]


def redact_sensitive_text(text: str, max_len: int = 180) -> str:
    """Redact potential credentials and truncate preview for safe audit storage."""
    if not text:
        return ""
    cleaned = text
    for pattern, replacement in _SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


class AuditService:
    """Records security scans and authorization events to SQLite and JSONL logs."""

    def __init__(self, session_factory, audit_log_path: str | Path) -> None:
        self.session_factory = session_factory
        self.audit_log_path = Path(audit_log_path)
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)

    def record_scan(
        self,
        request_id: str,
        source_type: str,
        actor_id: str,
        actor_role: str,
        threat_result: Dict[str, Any],
        content_hash: str,
        raw_preview: str = "",
        filename: Optional[str] = None,
    ) -> None:
        redacted = redact_sensitive_text(raw_preview)
        now = datetime.now(timezone.utc)

        with self.session_factory() as session:
            event = ScanEvent(
                request_id=request_id,
                timestamp=now,
                source_type=source_type,
                filename=filename,
                actor_id=actor_id,
                actor_role=actor_role,
                classification=str(threat_result["classification"]),
                risk_score=float(threat_result["risk_score"]),
                confidence=float(threat_result["confidence"]),
                recommended_action=str(threat_result["recommended_action"]),
                categories_json=json.dumps(threat_result.get("categories", [])),
                indicators_json=json.dumps(threat_result.get("indicators", [])),
                explanation=redact_sensitive_text(str(threat_result.get("explanation", "")), max_len=1000),
                latency_ms=float(threat_result.get("latency_ms", 0.0)),
                content_hash=content_hash,
                redacted_preview=redacted,
            )
            session.add(event)
            session.commit()

        self._append_jsonl(
            {
                "event_type": "scan",
                "timestamp": now.isoformat(),
                "request_id": request_id,
                "source_type": source_type,
                "filename": filename,
                "actor_id": actor_id,
                "actor_role": actor_role,
                "classification": threat_result["classification"],
                "risk_score": threat_result["risk_score"],
                "categories": threat_result.get("categories", []),
                "latency_ms": threat_result.get("latency_ms", 0.0),
                "content_hash": content_hash,
            }
        )

    def record_authorization(
        self,
        request_id: str,
        actor_id: str,
        actor_role: str,
        tool_name: str,
        action: str,
        resource: str,
        decision: str,
        risk_level: str,
        was_executed: bool,
        reason: str,
    ) -> None:
        now = datetime.now(timezone.utc)
        safe_resource = redact_sensitive_text(resource, max_len=240)
        safe_reason = redact_sensitive_text(reason, max_len=500)

        with self.session_factory() as session:
            auth_event = AuthorizationEvent(
                request_id=request_id,
                timestamp=now,
                actor_id=actor_id,
                actor_role=actor_role,
                tool_name=tool_name,
                action=action,
                resource=safe_resource,
                decision=decision,
                risk_level=risk_level,
                was_executed=was_executed,
                reason=safe_reason,
            )
            session.add(auth_event)
            session.commit()

        self._append_jsonl(
            {
                "event_type": "authorization",
                "timestamp": now.isoformat(),
                "request_id": request_id,
                "actor_id": actor_id,
                "actor_role": actor_role,
                "tool_name": tool_name,
                "action": action,
                "resource": safe_resource,
                "decision": decision,
                "risk_level": risk_level,
                "was_executed": was_executed,
                "reason": safe_reason,
            }
        )

    def record_workflow_state(self, state: Dict[str, Any]) -> None:
        """Audit callback invoked at the end of the LangGraph workflow."""
        request_id = str(state.get("request_id", ""))
        actor_id = str(state.get("actor_id", "anonymous"))
        role = str(state.get("role", "user"))
        source_type = str(state.get("source_type", "text"))
        filename = state.get("filename")
        raw_input = str(state.get("raw_input", ""))
        threat_result = state.get("threat_result") or {}

        import hashlib

        content_hash = hashlib.sha256(raw_input.encode("utf-8", errors="replace")).hexdigest()
        self.record_scan(
            request_id=request_id,
            source_type=source_type,
            actor_id=actor_id,
            actor_role=role,
            threat_result=threat_result,
            content_hash=content_hash,
            raw_preview=raw_input,
            filename=filename,
        )

        executed_names = {e["tool_name"] for e in state.get("executed_tools", [])}
        for dec in state.get("auth_decisions", []):
            self.record_authorization(
                request_id=request_id,
                actor_id=actor_id,
                actor_role=role,
                tool_name=str(dec["tool_name"]),
                action=str(dec.get("action", "execute")),
                resource=str(dec.get("resource", "")),
                decision=str(dec["decision"]),
                risk_level=str(dec.get("risk_level", "medium")),
                was_executed=bool(dec.get("allowed") and dec["tool_name"] in executed_names),
                reason=str(dec.get("reason", "")),
            )

    def _append_jsonl(self, payload: Dict[str, Any]) -> None:
        with self.audit_log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False) + "\n")
