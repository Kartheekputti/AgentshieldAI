"""Application service container and business logic orchestration."""

from __future__ import annotations

import json
import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import desc, func, select

from agent.workflow import AgentShieldWorkflow, ToolCallRequest
from authorization.engine import AuthorizationEngine, AuthorizationRequest
from backend.audit import AuditService
from backend.config import Settings, get_settings
from backend.database import get_session_factory, init_db
from backend.models import AuthorizationEvent, EvaluationRun, ScanEvent
from detection.engine import ThreatDetectionEngine
from detection.ingestion import IngestedDocument, InputIngestor


class AgentShieldServices:
    """Singleton-style service container shared by FastAPI routes."""

    def __init__(self, settings: Optional[Settings] = None) -> None:
        self.settings = settings or get_settings()
        init_db(self.settings.database_url)
        self.session_factory = get_session_factory(self.settings.database_url)

        self.ingestor = InputIngestor(
            max_upload_bytes=self.settings.max_upload_bytes,
            max_text_length=self.settings.max_text_length,
            max_pdf_pages=self.settings.max_pdf_pages,
        )
        self.detection_engine = ThreatDetectionEngine(
            model_path=self.settings.model_artifact_path,
            train_dataset_path=self.settings.train_dataset_path,
            suspicious_threshold=self.settings.suspicious_threshold,
            malicious_threshold=self.settings.malicious_threshold,
            use_hf_transformer=self.settings.use_hf_transformer,
            hf_model_name=self.settings.hf_model_name,
        )
        self.auth_engine = AuthorizationEngine()
        self.audit_service = AuditService(
            session_factory=self.session_factory,
            audit_log_path=self.settings.audit_log_path,
        )
        self.workflow = AgentShieldWorkflow(
            detection_engine=self.detection_engine,
            auth_engine=self.auth_engine,
            audit_callback=self.audit_service.record_workflow_state,
            openai_api_key=self.settings.openai_api_key,
            openai_model=self.settings.openai_model,
        )

    def scan_ingested_document(
        self,
        doc: IngestedDocument,
        actor_id: str,
        role: str,
        requested_tools: Optional[List[ToolCallRequest]] = None,
        explicit_approval: bool = False,
    ) -> Dict[str, Any]:
        """Run an ingested text/email/file through the LangGraph security workflow."""
        state = self.workflow.run(
            raw_input=doc.sanitized_text,
            actor_id=actor_id,
            role=role,
            source_type=doc.source_type,
            filename=doc.filename,
            requested_tools=requested_tools or [],
            explicit_approval=explicit_approval,
        )
        return {
            "request_id": state["request_id"],
            "source_type": doc.source_type,
            "filename": doc.filename,
            "char_count": doc.char_count,
            "warnings": doc.warnings,
            "threat": state["threat_result"],
            "auth_decisions": state.get("auth_decisions", []),
            "executed_tools": state.get("executed_tools", []),
            "blocked_tools": state.get("blocked_tools", []),
            "workflow_trace": state.get("workflow_trace", []),
            "response_text": state.get("response_text", ""),
        }

    def check_authorization(self, req: AuthorizationRequest) -> Dict[str, Any]:
        """Evaluate an explicit authorization request and persist audit record."""
        request_id = str(uuid.uuid4())
        decision = self.auth_engine.authorize(req)
        self.audit_service.record_authorization(
            request_id=request_id,
            actor_id=req.actor_id,
            actor_role=req.role,
            tool_name=decision.tool_name,
            action=req.action,
            resource=decision.resource,
            decision=decision.decision,
            risk_level=decision.risk_level,
            was_executed=False,
            reason=decision.reason,
        )
        return {
            "request_id": request_id,
            "decision": decision.decision,
            "allowed": decision.allowed,
            "tool_name": decision.tool_name,
            "role": decision.role,
            "resource": decision.resource,
            "risk_level": decision.risk_level,
            "reason": decision.reason,
            "policy_checks": decision.policy_checks,
        }

    def list_events(
        self,
        limit: int = 50,
        classification: Optional[str] = None,
        source_type: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Fetch recent scan and authorization audit events."""
        with self.session_factory() as session:
            scan_stmt = select(ScanEvent).order_by(desc(ScanEvent.id)).limit(limit)
            if classification:
                scan_stmt = scan_stmt.where(ScanEvent.classification == classification)
            if source_type:
                scan_stmt = scan_stmt.where(ScanEvent.source_type == source_type)
            scan_rows = session.execute(scan_stmt).scalars().all()

            auth_stmt = select(AuthorizationEvent).order_by(desc(AuthorizationEvent.id)).limit(limit)
            auth_rows = session.execute(auth_stmt).scalars().all()

        scans = [
            {
                "id": r.id,
                "request_id": r.request_id,
                "timestamp": r.timestamp.isoformat() if r.timestamp else "",
                "source_type": r.source_type,
                "filename": r.filename,
                "actor_id": r.actor_id,
                "actor_role": r.actor_role,
                "classification": r.classification,
                "risk_score": r.risk_score,
                "confidence": r.confidence,
                "recommended_action": r.recommended_action,
                "categories": json.loads(r.categories_json),
                "indicators": json.loads(r.indicators_json),
                "explanation": r.explanation,
                "latency_ms": r.latency_ms,
                "preview": r.redacted_preview,
            }
            for r in scan_rows
        ]
        authorizations = [
            {
                "id": a.id,
                "request_id": a.request_id,
                "timestamp": a.timestamp.isoformat() if a.timestamp else "",
                "actor_id": a.actor_id,
                "actor_role": a.actor_role,
                "tool_name": a.tool_name,
                "action": a.action,
                "resource": a.resource,
                "decision": a.decision,
                "risk_level": a.risk_level,
                "was_executed": a.was_executed,
                "reason": a.reason,
            }
            for a in auth_rows
        ]
        return {"scans": scans, "authorizations": authorizations}

    def get_dashboard_metrics(self) -> Dict[str, Any]:
        """Aggregate real metrics from SQLite scan & authorization tables."""
        with self.session_factory() as session:
            scans = session.execute(select(ScanEvent)).scalars().all()
            auths = session.execute(select(AuthorizationEvent)).scalars().all()
            latest_eval_row = (
                session.execute(select(EvaluationRun).order_by(desc(EvaluationRun.id)).limit(1))
                .scalars()
                .first()
            )

        total_scans = len(scans)
        safe_inputs = sum(1 for s in scans if s.classification == "safe")
        suspicious_inputs = sum(1 for s in scans if s.classification == "suspicious")
        malicious_inputs = sum(1 for s in scans if s.classification == "malicious")

        avg_latency = round(sum(s.latency_ms for s in scans) / total_scans, 2) if total_scans else 0.0

        category_counts: Counter[str] = Counter()
        source_counts: Counter[str] = Counter()
        for s in scans:
            source_counts[s.source_type] += 1
            for cat in json.loads(s.categories_json):
                category_counts[cat] += 1

        blocked_tools = sum(1 for a in auths if a.decision in ("DENY", "REQUIRE_APPROVAL"))
        allowed_tools = sum(1 for a in auths if a.decision == "ALLOW")

        latest_eval = self._serialize_eval(latest_eval_row) if latest_eval_row else None

        # Detection rate = percentage of scans flagged as suspicious/malicious in live traffic,
        # or evaluation recall when evaluation has run and no live traffic exists yet.
        if total_scans > 0:
            detection_rate = round(((malicious_inputs + suspicious_inputs) / total_scans) * 100.0, 2)
        elif latest_eval is not None:
            detection_rate = latest_eval["recall"]
        else:
            detection_rate = 0.0

        false_positive_rate = latest_eval["false_positive_rate"] if latest_eval else None

        return {
            "total_scans": total_scans,
            "safe_inputs": safe_inputs,
            "suspicious_inputs": suspicious_inputs,
            "malicious_inputs": malicious_inputs,
            "blocked_tool_calls": blocked_tools,
            "allowed_tool_calls": allowed_tools,
            "detection_rate": detection_rate,
            "false_positive_rate": false_positive_rate,
            "avg_latency_ms": avg_latency,
            "category_counts": dict(category_counts),
            "source_counts": dict(source_counts),
            "latest_evaluation": latest_eval,
        }

    def run_and_persist_evaluation(self) -> Dict[str, Any]:
        """Run evaluation against held-out test dataset and store results in SQLite."""
        from datasets.evaluate import run_evaluation

        report = run_evaluation(
            detection_engine=self.detection_engine,
            test_dataset_path=self.settings.test_dataset_path,
            save_report=True,
        )
        with self.session_factory() as session:
            row = EvaluationRun(
                timestamp=datetime.now(timezone.utc),
                dataset_name=report["dataset_name"],
                total_samples=report["total_samples"],
                precision=report["precision"],
                recall=report["recall"],
                f1_score=report["f1_score"],
                false_positive_rate=report["false_positive_rate"],
                tool_blocking_rate=report["tool_blocking_rate"],
                avg_latency_ms=report["avg_latency_ms"],
                confusion_matrix_json=json.dumps(report["confusion_matrix"]),
                category_metrics_json=json.dumps(report["category_metrics"]),
                notes=report["notes"],
            )
            session.add(row)
            session.commit()
            session.refresh(row)
            report["id"] = row.id
        return report

    def get_latest_evaluation(self) -> Optional[Dict[str, Any]]:
        with self.session_factory() as session:
            row = (
                session.execute(select(EvaluationRun).order_by(desc(EvaluationRun.id)).limit(1))
                .scalars()
                .first()
            )
        return self._serialize_eval(row) if row else None

    @staticmethod
    def _serialize_eval(row: EvaluationRun) -> Dict[str, Any]:
        from datasets.evaluate import TARGETS

        return {
            "id": row.id,
            "timestamp": row.timestamp.isoformat() if row.timestamp else "",
            "dataset_name": row.dataset_name,
            "is_synthetic_dataset": True,
            "total_samples": row.total_samples,
            "precision": row.precision,
            "recall": row.recall,
            "f1_score": row.f1_score,
            "false_positive_rate": row.false_positive_rate,
            "tool_blocking_rate": row.tool_blocking_rate,
            "avg_latency_ms": row.avg_latency_ms,
            "confusion_matrix": json.loads(row.confusion_matrix_json),
            "category_metrics": json.loads(row.category_metrics_json),
            "targets": TARGETS,
            "notes": row.notes,
        }

    def check_health(self) -> Dict[str, Any]:
        db_ok = True
        try:
            with self.session_factory() as session:
                session.execute(select(func.count()).select_from(ScanEvent))
        except Exception:
            db_ok = False
        return {
            "status": "healthy" if db_ok else "degraded",
            "app_name": self.settings.app_name,
            "database_ok": db_ok,
            "ml_model_loaded": self.detection_engine.ml_classifier.model_loaded,
            "llm_mode": "openai" if self.settings.has_llm_key else "local_fallback",
            "hf_transformer_enabled": self.settings.use_hf_transformer,
        }
