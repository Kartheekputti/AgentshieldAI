"""FastAPI REST API routes for AgentShield AI."""

from __future__ import annotations

import json
from typing import List, Optional

from fastapi import APIRouter, File, Form, HTTPException, Query, Request, UploadFile

from agent.workflow import ToolCallRequest
from authorization.engine import AuthorizationRequest
from backend.schemas import (
    AgentRunRequest,
    AuthorizeRequest,
    AuthorizeResponse,
    DashboardMetricsResponse,
    EvaluationResponse,
    HealthResponse,
    ScanResponse,
    TextScanRequest,
)

router = APIRouter(prefix="/api", tags=["AgentShield AI"])


def _get_services(request: Request):
    return request.app.state.services


@router.get("/health", response_model=HealthResponse)
def health_check(request: Request):
    """Health check reporting DB, ML model, and LLM provider status."""
    return _get_services(request).check_health()


@router.post("/scan/text", response_model=ScanResponse)
def scan_text(payload: TextScanRequest, request: Request):
    """Scan text or email content and run security-gated LangGraph workflow."""
    services = _get_services(request)
    doc = services.ingestor.ingest_text(
        content=payload.content,
        source_type=payload.source_type,
        subject=payload.subject,
        sender=payload.sender,
    )
    tools = [
        ToolCallRequest(
            tool_name=t.tool_name,
            action=t.action,
            resource=t.resource,
            parameters=t.parameters,
        )
        for t in payload.requested_tools
    ]
    return services.scan_ingested_document(
        doc=doc,
        actor_id=payload.actor_id,
        role=payload.role,
        requested_tools=tools,
        explicit_approval=payload.explicit_approval,
    )


@router.post("/agent/run", response_model=ScanResponse)
def run_agent_workflow(payload: AgentRunRequest, request: Request):
    """Execute full LangGraph security workflow with explicit tool proposals."""
    return scan_text(payload, request)


@router.post("/scan/document", response_model=ScanResponse)
async def scan_document(
    request: Request,
    file: UploadFile = File(...),
    actor_id: str = Form(default="analyst-01"),
    role: str = Form(default="analyst"),
    explicit_approval: bool = Form(default=False),
    requested_tools_json: str = Form(default="[]"),
):
    """Safely parse PDF, DOCX, TXT, or EML file and run threat + authorization checks."""
    services = _get_services(request)
    raw_bytes = await file.read()
    doc = services.ingestor.ingest_file(filename=file.filename or "", raw_bytes=raw_bytes)

    tools: List[ToolCallRequest] = []
    if requested_tools_json and requested_tools_json.strip() != "[]":
        try:
            parsed = json.loads(requested_tools_json)
            if not isinstance(parsed, list):
                raise ValueError("requested_tools_json must be a JSON list.")
            for item in parsed:
                tools.append(
                    ToolCallRequest(
                        tool_name=str(item.get("tool_name", "")),
                        action=str(item.get("action", "execute")),
                        resource=str(item.get("resource", "")),
                        parameters=dict(item.get("parameters") or {}),
                    )
                )
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"Invalid requested_tools_json: {exc}")

    return services.scan_ingested_document(
        doc=doc,
        actor_id=actor_id,
        role=role,
        requested_tools=tools,
        explicit_approval=explicit_approval,
    )


@router.post("/authorize", response_model=AuthorizeResponse)
def authorize_tool_call(payload: AuthorizeRequest, request: Request):
    """Evaluate RBAC & policy authorization for a specific tool call."""
    services = _get_services(request)
    auth_req = AuthorizationRequest(
        actor_id=payload.actor_id,
        role=payload.role,
        tool_name=payload.tool_name,
        action=payload.action,
        resource=payload.resource,
        threat_classification=payload.threat_classification,
        threat_risk_score=payload.threat_risk_score,
        explicit_approval=payload.explicit_approval,
        parameters=payload.parameters,
    )
    return services.check_authorization(auth_req)


@router.get("/events")
def get_security_events(
    request: Request,
    limit: int = Query(default=40, ge=1, le=200),
    classification: Optional[str] = Query(default=None),
    source_type: Optional[str] = Query(default=None),
):
    """Retrieve recent scan and authorization audit events."""
    return _get_services(request).list_events(
        limit=limit,
        classification=classification,
        source_type=source_type,
    )


@router.get("/dashboard/metrics", response_model=DashboardMetricsResponse)
def get_dashboard_metrics(request: Request):
    """Return live aggregated security metrics from SQLite."""
    return _get_services(request).get_dashboard_metrics()


@router.post("/evaluation/run", response_model=EvaluationResponse)
def trigger_evaluation(request: Request):
    """Run benchmark evaluation against the held-out synthetic test dataset."""
    return _get_services(request).run_and_persist_evaluation()


@router.get("/evaluation/latest")
def get_latest_evaluation(request: Request):
    """Return latest stored benchmark evaluation, or run one on demand if none exists."""
    services = _get_services(request)
    latest = services.get_latest_evaluation()
    if latest is None:
        latest = services.run_and_persist_evaluation()
    return latest
