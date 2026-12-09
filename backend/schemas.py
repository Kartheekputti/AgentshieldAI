"""Pydantic schemas for FastAPI request validation and structured responses."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field


class ToolCallInput(BaseModel):
    tool_name: str = Field(..., min_length=1, max_length=64)
    action: str = Field(default="execute", max_length=32)
    resource: str = Field(default="", max_length=256)
    parameters: Dict[str, Any] = Field(default_factory=dict)


class TextScanRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=100_000)
    source_type: Literal["text", "email"] = "text"
    subject: Optional[str] = Field(default=None, max_length=512)
    sender: Optional[str] = Field(default=None, max_length=256)
    actor_id: str = Field(default="analyst-01", min_length=1, max_length=64)
    role: str = Field(default="analyst", min_length=1, max_length=32)
    requested_tools: List[ToolCallInput] = Field(default_factory=list)
    explicit_approval: bool = False


class AgentRunRequest(TextScanRequest):
    """Explicit alias for full LangGraph agent workflow execution."""


class ThreatIndicatorSchema(BaseModel):
    source: str
    code: str
    category: str
    severity: str
    snippet: str
    explanation: str


class ThreatAnalysisSchema(BaseModel):
    classification: Literal["safe", "suspicious", "malicious"]
    risk_score: float
    confidence: float
    recommended_action: Literal["allow", "review", "block"]
    categories: List[str]
    indicators: List[ThreatIndicatorSchema]
    explanation: str
    rule_score: float
    ml_score: float
    transformer_score: Optional[float] = None
    latency_ms: float
    engine_mode: str


class AuthDecisionSchema(BaseModel):
    tool_name: str
    action: str = "execute"
    resource: str = ""
    origin: str = "caller_requested"
    decision: Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]
    allowed: bool
    risk_level: str
    reason: str
    policy_checks: List[str] = Field(default_factory=list)


class ScanResponse(BaseModel):
    request_id: str
    source_type: str
    filename: Optional[str] = None
    char_count: int
    warnings: List[str] = Field(default_factory=list)
    threat: ThreatAnalysisSchema
    auth_decisions: List[AuthDecisionSchema] = Field(default_factory=list)
    executed_tools: List[Dict[str, Any]] = Field(default_factory=list)
    blocked_tools: List[AuthDecisionSchema] = Field(default_factory=list)
    workflow_trace: List[str] = Field(default_factory=list)
    response_text: str


class AuthorizeRequest(BaseModel):
    actor_id: str = Field(..., min_length=1, max_length=64)
    role: str = Field(..., min_length=1, max_length=32)
    tool_name: str = Field(..., min_length=1, max_length=64)
    action: str = Field(default="execute", max_length=32)
    resource: str = Field(default="", max_length=256)
    threat_classification: Literal["safe", "suspicious", "malicious"] = "safe"
    threat_risk_score: float = Field(default=0.0, ge=0.0, le=100.0)
    explicit_approval: bool = False
    parameters: Dict[str, Any] = Field(default_factory=dict)


class AuthorizeResponse(BaseModel):
    request_id: str
    decision: Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]
    allowed: bool
    tool_name: str
    role: str
    resource: str
    risk_level: str
    reason: str
    policy_checks: List[str]


class HealthResponse(BaseModel):
    status: str
    app_name: str
    database_ok: bool
    ml_model_loaded: bool
    llm_mode: str
    hf_transformer_enabled: bool


class EvaluationResponse(BaseModel):
    id: Optional[int] = None
    timestamp: str
    dataset_name: str
    is_synthetic_dataset: bool = True
    total_samples: int
    precision: float
    recall: float
    f1_score: float
    false_positive_rate: float
    tool_blocking_rate: float
    avg_latency_ms: float
    confusion_matrix: Dict[str, int]
    category_metrics: Dict[str, Dict[str, Any]]
    targets: Dict[str, float]
    notes: str


class DashboardMetricsResponse(BaseModel):
    total_scans: int
    safe_inputs: int
    suspicious_inputs: int
    malicious_inputs: int
    blocked_tool_calls: int
    allowed_tool_calls: int
    detection_rate: float
    false_positive_rate: Optional[float]
    avg_latency_ms: float
    category_counts: Dict[str, int]
    source_counts: Dict[str, int]
    latest_evaluation: Optional[EvaluationResponse] = None
