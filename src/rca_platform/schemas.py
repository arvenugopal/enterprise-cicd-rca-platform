"""Pydantic schemas including the Appendix A 13-field InvestigationReport contract."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

InvestigationStatus = Literal["completed", "partial", "blocked", "timed_out", "escalated"]
SideEffectClass = Literal["read_only", "idempotent_write", "non_idempotent_write"]
FeedbackVerdict = Literal["accepted", "partially_correct", "incorrect"]


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


class InvestigationScope(BaseModel):
    tenant_id: str
    repo: str
    project: str
    run_id: str
    environment: str
    time_range: str = "last_24h"


class EvidenceItem(BaseModel):
    record_id: str
    source_type: str
    tenant_id: str
    repo: str
    timestamp: str
    version: str
    title: str
    excerpt: str
    link: str
    score: float = 0.0
    lexical_score: float = 0.0
    semantic_score: float = 0.0
    freshness_days: int = 0
    is_stale: bool = False
    validated: bool = False
    contains_prompt_injection: bool = False


class LikelyRootCause(BaseModel):
    label: str = "likely"
    description: str
    failure_class: str = "unknown"
    confirmed: bool = False


class RecommendedStep(BaseModel):
    order: int
    action: str
    executed: bool = False
    requires_approval: bool = False
    risk_level: Literal["low", "medium", "high"] = "low"
    tool_name: str | None = None
    parameters: dict[str, Any] = Field(default_factory=dict)


class ApprovalRequirement(BaseModel):
    approval_id: str
    tool_name: str
    target_resource: str
    parameters: dict[str, Any]
    parameter_hash: str
    expected_effect: str
    risk_level: Literal["medium", "high"]
    evidence_ids: list[str] = Field(default_factory=list)
    status: Literal["pending", "approved", "rejected"] = "pending"
    approved_by: str | None = None
    approved_at: str | None = None


class ExecutionMetadata(BaseModel):
    trace_id: str
    principal: str
    artifact_profile: str
    model_id: str
    model_provider: str
    prompt_version: str
    workflow_graph_version: str
    retrieval_config_version: str
    tool_schema_version: str
    policy_bundle_version: str
    output_schema_version: str = "1.0.0"
    iterations: int = 0
    replans: int = 0
    tool_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_cost_usd: float = 0.0
    duration_ms: float = 0.0
    termination_reason: str = ""


class FeedbackRecord(BaseModel):
    verdict: FeedbackVerdict
    confirmed_cause: str = ""
    notes: str = ""
    submitted_by: str
    submitted_at: str = Field(default_factory=utc_now_iso)


class InvestigationReport(BaseModel):
    """Appendix A reference investigation output contract (all 13 fields)."""

    investigation_id: str
    scope: InvestigationScope
    status: InvestigationStatus
    summary: str
    likely_root_cause: LikelyRootCause
    supporting_evidence: list[EvidenceItem] = Field(default_factory=list)
    contradictory_evidence: list[str] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    confidence_rationale: str
    recommended_next_steps: list[RecommendedStep] = Field(default_factory=list)
    approval_requirements: list[ApprovalRequirement] = Field(default_factory=list)
    execution_metadata: ExecutionMetadata
    feedback: FeedbackRecord | None = None


class InvestigationRequest(BaseModel):
    principal: str
    tenant_id: str
    repo: str
    environment: str = "staging"
    run_id: str
    time_range: str = "last_24h"
    question: str = "Determine the likely root cause of this failed CI/CD pipeline run."


class ApprovalSubmission(BaseModel):
    principal: str
    approval_id: str
    decision: Literal["approve", "reject"]
    parameters: dict[str, Any]
    comment: str = ""


class FeedbackSubmission(BaseModel):
    principal: str
    verdict: FeedbackVerdict
    confirmed_cause: str = ""
    notes: str = ""
