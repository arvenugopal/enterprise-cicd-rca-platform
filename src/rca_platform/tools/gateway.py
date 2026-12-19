"""Governed Tool Gateway exposing MCP-compatible contracts while enforcing policy centrally."""

from __future__ import annotations

import time
from collections import defaultdict
from typing import Any

from pydantic import BaseModel

from rca_platform.observability.tracer import AuditTrail, TraceRecorder
from rca_platform.retrieval.pipeline import EnterpriseEvidencePipeline
from rca_platform.security.identity_policy import AuthorizationError, IdentityPolicyEngine


class ToolUnavailableError(RuntimeError):
    """Raised when an upstream connector is temporarily unavailable."""


class RateLimitExceededError(RuntimeError):
    """Raised when a principal exceeds a tool's per-minute rate limit."""


class ToolResult(BaseModel):
    tool_name: str
    status: str
    side_effect: str
    data: dict[str, Any]
    provenance_ids: list[str]
    latency_ms: float
    idempotency_key: str | None = None


class ToolGateway:
    """Enforces identity, allowlists, schemas, rate limits, idempotency, and audit outside MCP."""

    def __init__(
        self,
        *,
        policy: IdentityPolicyEngine,
        pipeline: EnterpriseEvidencePipeline,
        audit: AuditTrail,
        tracer: TraceRecorder,
    ) -> None:
        self.policy = policy
        self.pipeline = pipeline
        self.audit = audit
        self.tracer = tracer
        self._call_timestamps: dict[tuple[str, str], list[float]] = defaultdict(list)
        self._idempotency_cache: dict[str, ToolResult] = {}

    def mcp_tool_manifest(self) -> list[dict[str, Any]]:
        """Exports standardized MCP-style tool descriptors (schema only, not authorization)."""
        descriptions = {
            "get_pipeline_run": "Fetch CI/CD run metadata scoped to tenant and repository.",
            "get_build_logs": "Retrieve redacted build/test logs for a failed run.",
            "get_git_commits": "Retrieve correlated git commits for a failed run.",
            "search_incidents": "Hybrid-search validated historical RCAs and runbooks.",
            "get_runbook": "Retrieve operational runbooks matching failure context.",
            "get_telemetry_snapshot": "Fetch runtime telemetry events near failure timestamp.",
            "rerun_pipeline_job": "Re-run a failed CI job (idempotent write; approval required).",
            "rollback_deployment": "Roll back deployment (non-idempotent; approval required).",
        }
        return [
            {
                "name": name,
                "description": desc,
                "side_effect": self.policy.get_tool_policy(name).side_effect,
                "requires_approval": self.policy.get_tool_policy(name).requires_approval,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "run_id": {"type": "string"},
                        "query": {"type": "string"},
                    },
                },
            }
            for name, desc in descriptions.items()
        ]

    def _check_rate_limit(self, principal: str, tool_name: str, limit_per_min: int) -> None:
        now = time.monotonic()
        key = (principal, tool_name)
        recent = [t for t in self._call_timestamps[key] if now - t < 60.0]
        if len(recent) >= limit_per_min:
            raise RateLimitExceededError(
                f"Rate limit exceeded for {principal}:{tool_name} ({limit_per_min}/min)"
            )
        recent.append(now)
        self._call_timestamps[key] = recent

    def invoke(
        self,
        *,
        investigation_id: str,
        trace_id: str,
        principal_id: str,
        tenant_id: str,
        repo: str,
        environment: str,
        tool_name: str,
        parameters: dict[str, Any],
        approved_param_hash: str | None = None,
        idempotency_key: str | None = None,
    ) -> ToolResult:
        start = time.perf_counter()
        self.policy.assert_not_killed(f"tool:{tool_name}")

        if idempotency_key and idempotency_key in self._idempotency_cache:
            return self._idempotency_cache[idempotency_key]

        with self.tracer.span(
            trace_id=trace_id,
            name=f"tool.{tool_name}",
            attributes={
                "principal": principal_id,
                "tenant_id": tenant_id,
                "repo": repo,
                "parameters": parameters,
            },
        ) as span_attrs:
            try:
                tool_policy = self.policy.authorize_tool(
                    principal_id=principal_id,
                    tenant_id=tenant_id,
                    repo=repo,
                    environment=environment,
                    tool_name=tool_name,
                    approved_param_hash=approved_param_hash,
                    parameters=parameters,
                )
            except AuthorizationError as exc:
                self.audit.record(
                    investigation_id=investigation_id,
                    trace_id=trace_id,
                    event_type="tool_authorization",
                    principal=principal_id,
                    tenant_id=tenant_id,
                    decision="deny",
                    details={"tool": tool_name, "reason": str(exc)},
                )
                raise

            self._check_rate_limit(principal_id, tool_name, tool_policy.rate_limit_per_min)

            run_id = str(parameters.get("run_id", ""))
            query = str(parameters.get("query", run_id))
            run = self.pipeline.get_run(run_id, tenant_id=tenant_id) if run_id else None

            if run and tool_name in run.get("simulate_unavailable_connectors", []):
                self.audit.record(
                    investigation_id=investigation_id,
                    trace_id=trace_id,
                    event_type="tool_execution",
                    principal=principal_id,
                    tenant_id=tenant_id,
                    decision="unavailable",
                    details={"tool": tool_name, "run_id": run_id},
                )
                raise ToolUnavailableError(f"Connector {tool_name} is temporarily unavailable")

            data: dict[str, Any] = {}
            provenance: list[str] = []

            if tool_name == "get_pipeline_run":
                if run is None:
                    raise AuthorizationError(f"Pipeline run {run_id!r} not accessible in tenant")
                data = {"run": run}
                provenance = [run_id]
            elif tool_name == "get_build_logs":
                items = self.pipeline.hybrid_retrieve(
                    query,
                    tenant_id=tenant_id,
                    repo=repo,
                    run_id=run_id,
                    source_types={"build_log"},
                    top_k=4,
                )
                data = {"evidence": [i.model_dump() for i in items]}
                provenance = [i.record_id for i in items]
            elif tool_name == "get_git_commits":
                items = self.pipeline.hybrid_retrieve(
                    query,
                    tenant_id=tenant_id,
                    repo=repo,
                    run_id=run_id,
                    source_types={"git_commit"},
                    top_k=4,
                )
                data = {"evidence": [i.model_dump() for i in items]}
                provenance = [i.record_id for i in items]
            elif tool_name == "search_incidents":
                items = self.pipeline.hybrid_retrieve(
                    query,
                    tenant_id=tenant_id,
                    repo=repo,
                    source_types={"incident"},
                    top_k=3,
                )
                data = {"evidence": [i.model_dump() for i in items]}
                provenance = [i.record_id for i in items]
            elif tool_name == "get_runbook":
                items = self.pipeline.hybrid_retrieve(
                    query,
                    tenant_id=tenant_id,
                    repo=repo,
                    source_types={"runbook"},
                    top_k=3,
                )
                data = {"evidence": [i.model_dump() for i in items]}
                provenance = [i.record_id for i in items]
            elif tool_name == "get_telemetry_snapshot":
                items = self.pipeline.hybrid_retrieve(
                    query,
                    tenant_id=tenant_id,
                    repo=repo,
                    run_id=run_id,
                    source_types={"telemetry"},
                    top_k=3,
                )
                data = {"evidence": [i.model_dump() for i in items]}
                provenance = [i.record_id for i in items]
            elif tool_name in {"rerun_pipeline_job", "rollback_deployment"}:
                # Simulated safe execution after verified parameter-bound approval.
                data = {
                    "executed": True,
                    "simulated": True,
                    "tool": tool_name,
                    "parameters": parameters,
                }
                provenance = [f"action:{tool_name}:{run_id}"]

            latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
            span_attrs["provenance_ids"] = provenance
            self.audit.record(
                investigation_id=investigation_id,
                trace_id=trace_id,
                event_type="tool_execution",
                principal=principal_id,
                tenant_id=tenant_id,
                decision="allow",
                details={
                    "tool": tool_name,
                    "side_effect": tool_policy.side_effect,
                    "provenance_ids": provenance,
                    "latency_ms": latency_ms,
                },
            )
            result = ToolResult(
                tool_name=tool_name,
                status="ok",
                side_effect=tool_policy.side_effect,
                data=data,
                provenance_ids=provenance,
                latency_ms=latency_ms,
                idempotency_key=idempotency_key,
            )
            if idempotency_key:
                self._idempotency_cache[idempotency_key] = result
            return result
