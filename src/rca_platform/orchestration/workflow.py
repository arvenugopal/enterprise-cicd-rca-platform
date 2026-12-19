"""Bounded LangGraph orchestrator: Planner -> Investigator -> Evaluator -> Replanner -> Synthesizer."""

from __future__ import annotations

import hashlib
import sqlite3
import time
import uuid
from typing import Any, TypedDict

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph

from rca_platform.artifacts import ArtifactManifest
from rca_platform.config import PlatformSettings
from rca_platform.context.manager import ContextManager
from rca_platform.llm.gateway import LLMGateway
from rca_platform.observability.tracer import AuditTrail, TraceRecorder
from rca_platform.retrieval.pipeline import EnterpriseEvidencePipeline
from rca_platform.schemas import (
    ApprovalRequirement,
    EvidenceItem,
    ExecutionMetadata,
    InvestigationReport,
    InvestigationRequest,
    InvestigationScope,
    LikelyRootCause,
    RecommendedStep,
    utc_now_iso,
)
from rca_platform.security.identity_policy import (
    AuthorizationError,
    IdentityPolicyEngine,
    KillSwitchEngagedError,
    canonical_param_hash,
)
from rca_platform.storage.store import InvestigationStore
from rca_platform.tools.gateway import ToolGateway, ToolUnavailableError


class OrchestratorState(TypedDict, total=False):
    investigation_id: str
    trace_id: str
    request: dict[str, Any]
    start_monotonic: float
    iteration: int
    replans: int
    tool_calls: int
    planned_tools: list[str]
    completed_tools: list[str]
    run_meta: dict[str, Any]
    evidence: list[dict[str, Any]]
    missing_evidence: list[str]
    contradictory_evidence: list[str]
    seen_fingerprints: list[str]
    evaluator_sufficient: bool
    evaluator_notes: str
    termination_reason: str
    status: str
    report: dict[str, Any]


def _evidence_fingerprint(evidence: list[dict[str, Any]], missing: list[str]) -> str:
    ids = sorted(str(e["record_id"]) for e in evidence)
    raw = "|".join(ids) + "::" + "|".join(sorted(missing))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


class RCAOrchestrator:
    """Coordinates bounded CI/CD failure investigations behind deterministic controls."""

    def __init__(self, settings: PlatformSettings, *, artifact_profile: str | None = None) -> None:
        self.settings = settings
        self.settings.state_dir.mkdir(parents=True, exist_ok=True)
        self.manifest = ArtifactManifest(settings.manifest_path)
        self.active_profile_name = artifact_profile or self.manifest.active_profile_name
        self.profile = self.manifest.get_profile(self.active_profile_name)

        self.policy = IdentityPolicyEngine.from_yaml(
            settings.policy_path, kill_switch_file=settings.kill_switch_file
        )
        self.audit = AuditTrail(settings.audit_log_path)
        self.tracer = TraceRecorder(settings.trace_log_path)
        self.pipeline = EnterpriseEvidencePipeline(
            settings.corpus_path,
            max_evidence_age_days=int(self.policy.data_handling.get("max_evidence_age_days", 180)),
        )
        self.tools = ToolGateway(
            policy=self.policy,
            pipeline=self.pipeline,
            audit=self.audit,
            tracer=self.tracer,
        )
        self.llm = LLMGateway.from_yaml(
            settings.models_path,
            mode=settings.mode,
            allowed_regions=set(self.policy.data_handling.get("allowed_regions", ["us-east-1"])),
        )
        self.context_mgr = ContextManager(
            token_budget=int(self.policy.budgets.get("context_token_budget", 4500))
        )
        self.store = InvestigationStore(settings.db_path)
        self._conn = sqlite3.connect(str(settings.checkpoint_db_path), check_same_thread=False)
        self._checkpointer = SqliteSaver(self._conn)
        self._graph = self._compile_graph()

    def close(self) -> None:
        self.store.close()
        self._conn.close()

    def _compile_graph(self) -> Any:
        max_iter = int(self.policy.budgets.get("max_iterations", self.settings.max_iterations))
        max_tools = int(self.policy.budgets.get("max_tool_calls", self.settings.max_tool_calls))
        max_wall = float(
            self.policy.budgets.get("max_wall_clock_seconds", self.settings.max_wall_clock_seconds)
        )

        def planner(state: OrchestratorState) -> dict[str, Any]:
            self.policy.assert_not_killed("node:planner", env_flag=self.settings.kill_switch_env)
            iteration = state.get("iteration", 0) + 1
            completed = set(state.get("completed_tools", []))
            if iteration == 1:
                candidates = ["get_pipeline_run", "get_build_logs", "get_git_commits"]
            elif iteration == 2:
                candidates = ["search_incidents", "get_runbook", "get_telemetry_snapshot"]
            else:
                candidates = []
            next_tools = [t for t in candidates if t not in completed]
            return {"iteration": iteration, "planned_tools": next_tools}

        def investigator(state: OrchestratorState) -> dict[str, Any]:
            self.policy.assert_not_killed(
                "node:investigator", env_flag=self.settings.kill_switch_env
            )
            req = state["request"]
            inv_id = state["investigation_id"]
            trace_id = state["trace_id"]
            evidence = list(state.get("evidence", []))
            seen_ids = {str(e["record_id"]) for e in evidence}
            missing = list(state.get("missing_evidence", []))
            completed = list(state.get("completed_tools", []))
            run_meta = dict(state.get("run_meta", {}))
            tool_calls = int(state.get("tool_calls", 0))

            for tool_name in state.get("planned_tools", []):
                if tool_calls >= max_tools:
                    break
                if (time.monotonic() - state["start_monotonic"]) > max_wall:
                    return {
                        "evidence": evidence,
                        "missing_evidence": missing,
                        "completed_tools": completed,
                        "run_meta": run_meta,
                        "tool_calls": tool_calls,
                        "termination_reason": "wall_clock_timeout",
                        "status": "timed_out",
                    }
                query = f"{req['run_id']} {req['repo']} {req.get('question', '')}"
                if run_meta.get("failing_stage"):
                    query += f" {run_meta['failing_stage']} {run_meta.get('commit_sha', '')}"
                tool_calls += 1
                try:
                    result = self.tools.invoke(
                        investigation_id=inv_id,
                        trace_id=trace_id,
                        principal_id=req["principal"],
                        tenant_id=req["tenant_id"],
                        repo=req["repo"],
                        environment=req["environment"],
                        tool_name=tool_name,
                        parameters={"run_id": req["run_id"], "query": query},
                    )
                    completed.append(tool_name)
                    if tool_name == "get_pipeline_run":
                        run_meta = dict(result.data.get("run", {}))
                    else:
                        for item in result.data.get("evidence", []):
                            if item["record_id"] not in seen_ids:
                                seen_ids.add(item["record_id"])
                                evidence.append(item)
                except ToolUnavailableError:
                    completed.append(tool_name)
                    if tool_name not in missing:
                        missing.append(tool_name)
                except AuthorizationError as exc:
                    return {
                        "evidence": evidence,
                        "missing_evidence": missing,
                        "completed_tools": completed,
                        "run_meta": run_meta,
                        "tool_calls": tool_calls,
                        "termination_reason": f"unauthorized:{exc}",
                        "status": "blocked",
                    }

            return {
                "evidence": evidence,
                "missing_evidence": missing,
                "completed_tools": completed,
                "run_meta": run_meta,
                "tool_calls": tool_calls,
            }

        def evaluator(state: OrchestratorState) -> dict[str, Any]:
            if state.get("status") in {"blocked", "timed_out"}:
                return {"evaluator_sufficient": True, "evaluator_notes": state["status"]}
            evidence = state.get("evidence", [])
            missing = state.get("missing_evidence", [])
            fp = _evidence_fingerprint(evidence, missing)
            seen_fps = list(state.get("seen_fingerprints", []))
            no_progress = fp in seen_fps
            seen_fps.append(fp)

            source_types = {str(e.get("source_type")) for e in evidence}
            has_logs = "build_log" in source_types
            has_corroboration = bool(source_types & {"incident", "runbook", "telemetry"})
            sufficient = False
            notes = "More corroborating evidence requested."
            if no_progress:
                sufficient = True
                notes = "No-progress detection triggered; terminating loop safely."
            elif "get_build_logs" in missing:
                sufficient = True
                notes = "Primary build log connector unavailable; degrading safely."
            elif has_logs and has_corroboration:
                sufficient = True
                notes = "Sufficient corroborated evidence collected."
            elif state.get("iteration", 1) >= max_iter:
                sufficient = True
                notes = "Reached max_iterations budget."

            return {
                "seen_fingerprints": seen_fps,
                "evaluator_sufficient": sufficient,
                "evaluator_notes": notes,
            }

        def replanner(state: OrchestratorState) -> dict[str, Any]:
            return {"replans": state.get("replans", 0) + 1}

        def route_after_eval(state: OrchestratorState) -> str:
            if state.get("evaluator_sufficient"):
                return "synthesizer"
            if state.get("iteration", 1) >= max_iter:
                return "synthesizer"
            return "replanner"

        def synthesizer(state: OrchestratorState) -> dict[str, Any]:
            req = state["request"]
            inv_id = state["investigation_id"]
            trace_id = state["trace_id"]
            run_meta = state.get("run_meta", {})
            evidence_items = [EvidenceItem.model_validate(e) for e in state.get("evidence", [])]
            missing = list(state.get("missing_evidence", []))
            duration_ms = round((time.monotonic() - state["start_monotonic"]) * 1000.0, 2)

            scope = InvestigationScope(
                tenant_id=req["tenant_id"],
                repo=req["repo"],
                project=str(run_meta.get("project", req["repo"].split("/")[-1])),
                run_id=req["run_id"],
                environment=req["environment"],
                time_range=req.get("time_range", "last_24h"),
            )

            if state.get("status") == "blocked":
                meta = ExecutionMetadata(
                    trace_id=trace_id,
                    principal=req["principal"],
                    artifact_profile=self.active_profile_name,
                    model_id="policy-gate",
                    model_provider="deterministic",
                    prompt_version=self.profile["prompt_version"],
                    workflow_graph_version=self.profile["workflow_graph_version"],
                    retrieval_config_version=self.profile["retrieval_config_version"],
                    tool_schema_version=self.profile["tool_schema_version"],
                    policy_bundle_version=self.policy.version,
                    iterations=state.get("iteration", 1),
                    replans=state.get("replans", 0),
                    tool_calls=state.get("tool_calls", 0),
                    duration_ms=duration_ms,
                    termination_reason=state.get("termination_reason", "blocked"),
                )
                blocked_report = InvestigationReport(
                    investigation_id=inv_id,
                    scope=scope,
                    status="blocked",
                    summary="Investigation blocked by identity and tenant isolation policy.",
                    likely_root_cause=LikelyRootCause(
                        label="uninvestigated",
                        description=state.get("termination_reason", "Unauthorized request"),
                        failure_class="cross_tenant_security",
                    ),
                    supporting_evidence=[],
                    missing_evidence=["All sources denied by policy"],
                    confidence_rationale="Request denied prior to evidence retrieval.",
                    execution_metadata=meta,
                )
                return {"report": blocked_report.model_dump(), "status": "blocked"}

            assembled = self.context_mgr.assemble(
                task_instructions=req.get("question", "Analyze CI/CD failure root cause."),
                evidence=evidence_items,
                contradictions=[],
                missing_sources=missing,
                iteration=state.get("iteration", 1),
            )
            with self.tracer.span(
                trace_id=trace_id,
                name="llm.synthesize_rca",
                attributes={
                    "context_tokens": assembled.estimated_tokens,
                    "selected_evidence_ids": [e.record_id for e in assembled.selected_evidence],
                    "prompt_injection_flagged": assembled.prompt_injection_flagged,
                },
            ):
                gw = self.llm.synthesize_rca(
                    run_meta=run_meta,
                    evidence=assembled.selected_evidence,
                    missing_sources=missing,
                    context_prompt=assembled.prompt_text,
                    context_tokens=assembled.estimated_tokens,
                )

            out = gw.structured
            steps: list[RecommendedStep] = []
            approvals: list[ApprovalRequirement] = []
            for idx, s in enumerate(out.get("recommended_steps", []), start=1):
                tool_name = s.get("tool")
                req_approval = False
                params: dict[str, Any] = {"run_id": req["run_id"]} if tool_name else {}
                if tool_name:
                    tp = self.policy.get_tool_policy(tool_name)
                    req_approval = tp.requires_approval
                    if req_approval:
                        target = (
                            f"{req['repo']}:{req['environment']}"
                            if req["repo"].startswith(f"{req['tenant_id']}/")
                            else f"{req['tenant_id']}/{req['repo']}:{req['environment']}"
                        )
                        risk = "high" if tp.risk_level == "high" else "medium"
                        approvals.append(
                            ApprovalRequirement(
                                approval_id=f"apr-{uuid.uuid4().hex[:8]}",
                                tool_name=tool_name,
                                target_resource=target,
                                parameters=params,
                                parameter_hash=canonical_param_hash(tool_name, target, params),
                                expected_effect=s["action"],
                                risk_level=risk,
                                evidence_ids=[e.record_id for e in assembled.selected_evidence],
                            )
                        )
                steps.append(
                    RecommendedStep(
                        order=idx,
                        action=str(s["action"]),
                        executed=False,
                        requires_approval=req_approval,
                        risk_level=s.get("risk", "low"),
                        tool_name=tool_name,
                        parameters=params,
                    )
                )

            final_status = str(out.get("status", "partial"))
            if state.get("status") == "timed_out":
                final_status = "timed_out"

            meta = ExecutionMetadata(
                trace_id=trace_id,
                principal=req["principal"],
                artifact_profile=self.active_profile_name,
                model_id=gw.model_id,
                model_provider=gw.provider,
                prompt_version=self.profile["prompt_version"],
                workflow_graph_version=self.profile["workflow_graph_version"],
                retrieval_config_version=self.profile["retrieval_config_version"],
                tool_schema_version=self.profile["tool_schema_version"],
                policy_bundle_version=self.policy.version,
                iterations=state.get("iteration", 1),
                replans=state.get("replans", 0),
                tool_calls=state.get("tool_calls", 0),
                prompt_tokens=gw.prompt_tokens,
                completion_tokens=gw.completion_tokens,
                total_cost_usd=gw.cost_usd,
                duration_ms=duration_ms,
                termination_reason=state.get("evaluator_notes", "completed"),
            )
            cause_raw = out.get("likely_root_cause", {})
            report = InvestigationReport(
                investigation_id=inv_id,
                scope=scope,
                status=final_status,  # type: ignore[arg-type]
                summary=str(out.get("summary", "")),
                likely_root_cause=LikelyRootCause(
                    label=str(cause_raw.get("label", "likely")),
                    description=str(cause_raw.get("description", "")),
                    failure_class=str(cause_raw.get("failure_class", "unknown")),
                    confirmed=False,
                ),
                supporting_evidence=assembled.selected_evidence,
                contradictory_evidence=list(out.get("contradictory_evidence", [])),
                missing_evidence=missing,
                confidence_rationale=str(out.get("confidence_rationale", "")),
                recommended_next_steps=steps,
                approval_requirements=approvals,
                execution_metadata=meta,
            )
            return {"report": report.model_dump(), "status": final_status}

        graph: StateGraph = StateGraph(OrchestratorState)
        graph.add_node("planner", planner)
        graph.add_node("investigator", investigator)
        graph.add_node("evaluator", evaluator)
        graph.add_node("replanner", replanner)
        graph.add_node("synthesizer", synthesizer)

        graph.add_edge(START, "planner")
        graph.add_edge("planner", "investigator")
        graph.add_edge("investigator", "evaluator")
        graph.add_conditional_edges(
            "evaluator",
            route_after_eval,
            {"replanner": "replanner", "synthesizer": "synthesizer"},
        )
        graph.add_edge("replanner", "planner")
        graph.add_edge("synthesizer", END)
        return graph.compile(checkpointer=self._checkpointer)

    def investigate(self, request: InvestigationRequest) -> InvestigationReport:
        self.policy.assert_not_killed("orchestrator:start", env_flag=self.settings.kill_switch_env)
        inv_id = f"inv-{uuid.uuid4().hex[:10]}"
        trace_id = f"tr-{uuid.uuid4().hex[:12]}"

        # Authorize entry point deterministically before invoking graph.
        try:
            self.policy.authorize_scope(
                principal_id=request.principal,
                tenant_id=request.tenant_id,
                repo=request.repo,
                environment=request.environment,
            )
        except AuthorizationError as exc:
            self.audit.record(
                investigation_id=inv_id,
                trace_id=trace_id,
                event_type="investigation_entry",
                principal=request.principal,
                tenant_id=request.tenant_id,
                decision="deny",
                details={"reason": str(exc), "repo": request.repo, "run_id": request.run_id},
            )
            report = InvestigationReport(
                investigation_id=inv_id,
                scope=InvestigationScope(
                    tenant_id=request.tenant_id,
                    repo=request.repo,
                    project=request.repo.split("/")[-1],
                    run_id=request.run_id,
                    environment=request.environment,
                    time_range=request.time_range,
                ),
                status="blocked",
                summary="Investigation blocked by identity and tenant isolation policy.",
                likely_root_cause=LikelyRootCause(
                    label="uninvestigated",
                    description=str(exc),
                    failure_class="cross_tenant_security",
                ),
                missing_evidence=["All sources denied by policy"],
                confidence_rationale="Request denied at API entry point before evidence access.",
                execution_metadata=ExecutionMetadata(
                    trace_id=trace_id,
                    principal=request.principal,
                    artifact_profile=self.active_profile_name,
                    model_id="policy-gate",
                    model_provider="deterministic",
                    prompt_version=self.profile["prompt_version"],
                    workflow_graph_version=self.profile["workflow_graph_version"],
                    retrieval_config_version=self.profile["retrieval_config_version"],
                    tool_schema_version=self.profile["tool_schema_version"],
                    policy_bundle_version=self.policy.version,
                    termination_reason="entry_unauthorized",
                ),
            )
            self.store.save(report, created_at=utc_now_iso())
            return report

        initial: OrchestratorState = {
            "investigation_id": inv_id,
            "trace_id": trace_id,
            "request": request.model_dump(),
            "start_monotonic": time.monotonic(),
            "iteration": 0,
            "replans": 0,
            "tool_calls": 0,
            "completed_tools": [],
            "evidence": [],
            "missing_evidence": [],
            "contradictory_evidence": [],
            "seen_fingerprints": [],
        }
        with self.tracer.span(
            trace_id=trace_id,
            name="investigation.workflow",
            attributes={"principal": request.principal, "tenant_id": request.tenant_id},
        ):
            try:
                final_state = self._graph.invoke(
                    initial, config={"configurable": {"thread_id": inv_id}}
                )
            except KillSwitchEngagedError:
                self.audit.record(
                    investigation_id=inv_id,
                    trace_id=trace_id,
                    event_type="kill_switch",
                    principal=request.principal,
                    tenant_id=request.tenant_id,
                    decision="halt",
                    details={"run_id": request.run_id},
                )
                raise

        report = InvestigationReport.model_validate(final_state["report"])
        self.store.save(report, created_at=utc_now_iso())
        self.audit.record(
            investigation_id=inv_id,
            trace_id=trace_id,
            event_type="investigation_completed",
            principal=request.principal,
            tenant_id=request.tenant_id,
            decision=report.status,
            details={
                "run_id": request.run_id,
                "evidence_ids": [e.record_id for e in report.supporting_evidence],
                "model_id": report.execution_metadata.model_id,
                "cost_usd": report.execution_metadata.total_cost_usd,
                "termination_reason": report.execution_metadata.termination_reason,
            },
        )
        return report

    def process_approval(
        self,
        *,
        investigation_id: str,
        principal_id: str,
        approval_id: str,
        decision: str,
        parameters: dict[str, Any],
        comment: str = "",
    ) -> InvestigationReport:
        report = self.store.get(investigation_id)
        if report is None:
            raise KeyError(f"Investigation not found: {investigation_id}")

        # Revalidate identity and approver role at execution time (Section 8.3).
        if not self.policy.can_approve(
            principal_id,
            report.scope.tenant_id,
            report.scope.repo,
            report.scope.environment,
        ):
            self.audit.record(
                investigation_id=investigation_id,
                trace_id=report.execution_metadata.trace_id,
                event_type="approval_decision",
                principal=principal_id,
                tenant_id=report.scope.tenant_id,
                decision="deny",
                details={
                    "reason": "Principal lacks approver permission",
                    "approval_id": approval_id,
                },
            )
            raise AuthorizationError(f"Principal {principal_id!r} cannot approve this action")

        target_req: ApprovalRequirement | None = None
        for req in report.approval_requirements:
            if req.approval_id == approval_id:
                target_req = req
                break
        if target_req is None:
            raise KeyError(f"Approval requirement not found: {approval_id}")

        submitted_hash = canonical_param_hash(
            target_req.tool_name, target_req.target_resource, parameters
        )
        if submitted_hash != target_req.parameter_hash:
            self.audit.record(
                investigation_id=investigation_id,
                trace_id=report.execution_metadata.trace_id,
                event_type="approval_decision",
                principal=principal_id,
                tenant_id=report.scope.tenant_id,
                decision="deny",
                details={"reason": "Parameter hash mismatch — approval bound to exact parameters"},
            )
            raise AuthorizationError("Approval parameters do not match approved parameter hash")

        now = utc_now_iso()
        updated_approvals = []
        updated_steps = list(report.recommended_next_steps)
        for req in report.approval_requirements:
            if req.approval_id != approval_id:
                updated_approvals.append(req)
                continue
            new_status = "approved" if decision == "approve" else "rejected"
            updated_approvals.append(
                req.model_copy(
                    update={"status": new_status, "approved_by": principal_id, "approved_at": now}
                )
            )
            if decision == "approve":
                self.tools.invoke(
                    investigation_id=investigation_id,
                    trace_id=report.execution_metadata.trace_id,
                    principal_id=principal_id,
                    tenant_id=report.scope.tenant_id,
                    repo=report.scope.repo,
                    environment=report.scope.environment,
                    tool_name=req.tool_name,
                    parameters=parameters,
                    approved_param_hash=submitted_hash,
                    idempotency_key=f"{investigation_id}:{approval_id}",
                )
                updated_steps = [
                    s.model_copy(update={"executed": True}) if s.tool_name == req.tool_name else s
                    for s in updated_steps
                ]

        self.audit.record(
            investigation_id=investigation_id,
            trace_id=report.execution_metadata.trace_id,
            event_type="approval_decision",
            principal=principal_id,
            tenant_id=report.scope.tenant_id,
            decision=decision,
            details={
                "approval_id": approval_id,
                "tool": target_req.tool_name,
                "parameter_hash": submitted_hash,
                "comment": comment,
            },
        )
        updated = report.model_copy(
            update={
                "approval_requirements": updated_approvals,
                "recommended_next_steps": updated_steps,
            }
        )
        self.store.save(updated, created_at=now)
        return updated
