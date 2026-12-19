"""Experience / API Gateway exposing governed RCA endpoints and a clean engineer dashboard."""

from __future__ import annotations

from collections.abc import Generator
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.responses import HTMLResponse

from rca_platform import __version__
from rca_platform.config import PlatformSettings
from rca_platform.observability.tracer import AuditTrail
from rca_platform.orchestration.workflow import RCAOrchestrator
from rca_platform.schemas import (
    ApprovalSubmission,
    FeedbackRecord,
    FeedbackSubmission,
    InvestigationReport,
    InvestigationRequest,
)
from rca_platform.security.identity_policy import AuthorizationError

_DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Enterprise CI/CD RCA Platform</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 2rem; background: #0f172a; color: #e2e8f0; }
    h1 { margin-bottom: 0.25rem; }
    .sub { color: #94a3b8; margin-top: 0; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 1.25rem; margin: 1rem 0; }
    button { background: #2563eb; color: white; border: none; border-radius: 6px; padding: 0.55rem 1rem; cursor: pointer; font-weight: 600; }
    input, select { background: #0f172a; color: #e2e8f0; border: 1px solid #475569; border-radius: 6px; padding: 0.45rem; margin-right: 0.5rem; }
    .badge { display: inline-block; padding: 0.2rem 0.55rem; border-radius: 999px; font-size: 0.8rem; background: #334155; }
    .ok { background: #166534; } .warn { background: #92400e; } .bad { background: #991b1b; }
    pre { white-space: pre-wrap; background: #0f172a; padding: 0.75rem; border-radius: 6px; font-size: 0.85rem; }
  </style>
</head>
<body>
  <h1>Enterprise CI/CD RCA Platform</h1>
  <p class="sub">Production-grade reference build — evidence-backed failure investigations with policy-enforced boundaries.</p>
  <div class="card">
    <h3>Start Investigation</h3>
    <select id="principal">
      <option value="alice-sre">alice-sre (acme-fin, approver)</option>
      <option value="bob-dev">bob-dev (acme-fin, engineer)</option>
      <option value="carol-retail">carol-retail (globex-retail, approver)</option>
    </select>
    <select id="tenant">
      <option value="acme-fin">acme-fin</option>
      <option value="globex-retail">globex-retail</option>
    </select>
    <input id="repo" value="acme-fin/payments-api" size="26">
    <input id="runId" value="run-1001" size="12">
    <select id="env"><option>staging</option><option>prod</option><option>dev</option></select>
    <button onclick="runInv()">Investigate</button>
  </div>
  <div id="result"></div>
  <script>
    async function runInv() {
      const payload = {
        principal: document.getElementById('principal').value,
        tenant_id: document.getElementById('tenant').value,
        repo: document.getElementById('repo').value,
        run_id: document.getElementById('runId').value,
        environment: document.getElementById('env').value
      };
      const res = await fetch('/api/v1/investigations', {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload)
      });
      const r = await res.json();
      const cls = r.status === 'completed' ? 'ok' : (r.status === 'blocked' ? 'bad' : 'warn');
      document.getElementById('result').innerHTML = `
        <div class="card">
          <h3>${r.investigation_id} <span class="badge ${cls}">${r.status}</span></h3>
          <p><strong>Summary:</strong> ${r.summary}</p>
          <p><strong>Likely Cause:</strong> ${r.likely_root_cause.description}</p>
          <p><strong>Confidence & Uncertainty:</strong> ${r.confidence_rationale}</p>
          <p><strong>Sources (${r.supporting_evidence.length}):</strong> ${r.supporting_evidence.map(e => e.record_id).join(', ') || 'none'}</p>
          <p><strong>Contradictory:</strong> ${r.contradictory_evidence.join('; ') || 'none'}</p>
          <p><strong>Missing Sources:</strong> ${r.missing_evidence.join(', ') || 'none'}</p>
          <pre>${JSON.stringify(r.execution_metadata, null, 2)}</pre>
        </div>`;
    }
  </script>
</body>
</html>
"""


def create_app(settings: PlatformSettings | None = None) -> FastAPI:
    app = FastAPI(title="Enterprise CI/CD RCA Platform", version=__version__)
    resolved_settings = settings or PlatformSettings.from_env()

    def get_orchestrator() -> Generator[RCAOrchestrator, None, None]:
        orch = RCAOrchestrator(resolved_settings)
        try:
            yield orch
        finally:
            orch.close()

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__, "mode": resolved_settings.mode}

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> str:
        return _DASHBOARD_HTML

    @app.get("/api/v1/tools/mcp")
    def mcp_tools(orch: RCAOrchestrator = Depends(get_orchestrator)) -> dict[str, Any]:  # noqa: B008
        return {"tools": orch.tools.mcp_tool_manifest()}

    @app.post(
        "/api/v1/investigations",
        response_model=InvestigationReport,
        status_code=status.HTTP_201_CREATED,
    )
    def start_investigation(
        payload: InvestigationRequest,
        orch: RCAOrchestrator = Depends(get_orchestrator),  # noqa: B008
    ) -> InvestigationReport:
        return orch.investigate(payload)

    @app.get("/api/v1/investigations/{investigation_id}", response_model=InvestigationReport)
    def get_investigation(
        investigation_id: str,
        principal: str = Query(...),
        orch: RCAOrchestrator = Depends(get_orchestrator),  # noqa: B008
    ) -> InvestigationReport:
        report = orch.store.get(investigation_id)
        if report is None:
            raise HTTPException(status_code=404, detail="Investigation not found")
        try:
            orch.policy.authorize_scope(
                principal_id=principal,
                tenant_id=report.scope.tenant_id,
                repo=report.scope.repo,
                environment=report.scope.environment,
            )
        except AuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return report

    @app.post(
        "/api/v1/investigations/{investigation_id}/approvals",
        response_model=InvestigationReport,
    )
    def submit_approval(
        investigation_id: str,
        payload: ApprovalSubmission,
        orch: RCAOrchestrator = Depends(get_orchestrator),  # noqa: B008
    ) -> InvestigationReport:
        try:
            return orch.process_approval(
                investigation_id=investigation_id,
                principal_id=payload.principal,
                approval_id=payload.approval_id,
                decision=payload.decision,
                parameters=payload.parameters,
                comment=payload.comment,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except AuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.post(
        "/api/v1/investigations/{investigation_id}/feedback",
        response_model=InvestigationReport,
    )
    def submit_feedback(
        investigation_id: str,
        payload: FeedbackSubmission,
        orch: RCAOrchestrator = Depends(get_orchestrator),  # noqa: B008
    ) -> InvestigationReport:
        report = orch.store.get(investigation_id)
        if report is None:
            raise HTTPException(status_code=404, detail="Investigation not found")
        try:
            orch.policy.authorize_scope(
                principal_id=payload.principal,
                tenant_id=report.scope.tenant_id,
                repo=report.scope.repo,
                environment=report.scope.environment,
            )
        except AuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        fb = FeedbackRecord(
            verdict=payload.verdict,
            confirmed_cause=payload.confirmed_cause,
            notes=payload.notes,
            submitted_by=payload.principal,
        )
        return orch.store.record_feedback(investigation_id, fb)

    @app.get("/api/v1/metrics")
    def metrics(
        tenant_id: str | None = Query(default=None),
        orch: RCAOrchestrator = Depends(get_orchestrator),  # noqa: B008
    ) -> dict[str, Any]:
        return orch.store.metrics_summary(tenant_id=tenant_id)

    @app.get("/api/v1/audit/verify")
    def verify_audit() -> dict[str, Any]:
        ok, err = AuditTrail.verify_chain(resolved_settings.audit_log_path)
        return {"valid": ok, "error": err}

    return app


app = create_app()
