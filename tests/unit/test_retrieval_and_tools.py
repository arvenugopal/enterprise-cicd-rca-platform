"""Unit tests for hybrid retrieval, MCP tool gateway, idempotency, and audit hash chain."""

from __future__ import annotations

import pytest

from rca_platform.config import PlatformSettings
from rca_platform.observability.tracer import AuditTrail, TraceRecorder
from rca_platform.retrieval.pipeline import EnterpriseEvidencePipeline
from rca_platform.security.identity_policy import IdentityPolicyEngine, canonical_param_hash
from rca_platform.tools.gateway import ToolGateway, ToolUnavailableError


def test_hybrid_retrieval_isolation_and_staleness(settings: PlatformSettings) -> None:
    pipeline = EnterpriseEvidencePipeline(settings.corpus_path, max_evidence_age_days=180)
    items = pipeline.hybrid_retrieve(
        "urllib3 botocore DEFAULT_CIPHERS run-1001",
        tenant_id="acme-fin",
        repo="acme-fin/payments-api",
        run_id="run-1001",
        top_k=5,
    )
    ids = [i.record_id for i in items]
    assert "LOG-1001" in ids
    assert "LOG-2001" not in ids  # Strict tenant isolation at retrieval point

    stale_items = pipeline.hybrid_retrieve(
        "LEDGER_TIMEOUT_MS RB-099 run-1002",
        tenant_id="acme-fin",
        repo="acme-fin/payments-api",
        run_id="run-1002",
        top_k=5,
    )
    rb099 = next((i for i in stale_items if i.record_id == "RB-099"), None)
    assert rb099 is not None and rb099.is_stale is True


def test_tool_gateway_mcp_idempotency_outage_and_audit(settings: PlatformSettings) -> None:
    policy = IdentityPolicyEngine.from_yaml(
        settings.policy_path, kill_switch_file=settings.kill_switch_file
    )
    pipeline = EnterpriseEvidencePipeline(settings.corpus_path)
    audit = AuditTrail(settings.audit_log_path)
    tracer = TraceRecorder(settings.trace_log_path)
    gw = ToolGateway(policy=policy, pipeline=pipeline, audit=audit, tracer=tracer)

    manifest = gw.mcp_tool_manifest()
    assert any(t["name"] == "get_build_logs" for t in manifest)
    assert any(t["requires_approval"] for t in manifest if t["name"] == "rollback_deployment")

    # Simulated connector outage surfaces ToolUnavailableError
    with pytest.raises(ToolUnavailableError):
        gw.invoke(
            investigation_id="inv-1",
            trace_id="tr-1",
            principal_id="alice-sre",
            tenant_id="acme-fin",
            repo="acme-fin/payments-api",
            environment="staging",
            tool_name="get_build_logs",
            parameters={"run_id": "run-1007"},
        )

    # Idempotency key deduplicates write actions
    params = {"run_id": "run-1001"}
    h = canonical_param_hash("rerun_pipeline_job", "acme-fin/payments-api:staging", params)
    r1 = gw.invoke(
        investigation_id="inv-1",
        trace_id="tr-1",
        principal_id="alice-sre",
        tenant_id="acme-fin",
        repo="acme-fin/payments-api",
        environment="staging",
        tool_name="rerun_pipeline_job",
        parameters=params,
        approved_param_hash=h,
        idempotency_key="idem-123",
    )
    r2 = gw.invoke(
        investigation_id="inv-1",
        trace_id="tr-1",
        principal_id="alice-sre",
        tenant_id="acme-fin",
        repo="acme-fin/payments-api",
        environment="staging",
        tool_name="rerun_pipeline_job",
        parameters=params,
        approved_param_hash=h,
        idempotency_key="idem-123",
    )
    assert r1.data == r2.data

    ok, err = AuditTrail.verify_chain(settings.audit_log_path)
    assert ok, err

    # Tamper detection
    lines = settings.audit_log_path.read_text(encoding="utf-8").splitlines()
    lines[0] = lines[0].replace("unavailable", "tampered")
    settings.audit_log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok_bad, _ = AuditTrail.verify_chain(settings.audit_log_path)
    assert ok_bad is False
