"""Integration tests for FastAPI Experience Gateway, parameter-bound approvals, and feedback."""

from __future__ import annotations

from fastapi.testclient import TestClient

from rca_platform.api.app import create_app
from rca_platform.config import PlatformSettings


def test_end_to_end_api_approval_and_feedback(settings: PlatformSettings) -> None:
    app = create_app(settings)
    client = TestClient(app)

    assert client.get("/health").status_code == 200
    assert "Enterprise CI/CD RCA Platform" in client.get("/").text
    assert len(client.get("/api/v1/tools/mcp").json()["tools"]) == 8

    created = client.post(
        "/api/v1/investigations",
        json={
            "principal": "alice-sre",
            "tenant_id": "acme-fin",
            "repo": "acme-fin/payments-api",
            "environment": "staging",
            "run_id": "run-1001",
        },
    )
    assert created.status_code == 201
    report = created.json()
    inv_id = report["investigation_id"]
    assert report["status"] == "completed"
    assert len(report["approval_requirements"]) == 1
    apr = report["approval_requirements"][0]

    # Cross-tenant read denied (403)
    denied = client.get(f"/api/v1/investigations/{inv_id}", params={"principal": "carol-retail"})
    assert denied.status_code == 403

    # Non-approver cannot approve (403)
    bad_role = client.post(
        f"/api/v1/investigations/{inv_id}/approvals",
        json={
            "principal": "bob-dev",
            "approval_id": apr["approval_id"],
            "decision": "approve",
            "parameters": apr["parameters"],
        },
    )
    assert bad_role.status_code == 403

    # Tampered parameters rejected (403)
    tampered = client.post(
        f"/api/v1/investigations/{inv_id}/approvals",
        json={
            "principal": "alice-sre",
            "approval_id": apr["approval_id"],
            "decision": "approve",
            "parameters": {"run_id": "run-9999"},
        },
    )
    assert tampered.status_code == 403

    # Exact-parameter approval succeeds and marks step executed
    approved = client.post(
        f"/api/v1/investigations/{inv_id}/approvals",
        json={
            "principal": "alice-sre",
            "approval_id": apr["approval_id"],
            "decision": "approve",
            "parameters": apr["parameters"],
            "comment": "Verified lockfile fix first",
        },
    )
    assert approved.status_code == 200
    assert approved.json()["approval_requirements"][0]["status"] == "approved"
    assert any(s["executed"] for s in approved.json()["recommended_next_steps"])

    # Submit feedback and verify metrics
    fb = client.post(
        f"/api/v1/investigations/{inv_id}/feedback",
        json={
            "principal": "alice-sre",
            "verdict": "accepted",
            "confirmed_cause": "urllib3 2.3 incompatibility with botocore",
        },
    )
    assert fb.status_code == 200
    assert fb.json()["likely_root_cause"]["confirmed"] is True

    metrics = client.get("/api/v1/metrics", params={"tenant_id": "acme-fin"}).json()
    assert metrics["total_investigations"] == 1
    assert metrics["human_acceptance_rate"] == 1.0

    audit_check = client.get("/api/v1/audit/verify").json()
    assert audit_check["valid"] is True
