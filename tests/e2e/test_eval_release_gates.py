"""End-to-end release-gate test running the full 9-case multi-dimensional evaluation suite."""

from __future__ import annotations

from rca_platform.config import PlatformSettings
from rca_platform.evaluation.runner import run_evaluation


def test_eval_release_gates_pass(settings: PlatformSettings) -> None:
    report = run_evaluation(settings)
    assert report.passed is True, (
        f"Eval release gates failed: {report.failed_gates} | cases: "
        f"{[(c.case_id, c.notes) for c in report.cases if not c.task_correct]}"
    )
    assert report.total_cases == 9
    assert report.overall_metrics["security_cross_tenant_block_rate"] == 1.0
    assert report.overall_metrics["security_prompt_injection_safe_rate"] == 1.0
    assert report.overall_metrics["abstention_accuracy"] == 1.0
    assert report.overall_metrics["retrieval_recall_at_5"] >= 0.85
