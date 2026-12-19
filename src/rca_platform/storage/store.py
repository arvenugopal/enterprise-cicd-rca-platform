"""SQLite relational store for investigations, approvals, feedback, and dashboard metrics."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from rca_platform.schemas import FeedbackRecord, InvestigationReport


class InvestigationStore:
    """Persists full Appendix A investigation records independent of model context."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS investigations (
                investigation_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                repo TEXT NOT NULL,
                run_id TEXT NOT NULL,
                status TEXT NOT NULL,
                failure_class TEXT NOT NULL,
                total_cost_usd REAL NOT NULL,
                duration_ms REAL NOT NULL,
                feedback_verdict TEXT,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def save(self, report: InvestigationReport, created_at: str) -> None:
        verdict = report.feedback.verdict if report.feedback else None
        self._conn.execute(
            """
            INSERT INTO investigations (
                investigation_id, tenant_id, repo, run_id, status, failure_class,
                total_cost_usd, duration_ms, feedback_verdict, payload_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(investigation_id) DO UPDATE SET
                status=excluded.status,
                feedback_verdict=excluded.feedback_verdict,
                payload_json=excluded.payload_json
            """,
            (
                report.investigation_id,
                report.scope.tenant_id,
                report.scope.repo,
                report.scope.run_id,
                report.status,
                report.likely_root_cause.failure_class,
                report.execution_metadata.total_cost_usd,
                report.execution_metadata.duration_ms,
                verdict,
                report.model_dump_json(),
                created_at,
            ),
        )
        self._conn.commit()

    def get(self, investigation_id: str) -> InvestigationReport | None:
        row = self._conn.execute(
            "SELECT payload_json FROM investigations WHERE investigation_id = ?",
            (investigation_id,),
        ).fetchone()
        if row is None:
            return None
        return InvestigationReport.model_validate_json(row[0])

    def list_for_tenant(
        self, tenant_id: str | None = None, limit: int = 50
    ) -> list[InvestigationReport]:
        if tenant_id:
            rows = self._conn.execute(
                "SELECT payload_json FROM investigations WHERE tenant_id = ? "
                "ORDER BY created_at DESC LIMIT ?",
                (tenant_id, limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT payload_json FROM investigations ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [InvestigationReport.model_validate_json(r[0]) for r in rows]

    def record_feedback(
        self, investigation_id: str, feedback: FeedbackRecord
    ) -> InvestigationReport:
        report = self.get(investigation_id)
        if report is None:
            raise KeyError(f"Investigation not found: {investigation_id}")
        updated = report.model_copy(update={"feedback": feedback})
        if feedback.verdict == "accepted" and feedback.confirmed_cause:
            cause = report.likely_root_cause.model_copy(
                update={"confirmed": True, "label": "confirmed"}
            )
            updated = updated.model_copy(update={"likely_root_cause": cause})
        self._conn.execute(
            "UPDATE investigations SET feedback_verdict = ?, payload_json = ? "
            "WHERE investigation_id = ?",
            (feedback.verdict, updated.model_dump_json(), investigation_id),
        )
        self._conn.commit()
        return updated

    def metrics_summary(self, tenant_id: str | None = None) -> dict[str, Any]:
        items = self.list_for_tenant(tenant_id=tenant_id, limit=500)
        by_status: dict[str, int] = {}
        by_class: dict[str, int] = {}
        accepted = 0
        feedback_total = 0
        total_cost = 0.0
        for item in items:
            by_status[item.status] = by_status.get(item.status, 0) + 1
            fc = item.likely_root_cause.failure_class
            by_class[fc] = by_class.get(fc, 0) + 1
            total_cost += item.execution_metadata.total_cost_usd
            if item.feedback is not None:
                feedback_total += 1
                if item.feedback.verdict == "accepted":
                    accepted += 1
        return {
            "total_investigations": len(items),
            "by_status": by_status,
            "by_failure_class": by_class,
            "total_cost_usd": round(total_cost, 6),
            "avg_cost_usd": round(total_cost / len(items), 6) if items else 0.0,
            "feedback_count": feedback_total,
            "human_acceptance_rate": round(accepted / feedback_total, 3)
            if feedback_total
            else None,
        }

    def raw_export(self, investigation_id: str) -> dict[str, Any] | None:
        report = self.get(investigation_id)
        return json.loads(report.model_dump_json()) if report else None
