"""Observability (traces, structured logs, metrics) and SHA-256 hash-chained audit logging."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from rca_platform.schemas import utc_now_iso
from rca_platform.security.redactor import redact_secrets

GENESIS_HASH = "0" * 64


def _sha256_canonical(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class AuditTrail:
    """Append-only SHA-256 hash-chained JSONL audit log with secret redaction."""

    def __init__(self, log_path: Path) -> None:
        self.log_path = log_path
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._seq = 0
        self._prev_hash = GENESIS_HASH
        if self.log_path.exists():
            lines = [ln for ln in self.log_path.read_text(encoding="utf-8").splitlines() if ln]
            if lines:
                last = json.loads(lines[-1])
                self._seq = int(last["seq"])
                self._prev_hash = str(last["entry_hash"])

    def record(
        self,
        *,
        investigation_id: str,
        trace_id: str,
        event_type: str,
        principal: str,
        tenant_id: str,
        decision: str,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self._seq += 1
        sanitized_str, redactions = redact_secrets(json.dumps(details or {}, sort_keys=True))
        body: dict[str, Any] = {
            "seq": self._seq,
            "timestamp": utc_now_iso(),
            "investigation_id": investigation_id,
            "trace_id": trace_id,
            "event_type": event_type,
            "principal": principal,
            "tenant_id": tenant_id,
            "decision": decision,
            "redactions": redactions,
            "details": json.loads(sanitized_str),
            "prev_hash": self._prev_hash,
        }
        entry_hash = _sha256_canonical(body)
        full = {**body, "entry_hash": entry_hash}
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(full) + "\n")
        self._prev_hash = entry_hash
        return full

    @staticmethod
    def verify_chain(log_path: Path) -> tuple[bool, str | None]:
        if not log_path.exists():
            return False, f"Audit log missing: {log_path}"
        expected_prev = GENESIS_HASH
        expected_seq = 1
        for line_no, raw in enumerate(log_path.read_text(encoding="utf-8").splitlines(), start=1):
            if not raw.strip():
                continue
            data = json.loads(raw)
            if data.get("seq") != expected_seq:
                return False, f"Line {line_no}: seq mismatch"
            if data.get("prev_hash") != expected_prev:
                return False, f"Line {line_no}: prev_hash mismatch"
            stored = data.pop("entry_hash", None)
            if stored != _sha256_canonical(data):
                return False, f"Line {line_no}: entry_hash mismatch (tampered)"
            expected_prev = stored
            expected_seq += 1
        return True, None


class TraceRecorder:
    """Writes OpenTelemetry-compatible spans at evidence, tool, model, and approval boundaries."""

    def __init__(self, trace_path: Path) -> None:
        self.trace_path = trace_path
        self.trace_path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def span(
        self,
        *,
        trace_id: str,
        name: str,
        attributes: dict[str, Any] | None = None,
    ) -> Generator[dict[str, Any], None, None]:
        start = time.perf_counter()
        attrs: dict[str, Any] = dict(attributes or {})
        status = "ok"
        try:
            yield attrs
        except Exception as exc:
            status = "error"
            attrs["error_type"] = type(exc).__name__
            attrs["error_message"] = str(exc)[:200]
            raise
        finally:
            duration_ms = round((time.perf_counter() - start) * 1000.0, 2)
            sanitized, _ = redact_secrets(json.dumps(attrs, sort_keys=True))
            record = {
                "timestamp": utc_now_iso(),
                "trace_id": trace_id,
                "span_name": name,
                "status": status,
                "duration_ms": duration_ms,
                "attributes": json.loads(sanitized),
            }
            with self.trace_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record) + "\n")
