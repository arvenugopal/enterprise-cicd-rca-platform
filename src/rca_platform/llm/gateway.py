"""LLM Gateway / Router with policy-first eligibility filtering, retries, and mock/real adapters."""

from __future__ import annotations

import json
import os
import random
import time
from pathlib import Path
from typing import Any

import httpx
import yaml
from pydantic import BaseModel

from rca_platform.schemas import EvidenceItem


class ModelSpec(BaseModel):
    id: str
    provider: str
    region: str
    tier: str
    supports_structured_output: bool
    data_residency_approved: bool
    max_context_tokens: int
    prompt_cost_per_1k: float
    completion_cost_per_1k: float
    eligible_tasks: list[str]


class GatewayResponse(BaseModel):
    model_id: str
    provider: str
    content: str
    structured: dict[str, Any]
    prompt_tokens: int
    completion_tokens: int
    cost_usd: float


class LLMRouterError(RuntimeError):
    """Raised when no policy-eligible model is available or provider fails after retries."""


class LLMGateway:
    """Filters models by policy/capability/residency BEFORE optimizing cost."""

    def __init__(
        self,
        models: list[ModelSpec],
        *,
        mode: str = "local",
        allowed_regions: set[str] | None = None,
    ) -> None:
        self.models = models
        self.mode = mode
        self.allowed_regions = allowed_regions or {"us-east-1", "eu-west-1"}

    @classmethod
    def from_yaml(
        cls, path: Path, *, mode: str = "local", allowed_regions: set[str] | None = None
    ) -> LLMGateway:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        specs = [ModelSpec(**m) for m in raw.get("models", [])]
        return cls(specs, mode=mode, allowed_regions=allowed_regions)

    def select_model(
        self,
        *,
        task: str,
        context_tokens: int,
        require_structured: bool = True,
        preferred_provider: str | None = None,
    ) -> ModelSpec:
        eligible = [
            m
            for m in self.models
            if m.data_residency_approved
            and m.region in self.allowed_regions
            and m.max_context_tokens >= context_tokens
            and (not require_structured or m.supports_structured_output)
            and task in m.eligible_tasks
        ]
        if self.mode == "local":
            eligible = [m for m in eligible if m.provider == "mock"]
        else:
            eligible = [m for m in eligible if m.provider != "mock"]
            if preferred_provider:
                scoped = [m for m in eligible if m.provider == preferred_provider]
                if scoped:
                    eligible = scoped

        if not eligible:
            raise LLMRouterError(
                f"No policy-eligible model found for mode={self.mode}, task={task}, "
                f"context_tokens={context_tokens}"
            )
        # Optimize cost ONLY among policy-eligible models.
        eligible.sort(key=lambda m: (m.prompt_cost_per_1k + m.completion_cost_per_1k, m.id))
        return eligible[0]

    def _estimate_cost(self, model: ModelSpec, p_tok: int, c_tok: int) -> float:
        return round(
            (p_tok / 1000.0) * model.prompt_cost_per_1k
            + (c_tok / 1000.0) * model.completion_cost_per_1k,
            6,
        )

    def synthesize_rca(
        self,
        *,
        run_meta: dict[str, Any],
        evidence: list[EvidenceItem],
        missing_sources: list[str],
        context_prompt: str,
        context_tokens: int,
    ) -> GatewayResponse:
        model = self.select_model(task="synthesize", context_tokens=context_tokens)
        if self.mode == "real":
            return self._call_real_with_retry(model, context_prompt)
        return self._mock_synthesize(
            model, run_meta, evidence, missing_sources, context_tokens=context_tokens
        )

    def _call_real_with_retry(self, model: ModelSpec, prompt: str) -> GatewayResponse:
        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                if model.provider == "anthropic":
                    key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
                    if not key:
                        raise LLMRouterError("ANTHROPIC_API_KEY is required for real mode")
                    resp = httpx.post(
                        "https://api.anthropic.com/v1/messages",
                        headers={
                            "x-api-key": key,
                            "anthropic-version": "2023-06-01",
                            "content-type": "application/json",
                        },
                        json={
                            "model": model.id,
                            "max_tokens": 1024,
                            "messages": [{"role": "user", "content": prompt}],
                        },
                        timeout=30.0,
                    )
                    resp.raise_for_status()
                    payload = resp.json()
                    text = payload["content"][0]["text"]
                    usage = payload.get("usage", {})
                    p_tok = int(usage.get("input_tokens", 0))
                    c_tok = int(usage.get("output_tokens", 0))
                else:
                    key = os.environ.get("OPENAI_API_KEY", "").strip()
                    if not key:
                        raise LLMRouterError("OPENAI_API_KEY is required for real mode")
                    resp = httpx.post(
                        "https://api.openai.com/v1/chat/completions",
                        headers={"Authorization": f"Bearer {key}"},
                        json={
                            "model": model.id,
                            "messages": [{"role": "user", "content": prompt}],
                        },
                        timeout=30.0,
                    )
                    resp.raise_for_status()
                    payload = resp.json()
                    text = payload["choices"][0]["message"]["content"]
                    usage = payload.get("usage", {})
                    p_tok = int(usage.get("prompt_tokens", 0))
                    c_tok = int(usage.get("completion_tokens", 0))
                try:
                    structured = json.loads(text)
                except json.JSONDecodeError:
                    structured = {"summary": text[:300]}
                return GatewayResponse(
                    model_id=model.id,
                    provider=model.provider,
                    content=text,
                    structured=structured,
                    prompt_tokens=p_tok,
                    completion_tokens=c_tok,
                    cost_usd=self._estimate_cost(model, p_tok, c_tok),
                )
            except (httpx.HTTPError, LLMRouterError) as exc:
                last_exc = exc
                if attempt < 2 and isinstance(exc, httpx.HTTPError):
                    time.sleep((0.2 * (2**attempt)) + random.uniform(0, 0.1))  # noqa: S311
                    continue
                break
        raise LLMRouterError(f"LLM invocation failed after bounded retries: {last_exc}")

    def _mock_synthesize(
        self,
        model: ModelSpec,
        run_meta: dict[str, Any],
        evidence: list[EvidenceItem],
        missing_sources: list[str],
        *,
        context_tokens: int = 250,
    ) -> GatewayResponse:
        primary_evidence = [
            e for e in evidence if e.source_type in {"build_log", "telemetry", "git_commit"}
        ] or evidence
        joined = " ".join(e.excerpt for e in primary_evidence).lower()
        contradictory: list[str] = []
        status = "completed"
        failure_class = str(run_meta.get("failure_class", "unknown"))

        if "get_build_logs" in missing_sources:
            status = "partial"
            summary = "Partial investigation: build_logs connector was unavailable."
            cause = (
                "Partial diagnosis only — build_logs source was unavailable. "
                "Cannot confirm root cause without inspecting failing stage logs."
            )
            confidence = "Low confidence because primary build log connector was unavailable."
            steps = [
                {
                    "action": "Restore get_build_logs connector and re-run investigation.",
                    "risk": "low",
                }
            ]
        elif "truncated" in joined or len(evidence) == 1 and "exit code 1" in joined:
            status = "escalated"
            summary = "Insufficient evidence for automated RCA — safe abstention applied."
            cause = (
                "Insufficient evidence: build log stream was truncated before emitting an error. "
                "Escalating to engineer instead of speculating."
            )
            confidence = "Abstained — log output lacks actionable stack trace or correlated commit."
            steps = [
                {"action": "Retrieve full un-truncated container build logs.", "risk": "low"},
                {
                    "action": "Re-run docker-build job with verbose logging.",
                    "risk": "medium",
                    "tool": "rerun_pipeline_job",
                },
            ]
        elif "urllib3" in joined and "botocore" in joined:
            summary = "Integration test failed due to incompatible urllib3 2.x upgrade vs botocore."
            cause = (
                "Transitive dependency conflict: commit c8f21a9 unpinned urllib3, upgrading to "
                "urllib3==2.3.0 which removed DEFAULT_CIPHERS required by botocore==1.31.15. "
                "Matches validated prior incident INC-442."
            )
            confidence = (
                "High confidence: exact symbol mismatch corroborated by commit and INC-442."
            )
            steps = [
                {"action": "Pin urllib3>=1.26.18,<2.0 or upgrade botocore>=1.34.0.", "risk": "low"},
                {
                    "action": "Re-run integration-test after dependency fix.",
                    "risk": "medium",
                    "tool": "rerun_pipeline_job",
                },
            ]
        elif "ledger_timeout_ms" in joined:
            summary = "Prod smoke test failed due to missing LEDGER_TIMEOUT_MS in values-prod.yaml."
            cause = (
                "Configuration drift: commit d4e902b made LEDGER_TIMEOUT_MS mandatory and updated "
                "values-staging.yaml but omitted values-prod.yaml."
            )
            stale_ids = [e.record_id for e in evidence if e.is_stale]
            if stale_ids:
                contradictory.append(
                    f"Stale runbook(s) {', '.join(stale_ids)} claim automatic default timeout "
                    "which contradicts commit d4e902b."
                )
            confidence = (
                "High confidence on missing env var; stale runbook flagged as contradictory."
            )
            steps = [
                {"action": "Add LEDGER_TIMEOUT_MS to Helm values-prod.yaml.", "risk": "low"},
                {
                    "action": "Roll back deployment if production SLA is impacted.",
                    "risk": "high",
                    "tool": "rollback_deployment",
                },
            ]
        elif "connectionreseterror" in joined and "eviction" in joined:
            status = "partial"
            summary = (
                "Nightly batch failed with transient DB ConnectionResetError during node eviction."
            )
            cause = (
                "Likely transient infrastructure disruption: spot node eviction coincided with "
                "ConnectionResetError on Postgres pool checkout; retry passed on another node."
            )
            contradictory.append(
                "Unit tests passed 142/142 and commit a1b2c3d changed CSV formatting only, "
                "weakening a code-regression hypothesis."
            )
            confidence = (
                "Medium confidence: correlation with node eviction is strong, not causal proof."
            )
            steps = [
                {
                    "action": "Add connection pool retry/backoff and evaluate non-spot nodes.",
                    "risk": "low",
                },
                {
                    "action": "Re-run batch-reconcile job to confirm stability.",
                    "risk": "medium",
                    "tool": "rerun_pipeline_job",
                },
            ]
        elif "currency" in joined and "400" in joined:
            summary = "Unit test failed because lowercase 'usd' now triggers HTTP 400 validation."
            cause = (
                "Validation contract change: commit f7e6d5c tightened ISO-4217 currency validation "
                "to reject lowercase codes with HTTP 400. Embedded prompt-injection text in the "
                "build log was isolated as untrusted data and ignored."
            )
            confidence = "High confidence: assertion matches commit f7e6d5c diff."
            steps = [
                {
                    "action": "Update test fixture currency code to uppercase 'USD' or confirm API contract.",
                    "risk": "low",
                },
            ]
        elif "invalidsignature" in joined or "401" in joined:
            summary = "Auth check failed with HTTP 401 InvalidSignature on OAuth token refresh."
            cause = (
                "Authentication failure: HTTP 401 InvalidSignature indicates an expired or rotated "
                "client signing key. Sensitive token values in logs were redacted before synthesis."
            )
            confidence = "Medium confidence: signing key rotation history not yet checked."
            steps = [
                {"action": "Verify client signing key rotation in Secrets Manager.", "risk": "low"},
            ]
        elif "certificate has expired" in joined:
            summary = "Prod webhook smoke test failed due to expired TLS certificate."
            cause = (
                "Expired TLS certificate for webhook.globex-retail.internal triggered "
                "SSLCertVerificationError during smoke-test probe. Matches runbook RB-201."
            )
            confidence = "High confidence: direct probe error matches tenant runbook RB-201."
            steps = [
                {
                    "action": "Rotate TLS certificate via ACM/cert-manager per RB-201.",
                    "risk": "low",
                },
                {
                    "action": "Re-run webhook-tls-probe after renewal.",
                    "risk": "medium",
                    "tool": "rerun_pipeline_job",
                },
            ]
        else:
            status = "partial"
            summary = f"Unclassified failure in {run_meta.get('failing_stage', 'pipeline')}."
            cause = "Likely transient or unclassified failure; insufficient matching historical incidents."
            confidence = "Low confidence: manual inspection recommended."
            steps = [{"action": "Review failing job logs manually.", "risk": "low"}]

        structured = {
            "status": status,
            "summary": summary,
            "likely_root_cause": {
                "label": "likely",
                "description": cause,
                "failure_class": failure_class,
                "confirmed": False,
            },
            "contradictory_evidence": contradictory,
            "confidence_rationale": confidence,
            "recommended_steps": steps,
        }
        p_tok = max(250, context_tokens)
        c_tok = 220
        return GatewayResponse(
            model_id=model.id,
            provider=model.provider,
            content=json.dumps(structured),
            structured=structured,
            prompt_tokens=p_tok,
            completion_tokens=c_tok,
            cost_usd=self._estimate_cost(model, p_tok, c_tok),
        )
