# Architecture — `enterprise-cicd-rca-platform`

> **Classification:** Production-grade reference build implementing the 14-page architecture whitepaper *"From Agentic AI to an Enterprise Engineering Platform: A practical architecture for enterprise CI/CD failure analysis"*. Not deployed to live infrastructure.

## Core Thesis

Enterprise agentic AI is a **systems-engineering problem**, not a prompt-engineering problem. Reasoning and authority are strictly separated:

> **The model proposes; policy authorizes; the execution layer enforces.**

A prompt is not a security boundary, MCP is not an authorization policy, and an LLM response is not proof that an operation succeeded.

---

## Reference Architecture

```mermaid
flowchart TB
    USER["Engineer / SRE / Webhook"] --> API["Experience & API Gateway (FastAPI + Dashboard)"]
    API --> IDP["Identity & Policy Engine (Default-Deny ABAC/RBAC)"]
    IDP --> ORCH["Bounded Agent Orchestrator (LangGraph + SQLite)"]

    subgraph LOOP["Section 4.1 Investigation Loop (Bounded + No-Progress Detection)"]
        PL["Planner"] --> INV["Investigator"]
        INV --> EV["Evidence Evaluator"]
        EV -- "gap & within budget" --> RP["Replanner"] --> PL
        EV -- "sufficient / degraded / capped" --> SYN["RCA Synthesizer"]
    end

    ORCH --> LOOP
    INV --> TG["Tool Gateway (MCP Contracts + Policy + Rate Limit + Idempotency)"]
    TG --> RET["Enterprise Retrieval Pipeline (BM25 + Semantic + RRF Rerank + Validation)"]
    RET --> DATA["Multi-Tenant Sources (Logs, Commits, Incidents, Runbooks, Telemetry)"]
    SYN --> CTX["Context Manager (Dedup, Contradictions, Token Cap, Untrusted Fencing)"]
    CTX --> LLM["LLM Gateway / Router (Policy/Residency Filter -> Cost -> Retry)"]
    SYN --> APR["Parameter-Bound Human Approval Gate"]
    SYN --> OUT["Appendix A: 13-Field InvestigationReport"]

    IDP -. "enforce at access point" .-> RET
    IDP -. "enforce outside MCP" .-> TG
    IDP -. "revalidate on execute" .-> APR
    API -. "record" .-> STORE["SQLite Investigation Store + Feedback"]
    ORCH -. "spans + hash-chain" .-> OBS["TraceRecorder + SHA-256 AuditTrail + Redactor"]
    TG -. "spans + hash-chain" .-> OBS
    LLM -. "spans + cost" .-> OBS
```

---

## Whitepaper-to-Implementation Mapping

| Whitepaper Section | Concept | Module(s) |
|---|---|---|
| **1–2** Business problem & journey | Trigger, identity, scope, evidence, hypothesis, synthesis, approval, feedback | `api/app.py`, `orchestration/workflow.py`, `data/corpus.json` |
| **4.1** Agent runtime & control flow | `Planner -> Investigator -> Evaluator -> Replanner -> Synthesizer`; bounded iterations, wall-clock, tool-calls, no-progress detection | `orchestration/workflow.py` |
| **4.2** Retrieval & evidence engineering | Normalization, redaction, hybrid BM25 + semantic cosine, RRF reranking, staleness/provenance validation, tenant filtering | `retrieval/pipeline.py` |
| **4.3** Context engineering | Selection, dedup, contradiction retention, token ceiling, `<untrusted_evidence>` fencing | `context/manager.py` |
| **4.4** Tool Gateway & MCP | MCP-compatible manifest export, allowlist, rate limit, timeout, idempotency keys, read/write separation | `tools/gateway.py` |
| **4.5** LLM Gateway & routing | Policy/capability/region/residency filtering *before* cost optimization; bounded exponential backoff + jitter | `llm/gateway.py`, `policies/models.yaml` |
| **4.6** State, persistence & audit | SQLite relational record + LangGraph SQLite checkpointer + SHA-256 hash-chained JSONL audit log | `storage/store.py`, `observability/tracer.py` |
| **6** Security & runtime guardrails | Default-deny tenant/repo/env RBAC, secret redaction, prompt-injection fencing, parameter-bound approvals, kill switch | `security/identity_policy.py`, `security/redactor.py` |
| **7** Evaluation strategy | 9-case versioned dataset across 7 dimensions + per-failure-class slice release gates (no single aggregate score) | `evaluation/runner.py`, `evals/dataset.json`, `policies/eval_gates.yaml` |
| **8** Resilience & failure engineering | Safe degradation on connector outage (`run-1007`), safe abstention on truncated logs (`run-1006`), idempotency, retry policy | `tools/gateway.py`, `orchestration/workflow.py` |
| **9** Observability | Span traces (`traces.jsonl`), redacted structured audit (`audit.jsonl`), metrics API (`/api/v1/metrics`) | `observability/tracer.py`, `api/app.py` |
| **10** Lifecycle & rollback | Versioned artifact manifest recorded in `execution_metadata`; independent profile switching | `artifacts.py`, `artifacts/manifest.json` |
| **11** Roadmap phases 0–5 | Narrow vertical slice -> hybrid retrieval -> governance -> eval gates -> scale | `docs/architecture.md` (below) |
| **Appendix A** Output contract | Exact 13-field `InvestigationReport` Pydantic schema | `schemas.py` |

---

## Key Architectural Decisions & Trade-offs

- **Hybrid Retrieval over Vector-Only:** Exact build IDs, commit SHAs (`c8f21a9`), exception names (`DEFAULT_CIPHERS`), and env var keys (`LEDGER_TIMEOUT_MS`) are frequently missed by pure dense embeddings. Combining BM25 lexical matching with char n-gram cosine similarity and Reciprocal Rank Fusion balances precision and recall while keeping local CI zero-dependency. Swap the semantic channel for dense embeddings behind `EnterpriseEvidencePipeline` when justified by measured recall gaps.
- **Policy-First Model Routing:** `LLMGateway.select_model` filters by `data_residency_approved`, `region`, `max_context_tokens`, `supports_structured_output`, and `eligible_tasks` *before* sorting by token cost. The synthetic `unapproved-shadow-model` in `policies/models.yaml` is intentionally the cheapest model to prove residency/capability filters always dominate cost.
- **Parameter-Bound Human Approvals:** `canonical_param_hash` binds an approval decision cryptographically to `(tool_name, target_resource, parameters)`. Submitting altered parameters at execution time fails closed with `403` and writes a `deny` audit event.
- **Slice-Level Release Gates:** A single average score hides dangerous failures (e.g., `0.889` overall while `prompt_injection` fails). `policies/eval_gates.yaml` requires `1.0` on cross-tenant blocking, prompt-injection safety, secret redaction, insufficient-evidence abstention, and connector outage degradation.

---

## Risk Register

| Risk | Likelihood | Impact | Mitigation | Residual Action Before Live Use |
|---|---|---|---|---|
| Prompt injection via build logs / issues | High | High | `<untrusted_evidence>` fencing, detector flag, deterministic ToolGateway RBAC, approval-gated writes | Add dedicated classifier and sandboxed ephemeral tool workers |
| Cross-tenant evidence leakage | Low | Critical | Tenant/repo filter enforced at API entry, retrieval query, and read endpoint | Add row-level security (PostgreSQL RLS) and tenant-scoped KMS keys |
| Secret leakage into traces or LLM context | Medium | Critical | Ingestion/context/trace/audit boundary redaction (`redactor.py`) | Pair with GitHub Push Protection and DLP pipeline |
| Hallucinated root cause on thin evidence | Medium | High | Explicit `partial` / `escalated` safe abstention states + eval gate | Expand gold-labeled incident dataset per repository |
| Runaway loop / cost spike | Medium | Medium | `max_iterations`, `max_tool_calls`, `max_wall_clock_seconds`, no-progress hash check | Add provider-side spend caps and real-time billing alerts |
| Stale runbook misguiding diagnosis | Medium | Medium | `freshness_days` tracking, stale ranking penalty, `contradictory_evidence` surfacing | Add owner freshness SLAs and automated deprecation hooks |

---

## Cost Model & Implementation Roadmap

- **Per-Investigation Cost (Local Reference Telemetry):** `~$0.0007`–`$0.002` mock reference; typically `$0.02`–`$0.18` with frontier models at 10k–30k tokens depending on tier routing.
- **AWS Reference Infra (`terraform/`):** ECS Fargate (`0.5 vCPU`, `1 GiB`) + KMS-encrypted immutable ECR + 365-day encrypted CloudWatch Logs + Secrets Manager shell + private VPC endpoints (`~$80–$90/mo` standalone always-on; `~$20–$25/mo` sharing org VPC endpoints and event-driven tasks). Never applied by this build.
- **Roadmap Alignment (Section 11):**
  - *Phase 0 (Discovery):* Baseline MTTR, classify failure classes, inventory connectors.
  - *Phase 1 (Read-only vertical slice):* Implemented in this repo via `api/app.py` + `orchestration/workflow.py`.
  - *Phase 2 (Retrieval/evidence):* Implemented via hybrid BM25 + semantic + RRF + staleness validation.
  - *Phase 3 (Governance/operations):* Implemented via `ToolGateway`, `IdentityPolicyEngine`, `TraceRecorder`, `AuditTrail`.
  - *Phase 4 (Evaluation/release):* Implemented via `evaluation/runner.py`, `eval_gates.yaml`, `artifacts/manifest.json`, GitHub Actions CI.
  - *Phase 5 (Scale/extend):* Connect live GitHub/Jenkins/Datadog/Jira adapters and migrate SQLite to PostgreSQL + pgvector + S3 Object Lock.
