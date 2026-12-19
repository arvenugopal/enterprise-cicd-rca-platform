# enterprise-cicd-rca-platform

## Description

**`enterprise-cicd-rca-platform`** is a **production-grade reference build** implementing the architecture whitepaper *"From Agentic AI to an Enterprise Engineering Platform: A practical architecture for enterprise CI/CD failure analysis."*

It coordinates enterprise hybrid retrieval, a bounded LangGraph investigation workflow, a governed MCP-compatible tool gateway, policy-first LLM routing, tamper-evident audit logging, secret redaction, prompt-injection fencing, parameter-bound human approvals, a FastAPI engineer dashboard, multi-dimensional evaluation release gates, versioned artifact rollback, Docker, GitHub Actions CI, and validated AWS ECS Fargate Terraform.

No real secrets are committed, nothing is deployed, and all tests and evaluation gates run cleanly offline with a deterministic local model adapter (`RCA_MODE=local`).

---

## Objective

Show how engineering organizations turn CI/CD failure root-cause analysis (RCA) from manual cross-system investigation into a **governed, observable, bounded, and auditable** workflow—without letting probabilistic models bypass deterministic identity, tenant isolation, or approval controls.

> **Core rule:** *The model proposes; policy authorizes; the execution layer enforces.*

---

## Use Cases

1. **Automated First-Pass Triage for Failed PR & Deploy Pipelines** — Correlates failing stage logs, recent commits, historical validated RCAs, and operational runbooks to return an evidence-linked Appendix A diagnosis with clear uncertainty and confidence rationale.
2. **Multi-Tenant Platform Engineering Operations** — Serves isolated business units (`acme-fin`, `globex-retail`) from a shared platform while enforcing strict tenant/repo/environment boundaries at the API, retrieval, tool gateway, and approval layers.
3. **High-Trust Incident Escalation & Safe Abstention** — Explicitly degrades (`partial`) when a log connector is unavailable and abstains (`escalated`) when logs are truncated, preventing unsupported diagnoses from misleading on-call engineers.
4. **Prompt-Injection & Secret-Exposure Containment** — Treats build logs and docs as untrusted data (`<untrusted_evidence>` fencing), redacts credential-like strings at ingestion/context/trace boundaries, and blocks unauthorized write tools even under embedded injection instructions.
5. **Continuous Model, Prompt & Policy Regression Gating** — Evaluates every platform change across 7 dimensions and critical failure-class slices (never a single aggregate score) before allowing release or independent artifact profile rollback.

---

## Quick Start

```bash
git clone <your-repo-url> enterprise-cicd-rca-platform
cd enterprise-cicd-rca-platform

python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"

# Run unit, integration, and E2E tests
.venv/bin/pytest -v

# Run multi-dimensional evaluation release gates (all 9 cases + critical slices)
.venv/bin/rca-platform eval

# Investigate a sample failure via CLI (dependency conflict matching INC-442)
.venv/bin/rca-platform investigate \
  --principal alice-sre \
  --tenant acme-fin \
  --repo acme-fin/payments-api \
  --env staging \
  --run-id run-1001

# Start FastAPI Experience Gateway + web dashboard on http://127.0.0.1:8080
.venv/bin/rca-platform serve

# Inspect MCP-compatible tool contracts or verify hash-chained audit trail
.venv/bin/rca-platform mcp-tools
.venv/bin/rca-platform audit-verify
```

### Real LLM Mode (Environment Key Only)

```bash
export RCA_MODE=real
export RCA_LLM_PROVIDER=anthropic   # or openai
export ANTHROPIC_API_KEY=<your-key>
.venv/bin/rca-platform investigate --principal alice-sre --tenant acme-fin --repo acme-fin/payments-api --run-id run-1001
```

### Independent Artifact Profile Rollback

```bash
.venv/bin/rca-platform rollback-profile --profile v1.1.0-canary
.venv/bin/rca-platform rollback-profile --profile v1.0.0
```

---

## 3-Minute Demo Procedure

```bash
# Re-install editable package if .venv is fresh
.venv/bin/pip install -e ".[dev]"
```

1. **Minute 0:00–0:45 — Eval Release Gates:** Run `.venv/bin/rca-platform eval` to show all 9 labelled CI/CD failure cases and critical failure-class slices passing (`1.00`).
2. **Minute 0:45–1:45 — Live Failure Investigation (CLI & Web Gateway):**
   - Run `.venv/bin/rca-platform investigate --principal alice-sre --tenant acme-fin --repo acme-fin/payments-api --env staging --run-id run-1001` to produce a structured 13-field `InvestigationReport` referencing `INC-442`.
   - Start the FastAPI Experience Gateway + dashboard with `.venv/bin/rca-platform serve` and open `http://127.0.0.1:8080`.
3. **Minute 1:45–2:30 — Governed Tool Contracts & Audit Chain:** Run `.venv/bin/rca-platform mcp-tools` and `.venv/bin/rca-platform audit-verify` to demonstrate allow-listed MCP tool schemas and hash-chained audit verification.
4. **Minute 2:30–3:00 — Profile Rollback:** Run `.venv/bin/rca-platform rollback-profile --profile v1.1.0-canary` and then `.venv/bin/rca-platform rollback-profile --profile v1.0.0` to show independent artifact rollback.

---

## How It Works

1. **Trigger & Identity** (`api/app.py`, `security/identity_policy.py`) — Authenticates principal and authorizes `(tenant, repo, environment)` before entering the workflow.
2. **Bounded Investigation Loop** (`orchestration/workflow.py`) — LangGraph state machine (`Planner -> Investigator -> Evidence Evaluator -> conditional Replanner -> RCA Synthesizer`) bounded by `max_iterations`, `max_tool_calls`, `max_wall_clock_seconds`, and no-progress fingerprinting.
3. **Hybrid Evidence Pipeline** (`retrieval/pipeline.py`) — Normalizes and redacts logs/commits/incidents/runbooks/telemetry, retrieves via BM25 lexical + char n-gram cosine similarity, reranks via Reciprocal Rank Fusion, flags stale docs, and filters strictly by tenant/repo.
4. **Context Engineering & Guardrails** (`context/manager.py`, `security/redactor.py`) — Deduplicates evidence, caps context tokens, fences untrusted text, flags prompt injections, and preserves contradictions.
5. **Governed Tool Gateway** (`tools/gateway.py`) — Exports MCP-style tool descriptors while enforcing allowlists, rate limits, idempotency keys, connector-outage errors, and parameter-bound approvals outside MCP.
6. **Policy-First LLM Router** (`llm/gateway.py`) — Filters eligible models by residency, region, context size, and structured-output capability *before* optimizing cost; retries transient errors with exponential backoff and jitter.
7. **Appendix A Contract, Audit & Feedback** (`schemas.py`, `observability/tracer.py`, `storage/store.py`) — Persists the 13-field `InvestigationReport`, OpenTelemetry-style spans, SHA-256 hash-chained audit logs, and engineer feedback.

Read [docs/architecture.md](docs/architecture.md) for the Mermaid diagram, complete whitepaper traceability matrix, risk register, cost model, and roadmap.
