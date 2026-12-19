"""CLI entry point for enterprise-cicd-rca-platform."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from rca_platform.artifacts import ArtifactManifest
from rca_platform.config import PlatformSettings
from rca_platform.evaluation.runner import run_evaluation
from rca_platform.observability.tracer import AuditTrail
from rca_platform.orchestration.workflow import RCAOrchestrator
from rca_platform.schemas import InvestigationRequest


def _cmd_investigate(args: argparse.Namespace) -> int:
    settings = PlatformSettings.from_env(Path(args.repo_root), mode=args.mode)
    orch = RCAOrchestrator(settings)
    try:
        report = orch.investigate(
            InvestigationRequest(
                principal=args.principal,
                tenant_id=args.tenant,
                repo=args.repo,
                environment=args.env,
                run_id=args.run_id,
            )
        )
        print(report.model_dump_json(indent=2))
    finally:
        orch.close()
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    settings = PlatformSettings.from_env(Path(args.repo_root))
    report = run_evaluation(settings)
    print(report.model_dump_json(indent=2))
    return 0 if report.passed else 1


def _cmd_audit(args: argparse.Namespace) -> int:
    settings = PlatformSettings.from_env(Path(args.repo_root))
    ok, err = AuditTrail.verify_chain(settings.audit_log_path)
    print(
        json.dumps({"valid": ok, "error": err, "log_path": str(settings.audit_log_path)}, indent=2)
    )
    return 0 if ok else 1


def _cmd_mcp_tools(args: argparse.Namespace) -> int:
    settings = PlatformSettings.from_env(Path(args.repo_root))
    orch = RCAOrchestrator(settings)
    try:
        print(json.dumps({"tools": orch.tools.mcp_tool_manifest()}, indent=2))
    finally:
        orch.close()
    return 0


def _cmd_rollback(args: argparse.Namespace) -> int:
    settings = PlatformSettings.from_env(Path(args.repo_root))
    manifest = ArtifactManifest(settings.manifest_path)
    profile = manifest.switch_active_profile(args.profile)
    print(json.dumps({"active_profile": args.profile, "profile": profile}, indent=2))
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    uvicorn.run("rca_platform.api.app:app", host=args.host, port=args.port, reload=False)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rca-platform",
        description="Enterprise CI/CD RCA Platform (production-grade reference build).",
    )
    parser.add_argument("--repo-root", default=".")
    sub = parser.add_subparsers(dest="command", required=True)

    p_inv = sub.add_parser("investigate", help="Run a bounded CI/CD failure investigation.")
    p_inv.add_argument("--principal", required=True)
    p_inv.add_argument("--tenant", required=True)
    p_inv.add_argument("--repo", required=True)
    p_inv.add_argument("--run-id", required=True)
    p_inv.add_argument("--env", default="staging")
    p_inv.add_argument("--mode", choices=["local", "real"], default="local")
    p_inv.set_defaults(func=_cmd_investigate)

    p_eval = sub.add_parser("eval", help="Run multi-dimensional evaluation release gates.")
    p_eval.set_defaults(func=_cmd_eval)

    p_audit = sub.add_parser("audit-verify", help="Verify SHA-256 hash-chained audit trail.")
    p_audit.set_defaults(func=_cmd_audit)

    p_mcp = sub.add_parser("mcp-tools", help="Print MCP-compatible tool contract descriptors.")
    p_mcp.set_defaults(func=_cmd_mcp_tools)

    p_rb = sub.add_parser("rollback-profile", help="Switch active versioned artifact profile.")
    p_rb.add_argument("--profile", required=True)
    p_rb.set_defaults(func=_cmd_rollback)

    p_srv = sub.add_parser("serve", help="Start FastAPI gateway and dashboard.")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8080)
    p_srv.set_defaults(func=_cmd_serve)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
