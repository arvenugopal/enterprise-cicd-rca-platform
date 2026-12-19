"""Default-deny identity, tenant isolation, tool authorization, and parameter-bound approvals."""

from __future__ import annotations

import fnmatch
import hashlib
import json
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel

from rca_platform.schemas import utc_now_iso


class AuthorizationError(PermissionError):
    """Raised when a principal lacks authorization for a tenant, resource, env, or tool."""


class KillSwitchEngagedError(RuntimeError):
    """Raised when the platform emergency kill switch is active."""


class Principal(BaseModel):
    model_config = {"frozen": True}

    principal_id: str
    display_name: str
    tenants: frozenset[str]
    roles: frozenset[str]
    allowed_repos: tuple[str, ...]
    allowed_envs: frozenset[str]


class ToolPolicy(BaseModel):
    model_config = {"frozen": True}

    name: str
    side_effect: str
    allowed_roles: frozenset[str]
    requires_approval: bool = False
    risk_level: str = "low"
    rate_limit_per_min: int = 60
    timeout_seconds: int = 10


def canonical_param_hash(tool_name: str, target_resource: str, parameters: dict[str, Any]) -> str:
    """Binds human approvals cryptographically to exact tool + target + parameters."""
    payload = json.dumps(
        {"tool": tool_name, "target": target_resource, "parameters": parameters},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class IdentityPolicyEngine:
    """Deterministic authorization evaluated outside the model at every point of access."""

    def __init__(self, raw_policy: dict[str, Any], kill_switch_file: Path | None = None) -> None:
        self.version: str = str(raw_policy.get("version", "1.0.0"))
        self.budgets: dict[str, Any] = dict(raw_policy.get("budgets", {}))
        self.data_handling: dict[str, Any] = dict(raw_policy.get("data_handling", {}))
        self.kill_switch_file = kill_switch_file

        self._principals: dict[str, Principal] = {}
        for pid, cfg in raw_policy.get("principals", {}).items():
            self._principals[pid] = Principal(
                principal_id=pid,
                display_name=str(cfg.get("display_name", pid)),
                tenants=frozenset(cfg.get("tenants", [])),
                roles=frozenset(cfg.get("roles", [])),
                allowed_repos=tuple(cfg.get("allowed_repos", [])),
                allowed_envs=frozenset(cfg.get("allowed_envs", [])),
            )

        self._tools: dict[str, ToolPolicy] = {}
        for name, cfg in raw_policy.get("tools", {}).items():
            self._tools[name] = ToolPolicy(
                name=name,
                side_effect=str(cfg.get("side_effect", "read_only")),
                allowed_roles=frozenset(cfg.get("allowed_roles", [])),
                requires_approval=bool(cfg.get("requires_approval", False)),
                risk_level=str(cfg.get("risk_level", "low")),
                rate_limit_per_min=int(cfg.get("rate_limit_per_min", 60)),
                timeout_seconds=int(cfg.get("timeout_seconds", 10)),
            )

    @classmethod
    def from_yaml(cls, path: Path, kill_switch_file: Path | None = None) -> IdentityPolicyEngine:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        return cls(raw, kill_switch_file=kill_switch_file)

    def assert_not_killed(self, component: str, env_flag: bool = False) -> None:
        if env_flag:
            raise KillSwitchEngagedError(f"Kill switch engaged via env at {component}")
        if self.kill_switch_file is not None and self.kill_switch_file.exists():
            raise KillSwitchEngagedError(f"Kill switch engaged via file at {component}")

    def engage_kill_switch(self, reason: str, actor: str) -> None:
        if self.kill_switch_file is None:
            return
        self.kill_switch_file.parent.mkdir(parents=True, exist_ok=True)
        self.kill_switch_file.write_text(
            json.dumps({"reason": reason, "actor": actor, "timestamp": utc_now_iso()}, indent=2)
            + "\n",
            encoding="utf-8",
        )

    def clear_kill_switch(self) -> None:
        if self.kill_switch_file is not None and self.kill_switch_file.exists():
            self.kill_switch_file.unlink()

    def resolve_principal(self, principal_id: str) -> Principal:
        if principal_id not in self._principals:
            raise AuthorizationError(f"Unknown or unauthenticated principal: {principal_id!r}")
        return self._principals[principal_id]

    def get_tool_policy(self, tool_name: str) -> ToolPolicy:
        if tool_name not in self._tools:
            raise AuthorizationError(f"Tool not on allowlist: {tool_name!r}")
        return self._tools[tool_name]

    def authorize_scope(
        self,
        *,
        principal_id: str,
        tenant_id: str,
        repo: str,
        environment: str,
    ) -> Principal:
        principal = self.resolve_principal(principal_id)
        if tenant_id not in principal.tenants:
            raise AuthorizationError(
                f"Principal {principal_id!r} denied cross-tenant access to {tenant_id!r}"
            )
        if environment not in principal.allowed_envs:
            raise AuthorizationError(
                f"Principal {principal_id!r} denied access to environment {environment!r}"
            )
        if not any(fnmatch.fnmatch(repo, pat) for pat in principal.allowed_repos):
            raise AuthorizationError(
                f"Principal {principal_id!r} denied access to repository {repo!r}"
            )
        return principal

    def authorize_tool(
        self,
        *,
        principal_id: str,
        tenant_id: str,
        repo: str,
        environment: str,
        tool_name: str,
        approved_param_hash: str | None = None,
        parameters: dict[str, Any] | None = None,
    ) -> ToolPolicy:
        principal = self.authorize_scope(
            principal_id=principal_id,
            tenant_id=tenant_id,
            repo=repo,
            environment=environment,
        )
        policy = self.get_tool_policy(tool_name)
        if not (principal.roles & policy.allowed_roles):
            raise AuthorizationError(
                f"Principal {principal_id!r} lacks required role for tool {tool_name!r}"
            )
        if policy.requires_approval:
            target = (
                f"{repo}:{environment}"
                if repo.startswith(f"{tenant_id}/")
                else f"{tenant_id}/{repo}:{environment}"
            )
            expected = canonical_param_hash(tool_name, target, parameters or {})
            if not approved_param_hash or approved_param_hash != expected:
                raise AuthorizationError(
                    f"Tool {tool_name!r} requires explicit human approval bound to exact parameters"
                )
        return policy

    def can_approve(self, principal_id: str, tenant_id: str, repo: str, environment: str) -> bool:
        try:
            principal = self.authorize_scope(
                principal_id=principal_id,
                tenant_id=tenant_id,
                repo=repo,
                environment=environment,
            )
        except AuthorizationError:
            return False
        return "approver" in principal.roles
