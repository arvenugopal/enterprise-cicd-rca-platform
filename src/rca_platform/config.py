"""Runtime configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

RunMode = Literal["local", "real"]


@dataclass(frozen=True)
class PlatformSettings:
    repo_root: Path
    state_dir: Path
    mode: RunMode
    llm_provider: str
    llm_model: str
    max_iterations: int
    max_tool_calls: int
    max_wall_clock_seconds: float
    kill_switch_env: bool
    policy_path: Path
    models_path: Path
    eval_gates_path: Path
    corpus_path: Path
    dataset_path: Path
    manifest_path: Path

    @property
    def db_path(self) -> Path:
        return self.state_dir / "platform.sqlite"

    @property
    def checkpoint_db_path(self) -> Path:
        return self.state_dir / "checkpoints.sqlite"

    @property
    def audit_log_path(self) -> Path:
        return self.state_dir / "audit.jsonl"

    @property
    def trace_log_path(self) -> Path:
        return self.state_dir / "traces.jsonl"

    @property
    def kill_switch_file(self) -> Path:
        return self.state_dir / "KILL_SWITCH"

    @classmethod
    def from_env(
        cls,
        repo_root: Path | None = None,
        *,
        state_dir: Path | None = None,
        mode: RunMode | None = None,
    ) -> PlatformSettings:
        root = (repo_root or Path.cwd()).resolve()
        s_dir = (state_dir or (root / os.environ.get("RCA_STATE_DIR", ".rca_platform"))).resolve()
        raw_mode = (mode or os.environ.get("RCA_MODE", "local")).strip().lower()
        resolved_mode: RunMode = "real" if raw_mode == "real" else "local"
        kill_raw = os.environ.get("RCA_KILL_SWITCH", "0").strip().lower()
        return cls(
            repo_root=root,
            state_dir=s_dir,
            mode=resolved_mode,
            llm_provider=os.environ.get("RCA_LLM_PROVIDER", "anthropic").strip().lower(),
            llm_model=os.environ.get("RCA_LLM_MODEL", "mock-rca-reasoner-v1"),
            max_iterations=int(os.environ.get("RCA_MAX_ITERATIONS", "3")),
            max_tool_calls=int(os.environ.get("RCA_MAX_TOOL_CALLS", "12")),
            max_wall_clock_seconds=float(os.environ.get("RCA_MAX_WALL_CLOCK_SECONDS", "60")),
            kill_switch_env=kill_raw in {"1", "true", "yes", "on"},
            policy_path=root / "policies" / "platform_policy.yaml",
            models_path=root / "policies" / "models.yaml",
            eval_gates_path=root / "policies" / "eval_gates.yaml",
            corpus_path=root / "data" / "corpus.json",
            dataset_path=root / "evals" / "dataset.json",
            manifest_path=root / "artifacts" / "manifest.json",
        )
