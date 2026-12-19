"""Shared pytest fixtures for enterprise-cicd-rca-platform."""

from __future__ import annotations

from pathlib import Path

import pytest

from rca_platform.config import PlatformSettings

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture
def settings(tmp_path: Path, repo_root: Path) -> PlatformSettings:
    return PlatformSettings.from_env(
        repo_root=repo_root,
        state_dir=tmp_path / ".rca_platform",
        mode="local",
    )
