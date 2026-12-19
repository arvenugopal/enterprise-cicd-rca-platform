"""Versioned artifact manifest loader supporting independent profile rollback."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


class ArtifactManifest:
    """Tracks versions for model, prompt, workflow, retrieval, tool, policy, and schema."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))

    @property
    def active_profile_name(self) -> str:
        return str(self._data["active_profile"])

    def get_profile(self, name: str | None = None) -> dict[str, str]:
        profile_name = name or self.active_profile_name
        profiles = self._data["profiles"]
        if profile_name not in profiles:
            raise KeyError(f"Unknown artifact profile: {profile_name!r}")
        return {k: str(v) for k, v in profiles[profile_name].items()}

    def list_profiles(self) -> list[str]:
        return sorted(self._data["profiles"].keys())

    def switch_active_profile(self, name: str) -> dict[str, str]:
        profile = self.get_profile(name)
        self._data["active_profile"] = name
        self.path.write_text(json.dumps(self._data, indent=2) + "\n", encoding="utf-8")
        return profile
