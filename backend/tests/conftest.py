"""Shared fixtures.

The supplied data pack is not committed. Tests that need it use `datapack_dir`, which skips with
an explicit message when the pack is absent. PHI values from labels.json are only ever loaded
in memory for guard tests and are never written to test output.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def datapack_dir() -> Path:
    root = Path(os.environ.get("MINIFORGE_DATA_DIR", REPO_ROOT)).resolve()
    if not (root / "config" / "agents.yaml").is_file():
        pytest.skip(
            "Data pack not found. Unzip mini_forge_data_pack.zip into the repository root "
            "or set MINIFORGE_DATA_DIR to its location."
        )
    return root


@pytest.fixture
def labels_phi_values(datapack_dir: Path) -> list[str]:
    labels = json.loads((datapack_dir / "labels.json").read_text(encoding="utf-8"))["labels"]
    return [value for label in labels for value in label["phi"].values()]


@pytest.fixture
def audit_path(tmp_path: Path) -> Path:
    return tmp_path / "logs" / "audit.jsonl"


@pytest.fixture
def write_yaml(tmp_path: Path):
    def _write(name: str, text: str) -> Path:
        path = tmp_path / name
        path.write_text(text, encoding="utf-8")
        return path

    return _write


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Keep tests independent of a developer's real .env and MINIFORGE_* variables."""
    for key in list(os.environ):
        if key.startswith("MINIFORGE_") and key != "MINIFORGE_DATA_DIR":
            monkeypatch.delenv(key, raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.chdir(tmp_path)  # pydantic-settings reads .env relative to the CWD
