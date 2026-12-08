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


class RedactedList(list):
    """A list whose repr never shows its items (pytest prints fixture values in tracebacks)."""

    def __repr__(self) -> str:
        return f"<redacted list len={len(self)}>"


class RedactedDict(dict):
    """A dict whose repr never shows its contents."""

    def __repr__(self) -> str:
        return f"<redacted dict len={len(self)}>"


def load_labels(datapack_dir: Path) -> RedactedList:
    """labels.json as redacted containers, so labelled PHI can never appear in test failure output."""
    raw = json.loads((datapack_dir / "labels.json").read_text(encoding="utf-8"))["labels"]
    return RedactedList(RedactedDict({**label, "phi": RedactedDict(label["phi"])}) for label in raw)


@pytest.fixture
def labels_phi_values(datapack_dir: Path) -> RedactedList:
    return RedactedList(value for label in load_labels(datapack_dir) for value in label["phi"].values())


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


@pytest.fixture(scope="session")
def ner():
    from miniforge.phi.ner import NerEngine

    return NerEngine()


@pytest.fixture
def vault_key():
    from cryptography.fernet import Fernet
    from pydantic import SecretStr

    return SecretStr(Fernet.generate_key().decode())


@pytest.fixture
def vault(tmp_path: Path, vault_key):
    from miniforge.phi.vault import TokenVault

    v = TokenVault(tmp_path / "state" / "vault.db", vault_key)
    yield v
    v.close()


@pytest.fixture
def protector(vault, ner):
    from miniforge.phi.protector import PHIProtector

    return PHIProtector(vault, ner)


def leak_count(text: str, values) -> int:
    """Number of values present in text (exact or case/separator-normalised).

    Tests assert on this integer so a failure never prints the PHI values or the text.
    """
    import re

    norm = lambda s: re.sub(r"[\s\-_./,'’#]", "", s.casefold())  # noqa: E731
    folded, normed = text.casefold(), norm(text)
    return sum(1 for v in values if v.casefold() in folded or (len(norm(v)) >= 4 and norm(v) in normed))


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Keep tests independent of a developer's real .env and MINIFORGE_* variables."""
    for key in list(os.environ):
        if key.startswith("MINIFORGE_") and key != "MINIFORGE_DATA_DIR":
            monkeypatch.delenv(key, raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.chdir(tmp_path)  # pydantic-settings reads .env relative to the CWD
