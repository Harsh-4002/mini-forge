"""The repository must never pick up secrets, the confidential data pack or runtime PHI."""

import shutil
import subprocess

import pytest

from conftest import REPO_ROOT

MUST_BE_IGNORED = [
    ".env",
    ".env.local",
    "documents/DOC-001.txt",
    "documents/any_new_letter.txt",
    "labels.json",
    "sops/SOP-101_missing_or_invalid_info.md",
    "config/agents.yaml",
    "config/policies.yaml",
    "README_DATA.md",
    "Take_Home_Project_Mini_Forge 1.docx",
    "Take_Home_Project_Mini_Forge 1.docx.pdf",
    "mini_forge_data_pack 1.zip",
    "data/vault.db",
    "data/miniforge.db",
    "logs/audit.jsonl",
    "logs/model_requests.jsonl",
    "outbox/x_01_route_to_work_queue.json",
    "results/batch.json",
    "uploads/letter.txt",
    "backend/.venv/bin/python",
    "backend/miniforge/__pycache__/x.pyc",
    "server.key",
    "cert.pem",
    ".DS_Store",
    "frontend/node_modules/x/index.js",
    "frontend/.next/build",
]

MUST_NOT_BE_IGNORED = [
    ".env.example",
    ".gitignore",
    "CLAUDE.md",
    "planning/PRD.md",
    "backend/pyproject.toml",
    "backend/miniforge/settings.py",
    "backend/tests/test_audit.py",
    "frontend/src/app/documents/page.tsx",   # a source folder named like the data pack must stay tracked
    "frontend/src/app/policy/page.tsx",
    "backend/miniforge/api/data.py",
]


def _check_ignore(path: str) -> bool:
    result = subprocess.run(
        ["git", "check-ignore", "--no-index", "-q", path],
        cwd=REPO_ROOT,
        capture_output=True,
    )
    if result.returncode not in (0, 1):
        pytest.skip(f"git check-ignore failed: {result.stderr.decode(errors='replace')}")
    return result.returncode == 0


@pytest.fixture(autouse=True)
def _require_git() -> None:
    if shutil.which("git") is None or not (REPO_ROOT / ".git").exists():
        pytest.skip("not a git checkout")


@pytest.mark.parametrize("path", MUST_BE_IGNORED)
def test_sensitive_paths_are_ignored(path: str) -> None:
    assert _check_ignore(path), f"{path} must be git-ignored"


@pytest.mark.parametrize("path", MUST_NOT_BE_IGNORED)
def test_source_paths_are_tracked(path: str) -> None:
    assert not _check_ignore(path), f"{path} must not be git-ignored"
