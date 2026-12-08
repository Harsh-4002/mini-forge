"""Repository hygiene: detect sensitive paths and content before they are committed.

Developer tool, not part of runtime PHI protection. Known values come from local files supplied
with `--values-from` (e.g. labels.json for this assessment); they are never committed and the
report never prints matched values, only paths and finding types.
"""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

FORBIDDEN_PATH = re.compile(
    r"^(?:documents|sops|config|outbox|logs|data|results|uploads)/"     # data pack + runtime, repo root only
    r"|(?:^|/)(?:\.venv|node_modules|\.next)/"
    r"|^(?:labels\.json|README_DATA\.md)$"
    r"|(?:^|/)\.env(?:\.(?!example$)[^/]*)?$"
    r"|\.(?:db|db-journal|sqlite3?|jsonl|log|docx|pdf|zip|pem|key|p12|pfx)$"
)

SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "anthropic_api_key": re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"),
    "openai_api_key": re.compile(r"\bsk-[A-Za-z0-9]{32,}\b"),
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "fernet_key_assignment": re.compile(r"(?i)vault_key\s*[=:]\s*['\"]?[A-Za-z0-9_-]{43}="),
    "generic_secret_assignment": re.compile(
        r"(?i)\b(?:api_key|secret|password|passwd|token)\b\s*[=:]\s*['\"][A-Za-z0-9_\-/+]{24,}['\"]"
    ),
}

_TEMPLATE_WORDS = frozenset({"test", "patient"})


def _norm(value: str) -> str:
    return re.sub(r"[\s\-_./,'’#]", "", value.casefold())


@dataclass
class KnownValues:
    """Values to search for. Full values: exact + normalised. Name parts: whole word only."""

    full: set[str] = field(default_factory=set, repr=False)
    name_parts: set[str] = field(default_factory=set, repr=False)

    def __repr__(self) -> str:
        return f"KnownValues(full={len(self.full)}, name_parts={len(self.name_parts)})"

    @classmethod
    def from_labels(cls, path: Path) -> "KnownValues":
        values = cls()
        for label in json.loads(path.read_text(encoding="utf-8")).get("labels", []):
            for key, value in label.get("phi", {}).items():
                if isinstance(value, str) and value:
                    values.full.add(value)
                    if key == "patient_name":
                        values.name_parts.update(
                            p for p in value.split() if len(p) >= 3 and p.casefold() not in _TEMPLATE_WORDS
                        )
        return values

    def count_in(self, text: str) -> int:
        folded, normed = text.casefold(), _norm(text)
        hits = sum(1 for v in self.full if v.casefold() in folded or (len(_norm(v)) >= 4 and _norm(v) in normed))
        hits += sum(1 for p in self.name_parts if re.search(rf"(?<![A-Za-z]){re.escape(p)}(?![A-Za-z])", text, re.I))
        return hits


@dataclass(frozen=True)
class Finding:
    path: str
    kind: str
    count: int = 1


# Generated dependency lockfiles are full of pre-release version tags that collide with the data
# pack's fictional name parts; they are still scanned for secrets and forbidden paths.
_LOCKFILES = re.compile(r"(?:^|/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|uv\.lock)$")


def scan_content(path: str, text: str, known: KnownValues | None) -> list[Finding]:
    findings = [Finding(path, f"secret:{name}") for name, p in SECRET_PATTERNS.items() if p.search(text)]
    if known is not None and not _LOCKFILES.search(path) and (n := known.count_in(text)):
        findings.append(Finding(path, "known_phi_value", n))
    return findings


def scan_paths(paths: Iterable[str]) -> list[Finding]:
    return [Finding(p, "forbidden_path") for p in paths if FORBIDDEN_PATH.search(p)]


def _git(repo: Path, *args: str) -> bytes:
    return subprocess.run(["git", *args], cwd=repo, capture_output=True, check=True).stdout


def list_files(repo: Path, mode: str) -> list[str]:
    if mode == "staged":
        out = _git(repo, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z")
    elif mode == "tracked":
        out = _git(repo, "ls-files", "-z")
    else:
        raise ValueError("mode must be 'staged' or 'tracked'")
    return [p for p in out.decode("utf-8").split("\0") if p]


def read_blob(repo: Path, path: str, mode: str) -> str:
    data = _git(repo, "show", f":{path}") if mode == "staged" else (repo / path).read_bytes()
    return data.decode("utf-8", errors="replace")


def scan_repository(repo: Path, mode: str, known: KnownValues | None) -> tuple[int, list[Finding]]:
    files = list_files(repo, mode)
    findings = scan_paths(files)
    for path in files:
        findings += scan_content(path, read_blob(repo, path, mode), known)
    return len(files), findings
