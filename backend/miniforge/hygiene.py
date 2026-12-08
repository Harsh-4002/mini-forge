"""Repository hygiene: detect sensitive paths and content before they are committed.

Developer tool, not part of runtime PHI protection. Known values come from local files supplied
with `--values-from` (e.g. labels.json for this assessment); they are never committed and the
report never prints matched values, only paths and finding types.

Known-value matching (each a separate finding kind):
- ``known_phi_value``   full value, exact (case-insensitive) or separator-normalised;
- ``known_phi_date``    any calendar date written in the text, in any common format (ISO, US and
                        day-first numeric, compact, month names, ordinals, two-digit years), that
                        resolves to a known date — formats are parsed, not enumerated;
- ``known_phi_id_core`` the distinctive core of an identifier (the value without a leading
                        all-letter prefix such as a test or payer prefix, separators removed);
- ``known_phi_name_part`` a patient-name part (>= 3 letters) as a whole word.

Modes: ``staged`` (index), ``tracked`` (working tree of tracked files) and ``history`` (every blob
reachable from any ref — branches, tags, stash — plus every commit message).
"""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import date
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
_DATE_FIELDS = frozenset({"date_of_birth", "date_of_service"})
_ID_FIELDS = frozenset({"member_id", "claim_number"})
MIN_ID_CORE = 6

_MONTHS = {m: i for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], start=1)}
_MONTH_RX = r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\.?"
_ORD = r"(?:st|nd|rd|th)?"
_DATE_CANDIDATES = (
    re.compile(r"(?<!\d)(\d{4})\s?[-/.]\s?(\d{1,2})\s?[-/.]\s?(\d{1,2})(?!\d)"),                   # Y M D
    re.compile(r"(?<!\d)(\d{1,2})\s?[-/.]\s?(\d{1,2})\s?[-/.]\s?(\d{4}|\d{2})(?!\d)"),             # a b Y
    re.compile(r"(?<!\d)((?:18|19|20)\d{2})(\d{2})(\d{2})(?!\d)"),                                   # YYYYMMDD
    re.compile(r"(?<!\d)(\d{2})(\d{2})((?:18|19|20)\d{2})(?!\d)"),                                   # MMDDYYYY / DDMMYYYY
    re.compile(rf"(?i)\b({_MONTH_RX})\s+(\d{{1,2}}){_ORD},?\s+(\d{{4}}|\d{{2}})\b"),               # Month D, Y
    re.compile(rf"(?i)\b(\d{{1,2}}){_ORD}\s+(?:of\s+)?({_MONTH_RX}),?\s+(\d{{4}}|\d{{2}})\b"),     # D Month Y
    re.compile(rf"(?i)\b(\d{{1,2}})-({_MONTH_RX})-(\d{{4}}|\d{{2}})\b"),                             # D-Mon-Y
)


def _norm(value: str) -> str:
    return re.sub(r"[\s\-_./,'’#]", "", value.casefold())


def _year(y: str) -> int:
    n = int(y)
    return n if len(y) == 4 else (1900 + n if n > 30 else 2000 + n)


def _safe_date(y: int, m: int, d: int) -> date | None:
    try:
        return date(y, m, d)
    except ValueError:
        return None


def _month(word: str) -> int | None:
    return _MONTHS.get(word.casefold().rstrip(".")[:3])


def dates_in(text: str) -> Iterator[date]:
    """Every calendar date the text could denote. Ambiguous numeric dates yield both readings."""
    for i, rx in enumerate(_DATE_CANDIDATES):
        for m in rx.finditer(text):
            a, b, c = m.groups()
            if i == 0:
                cands = [(int(a), int(b), int(c))]
            elif i in (1, 3):
                y = _year(c)
                cands = [(y, int(a), int(b)), (y, int(b), int(a))]
            elif i == 2:
                cands = [(int(a), int(b), int(c))]
            elif i == 4:
                cands = [(_year(c), _month(a) or 0, int(b))]
            else:
                cands = [(_year(c), _month(b) or 0, int(a))]
            for y, mo, d in cands:
                if (found := _safe_date(y, mo, d)) is not None:
                    yield found


def _id_core(value: str) -> str | None:
    """Identifier without its leading all-letter segments (test/payer/type prefixes such as `MBR`),
    normalised. Only distinctive cores are kept (>= 6 characters, >= 4 digits): a short core
    would collide with unrelated invented examples."""
    parts = [p for p in re.split(r"[\s\-_./#]+", value) if p]
    while len(parts) > 1 and parts[0].isalpha():
        parts = parts[1:]
    core = _norm("".join(parts))
    if core != _norm(value) and len(core) >= MIN_ID_CORE and sum(c.isdigit() for c in core) >= 4:
        return core
    return None


@dataclass
class KnownValues:
    """Values to search for. Never printed: reprs show counts only."""

    full: set[str] = field(default_factory=set, repr=False)
    dates: set[date] = field(default_factory=set, repr=False)
    id_cores: set[str] = field(default_factory=set, repr=False)
    name_parts: set[str] = field(default_factory=set, repr=False)

    def __repr__(self) -> str:
        return (f"KnownValues(full={len(self.full)}, dates={len(self.dates)}, id_cores={len(self.id_cores)}, "
                f"name_parts={len(self.name_parts)})")

    @classmethod
    def from_labels(cls, path: Path) -> "KnownValues":
        values = cls()
        for label in json.loads(path.read_text(encoding="utf-8")).get("labels", []):
            for key, value in label.get("phi", {}).items():
                if not isinstance(value, str) or not value:
                    continue
                values.full.add(value)
                if key in _DATE_FIELDS or re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
                    values.dates.update(dates_in(value))
                if key in _ID_FIELDS and (core := _id_core(value)):
                    values.id_cores.add(core)
                if key == "patient_name":
                    values.name_parts.update(
                        p for p in value.split() if len(p) >= 3 and p.casefold() not in _TEMPLATE_WORDS
                    )
        return values

    def findings_in(self, text: str, *, name_parts: bool = True, dates: bool = True) -> dict[str, int]:
        folded, normed = text.casefold(), _norm(text)
        out: dict[str, int] = {}
        full = sum(1 for v in self.full if v.casefold() in folded or (len(_norm(v)) >= 4 and _norm(v) in normed))
        if full:
            out["known_phi_value"] = full
        if dates and self.dates and (n := len({d for d in dates_in(text) if d in self.dates})):
            out["known_phi_date"] = n
        if (n := sum(1 for c in self.id_cores if c in normed)):
            out["known_phi_id_core"] = n
        if name_parts and (n := sum(1 for p in self.name_parts
                                    if re.search(rf"(?<![A-Za-z]){re.escape(p)}(?![A-Za-z])", text, re.I))):
            out["known_phi_name_part"] = n
        return out

    def count_in(self, text: str) -> int:
        return sum(self.findings_in(text).values())


@dataclass(frozen=True)
class Finding:
    path: str
    kind: str
    count: int = 1


# Generated dependency lockfiles are full of pre-release tags and hashes that collide with name parts
# and date-like digit runs; they are still scanned for secrets, full values and identifier cores.
_LOCKFILES = re.compile(r"(?:^|/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|uv\.lock)$")


def scan_content(path: str, text: str, known: KnownValues | None) -> list[Finding]:
    findings = [Finding(path, f"secret:{name}") for name, p in SECRET_PATTERNS.items() if p.search(text)]
    if known is not None:
        lock = bool(_LOCKFILES.search(path))
        for kind, n in known.findings_in(text, name_parts=not lock, dates=not lock).items():
            findings.append(Finding(path, kind, n))
    return findings


def scan_paths(paths: Iterable[str]) -> list[Finding]:
    return [Finding(p, "forbidden_path") for p in paths if FORBIDDEN_PATH.search(p)]


def _git(repo: Path, *args: str, stdin: bytes | None = None) -> bytes:
    return subprocess.run(["git", *args], cwd=repo, capture_output=True, check=True, input=stdin).stdout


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


def _history_blobs(repo: Path) -> list[tuple[str, str]]:
    """(blob sha, path) for every blob reachable from any ref (branches, tags, remotes, stash)."""
    seen: dict[str, str] = {}
    for line in _git(repo, "rev-list", "--all", "--objects").decode("utf-8", errors="replace").splitlines():
        sha, _, path = line.partition(" ")
        if path and sha not in seen:
            seen[sha] = path
    if not seen:
        return []
    types = _git(repo, "cat-file", "--batch-check=%(objectname) %(objecttype)",
                 stdin="\n".join(seen).encode()).decode().splitlines()
    return [(sha, seen[sha]) for sha, kind in (t.split() for t in types) if kind == "blob"]


def scan_history(repo: Path, known: KnownValues | None) -> tuple[int, list[Finding]]:
    """Scan every reachable blob and every commit message. Findings name `<path>@<blob>` or `commit:<sha>`."""
    blobs = _history_blobs(repo)
    findings = scan_paths(sorted({p for _, p in blobs}))
    for sha, path in blobs:
        text = _git(repo, "cat-file", "blob", sha).decode("utf-8", errors="replace")
        findings += [Finding(f"{path}@{sha[:10]}", f.kind, f.count) for f in scan_content(path, text, known)]
    log = _git(repo, "log", "--all", "--format=%H%x00%B%x01").decode("utf-8", errors="replace")
    commits = [c for c in log.split("\x01") if c.strip()]
    for entry in commits:
        sha, _, message = entry.strip().partition("\x00")
        findings += [Finding(f"commit:{sha[:10]}", f.kind, f.count) for f in scan_content("COMMIT_MSG", message, known)]
    return len(blobs) + len(commits), findings


def scan_repository(repo: Path, mode: str, known: KnownValues | None) -> tuple[int, list[Finding]]:
    if mode == "history":
        return scan_history(repo, known)
    files = list_files(repo, mode)
    findings = scan_paths(files)
    for path in files:
        findings += scan_content(path, read_blob(repo, path, mode), known)
    return len(files), findings
