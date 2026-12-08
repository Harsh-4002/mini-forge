"""Load the SOP library and decide which SOPs may be used operationally.

Rules (planning/DECISIONS.md C13, CLAUDE.md rule 8):
- Only SOPs whose front matter has `status: approved` exactly are indexed. Draft, missing or
  malformed front matter, or anything else, is excluded and kept only for display (with a reason).
- Metadata comes from the SOP itself, never from evaluation data:
    sop_id   : `# SOP-NNN...` title (must match the filename prefix)
    carc     : `(CARC NN)` in the title
    action   : the `Action: <name>` line
    category : the filename slug after `SOP-NNN_` (denial SOPs only)
  An approved SOP without an `Action:` line is a *general* SOP (e.g. cross-cutting rules): it is
  searchable but maps to no category.
- Duplicate SOP IDs or categories among approved SOPs refuse to build (ambiguity is not guessed).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

import yaml

from ..config_loader import _UniqueKeySafeLoader
from ..errors import SOPLibraryError

MAX_SOP_BYTES = 32 * 1024
APPROVED = "approved"

_FRONT_MATTER = re.compile(r"\A---[ \t]*\n(?P<fm>.*?)\n---[ \t]*\n(?P<body>.*)\Z", re.S)
_FILENAME = re.compile(r"^(?P<id>SOP-\d{1,4})(?:_(?P<slug>[A-Za-z0-9_]+))?\.md$")
_TITLE = re.compile(r"(?m)^#\s+(?P<id>SOP-\d{1,4})\b[^\n]*$")
_CARC = re.compile(r"\(CARC\s+(?P<code>[A-Z]?\d{1,3})\)")
_ACTION = re.compile(r"(?m)^Action:\s*(?P<action>[a-z][a-z0-9_]*)\s*$")
_SLUG = re.compile(r"^[a-z][a-z0-9_]*$")


class SOPKind(str, Enum):
    DENIAL = "denial"    # maps a denial category to an action
    GENERAL = "general"  # cross-cutting rules, no category/action


@dataclass(frozen=True)
class SOP:
    sop_id: str
    filename: str
    title: str
    status: str | None
    owner: str | None
    last_reviewed: str | None
    indexed: bool
    exclusion_reason: str | None
    kind: SOPKind | None = None
    category: str | None = None
    carc: str | None = None
    action: str | None = None
    body: str = field(default="", repr=False)


def _excluded(path: Path, reason: str, **meta: Any) -> SOP:
    match = _FILENAME.match(path.name)
    return SOP(
        sop_id=match.group("id") if match else path.stem[:32],
        filename=path.name,
        title=meta.get("title", ""),
        status=meta.get("status"),
        owner=meta.get("owner"),
        last_reviewed=meta.get("last_reviewed"),
        indexed=False,
        exclusion_reason=reason,
        body=meta.get("body", ""),
    )


def parse_sop(path: Path) -> SOP:
    """Parse one SOP file. Never raises for content problems: returns an excluded SOP instead."""
    match = _FILENAME.match(path.name)
    if match is None:
        return _excluded(path, "bad_filename")
    if path.is_symlink() or not path.is_file():
        return _excluded(path, "not_a_regular_file")
    if path.stat().st_size > MAX_SOP_BYTES:
        return _excluded(path, "too_large")
    try:
        text = path.read_text(encoding="utf-8").replace("\r\n", "\n")
    except (UnicodeDecodeError, OSError):
        return _excluded(path, "not_utf8")

    fm_match = _FRONT_MATTER.match(text)
    if fm_match is None:
        return _excluded(path, "missing_front_matter", body=text)
    body = fm_match.group("body").strip()
    try:
        front = yaml.load(fm_match.group("fm"), Loader=_UniqueKeySafeLoader)  # noqa: S506
    except yaml.YAMLError:
        return _excluded(path, "malformed_front_matter", body=body)
    if not isinstance(front, dict):
        return _excluded(path, "malformed_front_matter", body=body)

    def _s(key: str) -> str | None:
        value = front.get(key)
        return None if value is None else str(value)

    title_match = _TITLE.search(body)
    title = title_match.group(0).lstrip("#").strip() if title_match else ""
    meta = {"title": title, "status": _s("status"), "owner": _s("owner"),
            "last_reviewed": _s("last_reviewed"), "body": body}

    # Exact, case-sensitive match only: "Approved", "approved " etc. are not approved.
    if front.get("status") != APPROVED:
        status = front.get("status")
        return _excluded(path, f"status:{status}" if isinstance(status, str) and status else "status:missing", **meta)
    if title_match is None:
        return _excluded(path, "missing_title", **meta)
    if title_match.group("id") != match.group("id"):
        return _excluded(path, "id_mismatch", **meta)

    carc_match = _CARC.search(title)
    actions = _ACTION.findall(body)
    if len(actions) > 1:
        return _excluded(path, "multiple_actions", **meta)

    if actions:
        slug = match.group("slug")
        if not slug or not _SLUG.match(slug):
            return _excluded(path, "missing_category_slug", **meta)
        kind, category, action = SOPKind.DENIAL, slug, actions[0]
    else:
        kind, category, action = SOPKind.GENERAL, None, None

    return SOP(
        sop_id=match.group("id"),
        filename=path.name,
        title=title,
        status=APPROVED,
        owner=meta["owner"],
        last_reviewed=meta["last_reviewed"],
        indexed=True,
        exclusion_reason=None,
        kind=kind,
        category=category,
        carc=carc_match.group("code") if carc_match else None,
        action=action,
        body=body,
    )


class SOPLibrary:
    def __init__(self, sops: list[SOP]):
        self.all: tuple[SOP, ...] = tuple(sorted(sops, key=lambda s: s.sop_id))
        self.approved: tuple[SOP, ...] = tuple(s for s in self.all if s.indexed)
        if not self.approved:
            raise SOPLibraryError("no approved SOPs found")

        ids = [s.sop_id for s in self.approved]
        if len(set(ids)) != len(ids):
            raise SOPLibraryError("duplicate SOP ids among approved SOPs")
        categories = [s.category for s in self.approved if s.category]
        if len(set(categories)) != len(categories):
            raise SOPLibraryError("duplicate categories among approved SOPs")

        self._by_id = {s.sop_id: s for s in self.approved}
        self.by_category: dict[str, SOP] = {s.category: s for s in self.approved if s.category}

        # CARC -> category, omitting any code claimed by more than one approved SOP (ambiguous).
        claims: dict[str, list[str]] = {}
        for s in self.approved:
            if s.carc and s.category:
                claims.setdefault(s.carc, []).append(s.category)
        self.carc_map: dict[str, str] = {c: cats[0] for c, cats in claims.items() if len(cats) == 1}
        self.ambiguous_carcs: tuple[str, ...] = tuple(sorted(c for c, cats in claims.items() if len(cats) > 1))

        from .retrieval import Retriever  # local import: retrieval depends on SOP

        self._retriever = Retriever(self.approved)

    @classmethod
    def load(cls, directory: Path) -> "SOPLibrary":
        if not directory.is_dir():
            raise SOPLibraryError("SOP directory not found")
        return cls([parse_sop(p) for p in sorted(directory.glob("*.md"))])

    def get(self, sop_id: str) -> SOP | None:
        """Approved SOPs only. Draft/excluded SOPs are never returned for operational use."""
        return self._by_id.get(sop_id)

    def search(self, query: str, k: int = 3):
        return self._retriever.search(query, k)

    def evidence(self, text: str):
        return self._retriever.evidence(text)

    @staticmethod
    def result_blocks(sop: SOP) -> list[dict[str, str]]:
        """Deterministic text blocks for returning an SOP to the model. Exact strings, so the
        outbound guard can recognise them as trusted static content (no JSON re-encoding)."""
        header = (f"{sop.sop_id} (approved) | kind: {sop.kind.value if sop.kind else 'unknown'} | "
                  f"category: {sop.category or 'none'} | action: {sop.action or 'none'}")
        return [{"type": "text", "text": header}, {"type": "text", "text": sop.body}]

    def trusted_texts(self) -> list[str]:
        """Every exact string the SOP library can place into a model request."""
        return [b["text"] for s in self.approved for b in self.result_blocks(s)]

    def actions_missing_from(self, work_queues: dict[str, str]) -> list[str]:
        """Approved SOP actions that have no work queue in policies.yaml (consistency check)."""
        return sorted({s.action for s in self.approved if s.action and s.action not in work_queues})
