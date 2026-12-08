"""PHI leak scan: search outputs for every labelled PHI value and its common variants.

Method (planning/SECURITY.md §7):
- every PHI value of every labelled letter is searched everywhere (a value from letter A found in letter B's
  request is still a leak);
- variants: exact (case-insensitive); separator-normalised (spaces, hyphens, dots, slashes, commas removed);
  alternate renderings of each date; patient-name parts of >= 3 letters as whole words, excluding the
  fixed template words of the data pack's fictional names ("Test", "Patient");
- findings report location, record number, the owning letter and the field — never the value.

This is detection, not proof: zero detections means none of these values/variants were found in the
scanned locations, not that no PHI could ever have been disclosed.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

TEMPLATE_WORDS = frozenset({"test", "patient"})
_SEP = re.compile(r"[\s\-_./,'’#]")
_MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
           "November", "December"]


def _norm(text: str) -> str:
    return _SEP.sub("", text.casefold())


@dataclass(frozen=True)
class Variant:
    document_id: str      # labelled letter that owns the value (e.g. DOC-003; not PHI)
    field: str            # PHI field name
    kind: str             # exact | normalised | date_format | name_part
    needle: str           # never printed
    whole_word: bool = False

    def __repr__(self) -> str:  # keep values out of any accidental printing
        return f"Variant({self.document_id}, {self.field}, {self.kind})"


@dataclass(frozen=True)
class LeakFinding:
    location: str         # model_request | model_response | audit | results
    record: int           # 1-based line/record number in that location
    document_id: str
    field: str
    kind: str


def _date_renderings(value: str) -> list[str]:
    m = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})", value)
    if not m:
        return []
    try:
        d = date(int(m[1]), int(m[2]), int(m[3]))
    except ValueError:
        return []
    month, short = _MONTHS[d.month - 1], _MONTHS[d.month - 1][:3]
    return [f"{d.month:02d}/{d.day:02d}/{d.year}", f"{d.month}/{d.day}/{d.year}", f"{d.day:02d}.{d.month:02d}.{d.year}",
            f"{d.year}{d.month:02d}{d.day:02d}", f"{month} {d.day}, {d.year}", f"{short} {d.day}, {d.year}",
            f"{d.day} {month} {d.year}", f"{d.day} {short} {d.year}", f"{d.month:02d}/{d.day:02d}/{d.year % 100:02d}"]


def build_variants(labels: list[dict[str, Any]]) -> list[Variant]:
    variants: list[Variant] = []
    for label in labels:
        doc = label["document_id"]
        for field, value in (label.get("phi") or {}).items():
            if not isinstance(value, str) or not value:
                continue
            variants.append(Variant(doc, field, "exact", value.casefold()))
            if len(_norm(value)) >= 4:
                variants.append(Variant(doc, field, "normalised", _norm(value)))
            variants += [Variant(doc, field, "date_format", r.casefold()) for r in _date_renderings(value)]
            if field == "patient_name":
                for part in value.split():
                    if len(part) >= 3 and part.casefold() not in TEMPLATE_WORDS:
                        variants.append(Variant(doc, field, "name_part", part.casefold(), whole_word=True))
    return variants


def scan_text(text: str, variants: Iterable[Variant]) -> list[Variant]:
    """Variants found in text: one hit per owning letter + field (the first variant kind that matched)."""
    folded, normed = text.casefold(), _norm(text)
    hits: dict[tuple[str, str], Variant] = {}
    for v in variants:
        key = (v.document_id, v.field)
        if key in hits:
            continue
        if v.kind == "normalised":
            found = v.needle in normed
        elif v.whole_word:
            found = re.search(rf"(?<![a-z]){re.escape(v.needle)}(?![a-z])", folded) is not None
        else:
            found = v.needle in folded
        if found:
            hits[key] = v
    return list(hits.values())


def _findings(location: str, record: int, hits: list[Variant]) -> list[LeakFinding]:
    return [LeakFinding(location, record, h.document_id, h.field, h.kind) for h in hits]


def scan_model_log(path: Path, variants: list[Variant], batch_id: str | None) -> tuple[int, int, list[LeakFinding]]:
    """Scan every logged model request (and, separately, its response). Returns (requests, responses, findings)."""
    requests = responses = 0
    findings: list[LeakFinding] = []
    if not path.exists():
        return 0, 0, []
    with path.open(encoding="utf-8") as fh:
        for n, line in enumerate(fh, start=1):
            record = json.loads(line)
            if batch_id is not None and record.get("batch_id") != batch_id:
                continue
            requests += 1
            findings += _findings("model_request", n, scan_text(json.dumps(record.get("request"), ensure_ascii=False), variants))
            if record.get("response") is not None:
                responses += 1
                findings += _findings("model_response", n,
                                      scan_text(json.dumps(record["response"], ensure_ascii=False), variants))
    return requests, responses, findings


def scan_jsonl(path: Path, variants: list[Variant], location: str, batch_id: str | None = None) -> tuple[int, list[LeakFinding]]:
    count, findings = 0, []
    if not path.exists():
        return 0, []
    with path.open(encoding="utf-8") as fh:
        for n, line in enumerate(fh, start=1):
            if batch_id is not None and json.loads(line).get("batch_id") not in (batch_id, None):
                continue
            count += 1
            findings += _findings(location, n, scan_text(line, variants))
    return count, findings


def scan_file(path: Path, variants: list[Variant], location: str) -> tuple[int, list[LeakFinding]]:
    if not path.exists():
        return 0, []
    return 1, _findings(location, 1, scan_text(path.read_text(encoding="utf-8"), variants))
