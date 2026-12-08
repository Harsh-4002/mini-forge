"""L1 — label-anchored extraction.

Finds `<label> : <value>` lines using generic synonym lists (no document-specific rules) and
returns spans covering the value. Labels give the token its specific, releasable type.
"""

from __future__ import annotations

import re

from .types import Layer, PHIType, Span

_SYNONYMS: dict[PHIType, tuple[str, ...]] = {
    PHIType.PATIENT_NAME: (
        r"patient(?:'s)?(?:\s+full)?(?:\s+name)?", r"member(?:'s)?\s+name", r"insured(?:'s)?(?:\s+name)?",
        r"subscriber(?:'s)?\s+name", r"beneficiary(?:\s+name)?", r"enrollee(?:\s+name)?", r"name",
    ),
    PHIType.DOB: (r"date\s+of\s+birth", r"birth\s*date", r"d\.?\s*o\.?\s*b\.?", r"born"),
    PHIType.MEMBER_ID: (
        r"member\s*(?:id|#|no\.?|number|identification(?:\s+number)?)", r"subscriber\s*(?:id|#|no\.?|number)",
        r"insured\s*(?:id|#|no\.?|number)", r"policy\s*(?:id|#|no\.?|number)", r"id\s*(?:#|no\.?|number)",
        r"health\s+plan\s+id", r"medicaid\s+id", r"medicare\s+(?:id|number)", r"mbi",
    ),
    PHIType.CLAIM_NUMBER: (
        r"claim\s*(?:#|no\.?|number|id|reference(?:\s+number)?)", r"icn", r"dcn",
        r"internal\s+control\s+number", r"payer\s+claim\s+(?:id|number)",
    ),
    PHIType.DOS: (r"dates?\s+of\s+service", r"service\s+dates?", r"d\.?\s*o\.?\s*s\.?"),
    PHIType.ID: (
        r"account\s*(?:#|no\.?|number)", r"patient\s+account(?:\s+number)?", r"mrn",
        r"medical\s+record\s*(?:#|no\.?|number)?", r"ssn", r"social\s+security(?:\s+number)?",
        r"group\s*(?:#|no\.?|number)", r"authori[sz]ation\s*(?:#|no\.?|number)",
    ),
    PHIType.PHONE: (r"phone(?:\s+number)?", r"tel(?:ephone)?", r"fax"),
    PHIType.EMAIL: (r"e-?mail(?:\s+address)?",),
    PHIType.ADDRESS: (r"(?:home\s+|mailing\s+|street\s+)?address",),
}

# Longest synonyms first so "patient account number" wins over "patient".
_ALTERNATIVES = sorted(
    ((syn, t) for t, syns in _SYNONYMS.items() for syn in syns), key=lambda p: len(p[0]), reverse=True
)
_LABEL_LINE = re.compile(
    r"(?im)^[ \t]*(?P<label>" + "|".join(f"(?:{s})" for s, _ in _ALTERNATIVES) + r")[ \t]*[:#][ \t]*(?P<value>\S[^\n]*?)[ \t]*$"
)
_COMPILED = [(re.compile(rf"(?i)^(?:{s})$"), t) for s, t in _ALTERNATIVES]


def _type_for(label: str) -> PHIType | None:
    label = re.sub(r"\s+", " ", label.strip())
    for pattern, phi_type in _COMPILED:
        if pattern.match(label):
            return phi_type
    return None


def detect_labels(text: str) -> list[Span]:
    spans: list[Span] = []
    for match in _LABEL_LINE.finditer(text):
        phi_type = _type_for(match.group("label"))
        if phi_type is None:
            continue
        start, end = match.span("value")
        if end > start:
            spans.append(Span(start, end, phi_type, Layer.LABEL))
    return spans
