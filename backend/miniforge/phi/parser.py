"""Deterministic, non-PHI facts needed for classification and policy.

Billed amount and CARC are read from the raw text *before* tokenization (they are not PHI
and must survive). Readability is assessed on the tokenized text so identifiers do not count
as garbled words. Nothing here uses evaluation ground truth or document-specific rules.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation

from .types import TOKEN_PATTERN

_AMOUNT_LABEL = re.compile(
    r"(?im)^\s*(?:billed\s+amount|amount\s+billed|total\s+(?:billed|charges?)|billed\s+charges?|charges?)"
    r"\s*[:#]?\s*(?P<value>[^\n]*)$"
)
_MONEY = re.compile(r"^\$?\s*(?P<num>\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)\s*(?:usd)?\s*$", re.I)

_CARC_LABEL = re.compile(
    r"(?i)(?:claim\s+adjustment\s+reason\s+code|adjustment\s+reason\s+code|reason\s+code|\bCARC\b)"
    r"\s*(?:\(CARC\))?\s*[:#]?\s*(?:(?:CO|PR|OA|PI|CR)\s*-\s*)?(?P<code>[A-Z]?\d{1,3})\b"
)
_CARC_GROUP = re.compile(r"\b(?:CO|PR|OA|PI|CR)-(?P<code>[A-Z]?\d{1,3})\b")

_UNREADABLE_MARKER = re.compile(
    r"(?i)\b(?:unreadable|illegible|not\s+legible|scan\s+(?:error|failed|unreadable)|garbled|corrupt(?:ed)?)\b"
)
_GARBLED_WORD = re.compile(r"(?=.*[A-Za-z])(?=.*[#@%^*~|\\{}<>$\d])")
_TOKEN = re.compile(TOKEN_PATTERN)


@dataclass(frozen=True)
class DocumentFacts:
    billed_amount: Decimal | None
    billed_amount_status: str  # "parsed" | "unparseable" | "absent"
    carc: str | None
    carc_status: str  # "parsed" | "absent" | "conflict"
    readable: bool
    readability_score: float
    garbled_words: int
    unreadable_marker: bool


def parse_billed_amount(raw: str) -> tuple[Decimal | None, str]:
    values = [m.group("value").strip() for m in _AMOUNT_LABEL.finditer(raw)]
    if not values:
        return None, "absent"
    parsed: set[Decimal] = set()
    for value in values:
        match = _MONEY.match(value)
        if not match:
            return None, "unparseable"
        try:
            parsed.add(Decimal(match.group("num").replace(",", "")))
        except InvalidOperation:
            return None, "unparseable"
    if len(parsed) != 1:
        return None, "unparseable"  # conflicting amounts: never guess
    return parsed.pop(), "parsed"


def parse_carc(raw: str) -> tuple[str | None, str]:
    codes = {m.group("code").upper() for m in _CARC_LABEL.finditer(raw)}
    codes |= {m.group("code").upper() for m in _CARC_GROUP.finditer(raw)}
    if not codes:
        return None, "absent"
    if len(codes) > 1:
        return None, "conflict"
    return codes.pop(), "parsed"


def assess_readability(tokenized: str) -> tuple[bool, float, int, bool]:
    words = [w for w in _TOKEN.sub(" ", tokenized).split() if any(ch.isalpha() for ch in w)]
    # Strip ordinary trailing/leading punctuation before judging a word.
    cleaned = [w.strip(".,;:!?()[]\"'") for w in words]
    garbled = sum(1 for w in cleaned if w and _GARBLED_WORD.match(w) and not re.fullmatch(r"\$?\d[\d,.]*", w))
    marker = bool(_UNREADABLE_MARKER.search(tokenized))
    total = max(len(cleaned), 1)
    score = round(1 - garbled / total, 3)
    readable = not marker and garbled < 5 and score >= 0.8 and len(cleaned) >= 5
    return readable, score, garbled, marker


def extract_facts(raw: str, tokenized: str) -> DocumentFacts:
    amount, amount_status = parse_billed_amount(raw)
    carc, carc_status = parse_carc(raw)
    readable, score, garbled, marker = assess_readability(tokenized)
    return DocumentFacts(
        billed_amount=amount,
        billed_amount_status=amount_status,
        carc=carc,
        carc_status=carc_status,
        readable=readable,
        readability_score=score,
        garbled_words=garbled,
        unreadable_marker=marker,
    )
