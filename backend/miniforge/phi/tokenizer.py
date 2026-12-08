"""L4 — span resolution, value propagation and typed tokenization.

1. Overlapping spans are merged into one span covering their union, typed by the highest
   priority member (labelled fields beat generic detections), so no fragment is left behind.
2. Every detected value is propagated: all other occurrences of the same value (case- and
   separator-insensitive), every rendering of the same calendar date, and every name part
   (>= 3 letters, whole word) are tokenized too.
3. Each distinct value gets one token per document; repeats reuse it. Tokens carry a per-document
   random nonce, so they cannot be predicted or imitated from inside a letter.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date

from .patterns import DATE_PATTERNS
from .vocab import DOMAIN_TERMS
from .types import DATE_TYPES, NAME_TYPES, PRIORITY, Layer, PHIType, Span, make_token, new_token_nonce

_SEP = r"[\s\-_./,'’#]*"
_NAME_PART_STOPWORDS = frozenset(
    {"the", "and", "for", "von", "van", "der", "del", "de", "la", "le", "mr", "mrs", "ms", "dr", "jr", "sr",
     "iii", "miss", "patient", "member", "insured"}
)
_MONTHS = {m: i for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], start=1)}


def normalise_value(value: str) -> str:
    return re.sub(r"[\s\-_./,'’#]", "", value.casefold())


def parse_date(value: str) -> date | None:
    """Best-effort canonical date for propagation across formats. None if ambiguous/invalid."""
    v = value.strip().casefold().replace(",", " ")
    try:
        if m := re.fullmatch(r"(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})", v):
            return date(int(m[1]), int(m[2]), int(m[3]))
        if m := re.fullmatch(r"(\d{4})(\d{2})(\d{2})", v):
            return date(int(m[1]), int(m[2]), int(m[3]))
        if m := re.fullmatch(r"(\d{1,2})[-/.](\d{1,2})[-/.](\d{4})", v):
            a, b, y = int(m[1]), int(m[2]), int(m[3])
            if a > 12 and b <= 12:
                return date(y, b, a)  # D/M/Y is unambiguous only when day > 12
            if a <= 12 and b > 12:
                return date(y, a, b)
            if a <= 12 and b <= 12 and a == b:
                return date(y, a, b)
            return date(y, a, b) if a <= 12 else None  # US convention default
        words = re.findall(r"[a-z]+|\d+", v)
        month = next((_MONTHS[w[:3]] for w in words if w[:3] in _MONTHS and not w.isdigit()), None)
        nums = [int(w) for w in words if w.isdigit()]
        if month and len(nums) == 2:
            day, year = (nums[0], nums[1]) if nums[0] <= 31 and nums[1] > 31 else (nums[1], nums[0])
            if year < 100:
                year += 1900 if year > 30 else 2000
            return date(year, month, day)
    except ValueError:
        return None
    return None


def resolve_overlaps(spans: list[Span]) -> list[Span]:
    """Union overlapping spans; the merged span takes the highest-priority type."""
    merged: list[Span] = []
    for span in sorted(spans, key=lambda s: (s.start, -s.end)):
        if merged and span.start < merged[-1].end:
            last = merged[-1]
            best = last if PRIORITY[last.type] >= PRIORITY[span.type] else span
            merged[-1] = Span(last.start, max(last.end, span.end), best.type, best.layer)
        else:
            merged.append(span)
    return merged


def _value_regex(value: str) -> re.Pattern[str] | None:
    parts = re.findall(r"[^\W_]+", value)
    if not parts or sum(len(p) for p in parts) < 3:
        return None
    body = _SEP.join(re.escape(p) for p in parts)
    return re.compile(rf"(?<![^\W_]){body}(?![^\W_])", re.IGNORECASE)


def propagate(text: str, spans: list[Span]) -> list[Span]:
    extra: list[Span] = []
    dates: dict[date, PHIType] = {}
    for span in spans:
        value = text[span.start:span.end]
        if span.type in DATE_TYPES and (d := parse_date(value)):
            # Remember the most specific type for this calendar date.
            if d not in dates or PRIORITY[span.type] > PRIORITY[dates[d]]:
                dates[d] = span.type
        if (rx := _value_regex(value)) is not None:
            extra += [Span(m.start(), m.end(), span.type, Layer.PROPAGATION) for m in rx.finditer(text)]
        if span.type in NAME_TYPES:
            for part in re.findall(r"[A-Za-z][A-Za-z'’-]*[A-Za-z]", value):
                if (len(part) >= 3 and part.casefold() not in _NAME_PART_STOPWORDS
                        and part.casefold() not in DOMAIN_TERMS):
                    rx_part = re.compile(rf"(?<![A-Za-z]){re.escape(part)}(?![A-Za-z])", re.IGNORECASE)
                    extra += [Span(m.start(), m.end(), PHIType.PERSON, Layer.PROPAGATION)
                              for m in rx_part.finditer(text)]
    # Every rendering of a known calendar date gets that date's type.
    for pattern in DATE_PATTERNS:
        for m in pattern.finditer(text):
            if (d := parse_date(m.group(0))) in dates:
                extra.append(Span(m.start(), m.end(), dates[d], Layer.PROPAGATION))
    return resolve_overlaps(spans + extra)


@dataclass
class TokenAssignment:
    tokenized_text: str
    # token -> (type, value). Values are PHI: never print this object's contents.
    entries: dict[str, tuple[PHIType, str]] = field(repr=False)
    counts: dict[str, int] = field(default_factory=dict)

    def __repr__(self) -> str:
        return f"TokenAssignment(tokens={len(self.entries)}, counts={self.counts})"


def assign_tokens(text: str, spans: list[Span], nonce: str | None = None) -> TokenAssignment:
    """One token per distinct value. All tokens of a document share one random nonce."""
    nonce = nonce or new_token_nonce()
    by_key: dict[tuple[str, str], str] = {}
    entries: dict[str, tuple[PHIType, str]] = {}
    counters: dict[PHIType, int] = {}
    counts: dict[str, int] = {}
    out: list[str] = []
    cursor = 0
    for span in spans:  # already sorted and non-overlapping
        value = text[span.start:span.end]
        d = parse_date(value) if span.type in DATE_TYPES else None
        key = (span.type.value, d.isoformat() if d else normalise_value(value))
        token = by_key.get(key)
        if token is None:
            counters[span.type] = counters.get(span.type, 0) + 1
            token = make_token(span.type, counters[span.type], nonce)
            by_key[key] = token
            entries[token] = (span.type, value)
        counts[span.type.value] = counts.get(span.type.value, 0) + 1
        out.append(text[cursor:span.start])
        out.append(token)
        cursor = span.end
    out.append(text[cursor:])
    return TokenAssignment("".join(out), entries, counts)
