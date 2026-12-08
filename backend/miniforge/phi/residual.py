"""Independent residual PHI scanner.

Runs on tokenized text and answers one question: could PHI still remain? It deliberately does
NOT reuse the detection modules' patterns (separate formulations, separate code path), and adds
known-value matching (vault values for the letter) and a fresh NER pass. Any finding ⇒ the letter
fails closed. Findings carry types and counts only, never matched text.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

from ..errors import NerRuntimeError
from .ner import NerEngine
from .types import TOKEN_PATTERN, PHIType
from .vocab import DOMAIN_TERMS

_TOKEN = re.compile(TOKEN_PATTERN)
_PLACEHOLDER = "REDACTED"

_MONTHS = r"(?:january|february|march|april|may|june|july|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sep|sept|oct|nov|dec)"

_CHECKS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("date_numeric", re.compile(r"(?<!\d)\d{1,4}\s?[/.\-]\s?\d{1,2}\s?[/.\-]\s?\d{1,4}(?!\d)")),
    ("date_compact", re.compile(r"(?<!\d)(?:18|19|20)\d{6}(?!\d)")),
    ("date_month_name", re.compile(rf"(?i)\b{_MONTHS}\.?\s+\d{{1,2}}\b|\b\d{{1,2}}(?:st|nd|rd|th)?\s+(?:of\s+)?{_MONTHS}\b")),
    ("ssn_like", re.compile(r"(?<!\d)\d{3}\D{0,2}\d{2}\D{0,2}\d{4}(?!\d)")),
    ("phone_like", re.compile(r"(?<!\d)(?:\d\D{0,2})?\d{3}\D{0,3}\d{3}\D{0,2}\d{4}(?!\d)")),
    ("email_like", re.compile(r"\S@\S")),
    ("url_like", re.compile(r"(?i)\bhttps?:|\bwww\.")),
    ("zip_like", re.compile(r"\b[A-Z]{2}\s+\d{5}\b")),
    ("street_address", re.compile(r"(?i)\b\d+\s+\w+(?:\s+\w+)?\s+(?:street|st|avenue|ave|road|rd|lane|ln|drive|dr|boulevard|blvd)\b")),
    ("honorific_name", re.compile(r"\b(?:Mr|Mrs|Ms|Miss|Dr)\.?\s+[A-Z][a-z]")),

)

# A PHI label whose value is anything other than placeholders means a value was missed.
_LABELLED_VALUE = re.compile(
    r"(?im)^\s*(?:patient|name|member|insured|subscriber|beneficiary|enrollee|date\s+of\s+birth|birth\s*date|dob|born|"
    r"claim\s*(?:number|no\.?|#|id)|icn|account|mrn|ssn|social\s+security|date\s+of\s+service|dos|service\s+date|"
    r"phone|telephone|e-?mail|address)\b[^:#\n]{0,20}[:#][ \t]*(?P<v>[^\n]*)$"
)

# Independent cue check: a person-introducing word followed by capitalised words (not placeholders).
_CUED_NAME = re.compile(
    r"\b(?:by|with|for|from|to|regarding|named|dear|patient|member|insured|beneficiary|enrollee|subscriber|born|called|re:)"
    r"[ \t]+(?P<n>[A-Z][\w'’.-]*(?:[ \t]+[A-Z][\w'’.-]*){1,3})"
)

# Words with letters and digits that are not identifiers.
_BENIGN_ALNUM = re.compile(
    r"(?i)^(?:\d+(?:st|nd|rd|th)|\d+-(?:day|days|week|weeks|month|months|year|years|hour|hours)|"
    r"(?:co|pr|oa|pi|cr)-[a-z]?\d{1,3}|sop-\d{1,4}|[a-z]?\d{1,3})$"
)


@dataclass(frozen=True)
class ResidualReport:
    findings: dict[str, int] = field(default_factory=dict)

    @property
    def clean(self) -> bool:
        return not self.findings

    def reasons(self) -> list[str]:
        return [f"residual:{k}" for k in sorted(self.findings)]


def _normalise(value: str) -> str:
    return re.sub(r"[\s\-_./,'’#]", "", value.casefold())


def _known_value_hits(text: str, values: Iterable[tuple[PHIType, str]],
                      ignore_parts: frozenset[str] = frozenset()) -> int:
    folded = text.casefold()
    norm_text = _normalise(text)
    hits = 0
    for phi_type, value in values:
        if len(_normalise(value)) >= 3 and (value.casefold() in folded or _normalise(value) in norm_text):
            hits += 1
            continue
        if phi_type in (PHIType.PATIENT_NAME, PHIType.PERSON):
            for part in re.findall(r"[A-Za-z][A-Za-z'’-]*[A-Za-z]", value):
                if (len(part) >= 3 and part.casefold() not in DOMAIN_TERMS
                        and part.casefold() not in ignore_parts) and re.search(
                    rf"(?<![A-Za-z]){re.escape(part)}(?![A-Za-z])", text, re.IGNORECASE
                ):
                    hits += 1
                    break
    return hits


def scan(
    tokenized: str,
    *,
    known_values: Iterable[tuple[PHIType, str]] = (),
    ner: NerEngine | None,
    ignore_name_parts: frozenset[str] = frozenset(),
    vetted_text: str = "",
) -> ResidualReport:
    """`ignore_name_parts`: lower-cased words that are ordinary vocabulary of trusted content; a name
    part equal to one of them is not used as a leak signal (full values are always checked).
    `vetted_text`: text that already passed the full PHI gate (the tokenized letter). An NER entity whose
    exact text occurs in it adds no new information (e.g. a payer name repeated by the model), so it is
    not counted; pattern checks and known-value checks are unaffected."""
    """Return residual findings. `ner=None` is itself a finding (fail closed)."""
    findings: Counter[str] = Counter()
    text = _TOKEN.sub(_PLACEHOLDER, tokenized)

    if (n := _known_value_hits(text, known_values, ignore_name_parts)):
        findings["known_value"] += n

    for name, pattern in _CHECKS:
        if (n := len(pattern.findall(text))):
            findings[name] += n

    for match in _LABELLED_VALUE.finditer(text):
        remainder = re.sub(rf"{_PLACEHOLDER}|[\W_]", "", match.group("v"))
        if remainder:
            findings["labelled_value"] += 1

    for match in _CUED_NAME.finditer(text):
        words = re.findall(r"[A-Za-z'’]+", match.group("n"))
        if _PLACEHOLDER not in match.group("n") and not all(w.casefold() in DOMAIN_TERMS for w in words):
            findings["cued_name"] += 1

    for word in re.findall(r"[^\s]+", text):
        w = word.strip(".,;:!?()[]{}\"'")
        if w.startswith("$") or _PLACEHOLDER in w:
            continue
        has_digit = any(ch.isdigit() for ch in w)
        if has_digit and any(ch.isalpha() for ch in w) and len(w) >= 4 and not _BENIGN_ALNUM.match(w):
            findings["alphanumeric_identifier"] += 1
        elif re.fullmatch(r"#?\d{5,}", w):
            findings["long_number"] += 1

    vetted_folded = _TOKEN.sub(_PLACEHOLDER, vetted_text).casefold()
    if ner is None:
        findings["ner_unavailable"] += 1
    else:
        try:
            for span in ner.detect(text):
                fragment = text[span.start:span.end]
                if _PLACEHOLDER in fragment:
                    continue
                if vetted_folded and fragment.casefold() in vetted_folded:
                    continue
                findings[f"ner_{span.type.value.lower()}"] += 1
        except NerRuntimeError:
            findings["ner_error"] += 1

    return ResidualReport(dict(findings))
