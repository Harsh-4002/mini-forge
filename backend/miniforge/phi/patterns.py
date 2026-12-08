"""L2 — format-agnostic pattern detection.

Catches identifiers wherever they occur (labelled or not) without relying on the data pack's
formats. Money amounts and CARC group codes are exempt because they are needed downstream and
are not PHI.
"""

from __future__ import annotations

import re

from .types import Layer, PHIType, Span
from .vocab import DOMAIN_TERMS

MONTH = r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?"
ORD = r"(?:st|nd|rd|th)?"

DATE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?<!\d)\d{4}[-/.]\d{1,2}[-/.]\d{1,2}(?!\d)"),                       # 2024-03-05
    re.compile(r"(?<!\d)\d{1,2}[-/.]\d{1,2}[-/.](?:\d{4}|\d{2})(?!\d)"),             # 03/05/2024, 3.5.24
    re.compile(rf"(?i)\b{MONTH}\s+\d{{1,2}}{ORD},?\s+\d{{2,4}}\b"),                  # March 5th, 2024
    re.compile(rf"(?i)\b\d{{1,2}}{ORD}\s+(?:of\s+)?{MONTH},?\s+\d{{2,4}}\b"),        # 5 March 2024
    re.compile(rf"(?i)\b\d{{1,2}}-{MONTH}-\d{{2,4}}\b"),                             # 05-Mar-24
    re.compile(rf"(?i)\b{MONTH}\s+\d{{4}}\b"),                                       # March 2024
    re.compile(r"(?<!\d)(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?!\d)"),  # 20240305
)

_PATTERNS: tuple[tuple[PHIType, re.Pattern[str]], ...] = (
    (PHIType.EMAIL, re.compile(r"[\w.+'-]+@[\w-]+(?:\.[\w-]+)+")),
    (PHIType.URL, re.compile(r"(?i)\b(?:https?://|www\.)\S+")),
    (PHIType.SSN, re.compile(r"(?<!\d)\d{3}[- ]\d{2}[- ]\d{4}(?!\d)")),
    (PHIType.PHONE, re.compile(r"(?<![\w-])(?:\+?1[-.\s]?)?(?:\(\d{3}\)\s?|\d{3}[-.\s])\d{3}[-.\s]\d{4}(?![\w-])")),
    (PHIType.ADDRESS, re.compile(
        r"(?i)\b\d{1,6}\s+(?:[A-Z][a-z0-9'.-]*\s+){1,4}"
        r"(?:street|st|avenue|ave|road|rd|boulevard|blvd|lane|ln|drive|dr|court|ct|way|place|pl|terrace|circle|parkway|pkwy|highway|hwy)\b\.?"
        r"(?:,?\s+(?:apt|suite|ste|unit|#)\.?\s*[\w-]+)?"
    )),
    (PHIType.ADDRESS, re.compile(r"(?i)\bP\.?\s?O\.?\s+box\s+\d+\b")),
    (PHIType.ADDRESS, re.compile(r"\b[A-Z]{2}\s+\d{5}(?:-\d{4})?\b")),               # state + ZIP
    # Identifiers: alphanumeric runs mixing letters and digits, optionally with separators.
    (PHIType.ID, re.compile(r"(?<![\w$])(?=[A-Za-z0-9#-]*\d)(?=[A-Za-z0-9#-]*[A-Za-z])[A-Za-z0-9]+(?:[-#][A-Za-z0-9]+)+(?![\w])")),
    (PHIType.ID, re.compile(r"(?<![\w$])(?=\w*\d)(?=\w*[A-Za-z])[A-Za-z]{1,6}\d{3,}[A-Za-z0-9]*(?![\w])")),
    (PHIType.ID, re.compile(r"(?<![\w$.,])#?\d{6,}(?![\w,]|\.\d)")),                 # bare long numbers
)

# Not PHI and needed downstream.
_EXEMPT = (
    re.compile(r"(?i)^(?:CO|PR|OA|PI|CR)-[A-Z]?\d{1,3}$"),   # CARC group codes
    re.compile(r"(?i)^SOP-\d{1,4}$"),                       # SOP references
    re.compile(r"(?i)^\d{1,4}-(?:day|days|week|weeks|month|months|year|years|hour|hours)$"),  # durations
    re.compile(r"(?i)^\d{1,4}(?:st|nd|rd|th)$"),            # ordinals
)

# Context-cued person names: a cue word followed by 2-4 capitalised name words (incl. initials,
# apostrophes, hyphens). Complements NER for names in prose.
_NAME_WORD = r"(?:[A-Z][a-z]*\.|[A-Z]['’]?[A-Za-z]+(?:[-'’][A-Z]?[a-z]+)*)"
_CUE_WORDS = (
    r"patient|member|insured|beneficiary|subscriber|enrollee|dependent|guarantor|named|regarding|re:|"
    r"for|dear|by|with|from|to|about|called"
)
# Case-insensitive cue, case-SENSITIVE name: the name part stops at the first non-capitalised word.
# Names never span lines: words are separated by spaces/tabs only.
_NAME_CUES = re.compile(rf"(?i:\b(?:{_CUE_WORDS})[ \t]+)(?P<name>{_NAME_WORD}(?:[ \t]+{_NAME_WORD}){{1,3}})")
_HONORIFIC = re.compile(rf"(?i:\b(?:mr|mrs|ms|miss|mx|dr)\.?[ \t]+)(?P<name>{_NAME_WORD}(?:[ \t]+{_NAME_WORD}){{0,3}})")
# Phrases that look like names after a cue but are not (domain vocabulary, not PHI).
_NOT_NAMES = re.compile(
    r"(?i)^(?:provider|services?|claims?|department|health|plan|care|medicare|medicaid|advantage|program|"
    r"the|this|that|your|our|questions|information|review|reconsideration|payment|coverage|benefits?|"
    r"appeals?|remittance|denial|notice|records?|additional|clinical|team|services?|human|automated|"
    r"systems?|filing|timely|eligibility|authori[sz]ation|billing|corrections|work|queue|payer|provider)\b"
)


def _date_spans(text: str) -> list[Span]:
    return [Span(m.start(), m.end(), PHIType.DATE, Layer.PATTERN) for p in DATE_PATTERNS for m in p.finditer(text)]


def detect_patterns(text: str) -> list[Span]:
    spans = _date_spans(text)
    for phi_type, pattern in _PATTERNS:
        for match in pattern.finditer(text):
            value = match.group(0).rstrip(".")
            if any(e.match(value) for e in _EXEMPT):
                continue
            spans.append(Span(match.start(), match.start() + len(value), phi_type, Layer.PATTERN))
    for rx in (_NAME_CUES, _HONORIFIC):
        for match in rx.finditer(text):
            name = match.group("name")
            words = re.findall(r"[A-Za-z'’]+", name)
            if _NOT_NAMES.match(name) or all(w.casefold() in DOMAIN_TERMS for w in words):
                continue
            spans.append(Span(match.start("name"), match.end("name"), PHIType.PERSON, Layer.PATTERN))
    return spans
