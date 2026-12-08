"""L3 — local NER via Microsoft Presidio + spaCy `en_core_web_sm`.

- Runs entirely in-process; no network or cloud service.
- The model must already be installed: we never let Presidio auto-download a model.
- Any initialisation or analysis error raises `NerUnavailableError` / `NerRuntimeError`
  with a fixed message (no text). Callers fail closed.
"""

from __future__ import annotations

import logging
import re
import threading
from collections.abc import Callable
from typing import Any

from ..errors import NerRuntimeError, NerUnavailableError
from .types import Layer, PHIType, Span
from .vocab import DOMAIN_TERMS

MODEL_NAME = "en_core_web_sm"

# Presidio entity -> our type. ORGANIZATION / NRP are deliberately not mapped: payer names and
# demographic terms are not patient identifiers here.
ENTITY_MAP: dict[str, PHIType] = {
    "PERSON": PHIType.PERSON,
    "LOCATION": PHIType.LOCATION,
    "DATE_TIME": PHIType.DATE,
    "US_SSN": PHIType.SSN,
    "PHONE_NUMBER": PHIType.PHONE,
    "EMAIL_ADDRESS": PHIType.EMAIL,
    "URL": PHIType.URL,
    "US_DRIVER_LICENSE": PHIType.ID,
    "US_PASSPORT": PHIType.ID,
    "US_BANK_NUMBER": PHIType.ID,
    "US_ITIN": PHIType.ID,
    "CREDIT_CARD": PHIType.ID,
    "IBAN_CODE": PHIType.ID,
    "IP_ADDRESS": PHIType.ID,
    "MEDICAL_LICENSE": PHIType.ID,
}
MIN_SCORE: dict[str, float] = {"PERSON": 0.6, "LOCATION": 0.6, "DATE_TIME": 0.5}
DEFAULT_MIN_SCORE = 0.4

# A DATE_TIME entity is only treated as PHI if it pins a calendar date (has a year, or a
# month name with a day). Durations such as "90-day" or "30 days" are not identifiers.
_CALENDAR = re.compile(
    r"(?i)(?:\b(?:19|20)\d{2}\b|\d{1,2}[/.-]\d{1,2}|\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s+\d{1,2}\b|\b\d{1,2}(?:st|nd|rd|th)?\s+(?:of\s+)?(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec))"
)



def _only_domain_terms(fragment: str) -> bool:
    words = re.findall(r"[A-Za-z']+", fragment.casefold())
    return bool(words) and all(w in DOMAIN_TERMS for w in words)


def _default_engine_factory() -> Any:
    # Imports are inside the factory so a broken installation surfaces as NerUnavailableError.
    import spacy.util
    from presidio_analyzer import AnalyzerEngine
    from presidio_analyzer.nlp_engine import NlpEngineProvider

    if not spacy.util.is_package(MODEL_NAME):
        raise RuntimeError("model not installed")
    provider = NlpEngineProvider(
        nlp_configuration={"nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": MODEL_NAME}]}
    )
    return AnalyzerEngine(nlp_engine=provider.create_engine(), supported_languages=["en"])


class NerEngine:
    """Thread-safe wrapper. Construct once per process (model load ~1-2 s)."""

    def __init__(self, engine_factory: Callable[[], Any] = _default_engine_factory):
        logging.getLogger("presidio-analyzer").setLevel(logging.ERROR)
        try:
            self._engine = engine_factory()
        except Exception:  # noqa: BLE001 - any failure means NER is unavailable
            raise NerUnavailableError("local NER engine could not be initialised") from None
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return f"NerEngine(model={MODEL_NAME!r})"

    def detect(self, text: str) -> list[Span]:
        try:
            with self._lock:
                results = self._engine.analyze(text=text, language="en", entities=list(ENTITY_MAP))
        except Exception:  # noqa: BLE001
            raise NerRuntimeError("local NER analysis failed") from None

        spans: list[Span] = []
        for r in results:
            phi_type = ENTITY_MAP.get(r.entity_type)
            if phi_type is None or r.score < MIN_SCORE.get(r.entity_type, DEFAULT_MIN_SCORE):
                continue
            start, end = int(r.start), int(r.end)
            # Trim whitespace/punctuation the model sometimes includes at span edges.
            while start < end and not text[start].isalnum():
                start += 1
            while end > start and not text[end - 1].isalnum():
                end -= 1
            if end <= start:
                continue
            fragment = text[start:end]
            if "\n" in fragment:
                # Never let one entity swallow neighbouring lines; keep the first line only.
                end = start + fragment.index("\n")
                fragment = text[start:end].rstrip()
                end = start + len(fragment)
                if end <= start:
                    continue
            if phi_type in (PHIType.PERSON, PHIType.LOCATION) and (
                _only_domain_terms(fragment) or re.fullmatch(r"SOP-\d{1,4}", fragment)
                or re.fullmatch(r"[a-z0-9]+(?:_[a-z0-9]+)+", fragment)  # snake_case machine identifiers
            ):
                continue
            if phi_type is PHIType.DATE and not _CALENDAR.search(fragment):
                continue
            spans.append(Span(start, end, phi_type, Layer.NER))
        return spans
