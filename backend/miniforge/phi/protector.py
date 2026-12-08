"""PHI protection pipeline for one letter.

    raw letter ─► remove token look-alikes (untrusted) ─► facts (amount, CARC) from raw
               ─► L1 labels + L2 patterns + L3 NER ─► L4 merge/propagate ─► typed tokens
               ─► vault (encrypted, per correlation ID) ─► independent residual scan
               ─► readability / identity checks ─► SAFE or FAIL_CLOSED

A FAIL_CLOSED document is still tokenized and vaulted (so a human-review action can release its
claim number under policy), but its text can never be obtained for a model call.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum

from ..errors import IngestError, NerRuntimeError
from .ingest import RawDocument
from .known_values import LOOKALIKE_MARKER
from .labels import detect_labels
from .ner import NerEngine
from .parser import DocumentFacts, extract_facts
from .patterns import detect_patterns
from .residual import ResidualReport, scan
from .tokenizer import assign_tokens, propagate, resolve_overlaps
from .types import NAME_TYPES, PHIType
from .vault import TokenVault

# Letter text imitating the token syntax is untrusted. Every look-alike — ASCII or Unicode double
# brackets with or without spaces, and bare system token names such as PATIENT_NAME_1 — is replaced
# with an inert public marker *before detection*, so it can never be confused with a real token, can
# never resolve to a vault value, and never becomes a vault value itself (no cross-document poisoning).
_OPEN = "[\\[\uFF3B\u27E6\u301A]"     # [ ［ ⟦ 〚
_CLOSE = "[\\]\uFF3D\u27E7\u301B]"
_LOOKALIKE_TOKEN = re.compile(rf"{_OPEN}[ \t]*{_OPEN}[^\n\[\]\uFF3B\uFF3D]{{0,80}}?{_CLOSE}[ \t]*{_CLOSE}")
_DOUBLE_OPEN = re.compile(rf"{_OPEN}[ \t]*{_OPEN}|[\u27E6\u301A]")
_DOUBLE_CLOSE = re.compile(rf"{_CLOSE}[ \t]*{_CLOSE}|[\u27E7\u301B]")
_BARE_TOKEN_NAME = re.compile(
    r"(?<![A-Za-z0-9])(?:" + "|".join(sorted((t.value for t in PHIType), key=len, reverse=True))
    + r")_\d+(?:_[0-9a-f]{8})?(?![A-Za-z0-9])"
)


def neutralise_token_lookalikes(text: str) -> tuple[str, bool]:
    """Return (text without token look-alikes, whether any were found)."""
    out = _LOOKALIKE_TOKEN.sub(LOOKALIKE_MARKER, text)
    out = _DOUBLE_OPEN.sub("(", out)
    out = _DOUBLE_CLOSE.sub(")", out)
    out = _BARE_TOKEN_NAME.sub(LOOKALIKE_MARKER, out)
    return out, out != text


class Status(str, Enum):
    SAFE = "safe"
    FAIL_CLOSED = "fail_closed"


class ModelAccessDenied(Exception):
    """Raised when code tries to obtain model text for a document that failed closed."""


@dataclass(frozen=True)
class ProtectedDocument:
    document_id: str
    correlation_id: str
    sha256: str
    status: Status
    reasons: tuple[str, ...]
    facts: DocumentFacts | None
    token_counts: dict[str, int] = field(default_factory=dict)
    tokens_by_type: dict[str, tuple[str, ...]] = field(default_factory=dict)
    residual: ResidualReport | None = None
    _tokenized_text: str = field(default="", repr=False)

    @property
    def model_text(self) -> str:
        """Tokenized text for a model call. Only available when the document is SAFE."""
        if self.status is not Status.SAFE:
            raise ModelAccessDenied("document failed closed; text is not available for model calls")
        return self._tokenized_text

    @property
    def review_text(self) -> str:
        """Tokenized text for human review / UI display (no raw PHI, never sent to a model)."""
        return self._tokenized_text


class PHIProtector:
    def __init__(self, vault: TokenVault, ner: NerEngine | None):
        """`ner=None` means NER is unavailable/disabled: every document fails closed."""
        self._vault = vault
        self._ner = ner

    def protect(self, raw: RawDocument, correlation_id: str) -> ProtectedDocument:
        reasons: list[str] = []
        text, lookalike = neutralise_token_lookalikes(raw.text)
        if lookalike:
            # Input imitating our token syntax is suspicious (possible attempt to trigger
            # de-tokenization): neutralise it and fail closed for human review.
            reasons.append("token_lookalike")

        spans = detect_labels(text) + detect_patterns(text)
        if self._ner is None:
            reasons.append("ner_unavailable")
        else:
            try:
                spans += self._ner.detect(text)
            except NerRuntimeError:
                reasons.append("ner_error")

        merged = propagate(text, resolve_overlaps(spans))
        # The look-alike marker is public text: never tokenize it as if it were an identity.
        merged = [s for s in merged if any(ch.isalnum() for ch in text[s.start:s.end].replace(LOOKALIKE_MARKER, ""))]
        assignment = assign_tokens(text, merged)
        for token, (phi_type, value) in assignment.entries.items():
            self._vault.store(correlation_id, token, phi_type, value)

        tokenized = assignment.tokenized_text
        facts = extract_facts(text, tokenized)
        residual = scan(tokenized, known_values=assignment.entries.values(), ner=self._ner)
        reasons += residual.reasons()

        if not facts.readable:
            reasons.append("unreadable")
        if not any(phi_type in NAME_TYPES for phi_type, _ in assignment.entries.values()):
            # A denial letter is always about a patient. If no name was detected at all,
            # detection may have missed it: never assume the letter is clean.
            reasons.append("identity_not_located")

        tokens_by_type: dict[str, list[str]] = {}
        for token, (phi_type, _) in assignment.entries.items():
            tokens_by_type.setdefault(phi_type.value, []).append(token)

        return ProtectedDocument(
            document_id=raw.document_id,
            correlation_id=correlation_id,
            sha256=raw.sha256,
            status=Status.FAIL_CLOSED if reasons else Status.SAFE,
            reasons=tuple(dict.fromkeys(reasons)),
            facts=facts,
            token_counts=dict(assignment.counts),
            tokens_by_type={k: tuple(v) for k, v in tokens_by_type.items()},
            residual=residual,
            _tokenized_text=tokenized,
        )

    @staticmethod
    def rejected(document_id: str, correlation_id: str, error: IngestError) -> ProtectedDocument:
        """Result for a document that could not be ingested at all (always fail closed)."""
        return ProtectedDocument(
            document_id=document_id,
            correlation_id=correlation_id,
            sha256="",
            status=Status.FAIL_CLOSED,
            reasons=(f"ingest:{error.reason}",),
            facts=None,
        )
