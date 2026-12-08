"""Shared PHI types.

Spans hold offsets and types only, never the matched text, so they are safe to print.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from enum import Enum

from ..models.common import PHIField


class PHIType(str, Enum):
    # Label-anchored types: map 1:1 to the policy's detokenizable fields.
    PATIENT_NAME = "PATIENT_NAME"
    DOB = "DOB"
    MEMBER_ID = "MEMBER_ID"
    CLAIM_NUMBER = "CLAIM_NUMBER"
    DOS = "DOS"
    # Generic types: never released by any policy.
    PERSON = "PERSON"
    DATE = "DATE"
    ID = "ID"
    SSN = "SSN"
    PHONE = "PHONE"
    EMAIL = "EMAIL"
    URL = "URL"
    ADDRESS = "ADDRESS"
    LOCATION = "LOCATION"


# Only these token types can ever be de-tokenized (policy detokenize lists use PHIField names).
RELEASABLE_FIELD: dict[PHIType, PHIField] = {
    PHIType.PATIENT_NAME: PHIField.PATIENT_NAME,
    PHIType.DOB: PHIField.DATE_OF_BIRTH,
    PHIType.MEMBER_ID: PHIField.MEMBER_ID,
    PHIType.CLAIM_NUMBER: PHIField.CLAIM_NUMBER,
    PHIType.DOS: PHIField.DATE_OF_SERVICE,
}

# Higher wins when spans overlap: specific labelled fields beat generic detections.
PRIORITY: dict[PHIType, int] = {
    PHIType.PATIENT_NAME: 100,
    PHIType.DOB: 100,
    PHIType.MEMBER_ID: 100,
    PHIType.CLAIM_NUMBER: 100,
    PHIType.DOS: 100,
    PHIType.SSN: 90,
    PHIType.EMAIL: 90,
    PHIType.PHONE: 80,
    PHIType.URL: 80,
    PHIType.ADDRESS: 70,
    PHIType.ID: 60,
    PHIType.DATE: 50,
    PHIType.PERSON: 40,
    PHIType.LOCATION: 30,
}

NAME_TYPES = frozenset({PHIType.PATIENT_NAME, PHIType.PERSON})
DATE_TYPES = frozenset({PHIType.DOB, PHIType.DOS, PHIType.DATE})


class Layer(str, Enum):
    LABEL = "L1_label"
    PATTERN = "L2_pattern"
    NER = "L3_ner"
    PROPAGATION = "L4_propagation"


@dataclass(frozen=True, slots=True)
class Span:
    start: int
    end: int
    type: PHIType
    layer: Layer

    def __post_init__(self) -> None:
        if not (0 <= self.start < self.end):
            raise ValueError("invalid span offsets")

    def overlaps(self, other: "Span") -> bool:
        return self.start < other.end and other.start < self.end


# System tokens: `[[TYPE_N_nonce]]`, where `nonce` is 8 random hex characters drawn once per document
# (secrets.token_hex). A letter author cannot predict another document's tokens, and token-shaped text
# in a letter is removed at ingest, so text inside a letter can never name a real token. The legacy
# form without a nonce is still *recognised* (old results, docs) but never issued.
TOKEN_NONCE_HEX = 8
TOKEN_PATTERN = r"\[\[[A-Z_]+_\d+(?:_[0-9a-f]{8})?\]\]"


def new_token_nonce() -> str:
    return secrets.token_hex(TOKEN_NONCE_HEX // 2)


def make_token(phi_type: PHIType, n: int, nonce: str) -> str:
    if not re.fullmatch(rf"[0-9a-f]{{{TOKEN_NONCE_HEX}}}", nonce):
        raise ValueError("token nonce must be lowercase hex")
    return f"[[{phi_type.value}_{n}_{nonce}]]"


def strip_token_nonces(text: str) -> str:
    """`[[TYPE_N_nonce]]` -> `[[TYPE_N]]`, for display and for tests comparing token structure."""
    return re.sub(r"(\[\[[A-Z_]+_\d+)_[0-9a-f]{8}\]\]", r"\1]]", text)
