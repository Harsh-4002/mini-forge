"""Shared PHI types.

Spans hold offsets and types only, never the matched text, so they are safe to print.
"""

from __future__ import annotations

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


TOKEN_PATTERN = r"\[\[[A-Z_]+_\d+\]\]"


def make_token(phi_type: PHIType, n: int) -> str:
    return f"[[{phi_type.value}_{n}]]"
