"""Shared domain types."""

from __future__ import annotations

from enum import Enum


class PHIField(str, Enum):
    """PHI fields defined by the data pack (labels.json `phi` keys).

    These are the only field names a policy `detokenize` list may reference.
    """

    PATIENT_NAME = "patient_name"
    DATE_OF_BIRTH = "date_of_birth"
    MEMBER_ID = "member_id"
    CLAIM_NUMBER = "claim_number"
    DATE_OF_SERVICE = "date_of_service"


PHI_FIELD_NAMES: frozenset[str] = frozenset(f.value for f in PHIField)

# Identifier syntax for agent and tool names read from configuration.
IDENTIFIER_PATTERN = r"^[a-z][a-z0-9_]{0,63}$"
