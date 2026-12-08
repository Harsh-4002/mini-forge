"""Scoped de-tokenization.

Releases real values only for an *allowed* decision, only for the fields that decision lists,
and only from the current letter's vault entries (keyed by correlation ID). Tokens of any other
type, or from any other letter, stay tokens. `date_of_birth` is never released by any tool: no
tool needs it, and this holds even if a policy file were edited to list it.

The result object never renders values in repr/str.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..errors import DetokenizationError
from ..models.common import PHIField
from ..phi.types import RELEASABLE_FIELD, TOKEN_PATTERN, PHIType
from ..phi.vault import TokenVault
from .engine import Decision

NEVER_RELEASE = frozenset({PHIField.DATE_OF_BIRTH.value})
_FIELD_TO_TYPE: dict[str, PHIType] = {f.value: t for t, f in RELEASABLE_FIELD.items()}
_TOKEN = re.compile(TOKEN_PATTERN)


@dataclass(frozen=True)
class Released:
    fields: dict[str, str] = field(repr=False)          # field name -> value
    tokens: dict[str, str] = field(repr=False)          # token -> value (same values, for text rendering)
    missing: tuple[str, ...] = ()                       # allowed fields not present in the letter

    def __repr__(self) -> str:
        return f"Released(fields={sorted(self.fields)}, missing={list(self.missing)})"

    __str__ = __repr__

    def render(self, text: str) -> str:
        """Replace only released tokens in free text; every other token stays a token."""
        return _TOKEN.sub(lambda m: self.tokens.get(m.group(0), m.group(0)), text)


def release(decision: Decision, correlation_id: str, vault: TokenVault) -> Released:
    if not decision.allowed:
        raise DetokenizationError("denied decisions release nothing", code="denied_decision")
    forbidden = sorted(set(decision.detokenize) & NEVER_RELEASE)
    if forbidden:
        raise DetokenizationError(f"field(s) never releasable: {forbidden}", code="never_releasable_field",
                                  fields=tuple(forbidden))

    entries = vault.entries(correlation_id)  # this letter only
    fields: dict[str, str] = {}
    tokens: dict[str, str] = {}
    missing: list[str] = []
    for name in decision.detokenize:
        phi_type = _FIELD_TO_TYPE.get(name)
        if phi_type is None:
            raise DetokenizationError(f"unknown field: {name}", code="unknown_field", fields=(name,))
        matches = [(t, v) for t, ty, v in entries if ty is phi_type]
        if not matches:
            missing.append(name)
            continue
        if len({v for _, v in matches}) > 1:
            # Two different claim numbers (etc.) in one letter: never guess which one.
            raise DetokenizationError(f"ambiguous field: {name}", code="ambiguous_field", fields=(name,))
        token, value = matches[0]
        fields[name] = value
        tokens.update({t: v for t, v in matches})
    return Released(fields=fields, tokens=tokens, missing=tuple(missing))
