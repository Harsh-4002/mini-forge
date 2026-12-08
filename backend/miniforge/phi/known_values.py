"""Which vault values take part in *global* (cross-document) leak matching.

The audit, outbound and API guards refuse text containing a value stored in the vault for *any*
document. That catches cross-document leaks, but a hostile letter controls what gets vaulted: a
"patient name" such as ``Medical Necessity`` or ``[ [PATIENT_NAME_1] ]`` would otherwise match
SOP text, prompts or real tokens in every later request and block every later document
(poisoning). Two rules prevent that:

1. System tokens are removed from the text before matching (`strip_system_tokens`): a token is
   never sensitive, and no vault value may match one.
2. Only *distinctive* values are matched across documents (`is_distinctive`): a value made only of
   public vocabulary (domain terms, trusted static text, the program's own identifiers) or containing
   token-syntax residue identifies no one, so it is matched only within its own document's scope
   (the outbound guard's strict current-letter check and the residual scanner).

Limit (documented in the README): a real identifier consisting solely of public vocabulary is
not matched globally. Values with digits are always distinctive.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from functools import lru_cache
from pathlib import Path

from .types import TOKEN_PATTERN
from .vocab import DOMAIN_TERMS

TOKEN_RE = re.compile(TOKEN_PATTERN)
# Inserted at ingest in place of token look-alikes. Public text: never identifying.
LOOKALIKE_MARKER = "(untrusted placeholder removed)"
_BARRIER = " | "  # not a separator for normalised matching, so text either side cannot join up
_WORD = re.compile(r"[^\W\d_]+")
_SNAKE_LITERAL = re.compile(r"""["']([a-z][a-z0-9]*(?:_[a-z0-9]+)+)["']""")
_MIN_NORMALISED = 3


def strip_system_tokens(text: str) -> str:
    return TOKEN_RE.sub(_BARRIER, text)


def _norm(value: str) -> str:
    return re.sub(r"[\s\-_./,'’#]", "", value.casefold())


def words(text: str) -> set[str]:
    return {w.casefold() for w in _WORD.findall(text)}


@lru_cache(maxsize=1)
def program_vocabulary() -> frozenset[str]:
    """Words of every snake_case string literal in this package (enum values, reason codes, tool
    names, signals). Source code is public, so these words never identify a patient."""
    root = Path(__file__).resolve().parent.parent
    found: set[str] = set()
    for path in root.rglob("*.py"):
        for literal in _SNAKE_LITERAL.findall(path.read_text(encoding="utf-8")):
            found.update(literal.split("_"))
    return frozenset(w for w in found if w.isalpha())


def public_vocabulary(texts: Iterable[str] = ()) -> frozenset[str]:
    vocab = set(DOMAIN_TERMS) | words(LOOKALIKE_MARKER) | program_vocabulary()
    for text in texts:
        if isinstance(text, str):
            vocab |= words(text)
    return frozenset(vocab)


def is_distinctive(value: str, vocabulary: frozenset[str]) -> bool:
    if not isinstance(value, str) or len(_norm(value)) < _MIN_NORMALISED:
        return False
    if any(ch in value for ch in "[]") or LOOKALIKE_MARKER in value:
        return False  # token-syntax residue from a hostile letter
    if any(ch.isdigit() for ch in value):
        return True
    found = words(value)
    return bool(found) and not found <= vocabulary


def distinctive(values: Iterable[str], vocabulary: frozenset[str]) -> list[str]:
    return [v for v in values if is_distinctive(v, vocabulary)]
