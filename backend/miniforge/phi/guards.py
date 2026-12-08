"""Vault-backed and NER-based guards for the audit log (and later the API/outbound guards).

They plug into `AuditLogger` via the `SensitiveValueGuard` protocol and return finding types
only. A guard that cannot run (NER error, vault error) reports a finding, so the write is
refused rather than silently allowed.
"""

from __future__ import annotations

import re

from ..audit import KnownValueGuard, PatternGuard, SensitiveValueGuard
from ..errors import NerRuntimeError, VaultError
from .ner import NerEngine
from .patterns import detect_patterns
from .vault import TokenVault
from .vocab import DOMAIN_TERMS

# Identifier-style strings in audit data (enum values, tool names, tokens, hashes) are not prose;
# NER on them only produces noise.
_MACHINE_STRING = re.compile(r"^[a-z0-9_:.\-]+$|^\[\[[A-Z_]+_\d+\]\]$|^[A-Z]{2,5}-\d{1,6}$")


class VaultValueGuard:
    """Refuses any text containing a value stored in the vault (any document)."""

    def __init__(self, vault: TokenVault):
        self._vault = vault

    def findings(self, text: str) -> list[str]:
        try:
            values = list(self._vault.iter_all_values())
        except VaultError:
            return ["vault_guard_error"]
        return KnownValueGuard(lambda: values).findings(text)


_CAPITALISED_RUN = re.compile(r"\b[A-Z][a-z'’-]+(?:\s+[A-Z][a-z'’-]+)+\b")


class NerGuard:
    """Refuses free text that may name a person, place or identifier.

    Combines local NER with two deterministic checks, because small NER models miss names in
    short strings: L2 pattern detection, and any run of 2+ capitalised words that is not domain
    vocabulary (audit data should never contain prose names).
    """

    def __init__(self, ner: NerEngine):
        self._ner = ner

    def findings(self, text: str) -> list[str]:
        if not text.strip() or _MACHINE_STRING.match(text):
            return []
        try:
            spans = self._ner.detect(text)
        except NerRuntimeError:
            return ["ner_guard_error"]
        findings = [f"ner_{s.type.value.lower()}" for s in spans]
        findings += [f"pattern_{s.type.value.lower()}" for s in detect_patterns(text)]
        for run in _CAPITALISED_RUN.findall(text):
            if not all(w.casefold() in DOMAIN_TERMS for w in re.findall(r"[A-Za-z'’]+", run)):
                findings.append("capitalised_name_like")
        return findings


def build_audit_guards(vault: TokenVault, ner: NerEngine) -> list[SensitiveValueGuard]:
    return [PatternGuard(), VaultValueGuard(vault), NerGuard(ner)]
