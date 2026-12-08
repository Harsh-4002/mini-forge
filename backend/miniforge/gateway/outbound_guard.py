"""Outbound request guard: the last check before anything leaves the machine.

Validates the *complete* request exactly as it will be sent — system prompt, tool definitions,
SOP text in tool results, every message in the history, model-generated tool arguments echoed
back, and tool results — not just the letter.

Checks, on every call (retries included):
1. **Every** string is matched against every value of this letter and every *distinctive* value of
   all other letters (see `phi.known_values`), exact and case/separator-normalised; system tokens
   are removed first and never match.
2. All *dynamic* content (letter text, model output echoed in history, dynamic tool results) goes
   through the independent residual scanner (patterns + local NER + this letter's known values).

Trusted static content — the system prompt, tool definitions and approved-SOP blocks — is registered
once at start-up and vetted with the pattern guard (start-up fails closed if any of it looks like
PHI). Strings that exactly equal a registered text skip check 2 (NER on fixed policy prose only
produces false positives) but never skip check 1. Words of that trusted vocabulary are not used as
name-part leak signals (the model never saw the name, so writing "test results" is not a leak).

Only opaque structural fields are skipped (IDs, signatures, types, roles, model name). Findings
carry the request location and finding type, never the matched text.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from typing import Any

from ..audit import KnownValueGuard, PatternGuard
from ..errors import GatewayError, OutboundBlockedError, VaultError
from ..phi.known_values import distinctive, public_vocabulary
from ..phi.ner import NerEngine
from ..phi.residual import scan
from ..phi.vault import TokenVault

_STRUCTURAL_KEYS = frozenset({"id", "tool_use_id", "signature", "type", "role", "model", "cache_control"})


class TrustedContentError(GatewayError):
    """A text registered as trusted static content looks like it contains PHI."""


def iter_content(request: Any, location: str = "request") -> Iterator[tuple[str, str]]:
    """Yield (location, string) for every content string in a request-shaped structure."""
    if isinstance(request, str):
        yield location, request
    elif isinstance(request, dict):
        for key, value in request.items():
            if key in _STRUCTURAL_KEYS and not isinstance(value, (dict, list)):
                continue
            yield from iter_content(value, f"{location}.{key}")
    elif isinstance(request, (list, tuple)):
        for i, item in enumerate(request):
            yield from iter_content(item, f"{location}[{i}]")


def _section(location: str) -> str:
    """Coarse location for audit: system / tools / messages[i]."""
    match = re.match(r"request\.(messages\[\d+\]|\w+)", location)
    return match.group(1) if match else "request"


class OutboundGuard:
    def __init__(self, vault: TokenVault, ner: NerEngine | None, trusted_texts: Iterable[str] = ()):
        self._vault = vault
        self._ner = ner
        self._trusted: frozenset[str] = frozenset()
        self._vocabulary: frozenset[str] = frozenset()
        self._public: frozenset[str] = public_vocabulary()
        self.register_trusted(trusted_texts)

    def register_trusted(self, texts: Iterable[str]) -> None:
        texts = [t for t in texts if isinstance(t, str) and t]
        vetter = PatternGuard()
        for text in texts:
            if vetter.findings(text):
                raise TrustedContentError("trusted static content failed PHI vetting")
        self._trusted = self._trusted | frozenset(texts)
        words = {w.casefold() for t in texts for w in re.findall(r"[A-Za-z][A-Za-z'’-]+", t)}
        self._vocabulary = self._vocabulary | frozenset(words)
        self._public = public_vocabulary(self._vocabulary)

    def check(self, request: dict[str, Any], correlation_id: str, vetted_texts: Iterable[str] = ()) -> None:
        """`vetted_texts`: this letter's content that already passed the full PHI gate. Exact copies skip the
        residual scan; NER entities repeated from it are not new information. Vault matching still applies."""
        findings: list[str] = []
        strings = list(iter_content(request))

        # 1. Vault-value match on every string, trusted or not (system tokens never match):
        #    - this letter's values, all of them (strict: they are this letter's PHI);
        #    - every other letter's *distinctive* values (cross-document leaks), skipping values made
        #      only of public vocabulary or token residue, which a hostile letter could plant to
        #      block every later document.
        try:
            letter_values = [(t, v) for _, t, v in self._vault.entries(correlation_id)]
            values = [v for _, v in letter_values] + distinctive(self._vault.iter_all_values(), self._public)
        except VaultError:
            raise OutboundBlockedError(["vault_unavailable"]) from None
        known = KnownValueGuard(lambda: values)
        for location, text in strings:
            for finding in known.findings(text):
                findings.append(f"{_section(location)}:{finding}")

        # 2. Independent residual scan over dynamic content (NER unavailable is itself a finding).
        vetted = [t for t in vetted_texts if isinstance(t, str) and t]
        skip = self._trusted | frozenset(vetted)
        dynamic = [(loc, text) for loc, text in strings if text not in skip]
        content = "\n".join(text for _, text in dynamic)
        report = scan(content, known_values=letter_values, ner=self._ner, ignore_name_parts=self._vocabulary,
                      vetted_text="\n".join(vetted))
        findings += [f"content:{name}" for name in report.findings]

        if findings:
            raise OutboundBlockedError(findings)
