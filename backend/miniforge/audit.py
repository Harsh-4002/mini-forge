"""Append-only, hash-chained JSONL audit log with a PHI write guard.

Design (planning/ARCHITECTURE.md §6.4, SECURITY.md §5):
- One JSON object per line. Every event carries a correlation ID.
- `hash = sha256(canonical_json(event without hash))`, and each event stores the previous
  event's hash (`prev_hash`), so edits, deletions and reordering are detectable.
- `data` is restricted to small JSON-safe structures with identifier-style keys.
- Before anything is written, every string in `document_id` and `data` is checked by the
  configured sensitive-value guards. A hit raises `AuditPHIViolation` and nothing is written.
  Block 0 ships a pattern guard and a known-value guard; Block 1 adds the vault-backed and
  NER-backed guards through the same `SensitiveValueGuard` protocol.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .correlation import is_valid_id
from .phi.types import TOKEN_PATTERN
from .errors import AuditGuardUnavailable, AuditIntegrityError, AuditPHIViolation

try:  # POSIX advisory locking across processes; threads are covered by a Lock.
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None  # type: ignore[assignment]

GENESIS_HASH = "0" * 64
MAX_STRING_LENGTH = 512
MAX_LIST_LENGTH = 100
MAX_DEPTH = 3
_KEY_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_DOCUMENT_ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$"


class AuditEventType(str, Enum):
    BATCH_STARTED = "batch_started"
    BATCH_COMPLETED = "batch_completed"
    CONFIG_LOADED = "config_loaded"
    AGENT_LOADED = "agent_loaded"
    AGENT_REFUSED = "agent_refused"
    DOCUMENT_LOADED = "document_loaded"
    PHI_TOKENIZED = "phi_tokenized"
    RESIDUAL_CHECK = "residual_check"
    MODEL_CALL = "model_call"
    OUTBOUND_BLOCKED = "outbound_blocked"
    BUDGET_EXCEEDED = "budget_exceeded"
    TOOL_REQUESTED = "tool_requested"
    POLICY_DECISION = "policy_decision"
    DETOKENIZED = "detokenized"
    TOOL_EXECUTED = "tool_executed"
    OUTBOX_INTENT = "outbox_intent"      # audited *before* the outbox write: no side effect without a record
    OUTBOX_WRITTEN = "outbox_written"
    SECURITY_SIGNAL = "security_signal"
    DOCUMENT_COMPLETED = "document_completed"
    DOCUMENT_SKIPPED = "document_skipped"    # already completed by an earlier batch (idempotent re-run)
    DOCUMENT_RECOVERED = "document_recovered"  # interrupted earlier; outcome rebuilt from the outbox
    BATCH_HALTED = "batch_halted"            # a security control became unavailable
    REVIEW_ACKNOWLEDGED = "review_acknowledged"
    CONSENT_REVOKED = "consent_revoked"


# --------------------------------------------------------------------------- guards


class SensitiveValueGuard(Protocol):
    """Returns finding *types* (never the matched values) for a piece of text."""

    def findings(self, text: str) -> list[str]: ...


_MONTH = r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\.?"


class PatternGuard:
    """Format-based guard for obvious identifiers in audit data.

    Deliberately conservative: audit data should only contain tokens, counts, enums, field
    names, SOP/document references and hashes. Anything date- or identifier-shaped is refused.
    """

    _PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
        ("date", re.compile(r"\b\d{4}[-/.]\d{1,2}[-/.]\d{1,2}\b")),
        ("date", re.compile(r"\b\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}\b")),
        ("date", re.compile(rf"\b{_MONTH}\s+\d{{1,2}}(?:st|nd|rd|th)?,?\s+\d{{2,4}}\b", re.I)),
        ("date", re.compile(rf"\b\d{{1,2}}(?:st|nd|rd|th)?\s+{_MONTH},?\s+\d{{2,4}}\b", re.I)),
        ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
        ("phone", re.compile(r"(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)")),
        ("email", re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")),
        # Uppercase alphanumeric identifiers with separators that mix letters and digits.
        ("identifier", re.compile(r"\b(?=[A-Z0-9-]*\d)(?=[A-Z0-9-]*[A-Z])[A-Z0-9]+(?:-[A-Z0-9]+)+\b")),
        ("identifier", re.compile(r"\b[A-Z]{2,}\d{3,}\b")),
        # Bare long digit runs (account/member numbers). Hyphen-bounded runs are excluded so
        # all-digit UUID segments are not flagged; hyphenated identifiers are covered above.
        ("long_number", re.compile(r"(?<![\w.-])\d{6,}(?![\w.-])")),
    )

    def __init__(self, allowed: Iterable[str] = (r"SOP-\d{3}", r"DOC-\d{3,6}")):
        self._allowed = tuple(re.compile(a) for a in allowed)

    def findings(self, text: str) -> list[str]:
        found: list[str] = []
        for kind, pattern in self._PATTERNS:
            for match in pattern.finditer(text):
                if not any(a.fullmatch(match.group(0)) for a in self._allowed):
                    found.append(kind)
                    break
        return found


def normalise(value: str) -> str:
    """Case- and separator-insensitive form used for known-value matching."""
    return re.sub(r"[\s\-_./,]", "", value.casefold())


_SYSTEM_TOKEN = re.compile(TOKEN_PATTERN)


class KnownValueGuard:
    """Refuses text containing any known sensitive value (exact or normalised).

    `values` is a callable so that a live source (the vault, Block 1) can be plugged in.
    """

    MIN_LENGTH = 3

    def __init__(self, values: Callable[[], Iterable[str]]):
        self._values = values

    def findings(self, text: str) -> list[str]:
        text = _SYSTEM_TOKEN.sub(" | ", text)  # tokens are never sensitive; no value may match one
        folded = text.casefold()
        normalised_text = normalise(text)
        for value in self._values():
            if len(value) < self.MIN_LENGTH:
                continue
            if value.casefold() in folded:
                return ["known_sensitive_value"]
            norm = normalise(value)
            if len(norm) >= self.MIN_LENGTH and norm in normalised_text:
                return ["known_sensitive_value"]
        return []


# --------------------------------------------------------------------------- event model


def _check_json_safe(value: Any, path: str, depth: int) -> None:
    if value is None or isinstance(value, (bool, int, float)):
        return
    if isinstance(value, str):
        if len(value) > MAX_STRING_LENGTH:
            raise ValueError(f"{path}: string longer than {MAX_STRING_LENGTH}")
        return
    if depth >= MAX_DEPTH:
        raise ValueError(f"{path}: nesting deeper than {MAX_DEPTH}")
    if isinstance(value, (list, tuple)):
        if len(value) > MAX_LIST_LENGTH:
            raise ValueError(f"{path}: list longer than {MAX_LIST_LENGTH}")
        for i, item in enumerate(value):
            _check_json_safe(item, f"{path}[{i}]", depth + 1)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or not _KEY_PATTERN.fullmatch(key):
                raise ValueError(f"{path}: invalid key (use lowercase identifiers)")
            _check_json_safe(item, f"{path}.{key}", depth + 1)
        return
    raise ValueError(f"{path}: unsupported type {type(value).__name__}")


class AuditEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    ts: str
    event: AuditEventType
    correlation_id: str
    batch_id: str | None = None
    document_id: str | None = Field(default=None, pattern=_DOCUMENT_ID_PATTERN)
    step: int | None = Field(default=None, ge=0)
    data: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")

    @field_validator("correlation_id")
    @classmethod
    def _corr(cls, value: str) -> str:
        if not is_valid_id(value):
            raise ValueError("correlation_id must be a uuid4 string")
        return value

    @field_validator("batch_id")
    @classmethod
    def _batch(cls, value: str | None) -> str | None:
        if value is not None and not is_valid_id(value):
            raise ValueError("batch_id must be a uuid4 string")
        return value

    @field_validator("data")
    @classmethod
    def _data(cls, value: dict[str, Any]) -> dict[str, Any]:
        _check_json_safe(value, "data", 0)
        return value


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_hash(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


def _iter_strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from _iter_strings(v)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_strings(item)


# --------------------------------------------------------------------------- verification


@dataclass(frozen=True)
class ChainVerification:
    ok: bool
    events: int
    first_bad_line: int | None = None
    reason: str | None = None
    last_hash: str = GENESIS_HASH


def verify_chain(path: Path) -> ChainVerification:
    """Verify every line's hash and linkage. Reasons never include line content."""
    if not path.exists():
        return ChainVerification(ok=True, events=0)
    prev = GENESIS_HASH
    count = 0
    with path.open("r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            if not line.strip():
                return ChainVerification(False, count, lineno, "blank line", prev)
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                return ChainVerification(False, count, lineno, "invalid JSON", prev)
            if not isinstance(record, dict):
                return ChainVerification(False, count, lineno, "not an object", prev)
            if record.get("prev_hash") != prev:
                return ChainVerification(False, count, lineno, "broken link", prev)
            if record.get("hash") != compute_hash(record):
                return ChainVerification(False, count, lineno, "hash mismatch", prev)
            prev = record["hash"]
            count += 1
    return ChainVerification(ok=True, events=count, last_hash=prev)


# --------------------------------------------------------------------------- logger


class AuditLogger:
    """Thread-safe appender. Refuses to start on a log whose chain is already broken."""

    def __init__(self, path: Path, guards: Iterable[SensitiveValueGuard] | None = None):
        self.path = path
        self._guards: list[SensitiveValueGuard] = list(guards) if guards is not None else [PatternGuard()]
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        verification = verify_chain(self.path)
        if not verification.ok:
            raise AuditIntegrityError(
                f"{self.path.name}: chain verification failed at line "
                f"{verification.first_bad_line} ({verification.reason})"
            )
        self._last_hash = verification.last_hash

    def add_guard(self, guard: SensitiveValueGuard) -> None:
        self._guards.append(guard)

    def _scan(self, document_id: str | None, data: dict[str, Any]) -> list[str]:
        findings: list[str] = []
        texts = list(_iter_strings(data))
        if document_id is not None:
            texts.append(document_id)
        for text in texts:
            for guard in self._guards:
                findings.extend(guard.findings(text))
        return findings

    def log(
        self,
        event: AuditEventType,
        *,
        correlation_id: str,
        batch_id: str | None = None,
        document_id: str | None = None,
        step: int | None = None,
        data: dict[str, Any] | None = None,
    ) -> AuditEvent:
        payload = dict(data or {})
        findings = self._scan(document_id, payload)
        if any(f.endswith("_guard_error") for f in findings):
            raise AuditGuardUnavailable(findings)  # the control is down: the caller must stop, not retry
        if findings:
            raise AuditPHIViolation(findings)

        # Validate the event shape before taking the file lock (prev_hash is filled in under the lock).
        AuditEvent(ts="validation", event=event, correlation_id=correlation_id, batch_id=batch_id,
                   document_id=document_id, step=step, data=payload, prev_hash=GENESIS_HASH)

        with self._lock:
            fd = os.open(self.path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                # The previous hash is read from the file itself under the exclusive lock, so several
                # loggers (threads, API + batch runtimes, separate processes) can share one chain safely.
                prev_hash = self._tail_hash(fd)
                draft = AuditEvent(
                    ts=datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                    event=event,
                    correlation_id=correlation_id,
                    batch_id=batch_id,
                    document_id=document_id,
                    step=step,
                    data=payload,
                    prev_hash=prev_hash,
                )
                record = draft.model_dump(mode="json")
                record["hash"] = compute_hash(record)
                os.write(fd, (canonical_json(record) + "\n").encode("utf-8"))
                os.fsync(fd)
            finally:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
            self._last_hash = record["hash"]
            return AuditEvent.model_validate(record)

    @staticmethod
    def _tail_hash(fd: int) -> str:
        """Hash of the last record in the file (GENESIS for an empty file)."""
        size = os.lseek(fd, 0, os.SEEK_END)
        if size == 0:
            return GENESIS_HASH
        chunk, block = b"", 4096
        pos = size
        while pos > 0:
            step = min(block, pos)
            pos -= step
            os.lseek(fd, pos, os.SEEK_SET)
            chunk = os.read(fd, step) + chunk
            lines = chunk.rstrip(b"\n").split(b"\n")
            if len(lines) > 1 or pos == 0:
                last = lines[-1]
                break
        try:
            record = json.loads(last)
            if record.get("hash") != compute_hash(record):
                raise ValueError
            return record["hash"]
        except (ValueError, KeyError, TypeError):
            raise AuditIntegrityError("audit log: last record is invalid; refusing to append") from None
