"""Correlation and batch identifiers.

Every letter processed gets its own correlation ID (uuid4); every batch run gets a batch ID.
Batch-level audit events (e.g. agent refusal before any letter) use the batch ID as their
correlation ID so that every audit event carries one.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

_correlation_id: ContextVar[str | None] = ContextVar("miniforge_correlation_id", default=None)
_batch_id: ContextVar[str | None] = ContextVar("miniforge_batch_id", default=None)


def new_correlation_id() -> str:
    return str(uuid.uuid4())


def new_batch_id() -> str:
    return str(uuid.uuid4())


def is_valid_id(value: object) -> bool:
    """True if `value` is a canonical lowercase uuid4 string."""
    if not isinstance(value, str):
        return False
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        return False
    return parsed.version == 4 and str(parsed) == value


def current_correlation_id() -> str | None:
    return _correlation_id.get()


def current_batch_id() -> str | None:
    return _batch_id.get()


@contextmanager
def correlation_scope(correlation_id: str, batch_id: str | None = None) -> Iterator[str]:
    if not is_valid_id(correlation_id):
        raise ValueError("correlation_id must be a uuid4 string")
    if batch_id is not None and not is_valid_id(batch_id):
        raise ValueError("batch_id must be a uuid4 string")
    corr_token = _correlation_id.set(correlation_id)
    batch_token = _batch_id.set(batch_id) if batch_id is not None else None
    try:
        yield correlation_id
    finally:
        _correlation_id.reset(corr_token)
        if batch_token is not None:
            _batch_id.reset(batch_token)
