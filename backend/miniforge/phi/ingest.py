"""Safe document ingest.

- Bounded size, strict UTF-8, no binary content.
- The document ID is generated randomly; filenames are never stored, logged or echoed,
  because a filename can itself contain PHI (e.g. a patient's name).
- Raw text is excluded from repr/str so it cannot leak through logging or test output.
"""

from __future__ import annotations

import hashlib
import secrets
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

from ..errors import IngestError

MAX_DOCUMENT_BYTES = 256 * 1024
MAX_CONTROL_CHAR_RATIO = 0.01
_ALLOWED_CONTROL = {"\n", "\r", "\t"}


def new_document_id() -> str:
    """Random, content- and filename-independent identifier."""
    return f"doc-{secrets.token_hex(8)}"


@dataclass(frozen=True)
class RawDocument:
    document_id: str
    sha256: str
    text: str = field(repr=False)

    def __str__(self) -> str:  # never render content
        return f"RawDocument({self.document_id})"


def ingest_bytes(data: bytes) -> RawDocument:
    if len(data) > MAX_DOCUMENT_BYTES:
        raise IngestError("too_large")
    if not data.strip():
        raise IngestError("empty")
    if b"\x00" in data:
        raise IngestError("binary")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise IngestError("not_utf8") from None
    text = text.lstrip("﻿")
    controls = sum(1 for ch in text if unicodedata.category(ch) == "Cc" and ch not in _ALLOWED_CONTROL)
    if controls / max(len(text), 1) > MAX_CONTROL_CHAR_RATIO:
        raise IngestError("binary")
    text = unicodedata.normalize("NFC", text).replace("\r\n", "\n").replace("\r", "\n")
    return RawDocument(
        document_id=new_document_id(),
        sha256=hashlib.sha256(data).hexdigest(),
        text=text,
    )


def ingest_file(path: Path) -> RawDocument:
    """Read a letter. Errors carry fixed reason codes, never the path or name."""
    try:
        if path.is_symlink() or not path.is_file():
            raise IngestError("not_a_regular_file")
        if path.stat().st_size > MAX_DOCUMENT_BYTES:
            raise IngestError("too_large")
        data = path.read_bytes()
    except OSError:
        raise IngestError("unreadable_file") from None
    return ingest_bytes(data)
