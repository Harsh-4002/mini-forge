"""Batch durability: one batch at a time, an idempotency ledger, and stale-batch recovery.

- **Lock.** A batch (CLI, API batch or upload) holds an exclusive, non-blocking ``flock`` on
  ``results/.batch.lock``. A second batch on the same runtime directory is refused, so two processes
  never interleave outbox writes or results.
- **Ledger** (``results/ledger.jsonl``, append-only, fsync'd): one line when a letter starts and one when
  it completes, keyed by (letter SHA-256, agent, model). Content: hashes, IDs and states only — no PHI.
  A re-run of the same letters with the same agent and model skips letters already completed (no
  duplicate work-queue items); a letter that *started* but never completed was interrupted and is
  recovered from its outbox records (see ``Orchestrator``).
- **Stale batches.** Under the lock, any results file still marked ``running`` belongs to a process that
  died: it is re-marked ``interrupted``.
"""

from __future__ import annotations

import json
import os
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from .correlation import is_valid_id
from .errors import BatchLockedError

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None  # type: ignore[assignment]

LEDGER = "ledger.jsonl"
LOCK = ".batch.lock"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


@contextmanager
def batch_lock(results_dir: Path) -> Iterator[None]:
    results_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(results_dir / LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if fcntl is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise BatchLockedError("another batch is running on this runtime directory") from None
        yield
    finally:
        os.close(fd)  # closing releases the lock


@dataclass(frozen=True)
class LedgerEntry:
    sha256: str
    agent: str
    model: str
    correlation_id: str
    batch_id: str
    state: str  # started | completed


class Ledger:
    def __init__(self, results_dir: Path):
        self.path = results_dir / LEDGER

    def _append(self, entry: LedgerEntry) -> None:
        line = json.dumps({**entry.__dict__, "ts": _now()}, sort_keys=True) + "\n"
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, line.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)

    def started(self, sha256: str, agent: str, model: str, correlation_id: str, batch_id: str) -> None:
        self._append(LedgerEntry(sha256, agent, model, correlation_id, batch_id, "started"))

    def completed(self, sha256: str, agent: str, model: str, correlation_id: str, batch_id: str) -> None:
        self._append(LedgerEntry(sha256, agent, model, correlation_id, batch_id, "completed"))

    def latest(self) -> dict[tuple[str, str, str], LedgerEntry]:
        """Latest state per (sha256, agent, model). Malformed lines are ignored (never trusted)."""
        out: dict[tuple[str, str, str], LedgerEntry] = {}
        if not self.path.exists():
            return out
        for line in self.path.read_text(encoding="utf-8").splitlines():
            try:
                raw = json.loads(line)
                entry = LedgerEntry(**{k: raw[k] for k in LedgerEntry.__dataclass_fields__})
            except (ValueError, KeyError, TypeError):
                continue
            if entry.state in {"started", "completed"} and is_valid_id(entry.correlation_id):
                out[(entry.sha256, entry.agent, entry.model)] = entry
        return out


def mark_stale_running(results_dir: Path, write) -> list[str]:
    """Re-mark results left `running` by a dead process as `interrupted`. Call only under the batch lock."""
    stale = []
    for path in results_dir.glob("*.json"):
        if not is_valid_id(path.stem):
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            continue
        if data.get("status") == "running":
            data["status"] = "interrupted"
            write(path, data)
            stale.append(path.stem)
    return stale
