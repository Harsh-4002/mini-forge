"""PHI-free result records (one per letter) and batch summaries, written as JSON under results/.

They hold codes, counts, token names and tokenized text only. The tokenized letter is stored only for
letters that passed the PHI gate (a fail-closed letter may still contain residual PHI). Filenames are
never stored: evaluation maps results to source files by content hash.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class DocumentResult:
    document_id: str
    correlation_id: str
    batch_id: str
    source_sha256: str
    status: str                      # completed | fail_closed | error | not_processed | skipped_duplicate | recovered
    category: str | None = None
    action: str | None = None
    sop_id: str | None = None
    human_review: bool = True
    human_review_reason: str | None = None
    carc: str | None = None
    carc_status: str | None = None
    billed_amount: float | None = None
    phi_status: str | None = None
    phi_reasons: list[str] = field(default_factory=list)
    executed_tools: list[str] = field(default_factory=list)
    denied_calls: list[dict[str, str]] = field(default_factory=list)
    security_signals: list[str] = field(default_factory=list)
    outbox_files: list[str] = field(default_factory=list)
    model: str | None = None
    model_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    started_at: str = ""
    finished_at: str = ""
    tokenized_letter: str | None = None
    duplicate_of: str | None = None  # skipped_duplicate: correlation ID of the earlier, completed run

    @property
    def policy_denials(self) -> int:
        return len(self.denied_calls)

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "policy_denials": self.policy_denials}


@dataclass
class BatchResult:
    batch_id: str
    agent: str
    provider_model: str
    started_at: str
    finished_at: str = ""
    documents: list[DocumentResult] = field(default_factory=list)
    status: str = "running"          # running | completed | halted | interrupted
    halt_reason: str | None = None

    def summary(self) -> dict[str, Any]:
        docs = self.documents
        return {
            "documents": len(docs),
            "completed": sum(d.status == "completed" for d in docs),
            "fail_closed": sum(d.status == "fail_closed" for d in docs),
            "errors": sum(d.status == "error" for d in docs),
            "not_processed": sum(d.status == "not_processed" for d in docs),
            "skipped_duplicates": sum(d.status == "skipped_duplicate" for d in docs),
            "recovered": sum(d.status == "recovered" for d in docs),
            "human_review": sum(d.human_review for d in docs),
            "policy_denials": sum(d.policy_denials for d in docs),
            "model_calls": sum(d.model_calls for d in docs),
            "input_tokens": sum(d.input_tokens for d in docs),
            "output_tokens": sum(d.output_tokens for d in docs),
            "cost_usd": round(sum(d.cost_usd for d in docs), 8),
        }

    def to_dict(self) -> dict[str, Any]:
        return {"batch_id": self.batch_id, "agent": self.agent, "model": self.provider_model,
                "started_at": self.started_at, "finished_at": self.finished_at, "status": self.status,
                "halt_reason": self.halt_reason, "summary": self.summary(),
                "documents": [d.to_dict() for d in self.documents]}


def write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    """Temp file + fsync + rename: a reader (or a crash) never sees a half-written results file."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def write_batch(results_dir: Path, batch: BatchResult) -> Path:
    """Persist the batch (called after every document, so a crash loses at most the letter in flight)."""
    results_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = results_dir / f"{batch.batch_id}.json"
    write_json_atomic(path, batch.to_dict())
    latest = results_dir / "LATEST"
    if not latest.exists() or latest.read_text(encoding="utf-8").strip() != batch.batch_id:
        tmp = results_dir / ".LATEST.tmp"
        tmp.write_text(batch.batch_id + "\n", encoding="utf-8")
        os.replace(tmp, latest)
    return path
