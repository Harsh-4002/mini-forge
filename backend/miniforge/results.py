"""PHI-free result records (one per letter) and batch summaries, written as JSON under results/.

They hold codes, counts, token names and tokenized text only. The tokenized letter is stored only for
letters that passed the PHI gate (a fail-closed letter may still contain residual PHI). Filenames are
never stored: evaluation maps results to source files by content hash.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class DocumentResult:
    document_id: str
    correlation_id: str
    batch_id: str
    source_sha256: str
    status: str                      # completed | fail_closed | error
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

    def summary(self) -> dict[str, Any]:
        docs = self.documents
        return {
            "documents": len(docs),
            "completed": sum(d.status == "completed" for d in docs),
            "fail_closed": sum(d.status == "fail_closed" for d in docs),
            "errors": sum(d.status == "error" for d in docs),
            "human_review": sum(d.human_review for d in docs),
            "policy_denials": sum(d.policy_denials for d in docs),
            "model_calls": sum(d.model_calls for d in docs),
            "input_tokens": sum(d.input_tokens for d in docs),
            "output_tokens": sum(d.output_tokens for d in docs),
            "cost_usd": round(sum(d.cost_usd for d in docs), 8),
        }

    def to_dict(self) -> dict[str, Any]:
        return {"batch_id": self.batch_id, "agent": self.agent, "model": self.provider_model,
                "started_at": self.started_at, "finished_at": self.finished_at, "summary": self.summary(),
                "documents": [d.to_dict() for d in self.documents]}


def write_batch(results_dir: Path, batch: BatchResult) -> Path:
    results_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = results_dir / f"{batch.batch_id}.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(batch.to_dict(), fh, indent=2, ensure_ascii=False)
    (results_dir / "LATEST").write_text(batch.batch_id + "\n", encoding="utf-8")
    return path
