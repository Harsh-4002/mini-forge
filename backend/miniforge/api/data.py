"""Read helpers for the API. They only open fixed runtime locations (results/, logs/, outbox/) with names
built from validated IDs — never a path taken from a request.

Outbox records hold released PHI by design; `redact_outbox` turns released values back into their tokens
before anything is returned. Model-call metadata is read from the request log without request/response
content.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from ..correlation import is_valid_id
from ..phi.vault import TokenVault
from ..settings import Settings

_OUTBOX_NAME = re.compile(r"^[0-9a-f-]{36}_\d{2}_[a-z_]+\.json$")


def batch_files(settings: Settings) -> list[Path]:
    d = settings.results_dir
    if not d.is_dir():
        return []
    return [p for p in d.glob("*.json") if is_valid_id(p.stem)]


def load_batch(settings: Settings, batch_id: str) -> dict[str, Any] | None:
    if batch_id == "latest":
        latest = settings.results_dir / "LATEST"
        if not latest.exists():
            return None
        batch_id = latest.read_text().strip()
    if not is_valid_id(batch_id):
        return None
    path = settings.results_dir / f"{batch_id}.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def all_batches(settings: Settings) -> list[dict[str, Any]]:
    batches = [json.loads(p.read_text(encoding="utf-8")) for p in batch_files(settings)]
    return sorted(batches, key=lambda b: b.get("started_at", ""), reverse=True)


def find_document(settings: Settings, correlation_id: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
    if not is_valid_id(correlation_id):
        return None
    for batch in all_batches(settings):
        for doc in batch["documents"]:
            if doc["correlation_id"] == correlation_id:
                return batch, doc
    return None


def eval_report(settings: Settings, batch_id: str) -> dict[str, Any] | None:
    if not is_valid_id(batch_id):
        return None
    path = settings.results_dir / f"eval_{batch_id}.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def audit_events(settings: Settings) -> list[dict[str, Any]]:
    path = settings.audit_log_path
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def model_calls(settings: Settings, *, batch_id: str | None = None, correlation_id: str | None = None) -> list[dict]:
    """Metadata only (no request/response content)."""
    path = settings.model_requests_log_path
    if not path.exists():
        return []
    calls = []
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            r = json.loads(line)
            if batch_id and r.get("batch_id") != batch_id:
                continue
            if correlation_id and r.get("correlation_id") != correlation_id:
                continue
            content = r.get("response", {}).get("content")
            tools = [b.get("name") for b in content if isinstance(b, dict) and b.get("type") == "tool_use"] \
                if isinstance(content, list) else []
            calls.append({"ts": r.get("ts"), "batch_id": r.get("batch_id"), "correlation_id": r.get("correlation_id"),
                          "step": r.get("step"), "attempt": r.get("attempt"), "model": r.get("model"),
                          "stop_reason": r.get("response", {}).get("stop_reason"), "tool_calls": tools,
                          "usage": r.get("usage"), "cost_usd": r.get("cost_usd"), "latency_ms": r.get("latency_ms")})
    return calls


def _replace_all(value: Any, mapping: list[tuple[str, str]]) -> Any:
    if isinstance(value, str):
        for raw, token in mapping:
            value = re.sub(re.escape(raw), token, value, flags=re.IGNORECASE)
        return value
    if isinstance(value, dict):
        return {k: _replace_all(v, mapping) for k, v in value.items()}
    if isinstance(value, list):
        return [_replace_all(v, mapping) for v in value]
    return value


def redact_outbox(record: dict[str, Any], correlation_id: str, vault: TokenVault) -> dict[str, Any]:
    """Released values -> their tokens (or [REDACTED] if the vault no longer has them, e.g. after revocation)."""
    try:
        entries = vault.entries(correlation_id)
    except Exception:  # noqa: BLE001 - fall back to blanket redaction
        entries = []
    mapping = sorted(((value, token) for token, _, value in entries if len(value) >= 2),
                     key=lambda p: len(p[0]), reverse=True)
    known = {v for v, _ in mapping}
    for value in (record.get("fields") or {}).values():
        if isinstance(value, str) and value not in known:
            mapping.append((value, "[REDACTED]"))
    redacted = _replace_all(record, mapping)
    redacted["fields"] = {name: _replace_all(v, mapping) for name, v in (record.get("fields") or {}).items()}
    return redacted


def outbox_records(settings: Settings, doc: dict[str, Any], vault: TokenVault) -> list[dict[str, Any]]:
    records = []
    for name in doc.get("outbox_files", []):
        if not _OUTBOX_NAME.match(name) or not name.startswith(doc["correlation_id"]):
            continue
        path = settings.outbox_dir / name
        if path.is_file() and not path.is_symlink():
            records.append(redact_outbox(json.loads(path.read_text(encoding="utf-8")), doc["correlation_id"], vault))
    return records


def work_queue_of(settings: Settings, doc: dict[str, Any]) -> str | None:
    """Work queue of the letter's final action (field read from the outbox record; no values)."""
    for name in reversed(doc.get("outbox_files", [])):
        path = settings.outbox_dir / name
        if _OUTBOX_NAME.match(name) and path.is_file() and not path.is_symlink():
            queue = json.loads(path.read_text(encoding="utf-8")).get("work_queue")
            if queue:
                return queue
    return None
