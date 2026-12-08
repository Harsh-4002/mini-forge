"""Mini-Forge local API for the operations dashboard.

Run (loopback only):  backend/.venv/bin/python serve_api.py

Security properties:
- Responses never contain raw PHI: results/audit/model-call metadata are PHI-free by construction,
  outbox records are re-tokenized, and every JSON response passes the PHI response guard.
- No endpoint accepts a filesystem path. Batches choose an approved root by name (plus an optional single
  safe sub-directory) through the same resolver as the CLI; uploads are stored under generated names.
- One batch at a time; uploads are validated (size, UTF-8, not binary) before anything is stored.
- Cross-site protection (request_guard): loopback Host allowlist, Origin check and a per-process
  request token on every state-changing call; CORS limited to the local dashboard origin. Optional
  bearer token (MINIFORGE_API_TOKEN) on top.
- Paid model runs cannot be started through the API unless MINIFORGE_API_ALLOW_LIVE=true.
"""

from __future__ import annotations

import hmac
import os
import threading
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from fastapi import BackgroundTasks, Depends, FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict, Field

from ..audit import AuditEventType, AuditLogger, PatternGuard, verify_chain
from ..config_loader import load_agent_catalogue_config, load_policy_config
from ..correlation import is_valid_id, new_batch_id, new_correlation_id
from ..errors import (
    AgentNotApprovedError,
    IngestError,
    InputNotAllowedError,
    NerUnavailableError,
)
from ..phi.guards import NerGuard, VaultValueGuard
from ..phi.known_values import public_vocabulary
from ..phi.ingest import MAX_DOCUMENT_BYTES, ingest_bytes
from ..phi.ner import NerEngine
from ..phi.vault import TokenVault
from ..paths import approved_roots, resolve_input_dir
from ..settings import Settings
from ..sop.library import SOPLibrary
from . import data
from .phi_guard import PHIResponseGuard
from .request_guard import CSRF_HEADER, RequestGuard, new_csrf_token

REPO_ROOT = Path(__file__).resolve().parents[3]
_NOT_LOADED = object()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class BatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    root: str = Field(default="documents", pattern=r"^[a-z][a-z0-9_]{0,31}$")
    subdir: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{1,64}$")
    provider: Literal["mock", "anthropic"] | None = None


class _State:
    def __init__(self, settings: Settings, ner: NerEngine | None, vault: TokenVault, audit: AuditLogger,
                 library: SOPLibrary, service_id: str):
        self.settings, self.ner, self.vault, self.audit, self.library = settings, ner, vault, audit, library
        self.service_id = service_id  # correlation ID for service-level audit events
        self.jobs: dict[str, dict[str, Any]] = {}
        self.batch_lock = threading.Lock()


def create_app(settings: Settings | None = None, ner: NerEngine | None | object = _NOT_LOADED) -> FastAPI:
    settings = settings or Settings(_env_file=REPO_ROOT / ".env")  # type: ignore[call-arg]
    vault = TokenVault(settings.vault_path, settings.vault_key)
    if ner is _NOT_LOADED:
        try:
            ner = None if settings.ner == "off" else NerEngine()
        except NerUnavailableError:
            ner = None
    from ..runtime import public_texts

    vocabulary = public_vocabulary(public_texts(settings))
    guards = [PatternGuard(), VaultValueGuard(vault, vocabulary)] + ([NerGuard(ner)] if ner is not None else [])
    audit = AuditLogger(settings.audit_log_path, guards=guards)
    state = _State(settings, ner, vault, audit, SOPLibrary.load(settings.sops_dir), new_batch_id())

    # FastAPI's built-in OpenTelemetry instrumentation is switched off entirely: a PHI service must not emit
    # spans/metrics/logs that environment configuration could route to an external collector.
    app = FastAPI(title="Mini-Forge API", version="0.1.0", docs_url="/api/docs", openapi_url="/api/openapi.json",
                  telemetry={"tracing": False, "metrics": False, "logs": False, "operation_spans": False,
                             "auto_configure": False})
    app.state.mf = state
    app.add_middleware(PHIResponseGuard, vault=vault, audit=audit, batch_id_for_audit=state.service_id,
                       vocabulary=vocabulary)
    csrf_token = new_csrf_token()
    app.add_middleware(RequestGuard, csrf_token=csrf_token, allowed_origins=settings.dashboard_origins, audit=audit,
                       correlation_id=state.service_id)
    app.add_middleware(CORSMiddleware, allow_origins=settings.dashboard_origins, allow_methods=["GET", "POST"],
                       allow_headers=["Authorization", "Content-Type", CSRF_HEADER])

    def auth(request: Request) -> None:
        token = settings.api_token.get_secret_value() if settings.api_token else ""
        if not token:
            return
        supplied = request.headers.get("authorization", "")
        if not hmac.compare_digest(supplied.encode(), f"Bearer {token}".encode()):
            raise HTTPException(status_code=401, detail="unauthorized")

    guarded = [Depends(auth)]

    # ------------------------------------------------------------------ helpers
    def latest_or(batch: str) -> dict[str, Any]:
        b = data.load_batch(settings, batch)
        if b is None:
            raise HTTPException(status_code=404, detail="batch_not_found")
        return b

    def doc_row(doc: dict[str, Any]) -> dict[str, Any]:
        row = {k: v for k, v in doc.items() if k != "tokenized_letter"}
        row["work_queue"] = data.work_queue_of(settings, doc)
        return row

    def acknowledged() -> set[str]:
        return {e["correlation_id"] for e in data.audit_events(settings) if e["event"] == "review_acknowledged"}

    # ------------------------------------------------------------------ routes
    @app.get("/api/health")
    def health() -> dict[str, Any]:
        has_key = bool(settings.anthropic_api_key and settings.anthropic_api_key.get_secret_value())
        unavailable = None if settings.api_allow_live and has_key else (
            "disabled_on_server" if not settings.api_allow_live else "no_api_key")
        return {"status": "ok", "provider": settings.provider, "model": settings.model,
                "ner": "loaded" if state.ner is not None else "unavailable", "time": _now(),
                "live_runs_enabled": unavailable is None, "live_runs_unavailable": unavailable}

    @app.get("/api/session", dependencies=guarded)
    def session() -> dict[str, Any]:
        """Request token for state-changing calls. CORS lets only the dashboard origin read this response."""
        return {"csrf_token": csrf_token, "header": CSRF_HEADER}

    def check_provider(provider: str | None) -> Settings:
        run_settings = settings.model_copy(update={"provider": provider}) if provider else settings
        if run_settings.provider == "anthropic":
            if not settings.api_allow_live:
                raise HTTPException(status_code=403, detail="live_runs_disabled")
            if not (run_settings.anthropic_api_key and run_settings.anthropic_api_key.get_secret_value()):
                raise HTTPException(status_code=400, detail="anthropic_credentials_missing")
        return run_settings

    @app.get("/api/overview", dependencies=guarded)
    def overview() -> dict[str, Any]:
        batches = data.all_batches(settings)
        latest = data.load_batch(settings, "latest")
        result: dict[str, Any] = {"latest_batch": None, "recent_batches": [], "running": _running()}
        for b in batches[:10]:
            result["recent_batches"].append({"batch_id": b["batch_id"], "model": b.get("model"),
                                             "started_at": b.get("started_at"), "summary": b["summary"]})
        if latest:
            docs, s = latest["documents"], latest["summary"]
            n = max(s["documents"], 1)
            events = [e for e in data.audit_events(settings) if e.get("batch_id") == latest["batch_id"]]
            report = data.eval_report(settings, latest["batch_id"])
            result["latest_batch"] = {
                "batch_id": latest["batch_id"], "model": latest.get("model"), "started_at": latest.get("started_at"),
                "finished_at": latest.get("finished_at"), "summary": s,
                "kpis": {"letters": s["documents"],
                         "auto_routed_pct": round(100 * sum(not d["human_review"] for d in docs) / n, 1),
                         "human_review_pct": round(100 * s["human_review"] / n, 1),
                         "policy_denials": s["policy_denials"], "fail_closed": s["fail_closed"],
                         "outbound_blocked": sum(e["event"] == "outbound_blocked" for e in events),
                         "security_signals": sum(e["event"] == "security_signal" for e in events),
                         "cost_usd": s["cost_usd"], "avg_cost_usd": round(s["cost_usd"] / n, 8)},
                "categories": dict(Counter(d.get("category") or "none" for d in docs)),
                "work_queues": dict(Counter(data.work_queue_of(settings, d) or "none" for d in docs)),
                "leak_scan": None if report is None else {
                    "detections_model_requests": report["leak_scan"]["leak_count_model_requests"],
                    "total_detections": report["leak_scan"]["total_detections"],
                    "requests_scanned": report["leak_scan"]["scanned"]["model_requests"],
                    "self_test_passed": report["leak_scan"]["self_test"]["passed"],
                    "disclaimer": report["leak_scan"]["disclaimer"]},
            }
        return result

    def _running() -> list[dict[str, Any]]:
        return [{"batch_id": k, **v} for k, v in state.jobs.items() if v["status"] == "running"]

    @app.get("/api/batches", dependencies=guarded)
    def list_batches() -> dict[str, Any]:
        return {"batches": [{"batch_id": b["batch_id"], "model": b.get("model"), "agent": b.get("agent"),
                             "started_at": b.get("started_at"), "finished_at": b.get("finished_at"),
                             "status": b.get("status", "completed"), "halt_reason": b.get("halt_reason"),
                             "summary": b["summary"]} for b in data.all_batches(settings)],
                "jobs": [{"batch_id": k, **v} for k, v in state.jobs.items()],
                "roots": list(approved_roots(settings))}

    @app.post("/api/batches", status_code=202, dependencies=guarded)
    def start_batch(body: BatchRequest, background: BackgroundTasks) -> dict[str, Any]:
        roots = approved_roots(settings)
        if body.root not in roots:
            raise HTTPException(status_code=400, detail="root_not_allowed")
        target = roots[body.root] / body.subdir if body.subdir else roots[body.root]
        try:
            input_dir = resolve_input_dir(target, settings)
        except InputNotAllowedError as exc:
            raise HTTPException(status_code=400, detail=f"input_not_allowed:{exc.reason}") from None
        run_settings = check_provider(body.provider)
        if not state.batch_lock.acquire(blocking=False):
            raise HTTPException(status_code=409, detail="batch_already_running")
        batch_id = new_batch_id()
        state.jobs[batch_id] = {"status": "running", "started_at": _now(), "kind": "batch", "root": body.root}
        background.add_task(_run_batch, batch_id, run_settings, input_dir)
        return {"batch_id": batch_id, "status": "running"}

    def _run_batch(batch_id: str, run_settings: Settings, input_dir: Path) -> None:
        from ..agent.orchestrator import Orchestrator
        from ..runtime import build_runtime

        try:
            rt = build_runtime(run_settings, batch_id=batch_id, ner=state.ner)
            try:
                Orchestrator(rt).run_batch(input_dir)
            finally:
                rt.close()
            state.jobs[batch_id].update(status="completed", finished_at=_now())
        except AgentNotApprovedError:
            state.jobs[batch_id].update(status="failed", error="agent_not_approved", finished_at=_now())
        except Exception as exc:  # noqa: BLE001 - never surface messages
            state.jobs[batch_id].update(status="failed", error=type(exc).__name__, finished_at=_now())
        finally:
            state.batch_lock.release()

    @app.get("/api/batches/{batch_id}", dependencies=guarded)
    def get_batch(batch_id: str) -> dict[str, Any]:
        if batch_id != "latest" and not is_valid_id(batch_id):
            raise HTTPException(status_code=400, detail="invalid_batch_id")
        job = state.jobs.get(batch_id)
        b = data.load_batch(settings, batch_id)
        if b is None:
            if job:
                return {"batch_id": batch_id, "job": job, "documents": []}
            raise HTTPException(status_code=404, detail="batch_not_found")
        return {"batch_id": b["batch_id"], "model": b.get("model"), "agent": b.get("agent"),
                "started_at": b.get("started_at"), "finished_at": b.get("finished_at"), "summary": b["summary"],
                "status": b.get("status", "completed"), "halt_reason": b.get("halt_reason"),
                "job": state.jobs.get(b["batch_id"]), "documents": [doc_row(d) for d in b["documents"]]}

    @app.get("/api/documents", dependencies=guarded)
    def list_documents(batch: str = Query(default="latest")) -> dict[str, Any]:
        if batch != "latest" and not is_valid_id(batch):
            raise HTTPException(status_code=400, detail="invalid_batch_id")
        b = latest_or(batch)
        return {"batch_id": b["batch_id"], "documents": [doc_row(d) for d in b["documents"]]}

    @app.get("/api/documents/{correlation_id}", dependencies=guarded)
    def get_document(correlation_id: str) -> dict[str, Any]:
        if not is_valid_id(correlation_id):
            raise HTTPException(status_code=400, detail="invalid_correlation_id")
        found = data.find_document(settings, correlation_id)
        if found is None:
            raise HTTPException(status_code=404, detail="document_not_found")
        batch, doc = found
        report = data.eval_report(settings, batch["batch_id"])
        evaluation = next((r for r in (report or {}).get("per_letter", []) if r["correlation_id"] == correlation_id), None)
        return {"batch_id": batch["batch_id"], "document": doc_row(doc), "tokenized_letter": doc.get("tokenized_letter"),
                "timeline": [e for e in data.audit_events(settings) if e["correlation_id"] == correlation_id],
                "model_calls": data.model_calls(settings, correlation_id=correlation_id),
                "outbox": data.outbox_records(settings, doc, state.vault),
                "evaluation": evaluation, "acknowledged": correlation_id in acknowledged()}

    @app.get("/api/review-queue", dependencies=guarded)
    def review_queue() -> dict[str, Any]:
        acked = acknowledged()
        items = []
        for b in data.all_batches(settings):
            for d in b["documents"]:
                # A skipped duplicate points at the earlier run's item; listing it again would double the queue.
                if d["human_review"] and d.get("status") != "skipped_duplicate":
                    items.append({**doc_row(d), "batch_started_at": b.get("started_at"),
                                  "acknowledged": d["correlation_id"] in acked})
        return {"items": items, "open": sum(not i["acknowledged"] for i in items)}

    @app.post("/api/review-queue/{correlation_id}/ack", dependencies=guarded)
    def acknowledge(correlation_id: str) -> dict[str, Any]:
        if not is_valid_id(correlation_id):
            raise HTTPException(status_code=400, detail="invalid_correlation_id")
        found = data.find_document(settings, correlation_id)
        if found is None or not found[1]["human_review"]:
            raise HTTPException(status_code=404, detail="review_item_not_found")
        if correlation_id in acknowledged():
            return {"correlation_id": correlation_id, "acknowledged": True, "already": True}
        state.audit.log(AuditEventType.REVIEW_ACKNOWLEDGED, correlation_id=correlation_id,
                        batch_id=found[0]["batch_id"], document_id=found[1]["document_id"],
                        data={"by": "local_operator", "via": "dashboard"})
        return {"correlation_id": correlation_id, "acknowledged": True, "already": False}

    @app.get("/api/sops", dependencies=guarded)
    def sops() -> dict[str, Any]:
        policies = load_policy_config(settings.policies_config_path)
        return {"sops": [{"sop_id": s.sop_id, "title": s.title, "status": s.status, "owner": s.owner,
                          "last_reviewed": s.last_reviewed, "indexed": s.indexed, "exclusion_reason": s.exclusion_reason,
                          "kind": s.kind.value if s.kind else None, "category": s.category, "carc": s.carc,
                          "action": s.action, "work_queue": policies.work_queues.get(s.action or ""), "body": s.body}
                         for s in state.library.all],
                "carc_map": state.library.carc_map}

    @app.get("/api/policies", dependencies=guarded)
    def policies() -> dict[str, Any]:
        p = load_policy_config(settings.policies_config_path)
        agents = load_agent_catalogue_config(settings.agents_config_path).agents
        return {"default": p.default,
                "rules": [{"tool": r.tool, "effect": r.effect, "when": r.when, "detokenize": list(r.detokenize)}
                          for r in p.rules],
                "work_queues": p.work_queues,
                "agents": [{"name": n, "description": a.description, "allowed_tools": list(a.allowed_tools),
                            "max_steps": a.max_steps, "max_tokens_per_run": a.max_tokens_per_run,
                            "max_cost_usd_per_run": a.max_cost_usd_per_run} for n, a in agents.items()]}

    @app.get("/api/audit", dependencies=guarded)
    def audit_log(correlation_id: str | None = None, event: str | None = Query(default=None, pattern=r"^[a-z_]{1,40}$"),
                  batch: str | None = None, limit: int = Query(default=200, ge=1, le=1000),
                  offset: int = Query(default=0, ge=0)) -> dict[str, Any]:
        for value in (correlation_id, batch):
            if value is not None and not is_valid_id(value):
                raise HTTPException(status_code=400, detail="invalid_id")
        events = data.audit_events(settings)
        if correlation_id:
            events = [e for e in events if e["correlation_id"] == correlation_id]
        if batch:
            events = [e for e in events if e.get("batch_id") == batch]
        if event:
            events = [e for e in events if e["event"] == event]
        chain = verify_chain(settings.audit_log_path)
        events.reverse()
        return {"total": len(events), "events": events[offset:offset + limit],
                "chain": {"ok": chain.ok, "events": chain.events, "first_bad_line": chain.first_bad_line,
                          "reason": chain.reason},
                "event_counts": dict(Counter(e["event"] for e in events))}

    @app.get("/api/eval/{batch}", dependencies=guarded)
    def evaluation(batch: str) -> dict[str, Any]:
        from ..eval.evaluate import evaluate

        if batch != "latest" and not is_valid_id(batch):
            raise HTTPException(status_code=400, detail="invalid_batch_id")
        if not settings.labels_path.is_file():
            raise HTTPException(status_code=404, detail="labels_not_available")
        try:
            return evaluate(settings, batch)
        except FileNotFoundError:
            raise HTTPException(status_code=404, detail="batch_not_found") from None

    @app.get("/api/usage", dependencies=guarded)
    def usage(batch: str = Query(default="latest")) -> dict[str, Any]:
        if batch != "latest" and not is_valid_id(batch):
            raise HTTPException(status_code=400, detail="invalid_batch_id")
        b = latest_or(batch)
        agents = load_agent_catalogue_config(settings.agents_config_path).agents
        spec = agents.get(b.get("agent", ""))
        return {"batch_id": b["batch_id"], "model": b.get("model"), "summary": b["summary"],
                "limits": None if spec is None else {"max_steps": spec.max_steps,
                                                     "max_tokens_per_run": spec.max_tokens_per_run,
                                                     "max_cost_usd_per_run": spec.max_cost_usd_per_run},
                "letters": [{"correlation_id": d["correlation_id"], "document_id": d["document_id"],
                             "category": d.get("category"), "model_calls": d["model_calls"],
                             "input_tokens": d["input_tokens"], "output_tokens": d["output_tokens"],
                             "cost_usd": d["cost_usd"]} for d in b["documents"]],
                "calls": data.model_calls(settings, batch_id=b["batch_id"]),
                "history": [{"batch_id": h["batch_id"], "model": h.get("model"), "started_at": h.get("started_at"),
                             "cost_usd": h["summary"]["cost_usd"], "input_tokens": h["summary"]["input_tokens"],
                             "output_tokens": h["summary"]["output_tokens"], "letters": h["summary"]["documents"]}
                            for h in data.all_batches(settings)][:20]}

    @app.post("/api/letters", status_code=202, dependencies=guarded)
    async def upload_letter(background: BackgroundTasks, file: UploadFile = File(...),
                            provider: Literal["mock", "anthropic"] | None = Query(default=None)) -> dict[str, Any]:
        content = await file.read(MAX_DOCUMENT_BYTES + 1)
        try:
            ingest_bytes(content)  # size, emptiness, binary, UTF-8 — before anything is stored
        except IngestError as exc:
            raise HTTPException(status_code=400, detail=f"letter_rejected:{exc.reason}") from None
        run_settings = check_provider(provider)
        if "uploads" not in approved_roots(settings):
            raise HTTPException(status_code=403, detail="uploads_root_not_allowed")
        if not state.batch_lock.acquire(blocking=False):
            raise HTTPException(status_code=409, detail="batch_already_running")
        correlation_id, batch_id = new_correlation_id(), new_batch_id()
        uploads = settings.uploads_dir
        uploads.mkdir(parents=True, exist_ok=True, mode=0o700)
        stored = uploads / f"{correlation_id}.txt"  # generated name; the client filename is never used
        fd = os.open(stored, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(content)
        state.jobs[batch_id] = {"status": "running", "started_at": _now(), "kind": "upload",
                                "correlation_id": correlation_id}
        background.add_task(_run_upload, batch_id, run_settings, content, correlation_id)
        return {"correlation_id": correlation_id, "batch_id": batch_id, "status": "processing"}

    def _run_upload(batch_id: str, run_settings: Settings, content: bytes, correlation_id: str) -> None:
        from ..agent.orchestrator import Orchestrator
        from ..runtime import build_runtime

        try:
            rt = build_runtime(run_settings, batch_id=batch_id, ner=state.ner)
            try:
                Orchestrator(rt).run_single(content, correlation_id)
            finally:
                rt.close()
            state.jobs[batch_id].update(status="completed", finished_at=_now())
        except Exception as exc:  # noqa: BLE001
            state.jobs[batch_id].update(status="failed", error=type(exc).__name__, finished_at=_now())
        finally:
            state.batch_lock.release()

    return app
