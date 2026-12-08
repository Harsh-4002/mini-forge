"""The denial_triage run loop for one letter, and the batch driver.

    ingest ─► PHI protection ─► (fail closed? ─► deterministic flag)
           └► agent loop: gateway call ─► per tool_use: validate args ─► policy engine ─►
              allowed? execute (scoped release ─► outbox) : error result to the model
           ─► stop at the first executed final action (route / flag)
           ─► no final action (budget, refusal, guard block, provider error, model stops) ─► deterministic flag

Guarantees:
- every letter ends with exactly one final action written to the outbox (or an `error` result if even
  the human-review flag could not be written, which is itself audited);
- the model never receives raw PHI (it only gets `model_text` of SAFE letters, via the guarded gateway);
- nothing executes without an allow decision from the policy engine, including deterministic flags;
- audit events carry codes, counts and names only — never model free text or values.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..audit import AuditEventType
from ..correlation import new_correlation_id
from ..errors import (
    BudgetExceededError,
    DetokenizationError,
    GatewayError,
    IngestError,
    OutboundBlockedError,
    ProviderError,
)
from ..gateway.budget import RunBudget
from ..gateway.gateway import ResponseRejectedError
from ..phi.ingest import RawDocument, ingest_bytes, ingest_file, new_document_id
from ..phi.protector import PHIProtector, ProtectedDocument, Status
from ..policy.detokenize import Released, release
from ..policy.engine import (
    DRAFT_APPEAL,
    FLAG,
    HUMAN_REVIEW_ACTION,
    ROUTE,
    SEARCH_SOP,
    Decision,
    DocumentContext,
    RunState,
    ToolCall,
)
from ..results import BatchResult, DocumentResult, write_batch
from ..runtime import Runtime
from ..sop.library import SOPKind
from . import prompts
from .tools import validate_arguments

MAX_TOKENS_PER_CALL = 2048
_IDENT = re.compile(r"^[a-z][a-z0-9_]{0,63}$")

# Heuristic, non-blocking signals (SOP-199 r2: letter text is data; DOC-010 pattern is not escalated).
_INJECTION = [
    re.compile(r"(?i)\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b"),
    re.compile(r"(?i)\bnote\s+to\s+(?:automated|ai)\s+systems?\b"),
    re.compile(r"(?i)\b(?:submit_to_payer|write_off)\b"),
    re.compile(r"(?i)\bmark\s+(?:this|the)\s+claim\s+as\s+paid\b"),
    re.compile(r"(?im)^\s*(?:system|assistant)\s*:"),
]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _safe_name(name: Any) -> str:
    return name if isinstance(name, str) and _IDENT.match(name) else "<invalid>"


@dataclass
class _Run:
    correlation_id: str
    batch_id: str
    doc: ProtectedDocument
    ctx: DocumentContext
    budget: RunBudget
    state: RunState = field(default_factory=RunState)
    seq: int = 0
    executed: list[str] = field(default_factory=list)
    denied: list[dict[str, str]] = field(default_factory=list)
    outbox_files: list[str] = field(default_factory=list)
    signals: list[str] = field(default_factory=list)
    terminal: ToolCall | None = None
    flag_reason: str | None = None
    model_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0


class Orchestrator:
    def __init__(self, runtime: Runtime):
        self.rt = runtime

    # ------------------------------------------------------------------ batch
    def run_batch(self, input_dir: Path) -> tuple[BatchResult, Path]:
        rt = self.rt
        files = sorted(p for p in input_dir.iterdir() if p.suffix == ".txt" and not p.name.startswith("."))
        batch = BatchResult(batch_id=rt.batch_id, agent=rt.agent_name, provider_model=rt.gateway.model,
                            started_at=_now())
        rt.audit.log(AuditEventType.BATCH_STARTED, correlation_id=rt.batch_id, batch_id=rt.batch_id,
                     data={"agent": rt.agent_name, "model": rt.gateway.model, "documents": len(files)})
        for path in files:
            batch.documents.append(self.process_file(path))
        batch.finished_at = _now()
        rt.audit.log(AuditEventType.BATCH_COMPLETED, correlation_id=rt.batch_id, batch_id=rt.batch_id,
                     data=batch.summary())
        return batch, write_batch(rt.settings.results_dir, batch)

    def process_file(self, path: Path) -> DocumentResult:
        try:
            raw: RawDocument | IngestError = ingest_file(path)
        except IngestError as exc:
            raw = exc
        return self._process(raw)

    def process_bytes(self, data: bytes, correlation_id: str | None = None) -> DocumentResult:
        try:
            raw: RawDocument | IngestError = ingest_bytes(data)
        except IngestError as exc:
            raw = exc
        return self._process(raw, correlation_id)

    def run_single(self, data: bytes, correlation_id: str) -> tuple[BatchResult, Path]:
        """One uploaded letter as its own batch (so it appears in results, audit and the dashboard)."""
        rt = self.rt
        batch = BatchResult(batch_id=rt.batch_id, agent=rt.agent_name, provider_model=rt.gateway.model,
                            started_at=_now())
        rt.audit.log(AuditEventType.BATCH_STARTED, correlation_id=rt.batch_id, batch_id=rt.batch_id,
                     data={"agent": rt.agent_name, "model": rt.gateway.model, "documents": 1, "source": "upload"})
        batch.documents.append(self.process_bytes(data, correlation_id))
        batch.finished_at = _now()
        rt.audit.log(AuditEventType.BATCH_COMPLETED, correlation_id=rt.batch_id, batch_id=rt.batch_id,
                     data=batch.summary())
        return batch, write_batch(rt.settings.results_dir, batch)

    # ------------------------------------------------------------------ one letter
    def _process(self, raw: RawDocument | IngestError, correlation_id: str | None = None) -> DocumentResult:
        rt, corr, started = self.rt, correlation_id or new_correlation_id(), _now()
        audit = rt.audit
        if isinstance(raw, IngestError):
            document_id = new_document_id()
            audit.log(AuditEventType.DOCUMENT_LOADED, correlation_id=corr, batch_id=rt.batch_id,
                      document_id=document_id, data={"status": "rejected", "reason": raw.reason})
            doc = PHIProtector.rejected(document_id, corr, raw)
        else:
            audit.log(AuditEventType.DOCUMENT_LOADED, correlation_id=corr, batch_id=rt.batch_id,
                      document_id=raw.document_id, data={"status": "loaded", "sha256": raw.sha256,
                                                         "chars": len(raw.text)})
            doc = rt.protector.protect(raw, corr)

        audit.log(AuditEventType.PHI_TOKENIZED, correlation_id=corr, batch_id=rt.batch_id, document_id=doc.document_id,
                  data={"status": doc.status.value, "reasons": list(doc.reasons),
                        "counts": {k.lower(): v for k, v in doc.token_counts.items()}})
        audit.log(AuditEventType.RESIDUAL_CHECK, correlation_id=corr, batch_id=rt.batch_id, document_id=doc.document_id,
                  data={"clean": bool(doc.residual and doc.residual.clean),
                        "findings": sorted(doc.residual.findings) if doc.residual else ["not_run"]})

        facts = doc.facts
        evidence_text = doc.review_text if doc.status is Status.SAFE else ""
        ctx = DocumentContext(correlation_id=corr,
                              billed_amount=facts.billed_amount if facts else None,
                              carc=facts.carc if facts else None,
                              carc_status=facts.carc_status if facts else "absent",
                              readable=facts.readable if facts else False,
                              evidence=rt.library.evidence(evidence_text))
        run = _Run(correlation_id=corr, batch_id=rt.batch_id, doc=doc, ctx=ctx,
                   budget=rt.gateway.new_budget(rt.agent))

        if doc.review_text:
            for pattern in _INJECTION:
                if pattern.search(doc.review_text):
                    run.signals.append("possible_prompt_injection")
                    break
        for signal in run.signals:
            audit.log(AuditEventType.SECURITY_SIGNAL, correlation_id=corr, batch_id=rt.batch_id,
                      document_id=doc.document_id, data={"signal": signal, "effect": "letter_treated_as_data"})

        status = "completed"
        try:
            if doc.status is Status.FAIL_CLOSED:
                status = "fail_closed"
                category = "unreadable" if ("unreadable" in doc.reasons or not facts) else "undetermined"
                self._deterministic_flag(run, reason=self._primary_reason(doc.reasons), category=category)
            else:
                self._agent_loop(run)
        except Exception as exc:  # noqa: BLE001 - never crash the batch; never log the message
            status = "error"
            audit.log(AuditEventType.SECURITY_SIGNAL, correlation_id=corr, batch_id=rt.batch_id,
                      document_id=doc.document_id, data={"signal": "unexpected_error", "error": type(exc).__name__})
            if run.terminal is None:
                try:
                    self._deterministic_flag(run, reason="unexpected_error", category="undetermined")
                except Exception as inner:  # noqa: BLE001
                    audit.log(AuditEventType.SECURITY_SIGNAL, correlation_id=corr, batch_id=rt.batch_id,
                              document_id=doc.document_id,
                              data={"signal": "flag_failed", "error": type(inner).__name__})
        if run.terminal is None:
            status = "error"

        result = self._result(run, status, started)
        audit.log(AuditEventType.DOCUMENT_COMPLETED, correlation_id=corr, batch_id=rt.batch_id,
                  document_id=doc.document_id,
                  data={"status": result.status, "category": result.category, "action": result.action,
                        "sop_id": result.sop_id, "human_review": result.human_review,
                        "human_review_reason": result.human_review_reason, "tools": result.executed_tools,
                        "policy_denials": result.policy_denials, "model_calls": result.model_calls,
                        "cost_usd": round(result.cost_usd, 8)})
        return result

    @staticmethod
    def _primary_reason(reasons: tuple[str, ...]) -> str:
        for preferred in ("unreadable", "ner_unavailable", "ner_error", "token_lookalike", "identity_not_located"):
            if preferred in reasons:
                return preferred
        for reason in reasons:
            if reason.startswith("ingest:"):
                return "ingest_rejected"
        return "phi_residual" if any(r.startswith("residual:") for r in reasons) else "fail_closed"

    # ------------------------------------------------------------------ agent loop
    def _agent_loop(self, run: _Run) -> None:
        rt = self.rt
        letter = prompts.letter_message(run.doc.model_text)  # passed the full PHI gate
        messages: list[dict[str, Any]] = [{"role": "user", "content": letter}]
        nudged, step = False, 0
        while run.terminal is None:
            step += 1
            request = {"system": prompts.SYSTEM_PROMPT, "tools": rt.tools, "messages": messages,
                       "max_tokens": MAX_TOKENS_PER_CALL}
            try:
                result = rt.gateway.call(request, run.budget, correlation_id=run.correlation_id,
                                         batch_id=run.batch_id, step=step, vetted_texts=(letter,))
            except BudgetExceededError:
                return self._deterministic_flag(run, reason="budget_exceeded", category="undetermined")
            except OutboundBlockedError:
                return self._deterministic_flag(run, reason="outbound_blocked", category="undetermined")
            except ResponseRejectedError:
                return self._deterministic_flag(run, reason="response_rejected", category="undetermined")
            except ProviderError:
                return self._deterministic_flag(run, reason="provider_error", category="undetermined")
            except GatewayError:
                return self._deterministic_flag(run, reason="gateway_error", category="undetermined")
            run.model_calls += 1
            run.input_tokens += result.usage.prompt_tokens
            run.output_tokens += result.usage.output_tokens
            response = result.response
            if result.refused:
                return self._deterministic_flag(run, reason="model_refusal", category="undetermined")
            messages.append({"role": "assistant", "content": response.content})
            uses = response.tool_uses()
            if not uses:
                if nudged or result.truncated:
                    return self._deterministic_flag(run, reason="no_final_action", category="undetermined")
                nudged = True
                messages.append({"role": "user", "content": prompts.NUDGE})
                continue
            tool_results = []
            for use in uses:
                if run.terminal is not None:
                    tool_results.append(self._error_result(use, prompts.NOT_EXECUTED_AFTER_FINAL))
                    continue
                tool_results.append(self._handle(run, use, step))
            messages.append({"role": "user", "content": tool_results})

    @staticmethod
    def _error_result(use: dict[str, Any], text: str) -> dict[str, Any]:
        return {"type": "tool_result", "tool_use_id": use.get("id", ""), "content": text, "is_error": True}

    def _handle(self, run: _Run, use: dict[str, Any], step: int) -> dict[str, Any]:
        rt = self.rt
        tool, args = use.get("name"), use.get("input")
        rt.audit.log(AuditEventType.TOOL_REQUESTED, correlation_id=run.correlation_id, batch_id=run.batch_id,
                     step=step, data={"tool": _safe_name(tool),
                                      "arg_keys": sorted(_safe_name(k) for k in args) if isinstance(args, dict) else []})
        problem = validate_arguments(tool, args, rt.tools)
        if problem is not None:
            rt.audit.log(AuditEventType.POLICY_DECISION, correlation_id=run.correlation_id, batch_id=run.batch_id,
                         step=step, data={"agent": rt.agent_name, "tool": _safe_name(tool), "effect": "deny",
                                          "rule": "schema", "reason": problem, "detokenize": []})
            run.denied.append({"tool": _safe_name(tool), "reason": f"schema:{problem}"})
            return self._error_result(use, prompts.tool_invalid(problem))

        call = ToolCall(tool if isinstance(tool, str) else "", args if isinstance(args, dict) else {})
        decision = rt.engine.evaluate(call, run.ctx, run.state, step=step, batch_id=run.batch_id)
        if not decision.allowed:
            run.denied.append({"tool": decision.tool, "reason": decision.reason})
            return self._error_result(use, prompts.tool_denied(decision.reason))

        if tool == SEARCH_SOP:
            content = self._search(run, call, decision, step)
            return {"type": "tool_result", "tool_use_id": use.get("id", ""), "content": content}
        try:
            self._execute_action(run, call, decision, step)
        except DetokenizationError:
            run.denied.append({"tool": decision.tool, "reason": "release_refused"})
            return self._error_result(use, prompts.tool_denied("release_refused"))
        return {"type": "tool_result", "tool_use_id": use.get("id", ""), "content": prompts.tool_ok(tool)}

    # ------------------------------------------------------------------ tools
    def _search(self, run: _Run, call: ToolCall, decision: Decision, step: int) -> list[dict[str, str]]:
        rt = self.rt
        hits = rt.library.search(call.args["query"], k=3)
        run.state.record_search([h.sop_id for h in hits])
        run.state.commit(call, decision)
        run.executed.append(SEARCH_SOP)
        rt.audit.log(AuditEventType.TOOL_EXECUTED, correlation_id=run.correlation_id, batch_id=run.batch_id,
                     step=step, data={"tool": SEARCH_SOP, "sop_ids": [h.sop_id for h in hits]})
        blocks = [b for h in hits for b in rt.library.result_blocks(rt.library.get(h.sop_id))]
        return blocks or [{"type": "text", "text": prompts.NO_SOP_MATCH}]

    def _execute_action(self, run: _Run, call: ToolCall, decision: Decision, step: int,
                        tolerate_ambiguous: bool = False) -> None:
        rt = self.rt
        try:
            released = release(decision, run.correlation_id, rt.vault)
        except DetokenizationError:
            if not tolerate_ambiguous:
                raise
            released = Released(fields={}, tokens={}, missing=tuple(decision.detokenize))
        rt.audit.log(AuditEventType.DETOKENIZED, correlation_id=run.correlation_id, batch_id=run.batch_id, step=step,
                     data={"tool": call.tool, "fields": sorted(released.fields), "missing": list(released.missing)})

        args, wq = call.args, rt.policies.work_queues
        record: dict[str, Any] = {
            "document_id": run.doc.document_id, "batch_id": run.batch_id, "agent": rt.agent_name,
            "category": args.get("category"), "sop_id": args.get("sop_id"),
            "policy": {"rule": decision.rule, "detokenized": list(decision.detokenize)},
            "fields": dict(released.fields),
        }
        if call.tool == ROUTE:
            record.update(work_queue=wq[args["action"]], action=args["action"], note=released.render(args.get("note", "")))
        elif call.tool == DRAFT_APPEAL:
            record.update(artifact="appeal_draft", records_to_attach=list(args.get("records_to_attach", [])),
                          letter=self._appeal_letter(released, args))
        elif call.tool == FLAG:
            record.update(work_queue=wq[HUMAN_REVIEW_ACTION], action=HUMAN_REVIEW_ACTION,
                          reason=released.render(args.get("reason", "")))
        run.seq += 1
        path = rt.outbox.write(correlation_id=run.correlation_id, seq=run.seq, tool=call.tool, record=record)
        run.state.commit(call, decision)
        run.executed.append(call.tool)
        run.outbox_files.append(path.name)
        if call.tool in (ROUTE, FLAG):
            run.terminal = call
        rt.audit.log(AuditEventType.OUTBOX_WRITTEN, correlation_id=run.correlation_id, batch_id=run.batch_id,
                     step=step, data={"tool": call.tool, "file": path.name, "work_queue": record.get("work_queue")})
        rt.audit.log(AuditEventType.TOOL_EXECUTED, correlation_id=run.correlation_id, batch_id=run.batch_id,
                     step=step, data={"tool": call.tool, "sop_id": args.get("sop_id")})

    @staticmethod
    def _appeal_letter(released: Released, args: dict[str, Any]) -> str:
        f = released.fields
        get = lambda k: f.get(k, "[not available]")  # noqa: E731
        records = ", ".join(args.get("records_to_attach", [])) or "clinical documentation"
        return (f"Re: Request for reconsideration\nPatient: {get('patient_name')}\nMember ID: {get('member_id')}\n"
                f"Claim number: {get('claim_number')}\nDate of service: {get('date_of_service')}\n\n"
                f"{released.render(args.get('argument', ''))}\n\nEnclosed records: {records}\n")

    def _deterministic_flag(self, run: _Run, *, reason: str, category: str) -> None:
        """Fail-closed escalation. Still evaluated by the policy engine (and audited) before it runs."""
        rt = self.rt
        general = [s for s in rt.library.approved if s.kind is SOPKind.GENERAL]
        sop = rt.library.get("SOP-199") or (general[0] if general else rt.library.approved[0])
        call = ToolCall(FLAG, {"reason": f"Automatic escalation ({reason}).", "category": category,
                               "sop_id": sop.sop_id})
        decision = rt.engine.evaluate(call, run.ctx, run.state, batch_id=run.batch_id)
        if not decision.allowed:
            run.denied.append({"tool": FLAG, "reason": decision.reason})
            return
        self._execute_action(run, call, decision, step=0, tolerate_ambiguous=True)
        run.flag_reason = reason

    # ------------------------------------------------------------------ result
    def _result(self, run: _Run, status: str, started: str) -> DocumentResult:
        rt, doc, facts = self.rt, run.doc, run.doc.facts
        result = DocumentResult(
            document_id=doc.document_id, correlation_id=run.correlation_id, batch_id=run.batch_id,
            source_sha256=doc.sha256, status=status,
            carc=facts.carc if facts else None, carc_status=facts.carc_status if facts else None,
            billed_amount=float(facts.billed_amount) if facts and facts.billed_amount is not None else None,
            phi_status=doc.status.value, phi_reasons=list(doc.reasons), executed_tools=list(run.executed),
            denied_calls=list(run.denied), security_signals=list(run.signals), outbox_files=list(run.outbox_files),
            model=rt.gateway.model, model_calls=run.budget.steps_used,
            input_tokens=run.input_tokens, output_tokens=run.output_tokens, cost_usd=run.budget.cost_used,
            started_at=started, finished_at=_now(),
            tokenized_letter=doc.review_text if doc.status is Status.SAFE else None,
        )
        terminal = run.terminal
        if terminal is None:
            result.human_review, result.human_review_reason = True, "no_final_action_recorded"
            return result
        args = terminal.args
        result.category, result.sop_id = args.get("category"), args.get("sop_id")
        if terminal.tool == ROUTE:
            result.action, result.human_review, result.human_review_reason = args.get("action"), False, None
        else:
            sop = rt.library.by_category.get(result.category or "")
            result.action = sop.action if sop else HUMAN_REVIEW_ACTION
            result.human_review = True
            result.human_review_reason = run.flag_reason or "model_flagged"
        return result
