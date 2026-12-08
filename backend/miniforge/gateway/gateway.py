"""The single entry point for every model call.

Per call:
  1. outbound guard on the complete request (before anything is sent, including token counting);
  2. token estimate (provider count, or a conservative chars/3 fallback);
  3. budget preflight (steps, tokens incl. reserved output, worst-case cost) → clamped max_tokens;
  4. send; on a retryable error, re-guard and re-check the budget before the next attempt;
  5. reconcile actual usage, check the response for known PHI values, log the request and audit.

The request log (`logs/model_requests.jsonl`) records the full tokenized request and response — it
is the file the evaluation's leak scan reads. The audit log gets a metadata-only `model_call` event.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..audit import AuditEventType, AuditLogger, KnownValueGuard
from ..errors import BudgetExceededError, GatewayError, OutboundBlockedError, ProviderError
from ..phi.vault import TokenVault
from .budget import RunBudget
from .outbound_guard import OutboundGuard, iter_content
from .pricing import ModelPricing, Usage
from .providers.base import Provider, ProviderResponse

MAX_ATTEMPTS = 2


class ResponseRejectedError(GatewayError):
    """The model response contained a known PHI value (should be impossible; treated as a leak)."""


@dataclass(frozen=True)
class GatewayResult:
    response: ProviderResponse = field(repr=False)
    usage: Usage
    cost_usd: float
    attempts: int
    latency_ms: int

    @property
    def refused(self) -> bool:
        return self.response.stop_reason == "refusal"

    @property
    def truncated(self) -> bool:
        return self.response.stop_reason == "max_tokens"


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


class ModelGateway:
    def __init__(self, provider: Provider, pricing: ModelPricing, guard: OutboundGuard, vault: TokenVault,
                 audit: AuditLogger, request_log_path: Path, max_attempts: int = MAX_ATTEMPTS):
        if pricing.model != provider.model:
            raise GatewayError("pricing does not match the provider model")
        self._provider = provider
        self._pricing = pricing
        self._guard = guard
        self._vault = vault
        self._audit = audit
        self._log_path = request_log_path
        self._max_attempts = max_attempts
        self._lock = threading.Lock()
        self._log_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)

    @property
    def model(self) -> str:
        return self._provider.model

    def new_budget(self, spec) -> RunBudget:
        return RunBudget(spec=spec, pricing=self._pricing)

    # -- main entry ----------------------------------------------------------------------
    def call(self, request: dict[str, Any], budget: RunBudget, *, correlation_id: str,
             batch_id: str | None = None, step: int | None = None,
             vetted_texts: tuple[str, ...] = ()) -> GatewayResult:
        requested_max = int(request.get("max_tokens", 2048))
        last_error: ProviderError | None = None
        for attempt in range(1, self._max_attempts + 1):
            self._guard_or_raise(request, correlation_id, batch_id, step, vetted_texts)
            estimate = self._estimate(request)
            try:
                max_tokens = budget.preflight(estimate, requested_max)
            except BudgetExceededError as exc:
                self._audit_budget(exc, budget, correlation_id, batch_id, step, phase="preflight")
                raise
            budget.record_attempt()
            outgoing = {**request, "max_tokens": max_tokens}
            started = time.monotonic()
            try:
                response = self._provider.create(outgoing)
            except ProviderError as exc:
                last_error = exc
                self._audit.log(AuditEventType.MODEL_CALL, correlation_id=correlation_id, batch_id=batch_id,
                                step=step, data={"model": self.model, "attempt": attempt, "status": "error",
                                                 "error": exc.kind, "retryable": exc.retryable})
                if exc.retryable and attempt < self._max_attempts:
                    continue
                raise
            latency_ms = int((time.monotonic() - started) * 1000)
            return self._complete(outgoing, response, budget, attempt, latency_ms, correlation_id, batch_id, step)
        raise last_error or GatewayError("no attempt made")  # pragma: no cover

    # -- helpers -------------------------------------------------------------------------
    def _guard_or_raise(self, request, correlation_id, batch_id, step, vetted_texts=()) -> None:
        try:
            self._guard.check(request, correlation_id, vetted_texts)
        except OutboundBlockedError as exc:
            self._audit.log(AuditEventType.OUTBOUND_BLOCKED, correlation_id=correlation_id, batch_id=batch_id,
                            step=step, data={"model": self.model, "findings": exc.finding_types})
            raise

    def _estimate(self, request: dict[str, Any]) -> int:
        """Provider token count when available (the guard has already passed), else ~1 token per 3 chars."""
        counted = self._provider.count_tokens(request)
        if counted is not None:
            return counted
        return math.ceil(len(_canonical({k: request.get(k) for k in ("system", "tools", "messages")})) / 3)

    def _audit_budget(self, exc, budget, correlation_id, batch_id, step, phase) -> None:
        self._audit.log(AuditEventType.BUDGET_EXCEEDED, correlation_id=correlation_id, batch_id=batch_id, step=step,
                        data={"limit": exc.reason, "phase": phase, "steps_used": budget.steps_used,
                              "tokens_used": budget.tokens_used, "cost_usd": round(budget.cost_used, 6)})

    def _complete(self, request, response: ProviderResponse, budget: RunBudget, attempt: int, latency_ms: int,
                  correlation_id: str, batch_id: str | None, step: int | None) -> GatewayResult:
        # The model only ever saw tokens; a known value in its output would indicate a leak path.
        values = list(self._vault.iter_all_values())
        guard = KnownValueGuard(lambda: values)
        leaked = any(guard.findings(text) for _, text in iter_content(response.content, "response"))
        request_sha = hashlib.sha256(_canonical(request).encode()).hexdigest()

        budget_error: BudgetExceededError | None = None
        try:
            cost = budget.reconcile(response.usage)
        except BudgetExceededError as exc:
            budget_error, cost = exc, budget.calls[-1]["cost_usd"]

        self._write_request_log({
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "correlation_id": correlation_id, "batch_id": batch_id, "step": step, "attempt": attempt,
            "model": response.model, "request_sha256": request_sha, "request": request,
            "response": {"stop_reason": response.stop_reason,
                         "content": "<withheld: known value detected>" if leaked else response.content},
            "usage": response.usage.__dict__, "cost_usd": cost, "latency_ms": latency_ms,
        })
        self._audit.log(AuditEventType.MODEL_CALL, correlation_id=correlation_id, batch_id=batch_id, step=step,
                        data={"model": response.model, "attempt": attempt, "status": "ok",
                              "stop_reason": response.stop_reason or "unknown",
                              "input_tokens": response.usage.input_tokens, "output_tokens": response.usage.output_tokens,
                              "cache_read_tokens": response.usage.cache_read_tokens,
                              "cache_write_tokens": response.usage.cache_write_5m_tokens + response.usage.cache_write_1h_tokens,
                              "cost_usd": round(cost, 8), "latency_ms": latency_ms, "request_sha256": request_sha,
                              "tool_calls": [b.get("name", "") for b in response.tool_uses()]})
        if leaked:
            self._audit.log(AuditEventType.SECURITY_SIGNAL, correlation_id=correlation_id, batch_id=batch_id, step=step,
                            data={"signal": "known_value_in_model_response"})
            raise ResponseRejectedError("model response contained a known PHI value")
        if budget_error is not None:
            self._audit_budget(budget_error, budget, correlation_id, batch_id, step, phase="reconcile")
            raise budget_error
        return GatewayResult(response=response, usage=response.usage, cost_usd=cost, attempts=attempt,
                             latency_ms=latency_ms)

    def _write_request_log(self, record: dict[str, Any]) -> None:
        line = _canonical(record) + "\n"
        with self._lock:
            fd = os.open(self._log_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                os.write(fd, line.encode("utf-8"))
            finally:
                os.close(fd)
