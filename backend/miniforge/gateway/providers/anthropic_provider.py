"""Claude via the Anthropic Messages API (manual tool loop; the gateway owns retries).

Request parameters follow the Claude Haiku 5.5 guidance verified on 2026-12-08:
- `tool_choice: auto` with strict tool schemas (the orchestrator steers tool use from the prompt);
- adaptive thinking (default) with `output_config.effort` as the lever; no temperature/top_p/top_k,
  no assistant prefill;
- content blocks (including thinking blocks) are returned as dicts and passed back unchanged;
- SDK retries disabled (`max_retries=0`) so every attempt is budgeted and re-guarded by the gateway;
- errors are mapped to fixed codes; response bodies and messages are never kept (they could repeat input).
"""

from __future__ import annotations

from typing import Any

from ...errors import ProviderError
from ..pricing import Usage
from .base import ProviderResponse

DEFAULT_TIMEOUT_S = 60.0


def _classify(exc: Exception) -> ProviderError:
    import anthropic

    status = getattr(exc, "status_code", None)
    request_id = getattr(exc, "request_id", None)
    if isinstance(exc, anthropic.APITimeoutError):
        return ProviderError("timeout", True)
    if isinstance(exc, anthropic.APIConnectionError):
        return ProviderError("connection", True)
    if isinstance(exc, anthropic.RateLimitError):
        return ProviderError("rate_limited", True, status, request_id)
    if isinstance(exc, anthropic.AuthenticationError):
        return ProviderError("authentication", False, status, request_id)
    if isinstance(exc, anthropic.PermissionDeniedError):
        return ProviderError("permission_denied", False, status, request_id)
    if isinstance(exc, anthropic.NotFoundError):
        return ProviderError("model_not_found", False, status, request_id)
    if isinstance(exc, anthropic.BadRequestError):
        return ProviderError("bad_request", False, status, request_id)
    if isinstance(exc, anthropic.APIStatusError):
        return ProviderError("server_error" if (status or 0) >= 500 else "api_error", (status or 0) >= 500, status, request_id)
    return ProviderError("unexpected", False)


def _usage(sdk_usage: Any) -> Usage:
    cache_creation = getattr(sdk_usage, "cache_creation", None)
    write_5m = getattr(cache_creation, "ephemeral_5m_input_tokens", None) if cache_creation else None
    write_1h = getattr(cache_creation, "ephemeral_1h_input_tokens", None) if cache_creation else None
    total_writes = getattr(sdk_usage, "cache_creation_input_tokens", 0) or 0
    if write_5m is None and write_1h is None:
        write_5m, write_1h = 0, total_writes  # unknown split: price as 1-hour writes (worst case)
    return Usage(
        input_tokens=getattr(sdk_usage, "input_tokens", 0) or 0,
        output_tokens=getattr(sdk_usage, "output_tokens", 0) or 0,
        cache_write_5m_tokens=write_5m or 0,
        cache_write_1h_tokens=write_1h or 0,
        cache_read_tokens=getattr(sdk_usage, "cache_read_input_tokens", 0) or 0,
    )


class AnthropicProvider:
    def __init__(self, model: str, *, api_key: str | None = None, effort: str = "low",
                 timeout: float = DEFAULT_TIMEOUT_S, client: Any = None):
        self.model = model
        self._effort = effort
        if client is None:
            import anthropic

            kwargs: dict[str, Any] = {"max_retries": 0, "timeout": timeout}
            if api_key:
                kwargs["api_key"] = api_key  # otherwise the SDK's credential chain is used
            client = anthropic.Anthropic(**kwargs)
        self._client = client

    def __repr__(self) -> str:
        return f"AnthropicProvider(model={self.model!r})"

    def _params(self, request: dict[str, Any]) -> dict[str, Any]:
        params: dict[str, Any] = {
            "model": self.model,
            "max_tokens": request["max_tokens"],
            "system": request["system"],
            "messages": request["messages"],
            "output_config": {"effort": self._effort},
        }
        if request.get("tools"):
            params["tools"] = request["tools"]
            params["tool_choice"] = {"type": "auto"}
        return params

    def create(self, request: dict[str, Any]) -> ProviderResponse:
        try:
            message = self._client.messages.create(**self._params(request))
        except Exception as exc:  # noqa: BLE001 - mapped to a fixed code, never re-raised with content
            raise _classify(exc) from None
        return ProviderResponse(
            model=getattr(message, "model", self.model),
            content=[block.to_dict() for block in message.content],
            stop_reason=message.stop_reason,
            usage=_usage(message.usage),
            request_id=getattr(message, "_request_id", None),
        )

    def count_tokens(self, request: dict[str, Any]) -> int | None:
        params = {k: v for k, v in self._params(request).items() if k not in ("max_tokens", "output_config")}
        try:
            return int(self._client.messages.count_tokens(**params).input_tokens)
        except Exception:  # noqa: BLE001 - fall back to the gateway's conservative estimate
            return None
