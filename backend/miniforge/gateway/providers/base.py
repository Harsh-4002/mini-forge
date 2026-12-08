"""Provider interface. Requests are plain dicts shaped like the Messages API:

    {"system": str, "tools": [...], "messages": [...], "max_tokens": int}

Providers add the model and model-specific parameters. Responses keep the raw content blocks as
dicts so they can be passed back unchanged in the next turn (thinking blocks included).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from ..pricing import Usage


@dataclass(frozen=True)
class ProviderResponse:
    model: str
    content: list[dict[str, Any]] = field(repr=False)
    stop_reason: str | None
    usage: Usage
    request_id: str | None = None

    def tool_uses(self) -> list[dict[str, Any]]:
        return [b for b in self.content if b.get("type") == "tool_use"]

    def text(self) -> str:
        return "\n".join(b.get("text", "") for b in self.content if b.get("type") == "text")


class Provider(Protocol):
    model: str

    def create(self, request: dict[str, Any]) -> ProviderResponse: ...

    def count_tokens(self, request: dict[str, Any]) -> int | None: ...
