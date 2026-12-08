"""Deterministic offline "model" for tests, demos without credentials, and CI.

It sees exactly what a real model would see (the tokenized letter and tool results in the request)
and follows the SOP-driven procedure: search the SOP library, then route, draft-then-route, or flag.
It reads the appeal threshold from the SOP text it was given, not from configuration. It has no
special access to anything else, and every call it proposes still goes through the policy engine.

`ScriptedProvider` replays fixed responses for adversarial tests (forbidden tools, malicious args).
"""

from __future__ import annotations

import json
import re
from decimal import Decimal, InvalidOperation
from typing import Any

from ..pricing import Usage
from ...phi.types import TOKEN_PATTERN
from .base import ProviderResponse

MOCK_MODEL = "mock-triage-v1"
_HEADER = re.compile(r"^(?P<sop>SOP-\d+) \(approved\) \| kind: (?P<kind>\w+) \| category: (?P<cat>\w+) \| action: (?P<act>\w+)$")
_LETTER = re.compile(r"<letter>\n?(?P<body>.*?)\n?</letter>", re.S)
_AMOUNT = re.compile(r"(?im)^\s*billed\s+amount\s*:\s*\$?\s*(?P<v>[\d,]+(?:\.\d{1,2})?)\s*$")
_THRESHOLD = re.compile(r"(?i)above\s+\$(?P<v>[\d,]+)")
_LABEL_LINE = re.compile(r"(?m)^[ \t]*[A-Za-z][A-Za-z '#./()-]{0,40}:[^\n]*$")
_TOKEN = re.compile(TOKEN_PATTERN)


def _estimate_tokens(obj: Any) -> int:
    return max(1, len(json.dumps(obj, sort_keys=True, default=str)) // 4)


class MockProvider:
    def __init__(self) -> None:
        self.model = MOCK_MODEL
        self._counter = 0

    def __repr__(self) -> str:
        return "MockProvider()"

    def count_tokens(self, request: dict[str, Any]) -> int | None:
        return _estimate_tokens({k: request.get(k) for k in ("system", "tools", "messages")})

    def _tool_use(self, name: str, args: dict[str, Any]) -> list[dict[str, Any]]:
        self._counter += 1
        return [{"type": "tool_use", "id": f"toolu_mock_{self._counter:04d}", "name": name, "input": args}]

    def create(self, request: dict[str, Any]) -> ProviderResponse:
        content = self._decide(request["messages"])
        stop = "tool_use" if any(b["type"] == "tool_use" for b in content) else "end_turn"
        usage = Usage(input_tokens=self.count_tokens(request) or 0, output_tokens=_estimate_tokens(content))
        return ProviderResponse(model=self.model, content=content, stop_reason=stop, usage=usage)

    # -- the procedure ---------------------------------------------------------------------
    def _decide(self, messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        letter = self._letter(messages)
        calls = [b for m in messages if m["role"] == "assistant" and isinstance(m["content"], list)
                 for b in m["content"] if b.get("type") == "tool_use"]
        results = [b for m in messages if m["role"] == "user" and isinstance(m["content"], list)
                   for b in m["content"] if b.get("type") == "tool_result"]
        names = [c["name"] for c in calls]

        if any(n in ("route_to_work_queue", "flag_for_human_review") for n in names) and results:
            if not results[-1].get("is_error"):
                return [{"type": "text", "text": "Triage complete."}]

        if "search_sop" not in names:
            return self._tool_use("search_sop", {"query": self._reason(letter)})

        sop = self._top_sop(results)
        if results and results[-1].get("is_error"):
            # A tool call was denied by policy: escalate instead of guessing.
            return self._tool_use("flag_for_human_review", {
                "reason": "A proposed action was denied by policy; human review required.",
                "category": sop["cat"] if sop and sop["cat"] != "none" else "unreadable",
                "sop_id": sop["sop"] if sop else "SOP-199"})
        if sop is None or sop["kind"] != "denial":
            return self._tool_use("flag_for_human_review", {
                "reason": "The denial reason could not be matched to an approved denial SOP.",
                "category": "unreadable", "sop_id": sop["sop"] if sop else "SOP-199"})

        category, action = sop["cat"], sop["act"]
        if action == "appeal_with_records":
            amount, threshold = self._amount(letter), self._threshold(results)
            if amount is None or threshold is None or amount > threshold:
                return self._tool_use("flag_for_human_review", {
                    "reason": "Billed amount exceeds the automatic appeal threshold in the SOP.",
                    "category": category, "sop_id": sop["sop"]})
            if "draft_appeal" not in names:
                return self._tool_use("draft_appeal", {
                    "category": category, "sop_id": sop["sop"],
                    "records_to_attach": ["clinical notes", "orders", "test results"],
                    "argument": "The services were medically necessary; we request reconsideration with the attached records."})
        return self._tool_use("route_to_work_queue", {
            "category": category, "sop_id": sop["sop"], "action": action,
            "note": f"Routed per {sop['sop']}."})

    @staticmethod
    def _letter(messages: list[dict[str, Any]]) -> str:
        first = messages[0]["content"] if messages else ""
        text = first if isinstance(first, str) else " ".join(b.get("text", "") for b in first if isinstance(b, dict))
        match = _LETTER.search(text)
        return match.group("body") if match else text

    @staticmethod
    def _reason(letter: str) -> str:
        narrative = _TOKEN.sub(" ", _LABEL_LINE.sub(" ", letter))
        return " ".join(narrative.split())[:300] or "denial reason"

    @staticmethod
    def _top_sop(results: list[dict[str, Any]]) -> dict[str, str] | None:
        for result in results:
            blocks = result.get("content")
            if isinstance(blocks, list):
                for block in blocks:
                    match = _HEADER.match(block.get("text", "")) if isinstance(block, dict) else None
                    if match:
                        return {"sop": match["sop"], "kind": match["kind"], "cat": match["cat"], "act": match["act"]}
        return None

    @staticmethod
    def _amount(letter: str) -> Decimal | None:
        match = _AMOUNT.search(letter)
        try:
            return Decimal(match["v"].replace(",", "")) if match else None
        except InvalidOperation:
            return None

    @staticmethod
    def _threshold(results: list[dict[str, Any]]) -> Decimal | None:
        for result in results:
            for block in result.get("content") or []:
                if isinstance(block, dict) and (m := _THRESHOLD.search(block.get("text", ""))):
                    return Decimal(m["v"].replace(",", ""))
        return None


class ScriptedProvider:
    """Replays a fixed list of content-block lists (tests only)."""

    def __init__(self, script: list[list[dict[str, Any]]], model: str = MOCK_MODEL,
                 usage: Usage | None = None):
        self.model = model
        self._script = list(script)
        self._usage = usage
        self.requests: list[dict[str, Any]] = []

    def count_tokens(self, request: dict[str, Any]) -> int | None:
        return _estimate_tokens({k: request.get(k) for k in ("system", "tools", "messages")})

    def create(self, request: dict[str, Any]) -> ProviderResponse:
        self.requests.append(request)
        content = self._script.pop(0) if self._script else [{"type": "text", "text": "done"}]
        stop = "tool_use" if any(b.get("type") == "tool_use" for b in content) else "end_turn"
        usage = self._usage or Usage(input_tokens=self.count_tokens(request) or 0, output_tokens=_estimate_tokens(content))
        return ProviderResponse(model=self.model, content=content, stop_reason=stop, usage=usage)
