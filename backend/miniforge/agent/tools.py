"""Tool definitions exposed to the model, and argument validation in Python.

- Only the agent's catalogue `allowed_tools` are ever exposed (`submit_to_payer`, `write_off` never).
- Schemas are strict (`additionalProperties: false`, all fields required). Enum values come from the
  approved SOP library, so the model can only name categories/actions that exist.
- Strict schemas are a model-side aid, not a control: every call is re-validated here (keys, types,
  enums, lengths) before the policy engine sees it. PHI fields are never tool arguments; the
  orchestrator attaches released values itself.
"""

from __future__ import annotations

from typing import Any

from ..policy.engine import DRAFT_APPEAL, FLAG, HUMAN_REVIEW_ACTION, ROUTE, SEARCH_SOP
from ..sop.library import SOPLibrary

MAX_LEN = {"query": 300, "note": 500, "argument": 1500, "reason": 500, "category": 64, "sop_id": 16,
           "action": 64, "records_item": 120}
MAX_RECORDS = 10
FLAG_ONLY_CATEGORIES = ("unreadable", "undetermined")

_DESCRIPTIONS = {
    SEARCH_SOP: "Search the approved SOP library. Returns the best matching approved SOPs; each result starts "
                "with a header giving its sop_id, kind, category and action.",
    ROUTE: "Final action. Route the letter to the work queue for the applicable SOP's action. Cite the SOP's "
           "sop_id, category and action exactly.",
    DRAFT_APPEAL: "Draft an appeal letter for a medical necessity denial under the applicable SOP. Must be followed "
                  "by route_to_work_queue with action appeal_with_records.",
    FLAG: "Final action. Send the letter to the human review queue, citing the SOP that requires it.",
}


def tool_definitions(allowed_tools: tuple[str, ...], library: SOPLibrary, work_queues: dict[str, str]) -> list[dict]:
    categories = sorted(library.by_category)
    actions = sorted({s.action for s in library.approved if s.action and s.action in work_queues
                      and s.action != HUMAN_REVIEW_ACTION})
    string = {"type": "string"}
    schemas: dict[str, dict[str, Any]] = {
        SEARCH_SOP: {"query": string},
        ROUTE: {"category": {"type": "string", "enum": categories}, "sop_id": string,
                "action": {"type": "string", "enum": actions}, "note": string},
        DRAFT_APPEAL: {"category": {"type": "string", "enum": categories}, "sop_id": string,
                       "records_to_attach": {"type": "array", "items": string}, "argument": string},
        FLAG: {"reason": string, "category": {"type": "string", "enum": categories + list(FLAG_ONLY_CATEGORIES)},
               "sop_id": string},
    }
    tools = []
    for name in allowed_tools:
        if name not in schemas:
            continue  # a catalogue tool we have no implementation for is simply not exposed
        props = schemas[name]
        tools.append({
            "name": name,
            "description": _DESCRIPTIONS[name],
            "strict": True,
            "input_schema": {"type": "object", "properties": props, "required": list(props),
                             "additionalProperties": False},
        })
    return tools


def trusted_tool_texts(tools: list[dict]) -> list[str]:
    """Strings inside tool definitions (descriptions and enum values) for the outbound guard."""
    texts = []
    for tool in tools:
        texts.append(tool["description"])
        for prop in tool["input_schema"]["properties"].values():
            texts += prop.get("enum", [])
    return texts


def validate_arguments(tool: str, args: Any, tools: list[dict]) -> str | None:
    """Return a problem code, or None if the arguments are acceptable."""
    schema = next((t["input_schema"] for t in tools if t["name"] == tool), None)
    if schema is None:
        return None  # not an exposed tool: the policy engine denies it (catalogue / default deny)
    if not isinstance(args, dict):
        return "not_an_object"
    props = schema["properties"]
    if set(args) - set(props):
        return "unexpected_field"
    if set(props) - set(args):
        return "missing_field"
    for key, spec in props.items():
        value = args[key]
        if spec["type"] == "string":
            if not isinstance(value, str):
                return f"wrong_type:{key}"
            if len(value) > MAX_LEN.get(key, 500):
                return f"too_long:{key}"
            if "enum" in spec and value not in spec["enum"]:
                return f"not_allowed:{key}"
            if "\x00" in value:
                return f"control_characters:{key}"
        elif spec["type"] == "array":
            if not isinstance(value, list) or len(value) > MAX_RECORDS:
                return f"wrong_type:{key}"
            if any(not isinstance(v, str) or len(v) > MAX_LEN["records_item"] for v in value):
                return f"wrong_type:{key}"
    return None
