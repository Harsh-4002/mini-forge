#!/usr/bin/env python3
"""Block 4 verification gate (availability part): check the configured model on YOUR credentials.

Sends no PHI and no data-pack content: only a fixed synthetic prompt.

    backend/.venv/bin/python scripts/verify_model.py            # Models API + token count (no cost)
    backend/.venv/bin/python scripts/verify_model.py --call     # + one tiny tool-use call (< $0.0005)

Credentials: ANTHROPIC_API_KEY in .env / environment, or `ant auth login`.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "backend"))

import anthropic  # noqa: E402

from miniforge.gateway.pricing import PRICING_VERIFIED_ON, pricing_for  # noqa: E402
from miniforge.settings import Settings  # noqa: E402

TOOL = {
    "name": "classify_color",
    "description": "Record the colour named in the user's sentence.",
    "strict": True,
    "input_schema": {"type": "object", "additionalProperties": False,
                     "properties": {"color": {"type": "string", "enum": ["red", "green", "blue"]}},
                     "required": ["color"]},
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--call", action="store_true", help="also make one tiny tool-use request")
    args = parser.parse_args()
    settings = Settings(_env_file=REPO / ".env")
    key = settings.anthropic_api_key.get_secret_value() if settings.anthropic_api_key else None
    client = anthropic.Anthropic(**({"api_key": key} if key else {}), max_retries=0, timeout=30)
    model = settings.model
    pricing = pricing_for(model)
    print(f"model={model} pricing_verified_on={PRICING_VERIFIED_ON} "
          f"input=${pricing.standard.input}/MTok output=${pricing.standard.output}/MTok")
    try:
        info = client.models.retrieve(model)
        print(f"models_api: id={info.id} display_name={getattr(info, 'display_name', '?')} "
              f"max_input_tokens={getattr(info, 'max_input_tokens', '?')} max_tokens={getattr(info, 'max_tokens', '?')}")
        count = client.messages.count_tokens(model=model, tools=[TOOL],
                                             messages=[{"role": "user", "content": "The sky is blue."}])
        print(f"count_tokens: input_tokens={count.input_tokens}")
        if args.call:
            msg = client.messages.create(
                model=model, max_tokens=1024, output_config={"effort": settings.effort},
                tools=[TOOL], tool_choice={"type": "auto"},
                messages=[{"role": "user", "content": "The sky is blue. Use the tool to record the colour."}])
            tools = [b.name for b in msg.content if b.type == "tool_use"]
            print(f"call: stop_reason={msg.stop_reason} tool_calls={tools} usage_in={msg.usage.input_tokens} "
                  f"usage_out={msg.usage.output_tokens}")
    except anthropic.AuthenticationError:
        print("FAILED: authentication (set ANTHROPIC_API_KEY in .env or run `ant auth login`)")
        return 1
    except anthropic.NotFoundError:
        print(f"FAILED: model {model} not available to this account")
        return 1
    except anthropic.APIError as exc:
        print(f"FAILED: {type(exc).__name__}")
        return 1
    print("verification OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
