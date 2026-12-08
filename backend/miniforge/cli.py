"""Batch runner CLI: `python run.py --input documents/`.

Processes every letter in an approved input directory unattended (no chat, no prompts). Output shows
generated document IDs and outcome codes only — never letter text, values or filenames (a filename can
contain PHI). Detailed evidence is in the audit log, outbox and results file.

Exit codes: 0 batch completed · 2 configuration/input refused · 3 agent not in catalogue ·
4 batch completed but at least one letter ended in `error` · 5 batch halted because a security control
(local NER, an audit guard) became unavailable; remaining letters were not processed · 1 unexpected failure.
Letters already completed by the same agent and model are skipped (idempotent re-run) unless --reprocess.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from pydantic import ValidationError

from .correlation import new_batch_id
from .errors import (
    AgentNotApprovedError,
    BatchLockedError,
    ConfigError,
    InputNotAllowedError,
    RuntimeConfigError,
    SOPLibraryError,
    UnknownModelPricingError,
    VaultKeyError,
)
from .paths import approved_roots, resolve_input_dir
from .settings import Settings

EXIT_OK, EXIT_UNEXPECTED, EXIT_REFUSED, EXIT_AGENT, EXIT_LETTER_ERRORS, EXIT_HALTED = 0, 1, 2, 3, 4, 5
VAULT_KEY_HELP = ('Set MINIFORGE_VAULT_KEY in .env. Generate one with:\n  backend/.venv/bin/python -c '
                  '"from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"')


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="run.py", description="Mini-Forge: triage payer denial letters unattended.")
    p.add_argument("--input", required=True, help="directory of .txt letters inside an approved root "
                                                  "(documents/ or the runtime uploads/ directory)")
    p.add_argument("--agent", default="denial_triage", help="agent name from config/agents.yaml")
    p.add_argument("--provider", choices=["mock", "anthropic"], help="override MINIFORGE_PROVIDER")
    p.add_argument("--quiet", action="store_true", help="print the summary only")
    p.add_argument("--reprocess", action="store_true",
                   help="process letters again even if this agent and model already completed them")
    return p


def _err(message: str) -> None:
    print(f"error: {message}", file=sys.stderr)


def main(argv: list[str] | None = None, env_file: Path | None = None) -> int:
    args = _parser().parse_args(argv)
    overrides = {"provider": args.provider} if args.provider else {}
    try:
        settings = Settings(_env_file=env_file, **overrides)  # type: ignore[call-arg]
    except ValidationError as exc:
        fields = sorted({".".join(str(p) for p in e["loc"]) or "settings" for e in exc.errors()})
        _err(f"invalid settings: {', '.join(fields)}")
        return EXIT_REFUSED

    if not settings.agents_config_path.is_file():
        _err(f"data pack not found in {settings.data_dir}: unzip it into the repository root or set "
             "MINIFORGE_DATA_DIR")
        return EXIT_REFUSED

    try:
        input_dir = resolve_input_dir(args.input, settings)
    except InputNotAllowedError as exc:
        roots = ", ".join(f"{n}" for n in approved_roots(settings))
        _err(f"--input refused ({exc.reason}); letters must be in an approved root: {roots}")
        return EXIT_REFUSED

    from .agent.orchestrator import Orchestrator  # heavy imports only after cheap checks pass
    from .runtime import build_runtime

    batch_id = new_batch_id()
    try:
        runtime = build_runtime(settings, batch_id=batch_id, agent_name=args.agent)
    except VaultKeyError:
        _err("vault key missing or malformed. " + VAULT_KEY_HELP)
        return EXIT_REFUSED
    except AgentNotApprovedError:
        _err("agent is not in the approved catalogue (config/agents.yaml); refusal recorded in the audit log")
        return EXIT_AGENT
    except (ConfigError, SOPLibraryError, RuntimeConfigError, UnknownModelPricingError) as exc:
        _err(f"configuration refused: {exc}")
        return EXIT_REFUSED

    try:
        if settings.provider == "mock":
            print("MOCK MODE: deterministic offline provider (no LLM calls, no cost).")
        print(f"batch {batch_id} | agent {args.agent} | model {runtime.gateway.model}")
        batch, results_path = Orchestrator(runtime).run_batch(input_dir, reprocess=args.reprocess)
    except BatchLockedError:
        _err("another batch is running on this runtime directory; try again when it finishes")
        return EXIT_REFUSED
    except Exception as exc:  # noqa: BLE001 - never print messages that could carry content
        _err(f"batch failed unexpectedly ({type(exc).__name__}); see the audit log")
        return EXIT_UNEXPECTED
    finally:
        runtime.close()

    if not args.quiet:
        for i, r in enumerate(batch.documents, start=1):
            tools = ",".join(t for t in r.executed_tools if t != "search_sop") or "-"
            review = f"human_review({r.human_review_reason})" if r.human_review else "auto"
            print(f"[{i:>2}/{len(batch.documents)}] {r.document_id} {r.status:<11} {str(r.category):<24} "
                  f"{str(r.action):<22} {review:<34} tools={tools} denials={r.policy_denials} "
                  f"cost=${r.cost_usd:.6f}")
    s = batch.summary()
    print(f"summary: letters={s['documents']} completed={s['completed']} fail_closed={s['fail_closed']} "
          f"errors={s['errors']} human_review={s['human_review']} policy_denials={s['policy_denials']} "
          f"model_calls={s['model_calls']} tokens_in={s['input_tokens']} tokens_out={s['output_tokens']} "
          f"cost=${s['cost_usd']:.6f}")
    if s["skipped_duplicates"] or s["recovered"] or s["not_processed"]:
        print(f"         skipped_duplicates={s['skipped_duplicates']} recovered={s['recovered']} "
              f"not_processed={s['not_processed']}")
    if batch.status == "halted":
        print(f"BATCH HALTED ({batch.halt_reason}): a security control is unavailable; remaining letters were not "
              "processed. Fix the control and re-run: completed letters are skipped, interrupted ones recovered.")
    print(f"results: {results_path}")
    print(f"audit:   {settings.audit_log_path}")
    print(f"outbox:  {settings.outbox_dir}")
    if batch.status == "halted":
        return EXIT_HALTED
    return EXIT_LETTER_ERRORS if s["errors"] else EXIT_OK
