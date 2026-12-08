"""Regression tests: a refused PHI release is recorded explicitly in the audit trail (P2-1).

Original defect: when the policy engine allowed an action but the scoped de-tokenization was refused
(for example two *different* claim numbers in one letter, so the orchestrator will not guess which one to
release), the orchestrator denied the action to the model but wrote no audit event: the trail showed only
``policy_decision effect=allow``. The refusal is now audited as a ``policy_decision`` deny with rule
``detokenize`` and a fixed reason code, naming the field but never its value. On the forced human-review
path the refusal is recorded on the ``detokenized`` event. Letters are synthetic with invented identities.
"""

from __future__ import annotations

import json

import pytest

from miniforge.agent.orchestrator import Orchestrator
from miniforge.audit import verify_chain
from miniforge.correlation import new_batch_id
from miniforge.errors import DetokenizationError
from miniforge.gateway.providers.mock_provider import ScriptedProvider
from miniforge.runtime import build_runtime
from miniforge.settings import Settings

CLAIM_A, CLAIM_B = "RP-5531-02", "RP-5531-07"
LETTER = (b"Harbor Point Insurance\n\nPatient: Rosalind Pemberton\nDate of birth: 1961-04-02\n"
          b"Member ID: QX-448812\nClaim number: RP-5531-02\nDate of service: 2025-03-04\nBilled amount: $1,850.00\n"
          b"Claim adjustment reason code: 197\n\nPayment is denied because precertification was absent.\n"
          b"\nRelated claim\nClaim number: RP-5531-07\n")


def use(name: str, n: int, **args) -> dict:
    return {"type": "tool_use", "id": f"toolu_x{n:03d}", "name": name, "input": args}


SEARCH = use("search_sop", 1, query="precertification authorization absent")
ROUTE = use("route_to_work_queue", 2, category="authorization_missing", sop_id="SOP-102",
            action="request_retro_auth", note="Retro auth needed.")
FLAG = use("flag_for_human_review", 3, reason="Two claim numbers on one notice.")


@pytest.fixture
def run(tmp_path, datapack_dir, vault_key, ner):
    created = []

    def _run(script):
        settings = Settings(data_dir=datapack_dir, runtime_dir=tmp_path / "run", vault_key=vault_key, provider="mock")
        rt = build_runtime(settings, batch_id=new_batch_id(), ner=ner, provider=ScriptedProvider(script))
        created.append(rt)
        return rt, Orchestrator(rt).process_bytes(LETTER)

    yield _run
    for rt in created:
        rt.close()


def _audit(rt) -> list[dict]:
    return [json.loads(line) for line in rt.settings.audit_log_path.read_text().splitlines()]


def _outbox_text(rt) -> str:
    root = rt.settings.outbox_dir
    return "".join(p.read_text() for p in sorted(root.rglob("*")) if p.is_file()) if root.exists() else ""


def test_error_carries_fixed_code_and_field_names_only() -> None:
    exc = DetokenizationError("ambiguous field: claim_number", code="ambiguous_field", fields=("claim_number",))
    assert (exc.code, exc.fields) == ("ambiguous_field", ("claim_number",))
    assert DetokenizationError("x").code == "release_refused"


def test_letter_really_has_two_distinct_claim_numbers(run) -> None:
    rt, r = run([[SEARCH], [ROUTE], [FLAG]])
    claims = {v for _, ty, v in rt.vault.entries(r.correlation_id) if ty.name == "CLAIM_NUMBER"}
    assert claims == {CLAIM_A, CLAIM_B}  # precondition for the refusal below


def test_refused_release_is_audited_as_deny(run) -> None:
    rt, r = run([[SEARCH], [ROUTE], [FLAG]])
    events = _audit(rt)
    refusals = [e for e in events if e["event"] == "policy_decision" and e["data"].get("rule") == "detokenize"]
    route = [e for e in refusals if e["data"]["tool"] == "route_to_work_queue"]
    assert len(route) == 1
    d = route[0]["data"]
    assert (d["effect"], d["reason"], d["refused_fields"], d["detokenize"]) == (
        "deny", "release_refused:ambiguous_field", ["claim_number"], [])
    assert route[0]["correlation_id"] == r.correlation_id
    assert verify_chain(rt.settings.audit_log_path).ok

    # The refused action had no side effect: no outbox intent/write for it, and it is a counted denial.
    assert not [e for e in events if e["event"] in ("outbox_intent", "outbox_written")
                and e["data"].get("tool") == "route_to_work_queue"]
    assert "route_to_work_queue" not in r.executed_tools
    assert {"tool": "route_to_work_queue", "reason": "release_refused:ambiguous_field"} in r.denied_calls

    # Audited deny decisions now agree with the result's denial count (the evaluator compares the two).
    audited = [e for e in events if e["event"] == "policy_decision" and e["data"].get("effect") == "deny"]
    assert len(audited) == r.policy_denials


def test_refusal_ends_in_human_review_without_releasing_either_claim(run) -> None:
    rt, r = run([[SEARCH], [ROUTE], [FLAG]])
    assert r.human_review is True
    text = _outbox_text(rt) + rt.settings.audit_log_path.read_text() + json.dumps(r.to_dict())
    assert CLAIM_A not in text and CLAIM_B not in text
    # The model never sees a value either.
    assert CLAIM_A not in rt.settings.model_requests_log_path.read_text()


def test_forced_flag_records_the_refusal_on_detokenized_event(run) -> None:
    rt, r = run([[SEARCH], [ROUTE], [FLAG]])
    detok = [e["data"] for e in _audit(rt) if e["event"] == "detokenized" and e["data"].get("release_refused")]
    assert detok, "the human-review flag that went ahead without a release must say why"
    assert all(d["release_refused"] == "ambiguous_field" and d["fields"] == [] for d in detok)
    assert all(d["refused_fields"] == ["claim_number"] for d in detok)
