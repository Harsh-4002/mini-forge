"""Regression tests: read-only SOP search may be retried with revised arguments (P1-4).

Original defect: ``ToolCall.idempotency_key`` hashed only category, sop_id and action. For
``search_sop`` all three are None, so every second search in a run had the same key and was denied as
``duplicate_action`` — although the no-match tool result told the model to "try different words". A
first query with no match therefore forced human review. Side-effecting tools keep strict duplicate
prevention; loops are bounded by the agent's existing max_steps / token / cost budgets.
Letters are synthetic with invented identities.
"""

from __future__ import annotations

import json

import pytest

from miniforge.agent import prompts
from miniforge.agent.orchestrator import Orchestrator
from miniforge.correlation import new_batch_id
from miniforge.gateway.providers.mock_provider import ScriptedProvider
from miniforge.policy.engine import READ_ONLY_TOOLS, SEARCH_SOP, SIDE_EFFECT_TOOLS, RunState, ToolCall
from miniforge.runtime import build_runtime
from miniforge.settings import Settings

LETTER = (b"Harbor Point Insurance\n\nPatient: Rosalind Pemberton\nDate of birth: 1961-04-02\n"
          b"Member ID: QX-448812\nClaim number: RP-5531-02\nDate of service: 2025-03-04\nBilled amount: $1,850.00\n"
          b"Claim adjustment reason code: 197\n\nPayment is denied because precertification was absent.\n")


def use(name: str, n: int, **args) -> dict:
    return {"type": "tool_use", "id": f"toolu_r{n:03d}", "name": name, "input": args}


NO_MATCH = use("search_sop", 1, query="lunar eclipse schedule")  # real words, no SOP shares them
REVISED = use("search_sop", 2, query="precertification authorization absent")
ROUTE = use("route_to_work_queue", 3, category="authorization_missing", sop_id="SOP-102",
            action="request_retro_auth", note="Retro auth needed.")


@pytest.fixture
def run(tmp_path, datapack_dir, vault_key, ner):
    created = []

    def _run(script):
        settings = Settings(data_dir=datapack_dir, runtime_dir=tmp_path / "run", vault_key=vault_key, provider="mock")
        provider = ScriptedProvider(script)
        rt = build_runtime(settings, batch_id=new_batch_id(), ner=ner, provider=provider)
        created.append(rt)
        return rt, provider, Orchestrator(rt).process_bytes(LETTER)

    yield _run
    for rt in created:
        rt.close()


def _tool_results(provider) -> list[str]:
    last = provider.requests[-1]["messages"]
    return [json.dumps(b.get("content")) for m in last if m["role"] == "user" and isinstance(m["content"], list)
            for b in m["content"] if b.get("type") == "tool_result"]


# --- unit: keys and classification ------------------------------------------------------------------------


def test_tool_classes_are_disjoint_and_complete() -> None:
    assert READ_ONLY_TOOLS == {SEARCH_SOP}
    assert not READ_ONLY_TOOLS & SIDE_EFFECT_TOOLS
    assert {"route_to_work_queue", "draft_appeal", "flag_for_human_review"} == SIDE_EFFECT_TOOLS


def test_search_key_depends_on_normalised_query() -> None:
    a = ToolCall(SEARCH_SOP, {"query": "Prior  Authorization"})
    assert a.idempotency_key() == ToolCall(SEARCH_SOP, {"query": "prior authorization "}).idempotency_key()
    assert a.idempotency_key() != ToolCall(SEARCH_SOP, {"query": "precertification"}).idempotency_key()


def test_side_effect_key_ignores_free_text() -> None:
    args = {"category": "authorization_missing", "sop_id": "SOP-102", "action": "request_retro_auth"}
    k1 = ToolCall("route_to_work_queue", {**args, "note": "a"}).idempotency_key()
    assert k1 == ToolCall("route_to_work_queue", {**args, "note": "b"}).idempotency_key()


# --- end to end with a scripted model -----------------------------------------------------------------


def test_no_match_then_revised_search_then_action(run) -> None:
    rt, provider, r = run([[NO_MATCH], [REVISED], [ROUTE]])
    assert (r.action, r.human_review, r.policy_denials) == ("request_retro_auth", False, 0)
    assert r.executed_tools == ["search_sop", "search_sop", "route_to_work_queue"]
    assert prompts.NO_SOP_MATCH in json.dumps(provider.requests[1]["messages"])


def test_exact_repeat_search_is_refused_but_run_can_continue(run) -> None:
    repeat = use("search_sop", 2, query=" PRECERTIFICATION authorization absent")
    first = use("search_sop", 1, query="precertification authorization absent")
    rt, _, r = run([[first], [repeat], [ROUTE]])
    assert [d["reason"] for d in r.denied_calls] == ["duplicate_search"]
    assert (r.action, r.human_review) == ("request_retro_auth", False)


def test_duplicate_side_effect_still_refused(run) -> None:
    again = use("route_to_work_queue", 4, category="authorization_missing", sop_id="SOP-102",
                action="request_retro_auth", note="Again.")
    rt, _, r = run([[REVISED], [ROUTE, again]])
    assert r.executed_tools.count("route_to_work_queue") == 1
    assert len(r.outbox_files) == 1


def test_search_after_terminal_action_refused(run) -> None:
    rt, _, r = run([[REVISED], [ROUTE, use("search_sop", 5, query="timely filing")]])
    assert "search_sop" not in r.executed_tools[2:]
    assert r.action == "request_retro_auth"


def test_retries_never_return_unapproved_sops(run) -> None:
    draft_query = use("search_sop", 1, query="write off small balance draft SOP-110 retro write-offs")
    rt, provider, r = run([[draft_query], [REVISED], [ROUTE]])
    results = " ".join(_tool_results(provider))
    assert results
    assert "SOP-110" not in results and "(draft)" not in results  # only approved SOPs are ever returned
    assert r.action == "request_retro_auth"


def test_endless_revised_searches_are_bounded_by_the_step_budget(run) -> None:
    words = ["lunar", "eclipse", "parking", "garage", "weather", "forecast", "violin", "harbor", "orchard", "glacier"]
    script = [[use("search_sop", i, query=f"{words[i % 10]} {words[(i * 3) % 10]} {i}")] for i in range(1, 40)]
    rt, provider, r = run(script)
    assert r.human_review and r.action == "human_review"
    assert r.human_review_reason == "budget_exceeded", r.human_review_reason
    assert r.model_calls <= rt.agent.max_steps
    assert len(provider.requests) <= rt.agent.max_steps


def test_run_state_tracks_multiple_searches() -> None:
    state = RunState()
    state.record_search([])
    state.record_search(["SOP-102"])
    assert state.searched and state.retrieved_sop_ids == {"SOP-102"}
