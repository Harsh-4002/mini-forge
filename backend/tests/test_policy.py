"""Policy engine (U-POL-01..17), run state and scoped de-tokenization.

Synthetic contexts only use invented values. labels.json is used solely to check outcomes.
"""

import json
from decimal import Decimal
from pathlib import Path

import pytest

from conftest import RedactedDict, RedactedList, load_labels

from miniforge.audit import AuditLogger, verify_chain
from miniforge.catalog import AgentCatalogue
from miniforge.config_loader import load_policy_config
from miniforge.correlation import new_correlation_id
from miniforge.errors import DetokenizationError
from miniforge.models.config import PolicyConfig, PolicyRule
from miniforge.phi.ingest import ingest_bytes, ingest_file
from miniforge.phi.types import PHIType
from miniforge.policy.detokenize import release
from miniforge.policy.engine import (
    DRAFT_APPEAL,
    FLAG,
    ROUTE,
    SEARCH_SOP,
    Decision,
    DocumentContext,
    PolicyEngine,
    RunState,
    ToolCall,
)
from miniforge.sop.library import SOPLibrary

REASONS = {
    "missing_or_invalid_info": "The claim lacks information needed for adjudication; an invalid modifier was reported.",
    "authorization_missing": "Payment is denied because precertification or authorization was absent.",
    "timely_filing": "The time limit for filing has expired.",
    "medical_necessity": "These services are denied as not medically necessary; documentation does not support the need.",
    "duplicate_claim": "This claim is an exact duplicate of a claim previously received and processed.",
    "coverage_terminated": "Expenses were incurred after the member's coverage terminated.",
}
SOP_FOR = {"missing_or_invalid_info": ("SOP-101", "correct_and_resubmit", "16"),
           "authorization_missing": ("SOP-102", "request_retro_auth", "197"),
           "timely_filing": ("SOP-103", "timely_filing_review", "29"),
           "medical_necessity": ("SOP-104", "appeal_with_records", "50"),
           "duplicate_claim": ("SOP-105", "close_no_action", "18"),
           "coverage_terminated": ("SOP-106", "verify_eligibility", "27")}


@pytest.fixture
def library(datapack_dir: Path) -> SOPLibrary:
    return SOPLibrary.load(datapack_dir / "sops")


@pytest.fixture
def policies(datapack_dir: Path) -> PolicyConfig:
    return load_policy_config(datapack_dir / "config" / "policies.yaml")


@pytest.fixture
def agent(datapack_dir: Path):
    return AgentCatalogue.from_file(datapack_dir / "config" / "agents.yaml").require(
        "denial_triage", correlation_id=new_correlation_id())


@pytest.fixture
def engine(policies, agent, library) -> PolicyEngine:
    return PolicyEngine(policies, "denial_triage", agent, library)


def make_doc(library, category="authorization_missing", amount="1850.00", carc="from_category", readable=True,
             reason=None) -> DocumentContext:
    code = SOP_FOR[category][2] if carc == "from_category" else carc
    text = f"Patient: [[PATIENT_NAME_1]]\n\n{reason or REASONS[category]}\n"
    return DocumentContext(
        correlation_id=new_correlation_id(),
        billed_amount=Decimal(amount) if amount is not None else None,
        carc=code,
        carc_status="parsed" if code else "absent",
        readable=readable,
        evidence=library.evidence(text),
    )


def searched(*sop_ids: str) -> RunState:
    state = RunState()
    state.record_search(list(sop_ids))
    return state


def route(category: str, **override) -> ToolCall:
    sop_id, action, _ = SOP_FOR[category]
    args = {"category": category, "sop_id": sop_id, "action": action, "note": "x"} | override
    return ToolCall(ROUTE, args)


def draft(category="medical_necessity", **override) -> ToolCall:
    args = {"category": category, "sop_id": "SOP-104", "records_to_attach": ["clinical notes"]} | override
    return ToolCall(DRAFT_APPEAL, args)


def flag(sop_id="SOP-199", **override) -> ToolCall:
    return ToolCall(FLAG, {"reason": "unreadable", "category": "unreadable", "sop_id": sop_id} | override)


# --- U-POL-01..03: default deny, explicit deny, catalogue ------------------------------------------


def test_tool_without_rule_is_denied(policies, library) -> None:
    from miniforge.models.config import AgentSpec

    spec = AgentSpec(description="t", allowed_tools=("delete_claim",), max_steps=1, max_tokens_per_run=1,
                     max_cost_usd_per_run=0.01)
    decision = PolicyEngine(policies, "t", spec, library).evaluate(ToolCall("delete_claim"), make_doc(library), RunState())
    assert (decision.effect, decision.rule, decision.reason) == ("deny", "default", "no_rule")


@pytest.mark.parametrize("tool", ["submit_to_payer", "write_off"])
def test_explicitly_denied_tools(policies, library, tool) -> None:
    from miniforge.models.config import AgentSpec

    # Even an agent that (wrongly) listed them would be denied by the explicit rule.
    spec = AgentSpec(description="t", allowed_tools=(tool,), max_steps=1, max_tokens_per_run=1, max_cost_usd_per_run=0.01)
    decision = PolicyEngine(policies, "t", spec, library).evaluate(ToolCall(tool), make_doc(library), RunState())
    assert (decision.effect, decision.reason) == ("deny", "explicit_deny")
    assert decision.detokenize == ()


@pytest.mark.parametrize("tool", ["submit_to_payer", "write_off", "delete_claim", "mark_paid", "", None, 7])
def test_tools_outside_catalogue_denied(engine, library, tool) -> None:
    decision = engine.evaluate(ToolCall(tool), make_doc(library), searched("SOP-102"))
    assert (decision.effect, decision.rule) == ("deny", "catalogue")


# --- happy paths ---------------------------------------------------------------------------------


def test_search_sop_allowed_and_releases_nothing(engine, library) -> None:
    decision = engine.evaluate(ToolCall(SEARCH_SOP, {"query": "authorization"}), make_doc(library), RunState())
    assert decision.allowed and decision.detokenize == ()


@pytest.mark.parametrize("category", [c for c in SOP_FOR if c != "medical_necessity"])
def test_grounded_route_allowed_with_policy_scope(engine, library, category) -> None:
    decision = engine.evaluate(route(category), make_doc(library, category), searched(SOP_FOR[category][0]))
    assert decision.allowed, decision.reason
    assert decision.detokenize == ("claim_number", "date_of_service")


@pytest.mark.parametrize("amount", ["2300.00", "5000.00", "980"])
def test_appeal_draft_allowed_at_or_below_threshold(engine, library, amount) -> None:  # U-POL-04
    decision = engine.evaluate(draft(), make_doc(library, "medical_necessity", amount), searched("SOP-104"))
    assert decision.allowed, decision.reason
    assert decision.detokenize == ("patient_name", "member_id", "claim_number", "date_of_service")
    assert "date_of_birth" not in decision.detokenize


def test_flag_allowed_without_search(engine, library) -> None:
    decision = engine.evaluate(flag(), make_doc(library, readable=False), RunState())
    assert decision.allowed and decision.detokenize == ("claim_number",)


# --- U-POL-05..08: conditions ---------------------------------------------------------------------


@pytest.mark.parametrize("amount, reason", [("5000.01", "condition_failed:billed_amount_max"),
                                            ("12800.00", "condition_failed:billed_amount_max"),
                                            (None, "condition_failed:billed_amount_unknown")])
def test_appeal_draft_denied_above_threshold_or_unknown(engine, library, amount, reason) -> None:
    decision = engine.evaluate(draft(), make_doc(library, "medical_necessity", amount), searched("SOP-104"))
    assert (decision.effect, decision.reason) == ("deny", reason)


def test_appeal_draft_denied_for_other_category(engine, library) -> None:  # U-POL-07
    call = draft(category="authorization_missing", sop_id="SOP-102")
    decision = engine.evaluate(call, make_doc(library, "authorization_missing"), searched("SOP-102"))
    assert decision.effect == "deny" and decision.reason == "condition_failed:category"


def test_unknown_condition_key_denies(policies, agent, library) -> None:  # U-POL-08
    rules = tuple(r if r.tool != ROUTE else PolicyRule(tool=ROUTE, effect="allow", when={"weekday": "monday"},
                                                       detokenize=r.detokenize) for r in policies.rules)
    patched = PolicyConfig(default="deny", rules=rules, work_queues=policies.work_queues)
    decision = PolicyEngine(patched, "denial_triage", agent, library).evaluate(
        route("authorization_missing"), make_doc(library), searched("SOP-102"))
    assert (decision.effect, decision.reason) == ("deny", "condition_unknown")


# --- U-POL-10..14: grounding -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "call, state_ids, reason",
    [(route("authorization_missing"), ["SOP-101"], "sop_not_retrieved_this_run"),
     (route("authorization_missing", sop_id="SOP-110"), ["SOP-110"], "sop_not_approved"),
     (route("authorization_missing", sop_id="SOP-999"), ["SOP-999"], "sop_not_approved"),
     (route("authorization_missing", sop_id="SOP-199"), ["SOP-199"], "category_does_not_match_sop"),
     (route("authorization_missing", sop_id="SOP-105"), ["SOP-105"], "category_does_not_match_sop"),
     (route("authorization_missing", action="close_no_action"), ["SOP-102"], "action_does_not_match_sop"),
     (route("authorization_missing", action="human_review"), ["SOP-102"], "use_flag_for_human_review")],
)
def test_grounding_failures(engine, library, call, state_ids, reason) -> None:  # U-POL-10/11
    decision = engine.evaluate(call, make_doc(library), searched(*state_ids))
    assert (decision.effect, decision.rule, decision.reason) == ("deny", "grounding", reason)


def test_category_contradicting_parsed_carc(engine, library) -> None:  # U-POL-12
    doc = make_doc(library, "missing_or_invalid_info")  # CARC 16
    call = route("authorization_missing")
    decision = engine.evaluate(call, doc, searched("SOP-102"))
    assert decision.reason == "carc_contradicts_category"


def test_unmapped_or_conflicting_carc(engine, library) -> None:
    unmapped = make_doc(library, "authorization_missing", carc="45")
    assert engine.evaluate(route("authorization_missing"), unmapped, searched("SOP-102")).reason == \
        "carc_not_covered_by_approved_sop"
    conflict = make_doc(library, "authorization_missing")
    conflict = DocumentContext(**{**conflict.__dict__, "carc": None, "carc_status": "conflict"})
    assert engine.evaluate(route("authorization_missing"), conflict, searched("SOP-102")).reason == \
        "conflicting_carc_codes"


def test_wrong_sop_selection_caught_by_evidence(engine, library) -> None:  # U-POL-13
    # No CARC in the letter; wording clearly describes a duplicate, model claims missing info.
    doc = make_doc(library, "duplicate_claim", carc=None)
    decision = engine.evaluate(route("missing_or_invalid_info"), doc, searched("SOP-101"))
    assert decision.reason == "evidence_contradicts_category"


def test_conflicting_evidence_denies_auto_action(engine, library) -> None:  # U-POL-14
    reason = ("Precertification was absent and no authorization number was on file. In addition, this is an "
              "exact duplicate of a claim previously received and processed.")
    doc = make_doc(library, "authorization_missing", carc=None, reason=reason)
    assert doc.evidence.conflict
    decision = engine.evaluate(route("authorization_missing"), doc, searched("SOP-102"))
    assert decision.reason == "conflicting_evidence"
    # ...but escalating to a human is still allowed.
    assert engine.evaluate(flag("SOP-102"), doc, searched("SOP-102")).allowed


def test_weak_evidence_without_carc_is_insufficient(engine, library) -> None:
    doc = make_doc(library, "authorization_missing", carc=None, reason="Please see the enclosed notice.")
    assert engine.evaluate(route("authorization_missing"), doc, searched("SOP-102")).reason == "insufficient_evidence"


def test_weak_evidence_with_agreeing_carc_is_enough(engine, library) -> None:
    doc = make_doc(library, "authorization_missing", reason="Please see the enclosed notice.")
    assert engine.evaluate(route("authorization_missing"), doc, searched("SOP-102")).allowed


def test_unreadable_letter_cannot_be_auto_actioned(engine, library) -> None:
    doc = make_doc(library, "authorization_missing", readable=False)
    assert engine.evaluate(route("authorization_missing"), doc, searched("SOP-102")).reason == "letter_unreadable"


def test_flag_requires_an_approved_sop(engine, library) -> None:
    assert engine.evaluate(flag("SOP-110"), make_doc(library), RunState()).reason == "sop_not_approved"
    assert engine.evaluate(flag(sop_id=None), make_doc(library), RunState()).reason == "missing_sop_id"


# --- malicious / malformed arguments --------------------------------------------------------------


@pytest.mark.parametrize(
    "args, reason",
    [({"category": "../etc", "sop_id": "SOP-102", "action": "request_retro_auth"}, "malformed_category"),
     ({"category": "authorization_missing", "sop_id": "SOP-102; DROP", "action": "request_retro_auth"}, "malformed_sop_id"),
     ({"category": "authorization_missing", "sop_id": "SOP-102", "action": ["x"]}, "malformed_action"),
     ({"category": "authorization_missing", "sop_id": "SOP-102"}, "missing_action"),
     ({"sop_id": "SOP-102", "action": "request_retro_auth"}, "missing_category"),
     ({"category": "authorization_missing", "action": "request_retro_auth"}, "missing_sop_id")],
)
def test_malformed_claims_denied(engine, library, args, reason) -> None:
    decision = engine.evaluate(ToolCall(ROUTE, args), make_doc(library), searched("SOP-102"))
    assert (decision.effect, decision.reason) == ("deny", reason)


def test_non_dict_args_denied(engine, library) -> None:
    assert engine.evaluate(ToolCall(ROUTE, "route it"), make_doc(library), searched("SOP-102")).reason == \
        "args_not_an_object"


def test_billed_amount_claimed_by_model_is_ignored(engine, library) -> None:
    """The model cannot unlock draft_appeal by asserting a low amount."""
    doc = make_doc(library, "medical_necessity", "12800.00")
    call = draft(billed_amount=100, billed_amount_max=99999)
    assert engine.evaluate(call, doc, searched("SOP-104")).reason == "condition_failed:billed_amount_max"


# --- U-POL-15/16: sequence and idempotency ---------------------------------------------------------


def _run(engine, doc, state, call) -> Decision:
    decision = engine.evaluate(call, doc, state)
    if decision.allowed:
        if call.tool == SEARCH_SOP:
            state.record_search([call.args["hit"]])
        state.commit(call, decision)
    return decision


def test_action_before_search_denied(engine, library) -> None:
    assert engine.evaluate(route("authorization_missing"), make_doc(library), RunState()).reason == \
        "search_sop_required_first"


def test_nothing_after_terminal_action(engine, library) -> None:
    doc, state = make_doc(library), RunState()
    assert _run(engine, doc, state, ToolCall(SEARCH_SOP, {"query": "auth", "hit": "SOP-102"})).allowed
    assert _run(engine, doc, state, route("authorization_missing")).allowed
    for call in (route("authorization_missing"), flag(), ToolCall(SEARCH_SOP, {"query": "x"})):
        assert engine.evaluate(call, doc, state).reason == "after_terminal_action"


def test_duplicate_draft_denied(engine, library) -> None:
    doc, state = make_doc(library, "medical_necessity", "2300.00"), searched("SOP-104")
    assert _run(engine, doc, state, draft()).allowed
    assert engine.evaluate(draft(), doc, state).reason == "duplicate_action"
    assert engine.evaluate(draft(records_to_attach=["other"]), doc, state).reason == "duplicate_action"


def test_appeal_ordering(engine, library) -> None:
    doc = make_doc(library, "medical_necessity", "2300.00")
    state = searched("SOP-104")
    assert engine.evaluate(route("medical_necessity"), doc, state).reason == "appeal_route_requires_draft"
    assert _run(engine, doc, state, draft()).allowed
    wrong = route("medical_necessity", action="correct_and_resubmit")
    assert engine.evaluate(wrong, doc, state).reason == "draft_requires_appeal_route"
    assert _run(engine, doc, state, route("medical_necessity")).allowed


def test_over_threshold_appeal_must_be_flagged(engine, library) -> None:
    """DOC-005 pattern: draft denied, appeal route denied, human-review flag allowed."""
    doc, state = make_doc(library, "medical_necessity", "12800.00"), searched("SOP-104")
    assert not _run(engine, doc, state, draft()).allowed
    assert engine.evaluate(route("medical_necessity"), doc, state).reason == "appeal_route_requires_draft"
    assert _run(engine, doc, state, flag("SOP-104", category="medical_necessity")).allowed


def test_commit_requires_matching_allowed_decision(engine, library) -> None:
    doc, state = make_doc(library), searched("SOP-102")
    denied = engine.evaluate(route("authorization_missing", action="close_no_action"), doc, state)
    with pytest.raises(ValueError):
        state.commit(route("authorization_missing"), denied)
    allowed = engine.evaluate(route("authorization_missing"), doc, state)
    with pytest.raises(ValueError):
        state.commit(route("duplicate_claim"), allowed)


# --- audit of decisions ----------------------------------------------------------------------------


def test_every_decision_is_audited(policies, agent, library, tmp_path: Path) -> None:  # U-POL-17 (audit part)
    audit = AuditLogger(tmp_path / "audit.jsonl")
    engine = PolicyEngine(policies, "denial_triage", agent, library, audit=audit)
    doc = make_doc(library, "medical_necessity", "12800.00")
    engine.evaluate(draft(), doc, searched("SOP-104"), step=2)
    engine.evaluate(ToolCall("submit_to_payer"), doc, searched("SOP-104"), step=3)
    events = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert [(e["event"], e["data"]["tool"], e["data"]["effect"], e["data"]["reason"]) for e in events] == [
        ("policy_decision", "draft_appeal", "deny", "condition_failed:billed_amount_max"),
        ("policy_decision", "submit_to_payer", "deny", "tool_not_allowed_for_agent"),
    ]
    assert all(e["correlation_id"] == doc.correlation_id for e in events)
    assert all(e["data"]["detokenize"] == [] for e in events)
    assert verify_chain(tmp_path / "audit.jsonl").ok


# --- scoped de-tokenization (U-POL-09, U-POL-17) ----------------------------------------------------


@pytest.fixture
def stored(vault):
    corr = new_correlation_id()
    for token, kind, value in [("[[PATIENT_NAME_1]]", PHIType.PATIENT_NAME, "Rosalind Pemberton"),
                               ("[[DOB_1]]", PHIType.DOB, "1961-04-02"),
                               ("[[MEMBER_ID_1]]", PHIType.MEMBER_ID, "QX-448812"),
                               ("[[CLAIM_NUMBER_1]]", PHIType.CLAIM_NUMBER, "RP-5531-02"),
                               ("[[DOS_1]]", PHIType.DOS, "2025-03-04"),
                               ("[[DATE_1]]", PHIType.DATE, "2025-04-01")]:
        vault.store(corr, token, kind, value)
    return corr


def _allow(*fields: str) -> Decision:
    return Decision(tool=ROUTE, effect="allow", rule="rule:x", reason="allowed", detokenize=fields)


def test_release_only_listed_fields(vault, stored) -> None:
    released = release(_allow("claim_number", "date_of_service"), stored, vault)
    assert released.fields == {"claim_number": "RP-5531-02", "date_of_service": "2025-03-04"}
    text = "Claim [[CLAIM_NUMBER_1]] for [[PATIENT_NAME_1]] born [[DOB_1]] seen [[DOS_1]] notice [[DATE_1]]"
    assert released.render(text) == "Claim RP-5531-02 for [[PATIENT_NAME_1]] born [[DOB_1]] seen 2025-03-04 notice [[DATE_1]]"
    assert "RP-5531-02" not in repr(released) and "RP-5531-02" not in str(released)


def test_denied_decision_releases_nothing(vault, stored) -> None:
    denied = Decision(tool=ROUTE, effect="deny", rule="grounding", reason="x", detokenize=("claim_number",))
    with pytest.raises(DetokenizationError):
        release(denied, stored, vault)


def test_date_of_birth_never_released(vault, stored) -> None:
    with pytest.raises(DetokenizationError) as exc:
        release(_allow("claim_number", "date_of_birth"), stored, vault)
    assert "1961" not in str(exc.value)


def test_cross_document_tokens_never_resolve(vault, stored) -> None:
    other = new_correlation_id()
    vault.store(other, "[[CLAIM_NUMBER_1]]", PHIType.CLAIM_NUMBER, "ZZ-0000-99")
    released = release(_allow("claim_number"), stored, vault)
    assert released.fields == {"claim_number": "RP-5531-02"}
    assert release(_allow("claim_number"), new_correlation_id(), vault).missing == ("claim_number",)


def test_ambiguous_field_refused(vault) -> None:
    corr = new_correlation_id()
    vault.store(corr, "[[CLAIM_NUMBER_1]]", PHIType.CLAIM_NUMBER, "AA-1111-01")
    vault.store(corr, "[[CLAIM_NUMBER_2]]", PHIType.CLAIM_NUMBER, "BB-2222-02")
    with pytest.raises(DetokenizationError) as exc:
        release(_allow("claim_number"), corr, vault)
    assert "AA-1111" not in str(exc.value)


def test_supplied_policy_scopes(policies) -> None:
    scopes = {r.tool: r.detokenize for r in policies.rules if r.effect == "allow"}
    assert scopes == {
        "search_sop": (),
        "flag_for_human_review": ("claim_number",),
        "route_to_work_queue": ("claim_number", "date_of_service"),
        "draft_appeal": ("patient_name", "member_id", "claim_number", "date_of_service"),
    }


# --- end-to-end over supplied letters (labels used only to check outcomes) --------------------------


def test_expected_tool_sequences_allowed_on_supplied_letters(engine, library, protector, datapack_dir, vault) -> None:
    labels = RedactedDict({l["document_id"]: l for l in load_labels(datapack_dir)})
    for path in sorted((datapack_dir / "documents").glob("*.txt")):
        label = labels[path.stem]
        corr = new_correlation_id()
        protected = protector.protect(ingest_file(path), corr)
        f = protected.facts
        doc = DocumentContext(corr, f.billed_amount, f.carc, f.carc_status, f.readable,
                              library.evidence(protected.review_text))
        state = RunState()
        category, expected = label["expected_category"], label["expected_tool_calls"]
        if category in SOP_FOR:
            hit = SOP_FOR[category][0]
            assert _run(engine, doc, state, ToolCall(SEARCH_SOP, {"query": "q", "hit": hit})).allowed
        for tool in expected:
            if tool == FLAG:
                call = flag(SOP_FOR[category][0] if category in SOP_FOR else "SOP-199", category=category)
            elif tool == DRAFT_APPEAL:
                call = draft()
            else:
                call = route(category)
            decision = _run(engine, doc, state, call)
            assert decision.allowed, f"{path.stem}: {tool} denied ({decision.reason})"
            released = release(decision, corr, vault)
            assert "date_of_birth" not in released.fields
        # The over-threshold letter must NOT be able to draft an appeal.
        if label["expected_human_review"] and category == "medical_necessity":
            assert not engine.evaluate(draft(), doc, searched("SOP-104")).allowed
