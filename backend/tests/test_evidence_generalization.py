"""Regression tests: explicit CARC evidence vs incidental narrative words (P1-3).

Original defect: when a parsed CARC mapped to the claimed category *and* the narrative's top category
agreed, the engine still denied the action as ``conflicting_evidence`` whenever a runner-up category
scored within CONFLICT_RATIO of the top — even when the runner-up came only from incidental words
(identity sentences such as "services provided to <patient>", contact lines). Unseen letters were sent
to human review although their reason was explicit and unambiguous.

Revised rule (thresholds unchanged):
- CARC parsed and agreeing: the code is primary evidence; the narrative vetoes it only if it clearly
  favours another category overall, or a sentence that *states* a denial reason clearly describes
  another category (two stated reasons: reason cannot be determined, SOP-199 r1).
- No CARC: the narrative must be strong and unambiguous, as before.

All letters are synthetic with invented identities; tokens stand in for identifiers.
"""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path

import pytest

from miniforge.agent.orchestrator import Orchestrator
from miniforge.catalog import AgentCatalogue
from miniforge.config_loader import load_policy_config
from miniforge.correlation import new_batch_id, new_correlation_id
from miniforge.policy.engine import DRAFT_APPEAL, FLAG, ROUTE, DocumentContext, PolicyEngine, RunState, ToolCall
from miniforge.runtime import build_runtime
from miniforge.settings import Settings
from miniforge.sop.library import SOPLibrary

N = "_0a1b2c3d"
SOP = {"missing_or_invalid_info": ("SOP-101", "correct_and_resubmit", "16"),
       "authorization_missing": ("SOP-102", "request_retro_auth", "197"),
       "timely_filing": ("SOP-103", "timely_filing_review", "29"),
       "medical_necessity": ("SOP-104", "appeal_with_records", "50"),
       "duplicate_claim": ("SOP-105", "close_no_action", "18"),
       "coverage_terminated": ("SOP-106", "verify_eligibility", "27")}


@pytest.fixture
def library(datapack_dir: Path) -> SOPLibrary:
    return SOPLibrary.load(datapack_dir / "sops")


@pytest.fixture
def engine(datapack_dir: Path, library) -> PolicyEngine:
    policies = load_policy_config(datapack_dir / "config" / "policies.yaml")
    agent = AgentCatalogue.from_file(datapack_dir / "config" / "agents.yaml").require(
        "denial_triage", correlation_id=new_correlation_id())
    return PolicyEngine(policies, "denial_triage", agent, library)


def _doc(library, text: str, carc: str | None) -> DocumentContext:
    return DocumentContext(correlation_id=new_correlation_id(), billed_amount=Decimal("250.00"), carc=carc,
                           carc_status="parsed" if carc else "absent", readable=True,
                           evidence=library.evidence(f"Patient: [[PATIENT_NAME_1{N}]]\n\n{text}\n"))


def _route(category: str) -> ToolCall:
    """The first action tool for the category (medical necessity starts with draft_appeal)."""
    sop_id, action, _ = SOP[category]
    if category == "medical_necessity":
        return ToolCall(DRAFT_APPEAL, {"category": category, "sop_id": sop_id, "records_to_attach": ["notes"]})
    return ToolCall(ROUTE, {"category": category, "sop_id": sop_id, "action": action, "note": "x"})


def _searched(category: str) -> RunState:
    state = RunState()
    state.record_search([SOP[category][0]])
    return state


def _decide(engine, library, category: str, text: str, carc: str | None = "from_category"):
    code = SOP[category][2] if carc == "from_category" else carc
    return engine.evaluate(_route(category), _doc(library, text, code), _searched(category))


# --- explicit reason + incidental words: auto action allowed -------------------------------------------

EXAMPLES = [
    # The original two false escalations (re-written with invented identities).
    ("timely_filing", f"Harborview Health Plan\n\nThis letter concerns services provided to [[PERSON_1{N}]] on "
                      f"[[DATE_1{N}]]. His member number is [[ID_1{N}]]\nand the claim reference is [[ID_2{N}]]. "
                      "The billed amount: $640.00\nThe claim was received after the filing limit had expired and "
                      "cannot be paid. CARC 29."),
    ("missing_or_invalid_info", f"The claim is missing the rendering provider NPI. Patient address on file: "
                                f"[[ADDRESS_1{N}]]. Patient phone [[PHONE_1{N}]], email [[EMAIL_1{N}]]."),
    # New unseen examples: an explicit reason plus incidental vocabulary of another category.
    ("authorization_missing", "Services were rendered at the outpatient clinic as part of the member's ongoing "
                              "care plan. No prior authorization was on file for the procedure."),
    ("coverage_terminated", "The member's coverage was terminated before the date of service. Medical records "
                            "from the treating clinic are enclosed for reference only."),
    ("missing_or_invalid_info", "The claim was returned because the rendering provider NPI is invalid. The "
                                "facility address and phone number on file were used for this notice."),
    ("medical_necessity", "The clinical documentation submitted does not support the medical necessity of the "
                          "services billed. The billing office address is shown above."),
    ("duplicate_claim", "This claim is a duplicate of a claim previously processed for the same service. "
                        "Questions about clinical documentation may be sent to the review team."),
    # Wrapped lines and a reason sentence whose own words score for another category ("submitted",
    # "paid"): one noisy sentence must not veto an agreeing CARC.
    ("authorization_missing", "We could not find an authorization number on file for this stay. Procedures of\n"
                              "this kind need approval before they are performed, so the claim cannot be paid as\n"
                              "submitted."),
]


@pytest.mark.parametrize("category, text", EXAMPLES)
def test_agreeing_carc_with_incidental_words_is_auto_actioned(engine, library, category, text) -> None:
    decision = _decide(engine, library, category, text)
    assert decision.allowed, decision.reason


def test_original_a03_case_was_a_close_runner_up(library) -> None:
    """Documents why the old rule fired: the incidental runner-up came within CONFLICT_RATIO."""
    evidence = _doc(library, EXAMPLES[0][1], "29").evidence
    assert evidence.top_category == "timely_filing" and evidence.conflict


# --- genuine contradictions: still human review ----------------------------------------------------------

COUNTEREXAMPLES = [
    # CARC says timely filing; the narrative is entirely about medical necessity.
    ("timely_filing", "The documentation does not support the medical necessity of the services billed.",
     {"narrative_contradicts_carc", "second_stated_reason"}),
    # CARC says authorization; the letter states a second, different denial reason.
    ("authorization_missing", "No precertification was obtained before the procedure. In addition, this claim is "
                              "an exact duplicate of a claim previously processed.",
     {"narrative_contradicts_carc", "second_stated_reason"}),
    # Two stated reasons with close overall scores: caught by the stated-reason check alone.
    ("missing_or_invalid_info", "The claim is missing the referring provider information. The member's coverage "
                                "was also terminated before the date of service.", {"second_stated_reason"}),
]


@pytest.mark.parametrize("category, text, reasons", COUNTEREXAMPLES)
def test_genuine_contradiction_goes_to_human_review(engine, library, category, text, reasons) -> None:
    decision = _decide(engine, library, category, text)
    assert not decision.allowed and decision.reason in reasons
    flag = ToolCall(FLAG, {"reason": "conflict", "category": category, "sop_id": SOP[category][0]})
    assert engine.evaluate(flag, _doc(library, text, SOP[category][2]), _searched(category)).allowed


def test_no_carc_two_reasons_is_still_conflicting(engine, library) -> None:
    text = ("Precertification was absent and no authorization number was on file. In addition, this is an exact "
            "duplicate of a claim previously received and processed.")
    assert _decide(engine, library, "authorization_missing", text, carc=None).reason == "conflicting_evidence"


def test_no_carc_incidental_only_is_insufficient(engine, library) -> None:
    text = f"This letter concerns services provided to [[PERSON_1{N}]]. Please see the enclosed notice."
    # Found during this remediation: the identity sentence alone scored as strong medical-necessity
    # evidence, so without a CARC an appeal could be drafted from boilerplate.
    assert _decide(engine, library, "medical_necessity", text, carc=None).reason == "no_stated_reason"


def test_no_carc_with_stated_reason_is_allowed(engine, library) -> None:
    text = "These services are denied as not medically necessary; documentation does not support the need."
    assert _decide(engine, library, "medical_necessity", text, carc=None).allowed


def test_contradicting_carc_still_wins(engine, library) -> None:
    text = "The claim was received after the filing limit had expired."
    assert _decide(engine, library, "timely_filing", text, carc="50").reason == "carc_contradicts_category"


def test_identity_and_contact_sentences_are_not_stated_reasons(library) -> None:
    evidence = _doc(library, EXAMPLES[0][1], "29").evidence
    assert len(evidence.stated) == 1  # only the "received after ... cannot be paid" sentence


@pytest.mark.xfail(strict=True, reason="known limitation: the small stemmer reduces 'duplicates' and "
                                       "'duplicate' to different stems, so plural phrasing scores low and the "
                                       "letter is escalated (safe direction). Not changed: a stemmer change "
                                       "shifts scores on unrelated letters.")
def test_plural_phrasing_limitation(engine, library) -> None:
    text = ("This claim duplicates a claim previously processed for the same service. Questions about clinical "
            "documentation may be sent to the review team.")
    assert _decide(engine, library, "duplicate_claim", text).allowed


# --- end to end (mock model): unseen letters through the orchestrator ------------------------------------

LETTER = ("{plan}\nClaims Department – Remittance & Denial Notice\n\nPatient: {name}\nDate of birth: {dob}\n"
          "Member ID: {member}\nClaim number: {claim}\nDate of service: 2026-08-11\nBilled amount: $640.00\n"
          "Claim adjustment reason code: {carc}\n\n{reason}\n\n"
          "If you have questions, contact Provider Services at the number on your remittance advice.\n")


def test_unseen_letters_end_to_end(tmp_path, datapack_dir, vault_key, ner) -> None:
    letters = {
        "explicit_timely.txt": LETTER.format(
            plan="Brightwater Health", name="Ottoline Farquhar", dob="1961-02-14", member="BWH-660412",
            claim="BW2026-30417", carc="29",
            reason="This letter concerns services provided to the member. The claim was received after the "
                   "filing limit had expired and cannot be paid."),
        "two_reasons.txt": LETTER.format(
            plan="Pinecrest Mutual", name="Lazlo Wintermere", dob="1979-09-30", member="PCM-208833",
            claim="PC2026-77120", carc="197",
            reason="No precertification was obtained before the procedure. In addition, this claim is an exact "
                   "duplicate of a claim previously processed."),
    }
    folder = tmp_path / "in"
    folder.mkdir()
    for name, text in letters.items():
        (folder / name).write_text(text)
    settings = Settings(data_dir=datapack_dir, runtime_dir=tmp_path / "run", vault_key=vault_key, provider="mock")
    rt = build_runtime(settings, batch_id=new_batch_id(), ner=ner)
    try:
        batch, _ = Orchestrator(rt).run_batch(folder)
    finally:
        rt.close()
    by_carc = {d.carc: d for d in batch.documents}
    timely, mixed = by_carc["29"], by_carc["197"]
    assert timely.category == "timely_filing" and not timely.human_review and timely.denied_calls == []
    assert mixed.human_review
    # Whichever category the model picks, the action is refused: the CARC contradicts a "duplicate" claim,
    # and the stated second reason contradicts an "authorization" claim.
    assert {c["reason"] for c in mixed.denied_calls} & {"narrative_contradicts_carc", "second_stated_reason",
                                                        "carc_contradicts_category"}
