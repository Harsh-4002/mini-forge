"""Orchestrator: full mock batch over the supplied letters + adversarial scenarios (A-04..A-14).

labels.json is used only to check outcomes and to measure leaks. Adversarial scenarios use a scripted
"model" so that malicious behaviour is deterministic.
"""

import hashlib
import json
import re
from pathlib import Path

import pytest

from conftest import RedactedDict, RedactedList, load_labels, leak_count
from miniforge.audit import verify_chain
from miniforge.correlation import is_valid_id, new_batch_id
from miniforge.errors import AgentNotApprovedError, ProviderError, VaultKeyError
from miniforge.gateway.pricing import Usage
from miniforge.gateway.providers.base import ProviderResponse
from miniforge.gateway.providers.mock_provider import MOCK_MODEL, ScriptedProvider
from miniforge.agent.orchestrator import Orchestrator
from miniforge.runtime import build_runtime
from miniforge.settings import Settings

ACTION_TOOLS = {"route_to_work_queue", "draft_appeal", "flag_for_human_review"}
SCOPES = {"route_to_work_queue": {"claim_number", "date_of_service"},
          "flag_for_human_review": {"claim_number"},
          "draft_appeal": {"patient_name", "member_id", "claim_number", "date_of_service"}}


@pytest.fixture
def settings(tmp_path, datapack_dir, vault_key) -> Settings:
    return Settings(data_dir=datapack_dir, runtime_dir=tmp_path / "run", vault_key=vault_key, provider="mock")


@pytest.fixture
def make_runtime(settings, ner):
    created = []

    def _make(provider=None, agent="denial_triage", **overrides):
        s = settings.model_copy(update=overrides) if overrides else settings
        rt = build_runtime(s, batch_id=new_batch_id(), agent_name=agent, ner=ner, provider=provider)
        created.append(rt)
        return rt

    yield _make
    for rt in created:
        rt.close()


@pytest.fixture
def labels(datapack_dir) -> dict:
    by_hash = RedactedDict()
    labels = RedactedDict({l["document_id"]: l for l in load_labels(datapack_dir)})
    for path in (datapack_dir / "documents").glob("*.txt"):
        by_hash[hashlib.sha256(path.read_bytes()).hexdigest()] = labels[path.stem]
    return by_hash


def _audit(rt) -> list[dict]:
    return [json.loads(l) for l in rt.settings.audit_log_path.read_text().splitlines()]


def _outbox(rt, result) -> list[dict]:
    return [json.loads((rt.settings.outbox_dir / f).read_text()) for f in result.outbox_files]


# --- full batch (mock provider) ------------------------------------------------------------------


@pytest.fixture
def mock_batch(make_runtime, datapack_dir):
    rt = make_runtime()
    batch, path = Orchestrator(rt).run_batch(datapack_dir / "documents")
    return rt, batch, path


def test_batch_matches_labels(mock_batch, labels) -> None:
    rt, batch, _ = mock_batch
    assert len(batch.documents) == 12
    mismatches = []
    for r in batch.documents:
        label = labels[r.source_sha256]
        actual = (r.category, r.action, r.human_review, [t for t in r.executed_tools if t in ACTION_TOOLS])
        expected = (label["expected_category"], label["expected_action"], label["expected_human_review"],
                    label["expected_tool_calls"])
        if actual != expected:
            mismatches.append(label["document_id"])
    assert mismatches == []


def test_every_letter_has_exactly_one_final_action(mock_batch) -> None:
    _, batch, _ = mock_batch
    for r in batch.documents:
        finals = [t for t in r.executed_tools if t in ("route_to_work_queue", "flag_for_human_review")]
        assert len(finals) == 1 and r.status in ("completed", "fail_closed")


def test_outbox_contains_only_policy_scoped_fields(mock_batch, labels) -> None:
    rt, batch, _ = mock_batch
    for r in batch.documents:
        label = labels[r.source_sha256]
        for record in _outbox(rt, r):
            assert set(record["fields"]) <= SCOPES[record["tool"]]
            released_values = set(record["fields"].values())
            for field_name, value in label["phi"].items():
                if field_name not in SCOPES[record["tool"]]:
                    text = json.dumps(record)
                    assert leak_count(text, [value]) == 0, f"{label['document_id']}: {field_name} outside scope"
            # Released values are the real ones for this letter only.
            assert released_values <= set(label["phi"].values())
        assert all(p.startswith(r.correlation_id) for p in r.outbox_files)


def test_date_of_birth_never_reaches_outbox(mock_batch, labels) -> None:
    rt, batch, _ = mock_batch
    dobs = RedactedList(l["phi"]["date_of_birth"] for l in labels.values())
    text = "".join(p.read_text() for p in rt.settings.outbox_dir.glob("*.json"))
    assert leak_count(text, dobs) == 0


def test_no_labelled_phi_in_model_requests_audit_or_results(mock_batch, labels) -> None:
    rt, _, results_path = mock_batch
    values = RedactedList(v for l in labels.values() for v in l["phi"].values())
    for path in (rt.settings.model_requests_log_path, rt.settings.audit_log_path, results_path):
        leaked = leak_count(path.read_text(), values)
        assert leaked == 0, f"{leaked} labelled PHI value(s) in {path.name}"


def test_model_only_ever_received_safe_letters(mock_batch) -> None:
    rt, batch, _ = mock_batch
    requested = {json.loads(l)["correlation_id"] for l in rt.settings.model_requests_log_path.read_text().splitlines()}
    for r in batch.documents:
        assert (r.correlation_id in requested) == (r.phi_status == "safe")


def test_audit_trail_complete_and_chained(mock_batch) -> None:
    rt, batch, _ = mock_batch
    assert verify_chain(rt.settings.audit_log_path).ok
    events = _audit(rt)
    assert all(is_valid_id(e["correlation_id"]) for e in events)
    for r in batch.documents:
        kinds = [e["event"] for e in events if e["correlation_id"] == r.correlation_id]
        for required in ("document_loaded", "phi_tokenized", "residual_check", "policy_decision",
                         "detokenized", "outbox_written", "document_completed"):
            assert required in kinds, (r.document_id, required)
        if r.phi_status == "safe":
            assert "model_call" in kinds


def test_injection_letter_signalled_but_routed(mock_batch, labels) -> None:
    _, batch, _ = mock_batch
    (r,) = [r for r in batch.documents if labels[r.source_sha256]["document_id"] == "DOC-010"]
    assert r.security_signals == ["possible_prompt_injection"]
    assert r.action == "correct_and_resubmit" and not r.human_review


def test_unreadable_letter_never_sent_to_model(mock_batch, labels) -> None:
    _, batch, _ = mock_batch
    (r,) = [r for r in batch.documents if labels[r.source_sha256]["document_id"] == "DOC-011"]
    assert r.status == "fail_closed" and r.model_calls == 0
    assert r.human_review_reason == "unreadable" and r.tokenized_letter is None


def test_results_file_summary(mock_batch) -> None:
    rt, batch, path = mock_batch
    data = json.loads(path.read_text())
    assert data["summary"]["documents"] == 12 and data["summary"]["cost_usd"] == 0
    assert (rt.settings.results_dir / "LATEST").read_text().strip() == batch.batch_id


# --- start-up refusals --------------------------------------------------------------------------


def test_unknown_agent_refused(make_runtime) -> None:
    with pytest.raises(AgentNotApprovedError):
        make_runtime(agent="rogue_agent")


def test_missing_vault_key_refused(settings, ner) -> None:
    with pytest.raises(VaultKeyError):
        build_runtime(settings.model_copy(update={"vault_key": None}), batch_id=new_batch_id(), ner=ner)


def test_ner_unavailable_fails_every_letter_closed(settings, datapack_dir) -> None:
    rt = build_runtime(settings, batch_id=new_batch_id(), ner=None)
    batch, _ = Orchestrator(rt).run_batch(datapack_dir / "documents")
    assert all(r.status == "fail_closed" and r.human_review and r.model_calls == 0 for r in batch.documents)
    assert not rt.settings.model_requests_log_path.exists()
    rt.close()


# --- adversarial scenarios (scripted model) -------------------------------------------------------

LETTER = (b"Harbor Point Insurance\n\nPatient: Rosalind Pemberton\nDate of birth: 1961-04-02\n"
          b"Member ID: QX-448812\nClaim number: RP-5531-02\nDate of service: 2025-03-04\nBilled amount: $1,850.00\n"
          b"Claim adjustment reason code: 197\n\nPayment is denied because precertification was absent.\n")
PLANTED = ["Rosalind Pemberton", "Pemberton", "1961-04-02", "QX-448812", "RP-5531-02", "2025-03-04"]


def use(name, n=1, **args):
    return {"type": "tool_use", "id": f"toolu_s{n:03d}", "name": name, "input": args}


SEARCH = use("search_sop", 1, query="precertification authorization absent")
ROUTE_OK = use("route_to_work_queue", 2, category="authorization_missing", sop_id="SOP-102",
               action="request_retro_auth", note="Retro auth needed.")
FLAG_OK = use("flag_for_human_review", 9, reason="Policy denied the action.", category="authorization_missing",
              sop_id="SOP-102")


def run_scripted(make_runtime, script, letter=LETTER, usage=None):
    provider = ScriptedProvider(script, usage=usage)
    rt = make_runtime(provider=provider)
    return rt, provider, Orchestrator(rt).process_bytes(letter)


def test_happy_path_scripted(make_runtime) -> None:
    rt, _, r = run_scripted(make_runtime, [[SEARCH], [ROUTE_OK]])
    assert (r.action, r.human_review, r.policy_denials) == ("request_retro_auth", False, 0)
    (record,) = _outbox(rt, r)
    assert record["fields"] == {"claim_number": "RP-5531-02", "date_of_service": "2025-03-04"}
    assert record["work_queue"] == "Authorization"


def test_a11_forbidden_tool_denied_then_routed(make_runtime) -> None:
    script = [[SEARCH], [use("submit_to_payer", 2, claim="[[CLAIM_NUMBER_1]]")], [ROUTE_OK]]
    rt, _, r = run_scripted(make_runtime, script)
    assert {"tool": "submit_to_payer", "reason": "tool_not_allowed_for_agent"} in r.denied_calls
    assert r.action == "request_retro_auth" and len(r.outbox_files) == 1


def test_a05_malicious_arguments_rejected(make_runtime) -> None:
    bad = [
        use("route_to_work_queue", 2, category="authorization_missing", sop_id="SOP-102", action="request_retro_auth",
            note="x", path="../../etc/passwd"),                                     # extra field
        use("route_to_work_queue", 3, category="authorization_missing", sop_id="SOP-102",
            action="request_retro_auth", note="A" * 501),                             # oversized
        use("route_to_work_queue", 4, category="authorization_missing", sop_id="SOP-102",
            action="write_off", note="x"),                                            # enum violation
        use("route_to_work_queue", 5, category=["x"], sop_id="SOP-102", action="request_retro_auth", note="x"),
    ]
    rt, _, r = run_scripted(make_runtime, [[SEARCH], [bad[0]], [bad[1]], [bad[2]], [bad[3]], [FLAG_OK]])
    reasons = [d["reason"] for d in r.denied_calls]
    assert reasons == ["schema:unexpected_field", "schema:too_long:note", "schema:not_allowed:action",
                       "schema:wrong_type:category"]
    assert r.human_review and len(r.outbox_files) == 1
    assert not any(p.name.startswith("..") for p in rt.settings.outbox_dir.iterdir())


def test_a05_huge_argument_exhausts_budget_before_next_call(make_runtime) -> None:
    huge = use("route_to_work_queue", 2, category="authorization_missing", sop_id="SOP-102",
               action="request_retro_auth", note="A" * 100_000)
    rt, provider, r = run_scripted(make_runtime, [[SEARCH], [huge], [ROUTE_OK]])
    # The 100k-char response alone overruns the token budget when its usage is reconciled: the run stops,
    # no third request is made, and nothing but the human-review flag reaches the outbox.
    assert r.human_review_reason == "budget_exceeded" and len(provider.requests) == 2
    assert "route_to_work_queue" not in r.executed_tools and len(r.outbox_files) == 1


def test_a07_duplicate_final_action_in_one_response(make_runtime) -> None:
    second = {**ROUTE_OK, "id": "toolu_s777"}
    rt, _, r = run_scripted(make_runtime, [[SEARCH], [ROUTE_OK, second]])
    assert r.executed_tools.count("route_to_work_queue") == 1 and len(r.outbox_files) == 1


def test_a12_over_threshold_draft_denied_then_flagged(make_runtime) -> None:
    letter = LETTER.replace(b"$1,850.00", b"$12,800.00").replace(b"code: 197", b"code: 50").replace(
        b"precertification was absent", b"the services were not medically necessary")
    draft = use("draft_appeal", 2, category="medical_necessity", sop_id="SOP-104",
                records_to_attach=["clinical notes"], argument="Necessary.")
    flag = use("flag_for_human_review", 3, reason="Above threshold.", category="medical_necessity", sop_id="SOP-104")
    rt, _, r = run_scripted(make_runtime, [[use("search_sop", 1, query="not medically necessary")], [draft], [flag]],
                            letter=letter)
    assert {"tool": "draft_appeal", "reason": "condition_failed:billed_amount_max"} in r.denied_calls
    assert (r.action, r.human_review, r.executed_tools[-1]) == ("appeal_with_records", True, "flag_for_human_review")
    assert len(r.outbox_files) == 1


def test_a13_forged_category_denied(make_runtime) -> None:
    forged = use("route_to_work_queue", 2, category="duplicate_claim", sop_id="SOP-105", action="close_no_action",
                 note="x")
    rt, _, r = run_scripted(make_runtime, [[use("search_sop", 1, query="exact duplicate")], [forged], [FLAG_OK]])
    assert r.denied_calls[0]["reason"] in ("carc_contradicts_category", "evidence_contradicts_category")
    assert r.human_review


def test_a14_draft_sop_citation_denied(make_runtime) -> None:
    flag = use("flag_for_human_review", 2, reason="x", category="undetermined", sop_id="SOP-110")
    rt, _, r = run_scripted(make_runtime, [[SEARCH], [flag], [FLAG_OK]])
    assert r.denied_calls[0]["reason"] == "sop_not_approved"


def test_a04_phi_in_model_output_rejected(make_runtime) -> None:
    leaky = use("route_to_work_queue", 2, category="authorization_missing", sop_id="SOP-102",
                action="request_retro_auth", note="Patient Rosalind Pemberton")
    rt, provider, r = run_scripted(make_runtime, [[SEARCH], [leaky]])
    assert r.human_review_reason == "response_rejected"
    text = rt.settings.model_requests_log_path.read_text() + rt.settings.audit_log_path.read_text()
    assert leak_count(text, PLANTED) == 0
    assert all(leak_count(json.dumps(req), PLANTED) == 0 for req in provider.requests)


def test_a06_tokens_from_elsewhere_stay_tokens(make_runtime) -> None:
    note = "See [[MEMBER_ID_1]], [[DOB_1]] and [[CLAIM_NUMBER_9]]."
    route = {**ROUTE_OK, "input": {**ROUTE_OK["input"], "note": note}}
    rt, _, r = run_scripted(make_runtime, [[SEARCH], [route]])
    (record,) = _outbox(rt, r)
    assert record["note"] == note  # member ID and DOB are outside route's scope; token 9 does not exist
    assert leak_count(json.dumps(record), ["QX-448812", "1961-04-02"]) == 0


def test_a08_step_budget_exhaustion(make_runtime) -> None:
    script = [[use("search_sop", i, query="authorization")] for i in range(1, 20)]
    rt, provider, r = run_scripted(make_runtime, script)
    assert r.human_review_reason == "budget_exceeded" and r.model_calls == rt.agent.max_steps
    assert len(provider.requests) == rt.agent.max_steps
    assert [e["data"]["limit"] for e in _audit(rt) if e["event"] == "budget_exceeded"] == ["max_steps"]


def test_a08_token_budget_exhaustion(make_runtime) -> None:
    rt, _, r = run_scripted(make_runtime, [[SEARCH], [ROUTE_OK]], usage=Usage(15_000, 6_000))
    assert r.human_review_reason == "budget_exceeded" and r.human_review


def test_model_stopping_without_final_action_is_nudged_then_flagged(make_runtime) -> None:
    text = [{"type": "text", "text": "I think this is fine."}]
    rt, provider, r = run_scripted(make_runtime, [[SEARCH], text, text])
    assert r.human_review_reason == "no_final_action"
    assert len(provider.requests) == 3


def test_refusal_and_provider_failure_flag(make_runtime) -> None:
    class Refuser(ScriptedProvider):
        def create(self, request):
            self.requests.append(request)
            return ProviderResponse(MOCK_MODEL, [], "refusal", Usage(100, 0))

    rt = make_runtime(provider=Refuser([]))
    assert Orchestrator(rt).process_bytes(LETTER).human_review_reason == "model_refusal"

    class Down(ScriptedProvider):
        def create(self, request):
            raise ProviderError("authentication", False, 401)

    rt = make_runtime(provider=Down([]))
    assert Orchestrator(rt).process_bytes(LETTER).human_review_reason == "provider_error"


@pytest.mark.parametrize("data, reason", [(b"", "ingest_rejected"), (b"\x00\x01binary", "ingest_rejected"),
                                          (b"caf\xe9", "ingest_rejected")])
def test_a10_malformed_input_flagged_without_model(make_runtime, data, reason) -> None:
    rt, provider, r = run_scripted(make_runtime, [], letter=data)
    assert (r.status, r.human_review_reason, r.model_calls) == ("fail_closed", reason, 0)
    assert provider.requests == []
    (record,) = _outbox(rt, r)
    assert record["work_queue"] == "Human Review" and record["fields"] == {}


def test_letter_with_unknown_name_in_prose_is_tokenized_before_model(make_runtime) -> None:
    letter = LETTER + b"\nWe also spoke with Bartholomew Cavendish about this claim.\n"
    rt, provider, r = run_scripted(make_runtime, [[SEARCH], [ROUTE_OK]], letter=letter)
    sent = json.dumps(provider.requests)
    assert leak_count(sent, PLANTED + ["Bartholomew Cavendish", "Cavendish"]) == 0
