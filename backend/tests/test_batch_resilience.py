"""Regression tests: batch fault isolation, durable side effects, idempotent re-runs, recovery (P1-5).

Original defect: when local NER failed mid-batch, the next audit write failed inside the audit's NER guard
(``ner_guard_error``) and raised ``AuditPHIViolation`` out of the per-letter handler (whose own error path
also wrote an audit event). The whole batch aborted: no results file was written, outbox records already
existed without their ``outbox_written`` audit events, and a re-run processed every letter again.

All letters are synthetic with invented identities.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from miniforge.agent.orchestrator import Orchestrator
from miniforge.audit import verify_chain
from miniforge.batch_state import Ledger, batch_lock
from miniforge.correlation import new_batch_id
from miniforge.errors import BatchLockedError, NerRuntimeError
from miniforge.phi.ner import NerEngine
from miniforge.runtime import build_runtime
from miniforge.settings import Settings

TEMPLATE = ("{plan}\nClaims Department – Remittance & Denial Notice\n\nPatient: {name}\nDate of birth: {dob}\n"
            "Member ID: {member}\nClaim number: {claim}\nDate of service: 2026-08-11\nBilled amount: $410.00\n"
            "Claim adjustment reason code: 197\n\n"
            "Payment is denied because no precertification was obtained before the procedure was performed.\n\n"
            "If you have questions, contact Provider Services at the number on your remittance advice.\n")
PEOPLE = [("Alderbrook Health", "Ysolde Marrick", "1958-03-17", "ABH-310442", "AB2026-11873"),
          ("Copperline Care", "Teodor Vasquill", "1966-12-01", "CLC-552019", "CL2026-40961"),
          ("Driftwood Mutual", "Perpetua Okonkwo-Hale", "1983-05-29", "DWM-778130", "DW2026-23308"),
          ("Emberlake Plan", "Ansel Thorncastle", "1974-07-08", "ELP-904265", "EL2026-65572")]


class _Crash(BaseException):
    """Simulates the process dying (not an Exception: per-letter isolation must not swallow it)."""


@pytest.fixture
def letters(tmp_path) -> Path:
    folder = tmp_path / "in"
    folder.mkdir()
    for i, (plan, name, dob, member, claim) in enumerate(PEOPLE, start=1):
        (folder / f"letter_{i}.txt").write_text(TEMPLATE.format(plan=plan, name=name, dob=dob, member=member,
                                                                claim=claim))
    return folder


@pytest.fixture
def settings(tmp_path, datapack_dir, vault_key) -> Settings:
    return Settings(data_dir=datapack_dir, runtime_dir=tmp_path / "run", vault_key=vault_key, provider="mock")


@pytest.fixture
def batch(settings, ner):
    runtimes = []

    def _batch(folder, *, ner_engine=None, reprocess=False, patch=None):
        rt = build_runtime(settings, batch_id=new_batch_id(), ner=ner_engine or ner)
        runtimes.append(rt)
        orch = Orchestrator(rt)
        if patch:
            patch(rt, orch)
        return rt, orch.run_batch(folder, reprocess=reprocess)[0]

    yield _batch
    for rt in runtimes:
        rt.close()


def _events(settings) -> list[dict]:
    return [json.loads(l) for l in settings.audit_log_path.read_text().splitlines()]


def _outbox(settings) -> list[Path]:
    return sorted(settings.outbox_dir.glob("*.json"))


def _results(settings) -> list[dict]:
    return [json.loads(p.read_text()) for p in settings.results_dir.glob("*-*.json")]


def _assert_every_outbox_file_audited(settings) -> None:
    events = _events(settings)
    for path in _outbox(settings):
        corr, seq = path.name.split("_")[0], int(path.name.split("_")[1])
        assert any(e["event"] == "outbox_intent" and e["correlation_id"] == corr and e["data"]["seq"] == seq
                   for e in events), path.name
    assert verify_chain(settings.audit_log_path).ok


class FlakyNer(NerEngine):
    """Real local NER that starts failing after `ok_calls` calls (permanently, or for `fail_calls` calls)."""

    def __init__(self, real: NerEngine, ok_calls: int, fail_calls: int | None = None):
        self._real, self._ok, self._fail, self.calls = real, ok_calls, fail_calls, 0

    def detect(self, text):
        self.calls += 1
        if self.calls > self._ok and (self._fail is None or self.calls <= self._ok + self._fail):
            raise NerRuntimeError("simulated local NER failure")
        return self._real.detect(text)


# --- security control lost mid-batch: halt, never bypass, persist what happened ---------------------------


def test_permanent_ner_failure_halts_batch_and_persists_results(batch, settings, letters, ner) -> None:
    flaky = FlakyNer(ner, ok_calls=8)
    rt, b = batch(letters, ner_engine=flaky)
    statuses = [d.status for d in b.documents]
    assert b.status == "halted" and b.halt_reason in {"ner_unavailable", "security_control_unavailable"}
    assert len(statuses) == 4 and "not_processed" in statuses and statuses[0] == "completed"
    assert all(d.model_calls == 0 and d.human_review for d in b.documents if d.status == "not_processed")
    (saved,) = _results(settings)  # persisted, with the halt recorded
    assert saved["status"] == "halted" and len(saved["documents"]) == 4
    _assert_every_outbox_file_audited(settings)


def test_transient_ner_failure_isolated_to_one_letter(batch, settings, letters, ner) -> None:
    flaky = FlakyNer(ner, ok_calls=12, fail_calls=1)  # one failed call, then healthy again
    rt, b = batch(letters, ner_engine=flaky)
    assert b.status == "completed"
    assert sum(d.status == "fail_closed" for d in b.documents) == 1
    assert sum(d.status == "completed" for d in b.documents) == 3
    _assert_every_outbox_file_audited(settings)


def test_audit_guard_unavailable_halts_without_unaudited_side_effects(batch, settings, letters) -> None:
    def patch(rt, orch):
        from miniforge.phi.guards import VaultValueGuard
        guard = next(g for g in rt.audit._guards if isinstance(g, VaultValueGuard))
        original, calls = guard.findings, {"n": 0}

        def failing(text):
            calls["n"] += 1
            return ["vault_guard_error"] if calls["n"] > 150 else original(text)

        guard.findings = failing

    rt, b = batch(letters, patch=patch)
    assert b.status == "halted"
    assert any(d.status == "not_processed" for d in b.documents)
    _assert_every_outbox_file_audited(settings)  # no outbox write happened without its intent event


# --- ordinary failures before / during / after tool execution: isolate the letter, continue ---------------


def test_failure_before_tool_execution(batch, settings, letters) -> None:
    def patch(rt, orch):
        original, calls = rt.gateway.call, {"n": 0}

        def call(*a, **k):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("unexpected provider-side bug")
            return original(*a, **k)

        rt.gateway.call = call

    rt, b = batch(letters, patch=patch)
    first, rest = b.documents[0], b.documents[1:]
    assert first.status == "error" and first.human_review and first.action == "human_review"
    assert all(d.status == "completed" for d in rest) and b.status == "completed"
    signals = [e["data"] for e in _events(settings) if e["event"] == "security_signal"]
    assert {"signal": "unexpected_error", "error": "runtime_error"} in signals
    _assert_every_outbox_file_audited(settings)


def test_failure_during_tool_execution(batch, settings, letters) -> None:
    def patch(rt, orch):
        original, calls = rt.outbox.write, {"n": 0}

        def write(**kwargs):
            calls["n"] += 1
            if calls["n"] == 1:
                raise OSError("disk full")
            return original(**kwargs)

        rt.outbox.write = write

    rt, b = batch(letters, patch=patch)
    first = b.documents[0]
    assert first.status == "error" and first.human_review and first.action == "human_review"
    assert all(d.status == "completed" for d in b.documents[1:])
    _assert_every_outbox_file_audited(settings)
    intents = [e for e in _events(settings) if e["event"] == "outbox_intent"]
    assert len(intents) == len(_outbox(settings)) + 1  # the failed write was announced, never completed


def test_failure_after_tool_execution(batch, settings, letters) -> None:
    from miniforge.audit import AuditEventType
    from miniforge.errors import AuditPHIViolation

    def patch(rt, orch):
        original, state = rt.audit.log, {"done": False}

        def log(event, **kwargs):
            if event is AuditEventType.OUTBOX_WRITTEN and not state["done"]:
                state["done"] = True
                raise AuditPHIViolation(["known_sensitive_value"])  # a guard finding, guard operational
            return original(event, **kwargs)

        rt.audit.log = log

    rt, b = batch(letters, patch=patch)
    assert b.status == "completed"
    assert b.documents[0].human_review and b.documents[0].status in {"error", "completed"}
    assert all(d.status == "completed" for d in b.documents[1:])
    _assert_every_outbox_file_audited(settings)


# --- idempotent re-runs and recovery from interruption ---------------------------------------------------


def test_repeated_batch_creates_no_duplicate_side_effects(batch, settings, letters) -> None:
    _, first = batch(letters)
    files = _outbox(settings)
    _, second = batch(letters)
    assert [d.status for d in second.documents] == ["skipped_duplicate"] * 4
    assert _outbox(settings) == files and sum(d.model_calls for d in second.documents) == 0
    assert [d.duplicate_of for d in second.documents] == [d.correlation_id for d in first.documents]
    assert [d.action for d in second.documents] == [d.action for d in first.documents]
    _, third = batch(letters, reprocess=True)  # explicit opt-in processes again
    assert all(d.status == "completed" for d in third.documents)


def test_duplicate_letter_inside_one_batch_is_processed_once(batch, settings, letters) -> None:
    (letters / "letter_5.txt").write_bytes((letters / "letter_1.txt").read_bytes())
    _, b = batch(letters)
    assert [d.status for d in b.documents].count("skipped_duplicate") == 1
    assert len(_outbox(settings)) == 4


def test_interrupted_after_final_action_is_recovered_not_repeated(batch, settings, letters) -> None:
    def crash_after_second_route(rt, orch):
        original, calls = rt.outbox.write, {"n": 0}

        def write(**kwargs):
            path = original(**kwargs)
            calls["n"] += 1
            if calls["n"] == 2:
                raise _Crash()  # process dies right after the 2nd letter's final action is written
            return path

        rt.outbox.write = write

    with pytest.raises(_Crash):
        batch(letters, patch=crash_after_second_route)
    (stale,) = _results(settings)
    assert stale["status"] == "running" and len(stale["documents"]) == 1  # letter 1 was persisted
    assert len(_outbox(settings)) == 2

    _, b = batch(letters)
    assert [d.status for d in b.documents] == ["skipped_duplicate", "recovered", "completed", "completed"]
    assert b.documents[1].action == "request_retro_auth" and not b.documents[1].human_review
    assert len(_outbox(settings)) == 4  # letter 2 was not acted on twice
    old = next(r for r in _results(settings) if r["batch_id"] == stale["batch_id"])
    assert old["status"] == "interrupted"
    _assert_every_outbox_file_audited(settings)


def test_interrupted_before_any_side_effect_is_reprocessed(batch, settings, letters) -> None:
    def crash_on_second_letter(rt, orch):
        original, calls = rt.gateway.call, {"n": 0}

        def call(*a, **k):
            calls["n"] += 1
            if calls["n"] == 3:  # letter 2's first model call
                raise _Crash()
            return original(*a, **k)

        rt.gateway.call = call

    with pytest.raises(_Crash):
        batch(letters, patch=crash_on_second_letter)
    _, b = batch(letters)
    assert [d.status for d in b.documents] == ["skipped_duplicate", "completed", "completed", "completed"]
    assert len(_outbox(settings)) == 4


def test_interrupted_after_draft_only_is_flagged_for_review(batch, settings, tmp_path) -> None:
    folder = tmp_path / "mn"
    folder.mkdir()
    (folder / "mn.txt").write_text(TEMPLATE.format(plan="Fernhollow Health", name="Ivo Brackenridge", dob="1969-10-21",
                                                   member="FHH-118403", claim="FH2026-50217")
                                   .replace("code: 197", "code: 50")
                                   .replace("no precertification was obtained before the procedure was performed",
                                            "the services are not medically necessary; documentation does not "
                                            "support the need for services"))

    def crash_after_draft(rt, orch):
        original = rt.outbox.write

        def write(**kwargs):
            path = original(**kwargs)
            if kwargs["tool"] == "draft_appeal":
                raise _Crash()
            return path

        rt.outbox.write = write

    with pytest.raises(_Crash):
        batch(folder, patch=crash_after_draft)
    _, b = batch(folder)
    (d,) = b.documents
    assert d.status == "recovered" and d.human_review and d.human_review_reason == "interrupted_previous_run"
    assert [p.name.split("_", 2)[2] for p in _outbox(settings)] == ["draft_appeal.json", "flag_for_human_review.json"]


def test_one_batch_at_a_time(settings, letters, ner) -> None:
    with batch_lock(settings.results_dir):
        rt = build_runtime(settings, batch_id=new_batch_id(), ner=ner)
        try:
            with pytest.raises(BatchLockedError):
                Orchestrator(rt).run_batch(letters)
        finally:
            rt.close()
    assert not settings.outbox_dir.exists() or not any(settings.outbox_dir.iterdir())


def test_ledger_ignores_malformed_lines(settings) -> None:
    settings.results_dir.mkdir(parents=True)
    ledger = Ledger(settings.results_dir)
    ledger.path.write_text('not json\n{"sha256": "x"}\n')
    assert ledger.latest() == {}
