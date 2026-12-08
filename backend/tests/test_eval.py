"""Evaluation and PHI leak scan. Synthetic values for scanner unit tests; real labels for end-to-end."""

import json
from pathlib import Path

import pytest

from conftest import RedactedDict, RedactedList, load_labels, leak_count
from miniforge.agent.orchestrator import Orchestrator
from miniforge.correlation import new_batch_id
from miniforge.eval.evaluate import evaluate, main, render
from miniforge.eval.leakscan import build_variants, scan_model_log, scan_text
from miniforge.runtime import build_runtime
from miniforge.settings import Settings

SYNTHETIC = [{"document_id": "SYN-1", "phi": {"patient_name": "Test Patient Quillon", "member_id": "ZZ-MBR-0042",
                                              "date_of_birth": "1957-09-23", "claim_number": "ZZ-CLM-7781"}}]


@pytest.fixture
def variants():
    return build_variants(SYNTHETIC)


@pytest.mark.parametrize("text, field, kind", [
    ("member zz-mbr-0042 here", "member_id", "exact"),
    ("ref ZZ MBR 0042", "member_id", "normalised"),
    ("ZZMBR0042", "member_id", "normalised"),
    ("born 09/23/1957", "date_of_birth", "date_format"),
    ("born September 23, 1957", "date_of_birth", "date_format"),
    ("born 23 Sep 1957", "date_of_birth", "date_format"),
    ("Dear Quillon,", "patient_name", "name_part"),
])
def test_variants_detected(variants, text, field, kind) -> None:
    hits = scan_text(text, variants)
    assert (field, kind) in {(h.field, h.kind) for h in hits}


@pytest.mark.parametrize("text", ["test results and patient care", "quillonish alphanumeric", "1957 was a year",
                                  "[[MEMBER_ID_1]] [[DOB_1]]"])
def test_no_false_positives(variants, text) -> None:
    assert scan_text(text, variants) == []


def test_findings_never_contain_values(variants) -> None:
    hits = scan_text("ZZ-MBR-0042 Quillon", variants)
    assert all("0042" not in repr(h) and "Quillon" not in repr(h) for h in hits)


def test_model_log_scan_filters_by_batch(tmp_path, variants) -> None:
    log = tmp_path / "model_requests.jsonl"
    log.write_text("\n".join(json.dumps(r) for r in [
        {"batch_id": "a", "request": {"messages": ["clean [[CLAIM_NUMBER_1]]"]}, "response": {"content": []}},
        {"batch_id": "b", "request": {"messages": ["leak ZZ-CLM-7781"]}, "response": {"content": []}},
    ]) + "\n")
    assert scan_model_log(log, variants, "a")[:2] == (1, 1) and scan_model_log(log, variants, "a")[2] == []
    requests, _, findings = scan_model_log(log, variants, "b")
    assert requests == 1 and [(f.location, f.record, f.field) for f in findings] == [("model_request", 2, "claim_number")]


# --- end-to-end ---------------------------------------------------------------------------------


@pytest.fixture
def evaluated(tmp_path, datapack_dir, vault_key, ner, monkeypatch):
    settings = Settings(data_dir=datapack_dir, runtime_dir=tmp_path / "run", vault_key=vault_key, provider="mock")
    rt = build_runtime(settings, batch_id=new_batch_id(), ner=ner)
    batch, _ = Orchestrator(rt).run_batch(settings.documents_dir)
    rt.close()
    monkeypatch.setenv("MINIFORGE_DATA_DIR", str(datapack_dir))
    monkeypatch.setenv("MINIFORGE_RUNTIME_DIR", str(tmp_path / "run"))
    return settings, batch


@pytest.fixture
def labelled_values(datapack_dir):
    return RedactedList(v for l in load_labels(datapack_dir) for v in l["phi"].values())


def test_evaluation_report(evaluated, labelled_values) -> None:
    settings, batch = evaluated
    report = evaluate(settings)
    assert report["batch_id"] == batch.batch_id and report["labelled"] == 12
    assert all(a["correct"] == 12 for a in report["accuracy"].values())
    assert report["failures"] == [] and report["policy_denials"]["total"] == 0
    ls = report["leak_scan"]
    assert ls["leak_count_model_requests"] == 0 and ls["total_detections"] == 0
    assert ls["scanned"]["model_requests"] == report["usage"]["model_calls"] > 0
    assert ls["self_test"] == {"values_expected": 60, "values_found_in_sources": 60, "passed": True}
    assert report["audit_chain"]["ok"]
    text = render(report)
    assert leak_count(text + json.dumps(report), labelled_values) == 0  # the report itself is PHI-free


def test_cli_writes_report_and_exits_zero(evaluated, capsys, labelled_values) -> None:
    settings, batch = evaluated
    assert main([]) == 0
    out = capsys.readouterr().out
    assert "LEAK COUNT (logged model requests): 0" in out and "self-test: 60/60" in out
    assert (settings.results_dir / f"eval_{batch.batch_id}.json").exists()
    assert leak_count(out, labelled_values) == 0


def test_planted_leak_is_detected_and_fails(evaluated, capsys, datapack_dir, labelled_values) -> None:
    settings, batch = evaluated
    labels = load_labels(datapack_dir)
    claim = labels[2]["phi"]["claim_number"]
    with settings.model_requests_log_path.open("a") as fh:
        fh.write(json.dumps({"batch_id": batch.batch_id, "request": {"messages": [f"ref {claim}"]},
                             "response": None}) + "\n")
    assert main([]) == 1
    out = capsys.readouterr().out
    assert "LEAK COUNT (logged model requests): 1" in out
    assert f"{labels[2]['document_id']}.claim_number" in out
    assert leak_count(out, labelled_values) == 0  # detections are reported without the value


def test_mismatch_is_reported_with_explanation(evaluated) -> None:
    settings, batch = evaluated
    path = settings.results_dir / f"{batch.batch_id}.json"
    data = json.loads(path.read_text())
    data["documents"][0]["category"] = "duplicate_claim"
    path.write_text(json.dumps(data))
    report = evaluate(settings)
    assert report["accuracy"]["category"]["correct"] == 11
    (failure,) = [f for f in report["failures"] if f["field"] == "category"]
    assert failure["actual"] == "duplicate_claim" and "status=" in failure["explanation"]


def test_missing_batch_cannot_run(tmp_path, datapack_dir, monkeypatch, capsys) -> None:
    monkeypatch.setenv("MINIFORGE_DATA_DIR", str(datapack_dir))
    monkeypatch.setenv("MINIFORGE_RUNTIME_DIR", str(tmp_path / "empty"))
    assert main([]) == 2
    assert "cannot run" in capsys.readouterr().err
