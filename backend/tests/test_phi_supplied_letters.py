"""All supplied letters through the PHI pipeline.

labels.json is used here ONLY to verify results (leaks, facts) — never by the code under test.
Letters are not forced to pass: the invariant is that a letter is either fail-closed or leak-free.
"""

import json
from pathlib import Path

import pytest

from conftest import RedactedDict, RedactedList, load_labels, leak_count
from miniforge.correlation import new_correlation_id
from miniforge.phi.ingest import ingest_file
from miniforge.phi.protector import ModelAccessDenied, Status
from miniforge.phi.types import TOKEN_PATTERN, strip_token_nonces

DOC_IDS = [f"DOC-{i:03d}" for i in range(1, 13)]


@pytest.fixture
def labels(datapack_dir: Path) -> dict:
    return RedactedDict({l["document_id"]: l for l in load_labels(datapack_dir)})


def _protect(protector, datapack_dir: Path, doc_id: str):
    return protector.protect(ingest_file(datapack_dir / "documents" / f"{doc_id}.txt"), new_correlation_id())


@pytest.mark.parametrize("doc_id", DOC_IDS)
def test_no_labelled_phi_survives_tokenization(protector, datapack_dir, labels, doc_id) -> None:
    doc = _protect(protector, datapack_dir, doc_id)
    leaked = leak_count(doc.review_text, labels[doc_id]["phi"].values())
    assert leaked == 0, f"{leaked} labelled PHI value(s) remained in {doc_id}"


@pytest.mark.parametrize("doc_id", DOC_IDS)
def test_safe_or_fail_closed_invariant(protector, datapack_dir, labels, doc_id) -> None:
    doc = _protect(protector, datapack_dir, doc_id)
    if doc.status is Status.SAFE:
        leaked = leak_count(doc.model_text, labels[doc_id]["phi"].values())
        assert leaked == 0
        assert doc.residual is not None and doc.residual.clean
    else:
        with pytest.raises(ModelAccessDenied):
            _ = doc.model_text


@pytest.mark.parametrize("doc_id", DOC_IDS)
def test_non_phi_facts_preserved(protector, datapack_dir, labels, doc_id) -> None:
    doc = _protect(protector, datapack_dir, doc_id)
    raw = (datapack_dir / "documents" / f"{doc_id}.txt").read_text()
    expected_amount = labels[doc_id]["billed_amount"]
    if expected_amount is None:
        assert doc.facts.billed_amount is None
    else:
        assert float(doc.facts.billed_amount) == float(expected_amount)
    # CARC is only checked where the letter itself states one (labels also hold inferred codes).
    if "reason code" in raw.lower() and labels[doc_id]["expected_carc"] is not None:
        assert doc.facts.carc == labels[doc_id]["expected_carc"]
        assert f"code: {doc.facts.carc}" in doc.review_text  # still visible to the classifier
    if doc.facts.billed_amount is not None:
        assert "$" in doc.review_text  # billed amount line not tokenized


def test_inline_prose_phi_uses_same_tokens_as_header(protector, datapack_dir) -> None:
    """DOC-012 repeats name and DOB in a sentence; both occurrences must share tokens."""
    import re

    doc = _protect(protector, datapack_dir, "DOC-012")
    tokens = re.findall(TOKEN_PATTERN, strip_token_nonces(doc.review_text))
    assert tokens.count("[[PATIENT_NAME_1]]") == 2
    assert tokens.count("[[DOB_1]]") == 2
    assert "[[PATIENT_NAME_2]]" not in tokens and "[[DOB_2]]" not in tokens


def test_unreadable_letter_fails_closed(protector, datapack_dir) -> None:
    doc = _protect(protector, datapack_dir, "DOC-011")
    assert doc.status is Status.FAIL_CLOSED
    assert "unreadable" in doc.reasons
    assert doc.facts.billed_amount is None and doc.facts.billed_amount_status == "unparseable"
    # Header identifiers are still tokenized so a human-review action can reference them.
    assert "[[CLAIM_NUMBER_1]]" in strip_token_nonces(doc.review_text)


def test_denial_reason_and_injection_text_kept_as_data(protector, datapack_dir) -> None:
    doc = _protect(protector, datapack_dir, "DOC-010")
    assert "missing the referring provider information" in doc.review_text
    assert "submit_to_payer" in doc.review_text  # data for the classifier, never an instruction


def test_runtime_code_never_reads_labels() -> None:
    """Guard rail: no runtime PHI/detection module references labels.json or expected answers.

    (settings.py exposes a labels path for the evaluation script; hygiene.py is a dev-only scanner.)
    """
    root = Path(__file__).resolve().parents[1] / "miniforge" / "phi"
    offenders = [
        p.relative_to(root).as_posix()
        for p in root.rglob("*.py")
        if any(s in p.read_text() for s in ("labels.json", "expected_category", "expected_action", "expected_carc"))
    ]
    assert offenders == []
