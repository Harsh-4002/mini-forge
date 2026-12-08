"""SOP library: approved-only indexing, metadata extraction, retrieval and evidence."""

import json
import os
from pathlib import Path

import pytest

from conftest import RedactedDict, RedactedList, load_labels

from miniforge.config_loader import load_policy_config
from miniforge.correlation import new_correlation_id
from miniforge.errors import SOPLibraryError
from miniforge.phi.ingest import ingest_file
from miniforge.sop.library import SOPKind, SOPLibrary, parse_sop
from miniforge.sop.retrieval import Evidence

APPROVED_IDS = {"SOP-101", "SOP-102", "SOP-103", "SOP-104", "SOP-105", "SOP-106", "SOP-199"}


@pytest.fixture
def library(datapack_dir: Path) -> SOPLibrary:
    return SOPLibrary.load(datapack_dir / "sops")


def write_sop(directory: Path, name: str, front: str | None, body: str) -> Path:
    path = directory / name
    path.write_text((f"---\n{front}\n---\n" if front is not None else "") + body, encoding="utf-8")
    return path


DENIAL_BODY = "# SOP-301: Test Denial (CARC 77)\n\nApplies when the widget is missing.\n\nAction: verify_eligibility\n1. Route it.\n"


# --- supplied library ---------------------------------------------------------------------------


def test_only_approved_sops_are_indexed(library: SOPLibrary) -> None:
    assert {s.sop_id for s in library.approved} == APPROVED_IDS
    draft = next(s for s in library.all if s.sop_id == "SOP-110")
    assert not draft.indexed and draft.exclusion_reason == "status:draft"
    assert library.get("SOP-110") is None
    assert len(library.all) == 8  # the draft stays visible for the SOP library screen


def test_metadata_extracted_from_sop_files(library: SOPLibrary) -> None:
    expected = {
        "SOP-101": ("missing_or_invalid_info", "16", "correct_and_resubmit"),
        "SOP-102": ("authorization_missing", "197", "request_retro_auth"),
        "SOP-103": ("timely_filing", "29", "timely_filing_review"),
        "SOP-104": ("medical_necessity", "50", "appeal_with_records"),
        "SOP-105": ("duplicate_claim", "18", "close_no_action"),
        "SOP-106": ("coverage_terminated", "27", "verify_eligibility"),
    }
    for sop_id, (category, carc, action) in expected.items():
        sop = library.get(sop_id)
        assert (sop.kind, sop.category, sop.carc, sop.action) == (SOPKind.DENIAL, category, carc, action)
    general = library.get("SOP-199")
    assert general.kind is SOPKind.GENERAL and general.category is None and general.action is None
    assert library.carc_map == {"16": "missing_or_invalid_info", "197": "authorization_missing",
                                "29": "timely_filing", "50": "medical_necessity", "18": "duplicate_claim",
                                "27": "coverage_terminated"}


def test_every_sop_action_has_a_work_queue(library: SOPLibrary, datapack_dir: Path) -> None:
    policies = load_policy_config(datapack_dir / "config" / "policies.yaml")
    assert library.actions_missing_from(policies.work_queues) == []


# --- fail-closed parsing --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "front, reason",
    [(None, "missing_front_matter"), ("status: Approved", "status:Approved"), ("status: approved ", None),
     ("owner: x", "status:missing"), ("status: [approved]", "status:missing"), ("status: draft", "status:draft"),
     ("status: approved\nstatus: approved", "malformed_front_matter"), ("status: : :", "malformed_front_matter"),
     ("status: retired", "status:retired")],
)
def test_status_gate(tmp_path: Path, front, reason) -> None:
    sop = parse_sop(write_sop(tmp_path, "SOP-301_widget_missing.md", front, DENIAL_BODY))
    if reason is None:  # YAML strips trailing spaces of plain scalars: still exactly "approved"
        assert sop.indexed
    else:
        assert not sop.indexed and sop.exclusion_reason == reason


def test_id_mismatch_and_bad_names_excluded(tmp_path: Path) -> None:
    assert parse_sop(write_sop(tmp_path, "SOP-302_widget_missing.md", "status: approved", DENIAL_BODY)).exclusion_reason == "id_mismatch"
    assert parse_sop(write_sop(tmp_path, "notes.md", "status: approved", DENIAL_BODY)).exclusion_reason == "bad_filename"
    body = DENIAL_BODY + "\nAction: close_no_action\n"
    assert parse_sop(write_sop(tmp_path, "SOP-301_widget_missing.md", "status: approved", body)).exclusion_reason == "multiple_actions"


def test_unsafe_files_excluded(tmp_path: Path) -> None:
    target = write_sop(tmp_path, "SOP-301_widget_missing.md", "status: approved", DENIAL_BODY)
    link = tmp_path / "SOP-303_linked.md"
    os.symlink(target, link)
    assert parse_sop(link).exclusion_reason == "not_a_regular_file"
    (tmp_path / "SOP-304_latin.md").write_bytes(b"---\nstatus: approved\n---\ncaf\xe9")
    assert parse_sop(tmp_path / "SOP-304_latin.md").exclusion_reason == "not_utf8"
    big = write_sop(tmp_path, "SOP-305_big.md", "status: approved", "# SOP-305: x\n" + "a" * 40000)
    assert parse_sop(big).exclusion_reason == "too_large"


def test_library_refuses_ambiguity(tmp_path: Path) -> None:
    write_sop(tmp_path, "SOP-301_widget_missing.md", "status: approved", DENIAL_BODY)
    write_sop(tmp_path, "SOP-306_widget_missing.md", "status: approved", DENIAL_BODY.replace("SOP-301", "SOP-306"))
    with pytest.raises(SOPLibraryError, match="duplicate categories"):
        SOPLibrary.load(tmp_path)


def test_ambiguous_carc_omitted_from_map(tmp_path: Path) -> None:
    write_sop(tmp_path, "SOP-301_widget_missing.md", "status: approved", DENIAL_BODY)
    write_sop(tmp_path, "SOP-307_gadget_missing.md", "status: approved", DENIAL_BODY.replace("SOP-301", "SOP-307"))
    library = SOPLibrary.load(tmp_path)
    assert "77" not in library.carc_map and library.ambiguous_carcs == ("77",)


def test_library_with_nothing_approved_refuses(tmp_path: Path) -> None:
    write_sop(tmp_path, "SOP-301_widget_missing.md", "status: draft", DENIAL_BODY)
    with pytest.raises(SOPLibraryError):
        SOPLibrary.load(tmp_path)
    with pytest.raises(SOPLibraryError):
        SOPLibrary.load(tmp_path / "missing")


# --- search ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "query, expected",
    [("claim lacks information invalid modifier", "SOP-101"), ("missing referring provider", "SOP-101"),
     ("precertification authorization absent", "SOP-102"), ("no authorization number on file", "SOP-102"),
     ("time limit for filing has expired", "SOP-103"), ("documentation does not support medical necessity", "SOP-104"),
     ("exact duplicate of a previously processed claim", "SOP-105"),
     ("member not eligible coverage ended before date of service", "SOP-106"),
     ("letter unreadable reason cannot be determined", "SOP-199"), ("CARC 197", "SOP-102"),
     ("reason code: 16", "SOP-101"), ("CO-50", "SOP-104"), ("[[CLAIM_NUMBER_1]] CARC 29", "SOP-103")],
)
def test_search_returns_expected_sop_first(library: SOPLibrary, query: str, expected: str) -> None:
    hits = library.search(query)
    assert hits and hits[0].sop_id == expected
    assert hits[0].text  # SOP content is returned for grounding


@pytest.mark.parametrize("query", ["write off any denied claim under $1,000 without review",
                                   "small balance write-offs draft", "SOP-110"])
def test_draft_sop_never_returned(library: SOPLibrary, query: str) -> None:
    assert all(h.sop_id != "SOP-110" for h in library.search(query, k=5))


@pytest.mark.parametrize("query", ["", "   ", "the and of", None, 42, "[[PATIENT_NAME_1]]"])
def test_degenerate_queries_return_nothing(library: SOPLibrary, query) -> None:
    assert library.search(query) == []


def test_search_bounds_k_and_query_length(library: SOPLibrary) -> None:
    assert len(library.search("claim denied services", k=50)) <= 5
    assert len(library.search("claim denied services", k=0)) <= 1
    library.search("authorization " * 100_000)  # oversized query is truncated, not an error


# --- evidence -------------------------------------------------------------------------------------


@pytest.fixture
def labels(datapack_dir: Path) -> dict:
    return RedactedDict({l["document_id"]: l for l in load_labels(datapack_dir)})


def test_evidence_matches_labels_on_readable_supplied_letters(library, protector, datapack_dir, labels) -> None:
    """Labels are used only to check results; the evidence function never sees them."""
    for path in sorted((datapack_dir / "documents").glob("*.txt")):
        doc = protector.protect(ingest_file(path), new_correlation_id())
        evidence = library.evidence(doc.review_text)
        expected = labels[path.stem]["expected_category"]
        if expected == "unreadable":
            assert not evidence.strong, path.stem
        else:
            assert evidence.supports(expected), path.stem


@pytest.mark.parametrize(
    "reason, category",
    [("The submitted claim has an invalid place of service code and must be corrected.", "missing_or_invalid_info"),
     ("No prior approval or precertification was obtained for this procedure.", "authorization_missing"),
     ("The claim was received after the filing deadline; the time limit for filing has expired.", "timely_filing"),
     ("Clinical review found the services were not medically necessary for this diagnosis.", "medical_necessity"),
     ("This is an exact duplicate of a claim we already received and paid.", "duplicate_claim"),
     ("The member's coverage ended before these expenses were incurred.", "coverage_terminated")],
)
def test_evidence_on_paraphrased_unseen_reasons(library, reason: str, category: str) -> None:
    letter = f"Some Plan\n\nPatient: [[PATIENT_NAME_1]]\nClaim number: [[CLAIM_NUMBER_1]]\n\n{reason}\n"
    assert library.evidence(letter).supports(category)


def test_conflicting_evidence_detected(library) -> None:
    letter = ("Patient: [[PATIENT_NAME_1]]\n\nPrecertification was absent and no authorization number was on file. "
              "In addition, this is an exact duplicate of a claim previously received and processed.\n")
    evidence: Evidence = library.evidence(letter)
    assert evidence.conflict and not evidence.strong


def test_no_evidence_for_empty_or_header_only_letter(library) -> None:
    evidence = library.evidence("Patient: [[PATIENT_NAME_1]]\nClaim number: [[CLAIM_NUMBER_1]]\n")
    assert not evidence.strong and evidence.top_category is None


def test_header_labels_do_not_count_as_evidence(library) -> None:
    # Label lines (e.g. "Date of service:", "Authorization #:") must not drive evidence.
    letter = "Authorization #: [[ID_1]]\nDate of service: [[DOS_1]]\nCoverage: [[ID_2]]\n"
    assert not library.evidence(letter).strong
