"""Ingest, parser, tokenizer, NER failure modes, residual scanner and audit guards."""

import os
from pathlib import Path

import pytest

from conftest import leak_count
from miniforge.audit import AuditEventType, AuditLogger
from miniforge.correlation import new_correlation_id
from miniforge.errors import AuditPHIViolation, IngestError, NerUnavailableError
from miniforge.phi.guards import NerGuard, VaultValueGuard, build_audit_guards
from miniforge.phi.ingest import MAX_DOCUMENT_BYTES, ingest_bytes, ingest_file
from miniforge.phi.ner import NerEngine
from miniforge.phi.parser import parse_billed_amount, parse_carc
from miniforge.phi.protector import PHIProtector, Status
from miniforge.phi.residual import scan
from miniforge.phi.tokenizer import assign_tokens, parse_date, resolve_overlaps
from miniforge.phi.types import Layer, PHIType, Span

LETTER = "Plan A\n\nPatient: Rosalind Pemberton\nClaim number: RP-5531-02\n\nThe claim lacks information.\n"


# --- ingest & filenames -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "data, reason",
    [(b"", "empty"), (b"   \n\t", "empty"), (b"abc\x00def", "binary"), (b"\xff\xfe\x00bad", "binary"),
     (b"caf\xe9 latin-1", "not_utf8"), (b"x" * (MAX_DOCUMENT_BYTES + 1), "too_large"),
     (bytes(range(1, 32)) * 20, "binary")],
)
def test_malformed_input_rejected(data: bytes, reason: str) -> None:
    with pytest.raises(IngestError) as exc:
        ingest_bytes(data)
    assert exc.value.reason == reason


def test_phi_filename_never_exposed(tmp_path: Path) -> None:
    path = tmp_path / "Rosalind_Pemberton_DOB_1961-04-02.txt"
    path.write_text(LETTER)
    doc = ingest_file(path)
    for rendered in (doc.document_id, repr(doc), str(doc)):
        assert leak_count(rendered, ["Rosalind", "Pemberton", "1961-04-02"]) == 0
    assert doc.document_id.startswith("doc-")
    assert "Rosalind" not in repr(doc) and "lacks information" not in repr(doc)  # content hidden too


def test_ingest_errors_never_include_paths(tmp_path: Path) -> None:
    target = tmp_path / "Rosalind_Pemberton.txt"
    target.write_text(LETTER)
    link = tmp_path / "Pemberton_link.txt"
    os.symlink(target, link)
    for path in (link, tmp_path / "Pemberton_missing.txt"):
        with pytest.raises(IngestError) as exc:
            ingest_file(path)
        assert "Pemberton" not in str(exc.value)


def test_document_ids_are_random() -> None:
    ids = {ingest_bytes(LETTER.encode()).document_id for _ in range(50)}
    assert len(ids) == 50


# --- parser -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text, value, status",
    [("Billed amount: $1,850.00", "1850.00", "parsed"), ("Billed amount: 640", "640", "parsed"),
     ("Total charges: $12,800.00", "12800.00", "parsed"), ("Billed amount: $###", None, "unparseable"),
     ("Billed amount: $100.00\nBilled amount: $200.00", None, "unparseable"), ("No amount here", None, "absent")],
)
def test_billed_amount(text: str, value, status: str) -> None:
    amount, got_status = parse_billed_amount(text)
    assert got_status == status
    assert (str(amount) if amount is not None else None) == value


@pytest.mark.parametrize(
    "text, code, status",
    [("Claim adjustment reason code: 16", "16", "parsed"), ("CARC 197 applies", "197", "parsed"),
     ("Group/reason CO-50", "50", "parsed"), ("reason code: 16 ... CARC 29", None, "conflict"),
     ("nothing", None, "absent")],
)
def test_carc(text: str, code, status: str) -> None:
    assert parse_carc(text) == (code, status)


# --- tokenizer ---------------------------------------------------------------------------------


def test_overlaps_merge_to_union_with_highest_priority() -> None:
    spans = [Span(0, 10, PHIType.PERSON, Layer.NER), Span(5, 20, PHIType.PATIENT_NAME, Layer.LABEL),
             Span(18, 25, PHIType.DATE, Layer.PATTERN), Span(30, 35, PHIType.ID, Layer.PATTERN)]
    merged = resolve_overlaps(spans)
    assert [(s.start, s.end, s.type) for s in merged] == [(0, 25, PHIType.PATIENT_NAME), (30, 35, PHIType.ID)]


def test_token_assignment_is_consistent_and_typed() -> None:
    text = "AB-1 x ab 1 y AB-2"
    spans = [Span(0, 4, PHIType.ID, Layer.PATTERN), Span(7, 11, PHIType.ID, Layer.PATTERN),
             Span(14, 18, PHIType.ID, Layer.PATTERN)]
    result = assign_tokens(text, spans, nonce="0a1b2c3d")
    assert result.tokenized_text == "[[ID_1_0a1b2c3d]] x [[ID_1_0a1b2c3d]] y [[ID_2_0a1b2c3d]]"
    assert "AB-1" not in repr(result)


@pytest.mark.parametrize("a, b", [("1957-09-23", "09/23/1957"), ("September 23, 1957", "23 Sep 1957"),
                                  ("19570923", "1957/09/23")])
def test_dates_canonicalise(a: str, b: str) -> None:
    assert parse_date(a) == parse_date(b) is not None


# --- NER failure modes: always fail closed -------------------------------------------------------


def test_ner_initialisation_failure_raises_without_details() -> None:
    def broken_factory():
        raise OSError("model missing at /secret/path/Rosalind")

    with pytest.raises(NerUnavailableError) as exc:
        NerEngine(engine_factory=broken_factory)
    assert "Rosalind" not in str(exc.value) and exc.value.__cause__ is None


def test_ner_unavailable_means_every_document_fails_closed(vault) -> None:
    doc = PHIProtector(vault, None).protect(ingest_bytes(LETTER.encode()), new_correlation_id())
    assert doc.status is Status.FAIL_CLOSED
    assert "ner_unavailable" in doc.reasons


class _ExplodingEngine:
    def analyze(self, **_):
        raise RuntimeError("analysis crashed on Rosalind Pemberton")


def test_ner_runtime_failure_fails_closed(vault) -> None:
    ner = NerEngine(engine_factory=_ExplodingEngine)
    doc = PHIProtector(vault, ner).protect(ingest_bytes(LETTER.encode()), new_correlation_id())
    assert doc.status is Status.FAIL_CLOSED
    assert "ner_error" in doc.reasons and "residual:ner_error" in doc.reasons
    assert leak_count(repr(doc), ["Rosalind", "Pemberton"]) == 0


# --- residual scanner ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "leftover, finding",
    [("born 1999-12-31", "date_numeric"), ("seen March 3", "date_month_name"), ("SSN 078 05 1120", "ssn_like"),
     ("call 312.555.0187", "phone_like"), ("mail a@b.test", "email_like"), ("see www.example.test", "url_like"),
     ("Mr. Pemberton called", "honorific_name"), ("Patient: Rosalind Pemberton", "labelled_value"),
     ("member QX77812", "alphanumeric_identifier"), ("acct 88412290", "long_number"),
     ("lives at 12 Elm Street", "street_address")],
)
def test_residual_scanner_catches_leftovers(ner, leftover: str, finding: str) -> None:
    report = scan(f"Notice.\n{leftover}\nThe claim is denied.", ner=ner)
    assert finding in report.findings


def test_residual_scanner_catches_known_values_and_name_parts(ner) -> None:
    known = [(PHIType.PATIENT_NAME, "Rosalind Pemberton"), (PHIType.CLAIM_NUMBER, "RP-5531-02")]
    assert scan("Ref rp 5531 02 is denied.", known_values=known, ner=ner).findings.get("known_value") == 1
    assert scan("We spoke with PEMBERTON today.", known_values=known, ner=ner).findings.get("known_value") == 1


def test_residual_scanner_clean_on_tokenized_text(ner) -> None:
    text = ("Patient: [[PATIENT_NAME_1]]\nClaim number: [[CLAIM_NUMBER_1]]\nBilled amount: $1,850.00\n"
            "Claim adjustment reason code: 197\nOutside the 90-day limit. Group code CO-16.\n")
    assert scan(text, ner=ner).clean


def test_residual_scanner_without_ner_is_a_finding() -> None:
    assert "ner_unavailable" in scan("[[PATIENT_NAME_1]] denied.", ner=None).findings


def test_residual_catches_what_detection_missed(vault, ner, monkeypatch) -> None:
    """Simulate a detection miss (L1-L3 return nothing): the independent scanner must catch it."""
    import miniforge.phi.protector as protector_module

    monkeypatch.setattr(protector_module, "detect_labels", lambda text: [])
    monkeypatch.setattr(protector_module, "detect_patterns", lambda text: [])
    monkeypatch.setattr(ner, "detect", lambda text: [])
    doc = PHIProtector(vault, ner).protect(ingest_bytes(LETTER.encode()), new_correlation_id())
    assert doc.status is Status.FAIL_CLOSED
    assert any(r.startswith("residual:") for r in doc.reasons)


# --- audit guards ------------------------------------------------------------------------------


def test_vault_backed_audit_guard(vault, tmp_path: Path) -> None:
    corr = new_correlation_id()
    vault.store(corr, "[[PATIENT_NAME_1]]", PHIType.PATIENT_NAME, "Rosalind Pemberton")
    logger = AuditLogger(tmp_path / "audit.jsonl", guards=[VaultValueGuard(vault)])
    with pytest.raises(AuditPHIViolation) as exc:
        logger.log(AuditEventType.TOOL_EXECUTED, correlation_id=corr, data={"note": "for rosalind pemberton"})
    assert "Rosalind" not in str(exc.value)
    logger.log(AuditEventType.TOOL_EXECUTED, correlation_id=corr, data={"note": "[[PATIENT_NAME_1]]"})


@pytest.mark.parametrize("note", ["Escalated by Bartholomew Cavendish yesterday", "Reviewed by Bartholomew Cavendish.",
                                  "Escalated to Priya Natarajan today", "contact jane.roe@example.test"])
def test_ner_audit_guard_blocks_unseen_names(ner, tmp_path: Path, note: str) -> None:
    logger = AuditLogger(tmp_path / "audit.jsonl", guards=[NerGuard(ner)])
    with pytest.raises(AuditPHIViolation):
        logger.log(AuditEventType.SECURITY_SIGNAL, correlation_id=new_correlation_id(), data={"note": note})


def test_full_guard_set_allows_operational_events(vault, ner, tmp_path: Path) -> None:
    logger = AuditLogger(tmp_path / "audit.jsonl", guards=build_audit_guards(vault, ner))
    corr = new_correlation_id()
    logger.log(AuditEventType.PHI_TOKENIZED, correlation_id=corr, document_id="doc-0123456789abcdef",
               data={"counts": {"patient_name": 2, "dob": 2}, "status": "safe", "reasons": []})
    logger.log(AuditEventType.POLICY_DECISION, correlation_id=corr,
               data={"tool": "route_to_work_queue", "effect": "allow", "sop_id": "SOP-102",
                     "work_queue": "Billing Corrections", "detokenized": ["claim_number", "date_of_service"]})
    logger.log(AuditEventType.TOOL_EXECUTED, correlation_id=corr, data={"work_queue": "Human Review"})


class _BrokenVault:
    def iter_all_values(self):
        from miniforge.errors import VaultDecryptionError

        raise VaultDecryptionError("x")


def test_guard_errors_block_the_write(tmp_path: Path) -> None:
    logger = AuditLogger(tmp_path / "audit.jsonl", guards=[VaultValueGuard(_BrokenVault())])
    with pytest.raises(AuditPHIViolation) as exc:
        logger.log(AuditEventType.MODEL_CALL, correlation_id=new_correlation_id(), data={"model": "m"})
    assert exc.value.finding_types == ["vault_guard_error"]
