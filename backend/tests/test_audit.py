import json
import stat
from pathlib import Path

import pytest
from pydantic import ValidationError

from miniforge.audit import (
    GENESIS_HASH,
    AuditEventType,
    AuditLogger,
    KnownValueGuard,
    PatternGuard,
    compute_hash,
    verify_chain,
)
from miniforge.correlation import new_batch_id, new_correlation_id
from miniforge.errors import AuditIntegrityError, AuditPHIViolation

E = AuditEventType


def _lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines()


def _log_three(logger: AuditLogger) -> str:
    corr = new_correlation_id()
    logger.log(E.DOCUMENT_LOADED, correlation_id=corr, document_id="DOC-001", data={"sha256": "ab" * 32})
    logger.log(E.PHI_TOKENIZED, correlation_id=corr, document_id="DOC-001", step=1,
               data={"counts": {"claim_number": 1, "patient_name": 2}})
    logger.log(E.POLICY_DECISION, correlation_id=corr, document_id="DOC-001", step=2,
               data={"tool": "draft_appeal", "effect": "deny", "sop_id": "SOP-104",
                     "detokenized": [], "token": "[[CLAIM_NUMBER_1]]"})
    return corr


# --- structure -----------------------------------------------------------------------


def test_events_are_chained_and_verifiable(audit_path: Path) -> None:
    logger = AuditLogger(audit_path)
    corr = _log_three(logger)
    records = [json.loads(line) for line in _lines(audit_path)]

    assert len(records) == 3
    assert records[0]["prev_hash"] == GENESIS_HASH
    for prev, cur in zip(records, records[1:]):
        assert cur["prev_hash"] == prev["hash"]
    assert all(r["hash"] == compute_hash(r) for r in records)
    assert all(r["correlation_id"] == corr for r in records)
    result = verify_chain(audit_path)
    assert result.ok and result.events == 3


@pytest.mark.parametrize("corr", ["", "abc", None, "12345678-1234-1234-1234-123456789012"])
def test_correlation_id_required_and_validated(audit_path: Path, corr) -> None:
    logger = AuditLogger(audit_path)
    with pytest.raises(ValidationError):
        logger.log(E.MODEL_CALL, correlation_id=corr)
    assert not audit_path.exists() or audit_path.read_text() == ""


def test_batch_id_validated(audit_path: Path) -> None:
    with pytest.raises(ValidationError):
        AuditLogger(audit_path).log(E.BATCH_STARTED, correlation_id=new_batch_id(), batch_id="batch-1")


def test_file_is_owner_only(audit_path: Path) -> None:
    AuditLogger(audit_path).log(E.BATCH_STARTED, correlation_id=new_batch_id())
    assert stat.S_IMODE(audit_path.stat().st_mode) == 0o600


def test_reopen_continues_chain(audit_path: Path) -> None:
    _log_three(AuditLogger(audit_path))
    AuditLogger(audit_path).log(E.BATCH_COMPLETED, correlation_id=new_batch_id())
    result = verify_chain(audit_path)
    assert result.ok and result.events == 4


# --- tamper evidence -----------------------------------------------------------------


def test_edited_line_detected(audit_path: Path) -> None:
    _log_three(AuditLogger(audit_path))
    lines = _lines(audit_path)
    record = json.loads(lines[1])
    record["data"]["counts"]["patient_name"] = 0
    lines[1] = json.dumps(record)
    audit_path.write_text("\n".join(lines) + "\n")
    result = verify_chain(audit_path)
    assert not result.ok and result.first_bad_line == 2 and result.reason == "hash mismatch"


def test_deleted_line_detected(audit_path: Path) -> None:
    _log_three(AuditLogger(audit_path))
    lines = _lines(audit_path)
    del lines[1]
    audit_path.write_text("\n".join(lines) + "\n")
    result = verify_chain(audit_path)
    assert not result.ok and result.first_bad_line == 2 and result.reason == "broken link"


def test_logger_refuses_to_append_to_broken_chain(audit_path: Path) -> None:
    _log_three(AuditLogger(audit_path))
    with audit_path.open("a") as fh:
        fh.write("not json\n")
    with pytest.raises(AuditIntegrityError):
        AuditLogger(audit_path)


# --- safe data constraints -------------------------------------------------------------


@pytest.mark.parametrize(
    "data",
    [
        {"Bad-Key": 1},
        {"text": "x" * 513},
        {"items": list(range(101))},
        {"a": {"b": {"c": {"d": 1}}}},
        {"obj": object()},
        {"blob": b"bytes"},
    ],
)
def test_unsafe_data_shapes_rejected(audit_path: Path, data: dict) -> None:
    with pytest.raises((ValidationError, AuditPHIViolation)):
        AuditLogger(audit_path).log(E.MODEL_CALL, correlation_id=new_correlation_id(), data=data)
    assert not audit_path.exists() or audit_path.read_text() == ""


def test_unsafe_document_id_rejected(audit_path: Path) -> None:
    with pytest.raises(ValidationError):
        AuditLogger(audit_path).log(E.DOCUMENT_LOADED, correlation_id=new_correlation_id(),
                                    document_id="../etc/passwd")


# --- PHI write guard (synthetic values only) -----------------------------------------


@pytest.mark.parametrize(
    "value, kind",
    [
        ("born 1999-12-31", "date"),
        ("dos 12/31/1999", "date"),
        ("seen on March 3, 1999", "date"),
        ("on 3rd March 1999", "date"),
        ("ssn 078-05-1120", "ssn"),
        ("call (555) 010-0199", "phone"),
        ("mail jane.roe@example.org", "email"),
        ("member ZZ-MBR-9911", "identifier"),
        ("claim ABC12345", "identifier"),
        ("acct 99887766", "long_number"),
    ],
)
def test_pattern_guard_rejects_identifier_shaped_values(audit_path: Path, value: str, kind: str) -> None:
    logger = AuditLogger(audit_path)
    with pytest.raises(AuditPHIViolation) as exc:
        logger.log(E.TOOL_EXECUTED, correlation_id=new_correlation_id(), data={"note": value})
    assert kind in exc.value.finding_types
    assert value not in str(exc.value)  # the violation message never echoes the value
    assert not audit_path.exists() or audit_path.read_text() == ""


@pytest.mark.parametrize(
    "value",
    ["SOP-104", "DOC-012", "[[CLAIM_NUMBER_1]]", "route_to_work_queue", "Billing Corrections",
     "appeal_with_records", "ab" * 32, "f47ac10b-58cc-4372-a567-0e02b2c3d479",
     "12345678-58cc-4372-a567-0e02b2c3d479", "CARC 197"],
)
def test_pattern_guard_allows_operational_values(value: str) -> None:
    assert PatternGuard().findings(value) == []


def test_guard_scans_nested_values_and_keys(audit_path: Path) -> None:
    logger = AuditLogger(audit_path)
    with pytest.raises(AuditPHIViolation):
        logger.log(E.TOOL_EXECUTED, correlation_id=new_correlation_id(),
                   data={"fields": [{"value": "1999-12-31"}]})


def test_known_value_guard_with_variants(audit_path: Path) -> None:
    secret_values = ["Jane Q Roe", "ZZ-MBR-0042"]
    logger = AuditLogger(audit_path, guards=[KnownValueGuard(lambda: secret_values)])
    for text in ["jane q roe", "Ref zz mbr 0042", "ZZMBR0042"]:
        with pytest.raises(AuditPHIViolation) as exc:
            logger.log(E.TOOL_EXECUTED, correlation_id=new_correlation_id(), data={"note": text})
        assert exc.value.finding_types == ["known_sensitive_value"]
    logger.log(E.TOOL_EXECUTED, correlation_id=new_correlation_id(), data={"note": "[[PATIENT_NAME_1]]"})
    assert verify_chain(audit_path).events == 1


def test_default_guard_rejects_every_labelled_phi_value(audit_path: Path, labels_phi_values: list[str]) -> None:
    """Every labels.json PHI value is refused by the pattern guard and/or a known-value guard."""
    logger = AuditLogger(audit_path, guards=[PatternGuard(), KnownValueGuard(lambda: labels_phi_values)])
    rejected = 0
    for value in labels_phi_values:
        with pytest.raises(AuditPHIViolation):
            logger.log(E.TOOL_EXECUTED, correlation_id=new_correlation_id(), data={"note": f"x {value} y"})
        rejected += 1
    assert rejected == len(labels_phi_values) > 0
    assert not audit_path.exists() or audit_path.read_text() == ""


def test_pattern_guard_alone_catches_labelled_dates_and_ids(labels_phi_values: list[str]) -> None:
    """Names need the vault/NER guards (Block 1); dates and identifiers are caught by patterns."""
    guard = PatternGuard()
    non_name = [v for v in labels_phi_values if any(ch.isdigit() for ch in v)]
    assert non_name and all(guard.findings(v) for v in non_name)


def test_interleaved_loggers_keep_one_valid_chain(audit_path: Path) -> None:
    """Several loggers on one file (API + batch runtime, or CLI + API) must not fork the chain."""
    first, second = AuditLogger(audit_path), AuditLogger(audit_path)
    for i in range(10):
        (first if i % 2 else second).log(E.MODEL_CALL, correlation_id=new_correlation_id(), data={"i": i})
    result = verify_chain(audit_path)
    assert result.ok and result.events == 10


def test_threads_share_one_valid_chain(audit_path: Path) -> None:
    import threading

    loggers = [AuditLogger(audit_path) for _ in range(4)]

    def work(logger: AuditLogger) -> None:
        for _ in range(25):
            logger.log(E.TOOL_REQUESTED, correlation_id=new_correlation_id(), data={"tool": "search_sop"})

    threads = [threading.Thread(target=work, args=(lg,)) for lg in loggers]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    result = verify_chain(audit_path)
    assert result.ok and result.events == 100


def test_append_refused_after_tampering_with_last_record(audit_path: Path) -> None:
    logger = AuditLogger(audit_path)
    logger.log(E.BATCH_STARTED, correlation_id=new_batch_id())
    with audit_path.open("a") as fh:
        fh.write('{"forged": true}\n')
    with pytest.raises(AuditIntegrityError):
        logger.log(E.BATCH_COMPLETED, correlation_id=new_batch_id())
