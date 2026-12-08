import json
import subprocess
from datetime import date
from pathlib import Path

import pytest

from miniforge.hygiene import KnownValues, dates_in, scan_content, scan_history, scan_paths


@pytest.fixture
def known(tmp_path: Path) -> KnownValues:
    path = tmp_path / "values.json"
    path.write_text(json.dumps({"labels": [{"phi": {"patient_name": "Test Patient Quillon",
                                                    "member_id": "ZZ-MBR-0042", "date_of_birth": "1950-01-02",
                                                    "claim_number": "QX-7731-0099"}}]}))
    return KnownValues.from_labels(path)


def test_known_values_detected_with_variants(known: KnownValues) -> None:
    assert scan_content("a.md", "ref zzmbr0042", known)[0].kind == "known_phi_value"
    assert scan_content("a.md", "Quillon was here", known)[0].kind == "known_phi_name_part"
    assert scan_content("a.md", "the alphanumeric quillonish word", known) == []  # whole-word parts only
    assert scan_content("a.md", "test patient template words", known) == []


@pytest.mark.parametrize("text, kind", [
    ("key = 'sk-ant-" + "a" * 30 + "'", "secret:anthropic_api_key"),
    ("-----BEGIN RSA " + "PRIVATE KEY-----", "secret:private_key"),  # split so this file holds no key header
    ("AKIA" + "B" * 16, "secret:aws_access_key"),
    ('api_key = "' + "x" * 30 + '"', "secret:generic_secret_assignment"),
])
def test_secrets_detected(text: str, kind: str) -> None:
    assert kind in [f.kind for f in scan_content("x.py", text, None)]


def test_findings_never_contain_values(known: KnownValues) -> None:
    findings = scan_content("a.md", "ZZ-MBR-0042 and Quillon", known)
    assert all("Quillon" not in repr(f) and "0042" not in repr(f) for f in findings)
    assert "Quillon" not in repr(known)


@pytest.mark.parametrize("path, bad", [
    ("documents/DOC-001.txt", True), ("labels.json", True), ("config/agents.yaml", True),
    ("data/vault.db", True), ("logs/audit.jsonl", True), (".env", True), (".env.local", True),
    ("outbox/a.json", True), ("brief.pdf", True), (".env.example", False), ("backend/miniforge/models/config.py", False),
    ("planning/PRD.md", False), ("frontend/src/app/documents/page.tsx", False), ("backend/miniforge/api/data.py", False),
    ("frontend/node_modules/x/index.js", True), ("frontend/.next/build", True),
])
def test_forbidden_paths(path: str, bad: bool) -> None:
    assert bool(scan_paths([path])) is bad


def test_lockfiles_skip_known_value_check_but_not_secrets(known: KnownValues) -> None:
    text = '"@pkg/core": "^2.0.0-quillon.3"'  # version string colliding with a name part
    assert scan_content("frontend/package-lock.json", text, known) == []
    assert scan_content("frontend/src/app/page.tsx", text, known)[0].kind == "known_phi_name_part"
    assert scan_content("frontend/package-lock.json", "AKIA" + "B" * 16, known)[0].kind == "secret:aws_access_key"


@pytest.mark.parametrize("text", [
    "1950-01-02", "01/02/1950", "1/2/1950", "01-02-50", "1950/01/02", "19500102", "01021950",
    "January 2, 1950", "Jan 2nd 1950", "2 January 1950", "2nd of Jan, 1950", "02-Jan-50", "jan. 2, 1950",
    "02.01.1950",  # day-first reading of the same date
])
def test_known_date_detected_in_any_format(known: KnownValues, text: str) -> None:
    assert "known_phi_date" in [f.kind for f in scan_content("a.md", f"born {text} per chart", known)]


@pytest.mark.parametrize("text", ["1950-01-03", "03/01/1951", "Feb 1, 1950", "version 1.2.19", "19500132"])
def test_other_dates_not_flagged(known: KnownValues, text: str) -> None:
    assert "known_phi_date" not in [f.kind for f in scan_content("a.md", text, known)]


def test_dates_in_yields_both_readings_of_ambiguous_numeric_dates() -> None:
    assert {date(1950, 3, 4), date(1950, 4, 3)} <= set(dates_in("03/04/1950"))
    assert list(dates_in("13/13/1950")) == []


def test_identifier_core_without_prefix_detected(known: KnownValues) -> None:
    kinds = [f.kind for f in scan_content("a.md", "claim 7731 0099 resubmitted", known)]
    assert "known_phi_id_core" in kinds
    # short cores (prefix-only identifiers like ZZ-MBR-0042) are not searched on their own
    assert scan_content("a.md", "MBR#00423", known) == []


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
                   cwd=repo, check=True, capture_output=True)


def test_history_mode_finds_values_removed_from_head_and_in_commit_messages(tmp_path: Path, known: KnownValues) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "notes.md").write_text("example 01/02/1950\n")
    _git(repo, "add", "notes.md")
    _git(repo, "commit", "-q", "-m", "add notes")
    (repo / "notes.md").write_text("example 07/19/1948\n")
    _git(repo, "commit", "-q", "-am", "remove Quillon")
    _git(repo, "tag", "v1")
    scanned, findings = scan_history(repo, known)
    kinds = {(f.path.split("@")[0].split(":")[0], f.kind) for f in findings}
    assert ("notes.md", "known_phi_date") in kinds          # old blob, no longer at HEAD
    assert ("commit", "known_phi_name_part") in kinds       # commit message
    assert scanned >= 4
    assert all("Quillon" not in repr(f) and "1950" not in repr(f) for f in findings)
