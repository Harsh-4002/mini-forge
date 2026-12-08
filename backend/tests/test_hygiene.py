import json
from pathlib import Path

import pytest

from miniforge.hygiene import KnownValues, scan_content, scan_paths


@pytest.fixture
def known(tmp_path: Path) -> KnownValues:
    path = tmp_path / "values.json"
    path.write_text(json.dumps({"labels": [{"phi": {"patient_name": "Test Patient Quillon",
                                                    "member_id": "ZZ-MBR-0042", "date_of_birth": "1950-01-02"}}]}))
    return KnownValues.from_labels(path)


def test_known_values_detected_with_variants(known: KnownValues) -> None:
    assert scan_content("a.md", "ref zzmbr0042", known)[0].kind == "known_phi_value"
    assert scan_content("a.md", "Quillon was here", known)[0].kind == "known_phi_value"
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
    assert scan_content("frontend/src/app/page.tsx", text, known)[0].kind == "known_phi_value"
    assert scan_content("frontend/package-lock.json", "AKIA" + "B" * 16, known)[0].kind == "secret:aws_access_key"
