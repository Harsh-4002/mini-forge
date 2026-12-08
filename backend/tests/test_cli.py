"""Batch runner CLI (`run.py`): unattended batch, input allowlist, refusals and PHI-free output."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import RedactedDict, RedactedList, load_labels, REPO_ROOT, leak_count
from miniforge.cli import EXIT_AGENT, EXIT_OK, EXIT_REFUSED, main
from miniforge.errors import InputNotAllowedError
from miniforge.paths import resolve_input_dir
from miniforge.settings import Settings


@pytest.fixture
def env(monkeypatch, tmp_path, datapack_dir, vault_key):
    runtime = tmp_path / "run"
    monkeypatch.setenv("MINIFORGE_DATA_DIR", str(datapack_dir))
    monkeypatch.setenv("MINIFORGE_RUNTIME_DIR", str(runtime))
    monkeypatch.setenv("MINIFORGE_VAULT_KEY", vault_key.get_secret_value())
    monkeypatch.setenv("MINIFORGE_PROVIDER", "mock")
    return runtime


@pytest.fixture
def labelled_values(datapack_dir) -> list[str]:
    labels = load_labels(datapack_dir)
    return RedactedList(v for l in labels for v in l["phi"].values())


def test_batch_runs_unattended(env, datapack_dir, capsys, labelled_values) -> None:
    code = main(["--input", str(datapack_dir / "documents")])
    out = capsys.readouterr()
    assert code == EXIT_OK
    assert out.out.count("] doc-") == 12 and "summary: letters=12" in out.out
    assert leak_count(out.out + out.err, labelled_values) == 0
    assert "DOC-0" not in out.out  # filenames are never printed
    results = list((env / "results").glob("*.json"))
    assert len(results) == 1 and json.loads(results[0].read_text())["summary"]["documents"] == 12


@pytest.mark.parametrize("target", ["config", "sops", "documents/../config", "/etc", "missing_dir"])
def test_input_outside_approved_roots_refused(env, datapack_dir, capsys, target) -> None:
    path = target if target.startswith("/") else str(datapack_dir / target)
    assert main(["--input", path]) == EXIT_REFUSED
    assert "--input refused" in capsys.readouterr().err
    assert not (env / "logs" / "audit.jsonl").exists()  # nothing ran


def test_uploads_root_accepted_and_symlink_escape_refused(env, tmp_path, datapack_dir, capsys) -> None:
    uploads = env / "uploads"
    (uploads / "batch1").mkdir(parents=True)
    shutil.copy(datapack_dir / "documents" / "DOC-002.txt", uploads / "batch1" / "letter.txt")
    assert main(["--input", str(uploads / "batch1"), "--quiet"]) == EXIT_OK
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    os.symlink(outside, uploads / "escape")
    assert main(["--input", str(uploads / "escape")]) == EXIT_REFUSED
    capsys.readouterr()


def test_unknown_agent_refused_and_audited(env, datapack_dir, capsys) -> None:
    assert main(["--input", str(datapack_dir / "documents"), "--agent", "rogue_agent"]) == EXIT_AGENT
    events = [json.loads(l) for l in (env / "logs" / "audit.jsonl").read_text().splitlines()]
    assert [e["event"] for e in events] == ["agent_refused"]
    assert "not in the approved catalogue" in capsys.readouterr().err


def test_missing_vault_key_refused(env, datapack_dir, monkeypatch, capsys) -> None:
    monkeypatch.setenv("MINIFORGE_VAULT_KEY", "")
    assert main(["--input", str(datapack_dir / "documents")]) == EXIT_REFUSED
    assert "MINIFORGE_VAULT_KEY" in capsys.readouterr().err


def test_invalid_settings_refused(env, datapack_dir, monkeypatch, capsys) -> None:
    monkeypatch.setenv("MINIFORGE_NER", "off")
    assert main(["--input", str(datapack_dir / "documents"), "--provider", "anthropic"]) == EXIT_REFUSED
    assert "invalid settings" in capsys.readouterr().err


def test_missing_data_pack_refused(env, tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("MINIFORGE_DATA_DIR", str(tmp_path / "nowhere"))
    assert main(["--input", str(tmp_path)]) == EXIT_REFUSED
    assert "data pack not found" in capsys.readouterr().err


def test_resolver_rejects_files_and_accepts_subdirs(tmp_path, datapack_dir) -> None:
    settings = Settings(data_dir=datapack_dir, runtime_dir=tmp_path)
    with pytest.raises(InputNotAllowedError) as exc:
        resolve_input_dir(datapack_dir / "documents" / "DOC-001.txt", settings)
    assert exc.value.reason == "not_a_directory"
    (tmp_path / "uploads" / "a" / "b").mkdir(parents=True)
    assert resolve_input_dir(tmp_path / "uploads" / "a" / "b", settings) == (tmp_path / "uploads" / "a" / "b").resolve()
    narrowed = Settings(data_dir=datapack_dir, runtime_dir=tmp_path, api_allowed_roots="documents")
    with pytest.raises(InputNotAllowedError):
        resolve_input_dir(tmp_path / "uploads" / "a", narrowed)


def test_run_py_end_to_end_subprocess(env, datapack_dir, labelled_values) -> None:
    proc = subprocess.run([sys.executable, str(REPO_ROOT / "run.py"), "--input", str(datapack_dir / "documents")],
                          capture_output=True, text=True, env=os.environ.copy(), cwd=env.parent, timeout=300)
    assert proc.returncode == EXIT_OK, proc.stderr[-500:]
    assert "MOCK MODE" in proc.stdout and "summary: letters=12" in proc.stdout
    assert leak_count(proc.stdout + proc.stderr, labelled_values) == 0
