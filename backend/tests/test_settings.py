from pathlib import Path

import pytest
from pydantic import ValidationError

from miniforge.settings import Settings


def test_defaults_are_safe(tmp_path: Path) -> None:
    s = Settings()
    assert s.provider == "mock"
    assert s.ner == "required"
    assert s.model == "claude-haiku-5-5"
    assert s.data_dir == tmp_path.resolve()
    assert s.allowed_root_names == ("documents", "uploads")


def test_env_overrides_and_derived_paths(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    data = tmp_path / "pack"
    run = tmp_path / "run"
    monkeypatch.setenv("MINIFORGE_DATA_DIR", str(data))
    monkeypatch.setenv("MINIFORGE_RUNTIME_DIR", str(run))
    s = Settings()
    assert s.agents_config_path == data.resolve() / "config" / "agents.yaml"
    assert s.policies_config_path == data.resolve() / "config" / "policies.yaml"
    assert s.documents_dir == data.resolve() / "documents"
    assert s.audit_log_path == run.resolve() / "logs" / "audit.jsonl"
    assert s.outbox_dir == run.resolve() / "outbox"
    assert s.state_dir == run.resolve() / "data"


def test_secrets_never_rendered(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_credential = "fake-test-credential"
    fake_vault_key = "fake-vault-key"
    monkeypatch.setenv("ANTHROPIC_API_KEY", fake_credential)
    monkeypatch.setenv("MINIFORGE_VAULT_KEY", fake_vault_key)
    s = Settings()
    assert s.anthropic_api_key is not None
    assert s.anthropic_api_key.get_secret_value() == fake_credential
    for rendered in (repr(s), str(s), s.model_dump_json()):
        assert fake_credential not in rendered
        assert fake_vault_key not in rendered


def test_ner_off_rejected_for_live_provider() -> None:
    with pytest.raises(ValidationError):
        Settings(provider="anthropic", ner="off")
    assert Settings(provider="mock", ner="off").ner == "off"


@pytest.mark.parametrize("roots", ["../etc", "/tmp", "documents,../x", "a/b", "", "Docs"])
def test_allowed_roots_are_names_not_paths(roots: str) -> None:
    with pytest.raises(ValidationError):
        Settings(api_allowed_roots=roots)


def test_unknown_provider_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings(provider="openai")
