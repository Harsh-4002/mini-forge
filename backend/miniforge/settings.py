"""Application settings loaded from environment variables and `.env`.

Supplied configuration (`config/agents.yaml`, `config/policies.yaml`) is never extended with
application settings; model id, paths and secrets live here instead (DECISIONS C15).
"""

from __future__ import annotations

import re
from functools import cached_property
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_ROOT_NAME = re.compile(r"^[a-z][a-z0-9_]{0,31}$")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="MINIFORGE_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        frozen=True,
    )

    provider: Literal["mock", "anthropic"] = "mock"
    model: str = Field(default="claude-haiku-5-5", min_length=1, max_length=128)
    data_dir: Path = Path(".")
    runtime_dir: Path = Path(".")
    vault_key: SecretStr | None = None
    ner: Literal["required", "off"] = "required"
    # Thinking depth for the live model (output_config.effort); the gateway still enforces budgets.
    effort: Literal["low", "medium", "high"] = "low"
    api_allowed_roots: str = "documents,uploads"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    # Optional bearer token for the local API (unset = no auth; the API only binds to loopback).
    api_token: SecretStr | None = None
    # Paid (live provider) runs may be started from the API/dashboard when this is true (the default) and an
    # API key is configured. Set false to make paid runs CLI-only. The CLI is unaffected.
    api_allow_live: bool = True
    # Browser origins allowed to call the API (CORS + CSRF Origin check). Loopback http origins only.
    api_dashboard_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    @field_validator("api_dashboard_origins")
    @classmethod
    def _loopback_origins(cls, value: str) -> str:
        origins = [o.strip() for o in value.split(",") if o.strip()]
        pattern = re.compile(r"^http://(?:localhost|127\.0\.0\.1|\[::1\]):\d{1,5}$")
        if not origins or not all(pattern.match(o) for o in origins):
            raise ValueError("dashboard origins must be loopback http origins such as http://127.0.0.1:3000")
        return ",".join(origins)

    @property
    def dashboard_origins(self) -> list[str]:
        return self.api_dashboard_origins.split(",")

    # Not prefixed: the conventional Anthropic variable name.
    anthropic_api_key: SecretStr | None = Field(default=None, validation_alias="ANTHROPIC_API_KEY")

    @field_validator("data_dir", "runtime_dir")
    @classmethod
    def _resolve_dir(cls, value: Path) -> Path:
        return value.expanduser().resolve()

    @field_validator("api_allowed_roots")
    @classmethod
    def _validate_roots(cls, value: str) -> str:
        names = [n.strip() for n in value.split(",") if n.strip()]
        if not names:
            raise ValueError("at least one allowed root is required")
        for name in names:
            # Root *names*, never paths: no separators, dots or traversal.
            if not _ROOT_NAME.fullmatch(name):
                raise ValueError(f"invalid root name {name!r}: use lowercase letters, digits, underscore")
        return ",".join(names)

    @model_validator(mode="after")
    def _fail_closed_combinations(self) -> "Settings":
        if self.provider == "anthropic" and self.ner == "off":
            raise ValueError("MINIFORGE_NER=off is only permitted with the mock provider")
        return self

    # --- Derived paths (supplied data pack, read-only) ----------------------
    @property
    def documents_dir(self) -> Path:
        return self.data_dir / "documents"

    @property
    def sops_dir(self) -> Path:
        return self.data_dir / "sops"

    @property
    def agents_config_path(self) -> Path:
        return self.data_dir / "config" / "agents.yaml"

    @property
    def policies_config_path(self) -> Path:
        return self.data_dir / "config" / "policies.yaml"

    @property
    def labels_path(self) -> Path:
        return self.data_dir / "labels.json"

    # --- Derived paths (runtime output, git-ignored) -------------------------
    @property
    def outbox_dir(self) -> Path:
        return self.runtime_dir / "outbox"

    @property
    def logs_dir(self) -> Path:
        return self.runtime_dir / "logs"

    @property
    def audit_log_path(self) -> Path:
        return self.logs_dir / "audit.jsonl"

    @property
    def model_requests_log_path(self) -> Path:
        return self.logs_dir / "model_requests.jsonl"

    @property
    def state_dir(self) -> Path:
        return self.runtime_dir / "data"

    @property
    def vault_path(self) -> Path:
        return self.state_dir / "vault.db"

    @property
    def results_dir(self) -> Path:
        return self.runtime_dir / "results"

    @property
    def uploads_dir(self) -> Path:
        return self.runtime_dir / "uploads"

    @cached_property
    def allowed_root_names(self) -> tuple[str, ...]:
        return tuple(self.api_allowed_roots.split(","))


def load_settings(**overrides: object) -> Settings:
    """Load settings from the environment / `.env`, with optional explicit overrides."""
    return Settings(**overrides)  # type: ignore[arg-type]
