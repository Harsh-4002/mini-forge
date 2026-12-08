"""Load and validate the supplied YAML configuration.

- `yaml.SafeLoader` only (no arbitrary object construction).
- Duplicate mapping keys are rejected (PyYAML silently keeps the last one otherwise).
- Size-limited reads.
- Error messages name the file and the failing field path, never file content or input values.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, TypeVar

import yaml
from pydantic import BaseModel, ValidationError

from .errors import ConfigError
from .models.config import AgentCatalogueConfig, PolicyConfig

MAX_CONFIG_BYTES = 64 * 1024

M = TypeVar("M", bound=BaseModel)


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """SafeLoader that refuses duplicate keys in any mapping."""


def _construct_mapping(loader: _UniqueKeySafeLoader, node: yaml.MappingNode, deep: bool = False) -> dict:
    seen: set[Any] = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise yaml.constructor.ConstructorError(
                None, None, f"duplicate key {key!r}", key_node.start_mark
            )
        seen.add(key)
    return loader.construct_mapping(node, deep=deep)


_UniqueKeySafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping
)


def read_yaml(path: Path) -> Any:
    name = path.name
    if not path.is_file():
        raise ConfigError(f"{name}: file not found")
    if path.stat().st_size > MAX_CONFIG_BYTES:
        raise ConfigError(f"{name}: file exceeds {MAX_CONFIG_BYTES} bytes")
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError(f"{name}: not valid UTF-8") from exc
    try:
        return yaml.load(text, Loader=_UniqueKeySafeLoader)  # noqa: S506 - SafeLoader subclass
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}" if mark is not None else ""
        problem = getattr(exc, "problem", None) or "invalid YAML"
        raise ConfigError(f"{name}: {problem}{where}") from None


def _validate(path: Path, model: type[M]) -> M:
    raw = read_yaml(path)
    if not isinstance(raw, dict):
        raise ConfigError(f"{path.name}: top level must be a mapping")
    try:
        return model.model_validate(raw)
    except ValidationError as exc:
        # Report locations and messages only; pydantic's default str() includes input values.
        details = "; ".join(
            f"{'.'.join(str(p) for p in err['loc']) or '<root>'}: {err['msg']}" for err in exc.errors()
        )
        raise ConfigError(f"{path.name}: {exc.error_count()} validation error(s): {details}") from None


def load_agent_catalogue_config(path: Path) -> AgentCatalogueConfig:
    return _validate(path, AgentCatalogueConfig)


def load_policy_config(path: Path) -> PolicyConfig:
    return _validate(path, PolicyConfig)
