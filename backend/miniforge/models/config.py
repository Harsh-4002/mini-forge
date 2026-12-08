"""Strict models for the supplied configuration files.

The models mirror exactly the fields present in `config/agents.yaml` and `config/policies.yaml`.
`extra="forbid"` makes any unknown or invented field a load error (fail closed). Semantics of
`when` conditions are enforced by the policy engine (unknown keys deny), not here.
"""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, PositiveInt, field_validator, model_validator

from .common import IDENTIFIER_PATTERN, PHI_FIELD_NAMES

Identifier = Field(pattern=IDENTIFIER_PATTERN)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=False)


class AgentSpec(StrictModel):
    description: str = Field(min_length=1)
    allowed_tools: tuple[str, ...] = Field(min_length=1)
    max_steps: PositiveInt
    max_tokens_per_run: PositiveInt
    max_cost_usd_per_run: float = Field(gt=0)

    @field_validator("allowed_tools")
    @classmethod
    def _tools_valid(cls, tools: tuple[str, ...]) -> tuple[str, ...]:
        for tool in tools:
            if not re.fullmatch(IDENTIFIER_PATTERN, tool):
                raise ValueError(f"invalid tool name {tool!r}")
        if len(set(tools)) != len(tools):
            raise ValueError("allowed_tools contains duplicates")
        return tools


class AgentCatalogueConfig(StrictModel):
    agents: dict[str, AgentSpec] = Field(min_length=1)

    @field_validator("agents")
    @classmethod
    def _names_valid(cls, agents: dict[str, AgentSpec]) -> dict[str, AgentSpec]:
        for name in agents:
            if not re.fullmatch(IDENTIFIER_PATTERN, name):
                raise ValueError(f"invalid agent name {name!r}")
        return agents


class PolicyRule(StrictModel):
    tool: str = Identifier
    effect: Literal["allow", "deny"]
    when: dict[str, Any] | None = None
    detokenize: tuple[str, ...] = ()

    @field_validator("detokenize")
    @classmethod
    def _known_fields(cls, fields: tuple[str, ...]) -> tuple[str, ...]:
        unknown = sorted(set(fields) - PHI_FIELD_NAMES)
        if unknown:
            raise ValueError(f"unknown detokenize field(s): {unknown}")
        if len(set(fields)) != len(fields):
            raise ValueError("detokenize contains duplicates")
        return fields

    @model_validator(mode="after")
    def _deny_releases_nothing(self) -> "PolicyRule":
        if self.effect == "deny" and (self.detokenize or self.when):
            raise ValueError(f"deny rule for {self.tool!r} must not declare detokenize or when")
        return self


class PolicyConfig(StrictModel):
    default: Literal["deny"]
    rules: tuple[PolicyRule, ...]
    work_queues: dict[str, str] = Field(min_length=1)

    @model_validator(mode="after")
    def _one_rule_per_tool(self) -> "PolicyConfig":
        tools = [r.tool for r in self.rules]
        duplicates = sorted({t for t in tools if tools.count(t) > 1})
        if duplicates:
            # Ambiguous precedence is refused rather than guessed.
            raise ValueError(f"multiple rules for tool(s): {duplicates}")
        return self

    def rule_for(self, tool: str) -> PolicyRule | None:
        for rule in self.rules:
            if rule.tool == tool:
                return rule
        return None
