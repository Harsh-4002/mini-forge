"""Approved agent catalogue (config/agents.yaml).

The runner may only execute agents listed here. Requests for anything else are refused and
audited. The tools exposed to the model are exactly the agent's `allowed_tools`.
"""

from __future__ import annotations

import re
from pathlib import Path

from .audit import AuditEventType, AuditLogger
from .config_loader import load_agent_catalogue_config
from .errors import AgentNotApprovedError
from .models.common import IDENTIFIER_PATTERN
from .models.config import AgentCatalogueConfig, AgentSpec, PolicyConfig


def _safe_name(name: object) -> str:
    """Requested names are untrusted input; only identifier-shaped names are echoed to the audit."""
    if isinstance(name, str) and re.fullmatch(IDENTIFIER_PATTERN, name):
        return name
    return "<invalid>"


class AgentCatalogue:
    def __init__(self, config: AgentCatalogueConfig, audit: AuditLogger | None = None):
        self._config = config
        self._audit = audit

    @classmethod
    def from_file(cls, path: Path, audit: AuditLogger | None = None) -> "AgentCatalogue":
        return cls(load_agent_catalogue_config(path), audit)

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(self._config.agents)

    def require(self, name: str, *, correlation_id: str, batch_id: str | None = None) -> AgentSpec:
        """Return the approved agent spec, or refuse (audited) if it is not catalogued."""
        spec = self._config.agents.get(name) if isinstance(name, str) else None
        if spec is None:
            if self._audit is not None:
                self._audit.log(
                    AuditEventType.AGENT_REFUSED,
                    correlation_id=correlation_id,
                    batch_id=batch_id,
                    data={"requested_agent": _safe_name(name), "reason": "not_in_catalogue"},
                )
            raise AgentNotApprovedError(f"agent {_safe_name(name)!r} is not in the approved catalogue")

        if self._audit is not None:
            self._audit.log(
                AuditEventType.AGENT_LOADED,
                correlation_id=correlation_id,
                batch_id=batch_id,
                data={
                    "agent": name,
                    "allowed_tools": list(spec.allowed_tools),
                    "max_steps": spec.max_steps,
                    "max_tokens_per_run": spec.max_tokens_per_run,
                    "max_cost_usd_per_run": spec.max_cost_usd_per_run,
                },
            )
        return spec


def tools_without_allow_rule(spec: AgentSpec, policies: PolicyConfig) -> list[str]:
    """Catalogue tools that the policy would never allow (informational consistency check)."""
    missing = []
    for tool in spec.allowed_tools:
        rule = policies.rule_for(tool)
        if rule is None or rule.effect != "allow":
            missing.append(tool)
    return missing
