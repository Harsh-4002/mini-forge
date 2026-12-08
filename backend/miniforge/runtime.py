"""Assemble every component for a batch run from settings (fail closed on anything unsafe).

- Vault key must be configured (no fallback key).
- NER is loaded locally; if it cannot load, the run continues with NER unavailable, which makes every
  letter fail closed (no model calls) — never a silent bypass.
- The audit log is guarded by the pattern, vault-value and NER guards.
- The agent must be in the catalogue (refusal is audited and raised).
- The outbound guard is given every trusted static string (system prompt, tool definitions, approved
  SOP blocks, fixed tool messages); start-up fails if any of them looks like PHI.
"""

from __future__ import annotations

from dataclasses import dataclass

from .agent import prompts
from .agent.tools import tool_definitions, trusted_tool_texts
from .audit import AuditEventType, AuditLogger, PatternGuard
from .catalog import AgentCatalogue
from .config_loader import load_policy_config
from .errors import NerUnavailableError, RuntimeConfigError
from .gateway.factory import build_provider
from .gateway.gateway import ModelGateway
from .gateway.outbound_guard import OutboundGuard
from .gateway.pricing import pricing_for
from .gateway.providers.base import Provider
from .models.config import AgentSpec, PolicyConfig
from .outbox import Outbox
from .phi.guards import NerGuard, VaultValueGuard
from .phi.known_values import public_vocabulary
from .phi.ner import NerEngine
from .phi.protector import PHIProtector
from .phi.vault import TokenVault
from .policy.engine import HUMAN_REVIEW_ACTION, PolicyEngine
from .settings import Settings
from .sop.library import SOPLibrary

_NOT_LOADED = object()


@dataclass
class Runtime:
    settings: Settings
    batch_id: str
    agent_name: str
    agent: AgentSpec
    audit: AuditLogger
    vault: TokenVault
    ner: NerEngine | None
    protector: PHIProtector
    library: SOPLibrary
    policies: PolicyConfig
    engine: PolicyEngine
    tools: list[dict]
    gateway: ModelGateway
    outbox: Outbox

    def close(self) -> None:
        self.vault.close()


def public_texts(settings: Settings) -> list[str]:
    """Public, non-patient text of this deployment (SOP files, agent/policy config, prompts). Its words
    never identify a patient, so vault values made only of them are not matched across documents."""
    paths = [settings.agents_config_path, settings.policies_config_path,
             *sorted(p for p in settings.sops_dir.glob("*") if p.is_file())]
    texts = [p.read_text(encoding="utf-8", errors="replace") for p in paths if p.is_file()]
    return texts + [prompts.SYSTEM_PROMPT, prompts.NUDGE, prompts.NO_SOP_MATCH, prompts.NOT_EXECUTED_AFTER_FINAL]


def build_runtime(settings: Settings, *, batch_id: str, agent_name: str = "denial_triage",
                  ner: NerEngine | None | object = _NOT_LOADED, provider: Provider | None = None) -> Runtime:
    vault = TokenVault(settings.vault_path, settings.vault_key)

    ner_error = False
    if ner is _NOT_LOADED:
        if settings.ner == "off":
            ner = None
        else:
            try:
                ner = NerEngine()
            except NerUnavailableError:
                ner, ner_error = None, True

    vocabulary = public_vocabulary(public_texts(settings))
    guards = [PatternGuard(), VaultValueGuard(vault, vocabulary)] + ([NerGuard(ner)] if ner is not None else [])
    audit = AuditLogger(settings.audit_log_path, guards=guards)
    if ner is None:
        audit.log(AuditEventType.SECURITY_SIGNAL, correlation_id=batch_id, batch_id=batch_id,
                  data={"signal": "ner_unavailable" if ner_error else "ner_disabled",
                        "effect": "all_letters_fail_closed"})

    library = SOPLibrary.load(settings.sops_dir)
    policies = load_policy_config(settings.policies_config_path)
    if HUMAN_REVIEW_ACTION not in policies.work_queues:
        raise RuntimeConfigError("policies.yaml has no human_review work queue")
    catalogue = AgentCatalogue.from_file(settings.agents_config_path, audit)
    agent = catalogue.require(agent_name, correlation_id=batch_id, batch_id=batch_id)
    engine = PolicyEngine(policies, agent_name, agent, library, audit)
    tools = tool_definitions(agent.allowed_tools, library, policies.work_queues)

    if provider is None:
        provider, pricing = build_provider(settings)
    else:
        pricing = pricing_for(provider.model)
    trusted = [prompts.SYSTEM_PROMPT, prompts.NUDGE, prompts.NO_SOP_MATCH, prompts.NOT_EXECUTED_AFTER_FINAL,
               *[prompts.tool_ok(t) for t in agent.allowed_tools], *trusted_tool_texts(tools),
               *library.trusted_texts()]
    guard = OutboundGuard(vault, ner, trusted)
    gateway = ModelGateway(provider, pricing, guard, vault, audit, settings.model_requests_log_path)

    return Runtime(settings=settings, batch_id=batch_id, agent_name=agent_name, agent=agent, audit=audit,
                   vault=vault, ner=ner, protector=PHIProtector(vault, ner), library=library, policies=policies,
                   engine=engine, tools=tools, gateway=gateway, outbox=Outbox(settings.outbox_dir))
