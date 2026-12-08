"""Deny-by-default policy engine.

Every tool call proposed by the model (or by deterministic fail-closed code) is evaluated here
before it runs. The model never authorizes its own actions: everything the decision depends on
(billed amount, CARC, readability, phrase evidence, which SOPs were retrieved, what already ran)
comes from trusted code via `DocumentContext` and `RunState`, never from model output. Model
arguments are only *claims* (category, SOP, action) that must be consistent with that evidence.

Evaluation order (first failing check wins; anything not explicitly allowed is denied):
  1. catalogue      tool listed in the agent's allowed_tools
  2. rule           a policies.yaml rule exists for the tool (else default deny)
  3. effect         rule effect is allow
  4. arguments      claimed fields are well-formed
  5. sequence       search before actions, nothing after a terminal action, appeal ordering, no duplicate
                    side effects; read-only search may be retried with a revised query (exact repeat refused)
  6. grounding      approved + retrieved SOP, category/action/CARC/evidence consistency, readable letter
  7. conditions     every `when` key understood and satisfied (unknown key ⇒ deny)
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any

from ..audit import AuditEventType, AuditLogger
from ..models.config import AgentSpec, PolicyConfig
from ..sop.library import SOPKind, SOPLibrary
from ..sop.retrieval import Evidence

SEARCH_SOP = "search_sop"
ROUTE = "route_to_work_queue"
DRAFT_APPEAL = "draft_appeal"
FLAG = "flag_for_human_review"
TERMINAL_TOOLS = frozenset({ROUTE, FLAG})
ACTION_TOOLS = frozenset({ROUTE, DRAFT_APPEAL})
# Read-only tools change nothing outside the run: they may be repeated with *revised* arguments (an exact
# repeat adds no information and is refused). Bounded by the agent's max_steps / token / cost budgets.
READ_ONLY_TOOLS = frozenset({SEARCH_SOP})
# Side-effecting tools write to the outbox / work queues: at most once per distinct action per run.
SIDE_EFFECT_TOOLS = ACTION_TOOLS | {FLAG}
APPEAL_ACTION = "appeal_with_records"
HUMAN_REVIEW_ACTION = "human_review"

_ID = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_SOP_ID = re.compile(r"^SOP-\d{1,4}$")


# --------------------------------------------------------------------------- inputs


@dataclass(frozen=True)
class ToolCall:
    tool: str
    args: dict[str, Any] = field(default_factory=dict)

    def claim(self, key: str) -> Any:
        return self.args.get(key) if isinstance(self.args, dict) else None

    def idempotency_key(self) -> str:
        """Side-effecting tools: tool + the claims that define *which* action it is (not free text).
        Read-only search: tool + the normalised query, so a revised query is a different call."""
        if self.tool in READ_ONLY_TOOLS:
            query = self.claim("query")
            material: dict[str, Any] = {"query": " ".join(query.casefold().split()) if isinstance(query, str)
                                        else repr(query)}
        else:
            material = {k: self.claim(k) for k in ("category", "sop_id", "action")}
        digest = hashlib.sha256(json.dumps(material, sort_keys=True, default=str).encode()).hexdigest()[:16]
        return f"{self.tool}:{digest}"


@dataclass(frozen=True)
class DocumentContext:
    """Trusted, deterministic facts about the letter (built by code, never by the model)."""

    correlation_id: str
    billed_amount: Decimal | None
    carc: str | None
    carc_status: str
    readable: bool
    evidence: Evidence


@dataclass
class RunState:
    """What has happened in this run. Only the orchestrator mutates it, after execution."""

    retrieved_sop_ids: set[str] = field(default_factory=set)
    searched: bool = False
    drafted: bool = False
    terminal: bool = False
    executed_keys: set[str] = field(default_factory=set)

    def record_search(self, sop_ids: list[str]) -> None:
        self.searched = True
        self.retrieved_sop_ids.update(sop_ids)

    def commit(self, call: ToolCall, decision: "Decision") -> None:
        """Record a tool that was allowed *and* executed."""
        if decision.effect != "allow" or decision.call_key != call.idempotency_key():
            raise ValueError("only an allowed decision for this exact call can be committed")
        self.executed_keys.add(decision.call_key)
        if call.tool == DRAFT_APPEAL:
            self.drafted = True
        if call.tool in TERMINAL_TOOLS:
            self.terminal = True


@dataclass(frozen=True)
class Decision:
    tool: str
    effect: str  # "allow" | "deny"
    rule: str
    reason: str
    detokenize: tuple[str, ...] = ()
    call_key: str = ""

    @property
    def allowed(self) -> bool:
        return self.effect == "allow"


# --------------------------------------------------------------------------- engine


class PolicyEngine:
    def __init__(
        self,
        policies: PolicyConfig,
        agent_name: str,
        agent: AgentSpec,
        library: SOPLibrary,
        audit: AuditLogger | None = None,
    ):
        if policies.default != "deny":  # also enforced at load; never trust a single check
            raise ValueError("policy default must be deny")
        self._policies = policies
        self._agent_name = agent_name
        self._agent = agent
        self._library = library
        self._audit = audit

    # -- public -------------------------------------------------------------------------
    def evaluate(self, call: ToolCall, doc: DocumentContext, state: RunState, *, step: int | None = None,
                 batch_id: str | None = None) -> Decision:
        decision = self._evaluate(call, doc, state)
        if self._audit is not None:
            self._audit.log(
                AuditEventType.POLICY_DECISION,
                correlation_id=doc.correlation_id,
                batch_id=batch_id,
                step=step,
                data={
                    "agent": self._agent_name,
                    "tool": decision.tool,
                    "effect": decision.effect,
                    "rule": decision.rule,
                    "reason": decision.reason,
                    "detokenize": list(decision.detokenize),
                },
            )
        return decision

    # -- internals ----------------------------------------------------------------------
    def _deny(self, call: ToolCall, rule: str, reason: str) -> Decision:
        tool = call.tool if isinstance(call.tool, str) and _ID.match(call.tool) else "<invalid>"
        return Decision(tool=tool, effect="deny", rule=rule, reason=reason, call_key=call.idempotency_key())

    def _evaluate(self, call: ToolCall, doc: DocumentContext, state: RunState) -> Decision:
        tool = call.tool
        # 1. catalogue
        if not isinstance(tool, str) or tool not in self._agent.allowed_tools:
            return self._deny(call, "catalogue", "tool_not_allowed_for_agent")
        # 2-3. rule and effect
        rule = self._policies.rule_for(tool)
        if rule is None:
            return self._deny(call, "default", "no_rule")
        if rule.effect != "allow":
            return self._deny(call, f"rule:{tool}", "explicit_deny")
        # 4. arguments
        if not isinstance(call.args, dict):
            return self._deny(call, "arguments", "args_not_an_object")
        if (problem := self._check_claims(call)) is not None:
            return self._deny(call, "arguments", problem)
        # 5. sequence + idempotency
        if (problem := self._check_sequence(call, state)) is not None:
            return self._deny(call, "sequence", problem)
        # 6. grounding
        if (problem := self._check_grounding(call, doc, state)) is not None:
            return self._deny(call, "grounding", problem)
        # 7. conditions
        if (problem := self._check_conditions(rule.when or {}, call, doc)) is not None:
            return self._deny(call, f"rule:{tool}", problem)
        return Decision(tool=tool, effect="allow", rule=f"rule:{tool}", reason="allowed",
                        detokenize=tuple(rule.detokenize), call_key=call.idempotency_key())

    @staticmethod
    def _check_claims(call: ToolCall) -> str | None:
        for key in ("category", "action"):
            value = call.claim(key)
            if value is not None and not (isinstance(value, str) and _ID.match(value)):
                return f"malformed_{key}"
        sop_id = call.claim("sop_id")
        if sop_id is not None and not (isinstance(sop_id, str) and _SOP_ID.match(sop_id)):
            return "malformed_sop_id"
        if call.tool in ACTION_TOOLS | {FLAG} and sop_id is None:
            return "missing_sop_id"  # SOP-199 r4: every decision references an SOP
        if call.tool in ACTION_TOOLS and call.claim("category") is None:
            return "missing_category"
        if call.tool == ROUTE and call.claim("action") is None:
            return "missing_action"
        return None

    @staticmethod
    def _check_sequence(call: ToolCall, state: RunState) -> str | None:
        if state.terminal:
            return "after_terminal_action"
        if call.idempotency_key() in state.executed_keys:
            return "duplicate_search" if call.tool in READ_ONLY_TOOLS else "duplicate_action"
        if call.tool in ACTION_TOOLS and not state.searched:
            return "search_sop_required_first"
        if call.tool == DRAFT_APPEAL and state.drafted:
            return "duplicate_action"
        if call.tool == ROUTE:
            action = call.claim("action")
            if action == APPEAL_ACTION and not state.drafted:
                return "appeal_route_requires_draft"
            if state.drafted and action != APPEAL_ACTION:
                return "draft_requires_appeal_route"
        return None

    def _check_grounding(self, call: ToolCall, doc: DocumentContext, state: RunState) -> str | None:
        if call.tool == SEARCH_SOP:
            return None
        sop = self._library.get(call.claim("sop_id"))
        if sop is None:
            return "sop_not_approved"
        if call.tool == FLAG:
            # Escalating to a human is the safe direction: any approved SOP may justify it.
            return None
        # Action tools (route / draft_appeal) must be fully grounded.
        if sop.sop_id not in state.retrieved_sop_ids:
            return "sop_not_retrieved_this_run"
        if sop.kind is not SOPKind.DENIAL or sop.category != call.claim("category"):
            return "category_does_not_match_sop"
        if call.tool == ROUTE:
            action = call.claim("action")
            if action == HUMAN_REVIEW_ACTION:
                return "use_flag_for_human_review"
            if action != sop.action:
                return "action_does_not_match_sop"
            if action not in self._policies.work_queues:
                return "no_work_queue_for_action"
        if not doc.readable:
            return "letter_unreadable"
        category = call.claim("category")
        if doc.carc_status == "conflict":
            return "conflicting_carc_codes"
        carc_agrees = False
        if doc.carc_status == "parsed":
            mapped = self._library.carc_map.get(doc.carc or "")
            if mapped is None:
                return "carc_not_covered_by_approved_sop"
            if mapped != category:
                return "carc_contradicts_category"
            carc_agrees = True
        evidence = doc.evidence
        if carc_agrees:
            # An explicit payer code that maps to this category is the primary evidence. The narrative
            # vetoes it only when it clearly points elsewhere, or when a close rival category is also
            # stated as a denial reason in its own sentence (two stated reasons: the reason cannot be
            # determined, SOP-199 r1). A close score from incidental words alone (identity or contact
            # lines, "services provided") is not a contradiction.
            if evidence.clearly_favours_other_than(category):
                return "narrative_contradicts_carc"
            if evidence.backed_rival(category) is not None:
                return "second_stated_reason"
            return None
        # No CARC: the narrative alone must be strong and unambiguous, and must actually state a reason.
        if evidence.conflict:
            return "conflicting_evidence"
        if evidence.strong and evidence.top_category != category:
            return "evidence_contradicts_category"
        if not evidence.strong:
            return "insufficient_evidence"
        if not evidence.stated:
            return "no_stated_reason"  # strong score from incidental words only (SOP-199 r1)
        return None

    @staticmethod
    def _check_conditions(when: dict[str, Any], call: ToolCall, doc: DocumentContext) -> str | None:
        for key, expected in when.items():
            if key == "category":
                if call.claim("category") != expected:
                    return "condition_failed:category"
            elif key == "billed_amount_max":
                try:
                    limit = Decimal(str(expected))
                except (InvalidOperation, ValueError):
                    return "condition_invalid:billed_amount_max"
                if doc.billed_amount is None:
                    return "condition_failed:billed_amount_unknown"
                if doc.billed_amount > limit:
                    return "condition_failed:billed_amount_max"
            else:
                return "condition_unknown"  # never ignore a condition we do not understand
        return None
