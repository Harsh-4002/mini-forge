"""Per-run (per-letter) budget enforcement for the agent's catalogue limits.

Before every attempt (including retries):
    steps_used + 1                      <= max_steps
    tokens_used + est_input + reserve   <= max_tokens_per_run
    cost_used + worst_case(est, reserve) <= max_cost_usd_per_run
where `reserve` is the request's max_tokens, clamped to what is left. After each successful call the
actual usage (input, output, cache writes, cache reads) is reconciled; exceeding a limit then stops the
run. Failed attempts consume a step (they are real calls) but no tokens.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..errors import BudgetExceededError
from ..models.config import AgentSpec
from .pricing import ModelPricing, Usage, cost_usd, worst_case_cost_usd

MIN_OUTPUT_RESERVE = 256  # below this a useful tool call is unlikely: stop rather than truncate


@dataclass
class RunBudget:
    spec: AgentSpec
    pricing: ModelPricing
    steps_used: int = 0
    tokens_used: int = 0
    cost_used: float = 0.0
    calls: list[dict] = field(default_factory=list)

    @property
    def remaining_tokens(self) -> int:
        return self.spec.max_tokens_per_run - self.tokens_used

    def preflight(self, estimated_input_tokens: int, requested_max_tokens: int) -> int:
        """Check limits for the next attempt; return the max_tokens to send (clamped)."""
        if self.steps_used + 1 > self.spec.max_steps:
            raise BudgetExceededError("max_steps")
        room = self.remaining_tokens - estimated_input_tokens
        reserve = min(requested_max_tokens, room)
        if reserve < MIN_OUTPUT_RESERVE:
            raise BudgetExceededError("max_tokens_per_run")
        projected = self.cost_used + worst_case_cost_usd(self.pricing, estimated_input_tokens, reserve)
        if projected > self.spec.max_cost_usd_per_run:
            raise BudgetExceededError("max_cost_usd_per_run")
        return reserve

    def record_attempt(self) -> None:
        self.steps_used += 1

    def reconcile(self, usage: Usage) -> float:
        cost = cost_usd(self.pricing, usage)
        self.tokens_used += usage.total_tokens
        self.cost_used += cost
        self.calls.append({"tokens": usage.total_tokens, "cost_usd": cost})
        if self.tokens_used > self.spec.max_tokens_per_run:
            raise BudgetExceededError("max_tokens_per_run")
        if self.cost_used > self.spec.max_cost_usd_per_run:
            raise BudgetExceededError("max_cost_usd_per_run")
        return cost
