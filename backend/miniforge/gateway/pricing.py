"""Model pricing (USD per million tokens), verified against the live pricing page.

Source:   https://platform.claude.com/docs/en/about-claude/pricing
Verified: 2026-12-08 (Block 4 verification gate); re-verified unchanged 2026-12-09 (before the remediation live run)

Claude Haiku 5.5 has two rate cards chosen by prompt length: a request whose prompt (input +
cache writes + cache reads) is over 100,000 tokens pays the higher rates for the whole request.
An unknown model has no pricing, so its cost cannot be enforced: the gateway refuses to call it.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..errors import UnknownModelPricingError

PRICING_SOURCE = "https://platform.claude.com/docs/en/about-claude/pricing"
PRICING_VERIFIED_ON = "2026-12-09"
MTOK = 1_000_000


@dataclass(frozen=True)
class RateCard:
    input: float
    output: float
    cache_write_5m: float
    cache_write_1h: float
    cache_read: float


@dataclass(frozen=True)
class ModelPricing:
    model: str
    standard: RateCard
    long_context: RateCard | None = None
    long_context_threshold: int | None = None  # prompt tokens above which long_context applies

    def card_for(self, prompt_tokens: int) -> RateCard:
        if self.long_context and self.long_context_threshold is not None and prompt_tokens > self.long_context_threshold:
            return self.long_context
        return self.standard


PRICING: dict[str, ModelPricing] = {
    "claude-haiku-5-5": ModelPricing(
        model="claude-haiku-5-5",
        standard=RateCard(input=0.10, output=0.50, cache_write_5m=0.125, cache_write_1h=0.20, cache_read=0.01),
        long_context=RateCard(input=0.50, output=2.50, cache_write_5m=0.625, cache_write_1h=1.00, cache_read=0.05),
        long_context_threshold=100_000,
    ),
    # Deterministic offline provider: no cost.
    "mock-triage-v1": ModelPricing(
        model="mock-triage-v1",
        standard=RateCard(input=0.0, output=0.0, cache_write_5m=0.0, cache_write_1h=0.0, cache_read=0.0),
    ),
}


def pricing_for(model: str) -> ModelPricing:
    try:
        return PRICING[model]
    except KeyError:
        raise UnknownModelPricingError(f"no verified pricing for model {model!r}") from None


@dataclass(frozen=True)
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_write_5m_tokens: int = 0
    cache_write_1h_tokens: int = 0
    cache_read_tokens: int = 0

    @property
    def prompt_tokens(self) -> int:
        return self.input_tokens + self.cache_write_5m_tokens + self.cache_write_1h_tokens + self.cache_read_tokens

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.output_tokens


def cost_usd(pricing: ModelPricing, usage: Usage) -> float:
    card = pricing.card_for(usage.prompt_tokens)
    return (
        usage.input_tokens * card.input
        + usage.output_tokens * card.output
        + usage.cache_write_5m_tokens * card.cache_write_5m
        + usage.cache_write_1h_tokens * card.cache_write_1h
        + usage.cache_read_tokens * card.cache_read
    ) / MTOK


def worst_case_cost_usd(pricing: ModelPricing, prompt_tokens: int, output_tokens: int) -> float:
    """Upper bound used before a call: every prompt token priced at the most expensive input rate
    (1-hour cache write) on the rate card the prompt length selects, plus all reserved output."""
    card = pricing.card_for(prompt_tokens)
    worst_input = max(card.input, card.cache_write_5m, card.cache_write_1h)
    return (prompt_tokens * worst_input + output_tokens * card.output) / MTOK
