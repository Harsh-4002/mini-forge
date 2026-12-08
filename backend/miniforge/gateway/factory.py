"""Build the configured provider and its verified pricing."""

from __future__ import annotations

from ..settings import Settings
from .pricing import ModelPricing, pricing_for
from .providers.base import Provider
from .providers.mock_provider import MOCK_MODEL, MockProvider


def build_provider(settings: Settings) -> tuple[Provider, ModelPricing]:
    if settings.provider == "mock":
        return MockProvider(), pricing_for(MOCK_MODEL)
    from .providers.anthropic_provider import AnthropicProvider

    pricing = pricing_for(settings.model)  # unknown model ⇒ refuse (cost could not be enforced)
    key = settings.anthropic_api_key.get_secret_value() if settings.anthropic_api_key else None
    return AnthropicProvider(settings.model, api_key=key, effort=settings.effort), pricing
