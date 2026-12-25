"""Cost estimates from the configured price table (US dollars per million
tokens). A model without an entry has no estimate rather than a guessed one."""

from __future__ import annotations

from decimal import Decimal

from omniosint.ai.model import Usage
from omniosint.core.config import AiSettings


def estimate(settings: AiSettings, model: str, usage: Usage) -> Decimal | None:
    price = settings.pricing.get(model)
    if price is None:
        return None
    total = (
        usage.input_tokens * price.input
        + usage.output_tokens * price.output
        + usage.cache_read_tokens * price.cache_read
        + usage.cache_write_tokens * price.cache_write
    ) / 1_000_000
    return Decimal(str(round(total, 6)))
