"""Token prices in USD per million tokens (Anthropic first-party API).

Cache writes (5-minute TTL) bill at 1.25x input; cache reads at 0.1x input.
Update this table when prices change; reports record the model, so old runs stay explainable.
"""

from __future__ import annotations

from auditor.models import Usage

PRICES: dict[str, tuple[float, float]] = {
    # model: (input, output)
    "claude-opus-5-5": (4.00, 20.00),
    "claude-opus-5": (5.00, 25.00),
    "claude-opus-4-8": (5.00, 25.00),
    "claude-sonnet-5-5": (2.00, 10.00),
    "claude-sonnet-5": (2.00, 10.00),
    "claude-haiku-5-5": (0.10, 0.50),
}


def cost_usd(model: str, usage: Usage) -> float:
    if model not in PRICES:
        raise KeyError(f"no price for {model!r}; add it to auditor.pricing.PRICES")
    inp, out = PRICES[model]
    total = (
        usage.input_tokens * inp
        + usage.cache_creation_input_tokens * inp * 1.25
        + usage.cache_read_input_tokens * inp * 0.1
        + usage.output_tokens * out
    )
    return total / 1_000_000
