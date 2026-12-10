"""Token prices in USD per million tokens (Anthropic first-party API).

Cache writes (5-minute TTL) bill at 1.25x input. Cache reads have their own price per model:
0.05x input on Claude Opus 5.5 and Claude Sonnet 5.5, 0.1x on the others listed here.
Claude Haiku 5.5 costs more above 100K prompt tokens; no prompt in this project gets near that.
Update this table when prices change; reports record the model, so old runs stay explainable.
"""

from __future__ import annotations

from auditor.models import Usage

CACHE_WRITE_5M = 1.25

PRICES: dict[str, tuple[float, float, float]] = {
    # model: (input, output, cache read)
    "claude-opus-5-5": (4.00, 20.00, 0.20),
    "claude-opus-5": (5.00, 25.00, 0.50),
    "claude-opus-4-8": (5.00, 25.00, 0.50),
    "claude-sonnet-5-5": (2.00, 10.00, 0.10),
    "claude-sonnet-5": (2.00, 10.00, 0.20),
    "claude-haiku-5-5": (0.10, 0.50, 0.01),
    # Google Gemini on the free tier (AUDIT_PROVIDER=gemini): nothing is billed, so $0. A run
    # on a paid Gemini key would need Google's prices here instead.
    "gemini-3.5-flash": (0.0, 0.0, 0.0),
    "gemini-3.5-flash-lite": (0.0, 0.0, 0.0),
    "gemini-3.8-flash": (0.0, 0.0, 0.0),
}


def cost_usd(model: str, usage: Usage) -> float:
    if model not in PRICES:
        raise KeyError(f"no price for {model!r}; add it to auditor.pricing.PRICES")
    inp, out, cache_read = PRICES[model]
    total = (
        usage.input_tokens * inp
        + usage.cache_creation_input_tokens * inp * CACHE_WRITE_5M
        + usage.cache_read_input_tokens * cache_read
        + usage.output_tokens * out
    )
    return total / 1_000_000
