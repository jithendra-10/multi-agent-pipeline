"""One structured Claude call: request shape, refusal handling, usage and cost in one place.

Every node (single agent, planner, workers, later the judge) goes through ``structured_call``,
so all ablation configs build requests and count tokens the same way.
"""

from __future__ import annotations

import copy
import json
import time
from dataclasses import dataclass, field
from typing import Any, Generic, TypeVar

import anthropic
from pydantic import BaseModel, ValidationError

from auditor.models import Usage
from auditor.pricing import cost_usd

FALLBACK_BETA = "server-side-fallback-2026-07-01"

T = TypeVar("T", bound=BaseModel)


def strict_schema(model: type[BaseModel]) -> dict[str, Any]:
    """JSON schema for structured outputs: every object closed, every property required."""
    schema = copy.deepcopy(model.model_json_schema())

    def walk(node: dict[str, Any]) -> None:
        # Only schema keywords are touched; property *names* (a field called "title") are not.
        node.pop("title", None)
        node.pop("default", None)
        if node.get("type") == "object":
            node["additionalProperties"] = False
            node["required"] = list(node.get("properties", {}))
        for child in node.get("properties", {}).values():
            walk(child)
        for child in node.get("$defs", {}).values():
            walk(child)
        if isinstance(node.get("items"), dict):
            walk(node["items"])
        for key in ("anyOf", "allOf", "oneOf"):
            for child in node.get(key, []):
                walk(child)

    walk(schema)
    return schema


@dataclass
class CallResult(Generic[T]):
    parsed: T | None = None
    usage: Usage = field(default_factory=Usage)
    cost_usd: float = 0.0
    model: str = ""
    latency_s: float = 0.0
    error: str | None = None


def build_request(
    *,
    model: str,
    effort: str,
    max_tokens: int,
    fallbacks: str,
    system: str,
    user: str,
    output: type[BaseModel],
) -> dict[str, Any]:
    params: dict[str, Any] = {
        "model": model,
        "max_tokens": max_tokens,
        "system": system,
        "messages": [{"role": "user", "content": user}],
        "output_config": {
            "effort": effort,
            "format": {"type": "json_schema", "schema": strict_schema(output)},
        },
    }
    if fallbacks == "default":
        params["betas"] = [FALLBACK_BETA]
        params["fallbacks"] = "default"
    return params


def _usage(raw: Any) -> Usage:
    return Usage(
        input_tokens=getattr(raw, "input_tokens", 0) or 0,
        output_tokens=getattr(raw, "output_tokens", 0) or 0,
        cache_creation_input_tokens=getattr(raw, "cache_creation_input_tokens", 0) or 0,
        cache_read_input_tokens=getattr(raw, "cache_read_input_tokens", 0) or 0,
    )


def structured_call(
    client: Any,
    output: type[T],
    *,
    model: str,
    effort: str,
    max_tokens: int,
    fallbacks: str,
    system: str,
    user: str,
) -> CallResult[T]:
    """Make one call and return the validated output, or an error string. Never raises for
    API, refusal or parsing problems: callers decide whether a failure is fatal."""
    params = build_request(
        model=model,
        effort=effort,
        max_tokens=max_tokens,
        fallbacks=fallbacks,
        system=system,
        user=user,
        output=output,
    )
    result: CallResult[T] = CallResult(model=model)
    started = time.perf_counter()
    try:
        response = client.beta.messages.create(**params)
    except anthropic.APIStatusError as exc:
        result.error = f"api_error:{exc.status_code}"
    except anthropic.APIConnectionError:
        result.error = "connection_error"
    result.latency_s = time.perf_counter() - started
    if result.error:
        return result

    result.model = getattr(response, "model", None) or model
    result.usage = _usage(response.usage)
    try:
        result.cost_usd = cost_usd(result.model, result.usage)
    except KeyError:
        result.cost_usd = cost_usd(model, result.usage)

    if response.stop_reason == "refusal":
        details = getattr(response, "stop_details", None)
        result.error = f"refusal:{getattr(details, 'category', None)}"
        return result
    if response.stop_reason == "max_tokens":
        result.error = "max_tokens"
        return result
    text = next((b.text for b in response.content if b.type == "text"), None)
    if text is None:
        result.error = "no_text_block"
        return result
    try:
        result.parsed = output.model_validate(json.loads(text))
    except (json.JSONDecodeError, ValidationError) as exc:
        result.error = f"bad_output:{type(exc).__name__}"
    return result
