"""Claude calls: request shape, refusal handling, usage, cost, ledger and tracing in one place.

Every node (single agent, planner, workers, judge) goes through ``send``, so all ablation
configs build requests, count tokens, respect budgets and emit spans the same way.

- ``structured_call``: one request, one validated answer.
- ``tool_loop``: the model may call read-only tools (the workspace MCP server) for a few
  turns before it answers; the answer is validated the same way.
"""

from __future__ import annotations

import copy
import json
import time
from dataclasses import dataclass, field
from typing import Any, Generic, Protocol, TypeVar

import anthropic
from pydantic import BaseModel, ValidationError

from auditor.meter import Meter
from auditor.models import Usage
from auditor.pricing import cost_usd
from auditor.tracing import TRACER

FALLBACK_BETA = "server-side-fallback-2026-07-01"
# Sent instead of tool results once a worker has used its tool turns.
TOOLS_SPENT = "Tool budget spent: no more tool calls. Answer now with the findings you have."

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
    # tool_loop only: one entry per model call (``structured_call`` makes exactly one).
    turns: list[CallResult] = field(default_factory=list)
    tool_calls: int = 0


@dataclass
class Tag:
    """Where a call comes from, for the ledger, the budgets and the trace."""

    meter: Meter | None = None
    case_id: str = ""
    node: str = ""


class ToolBox(Protocol):
    """Read-only tools a worker may call. ``definitions`` are API tool definitions."""

    definitions: list[dict[str, Any]]

    def call(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        """Run one tool: (text for the model, is_error)."""
        ...


def build_request(
    *,
    model: str,
    effort: str,
    max_tokens: int,
    fallbacks: str,
    system: str,
    output: type[BaseModel],
    user: str | None = None,
    messages: list[dict[str, Any]] | None = None,
    tools: list[dict[str, Any]] | None = None,
    cache: bool = False,
) -> dict[str, Any]:
    params: dict[str, Any] = {
        "model": model,
        "max_tokens": max_tokens,
        "system": system,
        "messages": messages if messages is not None else [{"role": "user", "content": user}],
        "output_config": {
            "effort": effort,
            "format": {"type": "json_schema", "schema": strict_schema(output)},
        },
    }
    if tools:
        params["tools"] = tools
    if cache:
        # Automatic caching: the breakpoint moves to the last block of each request, so every
        # turn of a tool loop reads the previous turns back from the cache.
        params["cache_control"] = {"type": "ephemeral"}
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


def send(client: Any, params: dict[str, Any], tag: Tag | None = None) -> tuple[Any, CallResult]:
    """One request. Checks the budget, writes the ledger, opens an ``audit.call`` span (the
    SDK's own ``anthropic.messages.create`` span nests under it), prices the usage.

    Returns the raw response (``None`` if there is none) and a ``CallResult`` without
    ``parsed``. Never raises for API errors or budgets: callers decide what a failure means.
    An exception that escapes (a crash) leaves the ledger's ``start`` without an ``end``."""
    tag = tag or Tag()
    model = params["model"]
    result: CallResult = CallResult(model=model)
    with TRACER.start_as_current_span(f"audit.call {tag.node or 'call'}") as span:
        span.set_attribute("auditor.case_id", tag.case_id)
        span.set_attribute("auditor.node", tag.node)
        span.set_attribute("gen_ai.request.model", model)
        call_id, refusal = (
            tag.meter.start(tag.case_id, tag.node, model) if tag.meter else ("", None)
        )
        if refusal:
            result.error = refusal
            span.set_attribute("auditor.error", refusal)
            return None, result

        response = None
        started = time.perf_counter()
        try:
            response = client.beta.messages.create(**params)
        except anthropic.APIStatusError as exc:
            result.error = f"api_error:{exc.status_code}"
        except anthropic.APIConnectionError:
            result.error = "connection_error"
        result.latency_s = time.perf_counter() - started

        if response is not None:
            result.model = getattr(response, "model", None) or model
            result.usage = _usage(response.usage)
            try:
                result.cost_usd = cost_usd(result.model, result.usage)
            except KeyError:
                result.cost_usd = cost_usd(model, result.usage)
        if tag.meter:
            tag.meter.end(
                call_id,
                tag.case_id,
                tag.node,
                model=result.model,
                usage=result.usage,
                cost_usd=result.cost_usd,
                latency_s=result.latency_s,
                error=result.error,
                request_id=getattr(response, "_request_id", None),
            )
        span.set_attribute("gen_ai.response.model", result.model)
        span.set_attribute("gen_ai.usage.input_tokens", result.usage.input_tokens)
        span.set_attribute("gen_ai.usage.output_tokens", result.usage.output_tokens)
        span.set_attribute(
            "gen_ai.usage.cache_read.input_tokens", result.usage.cache_read_input_tokens
        )
        span.set_attribute(
            "gen_ai.usage.cache_write.input_tokens", result.usage.cache_creation_input_tokens
        )
        span.set_attribute("auditor.cost_usd", result.cost_usd)
        if response is not None:
            span.set_attribute("auditor.stop_reason", str(response.stop_reason))
        if result.error:
            span.set_attribute("auditor.error", result.error)
    return response, result


def parse(response: Any, output: type[T], result: CallResult[T]) -> None:
    """Validate a final answer into ``result.parsed``, or set ``result.error``."""
    if response.stop_reason == "refusal":
        details = getattr(response, "stop_details", None)
        result.error = f"refusal:{getattr(details, 'category', None)}"
        return
    if response.stop_reason == "max_tokens":
        result.error = "max_tokens"
        return
    text = next((b.text for b in response.content if b.type == "text"), None)
    if text is None:
        result.error = "no_text_block"
        return
    try:
        result.parsed = output.model_validate(json.loads(text))
    except (json.JSONDecodeError, ValidationError) as exc:
        result.error = f"bad_output:{type(exc).__name__}"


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
    tag: Tag | None = None,
) -> CallResult[T]:
    """Make one call and return the validated output, or an error string. Never raises for
    API, refusal, budget or parsing problems: callers decide whether a failure is fatal."""
    params = build_request(
        model=model,
        effort=effort,
        max_tokens=max_tokens,
        fallbacks=fallbacks,
        system=system,
        user=user,
        output=output,
    )
    response, result = send(client, params, tag)
    result.turns = [result]
    if response is not None and result.error is None:
        parse(response, output, result)
    return result


def _tool_results(
    tools: ToolBox, uses: list[Any], spent: bool, tag: Tag
) -> tuple[list[dict[str, Any]], int]:
    results = []
    for use in uses:
        if spent:
            text, is_error = TOOLS_SPENT, True
        else:
            with TRACER.start_as_current_span(f"audit.tool {use.name}") as span:
                span.set_attribute("auditor.case_id", tag.case_id)
                span.set_attribute("auditor.node", tag.node)
                try:
                    text, is_error = tools.call(use.name, dict(use.input))
                except Exception as exc:  # a broken tool is the model's problem to work around
                    text, is_error = f"tool failed: {type(exc).__name__}", True
                span.set_attribute("auditor.tool_error", is_error)
                span.set_attribute("auditor.tool_result_chars", len(text))
        result: dict[str, Any] = {"type": "tool_result", "tool_use_id": use.id, "content": text}
        if is_error:
            result["is_error"] = True
        results.append(result)
    return results, 0 if spent else len(uses)


def tool_loop(
    client: Any,
    output: type[T],
    tools: ToolBox,
    *,
    model: str,
    effort: str,
    max_tokens: int,
    fallbacks: str,
    system: str,
    user: str,
    max_turns: int,
    cache: bool = True,
    tag: Tag | None = None,
) -> CallResult[T]:
    """Let the model call ``tools`` for up to ``max_turns`` turns, then take its answer.

    After ``max_turns`` turns of tool results, further tool calls are answered once with
    ``TOOLS_SPENT``; a model that still calls tools fails with ``tool_turns_exceeded``. So a
    worker makes at most ``max_turns + 2`` calls. Usage and cost add up over every call;
    ``turns`` keeps each call, so the graph state records them one by one."""
    tag = tag or Tag()
    messages: list[dict[str, Any]] = [{"role": "user", "content": user}]
    total: CallResult[T] = CallResult(model=model)
    for turn in range(max_turns + 2):
        params = build_request(
            model=model,
            effort=effort,
            max_tokens=max_tokens,
            fallbacks=fallbacks,
            system=system,
            output=output,
            messages=messages,
            tools=tools.definitions,
            cache=cache,
        )
        response, call = send(client, params, tag)
        total.turns.append(call)
        total.usage = total.usage + call.usage
        total.cost_usd += call.cost_usd
        total.latency_s += call.latency_s
        total.model = call.model
        if call.error:
            total.error = call.error
            return total
        if response.stop_reason != "tool_use":
            parse(response, output, total)
            return total
        if turn == max_turns + 1:
            total.error = "tool_turns_exceeded"
            return total
        uses = [b for b in response.content if b.type == "tool_use"]
        # The whole assistant turn goes back unchanged: thinking blocks must stay as they were.
        messages.append({"role": "assistant", "content": response.content})
        results, ran = _tool_results(tools, uses, spent=turn == max_turns, tag=tag)
        total.tool_calls += ran
        messages.append({"role": "user", "content": results})
    return total  # not reached: the last turn always returns
