"""Which model API the auditor talks to.

Every node builds Anthropic Messages requests (``llm.build_request``) and reads Anthropic-shaped
responses. ``make_client`` returns the real Anthropic client, or ``OpenAICompatClient``: the
same ``client.beta.messages.create(**params)`` surface over an OpenAI-compatible chat API, used
for Google Gemini's free tier (``AUDIT_PROVIDER=gemini``). The rest of the auditor (graph,
judge, tool loop, ledger, budgets) does not know which one it has.

What the translation keeps: system prompt, user turns, tool definitions, tool calls and
results (Gemini's thought signatures ride along unchanged), the JSON-schema answer format,
effort (as ``reasoning_effort``), ``max_tokens``, token usage. What it drops: Anthropic-only
fields (``cache_control``, the fallback beta). Rate limits are the free tier's problem to
survive: calls are spaced to ``rpm`` per minute across threads, and 429/500/503 are retried
with the server's suggested delay.
"""

from __future__ import annotations

import json
import re
import threading
import time
from types import SimpleNamespace
from typing import Any

import anthropic
import httpx

GEMINI_OPENAI_URL = "https://generativelanguage.googleapis.com/v1beta/openai"
RETRY_STATUS = {429, 500, 502, 503, 504}
_EFFORT = {"low": "low", "medium": "medium", "high": "high", "xhigh": "high", "max": "high"}
_STOP = {"length": "max_tokens", "content_filter": "refusal", "tool_calls": "tool_use"}
_DELAY = re.compile(r'"retryDelay":\s*"(\d+(?:\.\d+)?)s"')


def make_client(settings: Any) -> Any:
    if settings.provider == "anthropic":
        return anthropic.Anthropic()
    key = settings.gemini_api_key.get_secret_value().strip()
    if not key:
        raise ValueError("AUDIT_PROVIDER=gemini needs GEMINI_API_KEY in .env")
    return OpenAICompatClient(key, settings.gemini_base_url, rpm=settings.gemini_rpm)


class OpenAICompatClient:
    """``client.beta.messages.create(**anthropic_params)`` over ``POST /chat/completions``."""

    def __init__(
        self,
        api_key: str,
        base_url: str = GEMINI_OPENAI_URL,
        *,
        rpm: float = 0,
        max_retries: int = 8,
        max_wait_s: float = 120.0,
        timeout_s: float = 300.0,
        http: httpx.Client | None = None,
        sleep=time.sleep,
        clock=time.monotonic,
    ):
        self.url = base_url.rstrip("/") + "/chat/completions"
        self.headers = {"Authorization": f"Bearer {api_key}"}
        self.http = http or httpx.Client(timeout=timeout_s)
        self.interval = 60.0 / rpm if rpm > 0 else 0.0
        self.max_retries = max_retries
        self.max_wait_s = max_wait_s
        self.sleep = sleep
        self.clock = clock
        self._lock = threading.Lock()
        self._next_slot = 0.0
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self.create))
        self.messages = self.beta.messages

    # -- pacing and retries ------------------------------------------------------------------

    def _wait_turn(self) -> None:
        if not self.interval:
            return
        with self._lock:
            now = self.clock()
            slot = max(now, self._next_slot)
            self._next_slot = slot + self.interval
        if slot > now:
            self.sleep(slot - now)

    def _post(self, body: dict[str, Any]) -> httpx.Response:
        for attempt in range(self.max_retries + 1):
            self._wait_turn()
            try:
                response = self.http.post(self.url, headers=self.headers, json=body)
            except httpx.TransportError as exc:
                if attempt == self.max_retries:
                    raise anthropic.APIConnectionError(request=exc.request) from exc
                self.sleep(min(2.0**attempt, self.max_wait_s))
                continue
            if response.status_code == 200:
                return response
            daily = "PerDay" in response.text or "per day" in response.text.lower()
            if response.status_code not in RETRY_STATUS or daily or attempt == self.max_retries:
                raise anthropic.APIStatusError(
                    f"HTTP {response.status_code}: {response.text[:300]}",
                    response=response,
                    body=None,
                )
            found = _DELAY.search(response.text)
            delay = float(found.group(1)) + 1 if found else 2.0 ** (attempt + 1)
            self.sleep(min(delay, self.max_wait_s))
        raise AssertionError("not reached")

    # -- translation -------------------------------------------------------------------------

    def create(self, **params: Any) -> SimpleNamespace:
        body = to_openai(params)
        response = self._post(body)
        return from_openai(response.json(), params["model"], response.headers)


def _tool_call(block: Any) -> dict[str, Any]:
    raw = getattr(block, "raw", None)
    if raw is not None:
        return raw  # unchanged, so Gemini gets its thought signature back
    return {
        "id": block.id,
        "type": "function",
        "function": {"name": block.name, "arguments": json.dumps(block.input)},
    }


def _messages(params: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = [{"role": "system", "content": params["system"]}]
    for message in params["messages"]:
        content = message["content"]
        if isinstance(content, str):
            out.append({"role": message["role"], "content": content})
            continue
        blocks = [b if not isinstance(b, dict) else SimpleNamespace(**b) for b in content]
        if message["role"] == "assistant":
            text = "".join(b.text for b in blocks if b.type == "text") or None
            calls = [_tool_call(b) for b in blocks if b.type == "tool_use"]
            turn: dict[str, Any] = {"role": "assistant", "content": text}
            if calls:
                turn["tool_calls"] = calls
            out.append(turn)
            continue
        for b in blocks:
            if b.type == "tool_result":
                prefix = "ERROR: " if getattr(b, "is_error", False) else ""
                out.append(
                    {"role": "tool", "tool_call_id": b.tool_use_id, "content": prefix + b.content}
                )
            elif b.type == "text":
                out.append({"role": "user", "content": b.text})
    return out


def to_openai(params: dict[str, Any]) -> dict[str, Any]:
    body: dict[str, Any] = {
        "model": params["model"],
        "messages": _messages(params),
        "max_tokens": params["max_tokens"],
    }
    config = params.get("output_config") or {}
    if "effort" in config:
        body["reasoning_effort"] = _EFFORT[config["effort"]]
    fmt = config.get("format")
    if fmt and fmt.get("type") == "json_schema":
        body["response_format"] = {
            "type": "json_schema",
            "json_schema": {"name": "answer", "schema": fmt["schema"], "strict": True},
        }
    if params.get("tools"):
        body["tools"] = [
            {
                "type": "function",
                "function": {
                    "name": t["name"],
                    "description": t.get("description", ""),
                    "parameters": t["input_schema"],
                },
            }
            for t in params["tools"]
        ]
    return body


def from_openai(data: dict[str, Any], model: str, headers: Any = None) -> SimpleNamespace:
    choice = data["choices"][0]
    message = choice.get("message") or {}
    content: list[SimpleNamespace] = []
    if message.get("content"):
        content.append(SimpleNamespace(type="text", text=message["content"]))
    for call in message.get("tool_calls") or []:
        try:
            arguments = json.loads(call["function"].get("arguments") or "{}")
        except json.JSONDecodeError:
            arguments = {}
        content.append(
            SimpleNamespace(
                type="tool_use",
                id=call["id"],
                name=call["function"]["name"],
                input=arguments,
                raw=call,
            )
        )
    has_calls = any(b.type == "tool_use" for b in content)
    stop = "tool_use" if has_calls else _STOP.get(choice.get("finish_reason"), "end_turn")
    raw = data.get("usage") or {}
    prompt = raw.get("prompt_tokens", 0) or 0
    cached = (raw.get("prompt_tokens_details") or {}).get("cached_tokens", 0) or 0
    # Thinking tokens are billed as output: total - prompt counts them, completion may not.
    output = max(raw.get("completion_tokens", 0) or 0, (raw.get("total_tokens", 0) or 0) - prompt)
    usage = SimpleNamespace(
        input_tokens=prompt - cached,
        output_tokens=output,
        cache_creation_input_tokens=0,
        cache_read_input_tokens=cached,
    )
    request_id = headers.get("x-request-id") if headers is not None else None
    return SimpleNamespace(
        content=content,
        stop_reason=stop,
        stop_details=None,
        usage=usage,
        model=model,
        _request_id=request_id,
    )
