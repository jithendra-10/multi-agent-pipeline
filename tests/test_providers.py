import json

import httpx
import pytest

from auditor.config import Settings
from auditor.llm import structured_call, tool_loop
from auditor.models import AuditReport
from auditor.pricing import cost_usd
from auditor.providers import OpenAICompatClient, make_client, to_openai

ANSWER = {
    "findings": [
        {
            "file": "routes/x.ts",
            "line": 5,
            "cwe": 89,
            "severity": "high",
            "title": "SQL injection",
            "reasoning": "query string into raw SQL",
        }
    ],
}


def completion(message, finish="stop", usage=None):
    return {
        "choices": [{"message": message, "finish_reason": finish}],
        "usage": usage or {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 150},
    }


def client_for(replies, seen, **kw):
    replies = list(replies)

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        status, body = replies.pop(0)
        return (
            httpx.Response(status, json=body)
            if isinstance(body, dict)
            else httpx.Response(status, text=body)
        )

    http = httpx.Client(transport=httpx.MockTransport(handler))
    waits: list[float] = []
    client = OpenAICompatClient("k", "https://example.test/v1", http=http, sleep=waits.append, **kw)
    return client, waits


def test_answer_fields_match_the_schema():
    AuditReport.model_validate(ANSWER)  # the fixture itself must stay valid


def test_a_structured_call_becomes_a_json_schema_chat_request():
    seen: list = []
    client, _ = client_for([(200, completion({"content": json.dumps(ANSWER)}))], seen)
    result = structured_call(
        client,
        AuditReport,
        model="gemini-3.5-flash",
        effort="xhigh",
        max_tokens=4000,
        fallbacks="default",
        system="sys",
        user="diff",
    )
    assert result.error is None and result.parsed.findings[0].cwe == 89
    body = seen[0]
    assert body["messages"] == [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "diff"},
    ]
    assert body["reasoning_effort"] == "high" and body["max_tokens"] == 4000
    assert body["response_format"]["json_schema"]["strict"] is True
    assert "betas" not in body and "fallbacks" not in body
    # thinking tokens (total - prompt) count as output; free tier costs nothing
    assert (result.usage.input_tokens, result.usage.output_tokens) == (100, 50)
    assert result.cost_usd == 0.0 == cost_usd("gemini-3.5-flash", result.usage)


class Box:
    definitions = [
        {
            "name": "read_file",
            "description": "read",
            "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}},
        }
    ]

    def __init__(self):
        self.calls = []

    def call(self, name, arguments):
        self.calls.append((name, arguments))
        return "    5 + db.query(...)", False


def test_a_tool_loop_round_trips_calls_and_thought_signatures():
    call = {
        "id": "c1",
        "type": "function",
        "function": {"name": "read_file", "arguments": '{"path": "routes/x.ts"}'},
        "extra_content": {"google": {"thought_signature": "sig"}},
    }
    seen: list = []
    client, _ = client_for(
        [
            (200, completion({"content": None, "tool_calls": [call]}, finish="tool_calls")),
            (200, completion({"content": json.dumps(ANSWER)})),
        ],
        seen,
    )
    box = Box()
    result = tool_loop(
        client,
        AuditReport,
        box,
        model="gemini-3.5-flash",
        effort="high",
        max_tokens=4000,
        fallbacks="off",
        system="sys",
        user="diff",
        max_turns=3,
    )
    assert result.error is None and result.tool_calls == 1
    assert box.calls == [("read_file", {"path": "routes/x.ts"})]
    assert seen[0]["tools"][0]["function"]["name"] == "read_file"
    second = seen[1]["messages"]
    assert second[2] == {"role": "assistant", "content": None, "tool_calls": [call]}
    assert second[3] == {"role": "tool", "tool_call_id": "c1", "content": "    5 + db.query(...)"}


def test_rate_limits_wait_for_the_suggested_delay_then_retry():
    seen: list = []
    limited = '{"error": {"code": 429, "details": [{"retryDelay": "7s"}]}}'
    client, waits = client_for(
        [(429, limited), (503, "busy"), (200, completion({"content": json.dumps(ANSWER)}))], seen
    )
    result = structured_call(
        client,
        AuditReport,
        model="gemini-3.5-flash",
        effort="high",
        max_tokens=10,
        fallbacks="off",
        system="s",
        user="u",
    )
    assert result.error is None and len(seen) == 3
    assert waits == [8.0, 4.0]


def test_errors_reach_the_ledger_as_api_errors_and_daily_quota_is_not_retried():
    seen: list = []
    client, waits = client_for([(429, "Quota exceeded: GenerateRequestsPerDay")], seen)
    result = structured_call(
        client,
        AuditReport,
        model="gemini-3.5-flash",
        effort="high",
        max_tokens=10,
        fallbacks="off",
        system="s",
        user="u",
    )
    assert result.error == "api_error:429" and len(seen) == 1 and waits == []
    client, _ = client_for([(400, "bad schema")], [])
    assert (
        structured_call(
            client,
            AuditReport,
            model="m",
            effort="low",
            max_tokens=1,
            fallbacks="off",
            system="s",
            user="u",
        ).error
        == "api_error:400"
    )


def test_truncated_and_filtered_answers_map_to_the_anthropic_stop_reasons():
    for finish, error in (("length", "max_tokens"), ("content_filter", "refusal:None")):
        client, _ = client_for([(200, completion({"content": "{"}, finish=finish))], [])
        result = structured_call(
            client,
            AuditReport,
            model="gemini-3.5-flash",
            effort="high",
            max_tokens=10,
            fallbacks="off",
            system="s",
            user="u",
        )
        assert result.error == error


def test_calls_are_spaced_to_the_rate_limit():
    client, waits = client_for(
        [(200, completion({"content": "{}"}))] * 3, [], rpm=60_000
    )  # 1 ms apart
    for _ in range(3):
        client.create(**to_openai_params())
    # the sleep is faked, so the clock stands still: each call waits one slot more
    assert waits == pytest.approx([0.001, 0.002], abs=1e-4)


def to_openai_params():
    return {
        "model": "m",
        "max_tokens": 1,
        "system": "s",
        "messages": [{"role": "user", "content": "u"}],
    }


def test_settings_pick_the_client(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(ValueError, match="GEMINI_API_KEY"):
        make_client(Settings(_env_file=None, provider="gemini"))
    monkeypatch.setenv("GEMINI_API_KEY", "abc")
    client = make_client(Settings(_env_file=None, provider="gemini"))
    assert isinstance(client, OpenAICompatClient) and client.interval == 6.0
    assert "abc" not in repr(Settings(_env_file=None, provider="gemini"))
    assert to_openai(to_openai_params())["messages"][0] == {"role": "system", "content": "s"}
