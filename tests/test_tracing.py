"""Spans, and the real Anthropic SDK against a local stand-in for the API.

The stand-in server only listens on 127.0.0.1 and answers with canned messages, so these
tests make no network calls and need no key. They check what the fakes elsewhere cannot:
that the SDK accepts our request shape (structured output, fallbacks, tools, caching), that
a tool loop can send the SDK's own response blocks back, and that the SDK's span nests under
ours with the request id.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import anthropic
import pytest
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from auditor.config import Settings
from auditor.diff import unified_diff
from auditor.evals.runner import run_auditor
from auditor.graph.pipeline import build_auditor
from auditor.llm import Tag, structured_call, tool_loop
from auditor.meter import Meter, read_ledger
from auditor.models import AuditReport, CaseLabels, Label, PullRequest
from auditor.sim import SimClient
from auditor.tracing import TRACER

SPANS = InMemorySpanExporter()


@pytest.fixture(scope="module", autouse=True)
def provider():
    current = trace.get_tracer_provider()
    if isinstance(current, TracerProvider):
        current.add_span_processor(SimpleSpanProcessor(SPANS))
    else:
        tp = TracerProvider()
        tp.add_span_processor(SimpleSpanProcessor(SPANS))
        trace.set_tracer_provider(tp)
    yield


@pytest.fixture(autouse=True)
def clear():
    SPANS.clear()


OLD = "".join(f"l{i}\n" for i in range(1, 31))


def case(cid: str):
    diff = unified_diff("a.ts", OLD, OLD.replace("l5\n", "v5\n"))
    pr = PullRequest(id=cid, title="t", body="b", diff=diff)
    return pr, CaseLabels(
        id=cid, kind="planted", labels=[Label(file="a.ts", line_start=5, line_end=5, cwe=89)]
    )


def test_one_trace_per_run_with_a_span_per_case_and_call():
    cases = [case("p1"), case("p2")]
    auditor = build_auditor("planner-parallel", Settings(_env_file=None), SimClient(cases))
    with TRACER.start_as_current_span("audit.run"):
        results, _ = run_auditor(auditor, [pr for pr, _ in cases], concurrency=2)
    spans = SPANS.get_finished_spans()
    by_id = {s.context.span_id: s for s in spans}
    run = next(s for s in spans if s.name == "audit.run")
    cases_ = [s for s in spans if s.name == "audit.case"]
    calls = [s for s in spans if s.name.startswith("audit.call")]
    assert {s.attributes["auditor.case_id"] for s in cases_} == {"p1", "p2"}
    assert all(s.parent.span_id == run.context.span_id for s in cases_)
    assert len(calls) == sum(r.calls for r in results) == 10
    for call in calls:
        parent = by_id[call.parent.span_id]
        assert parent.name == "audit.case"
        assert parent.attributes["auditor.case_id"] == call.attributes["auditor.case_id"]
        assert call.context.trace_id == run.context.trace_id
    worker = next(s for s in calls if s.name == "audit.call worker:injection")
    assert worker.attributes["gen_ai.usage.input_tokens"] == 1000
    assert worker.attributes["auditor.cost_usd"] > 0


# -- the real SDK against a local stand-in ---------------------------------------------------


def text_message(text: str, model="claude-opus-5-5") -> dict:
    return {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": [{"type": "text", "text": text}],
        "stop_reason": "end_turn",
        "stop_sequence": None,
        "usage": {"input_tokens": 50, "output_tokens": 7, "cache_creation_input_tokens": 0,
                  "cache_read_input_tokens": 40},
    }  # fmt: skip


def tool_message() -> dict:
    return {
        **text_message(""),
        "content": [
            {"type": "thinking", "thinking": "look at the file", "signature": "sig"},
            {"type": "tool_use", "id": "toolu_1", "name": "read_file", "input": {"path": "a.ts"}},
        ],
        "stop_reason": "tool_use",
    }


class StandIn:
    def __init__(self, replies: list[dict]):
        self.replies = replies
        self.requests: list[tuple[dict, dict]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.requests.append((dict(self.headers), body))
                payload = json.dumps(outer.replies.pop(0)).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("request-id", f"req_{len(outer.requests)}")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.client = anthropic.Anthropic(
            api_key="not-a-key",
            base_url=f"http://127.0.0.1:{self.server.server_address[1]}",
            max_retries=0,
        )

    def close(self):
        self.server.shutdown()


@pytest.fixture
def stand_in():
    servers = []

    def make(replies):
        servers.append(StandIn(replies))
        return servers[-1]

    yield make
    for s in servers:
        s.close()


def test_sdk_accepts_our_request_and_its_span_nests_under_ours(stand_in, tmp_path):
    api = stand_in([text_message('{"findings": []}')])
    meter = Meter(tmp_path / "l.jsonl")
    result = structured_call(
        api.client,
        AuditReport,
        model="claude-opus-5-5",
        effort="high",
        max_tokens=1000,
        fallbacks="default",
        system="s",
        user="u",
        tag=Tag(meter=meter, case_id="p1", node="single"),
    )
    meter.close()
    assert result.error is None and result.parsed == AuditReport(findings=[])
    assert result.usage.cache_read_input_tokens == 40

    headers, body = api.requests[0]
    assert body["output_config"]["effort"] == "high"
    assert body["output_config"]["format"]["type"] == "json_schema"
    assert body["fallbacks"] == "default"
    assert "server-side-fallback-2026-07-01" in headers["anthropic-beta"]

    end = next(r for r in read_ledger(tmp_path / "l.jsonl") if r["event"] == "end")
    assert end["request_id"] == "req_1"

    spans = SPANS.get_finished_spans()
    ours = next(s for s in spans if s.name == "audit.call single")
    sdk = [s for s in spans if s.name == "anthropic.messages.create"]
    assert len(sdk) == 1, [s.name for s in spans]
    assert sdk[0].parent.span_id == ours.context.span_id
    assert sdk[0].attributes["gen_ai.usage.output_tokens"] == 7


def test_a_tool_loop_sends_the_sdk_blocks_back_unchanged(stand_in):
    api = stand_in([tool_message(), text_message('{"findings": []}')])

    class Box:
        definitions = [{"name": "read_file", "description": "read", "input_schema": {
            "type": "object", "properties": {"path": {"type": "string"}}}}]  # fmt: skip

        def call(self, name, arguments):
            return f"=== {arguments['path']}", False

    result = tool_loop(
        api.client,
        AuditReport,
        Box(),
        model="claude-opus-5-5",
        effort="high",
        max_tokens=1000,
        fallbacks="off",
        system="s",
        user="u",
        max_turns=2,
    )
    assert result.error is None and result.tool_calls == 1 and len(result.turns) == 2
    _, second = api.requests[1]
    assert second["cache_control"] == {"type": "ephemeral"}
    assistant = second["messages"][1]
    assert [b["type"] for b in assistant["content"]] == ["thinking", "tool_use"]
    assert assistant["content"][0]["signature"] == "sig"  # thinking goes back as it came
    assert second["messages"][2]["content"] == [
        {"type": "tool_result", "tool_use_id": "toolu_1", "content": "=== a.ts"}
    ]
