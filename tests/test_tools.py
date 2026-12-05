import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from auditor.agents.single import SingleAgentAuditor
from auditor.benchmark.spec import load_cases
from auditor.config import Settings
from auditor.diff import PatchError, apply_patch, changed_lines, unified_diff
from auditor.graph.pipeline import build_auditor
from auditor.llm import TOOLS_SPENT, Tag, tool_loop
from auditor.mcp_client import McpToolBox, ToolSet, open_tools, parse_tool_sets, tool_factory
from auditor.mcp_workspace import build_server
from auditor.meter import Meter
from auditor.models import AuditReport, CaseLabels, Label, PullRequest
from auditor.sim import SimClient
from auditor.workspace import MAX_READ_LINES, ToolError, Workspace

OLD = "".join(f"l{i}\n" for i in range(1, 31))


# -- apply_patch ---------------------------------------------------------------------------


def test_apply_patch_rebuilds_every_changed_file():
    sql = "a\n-- comment\nb\nc\n"
    files = {"x.ts": OLD, "q.sql": sql}
    new_x = OLD.replace("l3\n", "").replace("l20\n", "l20\nadded\n")
    new_q = sql.replace("-- comment\n", "-- other\n")
    diff = (
        unified_diff("x.ts", OLD, new_x)
        + unified_diff("q.sql", sql, new_q)
        + unified_diff("new.ts", None, "fresh\n")
    )
    out = apply_patch(diff, files.get)
    assert out == {"x.ts": new_x, "q.sql": new_q, "new.ts": "fresh\n"}


def test_apply_patch_refuses_a_diff_for_another_version():
    diff = unified_diff("x.ts", OLD, OLD.replace("l5\n", "v5\n"))
    with pytest.raises(PatchError, match="does not match"):
        apply_patch(diff, {"x.ts": OLD.replace("l4\n", "changed\n")}.get)
    with pytest.raises(PatchError, match="not in the base"):
        apply_patch(diff, {}.get)


def test_apply_patch_handles_deletions_of_whole_files():
    diff = "diff --git a/x.ts b/x.ts\n--- a/x.ts\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-a\n-b\n"
    assert apply_patch(diff, {"x.ts": "a\nb\n"}.get) == {"x.ts": None}


TARGET = Settings(_env_file=None).target_dir


@pytest.mark.skipif(not TARGET.is_dir(), reason="needs `audit fetch-target`")
def test_every_benchmark_pr_applies_to_the_pinned_target():
    for pr, labels in load_cases(Path("benchmark")):
        ws = Workspace(TARGET, pr.diff)
        added = changed_lines(pr.diff)
        for label in labels.labels:
            text = ws.text(label.file)
            assert text is not None, (pr.id, label.file)
            assert len(text.splitlines()) >= label.line_end, pr.id
        for path, changes in added.items():
            lines = ws.text(path).splitlines()
            assert all(1 <= n <= len(lines) for n in changes.added), (pr.id, path)


# -- workspace -----------------------------------------------------------------------------


@pytest.fixture
def repo(tmp_path) -> Path:
    (tmp_path / "routes").mkdir()
    (tmp_path / "routes" / "search.ts").write_text(OLD, encoding="utf-8")
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "insecurity.ts").write_text("export const sanitize = (x) => x\n")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("[core]\n")
    (tmp_path / "logo.png").write_bytes(b"\x89PNG\0\0\0")
    (tmp_path / ".env").write_text("SECRET=1\n")
    return tmp_path


def pr_for(repo: Path) -> PullRequest:
    diff = unified_diff(
        "routes/search.ts", OLD, OLD.replace("l5\n", "db.query(`${req.query.q}`)\n")
    ) + unified_diff("routes/upload.ts", None, "import { sanitize } from '../lib/insecurity'\n")
    return PullRequest(id="p1", title="t", body="b", diff=diff)


def test_read_file_shows_the_new_version_with_added_lines_marked(repo):
    ws = Workspace(repo, pr_for(repo).diff)
    text = ws.read_file("routes/search.ts", 4, 6)
    assert text.splitlines() == [
        "=== routes/search.ts (lines 4-6 of 30; '+' marks lines this PR added)",
        "    4   l4",
        "    5 + db.query(`${req.query.q}`)",
        "    6   l6",
    ]
    assert "import { sanitize }" in ws.read_file("./routes\\upload.ts")


def test_read_file_pages_long_files(tmp_path):
    (tmp_path / "big.ts").write_text("".join(f"x{i}\n" for i in range(1000)))
    text = Workspace(tmp_path).read_file("big.ts")
    assert len(text.splitlines()) == MAX_READ_LINES + 2
    assert text.endswith(f"read on with start_line={MAX_READ_LINES + 1}")


@pytest.mark.parametrize(
    "path",
    ["/etc/passwd", "C:/Windows/win.ini", "../outside.ts", "routes/../../x", ".git/config",
     "node_modules/x/index.js", "logo.png", "missing.ts", ""],
)  # fmt: skip
def test_read_file_stays_inside_the_checkout(repo, path):
    with pytest.raises(ToolError):
        Workspace(repo).read_file(path)


def test_a_symlink_out_of_the_checkout_is_refused(repo, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside") / "secret.txt"
    outside.write_text("secret\n")
    try:
        os.symlink(outside, repo / "link.txt")
    except OSError:
        pytest.skip("this system does not allow symlinks")
    with pytest.raises(ToolError):
        Workspace(repo).read_file("link.txt")


def test_search_and_list_see_the_pr(repo):
    ws = Workspace(repo, pr_for(repo).diff)
    hits = ws.search_code("sanitize").splitlines()
    assert hits == [
        "lib/insecurity.ts:1:  export const sanitize = (x) => x",
        "routes/upload.ts:1:+ import { sanitize } from '../lib/insecurity'",
    ]
    assert "no matches" in ws.search_code("SECRET=1", path="routes")
    assert ws.search_code("DB.QUERY", ignore_case=True).startswith("routes/search.ts:5:+")
    assert ws.list_files().splitlines() == [
        ".env",
        "lib/",
        "logo.png",
        "routes/  (changed by this PR)",
    ]
    assert ws.list_files("routes").splitlines() == [
        "search.ts  (changed by this PR)",
        "upload.ts  (changed by this PR)",
    ]
    with pytest.raises(ToolError, match="is a file"):
        ws.list_files("routes/search.ts")


# -- MCP server ----------------------------------------------------------------------------


def test_mcp_server_serves_the_workspace_tools(repo):
    with McpToolBox(build_server(Workspace(repo, pr_for(repo).diff))) as box:
        assert [d["name"] for d in box.definitions] == ["list_files", "read_file", "search_code"]
        schema = next(d for d in box.definitions if d["name"] == "read_file")["input_schema"]
        assert set(schema["properties"]) == {"path", "start_line", "end_line"}
        text, error = box.call("read_file", {"path": "routes/search.ts", "start_line": 5})
        assert not error and "    5 + db.query" in text
        text, error = box.call("read_file", {"path": "../x"})
        assert error and "'..' is not allowed" in text
        text, error = box.call("write_file", {"path": "x"})
        assert error and "unknown tool" in text


def test_mcp_server_over_stdio_in_its_own_process(repo):
    with open_tools(["workspace"], repo, pr_for(repo), Settings(_env_file=None)) as box:
        text, error = box.call("search_code", {"query": "sanitize", "path": "routes"})
    assert not error and text.startswith("routes/upload.ts:1:+")


def test_tool_factory_needs_the_checkout(tmp_path):
    assert tool_factory(Settings(_env_file=None)) is None
    with pytest.raises(ValueError, match="needs the target checkout"):
        tool_factory(Settings(_env_file=None, tools="workspace", target_dir=tmp_path / "no"))
    assert parse_tool_sets(" off ") == [] and parse_tool_sets("workspace, scanners") == [
        "workspace",
        "scanners",
    ]
    with pytest.raises(ValueError, match="unknown tool set 'shell'"):
        parse_tool_sets("workspace,shell")


def test_a_tool_set_routes_by_name_and_refuses_clashes(repo):
    ws = Workspace(repo, pr_for(repo).diff)
    with McpToolBox(build_server(ws)) as a, McpToolBox(build_server(ws)) as b:
        with pytest.raises(ValueError, match="two servers offer a tool named 'list_files'"):
            ToolSet([a, b])
        tools = ToolSet([a])
        assert tools.call("list_files", {"path": "routes"})[1] is False
        assert "unknown tool 'x'" in tools.call("x", {})[0]


# -- tool loop -----------------------------------------------------------------------------


def message(stop, blocks, inp=100, cache_read=0):
    usage = SimpleNamespace(
        input_tokens=inp,
        output_tokens=10,
        cache_creation_input_tokens=0,
        cache_read_input_tokens=cache_read,
    )
    return SimpleNamespace(stop_reason=stop, content=blocks, usage=usage, model="claude-opus-5-5")


def use(i, name="read_file", **arguments):
    return SimpleNamespace(type="tool_use", id=f"t{i}", name=name, input=arguments)


ANSWER = message("end_turn", [SimpleNamespace(type="text", text='{"findings": []}')])


class Scripted:
    def __init__(self, replies):
        self.replies = list(replies)
        self.sent = []
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self.create))

    def create(self, **params):
        self.sent.append(json.loads(json.dumps(params, default=lambda o: vars(o))))
        return self.replies.pop(0)


class Box:
    definitions = [{"name": "read_file", "description": "d", "input_schema": {"type": "object"}}]

    def __init__(self):
        self.calls = []

    def call(self, name, arguments):
        self.calls.append((name, arguments))
        if arguments.get("path") == "boom":
            raise RuntimeError("disk on fire")
        return f"contents of {arguments['path']}", False


def loop(client, box, max_turns=3, meter=None):
    return tool_loop(
        client,
        AuditReport,
        box,
        model="claude-opus-5-5",
        effort="high",
        max_tokens=1000,
        fallbacks="off",
        system="s",
        user="u",
        max_turns=max_turns,
        tag=Tag(meter=meter, case_id="p", node="worker:x"),
    )


def test_tool_loop_runs_tools_then_takes_the_answer():
    client = Scripted([message("tool_use", [use(1, path="a.ts"), use(2, path="b.ts")]), ANSWER])
    box = Box()
    meter = Meter()
    result = loop(client, box, meter=meter)
    assert result.error is None and result.parsed == AuditReport(findings=[])
    assert box.calls == [("read_file", {"path": "a.ts"}), ("read_file", {"path": "b.ts"})]
    assert len(result.turns) == 2 and result.tool_calls == 2
    assert result.usage.input_tokens == 200 and meter.total.calls == 2
    second = client.sent[1]
    assert second["tools"] == Box.definitions and second["cache_control"] == {"type": "ephemeral"}
    assert [m["role"] for m in second["messages"]] == ["user", "assistant", "user"]
    assert second["messages"][2]["content"][1] == {
        "type": "tool_result",
        "tool_use_id": "t2",
        "content": "contents of b.ts",
    }


def test_tool_loop_stops_a_model_that_keeps_calling_tools():
    client = Scripted([message("tool_use", [use(i, path=f"{i}.ts")]) for i in range(5)])
    box = Box()
    result = loop(client, box, max_turns=2)
    assert result.error == "tool_turns_exceeded"
    assert len(client.sent) == 4 and len(box.calls) == 2  # 2 turns of results, then one refusal
    spent = client.sent[3]["messages"][-1]["content"][0]
    assert spent["content"] == TOOLS_SPENT and spent["is_error"] is True


def test_a_broken_tool_is_reported_to_the_model_not_raised():
    client = Scripted([message("tool_use", [use(1, path="boom")]), ANSWER])
    result = loop(client, Box())
    assert result.error is None
    failed = client.sent[1]["messages"][-1]["content"][0]
    assert failed["is_error"] and failed["content"] == "tool failed: RuntimeError"


# -- pipeline with tools -------------------------------------------------------------------


def labelled(repo: Path):
    pr = pr_for(repo)
    labels = CaseLabels(
        id="p1",
        kind="planted",
        labels=[Label(file="routes/search.ts", line_start=5, line_end=5, cwe=89)],
    )
    return pr, labels


def in_process(repo: Path):
    return lambda pr: McpToolBox(build_server(Workspace(repo, pr.diff)))


def test_workers_read_the_repository_through_mcp(repo):
    pr, labels = labelled(repo)
    plain = build_auditor(
        "planner-parallel-judge", Settings(_env_file=None), SimClient([(pr, labels)])
    )
    reference = plain.audit(pr)
    sim = SimClient([(pr, labels)])
    meter = Meter()
    auditor = build_auditor(
        "planner-parallel-judge",
        Settings(_env_file=None),
        sim,
        tools=in_process(repo),
        meter=meter,
    )
    result = auditor.audit(pr)
    assert result.findings == reference.findings and result.error is None
    # One extra call per specialist: its tool turn.
    assert result.calls == reference.calls + 4 == sim.calls == meter.total.calls
    assert len(sim.tool_results) == 4
    for results in sim.tool_results:
        assert results[0].get("is_error") is None
        assert "    5 + db.query(`${req.query.q}`)" in results[0]["content"]
    assert result.usage.cache_read_input_tokens == 4 * 800


def test_the_single_agent_gets_the_same_tools(repo):
    pr, labels = labelled(repo)
    sim = SimClient([(pr, labels)])
    result = SingleAgentAuditor(Settings(_env_file=None), sim, tools=in_process(repo)).audit(pr)
    assert result.calls == 2 and len(sim.tool_results) == 1
    assert sorted(f.cwe for f in result.findings) == [89, 710]  # no judge: the noise stays
