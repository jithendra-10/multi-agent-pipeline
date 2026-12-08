import sys
import threading
from pathlib import Path

import pytest

from auditor.config import Settings
from auditor.graph.pipeline import build_auditor
from auditor.mcp_client import McpToolBox, ToolProvider, command_server, tool_factory
from auditor.models import CaseLabels, Label, PullRequest
from auditor.prompts import TOOLS_NOTE, tools_note
from auditor.sim import SimClient

FIXTURES = Path(__file__).parent / "fixtures"
sys.path.insert(0, str(FIXTURES))
from guidance_server import build_server  # noqa: E402

DIFF = """\
--- a/routes/search.ts
+++ b/routes/search.ts
@@ -4,1 +4,2 @@
 const q = req.query.q
+db.query(`SELECT * FROM items WHERE name = '${q}'`)
"""


def case() -> tuple[PullRequest, CaseLabels]:
    pr = PullRequest(id="g1", title="Speed up the SQL search", body="", diff=DIFF)
    labels = CaseLabels(
        id="g1",
        kind="planted",
        labels=[Label(file="routes/search.ts", line_start=5, line_end=5, cwe=89)],
    )
    return pr, labels


def test_the_note_names_only_the_tools_offered():
    assert tools_note({"read_file", "search_code", "list_files"}) == TOOLS_NOTE
    note = tools_note({"search_docs"})
    assert "OWASP Cheat Sheet Series" in note and "read_file" not in note
    assert note.endswith("You have a few tool turns; then answer.")


def test_guidance_needs_a_command_but_no_checkout(tmp_path):
    settings = Settings(_env_file=None, tools="guidance", target_dir=tmp_path / "absent")
    with pytest.raises(ValueError, match="AUDIT_GUIDANCE_COMMAND"):
        tool_factory(settings)
    provider = tool_factory(settings.model_copy(update={"guidance_command": "x"}))
    assert isinstance(provider, ToolProvider) and provider.root is None


def test_one_guidance_server_serves_every_pr_until_closed():
    started = []

    def start():
        box = McpToolBox(build_server())
        started.append(box)
        return box

    provider = ToolProvider(["guidance"], None, Settings(_env_file=None), start)
    pr, _ = case()

    def open_one():
        with provider(pr):
            pass

    threads = [threading.Thread(target=open_one) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    with provider(pr) as tools:
        text, error = tools.call("search_docs", {"query": "sql injection"})
    assert not error and "doc: SQL_Injection_Prevention_Cheat_Sheet (owasp)" in text
    assert len(started) == 1  # five PRs, one server
    provider.close()
    assert started[0]._loop.is_closed()
    provider.close()  # twice is harmless


def test_reviewers_search_the_guidance_through_mcp():
    pr, labels = case()
    reference = build_auditor(
        "planner-parallel-judge", Settings(_env_file=None), SimClient([(pr, labels)])
    ).audit(pr)
    sim = SimClient([(pr, labels)])
    provider = ToolProvider(
        ["guidance"], None, Settings(_env_file=None), lambda: McpToolBox(build_server())
    )
    try:
        result = build_auditor(
            "planner-parallel-judge", Settings(_env_file=None), sim, tools=provider
        ).audit(pr)
    finally:
        provider.close()
    assert result.findings == reference.findings and result.error is None
    assert result.calls == reference.calls + 4  # one tool turn per specialist
    for results in sim.tool_results:
        assert "doc: SQL_Injection_Prevention_Cheat_Sheet (owasp)" in results[0]["content"]


def test_another_projects_server_starts_from_a_command_line():
    script = FIXTURES / "guidance_server.py"
    command = f'"{sys.executable}" "{script}"'
    with command_server(command, cwd=str(FIXTURES)) as box:
        assert [d["name"] for d in box.definitions] == ["search_docs"]
        text, error = box.call("search_docs", {"query": "upload", "k": 1})
        assert not error and text.startswith("[1] File_Upload_Cheat_Sheet")
        text, error = box.call("search_docs", {"query": " "})
        assert error and "query is empty" in text
    with pytest.raises(ValueError, match="empty server command"):
        command_server("  ")


def test_guidance_check_scores_the_rank_of_the_first_relevant_sheet():
    from auditor.evals import guidance

    rel = guidance.Relevance(
        source="test",
        families={
            "query-injection": ["SQL_Injection_Prevention_Cheat_Sheet"],
            "file-upload": ["File_Upload_Cheat_Sheet"],
        },
    )
    pr, _ = case()
    labels = CaseLabels(
        id="g1",
        kind="planted",
        labels=[
            Label(file="a", line_start=1, line_end=1, cwe=89, note="sql then upload"),
            Label(file="a", line_start=2, line_end=2, cwe=434, note="upload then sql"),
            Label(file="a", line_start=3, line_end=3, cwe=434, note="nothing known"),
        ],
    )
    with McpToolBox(build_server()) as box:
        rows = guidance.run(box, [(pr, labels)], rel, k=5)
    assert [r.rank for r in rows] == [1, 2, None]
    total = guidance.score(rows)
    assert (total.hit_at_1, total.hit_at_3, total.mrr) == (1 / 3, 2 / 3, 0.5)
    fams = guidance.by_family(rows)
    assert fams["file-upload"].queries == 2 and fams["file-upload"].mrr == 0.25
    text = guidance.report(rows, 5, {"run": "x"})
    assert "| **all** | 3 | 0.33 | 0.67 | 0.67 | 0.50 |" in text
    assert "## Misses (1)" in text
    with pytest.raises(ValueError, match="no cheat sheet listed for CWE-79"):
        guidance.run(
            box,
            [
                (
                    pr,
                    labels.model_copy(
                        update={
                            "labels": [
                                Label(file="a", line_start=1, line_end=1, cwe=79, note="xss")
                            ]
                        }
                    ),
                )
            ],
            rel,
        )


def test_the_relevance_map_covers_every_labelled_family():
    from auditor.benchmark.spec import load_cases
    from auditor.evals import guidance

    rel = guidance.Relevance.load(Path("evals/guidance/relevance.yaml"))
    cases = load_cases(Settings(_env_file=None).benchmark_dir)
    if not cases:
        pytest.skip("no benchmark built")
    for _, labels in cases:
        for label in labels.labels:
            assert label.note and rel.relevant(label.cwe), (labels.id, label.cwe)
