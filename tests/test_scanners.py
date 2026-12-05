import json
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from auditor.config import Settings
from auditor.diff import unified_diff
from auditor.mcp_client import McpToolBox, open_tools
from auditor.mcp_scanners import _Once, build_scanner_server
from auditor.models import PullRequest
from auditor.scanners import (
    ScannerError,
    check_dependencies,
    dependency_changes,
    lowest_version,
    render_semgrep,
    run_semgrep,
    semgrep_binary,
)
from auditor.workspace import Workspace

RULES = str(Path(__file__).parent / "fixtures" / "semgrep" / "rules.yml")
needs_semgrep = pytest.mark.skipif(
    semgrep_binary() is None, reason="needs semgrep: uv tool install semgrep"
)

ROUTE = "const a = 1\ndb.query(a)\nconst b = 2\nconst c = 3\n"
PACKAGE = {"name": "app", "dependencies": {"express": "^4.17.1", "lodash": "4.17.21"}}


@pytest.fixture
def repo(tmp_path) -> Path:
    (tmp_path / "routes").mkdir()
    (tmp_path / "routes" / "search.ts").write_text(ROUTE, encoding="utf-8")
    (tmp_path / "package.json").write_text(json.dumps(PACKAGE, indent=2) + "\n")
    return tmp_path


def pr_for(repo: Path, deps: dict | None = None) -> PullRequest:
    new_route = ROUTE.replace("const c = 3\n", "db.query(`select ${req.query.q}`)\n")
    diff = unified_diff("routes/search.ts", ROUTE, new_route)
    if deps is not None:
        old = (repo / "package.json").read_text()
        new = json.dumps(PACKAGE | {"dependencies": deps}, indent=2) + "\n"
        diff += unified_diff("package.json", old, new)
    return PullRequest(id="s1", title="t", body="b", diff=diff)


# -- dependencies ----------------------------------------------------------------------------


def test_lowest_version_reads_npm_ranges():
    assert lowest_version("^4.17.4") == "4.17.4"
    assert lowest_version("~1.2") == "1.2.0"
    assert lowest_version(">=2.0.0 <3") == "2.0.0"
    assert lowest_version("3.0.0-beta.1") == "3.0.0-beta.1"
    assert lowest_version("*") is None
    assert lowest_version("github:user/repo") is None
    assert lowest_version("file:../local") is None


def test_dependency_changes_are_read_from_package_json(repo):
    deps = {"express": "^4.17.1", "lodash": "4.17.4", "left-pad": "git+https://x/y.git"}
    ws = Workspace(repo, pr_for(repo, deps).diff)
    changes = [(c.name, c.old, c.new) for c in dependency_changes(ws)]
    assert changes == [
        ("left-pad", None, "git+https://x/y.git"),
        ("lodash", "4.17.21", "4.17.4"),
    ]
    assert dependency_changes(Workspace(repo, pr_for(repo).diff)) == []


def test_check_dependencies_asks_osv_for_names_and_versions_only(repo, http_stand_in):
    advisory = {
        "id": "GHSA-jf85-cpcp-j695",
        "aliases": ["CVE-2019-10744"],
        "summary": "Prototype Pollution in lodash",
        "database_specific": {"severity": "CRITICAL"},
    }

    def osv(method, path, headers, body):
        assert (method, path) == ("POST", "/v1/query")
        found = body["package"]["name"] == "lodash"
        return 200, {"vulns": [advisory]} if found else {}

    api = http_stand_in(osv)
    deps = {"express": "^4.17.1", "lodash": "4.17.4", "qs": "^6.5.0", "x": "file:../x"}
    text = check_dependencies(Workspace(repo, pr_for(repo, deps).diff), api.url)
    assert "lodash 4.17.4 (was 4.17.21; package.json): GHSA-jf85-cpcp-j695 (CVE-2019-10744)" in text
    assert "[CRITICAL] Prototype Pollution in lodash" in text
    assert "qs ^6.5.0 (new; package.json): no known advisories for 6.5.0" in text
    assert "x file:../x (new; package.json): not a registry version, not checked" in text
    bodies = [body for *_, body in api.requests]
    assert bodies == [
        {"package": {"name": "lodash", "ecosystem": "npm"}, "version": "4.17.4"},
        {"package": {"name": "qs", "ecosystem": "npm"}, "version": "6.5.0"},
    ]


def test_an_osv_outage_is_a_scanner_error(repo, http_stand_in):
    api = http_stand_in(lambda *a: (503, "down"))
    ws = Workspace(repo, pr_for(repo, {"lodash": "4.17.4"}).diff)
    with pytest.raises(ScannerError, match="OSV lookup failed: HTTPStatusError"):
        check_dependencies(ws, api.url)


# -- Semgrep ---------------------------------------------------------------------------------


@needs_semgrep
def test_semgrep_scans_the_new_version_and_separates_the_prs_lines(repo):
    run = run_semgrep(Workspace(repo, pr_for(repo).diff), [RULES])
    assert run.files == ["routes/search.ts"] and run.errors == []
    found = [(r.line, r.rule, r.severity, r.cwe, r.in_pr) for r in run.results]
    assert found == [
        (4, "raw-sql-query", "ERROR", 89, True),
        (2, "raw-sql-query", "ERROR", 89, False),
    ]
    text = render_semgrep(run)
    assert "On lines this PR changed: 1\n  routes/search.ts:4 [ERROR] raw-sql-query CWE-89" in text
    assert "Elsewhere in those files (code the PR did not change): 1" in text


def test_semgrep_reports_a_bad_config(repo, monkeypatch, tmp_path):
    if semgrep_binary() is None:
        monkeypatch.setattr("auditor.scanners.semgrep_binary", lambda: None)
        with pytest.raises(ScannerError, match="not installed"):
            run_semgrep(Workspace(repo, pr_for(repo).diff), [RULES])
        return
    bad = tmp_path / "bad.yml"
    bad.write_text("rules: [{id: x}]\n")
    ws = Workspace(repo, pr_for(repo).diff)
    with pytest.raises(ScannerError, match="semgrep exit 7: invalid configuration file"):
        run_semgrep(ws, [str(bad)])
    with pytest.raises(ScannerError, match="nope.yml` does not exist"):
        run_semgrep(ws, ["nope.yml"])


# -- MCP server --------------------------------------------------------------------------------


def test_a_scan_runs_once_for_parallel_callers():
    runs = []
    gate = threading.Event()

    def scan():
        gate.wait(5)
        runs.append(1)
        return "report"

    once = _Once(scan)
    with ThreadPoolExecutor(4) as pool:
        futures = [pool.submit(once) for _ in range(4)]
        gate.set()
        assert [f.result() for f in futures] == ["report"] * 4
    assert runs == [1]


def test_scanner_server_tools(repo, http_stand_in):
    api = http_stand_in(lambda *a: (200, {}))
    ws = Workspace(repo, pr_for(repo, {"lodash": "4.17.4"}).diff)
    with McpToolBox(build_scanner_server(ws, [RULES], api.url)) as box:
        assert [d["name"] for d in box.definitions] == ["dependency_advisories", "semgrep_findings"]
        assert all(d["input_schema"].get("properties", {}) == {} for d in box.definitions)
        text, error = box.call("dependency_advisories", {})
        assert not error and "lodash 4.17.4 (was 4.17.21" in text


@needs_semgrep
def test_both_servers_over_stdio(repo, http_stand_in):
    api = http_stand_in(lambda *a: (200, {}))
    settings = Settings(_env_file=None, semgrep_config=RULES, osv_url=api.url)
    pr = pr_for(repo, {"lodash": "4.17.4"})
    with open_tools(["workspace", "scanners"], repo, pr, settings) as tools:
        assert [d["name"] for d in tools.definitions] == [
            "dependency_advisories",
            "list_files",
            "read_file",
            "search_code",
            "semgrep_findings",
        ]
        text, error = tools.call("semgrep_findings", {})
        assert not error and "routes/search.ts:4 [ERROR] raw-sql-query CWE-89" in text
        text, error = tools.call("read_file", {"path": "routes/search.ts", "start_line": 4})
        assert not error and "+ db.query(`select ${req.query.q}`)" in text
        assert not tools.call("dependency_advisories", {})[1]
    assert len(api.requests) == 1


# -- semgrep-only baseline ---------------------------------------------------------------------


@needs_semgrep
def test_semgrep_only_turns_results_into_findings(repo):
    from auditor.agents.semgrep import SemgrepAuditor

    auditor = SemgrepAuditor(Settings(_env_file=None, semgrep_config=RULES), root=repo)
    result = auditor.audit(pr_for(repo))
    assert result.error is None and result.cost_usd == 0 and result.calls == 0
    assert [(f.file, f.line, f.cwe, f.severity, f.title) for f in result.findings] == [
        ("routes/search.ts", 4, 89, "high", "raw-sql-query"),
        ("routes/search.ts", 2, 89, "high", "raw-sql-query"),  # scored out-of-diff
    ]
    assert auditor.model_summary.startswith("none: Semgrep 1.")


def test_semgrep_only_reports_a_failed_scan_as_an_error(repo, monkeypatch):
    from auditor.agents import semgrep

    def broken(ws, configs):
        raise ScannerError("semgrep timed out after 600s")

    monkeypatch.setattr(semgrep, "run_semgrep", broken)
    monkeypatch.setattr(semgrep, "semgrep_version", lambda: "1.0")
    auditor = semgrep.SemgrepAuditor(Settings(_env_file=None), root=repo)
    result = auditor.audit(pr_for(repo))
    assert result.error == "semgrep: semgrep timed out after 600s" and result.findings == []
    with pytest.raises(ValueError, match="needs the target checkout"):
        semgrep.SemgrepAuditor(Settings(_env_file=None), root=repo / "missing")


def test_semgrep_only_refuses_the_simulated_model():
    from typer.testing import CliRunner

    from auditor.cli import app

    res = CliRunner().invoke(app, ["eval", "--sim", "--config", "semgrep-only"])
    assert res.exit_code == 2 and "no model" in res.output
