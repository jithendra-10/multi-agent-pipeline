"""Scanners MCP server: ``semgrep_findings`` and ``dependency_advisories`` for one PR
(``scanners.py``). Started per PR next to the workspace server (``mcp_client.open_tools``)::

    python -m auditor.mcp_scanners --root data/raw/juice-shop-v20.5.0 --pr pr.json \\
        --semgrep-config p/javascript,p/secrets --osv-url https://api.osv.dev

Both tools are read-only and take no arguments: what they scan is fixed by the PR, so a model
cannot point them anywhere else. Each runs once per PR; repeated calls (from parallel workers)
get the first result. Semgrep reaches semgrep.dev for registry rules and OSV gets package names
and versions; neither gets code, and no key is needed.
"""

from __future__ import annotations

import argparse
import threading
from collections.abc import Callable
from pathlib import Path

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError as McpToolError
from mcp.types import ToolAnnotations

from auditor.models import PullRequest
from auditor.scanners import (
    DEFAULT_SEMGREP_CONFIGS,
    ScannerError,
    check_dependencies,
    render_semgrep,
    run_semgrep,
)
from auditor.workspace import ToolError, Workspace

SCANNER = ToolAnnotations(read_only_hint=True, idempotent_hint=True, open_world_hint=True)

INSTRUCTIONS = (
    "Static scanners over this pull request. Their output is a list of leads: check each one "
    "in the code before reporting it, and do not report a finding only because a rule matched."
)


class _Once:
    """Run a scan once; parallel callers wait for the same answer (errors are cached too)."""

    def __init__(self, scan: Callable[[], str]):
        self.scan = scan
        self.lock = threading.Lock()
        self.result: tuple[str, bool] | None = None

    def __call__(self) -> str:
        with self.lock:
            if self.result is None:
                try:
                    self.result = (self.scan(), False)
                except (ScannerError, ToolError) as exc:
                    self.result = (str(exc), True)
        text, failed = self.result
        if failed:
            raise McpToolError(text)
        return text


def build_scanner_server(ws: Workspace, semgrep_configs: list[str], osv_url: str) -> MCPServer:
    server = MCPServer("scanners", instructions=INSTRUCTIONS, log_level="WARNING")
    semgrep = _Once(lambda: render_semgrep(run_semgrep(ws, semgrep_configs)))
    deps = _Once(lambda: check_dependencies(ws, osv_url))

    @server.tool(annotations=SCANNER)
    def semgrep_findings() -> str:
        """Semgrep rule matches in the files this PR changes, those on lines the PR changed
        first. Takes a minute on first call; later calls return the same result."""
        return semgrep()

    @server.tool(annotations=SCANNER)
    def dependency_advisories() -> str:
        """Known advisories (OSV database) for npm dependencies this PR adds or changes in a
        package.json, checked at the lowest version each range allows."""
        return deps()

    return server


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, required=True, help="the target checkout")
    parser.add_argument("--pr", type=Path, required=True, help="PullRequest JSON file")
    parser.add_argument("--semgrep-config", default=",".join(DEFAULT_SEMGREP_CONFIGS))
    parser.add_argument("--osv-url", default="https://api.osv.dev")
    args = parser.parse_args()
    pr = PullRequest.model_validate_json(args.pr.read_text(encoding="utf-8"))
    configs = [c.strip() for c in args.semgrep_config.split(",") if c.strip()]
    build_scanner_server(Workspace(args.root, pr.diff), configs, args.osv_url).run()


if __name__ == "__main__":
    main()
