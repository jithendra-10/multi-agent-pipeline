"""The client side of the project's MCP servers.

- ``McpToolBox``: sync access to one server's tools from worker threads, over stdio or, in
  tests, to the same server in-process.
- ``ToolSet``: several boxes as one, which is what a reviewer sees.
- ``stdio_server``: start one of this project's servers as a subprocess. It gets MCP's minimal
  default environment plus only what is passed in ``env``, so the Anthropic key never
  reaches a tool server, and the GitHub token reaches only the GitHub server.
- ``command_server``: start another project's server from a command line (the guidance
  server of 01-production-rag).
- ``tool_factory``: what ``AUDIT_TOOLS`` asks for, as a ``ToolProvider``.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
import os
import shlex
import sys
import tempfile
import threading
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager
from pathlib import Path
from typing import Any

from mcp import Client, StdioServerParameters
from mcp.client.stdio import get_default_environment
from mcp.server.mcpserver import MCPServer

from auditor.models import PullRequest

TOOL_SETS = ("workspace", "scanners", "guidance")


class McpToolBox:
    """Sync access to an MCP server's tools from worker threads.

    One background thread runs an event loop that holds the connection; ``call`` hands each
    tool call to it and waits. Works for a stdio subprocess or an in-process server."""

    def __init__(self, server: StdioServerParameters | MCPServer, timeout: float = 600.0):
        self.timeout = timeout
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._thread.start()
        self._ready: concurrent.futures.Future = concurrent.futures.Future()
        self._stop: asyncio.Event | None = None
        self._client: Client | None = None
        self._main = asyncio.run_coroutine_threadsafe(self._serve(server), self._loop)
        try:
            self.definitions: list[dict[str, Any]] = self._ready.result(60)
        except BaseException:
            self.close()
            raise
        self.names = {d["name"] for d in self.definitions}

    async def _serve(self, server: StdioServerParameters | MCPServer) -> None:
        self._stop = asyncio.Event()
        try:
            async with Client(server) as client:
                listed = await client.list_tools()
                self._client = client
                definitions = [
                    {
                        "name": tool.name,
                        "description": tool.description or "",
                        "input_schema": tool.input_schema,
                    }
                    for tool in sorted(listed.tools, key=lambda t: t.name)  # stable cache prefix
                ]
                self._ready.set_result(definitions)
                await self._stop.wait()
        except BaseException as exc:
            if not self._ready.done():
                self._ready.set_exception(exc)
            raise

    def call(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        if name not in self.names:
            return f"unknown tool {name!r}; available: {', '.join(sorted(self.names))}", True
        assert self._client is not None
        future = asyncio.run_coroutine_threadsafe(
            self._client.call_tool(name, arguments), self._loop
        )
        result = future.result(self.timeout)
        text = "\n".join(c.text for c in result.content if getattr(c, "type", "") == "text")
        return text or "(no output)", bool(result.is_error)

    def close(self) -> None:
        if self._loop.is_closed():
            return
        if self._stop is not None:
            self._loop.call_soon_threadsafe(self._stop.set)
        with contextlib.suppress(BaseException):  # a startup error was already raised
            self._main.result(30)
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(30)
        self._loop.close()

    def __enter__(self) -> McpToolBox:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class ToolSet:
    """Several tool boxes behind one ``definitions`` list, each call routed by tool name."""

    def __init__(self, boxes: list[Any]):
        self.boxes = boxes
        self.route: dict[str, Any] = {}
        for box in boxes:
            for d in box.definitions:
                if d["name"] in self.route:
                    raise ValueError(f"two servers offer a tool named {d['name']!r}")
                self.route[d["name"]] = box
        self.definitions = sorted(
            (d for box in boxes for d in box.definitions), key=lambda d: d["name"]
        )

    def call(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        box = self.route.get(name)
        if box is None:
            return f"unknown tool {name!r}; available: {', '.join(sorted(self.route))}", True
        return box.call(name, arguments)


def stdio_server(module: str, args: list[str], env: dict[str, str] | None = None) -> McpToolBox:
    """Start ``python -m <module> <args>`` as an MCP server and connect to it."""
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", module, *args],
        env=get_default_environment() | (env or {}),
    )
    return McpToolBox(params)


def command_server(command: str, cwd: str = "", timeout: float = 600.0) -> McpToolBox:
    """Start an MCP server from a command line, e.g. another project's server::

        D:/rag/.venv/Scripts/python.exe -m rag.mcp_server --store local:data/index-owasp

    It gets the same minimal environment as this project's own servers."""
    if os.name == "nt":  # POSIX quoting reads a Windows path's backslashes as escapes
        command = command.replace("\\", "/")
    argv = shlex.split(command)
    if not argv:
        raise ValueError("empty server command")
    params = StdioServerParameters(
        command=argv[0], args=argv[1:], env=get_default_environment(), cwd=cwd or None
    )
    return McpToolBox(params, timeout=timeout)


PER_PR = ("workspace", "scanners")  # servers that see one PR's code; "guidance" does not


def parse_tool_sets(value: str) -> list[str]:
    names = [] if value.strip() in ("", "off") else [v.strip() for v in value.split(",")]
    unknown = [n for n in names if n not in TOOL_SETS]
    if unknown:
        raise ValueError(f"AUDIT_TOOLS: unknown tool set {unknown[0]!r}; use off or {TOOL_SETS}")
    return names


@contextmanager
def open_tools(
    names: list[str], root: Path | None, pr: PullRequest, settings: Any, shared: list[Any] = ()
) -> Iterator[ToolSet]:
    """Start the per-PR servers side by side (start-up dominates) and join their tools with
    the ``shared`` boxes, which stay open after this PR."""
    with tempfile.TemporaryDirectory(prefix="audit-tools-") as tmp, ExitStack() as stack:
        names = [n for n in names if n in PER_PR]
        commands = {}
        if names:
            assert root is not None
            pr_file = Path(tmp) / "pr.json"
            pr_file.write_text(pr.model_dump_json(), encoding="utf-8")
            common = ["--root", str(root.resolve()), "--pr", str(pr_file)]
            scan = ["--semgrep-config", settings.semgrep_config, "--osv-url", settings.osv_url]
            commands = {
                "workspace": ("auditor.mcp_workspace", common),
                "scanners": ("auditor.mcp_scanners", [*common, *scan]),
            }
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(names) or 1) as pool:
            futures = [pool.submit(stdio_server, *commands[name]) for name in names]
        boxes, errors = [], []
        for future in futures:  # every server that started is closed on the way out
            if future.exception() is None:
                boxes.append(stack.enter_context(future.result()))
            else:
                errors.append(future.exception())
        if errors:
            raise errors[0]
        yield ToolSet([*boxes, *shared])


ToolFactory = Callable[[PullRequest], AbstractContextManager[Any]]


class ToolProvider:
    """What ``AUDIT_TOOLS`` asks for, as a per-PR factory: ``provider(pr)`` opens that PR's
    servers. The guidance server knows nothing of the PR, and loading its embedding model
    takes a while, so it is started once, on the first PR that needs it, and shared by
    every PR until ``close``."""

    def __init__(self, names: list[str], root: Path | None, settings: Any, guidance=None):
        self.names = names
        self.root = root
        self.settings = settings
        self._start_guidance = guidance
        self._guidance: Any = None
        self._lock = threading.Lock()

    def _shared(self) -> list[Any]:
        if "guidance" not in self.names:
            return []
        with self._lock:
            if self._guidance is None:
                self._guidance = self._start_guidance()
            return [self._guidance]

    def __call__(self, pr: PullRequest) -> AbstractContextManager[ToolSet]:
        return open_tools(self.names, self.root, pr, self.settings, self._shared())

    def close(self) -> None:
        with self._lock:
            if self._guidance is not None:
                self._guidance.close()
                self._guidance = None


def tool_factory(settings: Any, root: Path | None = None, guidance=None) -> ToolProvider | None:
    """``None`` (no tools) or a ``ToolProvider``. ``guidance`` starts the guidance server
    (default: ``AUDIT_GUIDANCE_COMMAND``)."""
    names = parse_tool_sets(settings.tools)
    if not names:
        return None
    checkout = None
    if any(n in PER_PR for n in names):
        checkout = Path(root or settings.target_dir)
        if not checkout.is_dir():
            raise ValueError(
                f"AUDIT_TOOLS={settings.tools} needs the target checkout at {checkout}"
            )
    if "guidance" in names and guidance is None:
        if not settings.guidance_command.strip():
            raise ValueError("AUDIT_TOOLS=guidance needs AUDIT_GUIDANCE_COMMAND")
        guidance = lambda: command_server(settings.guidance_command, settings.guidance_cwd)  # noqa: E731
    return ToolProvider(names, checkout, settings, guidance)
