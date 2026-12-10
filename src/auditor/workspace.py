"""The repository as it looks with a PR applied, read-only, behind three tools.

A reviewer that sees only the diff cannot follow a value into a helper the PR did not touch,
or check whether a route already has an auth middleware. These tools let it look. They are
served to the model by the workspace MCP server (``mcp_workspace.py``).

Everything is confined to the checkout: no absolute paths, no ``..``, no ``.git``, no symlink
that leads outside, nothing large or binary, no regular expressions (a model-written pattern
must not be able to hang the server). File text is the PR author's as much as anyone's, so the
prompts treat tool results as untrusted, like the PR itself.
"""

from __future__ import annotations

from pathlib import Path, PurePosixPath

from auditor.diff import apply_patch, changed_lines

MAX_FILE_BYTES = 512_000
MAX_READ_LINES = 300
MAX_LINE_CHARS = 400
MAX_SEARCH_RESULTS = 40
MAX_LIST_ENTRIES = 300
SKIP_DIRS = {".git", "node_modules", "dist", "build", "coverage", ".angular", "vendor"}


class ToolError(ValueError):
    """A refused or failed tool call; the message goes back to the model."""


class Workspace:
    def __init__(self, root: Path, diff: str = ""):
        self.root = root.resolve()
        if not self.root.is_dir():
            raise ToolError(f"workspace root {root} is not a directory")
        self.changed = changed_lines(diff)
        self.overlay = apply_patch(diff, self._read_base)

    # -- paths -----------------------------------------------------------------------------

    def _clean(self, path: str) -> str:
        """A safe repository-relative POSIX path, or ToolError. ``""`` is the root."""
        raw = (path or ".").replace("\\", "/").strip()
        pure = PurePosixPath(raw)
        if pure.is_absolute() or (pure.parts and ":" in pure.parts[0]):
            raise ToolError(f"{path!r}: use a path relative to the repository root")
        parts = [p for p in pure.parts if p not in ("", ".")]
        if any(p == ".." for p in parts):
            raise ToolError(f"{path!r}: '..' is not allowed")
        if any(p in SKIP_DIRS for p in parts):
            raise ToolError(f"{path!r}: that directory is not available")
        rel = "/".join(parts)
        full = (self.root / rel).resolve()
        if full != self.root and self.root not in full.parents:
            raise ToolError(f"{path!r}: outside the repository")
        return rel

    def _read_base(self, rel: str) -> str | None:
        full = (self.root / rel).resolve()
        if self.root not in full.parents or not full.is_file():
            return None
        data = full.read_bytes()
        if len(data) > MAX_FILE_BYTES or b"\0" in data[:8192]:
            return None
        return data.decode("utf-8", errors="replace")

    def base_text(self, rel: str) -> str | None:
        """A file as it was before the PR; ``None`` if it did not exist (or is binary)."""
        return self._read_base(rel)

    def text(self, rel: str) -> str | None:
        """A file as it is with the PR applied; ``None`` if it does not exist (or is binary)."""
        if rel in self.overlay:
            return self.overlay[rel]
        return self._read_base(rel)

    def _files_under(self, rel: str) -> list[str]:
        prefix = f"{rel}/" if rel else ""
        found: set[str] = set()
        start = self.root / rel if rel else self.root
        if start.is_dir():
            stack = [start]
            while stack:
                folder = stack.pop()
                for entry in folder.iterdir():
                    if entry.name in SKIP_DIRS or entry.is_symlink():
                        continue
                    if entry.is_dir():
                        stack.append(entry)
                    elif entry.is_file():
                        found.add(entry.relative_to(self.root).as_posix())
        elif start.is_file():
            found.add(rel)
        for path, text in self.overlay.items():
            if path == rel or path.startswith(prefix):
                (found.add if text is not None else found.discard)(path)
        return sorted(found)

    def _mark(self, rel: str, line: int) -> str:
        changes = self.changed.get(rel)
        return "+" if changes and line in changes.added else " "

    # -- tools -----------------------------------------------------------------------------

    def read_file(self, path: str, start_line: int = 1, end_line: int = 0) -> str:
        rel = self._clean(path)
        text = self.text(rel) if rel else None
        if text is None:
            raise ToolError(f"{path!r}: no such file (or it is binary or too large)")
        lines = text.splitlines()
        start = max(1, start_line)
        end = len(lines) if end_line <= 0 else min(end_line, len(lines))
        end = min(end, start + MAX_READ_LINES - 1)
        if start > len(lines):
            raise ToolError(f"{path!r} has {len(lines)} lines")
        header = f"=== {rel} (lines {start}-{end} of {len(lines)}"
        if rel in self.changed:
            header += "; '+' marks lines this PR added"
        out = [header + ")"]
        for n in range(start, end + 1):
            out.append(f"{n:>5} {self._mark(rel, n)} {lines[n - 1][:MAX_LINE_CHARS]}")
        if end < len(lines) and end - start + 1 == MAX_READ_LINES:
            out.append(f"... {len(lines) - end} more lines: read on with start_line={end + 1}")
        return "\n".join(out)

    def search_code(self, query: str, path: str = "", ignore_case: bool = False) -> str:
        if not query.strip():
            raise ToolError("query is empty")
        rel = self._clean(path)
        needle = query.lower() if ignore_case else query
        hits: list[str] = []
        files = self._files_under(rel)
        for file in files:
            text = self.text(file)
            if text is None:
                continue
            for n, line in enumerate(text.splitlines(), start=1):
                if needle in (line.lower() if ignore_case else line):
                    hits.append(f"{file}:{n}:{self._mark(file, n)} {line.strip()[:200]}")
                    if len(hits) >= MAX_SEARCH_RESULTS:
                        hits.append(f"... stopped at {MAX_SEARCH_RESULTS} matches: narrow the path")
                        return "\n".join(hits)
        return "\n".join(hits) or f"no matches for {query!r} in {len(files)} files"

    def list_files(self, path: str = "") -> str:
        rel = self._clean(path)
        prefix = f"{rel}/" if rel else ""
        entries: set[str] = set()
        for file in self._files_under(rel):
            if file == rel:
                raise ToolError(f"{path!r} is a file: use read_file")
            rest = file[len(prefix) :]
            entries.add(rest.split("/", 1)[0] + "/" if "/" in rest else rest)
        if not entries:
            raise ToolError(f"{path!r}: no such directory")
        changed = {f[len(prefix) :] for f in self.changed if f.startswith(prefix)}
        out = []
        for entry in sorted(entries)[:MAX_LIST_ENTRIES]:
            touched = entry in changed or (
                entry.endswith("/") and any(c.startswith(entry) for c in changed)
            )
            out.append(entry + ("  (changed by this PR)" if touched else ""))
        if len(entries) > MAX_LIST_ENTRIES:
            out.append(f"... {len(entries) - MAX_LIST_ENTRIES} more entries")
        return "\n".join(out)
