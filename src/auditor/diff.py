"""Unified diffs: build them, find the lines a PR changed, and render them with line numbers."""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field

_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def unified_diff(path: str, old: str | None, new: str, context: int = 3) -> str:
    """Git-style diff for one file. ``old=None`` means the file is new."""
    old_lines = [] if old is None else old.splitlines(keepends=True)
    new_lines = new.splitlines(keepends=True)
    for lines in (old_lines, new_lines):
        if lines and not lines[-1].endswith("\n"):
            lines[-1] += "\n"
    body = "".join(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile="/dev/null" if old is None else f"a/{path}",
            tofile=f"b/{path}",
            n=context,
        )
    )
    if not body:
        return ""
    header = f"diff --git a/{path} b/{path}\n"
    if old is None:
        header += "new file mode 100644\n"
    return header + body


def _events(diff: str):
    """Walk a unified diff. Hunk lengths decide what is content, so a removed line that
    happens to start with ``-- `` (a SQL comment, say) is never mistaken for a header."""
    old_left = new_left = 0
    new_line = 0
    for raw in diff.splitlines():
        if old_left > 0 or new_left > 0:
            tag, text = raw[:1], raw[1:]
            if tag == "+":
                yield "add", new_line, text
                new_line += 1
                new_left -= 1
            elif tag == "-":
                yield "del", new_line, text
                old_left -= 1
            elif tag == "\\":
                continue
            else:
                yield "ctx", new_line, text
                new_line += 1
                old_left -= 1
                new_left -= 1
            continue
        match = _HUNK.match(raw)
        if match:
            old_left = int(match.group(2) or 1)
            new_left = int(match.group(4) or 1)
            new_line = int(match.group(3))
            yield "hunk", new_line, ""
        elif raw.startswith("+++ "):
            path = raw[4:].strip()
            yield "file", 0, path[2:] if path.startswith("b/") else path


@dataclass
class FileChanges:
    added: set[int] = field(default_factory=set)
    # New-file line positions where old lines were removed (the line after the gap).
    deletion_points: set[int] = field(default_factory=set)

    def scope(self) -> set[int]:
        """Lines a reviewer is accountable for: added lines and the edges of deletions."""
        lines = set(self.added)
        for point in self.deletion_points:
            lines.update({point - 1, point})
        return {n for n in lines if n >= 1}


def changed_lines(diff: str) -> dict[str, FileChanges]:
    """Map each file in a unified diff to the new-file lines the diff touches."""
    files: dict[str, FileChanges] = {}
    current = FileChanges()
    for kind, line, text in _events(diff):
        if kind == "file":
            current = files.setdefault(text, FileChanges())
        elif kind == "add":
            current.added.add(line)
        elif kind == "del":
            current.deletion_points.add(line)
    return files


def visible_lines(diff: str) -> dict[str, set[int]]:
    """New-file line numbers shown in the diff (added and context lines), per file."""
    files: dict[str, set[int]] = {}
    current: set[int] = set()
    for kind, line, text in _events(diff):
        if kind == "file":
            current = files.setdefault(text, set())
        elif kind in ("add", "ctx"):
            current.add(line)
    return files


def snippet(diff: str, path: str, line: int, radius: int = 3) -> str:
    """The numbered-diff lines of one file around ``line``, for showing a finding in context."""
    out: list[str] = []
    in_file = False
    for kind, n, text in _events(diff):
        if kind == "file":
            in_file = text == path
        elif in_file and kind in ("add", "ctx", "del") and abs(n - line) <= radius:
            if kind == "del":
                out.append(f"{'':>5} - {text}")
            else:
                out.append(f"{n:>5} {'+' if kind == 'add' else ' '} {text}")
    return "\n".join(out)


def render_numbered(diff: str) -> str:
    """Diff with explicit new-file line numbers, so a model never has to count hunk offsets.

    ``   42 + code`` is added line 42, ``   42   code`` an unchanged one, and ``      - code``
    a removed line (it has no number in the new file).
    """
    out: list[str] = []
    for kind, line, text in _events(diff):
        if kind == "file":
            out.append(f"=== {text}")
        elif kind == "hunk":
            out.append("...")
        elif kind == "add":
            out.append(f"{line:>5} + {text}")
        elif kind == "del":
            out.append(f"{'':>5} - {text}")
        else:
            out.append(f"{line:>5}   {text}")
    return "\n".join(out)


class PatchError(ValueError):
    """The diff does not apply to the base files."""


def _strip_prefix(path: str) -> str | None:
    path = path.split("\t", 1)[0].strip()
    if path == "/dev/null":
        return None
    return path[2:] if path[:2] in ("a/", "b/") else path


def apply_patch(diff: str, read_base) -> dict[str, str | None]:
    """The files a unified diff changes, as they are after it: ``{path: text}``, with ``None``
    for a deleted file. ``read_base(path)`` gives a file's text before the change.

    Context and removed lines are checked against the base, so a diff written against
    another version fails loudly instead of producing a file nobody wrote."""
    out: dict[str, str | None] = {}
    base: list[str] = []
    new: list[str] = []
    pos = 0
    old_path: str | None = None
    target: str | None = None  # the file being built; "" before the first +++ line
    deleted = False
    old_left = new_left = 0

    def finish() -> None:
        if target is None:
            return
        out[target] = None if deleted else "".join(line + "\n" for line in new + base[pos:])

    for raw in diff.splitlines():
        if old_left > 0 or new_left > 0:
            tag, text = raw[:1], raw[1:]
            if tag == "\\":
                continue
            if tag == "+":
                new.append(text)
                new_left -= 1
                continue
            if pos >= len(base) or base[pos] != text:
                raise PatchError(f"{target}: line {pos + 1} does not match the diff")
            if tag != "-":
                new.append(text)
                new_left -= 1
            pos += 1
            old_left -= 1
            continue
        if raw.startswith("diff --git "):
            finish()
            target, old_path, deleted = None, None, False
        elif raw.startswith("--- "):
            old_path = _strip_prefix(raw[4:])
        elif raw.startswith("+++ "):
            finish()
            new_path = _strip_prefix(raw[4:])
            deleted = new_path is None
            target = old_path if new_path is None else new_path
            text = read_base(old_path) if old_path else ""
            if text is None:
                raise PatchError(f"{old_path}: not in the base")
            base, new, pos = text.splitlines(), [], 0
        else:
            match = _HUNK.match(raw)
            if match and target is not None:
                old_start, old_len = int(match.group(1)), int(match.group(2) or 1)
                new_len = int(match.group(4) or 1)
                start = old_start - 1 if old_len else old_start  # "-5,0": insert after line 5
                if start < pos or start > len(base):
                    raise PatchError(f"{target}: hunk at line {old_start} is out of order")
                new.extend(base[pos:start])
                pos = start
                old_left, new_left = old_len, new_len
    finish()
    return out
