"""Checkpointers: the graph's state is saved after every step, so a run can resume.

``AUDIT_CHECKPOINT_URL`` picks the store:

- ``postgresql://user:pass@host:5432/db``: Postgres (``compose.yaml`` starts one).
- ``sqlite:///data/checkpoints.sqlite``: a local file. The default.
- ``memory``: in-process only, for tests.
- empty: no checkpoints. Runs cannot resume, and ``audit review`` (which pauses for a person)
  is unavailable.

Loading a checkpoint only ever builds this project's own state types (an explicit allowlist).
A checkpoint store is data: whoever can write to it must not be able to make the auditor
construct arbitrary classes.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer


def serializer() -> JsonPlusSerializer:
    from auditor.graph.approval import Decision, ReviewComment
    from auditor.graph.judge import Revision
    from auditor.graph.pipeline import CallRecord, Task
    from auditor.models import Finding, JudgeEntry, PullRequest, Usage

    state_types = [
        PullRequest,
        Finding,
        JudgeEntry,
        Usage,
        Task,
        CallRecord,
        Revision,
        Decision,
        ReviewComment,
    ]
    return JsonPlusSerializer(allowed_msgpack_modules=state_types)


def _sqlite_path(url: str) -> Path:
    path = url.removeprefix("sqlite:///").removeprefix("sqlite://")
    if not path:
        raise ValueError(f"no file in {url!r}: use sqlite:///path/to/file.sqlite")
    return Path(path)


@contextmanager
def open_checkpointer(url: str) -> Iterator[BaseCheckpointSaver | None]:
    """Open the store named by ``url`` for the duration of a ``with`` block."""
    url = url.strip()
    if not url:
        yield None
    elif url == "memory":
        yield InMemorySaver(serde=serializer())
    elif url.startswith("sqlite:"):
        from langgraph.checkpoint.sqlite import SqliteSaver

        path = _sqlite_path(url)
        path.parent.mkdir(parents=True, exist_ok=True)
        # One connection shared by threads is safe: SqliteSaver serialises access with a lock.
        conn = sqlite3.connect(path, check_same_thread=False)
        try:
            saver = SqliteSaver(conn, serde=serializer())
            saver.setup()
            yield saver
        finally:
            conn.close()
    elif url.startswith(("postgres://", "postgresql://")):
        from langgraph.checkpoint.postgres import PostgresSaver
        from psycopg.rows import dict_row
        from psycopg_pool import ConnectionPool

        kwargs = {"autocommit": True, "prepare_threshold": 0, "row_factory": dict_row}
        with ConnectionPool(url, kwargs=kwargs, min_size=1, max_size=8) as pool:
            saver = PostgresSaver(pool, serde=serializer())
            saver.setup()
            yield saver
    else:
        raise ValueError(f"unsupported AUDIT_CHECKPOINT_URL {url!r}")
