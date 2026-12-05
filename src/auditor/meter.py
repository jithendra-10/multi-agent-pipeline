"""Call ledger and cost budgets.

Every model call is written to an append-only JSONL ledger twice: when it starts, and when
its response (or error) arrives, before the node that asked for it does anything else. The
ledger is what a run actually spent. ``AuditResult.cost_usd`` is rebuilt from the graph's
checkpointed state, so it misses two kinds of call that the ledger keeps:

- calls made twice: the response arrived, then the process died before the node finished,
  so the resumed run asked again (``audit fault-test`` measures how often);
- calls in flight when the process died: a ``start`` with no ``end``. Their cost is unknown,
  so they are counted, not priced.

Budgets are checked before every call. Once a PR, or the whole run, has spent its budget, no
new call starts: the call fails with ``budget_exceeded:pr`` or ``budget_exceeded:run`` and
goes down the same paths as an API error (the judge fails open, a failed planner falls back,
a PR whose workers all fail is an error). Calls already in flight finish, so spend can pass a
budget by at most the cost of the calls running at that moment. A resumed run loads the
ledger first, so what the crashed process spent counts against the same budgets.
"""

from __future__ import annotations

import json
import os
import statistics
import threading
import uuid
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from pydantic import BaseModel

from auditor.models import Usage


def role(node: str) -> str:
    """``worker:injection`` -> ``worker``; ``planner`` -> ``planner``."""
    return node.split(":", 1)[0] or "unknown"


@dataclass
class _Spend:
    usd: float = 0.0
    calls: int = 0


class Meter:
    """Thread-safe: parallel branches of one PR, and PRs run side by side, share one meter."""

    def __init__(
        self,
        path: Path | None = None,
        *,
        run_id: str = "",
        max_usd_per_pr: float = 0.0,
        max_usd_per_run: float = 0.0,
    ):
        self.path = path
        self.run_id = run_id
        self.max_usd_per_pr = max_usd_per_pr  # 0 = no budget
        self.max_usd_per_run = max_usd_per_run
        self.lock = threading.Lock()
        self.by_case: dict[str, _Spend] = defaultdict(_Spend)
        self.total = _Spend()
        self.refused = 0
        self.session = uuid.uuid4().hex[:8]  # one per invocation: a resume is a new session
        self._file: IO[str] | None = None
        if path is not None and path.exists():
            for row in read_ledger(path):
                if row.get("event") == "end" and row.get("run", "") == run_id:
                    self._add(row["case"], row["cost_usd"])

    @classmethod
    def from_settings(cls, settings: Any, path: Path | None = None, run_id: str = "") -> Meter:
        return cls(
            path,
            run_id=run_id,
            max_usd_per_pr=settings.max_usd_per_pr,
            max_usd_per_run=settings.max_usd_per_run,
        )

    def _add(self, case_id: str, usd: float) -> None:
        spend = self.by_case[case_id]
        spend.usd += usd
        spend.calls += 1
        self.total.usd += usd
        self.total.calls += 1

    def spent(self, case_id: str | None = None) -> float:
        with self.lock:
            return self.total.usd if case_id is None else self.by_case[case_id].usd

    def _write(self, row: dict) -> None:
        if self.path is None:
            return
        if self._file is None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._file = self.path.open("a", encoding="utf-8", newline="\n")
        self._file.write(json.dumps(row, sort_keys=True) + "\n")
        self._file.flush()  # in the OS before the caller goes on: survives a killed process

    def _row(self, event: str, call_id: str, case_id: str, node: str, **extra) -> dict:
        return {
            "event": event,
            "call": call_id,
            "run": self.run_id,
            "case": case_id,
            "node": node,
            "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "pid": os.getpid(),
            "session": self.session,
            **extra,
        }

    def start(self, case_id: str, node: str, model: str) -> tuple[str, str | None]:
        """Record a call about to be sent. Returns its id, and the reason it must not be sent
        (``budget_exceeded:pr`` / ``budget_exceeded:run``) or ``None``."""
        call_id = uuid.uuid4().hex[:12]
        with self.lock:
            refusal = None
            if self.max_usd_per_run and self.total.usd >= self.max_usd_per_run:
                refusal = "budget_exceeded:run"
            elif self.max_usd_per_pr and self.by_case[case_id].usd >= self.max_usd_per_pr:
                refusal = "budget_exceeded:pr"
            if refusal:
                self.refused += 1
                self._write(self._row("refused", call_id, case_id, node, reason=refusal))
            else:
                self._write(self._row("start", call_id, case_id, node, model=model))
        return call_id, refusal

    def end(
        self,
        call_id: str,
        case_id: str,
        node: str,
        *,
        model: str,
        usage: Usage,
        cost_usd: float,
        latency_s: float,
        error: str | None,
        request_id: str | None = None,
    ) -> None:
        with self.lock:
            self._add(case_id, cost_usd)
            self._write(
                self._row(
                    "end",
                    call_id,
                    case_id,
                    node,
                    model=model,
                    usage=usage.model_dump(),
                    cost_usd=cost_usd,
                    latency_s=round(latency_s, 4),
                    error=error,
                    request_id=request_id,
                )
            )

    def close(self) -> None:
        with self.lock:
            if self._file is not None:
                self._file.close()
                self._file = None


def read_ledger(path: Path) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue  # a line cut short by a crash mid-write
    return rows


class RoleSpend(BaseModel):
    calls: int = 0
    usage: Usage = Usage()
    cost_usd: float = 0.0
    latency_p50_s: float = 0.0
    errors: int = 0


class LedgerSummary(BaseModel):
    calls: int = 0  # finished: response or error received
    cost_usd: float = 0.0
    usage: Usage = Usage()
    lost: int = 0  # started, never finished: in flight when a process died (cost unknown)
    refused: int = 0  # not sent: over budget
    invocations: int = 0  # how many runs wrote to the ledger: 1, plus one per resume
    by_role: dict[str, RoleSpend] = {}


def summarize(rows: list[dict], run_id: str | None = None) -> LedgerSummary:
    if run_id is not None:
        rows = [r for r in rows if r.get("run", "") == run_id]
    ended = {r["call"] for r in rows if r["event"] == "end"}
    out = LedgerSummary(
        lost=sum(1 for r in rows if r["event"] == "start" and r["call"] not in ended),
        refused=sum(1 for r in rows if r["event"] == "refused"),
        invocations=len({r.get("session", r.get("pid")) for r in rows}),
    )
    latencies: dict[str, list[float]] = defaultdict(list)
    roles: dict[str, RoleSpend] = {}
    for r in rows:
        if r["event"] != "end":
            continue
        usage = Usage.model_validate(r["usage"])
        spend = roles.setdefault(role(r["node"]), RoleSpend())
        spend.calls += 1
        spend.usage = spend.usage + usage
        spend.cost_usd += r["cost_usd"]
        spend.errors += r.get("error") is not None
        latencies[role(r["node"])].append(r["latency_s"])
        out.calls += 1
        out.cost_usd += r["cost_usd"]
        out.usage = out.usage + usage
    for name, spend in roles.items():
        spend.latency_p50_s = statistics.median(latencies[name])
    out.by_role = dict(sorted(roles.items()))
    return out


def render_spend(summary: LedgerSummary, recorded_calls: int) -> str:
    """Report section: what the ledger says was spent, by role."""
    s = summary
    repeated = s.calls - recorded_calls
    lines = [
        "## Spend (call ledger)",
        "",
        f"{s.calls} calls, ${s.cost_usd:.4f}. Cache reads {s.usage.cache_read_input_tokens:,} "
        f"tokens, cache writes {s.usage.cache_creation_input_tokens:,}.",
    ]
    if repeated > 0:
        lines.append(
            f"{repeated} calls are in the ledger but in no result: made again after a "
            "crash lost their node. The per-PR cost above leaves them out; this total has them."
        )
    if s.lost:
        lines.append(f"{s.lost} calls were in flight when a process died; their cost is unknown.")
    if s.refused:
        lines.append(f"{s.refused} calls were not sent because a budget was spent.")
    lines += [
        "",
        "| Role | Calls | Input | Cache read | Output | Cost | p50 latency | Errors |",
        "|---|---|---|---|---|---|---|---|",
        *[
            f"| {name} | {r.calls} | {r.usage.input_tokens:,} "
            f"| {r.usage.cache_read_input_tokens:,} | {r.usage.output_tokens:,} "
            f"| ${r.cost_usd:.4f} | {r.latency_p50_s:.1f}s | {r.errors} |"
            for name, r in s.by_role.items()
        ],
        "",
    ]
    return "\n".join(lines)
