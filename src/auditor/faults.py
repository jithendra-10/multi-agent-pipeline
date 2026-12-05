"""Fault injection: kill the process at a random model call, resume from the checkpoint, and
check that the report matches an uninterrupted run.

Each trial:

1. A child process audits one benchmark PR with the deterministic ``SimClient`` and a SQLite
   checkpoint file. ``FaultyClient`` kills it with ``os._exit`` at a random model call:
   either before the request is sent, or after the response came back but before the node
   that asked for it finished (the response is paid for and lost).
2. This process resumes the same thread from the same file and finishes the review.
3. The findings are compared with an uninterrupted run of the same PR.

Measured: how often the resume completes, how often it reproduces the report, how many
extra model calls the crash cost, and whether the call ledger (``meter.py``) holds every call
that was sent, including the ones the result's cost leaves out. The simulated model makes the
report reproducible, so any difference is the orchestration's fault, not the model's.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import subprocess
import sys
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Literal

from auditor.benchmark.spec import load_cases
from auditor.config import Settings
from auditor.graph.checkpoint import open_checkpointer
from auditor.graph.judge import JUDGE_SYSTEM
from auditor.graph.pipeline import PLANNER_SYSTEM, build_auditor
from auditor.meter import Meter, read_ledger, summarize
from auditor.models import AuditResult, CaseLabels, Finding, PullRequest
from auditor.sim import SimClient

CRASH_EXIT = 86
When = Literal["before", "after"]


class InjectedCrash(BaseException):  # noqa: N818 - it stands in for the process dying
    """A simulated crash. Not an ``Exception``, so no handler in the pipeline swallows it."""


def role(system: str) -> str:
    if system == PLANNER_SYSTEM:
        return "planner"
    if system == JUDGE_SYSTEM:
        return "judge"
    return "worker"


class FaultyClient:
    """Wraps a client and crashes at the ``crash_at``-th call (1-based).

    ``hard=True`` ends the process with ``os._exit`` (no cleanup, no ``finally``), the way a
    killed container or a power cut would. ``hard=False`` raises ``InjectedCrash`` instead,
    for in-process tests.
    """

    def __init__(self, inner: Any, crash_at: int | None, when: When = "before", hard=False):
        self.inner = inner
        self.crash_at = crash_at
        self.when = when
        self.hard = hard
        self.count = 0  # calls asked for
        self.sent = 0  # requests that reached the API (paid for, even if never used)
        self.lock = threading.Lock()
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self.create))

    def create(self, **params):
        with self.lock:
            self.count += 1
            n = self.count
            if n == self.crash_at and self.when == "before":
                self._crash(params)
            self.sent += 1
        response = self.inner.beta.messages.create(**params)
        if n == self.crash_at and self.when == "after":
            with self.lock:
                self._crash(params)
        return response

    def _crash(self, params: dict) -> None:
        where = role(params["system"])
        if self.hard:
            info = {"crashed": True, "role": where, "sent": self.sent}
            print(json.dumps(info), flush=True)
            os._exit(CRASH_EXIT)
        raise InjectedCrash(f"call {self.crash_at} ({where}, {self.when})")


def findings_key(findings: list[Finding]) -> list[str]:
    return sorted(f.model_dump_json() for f in findings)


def same_report(a: AuditResult, b: AuditResult) -> bool:
    return (
        findings_key(a.findings) == findings_key(b.findings)
        and findings_key(a.pre_judge_findings) == findings_key(b.pre_judge_findings)
        and a.error == b.error
        and sorted(a.warnings) == sorted(b.warnings)
    )


@dataclass
class Trial:
    case: str
    crash_at: int
    when: str
    crashed: bool
    crash_role: str | None
    completed: bool
    same: bool
    calls_reference: int
    calls_sent: int  # before the crash plus after the resume
    calls_recorded: int  # in the resumed result
    error: str | None = None
    ledger_calls: int = 0  # finished calls in the ledger, both processes
    ledger_lost: int = 0  # started and never finished: in flight when the process died

    @property
    def ledger_complete(self) -> bool:
        """Every call that was sent is in the ledger, finished or in flight."""
        return self.ledger_calls + self.ledger_lost >= self.calls_sent

    @property
    def extra_calls(self) -> int:
        return self.calls_sent - self.calls_reference


def settings_for(durability: str) -> Settings:
    return Settings(checkpoint_durability=durability)


def reference_run(config: str, pr: PullRequest, labels: CaseLabels, delay: float) -> AuditResult:
    auditor = build_auditor(config, Settings(), SimClient([(pr, labels)], delay))
    return auditor.audit(pr)


def run_trial(
    index: int,
    config: str,
    pr: PullRequest,
    labels: CaseLabels,
    benchmark_dir: Path,
    workdir: Path,
    crash_at: int,
    when: When,
    reference: AuditResult,
    delay: float,
    durability: str = "sync",
) -> Trial:
    db = (workdir / f"trial-{index}.sqlite").resolve()
    ledger = (workdir / f"trial-{index}.calls.jsonl").resolve()
    thread = f"fault:{index}:{pr.id}"
    trial = Trial(pr.id, crash_at, when, False, None, False, False, reference.calls, 0, 0)
    cmd = [
        sys.executable,
        "-m",
        "auditor.faults",
        "--config",
        config,
        "--case",
        pr.id,
        "--benchmark",
        str(benchmark_dir.resolve()),
        "--db",
        str(db),
        "--thread",
        thread,
        "--crash-at",
        str(crash_at),
        "--when",
        when,
        "--delay",
        str(delay),
        "--durability",
        durability,
        "--ledger",
        str(ledger),
    ]
    env = os.environ | {"PYTHONIOENCODING": "utf-8"}
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300, env=env)
    lines = [line for line in proc.stdout.splitlines() if line.startswith("{")]
    if proc.returncode not in (0, CRASH_EXIT) or not lines:
        trial.error = f"child exit {proc.returncode}: {proc.stderr.strip()[-300:]}"
        return trial
    info = json.loads(lines[-1])
    trial.crashed = proc.returncode == CRASH_EXIT
    trial.crash_role = info.get("role")

    sim = SimClient([(pr, labels)], delay)
    meter = Meter(ledger, run_id=thread)
    try:
        with open_checkpointer(f"sqlite:///{db.as_posix()}") as saver:
            auditor = build_auditor(
                config, settings_for(durability), sim, checkpointer=saver, meter=meter
            )
            result = auditor.audit(pr, thread_id=thread)
    except Exception as exc:  # a resume that breaks is a result, not a crash of the test
        trial.error = f"resume failed: {type(exc).__name__}: {exc}"
        return trial
    finally:
        meter.close()
    spent = summarize(read_ledger(ledger), thread)
    trial.ledger_calls, trial.ledger_lost = spent.calls, spent.lost
    trial.completed = result.error is None or result.error == reference.error
    trial.same = same_report(result, reference)
    trial.calls_sent = info["sent"] + sim.calls
    trial.calls_recorded = result.calls
    return trial


def fault_test(
    config: str,
    cases: list[tuple[PullRequest, CaseLabels]],
    benchmark_dir: Path,
    workdir: Path,
    trials: int,
    seed: int = 0,
    workers: int = 4,
    delay: float = 0.02,
    durability: str = "sync",
) -> list[Trial]:
    workdir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    picks = [rng.choice(cases) for _ in range(trials)]
    unique = {pr.id: (pr, labels) for pr, labels in picks}
    references = {cid: reference_run(config, *case, delay) for cid, case in unique.items()}
    plan = []
    for i, (pr, labels) in enumerate(picks):
        crash_at = rng.randint(1, references[pr.id].calls)
        when: When = rng.choice(["before", "after"])
        plan.append((i, pr, labels, crash_at, when))

    def one(item) -> Trial:
        i, pr, labels, crash_at, when = item
        return run_trial(
            i,
            config,
            pr,
            labels,
            benchmark_dir,
            workdir,
            crash_at,
            when,
            references[pr.id],
            delay,
            durability,
        )

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        return list(pool.map(one, plan))


def render_fault_report(
    name: str, config: str, trials: list[Trial], seed: int, durability: str = "sync"
) -> str:
    n = len(trials)
    crashed = [t for t in trials if t.crashed]
    completed = sum(t.completed for t in trials)
    same = sum(t.same for t in trials)
    extra = [t.extra_calls for t in crashed if t.completed]
    lost_records = sum(t.calls_sent - t.calls_recorded for t in crashed if t.completed)

    def pct(k: int, total: int) -> str:
        return f"{k}/{total} ({k / total:.0%})" if total else "n/a"

    complete = sum(t.ledger_complete for t in crashed if t.completed)
    by_role = Counter((t.crash_role or "none", t.when) for t in crashed)
    same_by = Counter((t.crash_role or "none", t.when) for t in crashed if t.same)
    lines = [
        f"# Fault-injection report: {name}",
        "",
        f"- Config: `{config}` with the simulated model (`auditor/sim.py`), SQLite checkpoints "
        f"(durability `{durability}`), seed {seed}",
        "- Each trial kills the process (`os._exit`) at a random model call, resumes the thread "
        "from its checkpoint in a new process, and compares the report with an uninterrupted run",
        "",
        "| Trials | Crashed | Resumed to completion | Same report | Extra model calls per "
        "crash (mean / max) |",
        "|---|---|---|---|---|",
        f"| {n} | {len(crashed)} | {pct(completed, n)} | {pct(same, n)} "
        f"| {sum(extra) / len(extra):.2f} / {max(extra)} |"
        if extra
        else f"| {n} | {len(crashed)} | {pct(completed, n)} | {pct(same, n)} | n/a |",
        "",
        f"Extra calls are calls made twice: requests in flight when the process died, and "
        f"responses received but lost with their node. They are paid for but not in the "
        f"result's cost: {lost_records} such calls across all trials.",
        "",
        f"Call ledger: in {pct(complete, len([t for t in crashed if t.completed]))} of the "
        "resumed trials it holds every call that was sent (finished, or in flight when the "
        "process died), so the run's real spend is known even when the result's is not.",
        "",
        "## By crash point",
        "",
        "| Killed during | Before / after the call | Trials | Same report |",
        "|---|---|---|---|",
        *[f"| {r} | {w} | {k} | {same_by[(r, w)]} |" for (r, w), k in sorted(by_role.items())],
        "",
    ]
    failures = [t for t in trials if not t.same]
    if failures:
        lines += ["## Trials that did not reproduce the report", ""]
        lines += [
            f"- {t.case} call {t.crash_at} {t.when}: {t.error or 'different'}" for t in failures
        ]
        lines.append("")
    return "\n".join(lines)


def write_fault_run(name: str, trials: list[Trial], report: str, runs: Path, reports: Path):
    runs.mkdir(parents=True, exist_ok=True)
    reports.mkdir(parents=True, exist_ok=True)
    raw = runs / f"{name}.jsonl"
    raw.write_text(
        "".join(json.dumps(asdict(t)) + "\n" for t in trials), encoding="utf-8", newline="\n"
    )
    md = reports / f"{name}.md"
    md.write_text(report, encoding="utf-8", newline="\n")
    return raw, md


def _child(argv: list[str]) -> None:
    """One crashing run, in its own process (see ``run_trial``)."""
    parser = argparse.ArgumentParser()
    for flag in ("--config", "--case", "--benchmark", "--db", "--thread", "--when"):
        parser.add_argument(flag, required=True)
    parser.add_argument("--crash-at", type=int, required=True)
    parser.add_argument("--delay", type=float, default=0.0)
    parser.add_argument("--durability", default="sync")
    parser.add_argument("--ledger", required=True)
    args = parser.parse_args(argv)
    cases = [c for c in load_cases(Path(args.benchmark)) if c[0].id == args.case]
    pr = cases[0][0]
    client = FaultyClient(SimClient(cases, args.delay), args.crash_at, args.when, hard=True)
    meter = Meter(Path(args.ledger), run_id=args.thread)  # each row is flushed: survives _exit
    with open_checkpointer(f"sqlite:///{Path(args.db).as_posix()}") as saver:
        auditor = build_auditor(
            args.config, settings_for(args.durability), client, checkpointer=saver, meter=meter
        )
        auditor.audit(pr, thread_id=args.thread)
    print(json.dumps({"crashed": False, "sent": client.sent}), flush=True)


if __name__ == "__main__":
    _child(sys.argv[1:])
