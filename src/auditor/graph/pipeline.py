"""Planner -> specialist reviews (fan-out with ``Send``) -> merge, as LangGraph graphs.

Parent graph::

    START -> plan --Send per task--> review --> merge -> END

Each ``review`` runs one specialist's branch, itself a compiled subgraph::

    START -> worker -> judge --revise, under the cap--> worker
                          \\--------- otherwise --------> END

The loop lives inside the branch on purpose: branches loop different numbers of times, and
keeping each loop inside one parent step means ``merge`` runs exactly once, after every
branch has finished.

Ablation configs are switches on the same graphs:

- ``planner-parallel``: an LLM planner picks specialists; branches run concurrently.
- ``planner-sequential``: the same graph with ``max_concurrency=1``.
- ``fanout-parallel``: no planner call; every specialist reviews every PR.
- ``*-judge``: the judge verifies each branch's findings and sends weak ones back.

The Postgres checkpointer (M4) is passed to ``compile``.
"""

from __future__ import annotations

import operator
import time
from typing import Annotated, Any, Literal, TypedDict

import anthropic
from langgraph.graph import END, START, StateGraph
from langgraph.types import Send
from pydantic import BaseModel, ConfigDict, Field

from auditor.config import Settings
from auditor.cwe import same_family
from auditor.diff import changed_lines
from auditor.graph.judge import (
    JUDGE_SYSTEM,
    Judgement,
    Revision,
    apply_judgement,
    judge_message,
    retry_message,
    rule_check,
)
from auditor.llm import structured_call
from auditor.models import AuditReport, AuditResult, Finding, JudgeEntry, PullRequest, Usage
from auditor.prompts import SPECIALTIES, UNTRUSTED_NOTE, reviewer_system, untrusted_pr_block

Specialty = Literal["injection", "access-control", "secrets-crypto-data", "files-network"]
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class Task(BaseModel):
    model_config = ConfigDict(extra="forbid")

    specialty: Specialty
    files: list[str] = Field(description="Changed files this specialist should look at")
    focus: str = Field(description="One sentence: which code to check and why")


class Plan(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tasks: list[Task]


class CallRecord(BaseModel):
    node: str
    model: str
    usage: Usage
    cost_usd: float
    latency_s: float
    error: str | None = None


class AuditState(TypedDict, total=False):
    pr: PullRequest
    tasks: list[Task]
    worker_findings: Annotated[list[Finding], operator.add]
    pre_judge_findings: Annotated[list[Finding], operator.add]
    judge_log: Annotated[list[JudgeEntry], operator.add]
    calls: Annotated[list[CallRecord], operator.add]
    warnings: Annotated[list[str], operator.add]
    failed_workers: Annotated[int, operator.add]
    findings: list[Finding]


class ReviewInput(TypedDict):
    pr: PullRequest
    task: Task


class BranchState(TypedDict, total=False):
    """One specialist's review, including its judge loop."""

    pr: PullRequest
    task: Task
    attempt: int
    pending: list[Finding]  # the latest worker answer, waiting for the judge
    revisions: list[Revision]  # sent back by the judge, for the next worker attempt
    first_answer: list[Finding]  # attempt 0, before any judging
    accepted: Annotated[list[Finding], operator.add]
    log: Annotated[list[JudgeEntry], operator.add]
    calls: Annotated[list[CallRecord], operator.add]
    warnings: Annotated[list[str], operator.add]
    failed: bool


PLANNER_SYSTEM = f"""\
You are the lead security reviewer for a Node.js / TypeScript web application. You do not \
review code yourself: you decide which specialists review this pull request.

Specialists:
{chr(10).join(f"- {name}: {scope}" for name, scope in SPECIALTIES.items())}

Dispatch a specialist whenever the diff contains code where its weaknesses could occur. \
When unsure, dispatch it: a specialist you skip cannot be recovered later, while an extra \
one only costs a little. Dispatch each specialist at most once. For each, list the changed \
files it should read and one sentence naming the code to check. If the change cannot affect \
security at all (docs, formatting), return no tasks.

{UNTRUSTED_NOTE}"""


def _record(node: str, call: Any) -> CallRecord:
    return CallRecord(
        node=node,
        model=call.model,
        usage=call.usage,
        cost_usd=call.cost_usd,
        latency_s=call.latency_s,
        error=call.error,
    )


def all_tasks(pr: PullRequest) -> list[Task]:
    files = sorted(changed_lines(pr.diff))
    return [Task(specialty=name, files=files, focus="") for name in SPECIALTIES]  # type: ignore[arg-type]


def merge_findings(findings: list[Finding]) -> list[Finding]:
    """Collapse the same weakness reported by two specialists: same file, within 2 lines,
    same CWE family. The most severe report wins."""
    kept: list[Finding] = []
    for finding in sorted(findings, key=lambda f: -SEVERITY_RANK[f.severity]):
        if not any(
            k.file == finding.file
            and abs(k.line - finding.line) <= 2
            and same_family(k.cwe, finding.cwe)
            for k in kept
        ):
            kept.append(finding)
    return sorted(kept, key=lambda f: (f.file, f.line))


class MultiAgentAuditor:
    def __init__(
        self,
        settings: Settings | None = None,
        client: Any = None,
        *,
        use_planner: bool = True,
        parallel: bool = True,
        use_judge: bool = False,
        checkpointer: Any = None,
    ):
        self.settings = settings or Settings()
        self.client = client if client is not None else anthropic.Anthropic()
        self.use_planner = use_planner
        self.parallel = parallel
        self.use_judge = use_judge
        self.name = (
            f"{'planner' if use_planner else 'fanout'}-{'parallel' if parallel else 'sequential'}"
            + ("-judge" if use_judge else "")
        )
        self.branch = self._build_branch().compile()
        self.graph = self._build().compile(checkpointer=checkpointer)

    # -- parent graph ----------------------------------------------------------------------

    def _plan(self, state: AuditState) -> dict:
        pr = state["pr"]
        if not self.use_planner:
            return {"tasks": all_tasks(pr)}
        s = self.settings
        call = structured_call(
            self.client,
            Plan,
            model=s.planner_model,
            effort=s.planner_effort,
            max_tokens=s.max_tokens,
            fallbacks=s.fallbacks,
            system=PLANNER_SYSTEM,
            user=untrusted_pr_block(pr) + "\n\nWhich specialists should review this change?",
        )
        update: dict = {"calls": [_record("planner", call)]}
        if call.parsed is None:
            # A failed planner must not silently drop the review: fall back to every specialist.
            update["tasks"] = all_tasks(pr)
            update["warnings"] = [f"planner:{call.error}"]
            return update
        seen: dict[str, Task] = {}
        for task in call.parsed.tasks:
            if task.specialty in seen:
                merged = sorted(set(seen[task.specialty].files) | set(task.files))
                seen[task.specialty] = seen[task.specialty].model_copy(update={"files": merged})
            else:
                seen[task.specialty] = task
        update["tasks"] = list(seen.values())
        return update

    def _dispatch(self, state: AuditState) -> list[Send] | str:
        tasks = state.get("tasks", [])
        if not tasks:
            return "merge"
        return [Send("review", {"pr": state["pr"], "task": task}) for task in tasks]

    def _review(self, state: ReviewInput) -> dict:
        out = self.branch.invoke(
            {
                "pr": state["pr"],
                "task": state["task"],
                "attempt": 0,
                "pending": [],
                "revisions": [],
                "first_answer": [],
                "accepted": [],
                "log": [],
                "calls": [],
                "warnings": [],
                "failed": False,
            }
        )
        return {
            "worker_findings": out.get("accepted", []),
            "pre_judge_findings": out.get("first_answer", []),
            "judge_log": out.get("log", []),
            "calls": out.get("calls", []),
            "warnings": out.get("warnings", []),
            "failed_workers": int(out.get("failed", False)),
        }

    def _merge(self, state: AuditState) -> dict:
        return {"findings": merge_findings(state.get("worker_findings", []))}

    def _build(self) -> StateGraph:
        graph = StateGraph(AuditState)
        graph.add_node("plan", self._plan)
        graph.add_node("review", self._review)
        graph.add_node("merge", self._merge)
        graph.add_edge(START, "plan")
        graph.add_conditional_edges("plan", self._dispatch, ["review", "merge"])
        graph.add_edge("review", "merge")
        graph.add_edge("merge", END)
        return graph

    # -- branch: worker <-> judge ------------------------------------------------------------

    def _worker(self, state: BranchState) -> dict:
        pr, task, attempt = state["pr"], state["task"], state["attempt"]
        s = self.settings
        revisions = state.get("revisions", [])
        if attempt == 0:
            user = untrusted_pr_block(pr) + (
                f"\n\nYour assignment from the lead reviewer: {task.focus or 'review the change.'}"
                f"\nFiles to concentrate on: {', '.join(task.files) or 'all changed files'}. "
                "Report only weaknesses in your scope."
            )
        else:
            user = retry_message(pr, revisions)
        call = structured_call(
            self.client,
            AuditReport,
            model=s.worker_model,
            effort=s.worker_effort,
            max_tokens=s.max_tokens,
            fallbacks=s.fallbacks,
            system=reviewer_system(SPECIALTIES[task.specialty]),
            user=user,
        )
        update: dict = {"calls": [_record(f"worker:{task.specialty}", call)], "revisions": []}
        if call.parsed is None:
            update["warnings"] = [f"worker:{task.specialty}:{call.error}"]
            update["pending"] = []
            if attempt == 0:
                update["failed"] = True
            else:
                # The judge called these real but imprecise; a failed retry keeps them as they were.
                update["accepted"] = [r.finding for r in revisions if r.by == "judge"]
                update["log"] = [
                    JudgeEntry(
                        specialty=task.specialty,
                        attempt=attempt,
                        finding=r.finding,
                        verdict="revise",
                        by="fallback",
                        critique=f"retry failed: {call.error}",
                        outcome="kept" if r.by == "judge" else "dropped",
                    )
                    for r in revisions
                ]
            return update
        findings = call.parsed.findings
        if attempt == 0:
            update["first_answer"] = findings
        if self.use_judge:
            update["pending"] = findings
        else:
            update["accepted"] = findings
            update["pending"] = []
        return update

    def _after_worker(self, state: BranchState) -> str:
        return "judge" if state.get("pending") else END

    def _judge(self, state: BranchState) -> dict:
        pr, task, attempt = state["pr"], state["task"], state["attempt"]
        s = self.settings
        final_round = attempt >= s.judge_max_retries
        checkable, misplaced = rule_check(pr, state.get("pending", []))
        update: dict = {"pending": [], "calls": [], "warnings": [], "log": [], "accepted": []}

        def log(finding: Finding, verdict: str, by: str, critique: str, outcome: str) -> None:
            update["log"].append(
                JudgeEntry(
                    specialty=task.specialty,
                    attempt=attempt,
                    finding=finding,
                    verdict=verdict,  # type: ignore[arg-type]
                    by=by,  # type: ignore[arg-type]
                    critique=critique,
                    outcome=outcome,  # type: ignore[arg-type]
                )
            )

        judgement: Judgement | None = None
        if checkable:
            call = structured_call(
                self.client,
                Judgement,
                model=s.judge_model,
                effort=s.judge_effort,
                max_tokens=s.max_tokens,
                fallbacks=s.fallbacks,
                system=JUDGE_SYSTEM,
                user=judge_message(pr, task.specialty, checkable),
            )
            update["calls"].append(_record(f"judge:{task.specialty}", call))
            judgement = call.parsed
            if judgement is None:
                update["warnings"].append(f"judge:{task.specialty}:{call.error}")
        decisions = apply_judgement(checkable, judgement)
        if judgement is not None and decisions.unjudged:
            update["warnings"].append(f"judge:{task.specialty}:missing_verdicts")

        for finding in decisions.accepted:
            log(finding, "accept", "judge", "", "kept")
        for finding in decisions.unjudged:
            log(finding, "accept", "fallback", "no verdict", "kept")
        for finding, critique in decisions.rejected:
            log(finding, "reject", "judge", critique, "dropped")
        update["accepted"] = decisions.accepted + decisions.unjudged

        revise = misplaced + decisions.revise
        if final_round:
            for r in revise:
                # The judge's "revise" means real but imprecise: keep it. A location the rules
                # still cannot find in the diff after the last retry is dropped.
                keep = r.by == "judge"
                log(r.finding, "revise", r.by, r.critique, "kept" if keep else "dropped")
                if keep:
                    update["accepted"].append(r.finding)
        else:
            for r in revise:
                log(r.finding, "revise", r.by, r.critique, "retried")
            if revise:
                update["revisions"] = revise
                update["attempt"] = attempt + 1
        return update

    def _after_judge(self, state: BranchState) -> str:
        return "worker" if state.get("revisions") else END

    def _build_branch(self) -> StateGraph:
        graph = StateGraph(BranchState)
        graph.add_node("worker", self._worker)
        graph.add_node("judge", self._judge)
        graph.add_edge(START, "worker")
        graph.add_conditional_edges("worker", self._after_worker, ["judge", END])
        graph.add_conditional_edges("judge", self._after_judge, ["worker", END])
        return graph

    @property
    def model_summary(self) -> str:
        s = self.settings
        parts = [f"planner:{s.planner_model}"] if self.use_planner else []
        parts.append(f"workers:{s.worker_model}")
        if self.use_judge:
            parts.append(f"judge:{s.judge_model}")
        return "+".join(parts)

    # -- Auditor protocol ------------------------------------------------------------------

    def audit(self, pr: PullRequest) -> AuditResult:
        config: dict = {} if self.parallel else {"max_concurrency": 1}
        started = time.perf_counter()
        state = self.graph.invoke(
            {
                "pr": pr,
                "worker_findings": [],
                "pre_judge_findings": [],
                "judge_log": [],
                "calls": [],
                "warnings": [],
                "failed_workers": 0,
            },
            config=config,
        )
        latency = time.perf_counter() - started
        calls: list[CallRecord] = state.get("calls", [])
        tasks = state.get("tasks", [])
        failed = state.get("failed_workers", 0)
        result = AuditResult(
            case_id=pr.id,
            findings=state.get("findings", []),
            usage=sum((c.usage for c in calls), Usage()),
            cost_usd=sum(c.cost_usd for c in calls),
            latency_s=latency,
            model=self.model_summary,
            warnings=state.get("warnings", []),
        )
        if self.use_judge:
            result.pre_judge_findings = merge_findings(state.get("pre_judge_findings", []))
            result.judge_log = state.get("judge_log", [])
        if tasks and failed == len(tasks):
            result.error = "all_workers_failed"
        return result
