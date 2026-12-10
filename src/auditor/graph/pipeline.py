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

With a checkpointer (``graph/checkpoint.py``) every step is saved under a thread id, so a
run that dies resumes where it stopped: finished branches are not re-run, and a branch's own
subgraph resumes at its last finished step. ``approval=True`` adds the human approval nodes
(``graph/approval.py``) after ``merge``.

Every model call goes through ``llm.send``: the meter (``meter.py``) writes it to the call
ledger and enforces the budgets, and each PR is one ``audit.case`` span (``tracing.py``).
With ``tools`` set, workers may read the repository through the workspace MCP server for a
few turns before answering (``llm.tool_loop``); one server runs per PR under review.
"""

from __future__ import annotations

import operator
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Annotated, Any, Literal, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, Send, interrupt
from pydantic import BaseModel, ConfigDict, Field

from auditor.config import Settings
from auditor.cwe import same_family
from auditor.diff import changed_lines
from auditor.graph.approval import Decision, Poster, ReviewComment, chosen, draft
from auditor.graph.judge import (
    JUDGE_SYSTEM,
    Judgement,
    Revision,
    apply_judgement,
    judge_message,
    retry_message,
    rule_check,
)
from auditor.llm import CallResult, Tag, structured_call, tool_loop
from auditor.meter import Meter
from auditor.models import AuditReport, AuditResult, Finding, JudgeEntry, PullRequest, Usage
from auditor.prompts import (
    SPECIALTIES,
    UNTRUSTED_NOTE,
    reviewer_system,
    tools_note,
    untrusted_pr_block,
)
from auditor.providers import make_client
from auditor.tracing import TRACER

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
    # approval=True only
    comments: list[ReviewComment]
    decision: Decision
    posted: str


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


def _records(node: str, call: CallResult) -> list[CallRecord]:
    """One record per model call made (a tool loop makes several; a call refused by a budget
    was never made)."""
    return [
        CallRecord(
            node=node,
            model=turn.model,
            usage=turn.usage,
            cost_usd=turn.cost_usd,
            latency_s=turn.latency_s,
            error=turn.error,
        )
        for turn in call.turns
        if not (turn.error or "").startswith("budget_exceeded")
    ]


def budget_error(warnings: list[str]) -> str | None:
    """``budget_exceeded:pr`` / ``:run`` if a budget stopped any call of this PR."""
    for warning in warnings:
        if "budget_exceeded" in warning:
            return "budget_exceeded:" + warning.rsplit(":", 1)[1]
    return None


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
        run_id: str | None = None,
        approval: bool = False,
        poster: Poster | None = None,
        meter: Meter | None = None,
        tools: Any = None,
    ):
        if approval and (checkpointer is None or poster is None):
            raise ValueError("approval needs a checkpointer (to pause) and a poster")
        self.settings = settings or Settings()
        self.client = client if client is not None else make_client(self.settings)
        # Without a ledger file the budgets still hold, counted in memory.
        self.meter = meter or Meter.from_settings(self.settings)
        self.tools = tools  # None, or PullRequest -> context manager yielding a ToolBox
        self._boxes: dict[str, Any] = {}
        self.use_planner = use_planner
        self.parallel = parallel
        self.use_judge = use_judge
        self.checkpointer = checkpointer
        self.run_id = run_id
        self.approval = approval
        self.poster = poster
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
            tag=self._tag(pr, "planner"),
        )
        update: dict = {"calls": _records("planner", call)}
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

    # -- approval (audit review) -----------------------------------------------------------

    def _after_merge(self, state: AuditState) -> str:
        return "approve" if state.get("findings") else END

    def _approve(self, state: AuditState) -> dict:
        # Everything before interrupt() runs again on resume, so nothing here has side effects.
        payload = draft(state["pr"], state["findings"])
        decision = Decision.model_validate(interrupt(payload))
        comments = [ReviewComment.model_validate(c) for c in payload["comments"]]
        return {"comments": comments, "decision": decision}

    def _after_approve(self, state: AuditState) -> str:
        return "post" if chosen(state["comments"], state["decision"]) else END

    def _post(self, state: AuditState) -> dict:
        assert self.poster is not None
        decision = state["decision"]
        comments = chosen(state["comments"], decision)
        return {"posted": self.poster.post(state["pr"], comments, decision.note)}

    def _build(self) -> StateGraph:
        graph = StateGraph(AuditState)
        graph.add_node("plan", self._plan)
        graph.add_node("review", self._review)
        graph.add_node("merge", self._merge)
        graph.add_edge(START, "plan")
        graph.add_conditional_edges("plan", self._dispatch, ["review", "merge"])
        graph.add_edge("review", "merge")
        if self.approval:
            graph.add_node("approve", self._approve)
            graph.add_node("post", self._post)
            graph.add_conditional_edges("merge", self._after_merge, ["approve", END])
            graph.add_conditional_edges("approve", self._after_approve, ["post", END])
            graph.add_edge("post", END)
        else:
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
        node = f"worker:{task.specialty}"
        call = self._review_call(
            pr,
            node,
            model=s.worker_model,
            effort=s.worker_effort,
            system=reviewer_system(SPECIALTIES[task.specialty]),
            user=user,
        )
        update: dict = {"calls": _records(node, call), "revisions": []}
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
                tag=self._tag(pr, f"judge:{task.specialty}"),
            )
            update["calls"] += _records(f"judge:{task.specialty}", call)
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

    # -- calls, tools, spans ------------------------------------------------------------------

    def _tag(self, pr: PullRequest, node: str) -> Tag:
        return Tag(meter=self.meter, case_id=pr.id, node=node)

    def _review_call(
        self, pr: PullRequest, node: str, *, model: str, effort: str, system: str, user: str
    ) -> CallResult:
        """A reviewer's call: with the PR's tool box open, a tool loop; otherwise one call."""
        s = self.settings
        box = self._boxes.get(pr.id)
        if box is None:
            return structured_call(
                self.client,
                AuditReport,
                model=model,
                effort=effort,
                max_tokens=s.max_tokens,
                fallbacks=s.fallbacks,
                system=system,
                user=user,
                tag=self._tag(pr, node),
            )
        return tool_loop(
            self.client,
            AuditReport,
            box,
            model=model,
            effort=effort,
            max_tokens=s.max_tokens,
            fallbacks=s.fallbacks,
            system=system,
            user=f"{user}\n\n{tools_note({d['name'] for d in box.definitions})}",
            max_turns=s.max_tool_turns,
            cache=s.prompt_cache,
            tag=self._tag(pr, node),
        )

    @contextmanager
    def _tools_open(self, pr: PullRequest) -> Iterator[None]:
        """The PR's tool box, open while the graph runs (one MCP server per PR)."""
        if self.tools is None:
            yield
            return
        with self.tools(pr) as box:
            self._boxes[pr.id] = box
            try:
                yield
            finally:
                self._boxes.pop(pr.id, None)

    @property
    def model_summary(self) -> str:
        s = self.settings
        parts = [f"planner:{s.planner_model}"] if self.use_planner else []
        parts.append(f"workers:{s.worker_model}")
        if self.use_judge:
            parts.append(f"judge:{s.judge_model}")
        return "+".join(parts)

    # -- Auditor protocol ------------------------------------------------------------------

    def thread_id(self, pr: PullRequest) -> str:
        """Checkpoint thread for one PR. Eval runs use ``<run id>:<case id>``, so resuming a
        run (``audit eval --resume``) finds every case's thread again."""
        return f"{self.run_id}:{pr.id}" if self.run_id else f"{pr.id}:{uuid.uuid4().hex[:8]}"

    def _config(self, thread_id: str | None) -> dict:
        config: dict = {} if self.parallel else {"max_concurrency": 1}
        if thread_id is not None:
            config["configurable"] = {"thread_id": thread_id}
        return config

    def _invoke(self, value: Any, config: dict) -> dict:
        durability = self.settings.checkpoint_durability if self.checkpointer else None
        return self.graph.invoke(value, config=config, durability=durability)

    def _initial(self, pr: PullRequest) -> AuditState:
        return {
            "pr": pr,
            "worker_findings": [],
            "pre_judge_findings": [],
            "judge_log": [],
            "calls": [],
            "warnings": [],
            "failed_workers": 0,
        }

    def audit(self, pr: PullRequest, thread_id: str | None = None) -> AuditResult:
        """Review one PR. With a checkpointer, a thread that already has state is resumed
        (unfinished) or read back (finished) instead of starting again."""
        with TRACER.start_as_current_span("audit.case") as span:
            span.set_attribute("auditor.case_id", pr.id)
            span.set_attribute("auditor.config", self.name)
            result = self._audit(pr, thread_id)
            span.set_attribute("auditor.resumed", result.resumed)
            span.set_attribute("auditor.calls", result.calls)
            span.set_attribute("auditor.cost_usd", result.cost_usd)
            span.set_attribute("auditor.findings", len(result.findings))
            if result.error:
                span.set_attribute("auditor.error", result.error)
            return result

    def _audit(self, pr: PullRequest, thread_id: str | None) -> AuditResult:
        if self.checkpointer is None:
            config = self._config(None)
            started = time.perf_counter()
            with self._tools_open(pr):
                state = self._invoke(self._initial(pr), config)
            return self._result(pr, state, time.perf_counter() - started, resumed=False)

        config = self._config(thread_id or self.thread_id(pr))
        snapshot = self.graph.get_state(config)
        saved = snapshot.values.get("pr")
        if saved is not None and saved.id != pr.id:
            raise ValueError(f"thread {config['configurable']['thread_id']} is for {saved.id}")
        started = time.perf_counter()
        if snapshot.values and not snapshot.next:
            state = snapshot.values  # finished: read back, no calls, no tools
        else:
            with self._tools_open(pr):
                state = self._invoke(None if snapshot.next else self._initial(pr), config)
        resumed = bool(snapshot.values)
        return self._result(pr, state, time.perf_counter() - started, resumed=resumed)

    def _result(self, pr: PullRequest, state: dict, latency: float, resumed: bool) -> AuditResult:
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
            calls=len(calls),
            resumed=resumed,
        )
        if self.use_judge:
            result.pre_judge_findings = merge_findings(state.get("pre_judge_findings", []))
            result.judge_log = state.get("judge_log", [])
        if tasks and failed == len(tasks):
            result.error = budget_error(result.warnings) or "all_workers_failed"
        return result

    # -- review with approval ----------------------------------------------------------------

    def start_review(self, pr: PullRequest, thread_id: str) -> dict:
        """Run until the approval pause and return ``review_status``. A thread that already
        exists is resumed if it stopped early, and otherwise only reported."""
        config = self._config(thread_id)
        snapshot = self.graph.get_state(config)
        with TRACER.start_as_current_span("audit.case") as span:
            span.set_attribute("auditor.case_id", pr.id)
            span.set_attribute("auditor.config", self.name)
            if not snapshot.values:
                with self._tools_open(pr):
                    self._invoke(self._initial(pr), config)
            elif snapshot.next and not snapshot.interrupts:
                with self._tools_open(pr):
                    self._invoke(None, config)
        return self.review_status(thread_id)

    def review_status(self, thread_id: str) -> dict:
        """``waiting`` (with the draft), ``done`` (with what was decided and posted), or
        ``unknown``."""
        snapshot = self.graph.get_state(self._config(thread_id))
        if not snapshot.values:
            return {"status": "unknown"}
        if snapshot.next and snapshot.interrupts:
            return {"status": "waiting", "draft": snapshot.interrupts[0].value}
        if snapshot.next:
            return {"status": "unfinished", "next": list(snapshot.next)}
        values = snapshot.values
        return {
            "status": "done",
            "findings": len(values.get("findings", [])),
            "decision": values.get("decision"),
            "posted": values.get("posted"),
        }

    def decide(self, thread_id: str, decision: Decision) -> dict:
        """Resume a paused review with a person's decision."""
        status = self.review_status(thread_id)
        if status["status"] != "waiting":
            raise ValueError(f"thread {thread_id} is not waiting for approval ({status['status']})")
        self._invoke(Command(resume=decision.model_dump()), self._config(thread_id))
        return self.review_status(thread_id)

    def retry_post(self, thread_id: str) -> dict:
        """Run the ``post`` node again for a review whose decision is saved but whose post
        failed (GitHub down, token missing). The poster makes a repeat harmless."""
        status = self.review_status(thread_id)
        if status["status"] != "unfinished" or status["next"] != ["post"]:
            raise ValueError(f"thread {thread_id} has no unfinished post ({status['status']})")
        self._invoke(None, self._config(thread_id))
        return self.review_status(thread_id)


# Ablation configs: name -> (LLM planner?, parallel branches?, judge?)
CONFIGS: dict[str, tuple[bool, bool, bool]] = {
    "planner-sequential": (True, False, False),
    "planner-parallel": (True, True, False),
    "fanout-parallel": (False, True, False),
    "planner-parallel-judge": (True, True, True),
    "fanout-parallel-judge": (False, True, True),
}


def build_auditor(config: str, settings: Settings, client: Any = None, **kw) -> MultiAgentAuditor:
    use_planner, parallel, use_judge = CONFIGS[config]
    return MultiAgentAuditor(
        settings, client, use_planner=use_planner, parallel=parallel, use_judge=use_judge, **kw
    )
