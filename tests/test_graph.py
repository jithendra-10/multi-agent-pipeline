import json
import re
import threading
import time
from types import SimpleNamespace

from auditor.config import Settings
from auditor.graph.pipeline import MultiAgentAuditor, merge_findings
from auditor.models import Finding, PullRequest, Usage
from auditor.pricing import cost_usd
from auditor.prompts import SPECIALTIES, untrusted_pr_block

PR = PullRequest(
    id="x",
    title="t",
    body="b",
    diff="diff --git a/a.ts b/a.ts\n--- a/a.ts\n+++ b/a.ts\n@@ -1,1 +1,2 @@\n a\n+b\n",
)


def finding(line: int, cwe: int, severity: str = "high", file: str = "a.ts") -> dict:
    return {
        "file": file,
        "line": line,
        "cwe": cwe,
        "severity": severity,
        "title": "t",
        "reasoning": "r",
    }


def reply(payload=None, stop="end_turn", model="m"):
    content = [] if payload is None else [SimpleNamespace(type="text", text=json.dumps(payload))]
    usage = SimpleNamespace(
        input_tokens=100, output_tokens=10, cache_creation_input_tokens=0, cache_read_input_tokens=0
    )
    return SimpleNamespace(
        stop_reason=stop, content=content, usage=usage, model=model, stop_details=None
    )


JUDGE_MARK = "You are the final security reviewer"
RETRY_MARK = "The final reviewer sent these findings of yours back"


class Router:
    """Fake Anthropic client: answers as planner, specialist or judge, by system prompt.

    ``judge`` scripts the judge per specialty, one entry per judge call: a list of verdicts
    by finding index (a verdict, a ``(verdict, critique)`` pair, or ``None`` to skip one), a
    raw ``{"verdicts": [...]}`` payload, or ``"fail"``. Unscripted calls accept everything.
    ``retries`` is what a specialist returns when the judge sends findings back.
    ``fail`` holds ``planner``, a specialty, or ``<specialty>:retry`` (fails retries only).
    """

    def __init__(self, plan=None, workers=None, delay=0.0, fail=(), retries=None, judge=None):
        self.plan = plan
        self.workers = workers or {}
        self.retries = retries or {}
        self.judge = {name: list(script) for name, script in (judge or {}).items()}
        self.delay = delay
        self.fail = set(fail)
        self.calls = []
        self.lock = threading.Lock()
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self._create))

    def _create(self, **params):
        system = params["system"]
        user = params["messages"][0]["content"]
        with self.lock:
            self.calls.append(params)
        time.sleep(self.delay)
        if "You do not review code yourself" in system:
            if "planner" in self.fail:
                return reply(stop="refusal", model=params["model"])
            return reply(self.plan, model=params["model"])
        if JUDGE_MARK in system:
            return self._judge(user, params["model"])
        name = next(n for n, scope in SPECIALTIES.items() if scope in system)
        retry = RETRY_MARK in user
        if name in self.fail or (retry and f"{name}:retry" in self.fail):
            return reply(stop="max_tokens", model=params["model"])
        found = self.retries.get(name, []) if retry else self.workers.get(name, [])
        return reply({"findings": found}, model=params["model"])

    def _judge(self, user, model):
        name = re.search(r'<findings specialist="([^"]+)">', user).group(1)
        block = user.split(f'<findings specialist="{name}">', 1)[1].split("</findings>", 1)[0]
        count = len(re.findall(r"^\[\d+\]", block, re.M))
        with self.lock:
            script = self.judge.get(name, [])
            answer = script.pop(0) if script else ["accept"] * count
        if answer == "fail":
            return reply(stop="refusal", model=model)
        if isinstance(answer, dict):
            return reply(answer, model=model)
        verdicts = []
        for i, item in enumerate(answer):
            if item is not None:
                verdict, critique = item if isinstance(item, tuple) else (item, f"note {i}")
                verdicts.append({"index": i, "verdict": verdict, "critique": critique})
        return reply({"verdicts": verdicts}, model=model)

    def by_role(self, role: str) -> list[dict]:
        def role_of(call):
            if "You do not review code yourself" in call["system"]:
                return "planner"
            if JUDGE_MARK in call["system"]:
                return "judge"
            return "worker"

        return [c for c in self.calls if role_of(c) == role]


def settings(**kw):
    return Settings(_env_file=None, **kw)


def plan(*names):
    return {"tasks": [{"specialty": n, "files": ["a.ts"], "focus": "check it"} for n in names]}


def test_planner_dispatches_only_chosen_specialists_and_merges():
    client = Router(
        plan=plan("injection", "access-control"),
        workers={"injection": [finding(2, 89)], "access-control": [finding(2, 639)]},
    )
    result = MultiAgentAuditor(settings(), client).audit(PR)
    assert result.error is None and result.warnings == []
    assert sorted(f.cwe for f in result.findings) == [89, 639]
    assert len(client.calls) == 3
    models = [c["model"] for c in client.calls]
    assert models.count("claude-opus-5-5") == 1 and models.count("claude-sonnet-5-5") == 2
    assert result.usage.input_tokens == 300
    expected = cost_usd(
        "claude-opus-5-5", Usage(input_tokens=100, output_tokens=10)
    ) + 2 * cost_usd("claude-sonnet-5-5", Usage(input_tokens=100, output_tokens=10))
    assert abs(result.cost_usd - expected) < 1e-12


def test_duplicate_findings_across_specialists_collapse():
    client = Router(
        plan=plan("injection", "files-network"),
        workers={
            "injection": [finding(2, 89, "medium")],
            "files-network": [finding(3, 943, "critical")],
        },
    )
    result = MultiAgentAuditor(settings(), client).audit(PR)
    assert [(f.cwe, f.severity) for f in result.findings] == [(943, "critical")]


def test_parallel_is_faster_than_sequential_on_the_same_graph():
    def run(parallel: bool) -> float:
        client = Router(delay=0.25)
        auditor = MultiAgentAuditor(settings(), client, use_planner=False, parallel=parallel)
        started = time.perf_counter()
        auditor.audit(PR)
        assert len(client.calls) == len(SPECIALTIES)
        return time.perf_counter() - started

    parallel, sequential = run(True), run(False)
    assert sequential >= 0.25 * len(SPECIALTIES) * 0.9
    assert parallel < sequential / 2


def test_failed_planner_falls_back_to_every_specialist():
    client = Router(fail={"planner"})
    result = MultiAgentAuditor(settings(), client).audit(PR)
    assert result.warnings == ["planner:refusal:None"]
    assert len(client.calls) == 1 + len(SPECIALTIES)
    assert result.error is None


def test_one_failed_worker_is_partial_all_failed_is_fatal():
    client = Router(
        plan=plan("injection", "access-control"),
        workers={"injection": [finding(2, 89)]},
        fail={"access-control"},
    )
    partial = MultiAgentAuditor(settings(), client).audit(PR)
    assert partial.error is None and partial.warnings == ["worker:access-control:max_tokens"]
    assert [f.cwe for f in partial.findings] == [89]

    client = Router(plan=plan("injection"), fail={"injection"})
    assert MultiAgentAuditor(settings(), client).audit(PR).error == "all_workers_failed"


def test_repeated_specialty_runs_once_and_empty_plan_runs_none():
    twice = {
        "tasks": [
            {"specialty": "injection", "files": ["a.ts"], "focus": "x"},
            {"specialty": "injection", "files": ["b.ts"], "focus": "y"},
        ]
    }
    client = Router(plan=twice)
    MultiAgentAuditor(settings(), client).audit(PR)
    assert len(client.calls) == 2
    assert "a.ts, b.ts" in client.calls[1]["messages"][0]["content"]

    client = Router(plan={"tasks": []})
    result = MultiAgentAuditor(settings(), client).audit(PR)
    assert len(client.calls) == 1 and result.findings == []


def test_merge_keeps_distinct_weaknesses():
    findings = [Finding(**finding(2, 89)), Finding(**finding(2, 79)), Finding(**finding(9, 89))]
    assert len(merge_findings(findings)) == 3


# -- judge ---------------------------------------------------------------------------------


def judged(client, **kw):
    return MultiAgentAuditor(settings(**kw), client, use_judge=True).audit(PR)


def log_of(result):
    return [(e.attempt, e.finding.cwe, e.verdict, e.by, e.outcome) for e in result.judge_log]


def test_judge_accepts_rejects_and_sends_back_for_one_retry():
    client = Router(
        plan=plan("injection"),
        workers={"injection": [finding(2, 89), finding(1, 79), finding(2, 78)]},
        retries={"injection": [finding(2, 77)]},
        judge={"injection": [["accept", "reject", ("revise", "this is CWE-77, not CWE-78")]]},
    )
    result = judged(client)
    assert result.error is None and result.warnings == []
    assert sorted(f.cwe for f in result.findings) == [77, 89]
    assert sorted(f.cwe for f in result.pre_judge_findings) == [78, 79, 89]
    assert log_of(result) == [
        (0, 89, "accept", "judge", "kept"),
        (0, 79, "reject", "judge", "dropped"),
        (0, 78, "revise", "judge", "retried"),
        (1, 77, "accept", "judge", "kept"),
    ]
    judges, workers = client.by_role("judge"), client.by_role("worker")
    assert len(judges) == 2 and len(workers) == 2 and len(client.calls) == 5
    assert all(c["model"] == "claude-opus-5-5" for c in judges)
    first_judge = judges[0]["messages"][0]["content"]
    assert untrusted_pr_block(PR) in first_judge and "[2] a.ts:2 CWE-78" in first_judge
    retry = workers[1]["messages"][0]["content"]
    assert RETRY_MARK in retry and "this is CWE-77, not CWE-78" in retry
    assert "CWE-89" not in retry and "CWE-79" not in retry  # only what was sent back
    second_judge = judges[1]["messages"][0]["content"]
    assert "[0] a.ts:2 CWE-77" in second_judge and "CWE-89" not in second_judge
    sonnet, opus = (
        Usage(input_tokens=200, output_tokens=20),
        Usage(input_tokens=300, output_tokens=30),
    )
    expected = cost_usd("claude-sonnet-5-5", sonnet) + cost_usd("claude-opus-5-5", opus)
    assert abs(result.cost_usd - expected) < 1e-12


def test_location_rules_send_findings_back_without_a_judge_call():
    client = Router(
        plan=plan("injection"),
        workers={"injection": [finding(9, 79), finding(2, 89, file="z.ts")]},
        retries={"injection": [finding(2, 79)]},
    )
    result = judged(client)
    assert [(f.file, f.line) for f in result.findings] == [("a.ts", 2)]
    assert log_of(result) == [
        (0, 79, "revise", "rule", "retried"),
        (0, 89, "revise", "rule", "retried"),
        (1, 79, "accept", "judge", "kept"),
    ]
    assert len(client.by_role("judge")) == 1  # only for the corrected finding
    retry = client.by_role("worker")[1]["messages"][0]["content"]
    assert "line 9 of a.ts is not shown in the diff" in retry
    assert "z.ts is not in this diff (files: a.ts)" in retry


def test_at_the_retry_cap_judge_revisions_stay_and_rule_failures_go():
    client = Router(
        plan=plan("injection"),
        workers={"injection": [finding(2, 89), finding(9, 79)]},
        judge={"injection": [[("revise", "cite the query line")]]},
    )
    result = judged(client, judge_max_retries=0)
    assert [f.cwe for f in result.findings] == [89]
    assert log_of(result) == [
        (0, 79, "revise", "rule", "dropped"),
        (0, 89, "revise", "judge", "kept"),
    ]
    assert len(client.by_role("worker")) == 1
    assert "a.ts:9" not in client.by_role("judge")[0]["messages"][0]["content"]


def test_retries_stop_at_the_cap():
    client = Router(
        plan=plan("injection"),
        workers={"injection": [finding(2, 89)]},
        retries={"injection": [finding(2, 89)]},
        judge={"injection": [[("revise", "x")]] * 3},
    )
    result = judged(client, judge_max_retries=2)
    assert len(client.by_role("judge")) == 3 and len(client.by_role("worker")) == 3
    assert [e.outcome for e in result.judge_log] == ["retried", "retried", "kept"]
    assert [f.cwe for f in result.findings] == [89]


def test_a_failed_judge_keeps_the_findings_and_warns():
    client = Router(
        plan=plan("injection"),
        workers={"injection": [finding(2, 89)]},
        judge={"injection": ["fail"]},
    )
    result = judged(client)
    assert [f.cwe for f in result.findings] == [89]
    assert result.warnings == ["judge:injection:refusal:None"]
    assert log_of(result) == [(0, 89, "accept", "fallback", "kept")]


def test_findings_without_a_verdict_are_kept():
    verdicts = [
        {"index": 0, "verdict": "reject", "critique": "already parameterized"},
        {"index": 0, "verdict": "accept", "critique": "a second verdict is ignored"},
        {"index": 7, "verdict": "reject", "critique": "no such finding"},
    ]
    client = Router(
        plan=plan("injection"),
        workers={"injection": [finding(2, 89), finding(1, 79)]},
        judge={"injection": [{"verdicts": verdicts}]},
    )
    result = judged(client)
    assert [f.cwe for f in result.findings] == [79]
    assert result.warnings == ["judge:injection:missing_verdicts"]
    assert log_of(result) == [
        (0, 79, "accept", "fallback", "kept"),
        (0, 89, "reject", "judge", "dropped"),
    ]


def test_a_failed_retry_keeps_judge_revisions_only():
    client = Router(
        plan=plan("injection"),
        workers={"injection": [finding(2, 89), finding(9, 79)]},
        judge={"injection": [[("revise", "wrong CWE")]]},
        fail={"injection:retry"},
    )
    result = judged(client)
    assert result.error is None and result.warnings == ["worker:injection:max_tokens"]
    assert [f.cwe for f in result.findings] == [89]
    assert log_of(result)[2:] == [
        (1, 79, "revise", "fallback", "dropped"),
        (1, 89, "revise", "fallback", "kept"),
    ]


def test_branches_loop_independently_and_merge_runs_once():
    class Counting(MultiAgentAuditor):
        merges = 0

        def _merge(self, state):
            self.merges += 1
            return super()._merge(state)

    client = Router(
        plan=plan("injection", "access-control", "files-network"),
        workers={
            "injection": [finding(2, 78)],
            "access-control": [finding(2, 639)],
        },
        retries={"injection": [finding(2, 77)]},
        judge={"injection": [[("revise", "CWE-77")]]},
        delay=0.05,
    )
    auditor = Counting(settings(), client, use_judge=True)
    result = auditor.audit(PR)
    assert auditor.merges == 1
    assert sorted(f.cwe for f in result.findings) == [77, 639]
    assert len(client.by_role("judge")) == 3  # no judge call for an empty answer


def test_without_the_judge_there_is_no_judge_data():
    client = Router(plan=plan("injection"), workers={"injection": [finding(2, 89)]})
    result = MultiAgentAuditor(settings(), client).audit(PR)
    assert result.judge_log == [] and result.pre_judge_findings == []
    assert client.by_role("judge") == []
    auditor = MultiAgentAuditor(settings(), Router(), use_planner=False, use_judge=True)
    assert auditor.name == "fanout-parallel-judge"
    assert auditor.model_summary == "workers:claude-sonnet-5-5+judge:claude-opus-5-5"
