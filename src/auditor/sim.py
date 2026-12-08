"""A deterministic stand-in for the Claude API, driven by the benchmark labels.

Its answer depends only on the request, never on timing or call order, so two runs of the
graph over the same PR give the same report. That makes it the right client for testing the
*orchestration*: checkpoint, crash, resume, compare (``audit fault-test``). It says nothing
about review quality, and its numbers must never appear in the ablation table.

What it answers:

- planner: every specialist, all changed files.
- specialist ``i``: the planted labels with index ``i mod 4``, plus one unsupported claim on a
  changed line. On its first answer the first of its labels is cited at a line outside the
  diff, so the judge's location rule sends it back and the retry fixes it.
- judge: rejects unsupported claims, accepts the rest.
- tools: when a request offers tools, a specialist's first answer is preceded by one tool
  turn: ``read_file`` on the first added line if the workspace tools are offered, and
  ``semgrep_findings`` if the scanners are, ``search_docs`` (the PR title) if the guidance
  server is. The tool results it gets back are kept in
  ``tool_results`` so tests can check what the servers returned. A tool error raises, so a
  simulated run with tools on fails loudly if the tools break.
"""

from __future__ import annotations

import json
import re
import threading
import time
from types import SimpleNamespace

from auditor.diff import changed_lines
from auditor.graph.judge import JUDGE_SYSTEM
from auditor.graph.pipeline import PLANNER_SYSTEM
from auditor.models import CaseLabels, PullRequest
from auditor.prompts import ALL_CLASSES, SPECIALTIES, boundary, reviewer_system

RETRY_MARK = "The final reviewer sent these findings of yours back"
NOISE_TITLE = "Unsupported claim"
_FENCE = re.compile(r'<pull_request id="([0-9a-f]+)">')
_LISTED = re.compile(r"^\[(\d+)\] \S+:\d+ CWE-\d+ \(\w+\) (.*)$", re.M)


def _usage(input_tokens: int = 1000, output_tokens: int = 100, cache_read: int = 0):
    return SimpleNamespace(
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        cache_creation_input_tokens=0,
        cache_read_input_tokens=cache_read,
    )


def _response(payload: dict, model: str, usage=None):
    return SimpleNamespace(
        stop_reason="end_turn",
        content=[SimpleNamespace(type="text", text=json.dumps(payload))],
        usage=usage or _usage(),
        model=model,
        stop_details=None,
    )


def _tool_use(uses: list[tuple[str, dict]], call_id: str, model: str):
    return SimpleNamespace(
        stop_reason="tool_use",
        content=[
            SimpleNamespace(type="tool_use", id=f"{call_id}_{i}", name=name, input=arguments)
            for i, (name, arguments) in enumerate(uses)
        ],
        usage=_usage(),
        model=model,
        stop_details=None,
    )


class SimClient:
    def __init__(self, cases: list[tuple[PullRequest, CaseLabels]], delay: float = 0.0):
        self.cases = {boundary(pr): (pr, labels) for pr, labels in cases}
        self.delay = delay
        self.calls = 0
        self.lock = threading.Lock()
        self.workers = {reviewer_system(scope): name for name, scope in SPECIALTIES.items()}
        self.workers[reviewer_system(ALL_CLASSES)] = "*"
        self.tool_results: list[list[dict]] = []
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self.create))

    def create(self, **params):
        with self.lock:
            self.calls += 1
            n = self.calls
        if self.delay:
            time.sleep(self.delay)
        system, messages = params["system"], params["messages"]
        user = messages[0]["content"]
        pr, labels = self.cases[_FENCE.search(user).group(1)]
        if system == PLANNER_SYSTEM:
            payload = self._plan(pr)
        elif system == JUDGE_SYSTEM:
            payload = self._judge(user)
        else:
            retry = RETRY_MARK in user
            if params.get("tools") and not retry and len(messages) == 1:
                offered = {t["name"] for t in params["tools"]}
                lookup = self._lookup(pr) if "read_file" in offered else None
                uses = [("read_file", lookup)] if lookup else []
                if "semgrep_findings" in offered:
                    uses.append(("semgrep_findings", {}))
                if "search_docs" in offered:
                    uses.append(("search_docs", {"query": pr.title, "k": 2}))
                if uses:
                    return _tool_use(uses, f"toolu_sim_{n}", params["model"])
            if len(messages) > 1:
                results = messages[-1]["content"]
                with self.lock:
                    self.tool_results.append(results)
                failed = [r["content"] for r in results if r.get("is_error")]
                if failed:  # its own lookups never fail: a failure means the tools broke
                    raise RuntimeError(f"tool call failed: {failed[0][:200]}")
            payload = self._worker(self.workers[system], pr, labels, retry)
            if len(messages) > 1:  # a tool turn: the earlier turns came from the cache
                return _response(payload, params["model"], _usage(200, 100, cache_read=800))
        return _response(payload, params["model"])

    def _lookup(self, pr: PullRequest) -> dict | None:
        changed = sorted(changed_lines(pr.diff).items())
        if not changed or not changed[0][1].added:
            return None
        path, changes = changed[0]
        line = min(changes.added)
        return {"path": path, "start_line": line, "end_line": line}

    def _plan(self, pr: PullRequest) -> dict:
        files = sorted(changed_lines(pr.diff))
        return {"tasks": [{"specialty": n, "files": files, "focus": "sim"} for n in SPECIALTIES]}

    def _worker(self, name: str, pr: PullRequest, labels: CaseLabels, retry: bool) -> dict:
        order = list(SPECIALTIES)
        mine = [
            label
            for i, label in enumerate(labels.labels)
            if name == "*" or order[i % len(order)] == name
        ]
        findings = [
            {
                "file": label.file,
                "line": label.line_start,
                "cwe": label.cwe,
                "severity": "high",
                "title": f"Planted CWE-{label.cwe}",
                "reasoning": "sim",
            }
            for label in mine
        ]
        if retry:
            return {"findings": findings}
        if findings:
            findings[0]["line"] += 10_000  # outside the diff: the location rule sends it back
        changed = sorted(changed_lines(pr.diff).items())
        if not changed:
            return {"findings": findings}
        path, changes = changed[0]
        line = min(changes.scope() or {1})
        findings.append(
            {
                "file": path,
                "line": line,
                "cwe": 710,  # in no CWE family, so it never merges with a real finding
                "severity": "low",
                "title": NOISE_TITLE,
                "reasoning": "sim",
            }
        )
        return {"findings": findings}

    def _judge(self, user: str) -> dict:
        block = user.rsplit("<findings specialist=", 1)[1].split("</findings>", 1)[0]
        verdicts = []
        for index, title in _LISTED.findall(block):
            verdict = "reject" if title.startswith(NOISE_TITLE) else "accept"
            verdicts.append({"index": int(index), "verdict": verdict, "critique": "sim"})
        return {"verdicts": verdicts}
