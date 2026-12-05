from pathlib import Path
from types import SimpleNamespace

import pytest

from auditor.benchmark.spec import load_cases
from auditor.faults import (
    FaultyClient,
    InjectedCrash,
    Trial,
    fault_test,
    render_fault_report,
    write_fault_run,
)
from auditor.graph.judge import JUDGE_SYSTEM


class Echo:
    def __init__(self):
        self.calls = 0
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self.create))

    def create(self, **params):
        self.calls += 1
        return "ok"


def test_faulty_client_crashes_before_or_after_the_request():
    inner = Echo()
    before = FaultyClient(inner, crash_at=2, when="before")
    assert before.beta.messages.create(system="x") == "ok"
    with pytest.raises(InjectedCrash, match="call 2 \\(judge, before\\)"):
        before.beta.messages.create(system=JUDGE_SYSTEM)
    assert (inner.calls, before.sent) == (1, 1)

    inner = Echo()
    after = FaultyClient(inner, crash_at=1, when="after")
    with pytest.raises(InjectedCrash, match="worker"):
        after.beta.messages.create(system="x")
    assert (inner.calls, after.sent) == (1, 1)  # sent and paid for, then lost


def test_injected_crash_is_not_an_exception():
    # A handler written as `except Exception` must not be able to swallow a simulated crash.
    assert not issubclass(InjectedCrash, Exception)


def test_hard_kill_and_resume_in_a_new_process(tmp_path):
    cases = load_cases(Path("benchmark"))
    trials = fault_test(
        "planner-parallel-judge", cases, Path("benchmark"), tmp_path, trials=2, seed=3, workers=2
    )
    assert len(trials) == 2
    for t in trials:
        assert t.error is None, t.error
        assert t.crashed and t.completed and t.same
        assert t.calls_recorded == t.calls_reference and t.extra_calls >= 0
        assert t.ledger_complete, (t.ledger_calls, t.ledger_lost, t.calls_sent)


def test_fault_report():
    trials = [
        Trial("p1", 3, "after", True, "judge", True, True, 11, 13, 11),
        Trial("p2", 1, "before", True, "planner", True, True, 9, 9, 9),
        Trial("c1", 5, "after", True, "worker", False, False, 9, 0, 0, "resume failed: X"),
    ]
    report = render_fault_report("f1", "planner-parallel-judge", trials, seed=0)
    assert "| 3 | 3 | 2/3 (67%) | 2/3 (67%) | 1.00 / 2 |" in report
    assert "| judge | after | 1 | 1 |" in report
    assert "- c1 call 5 after: resume failed: X" in report
    assert "2 such calls" in report
    assert "Call ledger: in 0/2 (0%) of the resumed trials" in report


def test_write_fault_run(tmp_path):
    trial = Trial("p1", 3, "after", True, "judge", True, True, 11, 12, 11)
    raw, md = write_fault_run("f1", [trial], "# r\n", tmp_path / "runs", tmp_path / "rep")
    assert raw.read_text(encoding="utf-8").count("\n") == 1 and md.read_text() == "# r\n"
