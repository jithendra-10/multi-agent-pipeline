import json

import pytest

from auditor.agents.single import SingleAgentAuditor
from auditor.config import Settings
from auditor.diff import unified_diff
from auditor.faults import FaultyClient, InjectedCrash
from auditor.graph.checkpoint import open_checkpointer
from auditor.graph.pipeline import build_auditor
from auditor.meter import Meter, read_ledger, render_spend, summarize
from auditor.models import CaseLabels, Label, PullRequest, Usage
from auditor.pricing import cost_usd
from auditor.sim import SimClient

OLD = "".join(f"l{i}\n" for i in range(1, 31))


def case(cid: str, lines: dict[int, int]):
    new = OLD
    for line in lines:
        new = new.replace(f"l{line}\n", f"v{line}\n")
    labels = [Label(file="a.ts", line_start=n, line_end=n, cwe=c) for n, c in lines.items()]
    pr = PullRequest(id=cid, title="t", body="b", diff=unified_diff("a.ts", OLD, new))
    return pr, CaseLabels(id=cid, kind="planted", labels=labels)


P1 = case("p1", {5: 89, 15: 79})
P2 = case("p2", {7: 22})
CASES = [P1, P2]
SIM_CALL = cost_usd("claude-sonnet-5-5", Usage(input_tokens=1000, output_tokens=100))
PLANNER_CALL = cost_usd("claude-opus-5-5", Usage(input_tokens=1000, output_tokens=100))


def settings(**kw) -> Settings:
    return Settings(_env_file=None, **kw)


def test_cache_reads_are_priced_per_model():
    read = Usage(cache_read_input_tokens=1_000_000)
    assert cost_usd("claude-opus-5-5", read) == pytest.approx(0.20)
    assert cost_usd("claude-sonnet-5-5", read) == pytest.approx(0.10)
    assert cost_usd("claude-opus-5", read) == pytest.approx(0.50)
    write = Usage(cache_creation_input_tokens=1_000_000)
    assert cost_usd("claude-opus-5-5", write) == pytest.approx(5.00)


def test_every_call_is_in_the_ledger_with_its_cost(tmp_path):
    path = tmp_path / "run.calls.jsonl"
    meter = Meter(path, run_id="r1")
    result = build_auditor(
        "planner-parallel-judge", settings(), SimClient(CASES), meter=meter
    ).audit(P1[0])
    meter.close()
    rows = read_ledger(path)
    starts = [r for r in rows if r["event"] == "start"]
    ends = [r for r in rows if r["event"] == "end"]
    assert len(starts) == len(ends) == result.calls == 13
    assert {r["call"] for r in starts} == {r["call"] for r in ends}
    assert all(r["run"] == "r1" and r["case"] == "p1" for r in rows)
    summary = summarize(rows, "r1")
    assert summary.calls == 13 and summary.lost == 0 and summary.invocations == 1
    assert summary.cost_usd == pytest.approx(result.cost_usd)
    assert set(summary.by_role) == {"planner", "worker", "judge"}
    assert summary.by_role["worker"].calls == 6  # 4 first answers + 2 retries


def test_a_pr_budget_stops_new_calls_and_says_why(tmp_path):
    # Budget for the planner and one worker, run one at a time.
    s = settings(max_usd_per_pr=PLANNER_CALL + SIM_CALL / 2, max_usd_per_run=0)
    meter = Meter(tmp_path / "l.jsonl", max_usd_per_pr=s.max_usd_per_pr)
    sim = SimClient(CASES)
    result = build_auditor("planner-sequential", s, sim, meter=meter).audit(P1[0])
    assert sim.calls == 2 and result.calls == 2
    assert result.error is None  # one worker answered; the rest were stopped
    assert any(w.endswith("budget_exceeded:pr") for w in result.warnings)
    assert meter.refused == 3

    # Another PR has its own budget, so it still runs.
    other = build_auditor("planner-sequential", s, SimClient(CASES), meter=meter).audit(P2[0])
    assert other.calls == 2
    meter.close()
    assert summarize(read_ledger(tmp_path / "l.jsonl")).refused == 6


def test_a_pr_with_nothing_left_is_an_error_not_an_empty_review():
    meter = Meter(max_usd_per_pr=SIM_CALL / 2)  # the planner's call spends it all
    result = build_auditor("planner-parallel", settings(), SimClient(CASES), meter=meter).audit(
        P1[0]
    )
    assert result.error == "budget_exceeded:pr" and result.calls == 1
    single = SingleAgentAuditor(settings(), SimClient(CASES), meter=Meter(max_usd_per_run=1e-9))
    single.meter.end("x", "other", "single", model="m", usage=Usage(), cost_usd=1.0,
                     latency_s=0, error=None)  # fmt: skip
    out = single.audit(P1[0])
    assert out.error == "budget_exceeded:run" and out.calls == 0


def test_a_resumed_run_counts_what_the_crashed_process_spent(tmp_path):
    path = tmp_path / "l.jsonl"
    url = f"sqlite:///{(tmp_path / 'c.sqlite').as_posix()}"
    config = "planner-sequential"
    with open_checkpointer(url) as saver:
        faulty = FaultyClient(SimClient(CASES), crash_at=3, when="after")
        meter = Meter(path, run_id="r")
        auditor = build_auditor(config, settings(), faulty, checkpointer=saver, meter=meter)
        with pytest.raises(InjectedCrash):
            auditor.audit(P1[0], thread_id="t")
        meter.close()
    rows = read_ledger(path)
    # The third call's response arrived but the crash came first: a start with no end. (The
    # graph still started the next branch before the crash surfaced.)
    first = summarize(rows)
    assert first.lost == 1 and first.calls + first.lost == faulty.sent

    with open_checkpointer(url) as saver:
        meter = Meter(path, run_id="r")
        assert meter.spent("p1") == pytest.approx(first.cost_usd)  # loaded from the ledger
        auditor = build_auditor(
            config, settings(), SimClient(CASES), checkpointer=saver, meter=meter
        )
        result = auditor.audit(P1[0], thread_id="t")
        meter.close()
    summary = summarize(read_ledger(path), "r")
    assert summary.invocations == 2 and summary.lost == 1
    # Everything the result counts is in the ledger; the lost call is not in the result.
    assert summary.calls == result.calls
    report = render_spend(summary, recorded_calls=result.calls)
    assert "1 calls were in flight when a process died" in report


def test_ledger_ignores_a_line_cut_short_and_other_runs(tmp_path):
    path = tmp_path / "l.jsonl"
    row = {"event": "end", "call": "a", "run": "r", "case": "p", "node": "single", "pid": 1,
           "usage": Usage(input_tokens=5).model_dump(), "cost_usd": 0.5, "latency_s": 1.0,
           "error": None}  # fmt: skip
    other = row | {"run": "other", "call": "b"}
    path.write_text(json.dumps(row) + "\n" + json.dumps(other) + '\n{"event": "st', "utf-8")
    assert Meter(path, run_id="r").spent() == 0.5
    summary = summarize(read_ledger(path), "r")
    assert summary.calls == 1 and summary.by_role["single"].latency_p50_s == 1.0


def test_spend_report_names_repeated_and_refused_calls():
    rows = [
        {"event": "start", "call": "a", "run": "", "case": "p", "node": "worker:x", "pid": 1},
        {"event": "end", "call": "a", "run": "", "case": "p", "node": "worker:x", "pid": 1,
         "usage": Usage(input_tokens=10, cache_read_input_tokens=90).model_dump(),
         "cost_usd": 0.25, "latency_s": 2.0, "error": None},
        {"event": "refused", "call": "b", "run": "", "case": "p", "node": "judge:x", "pid": 1,
         "reason": "budget_exceeded:pr"},
    ]  # fmt: skip
    text = render_spend(summarize(rows), recorded_calls=0)
    assert "1 calls, $0.2500. Cache reads 90 tokens" in text
    assert "1 calls are in the ledger but in no result" in text
    assert "1 calls were not sent because a budget was spent" in text
    assert "| worker | 1 | 10 | 90 | 0 | $0.2500 | 2.0s | 0 |" in text
