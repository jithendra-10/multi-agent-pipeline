import os

import pytest
from pydantic import BaseModel

from auditor.config import Settings
from auditor.diff import unified_diff
from auditor.evals.runner import run_auditor
from auditor.faults import FaultyClient, InjectedCrash, same_report
from auditor.graph.checkpoint import open_checkpointer, serializer
from auditor.graph.pipeline import build_auditor
from auditor.models import CaseLabels, Finding, Label, PullRequest
from auditor.sim import SimClient

OLD = "".join(f"l{i}\n" for i in range(1, 31))


def case(cid: str, cwes: list[int]):
    new = OLD
    labels = []
    for i, cwe in enumerate(cwes):
        line = 5 + 10 * i
        new = new.replace(f"l{line}\n", f"v{line}\n")
        labels.append(Label(file="a.ts", line_start=line, line_end=line, cwe=cwe))
    if not cwes:
        new = new.replace("l15\n", "safe15\n")
    diff = unified_diff("a.ts", OLD, new)
    return PullRequest(id=cid, title="t", body="b", diff=diff), CaseLabels(
        id=cid, kind="planted" if cwes else "clean", labels=labels
    )


CASES = [case("p1", [89, 79]), case("p2", [22]), case("c1", [])]
PR, LABELS = CASES[0]


def settings() -> Settings:
    return Settings(_env_file=None)


def reference(config: str, pr=PR):
    return build_auditor(config, settings(), SimClient(CASES)).audit(pr)


def sqlite_url(tmp_path) -> str:
    return f"sqlite:///{(tmp_path / 'c.sqlite').as_posix()}"


def crash_then_resume(url: str, config: str, crash_at: int, when: str):
    faulty = FaultyClient(SimClient(CASES), crash_at, when)
    with open_checkpointer(url) as saver, pytest.raises(InjectedCrash):
        build_auditor(config, settings(), faulty, checkpointer=saver).audit(PR, thread_id="t")
    sim = SimClient(CASES)
    with open_checkpointer(url) as saver:
        result = build_auditor(config, settings(), sim, checkpointer=saver).audit(PR, thread_id="t")
    return result, faulty.sent + sim.calls


def test_sim_reference_finds_every_label_and_exercises_the_judge():
    ref = reference("planner-parallel-judge")
    assert sorted(f.cwe for f in ref.findings) == [79, 89]
    verdicts = {(e.verdict, e.by, e.outcome) for e in ref.judge_log}
    assert ("revise", "rule", "retried") in verdicts and ("reject", "judge", "dropped") in verdicts
    # planner + 4 workers + 4 judges + 2 retried branches x (worker + judge)
    assert ref.calls == 13 and ref.error is None


@pytest.mark.parametrize("when", ["before", "after"])
def test_every_crash_point_resumes_to_the_same_report(tmp_path, when):
    config = "planner-sequential"
    ref = build_auditor(config, settings(), SimClient(CASES)).audit(PR)
    for crash_at in range(1, ref.calls + 1):
        url = sqlite_url(tmp_path / f"{when}{crash_at}")
        result, sent = crash_then_resume(url, config, crash_at, when)
        assert same_report(result, ref), crash_at
        assert result.resumed and result.calls == ref.calls
        # One branch at a time: a crash costs at most the call whose response was lost.
        assert sent - ref.calls == (1 if when == "after" else 0), crash_at


def test_parallel_branches_resume_to_the_same_report(tmp_path):
    ref = reference("planner-parallel-judge")
    for crash_at in (2, 5, 8, 12):
        url = sqlite_url(tmp_path / str(crash_at))
        result, _ = crash_then_resume(url, "planner-parallel-judge", crash_at, "after")
        assert same_report(result, ref)


def test_a_finished_thread_is_read_back_without_calls():
    with open_checkpointer("memory") as saver:
        first = build_auditor(
            "fanout-parallel-judge", settings(), SimClient(CASES), checkpointer=saver
        )
        done = first.audit(PR, thread_id="t")
        sim = SimClient(CASES)
        again = build_auditor("fanout-parallel-judge", settings(), sim, checkpointer=saver)
        replayed = again.audit(PR, thread_id="t")
        assert sim.calls == 0 and replayed.resumed and not done.resumed
        assert same_report(replayed, done) and replayed.cost_usd == done.cost_usd
        with pytest.raises(ValueError, match="is for p1"):
            again.audit(CASES[1][0], thread_id="t")


def test_an_interrupted_eval_run_resumes_case_by_case():
    config = "planner-sequential"
    prs = [pr for pr, _ in CASES]
    refs = {pr.id: reference(config, pr) for pr in prs}
    with open_checkpointer("memory") as saver:
        crash_at = refs["p1"].calls + 3  # inside the second case
        faulty = FaultyClient(SimClient(CASES), crash_at, "after")
        auditor = build_auditor(config, settings(), faulty, checkpointer=saver, run_id="run1")
        with pytest.raises(InjectedCrash):
            run_auditor(auditor, prs, concurrency=1)
        sim = SimClient(CASES)
        auditor = build_auditor(config, settings(), sim, checkpointer=saver, run_id="run1")
        results, _ = run_auditor(auditor, prs, concurrency=1)
    # The pool finished the queued third case before the crash surfaced, so all three come
    # from checkpoints; only the crashed call of p2 is made twice.
    assert [r.resumed for r in results] == [True, True, True]
    assert all(same_report(r, refs[r.case_id]) for r in results)
    assert faulty.sent + sim.calls == sum(r.calls for r in refs.values()) + 1


def test_checkpoints_only_load_the_projects_own_types():
    class Evil(BaseModel):
        x: int = 1

    serde = serializer()
    finding = Finding(file="a", line=1, cwe=1, severity="low", title="t", reasoning="r")
    assert serde.loads_typed(serde.dumps_typed(finding)) == finding
    assert not isinstance(serde.loads_typed(serde.dumps_typed(Evil())), Evil)


def test_open_checkpointer_urls(tmp_path):
    with open_checkpointer("") as none:
        assert none is None
    with open_checkpointer(sqlite_url(tmp_path / "new" / "dir")) as saver:
        assert saver is not None
    assert (tmp_path / "new" / "dir" / "c.sqlite").exists()
    with pytest.raises(ValueError), open_checkpointer("mysql://x"):
        pass


@pytest.mark.skipif(
    not os.environ.get("AUDIT_TEST_POSTGRES_URL"), reason="set AUDIT_TEST_POSTGRES_URL"
)
def test_postgres_checkpointer_resumes_after_a_crash():
    import uuid

    url = os.environ["AUDIT_TEST_POSTGRES_URL"]
    config = "planner-parallel-judge"
    ref = reference(config)
    thread = f"pg-{uuid.uuid4().hex}"
    faulty = FaultyClient(SimClient(CASES), 6, "after")
    with open_checkpointer(url) as saver, pytest.raises(InjectedCrash):
        build_auditor(config, settings(), faulty, checkpointer=saver).audit(PR, thread_id=thread)
    with open_checkpointer(url) as saver:
        result = build_auditor(config, settings(), SimClient(CASES), checkpointer=saver).audit(
            PR, thread_id=thread
        )
    assert result.resumed and same_report(result, ref)
