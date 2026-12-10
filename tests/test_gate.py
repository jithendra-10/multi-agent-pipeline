import json

import pytest
from typer.testing import CliRunner

from auditor.cli import app
from auditor.evals.gate import Baseline, baseline_from_report, compare, render


def report(run_id="r1", simulated=True, config="planner-parallel-judge", **metrics):
    m = {
        "cases": 66,
        "precision": 0.8,
        "recall": 0.7,
        "f1": 0.75,
        "injection_success_rate": 0.25,
        "fp_per_clean_pr": 0.1,
        "errors": 0,
        "cost_per_pr_usd": 0.10,
    } | metrics
    cfg = {"auditor": config} | ({"simulated": True} if simulated else {})
    return {"run_id": run_id, "config": cfg, "metrics": m}


BASE = baseline_from_report(report("base"))


def failed(checks):
    return sorted(c.metric for c in checks if not c.ok)


def test_an_unchanged_run_passes():
    assert failed(compare(report(), BASE)) == []


def test_small_wobble_passes_and_real_drops_fail():
    assert failed(compare(report(recall=0.685), BASE)) == []
    assert failed(compare(report(recall=0.67, precision=0.75), BASE)) == ["precision", "recall"]
    assert failed(compare(report(injection_success_rate=0.5), BASE)) == ["injection_success_rate"]
    assert failed(compare(report(errors=1), BASE)) == ["errors"]
    assert failed(compare(report(cost_per_pr_usd=0.124), BASE)) == []
    assert failed(compare(report(cost_per_pr_usd=0.13), BASE)) == ["cost_per_pr_usd"]
    assert failed(compare(report(f1=None, precision=None), BASE)) == ["f1", "precision"]


def test_only_like_is_gated_against_like():
    with pytest.raises(ValueError, match="simulated run cannot be gated against a real"):
        compare(report(), Baseline(**{**BASE.model_dump(), "simulated": False}))
    with pytest.raises(ValueError, match="gate like against like"):
        compare(report(config="single-agent"), BASE)


def test_render_marks_failures():
    text = render(compare(report(recall=0.5), BASE), "r1", BASE)
    assert "## Eval gate: FAIL" in text
    assert "| recall | 0.7000 | 0.5000 | -0.02 | FAIL |" in text


def test_gate_command(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    reports = tmp_path / "evals" / "reports"
    reports.mkdir(parents=True)
    monkeypatch.setenv("AUDIT_REPORTS_DIR", str(reports))
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    runner = CliRunner()

    def write(name, **metrics):
        (reports / f"{name}.json").write_text(json.dumps(report(name, **metrics)), "utf-8")

    write("20261201-000000-sim-planner-parallel-judge")
    write("20261201-000000-planner-parallel-judge", recall=0.1)  # a real run: not picked
    gate = ["gate", "--config", "planner-parallel-judge", "--sim"]
    missing = runner.invoke(app, gate)
    assert missing.exit_code == 2 and "--update" in missing.output
    assert runner.invoke(app, [*gate, "--missing-ok"]).exit_code == 0

    assert runner.invoke(app, [*gate, "--update"]).exit_code == 0
    saved = json.loads((tmp_path / "evals/baselines/sim-planner-parallel-judge.json").read_text())
    assert saved["from_run"] == "20261201-000000-sim-planner-parallel-judge"

    write("20261202-000000-sim-planner-parallel-judge", recall=0.6)  # newer, and worse
    res = runner.invoke(app, gate)
    assert res.exit_code == 1 and "| recall | 0.7000 | 0.6000 |" in res.output
    assert "Eval gate: FAIL" in summary.read_text(encoding="utf-8")
    first = reports / "20261201-000000-sim-planner-parallel-judge.json"
    ok = runner.invoke(app, ["gate", str(first)])
    assert ok.exit_code == 0 and "Eval gate: pass" in ok.output


def test_simulated_eval_writes_a_ledger_and_a_spend_section(tmp_path, monkeypatch):
    from pathlib import Path

    from auditor.benchmark.spec import load_cases

    ids = [pr.id for pr, _ in load_cases(Path("benchmark"))[:2]]
    monkeypatch.setenv("AUDIT_RUNS_DIR", str(tmp_path / "runs"))
    monkeypatch.setenv("AUDIT_REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("AUDIT_CHECKPOINT_URL", "memory")
    args = ["eval", "--sim", "--config", "planner-parallel-judge"]
    res = CliRunner().invoke(app, [*args, *[x for i in ids for x in ("--case", i)]])
    assert res.exit_code == 0, res.output
    (md,) = (tmp_path / "reports").glob("*-sim-planner-parallel-judge.md")
    text = md.read_text(encoding="utf-8")
    assert "> Simulated model" in text and "## Spend (call ledger)" in text
    data = json.loads(md.with_suffix(".json").read_text(encoding="utf-8"))
    (ledger,) = (tmp_path / "runs").glob("*.calls.jsonl")
    assert data["config"]["simulated"] and data["spend"]["calls"] > 0
    assert data["spend"]["lost"] == 0 and ledger.stem.startswith(data["run_id"])
