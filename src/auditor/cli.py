from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from auditor.agents.base import Auditor
from auditor.benchmark.spec import build_all, load_cases
from auditor.benchmark.target import fetch_target
from auditor.config import TARGET_TAG, Settings
from auditor.evals.runner import new_run_id, run_auditor, score_run, write_run

app = typer.Typer(no_args_is_help=True, help="PR security auditor: benchmark and evals.")


@app.command("fetch-target")
def fetch_target_cmd() -> None:
    """Shallow-clone the pinned Juice Shop release the benchmark specs are written against."""
    settings = Settings()
    head = fetch_target(settings.target_dir)
    typer.echo(f"{settings.target_dir} at {TARGET_TAG} ({head[:12]})")


@app.command("build-benchmark")
def build_benchmark_cmd() -> None:
    """Turn benchmark/specs/*.yaml into benchmark/prs/ (what auditors see) and labels/."""
    settings = Settings()
    if not settings.target_dir.exists():
        raise typer.BadParameter(f"{settings.target_dir} missing: run `audit fetch-target`")
    built = build_all(settings.benchmark_dir / "specs", settings.target_dir, settings.benchmark_dir)
    typer.echo(f"built {len(built)} cases into {settings.benchmark_dir}/prs and /labels")


def _auditor(config: str, settings: Settings, replay: Path | None) -> Auditor:
    if config == "single-agent":
        from auditor.agents.single import SingleAgentAuditor

        return SingleAgentAuditor(settings)
    if config == "replay":
        from auditor.agents.replay import ReplayAuditor

        if replay is None:
            raise typer.BadParameter("--config replay needs --replay <run.jsonl>")
        return ReplayAuditor.from_run(replay)
    raise typer.BadParameter(f"unknown config {config!r}")


@app.command("eval")
def eval_cmd(
    config: Annotated[str, typer.Option(help="single-agent | replay")] = "single-agent",
    case: Annotated[list[str] | None, typer.Option(help="Only these case ids")] = None,
    replay: Annotated[Path | None, typer.Option(help="Run file to re-score")] = None,
    tolerance: Annotated[int, typer.Option(help="Line tolerance for a match")] = 3,
) -> None:
    """Run one ablation config over the benchmark and write evals/reports/<run>.md."""
    settings = Settings()
    cases = load_cases(settings.benchmark_dir)
    if case:
        cases = [c for c in cases if c[0].id in set(case)]
    if not cases:
        raise typer.BadParameter("no cases: run `audit build-benchmark` first")
    auditor = _auditor(config, settings, replay)
    concurrency = settings.concurrency if config != "replay" else 1
    results, wall = run_auditor(auditor, [pr for pr, _ in cases], concurrency)
    scores, metrics = score_run(results, cases, wall, tolerance)
    run_cfg = {
        "auditor": auditor.name,
        "tolerance": tolerance,
        "cases": len(cases),
        "concurrency": concurrency,
    }
    if config != "replay":
        run_cfg |= {"model": settings.model, "effort": settings.effort}
    run_id = new_run_id(auditor.name.replace(":", "-"))
    run_path, md_path = write_run(
        run_id, run_cfg, results, scores, metrics, settings.runs_dir, settings.reports_dir
    )
    typer.echo(md_path.read_text(encoding="utf-8"))
    typer.echo(f"raw results: {run_path}\nreport: {md_path}")


if __name__ == "__main__":
    app()
