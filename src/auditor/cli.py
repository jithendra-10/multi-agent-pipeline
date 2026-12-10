from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from auditor.agents.base import Auditor
from auditor.benchmark.spec import build_all, load_cases
from auditor.benchmark.target import fetch_target
from auditor.config import TARGET_TAG, Settings
from auditor.evals.runner import new_run_id, run_auditor, score_run, write_run
from auditor.graph.checkpoint import open_checkpointer
from auditor.graph.pipeline import CONFIGS as GRAPH_CONFIGS
from auditor.meter import Meter, read_ledger, render_spend, summarize
from auditor.tracing import TRACER, tracing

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


CONFIGS = ["single-agent", *GRAPH_CONFIGS, "semgrep-only", "replay"]
NO_MODEL = {"semgrep-only", "replay"}  # configs that make no model calls


def _tools(settings: Settings):
    from auditor.mcp_client import tool_factory

    try:
        provider = tool_factory(settings)
    except ValueError as exc:
        hint = "set it in .env" if "GUIDANCE" in str(exc) else "run `audit fetch-target`"
        raise typer.BadParameter(f"{exc}: {hint}") from exc
    if provider is not None:  # the shared guidance server lives as long as the run
        import atexit

        atexit.register(provider.close)
    return provider


def _auditor(
    config: str,
    settings: Settings,
    replay: Path | None,
    checkpointer=None,
    *,
    client=None,
    meter: Meter | None = None,
) -> Auditor:
    if config == "single-agent":
        from auditor.agents.single import SingleAgentAuditor

        return SingleAgentAuditor(settings, client, meter=meter, tools=_tools(settings))
    if config in GRAPH_CONFIGS:
        from auditor.graph.pipeline import build_auditor

        return build_auditor(
            config,
            settings,
            client,
            checkpointer=checkpointer,
            meter=meter,
            tools=_tools(settings),
        )
    if config == "semgrep-only":
        from auditor.agents.semgrep import SemgrepAuditor

        try:
            return SemgrepAuditor(settings)
        except ValueError as exc:
            raise typer.BadParameter(f"{exc}: run `audit fetch-target`") from exc
    if config == "replay":
        from auditor.agents.replay import ReplayAuditor

        if replay is None:
            raise typer.BadParameter("--config replay needs --replay <run.jsonl>")
        return ReplayAuditor.from_run(replay)
    raise typer.BadParameter(f"unknown config {config!r}")


@app.command("eval")
def eval_cmd(
    config: Annotated[str, typer.Option(help=" | ".join(CONFIGS))] = "single-agent",
    case: Annotated[list[str] | None, typer.Option(help="Only these case ids")] = None,
    replay: Annotated[Path | None, typer.Option(help="Run file to re-score")] = None,
    tolerance: Annotated[int, typer.Option(help="Line tolerance for a match")] = 3,
    resume: Annotated[
        str | None, typer.Option(help="Run id of an interrupted run (same --config) to finish")
    ] = None,
    sim: Annotated[
        bool,
        typer.Option(help="Simulated model: checks the harness for free, not review quality"),
    ] = False,
) -> None:
    """Run one ablation config over the benchmark and write evals/reports/<run>.md."""
    settings = Settings()
    cases = load_cases(settings.benchmark_dir)
    if case:
        cases = [c for c in cases if c[0].id in set(case)]
    if not cases:
        raise typer.BadParameter("no cases: run `audit build-benchmark` first")
    graph = config in GRAPH_CONFIGS
    if resume and not (graph and settings.checkpoint_url):
        raise typer.BadParameter("--resume needs a graph config and AUDIT_CHECKPOINT_URL")
    if sim and config in NO_MODEL:
        raise typer.BadParameter(f"--sim makes no sense with --config {config}: no model")
    client = None
    if sim:
        from auditor.sim import SimClient

        client = SimClient(cases)
    with (
        tracing(settings.trace),
        TRACER.start_as_current_span("audit.run") as span,
        open_checkpointer(settings.checkpoint_url if graph else "") as saver,
    ):
        auditor = _auditor(config, settings, replay, saver, client=client)
        name = auditor.name.replace(":", "-")
        run_id = resume or new_run_id(f"sim-{name}" if sim else name)
        if resume and not resume.endswith(f"-{auditor.name}"):
            raise typer.BadParameter(f"run {resume} was not made with --config {config}")
        span.set_attribute("auditor.run_id", run_id)
        span.set_attribute("auditor.config", auditor.name)
        ledger = settings.runs_dir / f"{run_id}.calls.jsonl"
        meter = Meter.from_settings(settings, ledger, run_id)
        if config not in NO_MODEL:
            auditor.meter = meter  # type: ignore[attr-defined]
        if graph:
            auditor.run_id = run_id  # type: ignore[attr-defined]  # checkpoint thread prefix
        concurrency = settings.concurrency if config != "replay" else 1
        try:
            results, wall = run_auditor(auditor, [pr for pr, _ in cases], concurrency)
        finally:
            meter.close()
    scores, metrics = score_run(results, cases, wall, tolerance)
    run_cfg = {
        "auditor": auditor.name,
        "tolerance": tolerance,
        "cases": len(cases),
        "concurrency": concurrency,
    }
    if config not in NO_MODEL:
        run_cfg["tools"] = settings.tools
        run_cfg["budgets_usd"] = {
            "per_pr": settings.max_usd_per_pr,
            "per_run": settings.max_usd_per_run,
        }
    if sim:
        run_cfg["simulated"] = True
    if config == "single-agent":
        run_cfg |= {"model": settings.model, "effort": settings.effort}
    elif config == "semgrep-only":
        run_cfg["model"] = auditor.model_summary  # type: ignore[attr-defined]
    elif graph:
        judged = GRAPH_CONFIGS[config][2]
        run_cfg |= {
            "model": auditor.model_summary,  # type: ignore[attr-defined]
            "effort": f"planner {settings.planner_effort}, workers {settings.worker_effort}"
            + (f", judge {settings.judge_effort}" if judged else ""),
            "checkpoints": settings.checkpoint_url.split("://")[0] or "off",
        }
        if judged:
            run_cfg["judge_max_retries"] = settings.judge_max_retries
    if sim:
        run_cfg["model"] = "simulated (auditor/sim.py)"
    spend, sections = None, []
    if ledger.exists():
        summary = summarize(read_ledger(ledger), run_id)
        spend = summary.model_dump()
        sections.append(render_spend(summary, recorded_calls=sum(r.calls for r in results)))
    run_path, md_path = write_run(
        run_id,
        run_cfg,
        results,
        scores,
        metrics,
        settings.runs_dir,
        settings.reports_dir,
        spend=spend,
        sections=sections,
    )
    typer.echo(md_path.read_text(encoding="utf-8"))
    typer.echo(f"raw results: {run_path}\nreport: {md_path}")


def _latest_report(reports_dir: Path, config: str, sim: bool) -> Path:
    found = sorted(
        path
        for path in reports_dir.glob(f"*-{config}.json")
        if path.stem.endswith(f"-sim-{config}") == sim
    )
    if not found:
        kind = "simulated" if sim else "real"
        raise typer.BadParameter(f"no {kind} {config} report in {reports_dir}: run `audit eval`")
    return found[-1]


@app.command("gate")
def gate_cmd(
    report: Annotated[
        Path | None, typer.Argument(help="Report JSON (default: newest for --config)")
    ] = None,
    config: Annotated[str, typer.Option(help="Pick the newest report of this config")] = "",
    sim: Annotated[bool, typer.Option(help="With --config: the newest simulated run")] = False,
    baseline: Annotated[
        Path | None, typer.Option(help="Default: evals/baselines/[sim-]<config>.json")
    ] = None,
    max_drop: Annotated[float, typer.Option(help="Allowed drop in precision/recall/F1")] = 0.02,
    max_cost_rise: Annotated[float, typer.Option(help="Allowed rise in $/PR (0.25 = 25%)")] = 0.25,
    update: Annotated[bool, typer.Option(help="Make this run the baseline instead")] = False,
    missing_ok: Annotated[bool, typer.Option(help="No baseline yet: pass with a note")] = False,
) -> None:
    """Fail (exit 1) if a run regressed against its baseline. CI runs this after `eval --sim`."""
    import os

    from auditor.evals.gate import (
        Baseline,
        baseline_from_report,
        compare,
        load_report,
        render,
        write_baseline,
    )

    settings = Settings()
    if report is None:
        if not config:
            raise typer.BadParameter("give a report path, or --config (and --sim)")
        report = _latest_report(settings.reports_dir, config, sim)
    data = load_report(report)
    current = baseline_from_report(data)
    prefix = "sim-" if current.simulated else ""
    path = baseline or Path("evals/baselines") / f"{prefix}{current.config}.json"
    if update:
        write_baseline(current, path)
        typer.echo(f"baseline {path} now holds {data['run_id']}")
        return
    if not path.exists():
        typer.echo(f"no baseline at {path}: run `audit gate {report} --update` to create one")
        raise typer.Exit(0 if missing_ok else 2)
    base = Baseline.model_validate_json(path.read_text(encoding="utf-8"))
    try:
        checks = compare(data, base, max_drop, max_cost_rise)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    text = render(checks, data["run_id"], base)
    typer.echo(text)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(text + "\n")
    if not all(c.ok for c in checks):
        raise typer.Exit(1)


@app.command("guidance-check")
def guidance_check_cmd(
    k: Annotated[int, typer.Option(help="Results per query")] = 5,
    relevance: Annotated[Path, typer.Option(help="Relevant cheat sheets per CWE family")] = Path(
        "evals/guidance/relevance.yaml"
    ),
) -> None:
    """Ask the guidance server (AUDIT_GUIDANCE_COMMAND) about every labelled weakness and
    score whether the right OWASP cheat sheet comes back. No model calls."""
    import json
    import time

    from auditor.evals import guidance
    from auditor.mcp_client import command_server

    settings = Settings()
    if not settings.guidance_command.strip():
        raise typer.BadParameter("set AUDIT_GUIDANCE_COMMAND (and AUDIT_GUIDANCE_CWD) in .env")
    cases = load_cases(settings.benchmark_dir)
    if not cases:
        raise typer.BadParameter("no cases: run `audit build-benchmark` first")
    rel = guidance.Relevance.load(relevance)
    started = time.perf_counter()
    with command_server(settings.guidance_command, settings.guidance_cwd) as box:
        ready = time.perf_counter()
        rows = guidance.run(box, cases, rel, k)
    done = time.perf_counter()
    run_id = new_run_id("guidance")
    meta = {
        "run": run_id,
        "corpus": rel.source,
        "server": settings.guidance_command,
        "relevance": str(relevance),
        "k": str(k),
        "server start": f"{ready - started:.1f} s",
        "queries took": f"{done - ready:.1f} s ({(done - ready) / len(rows):.2f} s each)",
    }
    text = guidance.report(rows, k, meta)
    settings.reports_dir.mkdir(parents=True, exist_ok=True)
    md = settings.reports_dir / f"{run_id}.md"
    md.write_text(text, encoding="utf-8", newline="\n")
    payload = {
        "meta": meta,
        "overall": guidance.score(rows).model_dump(),
        "by_family": {f: s.model_dump() for f, s in guidance.by_family(rows).items()},
        "queries": [r.model_dump() for r in rows],
    }
    md.with_suffix(".json").write_text(
        json.dumps(payload, indent=2), encoding="utf-8", newline="\n"
    )
    typer.echo(text)
    typer.echo(f"report: {md}")


@app.command("judge-sample")
def judge_sample_cmd(
    run: Annotated[Path, typer.Argument(help="Run file from a *-judge config (evals/runs/)")],
    n: Annotated[int, typer.Option(help="How many findings to sample")] = 50,
    seed: Annotated[int, typer.Option(help="Sampling seed")] = 0,
    out: Annotated[Path | None, typer.Option(help="CSV to write")] = None,
) -> None:
    """Export judged findings to a CSV for hand labelling (fill the `human` column)."""
    from auditor.agents.replay import ReplayAuditor
    from auditor.evals.calibration import sample_rows, write_csv

    settings = Settings()
    results = list(ReplayAuditor.from_run(run).results.values())
    rows = sample_rows(results, load_cases(settings.benchmark_dir), n=n, seed=seed)
    if not rows:
        raise typer.BadParameter(f"{run} has no judge decisions: use a *-judge config")
    path = out or Path("evals/judge") / f"{run.stem}.csv"
    write_csv(rows, path)
    typer.echo(f"wrote {len(rows)} findings to {path}; label each `real` or `not-real`")


@app.command("judge-agreement")
def judge_agreement_cmd(
    labels: Annotated[Path, typer.Argument(help="CSV from judge-sample, `human` filled in")],
) -> None:
    """Agreement between the judge, the benchmark matching rules and your labels."""
    from auditor.evals.calibration import calibration_report, read_csv

    report = calibration_report(read_csv(labels), labels.stem)
    out = labels.with_suffix(".md")
    out.write_text(report, encoding="utf-8", newline="\n")
    typer.echo(report)
    typer.echo(f"report: {out}")


class _NoModelCalls:
    """``approve`` only resumes a paused graph after the model calls; it must make none."""

    @property
    def beta(self):
        raise RuntimeError("approve makes no model calls")


def _poster(settings: Settings):
    from auditor.graph.approval import OutboxPoster

    outbox = OutboxPoster(settings.outbox_dir)
    if settings.poster == "github":
        from auditor.github import GitHubPoster, github_server

        return GitHubPoster(outbox, github_server(settings))
    return outbox


def _review_auditor(config: str, settings: Settings, saver, client=None, meter=None, tools=None):
    from auditor.graph.pipeline import build_auditor

    if config not in GRAPH_CONFIGS:
        raise typer.BadParameter(f"--config must be one of {', '.join(GRAPH_CONFIGS)}")
    if saver is None:
        raise typer.BadParameter("review needs AUDIT_CHECKPOINT_URL: the run pauses for approval")
    return build_auditor(
        config,
        settings,
        client,
        checkpointer=saver,
        approval=True,
        poster=_poster(settings),
        meter=meter,
        tools=tools,
    )


def _echo_status(thread: str, status: dict) -> None:
    if status["status"] == "waiting":
        comments = status["draft"]["comments"]
        typer.echo(f"Review of {status['draft']['pr']} is waiting for approval.\n")
        for i, c in enumerate(comments, start=1):
            typer.echo(f"[{i}] {c['file']}:{c['line']}\n{c['body']}\n")
        typer.echo(
            f"Nothing has been posted. Decide with one of:\n"
            f"  audit approve {thread} --all\n"
            f"  audit approve {thread} --only 1,3\n"
            f"  audit approve {thread} --reject"
        )
    elif status["status"] == "done":
        decision = status["decision"]
        if decision is None:
            typer.echo(f"{thread}: no findings, nothing to approve or post.")
        else:
            posted = status["posted"] or "nothing posted"
            typer.echo(f"{thread}: {decision.action} ({len(decision.selected)} comments): {posted}")
    elif status["status"] == "unfinished" and status["next"] == ["post"]:
        typer.echo(
            f"{thread}: decided, but the review is not posted yet. "
            f"Retry with: audit approve {thread}"
        )
    else:
        typer.echo(f"{thread}: {status['status']} {status.get('next', '')}")


def _posting(thread: str, step):
    """Run a step that may post; a failed post leaves the decision saved and says so."""
    from auditor.github import PostError

    try:
        return step()
    except PostError as exc:
        typer.echo(f"Posting failed: {exc}\nThe decision is saved. Retry: audit approve {thread}")
        raise typer.Exit(1) from None


@app.command("review")
def review_cmd(
    pr_file: Annotated[
        Path | None, typer.Argument(help="PR as JSON (id, title, body, diff)")
    ] = None,
    github: Annotated[
        str | None, typer.Option(help="Fetch the PR from GitHub: owner/repo#123 or its URL")
    ] = None,
    config: Annotated[str, typer.Option(help=" | ".join(GRAPH_CONFIGS))] = "planner-parallel-judge",
    thread: Annotated[str | None, typer.Option(help="Resume this review thread")] = None,
) -> None:
    """Review one PR, then pause for a person's approval before anything is posted."""
    import uuid

    from auditor.models import PullRequest

    settings = Settings()
    if (pr_file is None) == (github is None):
        raise typer.BadParameter("give a PR file or --github owner/repo#123, not both")
    if github:
        from auditor.github import fetch_pull_request, github_server

        try:
            pr = fetch_pull_request(github, github_server(settings))
        except (ValueError, RuntimeError) as exc:
            raise typer.BadParameter(str(exc)) from exc
        typer.echo(f"Fetched {pr.url or github} at {pr.head_sha[:12]}.")
    else:
        pr = PullRequest.model_validate_json(pr_file.read_text(encoding="utf-8"))
    thread = thread or f"review:{config}:{pr.id}:{uuid.uuid4().hex[:8]}"
    ledger = settings.ledger_dir / (thread.replace(":", "-") + ".calls.jsonl")
    meter = Meter.from_settings(settings, ledger, run_id=thread)
    with tracing(settings.trace), open_checkpointer(settings.checkpoint_url) as saver:
        auditor = _review_auditor(config, settings, saver, meter=meter, tools=_tools(settings))
        try:
            status = auditor.start_review(pr, thread)
        finally:
            meter.close()
    _echo_status(thread, status)
    if ledger.exists():
        spent = summarize(read_ledger(ledger), thread)
        typer.echo(f"\nSpent ${spent.cost_usd:.4f} over {spent.calls} calls (ledger: {ledger}).")


@app.command("approve")
def approve_cmd(
    thread: Annotated[str, typer.Argument(help="Thread id printed by `audit review`")],
    all_: Annotated[bool, typer.Option("--all", help="Post every comment")] = False,
    only: Annotated[str | None, typer.Option(help="Post only these, e.g. 1,3")] = None,
    reject: Annotated[bool, typer.Option(help="Post nothing")] = False,
    note: Annotated[str, typer.Option(help="Reviewer's note, posted with the comments")] = "",
) -> None:
    """Show a paused review, or resume it with a decision. Only this command can post."""
    from auditor.graph.approval import Decision

    parts = thread.split(":")
    if len(parts) < 4 or parts[0] != "review":
        raise typer.BadParameter(f"{thread!r} is not a review thread")
    settings = Settings()
    with open_checkpointer(settings.checkpoint_url) as saver:
        auditor = _review_auditor(parts[1], settings, saver, client=_NoModelCalls())
        status = auditor.review_status(thread)
        flags = sum([all_, only is not None, reject])
        if status["status"] == "unfinished" and status["next"] == ["post"]:
            if flags:
                raise typer.BadParameter("this review is already decided; run without flags")
            _echo_status(thread, _posting(thread, lambda: auditor.retry_post(thread)))
            return
        if flags == 0 or status["status"] != "waiting":
            _echo_status(thread, status)
            return
        if sum([all_, only is not None, reject]) > 1:
            raise typer.BadParameter("choose one of --all, --only, --reject")
        count = len(status["draft"]["comments"])
        if reject:
            decision = Decision(action="reject", note=note)
        else:
            try:
                picked = list(range(1, count + 1)) if all_ else [int(x) for x in only.split(",")]
            except ValueError as exc:
                raise typer.BadParameter(f"--only takes comment numbers, got {only!r}") from exc
            if not picked or any(not 1 <= i <= count for i in picked):
                raise typer.BadParameter(f"comment numbers run from 1 to {count}")
            decision = Decision(action="approve", selected=sorted(set(picked)), note=note)
        _echo_status(thread, _posting(thread, lambda: auditor.decide(thread, decision)))


@app.command("fault-test")
def fault_test_cmd(
    config: Annotated[str, typer.Option(help=" | ".join(GRAPH_CONFIGS))] = "planner-parallel-judge",
    trials: Annotated[int, typer.Option(help="Crashes to inject")] = 30,
    seed: Annotated[int, typer.Option(help="Picks cases and crash points")] = 0,
    workers: Annotated[int, typer.Option(help="Trials run at once")] = 4,
    durability: Annotated[
        str, typer.Option(help="sync | async: when LangGraph saves each step")
    ] = "sync",
) -> None:
    """Kill the process at random model calls, resume from checkpoints, compare reports.
    Uses the simulated model (no API calls, no cost)."""
    import tempfile

    from auditor.faults import fault_test, render_fault_report, write_fault_run

    if config not in GRAPH_CONFIGS:
        raise typer.BadParameter(f"--config must be one of {', '.join(GRAPH_CONFIGS)}")
    if durability not in ("sync", "async"):
        raise typer.BadParameter("--durability is sync or async")
    settings = Settings()
    cases = load_cases(settings.benchmark_dir)
    if not cases:
        raise typer.BadParameter("no cases: run `audit build-benchmark` first")
    with tempfile.TemporaryDirectory() as tmp:
        results = fault_test(
            config,
            cases,
            settings.benchmark_dir,
            Path(tmp),
            trials,
            seed=seed,
            workers=workers,
            durability=durability,
        )
    name = new_run_id(f"fault-{config}-{durability}")
    report = render_fault_report(name, config, results, seed, durability)
    raw, md = write_fault_run(name, results, report, settings.runs_dir, settings.reports_dir)
    typer.echo(report)
    typer.echo(f"raw trials: {raw}\nreport: {md}")


if __name__ == "__main__":
    app()
