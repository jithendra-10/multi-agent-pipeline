from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

Effort = Literal["low", "medium", "high", "xhigh", "max"]

# The benchmark target: OWASP Juice Shop (MIT), pinned so planted diffs always apply.
TARGET_REPO = "https://github.com/juice-shop/juice-shop.git"
TARGET_TAG = "v20.5.0"
TARGET_COMMIT = "ab1f9935be5aaaaab0e9f9cfe5daf6f237764f23"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AUDIT_", env_file=".env", extra="ignore")

    # Single agent (and, later, the judge): the strong model.
    model: str = "claude-opus-5-5"
    effort: Effort = "high"
    # Multi-agent: a strong planner, cheaper specialist workers (README: Stack).
    planner_model: str = "claude-opus-5-5"
    planner_effort: Effort = "medium"
    worker_model: str = "claude-sonnet-5-5"
    worker_effort: Effort = "high"
    # Judge: verifies each worker's findings; "revise" sends them back, at most this often.
    judge_model: str = "claude-opus-5-5"
    judge_effort: Effort = "high"
    judge_max_retries: int = 1
    max_tokens: int = 16000
    fallbacks: Literal["default", "off"] = "default"
    concurrency: int = 4
    target_dir: Path = Path(f"data/raw/juice-shop-{TARGET_TAG}")
    benchmark_dir: Path = Path("benchmark")
    runs_dir: Path = Path("evals/runs")
    reports_dir: Path = Path("evals/reports")
    # Graph state saved after every step (graph/checkpoint.py): postgresql://..., sqlite:///...,
    # "memory", or empty for none. Needed for `eval --resume` and for `review` / `approve`.
    checkpoint_url: str = "sqlite:///data/checkpoints.sqlite"
    # "sync": each step is saved before the next starts, so a killed process loses at most the
    # calls in flight. "async" (LangGraph's default) saves while the next step runs.
    checkpoint_durability: Literal["sync", "async"] = "sync"
    # Where approved reviews go: "outbox" writes them to outbox_dir; "github" also posts them
    # to the PR as one review (event COMMENT) through the GitHub MCP server (mcp_github.py),
    # which alone gets GITHUB_TOKEN from the environment.
    poster: Literal["outbox", "github"] = "outbox"
    outbox_dir: Path = Path("data/outbox")
    github_api_url: str = "https://api.github.com"
    # Budgets (meter.py), in USD; 0 turns one off. No call starts once a PR or a run has spent
    # its budget. These are guards against runaway spend, not cost estimates.
    max_usd_per_pr: float = 3.0
    max_usd_per_run: float = 60.0
    # Call ledger of `audit review` (eval runs keep theirs next to the run file).
    ledger_dir: Path = Path("data/ledger")
    # MCP tool servers the workers (and the single-agent baseline, for a fair comparison) get,
    # as a comma list: "off", "workspace" (read the repository at the PR's head,
    # mcp_workspace.py), "scanners" (Semgrep and OSV over the PR, mcp_scanners.py),
    # "guidance" (search the OWASP cheat sheets through 01-production-rag's MCP server).
    tools: str = "off"
    max_tool_turns: int = 6
    # "guidance": secure-coding guidance (the OWASP cheat sheets) from the retrieval MCP server
    # of 01-production-rag, started once per run from this command line, in guidance_cwd.
    guidance_command: str = ""
    guidance_cwd: str = ""
    # Scanners: Semgrep configs (registry packs or local rule files) and the OSV API.
    semgrep_config: str = "p/javascript,p/typescript,p/expressjs,p/secrets"
    osv_url: str = "https://api.osv.dev"
    # Prompt caching inside tool loops, where each turn repeats the previous ones.
    prompt_cache: bool = True
    # OpenTelemetry exporter (tracing.py): off | console | otlp (OTEL_EXPORTER_OTLP_* vars).
    trace: Literal["off", "console", "otlp"] = "off"
