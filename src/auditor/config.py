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
