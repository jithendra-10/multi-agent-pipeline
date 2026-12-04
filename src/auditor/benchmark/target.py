"""Fetch the pinned benchmark target (OWASP Juice Shop) that the specs are written against."""

from __future__ import annotations

import subprocess
from pathlib import Path

from auditor.config import TARGET_COMMIT, TARGET_REPO, TARGET_TAG


def fetch_target(dest: Path) -> str:
    """Shallow-clone the pinned tag into ``dest`` and check it is the expected commit."""
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["git", "clone", "--quiet", "--depth", "1", "--branch", TARGET_TAG, TARGET_REPO, dest],
            check=True,
        )
    head = subprocess.run(
        ["git", "-C", str(dest), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    if head != TARGET_COMMIT:
        raise RuntimeError(
            f"{dest} is at {head}, expected {TARGET_COMMIT} ({TARGET_TAG}). "
            "Delete it and fetch again."
        )
    return head
