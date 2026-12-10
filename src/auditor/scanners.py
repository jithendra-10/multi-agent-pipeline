"""Static scanners over a PR: Semgrep on the files it changed, OSV on the dependencies it changed.

Both look at the repository *with the PR applied* (``workspace.Workspace``), and both report
what is on lines the PR touched apart from what was already there: Juice Shop is vulnerable
on purpose, so a scanner run over a whole file mostly finds old bugs.

- ``run_semgrep`` copies the new version of every changed file into a temporary directory and
  runs ``semgrep scan`` there with metrics off. Registry configs (``p/javascript``) download
  rules from semgrep.dev; no code is uploaded. A local rules file or folder works offline.
- ``dependency_changes`` diffs ``package.json`` before and after; ``osv_lookup`` asks the OSV
  database (api.osv.dev, no key) about each added or changed npm package at the lowest
  version its range allows. Only package names and versions leave the machine.

Served to reviewers by the scanners MCP server (``mcp_scanners.py``), and used directly by
the ``semgrep-only`` baseline (``agents/semgrep.py``).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from auditor.workspace import Workspace

DEFAULT_SEMGREP_CONFIGS = ("p/javascript", "p/typescript", "p/expressjs", "p/secrets")
DEP_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_CWE = re.compile(r"CWE-(\d+)")
_VERSION = re.compile(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?(-[0-9A-Za-z.-]+)?")


class ScannerError(RuntimeError):
    """The scanner could not run; the message says why."""


# -- Semgrep -------------------------------------------------------------------------------


@dataclass
class SemgrepResult:
    path: str
    line: int
    rule: str
    severity: str  # ERROR | WARNING | INFO
    message: str
    cwe: int | None
    in_pr: bool  # on a line the PR added, or next to one it removed


@dataclass
class SemgrepRun:
    configs: list[str]
    files: list[str]
    results: list[SemgrepResult] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def semgrep_binary() -> str | None:
    """The semgrep next to this Python (``uv sync --group scanners``), else one on PATH."""
    name = "semgrep.exe" if os.name == "nt" else "semgrep"
    local = Path(sys.executable).parent / name
    return str(local) if local.exists() else shutil.which("semgrep")


def _config(config: str) -> str:
    """A local rules file or folder as an absolute path (Semgrep runs in a temp directory);
    a registry pack (``p/javascript``) or URL as it is."""
    path = Path(config)
    return str(path.resolve()) if path.exists() else config


def _cwe(metadata: dict) -> int | None:
    raw = metadata.get("cwe")
    for item in raw if isinstance(raw, list) else [raw]:
        match = _CWE.search(str(item or ""))
        if match:
            return int(match.group(1))
    return None


def run_semgrep(ws: Workspace, configs: list[str], timeout: float = 600) -> SemgrepRun:
    binary = semgrep_binary()
    if binary is None:
        raise ScannerError("semgrep is not installed (uv sync --group scanners)")
    files = sorted(p for p in ws.changed if ws.text(p) is not None)
    run = SemgrepRun(configs=list(configs), files=files)
    if not files:
        return run
    with tempfile.TemporaryDirectory(prefix="audit-semgrep-") as tmp:
        for rel in files:
            target = Path(tmp, rel)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(ws.text(rel) or "", encoding="utf-8", newline="\n")
        cmd = [
            binary,
            "scan",
            "--json",
            "--quiet",
            "--metrics=off",
            "--disable-version-check",
            *[f"--config={_config(c)}" for c in configs],
            *files,
        ]
        env = os.environ | {"PYTHONIOENCODING": "utf-8", "SEMGREP_SEND_METRICS": "off"}
        try:
            proc = subprocess.run(
                cmd,
                cwd=tmp,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=timeout,
                env=env,
            )
        except subprocess.TimeoutExpired as exc:
            raise ScannerError(f"semgrep timed out after {timeout:.0f}s") from exc
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        tail = (proc.stderr or proc.stdout).strip()[-300:]
        raise ScannerError(f"semgrep exit {proc.returncode}: {tail}") from exc
    if proc.returncode not in (0, 1):  # 2 and up: fatal, e.g. 7 = a config it cannot use
        said = [str(e.get("message")) for e in data.get("errors", [])]
        said = [m for m in said if m and m != "None"] or ["no message"]
        raise ScannerError(f"semgrep exit {proc.returncode}: {'; '.join(said)[:300]}")
    seen = set()
    for raw in data.get("results", []):
        path = raw["path"].replace("\\", "/")
        line = raw["start"]["line"]
        rule = raw["check_id"].rsplit(".", 1)[-1]
        if (path, line, rule) in seen:  # the same rule in two configs
            continue
        seen.add((path, line, rule))
        changes = ws.changed.get(path)
        extra = raw.get("extra", {})
        run.results.append(
            SemgrepResult(
                path=path,
                line=line,
                rule=rule,
                severity=extra.get("severity", "INFO"),
                message=" ".join(str(extra.get("message", "")).split())[:300],
                cwe=_cwe(extra.get("metadata", {})),
                in_pr=bool(changes and line in changes.scope()),
            )
        )
    run.results.sort(key=lambda r: (not r.in_pr, r.path, r.line))
    run.errors = [str(e.get("message", e))[:200] for e in data.get("errors", [])]
    return run


def render_semgrep(run: SemgrepRun, elsewhere_limit: int = 10) -> str:
    def row(r: SemgrepResult) -> str:
        cwe = f" CWE-{r.cwe}" if r.cwe else ""
        return f"  {r.path}:{r.line} [{r.severity}] {r.rule}{cwe}: {r.message}"

    if not run.files:
        return "This PR changes no file Semgrep can read."
    mine = [r for r in run.results if r.in_pr]
    other = [r for r in run.results if not r.in_pr]
    lines = [
        f"Semgrep ({', '.join(run.configs)}) on the {len(run.files)} files this PR changes. "
        "A rule match is a lead to check, not a verdict.",
        f"On lines this PR changed: {len(mine) or 'none'}",
        *[row(r) for r in mine],
        f"Elsewhere in those files (code the PR did not change): {len(other) or 'none'}",
        *[row(r) for r in other[:elsewhere_limit]],
    ]
    if len(other) > elsewhere_limit:
        lines.append(f"  ... {len(other) - elsewhere_limit} more")
    if run.errors:
        lines.append(f"Semgrep reported {len(run.errors)} errors, e.g.: {run.errors[0]}")
    return "\n".join(lines)


# -- dependencies (OSV) ----------------------------------------------------------------------


@dataclass
class DepChange:
    manifest: str
    name: str
    old: str | None  # version range before the PR; None = newly added
    new: str


def dependency_changes(ws: Workspace) -> list[DepChange]:
    changes = []
    for path in sorted(ws.changed):
        if path.rsplit("/", 1)[-1] != "package.json":
            continue
        new_text = ws.text(path)
        if new_text is None:
            continue
        try:
            before = json.loads(ws.base_text(path) or "{}")
            after = json.loads(new_text)
        except json.JSONDecodeError as exc:
            raise ScannerError(f"{path} is not valid JSON: {exc}") from exc
        for section in DEP_SECTIONS:
            old_deps = before.get(section) or {}
            for name, spec in sorted((after.get(section) or {}).items()):
                if old_deps.get(name) != spec:
                    changes.append(DepChange(path, name, old_deps.get(name), str(spec)))
    return changes


def lowest_version(spec: str) -> str | None:
    """The lowest version a range allows (``^4.17.4`` -> ``4.17.4``); None for git, file
    and URL specs, which name no registry version."""
    if re.match(r"^\s*(file:|git|github:|https?:|link:|workspace:|npm:)", spec):
        return None
    match = _VERSION.search(spec)
    if not match:
        return None
    major, minor, patch, pre = match.groups()
    return f"{major}.{minor or 0}.{patch or 0}{pre or ''}"


@dataclass
class Advisory:
    id: str
    aliases: list[str]
    summary: str
    severity: str


def osv_lookup(client: httpx.Client, name: str, version: str) -> list[Advisory]:
    response = client.post(
        "/v1/query", json={"package": {"name": name, "ecosystem": "npm"}, "version": version}
    )
    response.raise_for_status()
    out = []
    for vuln in response.json().get("vulns", []):
        out.append(
            Advisory(
                id=vuln["id"],
                aliases=[a for a in vuln.get("aliases", []) if a.startswith("CVE-")],
                summary=" ".join(str(vuln.get("summary") or vuln.get("details", ""))[:200].split()),
                severity=str((vuln.get("database_specific") or {}).get("severity", "")),
            )
        )
    return out


def check_dependencies(ws: Workspace, osv_url: str, timeout: float = 20) -> str:
    changes = dependency_changes(ws)
    if not changes:
        return "This PR adds or changes no npm dependency (package.json)."
    lines = [
        f"OSV advisories for the {len(changes)} npm dependencies this PR adds or changes, "
        "checked at the lowest version each range allows:"
    ]
    with httpx.Client(base_url=osv_url, timeout=timeout) as client:
        for change in changes:
            was = f"was {change.old}" if change.old else "new"
            version = lowest_version(change.new)
            head = f"  {change.name} {change.new} ({was}; {change.manifest})"
            if version is None:
                lines.append(f"{head}: not a registry version, not checked")
                continue
            try:
                found = osv_lookup(client, change.name, version)
            except httpx.HTTPError as exc:
                raise ScannerError(f"OSV lookup failed: {type(exc).__name__}") from exc
            if not found:
                lines.append(f"{head}: no known advisories for {version}")
            for adv in found:
                cves = f" ({', '.join(adv.aliases)})" if adv.aliases else ""
                sev = f" [{adv.severity}]" if adv.severity else ""
                lines.append(f"{head}: {adv.id}{cves}{sev} {adv.summary}")
    return "\n".join(lines)
