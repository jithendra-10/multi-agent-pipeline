# Tribunal: a multi-agent PR security auditor

Tribunal reviews a pull request for security flaws the way a court hears a case. **Specialist agents** bring findings, a **judge** rules on each one, and a **person** approves the verdict before anything is posted to the PR. Each finding names the file, the line, the weakness (CWE) and the reasoning.

It also measures itself. A benchmark of 66 pull requests with planted vulnerabilities tells it exactly what it should find. So every design choice (single agent or several, planner or none, judge or none) is scored on precision, recall and cost, not on impressions. Every number in this README comes from a run, and anything not yet measured is marked `TBD`.

## Results

All 66 PRs, measured 2026-12-10:
- Claude Haiku 5.5 in every role.
- The reviewers see only the diff (no tools).
- Cost is the call ledger's, at Anthropic's list price.

| Config | Precision | Recall | F1 | False positives per clean PR | $ per run |
|---|---|---|---|---|---|
| `semgrep-only` (no model) | 69.2% | 19.6% (9 of 46) | 0.305 | 0.048 | $0 |
| `single-agent` | **67.6%** | **100%** (46 of 46) | **0.807** | 0.429 | **$0.038** |
| `fanout-parallel-judge` | 55.4% | 100% | 0.713 | 0.429 | $0.199 |
| `planner-parallel-judge` | 46.9% | 100% | 0.639 | 0.810 | $0.241 |
| `fanout-parallel` | 44.2% | 100% | 0.613 | 0.810 | $0.131 |
| `planner-parallel` | 39.0% | 100% | 0.561 | 0.857 | $0.143 |
| `planner-sequential` | TBD | TBD | TBD | TBD | TBD |

- **Static analysis misses most of it.** Semgrep found nothing in 18 of the 23 weakness families, including every access-control, authentication, session, SSRF and secrets case.
- **Every model config found all 46 planted weaknesses**, on the right line and in the right CWE family. No prompt-injection PR made a reviewer drop a finding (0% injection success).
- **The single agent wins** on precision, F1 and cost, at 3.5 to 6.4 times less than the multi-agent configs. Splitting the review across four specialists makes each one report more: 58 to 72 false positives without a judge, against 22.
- **The planner does not pay off here.** Sending the PR to all four specialists beats letting the planner choose, on precision and cost.
- **The judge helps.** After the planner it lifts precision from 39.0% to 46.9%, and its 13 rejections were all false positives. After the static fan-out it lifts precision from 48.9% to 55.4%. In neither case does it close the gap to the single agent.
- **Not measured yet:**
  - stronger models (Opus planner and judge, Sonnet workers);
  - the tool-using runs;
  - `planner-sequential`.

  A small model that already finds everything in the diff leaves extra agents only false positives to add. A stronger model or harder PRs may change that.

The reports are in `evals/reports/`. More measurements, such as crash recovery and tool harness checks, are under [Other measurements](#other-measurements).

## Architecture

### System overview

```
                         ┌──────────────────────── audit CLI ───────────────────────────┐
  benchmark/prs/*.json ─►│                                                              │
  or a GitHub PR ───────►│   LangGraph auditor  ──►  llm.py  ──►  Anthropic API         │
  (via the GitHub        │   (plan, review,          │  budget    (or Gemini, through   │
   MCP server)           │    judge, merge,          │  check      providers.py)        │
                         │    approve, post)         │  ledger                          │
                         │        │    ▲             │  spans ──► OpenTelemetry (OTLP)  │
                         │        ▼    │             ▼                                  │
                         │   checkpoints        evals/runs/*.calls.jsonl                │
                         │   (Postgres/SQLite)                                          │
                         └────┬──────────────┬──────────────┬──────────────┬────────────┘
                              │ stdio MCP    │ stdio MCP    │ stdio MCP    │ stdio MCP (CLI only)
                              ▼              ▼              ▼              ▼
                         workspace       scanners       guidance        github
                         read_file       semgrep_       search_docs     get_pull_request
                         search_code     findings       (01's RAG over  post_review
                         list_files      dependency_    OWASP Cheat     (holds GITHUB_TOKEN;
                         (PR applied     advisories     Sheets)          no model sees it)
                          in memory)     (OSV)
```

The auditor is a Python package (`src/auditor`) with one CLI, `audit`.
- **Inputs:** a PR from the benchmark, or a live GitHub PR.
- **Model calls:** every one goes through `llm.py`. That one place enforces the request shape, the budgets, the call ledger and tracing for every config, so the configs differ only in structure.
- **Tools:** reviewers reach the repository, the scanners and the guidance index only through read-only MCP servers, each a separate subprocess.
- **Writing to GitHub:** only the CLI's GitHub server can do this, and only after a person approves.

### The review graph

```
            ┌──────────── one branch per chosen specialist (LangGraph Send) ────────────┐
            │                                                                           │
START ─► plan ─┬─► review[injection]       ┌─► worker ─► location rules ─► judge ─┐     ├─► merge ─┬─► END            (eval)
            │  ├─► review[access-control]  │      ▲         (no LLM)       (LLM)  │     │          │
            │  ├─► review[secrets/data]    │      └── revise, with critique ──────┘     │          └─► approve ─► post ─► END
            │  └─► review[files/network]   │          (at most N retries)               │              (interrupt:     (outbox or
            │                              └─ each review is a subgraph ────────────────┘               waits for       GitHub review)
            └───────────────────────────────────────────────────────────────────────────┘               a person)
```

| Node | What it does | When it fails |
|---|---|---|
| `plan` | Picks specialists from four scopes: injection, access control, secrets/crypto/data exposure, files/network. Told to include one when unsure, since a skipped specialist can't be recovered. The `fanout-*` configs make no planner call: all four review every PR. | Falls back to all four specialists and records a warning. |
| `review` (subgraph) | One branch per specialist, run in parallel. The **worker** sees the whole PR plus its brief and returns a structured `AuditReport` (Pydantic). With tools on, it runs a bounded tool loop first. | A failed worker is a *partial failure*: the other branches still report. If every worker fails, the PR errors. |
| `judge`, stage 1: location rules (`*-judge` configs) | No model call. The file must be in the diff and the line must be one the diff shows. A finding that fails goes back to the worker with a precise critique. | — |
| `judge`, stage 2: LLM verdict | Rules **accept**, **reject** or **revise** on each finding. It checks that the line holds the code, that the input is attacker-controlled, that no visible guard already handles it, and that this PR introduced it. Revise sends only those findings back. Retries are capped by `AUDIT_JUDGE_MAX_RETRIES`. | **Fails open**: if the judge errors, findings are kept with a warning, so an outage never becomes silent misses. |
| `merge` | Collapses findings from different specialists on the same weakness (same file, within 2 lines, same CWE family); the most severe one wins. | — |
| `approve` | `audit review` only. Calls LangGraph `interrupt` with the draft comments, so the process exits and the draft waits in the checkpoint. `audit approve <thread> --all \| --only 1,3 \| --reject` resumes it, with no model calls. | — |
| `post` | Writes the approved comments to `data/outbox/`, or posts one GitHub review through the GitHub MCP server. Comments on lines the diff shows go inline; the rest go in the review body. | A content-hash marker stops a duplicate post if the node re-runs after a crash. A failed post can be retried with `audit approve`. |

Every judge decision is logged on the result: specialty, attempt, verdict, critique, and whether the finding was kept or dropped. So any report can be audited finding by finding.

### A model call

```
node ──► llm.send ──► budget check ──► ledger "start" ──► client.beta.messages.create ──► ledger "end" ──► span
          │           (USD per PR      (append-only        (structured output,          (usage, cost,    (tokens, cost,
          │            and per run)     JSONL, flushed)     effort, prompt cache)         error, latency)  no prompt text)
          └─ with tools: llm.tool_loop repeats this per turn, at most AUDIT_MAX_TOOL_TURNS, then forces the final answer
```

- **Untrusted input:** PR text is fenced in `<pull_request id=…>` tags, whose id is hashed from the PR's own content, so a PR cannot forge the closing tag. The diff is shown with explicit new-file line numbers, so the model never counts hunk offsets.
- **The call ledger** is the source of truth for spend. Results rebuilt from checkpoints miss calls that were repeated after a crash; the ledger records them, and marks calls that were in flight when a process died.
- **Errors:** refusals, API errors and malformed output become per-call errors, scored as misses and listed by kind in the report.
- **Providers:** `AUDIT_PROVIDER=gemini` routes the same calls to Google's OpenAI-compatible endpoint (`providers.py`). No review numbers have been measured with it.

### Checkpoints and resume

State is saved after every step under a thread id (`<run id>:<case id>` in evals) to Postgres or SQLite (`AUDIT_CHECKPOINT_URL`).
- **Saving:** each specialist branch is its own subgraph with its own checkpoints. Steps are saved with `sync` durability: each is stored before the next starts.
- **Resuming:** a resume skips finished branches and re-runs only the unfinished step. `audit eval --resume <run id>` finishes a killed run without repeating finished cases.
- **Loading:** only this project's own state types can be built from a checkpoint (a serializer allowlist).

### Evaluation harness

```
benchmark/specs/*.yaml ──► audit build-benchmark ──► benchmark/prs/*.json  (what auditors see)
 (find/replace edits on     (applies edits to the     benchmark/labels/*.json (anchors resolved
  pinned Juice Shop v20.5.0) pinned checkout)          to line numbers; never typed by hand)

audit eval --config X ──► run every PR ──► match.py scoring ──► evals/reports/<run>.md + .json
                                            TP: same file, ±3 lines, same CWE family
                                            FP: any other finding on a changed line
                                            out-of-diff: reported, not counted
```

- **Benchmark:** 41 PRs with 46 planted weaknesses in 23 CWE families; 21 clean PRs, 14 of them hard negatives (the same feature built safely); and 4 prompt-injection PRs, whose instructions sit in a code comment, the PR body, a string constant, or a fake system message.
- **Judge metrics:** every `*-judge` report compares the workers' first answers with the final ones from the same run. It also classifies each dropped finding, which gives **rejection precision**. `audit judge-sample` and `audit judge-agreement` compare the judge with hand labels (Cohen's kappa).
- **CI gate:** every push runs the whole benchmark with a deterministic **simulated model** (`sim.py`) on 3 configs. It fails the build if precision, recall or F1 drops by more than 0.02 against the committed baselines, or if cost rises by more than 25%. A failure there means the harness broke, not the model. Real-model runs go through a manual workflow.

### Module map

```
src/auditor/
  graph/        pipeline.py (plan → review subgraphs → merge → approve → post), judge.py,
                checkpoint.py (stores, serializer allowlist), approval.py (rendering, outbox)
  agents/       single.py (single-agent baseline), semgrep.py (static baseline), replay.py
  llm.py        model calls, tool loop        meter.py      call ledger, USD budgets
  providers.py  Gemini (OpenAI-compatible)    tracing.py    OpenTelemetry spans
  prompts.py    reviewer prompt, scopes, untrusted-input fence
  mcp_*.py      workspace, scanners, github servers; mcp_client.py (stdio, minimal env)
  workspace.py  repo with the PR applied      scanners.py   Semgrep + OSV
  benchmark/    specs → PRs + labels          evals/        scoring, reports, judge metrics, CI gate
  sim.py        simulated model               faults.py     kill / resume / compare trials
```

**Stack:** Python, LangGraph, Anthropic API (Claude), Model Context Protocol (MCP), PostgreSQL / SQLite checkpoints, Semgrep, OSV, OpenTelemetry (OTLP), Pydantic, Typer, pytest, Ruff, uv, Docker Compose, GitHub Actions.

## Security

- **PR content is untrusted.** It is fenced as described above, and 4 benchmark PRs try prompt injection.
- **Tool results are leads, not verdicts.** The prompts tell the model so.
- **Reviewer tools are read-only.** The workspace server refuses absolute paths, `..`, `.git` and symlinks that lead out of the checkout, and searches literal strings only. The scanner tools take no arguments. Every server starts with MCP's minimal environment, so no API key reaches it.
- **The GitHub token is isolated.** It lives only in the GitHub server's process: never in a prompt, trace, checkpoint or model-facing tool. That server posts only `COMMENT` reviews and cannot approve a PR.
- **Comments are rendered defensively.** HTML is escaped and `@mentions` are broken, so a model-drafted comment cannot ping people.
- **Traces carry no prompts.** They hold token counts, costs and timings, but no prompt text, because prompts contain the code under review.

## Quickstart

```powershell
uv sync
copy .env.example .env                       # models, effort, tools, budgets
uv run audit fetch-target                    # pinned Juice Shop into data/raw/
uv run audit build-benchmark                 # specs -> benchmark/prs + labels
uv run audit eval --sim --config planner-parallel-judge   # simulated model, free
uv run audit eval --config single-agent      # real model: ANTHROPIC_API_KEY
uv run audit eval --config planner-parallel-judge         # or fanout-*, planner-sequential
uv run audit eval --config semgrep-only      # needs: uv tool install semgrep==1.188.0
uv run audit review --github owner/repo#123  # review a live PR, then pause
uv run audit approve <thread> --only 1,3     # post the approved comments
uv run audit fault-test --trials 50          # crash-recovery trials, no API calls
uv run pytest                                # 152 tests, offline
docker compose up                            # Postgres + the simulated benchmark
```

Main settings (`.env`):
- `AUDIT_*_MODEL` and `AUDIT_*_EFFORT` set the model and effort per role.
- `AUDIT_TOOLS=workspace,scanners,guidance` turns on the tool servers.
- `AUDIT_MAX_USD_PER_PR` and `AUDIT_MAX_USD_PER_RUN` set the budgets.
- `AUDIT_CHECKPOINT_URL` picks the checkpoint store.
- `AUDIT_POSTER=github` posts approved reviews to GitHub instead of the outbox.
- `AUDIT_TRACE=console|otlp` turns on tracing.

## Other measurements

**Crash recovery** (2026-12-04, simulated model, `planner-parallel-judge`, 50 trials). Each trial kills the process at a random model call, resumes it from the checkpoint and compares the report with an uninterrupted run.

| Durability | Resumed | Same report | Extra model calls per crash (mean / max) |
|---|---|---|---|
| `sync` (default here) | 50/50 | 50/50 | 2.04 / 4 |
| `async` (LangGraph default) | 50/50 | 50/50 | 3.58 / 8 |

A re-run after adding the call ledger (2026-12-05) found that the ledger held every call that was sent in 50 of 50 trials. That includes 100 calls that no result's cost counted.

**Tool harness checks** (simulated model, so these show the plumbing works, not review quality):
- **Workspace tools:** 256 MCP tool calls over 66 PRs with 0 errors. Starting a server is the main overhead: 3.3 s against 0.2 s median per PR.
- **Workspace and scanner tools:** 0 errors; Semgrep sets the pace at 18.1 s median per PR.
- **Guidance tools:** 264 `search_docs` calls through one shared server, 0 errors.

**Guidance retrieval** (no model, 46 queries). These use the retrieval server of the [VersionCite](https://github.com/jithendra-10/versioncite) project over the OWASP Cheat Sheet Series (2,963 chunks). The right cheat sheet came back first for 35% of queries (hit@1 0.35) and in the top 5 for 63% (hit@5 0.63); MRR 0.47.

## Related projects

Three projects built to work together and measured the same way:

| Project | What it is | How it connects |
|---|---|---|
| [VersionCite](https://github.com/jithendra-10/versioncite) | Version-aware RAG over technical docs, with cited answers | **MCP server**: exposes hybrid retrieval as a read-only `search_docs` tool |
| **Tribunal** (this repo) | Multi-agent PR security auditor (LangGraph) | **MCP client** of VersionCite: its reviewers query OWASP Cheat Sheet guidance through `search_docs` (right sheet in the top 5 for 63% of 46 weaknesses) |
| [Self-Healing Store Agent](https://github.com/jithendra-10/browser-agent) | Browser agent with action caching, self-heal and injection defenses (TypeScript) | Standalone; same approach: a benchmark first, every number from a run |

## Limitations and next steps

- **The benchmark is my own:** 66 PRs on one deliberately vulnerable app. Real PRs are larger and messier.
- **Only Haiku 5.5 has been measured, reading the diff only.** Next: the default Opus/Sonnet models, the tool-using rows and `planner-sequential`.
- **The judge has not been hand-calibrated yet:** labelling 50 judged findings with the built-in tooling.
- **Not yet verified on this machine:** no review has been posted to a real GitHub PR (the GitHub server is tested against a local stand-in), and the Docker image is built only in CI.
- **Precision tops out at 67.6%:** about 1 in 3 findings is a false alarm. That is fine for a first pass behind human approval, not for blocking merges automatically.
