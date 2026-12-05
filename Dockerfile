# The auditor in a container: `docker compose up` runs the simulated benchmark against the
# Postgres checkpointer; `docker compose run --rm auditor <command>` runs anything else.
FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.11.3 /uv /uvx /bin/
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_TOOL_DIR=/opt/uv-tools \
    UV_TOOL_BIN_DIR=/usr/local/bin \
    PYTHONUNBUFFERED=1

# Semgrep pins mcp 1.x and an old OpenTelemetry, so it gets its own environment.
RUN uv tool install semgrep==1.188.0

WORKDIR /app
# Dependencies first: this layer is rebuilt only when the lock file changes.
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --no-install-project

COPY src ./src
COPY benchmark ./benchmark
COPY evals/baselines ./evals/baselines
RUN uv sync --locked --no-dev

# Not root: the auditor reads untrusted pull requests.
RUN useradd --uid 1000 --create-home auditor \
    && mkdir -p data evals/runs evals/reports \
    && chown -R auditor data evals/runs evals/reports
USER auditor
ENV PATH="/app/.venv/bin:$PATH"

ENTRYPOINT ["audit"]
CMD ["eval", "--sim", "--config", "planner-parallel-judge"]
