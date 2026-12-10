"""OpenTelemetry tracing: one trace per eval run (or review), spans down to each model call.

Spans this project opens::

    audit.run              one `audit eval` (run id, config)
      audit.case           one PR (case id, config, resumed)
        audit.call <node>  one model call (model, tokens, cost, error)
          anthropic.messages.create   opened by the Anthropic SDK itself (real client only):
                                      request id, token usage; the API's server-side span
                                      joins here when API tracing is on
        audit.tool <name>  one tool call by a worker (error flag, result size)

``AUDIT_TRACE`` picks the exporter: ``off`` (default), ``console``, or ``otlp``, which sends
to any OTLP/HTTP backend named by the standard ``OTEL_EXPORTER_OTLP_ENDPOINT`` and
``OTEL_EXPORTER_OTLP_HEADERS`` variables: a local Jaeger (``docker compose --profile
tracing up``) or a hosted one such as Langfuse.

Prompts and answers stay out of spans: the SDK's default content mode is ``metadata_only``,
and the PR code in them should not leave the machine just because tracing is on.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from opentelemetry import trace

SERVICE_NAME = "pr-security-auditor"
TRACER = trace.get_tracer("auditor")


@contextmanager
def tracing(mode: str) -> Iterator[None]:
    """Register a tracer provider for the length of a command, and flush it at the end."""
    if mode == "off":
        yield
        return
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import (
        BatchSpanProcessor,
        ConsoleSpanExporter,
        SimpleSpanProcessor,
    )

    provider = TracerProvider(resource=Resource.create({"service.name": SERVICE_NAME}))
    if mode == "console":
        provider.add_span_processor(SimpleSpanProcessor(ConsoleSpanExporter()))
    elif mode == "otlp":
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    else:
        raise ValueError(f"AUDIT_TRACE must be off, console or otlp, not {mode!r}")
    trace.set_tracer_provider(provider)
    try:
        yield
    finally:
        provider.shutdown()  # flushes spans still in the batch queue
