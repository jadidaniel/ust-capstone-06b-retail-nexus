"""OpenTelemetry spans (no-op if opentelemetry is not installed). Never put PII in attributes."""
from __future__ import annotations

from contextlib import contextmanager

try:
    from opentelemetry import trace

    _tracer = trace.get_tracer("retail-nexus")
except ImportError:  # pragma: no cover
    _tracer = None


@contextmanager
def span(name: str, **attrs):
    if _tracer is None:
        yield None
        return
    with _tracer.start_as_current_span(name) as s:
        for k, v in attrs.items():
            s.set_attribute(k, v if isinstance(v, (str, int, float, bool)) else str(v))
        yield s
