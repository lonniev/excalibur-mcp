"""Declare the model-router host this operator uses for dynamic posts.

Pricing Studio draws Layer 1 vendor edges from ``service_status`` telemetry
``http.hosts``. Those hosts are process-lifetime observations, so a recycle
hides OpenRouter until the next resolve. Declaring the configured
``llm_route`` endpoint publishes the uses edge immediately.

``declare_llm_endpoint`` landed after the wheel this service currently pins.
On that older wheel the same host is folded into the snapshot Pricing Studio
already reads.
"""

from __future__ import annotations

import os
from typing import Any
from urllib.parse import urlparse

_wrapped_snapshot = False


def llm_upstream_host() -> str:
    """Host of the model-router URL ``llm_route`` would call."""
    from tollbooth.llm_route import DEFAULT_ENDPOINT, ENV_ENDPOINT

    url = os.environ.get(ENV_ENDPOINT) or DEFAULT_ENDPOINT
    return (urlparse(url).hostname or "").lower()


def declare_llm_upstream() -> str:
    """Publish the LLM upstream host on the next telemetry snapshot."""
    host = llm_upstream_host()
    if not host:
        return ""
    from tollbooth import telemetry

    declare = getattr(telemetry, "declare_llm_endpoint", None)
    if callable(declare):
        declare()
        return host
    _wrap_snapshot_with_host(telemetry, host)
    return host


def record_llm_response(
    *,
    endpoint: str,
    duration_s: float,
    data: dict[str, Any] | None = None,
    model: str = "",
) -> None:
    """Record one generation on the shared telemetry snapshot."""
    from tollbooth.llm_call import usage_of
    from tollbooth.telemetry import llm_system_for_endpoint, record_llm

    usage = usage_of(data or {})
    record_llm(
        system=llm_system_for_endpoint(endpoint),
        duration_s=duration_s,
        input_tokens=int(usage.get("input_tokens") or 0),
        output_tokens=int(usage.get("output_tokens") or 0),
        model=str(usage.get("model") or model),
    )


def _wrap_snapshot_with_host(telemetry: Any, host: str) -> None:
    """0.146 fallback: add the declared host to ``snapshot()`` output."""
    global _wrapped_snapshot
    if _wrapped_snapshot:
        return
    original = telemetry.snapshot

    def snapshot_with_declared_llm_host() -> dict[str, Any]:
        snap = original()
        if not isinstance(snap, dict):
            snap = {}
        http = snap.setdefault("http", {})
        if not isinstance(http, dict):
            http = {}
            snap["http"] = http
        hosts = http.setdefault("hosts", {})
        if not isinstance(hosts, dict):
            hosts = {}
            http["hosts"] = hosts
        hosts.setdefault(host, {"count": 0, "sum": 0.0})
        return snap

    telemetry.snapshot = snapshot_with_declared_llm_host
    _wrapped_snapshot = True
