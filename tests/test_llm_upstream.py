"""OpenRouter is declared as an upstream host Pricing Studio can draw."""

from __future__ import annotations

from tollbooth.tools.status import build_service_status

from excalibur_mcp.llm_upstream import declare_llm_upstream, llm_upstream_host


def test_llm_upstream_host_is_openrouter_by_default(monkeypatch):
    monkeypatch.delenv("TOLLBOOTH_LLM_ENDPOINT", raising=False)
    assert llm_upstream_host() == "openrouter.ai"


def test_declare_llm_upstream_publishes_openrouter_on_service_status():
    host = declare_llm_upstream()
    assert host == "openrouter.ai"
    status = build_service_status(
        service="excalibur-mcp",
        slug="excalibur",
        version="0.0.0",
        tollbooth_version="0.146.0",
        vault_ok=True,
        courier_ok=True,
        operator_npub="npub1op",
        process_id=1,
        env={},
    )
    hosts = status["telemetry"]["http"]["hosts"]
    assert "openrouter.ai" in hosts


def test_declare_falls_back_to_wrapping_snapshot_on_older_wheels(monkeypatch):
    from tollbooth import telemetry

    monkeypatch.delattr(telemetry, "declare_llm_endpoint", raising=False)
    monkeypatch.delattr(telemetry, "declare_http_host", raising=False)
    import excalibur_mcp.llm_upstream as upstream

    monkeypatch.setattr(upstream, "_wrapped_snapshot", False)
    original = telemetry.snapshot
    try:
        host = upstream.declare_llm_upstream()
        assert host == "openrouter.ai"
        assert "openrouter.ai" in telemetry.snapshot()["http"]["hosts"]
    finally:
        telemetry.snapshot = original
        upstream._wrapped_snapshot = False


def test_declare_llm_upstream_returns_empty_when_endpoint_has_no_host(monkeypatch):
    monkeypatch.setenv("TOLLBOOTH_LLM_ENDPOINT", "not-a-url")
    assert llm_upstream_host() == ""
    assert declare_llm_upstream() == ""


def test_wrap_snapshot_is_idempotent(monkeypatch):
    from tollbooth import telemetry

    import excalibur_mcp.llm_upstream as upstream

    monkeypatch.setattr(upstream, "_wrapped_snapshot", False)
    original = telemetry.snapshot
    try:
        upstream._wrap_snapshot_with_host(telemetry, "openrouter.ai")
        wrapped = telemetry.snapshot
        upstream._wrap_snapshot_with_host(telemetry, "openrouter.ai")
        assert telemetry.snapshot is wrapped
    finally:
        telemetry.snapshot = original
        upstream._wrapped_snapshot = False
