"""Startup declaration publishes OpenRouter before any generation."""

from tollbooth.telemetry import declare_llm_endpoint
from tollbooth.tools.status import build_service_status


def test_declare_llm_endpoint_publishes_openrouter_on_service_status():
    host = declare_llm_endpoint()
    assert host == "openrouter.ai"
    status = build_service_status(
        service="excalibur-mcp",
        slug="excalibur",
        version="0.0.0",
        tollbooth_version="0.147.0",
        vault_ok=True,
        courier_ok=True,
        operator_npub="npub1op",
        process_id=1,
        env={},
    )
    assert "openrouter.ai" in status["telemetry"]["http"]["hosts"]
