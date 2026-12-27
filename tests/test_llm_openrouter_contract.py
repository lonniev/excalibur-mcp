"""Pin the OpenRouter call contract before moving it onto ``llm_call.ask``.

These assertions are the live behavior of resolve, refine, and the funding
preflight: prompt shape, writer vs reader model, vaulted key on the header,
timeouts, and HTTP errors that still carry a status for refund classification.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from tollbooth.llm_route import TIER_READER, TIER_WRITER, model_for

from excalibur_mcp import refine, resolve
from excalibur_mcp.resolve import preflight_llm, resolve_block


class _Resp:
    def __init__(self, status: int, body: Any):
        self.status_code = status
        self._body = body
        self.request = httpx.Request("POST", "https://openrouter.ai/api/v1/messages")
        self.response = self

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise httpx.HTTPStatusError(
                str(self.status_code), request=self.request, response=self,  # type: ignore[arg-type]
            )

    def json(self) -> Any:
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


def _capture(module: Any, status: int, body: Any, seen: list[dict[str, Any]]):
    async def fake_post(self: Any, url: str, **kwargs: Any) -> _Resp:
        seen.append({
            "url": url,
            "headers": kwargs.get("headers") or {},
            "json": kwargs.get("json") or {},
            "timeout": getattr(self, "timeout", None),
        })
        return _Resp(status, body)

    return patch.object(module.httpx.AsyncClient, "post", fake_post)


@pytest.mark.asyncio
async def test_resolve_posts_writer_model_web_tools_and_vault_key():
    seen: list[dict[str, Any]] = []
    body = {"content": [{"type": "text", "text": "<post>ok</post>"}]}
    with _capture(resolve, 200, body, seen):
        await resolve_block(
            api_key="vault-key",
            prompt="weather now",
            allowed_domains=["a.com"],
            max_fetches=3,
            timeout_seconds=420,
        )
    req = seen[0]
    assert req["url"].startswith("https://openrouter.ai/")
    assert req["headers"]["x-api-key"] == "vault-key"
    assert req["json"]["model"] == model_for(TIER_WRITER)
    assert req["json"]["max_tokens"] == 4000
    names = {tool["name"] for tool in req["json"]["tools"]}
    assert names == {"web_search", "web_fetch"}
    fetch = next(tool for tool in req["json"]["tools"] if tool["name"] == "web_fetch")
    assert fetch["allowed_domains"] == ["a.com"]
    assert fetch["max_uses"] == 3
    assert "AUTHOR'S INSTRUCTION" in req["json"]["messages"][0]["content"]
    assert "<post>" in req["json"]["system"]


@pytest.mark.asyncio
async def test_resolve_http_error_raises_status_error_for_refund_classification():
    seen: list[dict[str, Any]] = []
    body = {"error": {"message": "Insufficient credits"}}
    with _capture(resolve, 402, body, seen):
        with pytest.raises(httpx.HTTPStatusError) as ei:
            await resolve_block(api_key="k", prompt="weather now")
    assert ei.value.response.status_code == 402


@pytest.mark.asyncio
async def test_refine_posts_reader_model_without_web_tools():
    seen: list[dict[str, Any]] = []
    body = {"content": [{"type": "text", "text": '["one", "two", "three"]'}]}
    with _capture(refine, 200, body, seen):
        out = await refine.refine_region(
            api_key="vault-key", region="r", full_text="full tweet",
        )
    assert out == ["one", "two", "three"]
    req = seen[0]
    assert req["headers"]["x-api-key"] == "vault-key"
    assert req["json"]["model"] == model_for(TIER_READER)
    assert req["json"]["max_tokens"] == 1000
    assert "tools" not in req["json"]
    assert req["json"]["system"].startswith("You are an editorial copy assistant")


@pytest.mark.asyncio
async def test_refine_http_error_raises_status_error():
    seen: list[dict[str, Any]] = []
    with _capture(refine, 402, {"error": {"message": "Insufficient credits"}}, seen):
        with pytest.raises(httpx.HTTPStatusError) as ei:
            await refine.refine_region(api_key="k", region="r", full_text="t")
    assert ei.value.response.status_code == 402


@pytest.mark.asyncio
async def test_preflight_posts_one_token_ping_without_a_system_prompt():
    seen: list[dict[str, Any]] = []
    with _capture(resolve, 200, {"content": []}, seen):
        assert await preflight_llm("vault-key", timeout_seconds=12.0) is None
    req = seen[0]
    assert req["headers"]["x-api-key"] == "vault-key"
    assert req["json"]["model"] == model_for(TIER_WRITER)
    assert req["json"]["max_tokens"] == 1
    assert req["json"]["messages"] == [{"role": "user", "content": "ping"}]
    # Quirk kept: the probe is a bare user ping, not a system+user envelope.
    assert "system" not in req["json"]
    assert "tools" not in req["json"]


@pytest.mark.asyncio
async def test_modal_runner_loads_vault_key_and_calls_resolve_block():
    from excalibur_mcp import server

    with patch.object(server.runtime, "_load_vault_creds",
                      AsyncMock(return_value=({"llm_api_key": "modal-key"}, ""))), \
         patch("excalibur_mcp.resolve.resolve_block", AsyncMock(return_value="copy")) as rb:
        out = await server._resolve_dynamic_runner(
            npub="np", prompt="p", runtime_limit_seconds=180,
        )
    assert out == {"text": "copy"}
    assert rb.await_args.kwargs["api_key"] == "modal-key"
    assert rb.await_args.kwargs["timeout_seconds"] == 180
