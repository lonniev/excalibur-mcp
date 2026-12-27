"""The Nostr tools are registered, priced, and documented as an X-free surface."""

from __future__ import annotations

from tollbooth.tool_identity import CREATES_REMOTE, READS, REPLACES_REMOTE, capability_uuid

from excalibur_mcp import server


def _identity(capability: str):
    return server.TOOL_REGISTRY[capability_uuid(capability)]


def test_the_nostr_tools_have_identities():
    assert _identity("provision_nostr_agent").category == "write"
    assert _identity("provision_nostr_agent").behavior == REPLACES_REMOTE
    assert _identity("get_nostr_agent").category == "free"
    assert _identity("get_nostr_agent").behavior == READS
    assert _identity("publish_nostr_post").category == "write"
    assert _identity("publish_nostr_post").behavior == CREATES_REMOTE
    assert _identity("upload_media").category == "write"
    assert _identity("upload_media").pricing_hint_value == 5


async def test_the_nostr_tools_are_served():
    names = {tool.name for tool in await server.mcp.list_tools()}
    assert {"excalibur_provision_nostr_agent", "excalibur_get_nostr_agent",
            "excalibur_publish_nostr_post"} <= names


async def test_publish_nostr_post_needs_no_x():
    tool = next(t for t in await server.mcp.list_tools() if t.name == "excalibur_publish_nostr_post")
    params = set(tool.parameters["properties"])
    assert "tweet_url" not in params
    assert {"content", "kind", "title", "summary", "teaser", "hashtags",
            "canonical_url", "identifier", "reply_to"} <= params


async def test_provision_nostr_agent_nip05_distinguishes_omitted_from_empty(monkeypatch):
    """Omitting nip05 keeps the stored value; an explicit "" reaches provision() and clears it."""
    from excalibur_mcp import nostr_agent

    seen: list[object] = []

    async def _provision(runtime, npub, **kw):
        seen.append(kw["nip05"])
        return {"profile": {"accepted": 1}, "relay_list": {"accepted": 1}}

    monkeypatch.setattr(nostr_agent, "provision", _provision)
    fn = getattr(server.provision_nostr_agent, "__wrapped__", None)
    tool = next(t for t in await server.mcp.list_tools() if t.name == "excalibur_provision_nostr_agent")
    assert tool.parameters["properties"]["nip05"].get("default") is None
    if fn is not None:
        while hasattr(fn, "__wrapped__"):
            fn = fn.__wrapped__
        await fn(nip05="", npub="npub1x")
        await fn(npub="npub1x")
        assert seen == ["", None]
