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


async def test_the_nostr_tools_are_served():
    names = {tool.name for tool in await server.mcp.list_tools()}
    assert {"excalibur_provision_nostr_agent", "excalibur_get_nostr_agent",
            "excalibur_publish_nostr_post"} <= names


async def test_publish_nostr_post_needs_no_x():
    tool = next(t for t in await server.mcp.list_tools() if t.name == "excalibur_publish_nostr_post")
    params = set(tool.parameters["properties"])
    assert "tweet_url" not in params
    assert {"content", "kind", "title", "summary", "teaser", "hashtags",
            "canonical_url", "identifier"} <= params
