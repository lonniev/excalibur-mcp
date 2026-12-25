"""Nostr lead discovery, scoring, self-exclusion, NIP-10 replies, pricing split."""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from pynostr.key import PrivateKey

from excalibur_mcp import conversation_scoring as scoring
from excalibur_mcp.lead_providers import (
    NostrLeadProvider,
    exclude_pubkeys,
    parse_profile,
)
from excalibur_mcp.tools import conversations as tools

NPUB = "npub1l94pd4qu4eszrl6ek032ftcnsu3tt9a7xvq2zp7eaxeklp6mrpzssmq8pf"
RID = "22222222-2222-2222-2222-222222222222"
TOOL = "tool-uuid"
NOW = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)


def _note(*, eid: str, pubkey: str, content: str, created: int | None = None, tags=None):
    return {
        "id": eid,
        "pubkey": pubkey,
        "kind": 1,
        "content": content,
        "created_at": created if created is not None else int(NOW.timestamp()),
        "tags": tags or [],
        "sig": "00" * 64,
    }


def test_nostr_need_and_topic_score():
    ev = _note(eid="a" * 64, pubkey="b" * 64, content="how do I run an MCP server?")
    score, why = scoring.score_nostr_note(ev, {}, query="MCP server", now=NOW)
    assert "need" in why and "topic" in why
    assert score >= 35


def test_nostr_bot_and_reply_penalties():
    root = "c" * 64
    ev = _note(
        eid="d" * 64, pubkey="e" * 64, content="following up",
        tags=[["e", root, "", "root"], ["e", root, "", "reply"]],
    )
    score, why = scoring.score_nostr_note(ev, {"bot": True}, query="following", now=NOW)
    assert "reply" in why and "bot" in why
    assert score < 50


def test_nostr_trust_from_nip05_and_lud16():
    ev = _note(eid="a" * 64, pubkey="b" * 64, content="plain note about lightning")
    score, why = scoring.score_nostr_note(
        ev, {"nip05": "ann@example.com", "lud16": "ann@getalby.com", "name": "Ann"},
        query="lightning", now=NOW,
    )
    assert "trust" in why
    assert score > 0


def test_x_scoring_untouched_by_nostr_weights():
    tweet = {
        "id": "10", "conversation_id": "10", "text": "anyone know how this works",
        "created_at": NOW.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "public_metrics": {"reply_count": 0, "like_count": 0},
    }
    author = {"public_metrics": {"followers_count": 0}}
    assert scoring.score_tweet(tweet, author, now=NOW) == (40, ["need"])
    with pytest.raises(ValueError, match="unknown weight"):
        scoring.validate_weights({"topic": 1})
    with pytest.raises(ValueError, match="unknown weight"):
        scoring.validate_nostr_weights({"band": 1})


def test_exclude_pubkeys_covers_patron_and_agent():
    agent = "ab" * 32
    keys = exclude_pubkeys(patron_npub=NPUB, agent_pubkey_hex=agent)
    assert agent in keys
    assert len(keys) >= 1


def test_parse_profile_reads_nip05_lud16_bot():
    meta = {"content": '{"name":"Ann","nip05":"ann@ex.com","lud16":"ann@getalby.com","bot":true}'}
    p = parse_profile(meta)
    assert p["nip05"] == "ann@ex.com" and p["lud16"] == "ann@getalby.com" and p["bot"] is True


@pytest.mark.asyncio
async def test_nostr_provider_dedupes_and_excludes_self():
    patron = PrivateKey()
    stranger = PrivateKey()
    patron_hex = patron.public_key.hex()
    stranger_hex = stranger.public_key.hex()
    own = _note(eid="1" * 64, pubkey=patron_hex, content="how do I use MCP?")
    hit = _note(eid="2" * 64, pubkey=stranger_hex, content="how do I use MCP?")
    dup = dict(hit)
    other = _note(eid="3" * 64, pubkey=stranger_hex, content="unrelated weather report")

    async def fake_query(filters, relays):
        kinds = (filters[0] or {}).get("kinds") if filters else None
        if kinds == [0]:
            return []
        if filters and filters[0].get("#e"):
            return []
        return [own, hit, dup, other]

    with patch("excalibur_mcp.lead_providers.query_events", new=fake_query):
        out = await NostrLeadProvider().search(
            query_text="MCP", max_posts=50, since_ts=None, weights={},
            exclude_pubkeys={patron_hex}, relays=["wss://relay.example"],
            now=NOW,
        )
    ids = {r["native_id"] for r in out["rows"]}
    assert "2" * 64 in ids
    assert "1" * 64 not in ids
    assert out["skipped_own"] == 1
    assert all(r["channel"] == "nostr" for r in out["rows"])


@pytest.mark.asyncio
async def test_nostr_provider_honours_boolean_or_and_nested_groups():
    stranger = PrivateKey()
    stranger_hex = stranger.public_key.hex()
    frost = _note(eid="a" * 64, pubkey=stranger_hex, content="when is the last frost here?")
    gdd = _note(eid="b" * 64, pubkey=stranger_hex, content="growing degree days for peas?")
    mcp = _note(eid="c" * 64, pubkey=stranger_hex, content="how do I monetize an MCP server?")
    miss = _note(eid="d" * 64, pubkey=stranger_hex, content="MCP server documentation only")

    async def fake_query(filters, relays):
        kinds = (filters[0] or {}).get("kinds") if filters else None
        if kinds == [0]:
            return []
        if filters and filters[0].get("#e"):
            return []
        return [frost, gdd, mcp, miss]

    grower = '("growing degree days" OR "frost date" OR "last frost")'
    with patch("excalibur_mcp.lead_providers.query_events", new=fake_query):
        out = await NostrLeadProvider().search(
            query_text=grower, max_posts=50, since_ts=None, weights={},
            exclude_pubkeys=set(), relays=["wss://relay.example"],
            now=NOW,
        )
    ids = {r["native_id"] for r in out["rows"]}
    assert "a" * 64 in ids
    assert "b" * 64 in ids
    assert "c" * 64 not in ids

    nested = '("MCP server" OR "MCP tool") (monetize OR monetization)'
    with patch("excalibur_mcp.lead_providers.query_events", new=fake_query):
        out = await NostrLeadProvider().search(
            query_text=nested, max_posts=50, since_ts=None, weights={},
            exclude_pubkeys=set(), relays=["wss://relay.example"],
            now=NOW,
        )
    ids = {r["native_id"] for r in out["rows"]}
    assert "c" * 64 in ids
    assert "d" * 64 not in ids


@pytest.mark.asyncio
async def test_nostr_nip50_search_uses_positive_leaves():
    seen_search: list[str] = []

    async def fake_query(filters, relays):
        if filters and filters[0].get("search"):
            seen_search.append(str(filters[0]["search"]))
            return []
        if filters and (filters[0] or {}).get("kinds") == [0]:
            return []
        if filters and (filters[0] or {}).get("#e"):
            return []
        return []

    q = '("MCP server" OR "MCP tool") (monetize OR monetization) lang:en -is:retweet'
    with patch("excalibur_mcp.lead_providers.query_events", new=fake_query):
        await NostrLeadProvider().search(
            query_text=q, max_posts=50, since_ts=None, weights={},
            exclude_pubkeys=set(), relays=["wss://relay.example"],
            now=NOW,
        )
    assert seen_search
    assert '"MCP server"' in seen_search[0]
    assert "lang:en" not in seen_search[0]
    assert "-is:retweet" not in seen_search[0]


@pytest.mark.asyncio
async def test_find_nostr_stores_channel_and_excludes_agent():
    runtime = SimpleNamespace(rollback_debit=AsyncMock())
    agent_hex = "11" * 32
    stranger = "22" * 32
    events = [
        _note(eid="a" * 64, pubkey=agent_hex, content="how do I bill MCP?"),
        _note(eid="b" * 64, pubkey=stranger, content="how do I bill MCP?"),
    ]

    async def fake_query(filters, relays):
        if filters and (filters[0] or {}).get("kinds") == [0]:
            return []
        if filters and (filters[0] or {}).get("#e"):
            return []
        return events

    dbm = SimpleNamespace(
        get_query=AsyncMock(return_value=None),
        purge_stale=AsyncMock(return_value=0),
        upsert_conversations=AsyncMock(return_value=([RID], 1, 0)),
        record_run=AsyncMock(return_value="run"),
        mark_query_run=AsyncMock(),
        STATUSES=tools.db.STATUSES,
    )
    agents = SimpleNamespace(get_agent=AsyncMock(return_value={"pubkey_hex": agent_hex, "relays": []}))

    async def prepare(tool_id, npub):
        raise AssertionError("Nostr find must not prepare an X client")

    with patch.object(tools, "db", dbm), \
         patch("excalibur_mcp.db.nostr_agents.get_agent", agents.get_agent), \
         patch("excalibur_mcp.lead_providers.query_events", new=fake_query), \
         patch("excalibur_mcp.lead_providers.lead_relays", new=AsyncMock(return_value=["wss://relay.example"])):
        out = await tools.find(
            NPUB, runtime=runtime, tool_id=TOOL, prepare_client=prepare,
            x_error_to_response=AsyncMock(), query="MCP", channel="nostr",
        )
    assert out["success"] and out["channel"] == "nostr"
    rows = dbm.upsert_conversations.await_args.args[1]
    assert len(rows) == 1 and rows[0]["native_id"] == "b" * 64
    top = out["top"][0]
    assert top["url"].startswith("https://njump.me/nevent1")
    assert "x.com" not in top["url"]
    assert str(top.get("nevent") or "").startswith("nevent1")
    runtime.rollback_debit.assert_not_awaited()


def test_nostr_lead_urls_use_njump_nevent_and_author_npub():
    event_id = "ab" * 32
    author = "cd" * 32
    row = {
        "channel": "nostr",
        "native_id": event_id,
        "conversation_id": event_id,
        "author_id": author,
        "author_username": "ann",
        "tweet_id": None,
        "reply_native_id": "ef" * 32,
        "reply_url": "https://x.com/i/status/should-not-leak",
    }
    out = tools._with_url(row)
    assert out["channel"] == "nostr"
    assert out["url"].startswith("https://njump.me/nevent1")
    assert "x.com" not in out["url"]
    assert out["nevent"].startswith("nevent1")
    assert out["author_url"].startswith("https://njump.me/npub1")
    assert out["reply_url"].startswith("https://njump.me/nevent1")
    assert "x.com" not in (out["reply_url"] or "")


def test_nostr_lead_url_falls_back_to_hex_when_nevent_cannot_encode():
    row = {
        "channel": "nostr",
        "native_id": "not-a-hex-event",
        "conversation_id": "not-a-hex-event",
        "author_id": "zz",
    }
    out = tools._with_url(row)
    assert out["url"] == "https://njump.me/not-a-hex-event"
    assert "x.com" not in out["url"]


def test_missing_channel_with_hex_native_id_is_treated_as_nostr():
    row = {
        "native_id": "11" * 32,
        "conversation_id": "11" * 32,
        "author_id": "22" * 32,
        "author_npub": "npub1exampleexampleexampleexampleexampleexampleexampleexampleex",
        "tweet_id": None,
    }
    out = tools._with_url(row)
    assert out["channel"] == "nostr"
    assert out["url"].startswith("https://njump.me/")
    assert "x.com" not in out["url"]


@pytest.mark.asyncio
async def test_list_conversations_returns_njump_url_for_nostr_leads():
    event_id = "ab" * 32
    paged = {
        "conversations": [{
            "channel": "nostr",
            "native_id": event_id,
            "conversation_id": event_id,
            "author_id": "cd" * 32,
            "author_username": "ann",
            "tweet_id": None,
        }],
        "total": 1, "page": 0, "page_size": 25,
    }
    with patch.object(tools.db, "list_conversations", new=AsyncMock(return_value=paged)):
        out = await tools.list_(NPUB)
    lead = out["conversations"][0]
    assert lead["url"].startswith("https://njump.me/nevent1")
    assert lead["nevent"].startswith("nevent1")
    assert "x.com" not in lead["url"]


@pytest.mark.asyncio
async def test_nostr_reply_signs_nip10_and_skips_280_cap():
    long_text = "Thanks — " + ("n" * 300)
    row = {
        "id": RID, "channel": "nostr", "native_id": "aa" * 32,
        "native_thread_id": "aa" * 32, "author_id": "bb" * 32,
        "conversation_id": "aa" * 32, "status": "new",
    }
    runtime = SimpleNamespace(rollback_debit=AsyncMock())
    signer = SimpleNamespace(
        relays=("wss://relay.tollbooth-dpyc.org",),
        pubkey_hex="cc" * 32, secret_hex="dd" * 32, agent_npub="npub1agent",
    )
    published = {
        "success": True, "event_id": "ee" * 32,
        "nevent": "nevent1qqstest",
    }
    dbm = SimpleNamespace(
        get_conversation=AsyncMock(return_value=row),
        record_reply=AsyncMock(return_value={**row, "status": "engaged", "reply_native_id": "ee" * 32,
                                            "reply_url": "https://njump.me/nevent1qqstest"}),
        STATUSES=tools.db.STATUSES,
    )

    async def prepare(tool_id, npub):
        raise AssertionError("Nostr reply must not prepare an X client")

    with patch.object(tools, "db", dbm), \
         patch("excalibur_mcp.nostr_agent.load_signer", new=AsyncMock(return_value=signer)), \
         patch("excalibur_mcp.nostr_post.publish_note", new=AsyncMock(return_value=published)) as pub:
        out = await tools.reply(
            NPUB, runtime=runtime, tool_id=TOOL, prepare_client=prepare,
            x_error_to_response=AsyncMock(), conversation_id=RID, text=long_text,
        )
    assert out["success"]
    kw = pub.await_args.kwargs
    assert kw["reply_to_event_id"] == "aa" * 32
    assert kw["root_event_id"] == "aa" * 32
    assert kw["reply_to_pubkey"] == "bb" * 32
    dbm.record_reply.assert_awaited()
    assert out["reply"]["url"].startswith("https://njump.me/")
    runtime.rollback_debit.assert_not_awaited()


@pytest.mark.asyncio
async def test_x_reply_still_caps_at_280():
    row = {"id": RID, "channel": "x", "tweet_id": "123", "author_username": "ann"}
    runtime = SimpleNamespace(rollback_debit=AsyncMock())
    dbm = SimpleNamespace(
        get_conversation=AsyncMock(return_value=row),
        record_reply=AsyncMock(),
        STATUSES=tools.db.STATUSES,
    )
    with patch.object(tools, "db", dbm):
        with pytest.raises(ValueError, match="280"):
            await tools.reply(
                NPUB, runtime=runtime, tool_id=TOOL, prepare_client=AsyncMock(),
                x_error_to_response=AsyncMock(), conversation_id=RID, text="x" * 281,
            )


def test_pricing_tier_split_read_vs_heavy():
    from tollbooth.tool_identity import capability_uuid

    from excalibur_mcp.server import _DOMAIN_TOOLS, TOOL_REGISTRY

    by_cap = {ti.capability: ti for ti in _DOMAIN_TOOLS}
    assert by_cap["find_conversations"].category == "read"
    assert by_cap["find_conversations_x"].category == "heavy"
    assert capability_uuid("find_conversations") in TOOL_REGISTRY
    assert capability_uuid("find_conversations_x") in TOOL_REGISTRY
    # Companion is a fare identity, not a second MCP tool name.
    from excalibur_mcp import server as srv
    assert not hasattr(srv, "find_conversations_x")
