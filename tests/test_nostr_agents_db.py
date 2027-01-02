"""Nostr agent + Nostr publication SQL — keying, sealing boundary, schema.

The Neon layer is faked so we can assert on the SQL and params each function
builds: one agent row per patron npub, the public reads never select the sealed
key, a rotation forgets announcements signed by the old key, and the posts row
keeps the FIRST Nostr publish time.
"""

import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from excalibur_mcp.db import neon
from excalibur_mcp.db import nostr_agents as agents_db
from excalibur_mcp.db import posts as posts_db

NPUB = "npub1l94pd4qu4eszrl6ek032ftcnsu3tt9a7xvq2zp7eaxeklp6mrpzssmq8pf"
PUB = "ab" * 32


def _capture(rows):
    captured = {}

    async def fake(query, *args):
        captured["query"], captured["args"] = query, args
        return rows

    return captured, fake


@pytest.mark.asyncio
async def test_get_agent_is_npub_keyed_and_never_selects_the_sealed_key():
    captured, fake = _capture({"npub": NPUB, "pubkey_hex": PUB, "relays": '["wss://nos.lol"]'})
    with patch.object(agents_db, "fetchrow", fake):
        row = await agents_db.get_agent(NPUB)
    assert "WHERE npub = $1" in captured["query"] and captured["args"] == (NPUB,)
    assert "nsec_ciphertext" not in captured["query"]
    assert row["relays"] == ["wss://nos.lol"]  # JSONB handed back as a string


@pytest.mark.asyncio
async def test_get_agent_sealed_is_the_one_read_that_carries_the_key():
    captured, fake = _capture({"npub": NPUB, "relays": None, "nsec_ciphertext": "c"})
    with patch.object(agents_db, "fetchrow", fake):
        row = await agents_db.get_agent_sealed(NPUB)
    assert "nsec_ciphertext" in captured["query"]
    assert row["relays"] == [] and row["nsec_ciphertext"] == "c"


@pytest.mark.asyncio
async def test_get_agent_missing_returns_none():
    _, fake = _capture(None)
    with patch.object(agents_db, "fetchrow", fake):
        assert await agents_db.get_agent(NPUB) is None


@pytest.mark.asyncio
async def test_upsert_is_one_row_per_patron_and_a_new_key_drops_old_announcements():
    captured, fake = _capture({"npub": NPUB, "relays": ["wss://nos.lol"]})
    with patch.object(agents_db, "fetchrow", fake):
        await agents_db.upsert_agent(
            npub=NPUB, pubkey_hex=PUB, nsec_ciphertext="sealed", nip05=None, name="n",
            display_name="d", about="", picture=None, relays=["wss://nos.lol"],
        )
    q = captured["query"]
    assert "ON CONFLICT (npub) DO UPDATE" in q
    assert "RETURNING" in q and "RETURNING npub" in q and "nsec_ciphertext FROM" not in q
    assert "CASE WHEN cur.pubkey_hex = EXCLUDED.pubkey_hex THEN cur.profile_event_id END" in q
    assert "CASE WHEN cur.pubkey_hex = EXCLUDED.pubkey_hex THEN cur.dm_relay_list_event_id END" in q
    assert captured["args"][:3] == (NPUB, PUB, "sealed")
    assert json.loads(captured["args"][-2]) == ["wss://nos.lol"]
    assert captured["args"][-1] is None  # lud16 defaults to unset
    assert "lud16 = EXCLUDED.lud16" in q


@pytest.mark.asyncio
async def test_record_announcements_never_erases_an_accepted_id():
    captured, fake = _capture({"rowCount": 1})
    with patch.object(agents_db, "execute", fake):
        await agents_db.record_announcements(NPUB, profile_event_id="e0", relay_list_event_id=None)
    assert "COALESCE($2, profile_event_id)" in captured["query"]
    assert "COALESCE($3, relay_list_event_id)" in captured["query"]
    assert "COALESCE($4, dm_relay_list_event_id)" in captured["query"]
    assert captured["args"] == (NPUB, "e0", None, None)


@pytest.mark.asyncio
async def test_record_nostr_publication_keeps_the_first_publish_time():
    captured, fake = _capture({"rowCount": 1})
    relays = [{"relay": "wss://relay.tollbooth-dpyc.org", "accepted": True}]
    with patch.object(posts_db, "execute", fake):
        await posts_db.record_nostr_publication(
            "11111111-1111-1111-1111-111111111111", event_id="e", naddr="naddr1x",
            published_at="2026-12-24T20:00:00+00:00", relays=relays,
        )
    q = captured["query"]
    assert "nostr_published_at = COALESCE(nostr_published_at, $4::timestamptz)" in q
    assert "nostr_relays       = $5::jsonb" in q
    assert json.loads(captured["args"][4]) == relays


def test_post_reads_carry_the_nostr_columns():
    for col in ("nostr_event_id", "nostr_naddr", "nostr_published_at", "nostr_relays"):
        assert col in posts_db._FULL_COLS


@pytest.mark.asyncio
async def test_schema_adds_the_agent_table_and_nostr_columns_idempotently():
    assert "nostr_agents" in neon._DOMAIN_TABLES
    vault = MagicMock()
    vault._t = lambda name: f"s.{name}"
    vault._execute = AsyncMock(return_value={"rows": []})
    await neon._ensure_domain_schema(vault)
    ddl = [c.args[0] for c in vault._execute.await_args_list]
    agents = next(s for s in ddl if s.startswith("CREATE TABLE IF NOT EXISTS s.nostr_agents"))
    assert "npub TEXT PRIMARY KEY" in agents
    assert "pubkey_hex TEXT NOT NULL UNIQUE" in agents
    assert "nsec_ciphertext TEXT NOT NULL" in agents
    assert "dm_relay_list_event_id TEXT" in agents
    assert "ALTER TABLE s.nostr_agents ADD COLUMN IF NOT EXISTS dm_relay_list_event_id TEXT" in ddl
    for col in ("nostr_event_id TEXT", "nostr_naddr TEXT", "nostr_published_at TIMESTAMPTZ",
                "nostr_relays JSONB"):
        assert f"ALTER TABLE s.posts ADD COLUMN IF NOT EXISTS {col}" in ddl


def test_qualify_prefixes_the_agent_table(monkeypatch):
    vault = MagicMock()
    vault._t = lambda name: f"s.{name}"
    monkeypatch.setattr(neon._db, "_vault", vault)
    assert neon._qualify("SELECT 1 FROM nostr_agents WHERE npub = $1") == (
        "SELECT 1 FROM s.nostr_agents WHERE npub = $1"
    )
