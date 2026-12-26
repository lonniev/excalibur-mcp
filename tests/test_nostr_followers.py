"""Nostr follower/following harvest from kind-3 contact lists."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from excalibur_mcp.nostr_followers import (
    follower_count_from_events,
    following_count_from_events,
    harvest_follow_counts,
    newest_contact_lists,
)
from excalibur_mcp.nostr_query import RelayQueryReport, query_events_paged_sync

NPUB = "npub1l94pd4qu4eszrl6ek032ftcnsu3tt9a7xvq2zp7eaxeklp6mrpzssmq8pf"
AGENT = "aa" * 32
ALICE = "bb" * 32
BOB = "cc" * 32
CAROL = "dd" * 32
RELAY = "wss://relay.tollbooth-dpyc.org"


def _kind3(pubkey: str, follows: list[str], created_at: int, eid: str) -> dict:
    return {
        "id": eid,
        "pubkey": pubkey,
        "kind": 3,
        "created_at": created_at,
        "tags": [["p", pk] for pk in follows],
        "content": "",
        "sig": "00" * 64,
    }


def test_following_counts_unique_p_tags_on_the_newest_list():
    older = _kind3(AGENT, [ALICE], 10, "1" * 64)
    newer = _kind3(AGENT, [ALICE, BOB, ALICE, AGENT], 20, "2" * 64)
    assert following_count_from_events([older, newer], AGENT) == 2


def test_following_is_zero_when_the_agent_has_no_contact_list():
    assert following_count_from_events([], AGENT) == 0


def test_followers_keep_only_authors_whose_newest_list_still_tags_the_agent():
    events = [
        _kind3(ALICE, [AGENT], 10, "a" * 64),
        _kind3(ALICE, [BOB], 20, "b" * 64),  # unfollowed
        _kind3(BOB, [AGENT, CAROL], 15, "c" * 64),
        _kind3(CAROL, [BOB], 15, "d" * 64),
        _kind3(AGENT, [ALICE], 15, "e" * 64),  # self is not a follower
        {"id": "f" * 64, "pubkey": BOB, "kind": 1, "created_at": 99, "tags": [["p", AGENT]]},
    ]
    assert follower_count_from_events(events, AGENT) == 1
    assert set(newest_contact_lists(events)) == {ALICE, BOB, CAROL, AGENT}


def test_paged_query_walks_until_a_short_page():
    page1 = [
        {"id": f"{i:064x}", "created_at": 100 - i, "kind": 3, "pubkey": ALICE, "tags": []}
        for i in range(2)
    ]
    page2 = [
        {"id": f"{i + 2:064x}", "created_at": 90 - i, "kind": 3, "pubkey": BOB, "tags": []}
        for i in range(1)
    ]
    calls: list[dict] = []

    def fake_query(filters, relays):
        calls.append(filters[0])
        events = page1 if len(calls) == 1 else page2
        return RelayQueryReport(events=events, queried=list(relays), responded=list(relays), missed=[])

    with patch("excalibur_mcp.nostr_query.query_relays_sync", fake_query):
        report = query_events_paged_sync({"kinds": [3], "#p": [AGENT]}, [RELAY], page_size=2, max_pages=4)

    assert [e["id"] for e in report.events] == [page1[0]["id"], page1[1]["id"], page2[0]["id"]]
    assert calls[0]["limit"] == 2
    assert "until" not in calls[0]
    assert calls[1]["until"] == page1[-1]["created_at"]
    assert report.responded == [RELAY]


def test_paged_query_stops_when_a_page_adds_nothing_new():
    same = [{"id": "a" * 64, "created_at": 50, "kind": 3, "pubkey": ALICE, "tags": []}]
    calls = {"n": 0}

    def fake_query(filters, relays):
        calls["n"] += 1
        return RelayQueryReport(events=same, queried=list(relays), responded=list(relays), missed=[])

    with patch("excalibur_mcp.nostr_query.query_relays_sync", fake_query):
        report = query_events_paged_sync({"kinds": [3]}, [RELAY], page_size=1, max_pages=5)

    assert len(report.events) == 1
    assert calls["n"] <= 3


@pytest.mark.asyncio
async def test_harvest_follow_counts_reads_following_and_paged_followers():
    following = RelayQueryReport(
        events=[_kind3(AGENT, [ALICE, BOB], 20, "1" * 64)],
        queried=[RELAY], responded=[RELAY], missed=[],
    )
    followers = RelayQueryReport(
        events=[_kind3(ALICE, [AGENT], 20, "2" * 64), _kind3(BOB, [AGENT], 21, "3" * 64)],
        queried=[RELAY], responded=[RELAY], missed=[],
    )
    with (
        patch("excalibur_mcp.nostr_followers.query_relays", AsyncMock(return_value=following)),
        patch("excalibur_mcp.nostr_followers.query_events_paged", AsyncMock(return_value=followers)),
    ):
        out = await harvest_follow_counts(AGENT, [RELAY])
    assert out == {"followers_count": 2, "following_count": 2}


@pytest.mark.asyncio
async def test_harvest_follow_counts_leaves_unknown_when_no_relay_answers():
    missed = RelayQueryReport(events=[], queried=[RELAY], responded=[], missed=[RELAY])
    with (
        patch("excalibur_mcp.nostr_followers.query_relays", AsyncMock(return_value=missed)),
        patch("excalibur_mcp.nostr_followers.query_events_paged", AsyncMock(return_value=missed)),
    ):
        out = await harvest_follow_counts(AGENT, [RELAY])
    assert out == {"followers_count": None, "following_count": None}


@pytest.mark.asyncio
async def test_harvest_follow_counts_survives_relay_errors():
    with (
        patch(
            "excalibur_mcp.nostr_followers.query_relays",
            AsyncMock(side_effect=RuntimeError("timeout")),
        ),
        patch(
            "excalibur_mcp.nostr_followers.query_events_paged",
            AsyncMock(side_effect=RuntimeError("timeout")),
        ),
    ):
        out = await harvest_follow_counts(AGENT, [RELAY])
    assert out == {"followers_count": None, "following_count": None}


@pytest.mark.asyncio
async def test_daily_nostr_capture_persists_a_channel_scoped_snapshot():
    from excalibur_mcp import metrics_harvest

    record = AsyncMock()
    with (
        patch.object(metrics_harvest.followers_db, "has_reading_today", AsyncMock(return_value=False)),
        patch.object(
            metrics_harvest,
            "lookup_nostr_follower_counts",
            AsyncMock(return_value={"followers_count": 14, "following_count": 4}),
        ),
        patch.object(metrics_harvest.followers_db, "record_daily", record),
    ):
        await metrics_harvest.capture_daily_nostr_followers(NPUB)

    record.assert_awaited_once_with(NPUB, followers=14, following=4, channel="nostr")


@pytest.mark.asyncio
async def test_daily_nostr_capture_skips_when_today_is_already_recorded():
    from excalibur_mcp import metrics_harvest

    lookup = AsyncMock()
    with (
        patch.object(metrics_harvest.followers_db, "has_reading_today", AsyncMock(return_value=True)),
        patch.object(metrics_harvest, "lookup_nostr_follower_counts", lookup),
    ):
        await metrics_harvest.capture_daily_nostr_followers(NPUB)
    lookup.assert_not_awaited()


@pytest.mark.asyncio
async def test_daily_nostr_capture_never_fails_the_sweep():
    from excalibur_mcp import metrics_harvest

    with patch.object(
        metrics_harvest.followers_db, "has_reading_today", AsyncMock(side_effect=RuntimeError("db"))
    ):
        await metrics_harvest.capture_daily_nostr_followers(NPUB)


@pytest.mark.asyncio
async def test_harvest_sweep_captures_nostr_followers_even_without_x_jobs():
    from excalibur_mcp import metrics_harvest

    job = {"job_id": "j1", "npub": NPUB, "attempts": 1, "channel": "nostr"}
    nostr_capture = AsyncMock()
    x_capture = AsyncMock()
    with (
        patch.object(metrics_harvest, "backfill_missing_nostr_harvests", AsyncMock(return_value={})),
        patch.object(metrics_harvest.metrics_db, "claim_due_jobs", AsyncMock(return_value=[job])),
        patch.object(metrics_harvest, "harvest_nostr_one", AsyncMock(return_value={"outcome": "captured"})),
        patch.object(metrics_harvest, "capture_daily_nostr_followers", nostr_capture),
        patch.object(metrics_harvest, "capture_daily_followers", x_capture),
    ):
        await metrics_harvest.process_due_harvests(MagicMock())

    nostr_capture.assert_awaited_once_with(NPUB)
    x_capture.assert_not_awaited()


@pytest.mark.asyncio
async def test_schema_migration_backfills_x_without_dropping_rows():
    from excalibur_mcp.db import neon

    vault = MagicMock()
    vault._t = lambda name: f"s.{name}"
    vault._execute = AsyncMock(return_value={"rows": []})
    await neon._ensure_domain_schema(vault)
    stmts = [c.args[0] for c in vault._execute.await_args_list]
    joined = "\n".join(stmts)
    assert "ALTER TABLE s.follower_snapshot ADD COLUMN IF NOT EXISTS channel TEXT NOT NULL DEFAULT 'x'" in joined
    assert "UPDATE s.follower_snapshot SET channel = 'x'" in joined
    assert "PRIMARY KEY (npub, channel, captured_on)" in joined
    assert "DROP CONSTRAINT" in joined
    assert "DELETE FROM" not in joined
    assert "DROP TABLE" not in joined
