"""Nostr analytics: bolt11 sats, relay dedupe, dual-channel harvest, Nostr-safe scores."""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

import pytest

from excalibur_mcp.bolt11 import bolt11_amount_sats
from excalibur_mcp.metrics_providers import (
    engagement_of,
    nostr_filters,
    tally_nostr_events,
    zap_sats_from_receipt,
)
from excalibur_mcp.nostr_query import dedupe_events

NPUB = "npub1l94pd4qu4eszrl6ek032ftcnsu3tt9a7xvq2zp7eaxeklp6mrpzssmq8pf"
PID = "11111111-1111-1111-1111-111111111111"
EVENT = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"


def test_bolt11_amount_sats_reads_multipliers():
    # HRP only is enough — harvest never verifies the invoice signature.
    assert bolt11_amount_sats("lnbc1u1pdummy") == 100
    assert bolt11_amount_sats("lnbc2500u1pdummy") == 250_000
    assert bolt11_amount_sats("lnbc10n1pdummy") == 1
    assert bolt11_amount_sats("lnbc1m1pdummy") == 100_000
    assert bolt11_amount_sats("lnbc20p1pdummy") == 0  # 20 pico = 2 msat → 0 sats
    assert bolt11_amount_sats("lnbc1pdummy") is None  # amountless
    assert bolt11_amount_sats("not-an-invoice") is None
    assert bolt11_amount_sats("") is None


def test_dedupe_events_keeps_first_copy_of_each_id():
    a = {"id": "a" * 64, "kind": 7}
    b = {"id": "b" * 64, "kind": 1}
    out = dedupe_events([a, dict(a), b, a])
    assert [e["id"] for e in out] == ["a" * 64, "b" * 64]


def test_tally_counts_reactions_replies_reposts_and_zap_sats():
    events = [
        {"id": "1" * 64, "kind": 7, "tags": [["e", EVENT]]},
        {"id": "2" * 64, "kind": 1, "tags": [["e", EVENT]]},
        {"id": "3" * 64, "kind": 6, "tags": [["e", EVENT]]},
        {"id": "4" * 64, "kind": 16, "tags": [["e", EVENT]]},
        {"id": "5" * 64, "kind": 9735, "tags": [["e", EVENT], ["bolt11", "lnbc2500u1pdummy"]]},
        {"id": "6" * 64, "kind": 7, "tags": [["e", "ff" * 32]]},  # other post
    ]
    out = tally_nostr_events(events, event_id=EVENT, a_tag=None)
    assert out["reactions"] == 1
    assert out["likes"] == 1
    assert out["replies"] == 1
    assert out["reposts"] == 2
    assert out["zaps_count"] == 1
    assert out["zaps_sats"] == 250_000
    assert out["impressions"] is None
    assert zap_sats_from_receipt(events[4]) == 250_000


def test_nostr_filters_include_e_and_a():
    filters = nostr_filters(event_id=EVENT, a_tag="30023:abc:slug")
    assert filters[0]["#e"] == [EVENT]
    assert filters[1]["#a"] == ["30023:abc:slug"]
    assert 9735 in filters[0]["kinds"]


def test_engagement_of_never_divides_and_treats_blank_as_missing():
    assert engagement_of({}) is None
    assert engagement_of({"reactions": 2, "replies": 1, "reposts": 1, "zaps_count": 1}) == 5
    assert engagement_of({"likes": 3, "replies": 0, "reposts": 0}) == 3


def test_jobs_for_send_carries_channel_and_native_id():
    from excalibur_mcp.metrics_harvest import jobs_for_send

    sent = datetime(2026, 8, 1, 12, 0, tzinfo=timezone.utc)
    x_jobs = jobs_for_send(post_id=PID, tweet_id="99", npub=NPUB, sent_at=sent)
    assert all(j["channel"] == "x" and j["native_id"] == "99" for j in x_jobs)
    n_jobs = jobs_for_send(
        post_id=PID, tweet_id=None, npub=NPUB, sent_at=sent,
        channel="nostr", native_id=EVENT,
    )
    assert len(n_jobs) == 7
    assert all(j["channel"] == "nostr" and j["tweet_id"] is None for j in n_jobs)


@pytest.mark.asyncio
async def test_schedule_jobs_conflict_is_per_channel():
    from excalibur_mcp.db import metrics as metrics_db

    captured: list[str] = []

    async def fake_execute(query, *args):
        captured.append(query)
        return {"rowCount": 1}

    with patch.object(metrics_db, "execute", fake_execute):
        await metrics_db.schedule_jobs([{
            "post_id": PID, "tweet_id": None, "npub": NPUB, "cadence_key": "15m",
            "due_at": "2026-08-01T12:15:00+00:00", "sent_at": "2026-08-01T12:00:00+00:00",
            "channel": "nostr", "native_id": EVENT,
        }])
    assert "ON CONFLICT (post_id, channel, cadence_key)" in captured[0]


@pytest.mark.asyncio
async def test_compute_nostr_performance_uses_engagement_not_impressions():
    from excalibur_mcp import metrics_harvest
    from excalibur_mcp.db import posts as posts_db

    snaps = []
    for i, eng in enumerate((4, 10, 2, 8, 6, 20)):
        pid = f"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa{i}"
        snaps.append({
            "post_id": pid,
            "channel": "nostr",
            "native_id": EVENT,
            "tweet_id": None,
            "cadence_key": "15m",
            "t_offset": 900,
            "impressions": None,
            "likes": eng,
            "reactions": eng,
            "replies": 0,
            "reposts": 0,
            "zaps_count": 1,
            "zaps_sats": 100,
            "quotes": None,
            "bookmarks": None,
            "url_link_clicks": None,
            "user_profile_clicks": None,
            "link_placement": "none",
            "snippet_ids": [],
            "voice_id": NPUB,
            "captured_at": "2026-08-01T12:15:00+00:00",
        })
    identity = {
        s["post_id"]: {"title": "n", "excerpt": "", "last_sent_at": "2026-08-01T12:00:00+00:00"}
        for s in snaps
    }
    with (
        patch.object(metrics_harvest.metrics_db, "list_all_for_npub", AsyncMock(return_value=snaps)),
        patch.object(posts_db, "summaries_for_ids", AsyncMock(return_value=identity)),
    ):
        out = await metrics_harvest.compute_post_performance(NPUB, channel="nostr")

    assert out["channel"] == "nostr"
    assert out["corpus"]["engagement_rate"] is None
    assert out["corpus"]["zaps_sats"] == 600
    assert all(p["latest_impressions"] is None for p in out["posts"])
    assert all(p["escape_velocity"] is not None for p in out["posts"])
    # 20+1 zap vs median of t+15m engagement (reactions+zaps).
    top = out["posts"][0]
    assert top["latest_engagement"] == 21
    assert top["zaps_sats"] == 100


@pytest.mark.asyncio
async def test_schema_widens_metrics_tables_for_nostr():
    from unittest.mock import MagicMock

    from excalibur_mcp.db import neon

    vault = MagicMock()
    vault._t = lambda name: f"s.{name}"
    vault._execute = AsyncMock(return_value={"rows": []})
    await neon._ensure_domain_schema(vault)
    ddl = [c.args[0] for c in vault._execute.await_args_list]
    joined = "\n".join(ddl)
    assert "ADD COLUMN IF NOT EXISTS channel TEXT NOT NULL DEFAULT 'x'" in joined
    assert "ADD COLUMN IF NOT EXISTS zaps_sats BIGINT" in joined
    assert "ALTER COLUMN tweet_id DROP NOT NULL" in joined
    assert "metrics_harvest_post_channel_cadence_uniq" in joined
    assert "native_id = tweet_id" in joined


@pytest.mark.asyncio
async def test_x_harvest_one_still_writes_impressions():
    """X regression: harvest_one still snapshots impressions from the X client."""
    from types import SimpleNamespace

    from excalibur_mcp import metrics_harvest

    job = {
        "job_id": "33333333-3333-3333-3333-333333333333",
        "post_id": PID,
        "tweet_id": "1234567890123456789",
        "npub": NPUB,
        "cadence_key": "15m",
        "link_placement": "body",
        "snippet_ids": [],
        "voice_id": NPUB,
        "attempts": 1,
        "channel": "x",
    }
    client = SimpleNamespace(get_tweet_metrics=AsyncMock(return_value={
        "impressions": 120, "likes": 3, "replies": 1, "reposts": 0,
        "quotes": 0, "bookmarks": 2, "url_link_clicks": 5,
        "user_profile_clicks": 1, "raw": {"data": {}},
    }))
    insert = AsyncMock(return_value={"snapshot_id": "s1", "captured_at": "t"})
    with (
        patch.object(metrics_harvest.metrics_db, "insert_snapshot", insert),
        patch.object(metrics_harvest.metrics_db, "mark_job_done", AsyncMock()),
    ):
        out = await metrics_harvest.harvest_one(client, job)
    assert out["outcome"] == "captured"
    assert insert.await_args.kwargs["impressions"] == 120
    assert insert.await_args.kwargs["channel"] == "x"
