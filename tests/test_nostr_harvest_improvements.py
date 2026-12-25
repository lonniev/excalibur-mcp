"""Nostr harvest backfill, ad-hoc publish recording, published relays, zap reads.

These tests pin the harvest/identity contracts this change must keep, then
assert the Option B improvements: historical notes get a due harvest, ad-hoc
``publish_nostr_post`` rows are recorded, ``get_nostr_agent`` reports the
published relay list, and the harvester reads zap-provider relays.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from pynostr.key import PrivateKey

from excalibur_mcp.metrics_harvest import HARVEST_CADENCE, jobs_for_send
from excalibur_mcp.nostr_agent import FIRST_PARTY_RELAY
from excalibur_mcp.nostr_query import authentic_event, dedupe_events, unique_relays

NPUB = "npub1l94pd4qu4eszrl6ek032ftcnsu3tt9a7xvq2zp7eaxeklp6mrpzssmq8pf"
PID = "11111111-1111-1111-1111-111111111111"
EVENT = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
PRIMAL = "wss://relay.primal.net"
YABU = "wss://yabu.me"
DATA_HAUS = "wss://nostr.data.haus"
NOSTR_BAND = "wss://relay.nostr.band"


def test_parse_sent_at_reads_datetime_iso_and_postgres_strings():
    from excalibur_mcp.metrics_harvest import parse_sent_at

    sent = datetime(2026, 12, 25, 13, 0, 50, tzinfo=timezone.utc)
    assert parse_sent_at(sent) == sent
    assert parse_sent_at("2026-12-25T13:00:50+00:00") == sent
    assert parse_sent_at("2026-12-25 13:00:50+00") == sent
    assert parse_sent_at(None) is None
    assert parse_sent_at("not-a-time") is None


def test_pull_forward_if_none_due_only_moves_the_earliest_job():
    from excalibur_mcp.metrics_harvest import pull_forward_if_none_due

    now = datetime(2026, 12, 25, 15, 0, tzinfo=timezone.utc)
    jobs = [
        {"cadence_key": "15m", "due_at": now + timedelta(minutes=15)},
        {"cadence_key": "1h", "due_at": now + timedelta(hours=1)},
    ]
    pull_forward_if_none_due(jobs, now=now)
    assert jobs[0]["due_at"] == now
    assert jobs[1]["due_at"] == now + timedelta(hours=1)

    already = [
        {"cadence_key": "15m", "due_at": now - timedelta(minutes=1)},
        {"cadence_key": "1h", "due_at": now + timedelta(hours=1)},
    ]
    pull_forward_if_none_due(already, now=now)
    assert already[0]["due_at"] == now - timedelta(minutes=1)


def test_jobs_for_send_past_sent_at_makes_early_offsets_already_due():
    """A note sent two hours ago already owes its +15m and +1h harvests."""
    sent = datetime.now(timezone.utc) - timedelta(hours=2)
    jobs = jobs_for_send(
        post_id=PID, tweet_id=None, npub=NPUB, sent_at=sent,
        channel="nostr", native_id=EVENT,
    )
    now = datetime.now(timezone.utc)
    due = [j["cadence_key"] for j in jobs if j["due_at"] <= now]
    future = [j["cadence_key"] for j in jobs if j["due_at"] > now]
    assert due[:2] == ["15m", "1h"]
    assert "6h" in future
    assert len(jobs) == len(HARVEST_CADENCE)


def test_jobs_for_send_now_leaves_every_offset_in_the_future():
    """Live sends keep the decaying cadence: nothing is due at t+0."""
    sent = datetime.now(timezone.utc)
    jobs = jobs_for_send(
        post_id=PID, tweet_id=None, npub=NPUB, sent_at=sent,
        channel="nostr", native_id=EVENT,
    )
    now = datetime.now(timezone.utc)
    assert all(j["due_at"] > now for j in jobs)


def test_dedupe_and_unique_relays_keep_first_occurrence():
    a = {"id": "a" * 64, "kind": 7}
    assert [e["id"] for e in dedupe_events([a, dict(a)])] == ["a" * 64]
    assert unique_relays([FIRST_PARTY_RELAY, PRIMAL], [PRIMAL, YABU]) == [
        FIRST_PARTY_RELAY, PRIMAL, YABU,
    ]


def test_authentic_event_rejects_unsigned_payloads():
    assert authentic_event({"id": "a" * 64, "kind": 7}) is None
    assert authentic_event("not-an-event") is None


@pytest.mark.asyncio
async def test_schedule_nostr_after_send_with_past_sent_at_writes_due_jobs():
    from excalibur_mcp import metrics_harvest

    captured: list[dict] = []

    async def fake_schedule(jobs):
        captured.extend(jobs)
        return len(jobs)

    sent = datetime(2026, 12, 25, 13, 0, 50, tzinfo=timezone.utc)
    with patch.object(metrics_harvest.metrics_db, "schedule_jobs", fake_schedule):
        n = await metrics_harvest.schedule_nostr_after_send(
            post_id=PID, npub=NPUB, event_id=EVENT, sent_at=sent,
        )
    assert n == 7
    assert captured[0]["due_at"] == sent + timedelta(minutes=15)
    assert captured[0]["channel"] == "nostr"
    assert captured[0]["native_id"] == EVENT
    # Two hours later those early offsets are already in the past.
    later = sent + timedelta(hours=2)
    assert captured[0]["due_at"] < later
    assert captured[1]["due_at"] < later


@pytest.mark.asyncio
async def test_backfill_schedule_for_sent_uses_original_last_sent_at():
    """Recovery must reuse the post's send time so past offsets stay due."""
    from excalibur_mcp.tools import metrics as metrics_tools

    sent = datetime(2026, 12, 25, 13, 0, 50, tzinfo=timezone.utc)
    post = {
        "post_id": PID,
        "tweet_url": None,
        "nostr_event_id": EVENT,
        "nostr_naddr": None,
        "doc": {},
        "text_cache": "hello",
        "last_sent_at": sent,
    }
    scheduled: dict = {}

    async def fake_nostr(**kw):
        scheduled.update(kw)
        return 7

    with (
        patch("excalibur_mcp.db.posts.get_post", AsyncMock(return_value=post)),
        patch("excalibur_mcp.metrics_harvest.schedule_nostr_after_send", fake_nostr),
    ):
        out = await metrics_tools.backfill_schedule_for_sent(
            SimpleNamespace(), npub=NPUB, post_id=PID,
        )
    assert out["success"] is True
    assert out["scheduled"] == 7
    assert scheduled["event_id"] == EVENT
    assert scheduled["sent_at"] == sent


@pytest.mark.asyncio
async def test_backfill_without_sent_at_still_schedules_a_due_harvest():
    """When last_sent_at is missing, backfill must not wait +15m to harvest."""
    from excalibur_mcp.tools import metrics as metrics_tools

    post = {
        "post_id": PID,
        "tweet_url": None,
        "nostr_event_id": EVENT,
        "nostr_naddr": None,
        "doc": {},
        "text_cache": "hello",
        "last_sent_at": None,
    }
    captured: list[dict] = []

    async def fake_schedule(jobs):
        captured.extend(jobs)
        return len(jobs)

    with (
        patch("excalibur_mcp.db.posts.get_post", AsyncMock(return_value=post)),
        patch("excalibur_mcp.metrics_harvest.metrics_db.schedule_jobs", fake_schedule),
    ):
        out = await metrics_tools.backfill_schedule_for_sent(
            SimpleNamespace(), npub=NPUB, post_id=PID,
        )
    assert out["success"] is True
    now = datetime.now(timezone.utc)
    assert any(j["due_at"] <= now + timedelta(seconds=2) for j in captured)


@pytest.mark.asyncio
async def test_find_by_nostr_event_id_is_npub_scoped():
    from excalibur_mcp.db import posts as posts_db

    captured: dict = {}

    async def fake_fetchrow(query, *args):
        captured["query"] = query
        captured["args"] = args
        return {"post_id": PID, "status": "sent"}

    with patch.object(posts_db, "fetchrow", fake_fetchrow):
        row = await posts_db.find_by_nostr_event_id(NPUB, EVENT)
        empty = await posts_db.find_by_nostr_event_id(NPUB, "")
    assert row["post_id"] == PID
    assert empty is None
    assert "npub = $1" in captured["query"]
    assert captured["args"] == (NPUB, EVENT)


@pytest.mark.asyncio
async def test_list_sent_nostr_without_harvest_jobs_is_bounded_and_nostr_only():
    from excalibur_mcp.db import posts as posts_db

    captured: dict = {}

    async def fake_fetch(query, *args):
        captured["query"] = query
        captured["args"] = args
        return []

    with patch.object(posts_db, "fetch", fake_fetch):
        rows = await posts_db.list_sent_nostr_without_harvest_jobs(limit=8)
    assert rows == []
    q = captured["query"]
    assert "nostr_event_id" in q
    assert "nostr_naddr" in q
    assert "metrics_harvest_job" in q
    assert "channel" in q
    assert captured["args"][0] == 8


@pytest.mark.asyncio
async def test_sweep_schedules_missing_nostr_harvests_and_is_bounded():
    from excalibur_mcp import metrics_harvest

    rows = [
        {
            "post_id": PID,
            "npub": NPUB,
            "nostr_event_id": EVENT,
            "nostr_naddr": None,
            "last_sent_at": datetime(2026, 12, 25, 13, 0, 50, tzinfo=timezone.utc),
            "doc": {},
            "text_cache": "note",
        }
    ]
    scheduled: list[dict] = []

    async def fake_list(*, limit):
        scheduled.append({"limit": limit})
        return rows

    async def fake_backfill(runtime, *, npub, post_id):
        scheduled.append({"npub": npub, "post_id": post_id})
        return {"success": True, "scheduled": 7}

    with (
        patch(
            "excalibur_mcp.db.posts.list_sent_nostr_without_harvest_jobs",
            fake_list,
        ),
        patch(
            "excalibur_mcp.tools.metrics.backfill_schedule_for_sent",
            fake_backfill,
        ),
    ):
        out = await metrics_harvest.backfill_missing_nostr_harvests(limit=5)
    assert scheduled[0]["limit"] == 5
    assert scheduled[1] == {"npub": NPUB, "post_id": PID}
    assert out["posts"] == 1
    assert out["scheduled"] == 7


@pytest.mark.asyncio
async def test_process_due_harvests_runs_the_nostr_backfill_sweep():
    from excalibur_mcp import metrics_harvest

    sweep = AsyncMock(return_value={"posts": 1, "scheduled": 7})
    with (
        patch.object(metrics_harvest, "backfill_missing_nostr_harvests", sweep),
        patch.object(metrics_harvest.metrics_db, "claim_due_jobs", AsyncMock(return_value=[])),
    ):
        out = await metrics_harvest.process_due_harvests(SimpleNamespace())
    sweep.assert_awaited_once()
    assert out["processed"] == 0
    assert out["backfill"]["scheduled"] == 7


@pytest.mark.asyncio
async def test_publish_nostr_post_records_the_row_and_schedules_harvest():
    from excalibur_mcp import server

    result = {
        "success": True,
        "kind": 1,
        "event_id": EVENT,
        "nevent": "nevent1qq",
        "naddr": None,
        "note": {"relays": [{"relay": FIRST_PARTY_RELAY, "accepted": True}]},
        "first_party_relay": {"ok": True},
    }
    created = {"post_id": PID, "status": "sent", "created_at": "t"}
    recorded: dict = {}
    harvested: dict = {}

    async def fake_create(**kw):
        recorded["create"] = kw
        return created

    async def fake_record(post_id, **kw):
        recorded["stamp"] = {"post_id": post_id, **kw}

    async def fake_harvest(**kw):
        harvested.update(kw)

    fn = server.publish_nostr_post
    while hasattr(fn, "__wrapped__"):
        fn = fn.__wrapped__

    signer = SimpleNamespace(relays=(FIRST_PARTY_RELAY,))
    with (
        patch("excalibur_mcp.nostr_agent.load_signer", AsyncMock(return_value=signer)),
        patch("excalibur_mcp.nostr_post.publish", AsyncMock(return_value=result)),
        patch("excalibur_mcp.db.posts.create_post", fake_create),
        patch("excalibur_mcp.db.posts.record_nostr_publication", fake_record),
        patch("excalibur_mcp.db.posts.find_by_nostr_event_id", AsyncMock(return_value=None)),
        patch("excalibur_mcp.publisher._schedule_nostr_harvest", fake_harvest),
    ):
        out = await fn(content="hello nostr", npub=NPUB)

    assert out["success"] is True
    assert out["event_id"] == EVENT
    assert out["nevent"] == "nevent1qq"
    assert recorded["create"]["status"] == "sent"
    assert recorded["create"]["npub"] == NPUB
    assert recorded["stamp"]["event_id"] == EVENT
    assert harvested["post_id"] == PID
    assert harvested["result"]["event_id"] == EVENT


@pytest.mark.asyncio
async def test_record_adhoc_reuses_an_existing_event_row():
    from excalibur_mcp.publisher import record_adhoc_nostr_publish

    created = AsyncMock()
    stamp = AsyncMock()
    harvest = AsyncMock()
    with (
        patch(
            "excalibur_mcp.publisher.posts_db.find_by_nostr_event_id",
            AsyncMock(return_value={"post_id": PID}),
        ),
        patch("excalibur_mcp.publisher.posts_db.create_post", created),
        patch("excalibur_mcp.publisher.posts_db.record_nostr_publication", stamp),
        patch("excalibur_mcp.publisher._schedule_nostr_harvest", harvest),
    ):
        post_id = await record_adhoc_nostr_publish(
            npub=NPUB,
            content="hello",
            options={"kind": 1},
            result={"success": True, "event_id": EVENT, "naddr": None, "note": {"relays": []}},
        )
    assert post_id == PID
    created.assert_not_awaited()
    stamp.assert_awaited()
    harvest.assert_awaited()


@pytest.mark.asyncio
async def test_record_adhoc_skips_unsuccessful_publish():
    from excalibur_mcp.publisher import record_adhoc_nostr_publish

    create = AsyncMock()
    with patch("excalibur_mcp.publisher.posts_db.create_post", create):
        assert await record_adhoc_nostr_publish(
            npub=NPUB, content="x", options={}, result={"success": False},
        ) is None
    create.assert_not_awaited()


@pytest.mark.asyncio
async def test_publish_nostr_post_failure_does_not_record_or_schedule():
    from excalibur_mcp import server

    fn = server.publish_nostr_post
    while hasattr(fn, "__wrapped__"):
        fn = fn.__wrapped__

    create = AsyncMock()
    harvest = AsyncMock()
    runtime_rollback = AsyncMock()
    signer = SimpleNamespace(relays=(FIRST_PARTY_RELAY,))
    with (
        patch("excalibur_mcp.nostr_agent.load_signer", AsyncMock(return_value=signer)),
        patch(
            "excalibur_mcp.nostr_post.publish",
            AsyncMock(return_value={"success": False, "event_id": EVENT}),
        ),
        patch("excalibur_mcp.db.posts.create_post", create),
        patch("excalibur_mcp.publisher._schedule_nostr_harvest", harvest),
        patch.object(server.runtime, "rollback_debit", runtime_rollback),
    ):
        out = await fn(content="hello nostr", npub=NPUB)
    assert out["success"] is False
    create.assert_not_awaited()
    harvest.assert_not_awaited()


@pytest.mark.asyncio
async def test_public_identity_reports_publish_relays_including_registry():
    from excalibur_mcp import nostr_agent

    pubkey = PrivateKey().public_key
    row = {
        "pubkey_hex": pubkey.hex(),
        "nip05": None,
        "display_name": "eXcalibur agent",
        "about": "",
        "picture": None,
        "relays": [PRIMAL],
        "nsec_ciphertext": "sealed",
        "profile_event_id": "e1",
        "relay_list_event_id": "e2",
        "lud16": None,
    }
    published = [FIRST_PARTY_RELAY, PRIMAL, "wss://relay.damus.io"]
    with patch.object(nostr_agent, "publish_relays", AsyncMock(return_value=published)):
        out = await nostr_agent.public_identity(row)
    assert out["relays"] == published
    assert out["extra_relays"] == [PRIMAL]
    assert out["agent_npub"] == pubkey.bech32()
    assert "sealed" not in str(out)
    assert out["profile_event_id"] == "e1"


@pytest.mark.asyncio
async def test_nostr_harvest_reads_zap_relays_and_records_responders():
    from excalibur_mcp.metrics_providers import NostrMetricsProvider
    from excalibur_mcp.nostr_query import RelayQueryReport

    post = {
        "nostr_event_id": EVENT,
        "nostr_naddr": None,
        "nostr_relays": [{"relay": PRIMAL, "accepted": True}],
    }
    agent = {"relays": []}
    queried: list[str] = []

    async def fake_query(filters, relays):
        queried.extend(relays)
        return RelayQueryReport(
            events=[{"id": "1" * 64, "kind": 7, "tags": [["e", EVENT]], "pubkey": "b" * 64}],
            queried=list(relays),
            responded=[FIRST_PARTY_RELAY, YABU],
            missed=[r for r in relays if r not in {FIRST_PARTY_RELAY, YABU}],
        )

    with (
        patch("excalibur_mcp.db.posts.get_post", AsyncMock(return_value=post)),
        patch("excalibur_mcp.db.nostr_agents.get_agent", AsyncMock(return_value=agent)),
        patch(
            "excalibur_mcp.metrics_providers.publish_relays",
            AsyncMock(return_value=[FIRST_PARTY_RELAY, "wss://relay.damus.io"]),
        ),
        patch("excalibur_mcp.metrics_providers.query_relays", fake_query),
    ):
        out = await NostrMetricsProvider().harvest({
            "npub": NPUB, "post_id": PID, "native_id": EVENT,
        })

    assert YABU in queried
    assert DATA_HAUS in queried
    assert NOSTR_BAND not in queried
    assert FIRST_PARTY_RELAY in queried
    assert PRIMAL in queried
    assert out["reactions"] == 1
    raw = out["raw"]
    assert YABU in raw["relays_queried"]
    assert raw["relays_responded"] == [FIRST_PARTY_RELAY, YABU]
    assert DATA_HAUS in raw["relays_missed"]
    assert raw["event_id"] == EVENT


def test_query_relays_sync_records_responded_and_missed(monkeypatch):
    from excalibur_mcp import nostr_query

    def fake_fetch(url, filters):
        if url == FIRST_PARTY_RELAY:
            return [{"id": "a" * 64, "kind": 7}]
        raise RuntimeError("timeout")

    monkeypatch.setattr(nostr_query, "_fetch_one", fake_fetch)
    report = nostr_query.query_relays_sync(
        [{"kinds": [7], "#e": [EVENT]}],
        [FIRST_PARTY_RELAY, YABU],
    )
    assert report.queried == [FIRST_PARTY_RELAY, YABU]
    assert report.responded == [FIRST_PARTY_RELAY]
    assert report.missed == [YABU]
    assert report.events[0]["id"] == "a" * 64
