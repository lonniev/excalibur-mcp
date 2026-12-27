"""Kind 10050 DM inbox lists and scheduler firing titles.

Replaces the baseline pins: provision now publishes kind 10050, occurrence
INSERTs carry a title, and one-shot mark_sent can write one.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from unittest.mock import patch

import pytest
from pynostr.event import Event
from pynostr.key import PrivateKey
from tollbooth.nostr_publish import PublishReport, RelayResult

from excalibur_mcp import nostr_agent, publisher
from excalibur_mcp.db import posts as posts_db

PATRON = PrivateKey().public_key.bech32()
OPERATOR_HEX = PrivateKey().hex()
PID = "11111111-1111-1111-1111-111111111111"


class _Runtime:
    def _get_nsec_hex(self) -> str:
        return OPERATOR_HEX


class _Store:
    def __init__(self) -> None:
        self.rows: dict[str, dict[str, Any]] = {}

    async def get_agent_sealed(self, npub: str) -> dict[str, Any] | None:
        row = self.rows.get(npub)
        return dict(row) if row else None

    async def list_agents_sealed(self) -> list[dict[str, Any]]:
        return [dict(row) for row in self.rows.values()]

    async def upsert_agent(self, **fields: Any) -> dict[str, Any]:
        stored = dict(fields)
        prior = self.rows.get(fields["npub"])
        if prior and prior.get("pubkey_hex") == fields.get("pubkey_hex"):
            for key in ("profile_event_id", "relay_list_event_id", "dm_relay_list_event_id"):
                stored.setdefault(key, prior.get(key))
        self.rows[fields["npub"]] = stored
        return {k: v for k, v in stored.items() if k != "nsec_ciphertext"}

    async def record_announcements(self, npub: str, **kw: Any) -> None:
        row = self.rows.get(npub)
        if row is None:
            return
        for key in ("profile_event_id", "relay_list_event_id", "dm_relay_list_event_id"):
            if kw.get(key):
                row[key] = kw[key]


class _Relays:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    async def __call__(self, event: dict[str, Any], relays: list[str], *a: Any) -> PublishReport:
        self.events.append(event)
        results = tuple(RelayResult(relay=url, ok=True, message="", error=None) for url in relays)
        return PublishReport(
            event_id=event["id"], relays=results, succeeded_count=len(results),
            failed_count=0, any_ok=True,
        )


@pytest.fixture
def store(monkeypatch: pytest.MonkeyPatch) -> _Store:
    s = _Store()
    for name in ("get_agent_sealed", "list_agents_sealed", "upsert_agent", "record_announcements"):
        monkeypatch.setattr(nostr_agent.agents_db, name, getattr(s, name))
    return s


@pytest.fixture(autouse=True)
def _stubs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        nostr_agent, "_registry_relays",
        lambda: [nostr_agent.FIRST_PARTY_RELAY, "wss://relay.primal.net"],
    )
    from excalibur_mcp import nip86

    async def _ok(*_a: Any, **_k: Any) -> dict[str, Any]:
        return {"attempted": True, "ok": True}

    monkeypatch.setattr(nip86, "allow_pubkey", _ok)
    monkeypatch.setattr(nip86, "set_nip05", _ok)


def _kind(events: list[dict[str, Any]], kind: int) -> dict[str, Any]:
    matched = [event for event in events if event["kind"] == kind]
    assert matched, f"missing kind {kind}"
    return matched[-1]


def test_dm_relay_list_event_is_kind_10050_signed_by_the_agent_key():
    secret = PrivateKey().hex()
    event = nostr_agent.build_dm_relay_list_event(secret)
    pubkey = PrivateKey.from_hex(secret).public_key.hex()
    assert event["kind"] == 10050
    assert event["content"] == ""
    assert event["pubkey"] == pubkey
    assert event["tags"] == [["relay", nostr_agent.FIRST_PARTY_RELAY]]
    assert Event.from_dict(event).verify()


async def test_provision_publishes_the_kind_10050_inbox_list(store, monkeypatch):
    fake = _Relays()
    monkeypatch.setattr(nostr_agent, "publish_event", fake)
    out = await nostr_agent.provision(_Runtime(), PATRON)
    dm = _kind(fake.events, 10050)
    secret = nostr_agent.unseal(_Runtime(), PATRON, store.rows[PATRON]["nsec_ciphertext"])
    pubkey = PrivateKey.from_hex(secret).public_key.hex()
    assert dm["pubkey"] == pubkey
    assert dm["tags"] == [["relay", nostr_agent.FIRST_PARTY_RELAY]]
    assert Event.from_dict(dm).verify()
    assert store.rows[PATRON]["dm_relay_list_event_id"] == dm["id"]
    assert out["dm_relay_list"]["accepted"] >= 1


async def test_refresh_publishes_a_missing_inbox_list_once(store, monkeypatch):
    fake = _Relays()
    monkeypatch.setattr(nostr_agent, "publish_event", fake)
    await nostr_agent.provision(_Runtime(), PATRON)
    store.rows[PATRON]["dm_relay_list_event_id"] = None
    fake.events.clear()

    first = await nostr_agent.refresh_missing_dm_inboxes(_Runtime())
    assert first["refreshed"] == [PATRON]
    assert [event["kind"] for event in fake.events] == [10050]
    recorded = store.rows[PATRON]["dm_relay_list_event_id"]
    assert recorded == fake.events[0]["id"]

    fake.events.clear()
    second = await nostr_agent.refresh_missing_dm_inboxes(_Runtime())
    assert second["skipped"] == [PATRON]
    assert second["refreshed"] == []
    assert fake.events == []


def test_fired_title_uses_template_title_and_scheduled_date():
    row = {
        "post_id": PID,
        "title": "Launch thread",
        "publish_at": "2026-12-27T11:40:25+00:00",
    }
    assert publisher.fired_post_title(row) == "Launch thread — 2026-12-27"


def test_fired_title_falls_back_to_the_template_id():
    row = {"post_id": PID, "title": "", "publish_at": datetime(2026, 12, 27, tzinfo=timezone.utc)}
    assert publisher.fired_post_title(row) == f"{PID} — 2026-12-27"


@pytest.mark.asyncio
async def test_occurrence_insert_writes_the_firing_title():
    captured: dict[str, Any] = {}

    async def fake_fetchrow(query, *args):
        captured["query"] = query
        captured["args"] = args
        return {"id": "occ-1"}

    with patch.object(posts_db, "fetchrow", fake_fetchrow):
        await posts_db.record_occurrence_and_advance(
            template_id=PID, npub="npub1x", doc={"blocks": []}, text_cache="hi",
            tweet_url="u", sent_at="2026-07-30T20:32:22+00:00",
            occurrence_publish_at="2026-07-30T11:40:25+00:00",
            next_publish_at="2026-07-31T11:40:25+00:00",
            claim_stamp="2026-07-30 20:30:20+00",
            title="Launch thread — 2026-07-30",
        )
    insert = captured["query"].split("INSERT INTO posts", 1)[1]
    assert "title" in insert
    assert captured["args"][-1] == "Launch thread — 2026-07-30"


@pytest.mark.asyncio
async def test_mark_sent_writes_the_firing_title():
    captured: dict[str, Any] = {}

    async def fake_fetchrow(query, *args):
        captured["query"] = query
        captured["args"] = args
        return {"id": PID}

    with patch.object(posts_db, "fetchrow", fake_fetchrow):
        await posts_db.mark_sent(
            PID, "2026-06-21T20:00:00+00:00", "sent", None, "https://x.com/i/status/1",
            title="One shot — 2026-06-21",
        )
    assert "title                = COALESCE($8, title)" in captured["query"]
    assert captured["args"][-1] == "One shot — 2026-06-21"


