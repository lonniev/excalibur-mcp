"""Pin the current provision announcements and occurrence INSERT shape.

These assertions describe today's behavior so the 10050 and title changes
have a recorded baseline. They are updated in the same PR once the new
behavior lands.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest
from pynostr.key import PrivateKey
from tollbooth.nostr_publish import PublishReport, RelayResult

from excalibur_mcp import nostr_agent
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

    async def upsert_agent(self, **fields: Any) -> dict[str, Any]:
        self.rows[fields["npub"]] = dict(fields)
        return {k: v for k, v in fields.items() if k != "nsec_ciphertext"}

    async def record_announcements(self, npub: str, **_kw: Any) -> None:
        return None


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
    for name in ("get_agent_sealed", "upsert_agent", "record_announcements"):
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


async def test_provision_currently_publishes_kind_0_and_kind_10002_only(store, monkeypatch):
    fake = _Relays()
    monkeypatch.setattr(nostr_agent, "publish_event", fake)
    await nostr_agent.provision(_Runtime(), PATRON)
    assert [event["kind"] for event in fake.events] == [0, 10002]


@pytest.mark.asyncio
async def test_occurrence_insert_currently_omits_title():
    captured: dict[str, Any] = {}

    async def fake_fetchrow(query, *args):
        captured["query"] = query
        return {"id": "occ-1"}

    with patch.object(posts_db, "fetchrow", fake_fetchrow):
        await posts_db.record_occurrence_and_advance(
            template_id=PID, npub="npub1x", doc={"blocks": []}, text_cache="hi",
            tweet_url="u", sent_at="2026-07-30T20:32:22+00:00",
            occurrence_publish_at="2026-07-30T11:40:25+00:00",
            next_publish_at="2026-07-31T11:40:25+00:00",
            claim_stamp="2026-07-30 20:30:20+00",
        )
    insert = captured["query"].split("INSERT INTO posts", 1)[1]
    assert "title" not in insert.lower()


@pytest.mark.asyncio
async def test_mark_sent_currently_does_not_write_title():
    captured: dict[str, Any] = {}

    async def fake_fetchrow(query, *args):
        captured["query"] = query
        return {"id": PID}

    with patch.object(posts_db, "fetchrow", fake_fetchrow):
        await posts_db.mark_sent(
            PID, "2026-06-21T20:00:00+00:00", "sent", None, "https://x.com/i/status/1",
        )
    assert "title" not in captured["query"].lower()
