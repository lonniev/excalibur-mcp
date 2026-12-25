"""The Nostr agent's Lightning address (lud16) for receiving NIP-57 zaps."""

from __future__ import annotations

import json
from typing import Any

import pytest
from pynostr.key import PrivateKey

from excalibur_mcp import nostr_agent, server
from excalibur_mcp.db import nostr_agents as agents_db

PATRON = PrivateKey().public_key.bech32()
OPERATOR_HEX = PrivateKey().hex()


class _Runtime:
    def _get_nsec_hex(self) -> str:
        return OPERATOR_HEX


class _Store:
    def __init__(self) -> None:
        self.rows: dict[str, dict[str, Any]] = {}

    async def get_agent_sealed(self, npub: str) -> dict[str, Any] | None:
        row = self.rows.get(npub)
        return dict(row) if row else None

    async def get_agent(self, npub: str) -> dict[str, Any] | None:
        row = self.rows.get(npub)
        return {k: v for k, v in row.items() if k != "nsec_ciphertext"} if row else None

    async def upsert_agent(self, **fields: Any) -> dict[str, Any]:
        self.rows[fields["npub"]] = dict(fields)
        return {k: v for k, v in fields.items() if k != "nsec_ciphertext"}

    async def record_announcements(self, npub: str, **_kw: Any) -> None:
        return None


@pytest.fixture
def store(monkeypatch: pytest.MonkeyPatch) -> _Store:
    s = _Store()
    for name in ("get_agent_sealed", "get_agent", "upsert_agent", "record_announcements"):
        monkeypatch.setattr(agents_db, name, getattr(s, name))
    return s


@pytest.fixture
def published(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    from tollbooth.nostr_publish import PublishReport, RelayResult

    events: list[dict[str, Any]] = []

    async def _publish(event: dict[str, Any], relays: list[str], *a: Any, **kw: Any) -> PublishReport:
        events.append(event)
        results = tuple(RelayResult(relay=u, ok=True, message="", error=None) for u in relays)
        return PublishReport(event_id=event["id"], relays=results, succeeded_count=len(results),
                             failed_count=0, any_ok=True)

    async def _ok(*a: Any, **kw: Any) -> dict[str, Any]:
        return {"attempted": True, "ok": True}

    from excalibur_mcp import nip86

    monkeypatch.setattr(nostr_agent, "publish_event", _publish)
    monkeypatch.setattr(nostr_agent, "_registry_relays", lambda: [])
    monkeypatch.setattr(nip86, "allow_pubkey", _ok)
    monkeypatch.setattr(nip86, "ban_pubkey", _ok)
    monkeypatch.setattr(nip86, "set_nip05", _ok)
    return events


def _profile(events: list[dict[str, Any]]) -> dict[str, Any]:
    return json.loads([e for e in events if e["kind"] == 0][-1]["content"])


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("me@coinos.io", "me@coinos.io"),
        ("  Me@CoinOS.IO ", "me@coinos.io"),
        ("lightning:you@getalby.com", "you@getalby.com"),
        ("", None),
        ("   ", None),
        (None, None),
    ],
)
def test_clean_lud16_normalizes(value, expected):
    assert nostr_agent.clean_lud16(value) == expected


@pytest.mark.parametrize("value", ["nope", "a@b", "a b@c.com", "@x.com", 7, "nostr+walletconnect://x?secret=y"])
def test_clean_lud16_rejects_malformed(value):
    with pytest.raises(ValueError, match="Lightning address"):
        nostr_agent.clean_lud16(value)


async def test_lud16_is_stored_published_and_returned(store, published):
    out = await nostr_agent.provision(_Runtime(), PATRON, lud16="Me@CoinOS.io")
    assert out["lud16"] == "me@coinos.io"
    assert store.rows[PATRON]["lud16"] == "me@coinos.io"
    meta = _profile(published)
    assert meta["lud16"] == "me@coinos.io" and meta["bot"] is True
    row = await agents_db.get_agent(PATRON)
    assert (await nostr_agent.public_identity(row))["lud16"] == "me@coinos.io"


async def test_lud16_omitted_keeps_and_empty_clears(store, published):
    await nostr_agent.provision(_Runtime(), PATRON, lud16="me@coinos.io")
    kept = await nostr_agent.provision(_Runtime(), PATRON, display_name="Renamed")
    assert kept["lud16"] == "me@coinos.io"
    assert _profile(published)["lud16"] == "me@coinos.io"
    rotated = await nostr_agent.provision(_Runtime(), PATRON, rotate=True)
    assert rotated["lud16"] == "me@coinos.io"
    cleared = await nostr_agent.provision(_Runtime(), PATRON, lud16="")
    assert cleared["lud16"] is None
    assert "lud16" not in _profile(published)


async def test_profile_omits_lud16_when_never_set(store, published):
    out = await nostr_agent.provision(_Runtime(), PATRON)
    assert out["lud16"] is None
    assert "lud16" not in _profile(published)


async def test_bad_lud16_is_rejected_before_storage(store, published):
    with pytest.raises(ValueError, match="Lightning address"):
        await nostr_agent.provision(_Runtime(), PATRON, lud16="not an address")
    assert store.rows == {}


async def test_provision_tool_lud16_distinguishes_omitted_from_empty(monkeypatch):
    seen: list[object] = []

    async def _provision(runtime, npub, **kw):
        seen.append(kw["lud16"])
        return {"profile": {"accepted": 1}, "relay_list": {"accepted": 1}}

    monkeypatch.setattr(nostr_agent, "provision", _provision)
    tool = next(t for t in await server.mcp.list_tools() if t.name == "excalibur_provision_nostr_agent")
    assert tool.parameters["properties"]["lud16"].get("default") is None
    fn = getattr(server.provision_nostr_agent, "__wrapped__", server.provision_nostr_agent)
    while hasattr(fn, "__wrapped__"):
        fn = fn.__wrapped__
    await fn(lud16="", npub="npub1x")
    await fn(npub="npub1x")
    await fn(lud16="me@coinos.io", npub="npub1x")
    assert seen == ["", None, "me@coinos.io"]
