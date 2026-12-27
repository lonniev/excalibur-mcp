"""Kind-1 notes mention people in the text; tags today are only t/r.

``publish_nostr_post`` signs whatever ``nostr_post.publish`` builds. A note
whose body names ``nostr:npub1…`` currently carries no ``p`` tag, so the
mentioned pubkey is never notified. ``publish_nostr_post`` also has no
``reply_to`` parameter. These tests pin that as it is, so the mention and
NIP-10 reply work that follows can show exactly what changed.
"""

from __future__ import annotations

from typing import Any

import pytest
from pynostr.event import Event
from pynostr.key import PrivateKey
from tollbooth.nostr_publish import PublishReport, RelayResult
from tollbooth.npub import npub_to_hex

from excalibur_mcp import nostr_post
from excalibur_mcp.nostr_agent import FIRST_PARTY_RELAY, AgentSigner

# The live miss: event 2a2b418e… named this npub and carried no p tag.
MENTIONED_NPUB = "npub1m5dg2mxv6mlckptk90fh79c2dngjaesh6exvhvz64ysmhphh6rxst97cw7"
MENTIONED_HEX = "dd1a856cccd6ff8b05762bd37f170a6cd12ee617d64ccbb05aa921bb86f7d0cd"
PRIMAL = "wss://relay.primal.net"


def _signer() -> AgentSigner:
    key = PrivateKey()
    return AgentSigner(
        patron_npub=PrivateKey().public_key.bech32(),
        pubkey_hex=key.public_key.hex(),
        agent_npub=key.public_key.bech32(),
        relays=(FIRST_PARTY_RELAY, PRIMAL),
        secret_hex=key.hex(),
    )


class _Relays:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    async def __call__(self, event: dict[str, Any], relays: list[str], *a: Any) -> PublishReport:
        self.events.append(event)
        results = tuple(
            RelayResult(relay=url, ok=True, message="", error=None) for url in relays
        )
        return PublishReport(
            event_id=event["id"], relays=results, succeeded_count=len(results),
            failed_count=0, any_ok=True,
        )


@pytest.fixture
def relays(monkeypatch: pytest.MonkeyPatch) -> _Relays:
    fake = _Relays()
    monkeypatch.setattr(nostr_post, "publish_event", fake)
    return fake


def test_the_example_npub_is_the_hex_the_live_event_named() -> None:
    assert npub_to_hex(MENTIONED_NPUB) == MENTIONED_HEX


async def test_a_note_that_names_an_npub_currently_emits_no_p_tag(relays: _Relays) -> None:
    signer = _signer()
    text = f"hello nostr:{MENTIONED_NPUB}"
    await nostr_post.publish(
        signer, text, nostr_post.options_of({"nostr": {"hashtags": ["nostr"]}}),
        identifier="unused",
    )
    (note,) = relays.events
    assert Event.from_dict(note).verify()
    assert note["content"] == text
    assert ["t", "nostr"] in note["tags"]
    assert [t for t in note["tags"] if t and t[0] == "p"] == []


async def test_a_note_without_mentions_still_emits_only_t_and_r(relays: _Relays) -> None:
    signer = _signer()
    url = "https://i.postimg.cc/x.png"
    await nostr_post.publish(
        signer, "gm", nostr_post.options_of({"nostr": {"hashtags": ["nostr"], "image": url}}),
        identifier="unused",
    )
    (note,) = relays.events
    assert ["t", "nostr"] in note["tags"]
    assert ["r", url] in note["tags"]
    assert [t for t in note["tags"] if t and t[0] == "p"] == []
    assert [t for t in note["tags"] if t and t[0] == "e"] == []


async def test_publish_nostr_post_has_no_reply_to_parameter() -> None:
    from excalibur_mcp import server

    tool = next(t for t in await server.mcp.list_tools() if t.name == "excalibur_publish_nostr_post")
    assert "reply_to" not in tool.parameters["properties"]
