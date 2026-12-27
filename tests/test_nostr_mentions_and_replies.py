"""Kind-1 notes p-tag NIP-21 mentions and thread NIP-10 replies.

``publish_nostr_post`` and the scheduler both go through ``nostr_post.publish``,
so mention tags land on ad-hoc notes and on template posts alike. A reply
fetches the parent; a miss is refused rather than guessed as a thread root.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import pytest
from pynostr.event import Event
from pynostr.key import PrivateKey
from tollbooth.nostr_publish import PublishReport, RelayResult, encode_nevent
from tollbooth.npub import npub_to_hex

from excalibur_mcp import nostr_post
from excalibur_mcp.nostr_agent import FIRST_PARTY_RELAY, AgentSigner
from excalibur_mcp.nostr_mentions import (
    ReplyParentUnavailableError,
    decode_nprofile,
    decode_reply_target,
    mention_p_tags,
    merge_p_tags,
)

# The live miss: event 2a2b418e… named this npub and carried no p tag.
MENTIONED_NPUB = "npub1m5dg2mxv6mlckptk90fh79c2dngjaesh6exvhvz64ysmhphh6rxst97cw7"
MENTIONED_HEX = "dd1a856cccd6ff8b05762bd37f170a6cd12ee617d64ccbb05aa921bb86f7d0cd"
PRIMAL = "wss://relay.primal.net"
HINT = "wss://relay.example"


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


def _tlv(typ: int, value: bytes) -> bytes:
    return bytes([typ, len(value)]) + value


def _nprofile(pubkey_hex: str, relays: list[str] | None = None) -> str:
    from pynostr.bech32 import Encoding, bech32_encode, convertbits  # type: ignore[import-untyped]

    payload = _tlv(0, bytes.fromhex(pubkey_hex))
    for relay in relays or []:
        payload += _tlv(1, relay.encode("ascii"))
    return bech32_encode("nprofile", convertbits(payload, 8, 5), Encoding.BECH32)


def _note(event_id: str) -> str:
    from pynostr.bech32 import Encoding, bech32_encode, convertbits  # type: ignore[import-untyped]

    return bech32_encode("note", convertbits(bytes.fromhex(event_id), 8, 5), Encoding.BECH32)


def _p_tags(event: dict[str, Any]) -> list[list[str]]:
    return [t for t in event["tags"] if t and t[0] == "p"]


def _e_tags(event: dict[str, Any]) -> list[list[str]]:
    return [t for t in event["tags"] if t and t[0] == "e"]


def _signed_note(
    key: PrivateKey, content: str, tags: list[list[str]] | None = None,
) -> dict[str, Any]:
    event = Event(content=content, pubkey=key.public_key.hex(), kind=1, tags=tags or [])
    event.sign(key.hex())
    return event.to_dict()


def test_the_example_npub_is_the_hex_the_live_event_named() -> None:
    assert npub_to_hex(MENTIONED_NPUB) == MENTIONED_HEX


def test_mention_p_tags_reads_npub_nprofile_dupes_and_skips_malformed() -> None:
    other = PrivateKey()
    profile = _nprofile(other.public_key.hex(), [HINT, PRIMAL])
    text = (
        f"hi nostr:{MENTIONED_NPUB} and again nostr:{MENTIONED_NPUB} "
        f"plus nostr:{profile} and nostr:npub1notavalidchecksumxxx "
        f"and nostr:nprofile1qqqqqq"
    )
    tags = mention_p_tags(text)
    assert tags[0] == ["p", MENTIONED_HEX]
    assert tags[1] == ["p", other.public_key.hex(), HINT]
    assert len(tags) == 2
    decoded = decode_nprofile(profile)
    assert decoded == (other.public_key.hex(), HINT)


def test_mention_p_tags_leaves_text_with_no_mentions_alone() -> None:
    assert mention_p_tags("gm, no mentions here") == []
    assert mention_p_tags("") == []


def test_merge_p_tags_dedupes_and_skips() -> None:
    a, b, c = "aa" * 32, "bb" * 32, "cc" * 32
    merged = merge_p_tags(
        [["p", a, HINT], ["p", b]],
        [["p", a], ["p", c], ["p", b, PRIMAL]],
        skip=[c],
    )
    assert merged == [["p", a, HINT], ["p", b]]


async def test_a_note_that_names_an_npub_emits_a_p_tag(relays: _Relays) -> None:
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
    assert _p_tags(note) == [["p", MENTIONED_HEX]]


async def test_a_note_p_tags_nprofile_with_the_first_relay_hint(relays: _Relays) -> None:
    signer = _signer()
    mentioned = PrivateKey()
    profile = _nprofile(mentioned.public_key.hex(), [HINT])
    await nostr_post.publish(
        signer, f"see nostr:{profile}", nostr_post.options_of({}), identifier="unused",
    )
    (note,) = relays.events
    assert _p_tags(note) == [["p", mentioned.public_key.hex(), HINT]]


async def test_duplicate_mentions_emit_one_p_tag(relays: _Relays) -> None:
    signer = _signer()
    text = f"nostr:{MENTIONED_NPUB} nostr:{MENTIONED_NPUB}"
    await nostr_post.publish(signer, text, nostr_post.options_of({}), identifier="unused")
    (note,) = relays.events
    assert _p_tags(note) == [["p", MENTIONED_HEX]]


async def test_malformed_mentions_do_not_crash_or_tag(relays: _Relays) -> None:
    signer = _signer()
    text = "broken nostr:npub1notavalidchecksumxxx and nostr:nprofile1qqqq"
    await nostr_post.publish(signer, text, nostr_post.options_of({}), identifier="unused")
    (note,) = relays.events
    assert note["content"] == text
    assert _p_tags(note) == []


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
    assert _p_tags(note) == []
    assert _e_tags(note) == []


async def test_publish_nostr_post_exposes_reply_to() -> None:
    from excalibur_mcp import server

    tool = next(t for t in await server.mcp.list_tools() if t.name == "excalibur_publish_nostr_post")
    assert "reply_to" in tool.parameters["properties"]


def test_decode_reply_target_accepts_note_nevent_and_hex() -> None:
    event_id = "ab" * 32
    author = PrivateKey().public_key.hex()
    assert decode_reply_target(event_id).event_id == event_id
    assert decode_reply_target(_note(event_id)).event_id == event_id
    nevent = encode_nevent(event_id, [HINT], author, 1)
    target = decode_reply_target(nevent)
    assert target.event_id == event_id and target.relays == (HINT,)
    assert target.author == author
    with pytest.raises(ValueError, match="reply_to"):
        decode_reply_target("not-an-id")


async def test_reply_to_a_top_level_parent_emits_one_root_e_tag(
    relays: _Relays, monkeypatch: pytest.MonkeyPatch,
) -> None:
    signer = _signer()
    parent_key = PrivateKey()
    parent = _signed_note(parent_key, "root note")
    monkeypatch.setattr(
        "excalibur_mcp.nostr_mentions.query_events",
        AsyncMock(return_value=[parent]),
    )
    await nostr_post.publish(
        signer, "a reply", nostr_post.options_of({}), identifier="unused",
        reply_to=parent["id"],
    )
    (note,) = relays.events
    e_tags = _e_tags(note)
    assert len(e_tags) == 1
    assert e_tags[0][1] == parent["id"] and e_tags[0][3] == "root"
    assert ["p", parent_key.public_key.hex()] in _p_tags(note)


async def test_reply_to_a_marked_reply_keeps_the_thread_root(
    relays: _Relays, monkeypatch: pytest.MonkeyPatch,
) -> None:
    signer = _signer()
    root_id = "11" * 32
    parent_key = PrivateKey()
    mentioned = PrivateKey()
    parent = _signed_note(
        parent_key, "already a reply",
        tags=[
            ["e", root_id, FIRST_PARTY_RELAY, "root"],
            ["e", "22" * 32, FIRST_PARTY_RELAY, "reply"],
            ["p", mentioned.public_key.hex()],
            ["p", signer.pubkey_hex],
        ],
    )
    monkeypatch.setattr(
        "excalibur_mcp.nostr_mentions.query_events",
        AsyncMock(return_value=[parent]),
    )
    await nostr_post.publish(
        signer, f"continuing nostr:{MENTIONED_NPUB}", nostr_post.options_of({}),
        identifier="unused", reply_to=_note(parent["id"]),
    )
    (note,) = relays.events
    e_tags = _e_tags(note)
    assert e_tags[0][1] == root_id and e_tags[0][3] == "root"
    assert e_tags[1][1] == parent["id"] and e_tags[1][3] == "reply"
    p_hexes = [t[1] for t in _p_tags(note)]
    assert MENTIONED_HEX in p_hexes
    assert parent_key.public_key.hex() in p_hexes
    assert mentioned.public_key.hex() in p_hexes
    assert signer.pubkey_hex not in p_hexes
    assert p_hexes.count(MENTIONED_HEX) == 1
    assert p_hexes.count(parent_key.public_key.hex()) == 1


async def test_reply_to_a_positional_reply_reads_the_deprecated_root(
    relays: _Relays, monkeypatch: pytest.MonkeyPatch,
) -> None:
    signer = _signer()
    root_id = "33" * 32
    parent_key = PrivateKey()
    parent = _signed_note(
        parent_key, "old client reply",
        tags=[["e", root_id], ["e", "44" * 32], ["p", parent_key.public_key.hex()]],
    )
    monkeypatch.setattr(
        "excalibur_mcp.nostr_mentions.query_events",
        AsyncMock(return_value=[parent]),
    )
    nevent = encode_nevent(parent["id"], [HINT], parent_key.public_key.hex(), 1)
    await nostr_post.publish(
        signer, "reply", nostr_post.options_of({}), identifier="unused", reply_to=nevent,
    )
    (note,) = relays.events
    e_tags = _e_tags(note)
    assert e_tags[0][1] == root_id and e_tags[0][3] == "root"
    assert e_tags[1][1] == parent["id"] and e_tags[1][3] == "reply"
    assert e_tags[0][2] == HINT
    # parent author is already on the parent p tags; still tagged once
    assert [t[1] for t in _p_tags(note)].count(parent_key.public_key.hex()) == 1


async def test_reply_p_tags_dedupe_a_mention_of_the_parent_author(
    relays: _Relays, monkeypatch: pytest.MonkeyPatch,
) -> None:
    signer = _signer()
    parent_key = PrivateKey()
    parent = _signed_note(parent_key, "root")
    monkeypatch.setattr(
        "excalibur_mcp.nostr_mentions.query_events",
        AsyncMock(return_value=[parent]),
    )
    npub = parent_key.public_key.bech32()
    await nostr_post.publish(
        signer, f"thanks nostr:{npub}", nostr_post.options_of({}),
        identifier="unused", reply_to=parent["id"],
    )
    (note,) = relays.events
    assert [t[1] for t in _p_tags(note)] == [parent_key.public_key.hex()]


async def test_a_missing_parent_refuses_the_reply(
    relays: _Relays, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "excalibur_mcp.nostr_mentions.query_events",
        AsyncMock(return_value=[]),
    )
    with pytest.raises(ReplyParentUnavailableError, match="Could not fetch"):
        await nostr_post.publish(
            _signer(), "reply", nostr_post.options_of({}), identifier="unused",
            reply_to="ab" * 32,
        )
    assert relays.events == []


async def test_reply_to_is_refused_on_an_article(relays: _Relays) -> None:
    with pytest.raises(ValueError, match="kind-1"):
        await nostr_post.publish(
            _signer(), "# Title\n\nBody",
            nostr_post.options_of({"nostr": {"kind": 30023}}),
            identifier="slug", reply_to="ab" * 32,
        )
    assert relays.events == []


async def test_scheduler_publish_path_p_tags_template_mentions(relays: _Relays) -> None:
    """The scheduler calls ``nostr_post.publish`` with the rendered template."""
    signer = _signer()
    text = f"scheduled hello nostr:{MENTIONED_NPUB}"
    await nostr_post.publish(
        signer, text, nostr_post.options_of({"nostr": {"hashtags": ["nostr"]}}),
        identifier="post-uuid",
    )
    (note,) = relays.events
    assert ["p", MENTIONED_HEX] in note["tags"]
    assert ["t", "nostr"] in note["tags"]
