"""Nostr posts as the patron's agent — channels, options, notes, articles + teaser.

Events are built and signed for real (pynostr verifies each one), NIP-19
pointers are decoded back with the wheel's decoders, and only the relay fan-out
is faked. Nothing here involves X: no tweet, no tweet URL, no X account.
"""

from __future__ import annotations

from typing import Any

import pytest
from pynostr.event import Event
from pynostr.key import PrivateKey
from tollbooth.nostr_publish import PublishReport, RelayResult, decode_naddr, decode_nevent

from excalibur_mcp import nostr_post
from excalibur_mcp.nostr_agent import FIRST_PARTY_RELAY, AgentSigner

PRIMAL = "wss://relay.primal.net"
TAKE = (
    "X's ranking quietly buries posts with outbound links. Here is the data: "
    "https://cafe.tollbooth-dpyc.com/blogs/news/links-and-reach"
)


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
    def __init__(self, accept: bool = True) -> None:
        self.events: list[dict[str, Any]] = []
        self.accept = accept

    async def __call__(self, event: dict[str, Any], relays: list[str], *a: Any) -> PublishReport:
        self.events.append(event)
        results = tuple(
            RelayResult(relay=url, ok=self.accept, message="", error=None if self.accept else "down")
            for url in relays
        )
        ok = len(results) if self.accept else 0
        return PublishReport(event_id=event["id"], relays=results, succeeded_count=ok,
                             failed_count=len(results) - ok, any_ok=ok > 0)


@pytest.fixture
def relays(monkeypatch: pytest.MonkeyPatch) -> _Relays:
    fake = _Relays()
    monkeypatch.setattr(nostr_post, "publish_event", fake)
    return fake


def _tag(event: dict[str, Any], name: str) -> list[str] | None:
    return next((t for t in event["tags"] if t and t[0] == name), None)


# -- channels and options ------------------------------------------------------------

def test_a_doc_without_channels_is_x_only():
    assert nostr_post.channels_of({"blocks": []}) == nostr_post.Channels(x=True, nostr=False)
    assert nostr_post.channels_of(None) == nostr_post.Channels(x=True, nostr=False)


@pytest.mark.parametrize("raw, expected", [
    ({"x": False, "nostr": True}, (False, True)),
    ({"nostr": True}, (False, True)),
    ({"x": True, "nostr": True}, (True, True)),
    ({"x": True}, (True, False)),
])
def test_channels_choose_nostr_alone_or_both(raw, expected):
    channels = nostr_post.channels_of({"channels": raw})
    assert (channels.x, channels.nostr) == expected


@pytest.mark.parametrize("raw", [
    {"x": False, "nostr": False}, {"x": "yes"}, {"mastodon": True}, ["x"],
])
def test_malformed_channels_are_refused(raw):
    with pytest.raises(ValueError):
        nostr_post.validate_doc({"channels": raw})


def test_options_default_to_a_kind_1_note():
    opts = nostr_post.options_of({})
    assert opts["kind"] == 1 and opts["hashtags"] == [] and opts["canonical_url"] is None


def test_options_clean_hashtags_and_urls():
    opts = nostr_post.options_of({"nostr": {
        "kind": 30023, "title": " Links and reach ", "hashtags": ["#Bitcoin", "bitcoin", "nostr"],
        "canonical_url": "https://cafe.tollbooth-dpyc.com/a", "image": "https://i.postimg.cc/x.png",
    }})
    assert opts["kind"] == 30023 and opts["title"] == "Links and reach"
    assert opts["hashtags"] == ["bitcoin", "nostr"]


@pytest.mark.parametrize("raw", [
    {"kind": 4}, {"kind": True}, {"hashtags": "bitcoin"}, {"hashtags": ["two words"]},
    {"canonical_url": "ftp://x"}, {"title": "x" * 201}, {"tweet_url": "u"},
    {"imeta": "https://x"}, {"imeta": {"m": "image/png"}},
])
def test_malformed_options_are_refused(raw):
    with pytest.raises(ValueError):
        nostr_post.options_of({"nostr": raw})


def test_imeta_options_are_kept():
    opts = nostr_post.options_of({"nostr": {
        "image": "https://excalibur.tollbooth-dpyc.com/media/aa.png",
        "imeta": {
            "url": "https://excalibur.tollbooth-dpyc.com/media/aa.png",
            "m": "image/png", "x": "aa", "size": "12", "dim": "8x6", "alt": "dot",
        },
    }})
    assert opts["imeta"]["dim"] == "8x6" and opts["imeta"]["alt"] == "dot"


def test_title_falls_back_to_the_first_line():
    assert nostr_post.title_for("# Links and reach\n\nBody", None) == "Links and reach"
    assert nostr_post.title_for("Body", "Explicit") == "Explicit"
    assert nostr_post.title_for("", None) == "Untitled"


# -- kind 1 ------------------------------------------------------------------------

async def test_a_note_publishes_links_and_algorithm_talk_verbatim(relays):
    signer = _signer()
    out = await nostr_post.publish(
        signer, TAKE, nostr_post.options_of({"nostr": {"hashtags": ["nostr"]}}), identifier="unused",
    )
    (note,) = relays.events
    assert Event.from_dict(note).verify()
    assert note["kind"] == 1 and note["pubkey"] == signer.pubkey_hex
    assert note["content"] == TAKE
    assert ["t", "nostr"] in note["tags"]
    assert out["success"] is True and out["naddr"] is None
    assert out["note"]["accepted"] == 2 and out["first_party_relay"]["accepted"] is True
    pointer = decode_nevent(out["nevent"])
    assert pointer.event_id == note["id"] and pointer.author == signer.pubkey_hex
    assert pointer.relays == (FIRST_PARTY_RELAY, PRIMAL)


async def test_a_note_appends_its_canonical_url_once(relays):
    signer = _signer()
    url = "https://cafe.tollbooth-dpyc.com/blogs/news/links-and-reach"
    opts = nostr_post.options_of({"nostr": {"canonical_url": url}})
    await nostr_post.publish(signer, "Fresh take.", opts, identifier="unused")
    await nostr_post.publish(signer, TAKE, opts, identifier="unused")
    assert relays.events[0]["content"] == f"Fresh take.\n\n{url}"
    assert relays.events[1]["content"] == TAKE


async def test_a_note_emits_nip92_imeta_and_keeps_the_r_tag(relays):
    signer = _signer()
    url = "https://excalibur.tollbooth-dpyc.com/media/" + ("ab" * 32) + ".png"
    opts = nostr_post.options_of({"nostr": {
        "image": url,
        "imeta": {"url": url, "m": "image/png", "x": "ab" * 32, "size": "12", "dim": "8x6", "alt": "dot"},
    }})
    await nostr_post.publish(signer, f"{url}\n\ngm", opts, identifier="unused")
    (note,) = relays.events
    assert ["r", url] in note["tags"]
    imeta = _tag(note, "imeta")
    assert imeta is not None
    assert imeta[0] == "imeta"
    assert f"url {url}" in imeta
    assert "m image/png" in imeta
    assert "dim 8x6" in imeta
    assert "alt dot" in imeta


async def test_a_note_without_imeta_still_emits_only_the_r_tag(relays):
    signer = _signer()
    url = "https://i.postimg.cc/x.png"
    opts = nostr_post.options_of({"nostr": {"image": url}})
    await nostr_post.publish(signer, "gm", opts, identifier="unused")
    (note,) = relays.events
    assert ["r", url] in note["tags"]
    assert _tag(note, "imeta") is None


async def test_a_note_no_relay_took_is_a_failure(monkeypatch):
    monkeypatch.setattr(nostr_post, "publish_event", _Relays(accept=False))
    out = await nostr_post.publish_note(_signer(), "gm")
    assert out["success"] is False
    assert "hint" in out["first_party_relay"]


# -- kind 30023 + teaser -------------------------------------------------------------

async def test_an_article_and_its_teaser_point_at_each_other(relays):
    signer = _signer()
    out = await nostr_post.publish_article(
        signer, identifier="links-and-reach", title="Links and reach", markdown=f"# Links\n\n{TAKE}",
        summary="Why links lose on X and win on Nostr.", hashtags=["nostr", "bitcoin"],
        image="https://i.postimg.cc/x.png", canonical_url="https://cafe.tollbooth-dpyc.com/a",
        published_at=1_766_000_000,
    )
    article, teaser = relays.events
    for event in (article, teaser):
        assert Event.from_dict(event).verify()
        assert event["pubkey"] == signer.pubkey_hex

    assert article["kind"] == 30023 and article["content"] == f"# Links\n\n{TAKE}"
    assert _tag(article, "d") == ["d", "links-and-reach"]
    assert _tag(article, "title") == ["title", "Links and reach"]
    assert _tag(article, "summary") == ["summary", "Why links lose on X and win on Nostr."]
    assert _tag(article, "published_at") == ["published_at", "1766000000"]
    assert _tag(article, "image") == ["image", "https://i.postimg.cc/x.png"]
    assert _tag(article, "r") == ["r", "https://cafe.tollbooth-dpyc.com/a"]
    assert ["t", "nostr"] in article["tags"] and ["t", "bitcoin"] in article["tags"]

    address = decode_naddr(out["naddr"])
    assert (address.identifier, address.pubkey, address.kind) == (
        "links-and-reach", signer.pubkey_hex, 30023,
    )
    assert teaser["kind"] == 1
    assert f"nostr:{out['naddr']}" in teaser["content"]
    assert teaser["content"].startswith("Why links lose on X and win on Nostr.")
    assert "https://cafe.tollbooth-dpyc.com/a" in teaser["content"]
    assert _tag(teaser, "a") == ["a", f"30023:{signer.pubkey_hex}:links-and-reach", FIRST_PARTY_RELAY]

    assert out["success"] is True and out["event_id"] == article["id"]
    assert decode_nevent(out["nevent"]).event_id == teaser["id"]
    assert out["teaser"]["accepted"] == 2 and out["article"]["accepted"] == 2


async def test_the_teaser_prefers_its_own_text_then_summary_then_title(relays):
    signer = _signer()
    await nostr_post.publish_article(signer, identifier="a", title="T", markdown="m",
                                     summary="S", teaser="Read this.")
    await nostr_post.publish_article(signer, identifier="b", title="T", markdown="m")
    assert relays.events[1]["content"].startswith("Read this.\n\nnostr:naddr1")
    assert relays.events[3]["content"].startswith("T\n\nnostr:naddr1")


async def test_no_teaser_points_at_an_article_no_relay_holds(monkeypatch):
    fake = _Relays(accept=False)
    monkeypatch.setattr(nostr_post, "publish_event", fake)
    out = await nostr_post.publish_article(_signer(), identifier="x", title="T", markdown="m")
    assert out["success"] is False and out["teaser"] is None and out["nevent"] is None
    assert [e["kind"] for e in fake.events] == [30023]


async def test_publish_routes_an_article_with_its_d_and_title(relays):
    signer = _signer()
    opts = nostr_post.options_of({"nostr": {"kind": 30023, "d": "my-slug"}})
    out = await nostr_post.publish(signer, "# Headline\n\nBody", opts, identifier="post-uuid")
    assert out["identifier"] == "my-slug"
    assert _tag(relays.events[0], "title") == ["title", "Headline"]
    out2 = await nostr_post.publish(signer, "Body", nostr_post.options_of({"nostr": {"kind": 30023}}),
                                    identifier="post-uuid")
    assert out2["identifier"] == "post-uuid"
    assert nostr_post.main_relays(out2)[0]["relay"] == FIRST_PARTY_RELAY
