"""Publishing a post to Nostr as the patron's agent — notes, articles, channels.

A post reaches Nostr on its own terms. Nothing here needs X: no tweet URL, no
prior send, no X account. Links, long-form writing, and commentary about any
platform's algorithms are first-class.

Two shapes:

- **kind 1** — a short note, signed by the agent.
- **kind 30023** — a NIP-23 long-form article (``d``, ``title``, ``summary``,
  ``published_at``, ``t`` hashtags, ``image``, canonical ``r`` URL), followed by a
  companion kind-1 **teaser** that points at it with ``nostr:naddr1…`` in the text
  and an ``a`` tag, so clients show the teaser with the article embedded.

A post's doc chooses where it goes with ``channels`` (``{"x": bool, "nostr": bool}``)
and how it looks on Nostr with ``nostr`` (``{"kind": 1|30023, "title", "summary",
"hashtags", "image", "imeta", "canonical_url", "d", "teaser"}``). A doc without
``channels`` is the X-only post it always was. Kind-1 notes emit a NIP-92
``imeta`` tag when ``doc.nostr.imeta`` is present, and keep the existing ``r``
image tag. Kind-1 notes (and article teasers) ``p``-tag every readable
``nostr:npub1…`` / ``nostr:nprofile1…`` mention, and an optional ``reply_to``
fetches the parent and emits NIP-10 marked ``e``/``p`` tags.
"""

from __future__ import annotations

import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from tollbooth.nostr_publish import (
    KIND_LONG_FORM,
    KIND_TEXT_NOTE,
    build_article_event,
    build_note_event,
    encode_naddr,
    encode_nevent,
    publish_event,
)

from excalibur_mcp.nostr_agent import AgentSigner, first_party_status, report_dict
from excalibur_mcp.nostr_mentions import mention_p_tags, merge_p_tags, resolve_reply

KINDS = (KIND_TEXT_NOTE, KIND_LONG_FORM)
_TITLE_MAX = 200
_SUMMARY_MAX = 1000
_TEASER_MAX = 500
_HASHTAGS_MAX = 10
_HASHTAG_MAX = 64
_URL_MAX = 2000
_D_MAX = 200
_POINTER_RELAYS = 2  # relay hints carried in an naddr/nevent; more only bloats it
_OPTION_KEYS = {
    "kind", "title", "summary", "hashtags", "image", "canonical_url", "d", "teaser", "imeta",
}
_IMETA_FIELDS = ("url", "m", "x", "size", "dim", "alt")


@dataclass(frozen=True, slots=True)
class Channels:
    """Where a post goes. The default — no ``channels`` on the doc — is X only."""

    x: bool = True
    nostr: bool = False


# -- doc options -------------------------------------------------------------------

def _url(value: Any, field_name: str) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str) or not value.startswith(("https://", "http://")):
        raise ValueError(f"{field_name} must be an http(s) URL")
    if len(value) > _URL_MAX:
        raise ValueError(f"{field_name} exceeds {_URL_MAX} characters")
    return value


def _text(value: Any, field_name: str, limit: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    cleaned = value.strip()
    if len(cleaned) > limit:
        raise ValueError(f"{field_name} exceeds {limit} characters")
    return cleaned or None


def clean_hashtags(value: Any) -> list[str]:
    """Hashtags as NIP-24 ``t`` values: no leading '#', lowercased, unique."""
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(tag, str) for tag in value):
        raise ValueError("hashtags must be a list of strings")
    out: list[str] = []
    for tag in value:
        cleaned = tag.strip().lstrip("#").strip().lower()
        if not cleaned:
            continue
        if len(cleaned) > _HASHTAG_MAX or any(ch.isspace() for ch in cleaned):
            raise ValueError(f"hashtag {tag!r} must be one word of at most {_HASHTAG_MAX} characters")
        if cleaned not in out:
            out.append(cleaned)
    if len(out) > _HASHTAGS_MAX:
        raise ValueError(f"at most {_HASHTAGS_MAX} hashtags")
    return out


def clean_kind(value: Any) -> int:
    if value is None:
        return int(KIND_TEXT_NOTE)
    if isinstance(value, bool) or value not in KINDS:
        raise ValueError(f"nostr kind must be one of {list(KINDS)}")
    return int(value)


def channels_of(doc: Any) -> Channels:
    """The channels a stored doc asks for. Raises on a malformed ``channels``."""
    raw = doc.get("channels") if isinstance(doc, dict) else None
    if raw is None:
        return Channels()
    if not isinstance(raw, dict) or set(raw) - {"x", "nostr"}:
        raise ValueError('channels must be an object like {"x": true, "nostr": true}')
    if not all(isinstance(raw.get(k, False), bool) for k in ("x", "nostr")):
        raise ValueError("channels.x and channels.nostr must be booleans")
    channels = Channels(x=bool(raw.get("x", False)), nostr=bool(raw.get("nostr", False)))
    if not (channels.x or channels.nostr):
        raise ValueError("channels must enable at least one of x or nostr")
    return channels


def _imeta(value: Any) -> dict[str, str] | None:
    """NIP-92 image metadata stored on ``doc.nostr.imeta``. Raises if malformed."""
    if value is None or value == "":
        return None
    if not isinstance(value, dict):
        raise ValueError("nostr.imeta must be an object")
    unknown = set(value) - set(_IMETA_FIELDS)
    if unknown:
        raise ValueError(f"unknown nostr.imeta keys: {sorted(unknown)}")
    url = _url(value.get("url"), "nostr.imeta.url")
    if not url:
        raise ValueError("nostr.imeta.url is required")
    out: dict[str, str] = {"url": url}
    for key in ("m", "x", "size", "dim", "alt"):
        raw = value.get(key)
        if raw is None or raw == "":
            continue
        if not isinstance(raw, str):
            raise ValueError(f"nostr.imeta.{key} must be a string")
        cleaned = raw.strip()
        if cleaned:
            out[key] = cleaned
    return out


def options_of(doc: Any) -> dict[str, Any]:
    """The doc's Nostr presentation, validated. Raises on malformed options."""
    raw = doc.get("nostr") if isinstance(doc, dict) else None
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("doc.nostr must be an object")
    unknown = set(raw) - _OPTION_KEYS
    if unknown:
        raise ValueError(f"unknown doc.nostr keys: {sorted(unknown)}")
    return {
        "kind": clean_kind(raw.get("kind")),
        "title": _text(raw.get("title"), "nostr.title", _TITLE_MAX),
        "summary": _text(raw.get("summary"), "nostr.summary", _SUMMARY_MAX),
        "teaser": _text(raw.get("teaser"), "nostr.teaser", _TEASER_MAX),
        "hashtags": clean_hashtags(raw.get("hashtags")),
        "image": _url(raw.get("image"), "nostr.image"),
        "canonical_url": _url(raw.get("canonical_url"), "nostr.canonical_url"),
        "d": _text(raw.get("d"), "nostr.d", _D_MAX),
        "imeta": _imeta(raw.get("imeta")),
    }


def validate_doc(doc: Any) -> None:
    """Refuse a doc whose ``channels`` or ``nostr`` the publisher could not honor."""
    channels_of(doc)
    options_of(doc)


def title_for(text: str, explicit: str | None) -> str:
    """An article title: the explicit one, else the body's first line, bounded."""
    if explicit:
        return explicit
    first = next((line.strip().lstrip("#").strip() for line in text.splitlines() if line.strip()), "")
    return (first[: _TITLE_MAX - 1] + "…") if len(first) > _TITLE_MAX else (first or "Untitled")


# -- publishing --------------------------------------------------------------------

def _pointer_relays(signer: AgentSigner) -> list[str]:
    return list(signer.relays[:_POINTER_RELAYS])


async def publish_note(
    signer: AgentSigner,
    content: str,
    *,
    hashtags: Sequence[str] = (),
    image_urls: Sequence[str] = (),
    reply_to_event_id: str | None = None,
    root_event_id: str | None = None,
    reply_to_pubkey: str | None = None,
    relay_hint: str | None = None,
    imeta: Sequence[Any] | None = None,
    extra_p_tags: Sequence[Sequence[str]] | None = None,
) -> dict[str, Any]:
    """Sign a kind-1 note as the agent and fan it out to the agent's relays.

    ``success`` is whether at least one relay accepted it; every relay's answer
    is in ``note.relays`` and the first-party relay's in ``first_party_relay``.
    NIP-10 reply tags are attached when ``reply_to_event_id`` is set.
    ``image_urls`` still become ``r`` tags; ``imeta`` adds NIP-92 metadata.
    Readable ``nostr:npub1…`` / ``nostr:nprofile1…`` mentions become ``p`` tags,
    merged with ``extra_p_tags`` (the parent's ``p`` tags on a reply).
    """
    skip = [reply_to_pubkey] if reply_to_pubkey else []
    p_tags = merge_p_tags(mention_p_tags(content), extra_p_tags or (), skip=skip)
    event = build_note_event(
        signer.secret_hex, content, hashtags=list(hashtags), image_urls=list(image_urls),
        imeta=list(imeta) if imeta else None,
        reply_to_event_id=reply_to_event_id, root_event_id=root_event_id,
        reply_to_pubkey=reply_to_pubkey, relay_hint=relay_hint,
        extra_tags=p_tags or None,
    )
    report = await publish_event(event, list(signer.relays))
    return {
        "success": report.any_ok,
        "kind": KIND_TEXT_NOTE,
        "author_npub": signer.agent_npub,
        "event_id": report.event_id,
        "nevent": encode_nevent(report.event_id, _pointer_relays(signer), signer.pubkey_hex, KIND_TEXT_NOTE),
        "naddr": None,
        "note": report_dict(report),
        "first_party_relay": first_party_status(report, signer.pubkey_hex),
    }


def _teaser_text(teaser: str | None, summary: str | None, title: str, naddr: str,
                 canonical_url: str | None) -> str:
    lead = teaser or summary or title
    tail = f"\n{canonical_url}" if canonical_url else ""
    return f"{lead}\n\nnostr:{naddr}{tail}"


async def publish_article(
    signer: AgentSigner,
    *,
    identifier: str,
    title: str,
    markdown: str,
    summary: str | None = None,
    teaser: str | None = None,
    hashtags: Sequence[str] = (),
    image: str | None = None,
    canonical_url: str | None = None,
    published_at: int | None = None,
) -> dict[str, Any]:
    """Publish a NIP-23 article and its kind-1 teaser, both signed by the agent.

    The article goes first; the teaser only once some relay holds the article,
    so a teaser never points at nothing. ``identifier`` is the ``d`` tag — the
    same one replaces the article in place. ``published_at`` is the FIRST
    publish (NIP-23 keeps it across edits); it defaults to now.

    ``success`` is whether the article reached at least one relay. A teaser
    that reached none is reported under ``teaser`` without failing the article.
    """
    first_published = int(published_at if published_at is not None else time.time())
    extra = ([["r", canonical_url]] if canonical_url else []) + mention_p_tags(markdown)
    article = build_article_event(
        signer.secret_hex, identifier, title, markdown,
        summary=summary, image=image, published_at=first_published,
        hashtags=list(hashtags), extra_tags=extra or None,
    )
    article_report = await publish_event(article, list(signer.relays))
    naddr = encode_naddr(identifier, signer.pubkey_hex, KIND_LONG_FORM, _pointer_relays(signer))
    result: dict[str, Any] = {
        "success": article_report.any_ok,
        "kind": KIND_LONG_FORM,
        "author_npub": signer.agent_npub,
        "event_id": article_report.event_id,
        "naddr": naddr,
        "identifier": identifier,
        "published_at": first_published,
        "article": report_dict(article_report),
        "first_party_relay": first_party_status(article_report, signer.pubkey_hex),
    }
    if not article_report.any_ok:
        result["teaser"] = None
        result["nevent"] = None
        return result

    address = f"{KIND_LONG_FORM}:{signer.pubkey_hex}:{identifier}"
    teaser_body = _teaser_text(teaser, summary, title, naddr, canonical_url)
    teaser_tags = (
        [["a", address, signer.relays[0]]]
        + ([["r", canonical_url]] if canonical_url else [])
        + mention_p_tags(teaser_body)
    )
    teaser_event = build_note_event(
        signer.secret_hex,
        teaser_body,
        hashtags=list(hashtags),
        extra_tags=teaser_tags,
    )
    teaser_report = await publish_event(teaser_event, list(signer.relays))
    nevent = encode_nevent(
        teaser_report.event_id, _pointer_relays(signer), signer.pubkey_hex, KIND_TEXT_NOTE,
    )
    result["nevent"] = nevent
    result["teaser"] = {"nevent": nevent, **report_dict(teaser_report)}
    return result


async def publish(
    signer: AgentSigner,
    text: str,
    options: dict[str, Any],
    *,
    identifier: str,
    published_at: int | None = None,
    reply_to: str | None = None,
) -> dict[str, Any]:
    """Publish ``text`` in the shape ``options`` (from :func:`options_of`) asks for.

    ``identifier`` is the article ``d`` tag unless the options name one. A note
    carries the canonical URL in its text, since a kind-1 has nowhere else a
    client shows it. ``reply_to`` (kind 1 only) fetches the parent and threads
    the note as a NIP-10 reply.
    """
    if reply_to and options["kind"] == KIND_LONG_FORM:
        raise ValueError("reply_to is only valid for kind-1 notes")
    if options["kind"] == KIND_LONG_FORM:
        return await publish_article(
            signer,
            identifier=options["d"] or identifier,
            title=title_for(text, options["title"]),
            markdown=text,
            summary=options["summary"],
            teaser=options["teaser"],
            hashtags=options["hashtags"],
            image=options["image"],
            canonical_url=options["canonical_url"],
            published_at=published_at,
        )
    canonical = options["canonical_url"]
    content = f"{text}\n\n{canonical}" if canonical and canonical not in text else text
    imeta = [options["imeta"]] if options.get("imeta") else None
    image_urls = [options["image"]] if options["image"] else []
    if not image_urls and options.get("imeta"):
        image_urls = [options["imeta"]["url"]]
    reply_kwargs: dict[str, Any] = {}
    if reply_to:
        resolved = await resolve_reply(signer, reply_to)
        reply_kwargs = {
            "reply_to_event_id": resolved.parent_id,
            "root_event_id": resolved.root_id,
            "reply_to_pubkey": resolved.parent_author,
            "relay_hint": resolved.relay_hint,
            "extra_p_tags": [list(tag) for tag in resolved.parent_p_tags],
        }
    return await publish_note(
        signer, content,
        hashtags=options["hashtags"],
        image_urls=image_urls,
        imeta=imeta,
        **reply_kwargs,
    )


def main_relays(result: dict[str, Any]) -> list[dict[str, Any]]:
    """The per-relay answers for a publish's main event (article, else note)."""
    report = result.get("article") or result.get("note") or {}
    return list(report.get("relays") or [])
