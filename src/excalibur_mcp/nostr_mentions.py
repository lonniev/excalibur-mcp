"""NIP-21 mentions and NIP-10 reply threading for agent-signed notes.

A kind-1 note that names ``nostr:npub1…`` or ``nostr:nprofile1…`` has to carry
a matching ``p`` tag or the mentioned pubkey is never notified. A reply has to
carry marked ``e`` tags and the parent's ``p`` tags, which means fetching the
parent first: hex or an ``nevent`` alone cannot say whether that parent is
itself a reply, so a missing parent is a refused publish rather than a guess
that treats the parent as the thread root.

Bech32 decoding uses the wheel (``npub_to_hex``, ``decode_nevent``) and
pynostr's bech32 codec already in the dependency tree. Root resolution reuses
``conversation_scoring.nostr_thread_ids``. Parent fetch reuses
``nostr_query.query_events``.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from tollbooth.nostr_publish import NostrPublishError, decode_nevent
from tollbooth.npub import npub_to_hex

from excalibur_mcp.conversation_scoring import nostr_thread_ids
from excalibur_mcp.nostr_agent import FIRST_PARTY_RELAY, AgentSigner
from excalibur_mcp.nostr_query import query_events, unique_relays

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
# NIP-21 ``nostr:`` URIs. The bech32 body is checked by the decoder; a match
# that does not decode is left in the text and simply not tagged.
_MENTION = re.compile(r"nostr:((?:npub|nprofile)1[02-9ac-hj-np-z]+)", re.IGNORECASE)
_TLV_SPECIAL = 0
_TLV_RELAY = 1


class ReplyParentUnavailableError(ValueError):
    """The parent event could not be read, so a NIP-10 reply cannot be built."""


@dataclass(frozen=True, slots=True)
class ReplyTarget:
    """A decoded ``reply_to`` pointer: event id plus any relay/author hints."""

    event_id: str
    relays: tuple[str, ...] = ()
    author: str | None = None


@dataclass(frozen=True, slots=True)
class ResolvedReply:
    """NIP-10 fields for a reply whose parent event was fetched."""

    parent_id: str
    root_id: str
    parent_author: str
    relay_hint: str
    parent_p_tags: tuple[tuple[str, ...], ...]


def _hex64(value: Any) -> str | None:
    text = str(value or "").strip().lower()
    return text if _HEX64.fullmatch(text) else None


def _clean_relay(value: Any) -> str | None:
    url = str(value or "").strip()
    if url.startswith(("wss://", "ws://")) and " " not in url:
        return url.rstrip("/")
    return None


def _bech32_payload(text: str, hrp: str) -> bytes | None:
    """The 8-bit payload of a bech32 NIP-19 string, or ``None`` if unreadable."""
    from pynostr.bech32 import Encoding, bech32_decode, convertbits  # type: ignore[import-untyped]

    try:
        got_hrp, data, spec = bech32_decode(text)
    except Exception:  # noqa: BLE001 — a malformed mention is skipped, not raised
        return None
    if got_hrp != hrp or data is None or spec != Encoding.BECH32:
        return None
    raw = convertbits(data, 5, 8, pad=False)
    if raw is None:
        return None
    return bytes(raw)


def _tlv_items(payload: bytes) -> list[tuple[int, bytes]] | None:
    items: list[tuple[int, bytes]] = []
    i = 0
    while i < len(payload):
        if i + 2 > len(payload):
            return None
        typ = payload[i]
        length = payload[i + 1]
        start = i + 2
        end = start + length
        if end > len(payload):
            return None
        items.append((typ, payload[start:end]))
        i = end
    return items


def decode_nprofile(nprofile: str) -> tuple[str, str | None] | None:
    """``(pubkey_hex, first_clean_relay_or_None)`` from an ``nprofile1…``, else ``None``."""
    payload = _bech32_payload(nprofile.lower(), "nprofile")
    if payload is None:
        return None
    items = _tlv_items(payload)
    if not items:
        return None
    pubkey: str | None = None
    relay: str | None = None
    for typ, value in items:
        if typ == _TLV_SPECIAL and pubkey is None:
            if len(value) != 32:
                return None
            pubkey = value.hex()
        elif typ == _TLV_RELAY and relay is None:
            try:
                relay = _clean_relay(value.decode("ascii"))
            except UnicodeDecodeError:
                relay = None
    if pubkey is None:
        return None
    return pubkey, relay


def decode_note(note: str) -> str | None:
    """The 32-byte event id of a ``note1…``, or ``None`` if unreadable."""
    payload = _bech32_payload(note.lower(), "note")
    if payload is None or len(payload) != 32:
        return None
    return payload.hex()


def mention_p_tags(content: str) -> list[list[str]]:
    """``p`` tags for every readable NIP-21 npub/nprofile mention, first wins.

    Malformed bech32 is ignored. An nprofile's first clean relay hint becomes
    the tag's third element when present.
    """
    tags: list[list[str]] = []
    seen: set[str] = set()
    for match in _MENTION.finditer(content or ""):
        entity = match.group(1)
        lowered = entity.lower()
        pubkey: str | None = None
        relay: str | None = None
        if lowered.startswith("npub1"):
            try:
                pubkey = _hex64(npub_to_hex(lowered))
            except (TypeError, ValueError):
                pubkey = None
        elif lowered.startswith("nprofile1"):
            decoded = decode_nprofile(lowered)
            if decoded is not None:
                pubkey, relay = decoded
                pubkey = _hex64(pubkey)
        if not pubkey or pubkey in seen:
            continue
        seen.add(pubkey)
        tags.append(["p", pubkey, relay] if relay else ["p", pubkey])
    return tags


def merge_p_tags(
    *groups: Iterable[Sequence[str]],
    skip: Iterable[str] = (),
) -> list[list[str]]:
    """Deduped ``p`` tags, first occurrence wins, ``skip`` pubkeys omitted."""
    skipped = {h for h in (_hex64(item) for item in skip) if h}
    seen: set[str] = set()
    out: list[list[str]] = []
    for group in groups:
        for tag in group:
            if not tag or tag[0] != "p" or len(tag) < 2:
                continue
            pubkey = _hex64(tag[1])
            if not pubkey or pubkey in skipped or pubkey in seen:
                continue
            seen.add(pubkey)
            relay = _clean_relay(tag[2]) if len(tag) >= 3 else None
            out.append(["p", pubkey, relay] if relay else ["p", pubkey])
    return out


def parent_p_tags(event: dict[str, Any], *, exclude: Iterable[str] = ()) -> list[list[str]]:
    """The parent's ``p`` tags, hex-normalised, minus ``exclude`` (the agent's own key)."""
    tags: list[list[str]] = []
    for tag in event.get("tags") or []:
        if isinstance(tag, list) and tag and tag[0] == "p":
            tags.append([str(part) for part in tag])
    return merge_p_tags(tags, skip=exclude)


def decode_reply_target(value: str) -> ReplyTarget:
    """A ``note1…``, ``nevent1…``, or 64-char hex event id. Optional ``nostr:`` prefix.

    Raises ``ValueError`` when the pointer cannot be read.
    """
    raw = str(value or "").strip()
    if raw.lower().startswith("nostr:"):
        raw = raw[6:].strip()
    if not raw:
        raise ValueError("reply_to is empty")
    hex_id = _hex64(raw)
    if hex_id:
        return ReplyTarget(event_id=hex_id)
    lowered = raw.lower()
    if lowered.startswith("note1"):
        event_id = decode_note(lowered)
        if event_id is None:
            raise ValueError(f"reply_to is not a readable note1 pointer: {value!r}")
        return ReplyTarget(event_id=event_id)
    if lowered.startswith("nevent1"):
        try:
            pointer = decode_nevent(raw)
        except (NostrPublishError, ValueError, TypeError) as exc:
            raise ValueError(f"reply_to is not a readable nevent1 pointer: {value!r}") from exc
        relays = tuple(url for url in (_clean_relay(item) for item in pointer.relays) if url)
        return ReplyTarget(event_id=pointer.event_id, relays=relays, author=_hex64(pointer.author))
    raise ValueError(
        "reply_to must be a note1…, nevent1…, or 64-character hex event id"
    )


def reply_lookup_relays(target: ReplyTarget, signer: AgentSigner) -> list[str]:
    """Nevent hints, then the agent's relays, then the first-party relay."""
    return unique_relays(target.relays, signer.relays, (FIRST_PARTY_RELAY,))


async def resolve_reply(signer: AgentSigner, reply_to: str) -> ResolvedReply:
    """Fetch the parent and build NIP-10 reply fields.

    The parent MUST be readable: without it we cannot tell a top-level note
    from a reply, cannot name the parent author, and cannot carry the parent's
    ``p`` tags. Hex or an nevent is not enough to post a well-formed reply, so
    a miss raises :class:`ReplyParentUnavailableError`.
    """
    target = decode_reply_target(reply_to)
    relays = reply_lookup_relays(target, signer)
    events = await query_events([{"ids": [target.event_id]}], relays)
    parent = next(
        (ev for ev in events if _hex64(ev.get("id")) == target.event_id),
        None,
    )
    if parent is None:
        raise ReplyParentUnavailableError(
            f"Could not fetch the Nostr event {target.event_id} to reply to. "
            "A NIP-10 reply needs the parent event so the thread root, parent "
            "author, and parent p tags can be read; posting without it would "
            "guess the parent as the root. Check reply_to and that the event "
            "is on the agent's relays or wss://relay.tollbooth-dpyc.org."
        )
    author = _hex64(parent.get("pubkey"))
    if not author:
        raise ReplyParentUnavailableError(
            f"The Nostr event {target.event_id} has no readable author pubkey, "
            "so a NIP-10 reply cannot p-tag the parent."
        )
    _eid, thread, is_reply = nostr_thread_ids(parent)
    root_id = thread if is_reply and thread else target.event_id
    hint = (
        (target.relays[0] if target.relays else None)
        or (signer.relays[0] if signer.relays else None)
        or FIRST_PARTY_RELAY
    )
    carried = parent_p_tags(parent, exclude=(signer.pubkey_hex, author))
    return ResolvedReply(
        parent_id=target.event_id,
        root_id=root_id,
        parent_author=author,
        relay_hint=hint,
        parent_p_tags=tuple(tuple(tag) for tag in carried),
    )
