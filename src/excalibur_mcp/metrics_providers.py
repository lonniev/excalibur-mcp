"""Channel metrics providers — X stays intact; Nostr counts relay events.

``XMetricsProvider`` wraps the existing tweet-metrics fetch. ``NostrMetricsProvider``
queries relays for reactions, reposts, replies, and zap receipts that reference
a sent post's ``nostr_event_id`` (and ``#a`` for a kind-30023 ``nostr_naddr``).
"""

from __future__ import annotations

import logging
from typing import Any, Protocol

from excalibur_mcp.bolt11 import bolt11_amount_sats
from excalibur_mcp.channels import CHANNEL_NOSTR, CHANNEL_X
from excalibur_mcp.nostr_agent import FIRST_PARTY_RELAY, publish_relays
from excalibur_mcp.nostr_query import query_relays, unique_relays

logger = logging.getLogger(__name__)

KIND_REPLY = 1
KIND_REPOST = 6
KIND_REACTION = 7
KIND_GENERIC_REPOST = 16
KIND_ZAP_RECEIPT = 9735

# Common zap-provider relays. ``wss://relay.nostr.band`` stays off this list:
# it was removed from relays.json on 2026-12-23 after failing the TLS handshake.
ZAP_PROVIDER_RELAYS: tuple[str, ...] = (
    "wss://yabu.me",
    "wss://nostr.data.haus",
)


class MetricsProvider(Protocol):
    channel: str

    async def harvest(self, job: dict[str, Any]) -> dict[str, Any]:
        """Return a snapshot payload for ``insert_snapshot``."""


def _tag_values(event: dict[str, Any], name: str) -> list[str]:
    out: list[str] = []
    for tag in event.get("tags") or []:
        if isinstance(tag, list) and tag and tag[0] == name and len(tag) >= 2:
            val = str(tag[1] or "").strip()
            if val:
                out.append(val)
    return out


def _references(event: dict[str, Any], *, event_id: str | None, a_tag: str | None) -> bool:
    if event_id and event_id in _tag_values(event, "e"):
        return True
    if a_tag and a_tag in _tag_values(event, "a"):
        return True
    return False


def a_tag_from_naddr(naddr: str | None) -> str | None:
    """NIP-01 ``a`` coordinate ``kind:pubkey:d`` from a stored naddr."""
    if not naddr:
        return None
    try:
        from tollbooth.nostr_publish import decode_naddr

        decoded = decode_naddr(str(naddr))
    except Exception:  # noqa: BLE001
        return None
    if not decoded.pubkey or decoded.kind is None or decoded.identifier is None:
        return None
    return f"{int(decoded.kind)}:{decoded.pubkey}:{decoded.identifier}"


def zap_sats_from_receipt(event: dict[str, Any]) -> int:
    """Sats paid, from the receipt's ``bolt11`` tag. Unknown → 0 (count still stands)."""
    for invoice in _tag_values(event, "bolt11"):
        sats = bolt11_amount_sats(invoice)
        if sats is not None:
            return sats
    return 0


def tally_nostr_events(
    events: list[dict[str, Any]],
    *,
    event_id: str | None,
    a_tag: str | None,
) -> dict[str, Any]:
    """Count unique referenced events into the unified snapshot fields."""
    reactions = 0
    replies = 0
    reposts = 0
    zaps_count = 0
    zaps_sats = 0
    kept: list[dict[str, Any]] = []
    for ev in events:
        if not _references(ev, event_id=event_id, a_tag=a_tag):
            continue
        kind = ev.get("kind")
        kept.append({"id": ev.get("id"), "kind": kind, "pubkey": ev.get("pubkey")})
        if kind == KIND_REACTION:
            reactions += 1
        elif kind == KIND_REPLY:
            replies += 1
        elif kind in (KIND_REPOST, KIND_GENERIC_REPOST):
            reposts += 1
        elif kind == KIND_ZAP_RECEIPT:
            zaps_count += 1
            zaps_sats += zap_sats_from_receipt(ev)
    return {
        "impressions": None,
        "likes": reactions,
        "reactions": reactions,
        "replies": replies,
        "reposts": reposts,
        "quotes": None,
        "bookmarks": None,
        "url_link_clicks": None,
        "user_profile_clicks": None,
        "zaps_count": zaps_count,
        "zaps_sats": zaps_sats,
        "raw": {"events": kept, "event_id": event_id, "a_tag": a_tag},
    }


def nostr_filters(*, event_id: str | None, a_tag: str | None) -> list[dict[str, Any]]:
    kinds = [KIND_REPLY, KIND_REPOST, KIND_REACTION, KIND_GENERIC_REPOST, KIND_ZAP_RECEIPT]
    filters: list[dict[str, Any]] = []
    if event_id:
        filters.append({"kinds": kinds, "#e": [event_id], "limit": 500})
    if a_tag:
        filters.append({"kinds": kinds, "#a": [a_tag], "limit": 500})
    return filters


def _relays_from_post(post: dict[str, Any] | None) -> list[str]:
    raw = (post or {}).get("nostr_relays")
    if isinstance(raw, str):
        import json

        try:
            raw = json.loads(raw)
        except (TypeError, ValueError):
            raw = []
    urls: list[str] = []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, str):
                urls.append(item)
            elif isinstance(item, dict) and item.get("relay"):
                urls.append(str(item["relay"]))
    return urls


class XMetricsProvider:
    channel = CHANNEL_X

    def __init__(self, client: Any):
        self._client = client

    async def harvest(self, job: dict[str, Any]) -> dict[str, Any]:
        tweet_id = job.get("tweet_id") or job.get("native_id")
        metrics = await self._client.get_tweet_metrics(tweet_id)
        return {
            "tweet_id": tweet_id,
            "native_id": tweet_id,
            "channel": CHANNEL_X,
            "impressions": metrics.get("impressions"),
            "likes": metrics.get("likes"),
            "reactions": None,
            "replies": metrics.get("replies"),
            "reposts": metrics.get("reposts"),
            "quotes": metrics.get("quotes"),
            "bookmarks": metrics.get("bookmarks"),
            "url_link_clicks": metrics.get("url_link_clicks"),
            "user_profile_clicks": metrics.get("user_profile_clicks"),
            "zaps_count": None,
            "zaps_sats": None,
            "raw": metrics.get("raw"),
        }


class NostrMetricsProvider:
    channel = CHANNEL_NOSTR

    async def harvest(self, job: dict[str, Any]) -> dict[str, Any]:
        from excalibur_mcp.db import nostr_agents as agents_db
        from excalibur_mcp.db import posts as posts_db

        npub = str(job.get("npub") or "")
        post_id = str(job.get("post_id") or "")
        post = await posts_db.get_post(npub, post_id) if npub and post_id else None
        event_id = (
            (post or {}).get("nostr_event_id")
            or job.get("native_id")
        )
        naddr = (post or {}).get("nostr_naddr")
        event_id = str(event_id).strip() if event_id else None
        naddr = str(naddr).strip() if naddr else None
        if event_id and event_id.startswith("naddr"):
            naddr = naddr or event_id
            event_id = None
        a_tag = a_tag_from_naddr(naddr)
        if not event_id and not a_tag:
            raise RuntimeError("nostr_native_id_missing")

        agent = await agents_db.get_agent(npub) if npub else None
        extra = list((agent or {}).get("relays") or [])
        registry = await publish_relays(extra)
        relays = unique_relays(
            [FIRST_PARTY_RELAY],
            extra,
            _relays_from_post(post),
            registry,
            ZAP_PROVIDER_RELAYS,
        )
        report = await query_relays(nostr_filters(event_id=event_id, a_tag=a_tag), relays)
        tallied = tally_nostr_events(report.events, event_id=event_id, a_tag=a_tag)
        raw = dict(tallied.get("raw") or {})
        raw["relays_queried"] = list(report.queried)
        raw["relays_responded"] = list(report.responded)
        raw["relays_missed"] = list(report.missed)
        tallied["raw"] = raw
        native = event_id or naddr
        return {
            "tweet_id": None,
            "native_id": native,
            "channel": CHANNEL_NOSTR,
            **tallied,
        }


def engagement_of(row: dict[str, Any]) -> int | None:
    """Nostr engagement units: reactions + replies + reposts + zaps.

    ``None`` when every component is missing, so a blank snapshot is not a zero.
    """
    keys = ("reactions", "likes", "replies", "reposts", "zaps_count")
    if all(row.get(k) is None for k in keys):
        return None
    reactions = row.get("reactions")
    if reactions is None:
        reactions = row.get("likes")
    total = 0
    for value in (reactions, row.get("replies"), row.get("reposts"), row.get("zaps_count")):
        try:
            total += int(value or 0)
        except (TypeError, ValueError):
            continue
    return total
