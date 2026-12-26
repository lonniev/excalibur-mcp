"""Nostr follower and following counts from kind-3 contact lists.

The patron's posts on Nostr are signed by their agent key, so the counts
that belong on a Nostr performance view are that agent's: following is the
``p`` tags on the agent's newest kind-3, followers are the unique authors
whose newest kind-3 still tags the agent. Relays are best-effort — a timeout
or a dead relay is a miss, never a failed harvest — and a relay set that
never answers leaves the count unknown rather than zero.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from excalibur_mcp.db import nostr_agents as agents_db
from excalibur_mcp.nostr_agent import publish_relays
from excalibur_mcp.nostr_query import query_events_paged, query_relays, unique_relays

logger = logging.getLogger(__name__)

KIND_CONTACT_LIST = 3
FOLLOWING_QUERY_LIMIT = 8
FOLLOWER_PAGE_SIZE = 500
FOLLOWER_MAX_PAGES = 16
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _hex_pubkey(value: object) -> str | None:
    raw = str(value or "").strip().lower()
    return raw if _HEX64.fullmatch(raw) else None


def contact_pubkeys(event: dict[str, Any]) -> set[str]:
    """Unique 32-byte ``p`` tags on a contact list."""
    out: set[str] = set()
    for tag in event.get("tags") or []:
        if isinstance(tag, list) and tag and tag[0] == "p" and len(tag) >= 2:
            pk = _hex_pubkey(tag[1])
            if pk:
                out.add(pk)
    return out


def newest_contact_lists(events: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Newest kind-3 per author. Older copies from lagging relays lose."""
    best: dict[str, dict[str, Any]] = {}
    for ev in events:
        if not isinstance(ev, dict) or ev.get("kind") != KIND_CONTACT_LIST:
            continue
        author = _hex_pubkey(ev.get("pubkey"))
        if author is None:
            continue
        prev = best.get(author)
        created = ev.get("created_at")
        ts = created if isinstance(created, int) else 0
        prev_created = prev.get("created_at") if prev is not None else None
        prev_ts = prev_created if isinstance(prev_created, int) else -1
        if prev is None or ts >= prev_ts:
            best[author] = ev
    return best


def following_count_from_events(events: list[dict[str, Any]], pubkey_hex: str) -> int:
    """How many distinct accounts ``pubkey_hex`` currently follows.

    No kind-3 is zero follows, not unknown — unknown is reserved for a relay
    set that never answered.
    """
    pubkey = _hex_pubkey(pubkey_hex)
    if pubkey is None:
        return 0
    newest = newest_contact_lists(events).get(pubkey)
    if newest is None:
        return 0
    follows = contact_pubkeys(newest)
    follows.discard(pubkey)
    return len(follows)


def follower_count_from_events(events: list[dict[str, Any]], pubkey_hex: str) -> int:
    """How many distinct authors currently list ``pubkey_hex`` in kind-3."""
    pubkey = _hex_pubkey(pubkey_hex)
    if pubkey is None:
        return 0
    n = 0
    for author, ev in newest_contact_lists(events).items():
        if author == pubkey:
            continue
        if pubkey in contact_pubkeys(ev):
            n += 1
    return n


async def harvest_follow_counts(
    pubkey_hex: str, relays: list[str]
) -> dict[str, int | None]:
    """Read following + followers for one pubkey. Never raises."""
    pubkey = _hex_pubkey(pubkey_hex)
    urls = unique_relays(relays)
    empty: dict[str, int | None] = {"followers_count": None, "following_count": None}
    if pubkey is None or not urls:
        return empty
    following: int | None = None
    followers: int | None = None
    try:
        following_report = await query_relays(
            [{"kinds": [KIND_CONTACT_LIST], "authors": [pubkey], "limit": FOLLOWING_QUERY_LIMIT}],
            urls,
        )
        if following_report.responded:
            following = following_count_from_events(following_report.events, pubkey)
    except Exception:  # noqa: BLE001 — a miss leaves following unknown
        logger.exception("nostr followers: following lookup failed for %s", pubkey[:16])
    try:
        follower_report = await query_events_paged(
            {"kinds": [KIND_CONTACT_LIST], "#p": [pubkey]},
            urls,
            page_size=FOLLOWER_PAGE_SIZE,
            max_pages=FOLLOWER_MAX_PAGES,
        )
        if follower_report.responded:
            followers = follower_count_from_events(follower_report.events, pubkey)
    except Exception:  # noqa: BLE001 — a miss leaves followers unknown
        logger.exception("nostr followers: follower lookup failed for %s", pubkey[:16])
    return {"followers_count": followers, "following_count": following}


async def lookup_agent_follow_counts(npub: str) -> dict[str, int | None]:
    """Harvest the patron's Nostr agent counts. No agent → unknown counts."""
    empty: dict[str, int | None] = {"followers_count": None, "following_count": None}
    if not npub:
        return empty
    try:
        agent = await agents_db.get_agent(npub)
    except Exception:  # noqa: BLE001
        logger.exception("nostr followers: agent lookup failed for %s", npub[:16])
        return empty
    pubkey = _hex_pubkey((agent or {}).get("pubkey_hex"))
    if pubkey is None:
        return empty
    extra = list((agent or {}).get("relays") or [])
    try:
        relays = await publish_relays(extra)
    except Exception:  # noqa: BLE001
        logger.exception("nostr followers: relay list failed for %s", npub[:16])
        relays = unique_relays(extra)
    return await harvest_follow_counts(pubkey, relays)
