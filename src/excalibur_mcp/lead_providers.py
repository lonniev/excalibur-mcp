"""Channel lead providers — Nostr is primary; X search stays intact.

``NostrLeadProvider`` reads public notes from the patron's publish relays
(first-party + agent + DPYC registry) and optional NIP-50 search relays.
``XLeadProvider`` wraps the existing recent-search, query composition, and
X scoring path. Neither provider stores operator secrets or a new npub table:
Nostr signing later uses the patron's provisioned ``nostr_agents`` row.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from typing import Any, Protocol

from excalibur_mcp import conversation_scoring as scoring
from excalibur_mcp import query_grammar
from excalibur_mcp.channels import CHANNEL_NOSTR, CHANNEL_X
from excalibur_mcp.nostr_agent import FIRST_PARTY_RELAY, publish_relays
from excalibur_mcp.nostr_query import query_events, unique_relays

logger = logging.getLogger(__name__)

# Well-known public relays that advertise NIP-50 search. Timeouts and errors
# on any one relay are empty answers, same as ``nostr_query``.
PUBLIC_SEARCH_RELAYS: tuple[str, ...] = (
    "wss://relay.nostr.band",
    "wss://search.nos.today",
)

KIND_NOTE = 1
KIND_PROFILE = 0
KIND_REACTION = 7
KIND_ZAP = 9735
_TEXT_MAX = 1000
_PROFILE_BATCH = 50
_ACTIVITY_CAP = 40


class LeadProvider(Protocol):
    channel: str

    async def search(self, **kwargs: Any) -> dict[str, Any]:
        """Return ``{rows, posts_read, truncated_reason, ...}`` for one run."""


def _hex_pubkey(npub: str) -> str:
    if not npub:
        return ""
    try:
        from tollbooth.npub import npub_to_hex

        return str(npub_to_hex(npub)).lower()
    except Exception:  # noqa: BLE001
        return ""


def _npub_of(pubkey_hex: str) -> str:
    try:
        from pynostr.key import PublicKey  # type: ignore[import-untyped]

        return str(PublicKey.from_hex(pubkey_hex).bech32())
    except Exception:  # noqa: BLE001
        return ""


def _tag_values(event: dict[str, Any], name: str) -> list[str]:
    out: list[str] = []
    for tag in event.get("tags") or []:
        if isinstance(tag, list) and tag and tag[0] == name and len(tag) >= 2:
            val = str(tag[1] or "").strip()
            if val:
                out.append(val)
    return out


def parse_profile(event: dict[str, Any] | None) -> dict[str, Any]:
    if not event:
        return {}
    raw = event.get("content") or ""
    try:
        data = json.loads(raw) if isinstance(raw, str) else {}
    except (TypeError, ValueError):
        data = {}
    if not isinstance(data, dict):
        return {}
    bot = data.get("bot")
    return {
        "name": data.get("name"),
        "display_name": data.get("display_name"),
        "about": data.get("about"),
        "picture": data.get("picture"),
        "nip05": data.get("nip05"),
        "lud16": data.get("lud16"),
        "bot": bot is True or str(bot).lower() == "true",
    }


def nip50_filters(query: str, *, limit: int, since: int | None) -> list[dict[str, Any]]:
    search = query_grammar.nip50_search(query) or query
    filt: dict[str, Any] = {"kinds": [KIND_NOTE], "search": search, "limit": limit}
    if since:
        filt["since"] = int(since)
    return [filt]


def fallback_filters(query: str, *, limit: int, since: int | None) -> list[dict[str, Any]]:
    filters: list[dict[str, Any]] = []
    tags = query_grammar.positive_hashtags(query)
    if tags:
        filt: dict[str, Any] = {"kinds": [KIND_NOTE], "#t": tags, "limit": limit}
        if since:
            filt["since"] = int(since)
        filters.append(filt)
    recent: dict[str, Any] = {"kinds": [KIND_NOTE], "limit": min(limit, 100)}
    if since:
        recent["since"] = int(since)
    filters.append(recent)
    return filters


def activity_filters(event_ids: list[str]) -> list[dict[str, Any]]:
    ids = [e for e in event_ids if e]
    if not ids:
        return []
    return [{
        "kinds": [KIND_NOTE, KIND_REACTION, KIND_ZAP],
        "#e": ids[:_ACTIVITY_CAP],
        "limit": 500,
    }]


def profile_filters(pubkeys: list[str]) -> list[dict[str, Any]]:
    keys = [p for p in pubkeys if p]
    if not keys:
        return []
    return [{"kinds": [KIND_PROFILE], "authors": keys[:_PROFILE_BATCH], "limit": len(keys[:_PROFILE_BATCH])}]


async def lead_relays(agent_relays: list[str] | None = None) -> list[str]:
    extra = list(agent_relays or [])
    registry = await publish_relays(extra)
    return unique_relays([FIRST_PARTY_RELAY], extra, registry, PUBLIC_SEARCH_RELAYS)


def _posted_iso(created_at: Any) -> str | None:
    try:
        ts = int(created_at)
    except (TypeError, ValueError):
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def _display_author(profile: dict[str, Any], npub: str) -> str:
    nip05 = str(profile.get("nip05") or "").strip()
    if nip05:
        return nip05
    name = str(profile.get("display_name") or profile.get("name") or "").strip()
    if name:
        return name
    if npub:
        return f"{npub[:10]}…{npub[-6:]}" if len(npub) > 18 else npub
    return "nostr"


class XLeadProvider:
    """Existing X recent-search path, unchanged."""

    channel = CHANNEL_X

    def __init__(self, client: Any):
        self._client = client

    async def search(
        self,
        *,
        query_text: str,
        own_id: str,
        use_defaults: bool,
        max_posts: int,
        since_id: str | None,
        weights: dict[str, int],
        max_posts_floor: int = 10,
    ) -> dict[str, Any]:
        from excalibur_mcp.x_client import XAPIError

        effective = scoring.compose_query(query_grammar.to_x_search(query_text), own_id, use_defaults)
        tweets: list[dict[str, Any]] = []
        users: dict[str, dict[str, Any]] = {}
        posts_read = 0
        pages = 0
        newest_id: str | None = None
        truncated: str | None = None
        next_token: str | None = None
        first_error: Exception | None = None
        while posts_read < max_posts:
            want = max(max_posts_floor, min(100, max_posts - posts_read))
            try:
                page = await self._client.search_recent(
                    effective, max_results=want, next_token=next_token, since_id=since_id,
                )
            except XAPIError as exc:
                if posts_read == 0:
                    first_error = exc
                    break
                truncated = "rate_limited" if exc.status_code == 429 else "upstream_error"
                break
            pages += 1
            posts_read += int(page.get("result_count") or 0)
            tweets.extend(page.get("tweets") or [])
            users.update(page.get("users") or {})
            if newest_id is None and page.get("newest_id"):
                newest_id = str(page["newest_id"])
            next_token = page.get("next_token")
            if not next_token:
                break
        if posts_read >= max_posts and next_token:
            truncated = "max_posts"
        return {
            "effective_query": effective,
            "tweets": tweets,
            "users": users,
            "posts_read": posts_read,
            "pages": pages,
            "newest_id": newest_id,
            "truncated_reason": truncated,
            "first_error": first_error,
        }


class NostrLeadProvider:
    channel = CHANNEL_NOSTR

    async def search(
        self,
        *,
        query_text: str,
        max_posts: int,
        since_ts: int | None,
        weights: dict[str, int],
        exclude_pubkeys: set[str],
        relays: list[str],
        now: datetime | None = None,
    ) -> dict[str, Any]:
        cap = max(10, min(300, int(max_posts)))
        search_relays = unique_relays(relays, PUBLIC_SEARCH_RELAYS)
        events: list[dict[str, Any]] = []
        used_nip50 = False
        if query_grammar.nip50_search(query_text):
            events = await query_events(nip50_filters(query_text, limit=cap, since=since_ts), search_relays)
            used_nip50 = bool(events)
        if not events:
            events = await query_events(
                fallback_filters(query_text, limit=cap, since=since_ts), relays,
            )
        # Deduplicate by event id (query_events already does) and drop self.
        kept_events: list[dict[str, Any]] = []
        skipped_own = 0
        seen: set[str] = set()
        for ev in events:
            eid = str(ev.get("id") or "").lower()
            if not eid or eid in seen:
                continue
            seen.add(eid)
            pubkey = str(ev.get("pubkey") or "").lower()
            if pubkey and pubkey in exclude_pubkeys:
                skipped_own += 1
                continue
            tags = [t.lower() for t in _tag_values(ev, "t")]
            if not query_grammar.matches(
                query_text, str(ev.get("content") or ""), tags,
            ):
                continue
            kept_events.append(ev)
            if len(kept_events) >= cap:
                break

        authors = []
        for ev in kept_events:
            pk = str(ev.get("pubkey") or "").lower()
            if pk and pk not in authors:
                authors.append(pk)
        profiles: dict[str, dict[str, Any]] = {}
        if authors:
            for batch_start in range(0, len(authors), _PROFILE_BATCH):
                batch = authors[batch_start:batch_start + _PROFILE_BATCH]
                metas = await query_events(profile_filters(batch), relays)
                for meta in metas:
                    pk = str(meta.get("pubkey") or "").lower()
                    if pk and pk not in profiles:
                        profiles[pk] = parse_profile(meta)

        activity: dict[str, dict[str, int]] = {str(ev.get("id") or "").lower(): {"replies": 0, "zaps": 0} for ev in kept_events}
        ids = [eid for eid in activity if eid]
        if ids:
            related = await query_events(activity_filters(ids), relays)
            idset = set(ids)
            for rel in related:
                refs = [v.lower() for v in _tag_values(rel, "e")]
                kind = rel.get("kind")
                for ref in refs:
                    if ref not in idset:
                        continue
                    if kind == KIND_NOTE:
                        activity[ref]["replies"] += 1
                    elif kind == KIND_ZAP:
                        activity[ref]["zaps"] += 1

        current = now or datetime.now(timezone.utc)
        best: dict[str, dict[str, Any]] = {}
        newest_ts: int | None = None
        for ev in kept_events:
            eid, thread, is_reply = scoring.nostr_thread_ids(ev)
            pubkey = str(ev.get("pubkey") or "").lower()
            profile = profiles.get(pubkey) or {}
            counts = activity.get(eid) or {"replies": 0, "zaps": 0}
            score, signals = scoring.score_nostr_note(
                ev, profile, query=query_text,
                reply_count=counts["replies"], zap_count=counts["zaps"],
                weights=weights, now=current,
            )
            npub = _npub_of(pubkey)
            try:
                created = int(ev.get("created_at") or 0)
            except (TypeError, ValueError):
                created = 0
            if created and (newest_ts is None or created > newest_ts):
                newest_ts = created
            tags = _tag_values(ev, "t")
            row = {
                "query_text": query_text,
                "conversation_id": thread or eid,
                "tweet_id": None,
                "native_id": eid,
                "native_thread_id": thread or eid,
                "channel": CHANNEL_NOSTR,
                "author_id": pubkey,
                "author_username": _display_author(profile, npub),
                "author_followers": None,
                "author_location": None,
                "author_npub": npub or None,
                "author_nip05": (str(profile.get("nip05")).strip() or None) if profile.get("nip05") else None,
                "author_lud16": (str(profile.get("lud16")).strip() or None) if profile.get("lud16") else None,
                "text": str(ev.get("content") or "")[:_TEXT_MAX],
                "posted_at": _posted_iso(ev.get("created_at")),
                "reply_count": counts["replies"],
                "like_count": counts["zaps"],
                "is_reply": is_reply,
                "has_media": bool(re.search(r"https?://\S+\.(?:png|jpe?g|gif|webp)", str(ev.get("content") or ""), re.I)),
                "score": score,
                "signals": signals,
                "hashtags": tags,
            }
            held = best.get(row["conversation_id"])
            if held is None or row["score"] > held["score"]:
                best[row["conversation_id"]] = row

        rows = list(best.values())
        return {
            "rows": rows,
            "posts_read": len(kept_events),
            "pages": 1,
            "skipped_own": skipped_own,
            "skipped_dupe": max(0, len(kept_events) - len(rows)),
            "newest_ts": newest_ts,
            "used_nip50": used_nip50,
            "truncated_reason": "max_posts" if len(events) >= cap else None,
            "effective_query": query_text,
        }


def exclude_pubkeys(*, patron_npub: str, agent_pubkey_hex: str | None) -> set[str]:
    out: set[str] = set()
    patron = _hex_pubkey(patron_npub)
    if patron:
        out.add(patron)
    if agent_pubkey_hex:
        out.add(str(agent_pubkey_hex).lower())
    return out
