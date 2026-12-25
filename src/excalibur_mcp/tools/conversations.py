"""Conversation-lead tool handlers.

Find questioners a patron could answer. Nostr is the default channel: public
notes from relays, scored with Nostr-native signals, replied to by the
patron's eXcalibur Nostr agent. X search, scoring, the 280-character cap, and
the ``x_reply_not_permitted`` fallback stay intact when ``channel="x"``.

Shapes mirror the Snippet tools: the catalog, listing and status tools are
free (proof-gated, npub-scoped) and simply ``raise ValueError`` on bad input;
``find`` is priced, and it refunds explicitly whenever it stops before the
upstream was read.
"""

from __future__ import annotations

import logging
import re
import uuid
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta, timezone
from typing import Any

from excalibur_mcp import conversation_scoring as scoring
from excalibur_mcp.channels import (
    CHANNEL_NOSTR,
    CHANNEL_X,
    PRIMARY_CHANNEL,
    normalize_channel,
    normalize_lead_list_channel,
)
from excalibur_mcp.db import conversations as db
from excalibur_mcp.tools._filters import validate_search

logger = logging.getLogger(__name__)

_NAME_MAX = 120
_TEXT_MAX = 1000
_LOCATION_MAX = 64
MAX_POSTS_FLOOR = 10
MAX_POSTS_CAP = 300
TOP_N = 10
# X searches the last 7 days; a lead not seen in that long will not come back.
PURGE_DAYS = 7
_SINCE_ID_WINDOW = timedelta(days=7)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_NOSTR_QUERY_MAX = 500
_NOSTR_REPLY_MAX = 5000


def _require_uuid(value: str, what: str) -> str:
    try:
        return str(uuid.UUID(str(value)))
    except (ValueError, AttributeError, TypeError):
        raise ValueError(f"{what} must be a valid UUID")


def _clean_name(name: str) -> str:
    name = (name or "").strip()
    if not name:
        raise ValueError("name is required")
    if len(name) > _NAME_MAX:
        raise ValueError(f"name exceeds {_NAME_MAX} characters")
    return name


def _clean_query(query: str, *, channel: str = CHANNEL_X) -> str:
    q = (query or "").strip()
    if not q:
        raise ValueError("query is required")
    if _CONTROL_RE.search(q):
        raise ValueError("query must not contain control characters")
    if channel == CHANNEL_NOSTR:
        if len(q) > _NOSTR_QUERY_MAX:
            raise ValueError(f"query exceeds {_NOSTR_QUERY_MAX} characters")
        return q
    if len(q) > scoring.MAX_CLAUSE:
        raise ValueError(
            f"query exceeds {scoring.MAX_CLAUSE} characters — X allows {scoring.MAX_EFFECTIVE_QUERY} "
            "and the safe defaults plus your own-account exclusion use the rest"
        )
    if "?" in q:
        raise ValueError("X search has no '?' operator — spell the question out as phrases")
    return q


def _clean_status(status: str) -> str:
    s = (status or "").strip().lower()
    if s not in db.STATUSES:
        raise ValueError(f"status must be one of {', '.join(db.STATUSES)}")
    return s


def _clean_statuses(csv: str) -> list[str]:
    return [_clean_status(part) for part in (csv or "").split(",") if part.strip()]


def _clamp_int(value: Any, lo: int, hi: int, what: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{what} must be an integer")
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{what} must be an integer")
    return max(lo, min(hi, n))


_REPLY_MAX = 280
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_NJUMP = "https://njump.me/"
_NOSTR_POINTER_PREFIXES = ("nevent1", "note1", "naddr1", "npub1", "nprofile1")


def _is_hex64(value: Any) -> bool:
    return bool(_HEX64.fullmatch(str(value or "").strip().lower()))


def _lead_channel(row: dict[str, Any]) -> str:
    raw = str(row.get("channel") or "").strip().lower()
    if raw in (CHANNEL_NOSTR, CHANNEL_X):
        return raw
    # A missing channel is X for legacy rows. Nostr identity without a tweet id
    # is a Nostr lead even if an older writer omitted the column.
    native = row.get("native_id") or row.get("conversation_id")
    if row.get("author_npub") or (_is_hex64(native) and not row.get("tweet_id")):
        return CHANNEL_NOSTR
    return CHANNEL_X


def _njump(pointer: str) -> str:
    raw = str(pointer or "").strip()
    if not raw:
        return ""
    if raw.startswith(_NJUMP):
        return raw
    return f"{_NJUMP}{raw}"


def _nostr_relay_hints() -> list[str]:
    from excalibur_mcp.nostr_agent import FIRST_PARTY_RELAY

    return [FIRST_PARTY_RELAY]


def _nevent_for(event_id: str, author_hex: str | None = None) -> str:
    raw = str(event_id or "").strip()
    if not raw:
        return ""
    lowered = raw.lower()
    if lowered.startswith(_NOSTR_POINTER_PREFIXES):
        return raw
    try:
        from tollbooth.nostr_publish import encode_nevent

        author = author_hex if author_hex and _is_hex64(author_hex) else None
        return encode_nevent(raw, _nostr_relay_hints(), author, 1)
    except Exception:  # noqa: BLE001
        return raw


def _npub_for(row: dict[str, Any]) -> str:
    npub = str(row.get("author_npub") or "").strip()
    if npub.startswith("npub1"):
        return npub
    author = str(row.get("author_id") or "").strip().lower()
    if not _is_hex64(author):
        return ""
    try:
        from pynostr.key import PublicKey

        return PublicKey(bytes.fromhex(author)).bech32()
    except Exception:  # noqa: BLE001
        return ""


def _url_for(row: dict[str, Any]) -> str:
    if _lead_channel(row) == CHANNEL_NOSTR:
        native = row.get("native_id") or row.get("conversation_id")
        if not native:
            return ""
        author = str(row.get("author_id") or "") or None
        return _njump(_nevent_for(str(native), author))
    return f"https://x.com/{row.get('author_username')}/status/{row.get('tweet_id')}"


def _reply_url_for(row: dict[str, Any], channel: str) -> str | None:
    stored = str(row.get("reply_url") or "").strip()
    rid = row.get("reply_native_id") or row.get("reply_tweet_id")
    if channel == CHANNEL_NOSTR:
        if stored.startswith(_NJUMP) and "x.com" not in stored and "twitter.com" not in stored:
            return stored
        if rid:
            return _njump(_nevent_for(str(rid)))
        return None
    if stored:
        return stored
    if rid:
        return f"https://x.com/i/status/{rid}"
    return None


def _with_url(row: dict[str, Any]) -> dict[str, Any]:
    channel = _lead_channel(row)
    out = {**row, "channel": channel, "url": _url_for(row), "reply_url": _reply_url_for(row, channel)}
    if channel != CHANNEL_NOSTR:
        return out
    native = row.get("native_id") or row.get("conversation_id")
    if native:
        out["nevent"] = _nevent_for(str(native), str(row.get("author_id") or "") or None)
    npub = _npub_for(row)
    if npub:
        out["author_npub"] = npub
        out["author_url"] = _njump(npub)
    return out


def _clean_reply(text: str, *, channel: str = CHANNEL_X) -> str:
    t = (text or "").strip()
    if not t:
        raise ValueError("reply text is required")
    limit = _NOSTR_REPLY_MAX if channel == CHANNEL_NOSTR else _REPLY_MAX
    if len(t) > limit:
        raise ValueError(f"reply exceeds {limit} characters")
    return t


def _validate_weights(weights: Any, channel: str) -> dict[str, int]:
    if channel == CHANNEL_NOSTR:
        return scoring.validate_nostr_weights(weights)
    return scoring.validate_weights(weights)


# ---------------------------------------------------------------------------
# Catalog (free)
# ---------------------------------------------------------------------------


async def list_queries(npub: str) -> dict[str, Any]:
    return {"success": True, "queries": await db.list_queries(npub)}


async def save_query(
    npub: str,
    *,
    query_id: str = "",
    name: str = "",
    query: str = "",
    weights: Any = None,
    safe_defaults: bool | None = None,
    channel: str = "",
) -> dict[str, Any]:
    """Create when ``query_id`` is empty, else patch only the provided fields."""
    if query_id:
        qid = _require_uuid(query_id, "query_id")
        existing = await db.get_query(npub, qid)
        if existing is None:
            return {"success": False, "error_code": "conversation_query_not_found",
                    "message": "No saved query with that id for this npub."}
        ch = normalize_channel(channel, default=str(existing.get("channel") or CHANNEL_X)) if channel else str(existing.get("channel") or CHANNEL_X)
        clean_weights = _validate_weights(weights, ch) if weights is not None else None
        new_name = _clean_name(name) if name else None
        if new_name:
            clash = await db.find_query_by_name(npub, new_name)
            if clash and clash["id"] != qid:
                return {"success": False, "error_code": "conversation_query_name_taken",
                        "message": "Another saved query already has that name."}
        row = await db.update_query(
            npub, qid,
            name=new_name,
            query=_clean_query(query, channel=ch) if query else None,
            weights=clean_weights,
            safe_defaults=safe_defaults,
            channel=normalize_channel(channel, default=ch) if channel else None,
        )
        if row is None:
            return {"success": False, "error_code": "conversation_query_not_found",
                    "message": "No saved query with that id for this npub."}
        return {"success": True, "query": row}

    ch = normalize_channel(channel, default=PRIMARY_CHANNEL)
    clean_weights = _validate_weights(weights, ch) if weights is not None else None
    clean_name = _clean_name(name)
    clean_q = _clean_query(query, channel=ch)
    if await db.find_query_by_name(npub, clean_name):
        return {"success": False, "error_code": "conversation_query_name_taken",
                "message": "A saved query already has that name."}
    if await db.count_queries(npub) >= db.QUERY_LIMIT_PER_NPUB:
        return {"success": False, "error_code": "conversation_query_limit",
                "message": f"At most {db.QUERY_LIMIT_PER_NPUB} saved queries per npub."}
    row = await db.create_query(
        npub, name=clean_name, query=clean_q, weights=clean_weights or {},
        safe_defaults=True if safe_defaults is None else bool(safe_defaults),
        channel=ch,
    )
    return {"success": True, "query": row}


async def delete_query(npub: str, *, query_id: str) -> dict[str, Any]:
    qid = _require_uuid(query_id, "query_id")
    if not await db.delete_query(npub, qid):
        return {"success": False, "error_code": "conversation_query_not_found",
                "message": "No saved query with that id for this npub."}
    return {"success": True, "deleted": True, "id": qid}


async def purge_query(npub: str, *, query_id: str) -> dict[str, Any]:
    """Forget a saved query's leads the channel no longer shows (not seen for 7 days).
    Engaged leads stay, and so does a lead another search also found."""
    qid = _require_uuid(query_id, "query_id")
    if await db.get_query(npub, qid) is None:
        return {"success": False, "error_code": "conversation_query_not_found",
                "message": "No saved query with that id for this npub."}
    purged = await db.purge_query(npub, qid, days=PURGE_DAYS)
    return {"success": True, "id": qid, "purged": purged, "days": PURGE_DAYS}


# ---------------------------------------------------------------------------
# Leads (free)
# ---------------------------------------------------------------------------


async def list_(
    npub: str,
    *,
    query_id: str = "",
    run_id: str = "",
    mark_run_id: str = "",
    status: str = "",
    min_score: int = 0,
    sort_col: str = "score",
    sort_dir: str = "desc",
    page: int = 0,
    page_size: int = 25,
    search: str = "",
    date_from: str = "",
    date_to: str = "",
    date_field: str = "found",
    channel: str = "",
) -> dict[str, Any]:
    listed = normalize_lead_list_channel(channel, default="all")
    out = await db.list_conversations(
        npub,
        query_id=_require_uuid(query_id, "query_id") if query_id else None,
        run_id=_require_uuid(run_id, "run_id") if run_id else None,
        mark_run_id=_require_uuid(mark_run_id, "mark_run_id") if mark_run_id else None,
        statuses=_clean_statuses(status) or None,
        min_score=_clamp_int(min_score, 0, 100, "min_score"),
        sort_col=sort_col, sort_dir=sort_dir, page=page, page_size=page_size,
        search=validate_search(search), date_from=date_from or None,
        date_to=date_to or None, date_field=date_field or "found",
        channel=None if listed == "all" else listed,
    )
    out["conversations"] = [_with_url(r) for r in out["conversations"]]
    return {"success": True, **out}


async def set_status(npub: str, *, conversation_id: str, status: str) -> dict[str, Any]:
    rid = _require_uuid(conversation_id, "conversation_id")
    row = await db.set_status(npub, rid, _clean_status(status))
    if row is None:
        return {"success": False, "error_code": "conversation_not_found",
                "message": "No lead with that id for this npub."}
    return {"success": True, "conversation": _with_url(row)}


# ---------------------------------------------------------------------------
# find (priced)
# ---------------------------------------------------------------------------


def _parse_ts(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _row_from(
    tweet: dict[str, Any], author: dict[str, Any], *,
    query_text: str, score: int, signals: list[str],
) -> dict[str, Any]:
    metrics = tweet.get("public_metrics") or {}
    author_metrics = author.get("public_metrics") or {}
    tid = str(tweet.get("id") or "")
    cid = str(tweet.get("conversation_id") or tid)
    location = str(author.get("location") or "").strip()[:_LOCATION_MAX] or None
    return {
        "query_text": query_text,
        "conversation_id": cid,
        "tweet_id": tid,
        "native_id": tid,
        "native_thread_id": cid,
        "channel": CHANNEL_X,
        "author_id": str(tweet.get("author_id") or ""),
        "author_username": str(author.get("username") or ""),
        "author_followers": author_metrics.get("followers_count"),
        "author_location": location,
        "text": str(tweet.get("text") or "")[:_TEXT_MAX],
        "posted_at": tweet.get("created_at"),
        "reply_count": metrics.get("reply_count") or 0,
        "like_count": metrics.get("like_count") or 0,
        "is_reply": bool(tweet.get("in_reply_to_user_id")) or cid != tid,
        "has_media": "attachments" in tweet,
        "score": score,
        "signals": signals,
    }


async def find(
    npub: str,
    *,
    runtime: Any,
    tool_id: str,
    prepare_client: Callable[[str, str], Awaitable[Any]],
    x_error_to_response: Callable[[Any, str], Awaitable[dict[str, Any]]],
    query_id: str = "",
    query: str = "",
    max_posts: int = 100,
    weights: Any = None,
    safe_defaults: bool = True,
    channel: str = "",
) -> dict[str, Any]:
    """Run one query, score what came back, store it.

    ``channel`` defaults to Nostr. X keeps the 7-day recent-search path.
    ``prepare_client`` is the server's ``_prepare_x_client`` (it refunds on an
    OAuth situation); ``x_error_to_response`` is ``_x_api_error_to_response``.
    Both are passed in so this handler can be exercised without the server.
    """
    if bool(query_id) == bool(query):
        raise ValueError("pass exactly one of query_id or query")
    cap = _clamp_int(max_posts, MAX_POSTS_FLOOR, MAX_POSTS_CAP, "max_posts")

    saved: dict[str, Any] | None = None
    if query_id:
        qid = _require_uuid(query_id, "query_id")
        saved = await db.get_query(npub, qid)
        if saved is None:
            await runtime.rollback_debit(tool_id, npub)
            return {"success": False, "error_code": "conversation_query_not_found",
                    "message": "No saved query with that id for this npub."}
        ch = normalize_channel(
            channel, default=str(saved.get("channel") or CHANNEL_X),
        ) if channel else str(saved.get("channel") or CHANNEL_X)
        query_text = _clean_query(saved["query"], channel=ch)
        use_defaults = bool(saved.get("safe_defaults", True))
        saved_weights = saved.get("weights") or {}
        if not isinstance(saved_weights, dict):
            saved_weights = {}
    else:
        qid = None
        ch = normalize_channel(channel, default=PRIMARY_CHANNEL)
        query_text = _clean_query(query, channel=ch)
        use_defaults = bool(safe_defaults)
        saved_weights = {}

    call_weights = _validate_weights(weights, ch) if weights is not None else {}

    if ch == CHANNEL_NOSTR:
        return await _find_nostr(
            npub, runtime=runtime, tool_id=tool_id, qid=qid, query_text=query_text,
            cap=cap, saved=saved, saved_weights=saved_weights, call_weights=call_weights,
        )
    return await _find_x(
        npub, runtime=runtime, tool_id=tool_id, prepare_client=prepare_client,
        x_error_to_response=x_error_to_response, qid=qid, query_text=query_text,
        cap=cap, saved=saved, saved_weights=saved_weights, call_weights=call_weights,
        use_defaults=use_defaults,
    )


async def _find_x(
    npub: str, *, runtime: Any, tool_id: str,
    prepare_client: Callable[[str, str], Awaitable[Any]],
    x_error_to_response: Callable[[Any, str], Awaitable[dict[str, Any]]],
    qid: str | None, query_text: str, cap: int, saved: dict[str, Any] | None,
    saved_weights: dict[str, Any], call_weights: dict[str, int], use_defaults: bool,
) -> dict[str, Any]:
    from excalibur_mcp.lead_providers import XLeadProvider
    from excalibur_mcp.x_client import XAPIError

    merged_weights = scoring.effective_weights(saved_weights, call_weights)

    client_or_err = await prepare_client(tool_id, npub)
    if isinstance(client_or_err, dict):
        return client_or_err
    client, _ = client_or_err

    try:
        me = await client.get_me()
    except XAPIError as exc:
        await runtime.rollback_debit(tool_id, npub)
        return await x_error_to_response(exc, npub)
    own_id = str(me.get("id") or "")

    since_id: str | None = None
    if saved and saved.get("since_id"):
        last_run = _parse_ts(saved.get("last_run_at"))
        if last_run and datetime.now(timezone.utc) - last_run <= _SINCE_ID_WINDOW:
            since_id = str(saved["since_id"])

    found = await XLeadProvider(client).search(
        query_text=query_text, own_id=own_id, use_defaults=use_defaults,
        max_posts=cap, since_id=since_id, weights=merged_weights,
        max_posts_floor=MAX_POSTS_FLOOR,
    )
    first_error = found.get("first_error")
    if first_error is not None:
        await runtime.rollback_debit(tool_id, npub)
        if getattr(first_error, "status_code", None) == 400:
            return {"success": False, "error_code": "tool_input_invalid",
                    "message": f"X rejected the query: {first_error.detail}"}
        return await x_error_to_response(first_error, npub)

    tweets = found["tweets"]
    users = found["users"]
    now = datetime.now(timezone.utc)
    skipped_own = 0
    best: dict[str, dict[str, Any]] = {}
    for tweet in tweets:
        author_id = str(tweet.get("author_id") or "")
        if own_id and author_id == own_id:
            skipped_own += 1
            continue
        author = users.get(author_id) or {}
        score, signals = scoring.score_tweet(tweet, author, weights=merged_weights, now=now)
        row = _row_from(tweet, author, query_text=query_text,
                        score=score, signals=signals)
        if not row["tweet_id"] or not row["author_id"]:
            continue
        held = best.get(row["conversation_id"])
        if held is None or row["score"] > held["score"]:
            best[row["conversation_id"]] = row
    kept = list(best.values())
    skipped_dupe = len(tweets) - skipped_own - len(kept)

    await db.purge_stale(npub)
    lead_ids, new, refreshed = (
        await db.upsert_conversations(npub, kept) if kept else ([], 0, 0)
    )
    run_id = await db.record_run(
        npub, query_id=qid, query_text=query_text, posts_read=found["posts_read"],
        new_count=new, lead_ids=lead_ids,
    )
    if qid:
        await db.mark_query_run(npub, qid, since_id=found["newest_id"], posts_read=found["posts_read"])

    logger.info(
        "find_conversations: channel=x pages=%d posts_read=%d kept=%d new=%d refreshed=%d truncated=%s",
        found["pages"], found["posts_read"], len(kept), new, refreshed, found["truncated_reason"],
    )
    kept.sort(key=lambda r: -r["score"])
    return {
        "success": True,
        "channel": CHANNEL_X,
        "query_id": qid,
        "run_id": run_id,
        "query": query_text,
        "effective_query": found["effective_query"],
        "posts_read": found["posts_read"],
        "pages": found["pages"],
        "new": new,
        "refreshed": refreshed,
        "skipped_own": skipped_own,
        "skipped_dupe": max(0, skipped_dupe),
        "since_id": since_id,
        "newest_id": found["newest_id"],
        "truncated_reason": found["truncated_reason"],
        "top": [_with_url(r) for r in kept[:TOP_N]],
    }


async def _find_nostr(
    npub: str, *, runtime: Any, tool_id: str, qid: str | None, query_text: str,
    cap: int, saved: dict[str, Any] | None, saved_weights: dict[str, Any],
    call_weights: dict[str, int],
) -> dict[str, Any]:
    from excalibur_mcp.db import nostr_agents as agents_db
    from excalibur_mcp.lead_providers import NostrLeadProvider, exclude_pubkeys, lead_relays

    merged = scoring.effective_nostr_weights(saved_weights, call_weights)
    agent = await agents_db.get_agent(npub)
    extra = list((agent or {}).get("relays") or [])
    relays = await lead_relays(extra)
    excluded = exclude_pubkeys(
        patron_npub=npub, agent_pubkey_hex=(agent or {}).get("pubkey_hex"),
    )

    since_ts: int | None = None
    if saved and saved.get("since_ts"):
        last_run = _parse_ts(saved.get("last_run_at"))
        if last_run and datetime.now(timezone.utc) - last_run <= _SINCE_ID_WINDOW:
            try:
                since_ts = int(saved["since_ts"])
            except (TypeError, ValueError):
                since_ts = None

    try:
        found = await NostrLeadProvider().search(
            query_text=query_text, max_posts=cap, since_ts=since_ts,
            weights=merged, exclude_pubkeys=excluded, relays=relays,
        )
    except Exception:
        await runtime.rollback_debit(tool_id, npub)
        raise

    kept = list(found["rows"])
    await db.purge_stale(npub)
    lead_ids, new, refreshed = (
        await db.upsert_conversations(npub, kept) if kept else ([], 0, 0)
    )
    run_id = await db.record_run(
        npub, query_id=qid, query_text=query_text, posts_read=found["posts_read"],
        new_count=new, lead_ids=lead_ids,
    )
    if qid:
        await db.mark_query_run(
            npub, qid, since_id=None, posts_read=found["posts_read"],
            since_ts=found.get("newest_ts"),
        )

    logger.info(
        "find_conversations: channel=nostr posts_read=%d kept=%d new=%d refreshed=%d nip50=%s",
        found["posts_read"], len(kept), new, refreshed, found.get("used_nip50"),
    )
    kept.sort(key=lambda r: -r["score"])
    return {
        "success": True,
        "channel": CHANNEL_NOSTR,
        "query_id": qid,
        "run_id": run_id,
        "query": query_text,
        "effective_query": found["effective_query"],
        "posts_read": found["posts_read"],
        "pages": found["pages"],
        "new": new,
        "refreshed": refreshed,
        "skipped_own": found["skipped_own"],
        "skipped_dupe": found["skipped_dupe"],
        "since_ts": since_ts,
        "newest_ts": found.get("newest_ts"),
        "truncated_reason": found.get("truncated_reason"),
        "top": [_with_url(r) for r in kept[:TOP_N]],
    }


# ---------------------------------------------------------------------------
# reply (priced — a write to X or a Nostr note signed by the agent)
# ---------------------------------------------------------------------------


async def reply(
    npub: str,
    *,
    runtime: Any,
    tool_id: str,
    prepare_client: Callable[[str, str], Awaitable[Any]],
    x_error_to_response: Callable[[Any, str], Awaitable[dict[str, Any]]],
    conversation_id: str,
    text: str,
) -> dict[str, Any]:
    """Post the patron's reply into a lead's thread, then mark it engaged.

    X replies keep the 280-character cap and the standing-rule fallback.
    Nostr replies are signed by the patron's eXcalibur agent with NIP-10 tags
    and are not capped at 280.
    """
    rid = _require_uuid(conversation_id, "conversation_id")
    row = await db.get_conversation(npub, rid)
    if row is None:
        await runtime.rollback_debit(tool_id, npub)
        return {"success": False, "error_code": "conversation_not_found",
                "message": "No lead with that id for this npub."}

    ch = _lead_channel(row)
    body = _clean_reply(text, channel=ch)
    if ch == CHANNEL_NOSTR:
        return await _reply_nostr(npub, runtime=runtime, tool_id=tool_id, row=row, rid=rid, body=body)
    return await _reply_x(
        npub, runtime=runtime, tool_id=tool_id, prepare_client=prepare_client,
        x_error_to_response=x_error_to_response, row=row, rid=rid, body=body,
    )


async def _reply_x(
    npub: str, *, runtime: Any, tool_id: str,
    prepare_client: Callable[[str, str], Awaitable[Any]],
    x_error_to_response: Callable[[Any, str], Awaitable[dict[str, Any]]],
    row: dict[str, Any], rid: str, body: str,
) -> dict[str, Any]:
    from excalibur_mcp.formatter import markdown_to_unicode
    from excalibur_mcp.x_client import XAPIError

    client_or_err = await prepare_client(tool_id, npub)
    if isinstance(client_or_err, dict):
        return client_or_err
    client, _ = client_or_err

    try:
        posted = await client.post_tweet(markdown_to_unicode(body), in_reply_to=row["tweet_id"])
    except XAPIError as exc:
        await runtime.rollback_debit(tool_id, npub)
        return await x_error_to_response(exc, npub)

    updated = await db.record_reply(
        npub, rid, str(posted["tweet_id"]),
        reply_native_id=str(posted["tweet_id"]), reply_url=posted["tweet_url"],
    )
    logger.info("reply_to_conversation: posted X reply for lead %s", rid)
    return {
        "success": True,
        "reply": {"tweet_id": posted["tweet_id"], "url": posted["tweet_url"]},
        "conversation": _with_url(updated or row),
    }


async def _reply_nostr(
    npub: str, *, runtime: Any, tool_id: str, row: dict[str, Any], rid: str, body: str,
) -> dict[str, Any]:
    from tollbooth.nostr_publish import encode_nevent

    from excalibur_mcp.nostr_agent import load_signer
    from excalibur_mcp.nostr_post import publish_note

    signer = await load_signer(runtime, npub)
    if signer is None:
        await runtime.rollback_debit(tool_id, npub)
        return {
            "success": False,
            "error_code": "nostr_agent_missing",
            "message": "Provision a Nostr agent before replying to a Nostr lead.",
        }

    parent = str(row.get("native_id") or "")
    root = str(row.get("native_thread_id") or row.get("conversation_id") or parent)
    author = str(row.get("author_id") or "") or None
    hint = signer.relays[0] if signer.relays else None
    posted = await publish_note(
        signer, body,
        reply_to_event_id=parent or None,
        root_event_id=root or None,
        reply_to_pubkey=author,
        relay_hint=hint,
    )
    if not posted.get("success"):
        await runtime.rollback_debit(tool_id, npub)
        return {
            "success": False,
            "error_code": "nostr_publish_failed",
            "message": "No relay accepted the reply.",
            "note": posted.get("note"),
        }

    event_id = str(posted["event_id"])
    nevent = posted.get("nevent") or encode_nevent(event_id, list(signer.relays[:2]), signer.pubkey_hex, 1)
    url = f"https://njump.me/{nevent}"
    updated = await db.record_reply(
        npub, rid, None, reply_native_id=event_id, reply_url=url,
    )
    logger.info("reply_to_conversation: posted Nostr reply for lead %s", rid)
    return {
        "success": True,
        "reply": {"event_id": event_id, "nevent": nevent, "url": url},
        "conversation": _with_url(updated or row),
    }
