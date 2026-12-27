"""Posting one finished body — the fast half.

A *publisher* takes a body that is ALREADY resolved and carries it to the post's
channels — X, Nostr, or both (``doc.channels``; X alone when absent): bill the
owner, post, record what happened, advance any recurrence, publish the companion
Nostr notes. A Nostr-only post never touches X. It never calls an LLM and never branches on whether the post was
dynamic, because by the time it runs that distinction has been erased by
``resolver.py``.

That is what makes it fast. A post is one HTTPS call and two row writes — tens of
milliseconds — where resolution can take minutes. Carrying both under one claim
forced a 45-minute lease over work that is mostly instantaneous, and let a
container recycle kill a publication mid-flight.

It is deliberately ignorant of scheduling. It doesn't know what "due" means, it
never looks for work, and nothing waits on it. The scheduler launches it and
forgets it; the publisher records its own completion on the post row. If it dies
mid-flight the post is simply left claimed, and the claim lease hands it back to
a later tick — no supervisor required.

Money rules are unchanged and stay here, where the work is: charge before the
upstream call, refund whenever the post doesn't go out. Insufficient balance and
unavailable OAuth are **situations, not failures** — the post is left
``scheduled`` and reported, never dropped.
"""

from __future__ import annotations

import calendar
import json
import logging
import uuid
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from tollbooth.llm_route import classify_llm_failure

from excalibur_mcp import nostr_agent, nostr_post, pleas
from excalibur_mcp.db import posts as posts_db
from excalibur_mcp.db import scheduler_runs
from excalibur_mcp.formatter import markdown_to_unicode
from excalibur_mcp.utm import owner_hosts, tag_links

logger = logging.getLogger(__name__)

# Posts Manager titles are bounded the same way the create/update tools bound them.
_TITLE_MAX = 200
_TITLE_DATE_SEP = " — "


def fired_post_title(row: dict[str, Any]) -> str:
    """Internal Posts Manager title for a scheduler firing.

    ``"<template title> — YYYY-MM-DD"``, with the date taken from the scheduled
    send time. An untitled template falls back to its id. The published body on
    X/Nostr is unchanged — this label never leaves storage.
    """
    base = str(row.get("title") or "").strip() or str(row.get("post_id") or "post")
    when = row.get("publish_at")
    if isinstance(when, datetime):
        slot = when
    else:
        slot = _parse_iso(when) or _now()
    if slot.tzinfo is None:
        slot = slot.replace(tzinfo=timezone.utc)
    day = slot.astimezone(timezone.utc).date().isoformat()
    suffix = f"{_TITLE_DATE_SEP}{day}"
    if len(base) + len(suffix) > _TITLE_MAX:
        base = base[: max(0, _TITLE_MAX - len(suffix))]
    return f"{base}{suffix}"


# A 402 is the owner's own X developer subscription lapsing — a billing matter at
# X that no retry can fix, so it pauses.
#
# A 401 does NOT belong here, though it looks like it should. The SDK refreshes
# only when its own `expires_at` says the token is stale, so X rotating a refresh
# token out from under us yields a 401 while our bookkeeping still reads fresh —
# transient, and self-healing on the next refresh. Observed 2026-07-25: a post
# that 401'd at 23:00 posted cleanly an hour later with no human involved.
# Pausing on 401 would have stranded it awaiting a Resume it never needed.
_X_NON_TRANSIENT = frozenset({402})

# Failures where the request was already on the wire, so X may have made the
# tweet even though we never read the reply. A ConnectTimeout/ConnectError is
# deliberately NOT here: nothing was sent, `_post_retrying_connect` already
# retried the one phase that is safe to retry, and a post that never left is
# free to try again on the next tick.
_X_MAYBE_DELIVERED = (
    httpx.ReadTimeout,
    httpx.WriteTimeout,
    httpx.RemoteProtocolError,
    httpx.ReadError,
)


# -- time / recurrence helpers ----------------------------------------------

def _parse_iso(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def _as_dict(value: Any) -> dict[str, Any] | None:
    """Neon may hand JSONB back as a parsed object or a raw string — normalize."""
    if value is None:
        return None
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            return None
    return None


def _add_months(dt: datetime, months: int) -> datetime:
    m = dt.month - 1 + months
    year = dt.year + m // 12
    month = m % 12 + 1
    day = min(dt.day, calendar.monthrange(year, month)[1])
    return dt.replace(year=year, month=month, day=day)


def _add_business_days(dt: datetime, n: int) -> datetime:
    """Advance ``n`` business days (Mon-Fri), skipping Sat/Sun, preserving the
    time of day. Stepping forward from a Friday (or a weekend) lands on the
    next Monday, so a daily-on-weekdays cadence never fires on a weekend."""
    r = dt
    added = 0
    while added < n:
        r = r + timedelta(days=1)
        if r.weekday() < 5:  # Mon=0 .. Fri=4
            added += 1
    return r


def _advance(sent_at: datetime, recurrence: dict[str, Any]) -> datetime | None:
    freq = recurrence.get("freq")
    interval = recurrence.get("interval", 1)
    interval = interval if isinstance(interval, int) and interval >= 1 else 1
    if freq == "daily":
        return sent_at + timedelta(days=interval)
    if freq == "weekdays":
        return _add_business_days(sent_at, interval)
    if freq == "weekly":
        return sent_at + timedelta(weeks=interval)
    if freq == "monthly":
        return _add_months(sent_at, interval)
    return None


def _next_state(
    slot: datetime | None,
    recurrence: dict[str, Any] | None,
    cease_at: Any,
    *,
    now: datetime | None = None,
) -> tuple[str, datetime | None]:
    """Return ``(next_status, next_publish_at)`` after a successful fire.

    Advances from the SLOT the post was scheduled for, never from the moment it
    happened to succeed. Those differ by however long the tick, the model and X
    took, and using the second compounds that delay into every future occurrence:
    a weekly Sunday-morning post drifts a few minutes each week until it is
    posting Wednesday evening. Observed live on post ``0314fe59``.

    Then it walks the pattern forward until it lands **after now**. A slot missed
    while the post was failing is simply skipped — the next occurrence is the next
    real one, not a backlog of dates already in the past. That also means a post
    recovering from a multi-day outage rejoins its own rhythm instead of firing
    repeatedly to catch up.

    ``slot`` may be ``None`` for a legacy row with no ``publish_at``; the caller
    passes the send time in that case, which is the best anchor available.
    """
    if not recurrence:
        return "sent", None
    if slot is None:
        return "sent", None

    nxt = _advance(slot, recurrence)
    if nxt is None:
        return "sent", None
    nxt = upcoming_slot(nxt, recurrence, cease_at, now=now)
    if nxt is None:
        return "sent", None
    return "scheduled", nxt


def upcoming_slot(
    slot: datetime,
    recurrence: dict[str, Any],
    cease_at: Any,
    *,
    now: datetime | None = None,
) -> datetime | None:
    """The first slot of ``recurrence`` at or after ``slot`` that lies after now.

    ``slot`` itself counts when it is still ahead. Returns ``None`` when the
    pattern runs past ``cease_at`` first, or is malformed.

    Skips whole missed occurrences rather than scheduling into the past — a post
    rejoins its own rhythm instead of firing at once to catch up. Bounded so a
    malformed recurrence can never spin: a year of daily slots is far more than
    any real outage, and anything beyond it is a broken pattern, not a gap.
    """
    ref = now or datetime.now(timezone.utc)
    nxt: datetime | None = slot
    for _ in range(400):
        if nxt is None or nxt > ref:
            break
        nxt = _advance(nxt, recurrence)
    if nxt is None or nxt <= ref:
        return None
    cease = _parse_iso(cease_at)
    if cease is not None and nxt > cease:
        return None
    return nxt


# -- companion notes ------------------------------------------------

def _fallback_blocks(rendered: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Blocks in THIS firing's render that carry the author's fallback text.

    ``fellBack`` is stamped on the block by ``resolver`` when a dynamic block's
    resolution bought nothing and the authored fallback was substituted. Reading
    it off the render — rather than off the resolve log row — is what makes the
    degradation survive a dead worker, a resumed render, and the gap between the
    resolve tick and the posting tick.
    """
    if not isinstance(rendered, dict):
        return []
    blocks = rendered.get("blocks")
    if not isinstance(blocks, list):
        return []
    return [
        {"block": i, **b["fellBack"]}
        for i, b in enumerate(blocks)
        if isinstance(b, dict) and isinstance(b.get("fellBack"), dict)
    ]


async def _publish_notes(
    runtime: Any, owner: str, messages: list[tuple[int, str]],
) -> dict[str, Any]:
    """Publish each Nostr companion note, billed per note, and report the result.

    Called AFTER the tweet is recorded sent, so a slow relay never delays the sent
    record. There is no proven session at 3am, so this cannot make a tool call: it
    bills explicitly and calls ``publish_note`` directly — the same pattern
    ``publish_one`` uses for ``resolve_dynamic_block`` and ``post_tweet``.

    Money rules mirror the ``post_nostr_message`` tool: charge, publish, and refund
    the fare only when **no** relay accepted the note (a partial publish is a
    success). A pricing denial or insufficient balance SKIPS that note and is
    reported — it never holds or pauses a post whose tweet is already live.
    ``messages`` pairs each note with its position among the post's companion
    blocks, so a reported failure names the block it came from.
    Returns ``{"published": n, "failed": [{"note": i, "reason": ...}, ...]}``.
    """
    import asyncio

    from tollbooth.tool_identity import capability_uuid

    from excalibur_mcp.nostr_note import publish_note

    nostr_id = capability_uuid("post_nostr_message")
    published = 0
    failed: list[dict[str, Any]] = []
    for i, message in messages:
        cost, denial = await runtime._resolve_pricing(
            nostr_id, "post_nostr_message", "write", {},
        )
        if denial is not None:
            failed.append({"note": i, "reason": denial.get("error_code") or "pricing_unavailable"})
            continue
        billing = await runtime._apply_billing(owner, "post_nostr_message", cost, [])
        if isinstance(billing, dict):  # insufficient / expired balance
            failed.append({"note": i, "reason": billing.get("error_code") or "insufficient_balance"})
            continue
        try:
            # Relay I/O is blocking websockets — run it off the event loop the same
            # way server.py calls it.
            result = await asyncio.to_thread(publish_note, message, owner)
        except Exception as exc:  # noqa: BLE001 — money path, refund then report
            await runtime.rollback_debit(nostr_id, owner)
            failed.append({"note": i, "reason": str(exc) or type(exc).__name__})
            continue
        if isinstance(result, dict) and result.get("success"):
            published += 1
        else:
            # No relay accepted (or setup failed) — no reach delivered, refund.
            await runtime.rollback_debit(nostr_id, owner)
            reason = (result or {}).get("error") if isinstance(result, dict) else None
            failed.append({"note": i, "reason": reason or "no_relay_accepted"})
    return {"published": published, "failed": failed}


def _companion_notes(
    occurrence_doc: dict[str, Any], tweet_url: str | None,
) -> tuple[dict[str, Any], list[tuple[int, str]], list[dict[str, Any]]]:
    """This firing's companion notes, and the snapshot that records them.

    Every ``{{tweet_url}}`` becomes the live X URL and those blocks are patched
    in the occurrence snapshot, so history shows the note that actually went
    out. A note that does not mention the tweet publishes whether or not there
    is one — a Nostr note never needs X. Only a note that DOES reference
    ``{{tweet_url}}`` waits on it: with no URL it is skipped and reported, never
    published with a dangling token.

    Returns ``(occurrence_doc, [(note_index, message)], skipped)``.
    """
    blocks = occurrence_doc.get("blocks")
    if not isinstance(blocks, list):
        return occurrence_doc, [], []
    snap_blocks = list(blocks)
    messages: list[tuple[int, str]] = []
    skipped: list[dict[str, Any]] = []
    note = 0
    for i, b in enumerate(snap_blocks):
        if not (isinstance(b, dict) and b.get("nostr")):
            continue
        text = str(b.get("text", ""))
        if "{{tweet_url}}" in text:
            if not tweet_url:
                skipped.append({"note": note, "reason": "tweet_url_unavailable"})
                note += 1
                continue
            text = text.replace("{{tweet_url}}", tweet_url)
            snap_blocks[i] = {**b, "text": text}
        messages.append((note, text))
        note += 1
    return {**occurrence_doc, "blocks": snap_blocks}, messages, skipped


async def _companion_result(
    runtime: Any, owner: str, messages: list[tuple[int, str]], skipped: list[dict[str, Any]],
) -> dict[str, Any] | None:
    """Publish the companion notes and fold in the ones that could not go."""
    if not messages and not skipped:
        return None
    result: dict[str, Any] = (
        await _publish_notes(runtime, owner, messages) if messages
        else {"published": 0, "failed": []}
    )
    if skipped:
        failed: list[dict[str, Any]] = [*result["failed"], *skipped]
        result = {**result, "failed": sorted(failed, key=lambda f: int(f["note"]))}
    return result


# -- the post itself on Nostr ------------------------------------------------

_NOSTR_POST = "publish_nostr_post"


async def _charge_nostr(runtime: Any, owner: str) -> dict[str, Any] | None:
    """Bill one ``publish_nostr_post`` fare. ``None`` means charged; otherwise the
    refusal as ``{"reason", "detail"}`` — a pricing denial, a short balance, or
    a ledger that could not be read, each in its own words."""
    from tollbooth.tool_identity import capability_uuid

    cost, denial = await runtime._resolve_pricing(
        capability_uuid(_NOSTR_POST), _NOSTR_POST, "write", {},
    )
    if denial is not None:
        return {"reason": denial.get("error_code") or "pricing_unavailable",
                "detail": _situation_detail(denial)}
    billing = await runtime._apply_billing(owner, _NOSTR_POST, cost, [])
    if isinstance(billing, dict):
        return {"reason": str(billing.get("error_code") or "insufficient_balance"),
                "detail": _situation_detail(billing)}
    return None


async def _publish_body(
    runtime: Any, owner: str, signer: nostr_agent.AgentSigner, text: str,
    options: dict[str, Any], *, identifier: str, published_at: int | None,
) -> dict[str, Any]:
    """Publish the (already charged) body; refund when no relay took it.

    A relay failure or a signing error is a result here, not an exception — the
    caller decides whether it holds the post (Nostr-only) or is only reported
    (the tweet already went out)."""
    from tollbooth.tool_identity import capability_uuid

    try:
        result = await nostr_post.publish(
            signer, text, options, identifier=identifier, published_at=published_at,
        )
    except Exception as exc:  # noqa: BLE001 — money path, refund then report
        result = {"success": False, "error": str(exc) or type(exc).__name__}
    if not result.get("success"):
        await runtime.rollback_debit(capability_uuid(_NOSTR_POST), owner)
    return result


def _nostr_summary(result: dict[str, Any]) -> dict[str, Any]:
    """The audit-sized view of a body publish: pointers, reach, first-party."""
    report = result.get("article") or result.get("note") or {}
    summary: dict[str, Any] = {
        "success": bool(result.get("success")),
        "kind": result.get("kind"),
        "event_id": result.get("event_id"),
        "naddr": result.get("naddr"),
        "nevent": result.get("nevent"),
        "accepted": report.get("accepted", 0),
        "attempted": report.get("attempted", 0),
    }
    for key in ("first_party_relay", "error", "reason"):
        if result.get(key):
            summary[key] = result[key]
    return summary


def _no_relay_detail(result: dict[str, Any]) -> str:
    """Why no relay took the body, in the relays' (or the signer's) own words."""
    if result.get("error"):
        return str(result["error"])
    first = result.get("first_party_relay") or {}
    errors = [str(r.get("error")) for r in nostr_post.main_relays(result) if r.get("error")]
    return str(first.get("hint") or "; ".join(errors[:3]) or "no relay accepted the post")


def _published_at(row: dict[str, Any], recurring: bool) -> int | None:
    """NIP-23 ``published_at``: a re-sent one-shot article keeps its first
    publish; each recurring firing is its own article, published now."""
    if recurring:
        return None
    first = _parse_iso(row.get("nostr_published_at"))
    return int(first.timestamp()) if first else None


async def _schedule_nostr_harvest(
    *,
    post_id: str,
    npub: str,
    result: dict[str, Any],
    doc: Any,
    text: str | None,
) -> None:
    """Best-effort Nostr harvest jobs after a relay accepted the post."""
    if not result.get("success"):
        return
    event_id = result.get("event_id")
    naddr = result.get("naddr")
    if not event_id and not naddr:
        return
    try:
        from excalibur_mcp.metrics_harvest import schedule_nostr_after_send

        await schedule_nostr_after_send(
            post_id=post_id,
            npub=npub,
            event_id=str(event_id) if event_id else None,
            naddr=str(naddr) if naddr else None,
            doc=doc,
            text=text,
            voice_id=npub,
        )
    except Exception:  # noqa: BLE001 — never fail a publication over harvest setup
        logger.exception("publisher: Nostr metrics schedule failed for %s", post_id)


def _adhoc_nostr_doc(content: str, options: dict[str, Any]) -> dict[str, Any]:
    """A stored-post doc for an ad-hoc ``publish_nostr_post`` send."""
    nostr = {
        key: options[key]
        for key in ("kind", "title", "summary", "teaser", "hashtags", "image", "canonical_url", "d", "imeta")
        if options.get(key) not in (None, "", [])
    }
    return {
        "channels": {"x": False, "nostr": True},
        "nostr": nostr,
        "blocks": [{"text": content}],
    }


async def record_adhoc_nostr_publish(
    *,
    npub: str,
    content: str,
    options: dict[str, Any],
    result: dict[str, Any],
    title: str | None = None,
) -> str | None:
    """Persist an ad-hoc Nostr publish and schedule its harvest. Best-effort.

    ``publish_nostr_post`` used to return the relay report and leave no post
    row, so Performance never saw the note. A recording miss must not fail a
    send that already landed on a relay.
    """
    if not result.get("success"):
        return None
    event_id = str(result["event_id"]) if result.get("event_id") else None
    naddr = str(result["naddr"]) if result.get("naddr") else None
    if not event_id and not naddr:
        return None
    try:
        existing = await posts_db.find_by_nostr_event_id(npub, event_id) if event_id else None
        post_id = str((existing or {}).get("post_id") or "")
        doc = _adhoc_nostr_doc(content, options)
        if not post_id:
            heading = title or options.get("title")
            row = await posts_db.create_post(
                npub=npub,
                doc=doc,
                text_cache=content,
                publish_at=None,
                recurrence=None,
                cease_at=None,
                status="sent",
                client_req_id=None,
                title=str(heading) if heading else None,
            )
            post_id = str(row["post_id"])
        await _record_nostr(post_id, result)
        await _schedule_nostr_harvest(
            post_id=post_id, npub=npub, result=result, doc=doc, text=content,
        )
        return post_id
    except Exception:  # noqa: BLE001 — never fail a live publish over its stamp
        logger.exception("publisher: could not record ad-hoc Nostr publish for %s", npub[:16])
        return None


async def _record_nostr(target_id: str, result: dict[str, Any]) -> None:
    """Stamp the Nostr pointers on the row that records this send. Best-effort:
    the send is already durable, and a lost stamp is only lost reach display."""
    if not result.get("success"):
        return
    try:
        await posts_db.record_nostr_publication(
            target_id,
            event_id=str(result["event_id"]),
            naddr=result.get("naddr"),
            published_at=_now().isoformat(),
            relays=nostr_post.main_relays(result),
        )
    except Exception:  # noqa: BLE001 — never fail a publication over its stamp
        logger.exception("publisher: could not record the Nostr publish on %s", target_id)


async def _tag_hosts(owner: str, doc: dict[str, Any] | None) -> list[str]:
    """The shop hosts this send tags links for; empty when tagging is off.

    Off when the post opts out (``"utm": false`` on its doc) or the owner turned
    tagging off. A setting that cannot be read sends the post with the operator's
    default hosts: an untagged or default-tagged link costs a little attribution,
    a held post costs the post.
    """
    from excalibur_mcp.config import get_settings
    from excalibur_mcp.db import voices as voices_db

    if isinstance(doc, dict) and doc.get("utm") is False:
        return []
    defaults = [h.strip() for h in get_settings().utm_default_hosts.split(",") if h.strip()]
    try:
        link_tags = await voices_db.get_link_tags(owner)
    except Exception:  # noqa: BLE001 — attribution never holds a post
        logger.exception("publisher: could not read link_tags for %s", owner)
        link_tags = None
    return owner_hosts(link_tags, defaults)


def _tagged_blocks(
    doc: dict[str, Any], *, hosts: list[str], campaign: str, content: str,
    body_source: str = "x",
) -> dict[str, Any]:
    """``doc`` with each block's text tagged as it went out: body blocks for the
    channel that carried the body (``body_source``), companion-note blocks for
    Nostr."""
    blocks = doc.get("blocks")
    if not hosts or not isinstance(blocks, list):
        return doc
    out = []
    for b in blocks:
        if isinstance(b, dict) and isinstance(b.get("text"), str):
            source = "nostr" if b.get("nostr") else body_source
            b = {**b, "text": tag_links(b["text"], hosts=hosts, source=source,
                                        campaign=campaign, content=content)}
        out.append(b)
    return {**doc, "blocks": out}


async def _owner_voice(owner: str) -> tuple[str, list[str]]:
    """The owner's saved Voice (profile + active ban texts) for tone-matching.

    Best-effort: a missing/unreadable Voice just means no voice constraints.
    """
    try:
        from excalibur_mcp.tools import voices as voices_tools

        v = await voices_tools.get(owner)
        voice_obj = (v or {}).get("voice") or {}
        profile = str(voice_obj.get("profile") or "")
        bans = [
            str(b.get("text"))
            for b in (voice_obj.get("bans") or [])
            if isinstance(b, dict) and b.get("on") and b.get("text")
        ]
        return profile, bans
    except Exception:  # noqa: BLE001 — voice is an enhancement, never a blocker
        logger.exception("publisher: failed to load voice for %s", owner)
        return "", []


def _fallback_reason(exc: Exception, budget_s: float) -> str:
    """Why a dynamic block fell back, in a form worth reading in the audit ring.

    The distinction that matters is whether the block ran out of ITS OWN time or
    the provider failed — the first is a budget the author can raise, the second
    is an outage. Both used to read as an identical silence."""
    name = type(exc).__name__
    if "Timeout" in name or isinstance(exc, TimeoutError):
        return f"resolve_timed_out_at_{int(budget_s)}s"
    # Hand the classifier the STATUS whenever the exception carries one. It is
    # the premise of the wheel's bare-402 rule ("a metered LLM provider means
    # exactly one thing: the account is empty"), and that rule was unreachable
    # from here: httpx renders an HTTPStatusError as only the generic
    # "Client error '402 Payment Required' for url …", which holds none of the
    # provider's own wording that _UNFUNDED_NEEDLES matches on. So the message
    # alone matched nothing, and an empty OpenRouter account fell out as the
    # shrug `resolve_failed:HTTPStatusError` — the one cause a fallback most
    # needs to name, because unlike a small runtimeLimit no edit to the post can
    # fix it. Read the status off the response rather than regexing it back out
    # of the rendered string: the structured value is right here.
    # Observed 2026-08-07, after an OpenRouter balance ran dry.
    status = getattr(getattr(exc, "response", None), "status_code", None)
    return (
        classify_llm_failure(status=status, message=str(exc))
        or f"resolve_failed:{name}"
    )


# -- one publication ---------------------------------------------------------

# -- the send, shared by every channel ------------------------------------------

# `publish_one`'s `_hold`: leave the post for a later tick, say why, record it.
_Hold = Callable[..., Awaitable[dict[str, Any]]]


def _plan_firing(row: dict[str, Any]) -> tuple[str, datetime | None, str | None]:
    """``(next_status, next_publish, occurrence_id)`` for this firing.

    Settled BEFORE the send, because a recurring firing's sent copy is a new
    occurrence row and its id has to be in the links that go out. Anchored on the
    SCHEDULED slot, not on the send time — see ``_next_state``: using the success
    moment compounds every delay into the next occurrence."""
    slot = _parse_iso(row.get("publish_at")) or _now()
    next_status, next_publish = _next_state(
        slot, _as_dict(row.get("recurrence")), row.get("cease_at"), now=_now(),
    )
    occurrence_id = str(uuid.uuid4()) if next_status == "scheduled" else None
    return next_status, next_publish, occurrence_id


def _tagged(
    text: str, occurrence_doc: dict[str, Any], *, hosts: list[str], post_id: str,
    occurrence_id: str | None, source: str,
) -> tuple[str, dict[str, Any]]:
    """The body and its snapshot with shop links tagged for ``source``."""
    if not hosts:
        return text, occurrence_doc
    content = occurrence_id or post_id
    return (
        tag_links(text, hosts=hosts, source=source, campaign=post_id, content=content),
        _tagged_blocks(occurrence_doc, hosts=hosts, campaign=post_id, content=content,
                       body_source=source),
    )


async def _take_send_mark(
    runtime: Any, tool_id: str, *, post_id: str, owner: str,
    claim_stamp: str | None, hold: _Hold,
) -> dict[str, Any] | None:
    """Take permission for the irreversible publish. ``None`` means GO.

    ``mark_x_call_started`` is the fenced compare-and-set every channel's send
    passes through: it writes the evidence recovery reads (a request MAY have
    left), and it succeeds only while we still own the claim. Anything else —
    a refusal, or a write whose outcome is unknown — refunds ``tool_id`` and
    returns the outcome to report instead of sending."""
    try:
        cleared = await posts_db.mark_x_call_started(post_id, claim_stamp)
    except Exception as exc:  # noqa: BLE001 — unknown write outcome, never post
        await runtime.rollback_debit(tool_id, owner)
        logger.warning("publisher: could not record the send mark for %s: %s", post_id, exc)
        return await hold("x_call_mark_unavailable", detail=str(exc) or type(exc).__name__)
    if cleared:
        return None
    # The row is not ours any more. Say so and touch nothing: stamping an
    # attempt here would overwrite the state of whoever owns it now.
    await runtime.rollback_debit(tool_id, owner)
    logger.warning("publisher: claim on %s was taken before the send; standing down", post_id)
    return await _record({
        "post_id": post_id, "owner": owner,
        "outcome": "claim_lost_before_post", "reason": "claim_reassigned_before_send",
    })


async def _record_send(
    row: dict[str, Any], *, post_id: str, next_status: str, next_publish: datetime | None,
    occurrence_id: str | None, occurrence_doc: dict[str, Any], text: str,
    tweet_url: str | None, sent_at: datetime, claim_stamp: str | None,
    title: str | None = None,
) -> bool:
    """Stamp the fire and reschedule (or retire past cease_at). ``False`` means
    the claim was taken while we worked and nothing was written.

    Recurring: snapshot THIS occurrence as its own Sent post AND advance the
    recurring template — one statement, so every posting stays visible instead of
    collapsing into a row that silently reschedules, and so the two can never
    come apart. For a dynamic post the snapshot carries the RESOLVED text and a
    static rendered doc, so history shows exactly what went out, not the prompt.
    One-shot: the row itself becomes the Sent record. ``tweet_url`` is ``None``
    for a post that went to Nostr alone."""
    if next_status == "scheduled":
        return bool(await posts_db.record_occurrence_and_advance(
            template_id=post_id, occurrence_id=occurrence_id,
            npub=row["npub"], doc=occurrence_doc, text_cache=text,
            tweet_url=tweet_url, sent_at=sent_at.isoformat(),
            occurrence_publish_at=str(row.get("publish_at")) if row.get("publish_at") else None,
            next_publish_at=next_publish.isoformat() if next_publish else None,
            claim_stamp=claim_stamp, title=title,
        ))
    return bool(await posts_db.mark_sent(
        post_id, sent_at.isoformat(), "sent", None, tweet_url,
        claim_stamp=claim_stamp, text_cache=text, title=title,
    ))


async def _nostr_alongside_x(
    runtime: Any, row: dict[str, Any], *, post_id: str, body: str, hosts: list[str],
    occurrence_id: str | None, options: dict[str, Any],
) -> dict[str, Any]:
    """Publish the body on Nostr after its tweet went out (``channels`` both).

    The tweet is live, so nothing here holds or pauses the post: a missing
    agent, a refused fare, or a relay miss is reported in the outcome."""
    owner = row["npub"]
    signer = await nostr_agent.load_signer(runtime, owner)
    if signer is None:
        return {"success": False, "reason": "nostr_agent_unprovisioned"}
    refusal = await _charge_nostr(runtime, owner)
    if refusal is not None:
        return {"success": False, **refusal}
    text, _ = _tagged(body, {}, hosts=hosts, post_id=post_id,
                      occurrence_id=occurrence_id, source="nostr")
    result = await _publish_body(
        runtime, owner, signer, text, options,
        identifier=occurrence_id or post_id,
        published_at=_published_at(row, recurring=occurrence_id is not None),
    )
    await _record_nostr(occurrence_id or post_id, result)
    await _schedule_nostr_harvest(
        post_id=occurrence_id or post_id, npub=owner, result=result,
        doc=None, text=body,
    )
    return _nostr_summary(result)


async def _publish_nostr_only(
    runtime: Any, row: dict[str, Any], *, post_id: str, claim_stamp: str | None,
    text: str, doc: dict[str, Any] | None, occurrence_doc: dict[str, Any],
    options: dict[str, Any], fallbacks: list[dict[str, Any]], hold: _Hold,
) -> dict[str, Any]:
    """Carry a post whose channels are Nostr alone. X is never consulted.

    The same money and lifecycle rules as the X send: charge before the
    publish, refund whenever it doesn't go out, hold on anything a later tick
    can retry (no agent yet, no fare, no relay took it), and take the fenced
    send mark before the irreversible step."""
    from tollbooth.tool_identity import capability_uuid

    owner = row["npub"]
    try:
        signer = await nostr_agent.load_signer(runtime, owner)
    except Exception as exc:  # noqa: BLE001 — an unreadable agent is retryable
        return await hold("nostr_agent_unavailable", detail=str(exc) or type(exc).__name__)
    if signer is None:
        return await hold(
            "nostr_agent_unprovisioned",
            detail="This post goes to Nostr only. Call provision_nostr_agent first.",
        )
    refusal = await _charge_nostr(runtime, owner)
    if refusal is not None:
        return await hold(refusal["reason"], detail=refusal["detail"], stage="post")

    next_status, next_publish, occurrence_id = _plan_firing(row)
    hosts = await _tag_hosts(owner, doc)
    text, occurrence_doc = _tagged(
        text, occurrence_doc, hosts=hosts, post_id=post_id,
        occurrence_id=occurrence_id, source="nostr",
    )
    stood_down = await _take_send_mark(
        runtime, capability_uuid(_NOSTR_POST), post_id=post_id, owner=owner,
        claim_stamp=claim_stamp, hold=hold,
    )
    if stood_down is not None:
        return stood_down

    result = await _publish_body(
        runtime, owner, signer, text, options,
        identifier=occurrence_id or post_id,
        published_at=_published_at(row, recurring=occurrence_id is not None),
    )
    if not result.get("success"):
        return await hold("nostr_no_relay_accepted", detail=_no_relay_detail(result),
                          nostr_post=_nostr_summary(result))

    occurrence_doc, note_messages, skipped_notes = _companion_notes(occurrence_doc, None)
    held = await _record_send(
        row, post_id=post_id, next_status=next_status, next_publish=next_publish,
        occurrence_id=occurrence_id, occurrence_doc=occurrence_doc, text=text,
        tweet_url=None, sent_at=_now(), claim_stamp=claim_stamp,
        title=fired_post_title(row),
    )
    if not held:
        logger.error(
            "publisher: published %s to Nostr (%s) but the claim had been taken.",
            post_id, result.get("event_id"),
        )
        return await _record({
            "post_id": post_id, "owner": owner, "outcome": "posted_claim_lost",
            "reason": "claim_reassigned_mid_publish", "nostr_post": _nostr_summary(result),
        })
    await _record_nostr(occurrence_id or post_id, result)
    await _schedule_nostr_harvest(
        post_id=occurrence_id or post_id, npub=owner, result=result,
        doc=occurrence_doc, text=text,
    )
    notes = await _companion_result(runtime, owner, note_messages, skipped_notes)
    return await _record({
        "post_id": post_id, "owner": owner, "outcome": "posted",
        "next_status": next_status, "channels": ["nostr"],
        "nostr_post": _nostr_summary(result),
        **({"fallbacks": fallbacks} if fallbacks else {}),
        **({"nostr": notes} if notes is not None else {}),
    })


async def publish_one(runtime: Any, post_id: str) -> dict[str, Any]:
    """Carry one claimed post to its channels — X, Nostr, or both — and record
    what happened.

    Returns the outcome dict that is also written to the audit ring, so a
    publication is legible whether you read the job result or the log.
    """
    from tollbooth.tool_identity import capability_uuid

    from excalibur_mcp.server import _resolve_x_client
    from excalibur_mcp.x_client import XAPIError

    post_tweet_id = capability_uuid("post_tweet")

    row = await posts_db.get_claimed(post_id)
    if row is None:
        return await _record({"post_id": post_id, "outcome": "gone"})
    owner = row["npub"]
    # The fencing token for every write we make about this post. `claim_for_post`
    # stamps `last_attempt_at = NOW()` on each claim, so it identifies OUR claim
    # specifically: if a later tick decides we died and re-claims, the stamp moves
    # and our writes stop matching. Captured once, here, rather than re-read later
    # — a value re-read after the theft would be the thief's, not ours.
    claim_stamp = str(row.get("last_attempt_at")) if row.get("last_attempt_at") else None

    def _billing_reason(billing: dict[str, Any], fallback: str) -> str:
        """The reason a billing call refused, as IT stated it.

        ``_apply_billing`` distinguishes a patron who is genuinely short of sats
        from a ledger it could not read — the second returns ``vault_unavailable``
        and charges nothing, and its own comment explains why: *never tell a
        funded patron "insufficient balance"*. Flattening both to
        ``insufficient_balance`` here undid that at the last step, and sent an
        owner with 844 sats to top up their account.
        """
        return str(billing.get("error_code") or fallback)

    async def _hold(reason: str, *, detail: str = "", **extra: Any) -> dict[str, Any]:
        """Leave the post ``scheduled`` for a later tick and say why — the
        situation is stamped on the post so it never sits silently.

        ``reason`` is the machine code a surface switches on; ``detail`` is the
        sentence a human needs. Recording only the first is how five unrelated
        OAuth failures all reached the owner as "X access expired", every one of
        them answered with a reconnect that did nothing."""
        try:
            reason = _stated(reason, post_id)
            await posts_db.mark_attempt(
                post_id, _now().isoformat(), reason, detail or None,
                claim_stamp=claim_stamp,
            )
            # Retry the half that failed. A post-phase hold says nothing about
            # the body — it is finished and already paid for — so the row goes
            # back to the POSTER's queue. `mark_attempt`'s blanket
            # sending → scheduled sent it to the resolver instead, and each
            # re-claim there burned one of five lifetime firing attempts.
            await posts_db.release_to_resolved(post_id, claim_stamp)
        except Exception:  # noqa: BLE001 — stamping is non-critical
            logger.exception("publisher: failed to stamp attempt on %s", post_id)
        return await _record({"post_id": post_id, "owner": owner, "outcome": "held",
                              "reason": _stated(reason, post_id),
                              **({"detail": detail} if detail else {}), **extra})

    async def _pause(reason: str, *, detail: str = "", **extra: Any) -> dict[str, Any]:
        """Like ``_hold``, but for a situation no later tick can resolve. The
        owner fixes the upstream cause and resumes the post themselves."""
        try:
            await posts_db.mark_paused(
                post_id, _now().isoformat(), _stated(reason, post_id), detail or None,
                claim_stamp=claim_stamp,
            )
        except Exception:  # noqa: BLE001 — stamping is non-critical
            logger.exception("publisher: failed to stamp attempt on %s", post_id)
        return await _record({"post_id": post_id, "owner": owner, "outcome": "paused",
                              "reason": _stated(reason, post_id),
                              **({"detail": detail} if detail else {}), **extra})

    # What went out is `render` — this firing's resolved blocks. `doc` is the
    # author's template and is never read for content here (nor written: the
    # publishing path holds no write handle on it at all). Legacy rows resolved
    # before `render` existed carry their rendered text in `doc`, so they fall
    # back to it; nothing else may.
    doc = _as_dict(row.get("doc"))
    rendered = _as_dict(row.get("render")) or doc or {}
    text = (row.get("text_cache") or "").strip()
    # The doc snapshotted into a recurring occurrence: the rendered blocks, so
    # history shows what was published rather than the prompt behind it.
    occurrence_doc: dict[str, Any] = rendered

    if not text:  # content reason — a body that resolved to nothing
        return await _hold("empty_text_cache")

    # 0. Where this post goes. A doc without `channels` is X only, as every post
    # was before Nostr was a channel of its own. A stored doc the publisher
    # cannot read is the owner's to fix, so it pauses rather than retrying.
    try:
        channels = nostr_post.channels_of(doc)
        nostr_options = nostr_post.options_of(doc) if channels.nostr else None
    except ValueError as exc:
        return await _pause("invalid_channels", detail=str(exc))
    if nostr_options is not None and not channels.x:
        return await _publish_nostr_only(
            runtime, row, post_id=post_id, claim_stamp=claim_stamp, text=text,
            doc=doc, occurrence_doc=occurrence_doc, options=nostr_options,
            fallbacks=_fallback_blocks(rendered), hold=_hold,
        )

    # 1. Resolve the owner's X bearer (no billing yet). — access reason
    #
    # The situation arrives carrying its evidence: which of the several very
    # different OAuth failures this was, what the provider actually answered,
    # and — for a grant killed by a renewal whose answer was lost — the moment
    # that happened. Keeping only the code is what made "reconnect X" the
    # standing advice for problems reconnecting could not touch.
    client, situation = await _resolve_x_client(owner)
    if client is None:
        return await _hold(
            (situation or {}).get("error_code") or "oauth_unavailable",
            detail=_situation_detail(situation),
        )

    # The body arrived FINISHED. Resolution is a separate phase now
    # (``resolver.py``): it runs under its own claim, bills per block, persists
    # each block as it completes, and only then marks the row ``resolved``. So
    # this function never calls an LLM, never branches on static-vs-dynamic, and
    # takes milliseconds — which is why it no longer needs to be a long-runner
    # able to outlive its container.
    # Which blocks are about to go out as the author's consolation rather than as
    # the post they asked for. The resolver stamps `fellBack` on the block itself,
    # so this survives a dead worker, a resumed render and the gap between the
    # resolve tick and the posting tick — none of which the resolve log row does.
    #
    # This list was declared here and never filled, so `fallbacks` on a publication
    # could not fire and every degraded send read as a clean one. Four flattened
    # templates posted their fallback line on schedule for days and nothing in the
    # log or the FE could distinguish them from real posts.
    fallbacks: list[dict[str, Any]] = _fallback_blocks(rendered)
    if not text:
        return await _hold("empty_after_resolve")

    # 2. Price + bill the owner for post_tweet (tranche-expiry guard inside).
    cost, denial = await runtime._resolve_pricing(post_tweet_id, "post_tweet", "write", {})
    if denial is not None:
        return await _hold(
            denial.get("error_code") or "pricing_unavailable",
            detail=_situation_detail(denial),
        )
    billing = await runtime._apply_billing(owner, "post_tweet", cost, [])
    if isinstance(billing, dict):
        # Short balance, expired tranche, or an unreadable ledger — leave it
        # scheduled and report which. — finance reason
        return await _hold(
            _billing_reason(billing, "insufficient_balance"),
            detail=_situation_detail(billing),
            stage="post", cost_sats=cost,
        )

    # 3. Tag the shop links. Whether this firing recurs is settled here, before
    # the send, because a recurring firing's sent copy is a new occurrence row
    # and its id has to be in the links that go out. The same decision is the
    # one recorded after the send, so the tag always names a row that exists.
    next_status, next_publish, occurrence_id = _plan_firing(row)
    body = text
    hosts = await _tag_hosts(owner, doc)
    text, occurrence_doc = _tagged(
        text, occurrence_doc, hosts=hosts, post_id=post_id,
        occurrence_id=occurrence_id, source="x",
    )

    # 4. Take permission to call X, and only then call it.
    #
    # This is the last instruction before the irreversible one, and its answer is
    # the authorization — not a log line. `mark_x_call_started` is a fenced
    # compare-and-set: it writes the evidence recovery will read, and it succeeds
    # only if we still own the claim. So a publisher that stalled in OAuth or
    # billing while a sweep reassigned its row finds zero rows matched and stands
    # down here, rather than posting a second copy of something already sent.
    #
    # An exception is treated exactly like a refusal. If the write's outcome is
    # unknown and we posted anyway, the row would still read `x_call_at IS NULL`
    # and recovery would conclude nothing was sent — which is the 2026-07-30
    # double-post rebuilt out of new parts.
    stood_down = await _take_send_mark(
        runtime, post_tweet_id, post_id=post_id, owner=owner,
        claim_stamp=claim_stamp, hold=_hold,
    )
    if stood_down is not None:
        return stood_down

    # 5. Post. On failure, refund the owner and leave the post retryable. — network reason
    try:
        result = await client.post_tweet(markdown_to_unicode(text))
    except XAPIError as exc:
        await runtime.rollback_debit(post_tweet_id, owner)
        # `reason` stays a stable, switchable code; X's own words go in `detail`.
        # They used to be concatenated into one string, so a surface could only
        # pattern-match prose — and when x_client substituted a canned sentence
        # for the body, the prose it matched was ours, not X's. An operator
        # asking "what is wrong with this post?" got a sentence written months
        # before their post existed.
        status = getattr(exc, "status_code", None)
        reason = f"x_api_error: {status}" if status else "x_api_error"
        detail = str(getattr(exc, "detail", "") or exc)
        if status in _X_NON_TRANSIENT:
            # The operator's X app is out of credits: only its human can fix it.
            await pleas.x_credits_spent(runtime)
            return await _pause(reason, detail=detail)
        return await _hold(reason, detail=detail)
    except _X_MAYBE_DELIVERED as exc:
        # The request REACHED X and we never saw the answer. `x_client` already
        # refuses to retry these at the HTTP layer — "the tweet may already be
        # live" — but that discipline was undone one level up: holding the post
        # hands it to the next tick, which posts it again.
        #
        # It did exactly that on 2026-07-30. X created tweet …0735014637900 at
        # 20:06:16; the read timed out; the 20:30 tick posted the same thing
        # again as …7064064160148. eXcalibur only ever recorded the second, so
        # the first is live on X with no row anywhere.
        #
        # A hold is the one thing this must never be, because a hold means "safe
        # to try again" and that is precisely what is not known. Pausing costs a
        # delayed post; guessing costs a duplicate public one, and only the human
        # can look at the timeline and say which happened.
        await runtime.rollback_debit(post_tweet_id, owner)
        logger.warning(
            "publisher: post_tweet for %s reached X but never answered (%s); "
            "pausing — a tweet may already be live.",
            post_id, type(exc).__name__,
        )
        return await _pause("x_post_outcome_unknown")
    except Exception as exc:  # noqa: BLE001 — money path, refund then report
        await runtime.rollback_debit(post_tweet_id, owner)
        # An exception can carry an empty message; its type still names it.
        return await _hold(str(exc) or type(exc).__name__)

    # 6. Stamp the fire and reschedule (or retire past cease_at), as decided in
    # step 3. Anchored on the SCHEDULED slot, not on the send time. See
    # _next_state: using the success moment compounds every delay into the next
    # occurrence.
    sent_at = _now()
    tweet_url = (result or {}).get("tweet_url") if isinstance(result, dict) else None
    await pleas.x_posting(runtime)

    occurrence_doc, note_messages, skipped_notes = _companion_notes(occurrence_doc, tweet_url)

    held = await _record_send(
        row, post_id=post_id, next_status=next_status, next_publish=next_publish,
        occurrence_id=occurrence_id, occurrence_doc=occurrence_doc, text=text,
        tweet_url=tweet_url, sent_at=sent_at, claim_stamp=claim_stamp,
        title=fired_post_title(row),
    )

    if not held:
        # The tweet is live and we are not the owner of record — another tick
        # re-claimed this post while we worked. Nothing here can un-send a tweet,
        # so the only honest move is to refuse to write over the new owner's state
        # and say plainly that a duplicate is likely already out. Silence here is
        # how the 2026-07-30 double-post went unnoticed for an afternoon.
        logger.error(
            "publisher: posted %s (%s) but the claim had been taken — a duplicate "
            "tweet is likely. Expected claim stamp %s.",
            post_id, tweet_url or "no url", claim_stamp,
        )
        return await _record({
            "post_id": post_id, "owner": owner, "outcome": "posted_claim_lost",
            "tweet_url": tweet_url, "reason": "claim_reassigned_mid_publish",
        })

    # Schedule decaying-cadence metrics harvests. Best-effort and after the row
    # is durable: a harvest miss is recoverable on the next operator sweep, a
    # lost send is not. X drops non_public/organic metrics after 30 days.
    try:
        from excalibur_mcp.metrics_harvest import schedule_after_send

        await schedule_after_send(
            post_id=post_id,
            tweet_id=(result or {}).get("tweet_id") if isinstance(result, dict) else None,
            tweet_url=tweet_url,
            npub=owner,
            sent_at=sent_at,
            doc=occurrence_doc,
            text=text,
            voice_id=owner,
        )
    except Exception:  # noqa: BLE001 — never fail a publication over harvest setup
        logger.exception("publisher: metrics schedule failed for %s", post_id)

    # Nostr goes LAST — the send is already recorded, so a slow relay never
    # delays it and a relay miss never un-sends the live tweet. The body goes
    # when the post's channels include Nostr; companion notes as they always did.
    nostr_post_result: dict[str, Any] | None = None
    if nostr_options is not None:
        nostr_post_result = await _nostr_alongside_x(
            runtime, row, post_id=post_id, body=body, hosts=hosts,
            occurrence_id=occurrence_id, options=nostr_options,
        )
    nostr_result = await _companion_result(runtime, owner, note_messages, skipped_notes)

    # `fallbacks` rides along on a SUCCESSFUL publication on purpose: the tweet
    # went out, but not with the words the author asked for. Without it the run
    # reads as a clean success and the degradation is invisible. `nostr` rides
    # along the same way — a companion note that missed its relays is reported,
    # never a reason to un-send the post.
    return await _record({
        "post_id": post_id, "owner": owner, "outcome": "posted",
        "next_status": next_status,
        "tweet_id": (result or {}).get("tweet_id") if isinstance(result, dict) else None,
        "tweet_url": tweet_url,
        **({"fallbacks": fallbacks} if fallbacks else {}),
        **({"nostr": nostr_result} if nostr_result is not None else {}),
        **({"nostr_post": nostr_post_result} if nostr_post_result is not None else {}),
    })


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _situation_detail(situation: dict[str, Any] | None) -> str:
    """The most informative sentence a situation dict carries, or "".

    Prefers ``detail`` — the provider's own words, redacted, set by the wheel
    for the failures that have any — and falls back to ``error``, the recipe's
    prose. Both are safe to store and show; neither ever holds a credential.
    """
    if not isinstance(situation, dict):
        return ""
    return str(situation.get("detail") or situation.get("error") or "").strip()


def _stated(reason: Any, post_id: str) -> str:
    """A held post must always say why. This is the backstop that guarantees it.

    Upstream situations reach us as ``{"error_code": None}`` as readily as with
    the key absent, and ``str(SomeError())`` is legitimately empty — either way a
    caller can hand over a blank reason and the log then shows a post that
    quietly didn't publish, which is the exact failure this service keeps
    relearning. A blank arriving here is a bug at the call site, so it's logged
    as one rather than silently papered over.
    """
    text = str(reason or "").strip()
    if text:
        return text
    logger.warning("publisher: a hold on %s carried no reason — call site bug", post_id)
    return "unreported"


async def _record(outcome: dict[str, Any]) -> dict[str, Any]:
    """Append this publication to the audit ring and hand the outcome back.

    Every exit from ``publish_one`` goes through here, so a publication cannot
    finish without leaving a trace — provided the write lands. On 2026-07-31
    three ticks launched a publisher for the same post and the log showed only
    the launches: the posts were correctly released, but their publication rows
    never appeared, and a tick that dispatched work it never heard back from
    reads exactly like a publisher that died. A single Neon hiccup on this
    INSERT was enough to erase the evidence.

    So the write is retried once, and a loss that survives the retry is logged
    at ERROR rather than swallowed at exception level. The post row's
    ``last_attempt_reason`` / ``last_attempt_detail`` remain the durable record
    either way — they are written before this, by ``_hold``/``_pause``.
    """
    row = {"kind": "publication", **outcome}
    for attempt in (1, 2):
        try:
            await scheduler_runs.record_run(row)
            return outcome
        except Exception:  # noqa: BLE001 — audit must never fail the publication
            if attempt == 1:
                logger.warning(
                    "publisher: audit write for %s failed; retrying once",
                    outcome.get("post_id"),
                )
                continue
            logger.error(  # noqa: TRY400 — the traceback is in the warning above
                "publisher: LOST the audit row for %s (outcome=%s, reason=%s). "
                "The post row still carries the reason; the traffic log will "
                "show a launch with no publication.",
                outcome.get("post_id"), outcome.get("outcome"),
                outcome.get("reason"), exc_info=True,
            )
    return outcome
