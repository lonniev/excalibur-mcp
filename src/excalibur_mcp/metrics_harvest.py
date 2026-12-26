"""Post-metrics harvest — decaying cadence, derived scores, scheduler hook.

X only exposes ``non_public_metrics`` / ``organic_metrics`` for 30 days after a
post is authored. Whatever is not snapshotted inside that window is gone. This
module owns:

* the cadence table (t+15m … t+28d),
* scheduling jobs when a post is sent,
* draining due jobs on each scheduler tick,
* pure derived scores (escape velocity, breakout ratio, link-placement cohort).

The X API client and the DB layer stay thin; composition lives here.
"""

from __future__ import annotations

import logging
import re
import statistics
from datetime import datetime, timedelta, timezone
from typing import Any

from excalibur_mcp.db import followers as followers_db
from excalibur_mcp.db import metrics as metrics_db

logger = logging.getLogger(__name__)

# Decaying cadence: (key, offset_seconds). Hard stop at day 28 for margin
# against X's 30-day metrics cliff — after day 30 the fields are gone forever.
HARVEST_CADENCE: tuple[tuple[str, int], ...] = (
    ("15m", 15 * 60),
    ("1h", 60 * 60),
    ("6h", 6 * 60 * 60),
    ("24h", 24 * 60 * 60),
    ("72h", 72 * 60 * 60),
    ("7d", 7 * 24 * 60 * 60),
    ("28d", 28 * 24 * 60 * 60),
)
MAX_HARVEST_AGE_DAYS = 28
MAX_HARVEST_ATTEMPTS = 5
# Per harvest tick: schedule at most this many historical Nostr posts so a
# backfill cannot fan every missed note out to every relay at once.
NOSTR_BACKFILL_PER_TICK = 8

_TWEET_ID_RE = re.compile(
    r"(?:x\.com|twitter\.com)/\S*?status(?:es)?/(\d+)", re.IGNORECASE
)

CADENCE_OFFSETS: dict[str, int] = {k: s for k, s in HARVEST_CADENCE}


def parse_sent_at(value: Any) -> datetime | None:
    """A stored send timestamp as aware UTC, or ``None`` when unreadable."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        raw = str(value).strip().replace("Z", "+00:00")
        if " " in raw and "T" not in raw:
            raw = raw.replace(" ", "T", 1)
        if raw.endswith("+00"):
            raw = raw + ":00"
        try:
            dt = datetime.fromisoformat(raw)
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def pull_forward_if_none_due(
    jobs: list[dict[str, Any]], *, now: datetime | None = None,
) -> list[dict[str, Any]]:
    """If every job is still in the future, make the earliest one due now.

    Backfill uses this when ``last_sent_at`` is missing (cadence would otherwise
    start at +15m from now) so a historical note is harvested on the next tick.
    """
    if not jobs:
        return jobs
    when = now or datetime.now(timezone.utc)
    if any(j["due_at"] <= when for j in jobs):
        return jobs
    earliest = min(jobs, key=lambda j: j["due_at"])
    earliest["due_at"] = when
    return jobs


def tweet_id_from_url(url: str | None) -> str | None:
    """Extract a numeric tweet id from an x.com / twitter.com status URL."""
    if not url:
        return None
    m = _TWEET_ID_RE.search(str(url))
    return m.group(1) if m else None


def jobs_for_send(
    *,
    post_id: str,
    tweet_id: str | None,
    npub: str,
    sent_at: datetime,
    link_placement: str | None = None,
    snippet_ids: list[str] | None = None,
    voice_id: str | None = None,
    channel: str = "x",
    native_id: str | None = None,
) -> list[dict[str, Any]]:
    """Build the seven decaying-cadence harvest jobs for a newly-sent post."""
    if sent_at.tzinfo is None:
        sent_at = sent_at.replace(tzinfo=timezone.utc)
    place = normalize_link_placement(link_placement)
    native = native_id or tweet_id
    jobs: list[dict[str, Any]] = []
    for key, offset_s in HARVEST_CADENCE:
        jobs.append(
            {
                "post_id": post_id,
                "tweet_id": tweet_id,
                "npub": npub,
                "cadence_key": key,
                "due_at": sent_at + timedelta(seconds=offset_s),
                "sent_at": sent_at,
                "link_placement": place,
                "snippet_ids": list(snippet_ids or []),
                "voice_id": voice_id,
                "channel": channel or "x",
                "native_id": native,
            }
        )
    return jobs


def _parse_snippet_ids(doc: Any) -> list[str]:
    """Collect snippet ids referenced by a post doc (best-effort)."""
    if not isinstance(doc, dict):
        return []
    out: list[str] = []
    for b in doc.get("blocks") or []:
        if not isinstance(b, dict):
            continue
        sid = b.get("snippet_id") or b.get("snippetId")
        if sid and str(sid) not in out:
            out.append(str(sid))
    return out


# Three-state placement. Never invent ``body`` for a missing value — that was the
# #360 field-report failure mode (every row read "Body", cohort had zero variance).
LINK_PLACEMENTS: frozenset[str] = frozenset({"none", "body", "first_reply"})


def normalize_link_placement(value: Any) -> str:
    """Coerce a stored/detected placement into ``none`` | ``body`` | ``first_reply``.

    Unknown, blank, and null all become ``none``. Synonyms accepted so FE/API
    stamps stay robust (``reply`` → ``first_reply``, ``no_link`` → ``none``).
    """
    if value is None:
        return "none"
    raw = str(value).strip().lower().replace("-", "_").replace(" ", "_")
    if not raw:
        return "none"
    if raw in LINK_PLACEMENTS:
        return raw
    if raw in {"reply", "firstreply", "in_reply", "in_first_reply"}:
        return "first_reply"
    if raw in {"no_link", "nolink", "missing", "null"}:
        return "none"
    if raw in {"in_body", "body_link"}:
        return "body"
    return "none"


def _detect_link_placement(text: str | None) -> str:
    """Heuristic from outgoing body text: URL present → ``body``; else ``none``.

    Cannot see a first-reply link (that text is not in the body). Composition-time
    stamps override this via :func:`resolve_link_placement`.
    """
    if not text:
        return "none"
    if re.search(r"https?://\S+", text):
        return "body"
    return "none"


def resolve_link_placement(
    *,
    link_placement: Any = None,
    doc: Any = None,
    text: str | None = None,
) -> str:
    """Pick the placement stamp for a send, in priority order:

    1. Explicit ``link_placement`` arg (publisher / recovery tool).
    2. ``doc.link_placement`` composition-time stamp (``first_reply`` lives here).
    3. Body-text heuristic (``body`` | ``none`` only).
    """
    # Treat an explicit empty string as "not provided" so callers can pass through
    # optional fields without forcing none over a doc stamp.
    if link_placement is not None and str(link_placement).strip() != "":
        return normalize_link_placement(link_placement)

    if isinstance(doc, dict):
        stamped = doc.get("link_placement") or doc.get("linkPlacement")
        if stamped is not None and str(stamped).strip() != "":
            return normalize_link_placement(stamped)

    return _detect_link_placement(text)


def clicks_for_placement(
    url_link_clicks: Any, link_placement: str | None
) -> int | None:
    """Clicks are only meaningful when a link was placed.

    For ``none``, return ``None`` (FE renders "—") even if the harvest stored 0 —
    zero clicks on a no-link post is not a measured fact, and conflating it with
    a real zero on a body link was the #360 Clicks-column ambiguity.
    """
    place = normalize_link_placement(link_placement)
    if place == "none":
        return None
    if url_link_clicks is None:
        return None
    try:
        return int(url_link_clicks)
    except (TypeError, ValueError):
        return None


async def schedule_after_send(
    *,
    post_id: str,
    tweet_id: str | None,
    tweet_url: str | None,
    npub: str,
    sent_at: datetime | None = None,
    doc: Any = None,
    text: str | None = None,
    voice_id: str | None = None,
    link_placement: str | None = None,
) -> int:
    """Schedule harvest jobs after a successful publication. Best-effort."""
    tid = tweet_id or tweet_id_from_url(tweet_url)
    if not tid:
        logger.warning("schedule_after_send: no tweet_id for post %s", post_id)
        return 0
    when = sent_at or datetime.now(timezone.utc)
    jobs = jobs_for_send(
        post_id=post_id,
        tweet_id=tid,
        npub=npub,
        sent_at=when,
        link_placement=resolve_link_placement(
            link_placement=link_placement, doc=doc, text=text
        ),
        snippet_ids=_parse_snippet_ids(doc),
        voice_id=voice_id or npub,
    )
    try:
        n = await metrics_db.schedule_jobs(jobs)
        logger.info("metrics: scheduled %d harvest jobs for post %s tweet %s", n, post_id, tid)
        return n
    except Exception:  # noqa: BLE001 — never fail a publication over harvest setup
        logger.exception("metrics: failed to schedule harvest for %s", post_id)
        return 0


async def schedule_nostr_after_send(
    *,
    post_id: str,
    npub: str,
    event_id: str | None = None,
    naddr: str | None = None,
    sent_at: datetime | None = None,
    doc: Any = None,
    text: str | None = None,
    voice_id: str | None = None,
    link_placement: str | None = None,
    catch_up: bool = False,
) -> int:
    """Schedule Nostr harvest jobs after a successful Nostr publication.

    ``catch_up`` is for backfill: if the original send time is unknown, every
    cadence offset would otherwise sit in the future and the note would wait
    15 minutes for its first harvest. Live sends leave ``catch_up`` off.
    """
    native = (event_id or "").strip() or (naddr or "").strip()
    if not native:
        logger.warning("schedule_nostr_after_send: no nostr id for post %s", post_id)
        return 0
    when = sent_at or datetime.now(timezone.utc)
    jobs = jobs_for_send(
        post_id=post_id,
        tweet_id=None,
        npub=npub,
        sent_at=when,
        link_placement=resolve_link_placement(
            link_placement=link_placement, doc=doc, text=text
        ),
        snippet_ids=_parse_snippet_ids(doc),
        voice_id=voice_id or npub,
        channel="nostr",
        native_id=native,
    )
    if catch_up:
        pull_forward_if_none_due(jobs)
    try:
        n = await metrics_db.schedule_jobs(jobs)
        logger.info("metrics: scheduled %d Nostr harvest jobs for post %s id %s", n, post_id, native)
        return n
    except Exception:  # noqa: BLE001
        logger.exception("metrics: failed to schedule Nostr harvest for %s", post_id)
        return 0


async def harvest_one(client: Any, job: dict[str, Any]) -> dict[str, Any]:
    """Fetch X metrics for one claimed job and append a snapshot."""
    from excalibur_mcp.metrics_providers import XMetricsProvider

    return await _harvest_with_provider(XMetricsProvider(client), job)


async def harvest_nostr_one(job: dict[str, Any]) -> dict[str, Any]:
    """Query relays for one claimed Nostr job and append a snapshot."""
    from excalibur_mcp.metrics_providers import NostrMetricsProvider

    return await _harvest_with_provider(NostrMetricsProvider(), job)


async def _harvest_with_provider(provider: Any, job: dict[str, Any]) -> dict[str, Any]:
    """Run ``provider.harvest`` and persist the snapshot, or mark the job failed."""
    job_id = job["job_id"]
    cadence = job.get("cadence_key") or ""
    t_offset = CADENCE_OFFSETS.get(cadence, 0)
    try:
        metrics = await provider.harvest(job)
    except Exception as exc:  # noqa: BLE001
        attempts = int(job.get("attempts") or 1)
        dead = attempts >= MAX_HARVEST_ATTEMPTS
        await metrics_db.mark_job_failed(job_id, str(exc) or type(exc).__name__, dead=dead)
        return {
            "job_id": job_id,
            "outcome": "dead" if dead else "retry",
            "reason": str(exc) or type(exc).__name__,
        }

    await metrics_db.insert_snapshot(
        post_id=job["post_id"],
        tweet_id=metrics.get("tweet_id"),
        npub=job["npub"],
        t_offset=t_offset,
        impressions=metrics.get("impressions"),
        likes=metrics.get("likes"),
        replies=metrics.get("replies"),
        reposts=metrics.get("reposts"),
        quotes=metrics.get("quotes"),
        bookmarks=metrics.get("bookmarks"),
        url_link_clicks=metrics.get("url_link_clicks"),
        user_profile_clicks=metrics.get("user_profile_clicks"),
        # Always persist the three-state value so raw snapshots never carry null
        # that a later reader could mis-render as "Body".
        link_placement=normalize_link_placement(job.get("link_placement")),
        snippet_ids=job.get("snippet_ids") or [],
        voice_id=job.get("voice_id"),
        cadence_key=cadence,
        raw=metrics.get("raw"),
        channel=metrics.get("channel") or job.get("channel") or "x",
        native_id=metrics.get("native_id") or job.get("native_id"),
        reactions=metrics.get("reactions"),
        zaps_count=metrics.get("zaps_count"),
        zaps_sats=metrics.get("zaps_sats"),
    )
    await metrics_db.mark_job_done(job_id)
    return {
        "job_id": job_id,
        "post_id": job["post_id"],
        "tweet_id": metrics.get("tweet_id"),
        "native_id": metrics.get("native_id"),
        "channel": metrics.get("channel") or job.get("channel") or "x",
        "cadence_key": cadence,
        "outcome": "captured",
        "impressions": metrics.get("impressions"),
        "zaps_sats": metrics.get("zaps_sats"),
    }


async def backfill_missing_nostr_harvests(
    runtime: Any = None, *, limit: int = NOSTR_BACKFILL_PER_TICK,
) -> dict[str, Any]:
    """Idempotently schedule harvests for sent Nostr posts that have none yet.

    Harvest jobs used to be written only at send time, so notes published
    before Nostr harvesting shipped never entered the queue. This sweep finds
    a bounded batch of those rows and runs them through
    ``backfill_schedule_for_sent``, which is itself idempotent
    (``ON CONFLICT DO NOTHING``).
    """
    from excalibur_mcp.db import posts as posts_db
    from excalibur_mcp.tools.metrics import backfill_schedule_for_sent

    try:
        rows = await posts_db.list_sent_nostr_without_harvest_jobs(limit=limit)
    except Exception:  # noqa: BLE001 — a missed sweep is retried next tick
        logger.exception("metrics: listing Nostr posts missing harvest jobs failed")
        return {"posts": 0, "scheduled": 0, "failed": 0}

    scheduled = 0
    failed = 0
    for row in rows:
        npub = str(row.get("npub") or "")
        post_id = str(row.get("post_id") or "")
        if not npub or not post_id:
            failed += 1
            continue
        try:
            out = await backfill_schedule_for_sent(runtime, npub=npub, post_id=post_id)
        except Exception:  # noqa: BLE001
            logger.exception("metrics: Nostr harvest backfill failed for %s", post_id)
            failed += 1
            continue
        if out.get("success"):
            scheduled += int(out.get("scheduled") or 0)
        else:
            failed += 1
    if rows:
        logger.info(
            "metrics: Nostr harvest backfill posts=%d scheduled=%d failed=%d",
            len(rows), scheduled, failed,
        )
    return {"posts": len(rows), "scheduled": scheduled, "failed": failed}


async def process_due_harvests(runtime: Any, channel: str | None = None) -> dict[str, Any]:
    """One harvest sweep: claim due jobs, fetch metrics per owner, append snapshots.

    Hooked from the scheduler tick. Groups jobs by npub so each patron's OAuth
    session is restored once per sweep. A bounded Nostr backfill runs first so
    historical notes that never received harvest jobs become due on this tick.
    """
    backfill: dict[str, Any] = {"posts": 0, "scheduled": 0, "failed": 0}
    if channel in (None, "", "nostr"):
        try:
            backfill = await backfill_missing_nostr_harvests(runtime)
        except Exception:  # noqa: BLE001 — backfill must never sink a harvest sweep
            logger.exception("metrics: Nostr harvest backfill sweep failed")

    now = datetime.now(timezone.utc)
    try:
        jobs = await metrics_db.claim_due_jobs(now.isoformat())
    except Exception:  # noqa: BLE001
        logger.exception("metrics: claim_due_jobs failed")
        return {
            "kind": "harvest", "captured": [], "failed": [], "processed": 0,
            "backfill": backfill,
        }

    if channel in ("x", "nostr"):
        jobs = [j for j in jobs if (j.get("channel") or "x") == channel]
    if not jobs:
        return {
            "kind": "harvest", "captured": [], "failed": [], "processed": 0,
            "backfill": backfill,
        }

    by_owner: dict[str, list[dict[str, Any]]] = {}
    for j in jobs:
        by_owner.setdefault(str(j.get("npub") or ""), []).append(j)

    captured: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []

    # Lazy import — same reason the post phase imports publish_one only when needed.
    from excalibur_mcp.server import _resolve_x_client

    async def _run_job(job: dict[str, Any], runner) -> None:
        try:
            out = await runner(job)
        except Exception as exc:  # noqa: BLE001
            logger.exception("metrics: harvest failed for %s", job.get("job_id"))
            attempts = int(job.get("attempts") or 1)
            dead = attempts >= MAX_HARVEST_ATTEMPTS
            await metrics_db.mark_job_failed(
                job["job_id"], str(exc) or type(exc).__name__, dead=dead
            )
            out = {
                "job_id": job["job_id"],
                "outcome": "dead" if dead else "retry",
                "reason": str(exc) or type(exc).__name__,
            }
        if out.get("outcome") == "captured":
            captured.append(out)
        else:
            failed.append(out)

    for owner, owner_jobs in by_owner.items():
        if not owner:
            for j in owner_jobs:
                await metrics_db.mark_job_failed(j["job_id"], "missing_npub", dead=True)
                failed.append({"job_id": j["job_id"], "outcome": "dead", "reason": "missing_npub"})
            continue
        await capture_daily_nostr_followers(owner)
        nostr_jobs = [j for j in owner_jobs if (j.get("channel") or "x") == "nostr"]
        x_jobs = [j for j in owner_jobs if (j.get("channel") or "x") != "nostr"]
        for j in nostr_jobs:
            await _run_job(j, harvest_nostr_one)
        if not x_jobs:
            continue
        client, situation = await _resolve_x_client(owner)
        if client is None:
            reason = (
                (situation or {}).get("error_code")
                or (situation or {}).get("error")
                or "oauth_unavailable"
            )
            for j in x_jobs:
                attempts = int(j.get("attempts") or 1)
                dead = attempts >= MAX_HARVEST_ATTEMPTS
                await metrics_db.mark_job_failed(j["job_id"], str(reason), dead=dead)
                failed.append({
                    "job_id": j["job_id"],
                    "owner": owner,
                    "outcome": "dead" if dead else "retry",
                    "reason": str(reason),
                })
            continue
        await capture_daily_followers(owner, client)
        for j in x_jobs:
            await _run_job(j, lambda job, c=client: harvest_one(c, job))

    summary = {
        "kind": "harvest",
        "captured": captured,
        "failed": failed,
        "processed": len(captured) + len(failed),
        "backfill": backfill,
    }
    logger.info(
        "metrics harvest: captured=%d failed=%d", len(captured), len(failed)
    )
    return summary


# -- Derived metrics (computed on the patron's own corpus) -------------------


# Breakout needs a stable personal baseline. Below this many posts with a final
# reading, the median is too thin to discriminate — callers suppress to None.
BREAKOUT_MIN_SAMPLE = 5
# The trend card offers 30 and 90 days; keep a little over the longer one.
FOLLOWER_HISTORY_DAYS = 92


def escape_velocity(
    impressions_t15: int | float | None,
    rolling_median_t15: int | float | None,
) -> float | None:
    """t+15m impressions ÷ patron rolling median. Actionable while the window is open."""
    if impressions_t15 is None or rolling_median_t15 is None:
        return None
    med = float(rolling_median_t15)
    if med <= 0:
        return None
    return float(impressions_t15) / med


def breakout_ratio(
    impressions: int | float | None,
    rolling_median_impressions: int | float | None,
) -> float | None:
    """Final reach ÷ patron rolling-median final reach.

    Pair of escape velocity: EV is early momentum vs baseline (t+15m); breakout is
    final reach vs the same kind of personal baseline. Values >>1 outpaced the
    patron's typical post; <<1 under-reached. Follower count is the wrong
    denominator — X does not deliver every post to every follower — so this is
    scale-free on the patron's own corpus instead.
    """
    if impressions is None or rolling_median_impressions is None:
        return None
    med = float(rolling_median_impressions)
    if med <= 0:
        return None
    return float(impressions) / med


def link_placement_cohort(rows: list[dict[str, Any]]) -> dict[str, dict[str, float | int]]:
    """Median impressions by ``link_placement`` over the patron's corpus.

    Each bucket is ``{"median": float, "n": int}`` so the FE can dim underpowered
    groups (n<3) instead of presenting a single-post "median" as authoritative.
    Placement values are normalized to the three-state set; unknown/null → none.
    """
    buckets: dict[str, list[float]] = {}
    for r in rows:
        place = normalize_link_placement(r.get("link_placement"))
        imp = r.get("impressions")
        if imp is None:
            continue
        try:
            buckets.setdefault(place, []).append(float(imp))
        except (TypeError, ValueError):
            continue
    return {
        k: {"median": float(statistics.median(v)), "n": len(v)}
        for k, v in buckets.items()
        if v
    }


def _as_nonneg_float(value: Any) -> float | None:
    if value is None:
        return None
    try:
        n = float(value)
    except (TypeError, ValueError):
        return None
    if n < 0:
        return None
    return n


def _rate(numerator: Any, denominator: Any) -> float | None:
    """num ÷ den when both are present and den > 0; else None (never invent 0)."""
    num = _as_nonneg_float(numerator)
    den = _as_nonneg_float(denominator)
    if num is None or den is None or den <= 0:
        return None
    return num / den


def profile_click_rate(
    user_profile_clicks: int | float | None, impressions: int | float | None
) -> float | None:
    """Profile clicks ÷ impressions — strongest free intent proxy on X."""
    return _rate(user_profile_clicks, impressions)


def bookmark_rate(
    bookmarks: int | float | None, impressions: int | float | None
) -> float | None:
    """Bookmarks ÷ impressions — save-for-later intent / evergreen separator."""
    return _rate(bookmarks, impressions)


def reply_rate(
    replies: int | float | None, impressions: int | float | None
) -> float | None:
    """Replies ÷ impressions — isolated from the blended engagement mix."""
    return _rate(replies, impressions)


def quote_to_repost_ratio(
    quotes: int | float | None, reposts: int | float | None
) -> float | None:
    """Quotes ÷ reposts — commentary/out-of-network vs mere agreement."""
    return _rate(quotes, reposts)


def views_per_follower(
    median_views: int | float | None, followers: int | float | None
) -> float | None:
    """Typical views per post ÷ followers — how far a post travels past them."""
    return _rate(median_views, followers)


def engagement_rate(rows: list[dict[str, Any]]) -> float | None:
    """Likes + replies + reposts + quotes ÷ impressions, pooled over the rows.

    Pooled, not a median of per-post rates: at small reach most posts have zero
    engagement, so a per-post median reads 0 and hides the few that land.
    """
    views = 0
    acts = 0
    for r in rows:
        imp = r.get("impressions")
        if imp is None:
            continue
        try:
            views += int(imp)
            acts += sum(int(r.get(k) or 0) for k in ("likes", "replies", "reposts", "quotes"))
        except (TypeError, ValueError):
            continue
    return _rate(acts, views)


def follower_growth(history: list[dict[str, Any]], *, window_days: int = 30) -> dict[str, Any] | None:
    """Change from the oldest reading inside ``window_days`` to the newest.

    Reports the real span it covers (``days``), which is shorter than the window
    until enough history exists. None with fewer than two readings.
    """
    if len(history) < 2:
        return None
    newest = history[-1]
    try:
        cutoff = datetime.fromisoformat(newest["date"]).date() - timedelta(days=window_days)
    except (KeyError, TypeError, ValueError):
        return None
    inside = [h for h in history if datetime.fromisoformat(h["date"]).date() >= cutoff]
    if len(inside) < 2:
        return None
    oldest = inside[0]
    start, end = oldest.get("followers"), newest.get("followers")
    if start is None or end is None:
        return None
    days = (
        datetime.fromisoformat(newest["date"]).date()
        - datetime.fromisoformat(oldest["date"]).date()
    ).days
    return {
        "from_date": oldest["date"],
        "to_date": newest["date"],
        "days": days,
        "delta": int(end) - int(start),
        # Signed: a loss is a fact to report, so not _rate (non-negative only).
        "percent": (int(end) - int(start)) / int(start) if int(start) > 0 else None,
    }


async def record_follower_reading(
    npub: str, me: dict[str, Any], *, channel: str = "x"
) -> None:
    """Write today's follower reading from a metrics lookup."""
    fc = me.get("followers_count")
    if fc is None:
        return
    fg = me.get("following_count")
    try:
        await followers_db.record_daily(
            npub,
            followers=int(fc),
            following=None if fg is None else int(fg),
            channel=channel,
        )
    except Exception:  # noqa: BLE001
        logger.exception("followers: record_daily failed for %s", npub[:16])


async def capture_daily_followers(npub: str, client: Any) -> None:
    """Once per UTC day per patron: read the X follower count and keep it.

    Best-effort — a missed day is a gap in the trend, never a failed sweep.
    """
    try:
        if await followers_db.has_reading_today(npub, channel="x"):
            return
        me = await client.get_me_with_metrics()
    except Exception:  # noqa: BLE001
        logger.exception("followers: daily lookup failed for %s", npub[:16])
        return
    await record_follower_reading(npub, me, channel="x")


async def lookup_nostr_follower_counts(npub: str) -> dict[str, int | None]:
    """Live Nostr agent follower/following counts. Unknown stays ``None``."""
    from excalibur_mcp.nostr_followers import lookup_agent_follow_counts

    try:
        return await lookup_agent_follow_counts(npub)
    except Exception:  # noqa: BLE001
        logger.exception("followers: Nostr lookup failed for %s", npub[:16])
        return {"followers_count": None, "following_count": None}


async def capture_daily_nostr_followers(npub: str) -> None:
    """Once per UTC day per patron: harvest the Nostr agent's counts and keep them.

    Best-effort — a missed day is a gap in the trend, never a failed sweep.
    """
    try:
        if await followers_db.has_reading_today(npub, channel="nostr"):
            return
        counts = await lookup_nostr_follower_counts(npub)
    except Exception:  # noqa: BLE001
        logger.exception("followers: Nostr daily lookup failed for %s", npub[:16])
        return
    await record_follower_reading(npub, counts, channel="nostr")


def time_of_day_cohort(rows: list[dict[str, Any]]) -> dict[str, dict[str, float | int]]:
    """Median impressions by UTC send hour (``HH`` keys) over the corpus.

    Each row needs ``last_sent_at`` (ISO) and ``impressions``. Bad timestamps
    and missing impressions are skipped — underpowered cohorts still accumulate.

    Each bucket is ``{"median": float, "n": int}`` so charts can encode sample
    size (opacity / count label) instead of treating n=1 as a solid median.
    """
    buckets: dict[str, list[float]] = {}
    for r in rows:
        sent = r.get("last_sent_at")
        imp = r.get("impressions")
        if not sent or imp is None:
            continue
        try:
            val = float(imp)
        except (TypeError, ValueError):
            continue
        try:
            raw = str(sent).replace("Z", "+00:00")
            dt = datetime.fromisoformat(raw)
        except (TypeError, ValueError):
            continue
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        hour = dt.astimezone(timezone.utc).strftime("%H")
        buckets.setdefault(hour, []).append(val)
    return {
        k: {"median": float(statistics.median(v)), "n": len(v)}
        for k, v in buckets.items()
        if v
    }


def _median(values: list[int | float]) -> float | None:
    if not values:
        return None
    return float(statistics.median(values))


def _reach_of(row: dict[str, Any], channel: str) -> int | None:
    """The corpus ranking metric: impressions on X, engagement on Nostr."""
    if channel == "nostr":
        from excalibur_mcp.metrics_providers import engagement_of

        return engagement_of(row)
    if row.get("impressions") is None:
        return None
    try:
        return int(row["impressions"])
    except (TypeError, ValueError):
        return None


async def compute_post_performance(
    npub: str,
    *,
    follower_count: int | None = None,
    following_count: int | None = None,
    channel: str = "x",
) -> dict[str, Any]:
    """Derived scores across a patron's harvested corpus.

    ``follower_count`` is retained as a display-only corpus stat (the FE still
    shows it). Breakout ratio no longer uses it — see ``breakout_ratio``.
    ``channel`` is ``x`` (default, existing callers), ``nostr``, or ``all``.
    Follower history and 30-day growth follow that channel: ``nostr`` reads
    only Nostr snapshots, and ``x`` / ``all`` keep the existing X series.
    """
    from excalibur_mcp.channels import snapshot_channel
    from excalibur_mcp.metrics_providers import engagement_of
    wanted_preview = (channel or "x").strip().lower()
    history_channel = "nostr" if wanted_preview == "nostr" else "x"
    try:
        follower_history = await followers_db.list_history(
            npub, days=FOLLOWER_HISTORY_DAYS, channel=history_channel
        )
    except Exception:  # noqa: BLE001
        logger.exception("followers: list_history failed for %s", npub[:16])
        follower_history = []
    followers_out = {
        "follower_count": follower_count,
        "following_count": following_count,
        "follower_history": follower_history,
        "follower_growth_30d": follower_growth(follower_history, window_days=30),
    }

    snaps = await metrics_db.list_all_for_npub(npub)
    wanted = (channel or "x").strip().lower()
    if wanted in ("x", "nostr"):
        snaps = [s for s in snaps if snapshot_channel(s) == wanted]
    score_channel = "nostr" if wanted == "nostr" else "x"
    if wanted == "all":
        score_channel = "all"
    if not snaps:
        return {
            "npub": npub,
            **followers_out,
            "posts": [],
            "cohorts": {"link_placement": {}, "time_of_day": {}},
            "channel": wanted,
            "corpus": {"snapshot_count": 0, "post_count": 0},
        }

    by_post: dict[str, list[dict[str, Any]]] = {}
    for s in snaps:
        key = str(s["post_id"])
        if wanted == "all":
            key = f"{key}:{snapshot_channel(s)}"
        by_post.setdefault(key, []).append(s)

    # Human identity (title / opening words / posted date) lives on posts, not
    # on the metric snapshots. One batch lookup so the FE never has to show a
    # bare hash as the row's visible name.
    from excalibur_mcp.db import posts as posts_db

    identity = await posts_db.summaries_for_ids(
        npub, sorted({str(s["post_id"]) for s in snaps}),
    )

    t15_by_channel: dict[str, list[int]] = {"x": [], "nostr": []}
    for s in snaps:
        if s.get("cadence_key") != "15m":
            continue
        ch = snapshot_channel(s)
        reach = _reach_of(s, ch)
        if reach is not None:
            t15_by_channel.setdefault(ch, []).append(reach)
    rolling_med_t15 = _median(
        t15_by_channel["nostr"] if wanted == "nostr" else t15_by_channel["x"]
    )
    rolling_med_t15_by_channel = {
        ch: _median(vals) for ch, vals in t15_by_channel.items()
    }

    # Final-reach baseline: prefer the t+28d reading when present (the cadence
    # cliff), else the furthest harvested snapshot per post. Same personal-median
    # shape as escape velocity, different horizon.
    final_impressions: list[int] = []
    final_by_post: dict[str, int | None] = {}
    for post_id, series in by_post.items():
        series_sorted = sorted(
            series, key=lambda r: (r.get("t_offset") or 0, str(r.get("captured_at") or ""))
        )
        t28 = next((s for s in series_sorted if s.get("cadence_key") == "28d"), None)
        final_snap = t28 if t28 is not None else series_sorted[-1]
        ch = snapshot_channel(final_snap) if wanted == "all" else score_channel
        imp = _reach_of(final_snap, ch)
        final_by_post[post_id] = imp
        if imp is not None:
            final_impressions.append(imp)

    # Thin baselines mislead — suppress breakout until enough posts contribute.
    if wanted == "all":
        final_by_channel: dict[str, list[int]] = {"x": [], "nostr": []}
        for key, series in by_post.items():
            series_sorted = sorted(
                series, key=lambda r: (r.get("t_offset") or 0, str(r.get("captured_at") or ""))
            )
            ch = snapshot_channel(series_sorted[-1])
            val = final_by_post.get(key)
            if val is not None:
                final_by_channel.setdefault(ch, []).append(val)
        rolling_med_final_by_channel = {
            ch: (_median(vals) if len(vals) >= BREAKOUT_MIN_SAMPLE else None)
            for ch, vals in final_by_channel.items()
        }
        rolling_med_final = rolling_med_final_by_channel.get("x")
    elif len(final_impressions) >= BREAKOUT_MIN_SAMPLE:
        rolling_med_final = _median(final_impressions)
        rolling_med_final_by_channel = {wanted: rolling_med_final}
    else:
        rolling_med_final = None
        rolling_med_final_by_channel = {wanted: None}

    posts_out: list[dict[str, Any]] = []
    for post_id, series in by_post.items():
        series_sorted = sorted(
            series, key=lambda r: (r.get("t_offset") or 0, str(r.get("captured_at") or ""))
        )
        latest = series_sorted[-1]
        row_channel = snapshot_channel(latest)
        t15 = next((s for s in series_sorted if s.get("cadence_key") == "15m"), None)
        ch = row_channel if wanted == "all" else score_channel
        imp_t15 = _reach_of(t15, ch) if t15 else None
        latest_imp = int(latest["impressions"]) if latest.get("impressions") is not None else None
        latest_engagement = engagement_of(latest)
        final_imp = final_by_post.get(post_id)
        sparkline = [
            {
                "t_offset": s.get("t_offset"),
                "cadence_key": s.get("cadence_key"),
                "impressions": s.get("impressions"),
                "likes": s.get("likes"),
                "engagement": engagement_of(s) if row_channel == "nostr" else s.get("impressions"),
                "captured_at": str(s.get("captured_at") or ""),
            }
            for s in series_sorted
        ]
        ident = identity.get(str(latest.get("post_id") or post_id)) or {}
        latest_replies = latest.get("replies")
        latest_reposts = latest.get("reposts")
        latest_quotes = latest.get("quotes")
        latest_bookmarks = latest.get("bookmarks")
        latest_profile_clicks = latest.get("user_profile_clicks")
        # #360 — always emit the three-state placement; never leave null for the
        # FE to guess as "Body". Clicks are None when there is no link.
        place = normalize_link_placement(latest.get("link_placement"))
        posts_out.append(
            {
                "post_id": str(latest.get("post_id") or post_id),
                "channel": row_channel,
                "native_id": latest.get("native_id") or latest.get("tweet_id"),
                "tweet_id": latest.get("tweet_id"),
                "title": ident.get("title") or "",
                "excerpt": ident.get("excerpt") or "",
                "last_sent_at": ident.get("last_sent_at"),
                "link_placement": place,
                "voice_id": latest.get("voice_id"),
                "snippet_ids": latest.get("snippet_ids") or [],
                "latest_impressions": latest_imp,
                "latest_engagement": latest_engagement,
                "latest_reactions": latest.get("reactions") if latest.get("reactions") is not None else (
                    latest.get("likes") if row_channel == "nostr" else None
                ),
                "latest_likes": latest.get("likes"),
                "zaps_count": latest.get("zaps_count"),
                "zaps_sats": latest.get("zaps_sats"),
                "latest_replies": latest_replies,
                "latest_reposts": latest_reposts,
                "quotes": latest_quotes,
                "bookmarks": latest_bookmarks,
                "url_link_clicks": clicks_for_placement(
                    latest.get("url_link_clicks"), place
                ),
                "user_profile_clicks": latest_profile_clicks,
                "profile_click_rate": profile_click_rate(latest_profile_clicks, latest_imp),
                "bookmark_rate": bookmark_rate(latest_bookmarks, latest_imp),
                "reply_rate": reply_rate(latest_replies, latest_imp),
                "quote_to_repost_ratio": quote_to_repost_ratio(latest_quotes, latest_reposts),
                "escape_velocity": escape_velocity(
                    imp_t15,
                    rolling_med_t15_by_channel.get(row_channel) if wanted == "all" else rolling_med_t15,
                ),
                "breakout_ratio": breakout_ratio(
                    final_imp,
                    rolling_med_final_by_channel.get(row_channel) if wanted == "all" else rolling_med_final,
                ),
                "sparkline": sparkline,
            }
        )

    # Sort by latest impressions desc so the FE gets a natural ranking.
    if wanted == "nostr":
        posts_out.sort(key=lambda p: (p.get("latest_engagement") or 0), reverse=True)
    elif wanted == "all":
        posts_out.sort(
            key=lambda p: (p.get("latest_engagement") or p.get("latest_impressions") or 0),
            reverse=True,
        )
    else:
        posts_out.sort(key=lambda p: (p.get("latest_impressions") or 0), reverse=True)

    # Cohort on the *latest* snapshot per post (one row per post, not every tick).
    latest_rows = []
    for series in by_post.values():
        series_sorted = sorted(series, key=lambda r: (r.get("t_offset") or 0))
        latest_rows.append(series_sorted[-1])

    # Snippet / voice attribution: median latest impressions by voice_id and by snippet.
    voice_buckets: dict[str, list[float]] = {}
    snippet_buckets: dict[str, list[float]] = {}
    for r in latest_rows:
        imp = r.get("impressions")
        if imp is None:
            continue
        try:
            val = float(imp)
        except (TypeError, ValueError):
            continue
        vid = str(r.get("voice_id") or "") or "_default"
        voice_buckets.setdefault(vid, []).append(val)
        sids = r.get("snippet_ids") or []
        if isinstance(sids, str):
            try:
                sids = json_loads(sids)
            except Exception:  # noqa: BLE001
                sids = []
        if isinstance(sids, list):
            for sid in sids:
                snippet_buckets.setdefault(str(sid), []).append(val)

    # Time-of-day cohort needs send time from posts + latest impressions.
    tod_rows = []
    for p in posts_out:
        tod_rows.append(
            {
                "last_sent_at": p.get("last_sent_at"),
                "impressions": (
                    p.get("latest_engagement") if p.get("channel") == "nostr"
                    else p.get("latest_impressions")
                ),
            }
        )

    if wanted in ("nostr", "all"):
        zap_sats_total = sum(int(p.get("zaps_sats") or 0) for p in posts_out if p.get("channel") == "nostr")
        zap_count_total = sum(int(p.get("zaps_count") or 0) for p in posts_out if p.get("channel") == "nostr")
    else:
        zap_sats_total = None
        zap_count_total = None

    return {
        "npub": npub,
        "channel": wanted,
        **followers_out,
        "posts": posts_out,
        "cohorts": {
            "link_placement": link_placement_cohort(latest_rows),
            "voice": {k: float(statistics.median(v)) for k, v in voice_buckets.items() if v},
            "snippet": {k: float(statistics.median(v)) for k, v in snippet_buckets.items() if v},
            "time_of_day": time_of_day_cohort(tod_rows),
        },
        "corpus": {
            "snapshot_count": len(snaps),
            "post_count": len(by_post),
            "rolling_median_t15": rolling_med_t15,
            "rolling_median_final": rolling_med_final,
            "breakout_sample_size": len(final_impressions),
            "breakout_min_sample": BREAKOUT_MIN_SAMPLE,
            "views_per_follower": None if wanted == "nostr" else views_per_follower(rolling_med_final, follower_count),
            "engagement_rate": None if wanted == "nostr" else engagement_rate(
                [r for r in latest_rows if snapshot_channel(r) == "x"]
            ),
            "median_engagement": rolling_med_final if wanted == "nostr" else None,
            "zaps_count": zap_count_total,
            "zaps_sats": zap_sats_total,
        },
    }


def json_loads(raw: str) -> Any:
    import json

    return json.loads(raw)


def render_performance_infographic(data: dict[str, Any]) -> str:
    """Dark gold-steel SVG summarizing post performance (mirrors account statement style)."""
    from tollbooth.infographic import (
        CARD_W,
        CARD_X,
        THEME_GOLD_STEEL,
        WIDTH,
        _card,
        _text,
    )

    theme = THEME_GOLD_STEEL
    theme = theme.with_name("eXcalibur")
    corpus = data.get("corpus") or {}
    posts = data.get("posts") or []
    cohorts = (data.get("cohorts") or {}).get("link_placement") or {}
    generated_at = datetime.now(timezone.utc).isoformat()

    parts: list[str] = []
    cy = 16

    # Header
    header_h = 80
    parts.append(_card(cy, header_h, theme))
    parts.append(
        _text(
            CARD_X + 48, cy + 38, "eXcalibur",
            size=22, weight="bold", family="sans-serif", fill=theme.text_white,
        )
    )
    parts.append(
        _text(
            CARD_X + 48, cy + 60, "Post Performance",
            size=14, fill=theme.accent_primary, family="sans-serif",
        )
    )
    parts.append(
        _text(
            CARD_X + 20, cy + 46, "⚔",
            size=28, fill=theme.accent_primary, family="sans-serif",
        )
    )
    ts_short = generated_at[:19].replace("T", " ") + " UTC"
    parts.append(
        _text(WIDTH - CARD_X - 16, cy + 64, ts_short, size=9, fill=theme.text_dim, anchor="end")
    )
    cy += header_h + 12

    # Hero metrics
    hero_h = 100
    parts.append(_card(cy, hero_h, theme))
    post_count = int(corpus.get("post_count") or len(posts))
    snap_count = int(corpus.get("snapshot_count") or 0)
    med = corpus.get("rolling_median_t15")
    parts.append(
        _text(
            WIDTH // 2, cy + 30, "C O R P U S",
            size=10, fill=theme.text_gray, weight="bold", anchor="middle", family="sans-serif",
        )
    )
    parts.append(
        _text(
            WIDTH // 2, cy + 72, f"{post_count}",
            size=48, fill=theme.accent_positive, weight="bold", anchor="middle",
        )
    )
    parts.append(
        _text(
            WIDTH // 2 + 60, cy + 72, "posts",
            size=13, fill=theme.text_gray, anchor="start", family="sans-serif",
        )
    )
    cy += hero_h + 12

    # Three metric cards
    metric_w = (CARD_W - 24) // 3
    metric_h = 80
    metrics_row = [
        ("📷", snap_count, "SNAPSHOTS", theme.accent_secondary),
        ("⚡", f"{med:.1f}" if isinstance(med, (int, float)) else "—", "MEDIAN t+15m", theme.accent_primary),
        ("🔗", len(cohorts), "LINK COHORTS", theme.accent_positive),
    ]
    for i, (icon, value, label, colour) in enumerate(metrics_row):
        mx = CARD_X + 8 + i * (metric_w + 8)
        parts.append(
            f'<rect x="{mx}" y="{cy}" width="{metric_w}" height="{metric_h}" '
            f'rx="8" fill="{theme.bg_card_alt}" stroke="{theme.border}" stroke-width="0.8"/>'
        )
        parts.append(_text(mx + metric_w // 2, cy + 24, icon, size=16, fill=colour, anchor="middle", family="sans-serif"))
        parts.append(_text(mx + metric_w // 2, cy + 50, str(value), size=20, fill=colour, weight="bold", anchor="middle"))
        parts.append(_text(mx + metric_w // 2, cy + 68, label, size=8, fill=theme.text_gray, weight="bold", anchor="middle", family="sans-serif"))
    cy += metric_h + 12

    # Top posts by impressions
    top = posts[:8]
    row_h = 28
    table_h = 40 + max(1, len(top)) * row_h
    parts.append(_card(cy, table_h, theme))
    parts.append(
        _text(CARD_X + 16, cy + 24, "TOP POSTS BY IMPRESSIONS", size=11, fill=theme.text_gray, weight="bold", family="sans-serif")
    )
    if not top:
        parts.append(
            _text(CARD_X + 16, cy + 52, "No harvested metrics yet.", size=12, fill=theme.text_dim, family="sans-serif")
        )
    else:
        y = cy + 48
        for p in top:
            label = (p.get("title") or p.get("excerpt") or str(p.get("post_id") or ""))[:40]
            if len(str(p.get("title") or p.get("excerpt") or str(p.get("post_id") or ""))) > 40:
                label = label.rstrip() + "…"
            # _text() (tollbooth.infographic) already escapes SVG text content —
            # do not pre-escape here or titles like "a < b" become "&lt;".
            imp = p.get("latest_impressions")
            ev = p.get("escape_velocity")
            br = p.get("breakout_ratio")
            bits = [label, f"imp={imp if imp is not None else '—'}"]
            if isinstance(ev, (int, float)):
                bits.append(f"ev={ev:.2f}×")
            if isinstance(br, (int, float)):
                bits.append(f"br={br:.2f}×")
            place = p.get("link_placement")
            if place:
                bits.append(str(place))
            parts.append(
                _text(
                    CARD_X + 16, y, "  ".join(bits),
                    size=11, fill=theme.text_white, family="sans-serif",
                )
            )
            y += row_h
    cy += table_h + 12

    # Where should the link go? (link-placement cohort)
    if cohorts:
        ch = 40 + len(cohorts) * 28
        parts.append(_card(cy, ch, theme))
        parts.append(
            _text(
                CARD_X + 16, cy + 24, "WHERE SHOULD THE LINK GO? (median impressions)",
                size=11, fill=theme.text_gray, weight="bold", family="sans-serif",
            )
        )
        y = cy + 48

        def _cohort_median(v: Any) -> float:
            # #364 shape is {"median", "n"}; tolerate legacy bare floats.
            if isinstance(v, dict):
                try:
                    return float(v.get("median") or 0)
                except (TypeError, ValueError):
                    return 0.0
            try:
                return float(v)
            except (TypeError, ValueError):
                return 0.0

        for place, bucket in sorted(cohorts.items(), key=lambda kv: -_cohort_median(kv[1])):
            med_imp = _cohort_median(bucket)
            n = int(bucket.get("n") or 0) if isinstance(bucket, dict) else 0
            label = f"{place}: {med_imp:.0f}" + (f" (n={n})" if n else "")
            parts.append(
                _text(
                    CARD_X + 16, y,
                    label,
                    size=12, fill=theme.text_white, family="monospace",
                )
            )
            y += 28
        cy += ch + 12

    # Footer — _text() escapes content; pass the raw brand string.
    parts.append(
        _text(
            WIDTH // 2, cy + 10, theme.footer_brand,
            size=10, fill=theme.text_dim, anchor="middle", family="sans-serif",
        )
    )
    total_h = cy + 30
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{total_h}" '
        f'viewBox="0 0 {WIDTH} {total_h}">'
        f'<rect width="{WIDTH}" height="{total_h}" fill="{theme.bg_dark}"/>'
        + "".join(parts)
        + "</svg>"
    )
