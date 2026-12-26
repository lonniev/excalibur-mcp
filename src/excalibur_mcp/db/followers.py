"""Daily follower readings — the history X and Nostr do not keep for you.

X reports only the current follower count, and Nostr follower/following
counts are derived from kind-3 contact lists, so growth is visible only if
someone writes the count down. One row per (npub, channel, UTC day): the
first reading of a day stands, later ones that day are ignored. Every
statement carries ``npub`` so a patron only ever reads their own history,
and ``channel`` so X and Nostr never share a series.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from excalibur_mcp.channels import CHANNEL_X, normalize_channel
from excalibur_mcp.db.neon import execute, fetch, fetchrow


def _today_utc() -> str:
    return datetime.now(timezone.utc).date().isoformat()


def _channel(channel: str | None) -> str:
    return normalize_channel(channel, default=CHANNEL_X)


async def has_reading_today(npub: str, *, channel: str = CHANNEL_X) -> bool:
    """True when today's (UTC) reading is already recorded for ``channel``."""
    row = await fetchrow(
        "SELECT 1 AS hit FROM follower_snapshot "
        "WHERE npub = $1 AND channel = $2 AND captured_on = $3::date",
        npub,
        _channel(channel),
        _today_utc(),
    )
    return row is not None


async def record_daily(
    npub: str,
    *,
    followers: int,
    following: int | None,
    channel: str = CHANNEL_X,
) -> None:
    """Record today's reading; a second reading the same day is a no-op."""
    await execute(
        """
        INSERT INTO follower_snapshot (npub, channel, captured_on, followers, following)
        VALUES ($1, $2, $3::date, $4, $5)
        ON CONFLICT (npub, channel, captured_on) DO NOTHING
        """,
        npub,
        _channel(channel),
        _today_utc(),
        int(followers),
        None if following is None else int(following),
    )


async def list_history(
    npub: str, *, days: int = 90, channel: str = CHANNEL_X
) -> list[dict[str, Any]]:
    """Readings for the last ``days`` days on ``channel``, oldest first."""
    span = max(1, min(366, int(days)))
    rows = await fetch(
        """
        SELECT captured_on, followers, following
        FROM follower_snapshot
        WHERE npub = $1 AND channel = $2 AND captured_on >= (CURRENT_DATE - $3::int)
        ORDER BY captured_on ASC
        """,
        npub,
        _channel(channel),
        span,
    )
    return [
        {
            "date": str(r.get("captured_on")),
            "followers": r.get("followers"),
            "following": r.get("following"),
        }
        for r in rows
    ]
