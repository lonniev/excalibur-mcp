"""Shared channel ids for posts, harvest, and analytics.

Nostr is listed first because it is the primary channel. X stays fully
supported. Caller input only ever selects from this whitelist.
"""

from __future__ import annotations

from typing import Any

CHANNEL_NOSTR = "nostr"
CHANNEL_X = "x"
# Display / default order: Nostr first, then X.
CHANNEL_IDS: tuple[str, ...] = (CHANNEL_NOSTR, CHANNEL_X)
PRIMARY_CHANNEL = CHANNEL_NOSTR
# Rows written before the channel column existed are X.
LEGACY_CHANNEL = CHANNEL_X
PERFORMANCE_CHANNELS: tuple[str, ...] = (CHANNEL_NOSTR, CHANNEL_X, "all")
LEAD_LIST_CHANNELS: tuple[str, ...] = (CHANNEL_NOSTR, CHANNEL_X, "all")


def normalize_channel(value: str | None, *, default: str = LEGACY_CHANNEL) -> str:
    """Return a known channel id, or ``default`` when blank."""
    raw = (value or "").strip().lower()
    if not raw:
        return default
    if raw not in CHANNEL_IDS:
        raise ValueError(f"channel must be one of {', '.join(CHANNEL_IDS)}")
    return raw


def normalize_performance_channel(value: str | None, *, default: str = PRIMARY_CHANNEL) -> str:
    """``nostr`` | ``x`` | ``all``. Blank uses ``default``."""
    raw = (value or "").strip().lower()
    if not raw:
        return default
    if raw not in PERFORMANCE_CHANNELS:
        raise ValueError("channel must be one of nostr, x, all")
    return raw


def normalize_lead_list_channel(value: str | None, *, default: str = "all") -> str:
    """``nostr`` | ``x`` | ``all``. Blank uses ``default`` (stored leads stay visible)."""
    raw = (value or "").strip().lower()
    if not raw:
        return default
    if raw not in LEAD_LIST_CHANNELS:
        raise ValueError("channel must be one of nostr, x, all")
    return raw


def snapshot_channel(row: dict[str, Any]) -> str:
    """Channel of a stored snapshot; missing/blank is legacy X."""
    raw = str(row.get("channel") or "").strip().lower()
    return raw if raw in CHANNEL_IDS else LEGACY_CHANNEL
