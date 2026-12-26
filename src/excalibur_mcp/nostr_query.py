"""Read Nostr events from relays with a NIP-01 REQ.

Publishing already fans out through the wheel. Harvest and later lead search
need the matching read: ask several relays, keep every authentic event once,
and treat a timeout or a dead relay as an empty answer from that relay rather
than a failed sweep.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from tollbooth.relay_fanout import fan_out

logger = logging.getLogger(__name__)

_TIMEOUT = 6.0
_FANOUT_DEADLINE = 8.0


@dataclass(frozen=True, slots=True)
class RelayQueryReport:
    """Deduped authentic events plus which relays answered the REQ."""

    events: list[dict[str, Any]]
    queried: list[str]
    responded: list[str]
    missed: list[str]


def _event_id(ev: object) -> str | None:
    if not isinstance(ev, dict):
        return None
    eid = ev.get("id")
    if isinstance(eid, str) and len(eid) == 64:
        return eid.lower()
    return None


def authentic_event(ev: object) -> dict[str, Any] | None:
    """Return ``ev`` when it is a signed Nostr event, else ``None``.

    Relays can return anything. An event counts only when its id and Schnorr
    signature verify, so one bad relay cannot inflate a harvest.
    """
    eid = _event_id(ev)
    if eid is None or not isinstance(ev, dict):
        return None
    try:
        from pynostr.event import Event  # type: ignore[import-untyped]

        parsed = Event.from_dict(ev)
        if parsed.id != eid:
            # Some relays send mixed-case ids; compare the recomputed id.
            if (parsed.id or "").lower() != eid:
                return None
        if not parsed.verify():
            return None
    except Exception:  # noqa: BLE001 — a malformed event is simply dropped
        return None
    return ev


def dedupe_events(events: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep the first copy of each event id, order preserved."""
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for ev in events:
        eid = _event_id(ev)
        if not eid or eid in seen:
            continue
        seen.add(eid)
        out.append(ev)
    return out


def _fetch_one(relay_url: str, filters: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """REQ ``filters`` on one relay until EOSE or timeout.

    A connection or protocol failure raises so the fan-out can mark the relay
    missed. An empty list is a successful answer that held no matching events.
    """
    import websocket  # type: ignore[import-untyped]

    found: list[dict[str, Any]] = []
    ws = websocket.create_connection(relay_url, timeout=_TIMEOUT)
    sub = f"exq-{int(time.time() * 1000)}"
    try:
        ws.settimeout(_TIMEOUT)
        ws.send(json.dumps(["REQ", sub, *filters]))
        deadline = time.time() + _TIMEOUT
        while time.time() < deadline:
            raw = ws.recv()
            try:
                msg = json.loads(raw)
            except (TypeError, ValueError):
                continue
            if not isinstance(msg, list) or not msg:
                continue
            if msg[0] == "EOSE":
                break
            if msg[0] == "EVENT" and len(msg) >= 3:
                ok = authentic_event(msg[2])
                if ok is not None:
                    found.append(ok)
        try:
            ws.send(json.dumps(["CLOSE", sub]))
        except Exception:  # noqa: BLE001
            pass
    finally:
        ws.close()
    return found


def query_relays_sync(
    filters: Sequence[dict[str, Any]],
    relays: Sequence[str],
) -> RelayQueryReport:
    """Fan ``filters`` out and report events plus queried / responding relays."""
    urls = [u for u in relays if isinstance(u, str) and u.strip()]
    if not urls or not filters:
        return RelayQueryReport(events=[], queried=list(urls), responded=[], missed=list(urls))
    collected: list[dict[str, Any]] = []
    responded: list[str] = []
    missed: list[str] = []
    for outcome in fan_out(urls, lambda url: _fetch_one(url, filters), deadline=_FANOUT_DEADLINE):
        if outcome.ok:
            responded.append(outcome.relay)
            if outcome.value:
                collected.extend(outcome.value)
        else:
            missed.append(outcome.relay)
            logger.debug("nostr query from %s failed: %s", outcome.relay, outcome.error)
    return RelayQueryReport(
        events=dedupe_events(collected),
        queried=list(urls),
        responded=responded,
        missed=missed,
    )


def query_events_sync(
    filters: Sequence[dict[str, Any]],
    relays: Sequence[str],
) -> list[dict[str, Any]]:
    """Fan ``filters`` out to ``relays`` and return deduped authentic events."""
    return query_relays_sync(filters, relays).events


def query_events_paged_sync(
    filt: dict[str, Any],
    relays: Sequence[str],
    *,
    page_size: int = 500,
    max_pages: int = 16,
) -> RelayQueryReport:
    """Walk a NIP-01 filter backwards with ``until`` until a short page.

    Relays cap how many events one REQ returns. Each page asks for
    ``page_size`` events at or before ``until`` (the oldest ``created_at``
    seen so far). Duplicate ids are skipped. A page that adds nothing new
    steps ``until`` back one second so a same-timestamp clump cannot stall
    the walk. ``max_pages`` bounds a huge result. Relays that miss stay
    missed; a later page that answers still contributes events.
    """
    size = max(1, int(page_size))
    pages = max(1, int(max_pages))
    collected: list[dict[str, Any]] = []
    seen: set[str] = set()
    queried: list[str] = []
    responded: list[str] = []
    missed: list[str] = []
    until: int | None = None
    stepped_back = False
    for _ in range(pages):
        page_filter = dict(filt)
        page_filter["limit"] = size
        if until is not None:
            page_filter["until"] = until
        report = query_relays_sync([page_filter], relays)
        queried = list(report.queried)
        for url in report.responded:
            if url not in responded:
                responded.append(url)
        missed = [url for url in report.missed if url not in responded]
        new = 0
        oldest: int | None = None
        for ev in report.events:
            eid = _event_id(ev)
            if not eid or eid in seen:
                continue
            seen.add(eid)
            collected.append(ev)
            new += 1
            ts = ev.get("created_at")
            if isinstance(ts, int):
                oldest = ts if oldest is None else min(oldest, ts)
        if not report.events or (new == 0 and oldest is None and until is None):
            break
        if new == 0:
            if until is None:
                break
            until = until - 1
            if until < 0 or stepped_back:
                break
            stepped_back = True
            continue
        stepped_back = False
        if len(report.events) < size or oldest is None:
            break
        if until is not None and oldest >= until:
            until = until - 1
            if until < 0:
                break
            continue
        until = oldest
    return RelayQueryReport(
        events=dedupe_events(collected),
        queried=queried,
        responded=responded,
        missed=missed,
    )


async def query_relays(
    filters: Sequence[dict[str, Any]],
    relays: Sequence[str],
) -> RelayQueryReport:
    """Async wrapper around :func:`query_relays_sync`."""
    return await asyncio.to_thread(query_relays_sync, filters, relays)


async def query_events(
    filters: Sequence[dict[str, Any]],
    relays: Sequence[str],
) -> list[dict[str, Any]]:
    """Async wrapper: relay I/O is blocking websockets, same as publish."""
    return (await query_relays(filters, relays)).events


async def query_events_paged(
    filt: dict[str, Any],
    relays: Sequence[str],
    *,
    page_size: int = 500,
    max_pages: int = 16,
) -> RelayQueryReport:
    """Async wrapper around :func:`query_events_paged_sync`."""
    return await asyncio.to_thread(
        query_events_paged_sync, filt, relays, page_size=page_size, max_pages=max_pages
    )


def unique_relays(*groups: Iterable[str]) -> list[str]:
    """De-duplicated relay URLs, first occurrence wins."""
    out: list[str] = []
    seen: set[str] = set()
    for group in groups:
        for url in group:
            cleaned = str(url or "").strip()
            if not cleaned or cleaned in seen:
                continue
            seen.add(cleaned)
            out.append(cleaned)
    return out
