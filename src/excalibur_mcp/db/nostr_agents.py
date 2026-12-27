"""Per-patron Nostr agent identity — one labeled bot keypair per patron npub.

eXcalibur never holds a patron's own nsec, so a post it publishes FOR a patron is
signed by a key it does hold: the patron's **agent**, a keypair minted for them
and announced as a bot (kind 0 ``bot: true``, NIP-24) with a NIP-65 relay list.
Unlike the per-note ephemeral scribe, the agent is a stable identity readers can
follow, a NIP-05 name can point at, and the first-party relay can allowlist.

The row holds the agent's public face in clear and its private key only as
ciphertext (``nsec_ciphertext``), sealed by ``excalibur_mcp.nostr_agent`` with
the wheel's ``VaultCipher`` under the operator's key — the same at-rest
encryption the wheel's NeonVault applies to every credential blob. Nothing in
this module ever sees the plaintext key, and the public reads never select the
ciphertext at all.
"""

from __future__ import annotations

import json
from typing import Any

from excalibur_mcp.db.neon import execute, fetch, fetchrow

_PUBLIC_COLS = (
    "npub, pubkey_hex, nip05, lud16, name, display_name, about, picture, relays, "
    "profile_event_id, relay_list_event_id, dm_relay_list_event_id, created_at, updated_at"
)


def _coerce_relays(value: Any) -> list[str]:
    """``relays`` as a list of URLs whether the driver handed back JSONB parsed or
    as a string. Anything unexpected collapses to an empty list."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, TypeError):
            return []
    if not isinstance(value, list):
        return []
    return [str(url) for url in value if isinstance(url, str) and url.strip()]


def _shaped(row: dict[str, Any]) -> dict[str, Any]:
    row["relays"] = _coerce_relays(row.get("relays"))
    return row


async def get_agent(npub: str) -> dict[str, Any] | None:
    """The patron's agent identity (public columns only), or ``None``."""
    row = await fetchrow(f"SELECT {_PUBLIC_COLS} FROM nostr_agents WHERE npub = $1", npub)
    return _shaped(row) if row is not None else None


async def get_agent_sealed(npub: str) -> dict[str, Any] | None:
    """The agent row WITH its sealed key, for the one caller that signs."""
    row = await fetchrow(
        f"SELECT {_PUBLIC_COLS}, nsec_ciphertext FROM nostr_agents WHERE npub = $1", npub,
    )
    return _shaped(row) if row is not None else None


async def list_agents_sealed() -> list[dict[str, Any]]:
    """Every agent row WITH its sealed key, for the inbox-list refresh."""
    rows = await fetch(f"SELECT {_PUBLIC_COLS}, nsec_ciphertext FROM nostr_agents")
    return [_shaped(row) for row in rows]


async def upsert_agent(
    *,
    npub: str,
    pubkey_hex: str,
    nsec_ciphertext: str,
    nip05: str | None,
    name: str,
    display_name: str,
    about: str,
    picture: str | None,
    relays: list[str],
    lud16: str | None = None,
) -> dict[str, Any]:
    """Create or replace the patron's single agent row; returns its public columns.

    A replaced key (a rotation) clears the announcement ids, because those events
    were signed by the key that is gone."""
    row = await fetchrow(
        f"INSERT INTO nostr_agents AS cur "
        f"(npub, pubkey_hex, nsec_ciphertext, nip05, name, display_name, about, picture, relays, lud16) "
        f"VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10) "
        f"ON CONFLICT (npub) DO UPDATE SET "
        f"pubkey_hex = EXCLUDED.pubkey_hex, nsec_ciphertext = EXCLUDED.nsec_ciphertext, "
        f"nip05 = EXCLUDED.nip05, lud16 = EXCLUDED.lud16, name = EXCLUDED.name, "
        f"display_name = EXCLUDED.display_name, about = EXCLUDED.about, "
        f"picture = EXCLUDED.picture, relays = EXCLUDED.relays, "
        f"profile_event_id = CASE WHEN cur.pubkey_hex = EXCLUDED.pubkey_hex "
        f"THEN cur.profile_event_id END, "
        f"relay_list_event_id = CASE WHEN cur.pubkey_hex = EXCLUDED.pubkey_hex "
        f"THEN cur.relay_list_event_id END, "
        f"dm_relay_list_event_id = CASE WHEN cur.pubkey_hex = EXCLUDED.pubkey_hex "
        f"THEN cur.dm_relay_list_event_id END, "
        f"updated_at = NOW() "
        f"RETURNING {_PUBLIC_COLS}",
        npub, pubkey_hex, nsec_ciphertext, nip05, name, display_name, about, picture,
        json.dumps(relays), lud16,
    )
    assert row is not None  # INSERT/UPDATE … RETURNING always yields a row
    return _shaped(row)


async def record_announcements(
    npub: str, *, profile_event_id: str | None, relay_list_event_id: str | None,
    dm_relay_list_event_id: str | None = None,
) -> None:
    """Remember which kind-0 / kind-10002 / kind-10050 events last reached a relay.

    ``None`` keeps the earlier id, so an announcement no relay accepted never
    erases the record of one that did."""
    await execute(
        "UPDATE nostr_agents SET "
        "profile_event_id = COALESCE($2, profile_event_id), "
        "relay_list_event_id = COALESCE($3, relay_list_event_id), "
        "dm_relay_list_event_id = COALESCE($4, dm_relay_list_event_id), "
        "updated_at = NOW() WHERE npub = $1",
        npub, profile_event_id, relay_list_event_id, dm_relay_list_event_id,
    )
