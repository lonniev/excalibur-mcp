"""The patron's labeled Nostr agent: mint, seal, announce, and load for signing.

eXcalibur cannot sign as a patron (it never holds their nsec), and the per-note
ephemeral scribe of ``nostr_note`` has no identity a reader can follow. The
agent is the middle way: ONE keypair per patron, minted here, labeled as a bot
in its kind-0 profile (NIP-24 ``bot: true`` plus an ``about`` that names the
patron it posts for), and announced with a NIP-65 relay list that puts the
first-party relay first. The patron's own npub can follow it, repost it, or
quote it; a NIP-05 name can point at it; and the first-party relay can put its
pubkey on its write allowlist.

The private key is sealed with the wheel's ``VaultCipher`` under the operator's
key before it reaches Neon, with the patron's npub as associated data so a
ciphertext moved to another patron's row will not open. It is unsealed only to
sign, inside this process, and is never returned, logged, or put in a repr.

Event construction and relay fan-out are wheel work (``tollbooth.nostr_publish``);
this module keeps only the domain part — whose key, which label, which relays.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from tollbooth.nostr_publish import (
    PublishReport,
    build_profile_metadata_event,
    build_relay_list_event,
    load_private_key,
    publish_event,
)
from tollbooth.vault_encryption import VaultCipher

from excalibur_mcp.db import nostr_agents as agents_db

# The DPYC first-party relay. Always first in an agent's relay list and in every
# publish, because it is the one relay whose availability the DPYC controls.
FIRST_PARTY_RELAY = "wss://relay.tollbooth-dpyc.org"

AGENT_NAME = "excalibur-agent"
DEFAULT_DISPLAY_NAME = "eXcalibur agent"
_NAME_MAX = 64
_ABOUT_MAX = 600
_RELAYS_MAX = 12
_NIP05 = re.compile(r"^[a-z0-9._-]+@[a-z0-9-]+(\.[a-z0-9-]+)+$")
_AAD_PREFIX = "excalibur:nostr-agent:"

ALLOWLIST_HINT = (
    "{relay} accepts writes only from pubkeys published in "
    "https://tollbooth-dpyc.org/.well-known/nostr.json. Add {pubkey} under a NIP-05 "
    "name in dpyc-community infra/nostr.json; the relay re-syncs its allowlist every "
    "15 minutes, after which re-run provision_nostr_agent."
)
VOUCHED_HINT = (
    "{pubkey} was allowlisted on {relay} via NIP-86, but the relay still refused this "
    "write. Re-run provision_nostr_agent in a few minutes; no nostr.json change is needed."
)
VOUCH_FAILED_HINT = (
    " The automatic NIP-86 allowlist vouch did not succeed ({error})."
)


@dataclass(frozen=True, slots=True)
class AgentSigner:
    """Everything needed to sign as a patron's agent. The key never prints."""

    patron_npub: str
    pubkey_hex: str
    agent_npub: str
    relays: tuple[str, ...]
    secret_hex: str = field(repr=False)


# -- sealing -------------------------------------------------------------------

def _cipher(runtime: Any) -> VaultCipher:
    nsec_hex = runtime._get_nsec_hex()
    if not nsec_hex:
        raise RuntimeError("the operator key is unavailable, so the agent key cannot be sealed")
    return VaultCipher(nsec_hex=nsec_hex)


def seal(runtime: Any, patron_npub: str, secret_hex: str) -> str:
    """Encrypt the agent key for storage, bound to the patron it belongs to."""
    return str(_cipher(runtime).encrypt(secret_hex, aad=_AAD_PREFIX + patron_npub))


def unseal(runtime: Any, patron_npub: str, ciphertext: str) -> str:
    """Decrypt a stored agent key. Raises if the row was moved or tampered with."""
    return str(_cipher(runtime).decrypt(ciphertext, aad=_AAD_PREFIX + patron_npub))


# -- validation ----------------------------------------------------------------

def clean_nip05(value: Any) -> str | None:
    """A NIP-05 identifier (``name@domain``), lowercased; blank means none."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("nip05 must be a string like name@tollbooth-dpyc.org")
    cleaned = value.strip().lower()
    if not cleaned:
        return None
    if not _NIP05.match(cleaned):
        raise ValueError("nip05 must look like name@domain (letters, digits, '.', '_', '-')")
    return cleaned


def _clean_text(value: Any, field_name: str, limit: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    cleaned = value.strip()
    if len(cleaned) > limit:
        raise ValueError(f"{field_name} exceeds {limit} characters")
    return cleaned or None


def clean_relays(value: Any) -> list[str] | None:
    """Extra relays the patron wants their agent on; ``None`` keeps the stored set."""
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(url, str) for url in value):
        raise ValueError("relays must be a list of wss:// URLs")
    cleaned = [url.strip().rstrip("/") for url in value if url.strip()]
    bad = [url for url in cleaned if not url.startswith(("wss://", "ws://"))]
    if bad:
        raise ValueError(f"relays must be ws:// or wss:// URLs: {bad}")
    if len(cleaned) > _RELAYS_MAX:
        raise ValueError(f"at most {_RELAYS_MAX} relays")
    return _unique(cleaned)


def _unique(urls: Sequence[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for url in urls:
        key = url.strip().rstrip("/")
        if key and key not in seen:
            seen.add(key)
            out.append(key)
    return out


# -- relays ----------------------------------------------------------------------

def _registry_relays() -> list[str]:
    """The DPYC relay set (relays.json, primary first). Empty on a cold cache with
    the Oracle and the published list both unreachable — the first-party relay and
    the patron's own relays still carry the post."""
    from tollbooth.relay_registry import RelayRegistryError, get_relays

    try:
        return list(get_relays())
    except RelayRegistryError:
        return []


async def publish_relays(extra: Sequence[str] = ()) -> list[str]:
    """Where an agent publishes: the first-party relay, the patron's own relays,
    then the DPYC set — de-duplicated, order kept."""
    registry = await asyncio.to_thread(_registry_relays)
    return _unique([FIRST_PARTY_RELAY, *extra, *registry])


# -- reporting -------------------------------------------------------------------

def report_dict(report: PublishReport) -> dict[str, Any]:
    """A publish report as tool output: counts plus every relay's answer."""
    return {
        "event_id": report.event_id,
        "accepted": report.succeeded_count,
        "attempted": report.succeeded_count + report.failed_count,
        "relays": [
            {"relay": r.relay, "accepted": r.ok, "message": r.message, "error": r.error}
            for r in report.relays
        ],
    }


def first_party_status(
    report: PublishReport, pubkey_hex: str, relay_vouch: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """What the first-party relay did, with the allowlist fix when it refused."""
    for result in report.relays:
        if result.relay.rstrip("/") == FIRST_PARTY_RELAY:
            status: dict[str, Any] = {
                "relay": FIRST_PARTY_RELAY, "accepted": result.ok, "error": result.error,
            }
            if relay_vouch and relay_vouch.get("ok"):
                status["allowlisted_via"] = "nip86"
                if not result.ok:
                    status["hint"] = VOUCHED_HINT.format(relay=FIRST_PARTY_RELAY, pubkey=pubkey_hex)
            elif not result.ok:
                hint = ALLOWLIST_HINT.format(relay=FIRST_PARTY_RELAY, pubkey=pubkey_hex)
                if relay_vouch and relay_vouch.get("error"):
                    hint += VOUCH_FAILED_HINT.format(error=relay_vouch["error"])
                status["hint"] = hint
            return status
    return {"relay": FIRST_PARTY_RELAY, "accepted": False, "error": "not attempted"}


def _service_key_hex(runtime: Any) -> str | None:
    """The MCP's own Nostr service key (operator nsec), or None if unavailable."""
    try:
        return runtime._get_nsec_hex() or None
    except Exception:  # noqa: BLE001 - vouching is best-effort
        return None


def _patron_pubkey_hex(patron_npub: str) -> str:
    try:
        from tollbooth.npub import npub_to_hex

        return str(npub_to_hex(patron_npub))
    except Exception:  # noqa: BLE001
        return patron_npub


async def vouch_agent_on_first_party_relay(
    runtime: Any, patron_npub: str, pubkey_hex: str, relay_urls: list[str],
) -> dict[str, Any]:
    """Ask the first-party relay (NIP-86 allowpubkey, signed by the service key)
    to allowlist this agent's pubkey. Best-effort."""
    from excalibur_mcp import nip86

    if not any(url.rstrip("/") == FIRST_PARTY_RELAY for url in relay_urls):
        return {
            "attempted": False, "ok": False, "relay": FIRST_PARTY_RELAY, "pubkey": pubkey_hex,
            "error": "first-party relay not in the agent's relay list",
        }
    reason = f"excalibur-agent:{_patron_pubkey_hex(patron_npub)[:12]}"
    return await nip86.allow_pubkey(FIRST_PARTY_RELAY, _service_key_hex(runtime), pubkey_hex, reason)


# -- identity --------------------------------------------------------------------

def labeled_about(about: str | None, patron_npub: str) -> str:
    """The profile ``about``: the patron's words, then a label no edit removes."""
    label = (
        f"Automated agent: posts here are published by eXcalibur on behalf of "
        f"nostr:{patron_npub}."
    )
    return f"{about}\n\n{label}" if about else label


def _agent_npub(pubkey_hex: str) -> str:
    from pynostr.key import PublicKey  # type: ignore[import-untyped]

    return str(PublicKey.from_hex(pubkey_hex).bech32())


def _new_secret_hex() -> str:
    from pynostr.key import PrivateKey

    return str(PrivateKey().hex())


async def provision(
    runtime: Any,
    patron_npub: str,
    *,
    display_name: Any = None,
    about: Any = None,
    nip05: Any = None,
    picture: Any = None,
    relays: Any = None,
    rotate: bool = False,
) -> dict[str, Any]:
    """Create (or refresh) the patron's agent and announce it on Nostr.

    Idempotent: a second call keeps the same key and only republishes the
    profile and relay list with whatever fields changed. ``rotate=True`` mints a
    new key — the old pubkey then needs replacing in nostr.json.

    Raises ``ValueError`` on malformed input. Returns the agent's public
    identity and per-relay results; ``success`` is whether at least one relay
    accepted both announcements.
    """
    clean_display = _clean_text(display_name, "display_name", _NAME_MAX)
    clean_about = _clean_text(about, "about", _ABOUT_MAX)
    clean_picture = _clean_text(picture, "picture", 500)
    clean_nip = clean_nip05(nip05)
    clean_extra = clean_relays(relays)

    existing = await agents_db.get_agent_sealed(patron_npub)
    created = existing is None
    if existing is None or rotate:
        secret_hex = _new_secret_hex()
    else:
        secret_hex = unseal(runtime, patron_npub, existing["nsec_ciphertext"])
    pubkey_hex = str(load_private_key(secret_hex).public_key.hex())
    prior = existing or {}

    row = await agents_db.upsert_agent(
        npub=patron_npub,
        pubkey_hex=pubkey_hex,
        nsec_ciphertext=seal(runtime, patron_npub, secret_hex),
        nip05=clean_nip if nip05 is not None else prior.get("nip05"),
        name=AGENT_NAME,
        display_name=clean_display or prior.get("display_name") or DEFAULT_DISPLAY_NAME,
        about=(clean_about or "") if about is not None else str(prior.get("about") or ""),
        picture=clean_picture if picture is not None else prior.get("picture"),
        relays=clean_extra if clean_extra is not None else list(prior.get("relays") or []),
    )

    relay_urls = await publish_relays(row["relays"])

    # Vouch for the agent on the first-party relay BEFORE announcing, so the
    # kind 0 / kind 10002 writes are accepted there without a nostr.json PR.
    relay_vouch = await vouch_agent_on_first_party_relay(runtime, patron_npub, pubkey_hex, relay_urls)
    old_key_revoked: dict[str, Any] | None = None
    old_pubkey = str(prior.get("pubkey_hex") or "")
    if rotate and not created and old_pubkey and old_pubkey != pubkey_hex:
        from excalibur_mcp import nip86

        old_key_revoked = await nip86.ban_pubkey(
            FIRST_PARTY_RELAY, _service_key_hex(runtime), old_pubkey, "excalibur-agent rotated",
        )

    profile = build_profile_metadata_event(
        secret_hex,
        name=row["name"],
        display_name=row["display_name"],
        about=labeled_about(row["about"] or None, patron_npub),
        nip05=row["nip05"],
        picture=row["picture"],
        bot=True,
    )
    relay_list = build_relay_list_event(secret_hex, relay_urls)
    profile_report, list_report = await asyncio.gather(
        publish_event(profile, relay_urls), publish_event(relay_list, relay_urls),
    )
    await agents_db.record_announcements(
        patron_npub,
        profile_event_id=profile_report.event_id if profile_report.any_ok else None,
        relay_list_event_id=list_report.event_id if list_report.any_ok else None,
    )
    return {
        "success": profile_report.any_ok and list_report.any_ok,
        "patron_npub": patron_npub,
        "agent_npub": _agent_npub(pubkey_hex),
        "agent_pubkey_hex": pubkey_hex,
        "nip05": row["nip05"],
        "display_name": row["display_name"],
        "relays": relay_urls,
        "created": created,
        "rotated": bool(rotate and not created),
        "profile": report_dict(profile_report),
        "relay_list": report_dict(list_report),
        "first_party_relay": first_party_status(profile_report, pubkey_hex, relay_vouch),
        "relay_vouch": relay_vouch,
        **({"old_key_revoked": old_key_revoked} if old_key_revoked is not None else {}),
    }


def public_identity(row: dict[str, Any]) -> dict[str, Any]:
    """The agent row a patron may see: no key material of any kind."""
    return {
        "provisioned": True,
        "agent_npub": _agent_npub(row["pubkey_hex"]),
        "agent_pubkey_hex": row["pubkey_hex"],
        "nip05": row.get("nip05"),
        "display_name": row.get("display_name"),
        "about": row.get("about"),
        "picture": row.get("picture"),
        "relays": _unique([FIRST_PARTY_RELAY, *(row.get("relays") or [])]),
        "profile_event_id": row.get("profile_event_id"),
        "relay_list_event_id": row.get("relay_list_event_id"),
    }


async def load_signer(runtime: Any, patron_npub: str) -> AgentSigner | None:
    """The patron's agent, ready to sign — or ``None`` when not provisioned."""
    row = await agents_db.get_agent_sealed(patron_npub)
    if row is None:
        return None
    return AgentSigner(
        patron_npub=patron_npub,
        pubkey_hex=row["pubkey_hex"],
        agent_npub=_agent_npub(row["pubkey_hex"]),
        relays=tuple(await publish_relays(row["relays"])),
        secret_hex=unseal(runtime, patron_npub, row["nsec_ciphertext"]),
    )
