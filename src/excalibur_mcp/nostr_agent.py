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
The wheel currently builds kind 0 and kind 10002; the NIP-17 kind 10050 DM
inbox list is signed here with the same pynostr primitive the wheel uses, until
the SDK grows a shared builder.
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
# It is also the NIP-17 DM inbox: Secure Courier and patron proof/grant replies
# rendezvous here, so kind 10050 advertises this URL.
FIRST_PARTY_RELAY = "wss://relay.tollbooth-dpyc.org"

# NIP-17 DM inbox relays (kind 10050). Replaceable, empty content, ``relay`` tags.
KIND_DM_RELAYS = 10050

AGENT_NAME = "excalibur-agent"
DEFAULT_DISPLAY_NAME = "eXcalibur agent"
_NAME_MAX = 64
_ABOUT_MAX = 600
_RELAYS_MAX = 12
_NIP05 = re.compile(r"^[a-z0-9._-]+@[a-z0-9-]+(\.[a-z0-9-]+)+$")
# A Lightning address (LUD-16) is ``user@domain``; the same shape Agentic Pay accepts.
_LUD16 = re.compile(
    r"^[a-z0-9._+-]{1,64}@(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z]{2,63}$"
)
_LUD16_MAX = 320
_AAD_PREFIX = "excalibur:nostr-agent:"

# The NIP-05 domain the first-party relay serves (/.well-known/nostr.json from its D1).
NIP05_DOMAIN = "tollbooth-dpyc.org"
NIP05_DOCUMENT = "https://tollbooth-dpyc.org/.well-known/nostr.json"

ALLOWLIST_HINT = (
    "{relay} accepts writes only from allowlisted pubkeys. eXcalibur vouches for its "
    "agents automatically (NIP-86 allowpubkey); once that succeeds, re-run "
    "provision_nostr_agent. A relay operator can also allowpubkey {pubkey} directly."
)
NIP05_TAKEN_HINT = (
    "{name}@tollbooth-dpyc.org already belongs to another pubkey, so it was not "
    "registered for this agent. Choose another name and update the agent."
)
NIP05_FAILED_HINT = (
    "{name}@tollbooth-dpyc.org could not be registered in "
    "https://tollbooth-dpyc.org/.well-known/nostr.json yet ({error}). Re-run "
    "provision_nostr_agent to retry."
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


def clean_lud16(value: Any) -> str | None:
    """A Lightning address (``user@domain``) for receiving zaps, lowercased; blank means none.

    A leading ``lightning:`` is accepted and dropped."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("lud16 must be a Lightning address like you@getalby.com")
    cleaned = value.strip()
    if cleaned.lower().startswith("lightning:"):
        cleaned = cleaned[len("lightning:"):].strip()
    if not cleaned:
        return None
    cleaned = cleaned.lower()
    if len(cleaned) > _LUD16_MAX or not _LUD16.match(cleaned):
        raise ValueError("lud16 must be a Lightning address like you@getalby.com")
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


def dm_inbox_relays() -> list[str]:
    """Relays a NIP-17 client should send this agent's DMs to.

    There is no separate DM-relay setting: the pinned first-party relay is the
    inbox Secure Courier already listens on.
    """
    return [FIRST_PARTY_RELAY]


def build_dm_relay_list_event(secret_hex: str, relays: Sequence[str] | None = None) -> dict[str, Any]:
    """Build and sign a NIP-17 kind-10050 DM inbox relay list.

    ``tollbooth.nostr_publish`` has builders for kind 0 and kind 10002 only, so
    this signs with the same pynostr primitive the wheel uses.
    """
    from pynostr.event import Event

    inbox = _unique(list(relays) if relays is not None else dm_inbox_relays())
    if not inbox:
        raise ValueError("DM inbox relay list is empty")
    key = load_private_key(secret_hex)
    event = Event(
        kind=KIND_DM_RELAYS,
        content="",
        tags=[["relay", url] for url in inbox],
        pubkey=key.public_key.hex(),
    )
    event.sign(key.hex())
    signed = event.to_dict()
    if not isinstance(signed, dict):
        raise RuntimeError("signed kind 10050 event is not a dict")
    return signed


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


def first_party_nip05_local(nip05: str | None) -> str | None:
    """The local-part of a name@tollbooth-dpyc.org NIP-05, or None for any other value."""
    if not nip05:
        return None
    local, sep, domain = nip05.rpartition("@")
    return local if sep and local and domain == NIP05_DOMAIN else None


async def register_nip05_on_first_party_relay(
    runtime: Any,
    pubkey_hex: str,
    nip05: str | None,
    prior_nip05: str | None,
    *,
    old_pubkey_hex: str | None = None,
) -> dict[str, Any] | None:
    """Keep tollbooth-dpyc.org/.well-known/nostr.json in step with the agent's NIP-05.

    The first-party relay serves that document from its D1, so a NIP-86 setnip05
    call is all a name@tollbooth-dpyc.org name needs to verify. Best-effort.

    * new name on tollbooth-dpyc.org         -> setnip05(pubkey, local)
    * old name there, new one elsewhere/none -> setnip05(pubkey, "") (frees the old name)
    * neither on tollbooth-dpyc.org          -> nothing to do (None)

    On a key rotation the old pubkey's name is cleared first so the new key can take it.
    """
    from excalibur_mcp import nip86

    new_local = first_party_nip05_local(nip05)
    prior_local = first_party_nip05_local(prior_nip05)
    if new_local is None and prior_local is None:
        return None
    key = _service_key_hex(runtime)
    old_cleared: dict[str, Any] | None = None
    if prior_local and old_pubkey_hex and old_pubkey_hex != pubkey_hex:
        old_cleared = await nip86.set_nip05(FIRST_PARTY_RELAY, key, old_pubkey_hex, "")
    status = await nip86.set_nip05(FIRST_PARTY_RELAY, key, pubkey_hex, new_local or "")
    status["action"] = "register" if new_local else "clear"
    status["document"] = NIP05_DOCUMENT
    if old_cleared is not None:
        status["old_key_cleared"] = old_cleared
    if new_local:
        status["verify_url"] = f"{NIP05_DOCUMENT}?name={new_local}"
        if not status.get("ok"):
            status["hint"] = (
                NIP05_TAKEN_HINT.format(name=new_local) if status.get("conflict")
                else NIP05_FAILED_HINT.format(name=new_local, error=status.get("error") or "unknown error")
            )
    return status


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
    lud16: Any = None,
) -> dict[str, Any]:
    """Create (or refresh) the patron's agent and announce it on Nostr.

    Idempotent: a second call keeps the same key and only republishes the
    profile, NIP-65 relay list, and NIP-17 DM inbox list with whatever fields
    changed. ``rotate=True`` mints a new key and revokes the old one on the
    first-party relay.

    ``nip05=None`` keeps the stored NIP-05; ``nip05=""`` clears it. ``lud16``
    (the Lightning address readers zap, published in the kind-0 profile) follows
    the same rule: ``None`` keeps it, ``""`` clears it.

    ``name@tollbooth-dpyc.org`` NIP-05 is registered live in
    https://tollbooth-dpyc.org/.well-known/nostr.json (NIP-86 setnip05), and
    moving off that domain (or clearing it) frees the old name there.

    Raises ``ValueError`` on malformed input. Returns the agent's public
    identity and per-relay results; ``success`` is whether at least one relay
    accepted both announcements.
    """
    clean_display = _clean_text(display_name, "display_name", _NAME_MAX)
    clean_about = _clean_text(about, "about", _ABOUT_MAX)
    clean_picture = _clean_text(picture, "picture", 500)
    clean_nip = clean_nip05(nip05)
    clean_lud = clean_lud16(lud16)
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
        lud16=clean_lud if lud16 is not None else prior.get("lud16"),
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

    # Publish (or free) the agent's @tollbooth-dpyc.org name before the profile claims it.
    nip05_registration = await register_nip05_on_first_party_relay(
        runtime, pubkey_hex, row["nip05"], prior.get("nip05"),
        old_pubkey_hex=old_pubkey if rotate and not created else None,
    )

    profile = build_profile_metadata_event(
        secret_hex,
        name=row["name"],
        display_name=row["display_name"],
        about=labeled_about(row["about"] or None, patron_npub),
        nip05=row["nip05"],
        picture=row["picture"],
        bot=True,
        extra={"lud16": row["lud16"]} if row.get("lud16") else None,
    )
    relay_list = build_relay_list_event(secret_hex, relay_urls)
    dm_relay_list = build_dm_relay_list_event(secret_hex)
    profile_report, list_report, dm_report = await asyncio.gather(
        publish_event(profile, relay_urls),
        publish_event(relay_list, relay_urls),
        publish_event(dm_relay_list, relay_urls),
    )
    await agents_db.record_announcements(
        patron_npub,
        profile_event_id=profile_report.event_id if profile_report.any_ok else None,
        relay_list_event_id=list_report.event_id if list_report.any_ok else None,
        dm_relay_list_event_id=dm_report.event_id if dm_report.any_ok else None,
    )
    return {
        "success": profile_report.any_ok and list_report.any_ok,
        "patron_npub": patron_npub,
        "agent_npub": _agent_npub(pubkey_hex),
        "agent_pubkey_hex": pubkey_hex,
        "nip05": row["nip05"],
        "lud16": row.get("lud16"),
        "display_name": row["display_name"],
        "relays": relay_urls,
        "created": created,
        "rotated": bool(rotate and not created),
        "profile": report_dict(profile_report),
        "relay_list": report_dict(list_report),
        "dm_relay_list": report_dict(dm_report),
        "first_party_relay": first_party_status(profile_report, pubkey_hex, relay_vouch),
        "relay_vouch": relay_vouch,
        **({"old_key_revoked": old_key_revoked} if old_key_revoked is not None else {}),
        **({"nip05_registration": nip05_registration} if nip05_registration is not None else {}),
    }


async def public_identity(row: dict[str, Any]) -> dict[str, Any]:
    """The agent row a patron may see: no key material of any kind.

    ``relays`` is the published list (first-party, extras, DPYC registry) —
    the same set ``load_signer`` and NIP-65 announce. ``extra_relays`` keeps
    the patron's stored extras so the connect panel can edit them without
    writing the registry back as extras.
    """
    extra = _unique(list(row.get("relays") or []))
    return {
        "provisioned": True,
        "agent_npub": _agent_npub(row["pubkey_hex"]),
        "agent_pubkey_hex": row["pubkey_hex"],
        "nip05": row.get("nip05"),
        "lud16": row.get("lud16"),
        "display_name": row.get("display_name"),
        "about": row.get("about"),
        "picture": row.get("picture"),
        "relays": await publish_relays(extra),
        "extra_relays": extra,
        "profile_event_id": row.get("profile_event_id"),
        "relay_list_event_id": row.get("relay_list_event_id"),
        "dm_relay_list_event_id": row.get("dm_relay_list_event_id"),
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


async def publish_dm_inbox(runtime: Any, row: dict[str, Any]) -> dict[str, Any]:
    """Sign and publish this agent's kind 10050 if it is missing.

    Idempotent: a stored ``dm_relay_list_event_id`` means a relay already
    accepted the inbox list, so this returns without talking to a relay.
    """
    if row.get("dm_relay_list_event_id"):
        return {"published": False, "reason": "already_announced",
                "event_id": row["dm_relay_list_event_id"]}
    patron_npub = str(row["npub"])
    secret_hex = unseal(runtime, patron_npub, row["nsec_ciphertext"])
    event = build_dm_relay_list_event(secret_hex)
    relay_urls = await publish_relays(row.get("relays") or [])
    report = await publish_event(event, relay_urls)
    if report.any_ok:
        await agents_db.record_announcements(
            patron_npub,
            profile_event_id=None,
            relay_list_event_id=None,
            dm_relay_list_event_id=report.event_id,
        )
    return {"published": report.any_ok, "event_id": report.event_id,
            "dm_relay_list": report_dict(report)}


async def refresh_missing_dm_inboxes(runtime: Any) -> dict[str, Any]:
    """Publish kind 10050 for every agent that does not yet have one.

    Called from process startup and from the scheduler tick. Agents that
    already recorded an accepted inbox list are left alone, so a quiet
    refresh does not republish on every request.
    """
    refreshed: list[str] = []
    skipped: list[str] = []
    failed: list[dict[str, str]] = []
    for row in await agents_db.list_agents_sealed():
        npub = str(row.get("npub") or "")
        try:
            out = await publish_dm_inbox(runtime, row)
        except Exception as exc:  # noqa: BLE001 — one agent must not stop the rest
            failed.append({"npub": npub, "error": str(exc) or type(exc).__name__})
            continue
        if out.get("reason") == "already_announced":
            skipped.append(npub)
        elif out.get("published"):
            refreshed.append(npub)
        else:
            failed.append({"npub": npub, "error": "no relay accepted the kind 10050"})
    return {"refreshed": refreshed, "skipped": skipped, "failed": failed}
