"""The patron's labeled Nostr agent — sealing, provisioning, announcing, loading.

Real keys and real Schnorr signatures throughout: every announced event is
verified with pynostr, the sealed key is a real AES-GCM ciphertext from the
wheel's VaultCipher, and only the two edges are faked — the Neon rows (an
in-memory store keyed like the table) and the relay fan-out (a recorder that
answers like relays do).
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from pynostr.event import Event
from pynostr.key import PrivateKey
from tollbooth.nostr_publish import PublishReport, RelayResult

from excalibur_mcp import nostr_agent

PATRON = PrivateKey().public_key.bech32()
OPERATOR_HEX = PrivateKey().hex()
PRIMAL = "wss://relay.primal.net"
# The real registry read, kept before the autouse stub below replaces it.
REAL_REGISTRY_RELAYS = nostr_agent._registry_relays
DAMUS = "wss://relay.damus.io"


class _Runtime:
    def _get_nsec_hex(self) -> str:
        return OPERATOR_HEX


class _Store:
    """The nostr_agents table, one row per patron npub, as db.nostr_agents sees it."""

    def __init__(self) -> None:
        self.rows: dict[str, dict[str, Any]] = {}
        self.announcements: list[tuple[str, str | None, str | None, str | None]] = []

    async def get_agent_sealed(self, npub: str) -> dict[str, Any] | None:
        row = self.rows.get(npub)
        return dict(row) if row else None

    async def list_agents_sealed(self) -> list[dict[str, Any]]:
        return [dict(row) for row in self.rows.values()]

    async def upsert_agent(self, **fields: Any) -> dict[str, Any]:
        stored = dict(fields)
        prior = self.rows.get(fields["npub"])
        if prior and prior.get("pubkey_hex") == fields.get("pubkey_hex"):
            for key in ("profile_event_id", "relay_list_event_id", "dm_relay_list_event_id"):
                stored.setdefault(key, prior.get(key))
        self.rows[fields["npub"]] = stored
        return {k: v for k, v in stored.items() if k != "nsec_ciphertext"}

    async def record_announcements(self, npub: str, *, profile_event_id: str | None,
                                   relay_list_event_id: str | None,
                                   dm_relay_list_event_id: str | None = None) -> None:
        row = self.rows.get(npub)
        if row is not None:
            if profile_event_id:
                row["profile_event_id"] = profile_event_id
            if relay_list_event_id:
                row["relay_list_event_id"] = relay_list_event_id
            if dm_relay_list_event_id:
                row["dm_relay_list_event_id"] = dm_relay_list_event_id
        self.announcements.append(
            (npub, profile_event_id, relay_list_event_id, dm_relay_list_event_id),
        )


class _Relays:
    """Records every published event; `refuse` lists relays that answer OK false."""

    def __init__(self, refuse: dict[str, str] | None = None) -> None:
        self.events: list[dict[str, Any]] = []
        self.targets: list[list[str]] = []
        self.refuse = refuse or {}

    async def __call__(self, event: dict[str, Any], relays: list[str], *a: Any) -> PublishReport:
        self.events.append(event)
        self.targets.append(list(relays))
        results = tuple(
            RelayResult(relay=url, ok=url not in self.refuse, message=self.refuse.get(url, ""),
                        error=self.refuse.get(url))
            for url in relays
        )
        ok = sum(r.ok for r in results)
        return PublishReport(event_id=event["id"], relays=results, succeeded_count=ok,
                             failed_count=len(results) - ok, any_ok=ok > 0)


@pytest.fixture(autouse=True)
def vouch(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str, str | None]]:
    """Record NIP-86 vouches instead of calling the relay over HTTP."""
    from excalibur_mcp import nip86

    calls: list[tuple[str, str, str | None]] = []

    async def _allow(relay: str, key: str | None, pubkey: str, reason: str | None = None, **kw: Any):
        calls.append(("allowpubkey", pubkey, key))
        return {"attempted": bool(key), "ok": bool(key), "relay": relay, "pubkey": pubkey,
                **({} if key else {"error": "service Nostr key unavailable; relay vouch skipped"})}

    async def _ban(relay: str, key: str | None, pubkey: str, reason: str | None = None, **kw: Any):
        calls.append(("banpubkey", pubkey, key))
        return {"attempted": bool(key), "ok": bool(key), "relay": relay, "pubkey": pubkey}

    async def _set(relay: str, key: str | None, pubkey: str, name: str | None, **kw: Any):
        calls.append(("setnip05", pubkey, name))
        if name and name in TAKEN:
            return {"attempted": True, "ok": False, "relay": relay, "pubkey": pubkey, "nip05": name,
                    "error": f"HTTP 409 from https://relay.tollbooth-dpyc.org/: {name} taken",
                    "conflict": True}
        return {"attempted": bool(key), "ok": bool(key), "relay": relay, "pubkey": pubkey,
                "nip05": f"{name}@tollbooth-dpyc.org" if name else None}

    monkeypatch.setattr(nip86, "allow_pubkey", _allow)
    monkeypatch.setattr(nip86, "ban_pubkey", _ban)
    monkeypatch.setattr(nip86, "set_nip05", _set)
    TAKEN.clear()
    return calls


# Names another pubkey already holds on tollbooth-dpyc.org (the fake relay answers 409).
TAKEN: set[str] = set()


@pytest.fixture
def store(monkeypatch: pytest.MonkeyPatch) -> _Store:
    s = _Store()
    for name in ("get_agent_sealed", "list_agents_sealed", "upsert_agent", "record_announcements"):
        monkeypatch.setattr(nostr_agent.agents_db, name, getattr(s, name))
    return s


@pytest.fixture(autouse=True)
def registry(monkeypatch: pytest.MonkeyPatch) -> None:
    """relays.json as the Oracle serves it — primary first, first-party included."""
    monkeypatch.setattr(nostr_agent, "_registry_relays",
                        lambda: [nostr_agent.FIRST_PARTY_RELAY, PRIMAL, DAMUS])


def _relays(monkeypatch: pytest.MonkeyPatch, **kw: Any) -> _Relays:
    fake = _Relays(**kw)
    monkeypatch.setattr(nostr_agent, "publish_event", fake)
    return fake


def _secret_of(store: _Store) -> str:
    return nostr_agent.unseal(_Runtime(), PATRON, store.rows[PATRON]["nsec_ciphertext"])


def _by_kind(events: list[dict[str, Any]], kind: int) -> dict[str, Any]:
    matched = [event for event in events if event["kind"] == kind]
    assert matched, f"no kind {kind} event in {[e['kind'] for e in events]}"
    return matched[-1]


# -- sealing ---------------------------------------------------------------------

def test_seal_round_trips_and_hides_the_key():
    secret = PrivateKey().hex()
    sealed = nostr_agent.seal(_Runtime(), PATRON, secret)
    assert secret not in sealed
    assert nostr_agent.unseal(_Runtime(), PATRON, sealed) == secret


def test_a_sealed_key_will_not_open_under_another_patron():
    sealed = nostr_agent.seal(_Runtime(), PATRON, PrivateKey().hex())
    with pytest.raises(Exception):
        nostr_agent.unseal(_Runtime(), PrivateKey().public_key.bech32(), sealed)


def test_sealing_refuses_without_an_operator_key():
    class _NoKey:
        def _get_nsec_hex(self) -> None:
            return None

    with pytest.raises(RuntimeError):
        nostr_agent.seal(_NoKey(), PATRON, PrivateKey().hex())


# -- validation ------------------------------------------------------------------

@pytest.mark.parametrize("value, expected", [
    (None, None), ("", None), ("  Lonnie-Agent@Tollbooth-DPYC.org ", "lonnie-agent@tollbooth-dpyc.org"),
])
def test_clean_nip05_accepts_and_normalizes(value, expected):
    assert nostr_agent.clean_nip05(value) == expected


@pytest.mark.parametrize("value", ["lonnie", "a b@tollbooth-dpyc.org", "x@nodot", 7])
def test_clean_nip05_rejects_malformed(value):
    with pytest.raises(ValueError):
        nostr_agent.clean_nip05(value)


def test_clean_relays_dedupes_and_rejects_non_websocket():
    assert nostr_agent.clean_relays([f"{PRIMAL}/", PRIMAL, " "]) == [PRIMAL]
    assert nostr_agent.clean_relays(None) is None
    with pytest.raises(ValueError):
        nostr_agent.clean_relays(["https://relay.example.com"])
    with pytest.raises(ValueError):
        nostr_agent.clean_relays("wss://one")


async def test_publish_relays_puts_first_party_first_then_patron_then_registry(monkeypatch):
    monkeypatch.setattr(nostr_agent, "_registry_relays", lambda: [PRIMAL, nostr_agent.FIRST_PARTY_RELAY])
    assert await nostr_agent.publish_relays(["wss://nos.lol", PRIMAL]) == [
        nostr_agent.FIRST_PARTY_RELAY, "wss://nos.lol", PRIMAL,
    ]


def test_registry_outage_leaves_the_first_party_relay(monkeypatch):
    from tollbooth import relay_registry

    def _down() -> list[str]:
        raise relay_registry.RelayRegistryError("cold cache, oracle down")

    monkeypatch.setattr(relay_registry, "get_relays", _down)
    assert REAL_REGISTRY_RELAYS() == []


# -- provisioning ----------------------------------------------------------------

async def test_provision_mints_seals_and_announces_a_labeled_bot(store, monkeypatch):
    relays = _relays(monkeypatch)
    out = await nostr_agent.provision(
        _Runtime(), PATRON, display_name="Lonnie's eXcalibur agent",
        about="Sound money, options, and Tollbooth notes.",
        nip05="lonnie-agent@tollbooth-dpyc.org",
    )

    secret = _secret_of(store)
    pubkey = PrivateKey.from_hex(secret).public_key
    assert out["success"] is True and out["created"] is True and out["rotated"] is False
    assert out["agent_pubkey_hex"] == pubkey.hex()
    assert out["agent_npub"] == pubkey.bech32()
    assert out["relays"] == [nostr_agent.FIRST_PARTY_RELAY, PRIMAL, DAMUS]
    # Stored only sealed; never returned in any form.
    assert store.rows[PATRON]["nsec_ciphertext"] != secret
    dumped = json.dumps(out)
    assert secret not in dumped and "nsec1" not in dumped
    assert PrivateKey.from_hex(secret).bech32() not in dumped

    profile = _by_kind(relays.events, 0)
    relay_list = _by_kind(relays.events, 10002)
    dm_relay_list = _by_kind(relays.events, 10050)
    for event in (profile, relay_list, dm_relay_list):
        assert Event.from_dict(event).verify()
        assert event["pubkey"] == pubkey.hex()
    meta = json.loads(profile["content"])
    assert profile["kind"] == 0
    assert meta["bot"] is True
    assert meta["nip05"] == "lonnie-agent@tollbooth-dpyc.org"
    assert meta["display_name"] == "Lonnie's eXcalibur agent"
    assert meta["about"].startswith("Sound money, options, and Tollbooth notes.")
    assert f"on behalf of nostr:{PATRON}" in meta["about"]
    assert relay_list["kind"] == 10002
    assert [t[1] for t in relay_list["tags"]] == out["relays"]
    assert relay_list["tags"][0] == ["r", nostr_agent.FIRST_PARTY_RELAY]
    assert dm_relay_list["kind"] == 10050
    assert dm_relay_list["content"] == ""
    assert dm_relay_list["tags"] == [["relay", nostr_agent.FIRST_PARTY_RELAY]]
    assert store.announcements == [(PATRON, profile["id"], relay_list["id"], dm_relay_list["id"])]
    assert out["dm_relay_list"]["event_id"] == dm_relay_list["id"]


async def test_reprovisioning_keeps_the_key_and_the_unchanged_fields(store, monkeypatch):
    _relays(monkeypatch)
    first = await nostr_agent.provision(_Runtime(), PATRON, nip05="lonnie-agent@tollbooth-dpyc.org",
                                        about="Notes.")
    second = await nostr_agent.provision(_Runtime(), PATRON, display_name="Renamed")
    assert second["agent_pubkey_hex"] == first["agent_pubkey_hex"]
    assert second["created"] is False
    assert second["nip05"] == "lonnie-agent@tollbooth-dpyc.org"
    assert store.rows[PATRON]["about"] == "Notes."
    assert store.rows[PATRON]["display_name"] == "Renamed"


async def test_rotate_mints_a_new_key(store, monkeypatch):
    _relays(monkeypatch)
    first = await nostr_agent.provision(_Runtime(), PATRON)
    rotated = await nostr_agent.provision(_Runtime(), PATRON, rotate=True)
    assert rotated["agent_pubkey_hex"] != first["agent_pubkey_hex"]
    assert rotated["rotated"] is True


async def test_first_party_refusal_names_the_allowlist_fix(store, monkeypatch):
    monkeypatch.setattr(nostr_agent, "_service_key_hex", lambda runtime: None)  # vouch unavailable
    relays = _relays(monkeypatch, refuse={
        nostr_agent.FIRST_PARTY_RELAY: "blocked: pubkey not in allowlist",
    })
    out = await nostr_agent.provision(_Runtime(), PATRON)
    first = out["first_party_relay"]
    assert first["accepted"] is False
    assert first["error"] == "blocked: pubkey not in allowlist"
    assert out["agent_pubkey_hex"] in first["hint"]
    assert "allowpubkey" in first["hint"] and "infra/nostr.json" not in first["hint"]
    # The other relays still carried the announcements.
    assert out["success"] is True and len(relays.events) == 3


async def test_no_relay_accepting_records_no_announcement(store, monkeypatch):
    every = {nostr_agent.FIRST_PARTY_RELAY: "down", PRIMAL: "down", DAMUS: "down"}
    _relays(monkeypatch, refuse=every)
    out = await nostr_agent.provision(_Runtime(), PATRON)
    assert out["success"] is False
    assert out["profile"]["accepted"] == 0 and out["relay_list"]["accepted"] == 0
    assert out["dm_relay_list"]["accepted"] == 0
    assert store.announcements == [(PATRON, None, None, None)]


async def test_provision_rejects_bad_input_before_touching_storage(store, monkeypatch):
    _relays(monkeypatch)
    with pytest.raises(ValueError):
        await nostr_agent.provision(_Runtime(), PATRON, nip05="not-a-nip05")
    with pytest.raises(ValueError):
        await nostr_agent.provision(_Runtime(), PATRON, about="x" * 601)
    assert store.rows == {}


# -- loading ---------------------------------------------------------------------

async def test_load_signer_is_none_before_provisioning(store):
    assert await nostr_agent.load_signer(_Runtime(), PATRON) is None


async def test_load_signer_unseals_and_never_prints_the_key(store, monkeypatch):
    _relays(monkeypatch)
    out = await nostr_agent.provision(_Runtime(), PATRON, relays=["wss://nos.lol"])
    signer = await nostr_agent.load_signer(_Runtime(), PATRON)
    assert signer is not None
    assert signer.pubkey_hex == out["agent_pubkey_hex"]
    assert signer.secret_hex == _secret_of(store)
    assert signer.relays[0] == nostr_agent.FIRST_PARTY_RELAY and "wss://nos.lol" in signer.relays
    assert signer.secret_hex not in repr(signer)


async def test_public_identity_carries_no_key_material():
    pubkey = PrivateKey().public_key
    row = {"pubkey_hex": pubkey.hex(), "nip05": None, "display_name": "eXcalibur agent",
           "about": "", "picture": None, "relays": [PRIMAL], "nsec_ciphertext": "sealed",
           "profile_event_id": "e1", "relay_list_event_id": "e2",
           "dm_relay_list_event_id": "e3"}
    out = await nostr_agent.public_identity(row)
    assert out["agent_npub"] == pubkey.bech32()
    # Published list: first-party, extras, then the DPYC registry (autouse stub).
    assert out["relays"] == [nostr_agent.FIRST_PARTY_RELAY, PRIMAL, DAMUS]
    assert out["extra_relays"] == [PRIMAL]
    assert "sealed" not in json.dumps(out)


# -- NIP-86 relay vouching ---------------------------------------------------------

async def test_provision_vouches_before_publishing(store, monkeypatch, vouch):
    order: list[str] = []
    relays = _relays(monkeypatch)
    original = relays.__call__

    async def _publish(event, urls, *a):
        order.append("publish")
        return await original(event, urls, *a)

    monkeypatch.setattr(nostr_agent, "publish_event", _publish)
    from excalibur_mcp import nip86
    real_allow = nip86.allow_pubkey

    async def _allow(*a, **kw):
        order.append("vouch")
        return await real_allow(*a, **kw)

    monkeypatch.setattr(nip86, "allow_pubkey", _allow)
    out = await nostr_agent.provision(_Runtime(), PATRON)
    assert order[0] == "vouch" and order.count("publish") == 3
    assert vouch == [("allowpubkey", out["agent_pubkey_hex"], OPERATOR_HEX)]
    assert out["relay_vouch"]["ok"] is True
    assert out["first_party_relay"]["allowlisted_via"] == "nip86"
    assert "old_key_revoked" not in out
    assert OPERATOR_HEX not in json.dumps(out)


async def test_rotate_revokes_the_old_agent_key(store, monkeypatch, vouch):
    _relays(monkeypatch)
    first = await nostr_agent.provision(_Runtime(), PATRON)
    vouch.clear()
    rotated = await nostr_agent.provision(_Runtime(), PATRON, rotate=True)
    assert ("allowpubkey", rotated["agent_pubkey_hex"], OPERATOR_HEX) in vouch
    assert ("banpubkey", first["agent_pubkey_hex"], OPERATOR_HEX) in vouch
    assert rotated["old_key_revoked"]["ok"] is True
    assert rotated["old_key_revoked"]["pubkey"] == first["agent_pubkey_hex"]


async def test_missing_service_key_falls_back_gracefully(store, monkeypatch, vouch):
    _relays(monkeypatch, refuse={nostr_agent.FIRST_PARTY_RELAY: "blocked: pubkey not allowed"})
    # Sealing needs the operator key, so provision an agent first, then refresh without it.
    await nostr_agent.provision(_Runtime(), PATRON)

    class _Refresh(_Runtime):
        def _get_nsec_hex(self):
            return OPERATOR_HEX

    out = await nostr_agent.provision(_Refresh(), PATRON)
    assert out["relay_vouch"]["ok"] is True

    monkeypatch.setattr(nostr_agent, "_service_key_hex", lambda runtime: None)
    out = await nostr_agent.provision(_Runtime(), PATRON)
    assert out["relay_vouch"]["attempted"] is False and out["relay_vouch"]["ok"] is False
    assert out["success"] is True
    assert "allowpubkey" in out["first_party_relay"]["hint"]
    assert "vouch did not succeed" in out["first_party_relay"]["hint"]


async def test_relay_error_does_not_break_provisioning(store, monkeypatch):
    from excalibur_mcp import nip86

    async def _boom(*a: Any, **kw: Any):
        raise AssertionError("allow_pubkey itself must swallow errors")

    _relays(monkeypatch, refuse={nostr_agent.FIRST_PARTY_RELAY: "blocked: pubkey not allowed"})

    async def _fail(relay, key, pubkey, reason=None, **kw):
        return {"attempted": True, "ok": False, "relay": relay, "pubkey": pubkey, "error": "relay down"}

    monkeypatch.setattr(nip86, "allow_pubkey", _fail)
    out = await nostr_agent.provision(_Runtime(), PATRON)
    assert out["success"] is True
    assert out["relay_vouch"]["error"] == "relay down"
    assert "allowpubkey" in out["first_party_relay"]["hint"]
    del _boom


async def test_vouched_but_refused_hint_says_no_nostr_json_change(store, monkeypatch, vouch):
    _relays(monkeypatch, refuse={nostr_agent.FIRST_PARTY_RELAY: "blocked: pubkey not allowed"})
    out = await nostr_agent.provision(_Runtime(), PATRON)
    hint = out["first_party_relay"]["hint"]
    assert "NIP-86" in hint and "no nostr.json change" in hint


# -- live NIP-05 registration on tollbooth-dpyc.org ------------------------------

def _sets(vouch):
    return [(pk, name) for (method, pk, name) in vouch if method == "setnip05"]


@pytest.mark.parametrize("value,expected", [
    ("lonnie-agent@tollbooth-dpyc.org", "lonnie-agent"),
    ("a.b_c-1@tollbooth-dpyc.org", "a.b_c-1"),
    ("lonnie-agent@example.com", None),
    ("lonnie-agent@sub.tollbooth-dpyc.org", None),
    ("@tollbooth-dpyc.org", None),
    (None, None),
    ("", None),
])
def test_first_party_nip05_local(value, expected):
    assert nostr_agent.first_party_nip05_local(value) == expected


async def test_tollbooth_nip05_is_registered_before_the_profile(store, monkeypatch, vouch):
    _relays(monkeypatch)
    out = await nostr_agent.provision(_Runtime(), PATRON, nip05="Lonnie-Agent@tollbooth-dpyc.org")
    pk = out["agent_pubkey_hex"]
    assert [m for (m, _, _) in vouch] == ["allowpubkey", "setnip05"]
    assert _sets(vouch) == [(pk, "lonnie-agent")]
    reg = out["nip05_registration"]
    assert reg["ok"] is True and reg["action"] == "register"
    assert reg["nip05"] == "lonnie-agent@tollbooth-dpyc.org"
    assert reg["verify_url"] == "https://tollbooth-dpyc.org/.well-known/nostr.json?name=lonnie-agent"
    assert "hint" not in reg


async def test_other_domain_nip05_is_not_registered(store, monkeypatch, vouch):
    _relays(monkeypatch)
    out = await nostr_agent.provision(_Runtime(), PATRON, nip05="agent@example.com")
    assert _sets(vouch) == []
    assert "nip05_registration" not in out
    assert out["nip05"] == "agent@example.com"


async def test_moving_off_tollbooth_frees_the_old_name(store, monkeypatch, vouch):
    _relays(monkeypatch)
    first = await nostr_agent.provision(_Runtime(), PATRON, nip05="lonnie-agent@tollbooth-dpyc.org")
    vouch.clear()
    out = await nostr_agent.provision(_Runtime(), PATRON, nip05="agent@example.com")
    assert _sets(vouch) == [(first["agent_pubkey_hex"], "")]
    assert out["nip05_registration"]["action"] == "clear"
    assert out["nip05"] == "agent@example.com"


async def test_empty_nip05_clears_it_and_frees_the_name(store, monkeypatch, vouch):
    relays = _relays(monkeypatch)
    first = await nostr_agent.provision(_Runtime(), PATRON, nip05="lonnie-agent@tollbooth-dpyc.org")
    vouch.clear()
    out = await nostr_agent.provision(_Runtime(), PATRON, nip05="")
    assert out["nip05"] is None
    assert store.rows[PATRON]["nip05"] is None
    assert _sets(vouch) == [(first["agent_pubkey_hex"], "")]
    assert "nip05" not in json.loads(_by_kind(relays.events, 0)["content"])


async def test_omitted_nip05_keeps_and_reasserts_the_name(store, monkeypatch, vouch):
    _relays(monkeypatch)
    first = await nostr_agent.provision(_Runtime(), PATRON, nip05="lonnie-agent@tollbooth-dpyc.org")
    vouch.clear()
    out = await nostr_agent.provision(_Runtime(), PATRON, display_name="Renamed")
    assert out["nip05"] == "lonnie-agent@tollbooth-dpyc.org"
    assert _sets(vouch) == [(first["agent_pubkey_hex"], "lonnie-agent")]


async def test_renaming_on_tollbooth_moves_the_name(store, monkeypatch, vouch):
    _relays(monkeypatch)
    first = await nostr_agent.provision(_Runtime(), PATRON, nip05="lonnie-agent@tollbooth-dpyc.org")
    vouch.clear()
    out = await nostr_agent.provision(_Runtime(), PATRON, nip05="lonnie-bot@tollbooth-dpyc.org")
    assert _sets(vouch) == [(first["agent_pubkey_hex"], "lonnie-bot")]
    assert out["nip05_registration"]["nip05"] == "lonnie-bot@tollbooth-dpyc.org"


async def test_a_taken_name_is_reported_with_a_hint(store, monkeypatch, vouch):
    _relays(monkeypatch)
    TAKEN.add("excalibur")
    out = await nostr_agent.provision(_Runtime(), PATRON, nip05="excalibur@tollbooth-dpyc.org")
    reg = out["nip05_registration"]
    assert reg["ok"] is False and reg["conflict"] is True
    assert "already belongs to another pubkey" in reg["hint"]
    assert out["success"] is True  # publishing still went ahead


async def test_rotation_clears_the_old_key_name_then_registers_the_new_key(store, monkeypatch, vouch):
    _relays(monkeypatch)
    first = await nostr_agent.provision(_Runtime(), PATRON, nip05="lonnie-agent@tollbooth-dpyc.org")
    vouch.clear()
    rotated = await nostr_agent.provision(_Runtime(), PATRON, rotate=True)
    assert _sets(vouch) == [(first["agent_pubkey_hex"], ""), (rotated["agent_pubkey_hex"], "lonnie-agent")]
    reg = rotated["nip05_registration"]
    assert reg["ok"] is True and reg["old_key_cleared"]["pubkey"] == first["agent_pubkey_hex"]


async def test_registration_without_a_service_key_is_skipped_gracefully(store, monkeypatch, vouch):
    _relays(monkeypatch)
    await nostr_agent.provision(_Runtime(), PATRON)
    monkeypatch.setattr(nostr_agent, "_service_key_hex", lambda runtime: None)
    out = await nostr_agent.provision(_Runtime(), PATRON, nip05="lonnie-agent@tollbooth-dpyc.org")
    reg = out["nip05_registration"]
    assert reg["attempted"] is False and reg["ok"] is False
    assert "could not be registered" in reg["hint"]
    assert out["success"] is True
