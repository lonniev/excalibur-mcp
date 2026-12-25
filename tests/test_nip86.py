"""NIP-86 client: NIP-98 signed relay management calls."""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

import httpx
import pytest
from pynostr.event import Event
from pynostr.key import PrivateKey

from excalibur_mcp import nip86

SERVICE = PrivateKey()
AGENT = PrivateKey().public_key.hex()
RELAY = "wss://relay.tollbooth-dpyc.org"


def _decode(header: str) -> dict[str, Any]:
    assert header.startswith("Nostr ")
    return json.loads(base64.b64decode(header[len("Nostr "):]))


def test_relay_http_url():
    assert nip86.relay_http_url(RELAY) == "https://relay.tollbooth-dpyc.org/"
    assert nip86.relay_http_url(RELAY + "/") == "https://relay.tollbooth-dpyc.org/"
    assert nip86.relay_http_url("ws://localhost:7777") == "http://localhost:7777/"
    with pytest.raises(ValueError):
        nip86.relay_http_url("ftp://x")


def test_nip98_event_structure_id_signature_and_tags():
    url = "https://relay.tollbooth-dpyc.org/"
    body = b'{"method":"allowpubkey","params":["x"]}'
    header = nip86.build_nip98_auth(SERVICE.hex(), url, "post", body, created_at=1_800_000_000)
    event = _decode(header)
    assert event["kind"] == 27235
    assert event["pubkey"] == SERVICE.public_key.hex()
    assert event["created_at"] == 1_800_000_000
    tags = {t[0]: t[1] for t in event["tags"]}
    assert tags["u"] == url
    assert tags["method"] == "POST"
    assert tags["payload"] == hashlib.sha256(body).hexdigest()
    serialized = json.dumps(
        [0, event["pubkey"], event["created_at"], event["kind"], event["tags"], event["content"]],
        separators=(",", ":"), ensure_ascii=False,
    )
    assert event["id"] == hashlib.sha256(serialized.encode()).hexdigest()
    assert Event.from_dict(event).verify()


def test_nip98_accepts_nsec_form():
    header = nip86.build_nip98_auth(SERVICE.bech32(), "https://r/", "POST", b"")
    assert _decode(header)["pubkey"] == SERVICE.public_key.hex()


class _Recorder:
    def __init__(self, status: int = 200, body: Any = None, raise_exc: Exception | None = None):
        self.status, self.body, self.raise_exc = status, body if body is not None else {"result": True}, raise_exc
        self.requests: list[httpx.Request] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.raise_exc:
            raise self.raise_exc
        return httpx.Response(self.status, json=self.body)


@pytest.fixture
def recorder(monkeypatch: pytest.MonkeyPatch):
    rec = _Recorder()
    real = httpx.AsyncClient

    def factory(*a: Any, **kw: Any) -> httpx.AsyncClient:
        kw["transport"] = httpx.MockTransport(rec.handler)
        return real(*a, **kw)

    monkeypatch.setattr(httpx, "AsyncClient", factory)
    return rec


async def test_call_nip86_posts_signed_json_rpc(recorder):
    out = await nip86.call_nip86(RELAY, SERVICE.hex(), "allowpubkey", [AGENT, "why"])
    assert out == {"result": True}
    req = recorder.requests[0]
    assert str(req.url) == "https://relay.tollbooth-dpyc.org/"
    assert req.headers["accept"] == "application/nostr+json+rpc"
    assert req.headers["content-type"] == "application/nostr+json+rpc"
    assert json.loads(req.content) == {"method": "allowpubkey", "params": [AGENT, "why"]}
    event = _decode(req.headers["authorization"])
    tags = {t[0]: t[1] for t in event["tags"]}
    assert tags["payload"] == hashlib.sha256(req.content).hexdigest()
    assert tags["u"] == "https://relay.tollbooth-dpyc.org/"
    assert Event.from_dict(event).verify()


async def test_allow_pubkey_success(recorder):
    out = await nip86.allow_pubkey(RELAY, SERVICE.hex(), AGENT, "excalibur-agent:abc")
    assert out["attempted"] is True and out["ok"] is True
    assert json.loads(recorder.requests[0].content)["params"] == [AGENT, "excalibur-agent:abc"]


async def test_ban_pubkey_success(recorder):
    out = await nip86.ban_pubkey(RELAY, SERVICE.hex(), AGENT)
    assert out["ok"] is True
    assert json.loads(recorder.requests[0].content) == {"method": "banpubkey", "params": [AGENT]}


async def test_rpc_error_is_reported(recorder):
    recorder.body = {"error": "forbidden"}
    out = await nip86.allow_pubkey(RELAY, SERVICE.hex(), AGENT)
    assert out["ok"] is False and out["error"] == "forbidden"


async def test_http_403_is_reported(recorder):
    recorder.status, recorder.body = 403, {"error": "forbidden: only Tollbooth MCP service keys"}
    out = await nip86.allow_pubkey(RELAY, SERVICE.hex(), AGENT)
    assert out["attempted"] is True and out["ok"] is False
    assert "403" in out["error"]


async def test_network_error_is_reported(recorder):
    recorder.raise_exc = httpx.ConnectError("relay down")
    out = await nip86.ban_pubkey(RELAY, SERVICE.hex(), AGENT)
    assert out["attempted"] is True and out["ok"] is False and "relay down" in out["error"]


async def test_missing_service_key_skips(recorder):
    out = await nip86.allow_pubkey(RELAY, None, AGENT)
    assert out == {"attempted": False, "ok": False, "relay": RELAY, "pubkey": AGENT,
                   "error": "service Nostr key unavailable; relay vouch skipped"}
    assert recorder.requests == []


async def test_set_nip05_success(recorder):
    recorder.body = {"result": {"pubkey": AGENT, "name": "lonnie-agent", "nip05": "lonnie-agent@tollbooth-dpyc.org"}}
    out = await nip86.set_nip05(RELAY, SERVICE.hex(), AGENT, "lonnie-agent")
    assert out["attempted"] is True and out["ok"] is True
    assert out["nip05"] == "lonnie-agent@tollbooth-dpyc.org"
    assert json.loads(recorder.requests[0].content) == {"method": "setnip05", "params": [AGENT, "lonnie-agent"]}


async def test_set_nip05_clear_sends_empty_string(recorder):
    recorder.body = {"result": {"pubkey": AGENT, "name": None, "nip05": None}}
    out = await nip86.set_nip05(RELAY, SERVICE.hex(), AGENT, None)
    assert out["ok"] is True and out["nip05"] is None
    assert json.loads(recorder.requests[0].content)["params"] == [AGENT, ""]


async def test_set_nip05_conflict_is_flagged(recorder):
    recorder.status, recorder.body = 409, {"error": "setnip05: x@tollbooth-dpyc.org is already claimed by another pubkey"}
    out = await nip86.set_nip05(RELAY, SERVICE.hex(), AGENT, "x")
    assert out["ok"] is False and out["conflict"] is True and "already claimed" in out["error"]


async def test_set_nip05_unexpected_result(recorder):
    recorder.body = {"result": True}
    out = await nip86.set_nip05(RELAY, SERVICE.hex(), AGENT, "x")
    assert out["ok"] is False and "unexpected" in out["error"]


async def test_set_nip05_missing_service_key_skips(recorder):
    out = await nip86.set_nip05(RELAY, None, AGENT, "x")
    assert out["attempted"] is False and "skipped" in out["error"]
    assert recorder.requests == []
