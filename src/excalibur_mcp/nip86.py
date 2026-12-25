"""NIP-86 relay management calls, authenticated with NIP-98 (kind 27235).

When eXcalibur provisions a patron's Nostr agent, it asks the first-party relay
(wss://relay.tollbooth-dpyc.org) to allowlist that agent's pubkey and, for a
name@tollbooth-dpyc.org NIP-05, to publish that name in
https://tollbooth-dpyc.org/.well-known/nostr.json (the relay serves that
document from its own D1, so the name verifies immediately). The relay only
accepts these calls from trusted Tollbooth operator keys, and eXcalibur signs each call with the operator Nostr key it already runs with
(runtime._get_nsec_hex(), from TOLLBOOTH_NOSTR_OPERATOR_NSEC). No new secret
is involved.

Every call is best-effort. If the relay is down, refuses the call, or the
service key is missing, provisioning still goes ahead and the result says what
happened.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import time
from typing import Any

logger = logging.getLogger(__name__)

NIP86_CONTENT_TYPE = "application/nostr+json+rpc"
# The domain whose /.well-known/nostr.json the first-party relay serves.
NIP05_DOMAIN = "tollbooth-dpyc.org"
NIP98_KIND = 27235
DEFAULT_TIMEOUT = 8.0


def relay_http_url(wss_url: str) -> str:
    """wss://relay.example -> https://relay.example/ (ws:// -> http://)."""
    url = wss_url.strip()
    if url.startswith("wss://"):
        url = "https://" + url[len("wss://"):]
    elif url.startswith("ws://"):
        url = "http://" + url[len("ws://"):]
    elif not url.startswith(("https://", "http://")):
        raise ValueError(f"not a relay URL: {wss_url}")
    return url.rstrip("/") + "/"


def _private_key(privkey: str) -> Any:
    from pynostr.key import PrivateKey  # type: ignore[import-untyped]

    if privkey.startswith("nsec1"):
        return PrivateKey.from_nsec(privkey)
    return PrivateKey(bytes.fromhex(privkey))


def build_nip98_auth(
    privkey_hex: str,
    url: str,
    method: str,
    body_bytes: bytes,
    *,
    created_at: int | None = None,
) -> str:
    """The Authorization header value for one NIP-98 signed request.

    The signed kind-27235 event carries u (absolute URL), method and payload
    (lowercase hex SHA-256 of the body), so it authorizes exactly this request.
    """
    from pynostr.event import Event  # type: ignore[import-untyped]

    pk = _private_key(privkey_hex)
    event = Event(
        pubkey=pk.public_key.hex(),
        kind=NIP98_KIND,
        content="",
        created_at=int(time.time()) if created_at is None else created_at,
        tags=[
            ["u", url],
            ["method", method.upper()],
            ["payload", hashlib.sha256(body_bytes).hexdigest()],
        ],
    )
    event.sign(pk.hex())
    return "Nostr " + base64.b64encode(json.dumps(event.to_dict()).encode()).decode()


async def call_nip86(
    relay_wss_url: str,
    privkey_hex: str,
    method: str,
    params: list[Any],
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """POST one NIP-86 JSON-RPC call. Returns the parsed response body.

    Raises on transport errors or a non-2xx HTTP status.
    """
    import httpx

    url = relay_http_url(relay_wss_url)
    body = json.dumps({"method": method, "params": params}, separators=(",", ":")).encode()
    headers = {
        "Accept": NIP86_CONTENT_TYPE,
        "Content-Type": NIP86_CONTENT_TYPE,
        "Authorization": build_nip98_auth(privkey_hex, url, "POST", body),
    }
    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.post(url, content=body, headers=headers)
    if resp.status_code // 100 != 2:
        detail = ""
        try:
            detail = str(resp.json().get("error") or "")
        except Exception:  # noqa: BLE001
            detail = resp.text[:200]
        raise RuntimeError(f"HTTP {resp.status_code} from {url}: {detail}".rstrip(": "))
    data = resp.json()
    if not isinstance(data, dict):
        raise RuntimeError("NIP-86 response is not a JSON object")
    return data


async def _best_effort(
    action: str,
    relay_wss_url: str,
    privkey_hex: str | None,
    pubkey_hex: str,
    reason: str | None,
    timeout: float,
) -> dict[str, Any]:
    status: dict[str, Any] = {
        "attempted": False, "ok": False, "relay": relay_wss_url, "pubkey": pubkey_hex,
    }
    if not privkey_hex:
        status["error"] = "service Nostr key unavailable; relay vouch skipped"
        return status
    status["attempted"] = True
    params: list[Any] = [pubkey_hex] if reason is None else [pubkey_hex, reason]
    try:
        data = await call_nip86(relay_wss_url, privkey_hex, action, params, timeout=timeout)
    except Exception as exc:  # noqa: BLE001 - never break provisioning
        status["error"] = str(exc) or exc.__class__.__name__
        logger.warning("NIP-86 %s for %s failed: %s", action, pubkey_hex, status["error"])
        return status
    if data.get("error"):
        status["error"] = str(data["error"])
        return status
    status["ok"] = data.get("result") is True
    if not status["ok"]:
        status["error"] = f"unexpected NIP-86 result: {data.get('result')!r}"
    return status


async def allow_pubkey(
    relay_wss_url: str,
    privkey_hex: str | None,
    pubkey_hex: str,
    reason: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Best-effort allowpubkey. Returns {attempted, ok, relay, pubkey[, error]}."""
    return await _best_effort("allowpubkey", relay_wss_url, privkey_hex, pubkey_hex, reason, timeout)


async def ban_pubkey(
    relay_wss_url: str,
    privkey_hex: str | None,
    pubkey_hex: str,
    reason: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Best-effort banpubkey (removes a NIP-86 vouched pubkey). Same status shape."""
    return await _best_effort("banpubkey", relay_wss_url, privkey_hex, pubkey_hex, reason, timeout)


async def set_nip05(
    relay_wss_url: str,
    privkey_hex: str | None,
    pubkey_hex: str,
    nip05_name: str | None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Best-effort setnip05 (Tollbooth NIP-86 extension).

    ``nip05_name`` is a local-part (``lonnie-agent``) or ``lonnie-agent@tollbooth-dpyc.org``;
    ``""`` or ``None`` clears the pubkey's name. The relay refuses a name another
    pubkey holds (HTTP 409). Returns {attempted, ok, relay, pubkey, nip05[, error, conflict]}.
    """
    status: dict[str, Any] = {
        "attempted": False, "ok": False, "relay": relay_wss_url, "pubkey": pubkey_hex,
        "nip05": nip05_name or None,
    }
    if not privkey_hex:
        status["error"] = "service Nostr key unavailable; NIP-05 registration skipped"
        return status
    status["attempted"] = True
    try:
        data = await call_nip86(relay_wss_url, privkey_hex, "setnip05", [pubkey_hex, nip05_name or ""],
                                timeout=timeout)
    except Exception as exc:  # noqa: BLE001 - never break provisioning
        status["error"] = str(exc) or exc.__class__.__name__
        if "HTTP 409" in status["error"]:
            status["conflict"] = True
        logger.warning("NIP-86 setnip05 for %s failed: %s", pubkey_hex, status["error"])
        return status
    if data.get("error"):
        status["error"] = str(data["error"])
        return status
    result = data.get("result")
    if isinstance(result, dict) and result.get("pubkey") == pubkey_hex:
        status["ok"] = True
        status["nip05"] = result.get("nip05")
    else:
        status["error"] = f"unexpected NIP-86 result: {result!r}"
    return status
