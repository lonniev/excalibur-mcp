"""upload_media tool: refunds, Blossom fallback, attach modes, NIP-92 imeta."""

from __future__ import annotations

import base64
import hashlib
import struct
import zlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from pynostr.key import PrivateKey
from tollbooth.tool_identity import CREATES, capability_uuid

from excalibur_mcp import server
from excalibur_mcp.media_store import MediaStoreError
from excalibur_mcp.nostr_agent import FIRST_PARTY_RELAY, AgentSigner
from excalibur_mcp.tools import media as media_tools

NPUB = "npub1l94pd4qu4eszrl6ek032ftcnsu3tt9a7xvq2zp7eaxeklp6mrpzssmq8pf"
PID = "11111111-1111-1111-1111-111111111111"
TOOL = capability_uuid("upload_media")


def _png(width: int = 8, height: int = 6) -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    raw = b"".join(b"\x00" + b"\xff\x00\x00" * width for _ in range(height))
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )


def _b64(data: bytes | None = None) -> str:
    return base64.b64encode(data or _png()).decode("ascii")


def _signer() -> AgentSigner:
    key = PrivateKey()
    return AgentSigner(
        patron_npub=NPUB,
        pubkey_hex=key.public_key.hex(),
        agent_npub=key.public_key.bech32(),
        relays=(FIRST_PARTY_RELAY,),
        secret_hex=key.hex(),
    )


def _runtime() -> SimpleNamespace:
    return SimpleNamespace(rollback_debit=AsyncMock())


def _stored(png: bytes | None = None, host: str = "cdn.nostrcheck.me"):
    data = png or _png()
    sha = hashlib.sha256(data).hexdigest()
    return SimpleNamespace(
        url=f"https://{host}/{sha}.png",
        sha256=sha,
        mime_type="image/png",
        size_bytes=len(data),
        dim="8x6",
        ext="png",
        server=f"https://{host}",
    )


# -- registration ------------------------------------------------------------

def test_upload_media_is_a_write_tool_seeded_at_five_sats():
    ident = server.TOOL_REGISTRY[TOOL]
    assert ident.capability == "upload_media"
    assert ident.category == "write"
    assert ident.behavior == CREATES
    assert ident.pricing_hint_value == 5


@pytest.mark.asyncio
async def test_upload_media_is_served():
    names = {tool.name for tool in await server.mcp.list_tools()}
    assert "excalibur_upload_media" in names
    tool = next(t for t in await server.mcp.list_tools() if t.name == "excalibur_upload_media")
    assert {"data_base64", "content_type", "filename", "alt", "post_id", "attach"} <= set(
        tool.parameters["properties"]
    )


# -- refunds -----------------------------------------------------------------

@pytest.mark.asyncio
async def test_invalid_base64_refunds_the_debit():
    rt = _runtime()
    out = await media_tools.upload(
        rt, TOOL, data_base64="not base64!!", content_type="image/png", npub=NPUB,
    )
    assert out["success"] is False and out["error_code"] == "tool_input_invalid"
    rt.rollback_debit.assert_awaited_once_with(TOOL, NPUB)


@pytest.mark.asyncio
async def test_missing_nostr_agent_refunds_the_debit():
    rt = _runtime()
    with patch.object(media_tools, "load_signer", AsyncMock(return_value=None)):
        out = await media_tools.upload(
            rt, TOOL, data_base64=_b64(), content_type="image/png", npub=NPUB,
        )
    assert out["success"] is False
    assert out["error_code"] == "nostr_agent_unprovisioned"
    rt.rollback_debit.assert_awaited_once_with(TOOL, NPUB)


@pytest.mark.asyncio
async def test_all_blossom_servers_failing_refunds_the_debit():
    rt = _runtime()
    err = MediaStoreError(
        "All Blossom servers failed (https://cdn.nostrcheck.me: 503)",
        attempts=[{"server": "https://cdn.nostrcheck.me", "error": "503"}],
    )
    with (
        patch.object(media_tools, "load_signer", AsyncMock(return_value=_signer())),
        patch.object(media_tools, "store_image", AsyncMock(side_effect=err)),
    ):
        out = await media_tools.upload(
            rt, TOOL, data_base64=_b64(), content_type="image/png", npub=NPUB,
        )
    assert out["success"] is False
    assert out["error_code"] == "blossom_upload_failed"
    assert out["attempts"][0]["server"] == "https://cdn.nostrcheck.me"
    assert "cdn.nostrcheck.me" in out["error"]
    rt.rollback_debit.assert_awaited_once_with(TOOL, NPUB)


# -- happy path + attach -----------------------------------------------------

async def _upload_with_store(rt, **kwargs):
    png = _png()
    stored = _stored(png)
    with (
        patch.object(media_tools, "load_signer", AsyncMock(return_value=_signer())),
        patch.object(media_tools, "store_image", AsyncMock(return_value=stored)),
    ):
        out = await media_tools.upload(
            rt, TOOL, data_base64=_b64(png), content_type="image/png",
            filename=kwargs.pop("filename", "hero.png"),
            alt=kwargs.pop("alt", "a red square"),
            npub=NPUB, **kwargs,
        )
    return out, stored


@pytest.mark.asyncio
async def test_upload_returns_public_url_and_imeta():
    rt = _runtime()
    out, stored = await _upload_with_store(rt)
    assert out["success"] is True
    assert out["url"] == stored.url
    assert out["sha256"] == stored.sha256
    assert out["mime_type"] == "image/png"
    assert out["dim"] == "8x6"
    assert out["filename"] == "hero.png"
    assert out["imeta"][0] == "imeta"
    assert f"url {stored.url}" in out["imeta"]
    assert "m image/png" in out["imeta"]
    assert f"x {stored.sha256}" in out["imeta"]
    assert "dim 8x6" in out["imeta"]
    assert "alt a red square" in out["imeta"]
    rt.rollback_debit.assert_not_awaited()


@pytest.mark.asyncio
async def test_attach_defaults_to_nostr_image_and_stores_imeta():
    rt = _runtime()
    doc = {"blocks": [{"text": "gm", "flags": []}], "channels": {"x": False, "nostr": True}}
    saved: dict = {}

    async def fake_update(npub, post_id, patch, text_cache=None, client_req_id=None):
        saved["patch"] = patch
        saved["text_cache"] = text_cache
        return {"post_id": post_id, "status": "draft"}

    with (
        patch.object(media_tools.posts_db, "get_post", AsyncMock(return_value={"doc": doc})),
        patch.object(media_tools.posts_db, "update_post", fake_update),
    ):
        out, stored = await _upload_with_store(rt, post_id=PID)
    assert out["success"] is True and out["attached"] == "nostr_image" and out["post_id"] == PID
    nostr = saved["patch"]["doc"]["nostr"]
    assert nostr["image"] == stored.url
    assert nostr["imeta"]["url"] == stored.url
    assert nostr["imeta"]["m"] == "image/png"
    assert nostr["imeta"]["x"] == stored.sha256
    assert saved["patch"]["doc"]["blocks"][0]["text"] == "gm"


@pytest.mark.asyncio
async def test_inline_block1_prepends_the_bare_url_once():
    rt = _runtime()
    png = _png()
    stored = _stored(png)
    url = stored.url
    doc = {"blocks": [{"text": "hello world", "flags": []}]}
    saved: dict = {}

    async def fake_update(npub, post_id, patch, text_cache=None, client_req_id=None):
        saved.setdefault("docs", []).append(patch["doc"])
        saved["text_cache"] = text_cache
        return {"post_id": post_id, "status": "draft"}

    with (
        patch.object(media_tools, "load_signer", AsyncMock(return_value=_signer())),
        patch.object(media_tools, "store_image", AsyncMock(return_value=stored)),
        patch.object(media_tools.posts_db, "get_post", AsyncMock(return_value={"doc": doc})),
        patch.object(media_tools.posts_db, "update_post", fake_update),
    ):
        out = await media_tools.upload(
            rt, TOOL, data_base64=_b64(png), content_type="image/png",
            post_id=PID, attach="inline_block1", npub=NPUB,
        )
        assert out["attached"] == "inline_block1"
        text = saved["docs"][0]["blocks"][0]["text"]
        assert text == f"{url}\n\nhello world"
        assert "![" not in text
        doc2 = saved["docs"][0]
        with patch.object(media_tools.posts_db, "get_post", AsyncMock(return_value={"doc": doc2})):
            await media_tools.upload(
                rt, TOOL, data_base64=_b64(png), content_type="image/png",
                post_id=PID, attach="inline_block1", npub=NPUB,
            )
        assert saved["docs"][1]["blocks"][0]["text"] == f"{url}\n\nhello world"


@pytest.mark.asyncio
async def test_attach_both_sets_image_and_prepends_url():
    rt = _runtime()
    doc = {"blocks": [{"text": "body", "flags": []}]}
    saved: dict = {}

    async def fake_update(npub, post_id, patch, text_cache=None, client_req_id=None):
        saved["doc"] = patch["doc"]
        return {"post_id": post_id, "status": "draft"}

    with (
        patch.object(media_tools.posts_db, "get_post", AsyncMock(return_value={"doc": doc})),
        patch.object(media_tools.posts_db, "update_post", fake_update),
    ):
        out, stored = await _upload_with_store(rt, post_id=PID, attach="both")
    assert out["attached"] == "both"
    assert saved["doc"]["nostr"]["image"] == stored.url
    assert saved["doc"]["blocks"][0]["text"].startswith(stored.url + "\n\n")


@pytest.mark.asyncio
async def test_attach_refuses_a_post_the_caller_does_not_own():
    rt = _runtime()
    with patch.object(media_tools.posts_db, "get_post", AsyncMock(return_value=None)):
        out, _stored = await _upload_with_store(rt, post_id=PID, attach="nostr_image")
    assert out["success"] is False
    assert out["error_code"] == "post_not_found"
    assert out["url"]
    rt.rollback_debit.assert_awaited_once_with(TOOL, NPUB)


@pytest.mark.asyncio
async def test_invalid_attach_mode_refunds():
    rt = _runtime()
    out = await media_tools.upload(
        rt, TOOL, data_base64=_b64(), content_type="image/png",
        post_id=PID, attach="markdown", npub=NPUB,
    )
    assert out["success"] is False and out["error_code"] == "tool_input_invalid"
    rt.rollback_debit.assert_awaited_once_with(TOOL, NPUB)
