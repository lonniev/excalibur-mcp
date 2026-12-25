"""upload_media tool: refunds, attach modes, ownership, NIP-92 imeta."""

from __future__ import annotations

import base64
import struct
import zlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from tollbooth.tool_identity import CREATES, capability_uuid

from excalibur_mcp import server
from excalibur_mcp.tools import media as media_tools

NPUB = "npub1l94pd4qu4eszrl6ek032ftcnsu3tt9a7xvq2zp7eaxeklp6mrpzssmq8pf"
PID = "11111111-1111-1111-1111-111111111111"
TOOL = capability_uuid("upload_media")
PUBLIC = "https://excalibur.tollbooth-dpyc.com"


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


def _runtime() -> SimpleNamespace:
    return SimpleNamespace(
        rollback_debit=AsyncMock(),
        operator_credential_service="excalibur-operator",
        _load_vault_creds=AsyncMock(return_value=({
            "r2_account_id": "acct",
            "r2_access_key_id": "key",
            "r2_secret_access_key": "secret",
        }, "")),
    )


def _stored_url(sha: str) -> str:
    return f"{PUBLIC}/media/{sha}.png"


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
async def test_missing_r2_credentials_refund_the_debit(monkeypatch):
    from excalibur_mcp.config import get_settings

    rt = _runtime()
    rt._load_vault_creds = AsyncMock(return_value=({}, ""))
    for key in ("R2_ACCOUNT_ID", "R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY"):
        monkeypatch.delenv(key, raising=False)
    get_settings.cache_clear()
    out = await media_tools.upload(
        rt, TOOL, data_base64=_b64(), content_type="image/png", npub=NPUB,
    )
    get_settings.cache_clear()
    assert out["success"] is False
    assert out["error_code"] == "r2_unconfigured"
    assert "R2 is not configured" in out["error"]
    rt.rollback_debit.assert_awaited_once_with(TOOL, NPUB)


@pytest.mark.asyncio
async def test_r2_put_failure_refunds_the_debit():
    rt = _runtime()
    with patch.object(media_tools, "store_image", AsyncMock(side_effect=media_tools.MediaStoreError("R2 upload returned 500"))):
        out = await media_tools.upload(
            rt, TOOL, data_base64=_b64(), content_type="image/png", npub=NPUB,
        )
    assert out["success"] is False and out["error_code"] == "r2_upload_failed"
    rt.rollback_debit.assert_awaited_once_with(TOOL, NPUB)


# -- happy path + attach -----------------------------------------------------

async def _upload_with_store(rt, **kwargs):
    png = _png()
    sha = __import__("hashlib").sha256(png).hexdigest()
    stored = SimpleNamespace(
        url=_stored_url(sha), sha256=sha, mime_type="image/png",
        size_bytes=len(png), dim="8x6", ext="png", object_key=f"media/{sha}.png",
    )
    with patch.object(media_tools, "store_image", AsyncMock(return_value=stored)):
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
    sha = __import__("hashlib").sha256(png).hexdigest()
    url = _stored_url(sha)
    doc = {"blocks": [{"text": "hello world", "flags": []}]}
    saved: dict = {}

    async def fake_update(npub, post_id, patch, text_cache=None, client_req_id=None):
        saved.setdefault("docs", []).append(patch["doc"])
        saved["text_cache"] = text_cache
        return {"post_id": post_id, "status": "draft"}

    stored = SimpleNamespace(
        url=url, sha256=sha, mime_type="image/png", size_bytes=len(png),
        dim="8x6", ext="png", object_key=f"media/{sha}.png",
    )
    with (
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
        # Second attach of the same URL must not duplicate it.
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
    assert out["url"]  # the object was stored; the attach failed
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
