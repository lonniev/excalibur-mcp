"""Image validation, PyMuPDF dimensions, and BUD-02 Blossom uploads."""

from __future__ import annotations

import base64
import hashlib
import json
import struct
import zlib

import fitz
import httpx
import pytest
from pynostr.event import Event
from pynostr.key import PrivateKey

from excalibur_mcp.config import get_settings
from excalibur_mcp.media_store import (
    DEFAULT_BLOSSOM_SERVERS,
    KIND_BLOSSOM_AUTH,
    MediaStoreError,
    MediaValidationError,
    authorization_header,
    blossom_servers,
    decode_base64_strict,
    image_dimensions,
    magic_matches,
    put_blossom,
    sign_upload_auth,
    store_image,
    validate_image,
)
from excalibur_mcp.nostr_agent import FIRST_PARTY_RELAY, AgentSigner
from excalibur_mcp.x_client import MAX_IMAGE_SIZE_BYTES

# 4x5 lossy WebP produced by ffmpeg; PyMuPDF 2.2 cannot decode WebP, so
# dimensions come from the VP8 container header.
WEBP_4X5 = base64.b64decode(
    "UklGRjwAAABXRUJQVlA4IDAAAADQAQCdASoEAAUAAgA0JaACdLoB+AADsAD+8MQL/yC5YXXI1/8gP+QH/ID/+PIAAAA="
)
GIF_1X1 = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==")


def _png(width: int, height: int, rgb: tuple[int, int, int] = (255, 0, 0)) -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    raw = b"".join(b"\x00" + bytes(rgb) * width for _ in range(height))
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )


def _jpeg_from_png(png: bytes) -> bytes:
    return fitz.Pixmap(png).tobytes("jpeg")


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _signer() -> AgentSigner:
    key = PrivateKey()
    return AgentSigner(
        patron_npub=PrivateKey().public_key.bech32(),
        pubkey_hex=key.public_key.hex(),
        agent_npub=key.public_key.bech32(),
        relays=(FIRST_PARTY_RELAY,),
        secret_hex=key.hex(),
    )


@pytest.fixture(autouse=True)
def _clear_settings_cache():
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


# -- base64 / magic / size ---------------------------------------------------

def test_strict_base64_rejects_whitespace_and_urlsafe():
    png = _png(2, 2)
    encoded = _b64(png)
    assert decode_base64_strict(encoded) == png
    with pytest.raises(MediaValidationError, match="whitespace"):
        decode_base64_strict(encoded[:8] + "\n" + encoded[8:])
    with pytest.raises(MediaValidationError, match="base64"):
        decode_base64_strict(encoded.replace("+", "-").replace("/", "_") + "!")
    with pytest.raises(MediaValidationError, match="required"):
        decode_base64_strict("")


def test_magic_bytes_must_match_declared_type():
    png = _png(2, 2)
    assert magic_matches(png, "image/png")
    assert not magic_matches(png, "image/jpeg")
    with pytest.raises(MediaValidationError, match="magic bytes"):
        validate_image(_b64(png), "image/jpeg")
    with pytest.raises(MediaValidationError, match="Unsupported image type"):
        validate_image(_b64(png), "image/svg+xml")


def test_size_cap_is_five_megabytes():
    huge = b"\x89PNG\r\n\x1a\n" + b"\x00" * MAX_IMAGE_SIZE_BYTES
    with pytest.raises(MediaValidationError, match="too large"):
        validate_image(_b64(huge), "image/png")


def test_validate_png_jpeg_gif_webp_and_sha256():
    png = _png(8, 6)
    out = validate_image(_b64(png), "image/png")
    assert out.ext == "png" and out.dim == "8x6" and out.size_bytes == len(png)
    assert out.sha256 == hashlib.sha256(png).hexdigest()

    jpeg = _jpeg_from_png(png)
    j = validate_image(_b64(jpeg), "image/jpeg")
    assert j.ext == "jpg" and j.dim == "8x6"

    gif = validate_image(_b64(GIF_1X1), "image/gif")
    assert gif.ext == "gif" and gif.dim == "1x1"

    webp = validate_image(_b64(WEBP_4X5), "image/webp")
    assert webp.ext == "webp" and webp.dim == "4x5"


def test_pymupdf_reads_png_pixel_dimensions():
    png = _png(11, 7)
    assert image_dimensions(png, "image/png") == (11, 7)
    pix = fitz.Pixmap(png)
    assert (pix.width, pix.height) == (11, 7)


def test_default_blossom_servers_are_the_verified_public_list():
    assert blossom_servers("") == list(DEFAULT_BLOSSOM_SERVERS)
    assert DEFAULT_BLOSSOM_SERVERS[0] == "https://cdn.nostrcheck.me"


def test_blossom_servers_env_override(monkeypatch):
    monkeypatch.setenv("BLOSSOM_SERVERS", "https://blossom.example, https://cdn.example/")
    get_settings.cache_clear()
    assert blossom_servers() == ["https://blossom.example", "https://cdn.example"]


# -- BUD-02 auth -------------------------------------------------------------

def test_kind_24242_upload_token_tags_and_signature():
    signer = _signer()
    sha = "ab" * 32
    event = sign_upload_auth(signer, sha, now=1_800_000_000)
    assert event["kind"] == KIND_BLOSSOM_AUTH
    assert event["content"] == "Upload media"
    assert event["pubkey"] == signer.pubkey_hex
    assert event["created_at"] == 1_800_000_000
    assert ["t", "upload"] in event["tags"]
    assert ["x", sha] in event["tags"]
    assert ["expiration", "1800000300"] in event["tags"]
    assert Event.from_dict(event).verify()


def test_authorization_header_is_standard_base64_nostr_event():
    signer = _signer()
    event = sign_upload_auth(signer, "cd" * 32, now=1_800_000_000)
    header = authorization_header(event)
    assert header.startswith("Nostr ")
    decoded = json.loads(base64.b64decode(header.split(" ", 1)[1]))
    assert decoded["id"] == event["id"]
    assert decoded["sig"] == event["sig"]
    assert Event.from_dict(decoded).verify()


# -- Blossom PUT + fallback --------------------------------------------------

def _descriptor(sha: str, host: str = "cdn.nostrcheck.me") -> dict:
    return {
        "url": f"https://{host}/{sha}.png",
        "sha256": sha,
        "size": 12,
        "type": "image/png",
        "uploaded": 1,
    }


@pytest.mark.asyncio
async def test_put_blossom_sends_bud02_auth_and_raw_bytes():
    png = _png(4, 4)
    image = validate_image(_b64(png), "image/png")
    signer = _signer()
    seen: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["method"] = request.method
        seen["headers"] = {k.lower(): v for k, v in request.headers.items()}
        seen["body"] = request.content
        return httpx.Response(201, json=_descriptor(image.sha256))

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        stored = await put_blossom(
            "https://cdn.nostrcheck.me", image, signer, client=client, now=1_800_000_000,
        )

    assert seen["method"] == "PUT"
    assert seen["url"] == "https://cdn.nostrcheck.me/upload"
    assert seen["body"] == png
    assert seen["headers"]["content-type"] == "image/png"
    assert seen["headers"]["x-sha-256"] == image.sha256
    auth = seen["headers"]["authorization"]
    assert auth.startswith("Nostr ")
    event = json.loads(base64.b64decode(auth.split(" ", 1)[1]))
    assert event["kind"] == 24242
    assert ["t", "upload"] in event["tags"]
    assert ["x", image.sha256] in event["tags"]
    assert Event.from_dict(event).verify()
    assert stored.url == f"https://cdn.nostrcheck.me/{image.sha256}.png"
    assert stored.server == "https://cdn.nostrcheck.me"


@pytest.mark.asyncio
async def test_store_image_falls_back_when_the_first_server_fails():
    png = _png(3, 3)
    image = validate_image(_b64(png), "image/png")
    signer = _signer()
    hits: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        hits.append(str(request.url))
        if request.url.host == "cdn.nostrcheck.me":
            return httpx.Response(503, text="down")
        return httpx.Response(201, json=_descriptor(image.sha256, "blossom.nostr.build"))

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        stored = await store_image(
            image, signer,
            servers=["https://cdn.nostrcheck.me", "https://blossom.nostr.build"],
            client=client,
        )
    assert hits == [
        "https://cdn.nostrcheck.me/upload",
        "https://blossom.nostr.build/upload",
    ]
    assert stored.server == "https://blossom.nostr.build"
    assert stored.url.startswith("https://blossom.nostr.build/")


@pytest.mark.asyncio
async def test_store_image_falls_back_on_timeout():
    png = _png(3, 3)
    image = validate_image(_b64(png), "image/png")
    signer = _signer()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "cdn.nostrcheck.me":
            raise httpx.ReadTimeout("slow", request=request)
        return httpx.Response(200, json=_descriptor(image.sha256, "blossom.band"))

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        stored = await store_image(
            image, signer,
            servers=["https://cdn.nostrcheck.me", "https://blossom.band"],
            client=client,
        )
    assert stored.server == "https://blossom.band"


@pytest.mark.asyncio
async def test_store_image_rejects_non_https_or_mismatched_sha_then_fails():
    png = _png(2, 2)
    image = validate_image(_b64(png), "image/png")
    signer = _signer()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "a.example":
            return httpx.Response(201, json={"url": "http://a.example/x.png", "sha256": image.sha256})
        if request.url.host == "b.example":
            return httpx.Response(201, json={"url": "https://b.example/x.png", "sha256": "00" * 32})
        return httpx.Response(201, text="not-json")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        with pytest.raises(MediaStoreError, match="All Blossom servers failed") as exc:
            await store_image(
                image, signer,
                servers=["https://a.example", "https://b.example", "https://c.example"],
                client=client,
            )
    assert [item["server"] for item in exc.value.attempts] == [
        "https://a.example", "https://b.example", "https://c.example",
    ]
