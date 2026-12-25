"""Image validation, PyMuPDF dimensions, SigV4, and mocked R2 PUTs."""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import zlib
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock
from urllib.parse import quote

import fitz
import httpx
import pytest

from excalibur_mcp.config import get_settings
from excalibur_mcp.media_store import (
    DEFAULT_PUBLIC_BASE_URL,
    DEFAULT_R2_BUCKET,
    MediaConfigError,
    MediaStoreError,
    MediaValidationError,
    R2Config,
    decode_base64_strict,
    image_dimensions,
    load_r2_config,
    magic_matches,
    object_key,
    public_url,
    put_object,
    r2_config_from_mapping,
    sign_s3_put,
    validate_image,
)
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


def _config(**overrides: str) -> R2Config:
    values = dict(
        account_id="acct123",
        access_key_id="AKIDEXAMPLE",
        secret_access_key="secret-example-key",
        bucket_name=DEFAULT_R2_BUCKET,
        public_base_url=DEFAULT_PUBLIC_BASE_URL,
    )
    values.update(overrides)
    return R2Config(**values)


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


def test_content_addressed_key_and_public_url():
    digest = "ab" * 32
    assert object_key(digest, "jpg") == f"media/{digest}.jpg"
    assert public_url(DEFAULT_PUBLIC_BASE_URL + "/", digest, "webp") == (
        f"{DEFAULT_PUBLIC_BASE_URL}/media/{digest}.webp"
    )


# -- config ------------------------------------------------------------------

def test_missing_r2_credentials_raise_a_clear_error(monkeypatch):
    monkeypatch.delenv("R2_ACCOUNT_ID", raising=False)
    monkeypatch.delenv("R2_ACCESS_KEY_ID", raising=False)
    monkeypatch.delenv("R2_SECRET_ACCESS_KEY", raising=False)
    get_settings.cache_clear()
    with pytest.raises(MediaConfigError, match="Cloudflare R2 is not configured"):
        r2_config_from_mapping({})


def test_vault_credentials_override_defaults_and_env(monkeypatch):
    monkeypatch.setenv("R2_ACCOUNT_ID", "from-env")
    get_settings.cache_clear()
    cfg = r2_config_from_mapping({
        "r2_account_id": "from-vault",
        "r2_access_key_id": "vault-key",
        "r2_secret_access_key": "vault-secret",
        "r2_bucket_name": "custom-bucket",
        "r2_public_base_url": "https://cdn.example.test",
    })
    assert cfg.account_id == "from-vault"
    assert cfg.bucket_name == "custom-bucket"
    assert cfg.public_base_url == "https://cdn.example.test"


def test_env_credentials_are_enough_when_the_vault_is_empty(monkeypatch):
    monkeypatch.setenv("R2_ACCOUNT_ID", "env-acct")
    monkeypatch.setenv("R2_ACCESS_KEY_ID", "env-key")
    monkeypatch.setenv("R2_SECRET_ACCESS_KEY", "env-secret")
    get_settings.cache_clear()
    cfg = r2_config_from_mapping({})
    assert cfg.account_id == "env-acct"
    assert cfg.bucket_name == DEFAULT_R2_BUCKET
    assert cfg.public_base_url == DEFAULT_PUBLIC_BASE_URL


@pytest.mark.asyncio
async def test_unreadable_vault_is_not_reported_as_unconfigured():
    runtime = SimpleNamespace(
        operator_credential_service="excalibur-operator",
        _load_vault_creds=AsyncMock(return_value=({}, "vault_bootstrapping")),
    )
    with pytest.raises(MediaConfigError) as exc:
        await load_r2_config(runtime)
    assert exc.value.error_code == "vault_bootstrapping"


# -- SigV4 + PUT -------------------------------------------------------------

def _independent_sigv4(config: R2Config, key: str, body: bytes, content_type: str, now: datetime) -> str:
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(body).hexdigest()
    host = config.endpoint_host
    canonical_uri = "/" + quote(f"{config.bucket_name}/{key}", safe="/-._~")
    canonical_headers = (
        f"content-type:{content_type}\n"
        f"host:{host}\n"
        f"x-amz-content-sha256:{payload_hash}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed_headers = "content-type;host;x-amz-content-sha256;x-amz-date"
    canonical_request = "\n".join(
        ["PUT", canonical_uri, "", canonical_headers, signed_headers, payload_hash]
    )
    scope = f"{date_stamp}/auto/s3/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256", amz_date, scope,
        hashlib.sha256(canonical_request.encode()).hexdigest(),
    ])

    def _hmac(k: bytes, m: str) -> bytes:
        return hmac.new(k, m.encode(), hashlib.sha256).digest()

    signing = _hmac(
        _hmac(_hmac(_hmac(("AWS4" + config.secret_access_key).encode(), date_stamp), "auto"), "s3"),
        "aws4_request",
    )
    return hmac.new(signing, string_to_sign.encode(), hashlib.sha256).hexdigest()


def test_sigv4_put_matches_an_independent_signature():
    png = _png(3, 3)
    image = validate_image(_b64(png), "image/png")
    config = _config()
    now = datetime(2026, 12, 25, 20, 0, 0, tzinfo=timezone.utc)
    key = object_key(image.sha256, image.ext)
    url, headers = sign_s3_put(
        config=config, key=key, body=png, content_type="image/png", now=now,
    )
    assert url == f"https://acct123.r2.cloudflarestorage.com/excalibur-media/{key}"
    assert headers["X-Amz-Date"] == "20261225T200000Z"
    assert headers["X-Amz-Content-Sha256"] == hashlib.sha256(png).hexdigest()
    expected = _independent_sigv4(config, key, png, "image/png", now)
    assert f"Signature={expected}" in headers["Authorization"]
    assert "Credential=AKIDEXAMPLE/20261225/auto/s3/aws4_request" in headers["Authorization"]
    assert "SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date" in headers["Authorization"]


@pytest.mark.asyncio
async def test_put_object_uploads_to_the_r2_s3_endpoint():
    png = _png(4, 4)
    image = validate_image(_b64(png), "image/png")
    config = _config()
    seen: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["method"] = request.method
        seen["headers"] = {k.lower(): v for k, v in request.headers.items()}
        seen["body"] = request.content
        return httpx.Response(200, text="")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        stored = await put_object(config, image, client=client)

    key = object_key(image.sha256, "png")
    assert seen["method"] == "PUT"
    assert seen["url"] == f"https://acct123.r2.cloudflarestorage.com/excalibur-media/{key}"
    assert seen["body"] == png
    assert seen["headers"]["content-type"] == "image/png"
    assert seen["headers"]["authorization"].startswith("AWS4-HMAC-SHA256 ")
    assert stored.url == f"{DEFAULT_PUBLIC_BASE_URL}/media/{image.sha256}.png"
    assert stored.object_key == key


@pytest.mark.asyncio
async def test_put_object_raises_when_r2_refuses():
    png = _png(2, 2)
    image = validate_image(_b64(png), "image/png")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, text="AccessDenied")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        with pytest.raises(MediaStoreError, match="403"):
            await put_object(_config(), image, client=client)
