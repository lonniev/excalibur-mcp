"""Content-addressed image storage on Cloudflare R2.

``upload_media`` validates a base64 image, stores it at
``media/<sha256>.<ext>``, and returns the public URL served from
``excalibur.tollbooth-dpyc.com/media/<sha256>.<ext>``. Identical bytes land
on the same key, so a retry is a no-op PUT of the same object.

R2 credentials come from the operator vault (``excalibur-operator``) and
fall back to ``R2_*`` environment variables. The S3-compatible PUT is
signed with AWS SigV4 over ``httpx`` — no boto3.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urlparse

import fitz
import httpx

from excalibur_mcp.config import get_settings
from excalibur_mcp.x_client import ALLOWED_IMAGE_CONTENT_TYPES, MAX_IMAGE_SIZE_BYTES

logger = logging.getLogger(__name__)

DEFAULT_R2_BUCKET = "excalibur-media"
DEFAULT_PUBLIC_BASE_URL = "https://excalibur.tollbooth-dpyc.com"
R2_REGION = "auto"
R2_SERVICE = "s3"
R2_UPLOAD_TIMEOUT = httpx.Timeout(connect=10.0, read=30.0, write=30.0, pool=10.0)

CONTENT_TYPE_EXT: dict[str, str] = {
    "image/jpeg": "jpg",
    "image/png": "png",
    "image/gif": "gif",
    "image/webp": "webp",
}
EXT_CONTENT_TYPE: dict[str, str] = {ext: mime for mime, ext in CONTENT_TYPE_EXT.items()}
FITZ_FILETYPE: dict[str, str] = {
    "image/jpeg": "jpeg",
    "image/png": "png",
    "image/gif": "gif",
    "image/webp": "webp",
}

# Vault keys on the ``excalibur-operator`` Secure Courier template.
VAULT_ACCOUNT_ID = "r2_account_id"
VAULT_ACCESS_KEY_ID = "r2_access_key_id"
VAULT_SECRET_ACCESS_KEY = "r2_secret_access_key"
VAULT_BUCKET_NAME = "r2_bucket_name"
VAULT_PUBLIC_BASE_URL = "r2_public_base_url"

_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_UNRESERVED = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"


class MediaValidationError(ValueError):
    """The uploaded bytes are not a usable image of an allowed type."""


class MediaConfigError(RuntimeError):
    """R2 credentials are missing or the vault could not be read."""

    def __init__(self, message: str, *, error_code: str = "r2_unconfigured") -> None:
        super().__init__(message)
        self.error_code = error_code


class MediaStoreError(RuntimeError):
    """The R2 PUT failed after the image itself was accepted."""


@dataclass(frozen=True, slots=True)
class ValidatedImage:
    """A decoded image that passed type, magic-byte, size, and dimension checks."""

    data: bytes
    content_type: str
    ext: str
    sha256: str
    size_bytes: int
    dim: str
    width: int
    height: int


@dataclass(frozen=True, slots=True)
class R2Config:
    """Resolved R2 credentials and public URL prefix."""

    account_id: str
    access_key_id: str
    secret_access_key: str
    bucket_name: str
    public_base_url: str

    @property
    def endpoint_host(self) -> str:
        return f"{self.account_id}.r2.cloudflarestorage.com"


@dataclass(frozen=True, slots=True)
class StoredMedia:
    """The public record of one stored image."""

    url: str
    sha256: str
    mime_type: str
    size_bytes: int
    dim: str
    ext: str
    object_key: str


def decode_base64_strict(data_base64: str) -> bytes:
    """Decode standard base64, rejecting whitespace, URL-safe alphabet, and junk."""
    if not isinstance(data_base64, str) or not data_base64:
        raise MediaValidationError("data_base64 is required")
    if any(ch.isspace() for ch in data_base64):
        raise MediaValidationError("data_base64 must be strict base64 with no whitespace")
    if len(data_base64) % 4 != 0 or not _B64_RE.fullmatch(data_base64):
        raise MediaValidationError("data_base64 is not valid standard base64")
    try:
        decoded = base64.b64decode(data_base64, validate=True)
    except Exception as exc:
        raise MediaValidationError("data_base64 is not valid standard base64") from exc
    if not decoded:
        raise MediaValidationError("data_base64 decoded to empty bytes")
    return decoded


def magic_matches(data: bytes, content_type: str) -> bool:
    """True when the leading bytes match the declared image content type."""
    if content_type == "image/jpeg":
        return data.startswith(b"\xff\xd8\xff")
    if content_type == "image/png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if content_type == "image/gif":
        return data.startswith((b"GIF87a", b"GIF89a"))
    if content_type == "image/webp":
        return len(data) >= 12 and data.startswith(b"RIFF") and data[8:12] == b"WEBP"
    return False


def _webp_dimensions(data: bytes) -> tuple[int, int]:
    """Read canvas size from a WebP container (VP8, VP8L, or VP8X).

    PyMuPDF 2.2 has no WebP document handler, so this is the dimension path
    for ``image/webp``. JPEG/PNG/GIF still go through ``fitz``.
    """
    if len(data) < 16 or data[0:4] != b"RIFF" or data[8:12] != b"WEBP":
        raise MediaValidationError("image/webp magic bytes do not match a WebP container")
    offset = 12
    while offset + 8 <= len(data):
        fourcc = data[offset:offset + 4]
        size = int.from_bytes(data[offset + 4:offset + 8], "little")
        payload = offset + 8
        end = payload + size
        if end > len(data):
            break
        chunk = data[payload:end]
        if fourcc == b"VP8X" and len(chunk) >= 10:
            width = 1 + int.from_bytes(chunk[4:7], "little")
            height = 1 + int.from_bytes(chunk[7:10], "little")
            return width, height
        if fourcc == b"VP8L" and len(chunk) >= 5 and chunk[0] == 0x2F:
            bits = int.from_bytes(chunk[1:5], "little")
            width = (bits & 0x3FFF) + 1
            height = ((bits >> 14) & 0x3FFF) + 1
            return width, height
        if fourcc == b"VP8 " and len(chunk) >= 10 and chunk[3:6] == b"\x9d\x01\x2a":
            width = int.from_bytes(chunk[6:8], "little") & 0x3FFF
            height = int.from_bytes(chunk[8:10], "little") & 0x3FFF
            return width, height
        offset = end + (size & 1)  # chunks are padded to even size
    raise MediaValidationError("could not read WebP dimensions")


def image_dimensions(data: bytes, content_type: str) -> tuple[int, int]:
    """Pixel width and height. Prefers PyMuPDF; WebP falls back to the container.

    ``fitz.Pixmap`` reports native pixels. Opening the bytes as a document and
    calling ``get_pixmap()`` at the default 72 DPI shrinks a 96-DPI PNG, so the
    document fallback asks for 96 DPI.
    """
    try:
        pix = fitz.Pixmap(data)
        width, height = int(pix.width), int(pix.height)
    except Exception:
        filetype = FITZ_FILETYPE[content_type]
        try:
            doc = fitz.open(stream=data, filetype=filetype)
        except Exception:
            if content_type == "image/webp":
                return _webp_dimensions(data)
            raise MediaValidationError(
                f"could not read {content_type} dimensions with PyMuPDF",
            ) from None
        try:
            if doc.page_count < 1:
                raise MediaValidationError("image has no frames")
            pix = doc[0].get_pixmap(dpi=96)
            width, height = int(pix.width), int(pix.height)
        except MediaValidationError:
            raise
        except Exception as exc:
            if content_type == "image/webp":
                return _webp_dimensions(data)
            raise MediaValidationError(
                f"could not read {content_type} dimensions with PyMuPDF",
            ) from exc
        finally:
            doc.close()
    if width < 1 or height < 1:
        raise MediaValidationError("image dimensions must be at least 1x1")
    return width, height


def validate_image(data_base64: str, content_type: str) -> ValidatedImage:
    """Decode, type-check, size-cap, hash, and measure one uploaded image."""
    mime = (content_type or "").split(";")[0].strip().lower()
    if mime not in ALLOWED_IMAGE_CONTENT_TYPES:
        allowed = ", ".join(sorted(ALLOWED_IMAGE_CONTENT_TYPES))
        raise MediaValidationError(
            f"Unsupported image type: {content_type!r}. Allowed: {allowed}",
        )
    data = decode_base64_strict(data_base64)
    if len(data) > MAX_IMAGE_SIZE_BYTES:
        raise MediaValidationError(
            f"Image too large: {len(data)} bytes "
            f"(max {MAX_IMAGE_SIZE_BYTES} bytes / 5 MB)",
        )
    if not magic_matches(data, mime):
        raise MediaValidationError(
            f"magic bytes do not match declared content_type {mime}",
        )
    width, height = image_dimensions(data, mime)
    digest = hashlib.sha256(data).hexdigest()
    return ValidatedImage(
        data=data,
        content_type=mime,
        ext=CONTENT_TYPE_EXT[mime],
        sha256=digest,
        size_bytes=len(data),
        dim=f"{width}x{height}",
        width=width,
        height=height,
    )


def object_key(sha256: str, ext: str) -> str:
    """R2 object key: ``media/<sha256>.<ext>``."""
    if not _SHA256_RE.fullmatch(sha256):
        raise MediaValidationError("sha256 must be 64 lowercase hex characters")
    if ext not in EXT_CONTENT_TYPE:
        raise MediaValidationError(f"unsupported media extension: {ext}")
    return f"media/{sha256}.{ext}"


def public_url(base_url: str, sha256: str, ext: str) -> str:
    """Public HTTPS URL for a stored object."""
    return f"{base_url.rstrip('/')}/media/{sha256}.{ext}"


def _first_nonempty(*values: str | None) -> str:
    for value in values:
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def r2_config_from_mapping(creds: dict[str, Any] | None = None) -> R2Config:
    """Resolve R2 settings from a vault mapping, then environment / Settings.

    Vault values win when present so a couriered secret is what production
    uses. Environment variables cover local runs and tests.
    """
    creds = creds or {}
    settings = get_settings()
    account_id = _first_nonempty(
        str(creds.get(VAULT_ACCOUNT_ID) or ""),
        settings.r2_account_id,
        os.environ.get("R2_ACCOUNT_ID"),
    )
    access_key_id = _first_nonempty(
        str(creds.get(VAULT_ACCESS_KEY_ID) or ""),
        settings.r2_access_key_id,
        os.environ.get("R2_ACCESS_KEY_ID"),
    )
    secret_access_key = _first_nonempty(
        str(creds.get(VAULT_SECRET_ACCESS_KEY) or ""),
        settings.r2_secret_access_key,
        os.environ.get("R2_SECRET_ACCESS_KEY"),
    )
    bucket_name = _first_nonempty(
        str(creds.get(VAULT_BUCKET_NAME) or ""),
        settings.r2_bucket_name,
        os.environ.get("R2_BUCKET_NAME"),
        DEFAULT_R2_BUCKET,
    )
    public_base_url = _first_nonempty(
        str(creds.get(VAULT_PUBLIC_BASE_URL) or ""),
        settings.r2_public_base_url,
        os.environ.get("R2_PUBLIC_BASE_URL"),
        DEFAULT_PUBLIC_BASE_URL,
    )
    missing = [
        name for name, value in (
            ("R2_ACCOUNT_ID / r2_account_id", account_id),
            ("R2_ACCESS_KEY_ID / r2_access_key_id", access_key_id),
            ("R2_SECRET_ACCESS_KEY / r2_secret_access_key", secret_access_key),
        ) if not value
    ]
    if missing:
        raise MediaConfigError(
            "Cloudflare R2 is not configured. Courier "
            "r2_account_id, r2_access_key_id, and r2_secret_access_key "
            "under service excalibur-operator, or set "
            + ", ".join(missing)
            + ". Optional: r2_bucket_name (default excalibur-media) and "
            "r2_public_base_url (default https://excalibur.tollbooth-dpyc.com).",
        )
    parsed = urlparse(public_base_url)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise MediaConfigError(
            f"R2_PUBLIC_BASE_URL must be an http(s) URL, got {public_base_url!r}",
        )
    return R2Config(
        account_id=account_id,
        access_key_id=access_key_id,
        secret_access_key=secret_access_key,
        bucket_name=bucket_name,
        public_base_url=public_base_url.rstrip("/"),
    )


async def load_r2_config(runtime: Any) -> R2Config:
    """Load R2 credentials from the operator vault, falling back to env."""
    creds: dict[str, Any] = {}
    situation = ""
    loader = getattr(runtime, "_load_vault_creds", None)
    service = getattr(runtime, "operator_credential_service", "excalibur-operator")
    if callable(loader):
        loaded, situation = await loader(service)
        if isinstance(loaded, dict):
            creds = loaded
    try:
        return r2_config_from_mapping(creds)
    except MediaConfigError:
        if situation:
            raise MediaConfigError(
                "Could not read the operator credential vault "
                f"({situation}). R2 credentials are unavailable just now.",
                error_code=str(situation),
            ) from None
        raise


def _hmac_sha256(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def _uri_encode(value: str, *, encode_slash: bool) -> str:
    safe = _UNRESERVED if encode_slash else _UNRESERVED + "/"
    return quote(value, safe=safe)


def sign_s3_put(
    *,
    config: R2Config,
    key: str,
    body: bytes,
    content_type: str,
    now: datetime | None = None,
) -> tuple[str, dict[str, str]]:
    """AWS SigV4 headers for ``PUT /<bucket>/<key>`` against the R2 S3 endpoint.

    Returns ``(url, headers)``. ``host`` is signed and included so the
    request is complete.
    """
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    else:
        moment = moment.astimezone(timezone.utc)
    amz_date = moment.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = moment.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(body).hexdigest()
    host = config.endpoint_host
    canonical_uri = "/" + _uri_encode(f"{config.bucket_name}/{key}", encode_slash=False)
    canonical_headers = (
        f"content-type:{content_type}\n"
        f"host:{host}\n"
        f"x-amz-content-sha256:{payload_hash}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed_headers = "content-type;host;x-amz-content-sha256;x-amz-date"
    canonical_request = "\n".join([
        "PUT",
        canonical_uri,
        "",
        canonical_headers,
        signed_headers,
        payload_hash,
    ])
    credential_scope = f"{date_stamp}/{R2_REGION}/{R2_SERVICE}/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])
    signing_key = _hmac_sha256(
        _hmac_sha256(
            _hmac_sha256(
                _hmac_sha256(
                    ("AWS4" + config.secret_access_key).encode("utf-8"),
                    date_stamp,
                ),
                R2_REGION,
            ),
            R2_SERVICE,
        ),
        "aws4_request",
    )
    signature = hmac.new(
        signing_key, string_to_sign.encode("utf-8"), hashlib.sha256,
    ).hexdigest()
    authorization = (
        "AWS4-HMAC-SHA256 "
        f"Credential={config.access_key_id}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, "
        f"Signature={signature}"
    )
    url = f"https://{host}/{config.bucket_name}/{key}"
    headers = {
        "Authorization": authorization,
        "Content-Type": content_type,
        "Host": host,
        "X-Amz-Content-Sha256": payload_hash,
        "X-Amz-Date": amz_date,
    }
    return url, headers


async def put_object(
    config: R2Config,
    image: ValidatedImage,
    *,
    client: httpx.AsyncClient | None = None,
    now: datetime | None = None,
) -> StoredMedia:
    """PUT the image to R2 at its content-addressed key. Idempotent."""
    key = object_key(image.sha256, image.ext)
    url, headers = sign_s3_put(
        config=config, key=key, body=image.data,
        content_type=image.content_type, now=now,
    )
    owns_client = client is None
    http = client or httpx.AsyncClient(timeout=R2_UPLOAD_TIMEOUT)
    try:
        try:
            response = await http.put(url, content=image.data, headers=headers)
        except httpx.HTTPError as exc:
            raise MediaStoreError(f"R2 upload failed: {exc}") from exc
    finally:
        if owns_client:
            await http.aclose()
    if response.status_code not in (200, 201):
        detail = (response.text or "")[:200]
        raise MediaStoreError(
            f"R2 upload returned {response.status_code}"
            + (f": {detail}" if detail else ""),
        )
    return StoredMedia(
        url=public_url(config.public_base_url, image.sha256, image.ext),
        sha256=image.sha256,
        mime_type=image.content_type,
        size_bytes=image.size_bytes,
        dim=image.dim,
        ext=image.ext,
        object_key=key,
    )


async def store_image(
    runtime: Any,
    image: ValidatedImage,
    *,
    client: httpx.AsyncClient | None = None,
) -> StoredMedia:
    """Resolve R2 config and store a validated image."""
    config = await load_r2_config(runtime)
    return await put_object(config, image, client=client)
