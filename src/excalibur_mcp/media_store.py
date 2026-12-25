"""Validate images and upload them to public Blossom servers (BUD-02).

``upload_media`` checks a base64 image, signs a kind-24242 upload token with
the patron's Nostr agent, and ``PUT``s the bytes to ``/upload``. Servers are
tried in order; the first valid HTTPS descriptor wins. No operator bucket,
Pages route, or vault secret is required.

``BLOSSOM_SERVERS`` (comma-separated HTTPS origins) overrides the built-in
list when an operator wants a custom set.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import fitz
import httpx
from pynostr.event import Event
from tollbooth.nostr_publish import load_private_key

from excalibur_mcp.config import get_settings
from excalibur_mcp.nostr_agent import AgentSigner
from excalibur_mcp.x_client import ALLOWED_IMAGE_CONTENT_TYPES, MAX_IMAGE_SIZE_BYTES

logger = logging.getLogger(__name__)

# Verified from this environment on 2026-12-25: each accepted PUT /upload with
# a BUD-02 / kind-24242 Authorization: Nostr <standard base64> token and
# returned a JSON descriptor with an https url and matching sha256.
DEFAULT_BLOSSOM_SERVERS: tuple[str, ...] = (
    "https://cdn.nostrcheck.me",
    "https://blossom.nostr.build",
    "https://blossom.band",
    "https://blossom.primal.net",
)

BLOSSOM_UPLOAD_TIMEOUT = httpx.Timeout(connect=10.0, read=30.0, write=30.0, pool=10.0)
AUTH_TTL_SECONDS = 300
KIND_BLOSSOM_AUTH = 24242

CONTENT_TYPE_EXT: dict[str, str] = {
    "image/jpeg": "jpg",
    "image/png": "png",
    "image/gif": "gif",
    "image/webp": "webp",
}
FITZ_FILETYPE: dict[str, str] = {
    "image/jpeg": "jpeg",
    "image/png": "png",
    "image/gif": "gif",
    "image/webp": "webp",
}

_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class MediaValidationError(ValueError):
    """The uploaded bytes are not a usable image of an allowed type."""


class MediaStoreError(RuntimeError):
    """Every Blossom server failed after the image itself was accepted."""

    def __init__(self, message: str, *, attempts: list[dict[str, str]] | None = None) -> None:
        super().__init__(message)
        self.attempts = attempts or []
        self.error_code = "blossom_upload_failed"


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
class StoredMedia:
    """The public record of one stored image."""

    url: str
    sha256: str
    mime_type: str
    size_bytes: int
    dim: str
    ext: str
    server: str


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


def blossom_servers(override: str | None = None) -> list[str]:
    """Ordered Blossom origins. Empty override uses the built-in verified list."""
    raw = override
    if raw is None:
        settings = get_settings()
        raw = settings.blossom_servers or os.environ.get("BLOSSOM_SERVERS") or ""
    servers: list[str] = []
    for part in str(raw).split(","):
        origin = part.strip().rstrip("/")
        if not origin:
            continue
        parsed = urlparse(origin)
        if parsed.scheme != "https" or not parsed.netloc:
            raise MediaValidationError(
                f"BLOSSOM_SERVERS entries must be https origins, got {origin!r}",
            )
        if origin not in servers:
            servers.append(origin)
    return servers or list(DEFAULT_BLOSSOM_SERVERS)


def sign_upload_auth(
    signer: AgentSigner,
    sha256: str,
    *,
    now: int | None = None,
) -> dict[str, Any]:
    """Sign a BUD-02 / BUD-11 kind-24242 upload token as the patron's agent."""
    if not _SHA256_RE.fullmatch(sha256):
        raise MediaValidationError("sha256 must be 64 lowercase hex characters")
    created = int(time.time() if now is None else now)
    key = load_private_key(signer.secret_hex)
    event = Event(
        kind=KIND_BLOSSOM_AUTH,
        content="Upload media",
        tags=[
            ["t", "upload"],
            ["x", sha256],
            ["expiration", str(created + AUTH_TTL_SECONDS)],
        ],
        pubkey=key.public_key.hex(),
        created_at=created,
    )
    event.sign(key.hex())
    signed = event.to_dict()
    if not isinstance(signed, dict):
        raise MediaStoreError("signed Blossom authorization event is not a dict")
    return signed


def authorization_header(event: dict[str, Any]) -> str:
    """``Authorization: Nostr <standard base64>`` for a signed kind-24242 event."""
    payload = json.dumps(event, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return "Nostr " + base64.b64encode(payload).decode("ascii")


def _descriptor_url(body: Any, expected_sha256: str) -> str:
    if not isinstance(body, dict):
        raise MediaStoreError("Blossom response is not a JSON object")
    url = str(body.get("url") or "").strip()
    if not url.startswith("https://"):
        raise MediaStoreError("Blossom response missing an https url")
    returned = str(body.get("sha256") or "").strip().lower()
    if returned and returned != expected_sha256:
        raise MediaStoreError(
            f"Blossom sha256 mismatch: expected {expected_sha256}, got {returned}",
        )
    return url


async def put_blossom(
    server: str,
    image: ValidatedImage,
    signer: AgentSigner,
    *,
    client: httpx.AsyncClient,
    now: int | None = None,
) -> StoredMedia:
    """PUT one image to ``<server>/upload`` with a fresh BUD-02 token."""
    event = sign_upload_auth(signer, image.sha256, now=now)
    headers = {
        "Authorization": authorization_header(event),
        "Content-Type": image.content_type,
        "Content-Length": str(image.size_bytes),
        "X-SHA-256": image.sha256,
    }
    try:
        response = await client.put(
            f"{server.rstrip('/')}/upload",
            content=image.data,
            headers=headers,
        )
    except httpx.TimeoutException as exc:
        raise MediaStoreError(f"{server} timed out: {exc}") from exc
    except httpx.HTTPError as exc:
        raise MediaStoreError(f"{server} upload failed: {exc}") from exc

    if response.status_code not in (200, 201):
        reason = response.headers.get("x-reason") or (response.text or "")[:200]
        raise MediaStoreError(
            f"{server} returned {response.status_code}"
            + (f": {reason}" if reason else ""),
        )
    try:
        body = response.json()
    except Exception as exc:
        raise MediaStoreError(f"{server} returned non-JSON") from exc
    url = _descriptor_url(body, image.sha256)
    return StoredMedia(
        url=url,
        sha256=image.sha256,
        mime_type=image.content_type,
        size_bytes=image.size_bytes,
        dim=image.dim,
        ext=image.ext,
        server=server,
    )


async def store_image(
    image: ValidatedImage,
    signer: AgentSigner,
    *,
    servers: list[str] | None = None,
    client: httpx.AsyncClient | None = None,
    now: int | None = None,
) -> StoredMedia:
    """Upload to the first Blossom server that returns a valid descriptor."""
    origins = servers if servers is not None else blossom_servers()
    attempts: list[dict[str, str]] = []
    owns_client = client is None
    http = client or httpx.AsyncClient(timeout=BLOSSOM_UPLOAD_TIMEOUT)
    try:
        for server in origins:
            try:
                return await put_blossom(server, image, signer, client=http, now=now)
            except MediaStoreError as exc:
                logger.info("upload_media: %s", exc)
                attempts.append({"server": server, "error": str(exc)})
    finally:
        if owns_client:
            await http.aclose()
    detail = "; ".join(f"{item['server']}: {item['error']}" for item in attempts)
    raise MediaStoreError(
        "All Blossom servers failed"
        + (f" ({detail})" if detail else ""),
        attempts=attempts,
    )
