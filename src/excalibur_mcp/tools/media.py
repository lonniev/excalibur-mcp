"""``upload_media`` handler — validate, upload to Blossom, optionally attach.

The ``@paid_tool`` decorator in ``server.py`` debits before this runs. Every
failure path here refunds via ``runtime.rollback_debit`` and returns a
situation dict, so a bad image, a missing Nostr agent, a failed Blossom
upload, or a post the caller does not own never leaves the patron charged.
"""

from __future__ import annotations

import json
import logging
import uuid
from typing import Any

from tollbooth.nostr_publish import _imeta_tag

from excalibur_mcp.db import posts as posts_db
from excalibur_mcp.media_store import (
    MediaStoreError,
    MediaValidationError,
    store_image,
    validate_image,
)
from excalibur_mcp.nostr_agent import load_signer
from excalibur_mcp.nostr_post import validate_doc

logger = logging.getLogger(__name__)

ATTACH_MODES = frozenset({"nostr_image", "inline_block1", "both"})
_ALT_MAX = 1000
_FILENAME_MAX = 255


def _fail(error_code: str, error: str) -> dict[str, Any]:
    return {"success": False, "error_code": error_code, "error": error}


def _clean_optional(value: Any, field: str, limit: int) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise MediaValidationError(f"{field} must be a string")
    cleaned = value.strip()
    if len(cleaned) > limit:
        raise MediaValidationError(f"{field} exceeds {limit} characters")
    return cleaned


def _as_doc(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except (ValueError, TypeError) as exc:
            raise MediaValidationError("stored post doc is not valid JSON") from exc
        if isinstance(parsed, dict):
            return parsed
    raise MediaValidationError("stored post doc must be an object")


def _imeta_fields(
    *, url: str, mime_type: str, sha256: str, size_bytes: int, dim: str, alt: str,
) -> dict[str, str]:
    fields = {
        "url": url,
        "m": mime_type,
        "x": sha256,
        "size": str(size_bytes),
        "dim": dim,
    }
    if alt:
        fields["alt"] = alt
    return fields


def _prepend_bare_url(text: str, url: str) -> str:
    """Put the bare HTTPS URL at the top of Block 1 unless it is already there."""
    existing = text or ""
    if url in existing:
        return existing
    if not existing.strip():
        return url
    return f"{url}\n\n{existing}"


def _body_text(blocks: list[Any]) -> str:
    """Posted text: every non-companion block, blank-line joined."""
    return "\n\n".join(
        str(b.get("text", "")) for b in blocks if isinstance(b, dict) and not b.get("nostr")
    ).strip()


def attach_to_doc(
    doc: dict[str, Any],
    *,
    url: str,
    attach: str,
    imeta: dict[str, str],
) -> dict[str, Any]:
    """Return a new doc with the image attached in the requested mode(s)."""
    out = dict(doc)
    if attach in ("nostr_image", "both"):
        nostr = dict(out.get("nostr") or {}) if isinstance(out.get("nostr"), dict) else {}
        nostr["image"] = url
        nostr["imeta"] = dict(imeta)
        out["nostr"] = nostr
    if attach in ("inline_block1", "both"):
        blocks_raw = out.get("blocks")
        blocks = [dict(b) if isinstance(b, dict) else b for b in blocks_raw] if isinstance(blocks_raw, list) else []
        if not blocks:
            blocks = [{"text": url, "flags": []}]
        else:
            first = blocks[0] if isinstance(blocks[0], dict) else {"text": str(blocks[0]), "flags": []}
            first = dict(first)
            first["text"] = _prepend_bare_url(str(first.get("text", "")), url)
            blocks[0] = first
        out["blocks"] = blocks
    return out


async def _refund(runtime: Any, tool_id: str, npub: str) -> None:
    await runtime.rollback_debit(tool_id, npub)


async def upload(
    runtime: Any,
    tool_id: str,
    *,
    data_base64: str,
    content_type: str,
    filename: str = "",
    alt: str = "",
    post_id: str = "",
    attach: str = "",
    npub: str = "",
) -> dict[str, Any]:
    """Validate, store, and optionally attach one image. Refunds on any failure."""
    try:
        clean_filename = _clean_optional(filename, "filename", _FILENAME_MAX)
        clean_alt = _clean_optional(alt, "alt", _ALT_MAX)
        clean_post_id = (post_id or "").strip()
        clean_attach = (attach or "").strip()
        if clean_attach and clean_attach not in ATTACH_MODES:
            raise MediaValidationError(
                f"attach must be one of {sorted(ATTACH_MODES)}",
            )
        if clean_attach and not clean_post_id:
            raise MediaValidationError("attach requires post_id")
        if clean_post_id and not clean_attach:
            clean_attach = "nostr_image"
        if clean_post_id:
            try:
                clean_post_id = str(uuid.UUID(clean_post_id))
            except (ValueError, AttributeError, TypeError) as exc:
                raise MediaValidationError("post_id must be a valid UUID") from exc
        image = validate_image(data_base64, content_type)
    except MediaValidationError as exc:
        await _refund(runtime, tool_id, npub)
        return _fail("tool_input_invalid", str(exc))

    signer = await load_signer(runtime, npub)
    if signer is None:
        await _refund(runtime, tool_id, npub)
        return _fail(
            "nostr_agent_unprovisioned",
            "No Nostr agent yet. Call provision_nostr_agent first.",
        )

    try:
        stored = await store_image(image, signer)
    except MediaStoreError as exc:
        await _refund(runtime, tool_id, npub)
        return {
            "success": False,
            "error_code": exc.error_code,
            "error": str(exc),
            "attempts": exc.attempts,
        }

    imeta_fields = _imeta_fields(
        url=stored.url, mime_type=stored.mime_type, sha256=stored.sha256,
        size_bytes=stored.size_bytes, dim=stored.dim, alt=clean_alt,
    )
    result: dict[str, Any] = {
        "success": True,
        "url": stored.url,
        "sha256": stored.sha256,
        "mime_type": stored.mime_type,
        "size_bytes": stored.size_bytes,
        "dim": stored.dim,
        "filename": clean_filename,
        "imeta": _imeta_tag(imeta_fields),
    }
    if not clean_post_id:
        return result

    try:
        row = await posts_db.get_post(npub, clean_post_id)
        if not row:
            raise MediaValidationError(
                f"No post {clean_post_id} owned by this npub.",
            )
        doc = attach_to_doc(
            _as_doc(row.get("doc")),
            url=stored.url, attach=clean_attach, imeta=imeta_fields,
        )
        validate_doc(doc)
        blocks = doc.get("blocks") if isinstance(doc.get("blocks"), list) else []
        text_cache = _body_text([b for b in blocks if isinstance(b, dict)])
        updated = await posts_db.update_post(
            npub, clean_post_id, {"doc": doc},
            text_cache=text_cache or None,
        )
        if not updated:
            raise MediaValidationError(
                f"No post {clean_post_id} owned by this npub.",
            )
    except (MediaValidationError, ValueError) as exc:
        await _refund(runtime, tool_id, npub)
        code = "post_not_found" if "owned by this npub" in str(exc) else "post_attach_failed"
        return {**result, "success": False, "error_code": code, "error": str(exc),
                "post_id": clean_post_id}
    except Exception as exc:  # noqa: BLE001 — money path, refund then report
        logger.exception("upload_media: attach failed for post %s", clean_post_id)
        await _refund(runtime, tool_id, npub)
        return {**result, "success": False, "error_code": "post_attach_failed",
                "error": str(exc) or type(exc).__name__, "post_id": clean_post_id}

    result["post_id"] = clean_post_id
    result["attached"] = clean_attach
    return result
