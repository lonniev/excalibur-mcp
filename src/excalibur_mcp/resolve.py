"""Server-side resolution of a *dynamic* post block.

A dynamic block's text IS a runnable prompt ("…the current weather and the
BTC/USD price now"). At post time — or in the editor's Preview dry-run — the
operator's vaulted LLM key runs that prompt, with the provider's server-side
``web_search`` + ``web_fetch`` tools for live data, and returns one post-ready
fragment woven into the surrounding copy in the author's voice. The author's
instruction governs length (X is long-form; no character cap), and the finished
fragment is extracted from the model's ``<post>…</post>`` tags so its reasoning
never leaks into the copy.

Same posture as ``refine.py``: the operator's key stays in the vault and never
leaves the server, and the call is metered as a paid tollbooth fare. This module
is pure resolution — it ``raise``s on transport/HTTP error or empty output so the
caller (the dry-run tool or the scheduler) can refund / fall back.

Which provider, which model, and which account pays are ``tollbooth.llm_route``'s
concern, not this module's. What stays here is what makes a *post* good: the
prompt, the tag extraction, and the author's web-lookup budget.
"""

from __future__ import annotations

import logging
import re
import time
from typing import Any

import httpx
from tollbooth.llm_route import (
    TIER_WRITER,
    LlmRoute,
    build_messages_request,
    resolve_route,
    web_fetch_tool,
    web_search_tool,
)

from excalibur_mcp.config import get_settings
from excalibur_mcp.formatter import to_x_text
from excalibur_mcp.llm_upstream import record_llm_response

logger = logging.getLogger(__name__)

# The model wraps its finished fragment in these tags so its own reasoning /
# between-tool narration ("I now have enough detail to write the fragment…")
# stays OUTSIDE and is discarded — we extract only what's inside.
_FRAGMENT_RE = re.compile(r"<post>(.*?)</post>", re.S | re.I)

# Composing a fragment the owner publishes under their own name is authorial work,
# so it draws the writer tier. Which model that names — and which provider account
# pays for it — is the wheel's decision, not this module's.
_TIER = TIER_WRITER

# The FE's MCP client gives up at 240s. A resolve that outlives that budget
# surfaces as an opaque MCP -32001 in the browser instead of the clean, refundable
# error this module raises — so the request timeout must stay BELOW it. The bound
# itself is the wheel's (two operators had grown the same numbers), which means
# this ceiling is a coupling the wheel cannot see; ``test_resolve`` asserts it.
_FE_CLIENT_TIMEOUT_S = 240.0

# Generation ceiling, not a content limit — X supports long-form posts, so the
# author's instruction governs length. Generous enough for long prose while
# bounding latency/cost (and staying under the FE's per-call timeout).
_MAX_TOKENS = 4000

# Per-block web-lookup budget. The author may raise it; we cap it so a runaway
# prompt can't fan out indefinitely (each lookup costs the post owner).
_MAX_FETCHES_DEFAULT = 5
_MAX_FETCHES_CAP = 25


def clamp_fetches(value: int) -> int:
    """Clamp an author-requested web-lookup budget into a sane range."""
    try:
        v = int(value)
    except (TypeError, ValueError):
        return _MAX_FETCHES_DEFAULT
    return max(1, min(_MAX_FETCHES_CAP, v))


def _build_tools(allowed_domains: list[str] | None, max_fetches: int) -> list[dict[str, Any]]:
    """Web tools for one resolution: search (always) + fetch (always). When the
    author listed domains, web_fetch is restricted to them; otherwise it may
    fetch any URL the prompt references (the provider gates fetch to URLs already
    in the conversation). ``max_fetches`` bounds uses of each tool."""
    return [
        web_search_tool(max_fetches),
        web_fetch_tool(max_fetches, allowed_domains),
    ]


# The marker a caller embeds in ``context`` where the fragment belongs. Optional —
# absent it, the model just composes a fragment that reads after the context.
INSERT_MARKER = "⟨HERE⟩"

def _build_prompt(
    prompt: str, context: str, voice: str, bans: list[str],
) -> tuple[str, str]:
    constraints: list[str] = []
    if voice.strip():
        constraints.append(f"Match this voice profile exactly: {voice}.")
    if bans:
        constraints.append(
            f"Hard constraints — never produce any of these constructions: {'; '.join(bans)}."
        )
    system = (
        "You compose a fragment of a post being published to X. Run the author's "
        "instruction — use web search or web fetch whenever it needs current facts. "
        "You may think, search, and take notes freely while working. "
        "Output the FINISHED fragment wrapped in <post> and </post> tags, with "
        "nothing inside those tags except the fragment itself — no preamble, no "
        "\"here is\" or \"I now have enough detail\", no notes to yourself, no "
        "surrounding quotes, no citations or source list. Anything outside the "
        "tags is discarded, so put all reasoning there. "
        "Format for X, which renders only plain text with Unicode styling: use "
        "plain text, line breaks, and emoji; for emphasis use markdown **bold**, "
        "*italic*, or `monospace` (these become Unicode glyphs). Write URLs bare — "
        "X auto-links them; do not use markdown link syntax. NEVER output HTML, "
        "CSS, JSX/XML, tags of any kind, markdown headings or tables, or fenced "
        "code blocks. If the author asks for rich, structured, or coded formatting "
        "(a web page, a React/JSX component, HTML/CSS, a table, a code block), "
        "DOWN-FORMAT it to the closest plain X rendering — keep the readable "
        "content with simple Unicode emphasis and drop the markup. "
        "The fragment must read naturally where it sits in the surrounding post and "
        "carry forward its voice. Let the author's instruction set the length — X "
        "supports long-form posts, so there is no fixed character limit."
        + (" " + " ".join(constraints) if constraints else "")
    )
    surround = context.strip() or "(the fragment stands on its own)"
    user = (
        f"SURROUNDING POST (the fragment goes where you see {INSERT_MARKER}):\n"
        f"{surround}\n\n"
        f"AUTHOR'S INSTRUCTION FOR THE FRAGMENT:\n{prompt.strip()}"
    )
    return system, user


def _extract_answer(data: dict[str, Any]) -> str:
    """Pull the finished fragment from a tool-using response.

    Prefer the text inside the model's ``<post>…</post>`` tags (the deliverable;
    its reasoning/narration stays outside). If the tags are absent, fall back to
    the text emitted *after* the last tool block — the final answer — so
    between-tool narration doesn't leak in.
    """
    content = data.get("content", [])
    full = "".join(b.get("text", "") for b in content if b.get("type") == "text")
    tagged = _FRAGMENT_RE.findall(full)
    if tagged:
        return _clean(tagged[-1])

    last_tool = -1
    for i, b in enumerate(content):
        if b.get("type") != "text":
            last_tool = i
    trailing = "".join(
        b.get("text", "") for b in content[last_tool + 1:] if b.get("type") == "text"
    )
    return _clean(trailing)


def _clean(text: str) -> str:
    """Strip wrappers a model sometimes adds around a bare fragment.

    Removes code fences and a single layer of matching surrounding quotes so an
    echoed-prompt / quoted answer doesn't post with stray punctuation.
    """
    t = (text or "").replace("```", "").strip()
    if len(t) >= 2 and t[0] in "\"'“‘" and t[-1] in "\"'”’":
        t = t[1:-1].strip()
    return t


def route_for(api_key: str) -> LlmRoute:
    """The route one composition runs on.

    The caller supplies the key, which is what names the provider ACCOUNT this
    work bills to — so giving composition its own account later is a different
    key at the call site, not a change here.
    """
    return resolve_route(api_key=api_key, tier=_TIER)


def build_resolve_request(
    *,
    api_key: str,
    prompt: str,
    context: str = "",
    voice: str = "",
    bans: list[str] | None = None,
    allowed_domains: list[str] | None = None,
    max_fetches: int = _MAX_FETCHES_DEFAULT,
    timeout_seconds: float | None = None,
) -> dict[str, Any]:
    """Build the fully-formed messages request for one dynamic block.

    Returns a declarative, JSON-serializable request envelope (method, url, headers,
    json body, timeout). The operator's ``api_key`` is baked in here, in-process, and
    appears only as the ``x-api-key`` header. Raises ``ValueError`` on empty prompt.
    """
    bans = bans or []
    if not prompt.strip():
        raise ValueError("empty prompt")

    system, user = _build_prompt(prompt, context, voice, bans)
    return build_messages_request(
        route_for(api_key),
        system=system,
        user=user,
        max_tokens=_MAX_TOKENS,
        tools=_build_tools(allowed_domains, clamp_fetches(max_fetches)),
        timeout_seconds=timeout_seconds,
        # Same reason as resolver.py: the envelope clamps too, so a ceiling supplied to
        # one and not the other would reintroduce the cut it was meant to remove.
        timeout_max_seconds=get_settings().resolve_block_budget_max_s,
    )


def extract_resolved_text(raw_json: dict[str, Any]) -> str:
    """Turn a raw messages response into the final X-ready fragment.

    Pulls the ``<post>…</post>`` deliverable and down-formats it to X plain text +
    Unicode styling (a safety net in case the model emitted HTML/CSS/JSX/markdown
    the platform can't render). Raises ``ValueError`` when nothing usable comes
    back, so the caller (in-process runner or detached closure) refunds the fare.
    """
    text = to_x_text(_extract_answer(raw_json))
    if not text:
        raise ValueError("no text returned")
    return text


async def preflight_llm(
    api_key: str, timeout_seconds: float = 12.0,
) -> tuple[int, Any] | None:
    """Cheap synchronous funding/auth probe, run before deferring a resolve to a job.

    Fires a minimal 1-token generation. Returns ``None`` when the account is
    healthy (HTTP 200); otherwise ``(status_code, body_json_or_None)`` so the
    caller can curate the situation. A refusal for want of funds bills nothing, so
    this is a free way to fail fast when the operator's provider account is empty,
    instead of handing back a claim check that the patron polls for ~90s before it
    fails. Propagates transport errors (timeout / connection) so the caller can
    fall through to the real attempt rather than block on a probe.

    A reasoning model answers a 1-token ceiling with ``stop_reason: max_tokens``
    and an empty or thinking-only body — still a 200, which is all this asks.
    """
    route = route_for(api_key)
    t0 = time.perf_counter()
    data: dict[str, Any] | None = None
    try:
        async with httpx.AsyncClient(timeout=timeout_seconds) as client:
            resp = await client.post(
                route.endpoint,
                headers=route.headers(),
                json={
                    "model": route.model,
                    "max_tokens": 1,
                    "messages": [{"role": "user", "content": "ping"}],
                },
            )
        try:
            parsed = resp.json()
        except Exception:  # noqa: BLE001 — a non-JSON body still carries a status
            parsed = None
        if isinstance(parsed, dict):
            data = parsed
        if resp.status_code == 200:
            return None
        return (resp.status_code, data)
    finally:
        record_llm_response(
            endpoint=route.endpoint,
            duration_s=time.perf_counter() - t0,
            data=data,
            model=route.model,
        )


async def resolve_block(
    *,
    api_key: str,
    prompt: str,
    context: str = "",
    voice: str = "",
    bans: list[str] | None = None,
    allowed_domains: list[str] | None = None,
    max_fetches: int = _MAX_FETCHES_DEFAULT,
    timeout_seconds: float | None = None,
) -> str:
    """Resolve one dynamic block to its final, post-ready fragment text.

    The in-process / scheduler path: build the request, call the provider, extract.
    The durable long-runner path uses the same two halves separately
    (``build_resolve_request`` is sealed into the closure; ``extract_resolved_text``
    shapes the detached result) so both paths produce identical output.

    ``context`` is the surrounding composed post (optionally with
    ``INSERT_MARKER`` where the fragment belongs). The author's instruction
    governs length — there is no character cap (X supports long-form posts).
    ``allowed_domains`` (author allowlist; empty = any URL the prompt references)
    and ``max_fetches`` (author budget) scope the server-side web tools. Raises
    ``ValueError`` on empty input/output and propagates transport/HTTP errors so
    the caller can refund / fall back.
    """
    req = build_resolve_request(
        api_key=api_key, prompt=prompt, context=context, voice=voice,
        bans=bans, allowed_domains=allowed_domains, max_fetches=max_fetches,
        timeout_seconds=timeout_seconds,
    )
    t0 = time.perf_counter()
    data: dict[str, Any] | None = None
    try:
        async with httpx.AsyncClient(timeout=req["timeout"]) as client:
            resp = await client.post(
                req["url"], headers=req["headers"], json=req["json"]
            )
        resp.raise_for_status()
        parsed = resp.json()
        if isinstance(parsed, dict):
            data = parsed
            return extract_resolved_text(parsed)
        return extract_resolved_text({})
    finally:
        record_llm_response(
            endpoint=str(req["url"]),
            duration_s=time.perf_counter() - t0,
            data=data,
            model=str((req.get("json") or {}).get("model") or ""),
        )
