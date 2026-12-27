"""eXcalibur-mcp — FastMCP server for posting formatted content to X (Twitter).

Tollbooth-monetized, DPYC-native. Standard DPYC tools (check_balance,
purchase_credits, Secure Courier, Oracle, pricing) are provided by
``register_standard_tools`` from the tollbooth-dpyc wheel. Only
domain-specific X/Twitter tools are defined here.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Any

from fastmcp import FastMCP
from mcp.types import Icon
from pydantic import Field
from tollbooth import AsyncJobSituation
from tollbooth.credential_templates import (
    LONGRUNNER_CREDENTIAL_FIELDS,
    CredentialTemplate,
    FieldSpec,
)
from tollbooth.credential_validators import validate_btcpay_creds, validate_required
from tollbooth.llm_route import error_message as llm_error_message
from tollbooth.llm_route import llm_failure_situation
from tollbooth.oauth_config import OAuthProviderConfig
from tollbooth.oauth_situation import OAuthSituation
from tollbooth.params import PatronNpub
from tollbooth.runtime import OperatorRuntime, register_standard_tools
from tollbooth.tool_identity import (
    CREATES,
    CREATES_REMOTE,
    DELETES,
    READS,
    READS_REMOTE,
    REPLACES,
    REPLACES_REMOTE,
    STANDARD_IDENTITIES,
    WRITES_REMOTE,
    ToolBehavior,
    ToolIdentity,
    capability_uuid,
)
from tollbooth.upstream_payment import upstream_payment_situation

from excalibur_mcp import __version__, pleas
from excalibur_mcp.config import get_settings
from excalibur_mcp.llm_upstream import declare_llm_upstream

logger = logging.getLogger(__name__)


@asynccontextmanager
async def _lifespan(_app: FastMCP) -> AsyncIterator[None]:
    """On boot, publish kind 10050 for any agent that still lacks a DM inbox list."""
    try:
        from excalibur_mcp.nostr_agent import refresh_missing_dm_inboxes

        await refresh_missing_dm_inboxes(runtime)
    except Exception:  # noqa: BLE001 — a missed inbox list must not keep the MCP down
        logger.exception("startup: Nostr agent DM inbox refresh failed")
    yield


mcp = FastMCP(
    "excalibur-mcp",
    version=__version__,
    website_url="https://excalibur.tollbooth-dpyc.com",
    icons=[Icon(src="https://tollbooth-dpyc.com/dpyc-logo.png", mimeType="image/png")],
    lifespan=_lifespan,
    instructions=(
        "eXcalibur MCP — AI agent access to X (Twitter) posting, "
        "monetized via DPYC Tollbooth Lightning micropayments.\n\n"
        "## Getting Started\n\n"
        "1. Call `session_status` to check your current session.\n"
        "2. If no active session, follow the Secure Courier onboarding flow:\n"
        "   - Get your **patron npub** from the dpyc-oracle's how_to_join() tool — "
        "this is the npub you registered as a DPYC Citizen, your identity for credit operations\n"
        "   - Call `request_credential_channel(sender_npub=<patron_npub>)` to receive a welcome DM "
        "(the response carries its `nonce`)\n"
        "   - Reply via your Nostr client with your X API credentials in JSON\n"
        "   - Call `receive_credentials(sender_npub=<patron_npub>, service=<service>, nonce=<that nonce>)` "
        "to vault your credentials — all three are required\n\n"
        "## Credits Model\n\n"
        "Tool calls cost api_sats per call. Auth and balance tools are always free. "
        "Use `check_balance` to see your balance. Top up via `purchase_credits`.\n\n"
        "## Archive is the owner's choice\n\n"
        "Archive retires a post the owner means to forget. A failed send is never a "
        "reason to archive: when X refuses a post for money (402), the scheduler "
        "pauses it, and when api_sats or the LLM budget run low it waits. Those "
        "posts resume once funded. Report a failure to the owner and leave the post "
        "where it is. Archive only when the owner asks, and say why in `reason`."
    ),
)
# Structured onboarding guidance — included in error responses so a calling
# agent can self-guide a first-time user through Secure Courier registration
# without the user needing to explain the process.
_ONBOARDING_NEXT_STEPS = {
    "action": "oauth2_authorization",
    "step_1": "Ask the user for their **patron npub** (npub1...).",
    "step_2": "Call begin_oauth(npub=<npub>) to get an authorization URL.",
    "step_3": "Tell the user to open the URL in their browser and authorize the app on X.",
    "step_4": "Call check_oauth_status(npub=<npub>) to complete the token exchange.",
}

# Service name for Neon vault patron session persistence
PATRON_CREDENTIAL_SERVICE = "excalibur"

# ---------------------------------------------------------------------------
# Tool cost table (domain tools only — standard tool costs are in the runtime)
# ---------------------------------------------------------------------------

# Frozen UUIDs — declared once at tool birth and never changed.
POST_TWEET_UUID       = "11f169f5-9cd8-5d30-85ab-d4485e6c6965"
POST_TWEET_IMAGE_UUID = "d10365f0-9a03-5b6c-8c6d-1457c139f31b"


# Behaviours no preset names. Each is judged from what the tool body does.
# Create when no id is given, else overwrite the named row's fields in place.
SAVES = ToolBehavior(read_only=False, destructive=True, idempotent=False, open_world=False)
# Reads X search, upserts the leads it scores, purges stale ones, and moves the
# saved query's watermark so a re-run reads only newer posts.
SEARCHES_X = ToolBehavior(read_only=False, destructive=True, idempotent=False, open_world=True)
# The Worker drops its pending proof request and DMs a fresh one on every call.
REISSUES = ToolBehavior(read_only=False, destructive=True, idempotent=False, open_world=True)

_DOMAIN_TOOLS = [
    # OAuth tools are now standard (from wheel via OAuthProviderConfig)
    ToolIdentity(tool_id=POST_TWEET_UUID, capability="post_tweet",
                 title="Post a tweet", behavior=CREATES_REMOTE, category="write", intent="Post a text tweet to X/Twitter"),
    ToolIdentity(tool_id=POST_TWEET_IMAGE_UUID, capability="post_tweet_image",
                 title="Post a tweet with an image", behavior=CREATES_REMOTE, category="heavy", intent="Post a tweet with image to X/Twitter"),
    # Stored-post CRUD — reads cheap, writes pricier, create highest. These are
    # seed prices; the operator tunes them in the tollbooth-pricing-studio model.
    ToolIdentity(tool_id=capability_uuid("get_post"), capability="get_post",
                 title="Read a post", behavior=READS, category="read",
                 intent="Read a stored post by id", pricing_hint_type="flat", pricing_hint_value=1),
    ToolIdentity(tool_id=capability_uuid("list_posts"), capability="list_posts",
                 title="List posts", behavior=READS, category="read",
                 intent="List this patron's stored posts (paginated)", pricing_hint_type="flat", pricing_hint_value=1),
    ToolIdentity(tool_id=capability_uuid("update_post"), capability="update_post",
                 title="Update a post", behavior=REPLACES, category="write",
                 intent="Patch a stored post (doc/schedule)", pricing_hint_type="flat", pricing_hint_value=3),
    ToolIdentity(tool_id=capability_uuid("delete_post"), capability="delete_post",
                 title="Delete a post", behavior=DELETES, category="write",
                 intent="Archive or delete a stored post", pricing_hint_type="flat", pricing_hint_value=3),
    ToolIdentity(tool_id=capability_uuid("create_post"), capability="create_post",
                 title="Create a post", behavior=CREATES, category="write",
                 intent="Store a new draft/scheduled post", pricing_hint_type="flat", pricing_hint_value=5),
    # Server-side refinement: the editor sends a flagged region + context; the
    # MCP calls the operator's model router with their vaulted key (never
    # exposed to the browser) and returns suggestions. Paid — the AI cost is a
    # metered tollbooth fare (refunded on no-key / upstream failure).
    ToolIdentity(tool_id=capability_uuid("refine_post_region"), capability="refine_post_region", category="heavy",
                 title="Refine a post region", behavior=READS_REMOTE, intent="Refine a flagged post region with an LLM (server-side, metered)",
                 pricing_hint_type="flat", pricing_hint_value=25),
    # Resolve a *dynamic* post block: its text is a runnable prompt the model
    # executes (with web search) at post time / preview, weaving a fresh answer
    # into the surrounding tweet. Same posture as refine — operator's vaulted key,
    # metered as a paid fare, refunded on no-key / upstream failure. The scheduler
    # bills the owner for this per fire when a due post carries dynamic blocks.
    ToolIdentity(tool_id=capability_uuid("resolve_dynamic_block"), capability="resolve_dynamic_block", category="heavy",
                 title="Resolve a dynamic block", behavior=CREATES_REMOTE, intent="Resolve a dynamic post block's prompt with an LLM (server-side, metered)",
                 pricing_hint_type="flat", pricing_hint_value=25),
    # Free companion that redeems a resolve_dynamic_block claim check — polling is
    # free (the fare was charged on the start call).
    ToolIdentity(tool_id=capability_uuid("fetch_dynamic_block"), capability="fetch_dynamic_block", category="free",
                 title="Fetch a dynamic block", behavior=WRITES_REMOTE, intent="Redeem a resolve_dynamic_block claim check for the resolved fragment"),
    # Snippet library — reusable openings/footers/CTAs the patron saves once and
    # drops into the editor (favorites become one-click chiclets). Free: managing
    # your own snippets carries no fare, but every call is proof-gated and
    # npub-scoped, so a patron only ever touches their own.
    ToolIdentity(tool_id=capability_uuid("list_snippets"), capability="list_snippets", category="free",
                 title="List snippets", behavior=READS, intent="List this patron's saved post snippets"),
    ToolIdentity(tool_id=capability_uuid("get_snippet"), capability="get_snippet", category="free",
                 title="Read a snippet", behavior=READS, intent="Read one of this patron's saved snippets"),
    # Reads the connected X account's handle/name for personalization (the editor
    # tweet-card preview). Free + proof-gated to the npub owner.
    ToolIdentity(tool_id=capability_uuid("get_x_profile"), capability="get_x_profile", category="free",
                 title="X profile", behavior=READS_REMOTE, intent="Read your connected X account handle"),
    # Publish a public Nostr note (kind 1) authored by the caller's proven npub.
    # eXcalibur can't sign as the patron (it never holds their nsec), so it mints
    # a fresh ephemeral "scribe" key per note, signs with it, and p-tags the
    # proven author — landing the note in the author's own mentions (the
    # repudiation channel). A write: seed-priced flat, tuned in Pricing Studio.
    ToolIdentity(tool_id=capability_uuid("post_nostr_message"), capability="post_nostr_message", category="write",
                 title="Post a Nostr note", behavior=CREATES_REMOTE, intent="Publish a public Nostr note on behalf of your proven npub via an ephemeral scribe key",
                 pricing_hint_type="flat", pricing_hint_value=5),
    # The patron's labeled Nostr agent: one keypair per patron, sealed at rest,
    # announced as a bot (kind 0, NIP-24) with a NIP-65 relay list that puts the
    # first-party relay first. Re-running refreshes the announcements with the
    # same key; `rotate` replaces the key, hence REPLACES_REMOTE.
    ToolIdentity(tool_id=capability_uuid("provision_nostr_agent"), capability="provision_nostr_agent", category="write",
                 title="Provision your Nostr agent", behavior=REPLACES_REMOTE,
                 intent="Create or refresh your labeled Nostr bot identity and publish its profile and relay list",
                 pricing_hint_type="flat", pricing_hint_value=5),
    ToolIdentity(tool_id=capability_uuid("get_nostr_agent"), capability="get_nostr_agent", category="free",
                 title="Your Nostr agent", behavior=READS,
                 intent="Read your Nostr agent's public identity (npub, hex pubkey, NIP-05, relays)"),
    # A post published on Nostr by the patron's agent — a kind-1 note, or a
    # kind-30023 article plus its kind-1 teaser. Needs nothing from X.
    # Kind-1 notes p-tag NIP-21 mentions; reply_to threads a NIP-10 reply.
    ToolIdentity(tool_id=capability_uuid("publish_nostr_post"), capability="publish_nostr_post", category="write",
                 title="Publish a Nostr post", behavior=CREATES_REMOTE,
                 intent="Publish a Nostr note or long-form article (with teaser) signed by your Nostr agent, including mentions and replies",
                 pricing_hint_type="flat", pricing_hint_value=5),
    ToolIdentity(tool_id=capability_uuid("upload_media"), capability="upload_media", category="write",
                 title="Upload an image", behavior=CREATES,
                 intent="Store a validated image on public media hosting and optionally attach it to a post",
                 pricing_hint_type="flat", pricing_hint_value=5),
    ToolIdentity(tool_id=capability_uuid("save_snippet"), capability="save_snippet", category="free",
                 title="Save a snippet", behavior=SAVES, intent="Create or update a saved post snippet"),
    ToolIdentity(tool_id=capability_uuid("delete_snippet"), capability="delete_snippet", category="free",
                 title="Delete a snippet", behavior=DELETES, intent="Delete a saved post snippet"),
    # Conversation leads — find questioners the patron could answer. Nostr is
    # the default channel and a relay read (`read`). An X search still bills
    # the operator's X project per post returned, so `channel="x"` refunds the
    # read fare and charges the companion `find_conversations_x` identity
    # (`heavy`). One MCP tool cannot carry two categories; the companion lives
    # in the registry so Pricing Studio can price X separately. Paging stored
    # leads, status, and the saved-query catalog stay free.
    ToolIdentity(tool_id=capability_uuid("find_conversations"), capability="find_conversations", category="read",
                 title="Find conversations", behavior=SEARCHES_X, intent="Search Nostr (default) or X for questioners you could answer; score and store them",
                 pricing_hint_type="flat", pricing_hint_value=1),
    ToolIdentity(tool_id=capability_uuid("find_conversations_x"), capability="find_conversations_x", category="heavy",
                 title="Find conversations on X", behavior=SEARCHES_X, intent="X-channel fare for find_conversations; not a separate MCP tool",
                 pricing_hint_type="flat", pricing_hint_value=25),
    # The patron's own reply into a lead's thread — they wrote it, they pressed
    # Post; eXcalibur carries it with their token and flips the lead to engaged
    # on X's confirmation. A write, seed-priced like post_tweet.
    ToolIdentity(tool_id=capability_uuid("reply_to_conversation"), capability="reply_to_conversation", category="write",
                 title="Reply to a conversation", behavior=CREATES_REMOTE, intent="Post your reply into a lead's thread on Nostr or X and mark it engaged",
                 pricing_hint_type="flat", pricing_hint_value=3),
    ToolIdentity(tool_id=capability_uuid("list_conversations"), capability="list_conversations", category="free",
                 title="List conversations", behavior=READS, intent="Page through this patron's stored conversation leads"),
    ToolIdentity(tool_id=capability_uuid("set_conversation_status"), capability="set_conversation_status", category="free",
                 title="Set a conversation's status", behavior=REPLACES, intent="Mark a conversation lead new, seen, engaged or dismissed"),
    ToolIdentity(tool_id=capability_uuid("list_conversation_queries"), capability="list_conversation_queries", category="free",
                 title="List conversation queries", behavior=READS, intent="List this patron's saved conversation queries"),
    ToolIdentity(tool_id=capability_uuid("save_conversation_query"), capability="save_conversation_query", category="free",
                 title="Save a conversation query", behavior=SAVES, intent="Create or update a saved conversation query"),
    ToolIdentity(tool_id=capability_uuid("delete_conversation_query"), capability="delete_conversation_query", category="free",
                 title="Delete a conversation query", behavior=DELETES, intent="Delete a saved conversation query (its leads are kept)"),
    ToolIdentity(tool_id=capability_uuid("purge_conversation_query"), capability="purge_conversation_query", category="free",
                 title="Purge a conversation query", behavior=DELETES, intent="Forget a saved query's leads X no longer shows (engaged leads are kept)"),
    # Writing Voice — the patron's per-npub voice profile + "banned construction"
    # chips the editor feeds to refine_post_region. A singleton per npub (one
    # Voice, upserted). Priceable (read/write), proof-gated, owner-scoped — they
    # carry no pricing hint, so they begin unpriced (TBD) and the operator sets a
    # price (or 0/free) in Pricing Studio like any new tool.
    ToolIdentity(tool_id=capability_uuid("get_voice"), capability="get_voice", category="read",
                 title="Read your Voice", behavior=READS, intent="Read this patron's saved writing Voice"),
    ToolIdentity(tool_id=capability_uuid("save_voice"), capability="save_voice", category="write",
                 title="Save your Voice", behavior=REPLACES, intent="Save this patron's writing Voice (profile + banned constructions)"),
    # Operator-only cron entrypoint — fires due scheduled posts. `restricted`
    # gates it to the operator npub (verified by proof) and bills nothing for
    # the trigger itself; each fired post bills its own owner for post_tweet.
    ToolIdentity(tool_id=capability_uuid("process_scheduled_posts"), capability="process_scheduled_posts", category="restricted",
                 title="Publish due posts", behavior=CREATES_REMOTE, intent="Operator: publish all due scheduled posts"),
    # Read the scheduler-tick audit ring (powers the FE debug log's view of what
    # the cron Worker is doing). `free` + proof-gated: the OPERATOR sees every
    # tick in full; any other proven patron sees the global heartbeat plus only
    # the per-post outcomes for THEIR OWN posts (owner-scoped server-side).
    ToolIdentity(tool_id=capability_uuid("get_scheduler_log"), capability="get_scheduler_log", category="free",
                 title="Scheduler log", behavior=READS, intent="Read recent scheduler-tick outcomes for your posts"),
    # What is the cron Worker waiting on? When its authorization lapses the Worker
    # DMs the operator a challenge phrase and parks. `restricted` gates this read
    # to the operator npub (the request is addressed to that npub — only its owner
    # may see it), no bill. The MCP reads the phrase from the Worker AS the
    # operator, so the human never signs anything in the browser.
    ToolIdentity(tool_id=capability_uuid("scheduler_pending"), capability="scheduler_pending", category="restricted",
                 title="Scheduler pending request", behavior=READS_REMOTE, intent="Operator: what the scheduler is waiting on"),
    # The scheduler's configuration + current status (cadence, phase, renewal
    # window). `free` + proof-gated: global config, safe for any proven patron —
    # the pending phrase (operator-only) is scheduler_pending; the per-tick
    # traffic log is get_scheduler_log.
    ToolIdentity(tool_id=capability_uuid("scheduler_status"), capability="scheduler_status", category="free",
                 title="Scheduler status", behavior=READS_REMOTE, intent="Read the scheduler's configuration and status"),
    # Poke the Worker to run one tick now — claims a pending proof reply
    # (completing authorization) and fires due posts. `free` + proof-gated: any
    # proven patron may say "go look now".
    #
    # This was `restricted`, which read as caution and was in fact fiction: the
    # poke proxies the Worker's `/tick`, an unauthenticated public route on a
    # URL hardcoded in this public repo. The gate stopped nobody who wanted to
    # abuse it and stopped exactly one person who shouldn't have been stopped —
    # the patron who can SEE the scheduler is parked awaiting approval but is
    # not the operator whose DM approves it. A poke carries no authority: a tick
    # can only claim a reply the operator's own nsec signed (unforgeable here),
    # fire posts already due, or re-DM the operator. Nothing a patron gains by
    # asking the Worker to check early. The phrase itself stays operator-only —
    # that's `scheduler_pending`, and it is the anti-impostor gate.
    ToolIdentity(tool_id=capability_uuid("scheduler_check_now"), capability="scheduler_check_now", category="free",
                 title="Run the scheduler now", behavior=WRITES_REMOTE, intent="Ask the scheduler to run a tick now"),
    # The operator, who can see the Worker's pending request will never
    # complete, asks it to send a fresh one now. `restricted`: only the npub the
    # request is addressed to may throw it away — unlike check_now, this one
    # acts, and a patron re-issuing the operator's DM would be spam, not help.
    ToolIdentity(tool_id=capability_uuid("scheduler_reissue"), capability="scheduler_reissue", category="restricted",
                 title="Reissue the scheduler request", behavior=REISSUES, intent="Operator: send the scheduler a fresh proof request"),
    # Post-metrics harvest + derived reach analytics (#321). Handlers were
    # exported via paid_tool but must also seed ToolIdentity rows so the
    # tollbooth dispatch UUID-join succeeds (without these: tool_not_registered).
    # Read tools mirror get_post; harvest mirrors process_scheduled_posts.
    ToolIdentity(tool_id=capability_uuid("get_post_metrics"), capability="get_post_metrics", category="read",
                 title="Post metrics", behavior=READS, intent="Read the raw metrics snapshot series for one owned post",
                 pricing_hint_type="flat", pricing_hint_value=1),
    ToolIdentity(tool_id=capability_uuid("post_performance"), capability="post_performance", category="read",
                 title="Post performance", behavior=READS_REMOTE, intent="Derived reach scores across harvested post metrics",
                 pricing_hint_type="flat", pricing_hint_value=1),
    ToolIdentity(tool_id=capability_uuid("post_performance_infographic"),
                 capability="post_performance_infographic",
                 title="Post performance infographic", behavior=READS_REMOTE, category="read",
                 intent="SVG infographic of post performance (gold-steel theme)",
                 pricing_hint_type="flat", pricing_hint_value=1),
    ToolIdentity(tool_id=capability_uuid("harvest_metrics"), capability="harvest_metrics", category="restricted",
                 title="Harvest post metrics", behavior=WRITES_REMOTE, intent="Operator: cadence-aware metrics harvest sweep"),
]

TOOL_REGISTRY: dict[str, ToolIdentity] = {ti.tool_id: ti for ti in _DOMAIN_TOOLS}

# ---------------------------------------------------------------------------
# Settings singleton
# ---------------------------------------------------------------------------



# ---------------------------------------------------------------------------
# OperatorRuntime — replaces all DPYC boilerplate
# ---------------------------------------------------------------------------

runtime = OperatorRuntime(
    service_name="eXcalibur",
    tool_registry={**STANDARD_IDENTITIES, **TOOL_REGISTRY},
    operator_credential_template=CredentialTemplate(
        service="excalibur-operator",
        version=4,
        fields={
            "btcpay_host": FieldSpec(
                required=True, sensitive=True,
                description="The URL of your BTCPay Server instance.",
            ),
            "btcpay_api_key": FieldSpec(
                required=True, sensitive=True,
                description="Your BTCPay Server API key.",
            ),
            "btcpay_store_id": FieldSpec(
                required=True, sensitive=True,
                description="Your BTCPay Store ID.",
            ),
            "client_id": FieldSpec(
                required=True, sensitive=True,
                description="X OAuth2 Client ID (from X Developer Portal).",
            ),
            "client_secret": FieldSpec(
                required=True, sensitive=True,
                description="X OAuth2 Client Secret (from X Developer Portal).",
            ),
            "llm_api_key": FieldSpec(
                required=False, sensitive=True,
                description="Model-router API key (OpenRouter by default) used to refine post regions and resolve dynamic blocks. Optional — posting works without it.",
            ),
            # Durable long-runner secrets (optional): when present, the 90–210s
            # dynamic-block resolve offloads to detached Prefect compute instead
            # of the recycling front. Normal operator secrets — wheel-owned defs.
            **LONGRUNNER_CREDENTIAL_FIELDS,
        },
        description="BTCPay Lightning payment + X OAuth2 app credentials (+ optional durable long-runner)",
    ),
    oauth_provider=OAuthProviderConfig(
        authorize_url="https://x.com/i/oauth2/authorize",
        token_url="https://api.x.com/2/oauth2/token",
        scopes="tweet.read tweet.write users.read offline.access",
        pkce=True,
        refresh_enabled=True,
        service_name="excalibur",
    ),
    operator_credential_greeting=(
        "Hi \u2014 I\u2019m eXcalibur, a Tollbooth MCP service for posting formatted "
        "content to X. You (the operator) need to provide BTCPay and X OAuth2 credentials."
    ),
    credential_validator=lambda creds: (
        validate_btcpay_creds(creds)
        + [e for e in [validate_required(creds.get("client_id", ""), "client_id")] if e]
        + [e for e in [validate_required(creds.get("client_secret", ""), "client_secret")] if e]
    ),
    # Connections authenticate as holders: each npub proven through one stays
    # with it, so tool calls pass only the npub.
    holder_auth_url="https://excalibur-mcp.fastmcp.app",
)

# ---------------------------------------------------------------------------
# Register all standard DPYC tools from the wheel
# ---------------------------------------------------------------------------

tool = register_standard_tools(
    mcp,
    "excalibur",
    runtime,
    service_name="excalibur-mcp",
    service_version=__version__,
)

# Pricing Studio reads Layer 1 vendor edges from service_status telemetry.
# Declare the model-router host at import so the OpenRouter uses edge is
# present after a recycle, before the next dynamic-block resolve.
declare_llm_upstream()


# ---------------------------------------------------------------------------
# Credential vault singleton
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# SVG-to-PNG conversion
# ---------------------------------------------------------------------------


def _svg_to_png(svg_markup: str) -> bytes:
    """Convert SVG markup to PNG bytes via PyMuPDF."""
    import pymupdf

    doc = pymupdf.open(stream=svg_markup.encode("utf-8"), filetype="svg")
    page = doc[0]
    pix = page.get_pixmap()
    return pix.tobytes("png")


# ---------------------------------------------------------------------------
# Credential resolution: vault → live XClient on every call
#
# No long-lived in-memory cache: every paid call routes through
# runtime.restore_oauth_session, which loads from vault, refreshes
# via the upstream provider if expired, and persists rotated tokens
# back. This eliminates the prior bug where in-memory bearer cache
# could go stale across process restarts.
# ---------------------------------------------------------------------------


async def _resolve_x_client(npub: str) -> tuple[Any | None, dict | None]:
    """Resolve a fresh X bearer for ``npub`` and build an XClient.

    Pure resolution — **no billing, no rollback**. Returns ``(XClient, None)``
    on success, or ``(None, situation_dict)`` on any non-success state. Both the
    patron path (``_prepare_x_client``) and the scheduler share this; each owns
    its own billing semantics.
    """
    from excalibur_mcp.x_client import XClient, XCredentials

    err = runtime.npub_validation_error(npub)
    if err is not None:
        return None, err

    creds, situation = await runtime.restore_oauth_session(npub)
    if creds is None:
        return None, runtime.oauth_situation_response(situation)

    access_token = creds.get("access_token", "")
    if not access_token:
        return None, runtime.oauth_situation_response(OAuthSituation("no_credentials"))

    return XClient(XCredentials(bearer_token=access_token)), None


async def _prepare_x_client(
    cost_key: str, npub: str,
) -> tuple[Any, str] | dict:
    """Resolve a fresh X bearer for this patron and build an XClient.

    Returns ``(XClient, "")`` on success, or a structured error dict
    (``{"success": False, "error_code": ..., "next_steps": [...]}``)
    on any non-success situation.  Billing and proof are handled by
    the ``@paid_tool`` decorator — on a non-success situation we refund
    the decorator's debit (the call did no upstream work).
    """
    client, situation = await _resolve_x_client(npub)
    if client is None:
        await runtime.rollback_debit(cost_key, npub)
        return situation  # structured situation dict
    return (client, "")


_X_POLICY_REFUSALS = (
    "only reply to or quote posts where you are mentioned",
    "not permitted to reply",
)


def _is_x_policy_refusal(detail: str) -> bool:
    """A 403 that is X refusing the act, not the token."""
    d = detail.lower()
    return any(phrase in d for phrase in _X_POLICY_REFUSALS)


async def _x_api_error_to_response(exc: Any, npub: str = "") -> dict[str, Any]:
    """Map an X API error to a structured response.

    A 401/403 from X means the *access* token was rejected even though our
    records considered it fresh.  That is the short-lived half of the grant and
    the refresh token is untouched, so this is a renewal — not the
    re-authorization it used to be reported as.  ``publisher.py`` has always
    known this (``_X_NON_TRANSIENT`` holds 402 and nothing else, and a post that
    401'd at 23:00 posted cleanly an hour later); the interactive path is what
    kept telling patrons to reconnect a working account.

    Retiring the cached expiry is the part that makes the retry mean anything:
    without it the stored ``expires_at`` keeps asserting the dead token is good,
    every subsequent call short-circuits on the cache and fails identically, and
    the patron is stranded until the real expiry hours later.  With it the next
    call spends the refresh token — and if the grant genuinely is dead, X says
    so and ``restore_oauth_session`` reports ``token_expired`` on X's authority
    rather than ours.

    A 402 means the patron's own X developer subscription / access tier
    has lapsed or doesn't cover the request — a billing matter at X, not a
    re-authorization. Routes to the SDK's generic upstream-subscription
    situation (``upstream_subscription_required``) with renewal advice.
    """
    base: dict[str, Any] = {
        "success": False,
        "error": str(exc),
        "status_code": getattr(exc, "status_code", None),
        "detail": getattr(exc, "detail", None),
    }
    status = getattr(exc, "status_code", 0)
    detail = str(getattr(exc, "detail", "") or "")
    if status == 403 and _is_x_policy_refusal(detail):
        # X accepted the token and refused the ACT. Since 2026-02-23 a
        # self-serve app may only reply where the author already mentioned or
        # quoted the account; calling that a dead token sent the owner
        # re-authorising a working link. X's sentence is the message.
        base.update({
            "error_code": "x_reply_not_permitted",
            "message": detail,
            "next_steps": [
                "Reply by hand on X — the API allows a reply only where the author "
                "has mentioned or quoted you.",
            ],
        })
        return base
    if status in (401, 403):
        if npub:
            await runtime.invalidate_oauth_access_token(npub)
        base.update(runtime.oauth_situation_response(OAuthSituation("token_rejected")))
        # Preserve the upstream detail alongside the structured guidance
        base["status_code"] = exc.status_code
        base["detail"] = getattr(exc, "detail", None)
    elif status == 402:
        base.update(
            upstream_payment_situation(
                service="X (Twitter) API",
                renew_url="https://developer.x.com/en/portal/dashboard",
                audience="patron",
                detail=getattr(exc, "detail", None),
            )
        )
    elif status == 429:
        # X's per-user window (15 min) is exhausted. Not an auth or billing
        # matter — the same token works again when the window resets.
        base.update({
            "error_code": "upstream_rate_limited",
            "message": "X is rate-limiting this account for now.",
            "next_steps": ["Wait for the 15-minute window to reset, then retry."],
        })
    return base


# ---------------------------------------------------------------------------
# MCP Tools — Paid (domain-specific)
# OAuth tools (begin_oauth, check_oauth_status) are now standard
# wheel tools, registered via OAuthProviderConfig.
# ---------------------------------------------------------------------------


@tool
@runtime.paid_tool(capability_uuid("post_tweet"), catch_errors=True)
async def post_tweet(
    text: str,
    npub: PatronNpub = "",
) -> dict:
    """Post a text tweet with markdown formatting converted to Unicode rich text.

    Accepts standard markdown inline formatting and converts it to Unicode
    Mathematical Alphanumeric Symbols that render as styled text on X:

        **bold**          -> bold
        *italic*          -> italic
        ***bold italic*** -> bold italic
        `monospace`       -> monospace

    Args:
        text: Tweet content with optional markdown formatting.
    """
    from excalibur_mcp.formatter import markdown_to_unicode
    from excalibur_mcp.x_client import XAPIError

    converted = markdown_to_unicode(text)

    client_or_err = await _prepare_x_client(capability_uuid("post_tweet"), npub)
    if isinstance(client_or_err, dict):
        return client_or_err
    client, _ = client_or_err

    try:
        result = await client.post_tweet(converted)
    except XAPIError as exc:
        return await _x_api_error_to_response(exc, npub)

    return result


@tool
@runtime.paid_tool(capability_uuid("get_x_profile"), catch_errors=True)
async def get_x_profile(
    npub: PatronNpub = "",
) -> dict:
    """Fetch the connected X account's handle and name for this patron (free).

    Uses the patron's vaulted X OAuth token to call X's ``/users/me``. Returns
    ``{connected: true, username, name, profile_image_url}`` when connected, or
    the OAuth situation (``connected`` absent) when X isn't linked yet. Used to
    show the real @handle on the editor's tweet-card preview."""
    from excalibur_mcp.x_client import XAPIError

    client, situation = await _resolve_x_client(npub)
    if client is None:
        return situation or {"connected": False, "error_code": "oauth_unavailable"}
    try:
        me = await client.get_me()
    except XAPIError as exc:
        return await _x_api_error_to_response(exc, npub)
    return {"connected": True, **me}


@tool
@runtime.paid_tool(capability_uuid("post_nostr_message"), catch_errors=True)
async def post_nostr_message(
    message: str,
    npub: PatronNpub = "",
) -> dict:
    """Publish a public Nostr note (kind 1) authored by your proven npub.

    eXcalibur cannot sign a note *as* you — a Nostr event must be signed by the
    key it claims to come from, and eXcalibur never holds your nsec. So for this
    one note it mints a fresh, ephemeral "scribe" keypair, signs with it, and
    ``p``-tags YOUR npub as the author. The p-tag renders the note as a real
    mention and places it in your own Nostr mentions, so you can see — and
    disown — anything published in your name.

    The author is always your **proven** npub from this session (the same npub
    you pass for billing); it is never a free-form argument, so no caller can
    scribe as anyone else.

    The note publishes to the DPYC relay set. The call **succeeds if at least
    one** relay accepts it; the response lists every relay's accept/reject and
    the accepted/attempted counts so you can see the note's real reach — a
    one-relay publish never reads as a clean broadcast.

    Args:
        message: The note text to publish. You (the proven npub) are recorded
            as its author.
    """
    tool_id = capability_uuid("post_nostr_message")
    if not message.strip():
        await runtime.rollback_debit(tool_id, npub)
        return {
            "success": False,
            "error_code": "tool_input_invalid",
            "error": "message is required.",
        }

    from excalibur_mcp.nostr_note import publish_note

    # Relay I/O is blocking (raw websockets) — run it off the event loop.
    result = await asyncio.to_thread(publish_note, message, npub)
    if not result.get("success"):
        # No relay accepted the note (or setup failed) — no reach delivered,
        # so refund the fare. A partial publish (>=1 relay) is a success.
        await runtime.rollback_debit(tool_id, npub)
    return result


@tool
@runtime.paid_tool(capability_uuid("provision_nostr_agent"), catch_errors=True)
async def provision_nostr_agent(
    display_name: str = "",
    about: str = "",
    nip05: str | None = None,
    picture: str = "",
    relays: list[str] | None = None,
    rotate: bool = False,
    lud16: str | None = None,
    npub: PatronNpub = "",
) -> dict:
    """Create or refresh YOUR labeled Nostr agent — the bot npub that signs your Nostr posts.

    eXcalibur never holds your own nsec, so it posts to Nostr as an agent it
    holds for you: one keypair, minted on the first call and kept encrypted at
    rest. Its kind-0 profile is marked as a bot (NIP-24 ``bot: true``) and its
    ``about`` always says it posts on behalf of your npub. Its NIP-65 relay list
    (kind 10002) puts wss://relay.tollbooth-dpyc.org first, then your own
    relays, then the DPYC relay set. Its NIP-17 DM inbox list (kind 10050)
    names that same first-party relay so clients such as 0xchat can find where
    to send it messages. Follow it from your own npub, repost it, or quote it.

    Calling again keeps the same key and republishes the profile, relay list,
    and DM inbox list with whatever you changed (an empty argument keeps the stored value,
    except ``nip05`` and ``lud16``: omit them to keep the stored value, pass "" to clear it).
    ``rotate=true`` mints a NEW key and revokes the old one on the first-party relay.

    The private key is never returned. The response carries ``agent_npub`` and
    ``agent_pubkey_hex``. eXcalibur allowlists the agent on the first-party relay
    itself (NIP-86, ``relay_vouch``). A ``name@tollbooth-dpyc.org`` NIP-05 is
    registered live in https://tollbooth-dpyc.org/.well-known/nostr.json
    (``nip05_registration``; a name another pubkey holds is refused), and
    changing or clearing it frees the old name. A NIP-05 on any other domain
    must be listed by that domain's own nostr.json. ``lud16`` is the Lightning
    address (e.g. ``you@getalby.com``) published in the kind-0 profile so
    readers can zap the agent's posts from Nostr clients such as 0xchat, Primal,
    or Damus; it is returned as ``lud16``. The fare is refunded when
    no relay accepted either announcement.

    Args:
        display_name: How clients label the agent (default "eXcalibur agent").
        about: A line about what the agent posts; the bot label is appended.
        nip05: Optional NIP-05, e.g. lonnie-agent@tollbooth-dpyc.org. Omit to keep, "" to clear.
        picture: Optional avatar URL.
        relays: Optional extra wss:// relays (replaces the stored extras).
        rotate: Mint a new key instead of reusing the stored one.
        lud16: Optional Lightning address for zaps, e.g. you@getalby.com. Omit to keep, "" to clear.
    """
    from excalibur_mcp import nostr_agent

    result = await nostr_agent.provision(
        runtime, npub,
        display_name=display_name or None, about=about or None, nip05=nip05,
        picture=picture or None, relays=relays, rotate=rotate, lud16=lud16,
    )
    if not (result["profile"]["accepted"] or result["relay_list"]["accepted"]):
        # The identity is stored, but no relay holds it — no reach delivered.
        await runtime.rollback_debit(capability_uuid("provision_nostr_agent"), npub)
    return result


@tool
@runtime.paid_tool(capability_uuid("get_nostr_agent"), catch_errors=True)
async def get_nostr_agent(npub: PatronNpub = "") -> dict:
    """Read your Nostr agent's public identity (free).

    Returns ``{provisioned: true, agent_npub, agent_pubkey_hex, nip05, lud16,
    display_name, about, picture, relays, extra_relays, profile_event_id,
    relay_list_event_id, dm_relay_list_event_id}`` or ``{provisioned: false}`` before
    ``provision_nostr_agent`` has run. ``relays`` is the published list
    (first-party, extras, DPYC registry). Never returns key material.
    """
    from excalibur_mcp import nostr_agent
    from excalibur_mcp.db import nostr_agents as agents_db

    row = await agents_db.get_agent(npub)
    return await nostr_agent.public_identity(row) if row else {"provisioned": False}


@tool
@runtime.paid_tool(capability_uuid("publish_nostr_post"), catch_errors=True)
async def publish_nostr_post(
    content: str,
    kind: int = 1,
    title: str = "",
    summary: str = "",
    teaser: str = "",
    hashtags: list[str] | None = None,
    image_url: str = "",
    canonical_url: str = "",
    identifier: str = "",
    reply_to: str = "",
    npub: PatronNpub = "",
) -> dict:
    """Publish a post on Nostr, signed by YOUR Nostr agent — no X involved.

    Nothing here needs an X account, a tweet, or a tweet URL. Links, long-form
    writing, and remarks about any platform's algorithms are all welcome.

    - ``kind=1``: a note. ``canonical_url`` is appended to the text when the
      text does not already carry it; ``image_url`` rides as an ``r`` tag.
      Every readable ``nostr:npub1…`` / ``nostr:nprofile1…`` mention becomes a
      ``p`` tag. ``reply_to`` (``note1…``, ``nevent1…``, or 64-char hex) fetches
      the parent and emits NIP-10 marked ``e`` tags plus the parent's ``p`` tags.
      If the parent cannot be fetched the publish is refused — hex alone is not
      enough to tell a top-level note from a reply.
    - ``kind=30023``: a NIP-23 long-form article (markdown ``content``) with
      ``title`` (default: the first line), ``summary``, ``published_at``, ``t``
      hashtags, ``image``, and the canonical URL as an ``r`` tag — then a kind-1
      teaser (``teaser``, else ``summary``, else ``title``) that embeds the article
      with ``nostr:naddr1…`` and an ``a`` tag. ``identifier`` is the article's
      ``d`` tag: re-publishing with the same one replaces the article in place.

    Publishes to wss://relay.tollbooth-dpyc.org first, then your agent's relays
    and the DPYC relay set. Returns ``event_id``, ``nevent`` (the note, or the
    teaser), ``naddr`` (articles), every relay's accept/reject, and
    ``first_party_relay`` — with the allowlist fix when that relay refused.
    Succeeds if at least one relay took the main event; the fare is refunded
    otherwise, when no agent is provisioned yet, and when a reply parent cannot
    be fetched.

    Args:
        content: The note text, or the article's markdown body.
        kind: 1 for a note, 30023 for a long-form article.
        title: Article title (kind 30023).
        summary: Article summary (kind 30023).
        teaser: Text of the article's kind-1 teaser (kind 30023).
        hashtags: Topic hashtags, with or without '#'.
        image_url: Optional image URL.
        canonical_url: Optional web URL of the same piece.
        identifier: Article ``d`` tag (kind 30023); default a new UUID.
        reply_to: Kind-1 parent as ``note1…``, ``nevent1…``, or 64-char hex.
    """
    import uuid

    from excalibur_mcp import nostr_agent, nostr_post
    from excalibur_mcp.nostr_mentions import ReplyParentUnavailableError

    tool_id = capability_uuid("publish_nostr_post")
    if not content.strip():
        raise ValueError("content is required.")
    options = nostr_post.options_of({"nostr": {
        "kind": kind, "title": title or None, "summary": summary or None,
        "teaser": teaser or None, "hashtags": hashtags, "image": image_url or None,
        "canonical_url": canonical_url or None, "d": identifier or None,
    }})
    signer = await nostr_agent.load_signer(runtime, npub)
    if signer is None:
        await runtime.rollback_debit(tool_id, npub)
        return {
            "success": False,
            "error_code": "nostr_agent_unprovisioned",
            "error": "No Nostr agent yet. Call provision_nostr_agent first.",
        }
    try:
        result = await nostr_post.publish(
            signer, content.strip(), options, identifier=str(uuid.uuid4()),
            reply_to=reply_to.strip() or None,
        )
    except ReplyParentUnavailableError as exc:
        await runtime.rollback_debit(tool_id, npub)
        return {
            "success": False,
            "error_code": "nostr_reply_parent_unavailable",
            "error": str(exc),
        }
    if not result["success"]:
        await runtime.rollback_debit(tool_id, npub)
        return result
    from excalibur_mcp.publisher import record_adhoc_nostr_publish

    post_id = await record_adhoc_nostr_publish(
        npub=npub, content=content.strip(), options=options, result=result,
        title=title or None,
    )
    if post_id:
        result = {**result, "post_id": post_id}
    return result


@tool
@runtime.paid_tool(capability_uuid("upload_media"), catch_errors=True)
async def upload_media(
    data_base64: str,
    content_type: str,
    filename: str = "",
    alt: str = "",
    post_id: str = "",
    attach: str = "",
    npub: PatronNpub = "",
) -> dict:
    """Upload a JPEG, PNG, GIF, or WebP image and get a public HTTPS URL.

    The bytes are uploaded to a public Blossom server (BUD-02) signed by your
    Nostr agent, so no bucket or operator media credentials are required.
    Call ``provision_nostr_agent`` first. Uploading the same image twice
    returns a content-addressed URL for those bytes.

    When ``post_id`` is set, the image is attached to that stored post (you
    must own it). ``attach`` is ``nostr_image`` (default), ``inline_block1``,
    or ``both``:
      - ``nostr_image`` sets ``doc.nostr.image`` and NIP-92 ``doc.nostr.imeta``
        so a kind-1 publish carries the image metadata.
      - ``inline_block1`` prepends the bare image URL to Block 1 (not Markdown)
        so Nostr clients render it inline. Skipped when the URL is already there.
      - ``both`` does both.

    Returns ``{success, url, sha256, mime_type, size_bytes, dim, filename,
    imeta}``, plus ``post_id`` and ``attached`` when attaching. The fare is
    refunded on validation, storage, or attach failure.

    Args:
        data_base64: The image bytes, standard base64 (no whitespace).
        content_type: ``image/jpeg``, ``image/png``, ``image/gif``, or ``image/webp``.
        filename: Optional original filename, echoed back.
        alt: Optional accessibility text stored on the NIP-92 imeta tag.
        post_id: Optional stored post to attach the image to.
        attach: How to attach when ``post_id`` is set: ``nostr_image``,
            ``inline_block1``, or ``both``. Defaults to ``nostr_image``.
    """
    from excalibur_mcp.tools import media as media_tools

    return await media_tools.upload(
        runtime, capability_uuid("upload_media"),
        data_base64=data_base64, content_type=content_type,
        filename=filename, alt=alt, post_id=post_id, attach=attach, npub=npub,
    )


@tool
@runtime.paid_tool(capability_uuid("post_tweet_image"), catch_errors=True)
async def post_tweet_image(
    text: str,
    image_url: str = "",
    banner_svg: str = "",
    npub: PatronNpub = "",
) -> dict:
    """Post a tweet with a hero banner image to X/Twitter.

    Provide either an image_url (fetched and attached) or banner_svg
    (rendered to PNG and attached). Text supports the same markdown
    formatting as post_tweet.

    Args:
        text: Tweet content with optional markdown formatting.
        image_url: URL of an image to attach to the tweet.
        banner_svg: Self-contained SVG markup string, converted to PNG.
    """
    if not image_url and not banner_svg:
        return {"error": "Either image_url or banner_svg is required."}

    from excalibur_mcp.formatter import markdown_to_unicode
    from excalibur_mcp.x_client import XAPIError

    converted = markdown_to_unicode(text)

    client_or_err = await _prepare_x_client(capability_uuid("post_tweet_image"), npub)
    if isinstance(client_or_err, dict):
        return client_or_err
    client, _ = client_or_err

    banner_png: bytes | None = None
    if banner_svg:
        try:
            banner_png = _svg_to_png(banner_svg)
        except Exception as exc:
            return {"error": f"Banner render failed: {exc}"}

    try:
        if image_url:
            result = await client.post_tweet_with_image(converted, image_url)
        elif banner_png:
            media_id = await client.upload_media(banner_png, "image/png")
            result = await client.post_tweet(converted, media_ids=[media_id])
        else:
            result = {"error": "No image provided."}
    except XAPIError as exc:
        return await _x_api_error_to_response(exc, npub)

    return result


# ---------------------------------------------------------------------------
# MCP Tools — Stored-post CRUD (priced, npub-authorized)
#
# Posts persist inside eXcalibur's NeonVault; the editorial FE is a patron of
# its own operator. Core logic + validation + idempotency live in
# tools/posts.py; these wrappers are the priced, proof-gated surface. The
# @paid_tool decorator debits before the body and refunds on raise.
# ---------------------------------------------------------------------------


@tool
@runtime.paid_tool(capability_uuid("create_post"), catch_errors=True)
async def create_post(
    doc: dict,
    text_cache: str = "",
    publish_at: str | None = None,
    recurrence: dict | None = None,
    cease_at: str | None = None,
    status: str = "draft",
    client_req_id: str = "",
    tweet_url: str = "",
    title: str = "",
    npub: PatronNpub = "",
) -> dict:
    """Store a new post (draft or scheduled). Returns its ``post_id``.

    Args:
        doc: The editable Doc — a JSON object whose consumed key is ``blocks``,
            a list of block objects. A minimal static post is one block:
            ``{"blocks": [{"text": "gm. stack sats.", "flags": []}]}``. Blocks
            are joined with a blank line between them to form ``text_cache``.
            Each block:
              - ``text`` (str): the block's copy (for a dynamic block, a prompt).
              - ``flags`` (list): editor highlight regions, each
                ``{"start": int, "end": int, "note": str, "colorIdx": int}``
                (char offsets into ``text``) — pass ``[]`` when there are none.
              - ``dynamic`` (bool, optional): when true ``text`` is a prompt the
                server resolves with an LLM at post time; ``fallback`` (str) is
                posted if it fails, and ``domains``/``maxFetches``/``runtimeLimit``
                bound its web access.
              - ``nostr`` (bool, optional): a companion Nostr note that never enters
                the tweet; ``{{tweet_url}}`` in it becomes the live X URL.
            Optional doc-level keys choose where the post goes:
              - ``channels``: ``{"x": bool, "nostr": bool}`` — absent means X only.
                ``{"x": false, "nostr": true}`` publishes on Nostr alone, with no X
                account or tweet involved; both true posts to X then Nostr.
              - ``nostr``: how it looks on Nostr — ``{"kind": 1 | 30023, "title",
                "summary", "teaser", "hashtags": [...], "image", "imeta",
                "canonical_url", "d"}``. Kind 30023 publishes a long-form article
                plus a kind-1 teaser that embeds it. ``imeta`` is NIP-92 image
                metadata (``url``, ``m``, ``x``, ``size``, ``dim``, ``alt``) that
                a kind-1 publish emits as an ``imeta`` tag. Nostr posts are
                signed by your agent (``provision_nostr_agent``).
            Voice/bans live in your separate Voice profile and the schedule in
            ``publish_at``/``recurrence``/``cease_at`` — neither belongs in ``doc``.
        text_cache: Composed text (blocks joined) for scheduler + list excerpts.
        publish_at: ISO-8601 first/next publish time; required when status='scheduled'.
        recurrence: ``{"freq": "daily|weekdays|weekly|monthly", "interval": n}``
            (``interval`` a positive integer) or null.
        cease_at: ISO-8601 stop time for recurrence; null = open-ended.
        status: ``draft``, ``scheduled`` or ``sent`` (a post already on X).
        client_req_id: Idempotency key — re-sending the same id returns the same
            post without a second charge.
        title: Optional human label for the post (up to 200 characters); the
            list falls back to the first body line when it is blank.
        tweet_url: URL of the tweet on X, for a post created already ``sent``.
    """
    from excalibur_mcp.tools import posts as posts_tools

    return await posts_tools.create(
        runtime, capability_uuid("create_post"),
        doc=doc, text_cache=text_cache, publish_at=publish_at,
        recurrence=recurrence, cease_at=cease_at, status=status,
        client_req_id=client_req_id, npub=npub, tweet_url=tweet_url, title=title,
    )


@tool
@runtime.paid_tool(capability_uuid("get_post"), catch_errors=True)
async def get_post(
    post_id: str,
    npub: PatronNpub = "",
) -> dict:
    """Read one stored post by id (owner-scoped).

    Args:
        post_id: The post's UUID, as returned by ``create_post`` or ``list_posts``.
    """
    from excalibur_mcp.tools import posts as posts_tools

    return await posts_tools.get(runtime, capability_uuid("get_post"), post_id=post_id, npub=npub)


@tool
@runtime.paid_tool(capability_uuid("list_posts"), catch_errors=True)
async def list_posts(
    status: str = "",
    sort_col: str = "created",
    sort_dir: str = "desc",
    page: int = 0,
    page_size: int = 25,
    search: str = "",
    date_from: str = "",
    date_to: str = "",
    date_field: str = "created",
    template_id: str = "",
    sent_hour: int | None = None,
    time_zone: str = "",
    channels: str = "",
    npub: PatronNpub = "",
) -> dict:
    """List your stored posts, server-side sorted, filtered, and offset-paginated.

    Optional ``status`` filter — a single status or a comma-separated set
    (e.g. ``draft,scheduled``), matched as set membership. ``sort_col`` is one of
    ``created|updated|status|scheduled`` (default ``created``); ``sort_dir`` is
    ``asc|desc``. ``search`` is a case-insensitive regular expression matched
    against the post text. ``date_from``/``date_to`` accept bare ``YYYY-MM-DD``
    (UTC-calendar day, end-inclusive) or an ISO instant (patron-local midnight from
    the FE — exclusive upper bound when instant). Bound the ``date_field`` column,
    one of ``created|updated|scheduled|sent``
    (default ``created``). ``template_id`` filters to the sent occurrences a recurring
    template fired. ``sent_hour`` (0–23) with ``time_zone`` (IANA) keeps only posts
    whose ``last_sent_at`` local wall hour in that zone matches — used by the
    Performance time-of-day chart deep-link. ``channels`` is one channel or a
    comma-separated set of ``x`` / ``nostr``; a post matches when it is destined
    for or was sent on any selected channel (OR). Blank, or every channel, lists
    every post. ``page`` is 0-indexed; ``page_size``
    is 1..100. Each row carries ``is_recurring``, ``recurrence`` and ``cease_at``
    (the pattern a recurring post repeats on, and when it stops), ``has_dynamic``,
    ``template_id`` (set on sent occurrences), and ``channels`` (``{x, nostr}``
    membership, including delivery evidence on sent posts).
    Returns ``{posts:[…], total, page, page_size}`` reflecting the filtered set.

    Args:
        status: One status or a comma-separated set of ``draft``, ``scheduled``,
            ``sent``, ``archived``; blank lists every status.
        sort_col: Column to sort by: ``created``, ``updated``, ``status`` or
            ``scheduled``.
        sort_dir: ``asc`` or ``desc``.
        page: 0-indexed page number.
        page_size: Rows per page, 1..100.
        search: Case-insensitive regular expression matched against the post
            text; blank matches all.
        date_from: Lower bound on ``date_field`` — ``YYYY-MM-DD`` or an ISO-8601
            instant; blank for none.
        date_to: Upper bound on ``date_field`` — ``YYYY-MM-DD`` (inclusive) or an
            ISO-8601 instant (exclusive); blank for none.
        date_field: The date the bounds apply to: ``created``, ``updated``,
            ``scheduled`` or ``sent``.
        template_id: UUID of a recurring post; keeps only the sent occurrences
            it fired. Blank for no filter.
        sent_hour: Local wall-clock hour 0..23 of ``last_sent_at`` in
            ``time_zone``; null for no filter.
        time_zone: IANA time zone (e.g. ``America/New_York``) for ``sent_hour``.
        channels: One channel or a comma-separated set of ``x`` and ``nostr``;
            blank lists every channel.
    """
    from excalibur_mcp.tools import posts as posts_tools

    return await posts_tools.list_(
        runtime, capability_uuid("list_posts"),
        status=status, sort_col=sort_col, sort_dir=sort_dir,
        page=page, page_size=page_size, npub=npub,
        search=search, date_from=date_from, date_to=date_to, date_field=date_field,
        template_id=template_id,
        sent_hour=sent_hour, time_zone=time_zone,
        channels=channels,
    )


@tool
@runtime.paid_tool(capability_uuid("update_post"), catch_errors=True)
async def update_post(
    post_id: str,
    patch: dict,
    text_cache: str = "",
    client_req_id: str = "",
    npub: PatronNpub = "",
) -> dict:
    """Patch a stored post. ``patch`` may set ``doc, publish_at, recurrence,
    cease_at, status`` (omit a field to leave it unchanged). ``text_cache`` is
    written when supplied (alongside a doc change). ``client_req_id`` dedupes
    debounced autosave retries — a repeat is a no-op with no second charge.

    Args:
        post_id: The post's UUID.
        patch: Object of the fields to change, any of ``doc``, ``publish_at``,
            ``recurrence``, ``cease_at``, ``status`` (``draft``, ``scheduled``,
            ``sent``), ``tweet_url``, ``title``. Each value has the same shape
            ``create_post`` takes. Archive with ``delete_post``. Setting
            ``draft`` or ``scheduled`` on an archived post restores it; a
            recurring one with no ``publish_at`` in the patch moves to its next
            future slot, so it never fires at once to catch up.
        text_cache: Composed text (blocks joined) to store with a ``doc``
            change; blank leaves the stored text as it is.
        client_req_id: Idempotency key for this edit; resending the last applied
            id changes nothing and charges nothing.
    """
    from excalibur_mcp.tools import posts as posts_tools

    return await posts_tools.update(
        runtime, capability_uuid("update_post"),
        post_id=post_id, patch=patch, text_cache=text_cache,
        client_req_id=client_req_id, npub=npub,
    )


@tool
@runtime.paid_tool(capability_uuid("delete_post"), catch_errors=True)
async def delete_post(
    post_id: str,
    hard: bool = False,
    reason: str = "",
    npub: PatronNpub = "",
) -> dict:
    """Archive a stored post, or with ``hard=True`` remove it permanently. The
    tweet on X, if any, stays where it is.

    Archive is the owner's choice to retire a post, in any state. It is never a
    response to a failed send: a post X refused for money (402), or one waiting
    on api_sats or the LLM budget, resumes on its own once funded. Archive only
    when the owner asks. ``update_post`` with ``status="draft"`` restores an
    archived post.

    Args:
        post_id: The post's UUID.
        hard: ``true`` removes the row permanently; ``false`` archives it.
        reason: Why the owner is archiving it, kept with the post (≤500 chars).
    """
    from excalibur_mcp.tools import posts as posts_tools

    return await posts_tools.delete(
        runtime, capability_uuid("delete_post"),
        post_id=post_id, hard=hard, reason=reason, npub=npub,
    )


# ---------------------------------------------------------------------------
# Snippet library — npub-scoped, free, proof-gated
# ---------------------------------------------------------------------------


@tool
@runtime.paid_tool(capability_uuid("list_snippets"), catch_errors=True)
async def list_snippets(
    sort_col: str = "favorite",
    sort_dir: str = "desc",
    page: int = 0,
    page_size: int = 25,
    search: str = "",
    date_from: str = "",
    date_to: str = "",
    date_field: str = "created",
    npub: PatronNpub = "",
) -> dict:
    """List your saved post snippets, server-side sorted, filtered, and
    offset-paginated. ``sort_col`` is one of ``favorite|created|updated|name``
    (default ``favorite``); ``sort_dir`` is ``asc|desc``. ``search`` is a
    case-insensitive regular expression matched against the snippet name or body.
    ``date_from``/``date_to`` accept bare ``YYYY-MM-DD`` (UTC-calendar day,
    end-inclusive) or an ISO instant (patron-local midnight from the FE). Bound
    the ``date_field`` column, one of ``created|updated`` (default ``created``).
    ``page`` is 0-indexed; ``page_size`` is 1..200. Free, owner-scoped. Returns
    ``{snippets:[…], total, page, page_size}`` reflecting the filtered set.

    Args:
        sort_col: Column to sort by: ``favorite``, ``created``, ``updated`` or
            ``name``.
        sort_dir: ``asc`` or ``desc``.
        page: 0-indexed page number.
        page_size: Rows per page, 1..200.
        search: Case-insensitive regular expression matched against the
            snippet name or body; blank matches all.
        date_from: Lower bound on ``date_field`` — ``YYYY-MM-DD`` or an ISO-8601
            instant; blank for none.
        date_to: Upper bound on ``date_field`` — ``YYYY-MM-DD`` (inclusive) or an
            ISO-8601 instant; blank for none.
        date_field: The date the bounds apply to: ``created`` or ``updated``.
    """
    from excalibur_mcp.tools import snippets as snippets_tools

    return await snippets_tools.list_(
        npub, sort_col=sort_col, sort_dir=sort_dir, page=page, page_size=page_size,
        search=search, date_from=date_from, date_to=date_to, date_field=date_field,
    )


@tool
@runtime.paid_tool(capability_uuid("get_snippet"), catch_errors=True)
async def get_snippet(
    snippet_id: str,
    npub: PatronNpub = "",
) -> dict:
    """Read one of your saved snippets by id (full row incl. ``doc`` block
    document). Free and owner-scoped. Returns ``{"success": true, "snippet": …}``
    or ``snippet_not_found``.

    Args:
        snippet_id: The snippet's UUID.
    """
    from excalibur_mcp.tools import snippets as snippets_tools

    return await snippets_tools.get(npub, snippet_id=snippet_id)


@tool
@runtime.paid_tool(capability_uuid("save_snippet"), catch_errors=True)
async def save_snippet(
    name: str = "",
    text: str = "",
    snippet_id: str = "",
    favorite: bool | None = None,
    doc: dict | None = None,
    npub: PatronNpub = "",
) -> dict:
    """Save a reusable post snippet (opening/footer/CTA). Omit ``snippet_id`` to
    create a new one; pass it to update an existing snippet in place (name/text/
    favorite/doc). On update only the fields you pass change — omit ``favorite``
    (leave it null) to keep it as-is, so a doc-only patch (e.g. toggling a snippet
    dynamic) doesn't reset it. ``doc`` is the same block/flag document a post
    carries, so the editor is identical for both. Free and owner-scoped. Returns
    ``{"success": true, "snippet": …}``.

    Args:
        name: The snippet's label, up to 120 characters. Required on create;
            blank on update keeps the current name.
        text: The snippet body, up to 8000 characters. Required on create;
            blank on update keeps the current body.
        snippet_id: UUID of the snippet to update; blank creates a new one.
        favorite: ``true`` pins it as a one-click chiclet; null keeps the
            current value on update (and means ``false`` on create).
        doc: The block/flag document (same shape as a post's ``doc``), or null.
    """
    from excalibur_mcp.tools import snippets as snippets_tools

    return await snippets_tools.save(
        npub, snippet_id=snippet_id, name=name, text=text, favorite=favorite,
        doc=doc,
    )


@tool
@runtime.paid_tool(capability_uuid("delete_snippet"), catch_errors=True)
async def delete_snippet(
    snippet_id: str,
    npub: PatronNpub = "",
) -> dict:
    """Delete one of your saved snippets by id. Free and owner-scoped.

    Args:
        snippet_id: The snippet's UUID.
    """
    from excalibur_mcp.tools import snippets as snippets_tools

    return await snippets_tools.delete(npub, snippet_id=snippet_id)


# ---------------------------------------------------------------------------
# Conversation leads — find X questioners you could answer. Read-only on X.
# ---------------------------------------------------------------------------


@tool
@runtime.paid_tool(capability_uuid("find_conversations"), catch_errors=True)
async def find_conversations(
    query_id: str = "",
    query: str = "",
    max_posts: int = 100,
    weights: dict | None = None,
    safe_defaults: bool = True,
    channel: str = "",
    npub: PatronNpub = "",
) -> dict:
    """Search Nostr (default) or X for people asking something you could answer,
    score each thread 0..100, and store the result under your npub for
    ``list_conversations`` to page through.

    ``channel`` is ``nostr`` (default) or ``x``. A saved ``query_id`` uses that
    query's stored channel unless ``channel`` is passed. Pass exactly one of
    ``query_id`` or ``query``. Nostr search reads public relays (NIP-50 when a
    relay supports it, otherwise hashtag filters and keyword matching) and
    excludes your npub and your eXcalibur Nostr agent. X search keeps the last
    7 days, ``safe_defaults`` (``-is:retweet lang:en``), and own-account
    exclusion. ``max_posts`` caps the read (10..300).

    Fare: Nostr is the ``read`` tier. ``channel="x"`` refunds that debit and
    charges the ``heavy`` companion identity ``find_conversations_x``, because
    every post X returns is billed to the operator. A single MCP tool has one
    static category; the companion is how X stays ``heavy``.

    Returns ``{run_id, posts_read, pages, new, refreshed, skipped_own, skipped_dupe,
    truncated_reason, top:[…], channel}``.

    Args:
        query_id: UUID of a saved query to run. Give this or ``query``.
        query: An ad-hoc search clause. Give this or ``query_id``.
        max_posts: Most posts to read, 10..300.
        weights: Scoring overrides for this call.
        safe_defaults: X only: ``true`` appends ``-is:retweet lang:en``.
        channel: ``nostr`` or ``x``. Blank uses the saved query's channel, or
            ``nostr`` for an ad-hoc search.
    """
    from excalibur_mcp.channels import CHANNEL_X, PRIMARY_CHANNEL, normalize_channel
    from excalibur_mcp.db import conversations as conversations_db
    from excalibur_mcp.tools import conversations as conversations_tools

    billed = capability_uuid("find_conversations")
    resolved = (channel or "").strip().lower()
    if not resolved and query_id:
        try:
            saved = await conversations_db.get_query(npub, conversations_tools._require_uuid(query_id, "query_id"))
        except ValueError:
            saved = None
        resolved = str((saved or {}).get("channel") or PRIMARY_CHANNEL)
    if not resolved:
        resolved = PRIMARY_CHANNEL
    try:
        resolved = normalize_channel(resolved, default=PRIMARY_CHANNEL)
    except ValueError:
        await runtime.rollback_debit(billed, npub)
        raise

    if resolved == CHANNEL_X:
        await runtime.rollback_debit(billed, npub)
        billed = capability_uuid("find_conversations_x")
        charged = await runtime.debit_or_deny(billed, npub, tool_kwargs={"channel": "x"})
        if isinstance(charged, dict):
            return charged

    return await conversations_tools.find(
        npub,
        runtime=runtime,
        tool_id=billed,
        prepare_client=_prepare_x_client,
        x_error_to_response=_x_api_error_to_response,
        query_id=query_id, query=query, max_posts=max_posts, weights=weights,
        safe_defaults=safe_defaults, channel=channel or resolved,
    )


@tool
@runtime.paid_tool(capability_uuid("reply_to_conversation"), catch_errors=True)
async def reply_to_conversation(
    conversation_id: str,
    text: str,
    npub: PatronNpub = "",
) -> dict:
    """Post your reply into one of your leads' threads (``conversation_id``
    is the row id from ``list_conversations``). An X lead keeps the 280-character
    cap, posts with your X token, and still returns ``x_reply_not_permitted``
    when X's standing rule refuses. A Nostr lead is signed by your eXcalibur
    Nostr agent as a kind-1 note with NIP-10 ``e``/``p`` tags; the 280-character
    cap does not apply. On confirmation the lead is marked ``engaged`` and
    remembers ``reply_native_id`` and ``reply_url``. A refused post changes
    nothing and refunds the fare.

    Args:
        conversation_id: The lead's row UUID (``id`` from ``list_conversations``).
        text: Your reply. X: 1..280 characters. Nostr: 1..5000 characters.
    """
    from excalibur_mcp.tools import conversations as conversations_tools

    return await conversations_tools.reply(
        npub,
        runtime=runtime,
        tool_id=capability_uuid("reply_to_conversation"),
        prepare_client=_prepare_x_client,
        x_error_to_response=_x_api_error_to_response,
        conversation_id=conversation_id, text=text,
    )


@tool
@runtime.paid_tool(capability_uuid("list_conversations"), catch_errors=True)
async def list_conversations(
    query_id: str = "",
    run_id: str = "",
    mark_run_id: str = "",
    status: str = "",
    min_score: int = 0,
    sort_col: str = "score",
    sort_dir: str = "desc",
    page: int = 0,
    page_size: int = 25,
    search: str = "",
    date_from: str = "",
    date_to: str = "",
    date_field: str = "found",
    channel: str = "",
    npub: PatronNpub = "",
) -> dict:
    """Page through your stored conversation leads, server-side sorted and
    filtered. ``query_id`` narrows to every lead a saved query has found;
    ``run_id`` narrows to the leads one search found (the ``run_id``
    ``find_conversations`` returns, ad hoc or saved); ``status`` is a comma list of ``new|seen|engaged|dismissed``;
    ``min_score`` is 0..100. ``sort_col`` is one of
    ``score|found|seen|posted|replies|followers``; ``sort_dir`` is ``asc|desc``.
    ``search`` is a case-insensitive regex over the post text or author handle.
    ``date_from``/``date_to`` bound ``date_field`` (``found|posted``). ``page``
    is 0-indexed; ``page_size`` is 1..100. ``channel`` is ``all`` (default),
    ``nostr``, or ``x`` — ``all`` keeps stored X leads visible beside Nostr
    leads. Free, owner-scoped. Each row carries ``url`` (X status or
    ``njump.me``) and ``query_ids``, the saved queries that found it.
    Returns ``{conversations:[…], total, page, page_size}``.

    Args:
        query_id: UUID of a saved query to narrow to, or blank for all.
        run_id: UUID of one search's run to narrow to, or blank for all.
        mark_run_id: UUID of a run; each row then carries ``in_run``, whether
            that run found it. Blank for none.
        status: Comma-separated statuses from ``new``, ``seen``, ``engaged``,
            ``dismissed``; blank for all.
        min_score: Lowest score to include, 0..100.
        sort_col: Column to sort by: ``score``, ``found``, ``seen``, ``posted``,
            ``replies`` or ``followers``.
        sort_dir: ``asc`` or ``desc``.
        page: 0-indexed page number.
        page_size: Rows per page, 1..100.
        search: Case-insensitive regular expression over the post text or
            author handle; blank matches all.
        date_from: Lower bound on ``date_field`` — ``YYYY-MM-DD`` or an ISO-8601
            instant; blank for none.
        date_to: Upper bound on ``date_field`` — ``YYYY-MM-DD`` or an ISO-8601
            instant; blank for none.
        date_field: The date the bounds apply to: ``found`` or ``posted``.
        channel: ``all`` (default), ``nostr``, or ``x``.
    """
    from excalibur_mcp.tools import conversations as conversations_tools

    return await conversations_tools.list_(
        npub, query_id=query_id, run_id=run_id, mark_run_id=mark_run_id,
        status=status, min_score=min_score,
        sort_col=sort_col, sort_dir=sort_dir, page=page, page_size=page_size,
        search=search, date_from=date_from, date_to=date_to, date_field=date_field,
        channel=channel,
    )


@tool
@runtime.paid_tool(capability_uuid("set_conversation_status"), catch_errors=True)
async def set_conversation_status(
    conversation_id: str,
    status: str,
    npub: PatronNpub = "",
) -> dict:
    """Mark one of your leads ``new|seen|engaged|dismissed`` by its row id (the
    ``id`` from ``list_conversations``, not X's conversation id). A re-run of
    the search never changes a status you set. Free and owner-scoped.

    Args:
        conversation_id: The lead's row UUID (``id`` from ``list_conversations``).
        status: One of ``new``, ``seen``, ``engaged``, ``dismissed``.
    """
    from excalibur_mcp.tools import conversations as conversations_tools

    return await conversations_tools.set_status(
        npub, conversation_id=conversation_id, status=status,
    )


@tool
@runtime.paid_tool(capability_uuid("list_conversation_queries"), catch_errors=True)
async def list_conversation_queries(
    npub: PatronNpub = "",
) -> dict:
    """List your saved conversation queries with their last-run watermarks.
    Free and owner-scoped. Returns ``{queries:[…]}``."""
    from excalibur_mcp.tools import conversations as conversations_tools

    return await conversations_tools.list_queries(npub)


@tool
@runtime.paid_tool(capability_uuid("save_conversation_query"), catch_errors=True)
async def save_conversation_query(
    name: str = "",
    query: str = "",
    query_id: str = "",
    weights: dict | None = None,
    safe_defaults: bool | None = None,
    channel: str = "",
    npub: PatronNpub = "",
) -> dict:
    """Save a named search clause to run with ``find_conversations``. Omit
    ``query_id`` to create; pass it to update in place — only the fields you pass
    change, and a changed ``query`` or ``channel`` resets the last-run watermark.
    ``channel`` defaults to ``nostr`` on create. ``weights`` holds only the
    scoring values you override. At most 50 saved queries per npub; names are
    unique per npub. Free and owner-scoped. Returns
    ``{"success": true, "query": …}``.

    Args:
        name: The query's name, up to 120 characters and unique among your
            queries. Required on create; blank on update keeps it.
        query: The X search clause, up to 463 characters, with no ``?``
            operator. Required on create; blank on update keeps it.
        query_id: UUID of the query to update; blank creates a new one.
        weights: Scoring overrides to store, an object whose keys are any of
            ``need``, ``replies``, ``band``, ``spam``, ``reply``,
            ``replies_min``, ``followers_min``, ``followers_max``,
            ``decay_hours`` with integer values; null keeps the current ones.
        safe_defaults: ``true`` appends X's safe-default filters when the query
            runs; null keeps the current value (and means ``true`` on create).
        channel: ``nostr`` or ``x``. Blank means ``nostr`` on create and keeps
            the stored channel on update.
    """
    from excalibur_mcp.tools import conversations as conversations_tools

    return await conversations_tools.save_query(
        npub, query_id=query_id, name=name, query=query, weights=weights,
        safe_defaults=safe_defaults, channel=channel,
    )


@tool
@runtime.paid_tool(capability_uuid("delete_conversation_query"), catch_errors=True)
async def delete_conversation_query(
    query_id: str,
    npub: PatronNpub = "",
) -> dict:
    """Delete one of your saved conversation queries. The leads it found are
    kept (its runs become ad-hoc runs). Free and owner-scoped.

    Args:
        query_id: The saved query's UUID.
    """
    from excalibur_mcp.tools import conversations as conversations_tools

    return await conversations_tools.delete_query(npub, query_id=query_id)


@tool
@runtime.paid_tool(capability_uuid("purge_conversation_query"), catch_errors=True)
async def purge_conversation_query(
    query_id: str,
    npub: PatronNpub = "",
) -> dict:
    """Forget a saved query's leads that X no longer shows: those not seen in
    the last 7 days. Engaged leads stay, and so does a lead another search also
    found. Free and owner-scoped. Returns ``{purged, days}``.

    Args:
        query_id: The saved query's UUID.
    """
    from excalibur_mcp.tools import conversations as conversations_tools

    return await conversations_tools.purge_query(npub, query_id=query_id)


# ---------------------------------------------------------------------------
# Writing Voice — npub-scoped singleton, priceable, proof-gated
# ---------------------------------------------------------------------------


@tool
@runtime.paid_tool(capability_uuid("get_voice"), catch_errors=True)
async def get_voice(
    npub: PatronNpub = "",
) -> dict:
    """Read your saved writing Voice — a profile blurb plus a list of "banned
    construction" chips (``{text, on}``) the editor passes to
    ``refine_post_region``. Owner-scoped; priced by the operator's pricing model
    (use ``check_price``). When you have not saved a Voice yet this returns an
    empty one (``{"voice": {"profile": "", "bans": []}}``) so the editor can seed
    its own defaults, not an error."""
    from excalibur_mcp.tools import voices as voices_tools

    return await voices_tools.get(npub)


@tool
@runtime.paid_tool(capability_uuid("save_voice"), catch_errors=True)
async def save_voice(
    profile: str = "",
    bans: list | None = None,
    link_tags: dict | None = None,
    npub: PatronNpub = "",
) -> dict:
    """Save your writing Voice (replaces the previous one — it is a per-npub
    singleton). ``profile`` is free text. ``bans`` is a list of ``{text, on}``
    objects: ``text`` is the construction to avoid, ``on`` whether it is an active
    constraint. Blank/duplicate entries are dropped server-side. Owner-scoped;
    priced by the operator's pricing model (use ``check_price``). Returns
    ``{"success": true, "voice": {...}}``.

    Args:
        profile: Free-text description of your writing voice, up to 4000
            characters.
        bans: Up to 200 ``{"text": str, "on": bool}`` objects, each ``text`` up
            to 200 characters; null saves an empty list.
        link_tags: Shop-link tagging, ``{"on": bool, "hosts": [hostname, ...]}``.
            When on, every link to one of ``hosts`` in a post the scheduler sends
            gains ``utm_source`` (x or nostr), ``utm_medium=social``,
            ``utm_campaign`` (the post's id) and ``utm_content`` (the sent copy's
            id). Empty ``hosts`` means the operator's default shop hosts. Null
            keeps the saved setting; never saved, tagging is on for the defaults.
            One post opts out with ``"utm": false`` at the top of its ``doc``.
    """
    from excalibur_mcp.tools import voices as voices_tools

    return await voices_tools.save(npub, profile=profile, bans=bans, link_tags=link_tags)


# ---------------------------------------------------------------------------
# FE-direct refine (TaxSort tactic)
# ---------------------------------------------------------------------------


@tool
@runtime.paid_tool(capability_uuid("refine_post_region"), catch_errors=True)
async def refine_post_region(
    region: str,
    full_text: str = "",
    instruction: str = "",
    voice: str = "",
    bans: str = "",
    npub: PatronNpub = "",
) -> dict:
    """Refine a flagged region of a post with an LLM — server-side.

    The operator's LLM key stays in the vault and never leaves the
    server. Send the flagged ``region``, the surrounding ``full_text``, an
    optional ``instruction`` (what to change), and the editor's ``voice``
    profile + ``bans`` (JSON array or comma list of banned constructions).
    Returns ``{"success": true, "suggestions": [...3 strings...]}``.

    Paid: the AI cost is metered as a tollbooth fare. The fare is refunded if
    no LLM key is configured or the upstream call returns nothing.

    Args:
        region: The flagged span to rewrite.
        full_text: The whole tweet, for context.
        instruction: What the editor wants changed (optional).
        voice: Voice-profile text fed to the model (optional).
        bans: Banned constructions — JSON array or comma-separated (optional).
    """
    tool_id = capability_uuid("refine_post_region")
    if not region.strip():
        await runtime.rollback_debit(tool_id, npub)
        return {"success": False, "error_code": "tool_input_invalid", "error": "region is required."}

    # Situated read: an unreadable vault is not an unconfigured operator.
    creds, cred_situation = await runtime._load_vault_creds(
        runtime.operator_credential_service,
    )
    key = creds.get("llm_api_key", "")
    if cred_situation:
        await runtime.rollback_debit(tool_id, npub)
        return {
            "success": False,
            "error_code": cred_situation,
            "message": (
                "Refine is briefly unavailable — this service could not read its "
                "own configuration just now. Try again shortly. No fare was charged."
            ),
        }
    if not key:
        await runtime.rollback_debit(tool_id, npub)
        return {
            "success": False,
            "error_code": "operator_llm_unconfigured",
            "message": (
                "Refine is unavailable — the operator hasn't configured an "
                "LLM key yet. No fare was charged."
            ),
        }

    ban_list: list[str] = []
    if bans:
        try:
            parsed = json.loads(bans)
            if isinstance(parsed, list):
                ban_list = [str(b) for b in parsed if str(b).strip()]
        except (json.JSONDecodeError, TypeError):
            ban_list = [b.strip() for b in bans.split(",") if b.strip()]

    from excalibur_mcp.refine import refine_region
    try:
        suggestions = await refine_region(
            api_key=key, region=region, full_text=full_text or region,
            instruction=instruction, voice=voice, bans=ban_list,
        )
    except Exception as exc:
        await runtime.rollback_debit(tool_id, npub)
        logger.warning("refine_post_region upstream failed: %s: %s", type(exc).__name__, exc)
        # An empty provider account used to read here as "try again shortly",
        # which is advice that can never come true and which told the operator
        # nothing. Curate it the way the dynamic-block path does, and wake the
        # operator when the cause is theirs to fix.
        situation = _llm_situation_from_exception(
            exc,
            fallback_code="llm_upstream_error",
            fallback_message="The refine request failed upstream — your fare was "
                             "refunded. Try again shortly.",
        )
        if not situation.transient:
            await _alert_operator_provider_down(situation, capability="refine a post region")
        return {
            "success": False,
            "error_code": situation.error_code,
            "message": situation.message,
        }

    if not suggestions:
        await runtime.rollback_debit(tool_id, npub)
        return {
            "success": False,
            "error_code": "llm_no_output",
            "message": "No suggestions came back — your fare was refunded.",
        }

    return {"success": True, "suggestions": suggestions}


def _parse_str_list(raw: str) -> list[str]:
    """Parse a tool string arg into a clean list — JSON array first, else
    comma-separated. Used for bans and web_fetch allowed_domains."""
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return [str(x).strip() for x in parsed if str(x).strip()]
    except (json.JSONDecodeError, TypeError):
        pass
    return [x.strip() for x in raw.split(",") if x.strip()]


@tool
@runtime.paid_tool(capability_uuid("resolve_dynamic_block"), catch_errors=True)
async def resolve_dynamic_block(
    prompt: str,
    context: str = "",
    voice: str = "",
    bans: str = "",
    allowed_domains: str = "",
    max_fetches: int = 5,
    runtime_limit_seconds: Annotated[int, Field(
        # Tool metadata is a contract, so the stated range has to be the range actually
        # enforced. Hardcoding "900" here would keep advertising a ceiling the operator
        # had already reconfigured, and a caller that believed it would silently
        # under-ask.
        description="Author's time budget for this block in seconds "
                    f"(60–{get_settings().resolve_block_budget_max_s}). "
                    "Bounds how long the job may run AND sets the poll cadence; "
                    "the operator may price it ad valorem.",
    )] = 210,
    npub: PatronNpub = "",
) -> dict:
    """Start resolving a dynamic post block with an LLM — returns a CLAIM CHECK.

    A dynamic block's ``prompt`` is run by the model (with web search + web fetch for
    live data) and woven into the surrounding post ``context`` in the author's
    ``voice``. The author's instruction governs length — there is no character cap
    (X supports long-form posts). The operator's LLM key stays in the vault
    and never leaves the server.

    Because that work (paginated fetches + generation) can outlast a client
    timeout, this returns immediately with a **claim check** instead of the text:
    ``{"success": true, "claim_check": "...", "status": "pending",
    "poll_after_seconds": N}``. Redeem it with the free companion
    ``fetch_dynamic_block(claim_check)`` until ``status == "done"`` (then read
    ``result.text``). (The scheduler resolves blocks directly server-side at fire
    time and does not use this tool.)

    Paid: the AI cost is metered as a tollbooth fare on THIS start call, refunded
    if no LLM key is configured or the job ultimately fails.

    Args:
        prompt: The dynamic block's prompt to run.
        context: The surrounding composed post (may contain the ⟨HERE⟩ marker).
        voice: Voice-profile text fed to the model (optional).
        bans: Banned constructions — JSON array or comma-separated (optional).
        allowed_domains: Author allowlist for web_fetch — JSON array or
            comma-separated. Blank = fetch any URL the prompt references.
        max_fetches: Author budget for web lookups (search + fetch), 1..25.
        runtime_limit_seconds: Author's time budget (clamped to the operator's
            configured block ceiling; see config.resolve_block_budget_max_s). Sets the
            job's runtime ceiling and the poll cadence (first poll ~75% of it),
            and is available to the operator's pricing model for ad-valorem fares.
    """
    tool_id = capability_uuid("resolve_dynamic_block")
    if not prompt.strip():
        await runtime.rollback_debit(tool_id, npub)
        return {"success": False, "error_code": "tool_input_invalid", "error": "prompt is required."}

    # Fast-fail before spinning a job: no operator key → refund, don't start.
    # Situated read: an unreadable vault is not an unconfigured operator.
    creds, cred_situation = await runtime._load_vault_creds(
        runtime.operator_credential_service,
    )
    key = creds.get("llm_api_key", "")
    if cred_situation:
        await runtime.rollback_debit(tool_id, npub)
        return {
            "success": False,
            "error_code": cred_situation,
            "message": (
                "Dynamic blocks are briefly unavailable — this service could not "
                "read its own configuration just now. Try again shortly. No fare "
                "was charged."
            ),
        }
    if not key:
        await runtime.rollback_debit(tool_id, npub)
        return {
            "success": False,
            "error_code": "operator_llm_unconfigured",
            "message": (
                "Dynamic blocks are unavailable — the operator hasn't configured "
                "an LLM key yet. No fare was charged."
            ),
        }

    # Fast-fail on a definitively-down AI provider (almost always an unfunded
    # provider account). The funding refusal is instant upstream, but the async job
    # only runs when polled — so without this the patron waits ~90s to learn the
    # provider is out of funds. A cheap synchronous probe returns "aborted, fee
    # refunded" in ~1s instead, and DMs the operator to "feed me". A 400 "credit
    # balance too low" bills nothing. Transient blips (429/5xx) fall through to
    # the real attempt; a probe transport error never blocks it.
    try:
        from excalibur_mcp.resolve import preflight_llm

        probe = await preflight_llm(key)
    except Exception:  # noqa: BLE001 — the probe is an optimization, not a gate
        probe = None
    if probe is not None:
        status, body = probe
        situation = _resolve_failure_situation(status, llm_error_message(body))
        if not situation.transient:
            await runtime.rollback_debit(tool_id, npub)
            await _alert_operator_provider_down(situation)
            return {
                "success": False,
                "status": "error",
                "error_code": situation.error_code,
                "message": (
                    f"{situation.message} {situation.next_steps}".strip()
                    if situation.next_steps
                    else situation.message
                ),
                "next_steps": situation.next_steps,
                "transient": situation.transient,
                "refunded": True,
            }

    # Author's declared time budget bounds both the runtime ceiling and the poll
    # cadence (passed as expected_seconds so the first poll waits ~75% of it).
    # The ceiling is the innermost configured ring, not a literal — see config.py.
    budget = max(60, min(int(runtime_limit_seconds or 210),
                         get_settings().resolve_block_budget_max_s))

    # Kick the slow resolve into a background job and hand back a claim check.
    # Params are persisted in Neon — never the API key (the runner loads it).
    return await runtime.start_async_job(
        "resolve_dynamic_block",
        npub,
        {
            "npub": npub,
            "prompt": prompt,
            "context": context,
            "voice": voice,
            "bans": _parse_str_list(bans),
            "allowed_domains": _parse_str_list(allowed_domains),
            "max_fetches": max_fetches,
            "runtime_limit_seconds": budget,
        },
        tool_id=tool_id,
        max_runtime_seconds=budget,
        result_ttl_seconds=900,
        expected_seconds=budget,
    )


@tool
@runtime.paid_tool(capability_uuid("fetch_dynamic_block"), catch_errors=True)
async def fetch_dynamic_block(
    claim_check: str,
    npub: PatronNpub = "",
) -> dict:
    """Redeem a ``resolve_dynamic_block`` claim check (free, proof-gated).

    Poll this with the ``claim_check`` from ``resolve_dynamic_block`` until
    ``status == "done"`` (the resolved fragment is ``result.text``). While the
    job runs it returns ``{"status": "running", "poll_after_seconds": N}``; on
    failure ``{"status": "error", ...}`` (the start fare is refunded); an unknown
    or aged-out claim returns ``{"status": "expired", ...}``. Owner-scoped — only
    the npub that started the job can redeem it. Also acts as the watchdog: a
    stalled job is re-kicked when polled.

    Args:
        claim_check: The ``claim_check`` string ``resolve_dynamic_block`` returned.
    """
    return await runtime.fetch_async_job(claim_check, npub)


def _llm_situation_from_exception(
    exc: Exception, *, fallback_code: str, fallback_message: str,
) -> AsyncJobSituation:
    """Curate a raised provider error into a situation.

    An ``HTTPStatusError`` still carries the status and body the wheel classifies
    best from; anything else (transport, client library) leaves only the exception
    text, which the wheel also reads. Either way the patron gets curated copy —
    the raw upstream body never reaches them.
    """
    status: int | None = None
    message = str(exc)
    response = getattr(exc, "response", None)
    if response is not None:
        status = getattr(response, "status_code", None)
        try:
            message = llm_error_message(response.json()) or message
        except Exception:  # noqa: BLE001 — a non-JSON body still carries a status
            pass
    return llm_failure_situation(
        status=status,
        message=message,
        fallback_code=fallback_code,
        fallback_message=fallback_message,
    )


def _resolve_failure_situation(status: int | None, upstream_msg: str) -> AsyncJobSituation:
    """Curate a non-2xx provider response into a frontend-facing situation.

    The raw status + body stay operator-side (Prefect run logs / wheel logs). The
    patron's frontend gets only a machine ``error_code`` (to branch UX), safe human
    copy, and a ``transient`` flag.

    The provider-specific reading lives in the wheel, which knows that different
    providers announce an empty account differently — a lab as a 400 naming the
    credit balance, a model router as a 402 reading "Insufficient credits". This
    module only supplies the fallback wording for a failure the wheel can't name,
    because "the dynamic block" is language only eXcalibur can use.
    """
    return llm_failure_situation(
        status=status,
        message=upstream_msg,
        fallback_code="dynamic_block_unresolved",
        fallback_message="The dynamic block couldn't be resolved right now. "
                         "No fare was charged.",
    )


def _empty_result_situation() -> AsyncJobSituation:
    """A 2xx that yielded no usable text — the prompt likely needs adjusting."""
    return AsyncJobSituation(
        error_code="dynamic_block_empty",
        message="The AI returned no usable text for this block. No fare was charged.",
        next_steps="Try rewording the block's prompt, then resolve again.",
        transient=True,
    )


async def _alert_operator_provider_down(
    situation: AsyncJobSituation, capability: str = "resolve dynamic post blocks",
) -> None:
    """Plead with the operator's human (a self-DM Pricing Studio shows) that an AI
    capability is down because the provider rejected the call, almost always an
    unfunded provider account. ``capability`` names what the patron was denied.

    Only definitive (non-transient) provider-down situations reach here; a
    transient blip is not a funding problem. The SDK's plea is fire-and-forget
    and repeats at most twice a day per cause.
    """
    await pleas.llm_down(runtime, situation.error_code, capability)


async def _resolve_dynamic_runner(
    npub: str = "",
    prompt: str = "",
    context: str = "",
    voice: str = "",
    bans: list | None = None,
    allowed_domains: list | None = None,
    max_fetches: int = 5,
    runtime_limit_seconds: int = 0,
    **_,
) -> dict:
    """Background job runner for ``resolve_dynamic_block`` (in-process path).

    Loads the operator's vaulted LLM key (never stored in the job params)
    and resolves the fragment via the shared ``resolve_block`` core — the same
    code the scheduler calls directly. On failure it raises an ``AsyncJobSituation``
    so the wheel refunds AND the frontend gets a curated reason. Registered at
    import so any fresh container can resume an orphaned job when it's next
    polled — and so ModalExecutor can spawn THIS function detached, unchanged.
    """
    import httpx

    # This runner executes INSIDE the Modal container, where the vault is
    # rediscovered over Nostr on every cold start — so "could not read" is the
    # likeliest failure here, and it must not be reported as "not configured".
    creds, cred_situation = await runtime._load_vault_creds(
        runtime.operator_credential_service,
    )
    key = creds.get("llm_api_key", "")
    if cred_situation:
        raise RuntimeError(
            f"could not read the operator credential vault: {cred_situation}",
        )
    if not key:
        raise RuntimeError("operator llm_api_key not configured")

    from excalibur_mcp.resolve import clamp_fetches, resolve_block

    try:
        text = await resolve_block(
            api_key=key, prompt=prompt, context=context, voice=voice,
            bans=bans or [], allowed_domains=allowed_domains or [],
            max_fetches=clamp_fetches(max_fetches),
            timeout_seconds=runtime_limit_seconds,
        )
    except httpx.HTTPStatusError as exc:
        msg = ""
        try:
            msg = llm_error_message(exc.response.json())
        except Exception:
            pass
        raise _resolve_failure_situation(exc.response.status_code, msg) from exc
    except ValueError as exc:  # resolve_block raises on empty/unusable output
        raise _empty_result_situation() from exc
    return {"text": text}


runtime.register_job_runner("resolve_dynamic_block", _resolve_dynamic_runner)


async def _resolve_post_body_runner(npub: str = "", post_id: str = "") -> dict:
    """Build one post's body — the slow half, run as a background job.

    Posting is no longer a background job at all: the scheduler does it inline
    because it takes milliseconds. This is the only part that needs to outlive a
    request, and it is the part that can be handed to detached compute, since its
    work is bounded by the author's runtimeLimit rather than by the ledger, the
    vault, or X.
    """
    from excalibur_mcp.resolver import resolve_one

    return await resolve_one(runtime, post_id)


runtime.register_job_runner("resolve_post_body", _resolve_post_body_runner)


# The closure/spec path is gone (tollbooth-dpyc 0.82.0). `_resolve_build_closure`
# baked a fully-formed provider request into a sealed job spec, and
# `_resolve_shape_result` interpreted the flow's raw HTTP response back into a
# domain result — both existed only because a generic Prefect flow could not run
# this module's code. ModalExecutor spawns `_resolve_dynamic_runner` itself, so
# the runner registered above is the whole story and there is nothing to seal,
# nothing to shape and no second code path to keep in step with the first.

# ---------------------------------------------------------------------------
# Scheduler entrypoint — operator-only (restricted). Triggered by the
# Cloudflare Worker cron, which holds the operator's long-lived proof_token.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Post-metrics harvest + derived reach analytics
# ---------------------------------------------------------------------------


@tool
@runtime.paid_tool(capability_uuid("harvest_metrics"), catch_errors=True)
async def harvest_metrics(
    npub: PatronNpub = "",
    requeue_dead_id: Annotated[
        str,
        Field(description="Optional dead-letter job UUID to requeue before the sweep."),
    ] = "",
    channel: str = "",
) -> dict:
    """Operator-only: one cadence-aware metrics harvest sweep.

    Drains due ``metrics_harvest_job`` rows (t+15m … t+28d), fetches X
    ``non_public_metrics`` / ``organic_metrics`` under each patron's OAuth
    context, and appends ``post_metrics_snapshot`` rows. A missed cadence is
    permanent data loss — failed jobs retry up to 5 attempts then land in the
    dead-letter queue; pass ``requeue_dead_id`` to retry one. Also runs as
    phase 3 of every ``process_scheduled_posts`` tick.
    """
    from excalibur_mcp.tools import metrics as metrics_tools

    return await metrics_tools.harvest(
        runtime,
        capability_uuid("harvest_metrics"),
        npub=npub,
        requeue_dead_id=requeue_dead_id or "",
        channel=channel or "",
    )


@tool
@runtime.paid_tool(capability_uuid("get_post_metrics"), catch_errors=True)
async def get_post_metrics(
    post_id: Annotated[str, Field(description="The post UUID whose snapshot series to return.")],
    npub: PatronNpub = "",
    channel: str = "",
) -> dict:
    """Patron: raw metrics snapshot series for one owned post.

    Returns the append-only ``post_metrics_snapshot`` rows (impressions, likes,
    clicks, cadence_key, t_offset, link_placement, snippet_ids) ordered by
    capture time. Empty when the post has not been harvested yet.
    """
    from excalibur_mcp.tools import metrics as metrics_tools

    return await metrics_tools.get_post_metrics(
        runtime,
        capability_uuid("get_post_metrics"),
        post_id=post_id,
        npub=npub,
        channel=channel or "",
    )


@tool
@runtime.paid_tool(capability_uuid("post_performance"), catch_errors=True)
async def post_performance(
    npub: PatronNpub = "",
    channel: str = "",
) -> dict:
    """Patron: derived reach scores across your harvested post corpus.

    Computes escape velocity (t+15m vs rolling median), breakout ratio
    (final reach ÷ rolling-median final reach; suppressed below 5 posts),
    link-placement cohort medians, and snippet/voice attribution from the
    durable snapshot store — signals that come from owning the curve, not
    proxying a single X endpoint.
    """
    from excalibur_mcp.tools import metrics as metrics_tools

    return await metrics_tools.post_performance(
        runtime,
        capability_uuid("post_performance"),
        npub=npub,
        channel=channel or "",
    )


@tool
@runtime.paid_tool(capability_uuid("post_performance_infographic"), catch_errors=True)
async def post_performance_infographic(
    npub: PatronNpub = "",
    channel: str = "",
) -> dict:
    """Patron: SVG infographic of post performance (gold-steel theme).

    Mirrors ``account_statement_infographic`` — a dark-themed SVG of corpus
    size, median t+15m impressions, top posts, and link-placement cohorts.
    """
    from excalibur_mcp.tools import metrics as metrics_tools

    return await metrics_tools.post_performance_infographic(
        runtime,
        capability_uuid("post_performance_infographic"),
        npub=npub,
        channel=channel or "",
    )


@tool
@runtime.paid_tool(capability_uuid("process_scheduled_posts"), catch_errors=True)
async def process_scheduled_posts(
    npub: PatronNpub = "",
) -> dict:
    """Launch a publisher for every due post (operator-only).

    Selects ``scheduled`` posts whose ``publish_at`` has arrived, claims each
    atomically, and starts one background publisher per post. It does NOT
    publish: composing content, billing the owner, posting to X and recording the
    outcome all belong to the publisher, which runs on the async job queue and so
    may take the minutes a dynamic block needs. This call returns as soon as the
    work is dispatched — expect it to be fast even when the publishing itself is
    slow, and read per-post outcomes from ``get_scheduler_log`` or the post rows.

    Requires the operator's npub proof; the trigger itself is free. Returns
    ``{kind: "tick", processed, launched, contended}``.
    """
    from excalibur_mcp.scheduler import process_due_posts

    return await process_due_posts(runtime)


@tool
@runtime.paid_tool(capability_uuid("get_scheduler_log"), catch_errors=True)
async def get_scheduler_log(
    npub: PatronNpub = "",
    limit: Annotated[int, Field(description="How many recent runs to return (1..100).")] = 25,
) -> dict:
    """Read recent scheduler-tick outcomes.

    Each ``process_scheduled_posts`` run — fired by the Cloudflare cron Worker or
    a manual trigger — records its summary. This surfaces them so the FE debug
    log can show what the Worker is doing: the per-tick heartbeat (proof it ran)
    and per-post outcomes (posted / skip+error reasons like
    ``insufficient_balance`` or ``oauth_token_expired``).

    Owner-scoped: the operator sees every tick in full; any other proven patron
    sees the global heartbeat (``processed`` count + ``run_at``) plus only the
    per-post entries for THEIR OWN posts. Free; npub proof required. Returns
    ``{runs:[{run_at, summary}], scope}``.
    """
    from excalibur_mcp.db import scheduler_runs

    operator = runtime.operator_npub()
    runs = await scheduler_runs.list_runs(limit)
    scoped = scheduler_runs.scope_runs(runs, npub, operator)
    return {"runs": scoped, "scope": "operator" if npub == operator else "owner"}


@tool
@runtime.paid_tool(capability_uuid("scheduler_pending"), catch_errors=True)
async def scheduler_pending(
    npub: PatronNpub = "",
) -> dict:
    """What is the scheduled-post cron Worker waiting on? (operator-only).

    When the Worker's authorization lapses it DMs the operator a challenge
    phrase and parks. This returns that pending phrase so the operator can match
    it against the DM before approving in Studio — the Device-Grant second
    surface for a headless actor. The phrase lives only in the Worker's KV (an
    impostor can't inject it); we read it AS the operator (a request signed
    with the operator key, NIP-98), so the human never signs anything in the
    browser.

    ``restricted``: gated to the operator npub, free. Never returns the active
    session token. Returns ``{phase, code, reason, requestedAt}`` — ``phase`` is
    ``pending`` / ``active`` / ``idle``, or ``unavailable`` if the Worker can't
    be reached.
    """
    import httpx
    from tollbooth.identity_proof import sign_request

    # Signed as the operator for this one request (method, URL, empty body), so
    # it authorizes reading the pending view and nothing else.
    url = f"{get_settings().scheduler_worker_url.rstrip('/')}/pending"
    signed = sign_request(runtime._get_nsec(), method="GET", url=url, body=b"")
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get(url, headers={"Authorization": signed})
        if resp.status_code != 200:
            return {"phase": "unavailable", "status": resp.status_code}
        return resp.json()
    except (httpx.HTTPError, ValueError):
        # Worker unreachable or non-JSON — a calm "unavailable", never an alarm.
        return {"phase": "unavailable"}


@tool
@runtime.paid_tool(capability_uuid("scheduler_status"), catch_errors=True)
async def scheduler_status(
    npub: PatronNpub = "",
) -> dict:
    """The scheduler's configuration and current status (free; any proven patron).

    Relays the cron Worker's public ``/status`` — cadence, version, renewal
    window, and current authorization phase (``pending`` / ``active`` / ``idle``,
    no challenge phrase) — and adds the operator npub it acts for. No secrets:
    the pending phrase (operator-only) is ``scheduler_pending``; the per-tick
    traffic log is ``get_scheduler_log``. Returns the merged config, or
    ``{worker: "unavailable"}`` merged in if the Worker can't be reached.
    """
    import httpx

    settings = get_settings()
    # The budget rings, served rather than duplicated. The editor needs the block
    # ceiling to bound its input and the FE's scheduler view needs the lease to decide
    # whether a `resolving` row is still alive; both used to carry hand-copied literals
    # that drifted the moment either was retuned here. Derived values only — no secrets,
    # and this tool is already free to any proven patron.
    out: dict = {
        "operator_npub": runtime.operator_npub(),
        "resolve_budgets": {
            "block_max_seconds": settings.resolve_block_budget_max_s,
            "job_attempt_seconds": settings.resolve_job_attempt_s,
            "lease_seconds": settings.resolve_lease_s,
            "runner_timeout_seconds": settings.resolve_runner_timeout_s,
            "lead_seconds": settings.resolve_lead_s,
        },
    }
    url = f"{settings.scheduler_worker_url.rstrip('/')}/status"
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get(url)
        if resp.status_code == 200:
            out.update(resp.json())
        else:
            out["worker"] = "unavailable"
    except (httpx.HTTPError, ValueError):
        out["worker"] = "unavailable"
    return out


@tool
@runtime.paid_tool(capability_uuid("scheduler_check_now"), catch_errors=True)
async def scheduler_check_now(
    npub: PatronNpub = "",
) -> dict:
    """Ask the scheduler to check for the operator's approval now (free; any proven patron).

    Calls the Worker's ``/tick`` and waits for its answer: it collects a
    pending proof reply (completing the operator's authorization), or
    re-requests one that can no longer complete. It posts nothing; the next
    ~30-minute run posts what is due. Use it right after the operator approves
    in Studio so nobody waits for the next run.

    Deliberately NOT operator-only. Approving is the operator's act; noticing
    that they approved is anyone's, and a patron watching a parked scheduler is
    often the one who notices first. The poke carries no authority — it cannot
    approve anything, only ask the Worker to look. The challenge phrase stays
    operator-gated (``scheduler_pending``).

    Returns ``{started, message}``: ``message`` is the Worker's own line
    ("Approved. …", "Awaiting operator reply … (no reply yet)", or why the
    request could not complete). ``scheduler_status`` shows the same result
    as ``lastCheck``. ``started`` is false if the Worker couldn't be reached.
    """
    import httpx

    url = f"{get_settings().scheduler_worker_url.rstrip('/')}/tick"
    try:
        # Collecting a reply drains a relay and calls this MCP back, so it
        # takes tens of seconds, not the minutes a posting run can.
        async with httpx.AsyncClient(timeout=90) as client:
            resp = await client.get(url)
    except httpx.HTTPError:
        return {"started": False, "message": "The scheduler could not be reached."}
    try:
        body = resp.json()
    except ValueError:
        body = {}
    return {
        "started": resp.status_code == 200 and bool(body.get("started")),
        "message": str(body.get("message") or "")[:400],
    }


@tool
@runtime.paid_tool(capability_uuid("scheduler_reissue"), catch_errors=True)
async def scheduler_reissue(
    npub: PatronNpub = "",
) -> dict:
    """Send the scheduler's proof request again, now (operator-only).

    For a pending request that is not going to complete — the reply went to an
    older DM, or ``scheduler_pending`` shows a last check that says the request
    was replaced or expired. The Worker drops it and DMs a fresh one straight
    away instead of waiting out its hour. Approve the NEWEST DM in Studio, then
    ``scheduler_check_now``.

    A request signed as the operator (NIP-98), like ``scheduler_pending``, so
    the browser signs nothing. An
    already-authorized scheduler is left alone. ``restricted``: gated to the
    operator npub, free. Returns ``{success, phase, requestedAt, message}``.
    """
    import httpx
    from tollbooth.identity_proof import sign_request

    url = f"{get_settings().scheduler_worker_url.rstrip('/')}/reissue"
    signed = sign_request(runtime._get_nsec(), method="POST", url=url, body=b"")
    try:
        # Long enough for the Worker to open a courier channel: it publishes the
        # challenge and reads it back before answering.
        async with httpx.AsyncClient(timeout=45) as client:
            resp = await client.post(url, headers={"Authorization": signed})
        body = resp.json()
    except (httpx.HTTPError, ValueError):
        return {
            "success": False,
            "error_code": "scheduler_unavailable",
            "error": "The scheduler could not be reached — try again shortly.",
        }
    if resp.status_code != 200:
        return {
            "success": False,
            "error_code": "scheduler_refused",
            "error": f"The scheduler did not re-issue: {body.get('error', resp.status_code)}.",
        }
    return {"success": True, **body}


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main() -> None:
    """Entry point for the eXcalibur MCP server."""
    from tollbooth import validate_operator_tools

    missing = validate_operator_tools(mcp, "excalibur")
    if missing:
        import sys

        print(f"\u26a0 Missing base-catalog tools: {', '.join(missing)}", file=sys.stderr)
    mcp.run()


if __name__ == "__main__":
    main()

# deploy-nudge: tollbooth-dpyc 0.68.0 (Device-Grant verify_at accepted by request_npub_proof)
