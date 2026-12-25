/**
 * eXcalibur's own tools, called through @tollbooth-dpyc/web.
 *
 * The client core is the package's: the one MCP connection, the npub/proof
 * envelope (a fresh kind-27235 inline proof when this tab holds a session key
 * for the signed-in npub, else the cached DM proof), the proof-bounce signal,
 * the identity storage and the standard tools (balance, top-up, payment,
 * statement, proof status, profile). What stays here is eXcalibur's alone:
 *
 *   - posts, snippets, the writing Voice, metrics and performance;
 *   - the X OAuth dance and the X-connection reading;
 *   - dynamic blocks (the claim-check resolve) and region refinement;
 *   - the scheduler: its status, log, pending request and operator controls.
 *
 * The standard tools (service_status, check_balance, session_status, the
 * operator readiness probes, coupons) and their types come from the package.
 */

import {
  callTool,
  getStoredNpub,
  sessionStatus,
  type SortDir,
  type UpstreamOAuth,
} from "@tollbooth-dpyc/web";
import { tr } from "../i18n/index.ts";

// ─── Posts CRUD (paid) ───────────────────────────────────────────────────

export interface PostSummary {
  post_id: string;
  status: string;
  // Optional human label; the list falls back to `excerpt` (first body line)
  // when it's blank.
  title?: string;
  excerpt: string;
  publish_at: string | null;
  updated_at: string | null;
  tweet_url?: string | null;
  nostr_event_id?: string | null;
  nostr_naddr?: string | null;
  // Set when the scheduler last successfully fired this post (even a recurring
  // post that then rescheduled to its next date). Pairs with tweet_url.
  last_sent_at?: string | null;
  // Set when the scheduler TRIED to fire a scheduled post but held it back —
  // the reason (insufficient_balance / oauth_token_expired / x_api_error / …)
  // and when. The post stays scheduled and retries on the next due tick.
  last_attempt_at?: string | null;
  last_attempt_reason?: string | null;
  // The evidence behind that reason, stamped on the post row itself — so the
  // real cause survives even when the audit-ring row doesn't.
  last_attempt_detail?: string | null;
  // True when the post carries a recurrence cadence (the live recurring template).
  is_recurring?: boolean;
  // The cadence itself and when it stops: the calendar lays the coming
  // occurrences on the month from these.
  recurrence?: Recurrence | null;
  cease_at?: string | null;
  // True when the post's doc holds at least one dynamic (prompt-driven) block —
  // distinguishes a live template from a frozen static snapshot.
  has_dynamic?: boolean;
  // Set on a sent occurrence → the id of the recurring template it fired from.
  template_id?: string | null;
  // Blocks that went out as the author's FALLBACK instead of the post they wrote,
  // with the reason resolution gave up. A degraded send still reads "Sent" — the
  // tweet did go out — so without this the list showed a healthy green pill and
  // the only way to notice was to open the post and recognise the fallback
  // wording. One reason per block; empty on a clean send.
  fell_back?: { reason?: string | null; budget_s?: number | null }[];
  // Destined-or-sent channel membership. Absent doc.channels is X-only; sent
  // posts also count tweet_url / Nostr event evidence.
  channels?: { x: boolean; nostr: boolean };
}

export interface ListPostsResult {
  posts?: PostSummary[];
  total?: number;
  page?: number;
  page_size?: number;
  error?: string;
}

/// Server-side sorted + offset-paginated post list (the Journal-tab model).
/// `sortCol` ∈ created|updated|status|scheduled. Returns `{posts, total, page,
/// page_size}`.
export interface ListFilterOpts {
  search?: string;
  dateFrom?: string;
  dateTo?: string;
  dateField?: string;
  /** Local wall hour 0–23 of last_sent_at (Performance ToD deep-link #506). */
  sentHour?: number;
  /** IANA zone for sentHour (must match the chart's zone). */
  timeZone?: string;
  /** One channel or a comma-separated set (`x`, `nostr`). Blank lists every channel. */
  channels?: string;
}

export async function listPosts(
  opts: { status?: string; sortCol?: string; sortDir?: SortDir; page?: number; pageSize?: number; templateId?: string } & ListFilterOpts = {},
): Promise<ListPostsResult> {
  const args: Record<string, unknown> = {
    sort_col: opts.sortCol ?? "created",
    sort_dir: opts.sortDir ?? "desc",
    page: opts.page ?? 0,
    page_size: opts.pageSize ?? 25,
  };
  if (opts.status) args.status = opts.status;
  if (opts.search) args.search = opts.search;
  if (opts.dateFrom) args.date_from = opts.dateFrom;
  if (opts.dateTo) args.date_to = opts.dateTo;
  if (opts.dateField) args.date_field = opts.dateField;
  if (opts.templateId) args.template_id = opts.templateId;
  if (opts.sentHour != null && opts.timeZone) {
    args.sent_hour = opts.sentHour;
    args.time_zone = opts.timeZone;
  }
  if (opts.channels) args.channels = opts.channels;
  return callTool<ListPostsResult>("list_posts", args);
}

export interface PostRow {
  post_id?: string;
  id?: string;
  npub?: string;
  status?: string;
  title?: string;
  doc?: unknown;
  text_cache?: string;
  publish_at?: string | null;
  recurrence?: unknown;
  cease_at?: string | null;
  last_sent_at?: string | null;
  tweet_url?: string | null;
  nostr_event_id?: string | null;
  nostr_naddr?: string | null;
  last_attempt_at?: string | null;
  last_attempt_reason?: string | null;
  last_attempt_detail?: string | null;
  // Set on a sent occurrence → the id of the recurring template it fired from.
  template_id?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
  error?: string;
}

export async function getPost(postId: string): Promise<PostRow> {
  return callTool<PostRow>("get_post", { post_id: postId });
}

export interface CreatePostResult {
  post_id?: string;
  status?: string;
  created_at?: string;
  idempotent?: boolean;
  // Soft-error fields (the tool's catch_errors returns these instead of a post_id).
  success?: boolean;
  error?: string;
  error_code?: string;
  message?: string;
}

export interface Recurrence {
  freq: "daily" | "weekdays" | "weekly" | "monthly";
  interval: number;
}

export async function createPost(opts: {
  doc: unknown;
  textCache?: string;
  status?: string;
  publishAt?: string;
  recurrence?: Recurrence;
  ceaseAt?: string;
  clientReqId?: string;
  tweetUrl?: string;
  title?: string;
}): Promise<CreatePostResult> {
  const args: Record<string, unknown> = {
    doc: opts.doc,
    text_cache: opts.textCache ?? "",
    status: opts.status ?? "draft",
  };
  if (opts.publishAt) args.publish_at = opts.publishAt;
  if (opts.recurrence) args.recurrence = opts.recurrence;
  if (opts.ceaseAt) args.cease_at = opts.ceaseAt;
  if (opts.clientReqId) args.client_req_id = opts.clientReqId;
  if (opts.tweetUrl) args.tweet_url = opts.tweetUrl;
  if (opts.title) args.title = opts.title;
  return callTool<CreatePostResult>("create_post", args);
}

export interface UpdatePostResult {
  post_id?: string;
  status?: string;
  updated_at?: string;
  idempotent?: boolean;
  // Soft-error fields (the tool's catch_errors returns these instead of a post_id).
  success?: boolean;
  error?: string;
  error_code?: string;
  message?: string;
}

export async function updatePost(opts: {
  postId: string;
  patch: Record<string, unknown>;
  textCache?: string;
  clientReqId?: string;
}): Promise<UpdatePostResult> {
  const args: Record<string, unknown> = {
    post_id: opts.postId,
    patch: opts.patch,
  };
  if (opts.textCache !== undefined) args.text_cache = opts.textCache;
  if (opts.clientReqId) args.client_req_id = opts.clientReqId;
  return callTool<UpdatePostResult>("update_post", args);
}

export interface DeletePostResult {
  post_id?: string;
  status?: string;
  prior_status?: string;
  deleted?: boolean;
  error?: string;
}

export async function deletePost(postId: string, hard = false, reason = ""): Promise<DeletePostResult> {
  return callTool<DeletePostResult>("delete_post", { post_id: postId, hard, reason });
}

// ─── Post to X (paid) ─────────────────────────────────────────────────────

export interface PostTweetResult {
  success?: boolean;
  tweet_id?: string;
  tweet_url?: string;
  text_posted?: string;
  error?: string;
  error_code?: string;
  message?: string;
}

/// Post text to X now via the operator's X credentials (paid tool). Markdown
/// is converted to Unicode server-side; already-styled text passes through.
export async function postTweet(text: string): Promise<PostTweetResult> {
  return callTool<PostTweetResult>("post_tweet", { text });
}

// ─── Post a companion Nostr note (paid) ──────────────────────────────────────

export interface PostNostrMessageResult {
  success?: boolean;
  event_id?: string;
  note_id?: string;
  accepted?: number;
  attempted?: number;
  relays?: unknown;
  error?: string;
  error_code?: string;
  message?: string;
}

/// Publish a public Nostr note (kind 1) on behalf of the proven session npub via
/// an ephemeral scribe key. The tool takes the author from the proven session;
/// do not pass a free-form author. Paid tool (npub/proof envelope injected).
export async function postNostrMessage(message: string): Promise<PostNostrMessageResult> {
  return callTool<PostNostrMessageResult>("post_nostr_message", { message });
}

// ─── Nostr agent & first-class Nostr publishing (per patron) ───────────────

export interface FirstPartyRelayStatus {
  relay?: string;
  accepted?: boolean;
  error?: string | null;
  hint?: string;
}

export interface RelayAnswer {
  relay?: string;
  ok?: boolean;
  accepted?: boolean;
  error?: string | null;
}

/// get_nostr_agent (free): the patron's Nostr agent public identity, or
/// {provisioned:false} before provision_nostr_agent has run. Never key material.
export interface NostrAgentIdentity {
  provisioned?: boolean;
  agent_npub?: string;
  agent_pubkey_hex?: string;
  nip05?: string | null;
  /// Lightning address (NIP-57 lud16) readers zap, published in the kind-0 profile.
  lud16?: string | null;
  display_name?: string | null;
  about?: string | null;
  picture?: string | null;
  relays?: string[];
  extra_relays?: string[];
  profile_event_id?: string | null;
  relay_list_event_id?: string | null;
  success?: boolean;
  error?: string;
  error_code?: string;
  message?: string;
}

export async function getNostrAgent(): Promise<NostrAgentIdentity> {
  return callTool<NostrAgentIdentity>("get_nostr_agent", {});
}

export interface ProvisionNostrAgentOpts {
  displayName?: string;
  about?: string;
  nip05?: string;
  /// Lightning address for zaps. "" clears it; omit to keep the stored one.
  lud16?: string;
  picture?: string;
  /// Extra wss:// relays; replaces the stored extras when given.
  relays?: string[];
  rotate?: boolean;
}

export interface ProvisionNostrAgentResult extends NostrAgentIdentity {
  created?: boolean;
  rotated?: boolean;
  profile?: { accepted?: number; attempted?: number; relays?: RelayAnswer[] };
  relay_list?: { accepted?: number; attempted?: number; relays?: RelayAnswer[] };
  first_party_relay?: FirstPartyRelayStatus;
  /// Live NIP-05 registration in tollbooth-dpyc.org/.well-known/nostr.json
  /// (present only when the new or previous NIP-05 is @tollbooth-dpyc.org).
  nip05_registration?: Nip05RegistrationStatus;
}

export interface Nip05RegistrationStatus {
  attempted?: boolean;
  ok?: boolean;
  action?: "register" | "clear";
  nip05?: string | null;
  conflict?: boolean;
  error?: string;
  hint?: string;
  verify_url?: string;
}

/// provision_nostr_agent (paid): mint or refresh the patron's own labeled Nostr
/// agent. An empty argument keeps the stored value, except nip05 where "" clears
/// it (omit nip05 to keep it); rotate mints a new key.
export async function provisionNostrAgent(opts: ProvisionNostrAgentOpts): Promise<ProvisionNostrAgentResult> {
  const args: Record<string, unknown> = {};
  if (opts.displayName !== undefined) args.display_name = opts.displayName;
  if (opts.about !== undefined) args.about = opts.about;
  if (opts.nip05 !== undefined) args.nip05 = opts.nip05;
  if (opts.lud16 !== undefined) args.lud16 = opts.lud16;
  if (opts.picture !== undefined) args.picture = opts.picture;
  if (opts.relays !== undefined) args.relays = opts.relays;
  if (opts.rotate) args.rotate = true;
  return callTool<ProvisionNostrAgentResult>("provision_nostr_agent", args);
}

export interface PublishNostrPostOpts {
  content: string;
  kind?: 1 | 30023;
  title?: string;
  summary?: string;
  teaser?: string;
  hashtags?: string[];
  imageUrl?: string;
  canonicalUrl?: string;
  /// Article d tag (kind 30023).
  identifier?: string;
}

export interface PublishNostrPostResult {
  success?: boolean;
  kind?: number;
  author_npub?: string;
  event_id?: string;
  nevent?: string | null;
  naddr?: string | null;
  identifier?: string;
  note?: { relays?: RelayAnswer[] };
  article?: { relays?: RelayAnswer[] };
  teaser?: { nevent?: string } | null;
  first_party_relay?: FirstPartyRelayStatus;
  error?: string;
  error_code?: string;
  message?: string;
}

/// publish_nostr_post (paid): publish a note or article signed by the patron's
/// Nostr agent. Needs nothing from X.
export async function publishNostrPost(opts: PublishNostrPostOpts): Promise<PublishNostrPostResult> {
  const args: Record<string, unknown> = { content: opts.content, kind: opts.kind ?? 1 };
  if (opts.title) args.title = opts.title;
  if (opts.summary) args.summary = opts.summary;
  if (opts.teaser) args.teaser = opts.teaser;
  if (opts.hashtags?.length) args.hashtags = opts.hashtags;
  if (opts.imageUrl) args.image_url = opts.imageUrl;
  if (opts.canonicalUrl) args.canonical_url = opts.canonicalUrl;
  if (opts.identifier) args.identifier = opts.identifier;
  return callTool<PublishNostrPostResult>("publish_nostr_post", args);
}

// ─── Refine a region (server-side; the operator's key never leaves the BE) ──

export interface RefineResult {
  success: boolean;
  suggestions?: string[];
  error?: string;
  error_code?: string;
  message?: string;
}

/// Ask the MCP to refine a flagged region. The wheel calls the model with the
/// operator's vaulted key and meters the call as a paid fare — the browser
/// never sees a key. Paid tool (npub/proof envelope injected by callTool).
export async function refinePostRegion(args: {
  region: string;
  fullText?: string;
  instruction?: string;
  voice?: string;
  bans?: string[];
}): Promise<RefineResult> {
  return callTool<RefineResult>("refine_post_region", {
    region: args.region,
    full_text: args.fullText ?? "",
    instruction: args.instruction ?? "",
    voice: args.voice ?? "",
    bans: JSON.stringify(args.bans ?? []),
  });
}

// ─── Resolve a dynamic block (server-side; operator's vaulted LLM key) ──

export interface ResolveDynamicResult {
  success: boolean;
  text?: string;
  error?: string;
  error_code?: string;
  message?: string;
  next_steps?: string;
  transient?: boolean;
}

// Claim-check shapes (mirrors optionality-mcp's async-job pattern). The start
// tool returns a claim check immediately; the free fetch companion is polled.
interface ClaimCheckStart {
  success?: boolean;
  claim_check?: string;
  poll_after_seconds?: number;
  error?: string;
  error_code?: string;
  message?: string;
}
interface ClaimFetch {
  status?: "pending" | "running" | "done" | "error" | "expired" | string;
  result?: { text?: string };
  poll_after_seconds?: number;
  error?: string;
  error_code?: string;
  message?: string;
  next_steps?: string;
  transient?: boolean;
}

const RESOLVE_MAX_WAIT_MS = 300_000; // give a heavy paginate+fetch+search resolve room
// The poll cadence is the BACKEND's call. Every claim-check response carries a
// `poll_after_seconds` — a budget-aware countdown: a long first wait sized to the
// author's declared runtime, then tightening as the deadline nears. We follow it
// verbatim so there is ONE cadence algorithm, owned server-side (no duplicate
// client backoff to drift out of sync). This fallback applies only if an older
// server omits the field.
const DEFAULT_POLL_SECONDS = 5;

/// Resolve a dynamic block's prompt server-side via the **claim-check** pattern:
/// `resolve_dynamic_block` starts a background job and returns a claim check
/// instantly (so no single request idles past the ~100s edge cap); we then poll
/// the free `fetch_dynamic_block` until it's done. The operator's vaulted key
/// never leaves the server. Paid on the start call (refunded if the job fails).
export async function resolveDynamicBlock(args: {
  prompt: string;
  context?: string;
  voice?: string;
  bans?: string[];
  allowedDomains?: string[];
  maxFetches?: number;
  runtimeLimitSeconds?: number;
}): Promise<ResolveDynamicResult> {
  // Floor only. The CEILING is the server's, and a second clamp here carrying its own
  // copy of it is how a legal budget got silently cut back to a bound this file
  // happened to still believe in.
  const budgetSeconds = Math.max(60, args.runtimeLimitSeconds ?? 210);
  const start = await callTool<ClaimCheckStart>("resolve_dynamic_block", {
    prompt: args.prompt,
    context: args.context ?? "",
    voice: args.voice ?? "",
    bans: JSON.stringify(args.bans ?? []),
    allowed_domains: JSON.stringify(args.allowedDomains ?? []),
    max_fetches: args.maxFetches ?? 5,
    runtime_limit_seconds: budgetSeconds,
  });
  if (start.success === false || !start.claim_check) {
    return { success: false, error_code: start.error_code, error: start.error, message: start.message };
  }

  const claim = start.claim_check;
  // Give the browser at least the author's budget (+ a poll/result buffer) so a
  // long block doesn't time out client-side before the job finishes.
  const deadline = Date.now() + Math.max(RESOLVE_MAX_WAIT_MS, budgetSeconds * 1000 + 60_000);
  // Probe EARLY on the first poll. The backend's budget-sized first wait (~75% of
  // the author's runtime) is right for a job that runs the full budget — but a job
  // that fails fast (e.g. the operator's AI provider is unfunded, surfaced only
  // once the job starts) would otherwise sit "resolving…" for that whole first
  // wait before the error shows. One quick probe surfaces early failures in
  // seconds; after it we honor the backend's countdown verbatim for a live job.
  let waitMs = Math.min((start.poll_after_seconds ?? DEFAULT_POLL_SECONDS) * 1000, 8_000);
  for (;;) {
    await new Promise((r) => setTimeout(r, waitMs));
    const f = await callTool<ClaimFetch>("fetch_dynamic_block", { claim_check: claim });
    if (f.status === "done") return { success: true, text: f.result?.text ?? "" };
    if (f.status === "error") {
      // Surface the curated situation: the message already explains the cause
      // ("…temporarily unavailable. No fare was charged."); append next_steps so
      // the author gets the actionable hint, and pass the structured fields
      // through (error_code/transient) for any UX that wants to branch on them.
      const base = f.error || f.message || tr("lib.mcp.resolveFailed");
      return {
        success: false,
        error_code: f.error_code,
        message: f.next_steps ? `${base} ${f.next_steps}` : base,
        next_steps: f.next_steps,
        transient: f.transient,
      };
    }
    if (f.status === "expired") return { success: false, message: f.next_steps || f.message || tr("lib.mcp.resolveExpired") };
    if (Date.now() > deadline) return { success: false, message: tr("lib.mcp.resolveTimedOut") };
    // Honor the backend's next-poll advice (its countdown tightens toward done).
    waitMs = (f.poll_after_seconds ?? DEFAULT_POLL_SECONDS) * 1000;
  }
}

// ─── X account OAuth2 (per-patron connect dance) ───────────────────────────
// post_tweet posts to the logged-in npub's OWN X account, which needs a
// per-patron OAuth2 token. The dance: begin_oauth → open authorize_url in a
// browser → check_oauth_status (poll) until status === "completed". The
// callback lands at the Tollbooth OAuth2 collector; the wheel does the token
// exchange server-side. Both tools are free but proof-gated (callTool injects).

export interface BeginOauthResult {
  success?: boolean;
  status?: string;
  authorize_url?: string;
  authorize_url_short?: string;
  message?: string;
  error?: string;
  error_code?: string;
}

export async function beginOauth(): Promise<BeginOauthResult> {
  return callTool<BeginOauthResult>("begin_oauth", {});
}

export interface OauthStatusResult {
  success?: boolean;
  status?: string; // "pending" | "completed"
  message?: string;
  error?: string;
}

export async function checkOauthStatus(): Promise<OauthStatusResult> {
  return callTool<OauthStatusResult>("check_oauth_status", {});
}

/// The X-connection reading, as a discriminated state so the UI can tell
/// "definitely not connected" from "couldn't read it right now". The wheel
/// OMITS `upstream_oauth` when there's no token, so the absence of the block is
/// NOT proof of disconnection — only `lifecycle === "ready"` makes a no-token
/// reading authoritative. A cold/warming MCP (or a transient error) is
/// `indeterminate`, never `disconnected`.
export type XConnectionState =
  | { kind: "connected"; oauth: UpstreamOAuth }
  | { kind: "disconnected" }
  | { kind: "indeterminate"; reason: string };

export async function getXConnection(): Promise<XConnectionState> {
  try {
    const r = await sessionStatus(getStoredNpub());
    if (r.upstream_oauth?.has_access_token) {
      return { kind: "connected", oauth: r.upstream_oauth };
    }
    // session_status answered. Only when the operator is "ready" is the
    // absence of a token authoritative; anything else is still warming up.
    if (r.lifecycle === "ready") {
      return { kind: "disconnected" };
    }
    return { kind: "indeterminate", reason: r.lifecycle ?? "warming_up" };
  } catch (e) {
    return { kind: "indeterminate", reason: (e as Error).message };
  }
}

/// Error codes from a paid X tool that mean "the patron must connect/reconnect
/// their X account" (vs. a transient or operator-side problem).
///
/// Membership is deliberately narrow, because offering "Connect X" is never
/// free: on a provider that rotates refresh tokens, re-authorizing to chase a
/// blip throws away a working grant. Only codes where the provider itself
/// named the authorization dead — or where there demonstrably isn't one —
/// belong here. Two near-misses that must stay OUT:
///   • oauth_refresh_unavailable — the refresh never got an answer; nobody
///     knows anything yet, and the next tick retries.
///   • oauth_token_rejected — the short-lived access token was refused; the
///     wheel has already retired its cached expiry so the next call renews.
export const OAUTH_NEEDED_CODES = new Set([
  "oauth_not_yet_authorized",
  "oauth_token_expired",
  "oauth_unavailable",
  // The grant really is dead — but killed by a renewal whose answer was lost,
  // not by expiry. Reconnecting IS the fix, so it belongs here; what changed is
  // that the message now says why, instead of blaming a clock.
  "oauth_refresh_token_lost",
  // Nothing to renew with. A reconnect helps only if the new grant carries
  // offline access, which the situation's own next_steps spell out.
  "oauth_no_refresh_token",
]);

/// Codes that LOOK like the set above and must never join it. Kept as a named
/// list rather than a comment, because every one of these has, at some point,
/// been answered with a "Connect X" button that could not possibly have helped:
/// two are operator-side faults and one is an outright unknown.
export const OAUTH_NOT_THE_PATRONS_FAULT = new Set([
  "operator_app_credentials_rejected",
  "oauth_refresh_request_malformed",
  "oauth_refresh_failed_unclassified",
]);

// ─── Snippet library (Neon-backed, npub-scoped, free + proof-gated) ────────

export interface SnippetRow {
  id: string;
  name: string;
  text: string;
  doc?: unknown;
  favorite: boolean;
  created_at?: string;
  updated_at?: string;
}

export interface ListSnippetsResult {
  success?: boolean;
  snippets?: SnippetRow[];
  total?: number;
  page?: number;
  page_size?: number;
  error?: string;
}
interface SaveSnippetResult {
  success?: boolean;
  snippet?: SnippetRow;
  error?: string;
  error_code?: string;
}
interface GetSnippetResult {
  success?: boolean;
  snippet?: SnippetRow;
  error?: string;
  error_code?: string;
}
interface DeleteSnippetResult {
  success?: boolean;
  deleted?: boolean;
  id?: string;
  error?: string;
}

/// Server-side sorted + offset-paginated snippet list (the Journal-tab model).
/// `sortCol` ∈ favorite|created|updated|name. Returns full rows (incl. `doc`)
/// so editor chiclets can insert the text directly.
export async function listSnippets(
  opts: { sortCol?: string; sortDir?: SortDir; page?: number; pageSize?: number } & ListFilterOpts = {},
): Promise<ListSnippetsResult> {
  const args: Record<string, unknown> = {
    sort_col: opts.sortCol ?? "favorite",
    sort_dir: opts.sortDir ?? "desc",
    page: opts.page ?? 0,
    page_size: opts.pageSize ?? 25,
  };
  if (opts.search) args.search = opts.search;
  if (opts.dateFrom) args.date_from = opts.dateFrom;
  if (opts.dateTo) args.date_to = opts.dateTo;
  if (opts.dateField) args.date_field = opts.dateField;
  return callTool<ListSnippetsResult>("list_snippets", args);
}

/// Read one snippet by id (full row incl. `doc`) — used when the editor opens
/// `/snippet/:id`. Mirrors `getPost`.
export async function getSnippet(id: string): Promise<SnippetRow | null> {
  const r = await callTool<GetSnippetResult>("get_snippet", { snippet_id: id });
  return r.snippet ?? null;
}

/// Create (omit id) or update (pass id) a snippet; returns the stored row.
/// `doc` is the same block/flag document a post carries.
export async function saveSnippet(opts: {
  id?: string;
  name?: string;
  text?: string;
  favorite?: boolean;
  doc?: unknown;
}): Promise<SnippetRow | null> {
  // Only send fields the caller set. On update the server leaves omitted fields
  // untouched, so a doc-only patch (toggling dynamic) keeps favorite as-is.
  const args: Record<string, unknown> = {};
  if (opts.id) args.snippet_id = opts.id;
  if (opts.name !== undefined) args.name = opts.name;
  if (opts.text !== undefined) args.text = opts.text;
  if (opts.favorite !== undefined) args.favorite = opts.favorite;
  if (opts.doc !== undefined) args.doc = opts.doc;
  const r = await callTool<SaveSnippetResult>("save_snippet", args);
  return r.snippet ?? null;
}

export async function deleteSnippet(id: string): Promise<boolean> {
  const r = await callTool<DeleteSnippetResult>("delete_snippet", { snippet_id: id });
  return r.deleted === true;
}

// ─── Conversation leads (Neon-backed, npub-scoped; the search is priced) ─────

export type ConversationStatus = "new" | "seen" | "engaged" | "dismissed";

/// One X conversation worth a look. `url` is built server-side — the browser
/// never calls X. `signals` names every scoring weight that fired.
export interface ConversationRow {
  id: string;
  /// The saved queries whose runs found this lead; empty when only ad hoc searches did.
  query_ids: string[];
  /// Whether the run named by `markRunId` found it.
  in_run?: boolean;
  query_text: string;
  conversation_id: string;
  tweet_id: string | null;
  author_id: string;
  author_username: string;
  author_followers: number | null;
  author_location: string | null;
  text: string;
  posted_at: string | null;
  reply_count: number;
  like_count: number;
  is_reply: boolean;
  has_media: boolean;
  score: number;
  signals: string[];
  status: ConversationStatus;
  found_at: string;
  last_seen_at: string;
  status_at: string | null;
  reply_tweet_id: string | null;
  replied_at: string | null;
  url: string;
  reply_url: string | null;
  channel?: "nostr" | "x";
  native_id?: string | null;
  native_thread_id?: string | null;
  nevent?: string | null;
  author_url?: string | null;
  author_npub?: string | null;
  author_nip05?: string | null;
  author_lud16?: string | null;
  reply_native_id?: string | null;
}

export interface ConversationQueryRow {
  id: string;
  name: string;
  query: string;
  weights: Record<string, number>;
  safe_defaults: boolean;
  since_id: string | null;
  since_ts?: number | null;
  last_run_at: string | null;
  last_run_posts_read: number | null;
  created_at: string;
  updated_at: string;
  channel?: "nostr" | "x";
}

export interface ListConversationsResult {
  success?: boolean;
  conversations?: ConversationRow[];
  total?: number;
  page?: number;
  page_size?: number;
  error?: string;
  error_code?: string;
}

export interface FindConversationsResult {
  success?: boolean;
  query_id?: string | null;
  run_id?: string;
  query?: string;
  effective_query?: string;
  posts_read?: number;
  pages?: number;
  new?: number;
  refreshed?: number;
  skipped_own?: number;
  skipped_dupe?: number;
  truncated_reason?: string | null;
  top?: ConversationRow[];
  error?: string;
  error_code?: string;
  message?: string;
}

interface ConversationQueriesResult {
  success?: boolean;
  queries?: ConversationQueryRow[];
  query?: ConversationQueryRow;
  deleted?: boolean;
  error?: string;
  error_code?: string;
  message?: string;
}

interface SetConversationStatusResult {
  success?: boolean;
  conversation?: ConversationRow;
  error?: string;
  error_code?: string;
}

/// Run a saved (`queryId`) or ad-hoc (`query`) search on X and store the
/// scored result. Priced: every post X returns is billed to the operator.
export async function findConversations(opts: {
  queryId?: string;
  query?: string;
  maxPosts?: number;
  channel?: "nostr" | "x";
}): Promise<FindConversationsResult> {
  const args: Record<string, unknown> = {};
  if (opts.queryId) args.query_id = opts.queryId;
  else args.query = opts.query ?? "";
  if (opts.maxPosts) args.max_posts = opts.maxPosts;
  if (opts.channel) args.channel = opts.channel;
  return callTool<FindConversationsResult>("find_conversations", args);
}

/// Server-side sorted + offset-paginated lead list (the Snippets model).
/// `queryId` narrows to every lead a saved query has found; `runId` to the
/// leads one search found. `markRunId` flags each row that run found.
/// `sortCol` ∈ score|found|seen|posted|replies|followers.
export async function listConversations(
  opts: {
    queryId?: string;
    runId?: string;
    markRunId?: string;
    statuses?: ConversationStatus[];
    minScore?: number;
    sortCol?: string;
    sortDir?: SortDir;
    page?: number;
    pageSize?: number;
    channel?: "nostr" | "x" | "all";
  } & ListFilterOpts = {},
): Promise<ListConversationsResult> {
  const args: Record<string, unknown> = {
    sort_col: opts.sortCol ?? "score",
    sort_dir: opts.sortDir ?? "desc",
    page: opts.page ?? 0,
    page_size: opts.pageSize ?? 25,
  };
  if (opts.queryId) args.query_id = opts.queryId;
  if (opts.runId) args.run_id = opts.runId;
  if (opts.markRunId) args.mark_run_id = opts.markRunId;
  if (opts.statuses?.length) args.status = opts.statuses.join(",");
  if (opts.minScore) args.min_score = opts.minScore;
  if (opts.search) args.search = opts.search;
  if (opts.dateFrom) args.date_from = opts.dateFrom;
  if (opts.dateTo) args.date_to = opts.dateTo;
  if (opts.dateField) args.date_field = opts.dateField;
  if (opts.channel && opts.channel !== "all") args.channel = opts.channel;
  return callTool<ListConversationsResult>("list_conversations", args);
}

export async function setConversationStatus(
  id: string, status: ConversationStatus,
): Promise<ConversationRow | null> {
  const r = await callTool<SetConversationStatusResult>(
    "set_conversation_status", { conversation_id: id, status },
  );
  return r.conversation ?? null;
}

export interface ReplyToConversationResult {
  success?: boolean;
  reply?: { tweet_id: string; url: string };
  conversation?: ConversationRow;
  error?: string;
  error_code?: string;
  message?: string;
}

/// Post the patron's reply into a lead's thread with their own X token; the
/// server marks the lead engaged on X's confirmation. Priced (a write to X).
export async function replyToConversation(id: string, text: string): Promise<ReplyToConversationResult> {
  return callTool<ReplyToConversationResult>("reply_to_conversation", { conversation_id: id, text });
}

export async function listConversationQueries(): Promise<ConversationQueryRow[]> {
  const r = await callTool<ConversationQueriesResult>("list_conversation_queries", {});
  return r.queries ?? [];
}

/// Create (omit id) or update (pass id) a saved query; returns the stored row
/// or the error the server named (name taken, limit reached, bad query).
export async function saveConversationQuery(opts: {
  id?: string;
  name?: string;
  query?: string;
  safeDefaults?: boolean;
  /** Scoring overrides only (the server stores what differs from its defaults). */
  weights?: Record<string, number>;
  channel?: "nostr" | "x";
}): Promise<ConversationQueriesResult> {
  const args: Record<string, unknown> = {};
  if (opts.id) args.query_id = opts.id;
  if (opts.name !== undefined) args.name = opts.name;
  if (opts.query !== undefined) args.query = opts.query;
  if (opts.safeDefaults !== undefined) args.safe_defaults = opts.safeDefaults;
  if (opts.weights !== undefined) args.weights = opts.weights;
  if (opts.channel) args.channel = opts.channel;
  return callTool<ConversationQueriesResult>("save_conversation_query", args);
}

export async function deleteConversationQuery(id: string): Promise<boolean> {
  const r = await callTool<ConversationQueriesResult>("delete_conversation_query", { query_id: id });
  return r.deleted === true;
}

/// Forget a saved query's leads X no longer shows (not seen in 7 days).
/// Engaged leads stay. Returns how many leads were deleted.
export async function purgeConversationQuery(id: string): Promise<number> {
  const r = await callTool<{ success?: boolean; purged?: number; message?: string; error?: string }>(
    "purge_conversation_query", { query_id: id },
  );
  if (r.success === false) throw new Error(r.message || r.error || tr("lib.mcp.purgeFailed"));
  return r.purged ?? 0;
}

// ─── Writing Voice (Neon-backed, npub-scoped singleton, free + proof-gated) ──

/// A ban chip: a construction to avoid, and whether it's an active constraint.
export interface VoiceBan {
  text: string;
  on: boolean;
}

/// The patron's writing Voice — one profile blurb + a list of ban chips. Mirrors
/// the BE `voice` singleton; an unsaved Voice comes back empty (not an error).
export interface VoiceData {
  profile: string;
  bans: VoiceBan[];
}

interface VoiceResult {
  success?: boolean;
  voice?: VoiceData & { updated_at?: string };
  error?: string;
  error_code?: string;
}

/// Read the patron's saved Voice. Returns `{profile:"", bans:[]}` when none has
/// been saved yet, so the caller can seed its own defaults.
export async function getVoice(): Promise<VoiceData> {
  const r = await callTool<VoiceResult>("get_voice", {});
  return { profile: r.voice?.profile ?? "", bans: r.voice?.bans ?? [] };
}

/// Save (replace) the patron's Voice — it is a per-npub singleton. Blank and
/// duplicate ban chips are dropped server-side; returns the stored Voice.
export async function saveVoice(opts: { profile: string; bans: VoiceBan[] }): Promise<VoiceData> {
  const r = await callTool<VoiceResult>("save_voice", {
    profile: opts.profile,
    bans: opts.bans,
  });
  return { profile: r.voice?.profile ?? "", bans: r.voice?.bans ?? [] };
}

// ─── Scheduler-tick audit log (operator-only) ──────────────────────────────

/// One outcome of a scheduled-post fire (per due post). Mirrors the BE summary.
export interface SchedulerOutcome {
  post_id?: string;
  reason?: string; // skip/error reason, e.g. insufficient_balance / oauth_token_expired
  // Why, in the words of whatever refused — the provider's own message, an
  // exception type, or the moment a lost token renewal killed the grant. The
  // `reason` alone is a verdict with its evidence stripped, and stripping it is
  // how five unrelated OAuth failures all read as "X access expired".
  detail?: string;
  // What the publisher settled on for this post: posted / held / paused / gone,
  // or `claim_lost_before_post` when it stood down rather than risk a duplicate.
  outcome?: string;
  next_status?: string;
  tweet_url?: string | null;
  // Present on a POSTED entry when a dynamic block didn't resolve and the
  // author's fallback text went out in its place — the tweet succeeded, but not
  // with the words that were asked for. `budget_s` is the ceiling that cut it.
  fallbacks?: { block?: number; reason?: string; budget_s?: number }[];
}
// The audit ring carries two kinds of row. A `tick` is the scheduler finding due
// posts and launching a publisher for each — it never publishes anything itself.
// A `publication` is one publisher's outcome for one post, written by the
// publisher when it finishes. Owner-scoped: a patron sees every tick's heartbeat
// with the lists narrowed to their own posts, and only their own publications.
export interface SchedulerRun {
  run_at: string;
  summary: {
    kind?: "tick" | "publication";
    // Present only while a run is open — "started" until the tick closes it.
    // A row still wearing it long after run_at is a tick that was cut off.
    status?: string;

    // --- tick rows ---
    // Which build answered this tick. A heartbeat that only says "alive" can't
    // tell you WHICH deployment is alive.
    who?: { version?: string; commit?: string; contract?: string };
    // The forecast: posts still ahead of the scheduler, and how far off the
    // soonest is. Owner-scoped before it reaches us — a patron sees their own
    // queue, the operator sees everyone's.
    upcoming?: { count?: number; next_in_minutes?: number };
    processed?: number;
    // These names must track `scheduler.process_due_posts`. A single `launched`
    // list became `posted` + `resolving` when publishing split into two phases,
    // and nothing here followed: every tick rendered as "0 launched" and the
    // Sending list derived from it was always empty — for months, including for
    // the operator. If the tick summary is renamed again, this type and the
    // readers below move with it.
    posted?: SchedulerOutcome[];
    resolving?: SchedulerOutcome[];
    contended?: SchedulerOutcome[];
    // Phase 0: posts a tick rescued from a stranded state, keyed by what was
    // done — `resumed`, `paused_unknown`, `paused_legacy`, `exhausted`.
    recovered?: Record<string, SchedulerOutcome[]>;

    // --- publication rows ---
    post_id?: string;
    owner?: string;
    outcome?: "posted" | "held" | "paused" | "gone";
    reason?: string;
    // The evidence behind `reason` — see SchedulerOutcome.detail. Absent on
    // rows written before publishers carried it.
    detail?: string;
    tweet_url?: string | null;
    fallbacks?: { block?: number; reason?: string; budget_s?: number }[];
  };
}
interface SchedulerLogResult {
  success?: boolean;
  runs?: SchedulerRun[];
  error?: string;
  error_code?: string;
}

/// Recent scheduler ticks (newest first) — what the Cloudflare cron Worker has
/// been doing. Operator-gated: only succeeds when the active npub is the
/// operator's (with proof). Quiet so the poll itself doesn't clutter the log.
export async function getSchedulerLog(limit = 25): Promise<SchedulerRun[]> {
  const r = await callTool<SchedulerLogResult>("get_scheduler_log", { limit }, { bestEffort: true });
  return r.runs ?? [];
}

/// What the cron Worker is waiting on (the Device-Grant second surface). When
/// the Worker's authorization lapses it DMs the operator a challenge phrase and
/// parks; this returns that phrase so the operator can match it against the DM.
/// Operator-gated: the MCP reads it from the Worker AS the operator, so the
/// browser signs nothing — a plain npub login is enough. Returns null when
/// there's nothing to show or the caller isn't the operator (card stays hidden).
export type SchedulerPending =
  | { phase: "pending"; code: string; reason: string; requestedAt: number; lastCheck?: SchedulerLastCheck | null }
  | { phase: "active" | "idle" | "unavailable" };

/// The Worker's last attempt to collect the operator's reply: when, and the
/// SDK's code for what came back. `error` (its prose) is the operator's only.
export interface SchedulerLastCheck {
  at: number;
  code: string;
  error?: string;
}

export interface SchedulerReissue {
  success?: boolean;
  phase?: string;
  requestedAt?: number | null;
  message?: string;
  error?: string;
  error_code?: string;
}

/// Operator-only: drop the Worker's pending request and have it DM a fresh one
/// now. For the request that is visibly never going to complete.
export async function reissueSchedulerProof(): Promise<SchedulerReissue> {
  try {
    return await callTool<SchedulerReissue>("scheduler_reissue", {}, { bestEffort: true });
  } catch (e) {
    return { success: false, error: String((e as Error)?.message ?? e) };
  }
}

export async function getSchedulerPending(): Promise<SchedulerPending | null> {
  try {
    return await callTool<SchedulerPending>("scheduler_pending", {}, { bestEffort: true });
  } catch {
    return null; // not the operator / proof lapsed / warming up → hide the card
  }
}

/// The scheduler's configuration + status (cadence, version, renewal window,
/// current authorization phase) plus the operator npub it acts for. Free +
/// proof-gated; global config, so any proven patron sees it. No challenge
/// phrase (that's getSchedulerPending, operator-only). Null on failure.
/** The server's derived resolve budget rings. Served, never mirrored: these used to be
 *  hand-copied literals here and drifted the moment the server retuned them. */
export interface ResolveBudgets {
  block_max_seconds: number;
  job_attempt_seconds: number;
  lease_seconds: number;
  runner_timeout_seconds: number;
  lead_seconds: number;
}

export interface SchedulerStatus {
  operator_npub?: string;
  version?: string;
  cadence?: string;
  resolve_budgets?: ResolveBudgets;
  // Renewal lead as a PERCENTAGE of whatever lifetime the operator granted —
  // not a fixed number of hours. How long an authorization lasts is a human's
  // choice at reply time, so a constant window silently refused to spend every
  // grant shorter than it.
  renewsAtRemainingPercent?: number;
  rerequestAfterHours?: number;
  mcpUrl?: string;
  verifyAt?: string | null;
  authorization?:
    | { phase: "pending"; reason: string; requestedAt: number; lastCheck?: SchedulerLastCheck | null }
    // `spendable` false means the Worker HOLDS a valid token but is inside its
    // renewal window, so the next tick re-requests rather than posting. Without
    // it, a Worker declining to spend a good token looked exactly like one that
    // had none.
    | { phase: "active"; expiresAt: number; grantedForMinutes: number | null; spendable: boolean }
    | { phase: "idle" };
  worker?: string; // "unavailable" when the Worker couldn't be reached
}

export async function getSchedulerStatus(): Promise<SchedulerStatus | null> {
  try {
    return await callTool<SchedulerStatus>("scheduler_status", {}, { bestEffort: true });
  } catch {
    return null;
  }
}

// Budgets are deployment configuration, not per-session state: they cannot change while
// this tab is open, so fetch once and share. Surfaces that only need a bound (the
// editor's time-budget input) should not each pay for a round trip.
let _budgetsPromise: Promise<ResolveBudgets | null> | null = null;

export function getResolveBudgets(): Promise<ResolveBudgets | null> {
  _budgetsPromise ??= getSchedulerStatus().then((s) => s?.resolve_budgets ?? null);
  return _budgetsPromise;
}

/// Ask the scheduler to check for the operator's approval now. It collects a
/// pending proof reply (completing authorization) and answers with what it
/// found; due posts go out on the next run. `message` is the scheduler's own
/// line, or "" when it could not be asked.
export async function runSchedulerCheckNow(): Promise<{ started: boolean; message: string }> {
  try {
    const r = await callTool<{ started?: boolean; message?: string }>(
      "scheduler_check_now", {}, { bestEffort: true },
    );
    return { started: !!r.started, message: r.message ?? "" };
  } catch {
    return { started: false, message: "" };
  }
}

// ─── Connected X account (for personalizing the editor preview) ────────────

export interface XProfile {
  connected?: boolean;
  username?: string;
  name?: string;
  profile_image_url?: string;
  error?: string;
  error_code?: string;
}

/// The connected X account's handle/name for the active npub (free, proof-gated).
/// Returns `{connected:false,...}` / an oauth situation when X isn't linked.
export async function getXProfile(): Promise<XProfile> {
  return callTool<XProfile>("get_x_profile", {}, { bestEffort: true });
}

// ─── Post metrics / performance ──────────────────────────────────────────

export interface MetricsSnapshot {
  snapshot_id?: string;
  captured_at?: string;
  t_offset?: number;
  cadence_key?: string;
  impressions?: number | null;
  likes?: number | null;
  replies?: number | null;
  reposts?: number | null;
  quotes?: number | null;
  bookmarks?: number | null;
  url_link_clicks?: number | null;
  user_profile_clicks?: number | null;
  link_placement?: string | null;
  snippet_ids?: string[];
  voice_id?: string | null;
  tweet_id?: string | null;
  channel?: string | null;
  native_id?: string | null;
  reactions?: number | null;
  zaps_count?: number | null;
  zaps_sats?: number | null;
}

export interface GetPostMetricsResult {
  success?: boolean;
  post_id?: string;
  snapshots?: MetricsSnapshot[];
  tweet_url?: string | null;
  note?: string;
  error?: string;
  error_code?: string;
}

export interface PerformanceSparkPoint {
  t_offset?: number;
  cadence_key?: string;
  impressions?: number | null;
  likes?: number | null;
  engagement?: number | null;
  captured_at?: string;
}

export interface PerformancePost {
  post_id: string;
  channel?: string | null;
  native_id?: string | null;
  tweet_id?: string | null;
  latest_engagement?: number | null;
  latest_reactions?: number | null;
  zaps_count?: number | null;
  zaps_sats?: number | null;
  /** Operator-authored title when set. */
  title?: string | null;
  /** Opening words of the posted text (fallback identity). */
  excerpt?: string | null;
  /** When the post went out to X. */
  last_sent_at?: string | null;
  link_placement?: string | null;
  latest_impressions?: number | null;
  latest_likes?: number | null;
  latest_replies?: number | null;
  latest_reposts?: number | null;
  quotes?: number | null;
  bookmarks?: number | null;
  url_link_clicks?: number | null;
  user_profile_clicks?: number | null;
  /** Profile clicks ÷ impressions (Tier 1 free intent proxy). */
  profile_click_rate?: number | null;
  /** Bookmarks ÷ impressions. */
  bookmark_rate?: number | null;
  /** Replies ÷ impressions, isolated from blended engagement. */
  reply_rate?: number | null;
  /** Quotes ÷ reposts. */
  quote_to_repost_ratio?: number | null;
  escape_velocity?: number | null;
  breakout_ratio?: number | null;
  sparkline?: PerformanceSparkPoint[];
}

/** One cohort bucket: median value plus how many posts contributed. */
export interface CohortBucket {
  median: number;
  n: number;
}

/** One day's follower reading (first of that UTC day). */
export interface FollowerReading {
  /** YYYY-MM-DD (UTC). */
  date: string;
  followers: number | null;
  following: number | null;
}

/** Change from the oldest reading inside 30 days to the newest. */
export interface FollowerGrowth {
  from_date: string;
  to_date: string;
  /** Real span covered — shorter than 30 until enough history exists. */
  days: number;
  delta: number;
  /** Signed fraction (0.05 = +5%). */
  percent: number | null;
}

export interface PostPerformanceResult {
  success?: boolean;
  npub?: string;
  channel?: string | null;
  follower_count?: number | null;
  following_count?: number | null;
  /** Daily follower readings, oldest first (≈90 days). */
  follower_history?: FollowerReading[];
  follower_growth_30d?: FollowerGrowth | null;
  posts?: PerformancePost[];
  cohorts?: {
    /** Median impressions + sample size by link placement. */
    link_placement?: Record<string, CohortBucket | number>;
    voice?: Record<string, number>;
    snippet?: Record<string, number>;
    /** Median impressions + sample size by UTC send hour (`"00"`…`"23"`). */
    time_of_day?: Record<string, CohortBucket | number>;
  };
  corpus?: {
    snapshot_count?: number;
    post_count?: number;
    rolling_median_t15?: number | null;
    /** Rolling median of final-reach impressions (t+28d when present, else latest). */
    rolling_median_final?: number | null;
    /** How many posts contributed a final-reach reading to the breakout baseline. */
    breakout_sample_size?: number;
    /** Minimum sample before breakout_ratio is computed (else suppressed). */
    breakout_min_sample?: number;
    /** Typical post's final reach ÷ followers. */
    views_per_follower?: number | null;
    /** Likes + replies + reposts + quotes ÷ impressions, pooled over posts. */
    engagement_rate?: number | null;
    median_engagement?: number | null;
    zaps_count?: number | null;
    zaps_sats?: number | null;
  };
  error?: string;
}

export async function getPostMetrics(postId: string): Promise<GetPostMetricsResult> {
  return callTool<GetPostMetricsResult>("get_post_metrics", { post_id: postId });
}

export async function getPostPerformance(channel = "nostr"): Promise<PostPerformanceResult> {
  return callTool<PostPerformanceResult>("post_performance", { channel });
}

export async function getPostPerformanceInfographic(channel = "nostr"): Promise<{
  success?: boolean;
  svg?: string;
  error?: string;
}> {
  return callTool("post_performance_infographic", { channel });
}
