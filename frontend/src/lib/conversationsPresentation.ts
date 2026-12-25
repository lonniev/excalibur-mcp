// Pure presentation rules for the Leads page — no React, no network.
//
// A lead's score is a sum of named signals the server already computed; the
// page only decides how loudly to show it and which glyph each signal gets.

import type { ConversationStatus } from "./mcp";
import type { MessageKey } from "../i18n/en.ts";
import { tr } from "../i18n/index.ts";

/// X caps a recent-search query at 512 characters; the server appends the
/// parentheses, the safe defaults and `-from:<own id>` (≤ 20 digits), which is
/// what the clause budget leaves out. Mirrors conversation_scoring.MAX_CLAUSE.
export const MAX_CLAUSE = 512 - (2 + 1 + "-is:retweet lang:en".length + 1 + "-from:".length + 20);

/// X's length for a plain post. Weighted characters (URLs count 23, some
/// scripts count double) are X's business; the server enforces 280 too.
export const REPLY_MAX = 280;
export const NOSTR_REPLY_MAX = 5000;

export function replyCharsLeft(text: string, max = REPLY_MAX): number {
  return max - Array.from(text.trim()).length;
}

const HEX64 = /^[0-9a-f]{64}$/i;
const NJUMP = "https://njump.me/";

export type LeadLinkRow = {
  channel?: string | null;
  url?: string | null;
  nevent?: string | null;
  native_id?: string | null;
  conversation_id?: string | null;
  tweet_id?: string | null;
  author_npub?: string | null;
  author_url?: string | null;
  reply_url?: string | null;
  reply_native_id?: string | null;
};

export function leadChannel(row: LeadLinkRow): "nostr" | "x" {
  if (row.channel === "nostr") return "nostr";
  if (row.channel === "x") return "x";
  if (row.author_npub) return "nostr";
  const native = String(row.native_id || row.conversation_id || "");
  if (HEX64.test(native) && !row.tweet_id) return "nostr";
  return "x";
}

function njumpUrl(pointer: string): string {
  const raw = pointer.trim();
  if (!raw) return "";
  if (raw.startsWith(NJUMP)) return raw;
  return `${NJUMP}${raw.replace(/^\/+/, "")}`;
}

function isXHost(url: string): boolean {
  try {
    const host = new URL(url).hostname.toLowerCase();
    return host === "x.com" || host.endsWith(".x.com") || host === "twitter.com" || host.endsWith(".twitter.com");
  } catch {
    return /(?:^|\/\/|\.)(?:x|twitter)\.com\b/i.test(url);
  }
}

function nostrPointer(row: LeadLinkRow): string {
  return String(row.nevent || row.native_id || row.conversation_id || "").trim();
}

/// The public page a person opens to read the lead. Nostr always lands on
/// njump.me; X keeps the server-built status URL.
export function leadOpenUrl(row: LeadLinkRow): string {
  if (leadChannel(row) === "nostr") {
    if (row.url && row.url.startsWith(NJUMP) && !isXHost(row.url)) return row.url;
    const pointer = nostrPointer(row);
    return pointer ? njumpUrl(pointer) : "";
  }
  if (row.url && !row.url.startsWith(NJUMP)) return row.url;
  return row.tweet_id ? `https://x.com/i/status/${row.tweet_id}` : (row.url ?? "");
}

/// Nostr authors open on njump.me/<npub>. X authors keep the lead's post URL.
export function leadAuthorUrl(row: LeadLinkRow): string {
  if (leadChannel(row) === "nostr") {
    if (row.author_url && row.author_url.startsWith(NJUMP) && !isXHost(row.author_url)) return row.author_url;
    if (row.author_npub) return njumpUrl(row.author_npub);
    return leadOpenUrl(row);
  }
  return leadOpenUrl(row);
}

/// The patron's posted reply, rewritten onto njump.me when the lead is Nostr.
export function leadReplyUrl(row: LeadLinkRow): string | null {
  if (leadChannel(row) === "nostr") {
    if (row.reply_url && row.reply_url.startsWith(NJUMP) && !isXHost(row.reply_url)) return row.reply_url;
    if (row.reply_native_id) return njumpUrl(row.reply_native_id);
    return null;
  }
  return row.reply_url ?? null;
}

export function leadOpenLabel(row: LeadLinkRow): MessageKey {
  return leadChannel(row) === "nostr" ? "ui.conversationsPage.openOnNostr" : "ui.conversationsPage.openOnX";
}

/// X's web composer, prefilled as a reply. The patron presses Post inside X —
/// the only route X leaves open for a reply into a stranger's thread on a
/// self-serve API tier (since 2026-02-23 the API allows a reply only where the
/// author already mentioned or quoted you).
export function replyIntentUrl(tweetId: string, text: string): string {
  const q = new URLSearchParams({ in_reply_to: tweetId, text });
  return `https://x.com/intent/post?${q.toString()}`;
}

export function searchChannelOf(selected: ReadonlySet<string>): "nostr" | "x" {
  if (selected.size === 1 && selected.has("x")) return "x";
  return "nostr";
}

export function queryChannelOf(channel?: string | null): "nostr" | "x" {
  return channel === "x" ? "x" : "nostr";
}

/// True when the query bar no longer matches the saved row it was loaded from.
export function savedQueryDirty(
  saved: { query: string; channel?: string | null },
  text: string,
  channel: "nostr" | "x",
): boolean {
  return saved.query.trim() !== text.trim() || queryChannelOf(saved.channel) !== channel;
}

export function listChannelOf(selected: ReadonlySet<string>): "nostr" | "x" | "all" {
  if (selected.size === 1 && selected.has("nostr")) return "nostr";
  if (selected.size === 1 && selected.has("x")) return "x";
  return "all";
}

export const STATUSES: readonly ConversationStatus[] = ["new", "seen", "engaged", "dismissed"];

/// What the lead table shows: every lead, everything one saved query has
/// found (with the leads its latest run found marked), or one search's
/// results.
export type LeadsView =
  | { kind: "all" }
  | { kind: "query"; queryId: string; runId?: string }
  | { kind: "run"; runId: string; label: string };

export const ALL_LEADS: LeadsView = { kind: "all" };

/// The working list hides what is done; a search's own results show it all.
export function viewStatuses(view: LeadsView): ConversationStatus[] {
  return view.kind === "all" ? ["new", "seen"] : [...STATUSES];
}

/// The saved queries that found a lead, by name; "ad hoc" when none did.
export function sourceNames(ids: readonly string[], queries: readonly { id: string; name: string }[]): string {
  const names = ids.map((id) => queries.find((q) => q.id === id)?.name).filter((n): n is string => !!n);
  return names.length ? names.join(", ") : tr("lib.conversationsPresentation.adHoc");
}

export type ScoreTone = "hot" | "warm" | "cool";

/// 60+ is a question worth answering today; 30+ is worth a look; below that
/// the row is kept for the record (a penalty may have buried a real ask).
export function scoreTone(score: number): ScoreTone {
  if (score >= 60) return "hot";
  if (score >= 30) return "warm";
  return "cool";
}

/// Signal → short glyph title. Icons live in the page; this is the vocabulary.
const SIGNAL_TITLES: Readonly<Record<string, MessageKey>> = {
  need: "lib.conversationsPresentation.signal.need",
  thread: "lib.conversationsPresentation.signal.thread",
  reachable: "lib.conversationsPresentation.signal.reachable",
  spam: "lib.conversationsPresentation.signal.spam",
  reply: "lib.conversationsPresentation.signal.reply",
  aged: "lib.conversationsPresentation.signal.aged",
  topic: "lib.conversationsPresentation.signal.topic",
  zaps: "lib.conversationsPresentation.signal.zaps",
  trust: "lib.conversationsPresentation.signal.trust",
  bot: "lib.conversationsPresentation.signal.bot",
};

/// A signal's title in the language on screen; an unknown signal shows as its id.
export function signalTitle(signal: string): string {
  const key = SIGNAL_TITLES[signal];
  return key ? tr(key) : signal;
}

/// Tally rows per status for the filter chips, in display order.
export function statusCounts(
  rows: ReadonlyArray<{ status: ConversationStatus }>,
): Record<ConversationStatus, number> {
  const out: Record<ConversationStatus, number> = { new: 0, seen: 0, engaged: 0, dismissed: 0 };
  for (const r of rows) out[r.status] += 1;
  return out;
}

/// A compact follower count: 12345 → "12.3k", 980 → "980", null → "—".
export function compactCount(n: number | null | undefined): string {
  if (n === null || n === undefined) return "—";
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1).replace(/\.0$/, "")}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1).replace(/\.0$/, "")}k`;
  return String(n);
}

// ─── Scoring weights — the editor's vocabulary ──────────────────────────────

/// Mirror of the server's DEFAULT_WEIGHTS (conversation_scoring.py). The
/// server stores only what a patron changed, so the editor shows these merged
/// and sends back the diff.
export const DEFAULT_WEIGHTS: Readonly<Record<string, number>> = {
  need: 40,
  replies: 20,
  band: 15,
  spam: -30,
  reply: -20,
  replies_min: 3,
  followers_min: 200,
  followers_max: 20000,
  decay_hours: 72,
};

export interface WeightField {
  key: string;
  /** Catalog keys, read with `t` / `tr` when shown. */
  label: MessageKey;
  hint: MessageKey;
  min: number;
  max: number;
}

/// Display order and bounds (bounds mirror the server's _WEIGHT_BOUNDS).
export const WEIGHT_FIELDS: readonly WeightField[] = [
  { key: "need", label: "lib.conversationsPresentation.weight.need", hint: "lib.conversationsPresentation.weight.needHint", min: -100, max: 100 },
  { key: "replies", label: "lib.conversationsPresentation.weight.replies", hint: "lib.conversationsPresentation.weight.repliesHint", min: -100, max: 100 },
  { key: "replies_min", label: "lib.conversationsPresentation.weight.repliesMin", hint: "lib.conversationsPresentation.weight.repliesMinHint", min: 0, max: 1000 },
  { key: "band", label: "lib.conversationsPresentation.weight.band", hint: "lib.conversationsPresentation.weight.bandHint", min: -100, max: 100 },
  { key: "followers_min", label: "lib.conversationsPresentation.weight.followersMin", hint: "lib.conversationsPresentation.weight.followersHint", min: 0, max: 10_000_000 },
  { key: "followers_max", label: "lib.conversationsPresentation.weight.followersMax", hint: "lib.conversationsPresentation.weight.followersHint", min: 0, max: 10_000_000 },
  { key: "spam", label: "lib.conversationsPresentation.weight.spam", hint: "lib.conversationsPresentation.weight.spamHint", min: -100, max: 100 },
  { key: "reply", label: "lib.conversationsPresentation.weight.reply", hint: "lib.conversationsPresentation.weight.replyHint", min: -100, max: 100 },
  { key: "decay_hours", label: "lib.conversationsPresentation.weight.decayHours", hint: "lib.conversationsPresentation.weight.decayHoursHint", min: 1, max: 168 },
];

/// Merge stored overrides over the defaults for display.
export function mergedWeights(overrides: Record<string, number> | null | undefined): Record<string, number> {
  return { ...DEFAULT_WEIGHTS, ...(overrides ?? {}) };
}

/// The overrides to send: every key whose value differs from the default.
export function weightOverrides(values: Record<string, number>): Record<string, number> {
  const out: Record<string, number> = {};
  for (const f of WEIGHT_FIELDS) {
    const v = values[f.key];
    if (Number.isInteger(v) && v !== DEFAULT_WEIGHTS[f.key]) out[f.key] = v;
  }
  return out;
}

/// Client-side mirror of the server's bounds, so the form can refuse before a
/// round trip. Returns the first problem, or null.
export function weightsProblem(values: Record<string, number>): string | null {
  for (const f of WEIGHT_FIELDS) {
    const v = values[f.key];
    if (!Number.isInteger(v)) return tr("lib.conversationsPresentation.notWhole", { label: tr(f.label) });
    if (v < f.min || v > f.max) return tr("lib.conversationsPresentation.outOfRange", { label: tr(f.label), min: f.min, max: f.max });
  }
  if (values.followers_min > values.followers_max) return tr("lib.conversationsPresentation.bandInverted");
  return null;
}

/// Neon hands back Postgres text — `2026-10-04 19:21:02.344888+00` — which
/// `Date.parse` refuses on two counts: the space, and a two-digit offset.
export function normalizePgTimestamp(value: string): string {
  return value.trim().replace(" ", "T").replace(/([+-]\d{2})$/, "$1:00");
}

/// "2 min ago" style for the catalog's last-run column; null → "never".
export function lastRunLabel(iso: string | null | undefined, postsRead: number | null | undefined, now = Date.now()): string {
  if (!iso) return tr("lib.conversationsPresentation.never");
  const t = Date.parse(normalizePgTimestamp(iso));
  if (Number.isNaN(t)) return "—";
  const mins = Math.max(0, Math.round((now - t) / 60_000));
  const when = mins < 1 ? tr("lib.conversationsPresentation.justNow")
    : mins < 60 ? tr("lib.conversationsPresentation.minAgo", { n: mins })
    : mins < 60 * 48 ? tr("lib.conversationsPresentation.hAgo", { n: Math.round(mins / 60) })
    : tr("lib.conversationsPresentation.dAgo", { n: Math.round(mins / 1440) });
  return postsRead === null || postsRead === undefined ? when : tr("lib.conversationsPresentation.whenRead", { when, n: postsRead });
}

/// The one-line summary shown after a run.
export function runSummary(r: {
  posts_read?: number; new?: number; refreshed?: number; truncated_reason?: string | null;
}): string {
  const read = r.posts_read ?? 0;
  const fresh = r.new ?? 0;
  const seen = r.refreshed ?? 0;
  let s = tr("lib.conversationsPresentation.runSummary", { read, fresh, seen });
  if (r.truncated_reason === "rate_limited") s += tr("lib.conversationsPresentation.rateLimited");
  else if (r.truncated_reason === "max_posts") s += tr("lib.conversationsPresentation.maxPosts");
  return s;
}
