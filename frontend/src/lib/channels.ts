// The channel registry — one typed descriptor per place a post can go.
//
// A post is composed once and published to whichever channels the patron turns
// on: Nostr (signed by the patron's own Nostr agent) and X today; Telegram,
// Bluesky and others later. Everything channel-shaped in the UI — the Channels
// page cards, the composer's chips, the Profile summary — is driven from
// CHANNELS, so adding a channel is adding one descriptor, not new plumbing.
//
// The doc shapes mirror src/excalibur_mcp/nostr_post.py exactly:
//   doc.channels = { x: boolean, nostr: boolean }   (absent = legacy X-only)
//   doc.nostr    = { kind: 1 | 30023, title?, summary?, hashtags?, image?,
//                    imeta?, canonical_url?, d?, teaser? }

export type ChannelId = "nostr" | "x";

/** Where a post goes. Same keys and meaning as the backend's Channels. */
export type ChannelSelection = Record<ChannelId, boolean>;

export type NostrKind = 1 | 30023;

/** A post's Nostr presentation (doc.nostr). */
export interface NostrOptions {
  kind: NostrKind;
  title?: string;
  summary?: string;
  hashtags?: string[];
  image?: string;
  imeta?: Record<string, string>;
  canonical_url?: string;
  d?: string;
  teaser?: string;
}

export type ChannelState = "loading" | "connected" | "warning" | "disconnected" | "unknown";

/** A channel's live connection, as the patron sees it. */
export interface ChannelStatus {
  state: ChannelState;
  /** The connected identity, e.g. "you-agent@yourdomain.com", "npub1abc…xyz" or "@handle". */
  identity: string;
}

export interface ChannelDescriptor {
  id: ChannelId;
  /** Brand name, never translated. */
  label: string;
  /** Tailwind accent classes for the channel's icon tile. */
  accent: string;
}

/** Ordered Nostr first, then X. */
export const CHANNELS: readonly ChannelDescriptor[] = [
  { id: "nostr", label: "Nostr", accent: "bg-violet-500/15 text-violet-500 dark:text-violet-300" },
  { id: "x", label: "X", accent: "bg-stone-900/10 text-stone-800 dark:bg-zinc-100/10 dark:text-zinc-100" },
];

export const CHANNEL_IDS: readonly ChannelId[] = CHANNELS.map((c) => c.id);

export type ChannelStatuses = Record<ChannelId, ChannelStatus>;

export const LOADING_STATUSES: ChannelStatuses = {
  nostr: { state: "loading", identity: "" },
  x: { state: "loading", identity: "" },
};

/** A channel can be posted to when it is connected (a warning still posts). */
export function isUsable(status: ChannelStatus | undefined): boolean {
  return status?.state === "connected" || status?.state === "warning";
}

export function anyEnabled(sel: ChannelSelection): boolean {
  return CHANNEL_IDS.some((id) => sel[id]);
}

export function enabledChannels(sel: ChannelSelection): ChannelId[] {
  return CHANNEL_IDS.filter((id) => sel[id]);
}

/**
 * The `list_posts` `channels` argument for a multi-select filter. None selected
 * or every channel selected means no filter (show all). A strict subset is
 * comma-joined, matching the status filter's include-set encoding.
 */
export function channelsFilterParam(selected: ReadonlySet<ChannelId>): string | undefined {
  if (selected.size === 0 || selected.size === CHANNEL_IDS.length) return undefined;
  return CHANNEL_IDS.filter((id) => selected.has(id)).join(",");
}

// ── doc.channels / doc.nostr ─────────────────────────────────────────────

function asObject(doc: unknown): Record<string, unknown> | null {
  if (doc && typeof doc === "object" && !Array.isArray(doc)) return doc as Record<string, unknown>;
  if (typeof doc === "string") {
    try {
      const parsed = JSON.parse(doc);
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
    } catch {
      return null;
    }
  }
  return null;
}

/** The legacy meaning of a doc with no channels: X only. */
export const LEGACY_CHANNELS: ChannelSelection = { x: true, nostr: false };

/**
 * The channels a stored doc asks for, or null when it names none (a legacy
 * post, which the backend treats as X-only) or names them malformed.
 */
export function channelsFromDoc(doc: unknown): ChannelSelection | null {
  const raw = asObject(doc)?.channels;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  if (Object.keys(obj).some((k) => k !== "x" && k !== "nostr")) return null;
  const x = obj.x ?? false;
  const nostr = obj.nostr ?? false;
  if (typeof x !== "boolean" || typeof nostr !== "boolean" || !(x || nostr)) return null;
  return { x, nostr };
}

const NOSTR_KEYS = ["kind", "title", "summary", "hashtags", "image", "imeta", "canonical_url", "d", "teaser"] as const;

/** The doc's Nostr presentation, normalized; defaults to a kind-1 note. */
export function nostrOptionsFromDoc(doc: unknown): NostrOptions {
  const raw = asObject(doc)?.nostr;
  const out: NostrOptions = { kind: 1 };
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return out;
  const obj = raw as Record<string, unknown>;
  if (obj.kind === 30023) out.kind = 30023;
  for (const k of ["title", "summary", "image", "canonical_url", "d", "teaser"] as const) {
    const v = obj[k];
    if (typeof v === "string" && v.trim()) out[k] = v;
  }
  if (Array.isArray(obj.hashtags)) {
    const tags = cleanHashtags(obj.hashtags.filter((t): t is string => typeof t === "string"));
    if (tags.length) out.hashtags = tags;
  }
  if (obj.imeta && typeof obj.imeta === "object" && !Array.isArray(obj.imeta)) {
    const imeta: Record<string, string> = {};
    for (const [k, v] of Object.entries(obj.imeta as Record<string, unknown>)) {
      if (typeof v === "string" && v.trim()) imeta[k] = v;
    }
    if (imeta.url) out.imeta = imeta;
  }
  return out;
}

/** Hashtags as the backend stores them: no leading '#', lowercased, unique, ≤10. */
export function cleanHashtags(tags: readonly string[]): string[] {
  const out: string[] = [];
  for (const tag of tags) {
    const cleaned = tag.trim().replace(/^#+/, "").trim().toLowerCase();
    if (cleaned && !/\s/.test(cleaned) && !out.includes(cleaned)) out.push(cleaned);
  }
  return out.slice(0, 10);
}

/** Split a typed hashtag field ("#bitcoin, sound money") into clean hashtags. */
export function parseHashtagInput(text: string): string[] {
  return cleanHashtags(text.split(/[,\s]+/));
}

/**
 * doc.nostr as stored: only known keys, trimmed, and nothing empty. A plain
 * kind-1 note with no extras stores nothing (undefined), keeping docs small.
 */
export function serializeNostrOptions(opts: NostrOptions): Record<string, unknown> | undefined {
  const out: Record<string, unknown> = {};
  if (opts.kind === 30023) out.kind = 30023;
  for (const k of ["title", "summary", "image", "canonical_url", "d", "teaser"] as const) {
    const v = opts[k]?.trim();
    if (v) out[k] = v;
  }
  const tags = cleanHashtags(opts.hashtags ?? []);
  if (tags.length) out.hashtags = tags;
  if (opts.imeta && typeof opts.imeta.url === "string" && opts.imeta.url.trim()) {
    out.imeta = { ...opts.imeta };
  }
  return Object.keys(out).length ? out : undefined;
}

/**
 * Add channels (and Nostr options) to a serialized doc. Unknown keys already on
 * the doc are kept. doc.nostr is kept even when Nostr is off, so turning it
 * back on restores the format.
 */
export function withChannels<T extends object>(
  doc: T,
  sel: ChannelSelection,
  nostr: NostrOptions,
): T & { channels: ChannelSelection; nostr?: Record<string, unknown> } {
  const out = { ...doc, channels: { x: !!sel.x, nostr: !!sel.nostr } } as T & {
    channels: ChannelSelection;
    nostr?: Record<string, unknown>;
  };
  const opts = serializeNostrOptions(nostr);
  if (opts) out.nostr = opts;
  else delete out.nostr;
  return out;
}

export { NOSTR_KEYS };

// ── per-patron default channels ──────────────────────────────────────────

export interface PreferenceStore {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

const PREF_KEY = (npub: string) => `excalibur:channel-defaults:${npub}`;

function browserStore(): PreferenceStore | null {
  try {
    return typeof localStorage === "undefined" ? null : localStorage;
  } catch {
    return null;
  }
}

/** The patron's saved default channels for new posts, or null if never set. */
export function loadDefaultChannels(npub: string, store: PreferenceStore | null = browserStore()): ChannelSelection | null {
  if (!npub || !store) return null;
  try {
    const raw = store.getItem(PREF_KEY(npub));
    if (!raw) return null;
    const obj = JSON.parse(raw) as Record<string, unknown>;
    const sel = { x: obj.x === true, nostr: obj.nostr === true };
    return anyEnabled(sel) ? sel : null;
  } catch {
    return null;
  }
}

export function saveDefaultChannels(npub: string, sel: ChannelSelection, store: PreferenceStore | null = browserStore()): void {
  if (!npub || !store || !anyEnabled(sel)) return;
  try {
    store.setItem(PREF_KEY(npub), JSON.stringify({ x: !!sel.x, nostr: !!sel.nostr }));
  } catch {
    /* storage disabled — the preference is a convenience */
  }
}

/**
 * Channels a brand-new post starts with. Never forces X on:
 *   1. the patron's saved default, as saved;
 *   2. else Nostr, when the Nostr agent is provisioned;
 *   3. else X, only when X is the one connected channel;
 *   4. else Nostr (nothing connected yet — the chip links to Channels).
 */
export function defaultChannelsForNewPost(
  saved: ChannelSelection | null,
  statuses: Partial<Record<ChannelId, ChannelStatus>>,
): ChannelSelection {
  if (saved && anyEnabled(saved)) return { x: !!saved.x, nostr: !!saved.nostr };
  if (isUsable(statuses.nostr)) return { x: false, nostr: true };
  if (isUsable(statuses.x)) return { x: true, nostr: false };
  return { x: false, nostr: true };
}

/**
 * The channels the composer opens with: a stored doc's own channels; a stored
 * doc without channels keeps its legacy X-only meaning; a new post takes the
 * patron's default.
 */
export function initialChannels(opts: {
  isNew: boolean;
  doc: unknown;
  saved: ChannelSelection | null;
  statuses: Partial<Record<ChannelId, ChannelStatus>>;
}): ChannelSelection {
  const stored = channelsFromDoc(opts.doc);
  if (stored) return stored;
  if (!opts.isNew) return { ...LEGACY_CHANNELS };
  return defaultChannelsForNewPost(opts.saved, opts.statuses);
}

/** Shorten an npub or hex key for display: "npub1abc…wxyz". */
export function shortenKey(key: string, head = 10, tail = 6): string {
  if (!key) return "";
  return key.length <= head + tail + 1 ? key : `${key.slice(0, head)}…${key.slice(-tail)}`;
}

/** A link a person can open for a Nostr event pointer. */
export function nostrLink(pointer: string): string {
  const raw = pointer.trim();
  if (!raw) return "";
  if (raw.startsWith("https://njump.me/")) return raw;
  return `https://njump.me/${raw.replace(/^\/+/, "")}`;
}

/** Public Nostr page for a sent post: article naddr first, else the event id. */
export function nostrPostUrl(row: {
  nostr_naddr?: string | null;
  nostr_event_id?: string | null;
  native_id?: string | null;
}): string {
  const pointer = String(row.nostr_naddr || row.nostr_event_id || row.native_id || "").trim();
  return pointer ? nostrLink(pointer) : "";
}

/** Public X status URL from a stored tweet id. */
export function xStatusUrl(tweetId: string | null | undefined): string {
  const id = String(tweetId || "").trim();
  return id ? `https://x.com/i/status/${id}` : "";
}
