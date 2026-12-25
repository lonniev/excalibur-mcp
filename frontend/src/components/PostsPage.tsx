import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { Plus, Search, X } from "lucide-react";
import {
  createPost, deletePost, getPost, getXConnection, listPosts, OAUTH_NEEDED_CODES,
  postTweet, updatePost,
  type PostSummary, type Recurrence, type XConnectionState,
} from "../lib/mcp";
import { uid } from "../lib/editorDoc";
import { attemptLabel } from "../lib/attemptLabel";
import { parseLocalHourParam } from "../lib/timezone";
import TweetPreviewModal from "./TweetPreviewModal";
import ReadinessBadge from "./ReadinessBadge";
import { archivePrompt, badgeLabel, nextSweepSlot, type Flip } from "../lib/readiness";
import {
  formatDateTime,
  formatHourLabel,
  localDateFilterBounds,
  type SortDir,
} from "@tollbooth-dpyc/web";
import {
  PageControls,
  QuoteScroller,
  SortHeader,
  TableFilter,
  TableShell,
  useTimezone,
} from "@tollbooth-dpyc/web/react";
import {
  actionsHeaderStyles,
  pageControlsStyles,
  sortHeaderStyles,
  tableFilterStyles,
  tableShellStyles,
  refreshStyles,
} from "../lib/packageStyles";
import { QUOTES } from "../lib/quotes";
import { quoteStyles } from "../lib/quoteStyles";
import SchedulerHealth from "./SchedulerHealth";
import { useT, WORDS, type Translate } from "../i18n";
import { Tx } from "@tollbooth-dpyc/web/react";
import SchedulerPendingCard from "./SchedulerPendingCard";
import { RefreshButton } from "@tollbooth-dpyc/web/react";
import ChannelFilter from "./ChannelFilter";
import { channelsFilterParam, nostrPostUrl, type ChannelId } from "../lib/channels";

// The status toggle-chiclets. Each is an independent include filter: toggled ON
// means "show posts with this status", OFF means "exclude them" — together they
// form a select/reject chain. `sending` is the transient state the scheduler
// stamps when it claims a due post to fire it; it's a chiclet so a claimed (or
// stuck) post is never invisible. The "all" and "none" chiclets (rendered
// separately) are actions rather than filters: one selects every status, the
// other clears them so you can pick from scratch. Default is everything
// selected — equivalent to the old unfiltered view.
const POST_STATUSES = ["draft", "scheduled", "resolving", "resolved", "sending", "paused", "sent", "archived"] as const;
const DATE_FIELDS = (t: Translate) => [
  { value: "created", label: t("ui.postsPage.dateCreated") },
  { value: "updated", label: t("ui.postsPage.dateUpdated") },
  { value: "scheduled", label: t("ui.postsPage.dateScheduled") },
  { value: "sent", label: t("ui.postsPage.datePosted") },
];
const PAGE_SIZE = 25;

// Pauses where the post MAY already be live on X. Resuming one of these is the
// one click in this UI that can publish a duplicate, so it gets the opposite
// advice from every other pause: check the timeline before acting, don't fix
// anything at the provider.
const UNCONFIRMED_SEND = ["x_post_outcome_unknown", "sending_orphaned_pre_split"];

// Material Design action glyphs (Apache-2.0), inlined as `currentColor` paths
// so each button's hover color flows straight through — one concept, one icon.
const ICONS = {
  // content_copy
  duplicate: "M16 1H4c-1.1 0-2 .9-2 2v14h2V3h12V1zm3 4H8c-1.1 0-2 .9-2 2v14c0 1.1.9 2 2 2h11c1.1 0 2-.9 2-2V7c0-1.1-.9-2-2-2zm0 16H8V7h11v14z",
  // repeat
  repost: "M7 7h10v3l4-4-4-4v3H5v6h2V7zm10 10H7v-3l-4 4 4 4v-3h12v-6h-2v4z",
  // archive
  archive: "M20.54 5.23l-1.39-1.68C18.88 3.21 18.47 3 18 3H6c-.47 0-.88.21-1.16.55L3.46 5.23C3.17 5.57 3 6.02 3 6.5V19c0 1.1.9 2 2 2h14c1.1 0 2-.9 2-2V6.5c0-.48-.17-.93-.46-1.27zM12 17.5L6.5 12H10v-2h4v2h3.5L12 17.5zM5.12 5l.81-1h12l.94 1H5.12z",
  // delete
  delete: "M6 19c0 1.1.9 2 2 2h8c1.1 0 2-.9 2-2V7H6v12zM19 4h-3.5l-1-1h-5l-1 1H5v2h14V4z",
  // visibility (peek at the posted tweet)
  visibility: "M12 4.5C7 4.5 2.73 7.61 1 12c1.73 4.39 6 7.5 11 7.5s9.27-3.11 11-7.5c-1.73-4.39-6-7.5-11-7.5zM12 17c-2.76 0-5-2.24-5-5s2.24-5 5-5 5 2.24 5 5-2.24 5-5 5zm0-8c-1.66 0-3 1.34-3 3s1.34 3 3 3 3-1.34 3-3-1.34-3-3-3z",
};

/// One row-action icon button. Muted by default; `hover` supplies the accent on
/// hover. `busy` pulses the glyph and disables the click while in flight (the
/// old text affordance showed "…" — the pulse reads the same, without a layout
/// shift). Keeps a `title`/`aria-label` so the action name survives the icon.
function ActionIcon({
  path, title, onClick, hover, busy = false,
}: {
  path: string;
  title: string;
  onClick: (e: React.MouseEvent) => void;
  hover: string;
  busy?: boolean;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={busy}
      title={title}
      aria-label={title}
      className={`p-1 rounded-sm text-stone-400 dark:text-zinc-500 transition-colors disabled:cursor-not-allowed ${hover}`}
    >
      <svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" className={busy ? "animate-pulse" : ""} aria-hidden>
        <path d={path} />
      </svg>
    </button>
  );
}

/// The include/exclude control on a filter chiclet — a real checkbox glyph so the
/// toggle state reads at a glance, not by color alone: a filled+checked box when
/// the status is INCLUDED in the result set, an empty outlined box when EXCLUDED.
/// Decorative (the button carries the accessible state via aria-pressed).
function ChicletBox({ on }: { on: boolean }) {
  return (
    <span
      aria-hidden
      className={`inline-flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-[3px] border transition-colors ${
        on
          ? "bg-amber-500 border-amber-500 text-white dark:bg-amber-400 dark:border-amber-400 dark:text-zinc-900"
          : "border-stone-400 dark:border-zinc-600"
      }`}
    >
      {on && (
        <svg width="9" height="9" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="4" strokeLinecap="round" strokeLinejoin="round">
          <path d="M20 6 9 17l-5-5" />
        </svg>
      )}
    </span>
  );
}

export default function PostsPage() {
  const t = useT();
  const nav = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  // When set (?template=<id>), the list is scoped to one template's published
  // occurrences — the "View published postings" view from the editor.
  const templateFilter = searchParams.get("template");
  // #506 — Performance ToD chart deep-link: `?hour=HH` (local wall hour 0–23).
  const hourFilter = parseLocalHourParam(searchParams.get("hour"));
  const [posts, setPosts] = useState<PostSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(0);
  // The set of statuses to include. Starts fully selected (== the old "all" tab).
  // A ToD hour filter already requires last_sent_at in SQL, so drafts drop out
  // without needing a special status default.
  const [selected, setSelected] = useState<Set<string>>(() => new Set(POST_STATUSES));
  // Channel include-set. Empty (the default) shows every channel; a subset is
  // sent as `channels` so the list stays paginated against the filtered total.
  const [channelSel, setChannelSel] = useState<Set<ChannelId>>(() => new Set());
  const [sortCol, setSortCol] = useState("created");
  const [sortDir, setSortDir] = useState<SortDir>("desc");
  const [search, setSearch] = useState("");
  const [dateField, setDateField] = useState("created");
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [, timeZone] = useTimezone();
  const [loading, setLoading] = useState(false);
  // True once the first fetch has completed — the search/date filter controls
  // only appear with the table after loading, not before it (they aren't needed
  // to load the first table).
  const [hasLoaded, setHasLoaded] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [reposting, setReposting] = useState<string | null>(null);
  const [flipping, setFlipping] = useState<string | null>(null);
  const [duplicating, setDuplicating] = useState<string | null>(null);
  const [preview, setPreview] = useState<{ url: string; text: string } | null>(null);
  // Whether X is connected RIGHT NOW. `last_attempt_reason` is a record of the
  // last attempt, not a live diagnosis — after a reconnect it still says the
  // account was expired, because that is what was true when it was written.
  // Rendering it as a live instruction told an owner with a working X account
  // to go reconnect it.
  const [xConn, setXConn] = useState<XConnectionState | null>(null);

  const refresh = useCallback(async () => {
    // An empty include-set matches nothing by definition — render the empty state
    // without troubling the backend (whose bare `status` means "all", not "none").
    if (selected.size === 0) {
      setPosts([]);
      setTotal(0);
      setHasLoaded(true);
      setError(null);
      return;
    }
    // Full set == unfiltered; a strict subset is sent comma-joined for `status IN`.
    const status =
      selected.size === POST_STATUSES.length
        ? undefined
        : POST_STATUSES.filter((s) => selected.has(s)).join(",");
    setLoading(true);
    setError(null);
    try {
      // #367 — wall YYYY-MM-DD → patron-local midnight ISO so the day edge is
      // the patron's, not UTC's. Backend accepts both bare dates and instants.
      const bounds = localDateFilterBounds(dateFrom, dateTo, timeZone);
      const r = await listPosts({
        status, sortCol, sortDir, page, pageSize: PAGE_SIZE,
        search,
        dateFrom: bounds.dateFrom,
        dateTo: bounds.dateTo,
        dateField,
        templateId: templateFilter ?? undefined,
        // #506 — local send-hour from the Performance chart deep-link.
        sentHour: hourFilter ?? undefined,
        timeZone: hourFilter != null ? timeZone : undefined,
        channels: channelsFilterParam(channelSel),
      });
      if (r.error) setError(r.error);
      setPosts(r.posts ?? []);
      setTotal(r.total ?? 0);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setHasLoaded(true);
      setLoading(false);
    }
    // Best-effort and non-blocking: a row's OAuth affordance is suppressed only
    // on a definite "connected", so a failure here just leaves the old behaviour.
    void getXConnection().then(setXConn).catch(() => setXConn(null));
  }, [selected, channelSel, sortCol, sortDir, page, search, dateFrom, dateTo, dateField, templateFilter, timeZone, hourFilter]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  function onSort(col: string, dir: SortDir) {
    setSortCol(col);
    setSortDir(dir);
    setPage(0);
  }

  // Toggle a single status in/out of the include-set.
  function toggleStatus(s: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(s)) next.delete(s);
      else next.add(s);
      return next;
    });
    setPage(0);
  }

  // "all" and "none" are actions, not filters, and each does exactly one thing.
  // "all" used to double as the way to clear — which meant that from a PARTIAL
  // selection there was no way to clear at all, since clicking it selected
  // everything instead. Two idempotent controls beat one with a hidden second
  // meaning.
  const allSelected = selected.size === POST_STATUSES.length;
  const noneSelected = selected.size === 0;
  function selectAll() {
    setSelected(new Set(POST_STATUSES));
    setPage(0);
  }
  function selectNone() {
    setSelected(new Set());
    setPage(0);
  }

  function toggleChannel(id: ChannelId) {
    setChannelSel((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
    setPage(0);
  }

  const channelFiltered = channelsFilterParam(channelSel) != null;

  async function handleDelete(e: React.MouseEvent, id: string, hard: boolean, status: string) {
    e.stopPropagation();
    e.preventDefault();
    const ask = hard ? t("ui.postsPage.confirmDelete") : archivePrompt(status);
    if (!window.confirm(ask)) return;
    setError(null);
    try {
      await deletePost(id, hard, hard ? "" : "Archived from the Posts list");
      await refresh();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function handleRepost(e: React.MouseEvent, id: string) {
    e.stopPropagation();
    e.preventDefault();
    setError(null);
    setNotice(null);
    setReposting(id);
    try {
      const row = await getPost(id);
      const text = (row.text_cache ?? "").trim();
      if (!text) { setError(t("ui.postsPage.nothingToRepost")); return; }
      const r = await postTweet(text);
      if (r.error || r.success === false) setError(r.message || r.error || t("ui.postsPage.repostFailed"));
      else setNotice(t("ui.postsPage.reposted"));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setReposting(null);
    }
  }

  // Flip the badge: Draft ↔ Ready, Paused → Ready, a stuck Sending → Draft.
  // Ready is `scheduled` on the wire. A post made Ready with no publish time
  // gets the next sweep slot, so the flip never means "post this instant" —
  // the time shows on the row and can be changed in the editor. Draft keeps
  // its time, so the flip back is free.
  async function handleFlip(id: string, next: Flip, publishAt: string | null) {
    setError(null);
    setNotice(null);
    setFlipping(id);
    try {
      const patch: Record<string, unknown> = { status: next };
      if (next === "scheduled" && !publishAt) patch.publish_at = nextSweepSlot().toISOString();
      const r = await updatePost({ postId: id, patch, clientReqId: uid() });
      if (r.error) setError(r.error);
      else await refresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setFlipping(null);
    }
  }

  // Duplicate a post: a deep copy of its content AND schedule (publish time,
  // recurrence cadence, cease date) into a fresh draft, then open it in the
  // editor. The copy lands as `draft`, so even with a publish time carried over
  // it never fires until the user reviews and schedules it — no double-posting
  // alongside the original. Works from any source status (draft, scheduled, …).
  async function handleDuplicate(e: React.MouseEvent, id: string) {
    e.stopPropagation();
    e.preventDefault();
    setError(null);
    setNotice(null);
    setDuplicating(id);
    try {
      const row = await getPost(id);
      const r = await createPost({
        doc: row.doc,
        textCache: row.text_cache ?? "",
        status: "draft",
        title: row.title || undefined,
        publishAt: row.publish_at ?? undefined,
        recurrence: row.recurrence ? (row.recurrence as Recurrence) : undefined,
        ceaseAt: row.cease_at ?? undefined,
        clientReqId: uid(),
      });
      if (r.error || !r.post_id) { setError(r.error || t("ui.postsPage.duplicateFailed")); return; }
      nav(`/post/${r.post_id}`);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setDuplicating(null);
    }
  }

  return (
    <div className="mx-auto w-[90%] max-w-[1600px] px-4 py-6">
      {preview && (
        <TweetPreviewModal url={preview.url} text={preview.text} onClose={() => setPreview(null)} />
      )}
      <div className="flex items-center gap-3 mb-4">
        <h1 className="text-lg font-semibold">{t("ui.postsPage.title")}</h1>
        <SchedulerHealth />
        <Link
          to="/new"
          className="ml-auto inline-flex items-center gap-1.5 bg-green-600 hover:bg-green-500 text-white text-sm px-4 py-2 rounded-lg transition-colors"
          aria-label={t("ui.postsPage.compose")}
        >
          <Plus className="h-6 w-6" aria-hidden />
          {t("ui.postsPage.compose")}
        </Link>
      </div>

      <div className="mb-4">
        <SchedulerPendingCard />
      </div>

      {templateFilter && (
        <div className="mb-4 flex items-center gap-2 rounded-lg border border-violet-200 bg-violet-50 px-3 py-2 text-sm text-violet-800 dark:border-violet-500/30 dark:bg-violet-500/10 dark:text-violet-300">
          <span>↻ {t("ui.postsPage.templateBanner")}</span>
          <Link
            to={`/post/${templateFilter}`}
            className="underline underline-offset-2 hover:no-underline"
          >
            {t("ui.postsPage.openTemplate")} →
          </Link>
          <button
            onClick={() => { setSearchParams({}); setPage(0); }}
            className="ml-auto rounded-md px-2 py-0.5 text-violet-700 hover:bg-violet-100 dark:text-violet-300 dark:hover:bg-violet-500/20"
          >
            {t("ui.postsPage.clear")} ✕
          </button>
        </div>
      )}

      {hourFilter != null && (
        <div
          className="mb-4 flex items-center gap-2 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-sm text-amber-900 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300"
          data-testid="hour-filter-banner"
        >
          <span>
            ⏱{" "}
            <Tx
              ns={WORDS}
              k="ui.postsPage.hourBanner"
              vars={{ hour: formatHourLabel(hourFilter, timeZone), zone: timeZone }}
              components={{
                hour: <strong className="font-medium" />,
                zone: <span className="text-amber-700/80 dark:text-amber-400/80" />,
              }}
            />
          </span>
          <Link
            to="/performance"
            className="underline underline-offset-2 hover:no-underline"
          >
            {t("ui.postsPage.backToPerformance")} →
          </Link>
          <button
            type="button"
            onClick={() => {
              const next = new URLSearchParams(searchParams);
              next.delete("hour");
              setSearchParams(next);
              setPage(0);
            }}
            className="ml-auto rounded-md px-2 py-0.5 text-amber-800 hover:bg-amber-100 dark:text-amber-300 dark:hover:bg-amber-500/20"
          >
            {t("ui.postsPage.clear")} ✕
          </button>
        </div>
      )}

      <div className="flex flex-wrap gap-1.5 mb-4 text-xs">
        <button
          onClick={selectAll}
          disabled={loading}
          aria-pressed={allSelected}
          title={t("ui.postsPage.allTitle")}
          className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg capitalize border transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${
            allSelected
              ? "bg-amber-100 text-amber-800 border-amber-200 dark:bg-amber-500/15 dark:text-amber-400 dark:border-amber-500/30"
              : "text-stone-500 border-transparent hover:bg-stone-100 dark:text-zinc-400 dark:hover:bg-zinc-800"
          }`}
        >
          <ChicletBox on={allSelected} />
          {t("ui.postsPage.all")}
        </button>
        <button
          onClick={selectNone}
          disabled={loading}
          aria-pressed={noneSelected}
          title={t("ui.postsPage.noneTitle")}
          className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg capitalize border transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${
            noneSelected
              ? "bg-amber-100 text-amber-800 border-amber-200 dark:bg-amber-500/15 dark:text-amber-400 dark:border-amber-500/30"
              : "text-stone-500 border-transparent hover:bg-stone-100 dark:text-zinc-400 dark:hover:bg-zinc-800"
          }`}
        >
          <ChicletBox on={noneSelected} />
          {t("ui.postsPage.none")}
        </button>
        {POST_STATUSES.map((s) => {
          const on = selected.has(s);
          const label = badgeLabel(s);
          return (
            <button
              key={s}
              onClick={() => toggleStatus(s)}
              disabled={loading}
              aria-pressed={on}
              title={on ? t("ui.postsPage.chicletShowing", { label }) : t("ui.postsPage.chicletHiding", { label })}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${
                on
                  ? "bg-amber-100 text-amber-800 border-amber-200 dark:bg-amber-500/15 dark:text-amber-400 dark:border-amber-500/30"
                  : "text-stone-400 border-dashed border-stone-300 hover:bg-stone-100 dark:text-zinc-500 dark:border-zinc-700 dark:hover:bg-zinc-800"
              }`}
            >
              <ChicletBox on={on} />
              {label}
            </button>
          );
        })}
        <span className="ml-auto">
          <RefreshButton onRefresh={refresh} busy={loading} label={t("ui.postsPage.refresh")} iconSize={24} classNames={refreshStyles.toolbar} />
        </span>
      </div>

      <div className="mb-4">
        <ChannelFilter selected={channelSel} onToggle={toggleChannel} disabled={loading} />
      </div>

      {hasLoaded && (
        <TableFilter
          search={{
            value: search,
            onSearch: (t) => { setSearch(t); setPage(0); },
            placeholder: t("ui.postsPage.searchPlaceholder"),
            title: t("ui.postsPage.searchTitle"),
          }}
          dates={{
            from: dateFrom,
            to: dateTo,
            onFrom: (v) => { setDateFrom(v); setPage(0); },
            onTo: (v) => { setDateTo(v); setPage(0); },
            field: dateField,
            fields: DATE_FIELDS(t),
            onField: (v) => { setDateField(v); setPage(0); },
          }}
          onClear={() => { setSearch(""); setDateFrom(""); setDateTo(""); setDateField("created"); setPage(0); }}
          searchIcon={<Search className="h-3.5 w-3.5" />}
          clearLabel={<><X className="h-3.5 w-3.5" /> {t("ui.postsPage.clear")}</>}
          classNames={tableFilterStyles}
        />
      )}

      {error && (
        <div className="rounded-lg p-3 mb-3 text-xs bg-red-50 border border-red-200 text-red-700 dark:bg-red-500/10 dark:border-red-500/30 dark:text-red-400">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-lg p-3 mb-3 text-xs bg-green-50 border border-green-200 text-green-700 dark:bg-green-500/10 dark:border-green-500/30 dark:text-green-400">
          {notice}
        </div>
      )}

      {loading ? (
        // Show the loading entertainment on ANY in-flight query — not just the
        // first load. A filter/tab switch keeps the prior posts in state, so
        // without this the stale table just sits there (no feedback) and the
        // human click-spams the tabs while the MCP cold-starts.
        <div className="py-16">
          <QuoteScroller quotes={QUOTES} spinner heading={t("ui.postsPage.loading")} classNames={quoteStyles} />
        </div>
      ) : posts.length === 0 ? (
        <div className="text-center py-12">
          <p className="text-sm text-stone-400 dark:text-zinc-500 mb-3">
            {noneSelected
              ? t("ui.postsPage.emptyNoStatus")
              : search || dateFrom || dateTo || hourFilter != null || !allSelected || channelFiltered
                ? t("ui.postsPage.emptyFiltered")
                : t("ui.postsPage.emptyNone")}
          </p>
          <Link to="/new" className="text-sm text-amber-600 dark:text-amber-400 hover:underline">
            {t("ui.postsPage.composeNew")} →
          </Link>
        </div>
      ) : (
        <>
          <TableShell classNames={tableShellStyles}>
            <thead className="border-b border-stone-200 dark:border-zinc-800">
              <tr>
                <SortHeader label={t("ui.postsPage.colStatus")} col="status" activeCol={sortCol} dir={sortDir} onSort={onSort} classNames={sortHeaderStyles} />
                <SortHeader label={t("ui.postsPage.colPost")} activeCol={sortCol} dir={sortDir} onSort={onSort} classNames={sortHeaderStyles} />
                <SortHeader label={t("ui.postsPage.colScheduled")} col="scheduled" activeCol={sortCol} dir={sortDir} onSort={onSort} classNames={sortHeaderStyles} />
                <SortHeader label={t("ui.postsPage.colEdited")} col="updated" activeCol={sortCol} dir={sortDir} onSort={onSort} classNames={sortHeaderStyles} />
                <SortHeader label={t("ui.postsPage.colPosted")} activeCol={sortCol} dir={sortDir} onSort={onSort} classNames={sortHeaderStyles} />
                <SortHeader label="" activeCol={sortCol} dir={sortDir} onSort={onSort} classNames={actionsHeaderStyles} />
              </tr>
            </thead>
            <tbody>
              {posts.map((p) => {
              // The recorded reason is history, and X may have been reconnected
              // since. When it has been, an OAuth reason describes a cause that
              // is now fixed — so the row shows it as a past attempt rather than
              // a standing warning about an account that currently works.
              const oauthResolved =
                !!p.last_attempt_reason
                && OAUTH_NEEDED_CODES.has(p.last_attempt_reason)
                && xConn?.kind === "connected";
              // The badge said only THAT a fallback happened; the reason lived
              // in the hover tooltip — invisible on a phone with no pointer,
              // which is where the owner reads this. Lift the distinct reason(s)
              // out so the "why" is on the row itself (dedup: four blocks all
              // "out of credit" is one sentence, not four).
              const fellLabels = Array.from(
                new Set((p.fell_back ?? []).map((f) => attemptLabel(f.reason ?? "unreported"))),
              );
              return (
                <tr
                  key={p.post_id}
                  onClick={() => nav(`/post/${p.post_id}`)}
                  className="border-b border-stone-100 last:border-0 dark:border-zinc-900 hover:bg-stone-50 dark:hover:bg-zinc-900/60 cursor-pointer"
                >
                  <td className="px-3 py-2.5 align-top">
                    <ReadinessBadge
                      status={p.status}
                      onFlip={(next) => void handleFlip(p.post_id, next, p.publish_at)}
                      busy={flipping === p.post_id}
                      caution={p.status === "paused" && p.last_attempt_reason && UNCONFIRMED_SEND.includes(p.last_attempt_reason)
                        ? t("ui.postsPage.unconfirmedCaution")
                        : undefined}
                    />
                    {/* A degraded send is still a send, so `status` reads "Sent"
                        in green and is RIGHT to. What it cannot say is that the
                        words that went out were the author's fallback rather
                        than the post they wrote. Until this badge existed the
                        only way to notice was to open the post and recognise
                        the fallback wording by eye — which is how four
                        flattened templates published their barista line on
                        schedule for days. */}
                    {fellLabels.length > 0 && (
                      <span
                        className="mt-1 flex items-start gap-1 text-[11px] text-amber-600 dark:text-amber-400"
                        title={t("ui.postsPage.fellBackTitle", {
                          blocks: p.fell_back!
                            .map((f, i) => t(f.budget_s ? "ui.postsPage.fellBackBlockBudget" : "ui.postsPage.fellBackBlock", {
                              n: i + 1,
                              reason: attemptLabel(f.reason ?? "unreported"),
                              budget: f.budget_s ?? "",
                            }))
                            .join("\n"),
                        })}
                      >
                        <span aria-hidden>⚠</span>
                        <span>{t("ui.postsPage.fellBack", { reasons: fellLabels.join("; ") })}</span>
                      </span>
                    )}
                    {/* Also on `resolved`/`resolving`: a post the recovery sweep
                        returned to the poster carries the reason it stalled, and
                        gating this on `scheduled` alone would hide exactly the
                        rows whose history the owner most needs. */}
                    {["scheduled", "resolved", "resolving"].includes(p.status)
                      && p.last_attempt_reason && (
                      <span
                        className={`mt-1 flex items-center gap-1 text-[11px] ${
                          oauthResolved
                            ? "text-stone-500 dark:text-zinc-400"
                            : "text-rose-600 dark:text-rose-400"
                        }`}
                        title={`${p.last_attempt_at
                          ? t("ui.postsPage.heldAt", { at: fmt(p.last_attempt_at, timeZone), reason: p.last_attempt_reason })
                          : t("ui.postsPage.held", { reason: p.last_attempt_reason })}${p.last_attempt_detail ? `\n\n${p.last_attempt_detail}` : ""}\n\n${oauthResolved ? t("ui.postsPage.retryResolved") : t("ui.postsPage.retry")}`}
                      >
                        {oauthResolved
                          ? `↺ ${t("ui.postsPage.lastAttempt", { reason: attemptLabel(p.last_attempt_reason) })}`
                          : `⚠ ${attemptLabel(p.last_attempt_reason)}`}
                      </span>
                    )}
                    {p.status === "paused" && p.last_attempt_reason && (
                      <span
                        className="mt-1 flex items-center gap-1 text-[11px] text-rose-600 dark:text-rose-400"
                        title={`${p.last_attempt_at
                          ? t("ui.postsPage.pausedAt", { at: fmt(p.last_attempt_at, timeZone), reason: p.last_attempt_reason })
                          : t("ui.postsPage.paused", { reason: p.last_attempt_reason })}${p.last_attempt_detail ? `\n\n${p.last_attempt_detail}` : ""}\n\n${UNCONFIRMED_SEND.includes(p.last_attempt_reason) ? t("ui.postsPage.unconfirmedCaution") : t("ui.postsPage.pausedFix")}`}
                      >
                        ⏸ {attemptLabel(p.last_attempt_reason)}
                      </span>
                    )}
                    {/* A post held because X genuinely needs (re)connecting is the
                        one case the owner can fix from here, so say so and offer
                        the door. Without this the row named the problem and left
                        the owner to guess that the cure lives under Profile.
                        Gated on OAUTH_NEEDED_CODES, which deliberately excludes
                        the self-healing codes — see its definition in lib/mcp.

                        Two further gates, because `last_attempt_reason` records
                        what was true at the LAST attempt and nothing rewrites it
                        afterwards:

                        • not while `sending` — a publisher is working this post
                          right now, so the previous attempt's reason is already
                          superseded and the row would read "Sending · Reconnect
                          X · working…", three states that cannot all be true.
                        • not when X is connected — after a reconnect the stale
                          reason still says the account expired, which sent an
                          owner with a working X account back to reconnect it
                          again. Only a definite `connected` suppresses the
                          button; `indeterminate` still offers it, since a warming
                          vault is not evidence the account is fine. */}
                    {p.last_attempt_reason
                      && OAUTH_NEEDED_CODES.has(p.last_attempt_reason)
                      && (p.status === "scheduled" || p.status === "paused")
                      && xConn?.kind !== "connected" && (
                      <button
                        type="button"
                        onClick={(e) => { e.stopPropagation(); nav("/profile"); }}
                        className="mt-1 inline-flex items-center gap-1 rounded-sm bg-amber-500/15 px-1.5 py-0.5 text-[11px] font-medium text-amber-700 transition-colors hover:bg-amber-500/25 dark:text-amber-400"
                        title={t("ui.postsPage.reconnectTitle")}
                      >
                        {t("ui.postsPage.reconnect")} →
                      </button>
                    )}
                    {p.status === "sending" && (
                      <span
                        className="mt-1 flex items-center gap-1 text-[11px] text-sky-600 dark:text-sky-400"
                        title={p.last_attempt_at
                          ? t("ui.postsPage.sendingAt", { at: fmt(p.last_attempt_at, timeZone) })
                          : t("ui.postsPage.sending")}
                      >
                        ⟳ {t("ui.postsPage.working")}
                      </span>
                    )}
                  </td>
                  <td className="px-3 py-2.5 align-top max-w-md">
                    {p.title ? (
                      <>
                        <p className="truncate font-medium text-stone-900 dark:text-zinc-100">{p.title}</p>
                        {p.excerpt && <p className="truncate text-xs text-stone-500 dark:text-zinc-400">{p.excerpt}</p>}
                      </>
                    ) : (
                      <p className="truncate text-stone-800 dark:text-zinc-200">{p.excerpt || t("ui.postsPage.emptyDraft")}</p>
                    )}
                    {(p.is_recurring || p.has_dynamic || p.template_id) && (
                      <div className="mt-1 flex flex-wrap items-center gap-1.5">
                        {p.is_recurring && (
                          <span
                            className="inline-flex items-center gap-0.5 text-[11px] px-1.5 py-0.5 rounded-full bg-violet-100 text-violet-700 dark:bg-violet-500/15 dark:text-violet-300"
                            title={t("ui.postsPage.recurringTitle")}
                          >
                            ↻ {t("ui.postsPage.recurring")}
                          </span>
                        )}
                        {p.has_dynamic && (
                          <span
                            className="inline-flex items-center gap-0.5 text-[11px] px-1.5 py-0.5 rounded-full bg-amber-100 text-amber-700 dark:bg-amber-500/15 dark:text-amber-300"
                            title={t("ui.postsPage.dynamicTitle")}
                          >
                            ⚡ {t("ui.postsPage.dynamic")}
                          </span>
                        )}
                        {p.template_id && (
                          <Link
                            to={`/post/${p.template_id}`}
                            onClick={(e) => e.stopPropagation()}
                            className="inline-flex items-center gap-0.5 text-[11px] px-1.5 py-0.5 rounded-full bg-stone-100 text-stone-600 hover:underline dark:bg-zinc-800 dark:text-zinc-300"
                            title={t("ui.postsPage.fromSeriesTitle")}
                          >
                            ↗ {t("ui.postsPage.fromSeries")}
                          </Link>
                        )}
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2.5 align-top text-xs text-stone-400 dark:text-zinc-500 whitespace-nowrap">
                    {p.publish_at ? fmt(p.publish_at, timeZone) : "—"}
                  </td>
                  <td className="px-3 py-2.5 align-top text-xs text-stone-400 dark:text-zinc-500 whitespace-nowrap">
                    {p.updated_at ? fmt(p.updated_at, timeZone) : "—"}
                  </td>
                  <td className="px-3 py-2.5 align-top text-xs whitespace-nowrap">
                    {p.last_sent_at ? (
                      <span className="inline-flex flex-col items-start gap-0.5">
                        {p.tweet_url ? (
                          <button
                            onClick={(e) => { e.stopPropagation(); e.preventDefault(); setPreview({ url: p.tweet_url!, text: p.excerpt || "" }); }}
                            className="inline-flex items-center gap-1 text-green-600 hover:underline dark:text-green-400"
                            title={t("ui.postsPage.peekTitle", { at: fmt(p.last_sent_at, timeZone) })}
                          >
                            <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden>
                              <path d={ICONS.visibility} />
                            </svg>
                            {fmt(p.last_sent_at, timeZone)}
                          </button>
                        ) : nostrPostUrl(p) ? (
                          <a
                            href={nostrPostUrl(p)}
                            target="_blank"
                            rel="noopener noreferrer"
                            onClick={(e) => e.stopPropagation()}
                            className="inline-flex items-center gap-1 text-green-600 hover:underline dark:text-green-400"
                            title={t("ui.postsPage.peekNostrTitle", { at: fmt(p.last_sent_at, timeZone) })}
                          >
                            {t("ui.postsPage.openOnNostr")}
                          </a>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-green-600 dark:text-green-400" title={t("ui.postsPage.postedAtTitle", { at: fmt(p.last_sent_at, timeZone) })}>
                            ✓ {fmt(p.last_sent_at, timeZone)}
                          </span>
                        )}
                        {p.tweet_url && nostrPostUrl(p) && (
                          <a
                            href={nostrPostUrl(p)}
                            target="_blank"
                            rel="noopener noreferrer"
                            onClick={(e) => e.stopPropagation()}
                            className="inline-flex items-center gap-1 text-[11px] text-amber-600 hover:underline dark:text-amber-400"
                          >
                            {t("ui.postsPage.openOnNostr")}
                          </a>
                        )}
                      </span>
                    ) : (
                      <span className="text-stone-400 dark:text-zinc-500">—</span>
                    )}
                  </td>
                  <td className="px-3 py-2.5 align-top text-right whitespace-nowrap">
                    <span className="inline-flex items-center gap-1 justify-end">
                      <ActionIcon
                        path={ICONS.duplicate}
                        title={t("ui.postsPage.duplicateTitle")}
                        onClick={(e) => handleDuplicate(e, p.post_id)}
                        busy={duplicating === p.post_id}
                        hover="hover:text-amber-600 dark:hover:text-amber-400"
                      />
                      {p.status === "sent" && (
                        <ActionIcon
                          path={ICONS.repost}
                          title={t("ui.postsPage.repostTitle")}
                          onClick={(e) => handleRepost(e, p.post_id)}
                          busy={reposting === p.post_id}
                          hover="hover:text-green-600 dark:hover:text-green-400"
                        />
                      )}
                      {p.status !== "archived" && (
                        <ActionIcon
                          path={ICONS.archive}
                          title={t("ui.postsPage.archiveTitle")}
                          onClick={(e) => handleDelete(e, p.post_id, false, p.status)}
                          hover="hover:text-amber-600 dark:hover:text-amber-400"
                        />
                      )}
                      <ActionIcon
                        path={ICONS.delete}
                        title={t("ui.postsPage.deleteTitle")}
                        onClick={(e) => handleDelete(e, p.post_id, true, p.status)}
                        hover="hover:text-red-500 dark:hover:text-red-400"
                      />
                    </span>
                  </td>
                </tr>
              );
              })}
            </tbody>
          </TableShell>
          <PageControls page={page} pageSize={PAGE_SIZE} total={total} onPage={setPage} classNames={pageControlsStyles} />
        </>
      )}
    </div>
  );
}

function fmt(iso: string, timeZone: string): string {
  return formatDateTime(iso, timeZone);
}
