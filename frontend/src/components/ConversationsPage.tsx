import { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  ChevronDown, ChevronRight, Eye, ExternalLink, Image, Loader2, MapPin, MessageCircle,
  MessageSquare, Radar, Reply, Save, Search, Sparkles, Users, X,
} from "lucide-react";
import {
  deleteConversationQuery, findConversations, listConversationQueries, listConversations,
  OAUTH_NEEDED_CODES, purgeConversationQuery, saveConversationQuery, setConversationStatus,
  type ConversationQueryRow, type ConversationRow, type ConversationStatus,
} from "../lib/mcp";
import { formatDateTime, localDateFilterBounds, type SortDir } from "@tollbooth-dpyc/web";
import {
  InfoTip,
  PageControls,
  QuoteScroller,
  SortHeader,
  TableFilter,
  TableShell,
  Tx,
  useTimezone,
} from "@tollbooth-dpyc/web/react";
import { useT, WORDS } from "../i18n";
import type { MessageKey } from "../i18n/en";
import {
  actionsHeaderStyles,
  pageControlsStyles,
  sortHeaderStyles,
  tableFilterStyles,
  tableShellStyles,
} from "../lib/packageStyles";
import { QUOTES } from "../lib/quotes";
import { quoteStyles } from "../lib/quoteStyles";
import {
  ALL_LEADS, compactCount, leadAuthorUrl, leadChannel, leadOpenLabel, leadOpenUrl, leadReplyUrl,
  listChannelOf, MAX_CLAUSE, normalizePgTimestamp, queryChannelOf,
  runSummary, savedQueryDirty, scoreTone, signalTitle,
  searchChannelOf, sourceNames, STATUSES, viewStatuses, type LeadsView,
} from "../lib/conversationsPresentation";
import { shortenKey, type ChannelId } from "../lib/channels";
import ChannelFilter from "./ChannelFilter";
import ConversationQueriesPanel from "./ConversationQueriesPanel";
import ConversationQueryEditor, { emptyQuery } from "./ConversationQueryEditor";
import ConversationReplyEditor from "./ConversationReplyEditor";

const DATE_FIELDS: { value: string; label: MessageKey }[] = [
  { value: "found", label: "ui.conversationsPage.dateFound" },
  { value: "posted", label: "ui.conversationsPage.datePosted" },
];
const PAGE_SIZE = 25;

const TONE_CLASS = {
  hot: "bg-amber-500 text-zinc-950",
  warm: "bg-amber-200 text-amber-900 dark:bg-amber-500/30 dark:text-amber-200",
  cool: "bg-stone-200 text-stone-600 dark:bg-zinc-800 dark:text-zinc-400",
} as const;

/// A status as shown; the enum itself is what the server stores.
const STATUS_WORD: Record<ConversationStatus, MessageKey> = {
  new: "ui.conversationsPage.status.new",
  seen: "ui.conversationsPage.status.seen",
  engaged: "ui.conversationsPage.status.engaged",
  dismissed: "ui.conversationsPage.status.dismissed",
};

const STATUS_ACTIONS: { status: ConversationStatus; Icon: typeof Eye; title: MessageKey }[] = [
  { status: "seen", Icon: Eye, title: "ui.conversationsPage.actionSeen" },
  { status: "engaged", Icon: MessageCircle, title: "ui.conversationsPage.actionEngaged" },
  { status: "dismissed", Icon: X, title: "ui.conversationsPage.actionDismiss" },
];

function when(iso: string | null | undefined, timeZone: string): string {
  return iso ? formatDateTime(normalizePgTimestamp(iso), timeZone) : "—";
}

export default function ConversationsPage() {
  const t = useT();
  const nav = useNavigate();
  const [rows, setRows] = useState<ConversationRow[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(0);
  const [sortCol, setSortCol] = useState("score");
  const [sortDir, setSortDir] = useState<SortDir>("desc");
  const [search, setSearch] = useState("");
  const [dateField, setDateField] = useState("found");
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [view, setView] = useState<LeadsView>(ALL_LEADS);
  const [statuses, setStatuses] = useState<ConversationStatus[]>(viewStatuses(ALL_LEADS));
  const [queries, setQueries] = useState<ConversationQueryRow[]>([]);
  const [adhoc, setAdhoc] = useState("");
  const [selectedQueryId, setSelectedQueryId] = useState("");
  const [savingQuery, setSavingQuery] = useState(false);
  const [runningId, setRunningId] = useState<string | null>(null);
  const [lastRun, setLastRun] = useState<string | null>(null);
  const [needsXConnect, setNeedsXConnect] = useState(false);
  const [needsNostrAgent, setNeedsNostrAgent] = useState(false);
  const [searchSel, setSearchSel] = useState<Set<ChannelId>>(() => new Set<ChannelId>(["nostr"]));
  const [listSel, setListSel] = useState<Set<ChannelId>>(() => new Set());
  const [editing, setEditing] = useState<ConversationQueryRow | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [replying, setReplying] = useState<string | null>(null);
  const [, timeZone] = useTimezone();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const refreshQueries = useCallback(async () => {
    try {
      setQueries(await listConversationQueries());
    } catch (e) {
      setError((e as Error).message);
    }
  }, []);

  const refresh = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const bounds = localDateFilterBounds(dateFrom, dateTo, timeZone);
      const r = await listConversations({
        queryId: view.kind === "query" ? view.queryId : undefined,
        runId: view.kind === "run" ? view.runId : undefined,
        markRunId: view.kind === "query" ? view.runId : undefined,
        statuses, sortCol, sortDir, page, pageSize: PAGE_SIZE, search,
        dateFrom: bounds.dateFrom, dateTo: bounds.dateTo, dateField,
        channel: listChannelOf(listSel),
      });
      if (r.error) setError(r.error);
      setRows(r.conversations ?? []);
      setTotal(r.total ?? 0);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [view, statuses, sortCol, sortDir, page, search, dateFrom, dateTo, dateField, timeZone, listSel]);

  useEffect(() => { refreshQueries(); }, [refreshQueries]);
  useEffect(() => { refresh(); }, [refresh]);

  /// Switch what the table shows. A search's own results show every status.
  function show(next: LeadsView) {
    setView(next);
    setStatuses(viewStatuses(next));
    setPage(0);
    setOpen(null);
  }

  function onSort(col: string, dir: SortDir) {
    setSortCol(col);
    setSortDir(dir);
    setPage(0);
  }

  function toggleStatus(s: ConversationStatus) {
    setStatuses((cur) => (cur.includes(s) ? cur.filter((x) => x !== s) : [...cur, s]));
    setPage(0);
  }

  function handleRunResult(r: Awaited<ReturnType<typeof findConversations>>): boolean {
    if (r.error || r.success === false) {
      if (r.error_code && OAUTH_NEEDED_CODES.has(r.error_code)) {
        setNeedsXConnect(true);
        setError(t("ui.conversationsPage.connectFirst"));
      } else if (r.error_code === "nostr_agent_missing") {
        setNeedsNostrAgent(true);
        setError(t("ui.conversationsPage.provisionAgent"));
      } else {
        setError(r.message || r.error || t("ui.conversationsPage.searchFailed"));
      }
      return false;
    }
    setLastRun(runSummary(r));
    return true;
  }

  function loadSaved(q: ConversationQueryRow) {
    setSelectedQueryId(q.id);
    setAdhoc(q.query);
    setSearchSel(new Set<ChannelId>([queryChannelOf(q.channel)]));
    show({ kind: "query", queryId: q.id });
  }

  function selectSaved(id: string) {
    if (!id) {
      setSelectedQueryId("");
      show(ALL_LEADS);
      return;
    }
    const q = queries.find((row) => row.id === id);
    if (q) loadSaved(q);
  }

  async function runSaved(q: ConversationQueryRow) {
    loadSaved(q);
    setRunningId(q.id);
    setError(null);
    setLastRun(null);
    try {
      // Radar re-runs the saved row as stored, and the query bar now shows
      // that same text and channel so the patron can see what ran.
      const r = await findConversations({ queryId: q.id, channel: queryChannelOf(q.channel) });
      if (handleRunResult(r)) {
        show({ kind: "query", queryId: q.id, runId: r.run_id });
        await refreshQueries();
      }
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setRunningId(null);
    }
  }

  async function runAdhoc() {
    const q = adhoc.trim();
    if (!q) return;
    const channel = searchChannelOf(searchSel);
    const saved = queries.find((row) => row.id === selectedQueryId);
    const reuseSaved = !!saved && saved.query.trim() === q;
    setRunningId(reuseSaved && saved ? saved.id : "adhoc");
    setError(null);
    setLastRun(null);
    try {
      // The query bar's channel is the run target. A saved id is reused only
      // when the text still matches, so watermarks apply; the bar channel
      // always wins over the stored channel.
      const r = reuseSaved && saved
        ? await findConversations({ queryId: saved.id, channel })
        : await findConversations({ query: q, channel });
      if (handleRunResult(r)) {
        if (reuseSaved && saved) show({ kind: "query", queryId: saved.id, runId: r.run_id });
        else if (r.run_id) show({ kind: "run", runId: r.run_id, label: q });
        if (reuseSaved) await refreshQueries();
      }
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setRunningId(null);
    }
  }

  async function saveSelected() {
    const saved = queries.find((row) => row.id === selectedQueryId);
    const text = adhoc.trim();
    if (!saved || !text) return;
    setSavingQuery(true);
    setError(null);
    try {
      const r = await saveConversationQuery({
        id: saved.id, query: text, channel: searchChannelOf(searchSel),
      });
      if (r.error || r.success === false || !r.query) {
        setError(r.message || r.error || t("ui.conversationQueryEditor.failed"));
        return;
      }
      await refreshQueries();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSavingQuery(false);
    }
  }

  async function toggleSavedChannel(q: ConversationQueryRow) {
    const next = queryChannelOf(q.channel) === "x" ? "nostr" : "x";
    setError(null);
    try {
      const r = await saveConversationQuery({ id: q.id, channel: next });
      if (r.error || r.success === false || !r.query) {
        setError(r.message || r.error || t("ui.conversationQueryEditor.failed"));
        return;
      }
      if (selectedQueryId === q.id) setSearchSel(new Set<ChannelId>([next]));
      await refreshQueries();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function mark(e: React.MouseEvent, row: ConversationRow, status: ConversationStatus) {
    e.stopPropagation();
    e.preventDefault();
    setError(null);
    try {
      await setConversationStatus(row.id, status === row.status ? "new" : status);
      await refresh();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function removeQuery(q: ConversationQueryRow) {
    if (!window.confirm(t("ui.conversationsPage.confirmDelete", { name: q.name }))) return;
    setError(null);
    try {
      await deleteConversationQuery(q.id);
      if (view.kind === "query" && view.queryId === q.id) show(ALL_LEADS);
      if (selectedQueryId === q.id) setSelectedQueryId("");
      if (editing?.id === q.id) setEditing(null);
      await refreshQueries();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function purgeQuery(q: ConversationQueryRow) {
    if (!window.confirm(t("ui.conversationsPage.confirmPurge", { name: q.name }))) return;
    setError(null);
    try {
      const n = await purgeConversationQuery(q.id);
      setLastRun(t("ui.conversationsPage.purged", { n }));
      await refresh();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  const running = runningId !== null;
  const viewQuery = view.kind === "query" ? queries.find((q) => q.id === view.queryId) : undefined;
  const selectedQuery = queries.find((q) => q.id === selectedQueryId);
  const barChannel = searchChannelOf(searchSel);
  const dirty = !!selectedQuery && savedQueryDirty(selectedQuery, adhoc, barChannel);
  const viewLabel = view.kind === "query" ? viewQuery?.name ?? t("ui.conversationsPage.queryFallback") : view.kind === "run" ? t("ui.conversationsPage.runLabel", { label: view.label }) : "";

  return (
    <div className="mx-auto w-[90%] max-w-[1600px] px-4 py-6">
      <div className="flex items-center mb-4">
        <h1 className="text-lg font-semibold">{t("ui.conversationsPage.title")}</h1>
        {needsXConnect && searchChannelOf(searchSel) === "x" && (
          <button
            onClick={() => nav("/profile")}
            className="ml-auto rounded-sm bg-amber-400 px-2.5 py-1 text-xs font-medium text-zinc-950 hover:bg-amber-300"
          >
            {t("ui.conversationsPage.connectX")}
          </button>
        )}
        {needsNostrAgent && searchChannelOf(searchSel) === "nostr" && (
          <button
            onClick={() => nav("/channels")}
            className="ml-auto rounded-sm bg-violet-500 px-2.5 py-1 text-xs font-medium text-white hover:bg-violet-400"
          >
            {t("ui.conversationsPage.provisionAgentCta")}
          </button>
        )}
      </div>

      {editing && (
        <ConversationQueryEditor
          row={editing}
          onClose={() => setEditing(null)}
          onSaved={async (saved) => {
            const isNew = !editing.id;
            setEditing(null);
            await refreshQueries();
            // A query the patron just wrote is a question they want answered now;
            // saving without running left them staring at "no leads match".
            if (isNew) await runSaved(saved);
            else loadSaved(saved);
          }}
          onDelete={editing.id ? () => removeQuery(editing) : undefined}
        />
      )}

      <ConversationQueriesPanel
        queries={queries}
        selected={selectedQueryId}
        runningId={runningId}
        onSelect={selectSaved}
        onRun={runSaved}
        onEdit={setEditing}
        onDelete={removeQuery}
        onPurge={purgeQuery}
        onNew={() => setEditing(emptyQuery())}
        onToggleChannel={toggleSavedChannel}
      />

      <div className="mb-2 flex flex-wrap items-center gap-3">
        <ChannelFilter
          selected={searchSel}
          onToggle={(id) => setSearchSel(new Set<ChannelId>([id]))}
          disabled={runningId !== null}
          label={t("ui.conversationsPage.searchOn")}
          testId="query-channel-filter"
          hint={t("ui.conversationsPage.searchOnHint")}
        />
      </div>

      <div className="flex flex-wrap items-center gap-2 mb-3">
        <input
          data-testid="query-input"
          value={adhoc}
          onChange={(e) => setAdhoc(e.target.value)}
          onKeyDown={(e) => { if (e.key === "Enter" && !running && adhoc.trim()) runAdhoc(); }}
          placeholder={t("ui.conversationsPage.adhocPlaceholder")}
          maxLength={barChannel === "x" ? MAX_CLAUSE : 500}
          className="min-w-72 flex-1 rounded-lg border border-stone-300 bg-white px-3 py-1.5 text-sm dark:border-zinc-700 dark:bg-zinc-900"
        />
        <InfoTip text={t("ui.conversationsPage.queryGrammarTip")} />
        <button
          data-testid="query-run"
          onClick={runAdhoc}
          disabled={running || !adhoc.trim()}
          className="inline-flex items-center gap-1.5 rounded-lg bg-amber-600 px-3 py-1.5 text-sm text-white hover:bg-amber-500 disabled:opacity-40"
          title={barChannel === "x" ? t("ui.conversationsPage.adhocTitle") : t("ui.conversationsPage.adhocTitleNostr")}
        >
          {runningId === "adhoc" || (selectedQuery && runningId === selectedQuery.id) ? <Loader2 className="h-4 w-4 animate-spin" /> : <Radar className="h-4 w-4" />}
          {t("ui.conversationsPage.run")}
        </button>
        {dirty && (
          <button
            data-testid="query-save"
            onClick={saveSelected}
            disabled={savingQuery || running || !adhoc.trim()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500 px-3 py-1.5 text-sm text-amber-700 hover:bg-amber-50 disabled:opacity-40 dark:text-amber-300 dark:hover:bg-amber-500/10"
            title={t("ui.conversationsPage.saveSelected")}
          >
            {savingQuery ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}
            {t("ui.conversationsPage.save")}
          </button>
        )}
        {lastRun && <span className="text-xs text-stone-500 dark:text-zinc-400">{lastRun}</span>}
      </div>

      <div className="mb-3">
        <ChannelFilter
          selected={listSel}
          onToggle={(id) => {
            setListSel((cur) => {
              const next = new Set(cur);
              if (next.has(id)) next.delete(id); else next.add(id);
              return next;
            });
            setPage(0);
          }}
          label={t("ui.conversationsPage.filterLeads")}
          testId="list-channel-filter"
          hint={t("ui.conversationsPage.filterLeadsHint")}
        />
      </div>

      <div className="flex flex-wrap items-center gap-1.5 mb-3">
        {STATUSES.map((s) => {
          const on = statuses.includes(s);
          return (
            <button
              key={s}
              onClick={() => toggleStatus(s)}
              className={`rounded-full px-2.5 py-0.5 text-xs border ${
                on
                  ? "border-amber-500 bg-amber-100 text-amber-900 dark:bg-amber-500/20 dark:text-amber-200"
                  : "border-stone-300 text-stone-500 dark:border-zinc-700 dark:text-zinc-400"
              }`}
            >
              {t(STATUS_WORD[s])}
            </button>
          );
        })}
        {view.kind !== "all" && (
          <button
            onClick={() => show(ALL_LEADS)}
            className="ml-2 inline-flex max-w-xs items-center gap-1 rounded-full border border-amber-500 bg-amber-100 px-2.5 py-0.5 text-xs text-amber-900 dark:bg-amber-500/20 dark:text-amber-200"
            title={t("ui.conversationsPage.allLeads")}
          >
            {view.kind === "query" ? <Radar className="h-3 w-3 shrink-0" /> : <Search className="h-3 w-3 shrink-0" />}
            <span className="truncate">{viewLabel}</span>
            <X className="h-3 w-3 shrink-0" />
          </button>
        )}
      </div>

      <TableFilter
        search={{
          value: search,
          onSearch: (t) => { setSearch(t); setPage(0); },
          placeholder: t("ui.conversationsPage.searchPlaceholder"),
          title: t("ui.conversationsPage.searchTitle"),
        }}
        dates={{
          from: dateFrom,
          to: dateTo,
          onFrom: (v) => { setDateFrom(v); setPage(0); },
          onTo: (v) => { setDateTo(v); setPage(0); },
          field: dateField,
          fields: DATE_FIELDS.map((f) => ({ value: f.value, label: t(f.label) })),
          onField: (v) => { setDateField(v); setPage(0); },
        }}
        onClear={() => { setSearch(""); setDateFrom(""); setDateTo(""); setDateField("found"); setPage(0); }}
        searchIcon={<Search className="h-3.5 w-3.5" />}
        clearLabel={<><X className="h-3.5 w-3.5" /> {t("ui.conversationsPage.clear")}</>}
        classNames={tableFilterStyles}
      />

      {error && (
        <div className="rounded-lg p-3 mb-3 text-xs bg-red-50 border border-red-200 text-red-700 dark:bg-red-500/10 dark:border-red-500/30 dark:text-red-400">
          {error}
        </div>
      )}

      {loading && rows.length === 0 ? (
        <div className="py-16">
          <QuoteScroller quotes={QUOTES} spinner heading={t("ui.conversationsPage.loading")} classNames={quoteStyles} />
        </div>
      ) : rows.length === 0 ? (
        <div className="text-center py-12">
          <p className="text-sm text-stone-400 dark:text-zinc-500">
            {view.kind === "query" && viewQuery && !viewQuery.last_run_at
              ? t("ui.conversationsPage.notRunYet")
              : view.kind === "run" && !search && !dateFrom && !dateTo && statuses.length === STATUSES.length
                ? t("ui.conversationsPage.foundNoOne")
                : t("ui.conversationsPage.noMatch")}
          </p>
        </div>
      ) : (
        <>
          <TableShell classNames={tableShellStyles}>
            <thead className="border-b border-stone-200 dark:border-zinc-800">
              <tr>
                <SortHeader label={t("ui.conversationsPage.colScore")} col="score" activeCol={sortCol} dir={sortDir} onSort={onSort} classNames={sortHeaderStyles} />
                <SortHeader label={t("ui.conversationsPage.colPost")} activeCol={sortCol} dir={sortDir} onSort={onSort} classNames={sortHeaderStyles} />
                <SortHeader label={t("ui.conversationsPage.colAuthor")} col="followers" activeCol={sortCol} dir={sortDir} onSort={onSort} classNames={sortHeaderStyles} />
                <SortHeader label={t("ui.conversationsPage.colReplies")} col="replies" activeCol={sortCol} dir={sortDir} onSort={onSort} classNames={sortHeaderStyles} />
                <SortHeader label={t("ui.conversationsPage.colPosted")} col="posted" activeCol={sortCol} dir={sortDir} onSort={onSort} classNames={sortHeaderStyles} />
                <SortHeader label="" activeCol={sortCol} dir={sortDir} onSort={onSort} classNames={actionsHeaderStyles} />
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => {
                const expanded = open === r.id;
                return (
                  <LeadRow
                    key={r.id}
                    row={r}
                    expanded={expanded}
                    replying={replying === r.id}
                    timeZone={timeZone}
                    sources={sourceNames(r.query_ids ?? [], queries)}
                    onToggle={() => setOpen(expanded ? null : r.id)}
                    onMark={mark}
                    onReply={(e) => { e.stopPropagation(); setReplying(replying === r.id ? null : r.id); setOpen(r.id); }}
                    onReplyClose={() => setReplying(null)}
                    onReplied={async () => { setReplying(null); await refresh(); }}
                    onNeedsXConnect={() => setNeedsXConnect(true)}
                    onNeedsNostrAgent={() => setNeedsNostrAgent(true)}
                  />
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

function LeadRow({
  row: r, expanded, replying, timeZone, sources, onToggle, onMark, onReply, onReplyClose, onReplied, onNeedsXConnect, onNeedsNostrAgent,
}: {
  row: ConversationRow;
  expanded: boolean;
  replying: boolean;
  timeZone: string;
  sources: string;
  onToggle: () => void;
  onMark: (e: React.MouseEvent, row: ConversationRow, status: ConversationStatus) => void;
  onReply: (e: React.MouseEvent) => void;
  onReplyClose: () => void;
  onReplied: () => void;
  onNeedsXConnect: () => void;
  onNeedsNostrAgent: () => void;
}) {
  const t = useT();
  const dim = r.status === "dismissed" ? "opacity-50" : "";
  const nostr = leadChannel(r) === "nostr";
  const openUrl = leadOpenUrl(r);
  const authorUrl = leadAuthorUrl(r);
  const replyUrl = leadReplyUrl(r);
  const authorLabel = nostr
    ? (r.author_nip05 || (r.author_npub ? shortenKey(r.author_npub) : r.author_username))
    : `@${r.author_username}`;
  return (
    <>
      <tr
        onClick={onToggle}
        className={`cursor-pointer border-b border-stone-100 dark:border-zinc-900 hover:bg-stone-50 dark:hover:bg-zinc-900/60 ${dim} ${expanded ? "bg-stone-50 dark:bg-zinc-900/40" : ""}`}
      >
        <td className="px-3 py-2.5 align-top whitespace-nowrap">
          <span className="mr-1 inline-block align-middle text-stone-300 dark:text-zinc-600">
            {expanded ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
          </span>
          <span className={`inline-block rounded-md px-2 py-0.5 text-xs font-semibold tabular-nums ${TONE_CLASS[scoreTone(r.score)]}`}>
            {r.score}
          </span>
          <span className="ml-1.5 inline-flex gap-1 align-middle text-stone-400 dark:text-zinc-500">
            {r.signals.includes("need") && <MessageSquare className="h-3.5 w-3.5" aria-label={signalTitle("need")} />}
            {r.has_media && <Image className="h-3.5 w-3.5" aria-label={t("ui.conversationsPage.hasPhoto")} />}
            {r.in_run && (
              <span title={t("ui.conversationsPage.foundByRun")} className="text-amber-500">
                <Sparkles className="h-3.5 w-3.5" aria-label={t("ui.conversationsPage.foundByRun")} />
              </span>
            )}
          </span>
        </td>
        <td className="px-3 py-2.5 align-top max-w-xl">
          {openUrl ? (
            <a
              href={openUrl}
              target="_blank"
              rel="noopener noreferrer"
              onClick={(e) => e.stopPropagation()}
              className={`block text-stone-700 hover:text-amber-700 dark:text-zinc-300 dark:hover:text-amber-400 ${expanded ? "" : "line-clamp-2"}`}
            >
              {r.text}
            </a>
          ) : (
            <p className={`text-stone-700 dark:text-zinc-300 ${expanded ? "" : "line-clamp-2"}`}>{r.text}</p>
          )}
        </td>
        <td className="px-3 py-2.5 align-top text-xs whitespace-nowrap">
          <a
            href={authorUrl || openUrl}
            target="_blank"
            rel="noopener noreferrer"
            onClick={(e) => e.stopPropagation()}
            className="inline-flex items-center gap-1 text-stone-600 hover:text-amber-600 dark:text-zinc-300 dark:hover:text-amber-400"
          >
            {authorLabel}
            <ExternalLink className="h-3 w-3" />
          </a>
          {openUrl && (
            <a
              href={openUrl}
              target="_blank"
              rel="noopener noreferrer"
              onClick={(e) => e.stopPropagation()}
              className="mt-0.5 inline-flex items-center gap-1 text-amber-600 hover:underline dark:text-amber-400"
            >
              {t(leadOpenLabel(r))} <ExternalLink className="h-3 w-3" />
            </a>
          )}
          {!nostr && (
            <div className="mt-0.5 inline-flex items-center gap-1 text-stone-400 dark:text-zinc-500">
              <Users className="h-3 w-3" />
              {compactCount(r.author_followers)}
            </div>
          )}
          {nostr && r.author_lud16 && (
            <div className="mt-0.5 text-stone-400 dark:text-zinc-500">{r.author_lud16}</div>
          )}
        </td>
        <td className="px-3 py-2.5 align-top text-xs text-stone-500 dark:text-zinc-400 tabular-nums">
          {r.reply_count}
        </td>
        <td className="px-3 py-2.5 align-top text-xs text-stone-400 dark:text-zinc-500 whitespace-nowrap">
          {when(r.posted_at, timeZone)}
        </td>
        <td className="px-3 py-2.5 align-top text-right whitespace-nowrap">
          <span className="inline-flex gap-2">
            <button
              onClick={onReply}
              title={r.reply_tweet_id ? t("ui.conversationsPage.replyAgain") : t("ui.conversationsPage.replyTitle")}
              className={replying ? "text-amber-500" : "text-stone-300 hover:text-amber-500 dark:text-zinc-600"}
            >
              <Reply className="h-4 w-4" />
            </button>
            {STATUS_ACTIONS.map(({ status, Icon, title }) => (
              <button
                key={status}
                onClick={(e) => onMark(e, r, status)}
                title={t(title)}
                className={r.status === status ? "text-amber-500" : "text-stone-300 hover:text-amber-500 dark:text-zinc-600"}
              >
                <Icon className="h-4 w-4" />
              </button>
            ))}
          </span>
        </td>
      </tr>
      {expanded && (
        <tr className={`border-b border-stone-100 dark:border-zinc-900 ${dim}`}>
          <td colSpan={6} className="px-3 pb-3 pt-0">
            <div className="ml-6 grid gap-x-8 gap-y-1 rounded-lg bg-stone-50 p-3 text-xs text-stone-500 dark:bg-zinc-900/60 dark:text-zinc-400 sm:grid-cols-2">
              <div className="flex flex-wrap gap-1.5 sm:col-span-2">
                {r.signals.length === 0 && <span>{t("ui.conversationsPage.noSignals")}</span>}
                {r.signals.map((s) => (
                  <span key={s} className="rounded-full border border-stone-300 px-2 py-0.5 dark:border-zinc-700" title={signalTitle(s)}>
                    {signalTitle(s)}
                  </span>
                ))}
              </div>
              {r.author_location && (
                <div className="inline-flex items-center gap-1"><MapPin className="h-3 w-3" /> {r.author_location}</div>
              )}
              <div>{nostr ? `⚡ ${r.like_count}` : `♥ ${r.like_count}`} · {r.is_reply ? t("ui.conversationsPage.isReply") : t("ui.conversationsPage.topOfThread")}</div>
              <div>{t("ui.conversationsPage.foundSeen", { found: when(r.found_at, timeZone), seen: when(r.last_seen_at, timeZone) })}</div>
              <div><Tx ns={WORDS} k="ui.conversationsPage.from" components={{ sources: <span className="text-stone-700 dark:text-zinc-300">{sources}</span> }} />{r.status_at && <> · {t(STATUS_WORD[r.status])} {when(r.status_at, timeZone)}</>}</div>
              {replyUrl && (
                <a
                  href={replyUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  onClick={(e) => e.stopPropagation()}
                  className="inline-flex items-center gap-1 text-amber-600 hover:underline dark:text-amber-400"
                >
                  <Reply className="h-3 w-3" /> {t(nostr ? "ui.conversationsPage.repliedOnNostr" : "ui.conversationsPage.replied", { when: when(r.replied_at, timeZone) })}
                </a>
              )}
              {openUrl && (
                <a
                  href={openUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  onClick={(e) => e.stopPropagation()}
                  className="inline-flex items-center gap-1 text-amber-600 hover:underline dark:text-amber-400 sm:col-span-2"
                >
                  {t(leadOpenLabel(r))} <ExternalLink className="h-3 w-3" />
                </a>
              )}
            </div>
            {replying && (
              <ConversationReplyEditor
                row={r}
                onClose={onReplyClose}
                onPosted={onReplied}
                onNeedsXConnect={onNeedsXConnect}
                onNeedsNostrAgent={onNeedsNostrAgent}
              />
            )}
          </td>
        </tr>
      )}
    </>
  );
}
