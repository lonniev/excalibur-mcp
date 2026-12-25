// The composer's channel chips: which channels this post goes to, plus the
// compact Nostr format strip (doc.nostr) when Nostr is on.

import { useState } from "react";
import { Link } from "react-router-dom";
import { Check, ChevronDown, ChevronUp } from "lucide-react";
import { ChannelIcon } from "./ChannelCard";
import {
  CHANNELS,
  isUsable,
  parseHashtagInput,
  type ChannelId,
  type ChannelSelection,
  type ChannelStatuses,
  type NostrOptions,
} from "../lib/channels";
import { useT } from "../i18n";

export interface ChannelOutcome {
  id: ChannelId;
  ok: boolean;
  /** Link to what was published (tweet URL, nevent/naddr). */
  href?: string;
  label: string;
  detail?: string;
}

const field =
  "w-full rounded-md border border-zinc-700 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600 outline-hidden focus:border-violet-400";

export default function ChannelPicker({
  selection, onChange, statuses, nostr, onNostrChange, outcomes,
}: {
  selection: ChannelSelection;
  onChange: (next: ChannelSelection) => void;
  statuses: ChannelStatuses;
  nostr: NostrOptions;
  onNostrChange: (next: NostrOptions) => void;
  outcomes: ChannelOutcome[];
}) {
  const t = useT();
  const [prompt, setPrompt] = useState<ChannelId | null>(null);
  const [formatOpen, setFormatOpen] = useState(false);
  const [tagText, setTagText] = useState<string | null>(null);

  function click(id: ChannelId) {
    const on = selection[id];
    if (!on && !isUsable(statuses[id]) && statuses[id].state !== "loading") {
      setPrompt(id);
      return;
    }
    setPrompt(null);
    const next = { ...selection, [id]: !on };
    if (!next.x && !next.nostr) return; // a post goes somewhere
    onChange(next);
  }

  const labelOf = (id: ChannelId) => CHANNELS.find((c) => c.id === id)!.label;

  return (
    <div className="mb-3 space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-[11px] uppercase tracking-widest text-zinc-500">{t("ui.channelPicker.postTo")}</span>
        {CHANNELS.map((c) => {
          const on = selection[c.id];
          const usable = isUsable(statuses[c.id]);
          const identity = statuses[c.id].identity;
          return (
            <button
              key={c.id}
              type="button"
              aria-pressed={on}
              onClick={() => click(c.id)}
              title={usable ? c.label : t("ui.channelPicker.notConnected", { channel: c.label })}
              className={`inline-flex max-w-full items-center gap-1.5 rounded-full border px-3 py-1 text-xs transition-colors ${
                on
                  ? "border-amber-400 bg-amber-400/15 text-amber-200"
                  : usable
                    ? "border-zinc-700 text-zinc-400 hover:border-zinc-500 hover:text-zinc-200"
                    : "border-dashed border-zinc-800 text-zinc-600"
              }`}
            >
              {on ? <Check className="h-3 w-3" /> : <ChannelIcon id={c.id} className="h-3 w-3" />}
              <span>{c.label}</span>
              {identity && <span className="max-w-[12rem] truncate font-mono text-[11px] opacity-70">· {identity}</span>}
            </button>
          );
        })}
        {selection.nostr && (
          <button
            type="button"
            onClick={() => setFormatOpen((o) => !o)}
            aria-expanded={formatOpen}
            className="inline-flex items-center gap-1 rounded-full px-2 py-1 text-[11px] text-violet-300 hover:bg-violet-500/10"
          >
            {nostr.kind === 30023 ? t("ui.channelPicker.article") : t("ui.channelPicker.note")}
            {formatOpen ? <ChevronUp className="h-3 w-3" /> : <ChevronDown className="h-3 w-3" />}
          </button>
        )}
      </div>

      {prompt && (
        <div className="flex flex-wrap items-center gap-2 rounded-md border border-zinc-800 bg-zinc-900/70 px-3 py-1.5 text-xs text-zinc-400">
          <span>{t("ui.channelPicker.connectPrompt", { channel: labelOf(prompt) })}</span>
          <Link to="/channels" className="font-medium text-amber-300 hover:underline">
            {t("ui.channelPicker.openChannels")}
          </Link>
          {statuses[prompt].state === "unknown" && (
            <button
              type="button"
              onClick={() => {
                const next = { ...selection, [prompt]: true };
                onChange(next);
                setPrompt(null);
              }}
              className="text-zinc-500 hover:text-zinc-300"
            >
              {t("ui.channelPicker.selectAnyway")}
            </button>
          )}
          <button type="button" onClick={() => setPrompt(null)} className="ml-auto text-zinc-600 hover:text-zinc-300">
            {t("ui.channelPicker.dismiss")}
          </button>
        </div>
      )}

      {selection.nostr && formatOpen && (
        <div className="space-y-2 rounded-lg border border-violet-500/30 bg-violet-500/5 p-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-[10px] uppercase tracking-widest text-violet-300/80">{t("ui.channelPicker.format")}</span>
            <div className="inline-flex rounded-full border border-zinc-700 p-0.5">
              {([1, 30023] as const).map((k) => (
                <button
                  key={k}
                  type="button"
                  aria-pressed={nostr.kind === k}
                  onClick={() => onNostrChange({ ...nostr, kind: k })}
                  className={`rounded-full px-2.5 py-0.5 text-[11px] transition-colors ${
                    nostr.kind === k ? "bg-violet-500 text-white" : "text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  {k === 1 ? t("ui.channelPicker.note") : t("ui.channelPicker.article")}
                </button>
              ))}
            </div>
          </div>
          <div className="grid gap-2 sm:grid-cols-2">
            {nostr.kind === 30023 && (
              <input
                value={nostr.title ?? ""}
                maxLength={200}
                onChange={(e) => onNostrChange({ ...nostr, title: e.target.value })}
                placeholder={t("ui.channelPicker.titlePlaceholder")}
                className={field}
              />
            )}
            <input
              value={tagText ?? (nostr.hashtags ?? []).join(", ")}
              onChange={(e) => {
                setTagText(e.target.value);
                onNostrChange({ ...nostr, hashtags: parseHashtagInput(e.target.value) });
              }}
              onBlur={() => setTagText(null)}
              placeholder={t("ui.channelPicker.hashtagsPlaceholder")}
              className={field}
            />
            {nostr.kind === 30023 && (
              <input
                value={nostr.teaser ?? ""}
                maxLength={500}
                onChange={(e) => onNostrChange({ ...nostr, teaser: e.target.value })}
                placeholder={t("ui.channelPicker.teaserPlaceholder")}
                className={`${field} sm:col-span-2`}
              />
            )}
          </div>
        </div>
      )}

      {outcomes.length > 0 && (
        <div className="flex flex-wrap gap-2">
          {outcomes.map((o) => (
            <span
              key={o.id}
              title={o.detail}
              className={`inline-flex max-w-full items-center gap-1.5 rounded-full px-2.5 py-1 text-xs ${
                o.ok ? "bg-green-500/10 text-green-300" : "bg-rose-500/10 text-rose-300"
              }`}
            >
              <ChannelIcon id={o.id} className="h-3 w-3" />
              <span>{labelOf(o.id)}</span>
              {o.href ? (
                <a href={o.href} target="_blank" rel="noopener noreferrer" className="truncate font-mono underline-offset-2 hover:underline">
                  {o.label}
                </a>
              ) : (
                <span className="truncate">{o.label}</span>
              )}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}
