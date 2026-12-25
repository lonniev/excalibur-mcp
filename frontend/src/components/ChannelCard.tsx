// One channel's card on the Channels page: icon, name, live status pill,
// one-line summary, default-for-new-posts switch, and a Configure button that
// opens the channel's own setup inline. Every channel renders through this
// same shell; only the setup panel inside differs.

import type { ReactNode } from "react";
import { ChevronDown, ChevronUp, Loader2 } from "lucide-react";
import type { ChannelDescriptor, ChannelStatus } from "../lib/channels";
import { useT } from "../i18n";

export function ChannelIcon({ id, className = "h-4 w-4" }: { id: ChannelDescriptor["id"]; className?: string }) {
  if (id === "nostr") {
    // Nostr's mark is not in lucide; a simple bolt reads as Nostr at small sizes.
    return (
      <svg viewBox="0 0 24 24" className={className} fill="currentColor" aria-hidden="true">
        <path d="M13 2 4 14h6l-1 8 9-12h-6l1-8z" />
      </svg>
    );
  }
  return (
    <svg viewBox="0 0 24 24" className={className} fill="currentColor" aria-hidden="true">
      <path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z" />
    </svg>
  );
}

export function StatusPill({ status }: { status: ChannelStatus }) {
  const t = useT();
  const base = "inline-flex max-w-full items-center gap-1.5 rounded-full px-2 py-0.5 text-[11px] font-medium";
  if (status.state === "loading") {
    return (
      <span className={`${base} bg-stone-100 text-stone-500 dark:bg-zinc-800 dark:text-zinc-400`}>
        <Loader2 className="h-3 w-3 animate-spin" /> {t("ui.channels.statusChecking")}
      </span>
    );
  }
  if (status.state === "connected" || status.state === "warning") {
    const warn = status.state === "warning";
    return (
      <span
        className={`${base} ${
          warn
            ? "bg-amber-500/10 text-amber-700 dark:text-amber-400"
            : "bg-green-500/10 text-green-700 dark:text-green-400"
        }`}
      >
        <span className={`h-1.5 w-1.5 flex-none rounded-full ${warn ? "bg-amber-500" : "bg-green-500"}`} />
        <span className="truncate">
          {warn ? t("ui.channels.statusAttention") : t("ui.channels.statusConnected")}
          {status.identity && <span className="font-mono font-normal"> · {status.identity}</span>}
        </span>
      </span>
    );
  }
  return (
    <span className={`${base} bg-stone-100 text-stone-500 dark:bg-zinc-800 dark:text-zinc-400`}>
      <span className="h-1.5 w-1.5 flex-none rounded-full bg-stone-400 dark:bg-zinc-500" />
      {status.state === "unknown" ? t("ui.channels.statusUnknown") : t("ui.channels.statusNotConnected")}
    </span>
  );
}

export default function ChannelCard({
  channel, status, summary, isDefault, onToggleDefault, open, onToggleOpen, children,
}: {
  channel: ChannelDescriptor;
  status: ChannelStatus;
  summary: string;
  isDefault: boolean;
  onToggleDefault: () => void;
  open: boolean;
  onToggleOpen: () => void;
  children: ReactNode;
}) {
  const t = useT();
  const connected = status.state === "connected" || status.state === "warning";
  return (
    <section
      className={`flex flex-col rounded-2xl border bg-white shadow-xs transition-colors dark:bg-zinc-900 ${
        open ? "border-amber-400/70 md:col-span-2" : "border-stone-200 dark:border-zinc-800"
      }`}
    >
      <div className="flex items-start gap-3 p-4">
        <span className={`flex h-10 w-10 flex-none items-center justify-center rounded-xl ${channel.accent}`}>
          <ChannelIcon id={channel.id} className="h-5 w-5" />
        </span>
        <div className="min-w-0 flex-1 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-base font-semibold text-stone-900 dark:text-zinc-50">{channel.label}</h2>
            <StatusPill status={status} />
          </div>
          <p className="truncate text-xs text-stone-500 dark:text-zinc-400">{summary}</p>
        </div>
      </div>
      <div className="mt-auto flex flex-wrap items-center gap-3 border-t border-stone-100 px-4 py-2.5 dark:border-zinc-800">
        <button
          type="button"
          role="switch"
          aria-checked={isDefault}
          onClick={onToggleDefault}
          className="flex items-center gap-2 text-xs text-stone-600 dark:text-zinc-400"
        >
          <span
            className={`relative inline-flex h-5 w-9 flex-none rounded-full transition-colors ${
              isDefault ? "bg-amber-500" : "bg-stone-300 dark:bg-zinc-700"
            }`}
          >
            <span
              className={`absolute top-0.5 h-4 w-4 rounded-full bg-white shadow-sm transition-transform ${
                isDefault ? "translate-x-4.5" : "translate-x-0.5"
              }`}
            />
          </span>
          {t("ui.channels.defaultOnNew")}
        </button>
        <button
          type="button"
          onClick={onToggleOpen}
          aria-expanded={open}
          className="ml-auto inline-flex items-center gap-1 rounded-lg border border-stone-300 px-3 py-1.5 text-xs font-medium text-stone-700 transition-colors hover:border-amber-400 hover:text-amber-700 dark:border-zinc-700 dark:text-zinc-200 dark:hover:text-amber-300"
        >
          {connected ? t("ui.channels.configure") : t("ui.channels.connect")}
          {open ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
        </button>
      </div>
      {open && <div className="border-t border-stone-100 p-4 dark:border-zinc-800">{children}</div>}
    </section>
  );
}
