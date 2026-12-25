// Compact multi-select channel chips shared by Posts and Calendar. None
// selected (or every channel) shows every post; a subset keeps posts destined
// for or sent on any selected channel. Styling matches the composer's channel
// chips: rounded-full, icon, amber when on.

import { Check } from "lucide-react";
import { ChannelIcon } from "./ChannelCard";
import { CHANNELS, type ChannelId } from "../lib/channels";
import { useT } from "../i18n";

export default function ChannelFilter({
  selected, onToggle, disabled = false, label, testId = "channel-filter", hint,
}: {
  selected: ReadonlySet<ChannelId>;
  onToggle: (id: ChannelId) => void;
  disabled?: boolean;
  /** Overrides the default "Channels" heading so two rows on one page stay distinct. */
  label?: string;
  testId?: string;
  hint?: string;
}) {
  const t = useT();
  const none = selected.size === 0;
  const heading = label ?? t("ui.channelFilter.label");

  return (
    <div
      className="flex flex-wrap items-center gap-2"
      data-testid={testId}
      role="group"
      aria-label={heading}
    >
      <span className="font-mono text-[11px] uppercase tracking-widest text-stone-500 dark:text-zinc-500">
        {heading}
      </span>
      {CHANNELS.map((c) => {
        const on = selected.has(c.id);
        return (
          <button
            key={c.id}
            type="button"
            aria-pressed={on}
            disabled={disabled}
            onClick={() => onToggle(c.id)}
            title={on ? t("ui.channelFilter.showing", { channel: c.label }) : t("ui.channelFilter.hiding", { channel: c.label })}
            className={`inline-flex max-w-full items-center gap-1.5 rounded-full border px-3 py-1 text-xs transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${
              on
                ? "border-amber-400 bg-amber-400/15 text-amber-800 dark:text-amber-200"
                : "border-stone-300 text-stone-500 hover:border-stone-400 hover:text-stone-800 dark:border-zinc-700 dark:text-zinc-400 dark:hover:border-zinc-500 dark:hover:text-zinc-200"
            }`}
          >
            {on ? <Check className="h-3 w-3" /> : <ChannelIcon id={c.id} className="h-3 w-3" />}
            <span>{c.label}</span>
          </button>
        );
      })}
      {hint && (
        <span className="text-[11px] text-stone-400 dark:text-zinc-500">{hint}</span>
      )}
      {!hint && none && (
        <span className="text-[11px] text-stone-400 dark:text-zinc-500">
          {t("ui.channelFilter.allHint")}
        </span>
      )}
    </div>
  );
}
