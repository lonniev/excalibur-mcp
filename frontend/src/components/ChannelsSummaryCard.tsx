// Profile's one-line view of Channels: a pill per channel and a link to manage them.

import { Link } from "react-router-dom";
import { ArrowRight, Radio } from "lucide-react";
import { useAppShell } from "@tollbooth-dpyc/web/react";
import { ChannelIcon, StatusPill } from "./ChannelCard";
import { useChannelStatuses } from "../lib/channelStatus";
import { CHANNELS } from "../lib/channels";
import { useT } from "../i18n";

export default function ChannelsSummaryCard() {
  const t = useT();
  const { npub } = useAppShell().session;
  const { statuses } = useChannelStatuses(npub);
  return (
    <section className="rounded-xl border border-stone-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900">
      <div className="flex flex-wrap items-center gap-2">
        <Radio className="h-4 w-4 text-amber-500" />
        <span className="text-sm font-medium">{t("ui.channels.title")}</span>
        <Link
          to="/channels"
          className="ml-auto inline-flex items-center gap-1 text-xs font-medium text-amber-700 hover:underline dark:text-amber-400"
        >
          {t("ui.channels.manage")} <ArrowRight className="h-3.5 w-3.5" />
        </Link>
      </div>
      <div className="mt-2.5 flex flex-wrap gap-2">
        {CHANNELS.map((c) => (
          <span key={c.id} className="inline-flex items-center gap-1.5">
            <span className={`flex h-5 w-5 items-center justify-center rounded-md ${c.accent}`}>
              <ChannelIcon id={c.id} className="h-3 w-3" />
            </span>
            <span className="text-xs text-stone-600 dark:text-zinc-300">{c.label}</span>
            <StatusPill status={statuses[c.id]} />
          </span>
        ))}
      </div>
    </section>
  );
}
