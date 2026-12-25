// Channels — where a patron connects the identities eXcalibur posts as, one
// card per channel. Kept off the Profile page so neither becomes a wall of text.

import { useState } from "react";
import { useAppShell } from "@tollbooth-dpyc/web/react";
import ChannelCard from "./ChannelCard";
import NostrConnectPanel from "./NostrConnectPanel";
import XConnectPanel from "./XConnectPanel";
import { useChannelStatuses } from "../lib/channelStatus";
import {
  CHANNELS,
  defaultChannelsForNewPost,
  loadDefaultChannels,
  saveDefaultChannels,
  type ChannelId,
  type ChannelSelection,
} from "../lib/channels";
import { useT } from "../i18n";

export default function ChannelsPage() {
  const t = useT();
  const { npub } = useAppShell().session;
  const { statuses, refresh } = useChannelStatuses(npub);
  const [saved, setSaved] = useState<ChannelSelection | null>(() => loadDefaultChannels(npub));
  const [open, setOpen] = useState<ChannelId | null>(null);

  // Until the patron picks, the shown defaults are what a new post would use.
  const defaults = defaultChannelsForNewPost(saved, statuses);

  function toggleDefault(id: ChannelId) {
    const next = { ...defaults, [id]: !defaults[id] };
    if (!next.x && !next.nostr) return; // at least one channel stays on
    setSaved(next);
    saveDefaultChannels(npub, next);
  }

  const summary: Record<ChannelId, string> = {
    nostr: t("ui.channels.nostrSummary"),
    x: t("ui.channels.xSummary"),
  };

  return (
    <div className="mx-auto w-full max-w-4xl px-4 py-8">
      <header className="mb-5">
        <h1 className="text-xl font-semibold text-stone-900 dark:text-zinc-50">{t("ui.channels.title")}</h1>
        <p className="mt-1 text-sm text-stone-500 dark:text-zinc-400">{t("ui.channels.subtitle")}</p>
      </header>
      <div className="grid gap-4 md:grid-cols-2">
        {CHANNELS.map((channel) => (
          <ChannelCard
            key={channel.id}
            channel={channel}
            status={statuses[channel.id]}
            summary={summary[channel.id]}
            isDefault={defaults[channel.id]}
            onToggleDefault={() => toggleDefault(channel.id)}
            open={open === channel.id}
            onToggleOpen={() => setOpen((o) => (o === channel.id ? null : channel.id))}
          >
            {channel.id === "nostr" ? (
              <NostrConnectPanel onChanged={() => void refresh()} />
            ) : (
              <XConnectPanel embedded onChanged={() => void refresh()} />
            )}
          </ChannelCard>
        ))}
      </div>
    </div>
  );
}
