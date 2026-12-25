// Live per-patron status of every channel, read once and shared by the
// Channels page, the Profile summary and the composer's chips.

import { useCallback, useEffect, useState } from "react";
import { getNostrAgent, getXConnection, type NostrAgentIdentity } from "./mcp";
import { cachedXProfile, ensureXProfile } from "./xProfile";
import { presentXConnectedCard } from "./xConnectPresentation";
import { LOADING_STATUSES, shortenKey, type ChannelStatuses } from "./channels";

export interface ChannelStatusState {
  statuses: ChannelStatuses;
  /** The Nostr agent identity as read (null until loaded). */
  nostrAgent: NostrAgentIdentity | null;
  refresh: () => Promise<void>;
}

async function readNostr(): Promise<{ status: ChannelStatuses["nostr"]; agent: NostrAgentIdentity | null }> {
  try {
    const agent = await getNostrAgent();
    if (agent.error || agent.success === false) return { status: { state: "unknown", identity: "" }, agent: null };
    if (!agent.provisioned) return { status: { state: "disconnected", identity: "" }, agent };
    const identity = agent.nip05 || shortenKey(agent.agent_npub ?? "");
    // Announced nowhere yet (both announcement ids missing) is a warning, not a failure.
    const announced = !!(agent.profile_event_id || agent.relay_list_event_id);
    return { status: { state: announced ? "connected" : "warning", identity }, agent };
  } catch {
    return { status: { state: "unknown", identity: "" }, agent: null };
  }
}

async function readX(npub: string): Promise<ChannelStatuses["x"]> {
  const r = await getXConnection();
  if (r.kind === "disconnected") return { state: "disconnected", identity: "" };
  if (r.kind === "indeterminate") return { state: "unknown", identity: "" };
  const cached = npub ? cachedXProfile(npub) : null;
  let handle = cached?.username ? `@${cached.username}` : "";
  const card = presentXConnectedCard(r.oauth.access_token_expires_in_seconds ?? null, handle);
  if (!handle && npub) {
    try {
      const p = await ensureXProfile(npub);
      if (p?.username) handle = `@${p.username}`;
    } catch {
      /* handle is a nicety */
    }
  }
  const state = card.level === "ok" ? "connected" : "warning";
  return { state, identity: handle };
}

export function useChannelStatuses(npub: string): ChannelStatusState {
  const [statuses, setStatuses] = useState<ChannelStatuses>(LOADING_STATUSES);
  const [nostrAgent, setNostrAgent] = useState<NostrAgentIdentity | null>(null);

  const refresh = useCallback(async () => {
    const [nostr, x] = await Promise.all([readNostr(), readX(npub)]);
    setNostrAgent(nostr.agent);
    setStatuses({ nostr: nostr.status, x });
  }, [npub]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  return { statuses, nostrAgent, refresh };
}
