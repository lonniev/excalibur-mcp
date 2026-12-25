// Nostr channel configuration — the patron's OWN Nostr agent.
//
// eXcalibur posts to Nostr as an agent it holds for each patron, never as a
// fixed identity. This panel reads that agent (get_nostr_agent), lets the
// patron name it and give it an optional NIP-05 and extra relays
// (provision_nostr_agent), and guards rotating its key behind a confirm.

import { useEffect, useState } from "react";
import { Check, Copy, KeyRound, Loader2, Radio, RefreshCw } from "lucide-react";
import { InfoTip } from "@tollbooth-dpyc/web/react";
import {
  getNostrAgent,
  provisionNostrAgent,
  type FirstPartyRelayStatus,
  type Nip05RegistrationStatus,
  type NostrAgentIdentity,
} from "../lib/mcp";
import { shortenKey } from "../lib/channels";
import { readAgenticPayLud16 } from "../lib/agenticPayLud16";
import { useT } from "../i18n";

const input =
  "w-full rounded-lg border border-stone-300 bg-white px-3 py-2 text-sm text-stone-900 placeholder:text-stone-400 outline-hidden focus:border-amber-500 dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-100 dark:placeholder:text-zinc-600";
const label = "mb-1 flex items-center gap-1 text-xs font-medium text-stone-600 dark:text-zinc-400";
const ghost =
  "inline-flex items-center gap-1.5 rounded-lg border border-stone-300 px-3 py-1.5 text-sm text-stone-600 transition-colors hover:bg-stone-100 disabled:opacity-40 dark:border-zinc-700 dark:text-zinc-300 dark:hover:bg-zinc-800";

function CopyButton({ value, title }: { value: string; title: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      title={title}
      aria-label={title}
      onClick={() => {
        void navigator.clipboard?.writeText(value).then(() => {
          setCopied(true);
          window.setTimeout(() => setCopied(false), 1500);
        });
      }}
      className="inline-flex h-6 w-6 flex-none items-center justify-center rounded-md text-stone-400 hover:bg-stone-100 hover:text-stone-700 dark:hover:bg-zinc-800 dark:hover:text-zinc-200"
    >
      {copied ? <Check className="h-3.5 w-3.5 text-green-500" /> : <Copy className="h-3.5 w-3.5" />}
    </button>
  );
}

function KeyRow({ name, value, short, tip }: { name: string; value: string; short?: string; tip?: string }) {
  const t = useT();
  return (
    <div className="flex items-center gap-2 text-xs">
      <span className="w-16 flex-none text-stone-500 dark:text-zinc-500">{name}</span>
      <code className="min-w-0 truncate font-mono text-stone-800 dark:text-zinc-200" title={value}>
        {short ?? value}
      </code>
      <CopyButton value={value} title={t("ui.nostrConnectPanel.copy", { what: name })} />
      {tip && <InfoTip text={tip} label={tip} />}
    </div>
  );
}

export default function NostrConnectPanel({ onChanged }: { onChanged?: () => void }) {
  const t = useT();
  const [agent, setAgent] = useState<NostrAgentIdentity | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [about, setAbout] = useState("");
  const [nip05, setNip05] = useState("");
  const [lud16, setLud16] = useState("");
  const [agenticPayLud16, setAgenticPayLud16] = useState<string | null>(null);
  const [relays, setRelays] = useState("");
  const [busy, setBusy] = useState<"save" | "rotate" | null>(null);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [firstParty, setFirstParty] = useState<FirstPartyRelayStatus | null>(null);
  const [nip05Reg, setNip05Reg] = useState<Nip05RegistrationStatus | null>(null);

  function fill(a: NostrAgentIdentity) {
    setDisplayName(a.display_name ?? "");
    setAbout(a.about ?? "");
    setNip05(a.nip05 ?? "");
    setLud16(a.lud16 ?? "");
    // ``relays`` is the published list (first-party + extras + DPYC registry).
    // The extras box edits only the patron's stored extras.
    const extras = a.extra_relays
      ?? (a.relays ?? []).filter((r) => r !== "wss://relay.tollbooth-dpyc.org");
    setRelays(extras.join("\n"));
  }

  async function load() {
    setLoading(true);
    setLoadError("");
    try {
      const a = await getNostrAgent();
      if (a.error || a.success === false) {
        setLoadError(a.message || a.error || t("ui.nostrConnectPanel.loadFailed"));
      } else {
        setAgent(a);
        if (a.provisioned) fill(a);
      }
    } catch (e) {
      setLoadError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
    // Best-effort: suggest the wallet's Lightning address from Agentic Pay, silently.
    void readAgenticPayLud16().then(setAgenticPayLud16);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const provisioned = !!agent?.provisioned;

  async function save(rotate: boolean) {
    if (rotate && !window.confirm(t("ui.nostrConnectPanel.rotateConfirm"))) return;
    setBusy(rotate ? "rotate" : "save");
    setError("");
    setNote("");
    try {
      const extra = relays.split(/[\s,]+/).map((r) => r.trim()).filter(Boolean);
      const r = await provisionNostrAgent({
        displayName: displayName.trim(),
        about: about.trim(),
        nip05: nip05.trim(),
        lud16: lud16.trim(),
        relays: extra,
        rotate,
      });
      if (r.error || (r.success === false && !r.agent_npub)) {
        setError(r.message || r.error || t("ui.nostrConnectPanel.saveFailed"));
        return;
      }
      setFirstParty(r.first_party_relay ?? null);
      setNip05Reg(r.nip05_registration ?? null);
      const accepted = (r.profile?.accepted ?? 0) + (r.relay_list?.accepted ?? 0);
      setNote(
        rotate
          ? t("ui.nostrConnectPanel.rotated")
          : accepted > 0
            ? t("ui.nostrConnectPanel.saved")
            : t("ui.nostrConnectPanel.savedNoRelay"),
      );
      const fresh = await getNostrAgent();
      if (!fresh.error && fresh.success !== false) {
        setAgent(fresh);
        if (fresh.provisioned) fill(fresh);
      }
      onChanged?.();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  if (loading) {
    return (
      <p className="flex items-center gap-1.5 text-xs text-stone-400 dark:text-zinc-500">
        <Loader2 className="h-3.5 w-3.5 animate-spin" /> {t("ui.nostrConnectPanel.checking")}
      </p>
    );
  }

  if (loadError) {
    return (
      <div className="space-y-2">
        <p className="text-xs text-amber-700 dark:text-amber-400">{loadError}</p>
        <button type="button" onClick={() => void load()} className={ghost}>
          <RefreshCw className="h-4 w-4" /> {t("ui.nostrConnectPanel.checkAgain")}
        </button>
      </div>
    );
  }

  const relayCount = agent?.relays?.length ?? 0;
  const announced = !!(agent?.profile_event_id || agent?.relay_list_event_id);

  return (
    <div className="space-y-4">
      {provisioned && agent && (
        <div className="space-y-1.5 rounded-lg bg-stone-50 p-3 dark:bg-zinc-950/60">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-sm font-medium text-stone-900 dark:text-zinc-100">
              {agent.display_name || t("ui.nostrConnectPanel.unnamed")}
            </span>
            {agent.nip05 && <span className="font-mono text-xs text-violet-600 dark:text-violet-300">{agent.nip05}</span>}
            <span
              className={`ml-auto inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] ${
                announced
                  ? "bg-green-500/10 text-green-700 dark:text-green-400"
                  : "bg-amber-500/10 text-amber-700 dark:text-amber-400"
              }`}
            >
              <Radio className="h-3 w-3" />
              {announced
                ? t("ui.nostrConnectPanel.relayCount", { n: relayCount })
                : t("ui.nostrConnectPanel.notAnnounced")}
            </span>
          </div>
          {agent.agent_npub && (
            <KeyRow name="npub" value={agent.agent_npub} short={shortenKey(agent.agent_npub, 12, 8)} />
          )}
          {agent.agent_pubkey_hex && (
            <KeyRow
              name={t("ui.nostrConnectPanel.hex")}
              value={agent.agent_pubkey_hex}
              tip={t("ui.nostrConnectPanel.hexTip")}
            />
          )}
          {firstParty && (
            <p
              className={`text-[11px] ${
                firstParty.accepted ? "text-green-700 dark:text-green-400" : "text-amber-700 dark:text-amber-400"
              }`}
            >
              {firstParty.accepted
                ? t("ui.nostrConnectPanel.firstPartyOk")
                : t("ui.nostrConnectPanel.firstPartyRefused")}
            </p>
          )}
          {nip05Reg && (
            <p
              className={`text-[11px] ${
                nip05Reg.ok ? "text-green-700 dark:text-green-400" : "text-amber-700 dark:text-amber-400"
              }`}
            >
              {nip05Reg.action === "clear"
                ? nip05Reg.ok
                  ? t("ui.nostrConnectPanel.nip05Cleared")
                  : nip05Reg.hint || nip05Reg.error
                : nip05Reg.ok
                  ? t("ui.nostrConnectPanel.nip05Registered", { nip05: nip05Reg.nip05 ?? "" })
                  : nip05Reg.conflict
                    ? t("ui.nostrConnectPanel.nip05Taken", { nip05: nip05.trim() })
                    : t("ui.nostrConnectPanel.nip05RegisterFailed", { nip05: nip05.trim() })}
            </p>
          )}
        </div>
      )}

      <div className="grid gap-3 sm:grid-cols-2">
        <div>
          <label className={label} htmlFor="nostr-agent-name">{t("ui.nostrConnectPanel.displayName")}</label>
          <input
            id="nostr-agent-name"
            value={displayName}
            maxLength={64}
            onChange={(e) => setDisplayName(e.target.value)}
            placeholder={t("ui.nostrConnectPanel.displayNamePlaceholder")}
            className={input}
          />
        </div>
        <div>
          <label className={label} htmlFor="nostr-agent-nip05">
            {t("ui.nostrConnectPanel.nip05")}
            <InfoTip text={t("ui.nostrConnectPanel.nip05Tip")} />
          </label>
          <input
            id="nostr-agent-nip05"
            value={nip05}
            onChange={(e) => setNip05(e.target.value)}
            placeholder="your-agent@tollbooth-dpyc.org"
            className={`${input} font-mono`}
          />
        </div>
        <div className="sm:col-span-2">
          <label className={label} htmlFor="nostr-agent-lud16">
            {t("ui.nostrConnectPanel.lud16")}
            <InfoTip text={t("ui.nostrConnectPanel.lud16Tip")} />
          </label>
          <input
            id="nostr-agent-lud16"
            value={lud16}
            onChange={(e) => setLud16(e.target.value)}
            placeholder="you@getalby.com"
            autoComplete="off"
            spellCheck={false}
            className={`${input} font-mono`}
          />
          {agenticPayLud16 && agenticPayLud16.toLowerCase() !== lud16.trim().toLowerCase() && (
            <div className="mt-1.5 flex flex-wrap items-center gap-2 text-xs text-stone-500 dark:text-zinc-400">
              <span>
                ⚡ {t("ui.nostrConnectPanel.lud16FromAgenticPay")}{" "}
                <code className="font-mono text-stone-800 dark:text-zinc-200">{agenticPayLud16}</code>
              </span>
              <button
                type="button"
                onClick={() => setLud16(agenticPayLud16)}
                className="rounded-md border border-amber-400/60 px-2 py-0.5 text-xs text-amber-700 hover:bg-amber-50 dark:text-amber-300 dark:hover:bg-amber-500/10"
              >
                {t("ui.nostrConnectPanel.lud16UseAgenticPay")}
              </button>
            </div>
          )}
        </div>
        <div className="sm:col-span-2">
          <label className={label} htmlFor="nostr-agent-about">{t("ui.nostrConnectPanel.about")}</label>
          <input
            id="nostr-agent-about"
            value={about}
            maxLength={600}
            onChange={(e) => setAbout(e.target.value)}
            placeholder={t("ui.nostrConnectPanel.aboutPlaceholder")}
            className={input}
          />
        </div>
        <div className="sm:col-span-2">
          <label className={label} htmlFor="nostr-agent-relays">
            {t("ui.nostrConnectPanel.relays")}
            <InfoTip text={t("ui.nostrConnectPanel.relaysTip")} />
          </label>
          <textarea
            id="nostr-agent-relays"
            value={relays}
            rows={2}
            onChange={(e) => setRelays(e.target.value)}
            placeholder="wss://relay.example.com"
            className={`${input} resize-none font-mono text-xs`}
          />
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          onClick={() => void save(false)}
          disabled={busy !== null}
          className="inline-flex items-center gap-1.5 rounded-lg bg-violet-600 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-violet-500 disabled:opacity-40"
        >
          {busy === "save" ? <Loader2 className="h-4 w-4 animate-spin" /> : <Radio className="h-4 w-4" />}
          {provisioned ? t("ui.nostrConnectPanel.update") : t("ui.nostrConnectPanel.provision")}
        </button>
        {provisioned && (
          <button
            type="button"
            onClick={() => void save(true)}
            disabled={busy !== null}
            title={t("ui.nostrConnectPanel.rotateTitle")}
            className={`${ghost} hover:text-rose-600`}
          >
            {busy === "rotate" ? <Loader2 className="h-4 w-4 animate-spin" /> : <KeyRound className="h-4 w-4" />}
            {t("ui.nostrConnectPanel.rotate")}
          </button>
        )}
      </div>

      {error && (
        <div className="rounded-lg border border-red-200 bg-red-50 p-2.5 text-xs text-red-700 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-400">
          {error}
        </div>
      )}
      {note && <p className="text-xs text-stone-500 dark:text-zinc-400">{note}</p>}
    </div>
  );
}
