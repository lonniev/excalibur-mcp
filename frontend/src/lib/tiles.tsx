// eXcalibur's decoration on the shared wallet: an X-influencer ladder on the
// top-up tiles and the same names on active credit tranches.

import { Hourglass, Megaphone, MessagesSquare, Quote, Radio, Sparkles, TrendingUp, type LucideIcon } from "lucide-react";
import type { DecorateTile, DecorateTranche } from "@tollbooth-dpyc/web/react";
import { tr } from "../i18n/index.ts";
import type { MessageKey } from "../i18n/en.ts";

const DAY_MS = 24 * 60 * 60 * 1000;

const LOOKS: Record<number, { name: MessageKey; Mark: LucideIcon }> = {
  100: { name: "lib.tiles.spark", Mark: Sparkles },
  500: { name: "lib.tiles.thread", Mark: MessagesSquare },
  1_000: { name: "lib.tiles.reach", Mark: Radio },
  5_000: { name: "lib.tiles.viral", Mark: TrendingUp },
  25_000: { name: "lib.tiles.mainstage", Mark: Megaphone },
};

const CUSTOM: { name: MessageKey; Mark: LucideIcon } = { name: "lib.tiles.quote", Mark: Quote };

function look(sats: number): { name: MessageKey; Mark: LucideIcon } {
  return LOOKS[sats] ?? CUSTOM;
}

function Mark({ Icon, soon }: { Icon: LucideIcon; soon?: boolean }) {
  return (
    <span className={soon ? "tb-wallet-mark tb-wallet-mark-soon" : "tb-wallet-mark"} aria-hidden="true">
      <Icon size={18} strokeWidth={1.75} aria-hidden="true" />
      {soon ? <Hourglass className="tb-wallet-mark-hourglass" size={12} strokeWidth={2} aria-hidden="true" /> : null}
    </span>
  );
}

/** True when a tranche expires within 24 hours, including one already due. */
export function expiresWithin24h(expiresAt: string | null, now = Date.now()): boolean {
  if (!expiresAt) return false;
  const t = Date.parse(expiresAt);
  return Number.isFinite(t) && t - now <= DAY_MS;
}

export const decorateTile: DecorateTile = (sats) => {
  const found = LOOKS[sats];
  if (!found) return undefined;
  return { name: tr(found.name), mark: <Mark Icon={found.Mark} /> };
};

export const decorateTranche: DecorateTranche = (tranche) => {
  const found = look(tranche.amount_sats);
  return { name: tr(found.name), mark: <Mark Icon={found.Mark} soon={expiresWithin24h(tranche.expires_at)} /> };
};
