/**
 * The patron's Lightning address (lud16) as Agentic Pay knows it.
 *
 * Agentic Pay stores, per saved NWC connection, the wallet's public Lightning
 * address, and reports it on each pairing. The eXcalibur page reads it straight
 * from Agentic Pay as the signed-in patron through @tollbooth-dpyc/web's
 * operatorClient (the tab's session key signs the request, NIP-98). Nothing new
 * is configured or stored: no operator secret, no npub table.
 *
 * Best-effort by design: a patron who does not use Agentic Pay, has not proved
 * their npub there from this browser, or whose wallet has no address gets null,
 * and the Nostr card simply shows no suggestion.
 */

import { getStoredNpub, operatorClient } from "@tollbooth-dpyc/web";

export const AGENTIC_PAY_MCP = "https://agentic-pay.tollbooth-dpyc.com/mcp";

export interface AgenticPayPairing {
  origin_mcp?: string;
  nwc_entry_id?: string;
  lud16?: string | null;
}

export interface AgenticPayNwcEntry {
  id?: string;
  lud16?: string | null;
}

/** Pairings Agentic Pay stores for eXcalibur name it "excalibur-mcp" (its service_status service). */
export function isExcaliburOrigin(origin: string | undefined): boolean {
  return /(^|[^a-z])excalibur/i.test(origin ?? "");
}

function address(value: string | null | undefined): string | null {
  const text = (value ?? "").trim();
  return text.includes("@") ? text : null;
}

/**
 * Pick the address to suggest: the wallet paired with eXcalibur first; otherwise,
 * when every Agentic Pay wallet that has an address agrees on one, that one.
 */
export function pickAgenticPayLud16(
  pairings: AgenticPayPairing[],
  entries: AgenticPayNwcEntry[],
): string | null {
  const byId = new Map(entries.map((e) => [e.id ?? "", e]));
  for (const pairing of pairings) {
    if (!isExcaliburOrigin(pairing.origin_mcp)) continue;
    const found = address(pairing.lud16) ?? address(byId.get(pairing.nwc_entry_id ?? "")?.lud16);
    if (found) return found;
  }
  const distinct = [...new Set(entries.map((e) => address(e.lud16)).filter((v): v is string => !!v))];
  return distinct.length === 1 ? distinct[0] : null;
}

async function rows<T>(tool: string, npub: string): Promise<T[]> {
  const out: T[] = [];
  let offset = 0;
  for (let page = 0; page < 10; page++) {
    const r = await operatorClient(AGENTIC_PAY_MCP).callTool<{
      success?: boolean;
      rows?: T[];
      total?: number;
    }>(tool, { npub, limit: 100, offset }, { bestEffort: true });
    if (r.success === false || !Array.isArray(r.rows)) break;
    out.push(...r.rows);
    offset += r.rows.length;
    if (!r.rows.length || offset >= (r.total ?? out.length)) break;
  }
  return out;
}

/** The Lightning address Agentic Pay holds for this patron's wallet, or null. Never throws. */
export async function readAgenticPayLud16(): Promise<string | null> {
  const npub = getStoredNpub();
  if (!npub) return null;
  try {
    const [pairings, entries] = await Promise.all([
      rows<AgenticPayPairing>("list_pairings", npub),
      rows<AgenticPayNwcEntry>("list_nwc_entries", npub),
    ]);
    return pickAgenticPayLud16(pairings, entries);
  } catch {
    return null;
  }
}
