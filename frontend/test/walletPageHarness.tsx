// WalletPage alone, for the tile-decoration tests. Session and ledger are
// stubbed the same way the nav-balance harness stubs them.

import { createRoot, type Root } from "react-dom/client";
import { generateSecretKey, getPublicKey, nip19 } from "nostr-tools";
import {
  configureTollbooth,
  resetBalance,
  setSessionNsec,
  setStoredNpub,
} from "@tollbooth-dpyc/web";
import { AppShell } from "@tollbooth-dpyc/web/react";
import { registerExcalibur } from "../src/i18n";
import WalletPage from "../src/components/WalletPage";

let root: Root | null = null;
let configured = false;

export async function boot(): Promise<void> {
  if (!configured) {
    configureTollbooth({
      slug: "excalibur",
      appName: "eXcalibur",
      mcpUrl: "/mcp",
      operatorUrl: "https://excalibur-mcp.fastmcp.app",
    });
    await registerExcalibur();
    configured = true;
  }
  resetBalance();
  const secret = generateSecretKey();
  setSessionNsec(nip19.nsecEncode(secret));
  setStoredNpub(nip19.npubEncode(getPublicKey(secret)));
}

export function mount(): void {
  const host = document.getElementById("root");
  if (!host) throw new Error("missing #root");
  root = createRoot(host);
  root.render(
    <AppShell debug={false} signedOut={() => <div data-signed-out="">signed out</div>}>
      {() => <WalletPage />}
    </AppShell>,
  );
}

export function unmount(): void {
  root?.unmount();
  root = null;
}
