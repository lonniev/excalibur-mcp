// Nav beside Wallet, for the chip-sync tests. The chip reads `useBalance`;
// Wallet Refresh and a settled top-up publish through the shared store.

import { createRoot, type Root } from "react-dom/client";
import { MemoryRouter, Route, Routes, useNavigate } from "react-router-dom";
import { generateSecretKey, getPublicKey, nip19 } from "nostr-tools";
import {
  configureTollbooth,
  currentBalance,
  loadBalance,
  resetBalance,
  setSessionNsec,
  setStoredNpub,
} from "@tollbooth-dpyc/web";
import { AppShell } from "@tollbooth-dpyc/web/react";
import { registerExcalibur } from "../src/i18n";
import Nav from "../src/components/Nav";
import WalletPage from "../src/components/WalletPage";

let root: Root | null = null;
let navigateTo: ((path: string) => void) | null = null;
let configured = false;

function CaptureNavigate() {
  navigateTo = useNavigate();
  return null;
}

function Shell({ start }: { start: string }) {
  return (
    <MemoryRouter initialEntries={[start]}>
      <CaptureNavigate />
      <AppShell debug={false} signedOut={() => <div data-signed-out="">signed out</div>}>
        {() => (
          <>
            <Nav />
            <Routes>
              <Route path="/wallet" element={<WalletPage />} />
              <Route path="*" element={<div data-page="other" />} />
            </Routes>
          </>
        )}
      </AppShell>
    </MemoryRouter>
  );
}

/** Configure the site and sign in a fresh session key. */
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

export function mount(start = "/wallet"): void {
  const host = document.getElementById("root");
  if (!host) throw new Error("missing #root");
  root = createRoot(host);
  root.render(<Shell start={start} />);
}

export function unmount(): void {
  root?.unmount();
  root = null;
  navigateTo = null;
}

export function go(path: string): void {
  if (!navigateTo) throw new Error("router is not mounted");
  navigateTo(path);
}

/** What Wallet Refresh and a settled top-up both do: force a new ledger read. */
export async function publishFromWallet(): Promise<void> {
  await loadBalance({ force: true });
}

export function rememberedSats(): number | null {
  const sats = currentBalance().bal?.balance_api_sats;
  return typeof sats === "number" ? sats : null;
}
