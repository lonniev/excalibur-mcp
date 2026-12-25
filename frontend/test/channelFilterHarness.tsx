import { createRoot, type Root } from "react-dom/client";
import { generateSecretKey, getPublicKey, nip19 } from "nostr-tools";
import { configureTollbooth, setSessionNsec, setStoredNpub } from "@tollbooth-dpyc/web";
import { AppShell } from "@tollbooth-dpyc/web/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { registerExcalibur } from "../src/i18n";
import PostsPage from "../src/components/PostsPage";
import CalendarPage from "../src/components/CalendarPage";

let root: Root | null = null;
let configured = false;

export async function boot(): Promise<void> {
  if (!configured) {
    configureTollbooth({ slug: "excalibur", appName: "eXcalibur", mcpUrl: "/mcp", operatorUrl: "https://excalibur-mcp.fastmcp.app" });
    await registerExcalibur();
    configured = true;
  }
  const secret = generateSecretKey();
  setSessionNsec(nip19.nsecEncode(secret));
  setStoredNpub(nip19.npubEncode(getPublicKey(secret)));
}

export function mount(path: string): void {
  const host = document.getElementById("root");
  if (!host) throw new Error("missing #root");
  root = createRoot(host);
  root.render(
    <AppShell debug={false} signedOut={() => <div data-signed-out="">signed out</div>}>
      {() => (
        <MemoryRouter initialEntries={[path]}>
          <Routes>
            <Route path="/" element={<PostsPage />} />
            <Route path="/calendar" element={<CalendarPage />} />
          </Routes>
        </MemoryRouter>
      )}
    </AppShell>,
  );
}

export function unmount(): void {
  root?.unmount();
  root = null;
}
