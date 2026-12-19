// WalletPage hands decorateTile and decorateTranche to the shared Wallet, so
// the preset tiles and the Credit Tranches list carry the X-influencer names.
// Run with: node --experimental-strip-types --test frontend/src/components/WalletPage.test.ts

import assert from "node:assert/strict";
import { after, before, beforeEach, describe, it } from "node:test";
import { Window } from "happy-dom";
import { act } from "react";
import { createServer, type ViteDevServer } from "vite";
import { setBalanceReader } from "../../node_modules/@tollbooth-dpyc/web/dist/balance.js";

interface Harness {
  boot: () => Promise<void>;
  mount: () => void;
  unmount: () => void;
}

const HOUR = 60 * 60 * 1000;

let vite: ViteDevServer | undefined;
let app: Harness | undefined;
let window: Window | undefined;

async function flush(): Promise<void> {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
    await Promise.resolve();
  });
}

async function waitFor(pred: () => boolean, label: string): Promise<void> {
  for (let i = 0; i < 40; i++) {
    if (pred()) {
      await flush();
      return;
    }
    await flush();
  }
  assert.fail(`${label}: body=${document.body.textContent}`);
}

before(async () => {
  window = new Window({ url: "https://excalibur.test/wallet" });
  const g = globalThis as typeof globalThis & Record<string, unknown>;
  const set = (name: string, value: unknown) => {
    Object.defineProperty(g, name, { value, configurable: true, writable: true });
  };
  set("window", window);
  set("document", window.document);
  set("navigator", window.navigator);
  set("HTMLElement", window.HTMLElement);
  set("HTMLButtonElement", window.HTMLButtonElement);
  set("HTMLInputElement", window.HTMLInputElement);
  set("HTMLAnchorElement", window.HTMLAnchorElement);
  set("Node", window.Node);
  set("MutationObserver", window.MutationObserver);
  set("getComputedStyle", window.getComputedStyle.bind(window));
  set("requestAnimationFrame", (cb: FrameRequestCallback) => window.setTimeout(() => cb(Date.now()), 0));
  set("localStorage", window.localStorage);
  set("sessionStorage", window.sessionStorage);
  set("IS_REACT_ACT_ENVIRONMENT", true);
  set("fetch", async () =>
    new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32000, message: "offline" } }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    }),
  );
  if (typeof window.matchMedia !== "function") {
    set("matchMedia", (query: string) => ({
      matches: false,
      media: query,
      addEventListener() {},
      removeEventListener() {},
      addListener() {},
      removeListener() {},
      dispatchEvent() {
        return false;
      },
      onchange: null,
    }));
  } else {
    set("matchMedia", window.matchMedia.bind(window));
  }

  vite = await createServer({
    root: new URL("../..", import.meta.url).pathname,
    server: { middlewareMode: true },
    appType: "custom",
    logLevel: "error",
  });
  app = (await vite.ssrLoadModule("/test/walletPageHarness.tsx")) as Harness;
});

after(async () => {
  app?.unmount();
  setBalanceReader(null);
  await vite?.close();
  window?.close();
});

beforeEach(async () => {
  await act(async () => {
    app?.unmount();
  });
  document.body.innerHTML = `<div id="root"></div>`;
  setBalanceReader(async () => ({
    success: true,
    balance_api_sats: 753,
    total_deposited_api_sats: 16_550,
    total_consumed_api_sats: 9_187,
    total_expired_api_sats: 6_610,
    active_tranches: 3,
    tranches: [
      {
        id: "spark",
        amount_sats: 100,
        remaining_sats: 40,
        expires_at: new Date(Date.now() + 48 * HOUR).toISOString(),
        created_at: null,
      },
      {
        id: "viral",
        amount_sats: 5_000,
        remaining_sats: 1_200,
        expires_at: new Date(Date.now() + HOUR).toISOString(),
        created_at: null,
      },
      {
        id: "custom",
        amount_sats: 750,
        remaining_sats: 750,
        expires_at: null,
        created_at: null,
      },
    ],
  }));
  await app?.boot();
});

describe("WalletPage", () => {
  it("names the five preset tiles and leaves Custom bare", async () => {
    await act(async () => {
      app!.mount();
    });
    await waitFor(() => document.querySelectorAll(".tb-wallet-tile-name").length === 5, "tile names");
    const names = [...document.querySelectorAll(".tb-wallet-tile-name")].map((el) => el.textContent);
    assert.deepEqual(names, ["Spark", "Thread", "Reach", "Viral", "Mainstage"]);
    const marks = document.querySelectorAll(".tb-wallet-tile-mark .tb-wallet-mark");
    assert.equal(marks.length, 5);
    for (const mark of marks) assert.equal(mark.getAttribute("aria-hidden"), "true");
    const custom = [...document.querySelectorAll(".tb-wallet-tile")].at(-1);
    assert.ok(custom);
    assert.equal(custom.querySelector(".tb-wallet-tile-name"), null);
  });

  it("names active tranches, including a custom amount, and marks one due soon", async () => {
    await act(async () => {
      app!.mount();
    });
    await waitFor(() => document.querySelectorAll(".tb-wallet-tranche-name").length === 3, "tranche names");
    const names = [...document.querySelectorAll(".tb-wallet-tranche-name")].map((el) => el.textContent);
    assert.deepEqual(names, ["Spark", "Viral", "Quote"]);
    const soon = document.querySelectorAll(".tb-wallet-tranche-mark .tb-wallet-mark-soon");
    assert.equal(soon.length, 1);
    assert.equal(soon[0]?.getAttribute("aria-hidden"), "true");
  });
});
