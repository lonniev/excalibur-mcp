// The nav chip reads the same shared balance Wallet writes: a Refresh or a
// settled top-up on /wallet updates it without a route change, and sign-out
// clears it.
// Run with: node --experimental-strip-types --test frontend/src/components/Nav.balance.test.ts

import assert from "node:assert/strict";
import { after, before, beforeEach, describe, it } from "node:test";
import { Window } from "happy-dom";
import { act } from "react";
import { createServer, type ViteDevServer } from "vite";
import { setBalanceReader } from "../../node_modules/@tollbooth-dpyc/web/dist/balance.js";

interface Harness {
  boot: () => Promise<void>;
  mount: (start?: string) => void;
  unmount: () => void;
  go: (path: string) => void;
  publishFromWallet: () => Promise<void>;
  rememberedSats: () => number | null;
}

const ledger = {
  nextBalance: 340,
  reads: 0,
};

function resetLedger(): void {
  ledger.nextBalance = 340;
  ledger.reads = 0;
}

function installReader(): void {
  setBalanceReader(async () => {
    ledger.reads += 1;
    return { success: true, balance_api_sats: ledger.nextBalance };
  });
}

let vite: ViteDevServer | undefined;
let app: Harness | undefined;
let window: Window | undefined;

function chip(): string {
  return document.querySelector('a[title="Credit balance"]')?.textContent ?? "";
}

function walletFigure(): string {
  return document.querySelector(".tb-wallet-figure")?.textContent ?? "";
}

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
  assert.fail(`${label}: chip=${JSON.stringify(chip())} wallet=${JSON.stringify(walletFigure())} body=${document.body.textContent}`);
}

async function click(selector: string): Promise<void> {
  const el = document.querySelector(selector);
  assert.ok(el, selector);
  await act(async () => {
    (el as HTMLElement).click();
    await Promise.resolve();
    await Promise.resolve();
  });
}

before(async () => {
  window = new Window({ url: "https://excalibur.test/" });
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
  // AppShell's service_status and Wallet's coupon list still go out over fetch.
  // Answer them here so those updates settle inside act(), not after the test.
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
  app = (await vite.ssrLoadModule("/test/navBalanceHarness.tsx")) as Harness;
  document.body.innerHTML = `<div id="root"></div>`;
  installReader();
  await app.boot();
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
  resetLedger();
  document.body.innerHTML = `<div id="root"></div>`;
  installReader();
  await app?.boot();
});

describe("Nav balance chip", () => {
  it("shows the figure Wallet read, on the card and on the chip", async () => {
    await act(async () => {
      app!.mount("/wallet");
    });
    await waitFor(() => chip() === "340 sats" && walletFigure() === "340", "initial wallet figure");
    assert.equal(chip(), "340 sats");
    assert.equal(walletFigure(), "340");
  });

  it("updates the chip when Wallet Refresh reads a new figure, without leaving /wallet", async () => {
    await act(async () => {
      app!.mount("/wallet");
    });
    await waitFor(() => chip() === "340 sats", "chip before refresh");
    ledger.nextBalance = 500;
    await click(".tb-wallet-refresh");
    await waitFor(() => chip() === "500 sats" && walletFigure() === "500", "chip after Wallet Refresh");
    assert.equal(chip(), "500 sats");
    assert.equal(walletFigure(), "500");
  });

  it("updates the chip when a top-up settlement publishes a new figure on /wallet", async () => {
    await act(async () => {
      app!.mount("/wallet");
    });
    await waitFor(() => chip() === "340 sats", "chip before top-up");
    ledger.nextBalance = 840;
    await act(async () => {
      await app!.publishFromWallet();
    });
    await waitFor(() => chip() === "840 sats" && walletFigure() === "840", "chip after top-up settlement");
    assert.equal(chip(), "840 sats");
    assert.equal(walletFigure(), "840");
  });

  it("re-reads the ledger when leaving a spending page, and does not double-fetch on /wallet", async () => {
    await act(async () => {
      app!.mount("/");
    });
    await waitFor(() => chip() === "340 sats", "chip on posts");
    const readsAfterMount = ledger.reads;
    ledger.nextBalance = 300;
    await act(async () => {
      app!.go("/snippets");
    });
    await waitFor(() => chip() === "300 sats", "chip after route change");
    assert.ok(ledger.reads > readsAfterMount, "route change re-read the ledger");

    const readsBeforeWallet = ledger.reads;
    await act(async () => {
      app!.go("/wallet");
    });
    await waitFor(() => walletFigure() === "300", "wallet after navigation");
    // Wallet reads fresh once; Nav skips its own force on /wallet.
    assert.equal(ledger.reads, readsBeforeWallet + 1);
  });

  it("clears the chip on sign-out", async () => {
    await act(async () => {
      app!.mount("/wallet");
    });
    await waitFor(() => chip() === "340 sats", "chip before sign-out");
    const account = document.querySelector('button[aria-label="Account"]');
    assert.ok(account, "account menu");
    await act(async () => {
      (account as HTMLElement).click();
    });
    const logOut = [...document.querySelectorAll("button")].find((b) => b.textContent === "Log out");
    assert.ok(logOut, "Log out");
    await act(async () => {
      logOut.click();
    });
    await waitFor(() => document.querySelector("[data-signed-out]") !== null, "signed-out shell");
    assert.equal(app!.rememberedSats(), null);
    assert.equal(chip(), "");
    assert.doesNotMatch(document.body.textContent ?? "", /340 sats/);
  });
});
