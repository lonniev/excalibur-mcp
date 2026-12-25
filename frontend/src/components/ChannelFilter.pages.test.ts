// Posts and Calendar share the channel filter: none selected lists every
// channel; picking Nostr or X sends that subset to list_posts.
// Run with: node --experimental-strip-types --test frontend/src/components/ChannelFilter.pages.test.ts

import assert from "node:assert/strict";
import { after, before, beforeEach, describe, it } from "node:test";
import { Window } from "happy-dom";
import { act } from "react";
import { createServer, type ViteDevServer } from "vite";

interface Harness {
  boot: () => Promise<void>;
  mount: (path: string) => void;
  unmount: () => void;
}

let vite: ViteDevServer | undefined;
let app: Harness | undefined;
let window: Window | undefined;

const listCalls: Record<string, unknown>[] = [];

const POST = {
  post_id: "p1",
  status: "draft",
  title: "Channel draft",
  excerpt: "hello",
  publish_at: null,
  updated_at: "2026-12-24T12:00:00Z",
  tweet_url: null,
  last_sent_at: null,
  channels: { x: true, nostr: false },
};

function answer(rawTool: string, args: Record<string, unknown>): unknown {
  const tool = rawTool.replace(/^excalibur_/, "");
  switch (tool) {
    case "list_posts":
      listCalls.push(args);
      return { posts: [POST], total: 1, page: 0, page_size: 25 };
    case "session_status":
      return { success: true, lifecycle: "ready", upstream_oauth: { has_access_token: true, access_token_expires_in_seconds: 3600 } };
    case "get_scheduler_log":
      return { runs: [] };
    case "get_scheduler_status":
      return { success: true };
    case "scheduler_pending":
      return { pending: null };
    case "get_x_connection":
    case "session_status_x":
      return { kind: "connected" };
    default:
      return { success: true };
  }
}

function rpc(body: string): Response | null {
  let msg: { id?: unknown; method?: string; params?: { name?: string; arguments?: Record<string, unknown> } };
  try {
    msg = JSON.parse(body);
  } catch {
    return null;
  }
  const headers = { "Content-Type": "application/json" };
  if (msg.id === undefined) return new Response(null, { status: 202 });
  let result: unknown;
  if (msg.method === "initialize") {
    result = { protocolVersion: "2025-11-25", capabilities: { tools: {} }, serverInfo: { name: "stub", version: "0" } };
  } else if (msg.method === "tools/call") {
    const name = msg.params?.name ?? "";
    const args = msg.params?.arguments ?? {};
    const payload = answer(name, args);
    result = { content: [{ type: "text", text: JSON.stringify(payload) }], structuredContent: payload };
  } else {
    result = {};
  }
  return new Response(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result }), { status: 200, headers });
}

async function flush(): Promise<void> {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 5));
  });
}

async function settle(n = 20): Promise<void> {
  for (let i = 0; i < n; i++) await flush();
}

async function waitFor(pred: () => boolean, label: string): Promise<void> {
  for (let i = 0; i < 40; i++) {
    if (pred()) {
      await flush();
      return;
    }
    await flush();
  }
  assert.fail(`${label}: body=${document.body.textContent?.slice(0, 400)}`);
}

function chip(label: string): HTMLButtonElement {
  const group = document.querySelector("[data-testid=channel-filter]");
  assert.ok(group, "channel filter missing: " + document.body.textContent?.slice(0, 300));
  const btn = [...group.querySelectorAll("button[aria-pressed]")].find((b) =>
    (b.textContent ?? "").trim().startsWith(label),
  ) as HTMLButtonElement | undefined;
  assert.ok(btn, "chip " + label + " missing: " + (group.textContent ?? ""));
  return btn;
}

async function click(el: HTMLElement): Promise<void> {
  await act(async () => {
    el.click();
  });
  await settle(8);
}

before(async () => {
  window = new Window({ url: "https://excalibur.test/" });
  const g = globalThis as typeof globalThis & Record<string, unknown>;
  const set = (name: string, value: unknown) => Object.defineProperty(g, name, { value, configurable: true, writable: true });
  set("location", window.location);
  for (const k of ["window", "document", "navigator", "HTMLElement", "HTMLButtonElement", "HTMLInputElement", "HTMLTextAreaElement", "HTMLAnchorElement", "Node", "MutationObserver", "localStorage", "sessionStorage", "Event", "MouseEvent", "CustomEvent", "SVGElement", "Element", "DocumentFragment", "Text"]) {
    if ((window as unknown as Record<string, unknown>)[k] !== undefined) set(k, (window as unknown as Record<string, unknown>)[k]);
  }
  set("getComputedStyle", window.getComputedStyle.bind(window));
  set("requestAnimationFrame", (cb: FrameRequestCallback) => window!.setTimeout(() => cb(Date.now()), 0));
  set("IS_REACT_ACT_ENVIRONMENT", true);
  if (typeof window.matchMedia !== "function") {
    set("matchMedia", (query: string) => ({
      matches: false, media: query, addEventListener() {}, removeEventListener() {},
      addListener() {}, removeListener() {}, dispatchEvent() { return false; }, onchange: null,
    }));
  } else {
    set("matchMedia", window.matchMedia.bind(window));
  }
  set("fetch", async (input: unknown, init?: { body?: unknown; method?: string }) => {
    const url = typeof input === "string" ? input : ((input as { url?: string })?.url ?? String(input));
    if (url.includes("/mcp") && init?.body) {
      const res = rpc(String(init.body));
      if (res) return res;
    }
    return new Response("", { status: 404 });
  });
  vite = await createServer({
    root: new URL("../..", import.meta.url).pathname,
    server: { middlewareMode: true },
    appType: "custom",
    logLevel: "error",
  });
  app = (await vite.ssrLoadModule("/test/channelFilterHarness.tsx")) as Harness;
});

after(async () => {
  await act(async () => app?.unmount());
  await vite?.close();
  window?.close();
});

beforeEach(async () => {
  await act(async () => app?.unmount());
  document.body.innerHTML = '<div id="root"></div>';
  listCalls.length = 0;
  await app?.boot();
});

describe("Posts page channel filter", () => {
  it("lists every channel until a chip is picked, then filters list_posts", { timeout: 25000 }, async () => {
    await act(async () => app!.mount("/"));
    await waitFor(() => listCalls.length > 0 && !!document.querySelector("[data-testid=channel-filter]"), "posts loaded");
    assert.equal(chip("Nostr").getAttribute("aria-pressed"), "false");
    assert.equal(chip("X").getAttribute("aria-pressed"), "false");
    assert.equal(listCalls[0]?.channels, undefined);

    await click(chip("Nostr"));
    await waitFor(() => listCalls.some((c) => c.channels === "nostr"), "nostr filter");
    assert.equal(chip("Nostr").getAttribute("aria-pressed"), "true");
    assert.equal(chip("X").getAttribute("aria-pressed"), "false");

    await click(chip("X"));
    await waitFor(() => listCalls.some((c) => c.channels === undefined && listCalls.indexOf(c) > 0), "both channels = all");
    // Both selected is the union of every channel, same as none selected.
    const last = listCalls[listCalls.length - 1];
    assert.equal(last?.channels, undefined);

    await click(chip("Nostr"));
    await waitFor(() => listCalls.some((c) => c.channels === "x"), "x filter");
    assert.equal(chip("X").getAttribute("aria-pressed"), "true");
    assert.equal(chip("Nostr").getAttribute("aria-pressed"), "false");
  });

  it("keeps the channel filter when a status chiclet changes", { timeout: 25000 }, async () => {
    await act(async () => app!.mount("/"));
    await waitFor(() => listCalls.length > 0, "posts loaded");
    await click(chip("Nostr"));
    await waitFor(() => listCalls.some((c) => c.channels === "nostr"), "nostr filter");

    const draft = [...document.querySelectorAll("button[aria-pressed]")].find((b) =>
      (b.textContent ?? "").includes("Draft") || (b.textContent ?? "").toLowerCase().includes("draft"),
    ) as HTMLButtonElement | undefined;
    assert.ok(draft, "draft chiclet missing");
    await click(draft);
    await waitFor(
      () => listCalls.some((c) => c.channels === "nostr" && typeof c.status === "string"),
      "status + channel",
    );
  });
});

describe("Calendar page channel filter", () => {
  it("passes the selected channels on both upcoming and sent listings", { timeout: 25000 }, async () => {
    await act(async () => app!.mount("/calendar"));
    await waitFor(() => listCalls.length >= 2 && !!document.querySelector("[data-testid=channel-filter]"), "calendar loaded");
    assert.ok(listCalls.every((c) => c.channels === undefined), "unfiltered calendar: " + JSON.stringify(listCalls));

    await click(chip("Nostr"));
    await waitFor(() => listCalls.filter((c) => c.channels === "nostr").length >= 2, "calendar nostr filter");
    const filtered = listCalls.filter((c) => c.channels === "nostr");
    assert.ok(filtered.some((c) => String(c.status ?? "").includes("scheduled")));
    assert.ok(filtered.some((c) => c.status === "sent"));

    await click(chip("X"));
    await waitFor(
      () => listCalls.filter((c) => c.channels === undefined).length >= 4,
      "calendar both = all",
    );
  });
});
