// Leads page: selecting a saved query loads it into the search bar, the query
// bar channel is what Run sends, and Save writes text/channel back.
// Run with: node --experimental-strip-types --test frontend/src/components/ConversationsPage.query.test.ts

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

const GROWER = {
  id: "11111111-1111-1111-1111-111111111111",
  name: "Grower questions",
  query: '("growing degree days" OR "frost date" OR "last frost")',
  weights: {},
  safe_defaults: true,
  since_id: null,
  last_run_at: "2026-12-20T12:00:00Z",
  last_run_posts_read: 100,
  created_at: "2026-12-01T00:00:00Z",
  updated_at: "2026-12-20T12:00:00Z",
  channel: "x" as const,
};

const findCalls: Record<string, unknown>[] = [];
const saveCalls: Record<string, unknown>[] = [];
let queries = [{ ...GROWER }];

function answer(rawTool: string, args: Record<string, unknown>): unknown {
  const tool = rawTool.replace(/^excalibur_/, "");
  switch (tool) {
    case "list_conversation_queries":
      return { success: true, queries };
    case "list_conversations":
      return { success: true, conversations: [], total: 0, page: 0, page_size: 25 };
    case "find_conversations":
      findCalls.push(args);
      return { success: true, run_id: "run-1", posts_read: 3, new: 1, refreshed: 0, channel: args.channel };
    case "save_conversation_query":
      saveCalls.push(args);
      queries = queries.map((q) => q.id === args.query_id
        ? { ...q, query: typeof args.query === "string" ? args.query : q.query, channel: (args.channel as "x" | "nostr") ?? q.channel }
        : q);
      return { success: true, query: queries[0] };
    case "session_status":
      return { success: true, lifecycle: "ready", upstream_oauth: { has_access_token: true, access_token_expires_in_seconds: 3600 } };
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
  for (let i = 0; i < 50; i++) {
    if (pred()) {
      await flush();
      return;
    }
    await flush();
  }
  assert.fail(`${label}: body=${document.body.textContent?.slice(0, 500)}`);
}

async function click(el: HTMLElement): Promise<void> {
  await act(async () => {
    el.click();
  });
  await settle(8);
}

function chip(testId: string, label: string): HTMLButtonElement {
  const group = document.querySelector(`[data-testid=${testId}]`);
  assert.ok(group, testId + " missing: " + document.body.textContent?.slice(0, 300));
  const btn = [...group.querySelectorAll("button[aria-pressed]")].find((b) =>
    (b.textContent ?? "").trim().startsWith(label),
  ) as HTMLButtonElement | undefined;
  assert.ok(btn, "chip " + label + " missing in " + testId);
  return btn;
}

function queryInput(): HTMLInputElement {
  const el = document.querySelector("[data-testid=query-input]") as HTMLInputElement | null;
  assert.ok(el, "query input missing");
  return el;
}

before(async () => {
  window = new Window({ url: "https://excalibur.test/conversations" });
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
  app = (await vite.ssrLoadModule("/test/leadsPageHarness.tsx")) as Harness;
});

after(async () => {
  await act(async () => app?.unmount());
  await vite?.close();
  window?.close();
});

beforeEach(async () => {
  await act(async () => app?.unmount());
  document.body.innerHTML = '<div id="root"></div>';
  findCalls.length = 0;
  saveCalls.length = 0;
  queries = [{ ...GROWER }];
  await app?.boot();
});

describe("Leads saved-query bar", () => {
  it("loads a saved query into the input and sets the query-bar channel", { timeout: 30000 }, async () => {
    await act(async () => app!.mount("/conversations"));
    await waitFor(() => !!document.querySelector(`[data-testid=saved-query-${GROWER.id}]`), "saved queries loaded");
    assert.equal(document.querySelector("[data-testid=query-channel-filter]")?.textContent?.includes("Search on"), true);
    assert.equal(document.querySelector("[data-testid=list-channel-filter]")?.textContent?.includes("Show leads"), true);

    const row = document.querySelector(`[data-testid=saved-query-${GROWER.id}]`) as HTMLElement;
    await click(row);
    await waitFor(() => queryInput().value === GROWER.query, "query loaded into the bar");
    assert.equal(chip("query-channel-filter", "X").getAttribute("aria-pressed"), "true");
    assert.equal(chip("query-channel-filter", "Nostr").getAttribute("aria-pressed"), "false");
  });

  it("runs the query bar channel, even when the saved query was stored as X", { timeout: 30000 }, async () => {
    await act(async () => app!.mount("/conversations"));
    await waitFor(() => !!document.querySelector(`[data-testid=saved-query-${GROWER.id}]`), "saved queries loaded");
    await click(document.querySelector(`[data-testid=saved-query-${GROWER.id}]`) as HTMLElement);
    await waitFor(() => queryInput().value === GROWER.query, "query loaded");

    await click(chip("query-channel-filter", "Nostr"));
    assert.equal(chip("query-channel-filter", "Nostr").getAttribute("aria-pressed"), "true");

    await click(document.querySelector("[data-testid=query-run]") as HTMLElement);
    await waitFor(() => findCalls.length > 0, "find_conversations called");
    assert.equal(findCalls[0]?.channel, "nostr");
    assert.equal(findCalls[0]?.query_id, GROWER.id);
  });

  it("saves edited text and channel back to the selected query", { timeout: 30000 }, async () => {
    await act(async () => app!.mount("/conversations"));
    await waitFor(() => !!document.querySelector(`[data-testid=saved-query-${GROWER.id}]`), "saved queries loaded");
    await click(document.querySelector(`[data-testid=saved-query-${GROWER.id}]`) as HTMLElement);
    await waitFor(() => queryInput().value === GROWER.query, "query loaded");

    const input = queryInput();
    await act(async () => {
      input.value = '("growing degree days" OR frost)';
      input.dispatchEvent(new window!.Event("input", { bubbles: true }));
    });
    // React 19 listens to the input event on the node; set via native setter if needed.
    await act(async () => {
      const proto = Object.getOwnPropertyDescriptor(window!.HTMLInputElement.prototype, "value");
      proto?.set?.call(input, '("growing degree days" OR frost)');
      input.dispatchEvent(new window!.Event("input", { bubbles: true }));
      input.dispatchEvent(new window!.Event("change", { bubbles: true }));
    });
    await click(chip("query-channel-filter", "Nostr"));
    await waitFor(() => !!document.querySelector("[data-testid=query-save]"), "save appears when dirty");
    await click(document.querySelector("[data-testid=query-save]") as HTMLElement);
    await waitFor(() => saveCalls.length > 0, "save_conversation_query called");
    assert.equal(saveCalls[0]?.query_id, GROWER.id);
    assert.equal(saveCalls[0]?.channel, "nostr");
  });

  it("toggles a saved query channel from the row badge", { timeout: 30000 }, async () => {
    await act(async () => app!.mount("/conversations"));
    await waitFor(() => !!document.querySelector(`[data-testid=saved-query-channel-${GROWER.id}]`), "channel badge");
    await click(document.querySelector(`[data-testid=saved-query-channel-${GROWER.id}]`) as HTMLElement);
    await waitFor(() => saveCalls.length > 0, "channel toggle saved");
    assert.equal(saveCalls[0]?.query_id, GROWER.id);
    assert.equal(saveCalls[0]?.channel, "nostr");
  });
});
